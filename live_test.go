//go:build live

// Live tests: they run gwsadmin against the REAL Google Cloud and Google Workspace APIs.
// They are excluded from `go test ./...` and from CI by the `live` build tag.
//
// Stage 1 - provisioning (Google Cloud only, cleans up after itself):
//
//	go test -tags live -run TestLiveProvisioning -v -timeout 20m
//
// Needs a Google Cloud session (`gwsadmin login`, or GWSADMIN_ACCESS_TOKEN) that may create
// projects. It creates a project named gwsadmin-live-xxxxxxxx, checks everything `setup`
// promises, and deletes the project at the end. Optional:
//
//	GWSADMIN_LIVE_PARENT=organizations/<id>   where to create it (default: the first
//	                                          organization that lets you create projects)
//	GWSADMIN_LIVE_KEEP=1                      keep the project for inspection
//
// Stage 2 - Workspace, read-only. Needs an installation that is already set up AND
// authorized for domain-wide delegation (run `gwsadmin setup`, click "Authorize"), plus
// two accounts:
//
//	GWSADMIN_LIVE_SOURCE=leaver@example.com GWSADMIN_LIVE_TARGET=receiver@example.com \
//	  go test -tags live -run 'TestLiveDelegation|TestLivePlan|TestLiveGmailBackup' -v -timeout 30m
//
// Stage 3 - Workspace, WRITES. Runs a full `offboard --execute` from SOURCE to TARGET and
// verifies the result. Drive ownership transfers cannot be undone in bulk: use throwaway
// test accounts only.
//
//	GWSADMIN_LIVE_EXECUTE=1 GWSADMIN_LIVE_SOURCE=... GWSADMIN_LIVE_TARGET=... \
//	  go test -tags live -run TestLiveExecute -v -timeout 60m
package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const liveProjectPrefix = "gwsadmin-live-"

// liveParent returns where to create the test project: GWSADMIN_LIVE_PARENT, or the first
// organization on which the signed-in account may create projects ("" if none is visible).
func liveParent(ctx context.Context, t *testing.T, c *Client, tok string) string {
	t.Helper()
	if p := os.Getenv("GWSADMIN_LIVE_PARENT"); p != "" {
		return p
	}
	var orgs struct {
		Organizations []struct {
			Name string `json:"name"`
		} `json:"organizations"`
	}
	if err := c.JSON(ctx, "GET", c.URL(hostCRM, "/v3/organizations:search", nil), tok, nil, &orgs); err != nil {
		t.Fatalf("list organizations: %v", err)
	}
	for _, o := range orgs.Organizations {
		got, err := testPermissions(ctx, c, hostCRM, "/v3/"+o.Name, tok, []string{"resourcemanager.projects.create"})
		if err == nil && got["resourcemanager.projects.create"] {
			return o.Name
		}
	}
	return ""
}

// expectNotDelegated asks for a delegated token with a brand-new service account. Google
// must answer unauthorized_client: that proves the JWT was signed correctly (a bad
// signature is invalid_grant) and that only the Admin console authorization is missing.
func expectNotDelegated(ctx context.Context, t *testing.T, c *Client, cfg *Config, admin string) {
	t.Helper()
	auth, err := newAuth(c, cfg)
	if err != nil {
		t.Fatalf("%s mode: %v", cfg.AuthMode, err)
	}
	// In keyless mode the IAM binding granted by setup can take a minute or two to apply.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		_, err = auth.Token(ctx, admin, scopeDirectory)
		if err != nil && strings.Contains(err.Error(), "signJwt") && apiStatus(err) == 403 && time.Now().Before(deadline) {
			t.Logf("%s mode: signJwt not allowed yet, waiting for IAM to propagate...", cfg.AuthMode)
			time.Sleep(15 * time.Second)
			continue
		}
		break
	}
	switch {
	case err == nil:
		t.Errorf("%s mode: got a delegated token for a service account nobody authorized", cfg.AuthMode)
	case apiReason(err) == "unauthorized_client":
		t.Logf("%s mode: signing works; delegation is (correctly) not authorized yet", cfg.AuthMode)
	default:
		t.Errorf("%s mode: expected unauthorized_client, got: %v", cfg.AuthMode, err)
	}
}

func TestLiveProvisioning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	c := newClient()
	tok, err := bootstrapToken(ctx)
	if err != nil {
		t.Fatalf("no Google Cloud session: %v", err)
	}
	ti, err := tokenInfo(ctx, c, tok)
	if err != nil || ti.Email == "" {
		t.Fatalf("could not identify the signed-in account: %v", err)
	}
	admin := os.Getenv("GWSADMIN_LIVE_ADMIN")
	if admin == "" {
		admin = ti.Email
	}
	parent := liveParent(ctx, t, c, tok)
	project := liveProjectPrefix + randomSuffix(8)
	t.Setenv("GWSADMIN_CONFIG_DIR", t.TempDir())
	t.Logf("signed in as %s; project %s under %q", ti.Email, project, parent)

	t.Cleanup(func() {
		if os.Getenv("GWSADMIN_LIVE_KEEP") != "" {
			t.Logf("GWSADMIN_LIVE_KEEP set: project %s was kept. Delete it with: gcloud projects delete %s", project, project)
			return
		}
		// Only ever delete a project this test created.
		if !strings.HasPrefix(project, liveProjectPrefix) {
			return
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer ccancel()
		ctok, err := bootstrapToken(cctx)
		if err == nil {
			err = c.JSON(cctx, "DELETE", c.URL(hostCRM, "/v3/projects/"+project, nil), ctok, nil, nil)
		}
		switch {
		case err == nil:
			t.Logf("deleted project %s", project)
		case apiStatus(err) == 403 || apiStatus(err) == 404:
			t.Logf("project %s was not created; nothing to delete", project)
		default:
			t.Errorf("could not delete project %s: %v\n  delete it by hand: gcloud projects delete %s", project, err, project)
		}
	})

	// 1. setup with a local key.
	keyBlocked := false
	err = runSetup(ctx, c, setupOpts{Admin: admin, Project: project, Parent: parent, Yes: true})
	switch {
	case err == nil:
	case strings.Contains(err.Error(), "create key"):
		keyBlocked = true
		t.Logf("service account keys are blocked here (expected with iam.disableServiceAccountKeyCreation): %v", err)
	default:
		t.Fatalf("setup: %v", err)
	}

	// 2. Everything setup promises exists.
	var proj struct {
		State  string `json:"state"`
		Parent string `json:"parent"`
	}
	if err := c.JSON(ctx, "GET", c.URL(hostCRM, "/v3/projects/"+project, nil), tok, nil, &proj); err != nil {
		t.Fatalf("project not found after setup: %v", err)
	}
	if proj.State != "ACTIVE" || (parent != "" && proj.Parent != parent) {
		t.Errorf("project state %q under %q, want ACTIVE under %q", proj.State, proj.Parent, parent)
	}
	for _, api := range projectAPIs {
		var svc struct {
			State string `json:"state"`
		}
		u := c.URL(hostSvcUse, "/v1/projects/"+project+"/services/"+api, nil)
		if err := c.JSON(ctx, "GET", u, tok, nil, &svc); err != nil || svc.State != "ENABLED" {
			t.Errorf("API %s: state %q, err %v", api, svc.State, err)
		}
	}
	saEmail := "gwsadmin@" + project + ".iam.gserviceaccount.com"
	var sa struct {
		UniqueID string `json:"uniqueId"`
	}
	saURL := c.URL(hostIAM, "/v1/projects/"+project+"/serviceAccounts/"+url.PathEscape(saEmail), nil)
	if err := c.JSON(ctx, "GET", saURL, tok, nil, &sa); err != nil || sa.UniqueID == "" {
		t.Fatalf("service account %s: %v", saEmail, err)
	}

	// 3. Key mode: the configuration is usable and a second run is idempotent.
	if !keyBlocked {
		cfg, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SAClientID != sa.UniqueID || cfg.SAEmail != saEmail || cfg.AuthMode != "key" {
			t.Errorf("unexpected config: %+v (service account ID %s)", cfg, sa.UniqueID)
		}
		if st, err := os.Stat(cfg.KeyFile); err != nil {
			t.Errorf("key file: %v", err)
		} else if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Errorf("key file permissions %v, want 0600", st.Mode().Perm())
		}
		if !strings.Contains(delegationURL(cfg.SAClientID, admin), "clientIdToAdd="+sa.UniqueID) {
			t.Error("the delegation link does not carry the service account's client ID")
		}
		expectNotDelegated(ctx, t, c, cfg, admin)

		if err := runSetup(ctx, c, setupOpts{Admin: admin, Project: project, Parent: parent, Yes: true}); err == nil {
			t.Error("a second setup without --force must refuse to overwrite the configuration")
		}
		if err := runSetup(ctx, c, setupOpts{Admin: admin, Project: project, Parent: parent, Yes: true, Force: true}); err != nil {
			t.Fatalf("setup --force on the same project: %v", err)
		}
		if again, err := loadConfig(); err != nil || again.SAClientID != sa.UniqueID {
			t.Errorf("setup --force changed the service account: %+v, %v", again, err)
		}
	}

	// 4. Keyless mode on the same project.
	if err := runSetup(ctx, c, setupOpts{Admin: admin, Project: project, Parent: parent, Keyless: true, Yes: true, Force: true}); err != nil {
		t.Fatalf("setup --keyless: %v", err)
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthMode != "keyless" || cfg.KeyFile != "" {
		t.Errorf("unexpected keyless config: %+v", cfg)
	}
	expectNotDelegated(ctx, t, c, cfg, admin)

	// 5. doctor sees the installation and reports exactly the one thing still missing.
	if err := runDoctor(ctx, c, doctorOpts{}); err == nil || !strings.Contains(err.Error(), "1 item(s)") {
		t.Errorf("doctor should report only the missing delegation, got: %v", err)
	}
}

// liveWorkspace returns what the Workspace stages need, or skips the test. It uses the
// machine's real gwsadmin configuration, which must already be authorized.
func liveWorkspace(t *testing.T) (context.Context, *Client, *Config, *Auth, string, string) {
	t.Helper()
	source, target := os.Getenv("GWSADMIN_LIVE_SOURCE"), os.Getenv("GWSADMIN_LIVE_TARGET")
	if source == "" || target == "" {
		t.Skip("set GWSADMIN_LIVE_SOURCE and GWSADMIN_LIVE_TARGET to two test accounts")
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Skipf("no gwsadmin installation to test with: %v", err)
	}
	c := newClient()
	auth, err := newAuth(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Minute)
	t.Cleanup(cancel)
	return ctx, c, cfg, auth, source, target
}

func TestLiveDelegation(t *testing.T) {
	ctx, _, cfg, auth, source, target := liveWorkspace(t)
	for i, user := range []string{source, target} {
		ok, granted := checkDelegation(ctx, auth, cfg, user, os.Stdout, nil, i == 0)
		if !ok {
			t.Errorf("required scopes are missing for %s; authorize them at:\n  %s", user, delegationURL(cfg.SAClientID, cfg.AdminEmail))
		}
		for _, s := range scopeTable {
			if s.Optional != "" && !granted[s.Scope] && (i == 0 || !s.Admin) {
				t.Logf("optional scope not delegated (%s): %s", s.Optional, s.Scope)
			}
		}
	}
}

func TestLivePlan(t *testing.T) {
	ctx, c, cfg, _, source, target := liveWorkspace(t)
	dir := t.TempDir()
	if err := runOffboard(ctx, c, cfg, offboardOpts{Source: source, Target: target, Mode: "plan", Dir: dir}); err != nil {
		t.Fatalf("plan: %v", err)
	}
	for _, name := range []string{"account.csv", "shared-drives.csv", "calendars.csv", "future-events.csv", "gmail-settings.csv", "drive-preview.csv"} {
		rows := readCSV(t, filepath.Join(dir, "reports", name))
		t.Logf("%-20s %d rows", name, len(rows)-1)
	}
	// These two depend on rights the administrator may not have; report, do not fail.
	for _, name := range []string{"groups.csv", "licenses.csv"} {
		if _, err := os.Stat(filepath.Join(dir, "reports", name)); err != nil {
			t.Logf("%s was not written (see the warnings above)", name)
		} else {
			t.Logf("%-20s %d rows", name, len(readCSV(t, filepath.Join(dir, "reports", name)))-1)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "gmail", "index.jsonl")); err == nil {
		t.Error("the plan downloaded mail")
	}
}

func TestLiveGmailBackup(t *testing.T) {
	ctx, c, _, auth, source, _ := liveWorkspace(t)
	dir := t.TempDir()
	g := &Gmail{c: c, auth: auth, user: source}
	st, err := g.Backup(ctx, dir)
	if err != nil {
		t.Fatalf("backup: %+v, %v", st, err)
	}
	entries, err := readIndex(dir)
	if err != nil || len(entries) != st.Saved {
		t.Fatalf("index has %d entries, backup saved %d (%v)", len(entries), st.Saved, err)
	}
	for _, e := range entries {
		if fi, err := os.Stat(filepath.Join(dir, e.File)); err != nil || fi.Size() == 0 {
			t.Errorf("message %s: %v", e.ID, err)
		}
	}
	// A second run finds nothing new.
	again, err := g.Backup(ctx, dir)
	if err != nil || again.Saved != 0 {
		t.Errorf("second backup saved %d messages (%v); a little new mail is possible, a full re-download is a bug", again.Saved, err)
	}
	t.Logf("backed up %d messages (%d chats skipped)", st.Saved, st.Skipped)
}

func TestLiveExecute(t *testing.T) {
	if os.Getenv("GWSADMIN_LIVE_EXECUTE") == "" {
		t.Skip("set GWSADMIN_LIVE_EXECUTE=1 to run a real offboarding between the two TEST accounts")
	}
	ctx, c, cfg, auth, source, target := liveWorkspace(t)
	dir := t.TempDir()
	stamp := time.Now().UTC().Format("20060102-150405")
	o := offboardOpts{Source: source, Target: target, Mode: "execute", Dir: dir, Yes: true,
		LabelPrefix: "gwsadmin-live/" + stamp, FolderName: "gwsadmin live test " + stamp}
	err := runOffboard(ctx, c, cfg, o)
	if err != nil && !errors.Is(err, errPartial) {
		t.Fatalf("execute: %v", err)
	}
	if err != nil {
		t.Errorf("execute finished with item errors; see the *-result.csv rows below")
	}
	for _, name := range []string{"shared-drives-result.csv", "calendars-result.csv", "drive-result.csv", "gmail-restore-errors.csv"} {
		path := filepath.Join(dir, "reports", name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		for _, r := range readCSV(t, path)[1:] {
			if last := r[len(r)-1]; strings.HasPrefix(last, "ERROR") || name == "gmail-restore-errors.csv" {
				t.Logf("%s: %v", name, r)
			}
		}
	}

	// Gmail: the label exists in the target and a second restore imports nothing.
	gTgt := &Gmail{c: c, auth: auth, user: target}
	labels, err := gTgt.listLabels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range labels {
		found = found || l.Name == o.LabelPrefix || strings.HasPrefix(l.Name, o.LabelPrefix+"/")
	}
	if !found {
		t.Errorf("label %s was not created in %s", o.LabelPrefix, target)
	}
	rst, _, err := gTgt.Restore(ctx, filepath.Join(dir, "gmail"), o.LabelPrefix)
	if err != nil || rst.Restored != 0 {
		t.Errorf("a second restore imported %d messages (%v); it must import none", rst.Restored, err)
	}

	// Drive: the source owns nothing any more.
	d := &Drive{c: c, auth: auth, admin: cfg.AdminEmail}
	files, err := d.listFiles(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.OwnedByMe {
			t.Errorf("%s still owns %s %q (%s)", source, f.kind(), f.Name, f.ID)
		}
	}

	// Calendar: no secondary calendar belongs to the source any more.
	k := &Calendar{c: c, auth: auth, admin: cfg.AdminEmail}
	cals, err := k.Secondary(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cals {
		if cals[i].ownedBy(source) {
			t.Errorf("%s still owns calendar %q", source, cals[i].Summary)
		}
	}
	fmt.Println("reports kept only for the duration of the test:", filepath.Join(dir, "reports"))
}
