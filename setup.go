package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// APIs enabled on the project. The list is embedded; nothing is downloaded at run time.
var projectAPIs = []string{
	"admin.googleapis.com",
	"gmail.googleapis.com",
	"drive.googleapis.com",
	"calendar-json.googleapis.com",
	"licensing.googleapis.com",
	"iam.googleapis.com",
	"iamcredentials.googleapis.com",
}

var projectIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

type setupOpts struct {
	Admin   string
	Project string
	Parent  string
	SAName  string
	Keyless bool
	Yes     bool
	Force   bool
}

func randomSuffix(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func confirm(prompt string) bool {
	fmt.Print(prompt + " [y/N]: ")
	switch strings.ToLower(readLine()) {
	case "y", "yes":
		return true
	}
	return false
}

// waitOperation waits for a long-running operation (Resource Manager, Service Usage).
func waitOperation(ctx context.Context, c *Client, host, version, name, tok string) error {
	for i := 0; i < 30; i++ {
		var op struct {
			Done  bool `json:"done"`
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := c.JSON(ctx, "GET", c.URL(host, "/"+version+"/"+name, nil), tok, nil, &op); err != nil {
			return err
		}
		if op.Error != nil {
			return fmt.Errorf("%s", op.Error.Message)
		}
		if op.Done {
			return nil
		}
		d := time.Duration(1<<uint(i)) * time.Second
		if d > 15*time.Second {
			d = 15 * time.Second
		}
		sleep(d)
	}
	return errors.New("the operation did not finish in time")
}

// runSetup provisions everything with the administrator's own credentials: the Google
// Cloud project, its APIs, the service account and (optionally) its key.
//
// It uses no third-party OAuth client, creates no consent screen or desktop OAuth client
// (everything goes through the service account and domain-wide delegation) and calls no
// URL shortener.
func runSetup(ctx context.Context, c *Client, o setupOpts) error {
	if !strings.Contains(o.Admin, "@") {
		return errors.New("missing --admin <admin@domain> (a Workspace super administrator)")
	}
	if _, err := os.Stat(configPath()); err == nil && !o.Force {
		return fmt.Errorf("%s already exists; use --force to replace the configuration", configPath())
	}
	projectID := o.Project
	if projectID == "" {
		projectID = "gwsadmin-" + randomSuffix(8)
	}
	if !projectIDRe.MatchString(projectID) {
		return fmt.Errorf("invalid project ID: %s", projectID)
	}
	if o.SAName == "" {
		o.SAName = "gwsadmin"
	}
	mode := "key"
	if o.Keyless {
		mode = "keyless"
	}

	fmt.Println("The following will be provisioned in Google Cloud:")
	fmt.Printf("  project:         %s (created if it does not exist)\n", projectID)
	fmt.Printf("  APIs:            %s\n", strings.Join(projectAPIs, ", "))
	fmt.Printf("  service account: %s@%s.iam.gserviceaccount.com\n", o.SAName, projectID)
	fmt.Printf("  authentication:  %s\n", mode)
	fmt.Printf("  configuration:   %s\n", configDir())
	if !o.Yes && !confirm("Continue?") {
		return errors.New("cancelled")
	}

	tok, err := bootstrapToken(ctx)
	if err != nil {
		return err
	}

	// 1. Project
	projURL := c.URL(hostCRM, "/v3/projects/"+projectID, nil)
	err = c.JSON(ctx, "GET", projURL, tok, nil, nil, withMaxRetries(2))
	switch {
	case err == nil:
		fmt.Printf("Project %s already exists; reusing it.\n", projectID)
	case apiStatus(err) == 403 || apiStatus(err) == 404:
		fmt.Printf("Creating project %s...\n", projectID)
		body := map[string]string{"projectId": projectID, "displayName": "Workspace Admin CLI"}
		if o.Parent != "" {
			body["parent"] = o.Parent
		}
		var op struct {
			Name string `json:"name"`
		}
		if err := c.JSON(ctx, "POST", c.URL(hostCRM, "/v3/projects", nil), tok, body, &op); err != nil {
			return fmt.Errorf("create project: %w\n  If your organization requires it, pass --parent organizations/<id> or folders/<id>,\n  or create the project yourself and pass --project <id>. `gwsadmin doctor` shows what you are allowed to do", err)
		}
		sleep(5 * time.Second)
		if err := waitOperation(ctx, c, hostCRM, "v3", op.Name, tok); err != nil {
			return fmt.Errorf("create project: %w", err)
		}
	default:
		return fmt.Errorf("look up project: %w", err)
	}

	// 2. APIs
	fmt.Println("Enabling APIs...")
	var op struct {
		Name string `json:"name"`
		Done bool   `json:"done"`
	}
	enableURL := c.URL(hostSvcUse, "/v1/projects/"+projectID+"/services:batchEnable", nil)
	if err := c.JSON(ctx, "POST", enableURL, tok, map[string]any{"serviceIds": projectAPIs}, &op, withRetryStatus(403, 404), withMaxRetries(5)); err != nil {
		return fmt.Errorf("enable APIs: %w", err)
	}
	if !op.Done && op.Name != "" {
		if err := waitOperation(ctx, c, hostSvcUse, "v1", op.Name, tok); err != nil {
			return fmt.Errorf("enable APIs: %w", err)
		}
	}

	// 3. Service account
	saEmail := fmt.Sprintf("%s@%s.iam.gserviceaccount.com", o.SAName, projectID)
	saPath := "/v1/projects/" + projectID + "/serviceAccounts"
	var sa struct {
		Email    string `json:"email"`
		UniqueID string `json:"uniqueId"`
	}
	fmt.Printf("Creating service account %s...\n", saEmail)
	err = c.JSON(ctx, "POST", c.URL(hostIAM, saPath, nil), tok, map[string]any{
		"accountId":      o.SAName,
		"serviceAccount": map[string]string{"displayName": "Workspace Admin CLI"},
	}, &sa, withRetryStatus(403), withMaxRetries(5))
	if apiStatus(err) == 409 {
		fmt.Println("  it already existed; reusing it.")
		err = c.JSON(ctx, "GET", c.URL(hostIAM, saPath+"/"+url.PathEscape(saEmail), nil), tok, nil, &sa)
	}
	if err != nil {
		return fmt.Errorf("service account: %w", err)
	}

	cfg := &Config{ProjectID: projectID, SAEmail: sa.Email, SAClientID: sa.UniqueID, AdminEmail: o.Admin, AuthMode: mode}
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}

	// 4. Service account credentials
	saRes := saPath + "/" + url.PathEscape(sa.Email)
	if o.Keyless {
		who := o.Admin
		if ti, err := tokenInfo(ctx, c, tok); err == nil && ti.Email != "" {
			who = ti.Email
		}
		fmt.Printf("Granting roles/iam.serviceAccountTokenCreator to %s...\n", who)
		var policy map[string]any
		if err := c.JSON(ctx, "POST", c.URL(hostIAM, saRes+":getIamPolicy", nil), tok, nil, &policy, withRetryStatus(404)); err != nil {
			return fmt.Errorf("getIamPolicy: %w", err)
		}
		if policy == nil {
			policy = map[string]any{}
		}
		bindings, _ := policy["bindings"].([]any)
		policy["bindings"] = append(bindings, map[string]any{
			"role":    "roles/iam.serviceAccountTokenCreator",
			"members": []string{"user:" + who},
		})
		if err := c.JSON(ctx, "POST", c.URL(hostIAM, saRes+":setIamPolicy", nil), tok, map[string]any{"policy": policy}, nil); err != nil {
			return fmt.Errorf("setIamPolicy: %w", err)
		}
		// A new IAM grant takes a minute or so to apply. Wait for it here, so the first
		// command after setup does not fail with a confusing "permission denied".
		fmt.Println("Waiting for the grant to take effect (usually about a minute)...")
		probe := &iamSigner{c: c, saEmail: sa.Email}
		for i := 0; ; i++ {
			_, err := probe.Sign(ctx, []byte(`{}`))
			if err == nil {
				break
			}
			if apiStatus(err) != 403 || i >= 12 {
				fmt.Printf("  warning: signing as the service account is not confirmed yet (%v)\n  `gwsadmin doctor` shows when it works\n", err)
				break
			}
			sleep(15 * time.Second)
		}
	} else {
		fmt.Println("Creating the service account key...")
		var key struct {
			Data string `json:"privateKeyData"`
		}
		err := c.JSON(ctx, "POST", c.URL(hostIAM, saRes+"/keys", nil), tok, map[string]string{
			"privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE",
			"keyAlgorithm":   "KEY_ALG_RSA_2048",
		}, &key, withRetryStatus(404))
		if err != nil {
			return fmt.Errorf("create key: %w\n  If the organization policy iam.disableServiceAccountKeyCreation blocks it,\n  run again with --keyless --project %s --force (no key is left on disk)", err, projectID)
		}
		raw, err := base64.StdEncoding.DecodeString(key.Data)
		if err != nil {
			return fmt.Errorf("key: %w", err)
		}
		cfg.KeyFile = filepath.Join(configDir(), "service-account.json")
		if err := os.WriteFile(cfg.KeyFile, raw, 0o600); err != nil {
			return err
		}
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}

	fmt.Printf("\nDone. Configuration saved to %s\n", configPath())
	fmt.Println("\nLast step (manual; Google offers no API for it):")
	fmt.Println("authorize domain-wide delegation by opening this link as a super administrator:")
	fmt.Printf("\n  %s\n\n", delegationURL(cfg.SAClientID, cfg.AdminEmail))
	fmt.Println("The client ID and scopes are pre-filled; click \"Authorize\". You may remove the")
	fmt.Println("optional scopes first (see `gwsadmin check`). It can take a few minutes to")
	fmt.Println("propagate. Then verify with:")
	fmt.Println("\n  gwsadmin doctor --user <user@domain>")
	return nil
}
