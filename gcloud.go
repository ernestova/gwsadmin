package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// The gcloud CLI is the only external tool gwsadmin can use, and only to obtain the
// administrator's Google Cloud token for `setup`, `doctor` and keyless mode. It is
// optional: GWSADMIN_ACCESS_TOKEN replaces it (for example from Cloud Shell).

// findGcloud returns the path of the gcloud executable, or "" if it is not installed.
// It checks GWSADMIN_GCLOUD, then PATH, then the usual install locations per OS.
// It is a variable so tests can replace it.
var findGcloud = func() string {
	if p := os.Getenv("GWSADMIN_GCLOUD"); p != "" {
		return p
	}
	if p, err := exec.LookPath("gcloud"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, env := range []string{"LOCALAPPDATA", "ProgramFiles(x86)", "ProgramFiles"} {
			if d := os.Getenv(env); d != "" {
				candidates = append(candidates, filepath.Join(d, "Google", "Cloud SDK", "google-cloud-sdk", "bin", "gcloud.cmd"))
			}
		}
		candidates = append(candidates, filepath.Join(home, "google-cloud-sdk", "bin", "gcloud.cmd"))
	case "darwin":
		candidates = []string{
			"/opt/homebrew/bin/gcloud",
			"/usr/local/bin/gcloud",
			"/opt/homebrew/share/google-cloud-sdk/bin/gcloud",
			"/usr/local/share/google-cloud-sdk/bin/gcloud",
			filepath.Join(home, "google-cloud-sdk", "bin", "gcloud"),
		}
	default:
		candidates = []string{
			"/usr/bin/gcloud",
			"/usr/local/bin/gcloud",
			"/snap/bin/gcloud",
			filepath.Join(home, "google-cloud-sdk", "bin", "gcloud"),
		}
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// installPlan says how to install gcloud on one system: a command gwsadmin can run after
// confirmation (Auto, may be nil) and the manual steps from Google's install guide.
type installPlan struct {
	Auto   []string
	Manual []string
}

const gcloudDownloads = "https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/"

// aptInstallScript follows the Debian/Ubuntu steps of https://cloud.google.com/sdk/docs/install.
const aptInstallScript = `sudo apt-get update && sudo apt-get install -y ca-certificates gnupg curl && ` +
	`curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg | sudo gpg --dearmor --yes -o /usr/share/keyrings/cloud.google.gpg && ` +
	`echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" | sudo tee /etc/apt/sources.list.d/google-cloud-sdk.list && ` +
	`sudo apt-get update && sudo apt-get install -y google-cloud-cli`

// gcloudInstallPlan picks the install method for an OS from the package managers present.
func gcloudInstallPlan(goos, goarch string, have func(string) bool) installPlan {
	arch := map[string]string{"amd64": "x86_64", "arm64": "arm", "386": "x86"}[goarch]
	if arch == "" {
		arch = "x86_64"
	}
	tarball := func(osName string) []string {
		file := "google-cloud-cli-" + osName + "-" + arch + ".tar.gz"
		return []string{
			"curl -O " + gcloudDownloads + file,
			"tar -xf " + file,
			"./google-cloud-sdk/install.sh",
		}
	}
	var p installPlan
	switch goos {
	case "darwin":
		if have("brew") {
			p.Auto = []string{"brew", "install", "--cask", "gcloud-cli"}
		}
		p.Manual = append([]string{"# Homebrew (https://brew.sh):", "brew install --cask gcloud-cli", "# or the official archive:"}, tarball("darwin")...)
	case "windows":
		if have("winget") {
			p.Auto = []string{"winget", "install", "--id", "Google.CloudSDK", "-e"}
		}
		p.Manual = []string{
			"# winget:",
			"winget install --id Google.CloudSDK -e",
			"# or the official installer, from PowerShell:",
			`(New-Object Net.WebClient).DownloadFile("https://dl.google.com/dl/cloudsdk/channels/rapid/GoogleCloudSDKInstaller.exe", "$env:Temp\GoogleCloudSDKInstaller.exe")`,
			`& $env:Temp\GoogleCloudSDKInstaller.exe`,
			"# then open a new terminal so gcloud is on PATH",
		}
	default:
		switch {
		case have("apt-get"):
			p.Auto = []string{"sh", "-c", aptInstallScript}
			p.Manual = append(p.Manual, "# Debian/Ubuntu:", aptInstallScript)
		case have("dnf") || have("yum"):
			p.Manual = append(p.Manual,
				"# Red Hat/Fedora/CentOS: add the google-cloud-cli repository for your release as shown in",
				"#   https://cloud.google.com/sdk/docs/install#rpm",
				"# then:",
				"sudo dnf install google-cloud-cli")
		case have("snap"):
			p.Auto = []string{"sudo", "snap", "install", "google-cloud-cli", "--classic"}
			p.Manual = append(p.Manual, "# snap:", "sudo snap install google-cloud-cli --classic")
		}
		p.Manual = append(append(p.Manual, "# any distribution, the official archive:"), tarball("linux")...)
	}
	return p
}

func printInstallPlan(p installPlan) {
	fmt.Println("  Install it with:")
	for _, l := range p.Manual {
		fmt.Println("    " + l)
	}
	fmt.Println("  Guide: https://cloud.google.com/sdk/docs/install")
}

// installGcloud runs the automatic install command after showing it and asking.
func installGcloud(ctx context.Context, p installPlan, yes bool) error {
	if p.Auto == nil {
		return errors.New("no supported package manager was found; follow the manual steps above")
	}
	shown := strings.Join(p.Auto, " ")
	if p.Auto[0] == "sh" {
		shown = p.Auto[2]
	}
	fmt.Printf("  About to run:\n    %s\n", shown)
	if !yes && !confirm("  Install the gcloud CLI now?") {
		return errors.New("installation cancelled")
	}
	cmd := exec.CommandContext(ctx, p.Auto[0], p.Auto[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// headless reports whether no local browser is likely to be available (SSH session, or
// Linux without a display), in which case gcloud must sign in with --no-browser.
func headless() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return true
	}
	return runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == ""
}

// runLogin signs the administrator in to Google Cloud through gcloud.
func runLogin(ctx context.Context, c *Client, noBrowser bool) error {
	gcloud := findGcloud()
	if gcloud == "" {
		printInstallPlan(gcloudInstallPlan(runtime.GOOS, runtime.GOARCH, hasCommand))
		return errors.New("the gcloud CLI is not installed; run `gwsadmin doctor --install`")
	}
	args := []string{"auth", "login"}
	if noBrowser || headless() {
		args = append(args, "--no-browser")
		fmt.Println("No local browser detected (or --no-browser given): gcloud will print a command to run")
		fmt.Println("on a machine that has both a browser and gcloud, and ask you to paste the result here.")
	}
	cmd := exec.CommandContext(ctx, gcloud, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("gcloud auth login: %w", err)
	}
	tok, err := bootstrapToken(ctx)
	if err != nil {
		return err
	}
	if ti, err := tokenInfo(ctx, c, tok); err == nil && ti.Email != "" {
		fmt.Printf("Signed in to Google Cloud as %s. Next: gwsadmin doctor\n", ti.Email)
	}
	return nil
}

type tokenInfoResp struct {
	Email string `json:"email"`
	Scope string `json:"scope"`
}

// tokenInfo asks Google who an access token belongs to.
func tokenInfo(ctx context.Context, c *Client, tok string) (*tokenInfoResp, error) {
	var ti tokenInfoResp
	err := c.JSON(ctx, "GET", c.URL(hostOAuth, "/tokeninfo", url.Values{"access_token": {tok}}), "", nil, &ti, withMaxRetries(2))
	return &ti, err
}

// testPermissions returns which of `perms` the token holds on a resource, using the
// resource's :testIamPermissions method.
func testPermissions(ctx context.Context, c *Client, host, path, tok string, perms []string) (map[string]bool, error) {
	var out struct {
		Permissions []string `json:"permissions"`
	}
	if err := c.JSON(ctx, "POST", c.URL(host, path+":testIamPermissions", nil), tok, map[string]any{"permissions": perms}, &out, withMaxRetries(2)); err != nil {
		return nil, err
	}
	got := map[string]bool{}
	for _, p := range out.Permissions {
		got[p] = true
	}
	return got, nil
}

type doctorOpts struct {
	User    string
	Install bool
	Yes     bool
}

// projectPerms are the permissions `setup` needs on an existing project.
var projectPerms = []string{"serviceusage.services.enable", "iam.serviceAccounts.create", "iam.serviceAccountKeys.create"}

// runDoctor reports what is installed, who is signed in and which permissions are present
// or missing, with the fix for each gap. It changes nothing unless --install is given.
func runDoctor(ctx context.Context, c *Client, o doctorOpts) error {
	var fixes []string
	fix := func(format string, a ...any) { fixes = append(fixes, fmt.Sprintf(format, a...)) }

	cfg, cfgErr := loadConfig()
	// A Google Cloud sign-in is needed to provision, and on every run in keyless mode.
	// In key mode, day-to-day commands only use the local service account key.
	needCloud := cfg == nil || cfg.AuthMode == "keyless"

	fmt.Println("System")
	fmt.Printf("  OS:            %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  configuration: %s\n", configDir())

	fmt.Println("\nGoogle Cloud CLI (gcloud)")
	envToken := strings.TrimSpace(os.Getenv("GWSADMIN_ACCESS_TOKEN")) != ""
	gcloud := findGcloud()
	if gcloud == "" {
		fmt.Println("  not found")
		plan := gcloudInstallPlan(runtime.GOOS, runtime.GOARCH, hasCommand)
		printInstallPlan(plan)
		if o.Install {
			if err := installGcloud(ctx, plan, o.Yes); err != nil {
				fmt.Printf("  installation did not complete: %v\n", err)
			}
			gcloud = findGcloud()
		}
	}
	switch {
	case gcloud != "":
		ver := ""
		if out, err := exec.CommandContext(ctx, gcloud, "--version").Output(); err == nil {
			ver, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
		}
		fmt.Printf("  found: %s  %s\n", gcloud, strings.TrimSpace(ver))
	case envToken:
		fmt.Println("  not needed right now: GWSADMIN_ACCESS_TOKEN is set")
	case needCloud:
		fix("install the gcloud CLI (`gwsadmin doctor --install`), or set GWSADMIN_ACCESS_TOKEN")
	default:
		fmt.Println("  not needed for day-to-day use: this installation signs with a local key")
	}

	fmt.Println("\nGoogle Cloud sign-in")
	tok := ""
	if gcloud != "" || envToken {
		t, err := bootstrapToken(ctx)
		if err != nil {
			fmt.Printf("  not signed in (%v)\n", err)
			if needCloud {
				fix("sign in to Google Cloud: `gwsadmin login` (adds --no-browser automatically over SSH)")
			}
		} else {
			tok = t
			who := "(account not reported by the token)"
			if ti, err := tokenInfo(ctx, c, tok); err != nil {
				fmt.Printf("  the token was rejected: %v\n", err)
				tok = ""
				if needCloud {
					fix("the Google Cloud token is expired or invalid: run `gwsadmin login`")
				}
			} else if ti.Email != "" {
				who = ti.Email
			}
			if tok != "" {
				fmt.Printf("  signed in as %s\n", who)
			}
		}
	} else {
		fmt.Println("  skipped: no gcloud and no GWSADMIN_ACCESS_TOKEN")
	}

	fmt.Println("\nGoogle Cloud permissions")
	switch {
	case tok == "":
		fmt.Println("  skipped: not signed in")
	case cfg == nil:
		// Not provisioned yet: can this account create the project?
		var orgs struct {
			Organizations []struct {
				Name        string `json:"name"`
				DisplayName string `json:"displayName"`
			} `json:"organizations"`
		}
		err := c.JSON(ctx, "GET", c.URL(hostCRM, "/v3/organizations:search", nil), tok, nil, &orgs, withMaxRetries(2))
		switch {
		case err != nil:
			fmt.Printf("  could not list organizations: %v\n", err)
		case len(orgs.Organizations) == 0:
			fmt.Println("  no organization is visible to this account. `setup` will try to create the project")
			fmt.Println("  without a parent; if that is refused, pass --parent or --project.")
		}
		can := false
		for _, org := range orgs.Organizations {
			got, err := testPermissions(ctx, c, hostCRM, "/v3/"+org.Name, tok, []string{"resourcemanager.projects.create"})
			res := "MISSING"
			if err != nil {
				res = "unknown (" + err.Error() + ")"
			} else if got["resourcemanager.projects.create"] {
				res, can = "PASS", true
			}
			fmt.Printf("  %-28s %-24s create projects: %s\n", org.Name, org.DisplayName, res)
			if res == "PASS" {
				fmt.Printf("    use: gwsadmin setup --admin <admin@domain> --parent %s\n", org.Name)
			}
		}
		if len(orgs.Organizations) > 0 && !can {
			fix("you cannot create projects: ask for roles/resourcemanager.projectCreator on the organization, " +
				"or have a project created for you and pass --project <id> (you then need " + strings.Join(projectPerms, ", ") + " on it)")
		}
	case cfg.AuthMode == "keyless":
		path := "/v1/projects/" + cfg.ProjectID + "/serviceAccounts/" + url.PathEscape(cfg.SAEmail)
		got, err := testPermissions(ctx, c, hostIAM, path, tok, []string{"iam.serviceAccounts.signJwt"})
		switch {
		case err != nil:
			fmt.Printf("  could not test access to %s: %v\n", cfg.SAEmail, err)
		case got["iam.serviceAccounts.signJwt"]:
			fmt.Printf("  sign as %s: PASS\n", cfg.SAEmail)
		default:
			fmt.Printf("  sign as %s: MISSING\n", cfg.SAEmail)
			fix("grant your account roles/iam.serviceAccountTokenCreator on %s (keyless mode)", cfg.SAEmail)
		}
	default:
		got, err := testPermissions(ctx, c, hostCRM, "/v3/projects/"+cfg.ProjectID, tok, projectPerms)
		if err != nil {
			fmt.Printf("  could not test access to project %s: %v\n", cfg.ProjectID, err)
		} else {
			for _, p := range projectPerms {
				res := "MISSING (only needed to run setup again)"
				if got[p] {
					res = "PASS"
				}
				fmt.Printf("  %-34s %s\n", p, res)
			}
		}
	}

	fmt.Println("\nGoogle Workspace")
	if cfg == nil {
		fmt.Printf("  not configured (%v)\n", cfgErr)
		fix("provision the tool: `gwsadmin setup --admin <admin@domain>`")
	} else {
		fmt.Printf("  project %s, service account %s (client ID %s), mode %s\n", cfg.ProjectID, cfg.SAEmail, cfg.SAClientID, cfg.AuthMode)
		auth, err := newAuth(c, cfg)
		if err != nil {
			fmt.Printf("  %v\n", err)
			fix("the service account key is unusable: run `gwsadmin setup --admin %s --project %s --force`", cfg.AdminEmail, cfg.ProjectID)
		} else {
			user := o.User
			if user == "" {
				user = cfg.AdminEmail
				fmt.Println("  (testing user scopes against the administrator; pass --user <user@domain> to test another mailbox)")
			}
			ok, granted := checkDelegation(ctx, auth, cfg, user, os.Stdout, nil, true)
			if !ok {
				fix("authorize the missing scopes for domain-wide delegation (can take a few minutes to apply):\n       %s", delegationURL(cfg.SAClientID, cfg.AdminEmail))
			}
			if granted[scopeDirectory] {
				u, err := getUser(ctx, c, auth, cfg, cfg.AdminEmail)
				switch {
				case err != nil:
					fmt.Printf("  could not read %s: %v\n", cfg.AdminEmail, err)
				case u.IsAdmin:
					fmt.Printf("  %s is a super administrator\n", cfg.AdminEmail)
				case u.IsDelegatedAdmin:
					fmt.Printf("  %s is a delegated administrator: its role must include Users (read), Groups, Drive and\n", cfg.AdminEmail)
					fmt.Println("  the Calendar \"Manage Calendars\" privilege, or the matching steps will be refused")
				default:
					fmt.Printf("  %s is NOT an administrator\n", cfg.AdminEmail)
					fix("%s has no admin role: run setup again with a super administrator in --admin", cfg.AdminEmail)
				}
			}
		}
	}

	if len(fixes) == 0 {
		fmt.Println("\nEverything needed is in place.")
		return nil
	}
	fmt.Println("\nTo fix:")
	for i, f := range fixes {
		fmt.Printf("  %d. %s\n", i+1, f)
	}
	return fmt.Errorf("%d item(s) need attention", len(fixes))
}
