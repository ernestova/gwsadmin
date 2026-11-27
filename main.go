// gwsadmin: a self-provisioned command-line tool to offboard Google Workspace users by
// talking directly to Google's APIs, with no third-party tools or services.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// version is replaced at release time with -ldflags "-X main.version=<tag>".
var version = "0.2.0-dev"

// opt is one command-line option. Arg is the value placeholder; empty means a boolean flag.
type opt struct {
	Name, Arg, Help string
}

// command describes one subcommand: it drives both the help text and option parsing.
type command struct {
	Name    string
	Summary string
	Usage   []string
	About   string
	Args    []opt
	Opts    []opt
}

var commands = []command{
	{
		Name:    "doctor",
		Summary: "Diagnose this machine: gcloud, sign-in, permissions, configuration and delegation",
		Usage:   []string{"gwsadmin doctor [OPTIONS]"},
		About: "Reports what is installed, who is signed in and which permissions are present or\n" +
			"missing, with the fix for each gap. Changes nothing unless --install is given.",
		Opts: []opt{
			{"user", "USER", "Test the per-user scopes against this mailbox instead of the administrator's"},
			{"install", "", "Install the gcloud CLI with the system's package manager, after asking"},
			{"yes", "", "Do not ask for confirmation"},
		},
	},
	{
		Name:    "login",
		Summary: "Sign in to Google Cloud through gcloud",
		Usage:   []string{"gwsadmin login [OPTIONS]"},
		About:   "Over SSH, or without a display, gcloud's --no-browser flow is used automatically.",
		Opts: []opt{
			{"no-browser", "", "Force the flow for machines without a browser"},
		},
	},
	{
		Name:    "setup",
		Summary: "Provision the Google Cloud project, APIs and service account",
		Usage:   []string{"gwsadmin setup --admin <ADMIN> [OPTIONS]"},
		About: "Uses your own Google Cloud session (or GWSADMIN_ACCESS_TOKEN). It ends by printing the\n" +
			"link that authorizes domain-wide delegation in the Admin console.",
		Opts: []opt{
			{"admin", "ADMIN", "Workspace super administrator to impersonate for admin calls (required)"},
			{"project", "ID", "Reuse or create this project instead of a generated gwsadmin-xxxxxxxx"},
			{"parent", "PARENT", "Where to create the project: organizations/<id> or folders/<id>"},
			{"sa-name", "NAME", "Service account name [default: gwsadmin]"},
			{"keyless", "", "Keep no key on disk; sign through IAM Credentials with your Google Cloud session"},
			{"force", "", "Replace an existing configuration"},
			{"yes", "", "Do not ask for confirmation"},
		},
	},
	{
		Name:    "check",
		Summary: "Test domain-wide delegation scope by scope",
		Usage:   []string{"gwsadmin check --user <USER>"},
		Opts: []opt{
			{"user", "USER", "Mailbox to test the per-user scopes against (required)"},
		},
	},
	{
		Name:    "offboard",
		Summary: "Move a departing user's mail, Drive files and calendars to another user",
		Usage:   []string{"gwsadmin offboard [OPTIONS] <SOURCE> <TARGET>"},
		About: "Without a mode it only plans. The source account is only suspended or deleted if you ask for it.\n" +
			"Exit code 2 means the run finished but some items failed.",
		Args: []opt{
			{"SOURCE", "", "Primary address of the departing user"},
			{"TARGET", "", "Primary address of the user who receives the data (same Workspace account)"},
		},
		Opts: []opt{
			{"plan", "", "Read-only: write the inventory and a Drive preview as CSV reports [default]"},
			{"execute", "", "Back up and restore Gmail, replicate shared drive memberships, transfer secondary calendars and My Drive ownership"},
			{"delta", "", "Gmail only: copy the mail that arrived since the last run"},
			{"dir", "FOLDER", "Working folder [default: ~/workspace-offboarding/<SOURCE>__<TARGET>]"},
			{"label-prefix", "LABEL", "Gmail label the restored mail is nested under [default: Offboarded/<source name>]"},
			{"folder-name", "NAME", "Drive folder that receives the transferred files [default: Offboarding - <SOURCE>]"},
			{"drive-transfer", "MODE", "How My Drive is transferred: file by file through the Drive API, or Google's own data transfer [possible values: files, native] [default: files]"},
			{"skip-shared", "", "Do not touch Drive files the source does not own"},
			{"retain-role", "ROLE", "Access the source keeps to the transferred files [possible values: none, writer] [default: none]"},
			{"mail", "MODE", "What is done with the source's mail: copy it into the target's mailbox, only back it up to disk, or back it up and upload the backup as a zip file to the target's Drive [possible values: copy, backup, drive] [default: copy]"},
			{"delete-own-events", "", "Also delete the future events the source organizes, from every guest's calendar (--execute only)"},
			{"transfer-owned-groups", "", "Also make the target an owner of the groups the source owns (--execute only)"},
			{"leave-shared-drives", "", "Also remove the source from its shared drives, once the target is a member (--execute only)"},
			{"account", "ACTION", "What happens to the source account at the end of --execute [possible values: ask, keep, suspend, delete] [default: ask, or keep with --yes]. delete also adds its address as an alias of the target"},
			{"copy-groups", "", "Also add the target to the source's groups, with the same role (--execute only)"},
			{"forward", "", "Also forward the source's new mail to the target (--execute only)"},
			{"yes", "", "Do not ask for confirmation"},
		},
	},
	{
		Name:    "gmail",
		Summary: "Back up a mailbox to disk, restore a backup into a mailbox, or upload it to Drive",
		Usage: []string{
			"gwsadmin gmail backup --user <USER> --dir <FOLDER>",
			"gwsadmin gmail restore --user <USER> --dir <FOLDER> [--label-prefix <LABEL>]",
			"gwsadmin gmail archive --user <USER> --dir <FOLDER>",
		},
		Opts: []opt{
			{"user", "USER", "Mailbox to back up, or to restore into; archive: the user whose Drive receives the backup as a zip file (required)"},
			{"dir", "FOLDER", "Backup folder (required)"},
			{"label-prefix", "LABEL", "restore: nest the restored mail under this label"},
		},
	},
}

func findCommand(name string) *command {
	for i := range commands {
		if commands[i].Name == name {
			return &commands[i]
		}
	}
	return nil
}

// spec returns the command's options in the form parseArgs expects.
func (c *command) spec() map[string]bool {
	m := map[string]bool{}
	for _, o := range c.Opts {
		m[o.Name] = o.Arg == ""
	}
	return m
}

const helpIndent = "          "

func writeOpt(b *strings.Builder, short, name, arg, help string) {
	flag := "      --" + name
	if short != "" {
		flag = "  -" + short + ", --" + name
	}
	if arg != "" {
		flag += " <" + arg + ">"
	}
	b.WriteString(flag + "\n" + helpIndent + help + "\n\n")
}

// mainHelp is the text of `gwsadmin --help`.
func mainHelp() string {
	var b strings.Builder
	b.WriteString("gwsadmin " + version + "\n\n")
	b.WriteString("Offboard Google Workspace users by talking directly to Google's APIs. Self-provisioned:\n")
	b.WriteString("no third-party tools or services.\n\n")
	b.WriteString("Usage: gwsadmin <COMMAND> [OPTIONS] [ARGS]\n\n")
	b.WriteString("Commands:\n")
	width := len("version")
	for _, c := range commands {
		if len(c.Name) > width {
			width = len(c.Name)
		}
	}
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-*s  %s\n", width, c.Name, c.Summary)
	}
	fmt.Fprintf(&b, "  %-*s  %s\n", width, "version", "Print version")
	fmt.Fprintf(&b, "  %-*s  %s\n", width, "help", "Print this message or the help of the given command")
	b.WriteString("\nOptions:\n")
	writeOpt(&b, "h", "help", "", "Print help")
	writeOpt(&b, "V", "version", "", "Print version")
	b.WriteString("Environment:\n")
	for _, e := range [][2]string{
		{"GWSADMIN_CONFIG_DIR", "Configuration folder [default: ~/.config/gwsadmin, %AppData%\\gwsadmin on Windows]"},
		{"GWSADMIN_ACCESS_TOKEN", "Google Cloud access token to use instead of the gcloud CLI"},
		{"GWSADMIN_GCLOUD", "Path of the gcloud executable when it is not on PATH"},
	} {
		b.WriteString("  " + e[0] + "\n" + helpIndent + e[1] + "\n\n")
	}
	b.WriteString("Typical first run: doctor, login, setup, then offboard with --plan before --execute.\n")
	b.WriteString("Run `gwsadmin help <COMMAND>` for the options of a command.\n")
	return b.String()
}

// help is the text of `gwsadmin <command> --help`.
func (c *command) help() string {
	var b strings.Builder
	b.WriteString(c.Summary + "\n\n")
	if c.About != "" {
		b.WriteString(c.About + "\n\n")
	}
	for i, u := range c.Usage {
		prefix := "Usage: "
		if i > 0 {
			prefix = "       "
		}
		b.WriteString(prefix + u + "\n")
	}
	if len(c.Args) > 0 {
		b.WriteString("\nArguments:\n")
		for _, a := range c.Args {
			b.WriteString("  <" + a.Name + ">\n" + helpIndent + a.Help + "\n\n")
		}
	} else {
		b.WriteString("\n")
	}
	b.WriteString("Options:\n")
	for _, o := range c.Opts {
		writeOpt(&b, "", o.Name, o.Arg, o.Help)
	}
	writeOpt(&b, "h", "help", "", "Print help")
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// parseArgs splits positionals from flags (--x value, --x=value); flags may appear
// anywhere. spec lists the valid flags and whether each is boolean.
func parseArgs(argv []string, spec map[string]bool) (pos []string, flags map[string]string, err error) {
	flags = map[string]string{}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "--") || a == "--" {
			pos = append(pos, a)
			continue
		}
		name, val, hasVal := strings.Cut(a[2:], "=")
		isBool, known := spec[name]
		if !known {
			return nil, nil, fmt.Errorf("unknown option: --%s", name)
		}
		switch {
		case isBool && hasVal:
			return nil, nil, fmt.Errorf("--%s takes no value", name)
		case isBool:
			val = "true"
		case !hasVal:
			if i+1 >= len(argv) {
				return nil, nil, fmt.Errorf("--%s needs a value", name)
			}
			i++
			val = argv[i]
		}
		flags[name] = val
	}
	return pos, flags, nil
}

func run(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		fmt.Print(mainHelp())
		return nil
	}
	c := newClient()
	cmd, rest := argv[0], argv[1:]
	switch cmd {
	case "-h", "--help":
		fmt.Print(mainHelp())
		return nil

	case "help":
		if len(rest) == 0 {
			fmt.Print(mainHelp())
			return nil
		}
		def := findCommand(rest[0])
		if def == nil {
			return fmt.Errorf("unknown command: %s (try `gwsadmin --help`)", rest[0])
		}
		fmt.Print(def.help())
		return nil

	case "version", "-V", "--version":
		fmt.Println("gwsadmin", version)
		return nil
	}

	def := findCommand(cmd)
	if def == nil {
		return fmt.Errorf("unknown command: %s (try `gwsadmin --help`)", cmd)
	}
	for _, a := range rest {
		if a == "-h" || a == "--help" {
			fmt.Print(def.help())
			return nil
		}
	}
	spec := def.spec()
	switch cmd {

	case "doctor":
		pos, f, err := parseArgs(rest, spec)
		if err != nil {
			return err
		}
		if len(pos) > 0 {
			return fmt.Errorf("unexpected argument: %s", pos[0])
		}
		return runDoctor(ctx, c, doctorOpts{User: f["user"], Install: f["install"] != "", Yes: f["yes"] != ""})

	case "login":
		pos, f, err := parseArgs(rest, spec)
		if err != nil {
			return err
		}
		if len(pos) > 0 {
			return fmt.Errorf("unexpected argument: %s", pos[0])
		}
		return runLogin(ctx, c, f["no-browser"] != "")

	case "setup":
		pos, f, err := parseArgs(rest, spec)
		if err != nil {
			return err
		}
		if len(pos) > 0 {
			return fmt.Errorf("unexpected argument: %s", pos[0])
		}
		return runSetup(ctx, c, setupOpts{Admin: f["admin"], Project: f["project"], Parent: f["parent"], SAName: f["sa-name"],
			Keyless: f["keyless"] != "", Yes: f["yes"] != "", Force: f["force"] != ""})

	case "check":
		pos, f, err := parseArgs(rest, spec)
		if err != nil {
			return err
		}
		if len(pos) > 0 || f["user"] == "" {
			return errors.New("--user is required (see `gwsadmin check --help`)")
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		auth, err := newAuth(c, cfg)
		if err != nil {
			return err
		}
		fmt.Printf("Service account: %s (client ID %s)\n", cfg.SAEmail, cfg.SAClientID)
		if ok, _ := checkDelegation(ctx, auth, cfg, f["user"], os.Stdout, nil, true); !ok {
			return fmt.Errorf("some required scopes failed. Authorize them (it can take a few minutes to apply) at:\n\n  %s", delegationURL(cfg.SAClientID, cfg.AdminEmail))
		}
		fmt.Println("All required scopes passed.")
		return nil

	case "offboard":
		pos, f, err := parseArgs(rest, spec)
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("expected <SOURCE> and <TARGET> (see `gwsadmin offboard --help`)")
		}
		mode := "plan"
		n := 0
		for _, m := range []string{"plan", "execute", "delta"} {
			if f[m] != "" {
				mode = m
				n++
			}
		}
		if n > 1 {
			return errors.New("choose only one of --plan, --execute or --delta")
		}
		o := offboardOpts{Source: pos[0], Target: pos[1], Mode: mode, Dir: f["dir"], LabelPrefix: f["label-prefix"], FolderName: f["folder-name"], DriveTransfer: f["drive-transfer"], Account: f["account"], Mail: f["mail"],
			OwnEvents: f["delete-own-events"] != "", OwnedGroups: f["transfer-owned-groups"] != "", LeaveDrives: f["leave-shared-drives"] != "",
			SkipShared: f["skip-shared"] != "", RetainRole: f["retain-role"], CopyGroups: f["copy-groups"] != "", Forward: f["forward"] != "", Yes: f["yes"] != ""}
		if err := validateOffboard(&o); err != nil {
			return err
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		return runOffboard(ctx, c, cfg, o)

	case "gmail":
		if len(rest) == 0 || (rest[0] != "backup" && rest[0] != "restore" && rest[0] != "archive") {
			return errors.New("expected `gmail backup`, `gmail restore` or `gmail archive` (see `gwsadmin gmail --help`)")
		}
		pos, f, err := parseArgs(rest[1:], spec)
		if err != nil {
			return err
		}
		if len(pos) > 0 || f["user"] == "" || f["dir"] == "" {
			return errors.New("--user and --dir are required (see `gwsadmin gmail --help`)")
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		auth, err := newAuth(c, cfg)
		if err != nil {
			return err
		}
		if rest[0] == "archive" {
			d := &Drive{c: c, auth: auth, admin: cfg.AdminEmail}
			st, unchanged, err := d.UploadMailBackup(ctx, f["user"], f["dir"])
			if err != nil {
				return err
			}
			if unchanged {
				fmt.Printf("%q in the Drive of %s is already up to date\n", st.Name, f["user"])
			} else {
				fmt.Printf("Uploaded %q to the Drive of %s (file %s)\n", st.Name, f["user"], st.FileID)
			}
			return nil
		}
		g := &Gmail{c: c, auth: auth, user: f["user"]}
		if rest[0] == "backup" {
			st, err := g.Backup(ctx, f["dir"])
			fmt.Printf("Backup: %d new, %d already present, %d skipped, %d failed\n", st.Saved, st.Existing, st.Skipped, st.Failed)
			return err
		}
		st, fails, err := g.Restore(ctx, f["dir"], strings.Trim(f["label-prefix"], "/"))
		fmt.Printf("Restore: %d restored, %d already done, %d failed\n", st.Restored, st.AlreadyDone, st.Failed+st.Missing)
		for _, x := range fails {
			fmt.Fprintf(os.Stderr, "  %s (%s): %s\n", x[0], x[1], x[2])
		}
		if err == nil && len(fails) > 0 {
			err = errPartial
		}
		return err
	}
	return fmt.Errorf("unknown command: %s (try `gwsadmin --help`)", cmd)
}

func main() {
	// Backups and reports must be readable by the current user only.
	restrictUmask()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		if errors.Is(err, errPartial) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
