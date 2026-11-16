package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type offboardOpts struct {
	Source, Target string
	Mode           string // plan | execute | delta
	Dir            string // base folder; default ~/workspace-offboarding/<source>__<target>
	LabelPrefix    string // Gmail label the restored mail is nested under; default Offboarded/<source local part>
	FolderName     string // Drive folder that receives the transferred files; default "Offboarding - <source>"
	SkipShared     bool
	RetainRole     string
	CopyGroups     bool // add the target to the source's groups
	Forward        bool // forward the source's new mail to the target
	Yes            bool
}

// errPartial means the run finished but some items failed.
var errPartial = errors.New("finished with errors; check the reports")

// validateOffboard checks the options and fills in the defaults.
func validateOffboard(o *offboardOpts) error {
	valid := func(e string) bool {
		i := strings.LastIndex(e, "@")
		// The addresses become part of a folder name, so characters that are not valid
		// in a path on some operating system are rejected.
		return i > 0 && i < len(e)-1 && !strings.ContainsAny(e, " /\\<>:\"|?*")
	}
	if !valid(o.Source) || !valid(o.Target) {
		return errors.New("source and target must be email addresses")
	}
	if strings.EqualFold(o.Source, o.Target) {
		return errors.New("source and target must be different accounts")
	}
	switch o.Mode {
	case "plan", "execute", "delta":
	default:
		return fmt.Errorf("invalid mode: %s", o.Mode)
	}
	switch o.RetainRole {
	case "", "none", "writer":
	default:
		return fmt.Errorf("invalid --retain-role: %s (none|writer)", o.RetainRole)
	}
	if (o.CopyGroups || o.Forward) && o.Mode != "execute" {
		return errors.New("--copy-groups and --forward only apply to --execute")
	}
	o.LabelPrefix = strings.Trim(o.LabelPrefix, "/ ")
	if o.LabelPrefix == "" {
		o.LabelPrefix = "Offboarded/" + o.Source[:strings.LastIndex(o.Source, "@")]
	}
	if o.FolderName = strings.TrimSpace(o.FolderName); o.FolderName == "" {
		o.FolderName = "Offboarding - " + o.Source
	}
	return nil
}

// offboardUser reads a user and enforces what the rest of the run relies on: the address
// must be the primary one, because permissions and owners are matched against it.
func offboardUser(ctx context.Context, c *Client, a *Auth, cfg *Config, email string) (*dirUser, error) {
	u, err := getUser(ctx, c, a, cfg, email)
	if err != nil {
		return nil, err
	}
	if u.PrimaryEmail != "" && !strings.EqualFold(u.PrimaryEmail, email) {
		return nil, fmt.Errorf("%s is an alias of %s; use the primary address", email, u.PrimaryEmail)
	}
	if u.Suspended {
		fmt.Printf("  warning: %s is suspended; Gmail, Drive and Calendar may refuse the calls\n", email)
	}
	if u.Archived {
		fmt.Printf("  warning: %s is archived\n", email)
	}
	return u, nil
}

// runOffboard moves a departing user's data to another user of the same Workspace account.
func runOffboard(ctx context.Context, c *Client, cfg *Config, o offboardOpts) error {
	if err := validateOffboard(&o); err != nil {
		return err
	}
	auth, err := newAuth(c, cfg)
	if err != nil {
		return err
	}
	base := o.Dir
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		base = filepath.Join(home, "workspace-offboarding", o.Source+"__"+o.Target)
	}
	backup, report := filepath.Join(base, "gmail"), filepath.Join(base, "reports")
	for _, d := range []string{backup, report} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	fmt.Printf("Source: %s\nTarget: %s\nMode:   --%s\n", o.Source, o.Target, o.Mode)

	// 1. Users and authorization
	fmt.Println("\n[1] Checking users and domain-wide delegation")
	missing := fmt.Errorf("domain-wide delegation is missing required scopes; authorize them at:\n\n  %s", delegationURL(cfg.SAClientID, cfg.AdminEmail))
	// The users are looked up before their scopes are tested: Google refuses a token for an
	// address that does not exist, which would otherwise look like a missing scope.
	if _, err := auth.Token(ctx, cfg.AdminEmail, scopeDirectory); err != nil {
		fmt.Printf("  %s cannot read the directory: %v\n", cfg.AdminEmail, err)
		return missing
	}
	src, err := offboardUser(ctx, c, auth, cfg, o.Source)
	if err != nil {
		return err
	}
	tgt, err := offboardUser(ctx, c, auth, cfg, o.Target)
	if err != nil {
		return err
	}
	if src.CustomerID != "" && tgt.CustomerID != "" && src.CustomerID != tgt.CustomerID {
		return errors.New("source and target belong to different Workspace accounts")
	}
	need := map[string]bool{scopeGroupMember: o.CopyGroups, scopeGmailSharing: o.Forward}
	okS, granted := checkDelegation(ctx, auth, cfg, o.Source, os.Stdout, need, true)
	okT, _ := checkDelegation(ctx, auth, cfg, o.Target, os.Stdout, need, false)
	if !okS || !okT {
		return missing
	}

	drive := &Drive{c: c, auth: auth, admin: cfg.AdminEmail}
	cal := &Calendar{c: c, auth: auth, admin: cfg.AdminEmail}
	gSrc := &Gmail{c: c, auth: auth, user: o.Source}
	gTgt := &Gmail{c: c, auth: auth, user: o.Target}
	rp := func(n string) string { return filepath.Join(report, n) }

	// 2. Inventory (read-only). The incremental Gmail mode does not need it.
	var sdRows, groupRows [][]string
	var cals []calEntry
	if o.Mode != "delta" {
		fmt.Println("\n[2] Inventory")
		if err := writeCSV(rp("account.csv"), accountHeader, [][]string{accountRow(src), accountRow(tgt)}); err != nil {
			return err
		}
		if len(src.Aliases) > 0 {
			fmt.Printf("  aliases of the source (not moved; reassign them after deleting the account): %s\n", strings.Join(src.Aliases, ", "))
		}
		if sdRows, err = drive.SharedDriveACLs(ctx, o.Source); err != nil {
			return err
		}
		if err := writeCSV(rp("shared-drives.csv"), sharedDriveHeader, sdRows); err != nil {
			return err
		}
		if cals, err = cal.Secondary(ctx, o.Source); err != nil {
			return err
		}
		if err := writeCSV(rp("calendars.csv"), calendarsHeader, calendarRows(o.Source, cals)); err != nil {
			return err
		}
		evRows, err := cal.FutureEvents(ctx, o.Source)
		if err != nil {
			return err
		}
		if err := writeCSV(rp("future-events.csv"), eventsHeader, evRows); err != nil {
			return err
		}
		fmt.Printf("  %d shared drives, %d secondary calendars, %d future events\n", len(sdRows), len(cals), len(evRows))

		// Like the other reports, a failed group listing does not block the offboarding,
		// unless the groups are about to be copied.
		if groupRows, err = Groups(ctx, c, auth, cfg, o.Source); err != nil {
			if o.CopyGroups {
				return err
			}
			fmt.Printf("  warning: group report skipped: %v\n", err)
		} else {
			if err := writeCSV(rp("groups.csv"), groupsHeader, groupRows); err != nil {
				return err
			}
			owned := 0
			for _, r := range groupRows {
				if r[4] == "OWNER" {
					owned++
				}
			}
			fmt.Printf("  %d groups (owner of %d)\n", len(groupRows), owned)
		}

		if granted[scopeLicensing] && src.CustomerID != "" {
			licRows, warns, err := Licenses(ctx, c, auth, cfg, src.CustomerID, o.Source, o.Target)
			for _, w := range warns {
				fmt.Printf("  warning: licenses: %s\n", w)
			}
			if err != nil {
				fmt.Printf("  warning: license report skipped: %v\n", err)
			} else {
				if err := writeCSV(rp("licenses.csv"), licensesHeader, licRows); err != nil {
					return err
				}
				n := 0
				for _, r := range licRows {
					if strings.EqualFold(r[0], o.Source) {
						n++
						fmt.Printf("  license held by the source: %s (%s)\n", r[4], r[3])
					}
				}
				if n == 0 {
					fmt.Println("  no licenses found for the source")
				}
			}
		} else {
			fmt.Printf("  license report skipped: scope %s is not delegated\n", scopeLicensing)
		}

		setRows, warns := gSrc.Settings(ctx)
		for _, w := range warns {
			fmt.Printf("  warning: Gmail settings: %s\n", w)
		}
		if err := writeCSV(rp("gmail-settings.csv"), gmailSettingsHeader, setRows); err != nil {
			return err
		}
		filters := 0
		for _, r := range setRows {
			switch {
			case r[1] == "auto-forwarding" && r[2] == "enabled":
				fmt.Printf("  the source already forwards its mail (%s)\n", r[3])
			case r[1] == "filter (forwards mail)":
				filters++
				fmt.Printf("  a filter of the source forwards mail: %s\n", r[3])
			case r[1] == "filter":
				filters++
			case r[1] == "delegate":
				fmt.Printf("  mailbox delegate of the source: %s\n", r[2])
			}
		}
		fmt.Printf("  %d Gmail filters (reported only, never copied)\n", filters)
	}

	if o.Mode == "plan" {
		fmt.Println("\n[plan] Drive transfer preview")
		rows, err := drive.TransferPreview(ctx, o.Source, o.Target)
		if err != nil {
			return err
		}
		if err := writeCSV(rp("drive-preview.csv"), driveHeader, rows); err != nil {
			return err
		}
		fmt.Printf("  %d files and folders\n\nPlan written to: %s\nNothing was changed.\n", len(rows), report)
		return nil
	}

	what := "The source's new mail will be backed up and restored into the target."
	if o.Mode == "execute" {
		// Drive is listed before asking, to say exactly what will be touched.
		rows, err := drive.TransferPreview(ctx, o.Source, o.Target)
		if err != nil {
			return err
		}
		if err := writeCSV(rp("drive-preview.csv"), driveHeader, rows); err != nil {
			return err
		}
		owned, shared := 0, 0
		for _, r := range rows {
			if r[5] == "owner" {
				owned++
			} else {
				shared++
			}
		}
		ownedCals := 0
		for i := range cals {
			if cals[i].ownedBy(o.Source) {
				ownedCals++
			}
		}
		what = fmt.Sprintf(`The following will be done:
  - back up all of %s's Gmail and restore it into %s under the label %s
  - give %s the same role on %d shared drives
  - transfer %d secondary calendars
  - transfer ownership of %d Drive files and folders to %s, into the folder %q
    (cannot be undone in bulk)`,
			o.Source, o.Target, o.LabelPrefix, o.Target, len(sdRows), ownedCals, owned, o.Target, o.FolderName)
		switch {
		case o.SkipShared:
			what += fmt.Sprintf("\n  - the %d files of other owners shared with the source are left untouched (--skip-shared)", shared)
		case shared > 0:
			what += fmt.Sprintf("\n  - give %s access to %d files of OTHER owners that were shared with the source,\n    acting on behalf of those owners (avoid with --skip-shared)", o.Target, shared)
		}
		if o.RetainRole != "writer" {
			what += "\n  - remove the source's access to the transferred files (keep it with --retain-role writer)"
		}
		if o.CopyGroups {
			what += fmt.Sprintf("\n  - add %s to the source's %d groups with the same role (--copy-groups)", o.Target, len(groupRows))
		}
		if o.Forward {
			what += fmt.Sprintf("\n  - forward the source's new mail to %s (--forward)", o.Target)
		}
	}
	fmt.Printf("\n%s\n", what)
	if !o.Yes && !confirm("Continue?") {
		return errors.New("cancelled")
	}
	failures := 0

	// 3. Gmail backup, including new mail
	fmt.Println("\n[3] Backing up the Gmail of", o.Source)
	bst, err := gSrc.Backup(ctx, backup)
	if err != nil {
		return fmt.Errorf("Gmail backup: %w", err)
	}
	fmt.Printf("  new: %d, skipped: %d\n", bst.Saved, bst.Skipped)

	// 4. Restore under a label
	fmt.Println("\n[4] Restoring into", o.Target, "under the label", o.LabelPrefix)
	rst, rfail, err := gTgt.Restore(ctx, backup, o.LabelPrefix)
	if len(rfail) > 0 {
		_ = writeCSV(rp("gmail-restore-errors.csv"), []string{"id", "file", "error"}, rfail)
		failures += len(rfail)
	}
	if err != nil {
		return fmt.Errorf("Gmail restore: %w", err)
	}
	fmt.Printf("  restored: %d, failed: %d\n", rst.Restored, rst.Failed+rst.Missing)

	if o.Mode == "delta" {
		fmt.Println("\nIncremental Gmail sync finished.")
		if failures > 0 {
			return errPartial
		}
		return nil
	}

	// 5. Shared drive memberships
	if len(sdRows) > 0 {
		fmt.Println("\n[5] Replicating shared drive memberships")
		rows, f := drive.ReplicateSharedDriveACLs(ctx, sdRows, o.Target)
		failures += f
		if err := writeCSV(rp("shared-drives-result.csv"), []string{"id", "name", "user", "role", "status"}, rows); err != nil {
			return err
		}
		fmt.Printf("  %d shared drives, %d errors\n", len(rows), f)
	}

	// 6. Secondary calendars
	fmt.Println("\n[6] Transferring secondary calendars")
	crow, f := cal.TransferSecondary(ctx, o.Source, o.Target, cals)
	failures += f
	if err := writeCSV(rp("calendars-result.csv"), calTransferHeader, crow); err != nil {
		return err
	}
	fmt.Printf("  %d calendars, %d errors\n", len(crow), f)

	// 7. My Drive
	fmt.Println("\n[7] Transferring My Drive files")
	drow, f, err := drive.Transfer(ctx, o.Source, o.Target, driveTransferOpts{
		FolderName: o.FolderName,
		SkipShared: o.SkipShared,
		RetainRole: o.RetainRole,
	})
	failures += f
	if len(drow) > 0 {
		if werr := writeCSV(rp("drive-result.csv"), driveResultHeader, drow); werr != nil && err == nil {
			err = werr
		}
	}
	if err != nil {
		return fmt.Errorf("Drive transfer: %w", err)
	}
	fmt.Printf("  %d items, %d errors\n", len(drow), f)

	// 8. Groups (opt-in)
	if o.CopyGroups {
		fmt.Println("\n[8] Adding the target to the source's groups")
		rows, f := CopyGroups(ctx, c, auth, cfg, groupRows, o.Target)
		failures += f
		if err := writeCSV(rp("groups-result.csv"), []string{"groupEmail", "groupId", "user", "role", "status"}, rows); err != nil {
			return err
		}
		fmt.Printf("  %d groups, %d errors\n", len(rows), f)
	}

	// 9. Forwarding (opt-in)
	if o.Forward {
		fmt.Println("\n[9] Forwarding the source's new mail to", o.Target)
		if err := gSrc.SetForwarding(ctx, o.Target); err != nil {
			failures++
			fmt.Printf("  ERROR: %v\n", err)
		} else {
			fmt.Println("  enabled (a copy stays in the source's inbox; it stops if the account is suspended or deleted)")
		}
	}

	fmt.Println("\nOffboarding run finished.")
	fmt.Println("Reports:", report)
	fmt.Println("Review the reports for errors, and check Gmail and the future events by hand.")
	if !o.CopyGroups && len(groupRows) > 0 {
		fmt.Printf("Groups were only reported (%d in groups.csv); use --copy-groups to add the target to them.\n", len(groupRows))
	}
	fmt.Println("The source account was NOT deleted or suspended, and its licenses are still assigned.")
	if failures > 0 {
		return errPartial
	}
	return nil
}
