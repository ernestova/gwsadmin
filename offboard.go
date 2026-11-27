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
	DriveTransfer  string // files (Drive API, file by file) | native (Admin SDK Data Transfer API)
	Mail           string // copy (back up and restore into the target) | backup (to disk only) | drive (backup uploaded to the target's Drive)
	OwnEvents      bool   // delete the future events the source organizes
	OwnedGroups    bool   // make the target an owner of the groups the source owns
	LeaveDrives    bool   // remove the source from its shared drives once the target is in
	Account        string // ask | keep | suspend | delete: what happens to the source account at the end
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
	switch o.DriveTransfer {
	case "":
		o.DriveTransfer = "files"
	case "files", "native":
	default:
		return fmt.Errorf("invalid --drive-transfer: %s (files|native)", o.DriveTransfer)
	}
	o.FolderName = strings.TrimSpace(o.FolderName)
	if o.native() {
		// Google decides where the files land and removes nothing from other owners'
		// files, so the options of the file-by-file transfer have no meaning here.
		if o.FolderName != "" || o.SkipShared || (o.RetainRole != "" && o.RetainRole != "none") {
			return errors.New("--folder-name, --skip-shared and --retain-role do not apply to --drive-transfer native")
		}
		if o.Mode == "delta" {
			return errors.New("--drive-transfer does not apply to --delta, which only copies mail")
		}
	}
	switch o.Mail {
	case "":
		o.Mail = "copy"
	case "copy", "backup", "drive":
	default:
		return fmt.Errorf("invalid --mail: %s (copy|backup|drive)", o.Mail)
	}
	if (o.OwnEvents || o.OwnedGroups || o.LeaveDrives) && o.Mode != "execute" {
		return errors.New("--delete-own-events, --transfer-owned-groups and --leave-shared-drives only apply to --execute")
	}
	switch o.Account {
	case "":
		// Asking is the default, but never without a terminal to answer on.
		if o.Account = accountAsk; o.Yes || o.Mode != "execute" {
			o.Account = accountKeep
		}
	case accountAsk, accountKeep, accountSuspend, accountDelete:
		if o.Mode != "execute" && o.Account != accountKeep {
			return errors.New("--account only applies to --execute")
		}
		if o.Account == accountAsk && o.Yes {
			return errors.New("--account ask cannot be combined with --yes; name the action")
		}
	default:
		return fmt.Errorf("invalid --account: %s (ask|keep|suspend|delete)", o.Account)
	}
	if o.Forward && (o.Account == accountSuspend || o.Account == accountDelete) {
		return errors.New("--forward stops working once the account is suspended or deleted; with --account delete the address becomes an alias of the target instead")
	}
	if (o.CopyGroups || o.Forward) && o.Mode != "execute" {
		return errors.New("--copy-groups and --forward only apply to --execute")
	}
	o.LabelPrefix = strings.Trim(o.LabelPrefix, "/ ")
	if o.LabelPrefix == "" {
		o.LabelPrefix = "Offboarded/" + o.Source[:strings.LastIndex(o.Source, "@")]
	}
	if o.FolderName == "" && !o.native() {
		o.FolderName = "Offboarding - " + o.Source
	}
	return nil
}

// native reports whether My Drive goes through Google's own data transfer.
func (o *offboardOpts) native() bool { return o.DriveTransfer == "native" }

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
	if o.Account != accountKeep && strings.EqualFold(o.Source, cfg.AdminEmail) {
		return fmt.Errorf("%s is the administrator this tool acts as; it cannot suspend or delete it (use --account keep)", o.Source)
	}
	if src.CustomerID != "" && tgt.CustomerID != "" && src.CustomerID != tgt.CustomerID {
		return errors.New("source and target belong to different Workspace accounts")
	}
	need := map[string]bool{scopeGroupMember: o.CopyGroups || o.OwnedGroups, scopeGmailSharing: o.Forward, scopeDataTransfer: o.native(),
		scopeUserWrite: o.Account == accountSuspend || o.Account == accountDelete}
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
	dt := &DataTransfer{c: c, auth: auth, cfg: cfg}
	var driveApp *dtApplication

	// 2. Inventory (read-only). The incremental Gmail mode does not need it.
	var sdRows, groupRows, evRows [][]string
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
		// A source without Google Calendar (service off, or a suspended account) answers
		// notACalendarUser. There is nothing to list or transfer then, so the calendar
		// reports stay empty and the rest of the offboarding goes on.
		if cals, err = cal.Secondary(ctx, o.Source); apiReason(err) == "notACalendarUser" {
			fmt.Printf("  warning: calendars skipped: %s has no Google Calendar (service off or account suspended); secondary calendars will not be transferred\n", o.Source)
			cals = nil
		} else if err != nil {
			return err
		} else if evRows, err = cal.FutureEvents(ctx, o.Source); err != nil {
			return err
		}
		if err := writeCSV(rp("calendars.csv"), calendarsHeader, calendarRows(o.Source, cals)); err != nil {
			return err
		}
		if err := writeCSV(rp("future-events.csv"), eventsHeader, evRows); err != nil {
			return err
		}
		fmt.Printf("  %d shared drives, %d secondary calendars, %d future events\n", len(sdRows), len(cals), len(evRows))

		// Like the other reports, a failed group listing does not block the offboarding,
		// unless the groups are about to be copied.
		if groupRows, err = Groups(ctx, c, auth, cfg, o.Source); err != nil {
			if o.CopyGroups || o.OwnedGroups {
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

	if o.native() {
		// Read-only: which application Google would transfer, and with which user IDs.
		if src.ID == "" || tgt.ID == "" {
			return errors.New("the Directory API returned no user ID for the source or the target")
		}
		if driveApp, err = dt.DriveApp(ctx, src.CustomerID); err != nil {
			return err
		}
		fmt.Printf("  Drive data transfer: application %q (%s), from user %s to user %s\n", driveApp.Name, driveApp.ID, src.ID, tgt.ID)
		if st, err := readTransferState(rp("drive-transfer.json")); err != nil {
			return err
		} else if st != nil {
			fmt.Printf("  a transfer is already recorded here: %s (status: %s); --execute resumes it\n", st.ID, orUnknown(st.Status))
		}
	}

	if o.Mode == "plan" && o.native() {
		fmt.Println("\n[plan] Drive: Google's own data transfer")
		fmt.Printf("  --execute asks Google to move every My Drive file %s owns to %s.\n", o.Source, o.Target)
		fmt.Println("  The files are not listed first, and files of other owners shared with the source are not touched.")
		fmt.Printf("\nPlan written to: %s\nNothing was changed.\n", report)
		return nil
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
	switch o.Mail {
	case "backup":
		what = "The source's new mail will be backed up to disk."
	case "drive":
		what = "The source's new mail will be backed up, and the backup uploaded to the target's Drive."
	}
	if o.Mode == "execute" {
		ownedCals := 0
		for i := range cals {
			if cals[i].ownedBy(o.Source) {
				ownedCals++
			}
		}
		ownEvents, ownedGroups := 0, 0
		for _, r := range evRows {
			if r[7] == "true" {
				ownEvents++
			}
		}
		for _, r := range groupRows {
			if r[4] == "OWNER" {
				ownedGroups++
			}
		}
		mail := fmt.Sprintf("back up all of %s's Gmail and restore it into %s under the label %s", o.Source, o.Target, o.LabelPrefix)
		switch o.Mail {
		case "backup":
			mail = fmt.Sprintf("back up all of %s's Gmail to %s; nothing is restored into %s (--mail backup)", o.Source, backup, o.Target)
		case "drive":
			mail = fmt.Sprintf("back up all of %s's Gmail and upload it as one zip file to the Drive of %s;\n    nothing is restored into the mailbox (--mail drive)", o.Source, o.Target)
		}
		what = fmt.Sprintf(`The following will be done:
  - %s
  - make %s a member of the source's %d shared drives, with the same role where it is not one yet
  - transfer %d secondary calendars`,
			mail, o.Target, len(sdRows), ownedCals)
		if o.LeaveDrives {
			what += fmt.Sprintf("\n  - remove %s from those shared drives (--leave-shared-drives)", o.Source)
		}
		if o.OwnEvents {
			what += fmt.Sprintf("\n  - delete the %d future events %s organizes, from every guest's calendar (--delete-own-events)", ownEvents, o.Source)
		}
		if o.OwnedGroups {
			what += fmt.Sprintf("\n  - make %s an owner of the %d groups the source owns (--transfer-owned-groups)", o.Target, ownedGroups)
		}
		owned, shared := 0, 0
		if o.native() {
			what += fmt.Sprintf(`
  - ask Google to transfer ownership of every My Drive file of %s to %s
    (Google's own data transfer; cannot be undone in bulk; the files are not listed first,
    Google chooses the folder they land in, and files of other owners shared with the
    source are not touched)`, o.Source, o.Target)
		} else {
			// Drive is listed before asking, to say exactly what will be touched.
			rows, err := drive.TransferPreview(ctx, o.Source, o.Target)
			if err != nil {
				return err
			}
			if err := writeCSV(rp("drive-preview.csv"), driveHeader, rows); err != nil {
				return err
			}
			for _, r := range rows {
				if r[5] == "owner" {
					owned++
				} else {
					shared++
				}
			}
			what += fmt.Sprintf(`
  - transfer ownership of %d Drive files and folders to %s, into the folder %q
    (cannot be undone in bulk)`, owned, o.Target, o.FolderName)
		}
		switch {
		case o.native():
		case o.SkipShared:
			what += fmt.Sprintf("\n  - the %d files of other owners shared with the source are left untouched (--skip-shared)", shared)
		case shared > 0:
			what += fmt.Sprintf("\n  - give %s access to %d files of OTHER owners that were shared with the source,\n    acting on behalf of those owners (avoid with --skip-shared)", o.Target, shared)
		}
		if o.RetainRole != "writer" && !o.native() {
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
	pendingTransfer := ""

	// 3. Gmail backup, including new mail
	fmt.Println("\n[3] Backing up the Gmail of", o.Source)
	bst, err := gSrc.Backup(ctx, backup)
	if err != nil {
		return fmt.Errorf("Gmail backup: %w", err)
	}
	fmt.Printf("  new: %d, skipped: %d\n", bst.Saved, bst.Skipped)

	// 4. Restore under a label
	switch o.Mail {
	case "backup":
		fmt.Printf("\n[4] Mail is not restored into %s (--mail backup); the backup stays in %s\n", o.Target, backup)
	case "drive":
		fmt.Printf("\n[4] Uploading the mail backup to the Drive of %s\n", o.Target)
		st, unchanged, err := drive.UploadMailBackup(ctx, o.Target, backup)
		switch {
		case err != nil:
			// Counted as a failure, so the source account is not closed with its mail
			// only on this machine.
			failures++
			fmt.Printf("  ERROR: %v\n", err)
		case unchanged:
			fmt.Printf("  %q is already up to date\n", st.Name)
		default:
			fmt.Printf("  uploaded as %q (file %s); a copy stays in %s\n", st.Name, st.FileID, backup)
		}
	default:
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
	}

	if o.Mode == "delta" {
		fmt.Println("\nIncremental Gmail sync finished.")
		if failures > 0 {
			return errPartial
		}
		return nil
	}

	// 5. Shared drive memberships
	if len(sdRows) > 0 {
		fmt.Println("\n[5] Handing over shared drive memberships")
		rows, f := drive.HandOverSharedDrives(ctx, sdRows, o.Source, o.Target, o.LeaveDrives)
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

	if o.OwnEvents {
		fmt.Println("\n[6] Deleting the future events the source organizes")
		rows, f := cal.DeleteOwnEvents(ctx, o.Source, evRows)
		failures += f
		if err := writeCSV(rp("events-result.csv"), eventsResultHeader, rows); err != nil {
			return err
		}
		fmt.Printf("  %d events, %d errors\n", len(rows), f)
	}

	// 7. My Drive
	if o.native() {
		fmt.Println("\n[7] Transferring My Drive with Google's data transfer")
		st, err := dt.RunDrive(ctx, driveApp, src, tgt, rp("drive-transfer.json"))
		switch {
		case errors.Is(err, errTransferPending):
			pendingTransfer = st.ID
			fmt.Printf("  still running after %s (last status: %s); it continues at Google\n", transferPollMax, orUnknown(st.Status))
		case err != nil:
			return fmt.Errorf("Drive transfer: %w", err)
		default:
			fmt.Printf("  transfer %s completed\n", st.ID)
		}
	} else {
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
	}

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

	if o.OwnedGroups {
		fmt.Println("\n[8] Making the target an owner of the groups the source owns")
		rows, f := TransferOwnedGroups(ctx, c, auth, cfg, groupRows, o.Target)
		failures += f
		if err := writeCSV(rp("owned-groups-result.csv"), []string{"groupEmail", "groupId", "user", "role", "status"}, rows); err != nil {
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

	// 10. The source account. Nothing is closed after a run that left something behind.
	action := o.Account
	switch {
	case action == accountKeep:
	case failures > 0 || pendingTransfer != "":
		why := "some items failed"
		if pendingTransfer != "" {
			why = "the Drive data transfer has not finished"
		}
		fmt.Printf("\n[10] The source account is left as it is: %s.\n     Run the same command again once that is solved to suspend or delete it.\n", why)
		action = accountKeep
	case action == accountAsk && !granted[scopeUserWrite]:
		fmt.Printf("\n[10] The source account is left as it is. To suspend or delete it from here, authorize the\n     optional scope admin.directory.user and run again with --account suspend or --account delete:\n\n  %s\n", delegationURL(cfg.SAClientID, cfg.AdminEmail))
		action = accountKeep
	case action == accountAsk:
		action = askAccountAction(o.Source, o.Target)
	}
	if action == accountSuspend || action == accountDelete {
		fmt.Printf("\n[10] Source account: %s\n", action)
		rows, f := closeAccount(ctx, c, auth, cfg, action, src, o.Target)
		failures += f
		if err := writeCSV(rp("account-result.csv"), accountResultHeader, rows); err != nil {
			return err
		}
		if f > 0 && rows[0][2] != "done" {
			action = accountKeep
		}
	}

	fmt.Println("\nOffboarding run finished.")
	fmt.Println("Reports:", report)
	fmt.Println("Review the reports for errors, and check Gmail and the future events by hand.")
	if !o.CopyGroups && len(groupRows) > 0 {
		fmt.Printf("Groups were only reported (%d in groups.csv); use --copy-groups to add the target to them.\n", len(groupRows))
	}
	switch action {
	case accountSuspend:
		fmt.Println("The source account was suspended. Its data is still there and its licenses are still assigned.")
	case accountDelete:
		fmt.Println("The source account was deleted and its licenses were released. It can be restored for 20 days.")
	default:
		fmt.Println("The source account was NOT deleted or suspended, and its licenses are still assigned.")
	}
	if pendingTransfer != "" {
		fmt.Printf("The Drive data transfer %s has NOT finished yet. Run the same command again to keep waiting for it;\nit will not start a second transfer. Do not delete the source account before it completes.\n", pendingTransfer)
	}
	if failures > 0 {
		return errPartial
	}
	return nil
}
