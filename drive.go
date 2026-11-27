package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const (
	mimeFolder   = "application/vnd.google-apps.folder"
	mimeShortcut = "application/vnd.google-apps.shortcut"
)

// Drive groups the Drive v3 calls, impersonating whoever each call requires.
type Drive struct {
	c     *Client
	auth  *Auth
	admin string
}

func (d *Drive) token(ctx context.Context, user string) (string, error) {
	return d.auth.Token(ctx, user, scopeDrive)
}

func (d *Drive) url(path string, q url.Values) string {
	return d.c.URL(hostDrive, "/drive/v3"+path, q)
}

type drivePermission struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	Role         string `json:"role"`
	EmailAddress string `json:"emailAddress"`
}

// ---- Shared drives ----

var sharedDriveHeader = []string{"User", "id", "name", "createdTime", "permission.id", "permission.role", "permission.type", "permission.emailAddress"}

// SharedDriveACLs lists the shared drives where `user` is a direct member, with the role.
// Memberships inherited through a group are not included.
func (d *Drive) SharedDriveACLs(ctx context.Context, user string) ([][]string, error) {
	tok := func() (string, error) { return d.token(ctx, user) }
	type sharedDrive struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		CreatedTime string `json:"createdTime"`
	}
	var drives []sharedDrive
	q := url.Values{"pageSize": {"100"}, "fields": {"nextPageToken,drives(id,name,createdTime)"}}
	err := d.c.pages(ctx, hostDrive, "/drive/v3/drives", q, tok, func(page json.RawMessage) error {
		var p struct {
			Drives []sharedDrive `json:"drives"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		drives = append(drives, p.Drives...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list shared drives: %w", err)
	}
	var rows [][]string
	for _, sd := range drives {
		var perms []drivePermission
		pq := url.Values{"supportsAllDrives": {"true"}, "pageSize": {"100"}, "fields": {"nextPageToken,permissions(id,type,role,emailAddress)"}}
		err := d.c.pages(ctx, hostDrive, "/drive/v3/files/"+url.PathEscape(sd.ID)+"/permissions", pq, tok, func(page json.RawMessage) error {
			var p struct {
				Permissions []drivePermission `json:"permissions"`
			}
			if err := json.Unmarshal(page, &p); err != nil {
				return err
			}
			perms = append(perms, p.Permissions...)
			return nil
		})
		if err != nil {
			fmt.Printf("  warning: could not read the permissions of shared drive %q: %v\n", sd.Name, err)
			continue
		}
		for _, p := range perms {
			if p.Type == "user" && strings.EqualFold(p.EmailAddress, user) {
				rows = append(rows, []string{user, sd.ID, sd.Name, sd.CreatedTime, p.ID, p.Role, p.Type, p.EmailAddress})
			}
		}
	}
	return rows, nil
}

// HandOverSharedDrives makes sure `target` is a member of every shared drive the source
// is a direct member of (rows from SharedDriveACLs), and with removeSource takes the
// source out of them. A target that is already a member keeps the role it has: asking
// for the source's role again could lower it. The one exception is a drive that would be
// left without an organizer, where the target is made one. It returns one result row per
// drive and the error count.
func (d *Drive) HandOverSharedDrives(ctx context.Context, rows [][]string, source, target string, removeSource bool) ([][]string, int) {
	var out [][]string
	failed := 0
	adminQ := func(extra url.Values) url.Values {
		q := url.Values{"supportsAllDrives": {"true"}, "useDomainAdminAccess": {"true"}}
		for k, v := range extra {
			q[k] = v
		}
		return q
	}
	for _, r := range rows {
		driveID, name, srcPerm, role := r[1], r[2], r[4], r[5]
		status, err := d.handOverSharedDrive(ctx, adminQ, driveID, srcPerm, role, source, target, removeSource)
		if err != nil {
			if status != "" {
				status += "; "
			}
			status += "ERROR: " + err.Error()
			failed++
		}
		out = append(out, []string{driveID, name, target, role, status})
	}
	return out, failed
}

func (d *Drive) handOverSharedDrive(ctx context.Context, adminQ func(url.Values) url.Values, driveID, srcPerm, role, source, target string, removeSource bool) (string, error) {
	base := "/files/" + url.PathEscape(driveID) + "/permissions"
	var perms []drivePermission
	lq := adminQ(url.Values{"pageSize": {"100"}, "fields": {"nextPageToken,permissions(id,type,role,emailAddress)"}})
	err := d.c.pages(ctx, hostDrive, "/drive/v3"+base, lq, func() (string, error) { return d.token(ctx, d.admin) }, func(page json.RawMessage) error {
		var p struct {
			Permissions []drivePermission `json:"permissions"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		perms = append(perms, p.Permissions...)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("read the members: %w", err)
	}
	var mine *drivePermission
	otherOrganizers := 0
	for i, p := range perms {
		switch {
		case p.Type == "user" && strings.EqualFold(p.EmailAddress, target):
			mine = &perms[i]
		case p.Role == "organizer" && !(p.Type == "user" && strings.EqualFold(p.EmailAddress, source)):
			otherOrganizers++
		}
	}
	tok, err := d.token(ctx, d.admin)
	if err != nil {
		return "", err
	}
	status := "ok"
	switch {
	case mine == nil:
		q := adminQ(url.Values{"sendNotificationEmail": {"false"}, "fields": {"id"}})
		if err := d.c.JSON(ctx, "POST", d.url(base, q), tok, map[string]string{"type": "user", "role": role, "emailAddress": target}, nil); err != nil {
			return "", err
		}
	case removeSource && role == "organizer" && mine.Role != "organizer" && otherOrganizers == 0:
		q := adminQ(url.Values{"fields": {"id"}})
		if err := d.c.JSON(ctx, "PATCH", d.url(base+"/"+url.PathEscape(mine.ID), q), tok, map[string]string{"role": "organizer"}, nil); err != nil {
			return "", fmt.Errorf("make the target an organizer: %w", err)
		}
		status = "already a member as " + mine.Role + "; made organizer so the drive keeps one"
	default:
		status = "already a member as " + mine.Role + " (left unchanged)"
	}
	if !removeSource {
		return status, nil
	}
	if err := d.c.JSON(ctx, "DELETE", d.url(base+"/"+url.PathEscape(srcPerm), adminQ(nil)), tok, nil, nil); err != nil && apiStatus(err) != 404 {
		return status, fmt.Errorf("remove the source: %w", err)
	}
	return status + "; source removed", nil
}

// ---- My Drive transfer ----

type driveFile struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	MimeType  string   `json:"mimeType"`
	Parents   []string `json:"parents"`
	OwnedByMe bool     `json:"ownedByMe"`
	Owners    []struct {
		EmailAddress string `json:"emailAddress"`
	} `json:"owners"`
	Permissions  []drivePermission `json:"permissions"`
	Capabilities struct {
		CanEdit    bool `json:"canEdit"`
		CanComment bool `json:"canComment"`
		CanShare   bool `json:"canShare"`
	} `json:"capabilities"`
	ShortcutDetails struct {
		TargetID string `json:"targetId"`
	} `json:"shortcutDetails"`
}

func (f *driveFile) kind() string {
	switch f.MimeType {
	case mimeFolder:
		return "Drive Folder"
	case mimeShortcut:
		return "Drive Shortcut"
	}
	return "Drive File"
}

// role is the effective role of the user who listed the file.
func (f *driveFile) role() string {
	switch {
	case f.OwnedByMe:
		return "owner"
	case f.Capabilities.CanEdit:
		return "writer"
	case f.Capabilities.CanComment:
		return "commenter"
	}
	return "reader"
}

func (f *driveFile) owner() string {
	if len(f.Owners) > 0 {
		return f.Owners[0].EmailAddress
	}
	return ""
}

type driveAbout struct {
	User struct {
		PermissionID string `json:"permissionId"`
	} `json:"user"`
	StorageQuota struct {
		Limit        string `json:"limit"`
		UsageInDrive string `json:"usageInDrive"`
	} `json:"storageQuota"`
}

func (d *Drive) about(ctx context.Context, user string) (*driveAbout, string, error) {
	tok, err := d.token(ctx, user)
	if err != nil {
		return nil, "", err
	}
	var a driveAbout
	if err := d.c.JSON(ctx, "GET", d.url("/about", url.Values{"fields": {"storageQuota,user(permissionId)"}}), tok, nil, &a); err != nil {
		return nil, "", fmt.Errorf("about for %s: %w", user, err)
	}
	var root struct {
		ID string `json:"id"`
	}
	if err := d.c.JSON(ctx, "GET", d.url("/files/root", url.Values{"fields": {"id"}}), tok, nil, &root); err != nil {
		return nil, "", fmt.Errorf("root folder of %s: %w", user, err)
	}
	return &a, root.ID, nil
}

// listFiles returns every non-trashed file `user` sees in My Drive and "Shared with me"
// (shared drives are not included), folders first.
func (d *Drive) listFiles(ctx context.Context, user string) ([]driveFile, error) {
	tok := func() (string, error) { return d.token(ctx, user) }
	var files []driveFile
	q := url.Values{
		"q":        {"trashed = false"},
		"orderBy":  {"folder,createdTime"},
		"pageSize": {"1000"},
		"fields":   {"nextPageToken,files(id,name,parents,mimeType,ownedByMe,owners(emailAddress),permissions(id,type,role,emailAddress),capabilities(canEdit,canComment,canShare),shortcutDetails(targetId))"},
	}
	err := d.c.pages(ctx, hostDrive, "/drive/v3/files", q, tok, func(page json.RawMessage) error {
		var p struct {
			Files []driveFile `json:"files"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		files = append(files, p.Files...)
		fmt.Printf("\r  %d files listed", len(files))
		return nil
	})
	fmt.Println()
	if err != nil {
		return nil, fmt.Errorf("list files of %s: %w", user, err)
	}
	return files, nil
}

// topDown orders the files so that every folder comes before its contents.
func topDown(files []driveFile) []driveFile {
	byID := map[string]int{}
	for i := range files {
		byID[files[i].ID] = i
	}
	children := map[string][]int{}
	var roots []int
	for i, f := range files {
		if len(f.Parents) > 0 {
			if _, ok := byID[f.Parents[0]]; ok {
				children[f.Parents[0]] = append(children[f.Parents[0]], i)
				continue
			}
		}
		roots = append(roots, i)
	}
	out := make([]driveFile, 0, len(files))
	visited := make([]bool, len(files))
	queue := roots
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		if visited[i] {
			continue
		}
		visited[i] = true
		out = append(out, files[i])
		queue = append(queue, children[files[i].ID]...)
	}
	return out
}

var driveHeader = []string{"OldOwner", "NewOwner", "type", "id", "name", "role"}
var driveResultHeader = []string{"OldOwner", "NewOwner", "type", "id", "name", "role", "action", "status"}

type driveTransferOpts struct {
	FolderName string // destination folder in the new owner's My Drive
	SkipShared bool   // leave files the source does not own untouched
	RetainRole string // "none" (default) or "writer"
}

// TransferPreview lists what a transfer would touch, without changing anything.
func (d *Drive) TransferPreview(ctx context.Context, source, target string) ([][]string, error) {
	files, err := d.listFiles(ctx, source)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, f := range topDown(files) {
		rows = append(rows, []string{source, target, f.kind(), f.ID, f.Name, f.role()})
	}
	return rows, nil
}

func sameDomain(a, b string) bool {
	return strings.EqualFold(a[strings.LastIndex(a, "@")+1:], b[strings.LastIndex(b, "@")+1:])
}

// findOrCreateFolder finds (or creates) a folder by name under `parent`, acting as `user`.
func (d *Drive) findOrCreateFolder(ctx context.Context, user, name, parent string) (string, error) {
	tok, err := d.token(ctx, user)
	if err != nil {
		return "", err
	}
	esc := strings.ReplaceAll(strings.ReplaceAll(name, `\`, `\\`), `'`, `\'`)
	q := url.Values{
		"q":      {fmt.Sprintf("'me' in owners and mimeType = '%s' and name = '%s' and trashed = false and '%s' in parents", mimeFolder, esc, parent)},
		"fields": {"files(id)"},
	}
	var list struct {
		Files []struct {
			ID string `json:"id"`
		} `json:"files"`
	}
	if err := d.c.JSON(ctx, "GET", d.url("/files", q), tok, nil, &list); err != nil {
		return "", err
	}
	if len(list.Files) > 0 {
		return list.Files[0].ID, nil
	}
	var created struct {
		ID string `json:"id"`
	}
	err = d.c.JSON(ctx, "POST", d.url("/files", url.Values{"fields": {"id"}}), tok,
		map[string]any{"name": name, "mimeType": mimeFolder, "parents": []string{parent}}, &created)
	return created.ID, err
}

// Transfer performs the My Drive transfer file by file; it does not use the Data
// Transfer API.
//
// For every file the source owns: the target gets editor access if it had none, ownership
// is transferred and, if the file was at the root, it is moved into the destination
// folder. The subfolder structure is preserved because folders are transferred too.
// Afterwards the source's access is removed (RetainRole "none").
//
// For files owned by someone else, the target gets the role the source had. No shortcuts
// are created for those files and the source keeps its access to them.
func (d *Drive) Transfer(ctx context.Context, source, target string, o driveTransferOpts) (rows [][]string, failed int, err error) {
	tAbout, tRoot, err := d.about(ctx, target)
	if err != nil {
		return nil, 0, err
	}
	sAbout, sRoot, err := d.about(ctx, source)
	if err != nil {
		return nil, 0, err
	}
	if lim := tAbout.StorageQuota.Limit; lim != "" {
		var limit, used, need int64
		fmt.Sscan(lim, &limit)
		fmt.Sscan(tAbout.StorageQuota.UsageInDrive, &used)
		fmt.Sscan(sAbout.StorageQuota.UsageInDrive, &need)
		if limit-used < need {
			return nil, 0, fmt.Errorf("the target does not have enough Drive storage (%d bytes free, %d needed)", limit-used, need)
		}
	}
	files, err := d.listFiles(ctx, source)
	if err != nil {
		return nil, 0, err
	}
	files = topDown(files)
	destFolder, err := d.findOrCreateFolder(ctx, target, o.FolderName, tRoot)
	if err != nil {
		return nil, 0, fmt.Errorf("destination folder: %w", err)
	}
	// The token is requested on every call (served from the cache): a large transfer
	// outlives the one-hour lifetime of a token.
	call := func(user, method, u string, in any, opts ...func(*request)) error {
		tok, err := d.token(ctx, user)
		if err != nil {
			return err
		}
		return d.c.JSON(ctx, method, u, tok, in, nil, opts...)
	}
	moveToDest := func(f *driveFile) error {
		// Done by the new owner; 400/404 can be the ownership change still propagating.
		err := call(target, "PATCH", d.url("/files/"+url.PathEscape(f.ID), url.Values{"addParents": {destFolder}, "fields": {"id"}}),
			map[string]any{}, withRetryStatus(400, 404), withMaxRetries(4))
		if err != nil {
			return fmt.Errorf("ownership transferred but the file could not be moved to the destination folder: %w", err)
		}
		return nil
	}
	sPerm, tPerm := sAbout.User.PermissionID, tAbout.User.PermissionID
	writer := map[string]string{"type": "user", "role": "writer", "emailAddress": target}
	noMail := url.Values{"sendNotificationEmail": {"false"}, "fields": {"id"}}

	add := func(f *driveFile, action string, err error) {
		status := "ok"
		if err != nil {
			status = "ERROR: " + err.Error()
			failed++
		}
		rows = append(rows, []string{source, target, f.kind(), f.ID, f.Name, f.role(), action, status})
	}

	var transferred []*driveFile
	sharedFolders := map[string]bool{} // folders of other owners already shared with the target
	for i := range files {
		if ctx.Err() != nil {
			return rows, failed, ctx.Err()
		}
		f := &files[i]
		fmt.Printf("\r  processing %d of %d", i+1, len(files))
		atTop := len(f.Parents) == 0 || f.Parents[0] == sRoot
		permURL := "/files/" + url.PathEscape(f.ID) + "/permissions"

		switch {
		case f.OwnedByMe && f.MimeType == mimeShortcut:
			// Top-level shortcuts are recreated for the target; nested ones travel inside
			// their folder.
			if !atTop {
				add(f, "shortcut inside a transferred folder", nil)
				continue
			}
			err := call(target, "POST", d.url("/files", url.Values{"fields": {"id"}, "supportsAllDrives": {"true"}}), map[string]any{
				"name": f.Name, "mimeType": mimeShortcut, "parents": []string{destFolder},
				"shortcutDetails": map[string]string{"targetId": f.ShortcutDetails.TargetID},
			})
			add(f, "shortcut recreated for the target", err)

		case f.OwnedByMe:
			hasPerm := false
			for _, p := range f.Permissions {
				if p.ID == tPerm {
					hasPerm = true
				}
			}
			var err error
			if !hasPerm {
				err = call(source, "POST", d.url(permURL, noMail), writer)
			}
			if err == nil {
				err = call(source, "PATCH", d.url(permURL+"/"+url.PathEscape(tPerm), url.Values{"transferOwnership": {"true"}, "fields": {"id"}}),
					map[string]string{"role": "owner"})
			}
			if err == nil && atTop {
				err = moveToDest(f)
			}
			add(f, "ownership transferred", err)
			if err == nil {
				transferred = append(transferred, f)
			}

		default:
			owner := f.owner()
			if o.SkipShared {
				add(f, "skipped (not owned by the source)", nil)
				continue
			}
			// Inside another owner's folder already shared with the target, access is inherited.
			if len(f.Parents) > 0 && sharedFolders[f.Parents[0]] {
				if f.MimeType == mimeFolder {
					sharedFolders[f.ID] = true
				}
				add(f, "inherits access from its folder", nil)
				continue
			}
			if strings.EqualFold(owner, target) {
				// Resume: an earlier run changed the owner but did not get to move the file
				// or remove the source's access. Finish what is pending.
				if len(f.Parents) > 0 && f.Parents[0] == sRoot {
					err := moveToDest(f)
					add(f, "earlier transfer completed", err)
					if err == nil {
						transferred = append(transferred, f)
					}
					continue
				}
				add(f, "unchanged (the target already owns it)", nil)
				continue
			}
			// Act as the owner when it is in the source's domain; otherwise as the source (if it can share).
			actor := ""
			switch {
			case owner != "" && sameDomain(owner, source):
				actor = owner
			case f.Capabilities.CanShare:
				actor = source
			}
			if actor == "" {
				add(f, "could not share with the target (external owner and the source cannot share)", fmt.Errorf("no permission to share"))
				continue
			}
			err := call(actor, "POST", d.url(permURL, noMail), map[string]string{"type": "user", "role": f.role(), "emailAddress": target})
			if err == nil && f.MimeType == mimeFolder {
				sharedFolders[f.ID] = true
			}
			add(f, "target added as "+f.role(), err)
		}
	}
	fmt.Println()

	// Remove the source's access to what was transferred. Top-down; on children the
	// permission is usually inherited and already gone, which is ignored.
	if o.RetainRole != "writer" {
		for _, f := range transferred {
			u := d.url("/files/"+url.PathEscape(f.ID)+"/permissions/"+url.PathEscape(sPerm), nil)
			if err := call(target, "DELETE", u, nil, withMaxRetries(3)); err != nil {
				if s := apiStatus(err); s != 404 && s != 403 {
					fmt.Printf("  warning: could not remove the source's access to %q: %v\n", f.Name, err)
				}
			}
		}
	}
	return rows, failed, nil
}
