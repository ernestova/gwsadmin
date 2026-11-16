package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Backup format (the tool's own; not compatible with other backup tools):
//
//	<dir>/backup.json             {"email": "...", "version": 1}
//	<dir>/index.jsonl             one JSON line per backed-up message
//	<dir>/YYYY/M/D/<id>.eml       RFC 822 message exactly as Gmail returns it
//	<dir>/restored-<target>.jsonl ids already restored into that target (resume)
//
// Paths inside index.jsonl always use forward slashes, so a backup made on one
// operating system can be restored from another.

type msgEntry struct {
	ID           string   `json:"id"`
	File         string   `json:"file"`
	InternalDate int64    `json:"internalDate"`
	Labels       []string `json:"labels"`
}

type backupMeta struct {
	Email   string `json:"email"`
	Version int    `json:"version"`
}

const gmailWorkers = 6

// Gmail groups the calls made against one mailbox.
type Gmail struct {
	c    *Client
	auth *Auth
	user string
}

func (g *Gmail) token(ctx context.Context) (string, error) {
	return g.auth.Token(ctx, g.user, gmailScopes...)
}

func (g *Gmail) url(path string, q url.Values) string {
	return g.c.URL(hostGmail, "/gmail/v1/users/me"+path, q)
}

type gmailLabel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

func (g *Gmail) listLabels(ctx context.Context) ([]gmailLabel, error) {
	tok, err := g.token(ctx)
	if err != nil {
		return nil, err
	}
	var out struct {
		Labels []gmailLabel `json:"labels"`
	}
	err = g.c.JSON(ctx, "GET", g.url("/labels", url.Values{"fields": {"labels(id,name,type)"}}), tok, nil, &out)
	return out.Labels, err
}

func readIndex(dir string) ([]msgEntry, error) {
	f, err := os.Open(filepath.Join(dir, "index.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []msgEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		var e msgEntry
		// A truncated line (interrupted write) is ignored: the message is downloaded again.
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.ID != "" {
			e.File = filepath.FromSlash(e.File)
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

type backupStats struct {
	Listed, Existing, Saved, Skipped, Failed int
}

// Backup backs the mailbox up incrementally: it only downloads messages that are not in
// the index yet. Chats are excluded (-is:chat); spam and trash are not listed by Gmail.
func (g *Gmail) Backup(ctx context.Context, dir string) (backupStats, error) {
	var st backupStats
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return st, err
	}
	metaPath := filepath.Join(dir, "backup.json")
	if data, err := os.ReadFile(metaPath); err == nil {
		var m backupMeta
		if json.Unmarshal(data, &m) == nil && !strings.EqualFold(m.Email, g.user) {
			return st, fmt.Errorf("folder %s holds the backup of %s, not of %s", dir, m.Email, g.user)
		}
	} else {
		data, _ := json.Marshal(backupMeta{Email: g.user, Version: 1})
		if err := os.WriteFile(metaPath, append(data, '\n'), 0o600); err != nil {
			return st, err
		}
	}

	existing, err := readIndex(dir)
	if err != nil {
		return st, err
	}
	have := map[string]bool{}
	for _, e := range existing {
		if _, err := os.Stat(filepath.Join(dir, e.File)); err == nil {
			have[e.ID] = true
		}
	}

	tokFn := func() (string, error) { return g.token(ctx) }
	var todo []string
	q := url.Values{"maxResults": {"500"}, "q": {"-is:chat"}, "fields": {"nextPageToken,messages/id"}}
	err = g.c.pages(ctx, hostGmail, "/gmail/v1/users/me/messages", q, tokFn, func(page json.RawMessage) error {
		var p struct {
			Messages []struct {
				ID string `json:"id"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		for _, m := range p.Messages {
			st.Listed++
			if have[m.ID] {
				st.Existing++
			} else {
				todo = append(todo, m.ID)
			}
		}
		fmt.Printf("\r  %d messages listed", st.Listed)
		return nil
	})
	fmt.Println()
	if err != nil {
		return st, fmt.Errorf("list messages: %w", err)
	}
	fmt.Printf("  %d already backed up, %d to back up\n", st.Existing, len(todo))
	if len(todo) == 0 {
		return st, nil
	}

	labels, err := g.listLabels(ctx)
	if err != nil {
		return st, fmt.Errorf("list labels: %w", err)
	}
	labelName := map[string]string{}
	for _, l := range labels {
		if l.Type == "system" {
			labelName[l.ID] = l.ID
		} else {
			labelName[l.ID] = l.Name
		}
	}

	idx, err := os.OpenFile(filepath.Join(dir, "index.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return st, err
	}
	defer idx.Close()

	var mu sync.Mutex // guards st, idx and the output
	var firstErr error
	jobs := make(chan string)
	var wg sync.WaitGroup
	done := 0
	for w := 0; w < gmailWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				entry, err := g.fetchMessage(ctx, dir, id, labelName)
				mu.Lock()
				done++
				switch {
				case err != nil && apiStatus(err) == 404:
					st.Skipped++ // deleted between listing and download
				case err != nil:
					st.Failed++
					if firstErr == nil {
						firstErr = fmt.Errorf("message %s: %w", id, err)
					}
					fmt.Fprintf(os.Stderr, "\n  ERROR message %s: %v\n", id, err)
				case entry == nil:
					st.Skipped++ // chat
				default:
					stored := *entry
					stored.File = filepath.ToSlash(stored.File)
					line, _ := json.Marshal(stored)
					if _, werr := idx.Write(append(line, '\n')); werr != nil && firstErr == nil {
						firstErr = werr
					}
					st.Saved++
				}
				fmt.Printf("\r  backed up %d of %d", done, len(todo))
				mu.Unlock()
			}
		}()
	}
	for _, id := range todo {
		if ctx.Err() != nil {
			break
		}
		jobs <- id
	}
	close(jobs)
	wg.Wait()
	fmt.Println()
	if err := idx.Sync(); err != nil && firstErr == nil {
		firstErr = err
	}
	if ctx.Err() != nil {
		return st, ctx.Err()
	}
	return st, firstErr
}

func decodeRaw(raw string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
}

// fetchMessage downloads a message in raw format and stores it. It returns nil when the
// message is skipped (chat).
func (g *Gmail) fetchMessage(ctx context.Context, dir, id string, labelName map[string]string) (*msgEntry, error) {
	tok, err := g.token(ctx)
	if err != nil {
		return nil, err
	}
	var m struct {
		ID           string   `json:"id"`
		LabelIDs     []string `json:"labelIds"`
		InternalDate string   `json:"internalDate"`
		Raw          string   `json:"raw"`
	}
	q := url.Values{"format": {"raw"}, "fields": {"id,labelIds,internalDate,raw"}}
	if err := g.c.JSON(ctx, "GET", g.url("/messages/"+url.PathEscape(id), q), tok, nil, &m); err != nil {
		return nil, err
	}
	var names []string
	for _, l := range m.LabelIDs {
		if l == "CHAT" || l == "CHATS" {
			return nil, nil
		}
		if n, ok := labelName[l]; ok {
			names = append(names, n)
		} else {
			// Label created after the map was loaded: keep the ID so it is not lost.
			names = append(names, l)
		}
	}
	body, err := decodeRaw(m.Raw)
	if err != nil {
		return nil, fmt.Errorf("invalid raw content: %w", err)
	}
	ms, _ := strconv.ParseInt(m.InternalDate, 10, 64)
	t := time.UnixMilli(ms).UTC()
	rel := filepath.Join(strconv.Itoa(t.Year()), strconv.Itoa(int(t.Month())), strconv.Itoa(t.Day()), id+".eml")
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return nil, err
	}
	tmp := full + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, full); err != nil {
		return nil, err
	}
	return &msgEntry{ID: id, File: rel, InternalDate: ms, Labels: names}, nil
}

// restoreLabels computes the target labels of a message: everything is nested under the
// prefix except UNREAD, which is kept as state. With a prefix, INBOX/SENT/etc. become user
// labels (historical mail does not land in the target's inbox) and CATEGORY_* labels are
// dropped (noise).
func restoreLabels(labels []string, prefix string) []string {
	var out []string
	for _, l := range labels {
		up := strings.ToUpper(l)
		switch {
		case up == "CHAT" || up == "CHATS":
			continue
		case up == "UNREAD":
			out = append(out, "UNREAD")
		case prefix == "":
			out = append(out, l)
		case strings.HasPrefix(up, "CATEGORY_"):
			continue
		default:
			out = append(out, prefix+"/"+l)
		}
	}
	if prefix != "" && len(out) == 0 {
		out = append(out, prefix)
	}
	return out
}

var gmailSystemLabels = map[string]bool{
	"INBOX": true, "SPAM": true, "TRASH": true, "UNREAD": true, "STARRED": true, "IMPORTANT": true,
	"SENT": true, "DRAFT": true, "CATEGORY_PERSONAL": true, "CATEGORY_SOCIAL": true,
	"CATEGORY_PROMOTIONS": true, "CATEGORY_UPDATES": true, "CATEGORY_FORUMS": true,
}

// labelResolver maps label names to IDs in the target mailbox, creating missing ones.
type labelResolver struct {
	g   *Gmail
	mu  sync.Mutex
	ids map[string]string // name -> id
}

func (r *labelResolver) load(ctx context.Context) error {
	labels, err := r.g.listLabels(ctx)
	if err != nil {
		return err
	}
	r.ids = map[string]string{}
	for _, l := range labels {
		if l.Type == "system" {
			r.ids[l.ID] = l.ID
		} else {
			r.ids[l.Name] = l.ID
		}
	}
	return nil
}

func (r *labelResolver) ensure(ctx context.Context, name string) (string, error) {
	if id, ok := r.ids[name]; ok {
		return id, nil
	}
	tok, err := r.g.token(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"id"`
	}
	err = r.g.c.JSON(ctx, "POST", r.g.url("/labels", url.Values{"fields": {"id"}}), tok, map[string]string{
		"name":                  name,
		"labelListVisibility":   "labelShow",
		"messageListVisibility": "show",
	}, &out)
	if apiStatus(err) == 409 {
		// It already exists (e.g. with different capitalization): reload the list.
		if lerr := r.load(ctx); lerr != nil {
			return "", lerr
		}
		for n, id := range r.ids {
			if strings.EqualFold(n, name) {
				r.ids[name] = id
				return id, nil
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("create label %q: %w", name, err)
	}
	r.ids[name] = out.ID
	return out.ID, nil
}

// resolve returns the label IDs, creating parent labels first.
func (r *labelResolver) resolve(ctx context.Context, names []string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for _, n := range names {
		if gmailSystemLabels[strings.ToUpper(n)] {
			ids = append(ids, strings.ToUpper(n))
			continue
		}
		parts := strings.Split(n, "/")
		var id string
		for i := 1; i <= len(parts); i++ {
			var err error
			if id, err = r.ensure(ctx, strings.Join(parts[:i], "/")); err != nil {
				return nil, err
			}
		}
		ids = append(ids, id)
	}
	return ids, nil
}

type restoreStats struct {
	Total, AlreadyDone, Restored, Missing, Failed int
}

func restoredPath(dir, target string) string {
	return filepath.Join(dir, "restored-"+strings.ToLower(target)+".jsonl")
}

// Restore imports the messages of a backup into g.user's mailbox. It is resumable and
// idempotent: every imported message is recorded in restored-<target>.jsonl and is not
// imported again. Per-message failures are returned in `failures` (id, file, error).
func (g *Gmail) Restore(ctx context.Context, dir, prefix string) (st restoreStats, failures [][]string, err error) {
	entries, err := readIndex(dir)
	if err != nil {
		return st, nil, err
	}
	if entries == nil {
		return st, nil, fmt.Errorf("no backup found in %s", dir)
	}
	// An id can appear twice if a backup was interrupted: deduplicate.
	seen := map[string]bool{}
	uniq := entries[:0]
	for _, e := range entries {
		if !seen[e.ID] {
			seen[e.ID] = true
			uniq = append(uniq, e)
		}
	}
	entries = uniq
	st.Total = len(entries)

	rpath := restoredPath(dir, g.user)
	done := map[string]bool{}
	if f, err := os.Open(rpath); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var r struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.ID != "" {
				done[r.ID] = true
			}
		}
		f.Close()
	}
	var todo []msgEntry
	for _, e := range entries {
		if done[e.ID] {
			st.AlreadyDone++
		} else {
			todo = append(todo, e)
		}
	}
	// Newest first.
	sort.SliceStable(todo, func(i, j int) bool { return todo[i].InternalDate > todo[j].InternalDate })
	fmt.Printf("  %d messages in the backup, %d already restored, %d to restore\n", st.Total, st.AlreadyDone, len(todo))
	if len(todo) == 0 {
		return st, nil, nil
	}

	res := &labelResolver{g: g}
	if err := res.load(ctx); err != nil {
		return st, nil, fmt.Errorf("list the target's labels: %w", err)
	}
	log, err := os.OpenFile(rpath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return st, nil, err
	}
	defer log.Close()

	var mu sync.Mutex
	var fatal error
	jobs := make(chan msgEntry)
	var wg sync.WaitGroup
	n := 0
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range jobs {
				newID, err := g.importMessage(ctx, dir, e, prefix, res)
				mu.Lock()
				n++
				switch {
				case errors.Is(err, os.ErrNotExist):
					st.Missing++
					failures = append(failures, []string{e.ID, e.File, "file not found in the backup"})
				case err != nil:
					st.Failed++
					failures = append(failures, []string{e.ID, e.File, err.Error()})
					// A 400 is a message Gmail rejects, so it is skipped; anything else
					// (permissions, exhausted quota) affects every message, so stop trying.
					if apiStatus(err) != 400 && fatal == nil {
						fatal = fmt.Errorf("message %s: %w", e.ID, err)
					}
				default:
					line, _ := json.Marshal(map[string]string{"id": e.ID, "newId": newID})
					if _, werr := log.Write(append(line, '\n')); werr != nil && fatal == nil {
						fatal = werr
					}
					st.Restored++
				}
				fmt.Printf("\r  restored %d of %d", n, len(todo))
				mu.Unlock()
			}
		}()
	}
	for _, e := range todo {
		mu.Lock()
		stop := fatal != nil || ctx.Err() != nil
		mu.Unlock()
		if stop {
			break
		}
		jobs <- e
	}
	close(jobs)
	wg.Wait()
	fmt.Println()
	if serr := log.Sync(); serr != nil && fatal == nil {
		fatal = serr
	}
	if ctx.Err() != nil {
		return st, failures, ctx.Err()
	}
	return st, failures, fatal
}

// importMessage uploads a message with users.messages.import (multipart upload).
func (g *Gmail) importMessage(ctx context.Context, dir string, e msgEntry, prefix string, res *labelResolver) (string, error) {
	path := filepath.Join(dir, e.File)
	if _, err := os.Stat(path); err != nil {
		return "", err
	}
	labelIDs, err := res.resolve(ctx, restoreLabels(e.Labels, prefix))
	if err != nil {
		return "", err
	}
	tok, err := g.token(ctx)
	if err != nil {
		return "", err
	}
	meta, _ := json.Marshal(map[string]any{"labelIds": labelIDs})
	boundary := "gwsadmin-" + randomSuffix(24)
	head := "--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + string(meta) +
		"\r\n--" + boundary + "\r\nContent-Type: message/rfc822\r\n\r\n"
	tail := "\r\n--" + boundary + "--\r\n"
	q := url.Values{"uploadType": {"multipart"}, "neverMarkSpam": {"true"}, "fields": {"id"}}
	u := g.c.URL(hostGmail, "/upload/gmail/v1/users/me/messages/import", q)
	data, err := g.c.do(ctx, &request{
		Method:      "POST",
		URL:         u,
		Token:       tok,
		ContentType: "multipart/related; boundary=" + boundary,
		Body: func() (io.Reader, error) {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			return io.MultiReader(strings.NewReader(head), bytes.NewReader(raw), strings.NewReader(tail)), nil
		},
	})
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(data, &out)
	return out.ID, nil
}

// ---- Settings inventory and forwarding ----

var gmailSettingsHeader = []string{"user", "setting", "value", "detail"}

// Settings reports the mailbox settings that matter when an account is offboarded:
// automatic forwarding, forwarding addresses, filters, send-as aliases, delegates and the
// vacation responder. It only reads. Nothing here is copied to the target: a filter, for
// instance, would start acting on the target's own incoming mail.
func (g *Gmail) Settings(ctx context.Context) (rows [][]string, warnings []string) {
	get := func(path string, out any) bool {
		tok, err := g.token(ctx)
		if err == nil {
			err = g.c.JSON(ctx, "GET", g.url("/settings/"+path, nil), tok, nil, out)
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", path, err))
			return false
		}
		return true
	}
	add := func(setting, value, detail string) { rows = append(rows, []string{g.user, setting, value, detail}) }
	onOff := func(b bool) string {
		if b {
			return "enabled"
		}
		return "disabled"
	}

	var af struct {
		Enabled      bool   `json:"enabled"`
		EmailAddress string `json:"emailAddress"`
		Disposition  string `json:"disposition"`
	}
	if get("autoForwarding", &af) {
		detail := ""
		if af.EmailAddress != "" {
			detail = "to=" + af.EmailAddress + " disposition=" + af.Disposition
		}
		add("auto-forwarding", onOff(af.Enabled), detail)
	}

	var fa struct {
		ForwardingAddresses []struct {
			ForwardingEmail    string `json:"forwardingEmail"`
			VerificationStatus string `json:"verificationStatus"`
		} `json:"forwardingAddresses"`
	}
	if get("forwardingAddresses", &fa) {
		for _, a := range fa.ForwardingAddresses {
			add("forwarding-address", a.ForwardingEmail, a.VerificationStatus)
		}
	}

	var fl struct {
		Filter []struct {
			ID       string `json:"id"`
			Criteria struct {
				From, To, Subject, Query, NegatedQuery string
				HasAttachment                          bool
			} `json:"criteria"`
			Action struct {
				AddLabelIDs    []string `json:"addLabelIds"`
				RemoveLabelIDs []string `json:"removeLabelIds"`
				Forward        string   `json:"forward"`
			} `json:"action"`
		} `json:"filter"`
	}
	if get("filters", &fl) && len(fl.Filter) > 0 {
		names := map[string]string{}
		if labels, err := g.listLabels(ctx); err == nil {
			for _, l := range labels {
				names[l.ID] = l.Name
			}
		}
		label := func(ids []string) string {
			out := make([]string, len(ids))
			for i, id := range ids {
				if out[i] = names[id]; out[i] == "" {
					out[i] = id
				}
			}
			return strings.Join(out, ",")
		}
		for _, f := range fl.Filter {
			var parts []string
			part := func(k, v string) {
				if v != "" {
					parts = append(parts, k+"="+v)
				}
			}
			part("from", f.Criteria.From)
			part("to", f.Criteria.To)
			part("subject", f.Criteria.Subject)
			part("query", f.Criteria.Query)
			part("negatedQuery", f.Criteria.NegatedQuery)
			if f.Criteria.HasAttachment {
				parts = append(parts, "hasAttachment")
			}
			parts = append(parts, "=>")
			part("forward", f.Action.Forward)
			part("addLabels", label(f.Action.AddLabelIDs))
			part("removeLabels", label(f.Action.RemoveLabelIDs))
			value := "filter"
			if f.Action.Forward != "" {
				value = "filter (forwards mail)"
			}
			add(value, f.ID, strings.Join(parts, " "))
		}
	}

	var sa struct {
		SendAs []struct {
			SendAsEmail    string `json:"sendAsEmail"`
			ReplyToAddress string `json:"replyToAddress"`
			IsPrimary      bool   `json:"isPrimary"`
			IsDefault      bool   `json:"isDefault"`
			TreatAsAlias   bool   `json:"treatAsAlias"`
		} `json:"sendAs"`
	}
	if get("sendAs", &sa) {
		for _, s := range sa.SendAs {
			detail := "primary=" + strconv.FormatBool(s.IsPrimary) + " default=" + strconv.FormatBool(s.IsDefault)
			if s.ReplyToAddress != "" {
				detail += " replyTo=" + s.ReplyToAddress
			}
			add("send-as", s.SendAsEmail, detail)
		}
	}

	var dl struct {
		Delegates []struct {
			DelegateEmail      string `json:"delegateEmail"`
			VerificationStatus string `json:"verificationStatus"`
		} `json:"delegates"`
	}
	if get("delegates", &dl) {
		for _, d := range dl.Delegates {
			add("delegate", d.DelegateEmail, d.VerificationStatus)
		}
	}

	var va struct {
		EnableAutoReply bool   `json:"enableAutoReply"`
		ResponseSubject string `json:"responseSubject"`
	}
	if get("vacation", &va) {
		add("vacation-responder", onOff(va.EnableAutoReply), va.ResponseSubject)
	}
	return rows, warnings
}

// SetForwarding makes the mailbox forward all new mail to `target`, keeping a copy in the
// inbox. It registers the forwarding address first; for an address in the same Workspace
// account Google accepts it without a confirmation email.
func (g *Gmail) SetForwarding(ctx context.Context, target string) error {
	tok, err := g.auth.Token(ctx, g.user, scopeGmailSharing)
	if err != nil {
		return err
	}
	var addr struct {
		VerificationStatus string `json:"verificationStatus"`
	}
	err = g.c.JSON(ctx, "POST", g.url("/settings/forwardingAddresses", nil), tok, map[string]string{"forwardingEmail": target}, &addr)
	if err != nil && apiStatus(err) != 409 {
		return fmt.Errorf("register forwarding address: %w", err)
	}
	if err == nil && addr.VerificationStatus != "" && addr.VerificationStatus != "accepted" {
		return fmt.Errorf("forwarding address %s is %q: the target must accept the confirmation email, then run again", target, addr.VerificationStatus)
	}
	err = g.c.JSON(ctx, "PUT", g.url("/settings/autoForwarding", nil), tok,
		map[string]any{"enabled": true, "emailAddress": target, "disposition": "leaveInInbox"}, nil)
	if err != nil {
		return fmt.Errorf("enable auto-forwarding: %w", err)
	}
	return nil
}
