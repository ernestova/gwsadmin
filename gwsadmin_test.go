package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tAdmin  = "admin@example.com"
	tSource = "ana@example.com"
	tTarget = "luis@example.com"
)

type fakeMsg struct {
	id     string
	labels []string
	body   string
}

type imported struct {
	Labels []string
	Body   string
}

// fakeGoogle simulates the Google APIs the CLI uses. The access token it issues is
// "tok:<user>", so every handler knows who is being impersonated.
type fakeGoogle struct {
	t    *testing.T
	pub  *rsa.PublicKey
	priv *rsa.PrivateKey

	mu                sync.Mutex
	deniedScopes      map[string]bool
	mutations         []string // "<actor> <METHOD> <path>?<query>"
	msgs              []fakeMsg
	imports           []imported
	targetLabels      map[string]string // name -> id
	destFolder        bool
	calTransferErr    bool
	flaky429          int
	extraFiles        []map[string]any
	issuedScopes      []string
	groupConflict     bool
	signJwtDenied     int // signJwt calls to refuse first, like a grant that has not applied yet
	groupsForbidden   bool
	uploads           map[string][]byte // resumable upload sessions: content received so far
	uploadMeta        []map[string]any  // metadata of each upload session opened
	uploadFlaky       int               // chunk PUTs to answer 503 after keeping half of the chunk
	archiveFile       string            // ID of the mail backup already in Drive, if any
	targetDriveRole   string            // role the target already has on the shared drive SD1, if any
	aliasConflicts    int               // alias POSTs answered 409 first, like an address not released yet
	deleteFails       bool              // refuse to delete users
	aliases           []string          // "<user> <alias>" added
	transfers         []map[string]any  // bodies of the data transfers requested
	transferPolls     int               // GETs answered "inProgress" before "completed"
	transferStatus    string            // final status; default "completed"
	transferInsert5xx bool              // answer the insert with a retryable error
	deniedPerms       map[string]bool
}

func (f *fakeGoogle) log(actor string, r *http.Request) {
	s := actor + " " + r.Method + " " + strings.TrimPrefix(r.URL.Path, "/")
	if r.URL.RawQuery != "" {
		s += "?" + r.URL.RawQuery
	}
	f.mutations = append(f.mutations, s)
}

func (f *fakeGoogle) has(sub string) bool {
	for _, m := range f.mutations {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, status int, reason, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": msg, "errors": []map[string]string{{"reason": reason}}}})
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	q := r.URL.Query()

	if p == "/oauth2.googleapis.com/token" {
		f.token(w, r)
		return
	}
	if p == "/oauth2.googleapis.com/tokeninfo" {
		writeJSON(w, 200, map[string]string{"email": "gcp-admin@example.com"})
		return
	}
	if strings.HasPrefix(p, "/www.googleapis.com/upload/drive/v3/session/") {
		id := strings.TrimPrefix(p, "/www.googleapis.com/upload/drive/v3/session/")
		have := f.uploads[id]
		var from, to, total int64
		rng := r.Header.Get("Content-Range")
		if _, err := fmt.Sscanf(rng, "bytes %d-%d/%d", &from, &to, &total); err == nil {
			data, _ := io.ReadAll(r.Body)
			if from != int64(len(have)) || int64(len(data)) != to-from+1 {
				apiErr(w, 400, "badRequest", "chunk out of order: "+rng)
				return
			}
			if f.uploadFlaky > 0 {
				f.uploadFlaky--
				f.uploads[id] = append(have, data[:len(data)/2]...)
				apiErr(w, 503, "backendError", "try again")
				return
			}
			have = append(have, data...)
			f.uploads[id] = have
		} else if _, err := fmt.Sscanf(rng, "bytes */%d", &total); err != nil {
			apiErr(w, 400, "badRequest", "bad Content-Range: "+rng)
			return
		}
		if int64(len(have)) == total {
			f.archiveFile = "Z" + id
			writeJSON(w, 200, map[string]string{"id": f.archiveFile})
			return
		}
		if len(have) > 0 {
			w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(have)-1))
		}
		w.WriteHeader(308)
		return
	}
	actor := strings.TrimPrefix(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "tok:")
	if actor == "" {
		apiErr(w, 401, "authError", "no token")
		return
	}
	if r.Method != "GET" {
		f.log(actor, r)
	}
	var body map[string]any
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}

	switch {
	// ---- Directory ----
	case strings.HasPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/") && strings.HasSuffix(p, "/aliases") && r.Method == "POST":
		if f.aliasConflicts > 0 {
			f.aliasConflicts--
			apiErr(w, 409, "duplicate", "Entity already exists.")
			return
		}
		user := strings.TrimSuffix(strings.TrimPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/"), "/aliases")
		f.aliases = append(f.aliases, user+" "+fmt.Sprint(body["alias"]))
		writeJSON(w, 200, map[string]any{"alias": body["alias"]})
	case strings.HasPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/") && r.Method == "PATCH":
		writeJSON(w, 200, map[string]any{"suspended": body["suspended"]})
	case strings.HasPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/") && r.Method == "DELETE":
		if f.deleteFails {
			apiErr(w, 403, "forbidden", "Not Authorized to access this resource/api")
			return
		}
		w.WriteHeader(204)
	case strings.HasPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/"):
		if actor != tAdmin {
			apiErr(w, 403, "forbidden", "not an admin")
			return
		}
		email := strings.TrimPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/")
		switch email {
		case tSource:
			writeJSON(w, 200, map[string]any{"id": "1001", "primaryEmail": email, "customerId": "C01", "orgUnitPath": "/Sales", "aliases": []string{"ana.alias@example.com"}})
		case tTarget, "luis@example.org":
			writeJSON(w, 200, map[string]any{"id": "1002", "primaryEmail": email, "customerId": "C01", "orgUnitPath": "/"})
		case tAdmin:
			writeJSON(w, 200, map[string]any{"primaryEmail": email, "customerId": "C01", "isAdmin": true})
		case "ana.alias@example.com":
			writeJSON(w, 200, map[string]any{"primaryEmail": tSource, "customerId": "C01"})
		case "eve@example.net":
			writeJSON(w, 200, map[string]any{"primaryEmail": email, "customerId": "C99"})
		default:
			apiErr(w, 404, "notFound", "Resource Not Found: userKey")
		}
	case p == "/admin.googleapis.com/admin/directory/v1/groups":
		if f.groupsForbidden {
			apiErr(w, 403, "forbidden", "Not Authorized to access this resource/api")
			return
		}
		if actor != tAdmin || q.Get("userKey") != tSource {
			apiErr(w, 403, "forbidden", "not an admin")
			return
		}
		writeJSON(w, 200, map[string]any{"groups": []map[string]string{{"id": "G1", "email": "team@example.com", "name": "Team", "directMembersCount": "3"}}})
	case p == "/admin.googleapis.com/admin/directory/v1/groups/G1/members/"+tSource:
		writeJSON(w, 200, map[string]string{"role": "OWNER"})
	case p == "/admin.googleapis.com/admin/directory/v1/groups/G1/members" && r.Method == "POST":
		if f.groupConflict {
			apiErr(w, 409, "duplicate", "Member already exists.")
			return
		}
		writeJSON(w, 200, map[string]string{"id": "m1"})

	// ---- Data transfer ----
	case strings.HasPrefix(p, "/admin.googleapis.com/admin/datatransfer/v1/"):
		if actor != tAdmin {
			apiErr(w, 403, "forbidden", "not an admin")
			return
		}
		rest := strings.TrimPrefix(p, "/admin.googleapis.com/admin/datatransfer/v1/")
		switch {
		case rest == "applications" && q.Get("customerId") == "C01":
			writeJSON(w, 200, map[string]any{"applications": []map[string]any{
				{"id": "435070579839", "name": "Calendar"},
				{"id": "55656082996", "name": "Drive and Docs"},
			}})
		case rest == "transfers" && r.Method == "POST":
			f.transfers = append(f.transfers, body)
			if f.transferInsert5xx {
				apiErr(w, 503, "backendError", "try again")
				return
			}
			body["id"] = fmt.Sprintf("T%d", len(f.transfers))
			body["overallTransferStatusCode"] = "inProgress"
			body["requestTime"] = "2026-01-01T00:00:00.000Z"
			writeJSON(w, 200, body)
		case strings.HasPrefix(rest, "transfers/") && r.Method == "GET":
			status := "inProgress"
			if f.transferPolls > 0 {
				f.transferPolls--
			} else if status = f.transferStatus; status == "" {
				status = "completed"
			}
			writeJSON(w, 200, map[string]any{"id": strings.TrimPrefix(rest, "transfers/"), "overallTransferStatusCode": status})
		default:
			apiErr(w, 404, "notFound", "unknown data transfer call")
		}

	// ---- Licensing ----
	case strings.HasPrefix(p, "/licensing.googleapis.com/apps/licensing/v1/product/"):
		if actor != tAdmin || q.Get("customerId") != "C01" {
			apiErr(w, 403, "forbidden", "not an admin")
			return
		}
		if p != "/licensing.googleapis.com/apps/licensing/v1/product/Google-Apps/users" {
			apiErr(w, 404, "notFound", "product not found")
			return
		}
		writeJSON(w, 200, map[string]any{"items": []map[string]string{
			{"userId": "Ana@example.com", "productId": "Google-Apps", "productName": "Google Workspace", "skuId": "1010020025", "skuName": "Google Workspace Business Plus"},
			{"userId": "someone@example.com", "productId": "Google-Apps", "productName": "Google Workspace", "skuId": "1010020025", "skuName": "Google Workspace Business Plus"},
		}})

	// ---- Gmail ----
	case p == "/gmail.googleapis.com/gmail/v1/users/me/messages":
		if f.flaky429 > 0 {
			f.flaky429--
			apiErr(w, 429, "rateLimitExceeded", "slow down")
			return
		}
		// Two pages, to exercise pagination.
		half := (len(f.msgs) + 1) / 2
		page, next := f.msgs[:half], "p2"
		if q.Get("pageToken") == "p2" {
			page, next = f.msgs[half:], ""
		}
		var ids []map[string]string
		for _, m := range page {
			ids = append(ids, map[string]string{"id": m.id})
		}
		writeJSON(w, 200, map[string]any{"messages": ids, "nextPageToken": next})
	case strings.HasPrefix(p, "/gmail.googleapis.com/gmail/v1/users/me/messages/"):
		id := strings.TrimPrefix(p, "/gmail.googleapis.com/gmail/v1/users/me/messages/")
		for _, m := range f.msgs {
			if m.id == id {
				writeJSON(w, 200, map[string]any{"id": id, "labelIds": m.labels, "internalDate": "1700000000000",
					"raw": base64.URLEncoding.EncodeToString([]byte(m.body))})
				return
			}
		}
		apiErr(w, 404, "notFound", "not found")
	case strings.HasPrefix(p, "/gmail.googleapis.com/gmail/v1/users/me/settings/"):
		switch strings.TrimPrefix(p, "/gmail.googleapis.com/gmail/v1/users/me/settings/") + " " + r.Method {
		case "autoForwarding GET":
			writeJSON(w, 200, map[string]any{"enabled": false})
		case "autoForwarding PUT":
			writeJSON(w, 200, body)
		case "forwardingAddresses GET":
			writeJSON(w, 200, map[string]any{})
		case "forwardingAddresses POST":
			writeJSON(w, 200, map[string]any{"forwardingEmail": body["forwardingEmail"], "verificationStatus": "accepted"})
		case "filters GET":
			writeJSON(w, 200, map[string]any{"filter": []map[string]any{
				{"id": "f1", "criteria": map[string]string{"from": "boss@example.com"}, "action": map[string]any{"forward": "ext@example.net", "addLabelIds": []string{"Label_1"}}},
				{"id": "f2", "criteria": map[string]string{"subject": "invoice"}, "action": map[string]any{"removeLabelIds": []string{"INBOX"}}},
			}})
		case "sendAs GET":
			writeJSON(w, 200, map[string]any{"sendAs": []map[string]any{{"sendAsEmail": actor, "isPrimary": true, "isDefault": true}}})
		case "delegates GET":
			writeJSON(w, 200, map[string]any{"delegates": []map[string]string{{"delegateEmail": "assistant@example.com", "verificationStatus": "accepted"}}})
		case "vacation GET":
			writeJSON(w, 200, map[string]any{"enableAutoReply": false})
		default:
			f.t.Errorf("unexpected settings request: %s %s", r.Method, r.URL)
			apiErr(w, 404, "notFound", "not simulated")
		}
	case p == "/gmail.googleapis.com/gmail/v1/users/me/labels" && r.Method == "GET":
		labels := []map[string]string{{"id": "INBOX", "name": "INBOX", "type": "system"}, {"id": "UNREAD", "name": "UNREAD", "type": "system"}}
		if actor == tSource {
			labels = append(labels, map[string]string{"id": "Label_1", "name": "Clients/ACME", "type": "user"})
		} else {
			for n, id := range f.targetLabels {
				labels = append(labels, map[string]string{"id": id, "name": n, "type": "user"})
			}
		}
		writeJSON(w, 200, map[string]any{"labels": labels})
	case p == "/gmail.googleapis.com/gmail/v1/users/me/labels" && r.Method == "POST":
		name, _ := body["name"].(string)
		if _, ok := f.targetLabels[name]; ok {
			apiErr(w, 409, "aborted", "Label name exists or conflicts")
			return
		}
		f.targetLabels[name] = "L:" + name
		writeJSON(w, 200, map[string]string{"id": "L:" + name})
	case p == "/gmail.googleapis.com/upload/gmail/v1/users/me/messages/import":
		if actor != tTarget || q.Get("uploadType") != "multipart" || q.Get("neverMarkSpam") != "true" {
			apiErr(w, 400, "invalidArgument", "malformed import")
			return
		}
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			apiErr(w, 400, "invalidArgument", err.Error())
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		var imp imported
		for i := 0; ; i++ {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				apiErr(w, 400, "invalidArgument", err.Error())
				return
			}
			data, _ := io.ReadAll(part)
			if i == 0 {
				var meta struct {
					LabelIDs []string `json:"labelIds"`
				}
				_ = json.Unmarshal(data, &meta)
				imp.Labels = meta.LabelIDs
			} else {
				imp.Body = string(data)
			}
		}
		f.imports = append(f.imports, imp)
		writeJSON(w, 200, map[string]string{"id": fmt.Sprintf("new%d", len(f.imports))})

	// ---- Drive uploads (resumable) ----
	case strings.HasPrefix(p, "/www.googleapis.com/upload/drive/v3/files") && q.Get("uploadType") == "resumable":
		if f.uploads == nil {
			f.uploads = map[string][]byte{}
		}
		id := fmt.Sprintf("S%d", len(f.uploadMeta)+1)
		f.uploads[id] = []byte{}
		body["_method"], body["_path"], body["_actor"] = r.Method, p, actor
		f.uploadMeta = append(f.uploadMeta, body)
		w.Header().Set("Location", "http://"+r.Host+"/www.googleapis.com/upload/drive/v3/session/"+id)
		w.WriteHeader(200)
	case p == "/www.googleapis.com/drive/v3/files" && r.Method == "GET" && strings.Contains(q.Get("q"), "gwsadminMailBackup"):
		files := []map[string]string{}
		if f.archiveFile != "" {
			files = append(files, map[string]string{"id": f.archiveFile})
		}
		writeJSON(w, 200, map[string]any{"files": files})

	// ---- Drive ----
	case p == "/www.googleapis.com/drive/v3/drives":
		writeJSON(w, 200, map[string]any{"drives": []map[string]string{{"id": "SD1", "name": "Finance", "createdTime": "2024-01-01T00:00:00Z"}}})
	case p == "/www.googleapis.com/drive/v3/files/SD1/permissions" && r.Method == "GET":
		perms := []map[string]string{
			{"id": "pA", "type": "user", "role": "organizer", "emailAddress": "Ana@example.com"},
			{"id": "pG", "type": "group", "role": "reader", "emailAddress": "everyone@example.com"},
		}
		if f.targetDriveRole != "" {
			perms = append(perms, map[string]string{"id": "pL", "type": "user", "role": f.targetDriveRole, "emailAddress": tTarget})
		}
		writeJSON(w, 200, map[string]any{"permissions": perms})
	case strings.HasPrefix(p, "/www.googleapis.com/drive/v3/files/SD1/permissions/") && (r.Method == "DELETE" || r.Method == "PATCH"):
		if actor != tAdmin || q.Get("useDomainAdminAccess") != "true" {
			apiErr(w, 403, "forbidden", "not an admin")
			return
		}
		writeJSON(w, 200, map[string]string{"id": "x"})
	case strings.HasPrefix(p, "/www.googleapis.com/calendar/v3/calendars/primary/events/") && r.Method == "DELETE":
		w.WriteHeader(204)
	case p == "/admin.googleapis.com/admin/directory/v1/groups/G1/members/"+tTarget && r.Method == "PATCH":
		writeJSON(w, 200, map[string]string{"role": "OWNER"})
	case p == "/www.googleapis.com/drive/v3/about":
		id := map[string]string{tSource: "pA", tTarget: "pL"}[actor]
		writeJSON(w, 200, map[string]any{"user": map[string]string{"permissionId": id}, "storageQuota": map[string]string{"usageInDrive": "10"}})
	case p == "/www.googleapis.com/drive/v3/files/root":
		writeJSON(w, 200, map[string]string{"id": map[string]string{tSource: "rootA", tTarget: "rootL"}[actor]})
	case p == "/www.googleapis.com/drive/v3/files" && r.Method == "GET":
		if strings.Contains(q.Get("q"), "in owners") {
			files := []map[string]string{}
			if f.destFolder {
				files = append(files, map[string]string{"id": "DEST"})
			}
			writeJSON(w, 200, map[string]any{"files": files})
			return
		}
		own := []map[string]string{{"emailAddress": tSource}}
		writeJSON(w, 200, map[string]any{"files": append([]map[string]any{
			// D1 comes before its folder to check the top-down ordering.
			{"id": "D1", "name": "child.doc", "mimeType": "application/vnd.google-apps.document", "parents": []string{"F1"}, "ownedByMe": true, "owners": own},
			{"id": "F1", "name": "Projects", "mimeType": mimeFolder, "parents": []string{"rootA"}, "ownedByMe": true, "owners": own},
			{"id": "D2", "name": "already-shared.doc", "mimeType": "application/pdf", "parents": []string{"rootA"}, "ownedByMe": true, "owners": own,
				"permissions": []map[string]string{{"id": "pL", "role": "reader"}}},
			{"id": "S1", "name": "shortcut", "mimeType": mimeShortcut, "parents": []string{"rootA"}, "ownedByMe": true, "owners": own,
				"shortcutDetails": map[string]string{"targetId": "X9"}},
			{"id": "H1", "name": "from-bob.doc", "mimeType": "application/pdf", "owners": []map[string]string{{"emailAddress": "bob@example.com"}},
				"capabilities": map[string]bool{"canEdit": true}},
			{"id": "E1", "name": "external.doc", "mimeType": "application/pdf", "owners": []map[string]string{{"emailAddress": "ext@example.net"}}},
		}, f.extraFiles...)})
	case p == "/www.googleapis.com/drive/v3/files" && r.Method == "POST":
		if body["mimeType"] == mimeFolder {
			f.destFolder = true
			writeJSON(w, 200, map[string]string{"id": "DEST"})
			return
		}
		writeJSON(w, 200, map[string]string{"id": "SC1"})
	case strings.HasPrefix(p, "/www.googleapis.com/drive/v3/files/"):
		writeJSON(w, 200, map[string]string{"id": "x"})

	// ---- Calendar ----
	case p == "/www.googleapis.com/calendar/v3/users/me/calendarList" && r.Method == "GET":
		writeJSON(w, 200, map[string]any{"items": []map[string]any{
			{"id": tSource, "summary": "Ana", "accessRole": "owner", "primary": true},
			{"id": "sec1@group.calendar.google.com", "summary": "Team", "accessRole": "owner", "dataOwner": tSource},
			{"id": "es.mexican#holiday@group.v.calendar.google.com", "summary": "Holidays", "accessRole": "reader"},
		}})
	case p == "/www.googleapis.com/calendar/v3/users/me/calendarList":
		writeJSON(w, 200, map[string]string{"id": "x"})
	case p == "/www.googleapis.com/calendar/v3/calendars/primary/events":
		writeJSON(w, 200, map[string]any{"items": []map[string]any{
			{"id": "ev1", "summary": "Weekly sync", "status": "confirmed", "start": map[string]string{"dateTime": "2030-01-01T10:00:00Z"},
				"end": map[string]string{"dateTime": "2030-01-01T11:00:00Z"}, "organizer": map[string]any{"email": tSource, "self": true},
				"attendees": []map[string]string{{"email": "a@example.com"}, {"email": "b@example.com"}}, "recurrence": []string{"RRULE:FREQ=WEEKLY"}},
		}})
	case strings.HasSuffix(p, "/transferOwnership"):
		if f.calTransferErr {
			apiErr(w, 403, "forbidden", "missing the Manage Calendars privilege")
			return
		}
		writeJSON(w, 200, map[string]string{})
	case strings.HasSuffix(p, "/acl"):
		writeJSON(w, 200, map[string]string{"id": "user:" + tTarget})

	// ---- Provisioning ----
	case p == "/cloudresourcemanager.googleapis.com/v3/organizations:search":
		writeJSON(w, 200, map[string]any{"organizations": []map[string]string{{"name": "organizations/1", "displayName": "example.com"}}})
	case strings.HasSuffix(p, ":testIamPermissions"):
		var got []string
		perms, _ := body["permissions"].([]any)
		for _, x := range perms {
			if s, _ := x.(string); !f.deniedPerms[s] {
				got = append(got, s)
			}
		}
		writeJSON(w, 200, map[string]any{"permissions": got})
	case p == "/cloudresourcemanager.googleapis.com/v3/projects/my-project":
		apiErr(w, 403, "forbidden", "not found or no access")
	case p == "/cloudresourcemanager.googleapis.com/v3/projects":
		writeJSON(w, 200, map[string]string{"name": "operations/cp.1"})
	case p == "/cloudresourcemanager.googleapis.com/v3/operations/cp.1":
		writeJSON(w, 200, map[string]bool{"done": true})
	case p == "/serviceusage.googleapis.com/v1/projects/my-project/services:batchEnable":
		writeJSON(w, 200, map[string]string{"name": "operations/acat.1"})
	case p == "/serviceusage.googleapis.com/v1/operations/acat.1":
		writeJSON(w, 200, map[string]bool{"done": true})
	case p == "/iam.googleapis.com/v1/projects/my-project/serviceAccounts":
		writeJSON(w, 200, map[string]string{"email": "gwsadmin@my-project.iam.gserviceaccount.com", "uniqueId": "1234567890"})
	case strings.HasSuffix(p, ":getIamPolicy"):
		writeJSON(w, 200, map[string]any{"etag": "abc", "bindings": []map[string]any{{"role": "roles/x", "members": []string{"user:z@example.com"}}}})
	case strings.HasSuffix(p, ":setIamPolicy"):
		pol, _ := json.Marshal(body["policy"])
		if !strings.Contains(string(pol), `"roles/iam.serviceAccountTokenCreator","members":["user:gcp-admin@example.com"]`) && !strings.Contains(string(pol), `"members":["user:gcp-admin@example.com"],"role":"roles/iam.serviceAccountTokenCreator"`) {
			f.t.Errorf("unexpected policy: %s", pol)
		}
		if !strings.Contains(string(pol), "roles/x") || !strings.Contains(string(pol), `"etag":"abc"`) {
			f.t.Errorf("setIamPolicy lost the existing bindings or etag: %s", pol)
		}
		writeJSON(w, 200, body["policy"])
	case strings.HasPrefix(p, "/iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/") && strings.HasSuffix(p, ":signJwt"):
		if f.signJwtDenied > 0 {
			f.signJwtDenied--
			apiErr(w, 403, "forbidden", "Permission iam.serviceAccounts.signJwt denied")
			return
		}
		// Sign the way IAM Credentials would, with the key Google holds.
		if actor != "gcp-admin@example.com" {
			apiErr(w, 403, "forbidden", "missing roles/iam.serviceAccountTokenCreator")
			return
		}
		payload, _ := body["payload"].(string)
		input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
		sum := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, f.priv, crypto.SHA256, sum[:])
		writeJSON(w, 200, map[string]string{"signedJwt": input + "." + base64.RawURLEncoding.EncodeToString(sig)})
	case strings.HasSuffix(p, "/keys"):
		writeJSON(w, 200, map[string]string{"privateKeyData": base64.StdEncoding.EncodeToString([]byte(`{"private_key":"x"}`))})

	default:
		f.t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		apiErr(w, 404, "notFound", "route not simulated")
	}
}

// token verifies the JWT signature with the service account's public key.
func (f *fakeGoogle) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	parts := strings.Split(r.Form.Get("assertion"), ".")
	if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig) != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
		return
	}
	var claims struct {
		Iss, Sub, Scope, Aud string
		Exp, Iat             int64
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(raw, &claims)
	if claims.Aud != "https://oauth2.googleapis.com/token" || claims.Iss != "sa@p.iam.gserviceaccount.com" || claims.Exp-claims.Iat != 3600 {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "invalid claims"})
		return
	}
	// Like Google, refuse a token for an address that is not a user of the account.
	switch claims.Sub {
	case tAdmin, tSource, tTarget, "luis@example.org", "bob@example.com":
	default:
		writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "Invalid email or User ID"})
		return
	}
	for _, s := range strings.Fields(claims.Scope) {
		if f.deniedScopes[s] {
			writeJSON(w, 401, map[string]string{"error": "unauthorized_client", "error_description": "Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested."})
			return
		}
		f.issuedScopes = append(f.issuedScopes, s)
	}
	writeJSON(w, 200, map[string]any{"access_token": "tok:" + claims.Sub, "expires_in": 3600, "token_type": "Bearer"})
}

func newFake(t *testing.T) (*fakeGoogle, *Client, *Config) {
	t.Helper()
	sleep = func(time.Duration) {}
	findGcloud = func() string { return "" }
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyJSON, _ := json.Marshal(map[string]string{
		"private_key_id": "kid1",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "sa.json")
	if err := os.WriteFile(keyFile, keyJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeGoogle{
		t: t, pub: &key.PublicKey, priv: key, deniedScopes: map[string]bool{}, deniedPerms: map[string]bool{}, targetLabels: map[string]string{},
		msgs: []fakeMsg{
			{"m1", []string{"INBOX", "UNREAD", "Label_1"}, "Subject: one\r\n\r\nhello\r\n"},
			{"m2", []string{"SENT", "CATEGORY_UPDATES"}, "Subject: two\r\n\r\nbye\r\n"},
			{"m3", []string{"CHAT"}, "chat"},
		},
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := &Client{HTTP: srv.Client(), Override: srv.URL, MaxRetries: 4}
	cfg := &Config{ProjectID: "p", SAEmail: "sa@p.iam.gserviceaccount.com", SAClientID: "1234567890", AdminEmail: tAdmin, AuthMode: "key", KeyFile: keyFile}
	return f, c, cfg
}

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestOffboardPlanIsReadOnly(t *testing.T) {
	f, c, cfg := newFake(t)
	dir := t.TempDir()
	err := runOffboard(context.Background(), c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "plan", Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.mutations) != 0 {
		t.Fatalf("the plan made changes: %v", f.mutations)
	}
	sd := readCSV(t, filepath.Join(dir, "reports", "shared-drives.csv"))
	if len(sd) != 2 || sd[1][1] != "SD1" || sd[1][5] != "organizer" {
		t.Errorf("unexpected shared-drives.csv: %v", sd)
	}
	cals := readCSV(t, filepath.Join(dir, "reports", "calendars.csv"))
	if len(cals) != 3 || cals[1][5] != "true" || cals[2][5] != "false" {
		t.Errorf("unexpected calendars.csv: %v", cals)
	}
	ev := readCSV(t, filepath.Join(dir, "reports", "future-events.csv"))
	if len(ev) != 2 || ev[1][7] != "true" || ev[1][8] != "2" || ev[1][9] != "true" {
		t.Errorf("unexpected future-events.csv: %v", ev)
	}
	prev := readCSV(t, filepath.Join(dir, "reports", "drive-preview.csv"))
	if len(prev) != 7 {
		t.Fatalf("drive-preview.csv: %d rows", len(prev))
	}
	pos := map[string]int{}
	role := map[string]string{}
	for i, r := range prev {
		pos[r[3]], role[r[3]] = i, r[5]
	}
	if pos["F1"] > pos["D1"] {
		t.Error("the folder must come before its contents")
	}
	if role["F1"] != "owner" || role["H1"] != "writer" || role["E1"] != "reader" {
		t.Errorf("unexpected roles: %v", role)
	}
	groups := readCSV(t, filepath.Join(dir, "reports", "groups.csv"))
	if len(groups) != 2 || groups[1][1] != "team@example.com" || groups[1][4] != "OWNER" {
		t.Errorf("unexpected groups.csv: %v", groups)
	}
	lic := readCSV(t, filepath.Join(dir, "reports", "licenses.csv"))
	if len(lic) != 2 || lic[1][4] != "Google Workspace Business Plus" {
		t.Errorf("unexpected licenses.csv: %v", lic)
	}
	settings := map[string]string{}
	for _, r := range readCSV(t, filepath.Join(dir, "reports", "gmail-settings.csv"))[1:] {
		settings[r[1]+"|"+r[2]] = r[3]
	}
	if got := settings["filter (forwards mail)|f1"]; got != "from=boss@example.com => forward=ext@example.net addLabels=Clients/ACME" {
		t.Errorf("forwarding filter: %q (%v)", got, settings)
	}
	for _, want := range []string{"auto-forwarding|disabled", "filter|f2", "delegate|assistant@example.com", "send-as|" + tSource, "vacation-responder|disabled"} {
		if _, ok := settings[want]; !ok {
			t.Errorf("gmail-settings.csv lacks %s: %v", want, settings)
		}
	}
	acct := readCSV(t, filepath.Join(dir, "reports", "account.csv"))
	if len(acct) != 3 || acct[1][1] != "/Sales" || acct[1][6] != "ana.alias@example.com" {
		t.Errorf("unexpected account.csv: %v", acct)
	}
	// The plan must not request scopes beyond the declared ones.
	for _, s := range f.issuedScopes {
		ok := false
		for _, a := range allScopes() {
			ok = ok || a == s
		}
		if !ok {
			t.Errorf("undeclared scope: %s", s)
		}
	}
}

func TestOffboardExecuteAndDelta(t *testing.T) {
	f, c, cfg := newFake(t)
	dir := t.TempDir()
	o := offboardOpts{Source: tSource, Target: tTarget, Mode: "execute", Dir: dir, Yes: true}
	// E1 (external owner, the source cannot share) must surface as a partial error.
	if err := runOffboard(context.Background(), c, cfg, o); !errors.Is(err, errPartial) {
		t.Fatalf("expected errPartial, got: %v", err)
	}

	// Gmail: 2 messages (the chat is skipped), with labels nested under the prefix.
	if len(f.imports) != 2 {
		t.Fatalf("imports: %d", len(f.imports))
	}
	byBody := map[string][]string{}
	for _, im := range f.imports {
		l := append([]string(nil), im.Labels...)
		sort.Strings(l)
		byBody[im.Body] = l
	}
	want1 := []string{"L:Offboarded/ana/Clients/ACME", "L:Offboarded/ana/INBOX", "UNREAD"}
	if got := byBody["Subject: one\r\n\r\nhello\r\n"]; !reflect.DeepEqual(got, want1) {
		t.Errorf("labels of m1: %v", got)
	}
	if got := byBody["Subject: two\r\n\r\nbye\r\n"]; !reflect.DeepEqual(got, []string{"L:Offboarded/ana/SENT"}) {
		t.Errorf("labels of m2: %v", got)
	}
	for _, parent := range []string{"Offboarded", "Offboarded/ana", "Offboarded/ana/Clients"} {
		if _, ok := f.targetLabels[parent]; !ok {
			t.Errorf("parent label %q was not created", parent)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "gmail", "2023", "11", "14", "m1.eml")); err != nil {
		t.Errorf("the backed-up .eml is missing: %v", err)
	}

	for _, want := range []string{
		// Shared drives: as the admin, with the same role.
		tAdmin + " POST www.googleapis.com/drive/v3/files/SD1/permissions?fields=id&sendNotificationEmail=false&supportsAllDrives=true&useDomainAdminAccess=true",
		// Secondary calendar: transfer, then added to the target's list.
		tAdmin + " POST www.googleapis.com/calendar/v3/calendars/sec1@group.calendar.google.com/transferOwnership?newDataOwner=luis%40example.com&useAdminAccess=true",
		tTarget + " POST www.googleapis.com/calendar/v3/users/me/calendarList",
		// Drive: permission and ownership change as the source; move as the target.
		tSource + " POST www.googleapis.com/drive/v3/files/F1/permissions?",
		tSource + " PATCH www.googleapis.com/drive/v3/files/F1/permissions/pL?fields=id&transferOwnership=true",
		tTarget + " PATCH www.googleapis.com/drive/v3/files/F1?addParents=DEST",
		tSource + " PATCH www.googleapis.com/drive/v3/files/D1/permissions/pL?fields=id&transferOwnership=true",
		tSource + " PATCH www.googleapis.com/drive/v3/files/D2/permissions/pL?fields=id&transferOwnership=true",
		tTarget + " PATCH www.googleapis.com/drive/v3/files/D2?addParents=DEST",
		// File of another owner in the domain: shared acting as that owner.
		"bob@example.com POST www.googleapis.com/drive/v3/files/H1/permissions?",
		// The source's access to what was transferred is removed.
		tTarget + " DELETE www.googleapis.com/drive/v3/files/F1/permissions/pA",
	} {
		if !f.has(want) {
			t.Errorf("missing call: %s", want)
		}
	}
	for _, bad := range []string{
		tSource + " POST www.googleapis.com/drive/v3/files/D2/permissions", // already had a permission
		"PATCH www.googleapis.com/drive/v3/files/D1?addParents",            // stays in its folder
		"files/E1/permissions",    // cannot be shared
		"/acl",                    // the fallback was not needed
		"calendars/es.mexican",    // someone else's calendar
		"groups/G1/members",       // groups are only copied with --copy-groups
		"settings/autoForwarding", // forwarding is only set with --forward
	} {
		if f.has(bad) {
			t.Errorf("call that must not happen: %s", bad)
		}
	}
	res := readCSV(t, filepath.Join(dir, "reports", "drive-result.csv"))
	for _, r := range res[1:] {
		if (r[3] == "E1") != strings.HasPrefix(r[7], "ERROR") {
			t.Errorf("unexpected status in drive-result.csv: %v", r)
		}
	}

	// Running again must not duplicate mail: a delta with one new message imports only that one.
	f.mu.Lock()
	f.msgs = append(f.msgs, fakeMsg{"m4", []string{"INBOX"}, "Subject: new\r\n\r\n"})
	before := len(f.mutations)
	f.mu.Unlock()
	o.Mode = "delta"
	if err := runOffboard(context.Background(), c, cfg, o); err != nil {
		t.Fatal(err)
	}
	if len(f.imports) != 3 || f.imports[2].Body != "Subject: new\r\n\r\n" {
		t.Fatalf("delta: imports = %d", len(f.imports))
	}
	for _, m := range f.mutations[before:] {
		if !strings.Contains(m, "gmail.googleapis.com") {
			t.Errorf("delta touched something other than Gmail: %s", m)
		}
	}
}

func TestCalendarFallsBackToACL(t *testing.T) {
	f, c, cfg := newFake(t)
	f.calTransferErr = true
	auth, err := newAuth(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	k := &Calendar{c: c, auth: auth, admin: tAdmin}
	cals, err := k.Secondary(context.Background(), tSource)
	if err != nil {
		t.Fatal(err)
	}
	rows, failed := k.TransferSecondary(context.Background(), tSource, tTarget, cals)
	// The ACL owner role does not change the data owner: it must count as an error.
	if failed != 1 || len(rows) != 1 || rows[0][3] != "acl owner" || !strings.Contains(rows[0][4], "NOT transferred") {
		t.Fatalf("unexpected result: %v (failures %d)", rows, failed)
	}
	if !f.has(tTarget + " POST www.googleapis.com/calendar/v3/users/me/calendarList") {
		t.Error("the target should have the calendar in its list")
	}
	if !f.has(tSource + " POST www.googleapis.com/calendar/v3/calendars/sec1@group.calendar.google.com/acl") {
		t.Errorf("the ACL fallback was not used: %v", f.mutations)
	}
}

func TestMissingScopeStopsBeforeAnyChange(t *testing.T) {
	f, c, cfg := newFake(t)
	f.deniedScopes[scopeDrive] = true
	err := runOffboard(context.Background(), c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "execute", Dir: t.TempDir(), Yes: true})
	if err == nil || !strings.Contains(err.Error(), "admin.google.com/ac/owl/domainwidedelegation") {
		t.Fatalf("expected the delegation link, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clientIdToAdd=1234567890") {
		t.Errorf("the link lacks the client ID: %v", err)
	}
	if len(f.mutations) != 0 {
		t.Errorf("changes were made despite missing scopes: %v", f.mutations)
	}
}

func TestRetriesOnRateLimit(t *testing.T) {
	f, c, cfg := newFake(t)
	f.flaky429 = 2
	auth, _ := newAuth(c, cfg)
	g := &Gmail{c: c, auth: auth, user: tSource}
	st, err := g.Backup(context.Background(), t.TempDir())
	if err != nil || st.Saved != 2 || st.Skipped != 1 {
		t.Fatalf("backup: %+v, %v", st, err)
	}
}

func TestBackupRefusesOtherMailbox(t *testing.T) {
	_, c, cfg := newFake(t)
	auth, _ := newAuth(c, cfg)
	dir := t.TempDir()
	if _, err := (&Gmail{c: c, auth: auth, user: tSource}).Backup(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Gmail{c: c, auth: auth, user: tTarget}).Backup(context.Background(), dir); err == nil {
		t.Fatal("it must refuse to back up another mailbox into the same folder")
	}
}

func TestSetupProvisionsWithOwnCredentials(t *testing.T) {
	f, c, _ := newFake(t)
	cfgDir := t.TempDir()
	t.Setenv("GWSADMIN_CONFIG_DIR", cfgDir)
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "tok:"+tAdmin)
	if err := runSetup(context.Background(), c, setupOpts{Admin: tAdmin, Project: "my-project", Yes: true}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SAClientID != "1234567890" || cfg.AuthMode != "key" || cfg.ProjectID != "my-project" {
		t.Errorf("unexpected config: %+v", cfg)
	}
	for _, p := range []string{configPath(), cfg.KeyFile} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		// Windows has no permission bits; the user profile ACL protects the files there.
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Errorf("%s: permissions %v", p, st.Mode().Perm())
		}
	}
	for _, want := range []string{"v3/projects", "services:batchEnable", "serviceAccounts", "/keys"} {
		if !f.has(want) {
			t.Errorf("setup did not call %s", want)
		}
	}
	// An existing configuration is not overwritten without --force.
	if err := runSetup(context.Background(), c, setupOpts{Admin: tAdmin, Project: "my-project", Yes: true}); err == nil {
		t.Error("it must refuse to overwrite the configuration")
	}
}

func TestValidateOffboard(t *testing.T) {
	cases := []struct {
		src, tgt, mode string
		ok             bool
	}{
		{"a@example.com", "b@example.com", "plan", true},
		{"a@example.com", "A@EXAMPLE.com", "plan", false},
		{"a@example.com", "b@example.org", "plan", true}, // another domain of the same account is checked online
		{"a@example.com", "b@example.com", "delete", false},
		{"a:b@example.com", "b@example.com", "plan", false},
		{"a", "b@example.com", "plan", false},
		{"../a@example.com", "b@example.com", "plan", false},
	}
	for _, tc := range cases {
		err := validateOffboard(&offboardOpts{Source: tc.src, Target: tc.tgt, Mode: tc.mode})
		if (err == nil) != tc.ok {
			t.Errorf("%s -> %s (%s): %v", tc.src, tc.tgt, tc.mode, err)
		}
	}
}

func TestParseArgs(t *testing.T) {
	spec := map[string]bool{"plan": true, "dir": false}
	pos, fl, err := parseArgs([]string{"a@example.com", "--dir=/tmp/x", "b@example.com", "--plan"}, spec)
	if err != nil || !reflect.DeepEqual(pos, []string{"a@example.com", "b@example.com"}) || fl["dir"] != "/tmp/x" || fl["plan"] != "true" {
		t.Fatalf("%v %v %v", pos, fl, err)
	}
	for _, bad := range [][]string{{"--nope"}, {"--dir"}, {"--plan=1"}} {
		if _, _, err := parseArgs(bad, spec); err == nil {
			t.Errorf("%v should fail", bad)
		}
	}
}

func TestRestoreLabels(t *testing.T) {
	got := restoreLabels([]string{"INBOX", "unread", "CATEGORY_SOCIAL", "My/Label", "CHAT"}, "Offboarded/ana")
	want := []string{"Offboarded/ana/INBOX", "UNREAD", "Offboarded/ana/My/Label"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if got := restoreLabels(nil, "Offboarded/ana"); !reflect.DeepEqual(got, []string{"Offboarded/ana"}) {
		t.Errorf("no labels: %v", got)
	}
	if got := restoreLabels([]string{"INBOX", "X"}, ""); !reflect.DeepEqual(got, []string{"INBOX", "X"}) {
		t.Errorf("no prefix: %v", got)
	}
}

func TestDriveResumesInterruptedTransfer(t *testing.T) {
	f, c, cfg := newFake(t)
	// R1: an earlier run already changed the owner, but the file is still at the source's root.
	f.extraFiles = []map[string]any{{"id": "R1", "name": "half-done.doc", "mimeType": "application/pdf", "parents": []string{"rootA"},
		"owners": []map[string]string{{"emailAddress": tTarget}}, "capabilities": map[string]bool{"canEdit": true}}}
	auth, _ := newAuth(c, cfg)
	d := &Drive{c: c, auth: auth, admin: tAdmin}
	rows, _, err := d.Transfer(context.Background(), tSource, tTarget, driveTransferOpts{FolderName: "Offboarding"})
	if err != nil {
		t.Fatal(err)
	}
	var action string
	for _, r := range rows {
		if r[3] == "R1" {
			action = r[6] + "/" + r[7]
		}
	}
	if action != "earlier transfer completed/ok" {
		t.Errorf("R1: %q", action)
	}
	for _, want := range []string{tTarget + " PATCH www.googleapis.com/drive/v3/files/R1?addParents=DEST", tTarget + " DELETE www.googleapis.com/drive/v3/files/R1/permissions/pA"} {
		if !f.has(want) {
			t.Errorf("missing: %s", want)
		}
	}
	if f.has("files/R1/permissions?") || f.has("files/R1/permissions/pL") {
		t.Error("R1 must not be shared or transferred again")
	}
}

func TestRetainRoleWriterKeepsSourceAccess(t *testing.T) {
	f, c, cfg := newFake(t)
	auth, _ := newAuth(c, cfg)
	d := &Drive{c: c, auth: auth, admin: tAdmin}
	if _, _, err := d.Transfer(context.Background(), tSource, tTarget, driveTransferOpts{FolderName: "Offboarding", RetainRole: "writer", SkipShared: true}); err != nil {
		t.Fatal(err)
	}
	if f.has(" DELETE ") {
		t.Errorf("no access should be removed: %v", f.mutations)
	}
	if f.has("files/H1/permissions") {
		t.Error("--skip-shared must not touch files of other owners")
	}
}

func TestKeylessSigning(t *testing.T) {
	_, c, cfg := newFake(t)
	cfg.AuthMode, cfg.KeyFile = "keyless", ""
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "tok:gcp-admin@example.com")
	auth, err := newAuth(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := auth.Token(context.Background(), tSource, scopeDrive)
	if err != nil || tok != "tok:"+tSource {
		t.Fatalf("keyless token: %q, %v", tok, err)
	}
}

func TestSetupKeyless(t *testing.T) {
	f, c, _ := newFake(t)
	f.signJwtDenied = 2 // setup must wait for the grant instead of leaving a broken install
	t.Setenv("GWSADMIN_CONFIG_DIR", t.TempDir())
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "tok:gcp-admin@example.com")
	if err := runSetup(context.Background(), c, setupOpts{Admin: tAdmin, Project: "my-project", Keyless: true, Yes: true}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig()
	if err != nil || cfg.AuthMode != "keyless" || cfg.KeyFile != "" {
		t.Fatalf("config: %+v, %v", cfg, err)
	}
	if f.signJwtDenied != 0 || !f.has(":signJwt") {
		t.Errorf("setup did not wait for signing to work (%d refusals left)", f.signJwtDenied)
	}
	if f.has("/keys") || !f.has(":setIamPolicy") {
		t.Errorf("keyless must not create keys and must set the policy: %v", f.mutations)
	}
	if _, err := os.Stat(filepath.Join(configDir(), "service-account.json")); err == nil {
		t.Error("keyless left a key on disk")
	}
}

func TestCopyGroupsAndForward(t *testing.T) {
	f, c, cfg := newFake(t)
	dir := t.TempDir()
	o := offboardOpts{Source: tSource, Target: tTarget, Mode: "execute", Dir: dir, Yes: true, SkipShared: true,
		CopyGroups: true, Forward: true, LabelPrefix: "Archive/Ana", FolderName: "From Ana"}
	if err := runOffboard(context.Background(), c, cfg, o); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		tAdmin + " POST admin.googleapis.com/admin/directory/v1/groups/G1/members",
		tSource + " POST gmail.googleapis.com/gmail/v1/users/me/settings/forwardingAddresses",
		tSource + " PUT gmail.googleapis.com/gmail/v1/users/me/settings/autoForwarding",
	} {
		if !f.has(want) {
			t.Errorf("missing call: %s", want)
		}
	}
	res := readCSV(t, filepath.Join(dir, "reports", "groups-result.csv"))
	if len(res) != 2 || res[1][3] != "OWNER" || res[1][4] != "added" {
		t.Errorf("unexpected groups-result.csv: %v", res)
	}
	// The custom label prefix and folder name are honoured.
	if _, ok := f.targetLabels["Archive/Ana/INBOX"]; !ok {
		t.Errorf("custom label prefix not used: %v", f.targetLabels)
	}

	// An existing membership is not an error.
	f.mu.Lock()
	f.groupConflict = true
	f.mu.Unlock()
	auth, _ := newAuth(c, cfg)
	rows, failed := CopyGroups(context.Background(), c, auth, cfg, [][]string{{tSource, "team@example.com", "Team", "G1", "OWNER", "3"}}, tTarget)
	if failed != 0 || !strings.HasPrefix(rows[0][4], "already a member") {
		t.Errorf("conflict handling: %v (failures %d)", rows, failed)
	}
}

func TestOptionalScopesOnlyRequiredWhenUsed(t *testing.T) {
	f, c, cfg := newFake(t)
	for _, s := range []string{scopeGroupMember, scopeGmailSharing, scopeLicensing} {
		f.deniedScopes[s] = true
	}
	dir := t.TempDir()
	// Without the optional scopes the plan still works; the license report is skipped.
	if err := runOffboard(context.Background(), c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "plan", Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "reports", "licenses.csv")); err == nil {
		t.Error("licenses.csv written without the licensing scope")
	}
	// An administrator without Groups rights still gets the rest of the plan.
	f.mu.Lock()
	f.groupsForbidden = true
	f.mu.Unlock()
	dir2 := t.TempDir()
	if err := runOffboard(context.Background(), c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "plan", Dir: dir2}); err != nil {
		t.Fatalf("plan without Groups rights: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, "reports", "drive-preview.csv")); err != nil {
		t.Errorf("the plan stopped at the group report: %v", err)
	}
	f.mu.Lock()
	f.groupsForbidden = false
	f.mu.Unlock()
	// Asking for a feature that needs a missing scope stops before any change.
	err := runOffboard(context.Background(), c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "execute", Dir: dir, Yes: true, CopyGroups: true})
	if err == nil || !strings.Contains(err.Error(), "domainwidedelegation") {
		t.Fatalf("expected the delegation link, got: %v", err)
	}
	if len(f.mutations) != 0 {
		t.Errorf("changes were made: %v", f.mutations)
	}
}

func TestOffboardChecksAccountMembership(t *testing.T) {
	f, c, cfg := newFake(t)
	run := func(src, tgt string) error {
		return runOffboard(context.Background(), c, cfg, offboardOpts{Source: src, Target: tgt, Mode: "execute", Dir: t.TempDir(), Yes: true})
	}
	if err := run("ana.alias@example.com", tTarget); err == nil || !strings.Contains(err.Error(), "alias of "+tSource) {
		t.Errorf("alias: %v", err)
	}
	if err := run(tSource, "eve@example.net"); err == nil || !strings.Contains(err.Error(), "different Workspace accounts") {
		t.Errorf("other account: %v", err)
	}
	if err := run(tSource, "nobody@example.com"); apiStatus(err) != 404 {
		t.Errorf("unknown user: %v", err)
	}
	if len(f.mutations) != 0 {
		t.Errorf("changes were made: %v", f.mutations)
	}
	// A second domain of the same Workspace account is accepted (plan only: read-only).
	if err := runOffboard(context.Background(), c, cfg, offboardOpts{Source: tSource, Target: "luis@example.org", Mode: "plan", Dir: t.TempDir()}); err != nil {
		t.Errorf("same account, other domain: %v", err)
	}
}

func TestBackupIndexIsPortable(t *testing.T) {
	_, c, cfg := newFake(t)
	auth, _ := newAuth(c, cfg)
	dir := t.TempDir()
	if _, err := (&Gmail{c: c, auth: auth, user: tSource}).Backup(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "index.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// Forward slashes on every OS, so a backup can be restored from another one.
	if !strings.Contains(string(data), `"file":"2023/11/14/m1.eml"`) {
		t.Errorf("index.jsonl: %s", data)
	}
	entries, err := readIndex(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("readIndex: %v, %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(dir, entries[0].File)); err != nil {
		t.Errorf("indexed file not found: %v", err)
	}
}

func TestGcloudInstallPlan(t *testing.T) {
	only := func(names ...string) func(string) bool {
		return func(n string) bool {
			for _, x := range names {
				if x == n {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		os, arch string
		have     func(string) bool
		auto     string
		manual   string
	}{
		{"darwin", "arm64", only("brew"), "brew install --cask gcloud-cli", "google-cloud-cli-darwin-arm.tar.gz"},
		{"darwin", "amd64", only(), "", "google-cloud-cli-darwin-x86_64.tar.gz"},
		{"windows", "amd64", only("winget"), "winget install --id Google.CloudSDK -e", "GoogleCloudSDKInstaller.exe"},
		{"windows", "amd64", only(), "", "GoogleCloudSDKInstaller.exe"},
		{"linux", "amd64", only("apt-get", "snap"), "sh -c " + aptInstallScript, "google-cloud-cli-linux-x86_64.tar.gz"},
		{"linux", "arm64", only("snap"), "sudo snap install google-cloud-cli --classic", "google-cloud-cli-linux-arm.tar.gz"},
		{"linux", "amd64", only("dnf"), "", "sudo dnf install google-cloud-cli"},
		{"linux", "amd64", only(), "", "./google-cloud-sdk/install.sh"},
	}
	for _, tc := range cases {
		p := gcloudInstallPlan(tc.os, tc.arch, tc.have)
		if got := strings.Join(p.Auto, " "); got != tc.auto {
			t.Errorf("%s/%s auto = %q, want %q", tc.os, tc.arch, got, tc.auto)
		}
		if !strings.Contains(strings.Join(p.Manual, "\n"), tc.manual) {
			t.Errorf("%s/%s manual steps lack %q: %v", tc.os, tc.arch, tc.manual, p.Manual)
		}
	}
}

func TestDoctor(t *testing.T) {
	f, c, cfg := newFake(t)
	ctx := context.Background()
	t.Setenv("GWSADMIN_CONFIG_DIR", t.TempDir())
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "")

	// Nothing installed, nothing configured: every gap is reported.
	err := runDoctor(ctx, c, doctorOpts{})
	if err == nil || !strings.Contains(err.Error(), "2 item(s)") {
		t.Fatalf("empty machine: %v", err)
	}

	// Signed in but not allowed to create projects, and not provisioned.
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "tok:gcp-admin@example.com")
	f.mu.Lock()
	f.deniedPerms["resourcemanager.projects.create"] = true
	f.mu.Unlock()
	if err := runDoctor(ctx, c, doctorOpts{}); err == nil || !strings.Contains(err.Error(), "2 item(s)") {
		t.Fatalf("no project rights: %v", err)
	}

	// Provisioned and delegated: healthy, even without gcloud or a Cloud sign-in (key mode).
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "")
	if err := runDoctor(ctx, c, doctorOpts{User: tSource}); err != nil {
		t.Fatalf("healthy: %v", err)
	}

	// A required scope missing from the delegation is a problem; an optional one is not.
	f.mu.Lock()
	f.deniedScopes[scopeGmailSharing] = true
	f.mu.Unlock()
	if err := runDoctor(ctx, c, doctorOpts{User: tSource}); err != nil {
		t.Fatalf("optional scope missing: %v", err)
	}
	f.mu.Lock()
	f.deniedScopes[scopeDrive] = true
	f.mu.Unlock()
	if err := runDoctor(ctx, c, doctorOpts{User: tSource}); err == nil {
		t.Fatal("missing required scope not reported")
	}
}

func TestHelpCoversEveryOption(t *testing.T) {
	top := mainHelp()
	for i := range commands {
		cmd := &commands[i]
		if !strings.Contains(top, "  "+cmd.Name+" ") {
			t.Errorf("main help lacks %s", cmd.Name)
		}
		h := cmd.help()
		for _, o := range cmd.Opts {
			if !strings.Contains(h, "--"+o.Name) || o.Help == "" {
				t.Errorf("%s help lacks --%s", cmd.Name, o.Name)
			}
		}
		// --help on a command prints help instead of running it.
		if err := run(context.Background(), []string{cmd.Name, "--help"}); err != nil {
			t.Errorf("%s --help: %v", cmd.Name, err)
		}
	}
	if err := run(context.Background(), []string{"offboard", "a@example.com", "b@example.com", "--nope"}); err == nil {
		t.Error("an unknown option must be rejected")
	}
}

// TestDemo prints a real `offboard --plan` run against the simulated Google APIs. It is
// what the screenshot in the README shows. Run it with:
//
//	GWSADMIN_DEMO=1 go test -run TestDemo -v
func TestDemo(t *testing.T) {
	if os.Getenv("GWSADMIN_DEMO") == "" {
		t.Skip("set GWSADMIN_DEMO=1 to print the demo run")
	}
	_, c, cfg := newFake(t)
	t.Setenv("GWSADMIN_CONFIG_DIR", t.TempDir())
	t.Setenv("GWSADMIN_ENDPOINT_OVERRIDE", c.Override)
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// Work in a temporary folder so the printed report path is short and relative.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := run(context.Background(), []string{"offboard", tSource, tTarget, "--dir", "ana__luis"}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeDriveTransfer(t *testing.T) {
	f, c, cfg := newFake(t)
	ctx := context.Background()
	dir := t.TempDir()
	state := filepath.Join(dir, "reports", "drive-transfer.json")
	o := offboardOpts{Source: tSource, Target: tTarget, Dir: dir, DriveTransfer: "native", Yes: true}
	driveCalls := func() (n int) {
		for _, m := range f.mutations {
			// The shared drive membership (SD1) is still replicated; no file is touched.
			if strings.Contains(m, "/drive/v3/files") && !strings.Contains(m, "/files/SD1/") {
				n++
			}
		}
		return n
	}

	// The plan resolves the application and changes nothing.
	o.Mode = "plan"
	if err := runOffboard(ctx, c, cfg, o); err != nil {
		t.Fatal(err)
	}
	if len(f.mutations) != 0 || len(f.transfers) != 0 {
		t.Fatalf("the plan made changes: %v", f.mutations)
	}
	if _, err := os.Stat(filepath.Join(dir, "reports", "drive-preview.csv")); err == nil {
		t.Error("the native plan listed the Drive files")
	}

	// Execute asks Google for one transfer of private and shared files, by user ID, and
	// touches no file through the Drive API.
	f.transferPolls = 2
	o.Mode = "execute"
	if err := runOffboard(ctx, c, cfg, o); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(f.transfers) != 1 {
		t.Fatalf("transfers requested: %d", len(f.transfers))
	}
	raw, _ := json.Marshal(f.transfers[0])
	var got dataTransfer
	_ = json.Unmarshal(raw, &got)
	wantParams := []dtParam{{Key: "PRIVACY_LEVEL", Value: []string{"PRIVATE", "SHARED"}}}
	if got.OldOwner != "1001" || got.NewOwner != "1002" || len(got.Apps) != 1 || got.Apps[0].ApplicationID != "55656082996" ||
		!reflect.DeepEqual(got.Apps[0].Params, wantParams) {
		t.Errorf("transfer request: %s", raw)
	}
	if n := driveCalls(); n != 0 {
		t.Errorf("%d Drive file calls in native mode: %v", n, f.mutations)
	}
	st, err := readTransferState(state)
	if err != nil || st == nil || st.ID != "T1" || st.Status != "completed" {
		t.Fatalf("recorded state: %+v, %v", st, err)
	}

	// A second run waits for the recorded transfer instead of starting another.
	if err := runOffboard(ctx, c, cfg, o); err != nil {
		t.Fatal(err)
	}
	if len(f.transfers) != 1 {
		t.Errorf("a second transfer was started: %d", len(f.transfers))
	}
}

func TestNativeDriveTransferOutcomes(t *testing.T) {
	ctx := context.Background()
	src, tgt := &dirUser{ID: "1001", PrimaryEmail: tSource}, &dirUser{ID: "1002", PrimaryEmail: tTarget}
	app := &dtApplication{ID: "55656082996", Name: "Drive and Docs"}

	// Still running when the wait runs out: reported as pending, and resumed later.
	f, c, cfg := newFake(t)
	auth, err := newAuth(c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	dt := &DataTransfer{c: c, auth: auth, cfg: cfg}
	state := filepath.Join(t.TempDir(), "drive-transfer.json")
	f.transferPolls = 1 << 30
	if _, err := dt.RunDrive(ctx, app, src, tgt, state); !errors.Is(err, errTransferPending) {
		t.Fatalf("expected a pending transfer, got: %v", err)
	}
	f.mu.Lock()
	f.transferPolls = 0
	f.mu.Unlock()
	if st, err := dt.RunDrive(ctx, app, src, tgt, state); err != nil || st.ID != "T1" || len(f.transfers) != 1 {
		t.Fatalf("resume: %+v, %v, %d transfers", st, err, len(f.transfers))
	}

	// A status Google does not document is never taken for success.
	f.mu.Lock()
	f.transferStatus = "somethingNew"
	f.mu.Unlock()
	state2 := filepath.Join(t.TempDir(), "drive-transfer.json")
	if _, err := dt.RunDrive(ctx, app, src, tgt, state2); !errors.Is(err, errTransferPending) {
		t.Errorf("unknown status: %v", err)
	}

	// A failed transfer is an error, and the next run starts a new one.
	f.mu.Lock()
	f.transferStatus = "failed"
	f.mu.Unlock()
	state3 := filepath.Join(t.TempDir(), "drive-transfer.json")
	if _, err := dt.RunDrive(ctx, app, src, tgt, state3); err == nil || errors.Is(err, errTransferPending) {
		t.Errorf("failed transfer: %v", err)
	}
	n := len(f.transfers)
	f.mu.Lock()
	f.transferStatus = ""
	f.mu.Unlock()
	if _, err := dt.RunDrive(ctx, app, src, tgt, state3); err != nil || len(f.transfers) != n+1 {
		t.Errorf("retry after a failure: %v, %d transfers", err, len(f.transfers)-n)
	}

	// Starting a transfer is never retried: a second POST could start a second transfer.
	f.mu.Lock()
	f.transferInsert5xx = true
	n = len(f.transfers)
	f.mu.Unlock()
	state4 := filepath.Join(t.TempDir(), "drive-transfer.json")
	if _, err := dt.RunDrive(ctx, app, src, tgt, state4); apiStatus(err) != 503 || len(f.transfers) != n+1 {
		t.Errorf("insert with a server error: %v, %d POSTs", err, len(f.transfers)-n)
	}
	if _, err := os.Stat(state4); err == nil {
		t.Error("a transfer that was not started was recorded")
	}
	f.mu.Lock()
	f.transferInsert5xx = false
	f.mu.Unlock()

	// The state of another pair of accounts is refused.
	if _, err := dt.RunDrive(ctx, app, tgt, src, state3); err == nil || !strings.Contains(err.Error(), "--dir") {
		t.Errorf("foreign state: %v", err)
	}
}

func TestNativeDriveTransferNeedsItsScope(t *testing.T) {
	f, c, cfg := newFake(t)
	f.deniedScopes[scopeDataTransfer] = true
	ctx := context.Background()
	// The scope is optional: the file-by-file plan does not need it.
	if err := runOffboard(ctx, c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "plan", Dir: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	err := runOffboard(ctx, c, cfg, offboardOpts{Source: tSource, Target: tTarget, Mode: "execute", Dir: t.TempDir(), Yes: true, DriveTransfer: "native"})
	if err == nil || !strings.Contains(err.Error(), "domainwidedelegation") {
		t.Fatalf("expected the delegation link, got: %v", err)
	}
	if len(f.mutations) != 0 {
		t.Errorf("changes were made: %v", f.mutations)
	}
	for _, o := range []offboardOpts{
		{DriveTransfer: "native", FolderName: "x"}, {DriveTransfer: "native", SkipShared: true},
		{DriveTransfer: "native", RetainRole: "writer"}, {DriveTransfer: "native", Mode: "delta"}, {DriveTransfer: "bogus"},
	} {
		o.Source, o.Target = tSource, tTarget
		if o.Mode == "" {
			o.Mode = "execute"
		}
		if err := validateOffboard(&o); err == nil {
			t.Errorf("accepted: %+v", o)
		}
	}
}

func TestSourceAccountAtTheEnd(t *testing.T) {
	ctx := context.Background()
	userCalls := func(f *fakeGoogle) (out []string) {
		for _, m := range f.mutations {
			if strings.Contains(m, "/admin/directory/v1/users/") {
				out = append(out, m)
			}
		}
		return out
	}
	exec := func(c *Client, cfg *Config, o offboardOpts) error {
		o.Source, o.Target, o.Mode, o.DriveTransfer = tSource, tTarget, "execute", "native"
		if o.Dir == "" {
			o.Dir = t.TempDir()
		}
		return runOffboard(ctx, c, cfg, o)
	}
	old := readLine
	t.Cleanup(func() { readLine = old })
	answers := func(lines ...string) {
		readLine = func() string {
			if len(lines) == 0 {
				return ""
			}
			l := lines[0]
			lines = lines[1:]
			return l
		}
	}

	// --yes without --account keeps the account, and so does the default answer.
	f, c, cfg := newFake(t)
	if err := exec(c, cfg, offboardOpts{Yes: true}); err != nil {
		t.Fatal(err)
	}
	answers("y", "")
	if err := exec(c, cfg, offboardOpts{}); err != nil {
		t.Fatal(err)
	}
	if got := userCalls(f); len(got) != 0 {
		t.Fatalf("the account was touched: %v", got)
	}

	// Suspend, chosen at the prompt.
	answers("y", "s")
	if err := exec(c, cfg, offboardOpts{}); err != nil {
		t.Fatal(err)
	}
	if got := userCalls(f); len(got) != 1 || !strings.HasPrefix(got[0], tAdmin+" PATCH admin.googleapis.com/admin/directory/v1/users/"+tSource) {
		t.Fatalf("suspend: %v", got)
	}

	// Delete needs the address typed; a wrong one keeps the account.
	f, c, cfg = newFake(t)
	answers("y", "d", "someone@example.com")
	if err := exec(c, cfg, offboardOpts{}); err != nil {
		t.Fatal(err)
	}
	if got := userCalls(f); len(got) != 0 {
		t.Fatalf("deleted without confirmation: %v", got)
	}

	// Delete: the account goes first, then its address and its aliases become aliases of
	// the target, waiting while Google still holds the address.
	f.aliasConflicts = 2
	dir := t.TempDir()
	if err := exec(c, cfg, offboardOpts{Yes: true, Account: "delete", Dir: dir}); err != nil {
		t.Fatal(err)
	}
	got := userCalls(f)
	if len(got) < 3 || !strings.HasPrefix(got[0], tAdmin+" DELETE admin.googleapis.com/admin/directory/v1/users/"+tSource) {
		t.Fatalf("delete: %v", got)
	}
	if want := []string{tTarget + " " + tSource, tTarget + " ana.alias@example.com"}; !reflect.DeepEqual(f.aliases, want) {
		t.Errorf("aliases: %v", f.aliases)
	}
	if rows := readCSV(t, filepath.Join(dir, "reports", "account-result.csv")); len(rows) != 4 || rows[1][2] != "done" || rows[3][2] != "done" {
		t.Errorf("account-result.csv: %v", rows)
	}

	// A deletion that fails adds no alias and is reported.
	f, c, cfg = newFake(t)
	f.deleteFails = true
	if err := exec(c, cfg, offboardOpts{Yes: true, Account: "delete"}); !errors.Is(err, errPartial) {
		t.Fatalf("failed deletion: %v", err)
	}
	if len(f.aliases) != 0 {
		t.Errorf("aliases added although nothing was deleted: %v", f.aliases)
	}

	// Nothing is closed while the Drive transfer is still running.
	f, c, cfg = newFake(t)
	f.transferPolls = 1 << 30
	if err := exec(c, cfg, offboardOpts{Yes: true, Account: "delete"}); err != nil {
		t.Fatal(err)
	}
	if got := userCalls(f); len(got) != 0 {
		t.Fatalf("closed with a transfer pending: %v", got)
	}

	// The scope is optional: missing, an explicit action stops before any change and the
	// prompt is not offered.
	f, c, cfg = newFake(t)
	f.deniedScopes[scopeUserWrite] = true
	if err := exec(c, cfg, offboardOpts{Yes: true, Account: "suspend"}); err == nil || !strings.Contains(err.Error(), "domainwidedelegation") {
		t.Fatalf("expected the delegation link, got: %v", err)
	}
	if len(f.mutations) != 0 {
		t.Errorf("changes were made: %v", f.mutations)
	}
	answers("y", "d", tSource)
	if err := exec(c, cfg, offboardOpts{}); err != nil {
		t.Fatal(err)
	}
	if got := userCalls(f); len(got) != 0 {
		t.Fatalf("closed without the scope: %v", got)
	}

	// Options that make no sense together are refused, and the administrator is never closed.
	for _, o := range []offboardOpts{
		{Mode: "execute", Account: "delete", Forward: true}, {Mode: "execute", Account: "suspend", Forward: true},
		{Mode: "plan", Account: "delete"}, {Mode: "execute", Account: "ask", Yes: true}, {Mode: "execute", Account: "bogus"},
	} {
		o.Source, o.Target = tSource, tTarget
		if err := validateOffboard(&o); err == nil {
			t.Errorf("accepted: %+v", o)
		}
	}
	err := runOffboard(ctx, c, cfg, offboardOpts{Source: tAdmin, Target: tTarget, Mode: "execute", Yes: true, Account: "delete", Dir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Errorf("deleting the administrator: %v", err)
	}
}

func TestHandOverExtras(t *testing.T) {
	ctx := context.Background()
	exec := func(c *Client, cfg *Config, o offboardOpts) (string, error) {
		o.Source, o.Target, o.Mode, o.DriveTransfer, o.Yes = tSource, tTarget, "execute", "native", true
		o.Dir = t.TempDir()
		return filepath.Join(o.Dir, "reports"), runOffboard(ctx, c, cfg, o)
	}
	const sd = "www.googleapis.com/drive/v3/files/SD1/permissions"

	// The target is not in the shared drive: it gets the source's role, then the source leaves.
	f, c, cfg := newFake(t)
	rep, err := exec(c, cfg, offboardOpts{LeaveDrives: true, OwnEvents: true, OwnedGroups: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		tAdmin + " POST " + sd + "?",
		tAdmin + " DELETE " + sd + "/pA?",
		tSource + " DELETE www.googleapis.com/calendar/v3/calendars/primary/events/ev1?sendUpdates=none",
		tAdmin + " POST admin.googleapis.com/admin/directory/v1/groups/G1/members",
	} {
		if !f.has(want) {
			t.Errorf("missing %q in %v", want, f.mutations)
		}
	}
	if rows := readCSV(t, filepath.Join(rep, "shared-drives-result.csv")); len(rows) != 2 || rows[1][4] != "ok; source removed" {
		t.Errorf("shared-drives-result.csv: %v", rows)
	}
	if rows := readCSV(t, filepath.Join(rep, "events-result.csv")); len(rows) != 2 || rows[1][3] != "deleted" {
		t.Errorf("events-result.csv: %v", rows)
	}
	if rows := readCSV(t, filepath.Join(rep, "owned-groups-result.csv")); len(rows) != 2 || rows[1][4] != "added as owner" {
		t.Errorf("owned-groups-result.csv: %v", rows)
	}

	// The target is already an organizer: its role is not asked for again, and the
	// source is removed. Already a member of the group: promoted to owner.
	f, c, cfg = newFake(t)
	f.targetDriveRole, f.groupConflict = "organizer", true
	rep, err = exec(c, cfg, offboardOpts{LeaveDrives: true, OwnedGroups: true})
	if err != nil {
		t.Fatal(err)
	}
	if f.has(tAdmin+" POST "+sd) || f.has(" PATCH "+sd) || !f.has(tAdmin+" DELETE "+sd+"/pA?") {
		t.Errorf("target already an organizer: %v", f.mutations)
	}
	if !f.has(tAdmin + " PATCH admin.googleapis.com/admin/directory/v1/groups/G1/members/" + tTarget) {
		t.Errorf("the member was not promoted: %v", f.mutations)
	}
	if rows := readCSV(t, filepath.Join(rep, "owned-groups-result.csv")); rows[1][4] != "promoted to owner" {
		t.Errorf("owned-groups-result.csv: %v", rows)
	}

	// The target is only a reader and the source the only organizer: the drive must not
	// be left without one.
	f, c, cfg = newFake(t)
	f.targetDriveRole = "reader"
	if _, err := exec(c, cfg, offboardOpts{LeaveDrives: true}); err != nil {
		t.Fatal(err)
	}
	if !f.has(tAdmin+" PATCH "+sd+"/pL?") || !f.has(tAdmin+" DELETE "+sd+"/pA?") {
		t.Errorf("sole organizer: %v", f.mutations)
	}

	// Without the options a member target is left alone, nobody is removed and no event is deleted.
	f, c, cfg = newFake(t)
	f.targetDriveRole = "reader"
	if _, err := exec(c, cfg, offboardOpts{}); err != nil {
		t.Fatal(err)
	}
	if f.has(sd) || f.has("/events/") {
		t.Errorf("default run: %v", f.mutations)
	}

	// --mail backup keeps the mail on disk and puts nothing in the target's mailbox.
	f, c, cfg = newFake(t)
	if _, err := exec(c, cfg, offboardOpts{Mail: "backup"}); err != nil {
		t.Fatal(err)
	}
	if len(f.imports) != 0 || f.has("gmail.googleapis.com") {
		t.Errorf("mail was restored: %d imports, %v", len(f.imports), f.mutations)
	}

	for _, o := range []offboardOpts{{Mode: "plan", OwnEvents: true}, {Mode: "plan", LeaveDrives: true}, {Mode: "delta", OwnedGroups: true}, {Mode: "execute", Mail: "bogus"}} {
		o.Source, o.Target = tSource, tTarget
		if err := validateOffboard(&o); err == nil {
			t.Errorf("accepted: %+v", o)
		}
	}
}

func TestMailBackupToDrive(t *testing.T) {
	ctx := context.Background()
	oldChunk := uploadChunk
	uploadChunk = 256 << 10
	t.Cleanup(func() { uploadChunk = oldChunk })

	f, c, cfg := newFake(t)
	f.uploadFlaky = 1
	dir := t.TempDir()
	// A message large enough to need several chunks, with content that does not compress.
	noise := make([]byte, 700<<10)
	_, _ = rand.Read(noise)
	f.msgs = append(f.msgs, fakeMsg{"m9", []string{"INBOX"}, "Subject: big\r\n\r\n" + base64.StdEncoding.EncodeToString(noise)})
	o := offboardOpts{Source: tSource, Target: tTarget, Mode: "execute", DriveTransfer: "native", Mail: "drive", Yes: true, Dir: dir}
	if err := runOffboard(ctx, c, cfg, o); err != nil {
		t.Fatal(err)
	}
	// Nothing went into the mailbox; one zip went to the target's Drive, whole, despite
	// the chunk that failed half way.
	if len(f.imports) != 0 {
		t.Errorf("%d messages restored with --mail drive", len(f.imports))
	}
	if len(f.uploadMeta) != 1 || f.uploadMeta[0]["_actor"] != tTarget || f.uploadMeta[0]["_method"] != "POST" ||
		f.uploadMeta[0]["name"] != "Mail backup - "+tSource+".zip" {
		t.Fatalf("upload sessions: %v", f.uploadMeta)
	}
	zr, err := zip.NewReader(bytes.NewReader(f.uploads["S1"]), int64(len(f.uploads["S1"])))
	if err != nil {
		t.Fatalf("the uploaded file is not a zip: %v", err)
	}
	names := map[string]bool{}
	eml := 0
	for _, zf := range zr.File {
		names[zf.Name] = true
		if strings.HasSuffix(zf.Name, ".eml") {
			eml++
		}
	}
	if !names["backup.json"] || !names["index.jsonl"] || eml != 3 || names["drive-upload.json"] {
		t.Errorf("zip contents: %v", names)
	}
	if _, err := os.Stat(filepath.Join(dir, "mail-backup.zip")); err == nil {
		t.Error("the temporary zip was left behind")
	}

	// Nothing new: nothing is uploaded again.
	if err := runOffboard(ctx, c, cfg, o); err != nil {
		t.Fatal(err)
	}
	if len(f.uploadMeta) != 1 {
		t.Errorf("uploaded again without changes: %d sessions", len(f.uploadMeta))
	}

	// New mail: the same Drive file gets the new content.
	f.mu.Lock()
	f.msgs = append(f.msgs, fakeMsg{"m10", []string{"INBOX"}, "Subject: late\r\n\r\nhi\r\n"})
	f.mu.Unlock()
	if err := runOffboard(ctx, c, cfg, o); err != nil {
		t.Fatal(err)
	}
	if len(f.uploadMeta) != 2 || f.uploadMeta[1]["_method"] != "PATCH" || !strings.HasSuffix(fmt.Sprint(f.uploadMeta[1]["_path"]), "/files/ZS1") {
		t.Errorf("second upload: %v", f.uploadMeta)
	}
}
