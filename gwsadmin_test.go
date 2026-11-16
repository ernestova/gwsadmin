package main

import (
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

	mu              sync.Mutex
	deniedScopes    map[string]bool
	mutations       []string // "<actor> <METHOD> <path>?<query>"
	msgs            []fakeMsg
	imports         []imported
	targetLabels    map[string]string // name -> id
	destFolder      bool
	calTransferErr  bool
	flaky429        int
	extraFiles      []map[string]any
	issuedScopes    []string
	groupConflict   bool
	groupsForbidden bool
	deniedPerms     map[string]bool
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
	case strings.HasPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/"):
		if actor != tAdmin {
			apiErr(w, 403, "forbidden", "not an admin")
			return
		}
		email := strings.TrimPrefix(p, "/admin.googleapis.com/admin/directory/v1/users/")
		switch email {
		case tSource:
			writeJSON(w, 200, map[string]any{"primaryEmail": email, "customerId": "C01", "orgUnitPath": "/Sales", "aliases": []string{"ana.alias@example.com"}})
		case tTarget, "luis@example.org":
			writeJSON(w, 200, map[string]any{"primaryEmail": email, "customerId": "C01", "orgUnitPath": "/"})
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

	// ---- Drive ----
	case p == "/www.googleapis.com/drive/v3/drives":
		writeJSON(w, 200, map[string]any{"drives": []map[string]string{{"id": "SD1", "name": "Finance", "createdTime": "2024-01-01T00:00:00Z"}}})
	case p == "/www.googleapis.com/drive/v3/files/SD1/permissions" && r.Method == "GET":
		writeJSON(w, 200, map[string]any{"permissions": []map[string]string{
			{"id": "pA", "type": "user", "role": "organizer", "emailAddress": "Ana@example.com"},
			{"id": "pG", "type": "group", "role": "reader", "emailAddress": "everyone@example.com"},
		}})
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
	case p == "/iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:signJwt":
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
	t.Setenv("GWSADMIN_CONFIG_DIR", t.TempDir())
	t.Setenv("GWSADMIN_ACCESS_TOKEN", "tok:gcp-admin@example.com")
	if err := runSetup(context.Background(), c, setupOpts{Admin: tAdmin, Project: "my-project", Keyless: true, Yes: true}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig()
	if err != nil || cfg.AuthMode != "keyless" || cfg.KeyFile != "" {
		t.Fatalf("config: %+v, %v", cfg, err)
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
