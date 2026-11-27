package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// OAuth scopes used by the CLI, each the narrowest one that covers the calls made.
const (
	scopePrefix = "https://www.googleapis.com/auth/"

	scopeDirectory    = "https://www.googleapis.com/auth/admin.directory.user.readonly"
	scopeGroupsRead   = "https://www.googleapis.com/auth/admin.directory.group.readonly"
	scopeGroupMember  = "https://www.googleapis.com/auth/admin.directory.group.member"
	scopeLicensing    = "https://www.googleapis.com/auth/apps.licensing"
	scopeDataTransfer = "https://www.googleapis.com/auth/admin.datatransfer"
	scopeUserWrite    = "https://www.googleapis.com/auth/admin.directory.user"
	scopeGmailRead    = "https://www.googleapis.com/auth/gmail.readonly"
	scopeGmailInsert  = "https://www.googleapis.com/auth/gmail.insert"
	scopeGmailLabels  = "https://www.googleapis.com/auth/gmail.labels"
	scopeGmailSharing = "https://www.googleapis.com/auth/gmail.settings.sharing"
	scopeDrive        = "https://www.googleapis.com/auth/drive"
	scopeCalendar     = "https://www.googleapis.com/auth/calendar"
)

// scopeSpec describes one delegated scope: whether it is used impersonating the
// administrator or a regular user, and, when it is optional, what needs it.
type scopeSpec struct {
	Scope    string
	Admin    bool
	Optional string // empty = always required
}

var scopeTable = []scopeSpec{
	{scopeDirectory, true, ""},
	{scopeGroupsRead, true, ""},
	{scopeLicensing, true, "license report"},
	{scopeGroupMember, true, "--copy-groups"},
	{scopeDataTransfer, true, "--drive-transfer native"},
	{scopeUserWrite, true, "--account suspend|delete"},
	{scopeGmailRead, false, ""},
	{scopeGmailInsert, false, ""},
	{scopeGmailLabels, false, ""},
	{scopeGmailSharing, false, "--forward"},
	{scopeDrive, false, ""},
	{scopeCalendar, false, ""},
}

// allScopes is everything the delegation link pre-fills. Optional scopes can be removed
// in the Admin console before authorizing; the features that need them are then unavailable.
func allScopes() []string {
	out := make([]string, 0, len(scopeTable))
	for _, s := range scopeTable {
		out = append(out, s.Scope)
	}
	return out
}

var gmailScopes = []string{scopeGmailRead, scopeGmailInsert, scopeGmailLabels}

// bootstrapToken returns an access token for the Google Cloud administrator: from
// GWSADMIN_ACCESS_TOKEN or from `gcloud auth print-access-token`. It is only used by
// `setup`, `doctor` and keyless mode.
func bootstrapToken(ctx context.Context) (string, error) {
	if t := strings.TrimSpace(os.Getenv("GWSADMIN_ACCESS_TOKEN")); t != "" {
		return t, nil
	}
	gcloud := findGcloud()
	if gcloud == "" {
		return "", errors.New("the gcloud CLI was not found: run `gwsadmin doctor` for install steps, or set GWSADMIN_ACCESS_TOKEN")
	}
	out, err := exec.CommandContext(ctx, gcloud, "auth", "print-access-token").Output()
	if err != nil {
		return "", fmt.Errorf("could not get an administrator token: sign in with `gwsadmin login` or set GWSADMIN_ACCESS_TOKEN (%v)", err)
	}
	t := strings.TrimSpace(string(out))
	if t == "" {
		return "", errors.New("gcloud returned an empty token; sign in with `gwsadmin login`")
	}
	return t, nil
}

// signer signs a JWT (RS256) as the service account.
type signer interface {
	Sign(ctx context.Context, claims []byte) (string, error)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// keySigner signs locally with the service account's private key.
type keySigner struct {
	key   *rsa.PrivateKey
	keyID string
}

func loadKeySigner(path string) (*keySigner, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read the service account key: %w", err)
	}
	var k struct {
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
	}
	if err := json.Unmarshal(data, &k); err != nil || k.PrivateKey == "" {
		return nil, fmt.Errorf("%s is not a valid service account key", path)
	}
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return nil, fmt.Errorf("%s: private_key is not PEM", path)
	}
	var rk *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		if rk, ok = parsed.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("%s: the key is not RSA", path)
		}
	} else if rk, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		return nil, fmt.Errorf("%s: invalid private key", path)
	}
	return &keySigner{key: rk, keyID: k.PrivateKeyID}, nil
}

func (s *keySigner) Sign(_ context.Context, claims []byte) (string, error) {
	hdr := map[string]string{"alg": "RS256", "typ": "JWT"}
	if s.keyID != "" {
		hdr["kid"] = s.keyID
	}
	h, _ := json.Marshal(hdr)
	input := b64(h) + "." + b64(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64(sig), nil
}

// iamSigner signs without a local key: it calls projects.serviceAccounts.signJwt on IAM
// Credentials with the administrator's token (needs roles/iam.serviceAccountTokenCreator).
type iamSigner struct {
	c       *Client
	saEmail string
}

func (s *iamSigner) Sign(ctx context.Context, claims []byte) (string, error) {
	tok, err := bootstrapToken(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		SignedJwt string `json:"signedJwt"`
	}
	u := s.c.URL(hostIAMCred, "/v1/projects/-/serviceAccounts/"+url.PathEscape(s.saEmail)+":signJwt", nil)
	if err := s.c.JSON(ctx, "POST", u, tok, map[string]string{"payload": string(claims)}, &out); err != nil {
		return "", fmt.Errorf("signJwt: %w", err)
	}
	return out.SignedJwt, nil
}

type cachedToken struct {
	token string
	exp   time.Time
}

// Auth gets access tokens that impersonate users through domain-wide delegation.
type Auth struct {
	c       *Client
	saEmail string
	signer  signer
	mu      sync.Mutex
	cache   map[string]cachedToken
}

func newAuth(c *Client, cfg *Config) (*Auth, error) {
	a := &Auth{c: c, saEmail: cfg.SAEmail, cache: map[string]cachedToken{}}
	switch cfg.AuthMode {
	case "keyless":
		a.signer = &iamSigner{c: c, saEmail: cfg.SAEmail}
	default:
		ks, err := loadKeySigner(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		a.signer = ks
	}
	return a, nil
}

// Token returns an access token for `sub` with the given scopes.
func (a *Auth) Token(ctx context.Context, sub string, scopes ...string) (string, error) {
	key := strings.ToLower(sub) + "|" + strings.Join(scopes, " ")
	a.mu.Lock()
	defer a.mu.Unlock()
	if t, ok := a.cache[key]; ok && time.Until(t.exp) > 2*time.Minute {
		return t.token, nil
	}
	tokenURL := "https://" + hostOAuth + "/token"
	now := time.Now()
	claims, _ := json.Marshal(map[string]any{
		"iss":   a.saEmail,
		"sub":   sub,
		"scope": strings.Join(scopes, " "),
		// aud is always the real endpoint, even when tests redirect the request.
		"aud": tokenURL,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	})
	jwt, err := a.signer.Sign(ctx, claims)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {jwt},
	}.Encode()
	data, err := a.c.do(ctx, &request{
		Method:      "POST",
		URL:         a.c.URL(hostOAuth, "/token", nil),
		ContentType: "application/x-www-form-urlencoded",
		Body:        func() (io.Reader, error) { return bytes.NewReader([]byte(form)), nil },
	})
	if err != nil {
		return "", fmt.Errorf("token for %s: %w", sub, err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("token for %s: unexpected response", sub)
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	a.cache[key] = cachedToken{token: out.AccessToken, exp: now.Add(time.Duration(out.ExpiresIn) * time.Second)}
	return out.AccessToken, nil
}

// delegationURL is the direct link (no URL shortener) to authorize domain-wide
// delegation in the Admin console.
func delegationURL(clientID, admin string) string {
	q := url.Values{
		"clientScopeToAdd":  {strings.Join(allScopes(), ",")},
		"clientIdToAdd":     {clientID},
		"overwriteClientId": {"true"},
	}
	if admin != "" {
		q.Set("authuser", admin)
	}
	return "https://admin.google.com/ac/owl/domainwidedelegation?" + q.Encode()
}

// checkDelegation requests a token for each scope separately, the only way to learn
// which scopes the Admin console entry really grants. `need` marks optional scopes that
// the caller requires. With adminToo false, the administrator's scopes are skipped (they
// do not depend on the user). It returns whether every required scope that was tested
// passed, and the granted set.
func checkDelegation(ctx context.Context, a *Auth, cfg *Config, user string, w io.Writer, need map[string]bool, adminToo bool) (bool, map[string]bool) {
	ok := true
	granted := map[string]bool{}
	for _, s := range scopeTable {
		sub := user
		if s.Admin {
			if !adminToo {
				continue
			}
			sub = cfg.AdminEmail
		}
		required := s.Optional == "" || need[s.Scope]
		_, err := a.Token(ctx, sub, s.Scope)
		res := "PASS"
		switch {
		case err == nil:
			granted[s.Scope] = true
		case required:
			res = "FAIL"
			ok = false
		default:
			res = "not granted"
		}
		if err != nil {
			if r := apiReason(err); r != "" && r != "unauthorized_client" {
				res += " (" + r + ")"
			}
		}
		if s.Optional != "" {
			res += "  [optional: " + s.Optional + "]"
		}
		fmt.Fprintf(w, "  %-28s %-32s %s\n", sub, strings.TrimPrefix(s.Scope, scopePrefix), res)
	}
	return ok, granted
}
