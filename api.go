package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Google API hosts used by the CLI. No other host is contacted.
const (
	hostOAuth     = "oauth2.googleapis.com"
	hostAdmin     = "admin.googleapis.com"
	hostGmail     = "gmail.googleapis.com"
	hostDrive     = "www.googleapis.com"
	hostCal       = "www.googleapis.com"
	hostLicensing = "licensing.googleapis.com"
	hostCRM       = "cloudresourcemanager.googleapis.com"
	hostSvcUse    = "serviceusage.googleapis.com"
	hostIAM       = "iam.googleapis.com"
	hostIAMCred   = "iamcredentials.googleapis.com"
)

// sleep is replaceable in tests.
var sleep = time.Sleep

// APIError is an error returned by a Google API.
type APIError struct {
	Status  int
	Reason  string
	Message string
}

func (e *APIError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.Status, e.Reason, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

func apiStatus(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func apiReason(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return ""
}

// backoff is the wait before retry n (1-based): exponential, capped at a minute.
func backoff(n int) time.Duration {
	wait := time.Duration(1<<uint(n)) * time.Second
	if n > 5 || wait > 60*time.Second {
		wait = 60 * time.Second
	}
	return wait
}

// Client makes HTTP requests with retries and exponential backoff.
type Client struct {
	HTTP *http.Client
	// Override redirects every request to <Override>/<host><path> (tests only).
	Override   string
	MaxRetries int
}

func newClient() *Client {
	return &Client{
		HTTP:       &http.Client{Timeout: 10 * time.Minute},
		Override:   os.Getenv("GWSADMIN_ENDPOINT_OVERRIDE"),
		MaxRetries: 8,
	}
}

// URL builds an endpoint URL. q may be nil.
func (c *Client) URL(host, path string, q url.Values) string {
	base := "https://" + host
	if c.Override != "" {
		base = strings.TrimRight(c.Override, "/") + "/" + host
	}
	u := base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

// request describes a retryable request.
type request struct {
	Method      string
	URL         string
	Token       string
	ContentType string
	// Body is called on every attempt so uploads can be retried.
	Body func() (io.Reader, error)
	// RetryStatus lists extra HTTP codes to retry (e.g. 404 while a resource propagates).
	RetryStatus []int
	// MaxRetries, when > 0, replaces the client's value.
	MaxRetries int
}

var retryReasons = map[string]bool{
	"rateLimitExceeded":     true,
	"userRateLimitExceeded": true,
	"backendError":          true,
	"quotaExceeded":         false,
}

func parseAPIError(status int, body []byte) *APIError {
	ae := &APIError{Status: status, Message: strings.TrimSpace(string(body))}
	// API format: {"error":{"code":..,"message":..,"errors":[{"reason":..}],"status":..}}
	var g struct {
		Error json.RawMessage `json:"error"`
		Desc  string          `json:"error_description"`
	}
	if json.Unmarshal(body, &g) != nil || len(g.Error) == 0 {
		if len(ae.Message) > 300 {
			ae.Message = ae.Message[:300]
		}
		return ae
	}
	var obj struct {
		Message string `json:"message"`
		Status  string `json:"status"`
		Errors  []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
	}
	if json.Unmarshal(g.Error, &obj) == nil && (obj.Message != "" || obj.Status != "") {
		ae.Message = obj.Message
		ae.Reason = obj.Status
		if len(obj.Errors) > 0 && obj.Errors[0].Reason != "" {
			ae.Reason = obj.Errors[0].Reason
		}
		return ae
	}
	// OAuth format: {"error":"unauthorized_client","error_description":".."}
	var s string
	if json.Unmarshal(g.Error, &s) == nil {
		ae.Reason = s
		ae.Message = g.Desc
	}
	return ae
}

func (c *Client) shouldRetry(r *request, ae *APIError) bool {
	if ae.Status == 429 || ae.Status >= 500 {
		return true
	}
	if ae.Status == 403 && retryReasons[ae.Reason] {
		return true
	}
	for _, s := range r.RetryStatus {
		if s == ae.Status {
			return true
		}
	}
	return false
}

// do runs the request and returns the response body.
func (c *Client) do(ctx context.Context, r *request) ([]byte, error) {
	max := c.MaxRetries
	if r.MaxRetries > 0 {
		max = r.MaxRetries
	}
	var lastErr error
	for n := 1; n <= max; n++ {
		var body io.Reader
		if r.Body != nil {
			b, err := r.Body()
			if err != nil {
				return nil, err
			}
			body = b
		}
		req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, body)
		if err != nil {
			return nil, err
		}
		if r.Token != "" {
			req.Header.Set("Authorization", "Bearer "+r.Token)
		}
		if r.ContentType != "" {
			req.Header.Set("Content-Type", r.ContentType)
		}
		req.Header.Set("User-Agent", "gwsadmin/"+version)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
		} else {
			data, rerr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if rerr != nil {
				lastErr = rerr
			} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return data, nil
			} else {
				ae := parseAPIError(resp.StatusCode, data)
				if !c.shouldRetry(r, ae) {
					return nil, ae
				}
				lastErr = ae
			}
		}
		if n == max {
			break
		}
		wait := time.Duration(1<<uint(n)) * time.Second
		if wait > 60*time.Second {
			wait = 60 * time.Second
		}
		wait += time.Duration(rand.Intn(1000)) * time.Millisecond
		if n > 3 {
			fmt.Fprintf(os.Stderr, "\n  temporary error (%v); retry %d/%d in %s\n", lastErr, n+1, max, wait.Round(time.Second))
		}
		sleep(wait)
	}
	return nil, lastErr
}

// JSON makes a request with an optional JSON body and decodes the response into out (if not nil).
func (c *Client) JSON(ctx context.Context, method, u, token string, in, out any, opts ...func(*request)) error {
	r := &request{Method: method, URL: u, Token: token}
	if in != nil {
		payload, err := json.Marshal(in)
		if err != nil {
			return err
		}
		r.ContentType = "application/json"
		r.Body = func() (io.Reader, error) { return bytes.NewReader(payload), nil }
	}
	for _, o := range opts {
		o(r)
	}
	data, err := c.do(ctx, r)
	if err != nil {
		return err
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func withRetryStatus(codes ...int) func(*request) {
	return func(r *request) { r.RetryStatus = append(r.RetryStatus, codes...) }
}

func withMaxRetries(n int) func(*request) {
	return func(r *request) { r.MaxRetries = n }
}

// pages walks a collection paginated with pageToken/nextPageToken. The token is requested
// for every page because a long listing can outlive an access token (1 hour).
func (c *Client) pages(ctx context.Context, host, path string, q url.Values, token func() (string, error), each func(page json.RawMessage) error) error {
	if q == nil {
		q = url.Values{}
	}
	for {
		tok, err := token()
		if err != nil {
			return err
		}
		var raw json.RawMessage
		if err := c.JSON(ctx, "GET", c.URL(host, path, q), tok, nil, &raw); err != nil {
			return err
		}
		if err := each(raw); err != nil {
			return err
		}
		var np struct {
			Next string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(raw, &np); err != nil {
			return err
		}
		if np.Next == "" {
			return nil
		}
		q.Set("pageToken", np.Next)
	}
}
