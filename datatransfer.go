package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// The Admin SDK Data Transfer API moves everything a user owns in an application to
// another user, on Google's side: the same transfer the Admin console offers under
// "Transfer data". For Drive it replaces the file-by-file transfer, which has to list
// and re-own every file through the Drive API.
//
// https://developers.google.com/workspace/admin/data-transfer/v1/transfer-data

// dtString reads an ID the API documents as a string (int64 format) but that is accepted
// here as a bare number too.
type dtString string

func (s *dtString) UnmarshalJSON(b []byte) error {
	*s = dtString(strings.Trim(string(b), `"`))
	return nil
}

type dtApplication struct {
	ID   dtString `json:"id"`
	Name string   `json:"name"`
}

type dtParam struct {
	Key   string   `json:"key"`
	Value []string `json:"value"`
}

type dtAppTransfer struct {
	ApplicationID dtString  `json:"applicationId"`
	Params        []dtParam `json:"applicationTransferParams,omitempty"`
	Status        string    `json:"applicationTransferStatus,omitempty"`
}

type dataTransfer struct {
	ID            string          `json:"id,omitempty"`
	OldOwner      string          `json:"oldOwnerUserId"`
	NewOwner      string          `json:"newOwnerUserId"`
	Apps          []dtAppTransfer `json:"applicationDataTransfers"`
	OverallStatus string          `json:"overallTransferStatusCode,omitempty"`
	RequestTime   string          `json:"requestTime,omitempty"`
}

// status is the state of the transfer, falling back to the application's own status.
func (t *dataTransfer) status() string {
	if t.OverallStatus != "" {
		return t.OverallStatus
	}
	if len(t.Apps) > 0 {
		return t.Apps[0].Status
	}
	return ""
}

// DataTransfer groups the Admin SDK Data Transfer calls, made as the administrator.
type DataTransfer struct {
	c    *Client
	auth *Auth
	cfg  *Config
}

func (d *DataTransfer) token(ctx context.Context) (string, error) {
	return d.auth.Token(ctx, d.cfg.AdminEmail, scopeDataTransfer)
}

// DriveApp finds the Drive application among those that support data transfer for the
// customer. The ID is looked up rather than hardcoded: Google's own list of application
// IDs says it "might not be up to date".
func (d *DataTransfer) DriveApp(ctx context.Context, customerID string) (*dtApplication, error) {
	var apps []dtApplication
	q := url.Values{"maxResults": {"100"}}
	if customerID != "" {
		q.Set("customerId", customerID)
	}
	err := d.c.pages(ctx, hostAdmin, "/admin/datatransfer/v1/applications", q, func() (string, error) { return d.token(ctx) }, func(page json.RawMessage) error {
		var p struct {
			Applications []dtApplication `json:"applications"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		apps = append(apps, p.Applications...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list data transfer applications: %w", err)
	}
	var found []dtApplication
	var names []string
	for _, a := range apps {
		names = append(names, fmt.Sprintf("%s (%s)", a.Name, a.ID))
		if strings.Contains(strings.ToLower(a.Name), "drive") {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("expected exactly one Drive application for data transfer, found %d among: %s", len(found), strings.Join(names, ", "))
	}
	return &found[0], nil
}

// Insert asks Google to move every Drive file the source owns to the target, private
// and shared ones alike (without PRIVACY_LEVEL only the shared ones are moved).
func (d *DataTransfer) Insert(ctx context.Context, appID, oldOwnerID, newOwnerID string) (*dataTransfer, error) {
	tok, err := d.token(ctx)
	if err != nil {
		return nil, err
	}
	in := dataTransfer{OldOwner: oldOwnerID, NewOwner: newOwnerID, Apps: []dtAppTransfer{{
		ApplicationID: dtString(appID),
		Params:        []dtParam{{Key: "PRIVACY_LEVEL", Value: []string{"PRIVATE", "SHARED"}}},
	}}}
	var out dataTransfer
	// A single attempt: a retried POST could start a second transfer.
	if err := d.c.JSON(ctx, "POST", d.c.URL(hostAdmin, "/admin/datatransfer/v1/transfers", nil), tok, in, &out, withMaxRetries(1)); err != nil {
		return nil, fmt.Errorf("start the Drive data transfer (it was not retried; check the Admin console before running again): %w", err)
	}
	if out.ID == "" {
		return nil, errors.New("start the Drive data transfer: Google returned no transfer ID")
	}
	return &out, nil
}

func (d *DataTransfer) Get(ctx context.Context, id string) (*dataTransfer, error) {
	tok, err := d.token(ctx)
	if err != nil {
		return nil, err
	}
	var out dataTransfer
	if err := d.c.JSON(ctx, "GET", d.c.URL(hostAdmin, "/admin/datatransfer/v1/transfers/"+url.PathEscape(id), nil), tok, nil, &out); err != nil {
		return nil, fmt.Errorf("data transfer %s: %w", id, err)
	}
	return &out, nil
}

// transferState is what a run leaves in drive-transfer.json, so that a later run waits
// for the same transfer instead of starting a second one.
type transferState struct {
	ID            string `json:"id"`
	Source        string `json:"source"`
	Target        string `json:"target"`
	ApplicationID string `json:"applicationId"`
	Application   string `json:"application"`
	Status        string `json:"status"`
	RequestTime   string `json:"requestTime,omitempty"`
}

func readTransferState(path string) (*transferState, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st transferState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &st, nil
}

func writeTransferState(path string, st *transferState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// The API does not document its status values, so only these are trusted; anything else
// is printed as it comes and treated as still running.
func transferDone(status string) bool   { return strings.EqualFold(status, "completed") }
func transferFailed(status string) bool { return strings.EqualFold(status, "failed") }

var (
	transferPollEvery = 15 * time.Second
	transferPollMax   = 30 * time.Minute
)

// errTransferPending means the transfer was started but had not finished when the wait
// ran out. It is still running at Google; another run resumes the wait.
var errTransferPending = errors.New("the Drive data transfer is still running at Google")

// RunDrive starts the native Drive transfer, or resumes the one recorded in statePath,
// and waits for it to finish.
func (d *DataTransfer) RunDrive(ctx context.Context, app *dtApplication, src, tgt *dirUser, statePath string) (*transferState, error) {
	st, err := readTransferState(statePath)
	if err != nil {
		return nil, err
	}
	if st != nil && (!strings.EqualFold(st.Source, src.PrimaryEmail) || !strings.EqualFold(st.Target, tgt.PrimaryEmail)) {
		return nil, fmt.Errorf("%s records a transfer from %s to %s; use another --dir", statePath, st.Source, st.Target)
	}
	if st != nil && transferFailed(st.Status) {
		fmt.Printf("  the previous transfer %s failed; starting a new one\n", st.ID)
		st = nil
	}
	if st == nil {
		t, err := d.Insert(ctx, string(app.ID), src.ID, tgt.ID)
		if err != nil {
			return nil, err
		}
		st = &transferState{ID: t.ID, Source: src.PrimaryEmail, Target: tgt.PrimaryEmail, ApplicationID: string(app.ID),
			Application: app.Name, Status: t.status(), RequestTime: t.RequestTime}
		if err := writeTransferState(statePath, st); err != nil {
			return st, fmt.Errorf("the transfer %s was started but could not be recorded: %w", st.ID, err)
		}
		fmt.Printf("  transfer %s requested (status: %s)\n", st.ID, orUnknown(st.Status))
	} else {
		fmt.Printf("  resuming transfer %s, requested %s\n", st.ID, orUnknown(st.RequestTime))
	}

	last := ""
	for waited := time.Duration(0); ; waited += transferPollEvery {
		if transferDone(st.Status) {
			return st, nil
		}
		if transferFailed(st.Status) {
			return st, fmt.Errorf("the Drive data transfer %s failed at Google", st.ID)
		}
		if waited >= transferPollMax {
			return st, errTransferPending
		}
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		sleep(transferPollEvery)
		t, err := d.Get(ctx, st.ID)
		if err != nil {
			return st, err
		}
		st.Status = t.status()
		if st.Status != last {
			fmt.Printf("  status: %s\n", orUnknown(st.Status))
			last = st.Status
			if err := writeTransferState(statePath, st); err != nil {
				return st, err
			}
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
