package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Calendar groups the Calendar v3 calls.
type Calendar struct {
	c     *Client
	auth  *Auth
	admin string
}

func (k *Calendar) token(ctx context.Context, user string) (string, error) {
	return k.auth.Token(ctx, user, scopeCalendar)
}

func (k *Calendar) url(path string, q url.Values) string {
	return k.c.URL(hostCal, "/calendar/v3"+path, q)
}

type calEntry struct {
	ID         string `json:"id"`
	Summary    string `json:"summary"`
	AccessRole string `json:"accessRole"`
	Primary    bool   `json:"primary"`
	DataOwner  string `json:"dataOwner"`
}

// ownedBy reports whether the secondary calendar belongs to the user.
func (e *calEntry) ownedBy(user string) bool {
	if e.Primary || e.AccessRole != "owner" {
		return false
	}
	if e.DataOwner != "" {
		return strings.EqualFold(e.DataOwner, user)
	}
	// Without dataOwner, only regular secondary calendars are considered.
	return strings.HasSuffix(e.ID, "@group.calendar.google.com")
}

var calendarsHeader = []string{"primaryEmail", "calendarId", "summary", "accessRole", "dataOwner", "transferable"}

// Secondary lists the user's non-primary calendars.
func (k *Calendar) Secondary(ctx context.Context, user string) ([]calEntry, error) {
	tok := func() (string, error) { return k.token(ctx, user) }
	var out []calEntry
	q := url.Values{"maxResults": {"250"}, "showHidden": {"true"}}
	err := k.c.pages(ctx, hostCal, "/calendar/v3/users/me/calendarList", q, tok, func(page json.RawMessage) error {
		var p struct {
			Items []calEntry `json:"items"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		for _, e := range p.Items {
			if !e.Primary {
				out = append(out, e)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list calendars of %s: %w", user, err)
	}
	return out, nil
}

func calendarRows(user string, cals []calEntry) [][]string {
	var rows [][]string
	for _, e := range cals {
		rows = append(rows, []string{user, e.ID, e.Summary, e.AccessRole, e.DataOwner, strconv.FormatBool(e.ownedBy(user))})
	}
	return rows
}

var eventsHeader = []string{"primaryEmail", "id", "summary", "start", "end", "status", "organizer", "isOrganizer", "attendees", "recurring"}

// FutureEvents lists the future events of the primary calendar. It is informational
// only: these events are not transferred and have to be reviewed by hand.
func (k *Calendar) FutureEvents(ctx context.Context, user string) ([][]string, error) {
	tok := func() (string, error) { return k.token(ctx, user) }
	type when struct {
		DateTime string `json:"dateTime"`
		Date     string `json:"date"`
	}
	str := func(w when) string {
		if w.DateTime != "" {
			return w.DateTime
		}
		return w.Date
	}
	var rows [][]string
	q := url.Values{"timeMin": {time.Now().UTC().Format(time.RFC3339)}, "maxResults": {"2500"}}
	err := k.c.pages(ctx, hostCal, "/calendar/v3/calendars/primary/events", q, tok, func(page json.RawMessage) error {
		var p struct {
			Items []struct {
				ID        string `json:"id"`
				Summary   string `json:"summary"`
				Status    string `json:"status"`
				Start     when   `json:"start"`
				End       when   `json:"end"`
				Organizer struct {
					Email string `json:"email"`
					Self  bool   `json:"self"`
				} `json:"organizer"`
				Attendees  []json.RawMessage `json:"attendees"`
				Recurrence []string          `json:"recurrence"`
			} `json:"items"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		for _, e := range p.Items {
			rows = append(rows, []string{user, e.ID, e.Summary, str(e.Start), str(e.End), e.Status, e.Organizer.Email,
				strconv.FormatBool(e.Organizer.Self), strconv.Itoa(len(e.Attendees)), strconv.FormatBool(len(e.Recurrence) > 0)})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list events of %s: %w", user, err)
	}
	return rows, nil
}

var eventsResultHeader = []string{"id", "summary", "start", "status"}

// DeleteOwnEvents deletes the future events of the primary calendar that the user
// organizes (rows from FutureEvents). Deleting as the organizer removes the event, the
// whole series when it repeats, from every guest's calendar; no email is sent. Events
// organized by others are not touched. It returns one row per event and the error count.
func (k *Calendar) DeleteOwnEvents(ctx context.Context, user string, rows [][]string) ([][]string, int) {
	var out [][]string
	failed := 0
	for _, r := range rows {
		if r[7] != "true" {
			continue
		}
		status := "deleted"
		tok, err := k.token(ctx, user)
		if err == nil {
			err = k.c.JSON(ctx, "DELETE", k.url("/calendars/primary/events/"+url.PathEscape(r[1]), url.Values{"sendUpdates": {"none"}}), tok, nil, nil)
		}
		switch s := apiStatus(err); {
		case s == 404 || s == 410:
			status = "already gone"
		case err != nil:
			status = "ERROR: " + err.Error()
			failed++
		}
		out = append(out, []string{r[1], r[2], r[3], status})
	}
	return out, failed
}

var calTransferHeader = []string{"calendarId", "summary", "newOwner", "method", "status"}

// TransferSecondary transfers the source's secondary calendars to the target and adds
// them to the target's calendar list.
//
// It uses calendars.transferOwnership (an admin API), which changes the data owner. If
// that fails, the target is left as a manager of the calendar (owner role in the ACL) so
// access is not lost, but the row is reported as an ERROR: since October 2025 a secondary
// calendar belongs to its data owner and the ACL owner role does not change that, so the
// calendar would stay tied to the source account.
func (k *Calendar) TransferSecondary(ctx context.Context, source, target string, cals []calEntry) (rows [][]string, failed int) {
	for _, e := range cals {
		if !e.ownedBy(source) {
			continue
		}
		calPath := "/calendars/" + url.PathEscape(e.ID)
		method := "transferOwnership"
		var notTransferred error
		tok, err := k.token(ctx, k.admin)
		if err == nil {
			q := url.Values{"newDataOwner": {target}, "useAdminAccess": {"true"}}
			err = k.c.JSON(ctx, "POST", k.url(calPath+"/transferOwnership", q), tok, nil, nil, withMaxRetries(3))
		}
		aclOnly := false
		if err != nil {
			first := err
			method = "acl owner"
			var stok string
			if stok, err = k.token(ctx, source); err == nil {
				err = k.c.JSON(ctx, "POST", k.url(calPath+"/acl", url.Values{"sendNotifications": {"false"}}), stok, map[string]any{
					"role":  "owner",
					"scope": map[string]string{"type": "user", "value": target},
				}, nil)
			}
			if err != nil {
				err = fmt.Errorf("transferOwnership: %v; acl: %w", first, err)
			} else {
				aclOnly = true
				notTransferred = first
			}
		}
		if err == nil {
			// Make the calendar show up in the target's calendar list.
			var ttok string
			if ttok, err = k.token(ctx, target); err == nil {
				err = k.c.JSON(ctx, "POST", k.url("/users/me/calendarList", nil), ttok, map[string]any{"id": e.ID, "selected": true}, nil)
				if apiStatus(err) == 409 {
					err = nil
				}
			}
			if err != nil {
				err = fmt.Errorf("could not add it to the target's calendar list: %w", err)
			}
		}
		if err == nil && aclOnly {
			err = fmt.Errorf("data ownership NOT transferred (%v); the target was only made a manager of the calendar. Transfer it from the Admin console before deleting the account", notTransferred)
		}
		status := "ok"
		if err != nil {
			status = "ERROR: " + err.Error()
			failed++
		}
		rows = append(rows, []string{e.ID, e.Summary, target, method, status})
	}
	return rows, failed
}
