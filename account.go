package main

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// What happens to the source account once its data has moved. Google has no "offboarded"
// state: an account is left active, suspended (it keeps its license and its address, and
// nobody can sign in), or deleted (the license is released and the address can be given
// to the target as an alias, so mail sent to it keeps arriving).
const (
	accountAsk     = "ask"
	accountKeep    = "keep"
	accountSuspend = "suspend"
	accountDelete  = "delete"
)

// readLine reads one answer from the terminal. Tests replace it.
var readLine = func() string {
	line, _ := stdin.ReadString('\n')
	return strings.TrimSpace(line)
}

// One reader for every prompt: a new one per question would swallow the answers that a
// script pipes in ahead of time.
var stdin = bufio.NewReader(os.Stdin)

// askAccountAction asks what to do with the source account. Deleting asks for the address
// to be typed, because it is the one step of an offboarding that destroys data.
func askAccountAction(source, target string) string {
	fmt.Printf(`
What should happen to %s now?
  k) keep it active (nothing changes)
  s) suspend it: nobody can sign in; it keeps its data, its license and its address
  d) delete it and add its address as an alias of %s, so mail sent to it keeps arriving;
     the license is released and whatever was not moved is lost with the account
Choose [k/s/d] (default k): `, source, target)
	switch strings.ToLower(readLine()) {
	case "s", "suspend":
		return accountSuspend
	case "d", "delete":
		fmt.Printf("Type %s to confirm the deletion: ", source)
		if strings.EqualFold(readLine(), source) {
			return accountDelete
		}
		fmt.Println("  not confirmed; the account is kept")
	}
	return accountKeep
}

var accountResultHeader = []string{"action", "item", "status"}

// suspendUser blocks sign-in to the account. Its data, license and address stay.
func suspendUser(ctx context.Context, c *Client, a *Auth, cfg *Config, email string) error {
	tok, err := a.Token(ctx, cfg.AdminEmail, scopeUserWrite)
	if err != nil {
		return err
	}
	u := c.URL(hostAdmin, "/admin/directory/v1/users/"+url.PathEscape(email), url.Values{"fields": {"suspended"}})
	if err := c.JSON(ctx, "PATCH", u, tok, map[string]bool{"suspended": true}, nil); err != nil {
		return fmt.Errorf("suspend %s: %w", email, err)
	}
	return nil
}

// deleteUser deletes the account. Google keeps it restorable for 20 days.
func deleteUser(ctx context.Context, c *Client, a *Auth, cfg *Config, email string) error {
	tok, err := a.Token(ctx, cfg.AdminEmail, scopeUserWrite)
	if err != nil {
		return err
	}
	u := c.URL(hostAdmin, "/admin/directory/v1/users/"+url.PathEscape(email), nil)
	// A single attempt: a retry after a lost answer would find the account gone.
	if err := c.JSON(ctx, "DELETE", u, tok, nil, nil, withMaxRetries(1)); err != nil {
		return fmt.Errorf("delete %s: %w", email, err)
	}
	return nil
}

// addAlias gives `alias` to `user`. Right after a deletion Google may still hold the
// address (409), so that answer is retried for a few minutes.
func addAlias(ctx context.Context, c *Client, a *Auth, cfg *Config, user, alias string) error {
	tok, err := a.Token(ctx, cfg.AdminEmail, scopeUserWrite)
	if err != nil {
		return err
	}
	u := c.URL(hostAdmin, "/admin/directory/v1/users/"+url.PathEscape(user)+"/aliases", url.Values{"fields": {"alias"}})
	if err := c.JSON(ctx, "POST", u, tok, map[string]string{"alias": alias}, nil, withRetryStatus(409), withMaxRetries(8)); err != nil {
		return fmt.Errorf("add the alias %s to %s: %w", alias, user, err)
	}
	return nil
}

// closeAccount suspends or deletes the source. On deletion the source's address and its
// own aliases become aliases of the target. It returns the report rows and the error count.
func closeAccount(ctx context.Context, c *Client, a *Auth, cfg *Config, action string, src *dirUser, target string) ([][]string, int) {
	status := func(err error) string {
		if err != nil {
			return "ERROR: " + err.Error()
		}
		return "done"
	}
	source := src.PrimaryEmail
	if action == accountSuspend {
		err := suspendUser(ctx, c, a, cfg, source)
		if err != nil {
			return [][]string{{action, source, status(err)}}, 1
		}
		fmt.Printf("  %s is suspended\n", source)
		return [][]string{{action, source, status(nil)}}, 0
	}
	if err := deleteUser(ctx, c, a, cfg, source); err != nil {
		// Nothing was deleted, so the addresses are still taken: no alias is attempted.
		fmt.Printf("  ERROR: %v\n", err)
		return [][]string{{action, source, status(err)}}, 1
	}
	fmt.Printf("  %s is deleted (an administrator can restore it for 20 days)\n", source)
	rows := [][]string{{action, source, status(nil)}}
	failed := 0
	for _, alias := range append([]string{source}, src.Aliases...) {
		err := addAlias(ctx, c, a, cfg, target, alias)
		if err != nil {
			failed++
			fmt.Printf("  ERROR: %v\n    add it by hand in the Admin console: Users > %s > Alternate email addresses\n", err, target)
		} else {
			fmt.Printf("  %s is now an alias of %s\n", alias, target)
		}
		rows = append(rows, []string{"alias", alias + " -> " + target, status(err)})
	}
	return rows, failed
}
