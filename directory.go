package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// dirUser is the part of a Directory user the CLI needs.
type dirUser struct {
	ID               string   `json:"id"`
	PrimaryEmail     string   `json:"primaryEmail"`
	CustomerID       string   `json:"customerId"`
	OrgUnitPath      string   `json:"orgUnitPath"`
	Suspended        bool     `json:"suspended"`
	Archived         bool     `json:"archived"`
	IsAdmin          bool     `json:"isAdmin"`
	IsDelegatedAdmin bool     `json:"isDelegatedAdmin"`
	Aliases          []string `json:"aliases"`
}

// getUser reads a user from the Directory API, impersonating the administrator. It only
// succeeds for users of the administrator's own Workspace account.
func getUser(ctx context.Context, c *Client, a *Auth, cfg *Config, email string) (*dirUser, error) {
	tok, err := a.Token(ctx, cfg.AdminEmail, scopeDirectory)
	if err != nil {
		return nil, err
	}
	var u dirUser
	q := url.Values{"fields": {"id,primaryEmail,customerId,orgUnitPath,suspended,archived,isAdmin,isDelegatedAdmin,aliases"}}
	if err := c.JSON(ctx, "GET", c.URL(hostAdmin, "/admin/directory/v1/users/"+url.PathEscape(email), q), tok, nil, &u); err != nil {
		return nil, fmt.Errorf("user %s: %w", email, err)
	}
	return &u, nil
}

var accountHeader = []string{"primaryEmail", "orgUnitPath", "suspended", "archived", "isAdmin", "isDelegatedAdmin", "aliases"}

func accountRow(u *dirUser) []string {
	return []string{u.PrimaryEmail, u.OrgUnitPath, strconv.FormatBool(u.Suspended), strconv.FormatBool(u.Archived),
		strconv.FormatBool(u.IsAdmin), strconv.FormatBool(u.IsDelegatedAdmin), strings.Join(u.Aliases, " ")}
}

// ---- Groups ----

var groupsHeader = []string{"user", "groupEmail", "groupName", "groupId", "role", "directMembersCount"}

// Groups lists the groups `user` is a direct member of, with the user's role in each.
// Memberships inherited through another group are not returned by the API.
func Groups(ctx context.Context, c *Client, a *Auth, cfg *Config, user string) ([][]string, error) {
	tok := func() (string, error) { return a.Token(ctx, cfg.AdminEmail, scopeGroupsRead) }
	type group struct {
		ID                 string `json:"id"`
		Email              string `json:"email"`
		Name               string `json:"name"`
		DirectMembersCount string `json:"directMembersCount"`
	}
	var groups []group
	q := url.Values{"userKey": {user}, "maxResults": {"200"}, "fields": {"nextPageToken,groups(id,email,name,directMembersCount)"}}
	err := c.pages(ctx, hostAdmin, "/admin/directory/v1/groups", q, tok, func(page json.RawMessage) error {
		var p struct {
			Groups []group `json:"groups"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return err
		}
		groups = append(groups, p.Groups...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list groups of %s: %w", user, err)
	}
	var rows [][]string
	for _, g := range groups {
		t, err := tok()
		if err != nil {
			return nil, err
		}
		var m struct {
			Role string `json:"role"`
		}
		u := c.URL(hostAdmin, "/admin/directory/v1/groups/"+url.PathEscape(g.ID)+"/members/"+url.PathEscape(user), url.Values{"fields": {"role"}})
		role := "MEMBER"
		if err := c.JSON(ctx, "GET", u, t, nil, &m); err != nil {
			role = "unknown"
			fmt.Printf("  warning: could not read the role of %s in %s: %v\n", user, g.Email, err)
		} else if m.Role != "" {
			role = m.Role
		}
		rows = append(rows, []string{user, g.Email, g.Name, g.ID, role, g.DirectMembersCount})
	}
	return rows, nil
}

// CopyGroups adds `target` to every group in `rows` (from Groups) with the role the source
// has. The source stays a member. It returns one result row per group and the error count.
func CopyGroups(ctx context.Context, c *Client, a *Auth, cfg *Config, rows [][]string, target string) ([][]string, int) {
	var out [][]string
	failed := 0
	for _, r := range rows {
		groupEmail, groupID, role := r[1], r[3], r[4]
		status := "added"
		if role == "unknown" {
			role = "MEMBER"
		}
		tok, err := a.Token(ctx, cfg.AdminEmail, scopeGroupMember)
		if err == nil {
			u := c.URL(hostAdmin, "/admin/directory/v1/groups/"+url.PathEscape(groupID)+"/members", url.Values{"fields": {"id"}})
			err = c.JSON(ctx, "POST", u, tok, map[string]string{"email": target, "role": role}, nil)
		}
		switch {
		case apiStatus(err) == 409:
			status = "already a member (role left unchanged)"
		case err != nil:
			status = "ERROR: " + err.Error()
			failed++
		}
		out = append(out, []string{groupEmail, groupID, target, role, status})
	}
	return out, failed
}

// TransferOwnedGroups makes `target` an owner of every group the source owns (rows from
// Groups). A target that is already a member is promoted. The source stays an owner
// until its account is deleted. It returns one result row per owned group and the error count.
func TransferOwnedGroups(ctx context.Context, c *Client, a *Auth, cfg *Config, rows [][]string, target string) ([][]string, int) {
	var out [][]string
	failed := 0
	for _, r := range rows {
		groupEmail, groupID := r[1], r[3]
		if r[4] != "OWNER" {
			continue
		}
		status := "added as owner"
		tok, err := a.Token(ctx, cfg.AdminEmail, scopeGroupMember)
		if err == nil {
			members := "/admin/directory/v1/groups/" + url.PathEscape(groupID) + "/members"
			err = c.JSON(ctx, "POST", c.URL(hostAdmin, members, url.Values{"fields": {"id"}}), tok, map[string]string{"email": target, "role": "OWNER"}, nil)
			if apiStatus(err) == 409 {
				status = "promoted to owner"
				err = c.JSON(ctx, "PATCH", c.URL(hostAdmin, members+"/"+url.PathEscape(target), url.Values{"fields": {"role"}}), tok, map[string]string{"role": "OWNER"}, nil)
			}
		}
		if err != nil {
			status = "ERROR: " + err.Error()
			failed++
		}
		out = append(out, []string{groupEmail, groupID, target, "OWNER", status})
	}
	return out, failed
}

// ---- Licenses ----

// licenseProducts are the product IDs of the Enterprise License Manager API
// (https://developers.google.com/workspace/admin/licensing/v1/how-tos/products).
// A product the customer does not own simply returns no assignments.
var licenseProducts = []string{
	"Google-Apps", "101031", "101037", "101034", "101047", "101068", "Google-Vault", "101001", "101005",
	"101033", "101035", "101036", "101038", "101039", "101040", "101043", "101049", "101050", "101052", "101054",
}

var licensesHeader = []string{"user", "productId", "productName", "skuId", "skuName"}

// Licenses reports the licenses assigned to the given users. The API has no per-user
// listing, so every assignment of each product is paged through and filtered.
// Per-product errors are returned as warnings: a missing product is not a failure.
func Licenses(ctx context.Context, c *Client, a *Auth, cfg *Config, customerID string, users ...string) (rows [][]string, warnings []string, err error) {
	want := map[string]bool{}
	for _, u := range users {
		want[strings.ToLower(u)] = true
	}
	tok := func() (string, error) { return a.Token(ctx, cfg.AdminEmail, scopeLicensing) }
	for _, product := range licenseProducts {
		if ctx.Err() != nil {
			return rows, warnings, ctx.Err()
		}
		q := url.Values{"customerId": {customerID}, "maxResults": {"1000"}, "fields": {"nextPageToken,items(userId,productId,productName,skuId,skuName)"}}
		perr := c.pages(ctx, hostLicensing, "/apps/licensing/v1/product/"+url.PathEscape(product)+"/users", q, tok, func(page json.RawMessage) error {
			var p struct {
				Items []struct {
					UserID, ProductID, ProductName, SkuID, SkuName string
				} `json:"items"`
			}
			if err := json.Unmarshal(page, &p); err != nil {
				return err
			}
			for _, it := range p.Items {
				if want[strings.ToLower(it.UserID)] {
					rows = append(rows, []string{it.UserID, it.ProductID, it.ProductName, it.SkuID, it.SkuName})
				}
			}
			return nil
		})
		switch s := apiStatus(perr); {
		case perr == nil:
		case s == 400 || s == 404:
			// Product not available to this customer.
		case s == 401 || (s == 403 && apiReason(perr) != "rateLimitExceeded" && len(rows) == 0 && product == licenseProducts[0]):
			// Not allowed at all: no point asking for the remaining products.
			return rows, warnings, fmt.Errorf("list licenses: %w", perr)
		default:
			warnings = append(warnings, fmt.Sprintf("product %s: %v", product, perr))
		}
	}
	return rows, warnings, nil
}
