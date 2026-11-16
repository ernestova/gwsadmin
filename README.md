# gwsadmin

A command-line tool to offboard Google Workspace users. It moves a departing user's mail,
Drive files, shared drive memberships and calendars to another user, and reports everything
else an administrator has to decide on (groups, forwarding, filters, licenses).

- **One binary, no dependencies.** Written in Go with the standard library only. It runs on
  macOS, Linux and Windows.
- **Self-provisioned.** `gwsadmin setup` creates the Google Cloud project, enables the APIs
  and creates the service account with your own Google Cloud session.
- **Talks only to Google.** Every API call goes to `*.googleapis.com`. No third-party OAuth
  client, URL shortener or download is involved. (Installing the gcloud CLI with
  `doctor --install` uses your system's package manager, which contacts its own servers.)
- **Not tied to one organization.** Nothing about a domain, project or account is built in.

## Build

```sh
go build -o gwsadmin .                                        # this machine
GOOS=windows GOARCH=amd64 go build -o gwsadmin.exe .          # Windows
GOOS=linux   GOARCH=amd64 go build -o gwsadmin-linux-amd64 .  # Linux
GOOS=darwin  GOARCH=arm64 go build -o gwsadmin-darwin-arm64 . # macOS (Apple silicon)
```

Go 1.22 or newer is the only build requirement.

## Quick start

```sh
# 1. See what this machine has and what is missing. Changes nothing.
gwsadmin doctor

# 2. If gcloud is missing, let doctor install it (asks first), then sign in.
gwsadmin doctor --install
gwsadmin login                 # over SSH it switches to gcloud's --no-browser flow

# 3. Provision (once). At the end it prints a link: open it as a super administrator
#    and click "Authorize" (domain-wide delegation).
gwsadmin setup --admin admin@example.com

# 4. Confirm everything is in place (delegation can take a few minutes to apply).
gwsadmin doctor --user someone@example.com

# 5. Offboard
gwsadmin offboard leaver@example.com receiver@example.com             # --plan, read-only
gwsadmin offboard leaver@example.com receiver@example.com --execute
gwsadmin offboard leaver@example.com receiver@example.com --delta     # new mail only
```

## What you need

| What | Why | How `doctor` checks it |
|---|---|---|
| The gcloud CLI, signed in, **or** `GWSADMIN_ACCESS_TOKEN` | Only for `setup`, and for every run in `--keyless` mode | Looks on `PATH` and in the usual install folders; asks Google who the token belongs to |
| Permission to create a Google Cloud project (`roles/resourcemanager.projectCreator`), or an existing project where you can enable APIs and create service accounts | `setup` | `testIamPermissions` on each organization you can see, or on the configured project |
| A Workspace **super administrator** | To authorize domain-wide delegation in the Admin console (Google has no API for this step) and to be impersonated for admin calls | Reads the administrator's role once delegation works |
| The Calendar "Manage Calendars" privilege on that administrator | Transferring secondary calendars | Not checkable in advance; a failure is reported per calendar |

### Installing gcloud

`gwsadmin doctor` prints the steps for your system and `gwsadmin doctor --install` runs them
after showing the command and asking:

| System | Automatic install uses | Otherwise |
|---|---|---|
| macOS | Homebrew: `brew install --cask gcloud-cli` (community-maintained cask) | Official archive from `dl.google.com` |
| Windows | winget: `winget install --id Google.CloudSDK -e` (community-maintained package) | Official `GoogleCloudSDKInstaller.exe` |
| Debian/Ubuntu | Google's apt repository (`google-cloud-cli`) | Official archive |
| Other Linux with snap | `sudo snap install google-cloud-cli --classic` | Official archive |
| Red Hat/Fedora | not automated; steps are printed | Official archive |

No gcloud at all is also fine: run `gcloud auth print-access-token` anywhere you are signed
in (Cloud Shell, for example) and pass the result in `GWSADMIN_ACCESS_TOKEN`.

## Commands

`doctor [--user <user>] [--install] [--yes]` reports the operating system, gcloud, the
signed-in Google Cloud account, your Google Cloud permissions, the configuration, each
delegated scope and the administrator's role, followed by a numbered list of what to fix.
Exit code 1 if anything needs attention.

`login [--no-browser]` signs in through gcloud. With `--no-browser`, or when it detects an
SSH session or no display, gcloud prints a command to run on a machine that has a browser.

`setup --admin <admin>` options: `--project <id>` (reuse or create that project),
`--parent organizations/<id>` or `folders/<id>`, `--sa-name <name>`, `--keyless` (no key on
disk; signs through IAM Credentials with your Google Cloud session; use it when the
`iam.disableServiceAccountKeyCreation` policy blocks keys), `--yes`, `--force`.

`check --user <user>` tests each delegated scope.

`offboard <source> <target>` options:

| Option | Effect |
|---|---|
| `--plan` (default) | Read-only: writes the inventory and a Drive preview |
| `--execute` | Performs the offboarding, after listing what it will touch and asking |
| `--delta` | Gmail only: copies mail that arrived since the last run |
| `--dir <folder>` | Working folder (default `~/workspace-offboarding/<source>__<target>`) |
| `--label-prefix <label>` | Gmail label for the restored mail (default `Offboarded/<source name>`) |
| `--folder-name <name>` | Drive folder for the transferred files (default `Offboarding - <source>`) |
| `--skip-shared` | Do not touch Drive files the source does not own |
| `--retain-role writer` | The source keeps editor access to the transferred files |
| `--copy-groups` | Also add the target to the source's groups, with the same role |
| `--forward` | Also forward the source's new mail to the target |
| `--yes` | Skip the confirmation |

Source and target may be in different domains of the same Workspace account. Both must be
primary addresses, not aliases.

Exit code `2` means the run finished but some items failed. The source account is never
deleted or suspended.

## What an offboarding does

| Item | `--plan` | `--execute` | Left on the source |
|---|---|---|---|
| Mail | - | **Copied** into the target under `Offboarded/<name>`, with dates, senders and unread state | Everything; the mailbox is untouched |
| Gmail labels | - | Recreated as sub-labels (`Offboarded/ana/Clients`, `Offboarded/ana/INBOX`) | Unchanged |
| My Drive files and folders | `drive-preview.csv` | **Ownership transferred** to the target, under one folder, structure preserved | Access removed, unless `--retain-role writer` |
| Shared drives | `shared-drives.csv` | Target gets the same role; files do not move | Still a member |
| Files of other owners shared with the source | in `drive-preview.csv` | Target gets the same access (skip with `--skip-shared`) | Keeps access |
| Secondary calendars | `calendars.csv` | Data ownership transferred, added to the target's list | - |
| Future events on the primary calendar | `future-events.csv` | Reported only | Unchanged |
| Groups | `groups.csv` with the role in each | Reported only; with `--copy-groups` the target is added with the same role | Still a member |
| Forwarding, filters, send-as, delegates, vacation responder | `gmail-settings.csv` | Reported only; with `--forward` new mail is forwarded to the target | Unchanged |
| Licenses | `licenses.csv` (source and target) | Reported only | Still assigned and billed |
| Aliases, org unit, admin role | `account.csv` | Reported only | Unchanged |

Things to know:

- **Storage.** The mail copy counts against the target's storage, and exists twice until the
  source account is deleted. The Drive transfer changes owners and does not duplicate. A
  local copy of the mailbox stays in `<folder>/gmail`.
- **Not copied.** Chats, spam and trash. Filters are never copied: they would start acting
  on the target's own incoming mail.
- **Groups.** Only direct memberships are listed. Access to a shared drive that the source
  had through a group is not replicated; add the target to the group instead.
- **Forwarding** stops when the source account is suspended or deleted. A permanent
  redirect is usually done afterwards, by deleting the account and adding its address as
  an alias of the target in the Admin console.
- **Licenses** are not removed. They stay assigned, and billed, until you remove them or
  delete the account.
- **Resumable.** A run that is interrupted can be started again: mail is not imported twice
  and Drive finishes moving what already changed owner.

## Delegated scopes

`setup` prints a link that pre-fills all of these. You may delete the optional ones in the
Admin console before authorizing; only the listed feature is lost.

| Scope | Used as | Needed for |
|---|---|---|
| `admin.directory.user.readonly` | administrator | required: validate users |
| `admin.directory.group.readonly` | administrator | required: group inventory |
| `apps.licensing` | administrator | optional: license report (the API has no read-only scope) |
| `admin.directory.group.member` | administrator | optional: `--copy-groups` |
| `gmail.readonly` | each user | required: backup, settings inventory |
| `gmail.insert` | each user | required: restore |
| `gmail.labels` | each user | required: create labels |
| `gmail.settings.sharing` | each user | optional: `--forward` |
| `drive` | each user | required: Drive transfer |
| `calendar` | each user | required: calendar transfer |

All are prefixed with `https://www.googleapis.com/auth/`.

## Files

| Path | Content |
|---|---|
| `~/.config/gwsadmin/config.json` (`%AppData%\gwsadmin\` on Windows) | Project, service account, administrator |
| `service-account.json` in the same folder | The service account key (not present with `--keyless`). Treat it like a password: it can impersonate any user for the scopes above |
| `<folder>/reports/*.csv` | Inventories and results |
| `<folder>/gmail/` | Mail backup: `.eml` files plus `index.jsonl`; portable between operating systems |

On macOS and Linux these are created readable by your user only. Windows has no permission
bits; the files rely on your user profile's access control.

Environment variables: `GWSADMIN_CONFIG_DIR`, `GWSADMIN_ACCESS_TOKEN`, `GWSADMIN_GCLOUD`
(path to gcloud when it is not on `PATH`).

## Status

Verified:

- Paths, methods, parameters and scopes of every call, against Google's public discovery
  documents (Gmail, Drive, Calendar, Directory, Licensing, Resource Manager, Service Usage,
  IAM, IAM Credentials).
- `go test ./...` against a server that simulates those APIs: JWT signing, pagination,
  retries, multipart import, `--plan` writes nothing, `--delta` does not duplicate mail,
  Drive resume, keyless mode, optional scopes, groups, forwarding, the settings and license
  reports, alias, unknown-user and cross-account rejection, and the per-system gcloud install plan.
- `gwsadmin doctor` before provisioning, against real Google, on macOS.
- The code compiles and passes `go vet` for macOS, Linux and Windows (amd64 and arm64).

**Not verified: no offboarding has run against real Google, and the binary has never been
executed on Windows or Linux.** In particular: `setup`, `calendars.transferOwnership` while
impersonating the administrator, moving files with `addParents` alone, `--forward` between
two users of the same account, the Licensing listing, and `doctor --install` on any system.
Start with `doctor`, `setup` and a `--plan` on two test accounts, and make the first
`--execute` on test accounts too.

`offboard.sh` is the original script this tool replaces. It depends on GAM and GYB and is
kept only for reference.
