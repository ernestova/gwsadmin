<p align="center">
  <img src="assets/logo.svg" width="112" alt="gwsadmin logo">
</p>

<h1 align="center">gwsadmin</h1>

<p align="center">
  Offboard Google Workspace users from the command line.<br>
  One binary, self-provisioned, talks only to Google.
</p>

<p align="center">
  <a href="https://github.com/ernestova/gwsadmin/actions/workflows/ci.yml"><img src="https://github.com/ernestova/gwsadmin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ernestova/gwsadmin/releases/latest"><img src="https://img.shields.io/github/v/release/ernestova/gwsadmin" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-informational" alt="Linux, macOS and Windows">
</p>

<p align="center">
  <img src="assets/demo.svg" alt="gwsadmin offboard --plan: scope checks, inventory and Drive preview">
</p>

<p align="center"><sub>
  Real output of <code>gwsadmin offboard</code> in its default read-only mode, run against the
  simulated Google APIs used by the test suite (example accounts). Reproduce it with
  <code>GWSADMIN_DEMO=1 go test -run TestDemo -v</code>.
</sub></p>

`gwsadmin` moves a departing user's mail, Drive files, shared drive memberships and calendars
to another user, and reports everything else an administrator has to decide on: groups,
forwarding, filters and licenses.

- **One binary, no dependencies.** Written in Go with the standard library only. It runs on
  Linux, macOS and Windows.
- **Self-provisioned.** `gwsadmin setup` creates the Google Cloud project, enables the APIs
  and creates the service account with your own Google Cloud session.
- **Talks only to Google.** Every API call goes to `*.googleapis.com`. No third-party OAuth
  client, URL shortener or download is involved. (Installing the gcloud CLI with
  `doctor --install` uses your system's package manager, which contacts its own servers.)
- **Safe by default.** Without `--execute` it only reads and writes a plan. It never deletes
  or suspends an account.
- **Not tied to one organization.** Nothing about a domain, project or account is built in.

## Install

Download the archive for your system from the
[latest release](https://github.com/ernestova/gwsadmin/releases/latest), extract it and put
`gwsadmin` somewhere on your `PATH`:

| System | Archive |
|---|---|
| Linux | `gwsadmin_<version>_linux_amd64.tar.gz` or `_linux_arm64.tar.gz` |
| macOS | `gwsadmin_<version>_macos_arm64.tar.gz` (Apple silicon) or `_macos_amd64.tar.gz` (Intel) |
| Windows | `gwsadmin_<version>_windows_amd64.zip` or `_windows_arm64.zip` |

```sh
# Linux or macOS
tar -xzf gwsadmin_*.tar.gz
sudo mv gwsadmin /usr/local/bin/
gwsadmin --help
```

The binaries are not code-signed. macOS may block the first run of a downloaded binary;
clear the quarantine flag with `xattr -d com.apple.quarantine gwsadmin`. On Windows,
SmartScreen may ask for confirmation. `checksums.txt` in each release lists the SHA-256 of
every archive.

With Go 1.22 or newer you can also build it yourself:

```sh
go install github.com/ernestova/gwsadmin@latest    # or, from a clone: go build -o gwsadmin .
```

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
| `--drive-transfer native` | Move My Drive with Google's own data transfer instead of file by file (see below) |
| `--skip-shared` | Do not touch Drive files the source does not own |
| `--retain-role writer` | The source keeps editor access to the transferred files |
| `--mail backup` | Only back the mail up to disk; nothing is restored into the target's mailbox |
| `--mail drive` | Back the mail up and upload the backup, as one zip file, to the target's Drive; nothing is restored into the mailbox |
| `--delete-own-events` | Also delete the future events the source organizes, from every guest's calendar |
| `--transfer-owned-groups` | Also make the target an owner of the groups the source owns |
| `--leave-shared-drives` | Also remove the source from its shared drives, once the target is a member |
| `--account ask\|keep\|suspend\|delete` | What happens to the source account at the end (see below). Default: `ask`, or `keep` with `--yes` |
| `--copy-groups` | Also add the target to the source's groups, with the same role |
| `--forward` | Also forward the source's new mail to the target |
| `--yes` | Skip the confirmation |

Source and target may be in different domains of the same Workspace account. Both must be
primary addresses, not aliases.

Exit code `2` means the run finished but some items failed. The source account is only
suspended or deleted when you ask for it (`--account`, or the question at the end).

## What an offboarding does

| Item | `--plan` | `--execute` | Left on the source |
|---|---|---|---|
| Mail | - | **Copied** into the target under `Offboarded/<name>`, with dates, senders and unread state | Everything; the mailbox is untouched |
| Gmail labels | - | Recreated as sub-labels (`Offboarded/ana/Clients`, `Offboarded/ana/INBOX`) | Unchanged |
| My Drive files and folders | `drive-preview.csv` | **Ownership transferred** to the target, under one folder, structure preserved | Access removed, unless `--retain-role writer` |
| Shared drives | `shared-drives.csv` | Target gets the same role, unless it is already a member (its role is then left as it is); files do not move | Still a member, unless `--leave-shared-drives` |
| Files of other owners shared with the source | in `drive-preview.csv` | Target gets the same access (skip with `--skip-shared`) | Keeps access |
| Secondary calendars | `calendars.csv` | Data ownership transferred, added to the target's list | - |
| Future events on the primary calendar | `future-events.csv` | Reported only; with `--delete-own-events` the ones the source organizes are deleted, whole series included, without emailing the guests | Unchanged |
| Groups | `groups.csv` with the role in each | Reported only; with `--copy-groups` the target is added with the same role; with `--transfer-owned-groups` it becomes an owner of the groups the source owns | Still a member |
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
- **The source account.** At the end of `--execute` the tool asks what to do with it: keep
  it active, suspend it, or delete it. Deleting asks you to type the address, and then adds
  that address (and the account's own aliases) as aliases of the target, so mail sent to
  it keeps arriving; Google keeps a deleted account restorable for 20 days. `--account`
  answers the question in advance, and with `--yes` and no `--account` the account is
  kept. Nothing is suspended or deleted when the run had errors or the Drive data transfer
  has not finished. `--forward` cannot be combined with suspending or deleting, because
  forwarding stops with the account. It needs the optional `admin.directory.user` scope.
- **Mail without the mailbox.** A large mailbox does not have to land in the target's
  Gmail. `--mail backup` leaves it on this machine only, and `--mail drive` also uploads it
  to the target's My Drive as `Mail backup - <source>.zip`: one `.eml` file per message,
  by year and month, plus `index.jsonl` with their labels. A later run replaces the content
  of the same Drive file, and uploads nothing if there is no new mail. An existing backup
  folder can be uploaded at any time with `gwsadmin gmail archive --user <owner> --dir
  <folder>`, and restored into any mailbox with `gwsadmin gmail restore`.
- **`--drive-transfer native`.** By default My Drive is moved file by file through the Drive
  API, which lists every file first and can take hours on a large Drive. With
  `--drive-transfer native` the tool asks Google to do it instead, through the Admin SDK
  Data Transfer API (the transfer the Admin console offers under "Transfer data"), and
  waits for it. Nothing is listed: there is no `drive-preview.csv` and no file count.
  Google decides where the files land in the target's Drive, so `--folder-name`,
  `--retain-role` and `--skip-shared` do not apply, and files of other owners shared with
  the source are not shared with the target. The transfer ID is kept in
  `reports/drive-transfer.json`; if the wait (30 minutes) runs out, the same command picks
  the transfer up again instead of starting a second one. It needs the optional
  `admin.datatransfer` scope.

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
| `admin.directory.user` | administrator | optional: `--account suspend` and `--account delete` |
| `admin.datatransfer` | administrator | optional: `--drive-transfer native` |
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
- `gwsadmin doctor` and `gwsadmin setup` (key and keyless mode) against real Google Cloud,
  with the stage 1 live test described under Development.
- The code compiles and passes `go vet` for macOS, Linux and Windows (amd64 and arm64). The
  CI badge above shows whether the tests currently pass on all three.

**Not verified: no offboarding has run against real Google yet, and nobody has run the binary
by hand on Windows or Linux (CI runs the test suite there).** In particular: `calendars.transferOwnership` while
impersonating the administrator, moving files with `addParents` alone, `--forward` between
two users of the same account, the Licensing listing, and `doctor --install` on any system.
Start with `doctor`, `setup` and a `--plan` on two test accounts, and make the first
`--execute` on test accounts too.

## Development

```sh
go test ./...                 # runs against a simulated Google, needs no credentials
scripts/release.sh 0.0.0      # cross-compiles every archive into ./dist
```

### Live tests

`live_test.go` runs the tool against the real Google APIs. It is excluded from the normal
test run and from CI by the `live` build tag.

| Stage | What it does | Needs |
|---|---|---|
| 1. Provisioning: `TestLiveProvisioning` | Creates a `gwsadmin-live-*` project, checks everything `setup` promises in key and keyless mode, then deletes the project | A Google Cloud session |
| 2. Workspace, read-only: `TestLiveDelegation`, `TestLivePlan`, `TestLiveGmailBackup` | Reads two accounts: scopes, a full plan, a mail backup | An installation that is set up and authorized, and two accounts |
| 3. Workspace, writes: `TestLiveExecute` | A full `offboard --execute` between the two accounts, then verifies mail, Drive and calendars | The same, plus `GWSADMIN_LIVE_EXECUTE=1`. **Use throwaway test accounts** |

```sh
go test -tags live -run TestLiveProvisioning -v -timeout 20m

export GWSADMIN_LIVE_SOURCE=leaver@example.com GWSADMIN_LIVE_TARGET=receiver@example.com
go test -tags live -run 'TestLiveDelegation|TestLivePlan|TestLiveGmailBackup' -v -timeout 30m
GWSADMIN_LIVE_EXECUTE=1 go test -tags live -run TestLiveExecute -v -timeout 60m
```

The header of `live_test.go` lists the optional variables.

Every push runs the tests on Linux, macOS and Windows. Pushing a tag publishes a release
with the six archives and their checksums:

```sh
git tag v0.2.0 && git push origin v0.2.0
```
