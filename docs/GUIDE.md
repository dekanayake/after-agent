# AfterAgent guide

Detailed behaviour, recovery rules, storage and limits. For an overview and installation, see the [README](../README.md). Run the commands below from the project folder.

Local resource retention for Claude Code and Codex on macOS and Linux. Python 3.10+ standard library only. Uses JSON files, one short process per hook and an optional foreground watcher. No network calls, database server or system service.

## Quick start

Open the project folder in a terminal. For a safe first run, execute the tests below. Tests create isolated temporary data, including disposable files.

    python3 smoke_test.py
    python3 -B -m unittest -v

Register an item with a name and a task ID. Enter p for permanent or t for temporary and then a duration such as 30m, 24h or 7d. Cancel or press Enter to skip registration. The optional duration argument from version 0.2 still works when a duration has already been chosen. A label never becomes a deletion target.

    python3 afteragent.py track staging-db build-A --note "QA database"
    python3 afteragent.py list
    python3 afteragent.py info staging-db
    python3 afteragent.py watch

Leave watch open for interactive expiry prompts. It checks at the next deadline or within 15 seconds of a newly registered item. It waits for an answer before showing the next item. Ctrl-C exits. No or Later defers the item for the current watcher run. To revisit it, run review or restart watch. If the computer is asleep, the watcher catches up after wake. With no watcher running, use review on demand. SessionStart and Stop hooks request a count-only reminder when items are due. Display depends on the client. Hooks cannot make deletion decisions.

    python3 afteragent.py check
    python3 afteragent.py review
    python3 afteragent.py review staging-db

## Audit and recover a critical file

Use a copy of a small, non-sensitive local file for the first run. The --critical flag authorizes keeping an **unencrypted** recovery copy in your private home directory. Ordinary files are not backed up automatically.

    python3 afteragent.py track config build-A 2d --file ./demo-config.json --critical
    python3 afteragent.py audit config
    python3 afteragent.py scan
    python3 afteragent.py backups

For a previously registered file that still exists and matches its original identity, use the following command and confirm in your terminal. This also supports a new recovery point after changes to leases or dependency declarations.

    python3 afteragent.py protect config

### Find the right recovery point

- Run **audit** for the complete resource history or **audit config --json** for one label. Each entry records UTC time, local user ID, sequence number, operation, result and selected fields such as task IDs, expiry dates or recovery ID. Events include lease changes, dependency changes, protection, review decisions, deletion and recovery. An approval record alone does not prove that an operation completed. Read the subsequent outcome and compare with scan. The last 100 agent hook events remain a separate report.
- Run **scan** to check registered files, changed or missing targets, recovery copy integrity and prior protected deletions. It does not automatically recreate anything. It records findings and a scan summary. It does not scan the entire computer.
- Run **backups** for each saved recovery ID, resource label, original path, timestamp and size. After an approved deletion, prefer the recovery ID in the completed deletion entry. A new recovery point may have been made to capture the final task and dependency metadata.
- Scan also lists missing files that are no longer tracked but still have a recovery copy.
- If the original is missing and there was no prior recovery point, this utility cannot reconstruct it from the audit history. This includes files removed before protection was enabled.

### Rerun recovery

Replace RECOVERY_ID with the 32-character ID. The preview checks eligibility and adds a history entry. It does not change the target.

    python3 afteragent.py rerun RECOVERY_ID --dry-run
    python3 afteragent.py rerun RECOVERY_ID

Review the original path and dependencies, then type RESTORE followed by the resource name if appropriate. The restore command is an alias for rerun. A rerun restores only the selected file from its saved bytes. It never replays a model conversation, executes a previous shell command or recreates infrastructure. Resolve any missing dependency separately and retry. A label-only dependency can only be checked for registration.

Recovery verifies the saved metadata and SHA-256 digest, checks the original parent folder and uses exclusive publication to avoid overwriting an existing destination. A new or changed file, stale binding, corrupt copy, changed dependency or missing parent can block recovery. Repeating a completed restore verifies the file without replacing it. If a previous restore logged publication but failed to save tracking, retry can repair the matching tracking entry with fresh consent. If an interruption left an unverified file, inspect it independently. Never remove a conflicting file just to retry.

Recovered files get owner-only read and write permissions and a permanent hold under task recovery-RECOVERY_ID. Inspect the recovered content independently before use. Executable bits, original sharing, ACLs, extended attributes and timestamps are not restored. Use untrack with the exact recovery task ID from list to release that hold after review. A restored file does not restore a database, service or running process.

### Repair a damaged history

If audit.json is damaged, commands that need the history stop and ask for this command. It also applies when audit.json is missing but recovery copies remain.

    python3 afteragent.py repair-audit

After you type REPAIR HISTORY, the damaged file is kept as audit-damaged-ID.json and a new history starts. Earlier events no longer appear in audit. Recovery copies that pass their own checksum are accepted again. A copy that contradicts the readable old history is refused. Check the path of any copy marked NOT CONFIRMED before accepting, because the old history could not vouch for it.

### Privacy and retention

Supported files are local, user-owned, regular, single-link files up to 8 MiB each. Snapshots are point-in-time copies. They do not follow later edits. Use separate backup tooling for valuable originals and frequently changing files. Do not use recovery copies for secrets, credentials, private keys, authentication state or data that must be erased. Deleting the original does not remove the backup. A backup stays until explicitly removed. Extending, refreshing or protecting again can leave several copies of one file. To discard all but the current copy, use the resource name with --old. If the resource is no longer tracked, the newest copy is kept.

    python3 afteragent.py purge config --old

To remove one specific copy, including one that failed verification, use its ID. After confirming that you no longer need a recovery point, run this command and follow its separate confirmation prompt.

    python3 afteragent.py purge RECOVERY_ID

An active protection reference blocks purge. To retire the only active recovery point you must first explicitly untrack the file or replace the reference with a new verified checkpoint. Purge removes one saved copy. It leaves the original and history intact. A checkpoint on the same machine does not protect against device loss.

## Register a disposable file

Only bind an existing regular file you own in a user-owned directory without group or public write access. Use a stable, private local folder. Never bind an important original. The example path below stands for a disposable log you have created. Register dependencies first.

    python3 afteragent.py track qa-log build-A --file ./disposable-test.log --note "QA log" --needs staging-db
    python3 afteragent.py track qa-log build-B 2d
    python3 afteragent.py extend qa-log build-A 3d
    python3 afteragent.py keep qa-log build-B

The last command makes build-B permanent. An active or permanent lease prevents deletion for every task. The latest expiry controls review. An extension starts from the later of now and the existing expiry. Permanent retention is explicit. To retire a particular lease, use untrack. Untrack affects the JSON entry only. Removing the last lease removes the binding and requires all recorded links to have been resolved.

    python3 afteragent.py untrack qa-log build-B

### When a registered file changes

Any edit, permission change or replacement makes the file ineligible for deletion or protection. After checking the file, accept the current version at the same path and type REFRESH followed by the name.

    python3 afteragent.py refresh qa-log

Leases and dependencies stay the same. If the file was protected, refresh saves a new recovery copy and the older one stays until purged.

## At expiry

- Enter info to see the exact registered path, size, last modification, file identity, intended purpose, tasks, expiry dates, declared dependencies and reasons for any block. File contents stay private.
- Enter extend to choose a new duration, keep to retain permanently, or no to defer. When there are multiple tasks, select the appropriate task for the extension or permanent lease.
- For an eligible file, answer yes to start approval. If that file uses other tracked resources, separately confirm leaving them intact. Multiple expired task leases also require confirmation that every consumer has released the file.
- The final prompt requires typing DELETE followed by the exact resource name. Check for unrecorded users before proceeding. Only protected files with a verified snapshot support recovery. A wrong answer or interrupted prompt gives no approval. Approval is per file and cannot be piped from standard input.
- The tool rechecks the registry and file identity after approval. Changes invalidate consent. Directories, symbolic-link targets, multiple hard links, internal state files, missing targets, and changed files are ineligible. A private temporary folder is used to verify the staged file before unlinking. If staging is interrupted, inspect the reported path or the adjacent hidden .afteragent- folder before retrying. Registry writes and file removal are separate operations. A crash can leave a stale record.
- Only declared relationships are checked. If a different item still needs the target, deletion is blocked even if that other item has expired. Do not remove links until use really ends. No dependency is automatically deleted.

## Declare and resolve relationships

Use depends CONSUMER PROVIDER to register a dependency later. For example, the following says that a report needs the log. The log cannot be deleted while this relationship exists.

    python3 afteragent.py track report build-C 2d
    python3 afteragent.py depends report qa-log
    python3 afteragent.py info qa-log

Once the report actually stops relying on the log, remove the relationship with a separate confirmation. This operation leaves both resources intact. Start a fresh review to consider deletion.

    python3 afteragent.py detach report qa-log
    python3 afteragent.py review qa-log

## Local plugin installation

Inspect the hook scripts before enabling. Use the extracted project directory as your working directory. For Claude Code, load the plugin for one session.

    claude --plugin-dir "$PWD/plugins/afteragent"

To install it in Claude Code for every session, use a stable extraction path and then start a fresh session.

    claude plugin marketplace add "$PWD"
    claude plugin install afteragent@afteragent-local
    claude plugin list

To remove it from Claude Code:

    claude plugin uninstall afteragent@afteragent-local
    claude plugin marketplace remove afteragent-local

For a Codex CLI that supports plugin add, use a stable extraction path.

    codex plugin marketplace add "$PWD"
    codex plugin add afteragent@afteragent-local
    codex plugin list -m afteragent-local
    codex

If updating from an earlier version, remove the previous local plugin and marketplace first using the uninstall commands below. Check the installed version is 0.4.1. In Codex, review and trust the definitions under /hooks and start a fresh session. Local hooks require a supported local client. Hosted orchestration may skip them. To inspect recorded activity, run:

    python3 afteragent.py report

To remove this Codex plugin and its dedicated local marketplace:

    codex plugin remove afteragent@afteragent-local
    codex plugin marketplace remove afteragent-local


Reminders print the full path of the installed script (hooks/events.py), which accepts the same commands as afteragent.py from any folder.

The optional retention skill guides the conversation. The registration and final approval prompts run in the user's terminal. Never delegate deletion approval to the agent or provide it through automation. This is a single-user utility. A process running with the same OS privileges can alter files or simulate a terminal. A local prompt does not establish authenticated human identity.

## Storage and limits

- ~/.afteragent/audit.json stores a local history with linked checksums. Verification catches inconsistent edits. A local administrator or another process with the same privileges can replace or erase the history. It is not an independent compliance archive. The file grows with actions and is processed as a whole, so this design is for small local inventories. The OS user ID is not proof of individual identity.
- ~/.afteragent/recovery-ID.json contains one Base64-encoded copy, file metadata, task details, note, dependencies and a digest. Base64 is not encryption. Restrict access to the account and its backups.

- ~/.afteragent/events.json keeps up to 100 lifecycle events, including a session digest, UTC epoch seconds, event name and tool category. Hook inputs above 2 MiB are skipped. No raw tool arguments, prompts or contents are retained.
- ~/.afteragent/resources.json holds format 3, with an items map of lease dates, optional local file identity and path, relationships, registration time, revision and purpose. Identifiers and notes are plaintext. Avoid sensitive names and secrets. A null lease means permanent.
- ~/.afteragent/.lock serializes cooperating updates. The plugin uses a private directory and atomic JSON replacement. Do not live-edit the files or use shared or synchronized storage.

Version 0.3 records are supported. Older versions must not be used after upgrading because they lack recovery checks. Before upgrading, back up your private JSON files and stop older clients. Version 0.2 records import as review-only labels on the first registry write. Do not run 0.2 against upgraded data. Neither uninstalling the plugin nor closing a session deletes user files.

There is no automatic discovery of resources, other applications using a file or provider-side dependencies. Cloud IDs, containers, databases and other label-only items can be tracked, extended and reviewed. Their removal must be handled separately. The CLI has no recursive delete or provider credentials. Use it only with trusted local files in a trusted account.
