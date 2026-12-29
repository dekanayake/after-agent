# AfterAgent

**Track the files and resources your AI coding agent leaves behind, and get asked before anything is deleted.**

AfterAgent is a small local tool and plugin for [Claude Code](https://code.claude.com) and Codex. You register something an agent created, say how long you need it, and get a reminder when that time is up. It can then help you extend it, keep it, or delete a registered file after you type a confirmation. Files you mark as critical get a recovery copy, so an approved deletion can be undone.

- **Nothing is deleted automatically.** Each deletion needs `DELETE <name>` typed in a real terminal. Piped answers are refused.
- **Local only.** No network calls, accounts, database or background service.
- **No dependencies.** Python standard library and JSON files.

## Contents

- [Why](#why)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Install the plugin](#install-the-plugin)
- [How it works](#how-it-works)
- [Commands](#commands)
- [Common tasks](#common-tasks)
- [Safety rules](#safety-rules)
- [Privacy and storage](#privacy-and-storage)
- [Limits](#limits)
- [Development](#development)
- [License](#license)

## Why

Coding agents create logs, test data, scratch files, databases and cloud resources. When the session ends, it is easy to forget what was made, who still needs it, and whether it is safe to remove. AfterAgent keeps a record of the items you choose, with an expiry date, a purpose and declared dependencies.

## Requirements

- macOS or Linux. Windows is not supported.
- Python 3.10 or newer.
- Optional: Claude Code or Codex, for reminders and the guided skill. The command line works without them.

Testing so far has been on macOS. Linux is intended to work but has not been tested yet.

## Quick start

```sh
git clone https://github.com/dekanayake/after-agent.git
cd after-agent

# Make a throwaway file in a private folder and track it for one minute
mkdir -p -m 700 ~/afteragent-demo
echo "test output" > ~/afteragent-demo/demo.log
python3 afteragent.py track demo-log my-task 1m --file ~/afteragent-demo/demo.log --critical

# Wait for it to expire. Answer the prompts, or press Ctrl-C to quit.
python3 afteragent.py watch
```

When the minute is up, you are asked what to do:

```text
Expired: demo-log | '/Users/you/afteragent-demo/demo.log'
Delete this file? [yes/no/info/extend/keep]
```

If you delete it, AfterAgent prints the exact command to bring it back.

## Install the plugin

The plugin adds reminders about expired items when a session starts and when the agent stops, plus a `retention` skill that guides you through tracking. It cannot approve deletions.

### Claude Code

```sh
claude plugin marketplace add dekanayake/after-agent
claude plugin install afteragent@afteragent-local
```

Start a new session afterwards. To try a cloned copy for a single session instead:

```sh
claude --plugin-dir "$PWD/plugins/afteragent"
```

To remove it:

```sh
claude plugin uninstall afteragent@afteragent-local
claude plugin marketplace remove afteragent-local
```

### Codex

From a cloned copy that will stay in the same place:

```sh
codex plugin marketplace add "$PWD"
codex plugin add afteragent@afteragent-local
```

Review and trust the hooks under `/hooks`, then start a new session. Installation has been tested in Codex. The hooks have not yet been tested in a live Codex session.

To remove it:

```sh
codex plugin remove afteragent@afteragent-local
codex plugin marketplace remove afteragent-local
```

Uninstalling never deletes your files or AfterAgent's records.

### Check that it works

Let the agent use a tool, then run this from a cloned copy:

```sh
python3 afteragent.py report
```

You should see `SessionStart` and `PostToolUse`.

## How it works

1. **Track.** You give an item a name, a task ID and a duration, or keep it permanently. Several tasks can share one item.
2. **Remind.** Session hooks show how many items have expired. `watch` prompts you as each one expires.
3. **Review.** You see the details, then extend, keep, defer or delete.
4. **Recover.** If the file had a recovery copy, `rerun` restores its exact contents.

An item is either a **bound file**, registered with `--file`, or a **label**, such as a database name. AfterAgent can only delete bound files. Labels are reminders, and you clean up the real resource yourself.

| Status | Meaning |
|---|---|
| `ACTIVE` | At least one task still needs it |
| `REVIEW` | Every task's time is up, so it needs a decision |
| `KEEP` | Held permanently |

## Commands

Run each as `python3 afteragent.py COMMAND`. Durations look like `30m`, `24h` or `7d`.

| Command | What it does |
|---|---|
| `track NAME TASK [DURATION]` | Register an item. Asks for the duration if you leave it out |
| `list` | Show every item and its status |
| `check` | Show only expired items |
| `info NAME` | Show details, dependencies and anything blocking deletion |
| `review [NAME]` | Decide on expired items now |
| `watch` | Stay open and prompt as items expire |
| `extend NAME TASK DURATION` | Add time |
| `keep NAME TASK` | Hold permanently |
| `untrack NAME TASK` | End one task's claim. Never deletes the file |
| `refresh NAME` | Accept the current version of a file that changed |
| `depends CONSUMER PROVIDER` | Record that one item needs another |
| `detach CONSUMER PROVIDER` | Remove that link |
| `protect NAME` | Save a recovery copy |
| `backups` | List recovery copies and their IDs |
| `rerun ID [--dry-run]` | Restore a file. `restore` does the same |
| `purge ID` | Permanently remove one recovery copy |
| `purge NAME --old` | Remove all but the current recovery copy |
| `scan` | Find missing or changed files and damaged copies |
| `audit [NAME] [--json]` | Show the history of actions |
| `repair-audit` | Start a new history if the old one is damaged |
| `report` | Show the last 100 agent session events |

`track` also accepts:

| Option | Meaning |
|---|---|
| `--file PATH` | Bind one existing file, which makes deletion possible |
| `--critical` | Save an unencrypted recovery copy straight away |
| `--note "TEXT"` | Record its purpose |
| `--needs NAME` | Declare a dependency. Can be repeated |

## Common tasks

**Share an item between tasks.** It stays until every task has finished with it.

```sh
python3 afteragent.py track qa-db build-A 2d --note "QA database"
python3 afteragent.py track qa-db build-B 7d
```

**Record a dependency.** The log cannot be deleted while the report still needs it.

```sh
python3 afteragent.py depends report qa-log
```

**Handle a file that changed.** Any change blocks deletion until you check the file and accept it.

```sh
python3 afteragent.py refresh qa-log
```

**Bring back a deleted file.** This only works if it had a recovery copy.

```sh
python3 afteragent.py backups
python3 afteragent.py rerun RECOVERY_ID --dry-run
python3 afteragent.py rerun RECOVERY_ID
```

A restored file gets owner-only permissions and a permanent hold. Its original permissions and timestamps are not restored.

## Safety rules

- Only regular files that you own can be bound. Folders, symbolic links and files with several hard links are refused.
- The containing folder must be yours and not writable by other users.
- The file's identity is checked again after you confirm. If it changed, nothing is deleted.
- An active or permanent claim, or another item that depends on the file, blocks deletion.
- Deleting one item never deletes its dependencies.
- Restoring never overwrites an existing file.

AfterAgent only knows about dependencies you declare, so check for other users of a file before you approve its deletion.

## Privacy and storage

Everything is stored in `~/.afteragent`, readable only by your account.

| File | Contents |
|---|---|
| `resources.json` | Tracked items, paths, notes and expiry dates |
| `audit.json` | History of actions, linked by checksums |
| `events.json` | Last 100 session events: time, type, tool category and a hashed session ID |
| `recovery-ID.json` | One recovery copy |

Prompts, commands and tool output are not stored.

> **Warning:** recovery copies are not encrypted, and stay on disk until you purge them, even after the original is deleted. Do not use `--critical` or `protect` for passwords, keys or data that must be erased.

The history detects accidental or inconsistent edits. It is not tamper-proof against someone with access to your account.

## Limits

- It does not discover new files. You choose what to track.
- It cannot delete databases, containers or cloud resources.
- Recovery copies are limited to 8 MiB per file and stay on the same machine, so they do not replace backups.
- It is built for one user and a small number of items.

See the [detailed guide](docs/GUIDE.md) for recovery rules, crash behaviour and upgrade notes.

## Development

The tests use temporary folders and do not touch your real data.

```sh
python3 smoke_test.py
python3 -B -m unittest
```

| Path | Purpose |
|---|---|
| `afteragent.py` | Command-line launcher |
| `plugins/afteragent/hooks/events.py` | The whole tool |
| `plugins/afteragent/hooks/hooks.json` | Session hooks |
| `plugins/afteragent/skills/retention/SKILL.md` | Instructions for the agent |
| `.claude-plugin/`, `.agents/plugins/` | Marketplace files for Claude Code and Codex |
| `test_*.py`, `smoke_test.py` | Tests |

Bug reports and ideas are welcome in [Issues](https://github.com/dekanayake/after-agent/issues). Please leave private paths and file contents out of reports.

## License

[Apache License 2.0](LICENSE)
