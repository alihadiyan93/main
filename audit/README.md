# AI configuration audit

`ai_audit.py` takes a read-only inventory of how AI assistants are set up on one
computer: which instruction files, settings, skills, plugins, MCP servers and
memory files exist, which project folders they belong to, and which git
repositories hold work that is not on a server yet. Run it once on each
computer; the reports are then compared to find rules that conflict, copies
that drifted apart, and work that lives in only one place.

<div dir="rtl">

## راهنمای سریع

این اسکریپت فقط می‌خواند و چیزی را روی کامپیوتر تغییر نمی‌دهد. روی هر کامپیوتر یک بار اجرایش کن؛
خروجی در پوشهٔ `ai-audit-reports` داخل پوشهٔ خانگی‌ات ساخته می‌شود. فایل `report.md` خلاصه است و
`report.json` دادهٔ کامل. گزارش خصوصی است: قبل از فرستادن یک نگاه به آن بینداز و آن را در جای عمومی نگذار.

</div>

## Run it

It needs Python 3.8 or newer and nothing else. It installs nothing.

Linux, macOS, or inside WSL:

```bash
curl -fsSL https://raw.githubusercontent.com/alihadiyan93/main/refs/heads/claude/friendly-darwin-jsiba1/audit/ai_audit.py -o ai_audit.py
```

```bash
python3 ai_audit.py
```

Windows (PowerShell):

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/alihadiyan93/main/refs/heads/claude/friendly-darwin-jsiba1/audit/ai_audit.py -OutFile ai_audit.py
```

```powershell
py ai_audit.py
```

If Windows has no Python, `winget install -e --id Python.Python.3.12` installs
it; open a new terminal afterwards.

The home folder is always scanned. Folders outside it where an assistant was
used are found from the assistants' own history and scanned too. Anything else
has to be named:

```bash
python3 ai_audit.py --root /media/usb/projects --label office-pc
```

When it finishes it prints the report folder, by default
`~/ai-audit-reports/<label>-<date>-<time>/`:

| File | What it is |
|---|---|
| `report.md` | Summary to read: what needs attention, what was found where |
| `report.json` | Everything, including file contents with secrets removed |

Windows and WSL are two separate computers as far as assistants are concerned,
each with its own home folder. If you use both, run the script in both.

## What it reads

| Source | What is taken |
|---|---|
| `~/.claude`, `~/.claude.json` | Instructions, settings, rules, commands, agents, skills, hooks, plugins, memory files; from the state file only the account (e-mail masked), MCP servers and project list |
| Claude desktop app folder | MCP configuration, skills and plugin manifests, names of extensions |
| `~/.codex` | Configuration, `AGENTS.md`, prompts, skills, rules, agents, memory, plugins |
| `~/.cursor`, `~/.gemini`, `~/.copilot`, `~/.agents`, VS Code user folder | Rules, instructions, MCP configuration, skills, prompts |
| Every project folder found | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.claude/`, `.codex/`, `.cursor/`, `.github/copilot-instructions.md`, `.mcp.json` and similar |
| Session files, Codex thread index | Only the working folder of each session, to learn where assistants were used |
| Git repositories | Branch, remotes, unpushed commits, uncommitted and untracked files, stashes |

## What it does not do

- It changes nothing. The only thing it writes is its own report folder. On
  Linux and macOS only you can read that folder; on Windows it has the
  permissions of your user folder.
- It does not use the network. Git is asked about local state only, never to
  fetch, so "unpushed" means "compared with the last fetch".
- It never opens credential files: `.credentials.json`, `auth.json`, key files,
  `.env` files, OAuth token stores.
- It does not read conversations.
- While scanning for projects it does not follow folder links or junctions
  (a linked configuration folder such as `.claude` is still read), and it does
  not download cloud-only files (OneDrive placeholders).
- It stays out of network file systems it meets below a scanned folder. A
  network folder is scanned only when you name it with `--root` or when an
  assistant was used in it.

The programs it runs are `git` and `--version` of `git`, `claude`, `codex`,
`node` and `gh`. `--no-exec` skips the version checks and `--no-git` skips git.

## Options

| Option | Effect |
|---|---|
| `--root PATH` | Also scan this folder; may be given several times |
| `--all-drives` | Also scan every fixed drive (Windows) or disk mounted under `/media`, `/mnt`, `/run/media` (Linux) |
| `--no-auto-roots` | Do not add folders found in assistant history |
| `--max-depth N` | Folder levels below each root, default 9 |
| `--max-minutes N` | Stop scanning after N minutes and write a partial report, default 30 |
| `--out DIR` | Where to create the report folder, default `~/ai-audit-reports` |
| `--label NAME` | Name of this computer in the report, default the host name |
| `--no-content` | Record names, sizes and hashes only, no file contents |
| `--no-git` | List repositories without asking git about them |
| `--no-exec` | Do not run the version checks |
| `--quiet` | Print only the result |

## Reading the report

Section 1 of `report.md` lists what needs attention. The repository flags:

| Flag | Meaning |
|---|---|
| `NO_REMOTE` | The repository has no remote at all |
| `LOCAL_REMOTE` | Its only remote is another folder or disk, not a server |
| `UNPUSHED` | Commits that no remote branch has |
| `DIRTY` | Changed files that are not committed |
| `UNTRACKED` | Files git does not track |
| `STASH` | Stashed changes |
| `NO_COMMITS` | Nothing committed yet |
| `GIT_ERROR` | Git could not read it; the Problem column says why |

The column "CLAUDE.md vs AGENTS.md" says how the two instruction files of a
project relate: `symlink`, `identical`, `imported` (one pulls in the other),
`separate` (two unlinked sets of rules, the case to fix), `claude-only`,
`agents-only`.

Git refuses repositories that belong to another user, which includes
repositories on disks that keep no ownership (exFAT, FAT32). The report then
shows only their branch and remotes. If they are yours, tell git so and run
again:

```bash
git config --global --add safe.directory /path/to/repository
```

## Privacy

`report.json` holds the text of your instruction and memory files. Memory
files are notes an assistant kept about you and can be personal.

Secrets are removed where they are recognised: known token formats, values
under names like `password`, `token` or `api_key`, credentials inside URLs,
passwords handed to `sshpass`, `sudo -S` or `curl -u`, password columns in
tables, and key-like parts of web addresses. This is pattern matching and it
can miss things, so look through the report before you give it to anyone.
`--no-content` leaves all file contents out.

Do not commit a report to a public repository. The script warns when its
output folder is inside a git repository.

## What no script can see

Settings kept on the server have no file on your computer: Claude's profile
preferences, project instructions, memory and styles in the chat apps, and
ChatGPT's custom instructions, memory, projects and custom GPTs.
[`chat-side-template.md`](chat-side-template.md) is a form for copying those
out by hand.

## Limits

- Assistants other than Claude Code and Codex are covered by their documented
  file locations only.
- The scan stops at the depth and time limits; the report says when it did.
- A file larger than 200 KB is cut in the report; its hash covers the whole file
  up to 32 MB.
- On Windows, folder links and junctions are recognised by their attributes.
  That logic is covered by unit tests but could not be exercised against real
  junctions in the test environment.

## Tests

```bash
python3 test_ai_audit.py
```

The tests build a throw-away home folder with fake configuration and fake
secrets, run the audit against it, and check that nothing in it changed, that
no planted secret reached the report, and that the expected files were found.
They pass on Python 3.8, 3.11, 3.12 and 3.13 on Linux, and with Windows Python
3.12 under Wine.
