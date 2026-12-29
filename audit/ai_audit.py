#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ai_audit.py - read-only inventory of AI-assistant configuration on one computer.

What it does
  * finds the instruction, settings, skill, plugin, MCP and memory files that
    Claude Code, the Claude desktop app, Codex and a few other assistants read,
    at user level and inside every project folder it can find (memory files are
    the notes an assistant saved about you and your projects);
  * lists the git repositories on the computer with their unpushed and
    uncommitted state, and the folders where an assistant was used that are
    not in git;
  * writes report.json (full data, file contents with secrets removed on a
    best-effort basis) and report.md (summary) into a new folder under
    ~/ai-audit-reports.

What it does not do
  * it changes nothing: no file is modified, moved or deleted, and the only
    thing it writes is its own report folder;
  * it does not use the network;
  * it never opens credential stores (.credentials.json, auth.json, key files,
    .env files);
  * it does not read your conversations: from session files and Codex's thread
    index it reads only the working-directory field, to learn where an
    assistant was used.

Programs it runs, all of them only to read: git (status and history of each
repository, never fetch), and "--version" of git, claude, codex, node and gh
(--no-exec skips these; --no-git skips git).

Requires Python 3.8 or newer, standard library only.
Usage:  python3 ai_audit.py --help
"""

import argparse
import datetime
import fnmatch
import getpass
import hashlib
import json
import locale
import math
import os
import pathlib
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import traceback

VERSION = "1.0.0"
SCHEMA_VERSION = 1
IS_WINDOWS = os.name == "nt"

MAX_CONTENT_BYTES = 200 * 1024          # per file, text kept in the report
MAX_SMALL_BYTES = 64 * 1024             # per file, for scripts and other extras
MAX_HASH_BYTES = 32 * 1024 * 1024       # larger files are not hashed
TOTAL_CONTENT_BUDGET = 40 * 1024 * 1024  # all file contents together
MAX_STATE_JSON_BYTES = 64 * 1024 * 1024

# --------------------------------------------------------------------------
# What to look for
# --------------------------------------------------------------------------

# File names recognised anywhere in a scanned tree (compared in lower case).
FILE_RULES = {
    "claude.md": ("claude-code", "instructions"),
    "claude.local.md": ("claude-code", "instructions-local"),
    "agents.md": ("agents-md", "instructions"),
    "agents.override.md": ("codex", "instructions"),
    "agent.md": ("agents-md", "instructions"),
    "gemini.md": ("gemini", "instructions"),
    ".cursorrules": ("cursor", "instructions"),
    ".windsurfrules": ("windsurf", "instructions"),
    ".clinerules": ("cline", "instructions"),
    ".roorules": ("roo", "instructions"),
    ".goosehints": ("goose", "instructions"),
    "copilot-instructions.md": ("copilot", "instructions"),
    ".mcp.json": ("claude-code", "mcp"),
    "skill.md": ("skill", "skill"),
    ".aider.conf.yml": ("aider", "settings"),
}

# (sub directory, file name pattern, kind, depth below the sub directory)
CLAUDE_DIR_SPECS = [
    ("", "CLAUDE.md", "instructions", 0),
    ("", "CLAUDE.local.md", "instructions-local", 0),
    ("", "settings.json", "settings", 0),
    ("", "settings.local.json", "settings-local", 0),
    ("", "keybindings.json", "keybindings", 0),
    ("rules", "*.md", "rules", 6),
    ("commands", "*.md", "command", 6),
    ("agents", "*.md", "agent", 4),
    ("skills", "SKILL.md", "skill", 5),
    ("output-styles", "*.md", "output-style", 2),
    ("hooks", "*", "hook-script", 2),
    ("workflows", "*.js", "workflow", 2),
    ("agent-memory", "*.md", "memory", 3),
    ("agent-memory-local", "*.md", "memory", 3),
]

CODEX_DIR_SPECS = [
    ("", "config.toml", "settings", 0),
    ("", "*.config.toml", "settings", 0),
    ("", "environments.toml", "settings", 0),
    ("", "AGENTS.md", "instructions", 0),
    ("", "AGENTS.override.md", "instructions", 0),
    ("", "instructions.md", "instructions", 0),
    ("", "hooks.json", "hooks", 0),
    ("prompts", "*.md", "prompt", 2),
    ("skills", "SKILL.md", "skill", 6),
    ("rules", "*.rules", "rules", 1),
    ("agents", "*.toml", "agent", 4),
    ("memories", "MEMORY.md", "memory", 1),
    ("memories", "memory_summary.md", "memory", 1),
    ("memories_v2", "MEMORY.md", "memory", 1),
    ("memories_v2", "memory_summary.md", "memory", 1),
]

# Directories with a dedicated handler when found inside a project.
SPECIAL_DIR_SPECS = {
    ".claude": ("claude-code", CLAUDE_DIR_SPECS),
    ".codex": ("codex", CODEX_DIR_SPECS),
    ".agents": ("agents-std", [
        ("", "AGENTS.md", "instructions", 0),
        ("skills", "SKILL.md", "skill", 6),
        ("plugins", "marketplace.json", "marketplace", 1),
    ]),
    ".cursor": ("cursor", [
        ("", "mcp.json", "mcp", 0),
        ("", "hooks.json", "hooks", 0),
        ("rules", "*.md*", "rules", 4),
        ("commands", "*.md", "command", 3),
        ("skills", "SKILL.md", "skill", 4),
        ("agents", "*.md", "agent", 2),
    ]),
    ".github": ("copilot", [
        ("", "copilot-instructions.md", "instructions", 0),
        ("", "mcp.json", "mcp", 0),
        ("instructions", "*.instructions.md", "rules", 3),
        ("prompts", "*.prompt.md", "prompt", 3),
        ("chatmodes", "*.chatmode.md", "agent", 2),
        ("agents", "*.md", "agent", 2),
        ("skills", "SKILL.md", "skill", 4),
        ("hooks", "*.json", "hooks", 1),
        ("copilot", "settings*.json", "settings", 1),
    ]),
    ".gemini": ("gemini", [
        ("", "GEMINI.md", "instructions", 0),
        ("", "system.md", "instructions", 0),
        ("", "settings.json", "settings", 0),
        ("commands", "*.toml", "command", 3),
        ("skills", "SKILL.md", "skill", 4),
        ("agents", "*.md", "agent", 2),
    ]),
    ".claude-plugin": ("claude-code", [
        ("", "plugin.json", "plugin-manifest", 0),
        ("", "marketplace.json", "marketplace", 0),
    ]),
    ".codex-plugin": ("codex", [
        ("", "plugin.json", "plugin-manifest", 0),
    ]),
    ".cursor-plugin": ("cursor", [
        ("", "plugin.json", "plugin-manifest", 0),
        ("", "marketplace.json", "marketplace", 0),
    ]),
    ".windsurf": ("windsurf", [("rules", "*.md", "rules", 3)]),
    ".roo": ("roo", [("", "*.md", "rules", 3)]),
    ".clinerules": ("cline", [("", "*.md", "rules", 3)]),
    ".vscode": ("vscode", [("", "mcp.json", "mcp", 0)]),
}

# Other assistants, user level: (tool, folder below home, specs)
USER_TOOL_DIRS = [
    ("cursor", ".cursor", [
        ("", "mcp.json", "mcp", 0),
        ("", "hooks.json", "hooks", 0),
        ("rules", "*.md*", "rules", 3),
        ("commands", "*.md", "command", 3),
        ("skills", "SKILL.md", "skill", 4),
        ("agents", "*.md", "agent", 2),
    ]),
    ("gemini", ".gemini", [
        ("", "GEMINI.md", "instructions", 0),
        ("", "settings.json", "settings", 0),
        ("commands", "*.toml", "command", 3),
        ("skills", "SKILL.md", "skill", 4),
        ("agents", "*.md", "agent", 2),
    ]),
    ("agents-std", ".agents", [
        ("", "AGENTS.md", "instructions", 0),
        ("skills", "SKILL.md", "skill", 6),
        ("plugins", "marketplace.json", "marketplace", 1),
    ]),
    ("copilot", ".copilot", [
        ("", "copilot-instructions.md", "instructions", 0),
        ("", "settings.json", "settings", 0),
        ("", "mcp-config.json", "mcp", 0),
        ("instructions", "*.instructions.md", "rules", 3),
        ("agents", "*.agent.md", "agent", 2),
        ("skills", "SKILL.md", "skill", 4),
        ("hooks", "*.json", "hooks", 1),
    ]),
    ("windsurf", os.path.join(".codeium", "windsurf"), [
        ("memories", "global_rules.md", "instructions", 1),
    ]),
    ("opencode", os.path.join(".config", "opencode"), [
        ("", "AGENTS.md", "instructions", 0),
        ("", "opencode.json*", "settings", 0),
    ]),
]

# Directory names the general scan never enters (lower case).
PRUNE_NAMES = {
    "node_modules", "bower_components", "__pycache__", ".venv", "venv", ".tox",
    ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".ipynb_checkpoints",
    "site-packages", "dist-packages", ".cache", ".npm", ".pnpm-store", ".yarn",
    ".nvm", ".fnm", ".volta", ".bun", ".deno", ".cargo", ".rustup", ".gradle",
    ".m2", ".ivy2", ".sbt", ".nuget", ".dotnet", ".conda", ".pyenv", ".rbenv",
    ".rvm", ".gem", ".bundle", ".android", ".java", ".docker", ".kube",
    ".minikube", ".vagrant.d", ".ssh", ".gnupg", ".aws", ".azure", ".gcloud",
    ".password-store", ".pki", ".mozilla", ".thunderbird", ".var", ".steam",
    ".wine", ".local", ".config", ".vscode-server", ".cursor-server",
    ".windsurf-server", ".vscode-remote", ".vscode-oss", ".trash", ".trashes",
    "$recycle.bin", "system volume information", ".snapshots", "lost+found",
    "steamapps", "steamlibrary", "epic games", "xboxgames", "windowsapps",
    "riot games", "origin games", "gog games", ".terraform", ".next", ".nuxt",
    ".svelte-kit", ".angular", ".parcel-cache", ".turbo", ".git", ".hg", ".svn",
}

# Names skipped only directly below the home folder.
HOME_PRUNE = {
    "appdata", "application data", "local settings", "library", "snap",
    "cookies", "nethood", "printhood", "recent", "sendto", "templates",
    "start menu", "ntuser.dat",
}

# Names skipped only directly below a filesystem or drive root.
ROOT_PRUNE = {
    "windows", "program files", "program files (x86)", "programdata",
    "recovery", "perflogs", "msocache", "config.msi", "$winreagent",
    "$windows.~bt", "$windows.~ws", "onedrivetemp", "proc", "sys", "dev",
    "run", "boot", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "usr",
    "etc", "var", "tmp", "snap", "lost+found", "swapfile", "cdrom",
}

NETWORK_FSTYPES = {
    "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "afs", "ncpfs", "davfs",
    "fuse.sshfs", "fuse.rclone", "fuse.gvfsd-fuse", "fuse.s3fs", "ceph",
    "glusterfs", "lustre", "fuse.davfs2", "autofs",
}

# Never opened, whatever asked for them.
NEVER_OPEN_NAMES = {
    ".credentials.json", "credentials.json", "auth.json", ".netrc", "_netrc",
    ".npmrc", ".pypirc", "token.json", "tokens.json", "secrets.json",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".git-credentials",
    "oauth_creds.json", "mcp-oauth-tokens.json", "a2a-oauth-tokens.json",
    "google_accounts.json", "providers.json", "gateway_oauth.json",
}
NEVER_OPEN_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".kdbx", ".gpg",
    ".asc", ".ppk",
)

TEXT_EXTENSIONS = {
    "", ".md", ".mdc", ".markdown", ".txt", ".json", ".jsonc", ".toml", ".yaml",
    ".yml", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts",
    ".ps1", ".bat", ".cmd", ".rules", ".ini", ".cfg", ".conf",
}

IMPORT_KINDS = {"instructions", "instructions-local", "rules", "imported", "memory"}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def iso(ts):
    try:
        return datetime.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def norm(path):
    return os.path.normcase(os.path.normpath(path))


def is_under(path, root):
    p, r = norm(path), norm(root)
    if p == r:
        return True
    if not r.endswith(os.sep):
        r += os.sep
    return p.startswith(r)


def is_fs_root(path):
    p = os.path.normpath(path)
    return os.path.dirname(p) == p


def is_temp_path(path):
    """Scratch locations: an assistant run there says nothing about a project."""
    np = norm(path)
    if is_under(np, tempfile.gettempdir()):
        return True
    if IS_WINDOWS:
        return False
    return np in ("/tmp", "/var/tmp") or np.startswith(("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/"))


def load_json(path, limit=4 << 20):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read(limit).decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None


def sha8(value):
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:8]


def mask_email(value):
    value = str(value or "")
    if "@" not in value:
        return None
    user, _, domain = value.partition("@")
    return (user[:1] + "***@" + domain) if user else ("***@" + domain)


def first_line(text, limit=300):
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def decode_bytes(data, truncated=False):
    """Returns (text or None, encoding label)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace"), "utf-8-sig"
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", "replace"), "utf-16"
    if b"\x00" in data[:8192]:
        return None, "binary"
    for cut in ((0, 1, 2, 3) if truncated else (0,)):
        try:
            return (data[:len(data) - cut] if cut else data).decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            continue
    enc = locale.getpreferredencoding(False) or "latin-1"
    if enc.lower().replace("-", "") not in ("utf8", "ascii", "ansix3.41968"):
        try:
            return data.decode(enc), enc
        except (UnicodeDecodeError, LookupError):
            pass
    return data.decode("utf-8", "replace"), "utf-8 (lossy)"


def parse_frontmatter(text):
    """Best-effort parse of a leading YAML block; values are kept as strings."""
    if not text or not text.startswith("---"):
        return None
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.S)
    if not m:
        return None
    out, cur = {}, None
    for line in m.group(1).splitlines():
        mm = re.match(r"^([A-Za-z0-9_\-]+):[ \t]*(.*)$", line)
        if mm:
            cur = mm.group(1)
            val = mm.group(2).strip()
            if val in (">", "|", ">-", "|-", ">+", "|+"):
                val = ""
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                val = val[1:-1]
            out[cur] = val
        elif cur and line[:1] in (" ", "\t") and line.strip():
            out[cur] = (out[cur] + " " + line.strip()).strip()
    return {k: v[:600] for k, v in out.items()} or None


IMPORT_RE = re.compile(r"(?:^|(?<=[\s(\[>]))@((?:~|\.{1,2})?[/\\]?[A-Za-z0-9_.\-~][A-Za-z0-9_.\-/\\~:]*)", re.M)


def find_imports(text):
    """@path references in a Claude instruction file, outside code."""
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    text = re.sub(r"~~~.*?~~~", "", text, flags=re.S)
    text = re.sub(r"`[^`\n]*`", "", text)
    out = []
    for m in IMPORT_RE.finditer(text):
        token = m.group(1).rstrip(".,;:!?)]}>'\"")
        if token and re.search(r"[A-Za-z]", token) and token not in out:
            out.append(token)
    return out[:200]


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

_SECRET_WORDS = {
    "password", "passwd", "passphrase", "passcode", "pwd", "secret", "secrets",
    "token", "tokens", "apikey", "credential", "credentials", "authorization",
    "auth", "cookie", "cookies", "bearer", "oauth", "pat", "privatekey",
    "accesskey", "secretkey", "passwort", "kennwort",
}
# also inside one run-together word: pgpassword, authtoken, clientsecret
_SECRET_SUFFIXES = ("password", "passwd", "passphrase", "token", "secret", "apikey", "passwort")
_KEY_PAIRS = {
    ("api", "key"), ("access", "key"), ("private", "key"), ("secret", "key"),
    ("signing", "key"), ("encryption", "key"), ("license", "key"),
}
_EXEMPT_LAST = {
    "helper", "path", "file", "dir", "directory", "env", "var", "name", "url",
    "uri", "endpoint", "command", "cmd", "type", "id", "ids", "limit", "count",
    "budget", "max", "min", "usage", "enabled", "required", "expiry",
    "expires", "ttl", "length", "size", "format", "scheme", "method", "mode",
    "source", "provider",
}
_STRONG_WORDS = {"password", "passwd", "passphrase", "passcode", "pwd", "secret", "passwort", "kennwort"}
_STRONG_SUFFIXES = ("password", "passwd", "passphrase", "secret", "passwort")
_ENV_SECRET_LAST = {"key", "keys", "pass", "pw", "sid"}      # in an env block, FOO_KEY is a secret
_ENV_PLAIN_LAST = {                                           # ... and FOO_MODEL is not, however it looks
    "model", "models", "region", "zone", "version", "profile", "image", "tag",
    "branch", "locale", "timezone",
}
_TRIVIAL = {
    "true", "false", "null", "none", "nil", "yes", "no", "required",
    "optional", "string", "str", "redacted", "stored", "saved", "kept", "set",
    "unset", "empty", "blank", "needed", "asked", "prompted", "never",
    "always", "your", "the", "not", "undefined", "changeme", "todo", "tbd",
    "here", "example", "placeholder", "hidden", "secret", "password", "token",
}
_PLACEHOLDER_PREFIXES = (
    "$", "%", "<", "{{", "process.env", "os.environ", "env.", "env:", "secrets.",
    "vault:", "op://", "keyring:", "file:",
)
_SAFE_VALUE_PREFIXES = (
    "claude-", "gpt-", "gemini-", "anthropic.", "us.anthropic", "eu.anthropic",
    "apac.anthropic", "global.anthropic", "arn:", "http://", "https://",
    "ws://", "wss://", "file:",
)
_ENV_KEYS = {"env", "environment", "envvars"}
_HEADER_KEYS = {"headers", "http_headers", "httpheaders"}

_QUOTED = r"(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'|]+)"

_TOKEN_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), "<redacted:private-key>"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}"), "<redacted:anthropic-key>"),
    (re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"), "<redacted:api-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "<redacted:github-token>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "<redacted:github-token>"),
    (re.compile(r"\bgl(?:pat|dt|rt|cbt|ptt|ft|soat|imt)-[A-Za-z0-9_\-]{16,}"), "<redacted:gitlab-token>"),
    (re.compile(r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}"), "<redacted:slack-token>"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<redacted:aws-key-id>"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"), "<redacted:google-key>"),
    (re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}"), "<redacted:google-token>"),
    (re.compile(r"\bhf_[A-Za-z0-9]{30,}"), "<redacted:hf-token>"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{30,}"), "<redacted:npm-token>"),
    (re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"), "<redacted:stripe-key>"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"), "<redacted:jwt>"),
    (re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{30,}"), "<redacted:telegram-token>"),
    (re.compile(r"(https://hooks\.slack\.com/services/)[A-Za-z0-9/]+"), r"\1<redacted>"),
    (re.compile(r"(https://discord(?:app)?\.com/api/webhooks/)[A-Za-z0-9/_\-]+"), r"\1<redacted>"),
    (re.compile(r"(?i)\b(bearer|basic)\s+(?=[A-Za-z0-9_\-.=+/]*\d)[A-Za-z0-9_\-.=+/]{16,}"), r"\1 <redacted>"),
    (re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{1,20}://)[^/\s:@\"'<>]+:[^/\s@\"'<>]+@"), r"\1<redacted>@"),
    (re.compile(r"(?i)((?<![A-Za-z0-9\-])--?(?:token|password|passwd|pass|secret|api[-_]?key|apikey|access[-_]?token|auth[-_]?token|bearer[-_]?token|pat)(?:=|\s+))(\"[^\"\n]*\"|'[^'\n]*'|(?!<redacted)[^\s\"']+)"), r"\1<redacted>"),
    # passwords handed to commands
    (re.compile(r"(\bsshpass\s+-p\s*)(?!<redacted)" + _QUOTED), r"\1<redacted>"),
    (re.compile(r"(\b(?:echo|printf)\s+(?:-\w+\s+)*)(?!<redacted)" + _QUOTED + r"(\s*\|\s*sudo\s+(?:-\w+\s+)*-\w*S)"), r"\1<redacted>\2"),
    (re.compile(r"(\bsudo\s+(?:-\w+\s+)*-\w*S\b[^\n]*?<<<\s*)(?!<redacted)" + _QUOTED), r"\1<redacted>"),
    (re.compile(r"(\b(?:curl|wget)\b[^\n]*?\s(?:-u|--user)[ =]+[\"']?[^\s:\"']+:)(?!<redacted)[^\s\"']+"), r"\1<redacted>"),
]

_FLAG_RE = re.compile(r"(?i)^--?(?:token|password|passwd|pass|secret|api[-_]?key|apikey|access[-_]?token|auth[-_]?token|bearer[-_]?token|pat|key|auth|authorization|header|H)$")

# a value: quoted (taken whole) or a bare word
_VALUE = (r"(?:\"(?P<dq>[^\"\n]{1,300})\"|'(?P<sq>[^'\n]{1,300})'|`(?P<bq>[^`\n]{1,300})`"
          r"|(?P<val>[^\s\"'`,;|]{3,}))")

_ASSIGN_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{1,60})[\"'*_`]{0,3}\s*(?P<sep>[:=])[*_ \t]*" + _VALUE)

# password, Passwort, Kennwort, and the Persian words for password and token
_PASS_WORDS = (r"pass(?:word|wd|phrase|code|wort)|pwd|kennwort|"
               r"\u0631\u0645\u0632(?:\s*\u0639\u0628\u0648\u0631)?|\u06af\u0630\u0631\u0648\u0627\u0698\u0647|"
               r"\u067e\u0633\u0648\u0631\u062f")
_KEY_WORDS = (r"(?:api|access|secret|private|auth|bearer|refresh)[ _\-]?(?:key|token)s?|token|secret|"
              r"\u062a\u0648\u06a9\u0646")

_PROSE_RE = re.compile(
    r"(?i)\b(?:(?P<pw>" + _PASS_WORDS + r")|(?P<kw>" + _KEY_WORDS + r"))\b[\"'*_`]{0,3}"
    r"(?:\s*(?P<is>\bis\b|\bist\b)\s+|(?:[ \t]+[^\s:=|]{1,24}){0,4}?[ \t]*(?P<sep>[:=]))"
    r"[*_ \t]*" + _VALUE)

# "the staging token abcdef0123456789abcdef01": a keyword, then something random
_NEAR_RE = re.compile(
    r"(?i)\b(?:" + _PASS_WORDS + r"|" + _KEY_WORDS + r"|key)\b(?:[ \t]+[^\s]{1,24}){0,3}?[ \t]+"
    r"(?P<val>[A-Za-z0-9_\-.=+:]{24,})")

_PASS_CELL_RE = re.compile(r"(?i)\b(?:" + _PASS_WORDS + r")\b")
_TABLE_RULE_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?\s*$")

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>`)\]]+")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def split_key_words(key):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key))
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return [w for w in re.split(r"[^A-Za-z0-9]+", s.lower()) if w]


def is_secret_key(key):
    words = split_key_words(key)
    if not words or words[-1] in _EXEMPT_LAST:
        return False
    if any(w in _SECRET_WORDS or (len(w) > 6 and w.endswith(_SECRET_SUFFIXES)) for w in words):
        return True
    return any(pair in _KEY_PAIRS for pair in zip(words, words[1:]))


def is_strong_key(key):
    """Names whose value is a secret whatever it looks like, even a short number."""
    return any(w in _STRONG_WORDS or (len(w) > 6 and w.endswith(_STRONG_SUFFIXES)) for w in split_key_words(key))


def is_trivial_value(value, numbers=True):
    """Placeholders and the like.  With numbers=True, short values and plain numbers too."""
    s = str(value).strip().strip("\"'`")
    s = re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", s)
    if not s:
        return True
    if numbers and (len(s) < 3 or re.match(r"^[+-]?\d+(\.\d+)?$", s)):
        return True
    if s.lower() in _TRIVIAL:
        return True
    if s.startswith(_PLACEHOLDER_PREFIXES):
        return True
    return set(s) <= set("*xX.-_")


def _entropy(s):
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum(c / n * math.log(c / n, 2) for c in counts.values())


def looks_secret(value):
    v = str(value)
    if len(v) < 24 or " " in v or "/" in v or "\\" in v:
        return False
    if v.lower().startswith(_SAFE_VALUE_PREFIXES):
        return False
    if not re.match(r"^[A-Za-z0-9_\-.=+:]+$", v):
        return False
    classes = sum(1 for p in (r"[a-z]", r"[A-Z]", r"\d") if re.search(p, v))
    return classes >= 2 and _entropy(v) >= 3.6


def secret_value(key, value, env=False):
    """Should the value stored under this name be removed?"""
    words = split_key_words(key)
    named = is_secret_key(key) or (env and bool(words) and words[-1] in _ENV_SECRET_LAST)
    if named and not is_trivial_value(value, numbers=not is_strong_key(key)):
        return True
    if not env or (words and words[-1] in _ENV_PLAIN_LAST):
        return False
    return looks_secret(value)


def _matched_value(m):
    for g in ("dq", "sq", "bq", "val"):
        if m.group(g) is not None:
            return g, m.group(g)
    return None, ""


def _swap(m, group):
    whole, off = m.group(0), m.start(0)
    return whole[:m.start(group) - off] + "<redacted>" + whole[m.end(group) - off:]


def _at_line_end(m, group):
    return re.match(r"[\"'`*_).!]*[ \t]*(?:\r?\n|$)", m.string[m.end(group):m.end(group) + 16]) is not None


def _assign_cb(counter):
    def cb(m):
        key = m.group("key")
        g, val = _matched_value(m)
        if g is None or not is_secret_key(key):
            return m.group(0)
        strong = is_strong_key(key)
        if is_trivial_value(val, numbers=not strong):
            return m.group(0)
        if len(val) < (3 if strong else 8) and not (strong and g != "val"):
            return m.group(0)
        if not strong and re.search(r"[(){}\[\]]", val):
            return m.group(0)             # code, not a credential
        counter[0] += 1
        return _swap(m, g)
    return cb


def _prose_cb(counter):
    def cb(m):
        g, val = _matched_value(m)
        if g is None:
            return m.group(0)
        if m.group("pw"):
            if is_trivial_value(val, numbers=False):
                return m.group(0)
            mixed = g != "val" or bool(re.search(r"[^A-Za-z]", val)) \
                or (val != val.lower() and val != val.upper() and not val.istitle())
            if not mixed and not _at_line_end(m, g):
                return m.group(0)         # "the password is stored in ...": ordinary prose
            if g == "val" and len(val) < 3:
                return m.group(0)
        else:
            if is_trivial_value(val) or val.lower().startswith(_SAFE_VALUE_PREFIXES):
                return m.group(0)
            if len(val) < 8 or not (re.search(r"\d", val) or len(val) >= 16) or " " in val:
                return m.group(0)
        counter[0] += 1
        return _swap(m, g)
    return cb


def _near_cb(counter):
    def cb(m):
        val = m.group("val")
        if not looks_secret(val) or not re.search(r"\d", val) or is_trivial_value(val):
            return m.group(0)
        counter[0] += 1
        return _swap(m, "val")
    return cb


def _redact_tables(text, counter):
    """Markdown tables: a column headed "Password", or a row "password | value"."""
    if "|" not in text or "---" not in text:
        return text
    lines = text.split("\n")
    cols = None                       # secret columns of the table we are in
    for i, line in enumerate(lines):
        if "|" not in line:
            cols = None
            continue
        if _TABLE_RULE_RE.match(line):
            continue
        cells = line.split("|")
        if cols is None:
            if i + 1 < len(lines) and _TABLE_RULE_RE.match(lines[i + 1]):
                cols = [n for n, c in enumerate(cells) if _PASS_CELL_RE.search(c)]
            continue
        hit = set(n for n in cols if n < len(cells))
        hit.update(n + 1 for n, c in enumerate(cells[:-1]) if len(c) <= 60 and _PASS_CELL_RE.search(c))
        changed = False
        for n in sorted(hit):
            core = cells[n].strip().strip("`*_")
            if core and "<redacted" not in core and not is_trivial_value(core, numbers=False):
                cells[n] = cells[n].replace(cells[n].strip(), "<redacted>", 1)
                counter[0] += 1
                changed = True
        if changed:
            lines[i] = "|".join(cells)
    return "\n".join(lines)


def _random_looking(part):
    """A piece of a web address that is a key or an identifier rather than a name."""
    if _UUID_RE.match(part):
        return True
    if len(part) < 20 or not re.match(r"^[A-Za-z0-9_\-=~]+$", part):
        return False
    if not (re.search(r"\d", part) and re.search(r"[A-Za-z]", part)):
        return False
    if part.lower().startswith(_SAFE_VALUE_PREFIXES):
        return False
    mixed_case = part != part.lower() and part != part.upper()
    return mixed_case or not re.search(r"[\-_]", part)


def _url_cb(counter):
    def cb(m):
        url = m.group(0)
        head = re.match(r"^[A-Za-z]+://[^/?#]*", url)
        if not head:
            return url
        pieces = re.split(r"([/?&=#;,])", url[head.end():])
        for i in range(0, len(pieces), 2):
            core = pieces[i].rstrip(".,:!")
            if core and _random_looking(core):
                pieces[i] = "<redacted>" + pieces[i][len(core):]
                counter[0] += 1
        return head.group(0) + "".join(pieces)
    return cb


def redact_text(text, counter, urls=True):
    """Best-effort removal of secrets from free text."""
    for rx, repl in _TOKEN_PATTERNS:
        text, n = rx.subn(repl, text)
        counter[0] += n
    text = _ASSIGN_RE.sub(_assign_cb(counter), text)
    text = _PROSE_RE.sub(_prose_cb(counter), text)
    text = _NEAR_RE.sub(_near_cb(counter), text)
    text = _redact_tables(text, counter)
    if urls:
        text = _URL_RE.sub(_url_cb(counter), text)
    return text


def _blank(value, counter, numbers=True):
    if isinstance(value, str):
        if is_trivial_value(value, numbers=numbers):
            return value
        counter[0] += 1
        return "<redacted>"
    if isinstance(value, dict):
        return {k: _blank(v, counter, numbers) for k, v in value.items()}
    if isinstance(value, list):
        return [_blank(v, counter, numbers) for v in value]
    return value


def _redact_env_value(key, value, counter):
    if not isinstance(value, str):
        return value
    if secret_value(key, value, env=True):
        counter[0] += 1
        return "<redacted>"
    return redact_text(value, counter)


def redact_json_value(obj, counter):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _HEADER_KEYS:
                out[k] = _blank(v, counter)
            elif kl in _ENV_KEYS and isinstance(v, dict):
                out[k] = {ek: _redact_env_value(ek, ev, counter) for ek, ev in v.items()}
            elif is_secret_key(k):
                out[k] = _blank(v, counter, numbers=not is_strong_key(k))
            else:
                out[k] = redact_json_value(v, counter)
        return out
    if isinstance(obj, list):
        out, after_flag = [], False
        for v in obj:
            if isinstance(v, str):
                if after_flag and not v.startswith("-"):
                    counter[0] += 1
                    out.append("<redacted>")
                    after_flag = False
                    continue
                after_flag = bool(_FLAG_RE.match(v))
                out.append(redact_text(v, counter))
            else:
                after_flag = False
                out.append(redact_json_value(v, counter))
        return out
    if isinstance(obj, str):
        return redact_text(obj, counter)
    return obj


_TOML_PAIR_RE = re.compile(r"(\"?[A-Za-z0-9_\-]+\"?\s*=\s*)(\"(?:[^\"\\]|\\.)*\"|'[^']*')")


def redact_toml(text, counter):
    """Section-aware pass for [*.env] / [*.headers] tables, then free text."""
    out, section = [], ""
    for line in text.splitlines(True):
        stripped = line.strip()
        m = re.match(r"^\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$", stripped)
        if m:
            section = m.group(1).lower()
            out.append(line)
            continue
        m = re.match(r"^(\s*)(\"?[A-Za-z0-9_\-. ]+?\"?)(\s*=\s*)(.*?)(\r?\n?)$", line, re.S)
        if not m or stripped.startswith("#"):
            out.append(line)
            continue
        key = m.group(2).strip().strip('"')
        val = m.group(4)
        last = section.split(".")[-1].strip('"')
        kl = key.lower()
        if (kl in _ENV_KEYS or kl in _HEADER_KEYS) and val.lstrip().startswith("{"):
            blanket = kl in _HEADER_KEYS

            def pair_cb(pm, blanket=blanket):
                pkey = pm.group(1).split("=")[0].strip().strip('"')
                pval = pm.group(2)[1:-1]
                if blanket or secret_value(pkey, pval, env=True):
                    counter[0] += 1
                    return pm.group(1) + '"<redacted>"'
                return pm.group(0)
            val = _TOML_PAIR_RE.sub(pair_cb, val)
        elif last in _HEADER_KEYS or last in _ENV_KEYS:
            bare = val.split("#")[0].strip().strip("\"'")
            if (last in _HEADER_KEYS and bare) or secret_value(key, bare, env=True):
                counter[0] += 1
                val = '"<redacted>"'
        out.append(m.group(1) + m.group(2) + m.group(3) + val + m.group(5))
    return redact_text("".join(out), counter)


def redact_by_type(text, path, counter):
    """Returns (redacted text, parsed JSON object or None)."""
    ext = os.path.splitext(path)[1].lower()
    if ext in (".json", ".jsonc"):
        try:
            obj = json.loads(text)
        except ValueError:
            return redact_text(text, counter), None
        return json.dumps(redact_json_value(obj, counter), indent=2, ensure_ascii=False), obj
    if ext == ".toml":
        return redact_toml(text, counter), None
    return redact_text(text, counter), None


def redact_url(url):
    """For addresses of services: also hides key-like parts of the path."""
    return redact_text(str(url), [0])


def redact_remote(url):
    """For git remotes and the like: hides credentials, keeps the repository name."""
    return redact_text(str(url), [0], urls=False)


# --------------------------------------------------------------------------
# Summaries of structured files (names and counts only)
# --------------------------------------------------------------------------


def remote_is_local(url):
    """True when a git remote is a folder on this computer or an attached disk, not a server."""
    u = str(url or "").strip()
    if not u or u.startswith(("\\\\", "//")):          # empty, or a network share
        return False
    if u.lower().startswith("file:"):
        return True
    if "://" in u:
        return False
    if re.match(r"^[A-Za-z]:[\\/]", u) or u.startswith(("/", "\\", ".", "~")):
        return True
    if re.match(r"^[^/\\]+:", u):                        # user@host:path
        return False
    return True


def summarize_mcp_servers(servers):
    out = {}
    if not isinstance(servers, dict):
        return out
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        d = {}
        if cfg.get("type"):
            d["type"] = str(cfg.get("type"))
        if cfg.get("command"):
            d["command"] = redact_url(os.path.basename(str(cfg.get("command"))))
            args = cfg.get("args")
            if isinstance(args, list):
                d["args"] = redact_json_value(args[:8], [0])
        if cfg.get("url"):
            d["url"] = redact_url(cfg.get("url"))
        if isinstance(cfg.get("env"), dict):
            d["env_keys"] = sorted(str(k) for k in cfg["env"].keys())
        out[str(name)] = d
    return out


def summarize_claude_settings(obj):
    if not isinstance(obj, dict):
        return None
    s = {"keys": sorted(str(k) for k in obj.keys())}
    perms = obj.get("permissions")
    if isinstance(perms, dict):
        p = {}
        for k in ("allow", "deny", "ask"):
            if isinstance(perms.get(k), list):
                p[k] = len(perms[k])
        for k in ("defaultMode", "additionalDirectories"):
            if k in perms:
                p[k] = perms[k]
        s["permissions"] = p
    hooks = obj.get("hooks")
    if isinstance(hooks, dict):
        h = {}
        for event, matchers in hooks.items():
            n = 0
            if isinstance(matchers, list):
                for mt in matchers:
                    if isinstance(mt, dict) and isinstance(mt.get("hooks"), list):
                        n += len(mt["hooks"])
                    else:
                        n += 1
            h[str(event)] = n
        s["hooks"] = h
    if isinstance(obj.get("env"), dict):
        s["env_keys"] = sorted(str(k) for k in obj["env"].keys())
    for k in ("model", "outputStyle", "cleanupPeriodDays", "includeCoAuthoredBy",
              "enableAllProjectMcpServers", "alwaysThinkingEnabled", "language",
              "autoMemoryEnabled", "autoMemoryDirectory", "defaultMode"):
        if k in obj and isinstance(obj[k], (str, int, float, bool)):
            s[k] = obj[k]
    if isinstance(obj.get("enabledPlugins"), dict):
        s["enabledPlugins"] = sorted(str(k) for k, v in obj["enabledPlugins"].items() if v)
        s["disabledPlugins"] = sorted(str(k) for k, v in obj["enabledPlugins"].items() if not v)
    if isinstance(obj.get("extraKnownMarketplaces"), dict):
        s["extraKnownMarketplaces"] = sorted(str(k) for k in obj["extraKnownMarketplaces"].keys())
    for k in ("statusLine", "apiKeyHelper", "sandbox"):
        if k in obj:
            s["has_" + k] = True
    if isinstance(obj.get("mcpServers"), dict):
        s["mcp_servers"] = summarize_mcp_servers(obj["mcpServers"])
    return s


_TOML_KEY = r'(?:"(?:[^"\\]|\\.)*"|\'[^\']*\'|[A-Za-z0-9_\-]+)'
_TOML_KEY_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'|([A-Za-z0-9_\-]+)')
_TOML_LINE_RE = re.compile(r"^\s*(%s(?:\s*\.\s*%s)*)\s*=\s*(.*)$" % (_TOML_KEY, _TOML_KEY))
_TOML_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')
_TOML_LONG_QUOTES = ('"' * 3, "'" * 3)


def _toml_unquote(basic, literal):
    if basic or not literal:
        try:
            return json.loads('"' + basic + '"')
        except ValueError:
            return basic
    return literal


def _toml_key_path(text):
    return [_toml_unquote(a, b) if (a or b) else c for a, b, c in _TOML_KEY_RE.findall(text)]


def _toml_value(v):
    v = v.strip()
    if v[:1] in ('"', "'"):
        m = _TOML_STR_RE.match(v)
        return _toml_unquote(m.group(1), m.group(2)) if m else None
    if v.startswith("["):
        return [_toml_unquote(a, b) for a, b in _TOML_STR_RE.findall(v)] if "]" in v else None
    if v.startswith("{"):
        keys = re.findall(r"(?:^\{|,)\s*(%s)\s*=" % _TOML_KEY, v)
        return {(_toml_key_path(k) or [k])[0]: None for k in keys}
    w = v.split("#", 1)[0].strip()
    if w in ("true", "false"):
        return w == "true"
    if re.match(r"^[+-]?\d[\d_]*$", w):
        return int(w.replace("_", ""))
    return None


def parse_toml_subset(text):
    """Enough of TOML to summarise a Codex configuration on Python older than 3.11:
    tables, one-line strings, numbers, booleans, one-line lists of strings, and
    the key names of inline tables.  Anything else is skipped."""
    root, section, closing = {}, [], None

    def put(path, value):
        d = root
        for k in path[:-1]:
            nxt = d.get(k)
            if not isinstance(nxt, dict):
                nxt = {}
                d[k] = nxt
            d = nxt
        if path and not (isinstance(d.get(path[-1]), dict) and value == {}):
            d[path[-1]] = value

    for line in text.splitlines():
        if closing:
            if closing in line:
                closing = None
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            section = _toml_key_path(stripped.split("#", 1)[0].strip().strip("[]"))
            put(section, {})
            continue
        m = _TOML_LINE_RE.match(line)
        if not m:
            continue
        path, value = section + _toml_key_path(m.group(1)), m.group(2).strip()
        if value[:3] in _TOML_LONG_QUOTES:
            if value.count(value[:3]) < 2:
                closing = value[:3]
            put(path, "(multi-line text)")
            continue
        parsed = _toml_value(value)
        if parsed is not None:
            put(path, parsed)
    return root


def summarize_codex_config(text):
    """What a Codex configuration sets: names and plain options, no secret values."""
    data = None
    try:
        import tomllib  # Python 3.11+
        data = tomllib.loads(text)
    except Exception:
        data = None
    if not isinstance(data, dict):
        try:
            data = parse_toml_subset(text)
        except Exception:
            data = {}
    s = {}
    for k in ("model", "model_provider", "approval_policy", "sandbox_mode",
              "model_reasoning_effort", "profile", "project_doc_max_bytes",
              "project_doc_fallback_filenames", "project_root_markers", "personality",
              "model_instructions_file", "experimental_compact_prompt_file"):
        if k in data and isinstance(data[k], (str, int, float, bool, list)):
            s[k] = data[k]
    inline = [k for k in ("instructions", "developer_instructions", "compact_prompt")
              if isinstance(data.get(k), str) and data.get(k).strip()]
    if inline:
        s["inline_instructions"] = inline
    if isinstance(data.get("mcp_servers"), dict):
        s["mcp_servers"] = summarize_mcp_servers(data["mcp_servers"])
    if isinstance(data.get("projects"), dict):
        s["projects"] = {str(k): (v.get("trust_level") if isinstance(v, dict) else None)
                         for k, v in data["projects"].items()}
    if isinstance(data.get("profiles"), dict):
        s["profiles"] = sorted(str(k) for k in data["profiles"].keys())
    if isinstance(data.get("features"), dict):
        s["features"] = {str(k): v for k, v in data["features"].items()
                         if isinstance(v, (bool, str, int))}
    s["keys"] = sorted(str(k) for k in data.keys())
    return s


def cwd_from_jsonl(path, max_lines=60):
    """Reads only the working-directory field from the head of a session file."""
    try:
        with open(path, "rb") as f:
            for _ in range(max_lines):
                raw = f.readline(1 << 20)
                if not raw:
                    break
                if b'"cwd"' not in raw:
                    continue  # also skips legacy lines; handled after the loop
                try:
                    obj = json.loads(raw.decode("utf-8", "replace"))
                except ValueError:
                    obj = None
                if isinstance(obj, dict):
                    for holder in (obj, obj.get("payload"), obj.get("git"), obj.get("message")):
                        if isinstance(holder, dict) and isinstance(holder.get("cwd"), str) and holder["cwd"]:
                            return holder["cwd"]
                m = re.search(br'"cwd"\s*:\s*"((?:[^"\\]|\\.)*)"', raw)
                if m:
                    try:
                        value = json.loads(b'"' + m.group(1) + b'"')
                    except ValueError:
                        continue
                    if value:
                        return value
            f.seek(0)
            head = f.read(1 << 20)
            m = re.search(br"<cwd>([^<]{1,1024})</cwd>", head)
            if m:
                try:
                    return json.loads(b'"' + m.group(1) + b'"')
                except ValueError:
                    return m.group(1).decode("utf-8", "replace")
    except OSError:
        return None
    return None


# --------------------------------------------------------------------------
# The audit
# --------------------------------------------------------------------------


class Audit(object):
    def __init__(self, args):
        self.args = args
        self.started = time.time()
        self.deadline = self.started + args.max_minutes * 60.0
        self.home = os.path.abspath(os.path.expanduser("~"))
        self.claude_home = os.path.abspath(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(self.home, ".claude"))
        self.codex_home = os.path.abspath(os.environ.get("CODEX_HOME") or os.path.join(self.home, ".codex"))
        self.max_depth = args.max_depth
        self.items = []
        self.seen = {}
        self.by_hash = {}
        self.content_bytes = 0
        self.repos = {}
        self.used = {}
        self.tools = {}
        self.machine = {}
        self.roots = []
        self.root_keys = set()
        self.claimed = set()
        self.prune_abs = set()
        self.skipped_mounts = []
        self.notes = []
        self.errors = []
        self.analysis = {}
        self.partial = False
        self.interrupted = False
        self.git = None
        self.git_base = []
        self.mounts = {}
        self.stats = {
            "dirs_scanned": 0, "dirs_denied": 0, "dirs_error": 0, "dirs_pruned": 0,
            "dir_links_skipped": 0, "depth_limited": 0, "files_collected": 0,
            "redactions": 0, "content_skipped_budget": 0,
        }
        self._last_progress = time.time()

    # ---- output helpers ---------------------------------------------------

    def log(self, msg):
        if not self.args.quiet:
            print(msg)
            sys.stdout.flush()

    def note(self, msg):
        if msg not in self.notes:
            self.notes.append(msg)

    def progress(self):
        now = time.time()
        if now - self._last_progress >= 5:
            self._last_progress = now
            self.log("  ... %d folders scanned, %d AI files, %d git repositories" % (
                self.stats["dirs_scanned"], len(self.items), len(self.repos)))

    def out_of_time(self):
        return time.time() > self.deadline

    # ---- reading one file -------------------------------------------------

    def add_file(self, path, tool, kind, scope, project=None, mode="full", small=False, extra=None):
        key = norm(os.path.abspath(path))
        if key in self.seen:
            return self.items[self.seen[key]]
        name = os.path.basename(path)
        rec = {"id": len(self.items), "path": path, "name": name, "tool": tool,
               "kind": kind, "scope": scope, "project": project}
        if extra:
            rec.update(extra)
        try:
            lst = os.lstat(path)
            if stat.S_ISLNK(lst.st_mode):
                try:
                    rec["symlink_to"] = os.readlink(path)
                except OSError:
                    rec["symlink_to"] = "?"
            st = os.stat(path)
        except OSError as e:
            if "symlink_to" not in rec:
                return None
            rec["error"] = "broken link: %s" % e.__class__.__name__
            self._store(rec, key)
            return rec
        if not stat.S_ISREG(st.st_mode):
            return None
        rec["size"] = st.st_size
        rec["mtime"] = iso(st.st_mtime)
        lname = name.lower()
        attrs = getattr(st, "st_file_attributes", 0) or 0
        if lname in NEVER_OPEN_NAMES or lname.endswith(NEVER_OPEN_SUFFIXES) or lname.startswith(".env"):
            rec["content_note"] = "not opened (credential-like file name)"
            self._store(rec, key)
            return rec
        if attrs & (0x400000 | 0x1000):
            rec["content_note"] = "not opened (cloud-only placeholder, not downloaded)"
            self._store(rec, key)
            return rec
        if mode == "meta":
            self._store(rec, key)
            return rec
        cap = MAX_SMALL_BYTES if small else MAX_CONTENT_BYTES
        if small and os.path.splitext(lname)[1] not in TEXT_EXTENSIONS:
            rec["content_note"] = "not opened (not a text file type)"
            self._store(rec, key)
            return rec
        try:
            with open(path, "rb") as f:
                data = f.read(cap + 1)
                truncated = len(data) > cap
                digest = hashlib.sha256(data)
                if truncated and st.st_size <= MAX_HASH_BYTES:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        digest.update(chunk)
                    rec["sha256"] = digest.hexdigest()
                elif not truncated:
                    rec["sha256"] = digest.hexdigest()
        except OSError as e:
            rec["error"] = "unreadable: %s" % e.__class__.__name__
            self._store(rec, key)
            return rec
        data = data[:cap]
        text, enc = decode_bytes(data, truncated)
        rec["encoding"] = enc
        if text is None:
            rec["content_note"] = "binary, content not kept"
            self._store(rec, key)
            return rec
        rec["lines"] = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        if truncated:
            rec["content_note"] = "truncated at %d bytes" % cap
        ext = os.path.splitext(lname)[1]
        if ext in (".md", ".mdc", ".markdown") or lname in (".cursorrules", ".windsurfrules", ".clinerules"):
            fm = parse_frontmatter(text)
            if fm:
                rec["frontmatter"] = {k: redact_text(v, [0]) for k, v in fm.items()}
        if kind in IMPORT_KINDS and tool == "claude-code":
            imports = find_imports(text)
            if imports:
                rec["imports"] = imports
        counter = [0]
        redacted, obj = redact_by_type(text, path, counter)
        rec["redactions"] = counter[0]
        self.stats["redactions"] += counter[0]
        if obj is not None:
            self._summarise_json(rec, obj)
        elif ext == ".toml" and tool == "codex" and lname.endswith("config.toml"):
            rec["summary"] = summarize_codex_config(text)
        sha = rec.get("sha256")
        if mode == "frontmatter":
            rec["content_note"] = "content not kept (vendor-supplied file)"
        elif self.args.no_content:
            rec["content_note"] = "content not kept (--no-content)"
        elif sha and sha in self.by_hash and "content" in self.items[self.by_hash[sha]]:
            rec["same_content_as"] = self.by_hash[sha]
        elif self.content_bytes + len(redacted) > TOTAL_CONTENT_BUDGET:
            rec["content_note"] = "content not kept (report size budget reached)"
            self.stats["content_skipped_budget"] += 1
        else:
            rec["content"] = redacted
            self.content_bytes += len(redacted)
        self._store(rec, key)
        if sha and sha not in self.by_hash:
            self.by_hash[sha] = rec["id"]
        return rec

    def _store(self, rec, key):
        self.items.append(rec)
        self.seen[key] = rec["id"]
        self.stats["files_collected"] += 1

    def _summarise_json(self, rec, obj):
        kind, lname = rec["kind"], rec["name"].lower()
        if not isinstance(obj, dict):
            return
        if kind in ("settings", "settings-local") and rec["tool"] in ("claude-code", "gemini"):
            rec["summary"] = summarize_claude_settings(obj)
        elif kind == "mcp" or lname == "claude_desktop_config.json":
            servers = obj.get("mcpServers") or obj.get("servers") or obj.get("mcp_servers")
            rec["summary"] = {"mcp_servers": summarize_mcp_servers(servers),
                              "keys": sorted(str(k) for k in obj.keys())}
        elif kind == "plugin-manifest":
            rec["summary"] = {k: obj.get(k) for k in ("name", "version", "description")
                              if isinstance(obj.get(k), (str, int, float))}
        elif kind == "marketplace":
            plugins = obj.get("plugins")
            rec["summary"] = {
                "name": obj.get("name") if isinstance(obj.get("name"), str) else None,
                "plugins": [p.get("name") for p in plugins if isinstance(p, dict) and p.get("name")]
                if isinstance(plugins, list) else [],
            }
        else:
            rec["summary"] = {"keys": sorted(str(k) for k in obj.keys())[:80]}

    # ---- walking small, known trees --------------------------------------

    def iter_tree(self, top, max_depth, max_files=5000):
        """Files below a known configuration folder; follows links, guards loops."""
        seen_real, stack, count = set(), [(top, 0)], 0
        while stack:
            d, depth = stack.pop()
            try:
                real = norm(os.path.realpath(d))
            except OSError:
                continue
            if real in seen_real:
                continue
            seen_real.add(real)
            try:
                with os.scandir(d) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                try:
                    if e.is_dir():
                        if e.name.lower() in ("node_modules", ".git", "__pycache__", ".venv", "venv", ".trash"):
                            continue
                        if depth < max_depth:
                            stack.append((e.path, depth + 1))
                    elif e.is_file():
                        count += 1
                        if count > max_files:
                            return
                        yield e.path
                except OSError:
                    continue

    def collect_specs(self, base, specs, tool, scope, project=None, mode="full"):
        found = []
        for subdir, pattern, kind, depth in specs:
            top = os.path.join(base, subdir) if subdir else base
            if not os.path.isdir(top):
                continue
            if depth == 0 and not subdir:
                try:
                    names = os.listdir(top)
                except OSError:
                    continue
                paths = [os.path.join(top, n) for n in sorted(names)
                         if fnmatch.fnmatch(n.lower(), pattern.lower())]
            else:
                paths = [p for p in self.iter_tree(top, depth)
                         if fnmatch.fnmatch(os.path.basename(p).lower(), pattern.lower())]
            for p in paths:
                small = kind in ("hook-script", "script", "workflow")
                rec = self.add_file(p, tool, kind, scope, project=project, mode=mode, small=small)
                if rec is None:
                    continue
                found.append(rec)
                if kind == "skill" and "files" not in rec:
                    rec["files"] = self.sibling_names(os.path.dirname(p))
        return found

    def sibling_names(self, folder, limit=60):
        out = []
        base_len = len(folder.rstrip("\\/")) + 1
        for p in self.iter_tree(folder, 2, max_files=limit + 1):
            rel = p[base_len:].replace("\\", "/")
            if rel.lower() != "skill.md":
                out.append(rel)
            if len(out) >= limit:
                break
        return sorted(out)

    def inventory(self, folder, limit=120):
        """Names, sizes and dates of the top level of a folder (no contents)."""
        out = []
        try:
            with os.scandir(folder) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            return out
        for e in entries[:limit]:
            row = {"name": e.name}
            try:
                st = e.stat()
                if e.is_dir():
                    row["type"] = "dir"
                    try:
                        row["children"] = len(os.listdir(e.path))
                    except OSError:
                        row["children"] = None
                else:
                    row["type"] = "file"
                    row["size"] = st.st_size
                row["mtime"] = iso(st.st_mtime)
            except OSError:
                row["type"] = "?"
            out.append(row)
        if len(entries) > limit:
            out.append({"name": "... %d more" % (len(entries) - limit), "type": "note"})
        return out

    # ---- usage history ----------------------------------------------------

    def mark_used(self, path, tool, sessions=0, last=None, first=None, source=None):
        if not path or not isinstance(path, str):
            return
        if path.startswith("\\\\?\\UNC\\"):      # Windows extended-length prefixes
            path = "\\\\" + path[8:]
        elif path.startswith("\\\\?\\"):
            path = path[4:]
        key = norm(path)
        u = self.used.get(key)
        if u is None:
            u = {"path": path, "tools": {}, "sources": []}
            self.used[key] = u
        t = u["tools"].setdefault(tool, {"sessions": 0, "last": None, "first": None})
        t["sessions"] += sessions
        if last and (t["last"] is None or last > t["last"]):
            t["last"] = last
        if first and (t["first"] is None or first < t["first"]):
            t["first"] = first
        if source and source not in u["sources"]:
            u["sources"].append(source)

    # ---- machine ----------------------------------------------------------

    def collect_machine(self):
        m = self.machine
        try:
            host = socket.gethostname()
        except Exception:
            host = "unknown"
        try:
            user = getpass.getuser()
        except Exception:
            user = "unknown"
        m.update({
            "label": self.args.label or host, "hostname": host, "user": user,
            "os": platform.system(), "os_release": platform.release(),
            "platform": platform.platform(), "python": sys.version.split()[0],
            "home": self.home, "generated": iso(self.started),
            "timezone": time.strftime("%z"), "script_version": VERSION,
        })
        if not IS_WINDOWS:
            try:
                with open("/proc/version", "r") as f:
                    m["wsl"] = "microsoft" in f.read().lower()
            except OSError:
                m["wsl"] = False
            if m.get("wsl"):
                self.note("This is a WSL environment. The Windows side of this computer has its own "
                          "assistant configuration; run the script there too (not inside WSL).")
            try:
                with open("/proc/mounts", "r") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) >= 3:
                            mp = parts[1].replace("\\040", " ")
                            self.mounts[norm(mp)] = parts[2]
            except OSError:
                pass
        versions = {}
        for name in ("git", "claude", "codex", "node", "gh"):
            exe = shutil.which(name)
            info = {"path": exe}
            if exe and not self.args.no_exec:
                env = dict(os.environ, DISABLE_AUTOUPDATER="1", GH_NO_UPDATE_NOTIFIER="1")
                try:
                    p = subprocess.run([exe, "--version"], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                       timeout=25, env=env)
                    info["version"] = first_line(p.stdout.decode("utf-8", "replace"), 120)
                except (OSError, subprocess.SubprocessError) as e:
                    info["version_error"] = e.__class__.__name__
            versions[name] = info
        m["executables"] = versions
        self.git = None if self.args.no_git else versions["git"]["path"]
        if self.git:
            self.git_base = [self.git, "--no-optional-locks", "-c", "core.fsmonitor=false"]
            rc, _, _ = self._run(self.git_base + ["version"], 20)
            if rc != 0:
                self.git_base = [self.git, "-c", "core.fsmonitor=false"]
            ident = {}
            for k in ("user.name", "user.email"):
                rc, out, _ = self._run(self.git_base + ["config", "--global", "--get", k], 20)
                if rc == 0 and out.strip():
                    ident[k] = mask_email(out.strip()) if k.endswith("email") else out.strip()
            m["git_identity"] = ident
        if IS_WINDOWS and not self.args.no_exec and shutil.which("wsl.exe"):
            try:
                p = subprocess.run(["wsl.exe", "-l", "-q"], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=15)
                raw = p.stdout
                text = raw.decode("utf-16-le", "replace") if b"\x00" in raw else raw.decode("utf-8", "replace")
                names = [x.strip().strip("\ufeff\x00") for x in text.splitlines()]
                names = [x for x in names if x and re.match(r"^[\w.\- ]+$", x)]
                if p.returncode == 0 and names:
                    m["wsl_distros"] = names
                    self.note("WSL distributions found (%s). Each has its own home folder with its own "
                              "assistant configuration; run the script inside each one you use." % ", ".join(names))
            except (OSError, subprocess.SubprocessError):
                pass

    def _run(self, cmd, timeout, cwd=None):
        env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
                   LC_ALL="C", LANGUAGE="C")
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               stdin=subprocess.DEVNULL, timeout=timeout, env=env, cwd=cwd)
            return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except OSError as e:
            return 127, "", str(e)

    # ---- Claude Code, user level -----------------------------------------

    def collect_claude_user(self):
        base = self.claude_home
        info = {"config_dir": base, "present": os.path.isdir(base)}
        self.tools["claude-code"] = info
        if os.environ.get("CLAUDE_CONFIG_DIR"):
            info["config_dir_from_env"] = True
        self.claimed.add(norm(base))
        self.claimed.add(norm(os.path.join(self.home, ".claude")))
        if info["present"]:
            self.collect_synced_skills(base, info)
            recs = self.collect_specs(base, CLAUDE_DIR_SPECS, "claude-code", "user")
            for r in recs:
                custom = (r.get("summary") or {}).get("autoMemoryDirectory")
                if isinstance(custom, str) and custom:
                    mdir = os.path.abspath(os.path.expanduser(custom))
                    info["auto_memory_dir"] = mdir
                    if os.path.isdir(mdir):
                        self.collect_specs(mdir, [("", "*.md", "memory", 3)], "claude-code", "user-memory",
                                           project=mdir)
            try:
                names = sorted(os.listdir(base))
            except OSError:
                names = []
            for n in names:
                if os.path.splitext(n)[1].lower() in (".sh", ".py", ".js", ".mjs", ".ps1", ".cmd", ".bat"):
                    self.add_file(os.path.join(base, n), "claude-code", "script", "user", small=True)
            info["inventory"] = self.inventory(base)
            self.collect_claude_plugins(base, info)
            self.collect_claude_projects(base, info)
            marker = os.sep + "synced" + os.sep
            for it in self.items:
                if it["tool"] == "claude-code" and marker in it["path"] and is_under(it["path"], base):
                    it["origin"] = "synced from claude.ai"
        managed = []
        if IS_WINDOWS:
            for env_name in ("ProgramFiles", "ProgramData"):
                if os.environ.get(env_name):
                    managed.append(os.path.join(os.environ[env_name], "ClaudeCode"))
        elif sys.platform == "darwin":
            managed.append("/Library/Application Support/ClaudeCode")
        else:
            managed.append("/etc/claude-code")
        for mdir in managed:
            if os.path.isdir(mdir):
                info.setdefault("managed_dirs", []).append(mdir)
                self.collect_specs(mdir, [
                    ("", "CLAUDE.md", "instructions", 0),
                    ("", "managed-settings.json", "settings", 0),
                    ("", "managed-mcp.json", "mcp", 0),
                    ("managed-settings.d", "*.json", "settings", 1),
                    ("rules", "*.md", "rules", 4),
                ], "claude-code", "managed")
        self.collect_claude_state(info)

    def collect_synced_skills(self, base, info):
        """Skills that claude.ai placed in this folder, from their manifest."""
        top = os.path.join(base, "skills", "synced")
        try:
            containers = sorted(os.listdir(top))
        except OSError:
            return
        rows = []
        for c in containers:
            manifest = load_json(os.path.join(top, c, "manifest.json"))
            skills = manifest.get("skills") if isinstance(manifest, dict) else None
            for sk in skills if isinstance(skills, list) else []:
                if not isinstance(sk, dict):
                    continue
                rows.append({k: sk[k] for k in ("name", "skillId", "source", "updatedAt")
                             if isinstance(sk.get(k), str)})
                if not str(sk.get("source") or "").lower().startswith("anthropic"):
                    continue
                for folder in {str(sk.get("skillId") or ""), str(sk.get("name") or "")}:
                    if folder and folder == os.path.basename(folder) and folder not in (".", ".."):
                        self.collect_specs(os.path.join(top, c, folder), [("", "SKILL.md", "skill", 3)],
                                           "claude-code", "user", mode="frontmatter")
        if rows:
            info["synced_skills"] = rows

    def collect_claude_plugins(self, base, info):
        pdir = os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or os.path.join(base, "plugins")
        if not os.path.isdir(pdir):
            return
        info["plugins_dir"] = pdir
        self.claimed.add(norm(pdir))
        vendor = set()
        try:
            names = sorted(os.listdir(pdir))
        except OSError:
            names = []
        for n in names:
            if n.lower().endswith(".json"):
                rec = self.add_file(os.path.join(pdir, n), "claude-code", "plugin-state", "user", small=True)
                if rec and n.lower() == "known_marketplaces.json":
                    km = load_json(os.path.join(pdir, n))
                    if isinstance(km, dict):
                        mk = {}
                        for mname, mv in km.items():
                            src = mv.get("source") if isinstance(mv, dict) else None
                            src = src if isinstance(src, dict) else {}
                            where = str(src.get("repo") or src.get("url") or src.get("path") or "")
                            mk[str(mname)] = {"source": redact_remote(where), "type": src.get("source")}
                            if re.search(r"(^|[/:@])anthropics/", where):
                                vendor.add(str(mname).lower())
                        info["marketplaces"] = mk
                if rec and n.lower() == "installed_plugins.json":
                    ip = load_json(os.path.join(pdir, n))
                    plugins = ip.get("plugins") if isinstance(ip, dict) else None
                    if isinstance(plugins, dict):
                        inst = {}
                        for pname, entries in plugins.items():
                            rows = entries if isinstance(entries, list) else [entries]
                            inst[str(pname)] = [
                                {k: e.get(k) for k in ("scope", "version", "installPath", "projectPath",
                                                       "installedAt", "lastUpdated", "gitCommitSha")
                                 if isinstance(e, dict) and e.get(k) is not None}
                                for e in rows]
                        info["plugins_installed"] = inst
        cache = os.path.join(pdir, "cache")
        synced = os.path.join(pdir, "synced")
        found = []
        for root in self.find_plugin_roots(cache, 3):
            rel = os.path.relpath(root, cache).replace("\\", "/").split("/")
            market = rel[0]
            found.append((root, market, rel[1] if len(rel) > 1 else market, rel[2] if len(rel) > 2 else None,
                          market.lower() in vendor or
                          market.lower().startswith(("claude-plugins-official", "anthropic"))))
        synced_meta = {}
        try:
            containers = sorted(os.listdir(synced))
        except OSError:
            containers = []
        for c in containers:
            manifest = load_json(os.path.join(synced, c, "manifest.json"))
            plugins = manifest.get("plugins") if isinstance(manifest, dict) else None
            for pl in plugins if isinstance(plugins, list) else []:
                if isinstance(pl, dict) and isinstance(pl.get("name"), str):
                    synced_meta[(c, pl["name"])] = {
                        k: pl[k] for k in ("name", "version", "marketplaceName", "marketplaceKind",
                                           "installationPreference", "createdAt", "updatedAt")
                        if isinstance(pl.get(k), str)}
        if synced_meta:
            info["synced_plugins"] = list(synced_meta.values())
        for root in self.find_plugin_roots(synced, 1):
            rel = os.path.relpath(root, synced).replace("\\", "/").split("/")
            meta = synced_meta.get((rel[0], rel[-1])) or {}
            kind = str(meta.get("marketplaceKind") or "").lower()
            found.append((root, "claude.ai: %s" % meta["marketplaceName"] if meta.get("marketplaceName")
                          else "(synced from claude.ai)", rel[-1], meta.get("version"),
                          "anthropic" in kind or "official" in kind or rel[-1].lower().startswith("anthropic")))
        plugin_rows = self.collect_plugins("claude-code", found, ".claude-plugin")
        if plugin_rows:
            info["plugins_cached"] = plugin_rows
        mdir = os.path.join(pdir, "marketplaces")
        if os.path.isdir(mdir):
            try:
                mnames = sorted(os.listdir(mdir))
            except OSError:
                mnames = []
            for n in mnames:
                mf = os.path.join(mdir, n, ".claude-plugin", "marketplace.json")
                if os.path.isfile(mf):
                    is_vendor = n.lower() in vendor or n.lower().startswith(("claude-plugins-official", "anthropic"))
                    self.add_file(mf, "claude-code", "marketplace", "plugin", project=os.path.join(mdir, n),
                                  mode="frontmatter" if is_vendor else "full")

    def collect_plugins(self, tool, found, marker):
        """found: (root, marketplace, plugin, version, is_vendor) for each plugin on disk."""
        rows = []
        for root, market, plugin_name, version, is_vendor in found:
            row = {"path": root, "marketplace": market, "plugin": plugin_name,
                   "version": version, "vendor": is_vendor}
            mode = "frontmatter" if is_vendor else "full"
            self.collect_specs(os.path.join(root, marker), [("", "plugin.json", "plugin-manifest", 0)],
                               tool, "plugin", project=root)
            recs = self.collect_specs(root, [
                ("skills", "SKILL.md", "skill", 5),
                ("commands", "*.md", "command", 4),
                ("agents", "*.md", "agent", 3),
                ("agents", "*.toml", "agent", 3),
                ("hooks", "hooks.json", "hooks", 1),
                ("", ".mcp.json", "mcp", 0),
            ], tool, "plugin", project=root, mode=mode)
            for kind in ("skill", "command", "agent"):
                names_of = []
                for r in recs:
                    if r["kind"] != kind:
                        continue
                    fm = r.get("frontmatter") or {}
                    names_of.append(fm.get("name") or (os.path.basename(os.path.dirname(r["path"]))
                                                       if kind == "skill" else os.path.splitext(r["name"])[0]))
                row[kind + "s"] = sorted(set(names_of))
            rows.append(row)
        return rows

    def find_plugin_roots(self, top, layout_depth, max_depth=5):
        """Folders that hold a plugin: marked by a plugin manifest folder, or by
        component folders at the depth the on-disk layout puts plugins at."""
        roots, stack = [], [(top, 0)]
        while stack:
            d, depth = stack.pop()
            try:
                names = os.listdir(d)
            except OSError:
                continue
            lower = {n.lower() for n in names}
            if depth > 0 and (lower & {".claude-plugin", ".codex-plugin"} or
                              (depth >= layout_depth and lower & {"skills", "commands", "agents", "hooks"})):
                roots.append(d)
                continue
            if depth >= max_depth:
                continue
            for n in names:
                p = os.path.join(d, n)
                if n.lower() not in ("node_modules", ".git") and os.path.isdir(p):
                    stack.append((p, depth + 1))
        return sorted(roots)

    def collect_claude_projects(self, base, info):
        pdir = os.path.join(base, "projects")
        if not os.path.isdir(pdir):
            return
        rows = []
        try:
            with os.scandir(pdir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            try:
                if not e.is_dir():
                    continue
                sessions = []
                with os.scandir(e.path) as it2:
                    for f in it2:
                        if f.name.endswith(".jsonl") and f.is_file():
                            sessions.append((f.stat().st_mtime, f.path))
            except OSError:
                continue
            sessions.sort(reverse=True)
            cwd = None
            for _, sp in sessions[:3]:
                cwd = cwd_from_jsonl(sp)
                if cwd:
                    break
            row = {"folder": e.name, "sessions": len(sessions), "cwd": cwd,
                   "last": iso(sessions[0][0]) if sessions else None,
                   "first": iso(sessions[-1][0]) if sessions else None}
            mem = os.path.join(e.path, "memory")
            if os.path.isdir(mem):
                recs = self.collect_specs(mem, [("", "*.md", "memory", 3)], "claude-code", "user-memory",
                                          project=cwd or e.name)
                row["memory_files"] = len(recs)
            rows.append(row)
            if cwd:
                self.mark_used(cwd, "claude-code", len(sessions), row["last"], row["first"], "claude sessions")
        info["session_folders"] = rows
        info["sessions_total"] = sum(r["sessions"] for r in rows)

    def collect_claude_state(self, info):
        candidates = [os.path.join(self.home, ".claude.json")]
        if os.environ.get("CLAUDE_CONFIG_DIR"):
            candidates.insert(0, os.path.join(self.claude_home, ".claude.json"))
        for path in candidates:
            if not os.path.isfile(path):
                continue
            state = {"path": path}
            info["state_file"] = state
            try:
                st = os.stat(path)
                state["size"], state["mtime"] = st.st_size, iso(st.st_mtime)
                if st.st_size > MAX_STATE_JSON_BYTES:
                    state["note"] = "too large to parse"
                    return
                with open(path, "rb") as f:
                    obj = json.loads(f.read().decode("utf-8", "replace"))
            except (OSError, ValueError) as e:
                state["error"] = e.__class__.__name__
                return
            if not isinstance(obj, dict):
                return
            state["keys"] = sorted(str(k) for k in obj.keys())
            for k in ("installMethod", "autoUpdates", "numStartups", "firstStartTime"):
                if isinstance(obj.get(k), (str, int, float, bool)):
                    state[k] = obj[k]
            acct = obj.get("oauthAccount")
            if isinstance(acct, dict):
                a = {}
                if acct.get("emailAddress"):
                    a["email_masked"] = mask_email(acct.get("emailAddress"))
                for k in ("organizationName", "organizationRole", "displayName"):
                    if isinstance(acct.get(k), str):
                        a[k] = acct[k]
                for k in ("accountUuid", "organizationUuid"):
                    if acct.get(k):
                        a[k + "_hash"] = sha8(acct[k])
                state["account"] = a
            ids = {}
            self._find_ids(obj, ids, 0)
            if ids:
                state["machine_ids"] = ids
            if isinstance(obj.get("mcpServers"), dict):
                state["mcp_servers"] = summarize_mcp_servers(obj["mcpServers"])
            projects = obj.get("projects")
            if isinstance(projects, dict):
                rows = {}
                for ppath, pv in projects.items():
                    row = {}
                    if isinstance(pv, dict):
                        if isinstance(pv.get("mcpServers"), dict) and pv["mcpServers"]:
                            row["mcp_servers"] = summarize_mcp_servers(pv["mcpServers"])
                        if isinstance(pv.get("allowedTools"), list):
                            row["allowed_tools"] = len(pv["allowedTools"])
                        for k in ("hasTrustDialogAccepted", "hasClaudeMdExternalIncludesApproved"):
                            if isinstance(pv.get(k), bool):
                                row[k] = pv[k]
                        for k in ("enabledMcpjsonServers", "disabledMcpjsonServers"):
                            if isinstance(pv.get(k), list) and pv[k]:
                                row[k] = [str(x) for x in pv[k]][:40]
                    rows[str(ppath)] = row
                    self.mark_used(str(ppath), "claude-code", source="claude state file")
                state["projects"] = rows
            return

    def _find_ids(self, obj, out, depth, prefix=""):
        if depth > 2 or not isinstance(obj, dict):
            return
        for k, v in obj.items():
            ks = str(k)
            if ks == "projects":
                continue
            if isinstance(v, str) and re.search(r"(?i)(machine|device).?id", ks) and \
                    re.match(r"^[0-9a-fA-F\-]{16,64}$", v):
                out[prefix + ks] = v
            elif isinstance(v, dict):
                self._find_ids(v, out, depth + 1, prefix + ks + ".")

    # ---- Claude desktop app ----------------------------------------------

    def collect_claude_desktop(self):
        dirs = []
        if IS_WINDOWS:
            if os.environ.get("APPDATA"):
                dirs.append(os.path.join(os.environ["APPDATA"], "Claude"))
            local = os.environ.get("LOCALAPPDATA")
            if local and os.path.isdir(os.path.join(local, "Packages")):
                try:
                    for n in os.listdir(os.path.join(local, "Packages")):
                        if n.lower().startswith(("claude_", "anthropicclaude", "anthropic.claude")):
                            dirs.append(os.path.join(local, "Packages", n, "LocalCache", "Roaming", "Claude"))
                except OSError:
                    pass
        elif sys.platform == "darwin":
            dirs.append(os.path.join(self.home, "Library", "Application Support", "Claude"))
        else:
            dirs.append(os.path.join(os.environ.get("XDG_CONFIG_HOME") or
                                     os.path.join(self.home, ".config"), "Claude"))
        present = [d for d in dirs if os.path.isdir(d)]
        info = {"config_dirs": dirs, "present": bool(present)}
        self.tools["claude-desktop"] = info
        skip = {"cache", "code cache", "gpucache", "dawncache", "dawngraphitecache", "dawnwebgpucache",
                "blob_storage", "indexeddb", "local storage", "session storage", "service worker",
                "logs", "crashpad", "sentry", "network", "shared dictionary", "webstorage",
                "vm_bundles", "claude-code-vm", "node_modules", ".git", "shadercache", "partitions"}
        for d in present:
            self.claimed.add(norm(d))
            self.add_file(os.path.join(d, "claude_desktop_config.json"), "claude-desktop", "mcp", "user")
            info.setdefault("inventory", {})[d] = self.inventory(d, 60)
            ext_dir = os.path.join(d, "Claude Extensions")
            try:
                ext = sorted(n for n in os.listdir(ext_dir) if os.path.isdir(os.path.join(ext_dir, n)))
            except OSError:
                ext = []
            if ext:
                info.setdefault("extensions", []).extend(ext[:200])
            vendor = {}          # folder -> skills its manifest says the maker supplied
            copies = {}          # (file name, parent folder name, size) -> times seen
            stack, visited, kept, t0 = [(d, 0)], 0, 0, time.time()
            while stack and visited < 40000 and kept < 600 and time.time() - t0 < 60:
                cur, depth = stack.pop()
                visited += 1
                try:
                    with os.scandir(cur) as it:
                        entries = list(it)
                except OSError:
                    continue
                for e in entries:
                    try:
                        ln = e.name.lower()
                        if e.is_dir(follow_symlinks=False):
                            if ln not in skip and depth < 10:
                                stack.append((e.path, depth + 1))
                            continue
                        if ln == "manifest.json":
                            manifest = load_json(e.path)
                            skills = manifest.get("skills") if isinstance(manifest, dict) else None
                            rows = [s for s in skills if isinstance(s, dict)] if isinstance(skills, list) else []
                            if rows:
                                made_by = ("source", "creatorType", "creator_type", "author", "owner")
                                vendor[norm(cur)] = {
                                    str(s[k]) for s in rows for k in ("skillId", "name")
                                    if isinstance(s.get(k), str) and any(
                                        str(s.get(f) or "").lower().startswith("anthropic") for f in made_by)}
                                listed = info.setdefault("skill_manifests", [])
                                for s in rows[:300]:
                                    row = {k: s[k] for k in ("name", "skillId", "updatedAt") + made_by
                                           if isinstance(s.get(k), str)}
                                    if row and row not in listed:
                                        listed.append(row)
                            continue
                        if ln not in ("skill.md", "claude.md", "agents.md", "plugin.json", "marketplace.json"):
                            continue
                        if ln in ("plugin.json", "marketplace.json") and \
                                os.path.basename(cur).lower() != ".claude-plugin":
                            continue
                        # every session keeps its own copy of the same skills: record each once
                        key = (ln, os.path.basename(cur).lower(), e.stat().st_size)
                        copies[key] = copies.get(key, 0) + 1
                        if copies[key] > 1:
                            continue
                        kept += 1
                        if ln == "skill.md":
                            mode, up = "full", cur
                            for _ in range(4):
                                up = os.path.dirname(up)
                                if os.path.basename(cur) in vendor.get(norm(up), ()):
                                    mode = "frontmatter"
                                    break
                            rec = self.add_file(e.path, "claude-desktop", "skill", "user", mode=mode)
                            if rec is not None and "files" not in rec:
                                rec["files"] = self.sibling_names(os.path.dirname(e.path), 30)
                        elif ln in ("claude.md", "agents.md"):
                            self.add_file(e.path, "claude-desktop", "instructions", "user")
                        else:
                            self.add_file(e.path, "claude-desktop", "plugin-manifest", "user", small=True)
                    except OSError:
                        continue
            extra = sum(n - 1 for n in copies.values() if n > 1)
            if extra:
                info["duplicate_copies_skipped"] = info.get("duplicate_copies_skipped", 0) + extra

    # ---- Codex, user level -----------------------------------------------

    def collect_codex_user(self):
        base = self.codex_home
        info = {"config_dir": base, "present": os.path.isdir(base)}
        self.tools["codex"] = info
        if os.environ.get("CODEX_HOME"):
            info["config_dir_from_env"] = True
        self.claimed.add(norm(base))
        self.claimed.add(norm(os.path.join(self.home, ".codex")))
        if info["present"]:
            # skills that ship with Codex itself: names only
            self.collect_specs(os.path.join(base, "skills", ".system"), [("", "SKILL.md", "skill", 5)],
                               "codex", "user", mode="frontmatter")
            recs = self.collect_specs(base, CODEX_DIR_SPECS, "codex", "user")
            info["inventory"] = self.inventory(base)
            for r in recs:
                summary = r.get("summary")
                if not r["name"].lower().endswith("config.toml") or not isinstance(summary, dict):
                    continue
                for ppath in (summary.get("projects") or {}):
                    self.mark_used(ppath, "codex", source="codex config")
                for k in ("model_instructions_file", "experimental_compact_prompt_file"):
                    ref = summary.get(k)
                    if isinstance(ref, str) and ref:
                        ref = os.path.expanduser(ref)
                        if not os.path.isabs(ref):
                            ref = os.path.join(base, ref)
                        self.add_file(ref, "codex", "instructions", "user", extra={"referenced_by": k})
            cache = os.path.join(base, "plugins", "cache")
            found = []
            for root in self.find_plugin_roots(cache, 3):
                rel = os.path.relpath(root, cache).replace("\\", "/").split("/")
                found.append((root, rel[0], rel[1] if len(rel) > 1 else rel[0],
                              rel[2] if len(rel) > 2 else None, rel[0].lower().startswith("openai")))
            rows = self.collect_plugins("codex", found, ".codex-plugin")
            if rows:
                info["plugins_cached"] = rows
            self.collect_codex_sessions(base, info)
        admin = []
        if IS_WINDOWS:
            if os.environ.get("ProgramData"):
                admin.append(os.path.join(os.environ["ProgramData"], "OpenAI", "Codex"))
        else:
            admin.append("/etc/codex")
        for adir in admin:
            if os.path.isdir(adir):
                info.setdefault("admin_dirs", []).append(adir)
                self.collect_specs(adir, [
                    ("", "*.toml", "settings", 0),
                    ("", "AGENTS.md", "instructions", 0),
                    ("", "hooks.json", "hooks", 0),
                    ("rules", "*.rules", "rules", 1),
                    ("agents", "*.toml", "agent", 4),
                    ("skills", "SKILL.md", "skill", 6),
                ], "codex", "managed")

    def collect_codex_sessions(self, base, info):
        total, per_cwd, unknown, compressed = 0, {}, 0, 0
        for sub in ("sessions", "archived_sessions"):
            top = os.path.join(base, sub)
            if not os.path.isdir(top):
                continue
            files = []
            for p in self.iter_tree(top, 5, max_files=20000):
                n = os.path.basename(p)
                if n.endswith(".jsonl.zst"):
                    compressed += 1
                elif n.endswith(".jsonl"):
                    try:
                        files.append((os.stat(p).st_mtime, p))
                    except OSError:
                        continue
            total += len(files)
            files.sort(reverse=True)
            for mt, p in files[:6000]:
                cwd = cwd_from_jsonl(p, max_lines=12)
                if not cwd:
                    unknown += 1
                    continue
                d = per_cwd.setdefault(cwd, {"sessions": 0, "last": None, "first": None})
                d["sessions"] += 1
                ts = iso(mt)
                if ts and (d["last"] is None or ts > d["last"]):
                    d["last"] = ts
                if ts and (d["first"] is None or ts < d["first"]):
                    d["first"] = ts
        for cwd, d in per_cwd.items():
            self.mark_used(cwd, "codex", d["sessions"], d["last"], d["first"], "codex sessions")
        seen = {norm(c) for c in per_cwd}
        indexed = self.codex_cwds_from_index(base)
        for cwd, n in indexed.items():
            if norm(cwd) not in seen:
                self.mark_used(cwd, "codex", n, source="codex thread index")
        info["sessions_total"] = total + compressed
        info["sessions_compressed"] = compressed
        info["sessions_without_cwd"] = unknown
        info["session_folders"] = len(seen | {norm(c) for c in indexed})

    def codex_cwds_from_index(self, base):
        """Working folders from Codex's thread index (opened read-only; cwd column only).
        Covers sessions whose transcript files are compressed."""
        out = {}
        folder = os.environ.get("CODEX_SQLITE_HOME") or base
        try:
            names = [n for n in os.listdir(folder) if re.match(r"^state_\d+\.sqlite$", n)]
        except OSError:
            return out
        if not names:
            return out
        names.sort(key=lambda n: int(re.findall(r"\d+", n)[0]))
        path = os.path.abspath(os.path.join(folder, names[-1]))
        try:
            import sqlite3
            con = sqlite3.connect(pathlib.Path(path).as_uri() + "?mode=ro&immutable=1", uri=True, timeout=3)
            try:
                query = ("SELECT cwd, COUNT(*) FROM threads "
                         "WHERE cwd IS NOT NULL AND cwd != '' GROUP BY cwd")
                for cwd, n in con.execute(query):
                    if isinstance(cwd, str):
                        out[cwd] = int(n)
            finally:
                con.close()
        except Exception:
            return {}
        return out

    # ---- other assistants -------------------------------------------------

    def collect_other_tools(self):
        for tool, rel, specs in USER_TOOL_DIRS:
            base = os.path.join(self.home, rel)
            present = os.path.isdir(base)
            self.tools[tool] = {"config_dir": base, "present": present}
            self.claimed.add(norm(base))
            if present:
                self.collect_specs(base, specs, tool, "user")
                self.tools[tool]["inventory"] = self.inventory(base, 60)
        code_dirs = []
        if IS_WINDOWS:
            if os.environ.get("APPDATA"):
                for n in ("Code", "Code - Insiders", "Cursor", "Windsurf"):
                    code_dirs.append((n, os.path.join(os.environ["APPDATA"], n, "User")))
        elif sys.platform == "darwin":
            for n in ("Code", "Code - Insiders", "Cursor", "Windsurf"):
                code_dirs.append((n, os.path.join(self.home, "Library", "Application Support", n, "User")))
        else:
            cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(self.home, ".config")
            for n in ("Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"):
                code_dirs.append((n, os.path.join(cfg, n, "User")))
        editors = {}
        for n, d in code_dirs:
            if os.path.isdir(d):
                recs = self.collect_specs(d, [("prompts", "*.md", "prompt", 2), ("", "mcp.json", "mcp", 0),
                                              ("profiles", "*.md", "prompt", 3)],
                                          "vscode", "user", project=n)
                editors[n] = {"user_dir": d, "files": len(recs)}
        self.tools["editors"] = editors
        apps = {}
        probes = []
        if IS_WINDOWS:
            local, roaming = os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")
            if local:
                probes.append(("ChatGPT desktop", os.path.join(local, "Packages"), "openai.chatgpt"))
                probes.append(("Codex desktop", os.path.join(local, "Packages"), "openai.codex"))
                probes.append(("ChatGPT desktop", os.path.join(local, "Programs"), "chatgpt"))
            if roaming:
                probes.append(("ChatGPT desktop", roaming, "chatgpt"))
                probes.append(("Codex desktop", roaming, "codex"))
        elif sys.platform == "darwin":
            probes.append(("ChatGPT desktop", os.path.join(self.home, "Library", "Application Support"), "com.openai.chat"))
            probes.append(("Codex desktop", os.path.join(self.home, "Library", "Application Support"), "codex"))
        else:
            probes.append(("ChatGPT desktop", os.path.join(self.home, ".config"), "chatgpt"))
            probes.append(("Codex desktop", os.path.join(self.home, ".config"), "codex"))
        for label, parent, prefix in probes:
            try:
                hits = [n for n in os.listdir(parent) if n.lower().startswith(prefix)]
            except OSError:
                hits = []
            if hits:
                apps.setdefault(label, []).extend(os.path.join(parent, h) for h in hits)
        self.tools["apps_detected"] = apps

    # ---- choosing what to scan -------------------------------------------

    def decide_roots(self):
        roots = [self.home]
        for r in self.args.root or []:
            p = os.path.abspath(os.path.expanduser(r))
            if os.path.isdir(p):
                roots.append(p)
            else:
                self.note("Scan root not found, skipped: %s" % p)
        if self.args.all_drives:
            roots.extend(self.list_drives())
        home_in_temp = is_temp_path(self.home)
        for u in self.used.values():
            p = u["path"]
            try:
                u["exists"] = os.path.isdir(p)
            except OSError:
                u["exists"] = False
            u["temp"] = is_temp_path(p) and not home_in_temp
        if not self.args.no_auto_roots:
            outside = [u["path"] for u in self.used.values()
                       if u.get("exists") and not u.get("temp") and os.path.isabs(u["path"])
                       and not any(is_under(u["path"], r) for r in roots)]
            parents = {}
            for p in outside:
                parents.setdefault(norm(os.path.dirname(os.path.normpath(p))), []).append(p)
            extra = []
            for pkey, kids in parents.items():
                parent = os.path.dirname(os.path.normpath(kids[0]))
                if len(kids) >= 2 and not self.is_generic_container(parent):
                    extra.append(parent)
                else:
                    extra.extend(kids)
            for p in sorted(set(extra), key=len):
                if is_fs_root(p):
                    self.note("An assistant was used directly in %s; that location is not scanned "
                              "automatically (use --root or --all-drives)." % p)
                    continue
                if not any(is_under(p, r) for r in roots):
                    roots.append(p)
                    self.note("Added scan root from assistant history: %s" % p)
        final = []
        for r in sorted(set(os.path.normpath(x) for x in roots), key=lambda x: (len(x), x)):
            if not any(norm(r) == norm(f) for f in final):
                final.append(r)
        out_dir = norm(os.path.abspath(os.path.expanduser(self.args.out)))
        self.prune_abs.add(out_dir)
        if not IS_WINDOWS:
            self.prune_abs.add(norm(os.path.join(self.home, "go", "pkg")))
        self.roots = final
        self.root_keys = {norm(r) for r in final}

    def is_generic_container(self, path):
        p = os.path.normpath(path)
        if is_fs_root(p) or (not IS_WINDOWS and is_fs_root(os.path.dirname(p))):
            return True
        low = norm(p).replace("\\", "/")
        if re.match(r"^[a-z]:/users(/[^/]+)?$", low):
            return True
        if low in ("/home", "/users", "/media", "/mnt", "/run/media", "/opt", "/srv", "/usr",
                   "/var", "/tmp", "/root"):
            return True
        if re.match(r"^/(home|users)/[^/]+$", low) and norm(p) != norm(self.home):
            return True
        return False

    def list_drives(self):
        out = []
        if IS_WINDOWS:
            try:
                import ctypes
                mask = ctypes.windll.kernel32.GetLogicalDrives()
                for i in range(26):
                    if mask & (1 << i):
                        root = "%s:\\" % chr(65 + i)
                        kind = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
                        if kind == 3 and os.path.isdir(root):   # fixed disk
                            out.append(root)
                        elif kind == 2:
                            self.note("Removable drive %s is not scanned automatically (use --root)." % root)
            except Exception as e:
                self.note("Could not list drives: %s" % e.__class__.__name__)
        else:
            for parent in ("/media", "/mnt", "/run/media"):
                for mp, fstype in sorted(self.mounts.items()):
                    if is_under(mp, parent) and norm(mp) != norm(parent) and fstype not in NETWORK_FSTYPES:
                        if self.machine.get("wsl") and re.match(r"^/mnt/[a-z]$", mp):
                            continue
                        if os.path.isdir(mp):
                            out.append(mp)
        return out

    # ---- the general scan -------------------------------------------------

    def fs_type(self, path):
        best, kind = -1, None
        for mp, fstype in self.mounts.items():
            if len(mp) > best and is_under(path, mp):
                best, kind = len(mp), fstype
        return kind

    def scan_roots(self):
        for root in self.roots:
            self.log("Scanning %s" % root)
            if self.fs_type(root) in NETWORK_FSTYPES:
                self.note("%s is on a network file system (%s); scanning it can be slow." % (
                    root, self.fs_type(root)))
            up = self.find_repo_upward(os.path.dirname(os.path.normpath(root)))
            if up:
                self.register_repo(up, False)
            self.walk(root)
            if self.partial:
                break

    def find_repo_upward(self, path, limit=14, through_home=False):
        """The repository a folder is in.  A repository that is the home folder itself
        (dotfiles kept in git) does not count, unless through_home is set."""
        p = os.path.normpath(path)
        for _ in range(limit):
            if not p or is_fs_root(p):
                return None
            if norm(p) == norm(self.home) and not through_home:
                return None
            if os.path.exists(os.path.join(p, ".git")):
                return p
            p = os.path.dirname(p)
        return None

    def register_repo(self, path, bare):
        key = norm(path)
        if key not in self.repos:
            self.repos[key] = {"path": path, "bare": bool(bare)}

    def is_link_dir(self, entry):
        """True for junctions and directory links on Windows."""
        if not IS_WINDOWS:
            return False
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            return True
        attrs = getattr(st, "st_file_attributes", 0) or 0
        if not attrs & 0x400:
            return False
        tag = getattr(st, "st_reparse_tag", None)
        if tag is None:
            return True
        return tag in (0xA0000003, 0xA000000C)

    def walk(self, root):
        root = os.path.normpath(root)
        root_key = norm(root)
        home_key = norm(self.home)
        stack = [(root, 0)]
        while stack:
            if self.out_of_time():
                self.partial = True
                self.note("Time limit of %d minutes reached; the scan is incomplete. "
                          "Run again with a larger --max-minutes or narrower --root." % self.args.max_minutes)
                return
            d, depth = stack.pop()
            dkey = norm(d)
            fstype = self.mounts.get(dkey)
            if fstype in NETWORK_FSTYPES and dkey != root_key:
                self.skipped_mounts.append({"path": d, "fstype": fstype})
                continue
            self.stats["dirs_scanned"] += 1
            self.progress()
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except PermissionError:
                self.stats["dirs_denied"] += 1
                continue
            except OSError:
                self.stats["dirs_error"] += 1
                continue
            names = {e.name for e in entries}
            lower = {n.lower() for n in names}
            if ".git" in names:
                self.register_repo(d, False)
            elif "HEAD" in names and "objects" in names and "refs" in names:
                self.register_repo(d, True)
                continue
            if "pyvenv.cfg" in lower or "conda-meta" in lower:
                self.stats["dirs_pruned"] += 1
                continue
            at_home = dkey == home_key
            at_fs_root = is_fs_root(d)
            subdirs = []
            for e in entries:
                name = e.name
                lname = name.lower()
                try:
                    is_link = e.is_symlink()
                    is_dir = e.is_dir(follow_symlinks=False)
                    if is_link:
                        try:
                            target_dir = e.is_dir()
                        except OSError:
                            target_dir = False
                        if target_dir:
                            if lname in SPECIAL_DIR_SPECS and norm(e.path) not in self.claimed:
                                self.handle_special_dir(d, e.path, lname)
                            else:
                                self.stats["dir_links_skipped"] += 1
                            continue
                        is_dir = False
                except OSError:
                    continue
                if is_dir:
                    ekey = norm(e.path)
                    if lname in SPECIAL_DIR_SPECS:
                        if ekey not in self.claimed:
                            self.handle_special_dir(d, e.path, lname)
                        continue
                    if lname in PRUNE_NAMES or (at_home and lname in HOME_PRUNE) or \
                            (at_fs_root and lname in ROOT_PRUNE):
                        self.stats["dirs_pruned"] += 1
                        continue
                    if ekey in self.claimed or ekey in self.prune_abs or \
                            (ekey in self.root_keys and ekey != root_key):
                        continue
                    if self.is_link_dir(e):
                        self.stats["dir_links_skipped"] += 1
                        continue
                    if depth + 1 > self.max_depth:
                        self.stats["depth_limited"] += 1
                        continue
                    subdirs.append(e.path)
                else:
                    rule = FILE_RULES.get(lname)
                    if rule:
                        tool, kind = rule
                        if lname == "skill.md":
                            low_path = e.path.replace("\\", "/").lower()
                            tool = "claude-code" if "/.claude/" in low_path else (
                                "codex" if "/.codex/" in low_path else "skill")
                        rec = self.add_file(e.path, tool, kind, "project", project=d)
                        if rec is not None and kind == "skill" and "files" not in rec:
                            rec["files"] = self.sibling_names(d)
            for s in subdirs:
                stack.append((s, depth + 1))

    def handle_special_dir(self, parent, path, lname):
        tool, specs = SPECIAL_DIR_SPECS[lname]
        self.collect_specs(path, specs, tool, "project", project=parent)
        if lname == ".claude":
            wt = os.path.join(path, "worktrees")
            if os.path.isdir(wt):
                try:
                    n = len([x for x in os.listdir(wt) if os.path.isdir(os.path.join(wt, x))])
                except OSError:
                    n = 0
                if n:
                    self.analysis.setdefault("claude_worktrees", {})[parent] = n
        elif lname == ".claude-plugin":
            self.collect_specs(parent, [
                ("commands", "*.md", "command", 4),
                ("agents", "*.md", "agent", 3),
                ("hooks", "hooks.json", "hooks", 1),
            ], "claude-code", "project", project=parent)

    # ---- imports ----------------------------------------------------------

    def resolve_imports(self):
        index = 0
        hops = {}
        while index < len(self.items):
            rec = self.items[index]
            index += 1
            tokens = rec.get("imports")
            if not tokens:
                continue
            level = hops.get(rec["id"], 0)
            resolved, missing = [], []
            for token in tokens:
                t = os.path.expanduser(token) if token.startswith("~") else token
                if not os.path.isabs(t):
                    t = os.path.join(os.path.dirname(rec["path"]), t)
                t = os.path.normpath(t)
                try:
                    ok = os.path.isfile(t)
                except OSError:
                    ok = False
                if ok:
                    resolved.append(t)
                    if level < 4 and os.path.splitext(t)[1].lower() in TEXT_EXTENSIONS:
                        before = len(self.items)
                        child = self.add_file(t, "claude-code", "imported", rec["scope"],
                                              project=rec.get("project"))
                        if child is not None:
                            child.setdefault("imported_by", [])
                            if rec["id"] not in child["imported_by"]:
                                child["imported_by"].append(rec["id"])
                            if len(self.items) > before:
                                hops[child["id"]] = level + 1
                elif "/" in token or "\\" in token or token.lower().endswith((".md", ".txt", ".mdc")):
                    missing.append(token)
            rec["imports_resolved"] = resolved
            if missing:
                rec["imports_missing"] = missing
            del rec["imports"]

    # ---- git --------------------------------------------------------------

    def inspect_repos(self):
        repos = sorted(self.repos.values(), key=lambda r: r["path"].lower())
        if repos:
            self.log("Inspecting %d git repositories" % len(repos))
        for i, r in enumerate(repos):
            if self.out_of_time():
                self.partial = True
                r["git_error"] = "not inspected (time limit)"
                r["flags"] = ["NOT_INSPECTED"]
                continue
            try:
                self.inspect_repo(r)
            except Exception as e:
                r["git_error"] = "inspection failed: %s" % e.__class__.__name__
                r.setdefault("flags", []).append("GIT_ERROR")
            now = time.time()
            if now - self._last_progress >= 5:
                self._last_progress = now
                self.log("  ... %d of %d repositories" % (i + 1, len(repos)))
        unsafe = [r for r in repos if "dubious ownership" in str(r.get("git_error") or "")]
        if unsafe:
            self.note("git would not read %d repositories because they belong to another user or sit on a "
                      "disk that keeps no ownership (see the Problem column), so their state is unknown. "
                      "If they are yours, run  git config --global --add safe.directory <path>  for each "
                      "and run this script again." % len(unsafe))

    def basic_git_parse(self, r):
        """Branch and remotes straight from the .git folder, when git cannot be run."""
        gitdir = r["path"] if r.get("bare") else os.path.join(r["path"], ".git")
        try:
            if os.path.isfile(gitdir):
                with open(gitdir, "r") as f:
                    m = re.match(r"gitdir:\s*(.+)", f.read(4096))
                if m:
                    g = m.group(1).strip()
                    gitdir = g if os.path.isabs(g) else os.path.normpath(os.path.join(r["path"], g))
            head = os.path.join(gitdir, "HEAD")
            if os.path.isfile(head):
                with open(head, "r") as f:
                    h = f.read(512).strip()
                r["branch"] = h[16:] if h.startswith("ref: refs/heads/") else None
                r["detached"] = not h.startswith("ref:")
            common = gitdir
            cfile = os.path.join(gitdir, "commondir")
            if os.path.isfile(cfile):
                with open(cfile, "r") as f:
                    c = f.read(1024).strip()
                common = c if os.path.isabs(c) else os.path.normpath(os.path.join(gitdir, c))
            cfg = os.path.join(common, "config")
            if os.path.isfile(cfg):
                with open(cfg, "rb") as f:
                    text = f.read(256 * 1024).decode("utf-8", "replace")
                remotes, cur = {}, None
                for line in text.splitlines():
                    m = re.match(r'^\s*\[remote\s+"([^"]+)"\]', line)
                    if m:
                        cur = m.group(1)
                        continue
                    if line.strip().startswith("["):
                        cur = None
                    m = re.match(r"^\s*url\s*=\s*(.+)$", line)
                    if m and cur:
                        remotes[cur] = redact_remote(m.group(1).strip())
                r["remotes"] = remotes
        except OSError:
            pass

    def remote_flags(self, r):
        remotes = r.get("remotes")
        if remotes is None:
            return
        if not remotes:
            r["flags"].append("NO_REMOTE")
        elif all(remote_is_local(u) for u in remotes.values()):
            r["flags"].append("LOCAL_REMOTE")

    def inspect_repo(self, r):
        path = r["path"]
        flags = []
        r["flags"] = flags
        gitfile = os.path.join(path, ".git")
        if r.get("bare"):
            r["kind"] = "bare"
        elif os.path.isfile(gitfile):
            r["kind"] = "linked"
            try:
                with open(gitfile, "r") as f:
                    g = f.read(4096).replace("\\", "/")
                if "/worktrees/" in g:
                    r["kind"] = "worktree"
                elif "/modules/" in g:
                    r["kind"] = "submodule"
            except OSError:
                pass
        else:
            r["kind"] = "repo"
            fh = os.path.join(gitfile, "FETCH_HEAD")
            if os.path.isfile(fh):
                try:
                    r["last_fetch"] = iso(os.stat(fh).st_mtime)
                except OSError:
                    pass
        if not self.git:
            self.basic_git_parse(r)
            self.remote_flags(r)
            r["git_error"] = "git not available; state unknown"
            flags.append("GIT_ERROR")
            return
        base = self.git_base + ["-C", path]
        rc, out, err = self._run(base + ["remote", "-v"], 30)
        if rc != 0:
            self.basic_git_parse(r)
            self.remote_flags(r)
            r["git_error"] = redact_url(first_line(err, 200)) or "git failed"
            flags.append("GIT_ERROR")
            return
        remotes = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and (len(parts) < 3 or parts[2] == "(fetch)"):
                remotes[parts[0]] = redact_remote(parts[1])
        r["remotes"] = remotes
        self.remote_flags(r)
        if not r.get("bare"):
            rc, out, err = self._run(base + ["status", "--porcelain=v2", "--branch",
                                             "--untracked-files=normal"], 90)
            if rc == 124:
                rc, out, err = self._run(base + ["status", "--porcelain=v2", "--branch",
                                                 "--untracked-files=no"], 90)
                r["untracked_not_counted"] = True
            if rc != 0:
                r["git_error"] = redact_url(first_line(err, 200)) or "git status failed"
                flags.append("GIT_ERROR")
            else:
                dirty = {"staged": 0, "modified": 0, "untracked": 0, "conflicted": 0}
                for line in out.splitlines():
                    if line.startswith("# branch.oid "):
                        r["head"] = line[13:20]
                        if "(initial)" in line:
                            r["head"] = None
                            flags.append("NO_COMMITS")
                    elif line.startswith("# branch.head "):
                        b = line[14:].strip()
                        r["detached"] = b == "(detached)"
                        r["branch"] = None if r["detached"] else b
                    elif line.startswith("# branch.upstream "):
                        r["upstream"] = line[18:].strip()
                    elif line.startswith("# branch.ab "):
                        m = re.match(r"# branch\.ab \+(\d+) -(\d+)", line)
                        if m:
                            r["ahead"], r["behind"] = int(m.group(1)), int(m.group(2))
                    elif line[:2] in ("1 ", "2 "):
                        xy = line[2:4]
                        if xy[0] != ".":
                            dirty["staged"] += 1
                        if xy[1] != ".":
                            dirty["modified"] += 1
                    elif line.startswith("u "):
                        dirty["conflicted"] += 1
                    elif line.startswith("? "):
                        dirty["untracked"] += 1
                r["dirty"] = dirty
                if dirty["staged"] or dirty["modified"] or dirty["conflicted"]:
                    flags.append("DIRTY")
                if dirty["untracked"]:
                    flags.append("UNTRACKED")
                if r.get("detached"):
                    flags.append("DETACHED")
        fmt = "%(refname:short)%09%(upstream:short)%09%(upstream:track)%09%(committerdate:iso8601)"
        rc, out, _ = self._run(base + ["for-each-ref", "--sort=-committerdate", "--format=" + fmt,
                                       "refs/heads"], 60)
        branches = []
        if rc == 0:
            for line in out.splitlines():
                parts = line.split("\t")
                if len(parts) >= 4:
                    branches.append({"name": parts[0], "upstream": parts[1] or None,
                                     "track": parts[2] or None, "date": parts[3]})
        r["branches_total"] = len(branches)
        if "NO_COMMITS" not in flags:
            if remotes:
                rc, out, _ = self._run(base + ["rev-list", "--count", "--branches", "--not", "--remotes"], 90)
                if rc == 0 and out.strip().isdigit():
                    r["unpushed_commits"] = int(out.strip())
                    if r["unpushed_commits"]:
                        flags.append("UNPUSHED")
            else:
                rc, out, _ = self._run(base + ["rev-list", "--count", "--all"], 90)
                if rc == 0 and out.strip().isdigit():
                    r["local_only_commits"] = int(out.strip())
            interesting = [b for b in branches if not b["upstream"] or (b["track"] and "ahead" in b["track"])
                           or b["track"] == "[gone]"]
            detail = []
            for b in interesting[:15]:
                row = {"name": b["name"], "upstream": b["upstream"], "track": b["track"], "date": b["date"]}
                if remotes:
                    rc, out, _ = self._run(base + ["rev-list", "--count", "refs/heads/" + b["name"],
                                                   "--not", "--remotes"], 60)
                    if rc == 0 and out.strip().isdigit():
                        row["unpushed"] = int(out.strip())
                detail.append(row)
            if detail:
                r["branches_attention"] = detail
            if len(interesting) > 15:
                r["branches_attention_more"] = len(interesting) - 15
            rc, out, _ = self._run(base + ["log", "-1", "--format=%cI%x09%h%x09%s"], 30)
            if rc == 0 and out.strip():
                parts = out.strip().split("\t", 2)
                r["last_commit"] = parts[0]
                if len(parts) > 2:
                    r["last_commit_subject"] = redact_url(parts[2][:100])
        rc, out, _ = self._run(base + ["stash", "list"], 30)
        if rc == 0:
            n = len([x for x in out.splitlines() if x.strip()])
            if n:
                r["stashes"] = n
                flags.append("STASH")
        if r["kind"] == "repo":
            rc, out, _ = self._run(base + ["worktree", "list", "--porcelain"], 30)
            if rc == 0:
                n = len([x for x in out.splitlines() if x.startswith("worktree ")])
                if n > 1:
                    r["worktrees"] = n - 1
        rc, out, _ = self._run(base + ["config", "--get", "user.email"], 20)
        if rc == 0 and out.strip():
            r["user_email_masked"] = mask_email(out.strip())

    # ---- analysis ---------------------------------------------------------

    def measure_dir(self, path, max_entries=20000, max_seconds=5.0):
        files, size, latest, truncated = 0, 0, 0.0, False
        stack, seen, t0 = [path], 0, time.time()
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        seen += 1
                        if seen > max_entries or time.time() - t0 > max_seconds:
                            truncated = True
                            stack = []
                            break
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if e.name.lower() not in PRUNE_NAMES and not e.is_symlink():
                                    stack.append(e.path)
                            elif e.is_file(follow_symlinks=False):
                                st = e.stat(follow_symlinks=False)
                                files += 1
                                size += st.st_size
                                latest = max(latest, st.st_mtime)
                        except OSError:
                            continue
            except OSError:
                continue
        return {"files": files, "bytes": size, "latest_mtime": iso(latest) if latest else None,
                "truncated": truncated}

    def analyse(self):
        a = self.analysis
        work_repos = sorted((r["path"] for r in self.repos.values()
                             if r.get("kind") != "bare" and norm(r["path"]) != norm(self.home)),
                            key=len, reverse=True)
        if norm(self.home) in self.repos:
            self.note("The home folder is itself a git repository. Folders below it are counted as "
                      "\"in git\" only when they have a repository of their own.")

        def repo_of(p):
            for rp in work_repos:
                if is_under(p, rp):
                    return rp
            return None

        for it in self.items:
            if it["scope"] == "project":
                rp = repo_of(it["path"])
                it["repo"] = rp
                it["project"] = rp or it.get("project") or os.path.dirname(it["path"])
        loose = sorted({norm(it["project"]): it["project"] for it in self.items
                        if it["scope"] == "project" and not it.get("repo")}.values(), key=len)
        general = {norm(self.home)}                # places that hold projects rather than being one
        general.update(norm(os.path.join(self.home, n)) for n in ("Desktop", "Documents", "Downloads"))
        containers = general | {norm(r) for r in self.roots}
        loose = [p for p in loose if norm(p) not in containers and not is_fs_root(p)]
        for it in self.items:
            if it["scope"] == "project" and not it.get("repo"):
                for top in loose:
                    if is_under(it["project"], top):
                        it["project"] = top
                        break

        names = {}
        for it in self.items:
            if it["kind"] in ("instructions", "instructions-local") and it["scope"] in ("project", "user", "managed"):
                d = names.setdefault(it["name"], {"files": 0, "hashes": set()})
                d["files"] += 1
                if it.get("sha256"):
                    d["hashes"].add(it["sha256"])
        a["instruction_names"] = {k: {"files": v["files"], "distinct_contents": len(v["hashes"])}
                                  for k, v in sorted(names.items())}

        groups = {}
        for it in self.items:
            if it.get("sha256") and it.get("size") and it["kind"] in (
                    "instructions", "rules", "skill", "command", "agent", "memory", "prompt", "imported") \
                    and it.get("content_note") != "content not kept (vendor-supplied file)" \
                    and not it.get("symlink_to"):
                groups.setdefault(it["sha256"], []).append(it["id"])
        a["identical_files"] = [{"sha256": k[:12], "items": v} for k, v in groups.items() if len(v) > 1]

        projects = {}
        for it in self.items:
            if it["scope"] != "project":
                continue
            p = projects.setdefault(norm(it["project"]), {"root": it["project"], "in_git": bool(it.get("repo")),
                                                          "items": [], "tools": set()})
            p["items"].append(it["id"])
            p["tools"].add(it["tool"])
        for p in projects.values():
            root = p["root"]
            claude, agents = [], []
            for iid in p["items"]:
                it = self.items[iid]
                if it.get("error"):
                    continue
                parent = norm(os.path.dirname(it["path"]))
                if it["name"].lower() == "claude.md" and parent in (norm(root), norm(os.path.join(root, ".claude"))):
                    claude.append(it)
                elif it["name"].lower() == "agents.md" and parent == norm(root):
                    agents.append(it)
            link = None
            if claude and agents:
                agent_keys = {norm(x["path"]) for x in agents}
                agent_hashes = {x.get("sha256") for x in agents if x.get("sha256")}
                if any(os.path.basename(str(c.get("symlink_to") or "")).lower() == "agents.md" for c in claude):
                    link = "symlink"
                elif any(c.get("sha256") in agent_hashes for c in claude):
                    link = "identical"
                elif any(norm(t) in agent_keys for c in claude for t in c.get("imports_resolved") or []):
                    link = "imported"
                else:
                    link = "separate"
            elif claude:
                link = "claude-only"
            elif agents:
                link = "agents-only"
            p["claude_agents"] = link
            p["tools"] = sorted(p["tools"])
        a["projects"] = sorted(projects.values(), key=lambda x: x["root"].lower())

        nongit, missing = [], []
        for u in self.used.values():
            if u.get("temp"):
                continue
            if not u.get("exists"):
                missing.append(u["path"])
                continue
            rp = repo_of(u["path"]) or self.find_repo_upward(u["path"])
            u["repo"] = rp
            if not rp:
                nongit.append(u["path"])
        seen_ng = {norm(p) for p in nongit}
        for p in projects.values():
            if not p["in_git"] and norm(p["root"]) not in seen_ng and not self.find_repo_upward(p["root"]):
                nongit.append(p["root"])
                seen_ng.add(norm(p["root"]))
        rows = []
        for p in sorted(nongit, key=lambda x: x.lower()):
            row = {"path": p}
            u = self.used.get(norm(p))
            if u:
                row["used_by"] = u["tools"]
            if is_fs_root(p) or norm(p) in general:
                row["generic_location"] = True
            elif not self.out_of_time():
                row.update(self.measure_dir(p))
            rows.append(row)
        a["folders_not_in_git"] = rows
        a["history_folders_missing"] = sorted(missing, key=lambda x: x.lower())
        a["dangling_imports"] = [{"item": it["id"], "path": it["path"], "missing": it["imports_missing"]}
                                 for it in self.items if it.get("imports_missing")]
        a["broken_links"] = [{"item": it["id"], "path": it["path"], "target": it.get("symlink_to")}
                             for it in self.items if str(it.get("error") or "").startswith("broken link")]
        limit = 32768   # Codex's default project_doc_max_bytes
        for it in self.items:
            if it["tool"] == "codex" and it["scope"] == "user" and isinstance(it.get("summary"), dict):
                v = it["summary"].get("project_doc_max_bytes")
                if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                    limit = v
        a["codex_project_doc_max_bytes"] = limit
        a["agents_md_over_codex_limit"] = [
            {"path": it["path"], "size": it.get("size")} for it in self.items
            if it["scope"] == "project" and it["name"].lower() in ("agents.md", "agents.override.md")
            and (it.get("size") or 0) > limit]
        weight = {"UNPUSHED": 8, "NO_REMOTE": 8, "LOCAL_REMOTE": 6, "DIRTY": 6, "STASH": 4, "GIT_ERROR": 3,
                  "NOT_INSPECTED": 3, "UNTRACKED": 1}
        scored = []
        for r in self.repos.values():
            flags = set(r.get("flags") or [])
            score = sum(weight.get(f, 0) for f in flags)
            if "NO_COMMITS" in flags and not flags & {"DIRTY", "UNTRACKED"}:
                score = 0                         # an empty repository holds nothing to lose
            if score and r.get("kind") != "submodule":
                scored.append((-score, r["path"].lower(), r["path"]))
        a["repos_attention"] = [x[2] for x in sorted(scored)]

    # ---- run and write ----------------------------------------------------

    def run(self):
        steps = [
            ("machine", "Collecting machine information", self.collect_machine),
            ("claude", "Reading Claude Code configuration", self.collect_claude_user),
            ("claude-desktop", "Reading Claude desktop app configuration", self.collect_claude_desktop),
            ("codex", "Reading Codex configuration", self.collect_codex_user),
            ("other", "Reading other assistants' configuration", self.collect_other_tools),
            ("roots", None, self.decide_roots),
            ("scan", None, self.scan_roots),
            ("imports", None, self.resolve_imports),
            ("git", None, self.inspect_repos),
            ("analysis", "Analysing", self.analyse),
        ]
        for name, message, fn in steps:
            if message:
                self.log(message)
            try:
                fn()
            except KeyboardInterrupt:
                self.interrupted = True
                self.partial = True
                self.note("Interrupted during step '%s'; the report is incomplete." % name)
                break
            except Exception as e:
                self.errors.append({"step": name, "error": repr(e),
                                    "trace": traceback.format_exc(limit=8)})
                self.log("  step '%s' failed: %r (continuing)" % (name, e))

    def data(self):
        return {
            "schema": SCHEMA_VERSION,
            "machine": self.machine,
            "scan": {
                "roots": self.roots, "max_depth": self.max_depth, "partial": self.partial,
                "interrupted": self.interrupted, "seconds": round(time.time() - self.started, 1),
                "stats": self.stats, "skipped_network_mounts": self.skipped_mounts,
                "options": {"all_drives": bool(self.args.all_drives), "no_content": bool(self.args.no_content),
                            "no_git": bool(self.args.no_git), "no_exec": bool(self.args.no_exec),
                            "no_auto_roots": bool(self.args.no_auto_roots)},
            },
            "notes": self.notes,
            "errors": self.errors,
            "tools": self.tools,
            "items": self.items,
            "repos": sorted(self.repos.values(), key=lambda r: r["path"].lower()),
            "used_folders": sorted(self.used.values(), key=lambda u: u["path"].lower()),
            "analysis": self.analysis,
        }


# --------------------------------------------------------------------------
# Markdown summary
# --------------------------------------------------------------------------


def render_markdown(data):
    home = data["machine"].get("home") or ""
    items = data["items"]

    def short(p):
        p = str(p or "")
        if home and is_under(p, home) and norm(p) != norm(home):
            p = "~" + p[len(home.rstrip("\\/")):]
        return p.replace("|", "\\|")

    def cell(v):
        return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")

    def table(headers, rows, limit=150):
        out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
        for r in rows[:limit]:
            out.append("| " + " | ".join(cell(c) for c in r) + " |")
        if len(rows) > limit:
            out += ["", "... and %d more rows; report.json has them all." % (len(rows) - limit)]
        return out

    def day(v):
        return str(v or "")[:10]

    def size_text(n):
        n = float(n or 0)
        for unit in ("bytes", "KB", "MB", "GB"):
            if n < 1024 or unit == "GB":
                return "%d %s" % (n, unit) if unit == "bytes" else "%.1f %s" % (n, unit)
            n /= 1024.0

    def count(n, word):
        return "%s %s%s" % (n, word, "" if n == 1 else "s")

    m, scan, a = data["machine"], data["scan"], data.get("analysis") or {}
    L = []
    L.append("# AI configuration audit: %s" % m.get("label"))
    L.append("")
    L.append("Generated %s by ai_audit.py %s on %s (%s), user `%s`." % (
        m.get("generated"), m.get("script_version"), m.get("hostname"), m.get("platform"), m.get("user")))
    L.append("")
    L.append("> This report holds file contents from this computer. Secrets are removed on a "
             "best-effort basis only: look through `report.json` before you share it, and do not "
             "put it in a public place.")
    L.append("")
    if scan.get("partial"):
        L.append("**The scan is incomplete** (see Notes).")
        L.append("")
    repos = data["repos"]
    by_path = {norm(r["path"]): r for r in repos}

    # 1 ---------------------------------------------------------------
    L.append("## 1. Needs attention")
    L.append("")
    att = [by_path[norm(p)] for p in a.get("repos_attention") or [] if norm(p) in by_path]
    L.append("### Repositories with work that may exist only on this computer: %d" % len(att))
    L.append("")
    if att:
        rows = []
        for r in att:
            d = r.get("dirty") or {}
            rows.append([short(r["path"]), r.get("kind", ""), ", ".join(r.get("flags") or []),
                         r.get("unpushed_commits", r.get("local_only_commits", "")),
                         "%s/%s" % (d.get("staged", 0) + d.get("modified", 0), d.get("untracked", 0)) if d else "",
                         r.get("stashes", ""), day(r.get("last_commit")),
                         "; ".join(sorted((r.get("remotes") or {}).values()))[:90]])
        L += table(["Repository", "Kind", "Flags", "Commits not on a server", "Changed/untracked", "Stashes",
                    "Last commit", "Remote"], rows)
        L.append("")
        L.append("NO_REMOTE: no remote at all. LOCAL_REMOTE: the only remote is another folder or disk. "
                 "UNPUSHED: commits no remote branch has. DIRTY: changed files not committed. "
                 "UNTRACKED: files git does not track. STASH: stashed changes. GIT_ERROR: git could not read it.")
    else:
        L.append("None found.")
    L.append("")
    ng = a.get("folders_not_in_git") or []
    L.append("### Folders used with an assistant, or holding assistant files, that are not in git: %d" % len(ng))
    L.append("")
    if ng:
        rows = []
        for r in ng:
            used = r.get("used_by") or {}
            parts = []
            for t, v in sorted(used.items()):
                if v.get("sessions"):
                    parts.append("%s (%s%s)" % (t, count(v["sessions"], "session"),
                                                ", last " + day(v["last"]) if v.get("last") else ""))
                else:
                    parts.append(t)
            who = ", ".join(parts)
            size = ""
            if "files" in r:
                size = "%s%s, %s" % ("more than " if r.get("truncated") else "", count(r["files"], "file"),
                                     size_text(r["bytes"]))
            elif r.get("generic_location"):
                size = "(general location)"
            rows.append([short(r["path"]), who, size, day(r.get("latest_mtime"))])
        rows.sort(key=lambda r: (not r[1], r[0].lower()))      # used with an assistant first
        L += table(["Folder", "Used by", "Size", "Last change"], rows, 80)
    else:
        L.append("None found.")
    L.append("")
    sep = [p for p in a.get("projects") or [] if p.get("claude_agents") == "separate"]
    L.append("### Projects where CLAUDE.md and AGENTS.md are separate, unlinked files: %d" % len(sep))
    L.append("")
    for p in sep:
        L.append("- %s" % short(p["root"]))
    if sep:
        L.append("")
    dang = a.get("dangling_imports") or []
    L.append("### Imports that point to a file missing on this computer: %d" % len(dang))
    L.append("")
    for d in dang:
        L.append("- %s imports %s" % (short(d["path"]), ", ".join("`%s`" % x for x in d["missing"])))
    if dang:
        L.append("")
    broken = a.get("broken_links") or []
    if broken:
        L.append("### Assistant files that are links to something missing: %d" % len(broken))
        L.append("")
        for b in broken:
            L.append("- %s -> `%s`" % (short(b["path"]), b.get("target")))
        L.append("")
    big = a.get("agents_md_over_codex_limit") or []
    if big:
        L.append("### AGENTS.md files larger than Codex reads (%s bytes): %d" % (
            a.get("codex_project_doc_max_bytes"), len(big)))
        L.append("")
        for b in big:
            L.append("- %s (%s bytes)" % (short(b["path"]), b.get("size")))
        L.append("")
    miss = a.get("history_folders_missing") or []
    L.append("### Folders in assistant history that are not there now: %d" % len(miss))
    L.append("")
    for p in miss[:25]:
        L.append("- %s" % short(p))
    if len(miss) > 25:
        L.append("- ... and %d more (see report.json)" % (len(miss) - 25))
    if miss:
        L.append("")

    # 2 ---------------------------------------------------------------
    L.append("## 2. Assistants found")
    L.append("")
    tools = data.get("tools") or {}
    exe = m.get("executables") or {}
    rows = []
    for name in ("claude-code", "claude-desktop", "codex", "cursor", "gemini", "copilot", "agents-std",
                 "windsurf", "opencode"):
        t = tools.get(name)
        if not isinstance(t, dict):
            continue
        cfg = t.get("config_dir") or ", ".join(t.get("config_dirs") or [])
        version = ""
        if name == "claude-code":
            version = (exe.get("claude") or {}).get("version") or ""
        elif name == "codex":
            version = (exe.get("codex") or {}).get("version") or ""
        extra = []
        acct = ((t.get("state_file") or {}).get("account") or {})
        if acct:
            extra.append(("account %s %s" % (acct.get("email_masked") or "",
                                             acct.get("organizationName") or "")).strip())
        if t.get("sessions_total") is not None:
            extra.append(count(t.get("sessions_total"), "session"))
        if t.get("extensions"):
            extra.append("extensions: " + ", ".join(t["extensions"][:12]))
        if t.get("duplicate_copies_skipped"):
            extra.append("%s not listed" % count(t["duplicate_copies_skipped"], "repeated copy").replace(
                "copys", "copies"))
        n_files = len([i for i in items if i["tool"] == name and i["scope"] in ("user", "managed", "user-memory")])
        rows.append([name, short(cfg), "yes" if t.get("present") else "no", version, n_files, "; ".join(extra)])
    L += table(["Assistant", "Configuration folder", "Present", "Version", "User-level files", "Details"], rows)
    L.append("")
    apps = tools.get("apps_detected") or {}
    if apps:
        L.append("Desktop apps detected: %s. Their instructions and memory live on the server, not in local files."
                 % ", ".join(sorted(apps)))
        L.append("")
    ids = ((tools.get("claude-code") or {}).get("state_file") or {}).get("machine_ids") or {}
    if ids:
        L.append("Machine identifiers in Claude state: %s" % ", ".join("`%s=%s`" % kv for kv in sorted(ids.items())))
        L.append("")

    # 3 ---------------------------------------------------------------
    L.append("## 3. User-level files (apply to every project on this computer)")
    L.append("")
    user_items = [i for i in items if i["scope"] in ("user", "managed", "user-memory")]
    vendor_note = "content not kept (vendor-supplied file)"
    rows = []
    for i in sorted(user_items, key=lambda x: (x["tool"], x["kind"], x["path"].lower())):
        if i.get("content_note") == vendor_note:
            continue
        fm = i.get("frontmatter") or {}
        rows.append([i["tool"], i["kind"], short(i["path"]), i.get("lines", ""), day(i.get("mtime")),
                     (i.get("sha256") or "")[:8], (fm.get("name") or "")[:40]])
    if rows:
        L += table(["Assistant", "Kind", "File", "Lines", "Modified", "Hash", "Name"], rows)
    else:
        L.append("None found.")
    L.append("")
    n_vendor = len([i for i in user_items if i.get("content_note") == vendor_note])
    if n_vendor:
        L.append("Not listed: %s supplied by the assistant's maker (bundled skills); names are in report.json."
                 % count(n_vendor, "file"))
        L.append("")
    cc = tools.get("claude-code") or {}
    if cc.get("synced_skills") or cc.get("synced_plugins"):
        L.append("### Synced from the claude.ai account")
        L.append("")
        rows = [["skill", x.get("name") or x.get("skillId"), x.get("source", ""), "", day(x.get("updatedAt"))]
                for x in cc.get("synced_skills") or []]
        rows += [["plugin", x.get("name"), x.get("marketplaceName") or x.get("marketplaceKind", ""),
                  x.get("version", ""), day(x.get("updatedAt"))] for x in cc.get("synced_plugins") or []]
        L += table(["Kind", "Name", "Source", "Version", "Updated"], rows)
        L.append("")
    if cc.get("plugins_installed"):
        L.append("### Claude Code plugins installed")
        L.append("")
        rows = []
        for pname, entries in sorted(cc["plugins_installed"].items()):
            for e in entries or [{}]:
                rows.append([pname, e.get("scope", ""), e.get("version", ""), day(e.get("lastUpdated") or e.get("installedAt"))])
        L += table(["Plugin", "Scope", "Version", "Updated"], rows)
        L.append("")
    if cc.get("plugins_cached"):
        L.append("### Claude Code plugin contents on disk")
        L.append("")
        rows = [[p.get("plugin"), p.get("marketplace"), p.get("version") or "",
                 ", ".join(p.get("skills") or [])[:120], ", ".join(p.get("commands") or [])[:80],
                 ", ".join(p.get("agents") or [])[:80]] for p in cc["plugins_cached"]]
        L += table(["Plugin", "Marketplace", "Version", "Skills", "Commands", "Agents"], rows)
        L.append("")
    mcp_rows = []
    for i in items:
        s = i.get("summary") or {}
        for sname, sv in sorted((s.get("mcp_servers") or {}).items()):
            mcp_rows.append([sname, i["tool"], i["scope"], short(i["path"]),
                             sv.get("command") or sv.get("url") or sv.get("type") or ""])
    state = cc.get("state_file") or {}
    for sname, sv in sorted((state.get("mcp_servers") or {}).items()):
        mcp_rows.append([sname, "claude-code", "user", short(state.get("path")), sv.get("command") or sv.get("url") or ""])
    for ppath, pv in sorted((state.get("projects") or {}).items()):
        for sname, sv in sorted((pv.get("mcp_servers") or {}).items()):
            mcp_rows.append([sname, "claude-code", "local: " + short(ppath), short(state.get("path")),
                             sv.get("command") or sv.get("url") or ""])
    if mcp_rows:
        L.append("### MCP servers configured")
        L.append("")
        L += table(["Server", "Assistant", "Scope", "Defined in", "Command or URL"], mcp_rows)
        L.append("")
    hook_rows = []
    for i in items:
        s = i.get("summary") or {}
        if s.get("hooks") or s.get("permissions") or s.get("enabledPlugins"):
            p = s.get("permissions") or {}
            hook_rows.append([short(i["path"]), i["scope"],
                              ", ".join("%s:%s" % kv for kv in sorted((s.get("hooks") or {}).items())),
                              "allow %s / deny %s / ask %s" % (p.get("allow", 0), p.get("deny", 0), p.get("ask", 0)) if p else "",
                              p.get("defaultMode", "") if p else "", s.get("model", ""),
                              len(s.get("enabledPlugins") or [])])
    if hook_rows:
        L.append("### Claude settings files")
        L.append("")
        L += table(["File", "Scope", "Hooks", "Permission rules", "Default mode", "Model", "Plugins on"], hook_rows)
        L.append("")

    # 4 ---------------------------------------------------------------
    L.append("## 4. Instruction files by project")
    L.append("")
    names = a.get("instruction_names") or {}
    if names:
        L += table(["File name", "Copies found", "Different contents"],
                   [[k, v["files"], v["distinct_contents"]] for k, v in names.items()])
        L.append("")
    projects = a.get("projects") or []
    rows = []
    for p in projects:
        its = [items[i] for i in p["items"]]
        kinds = {}
        for i in its:
            label = i["name"] if i["kind"] in ("instructions", "instructions-local", "mcp") else i["kind"]
            kinds[label] = kinds.get(label, 0) + 1
        rows.append([short(p["root"]), "yes" if p["in_git"] else "no", p.get("claude_agents") or "",
                     ", ".join("%s%s" % (k, " x%d" % v if v > 1 else "") for k, v in sorted(kinds.items()))])
    if rows:
        L += table(["Project", "In git", "CLAUDE.md vs AGENTS.md", "Assistant files"], rows)
    else:
        L.append("No project-level assistant files found.")
    L.append("")
    same = a.get("identical_files") or []
    if same:
        L.append("### Identical copies")
        L.append("")
        for g in same[:40]:
            L.append("- " + " = ".join(short(items[i]["path"]) for i in g["items"][:6]) +
                     (" (+%d more)" % (len(g["items"]) - 6) if len(g["items"]) > 6 else ""))
        L.append("")

    # 5 ---------------------------------------------------------------
    L.append("## 5. Git repositories: %d" % len(repos))
    L.append("")
    rows = []
    for r in repos:
        d = r.get("dirty") or {}
        ab = ""
        if r.get("upstream"):
            ab = "+%s/-%s" % (r.get("ahead", 0), r.get("behind", 0))
        rows.append([short(r["path"]), r.get("kind", ""), r.get("branch") or ("(detached)" if r.get("detached") else ""),
                     ab, r.get("unpushed_commits", r.get("local_only_commits", "")),
                     "%s/%s" % (d.get("staged", 0) + d.get("modified", 0), d.get("untracked", 0)) if d else "",
                     day(r.get("last_commit")), "; ".join(sorted((r.get("remotes") or {}).values()))[:80],
                     r.get("git_error") or ""])
    if rows:
        L += table(["Repository", "Kind", "Branch", "Ahead/behind", "Unpushed", "Changed/untracked",
                    "Last commit", "Remote", "Problem"], rows, 400)
        L.append("")
        L.append("Ahead/behind and unpushed counts compare with what this computer last fetched; "
                 "the script does not contact the server.")
    else:
        L.append("None found.")
    L.append("")

    # 6 ---------------------------------------------------------------
    L.append("## 6. Scan details")
    L.append("")
    st = scan.get("stats") or {}
    L.append("- Scanned: %s" % ", ".join("`%s`" % r for r in scan.get("roots") or []))
    L.append("- %s folders in %s seconds, depth limit %s; %s files collected; %s secrets redacted." % (
        st.get("dirs_scanned"), scan.get("seconds"), scan.get("max_depth"), st.get("files_collected"),
        st.get("redactions")))
    L.append("- Not entered: %s folders by name (caches, dependencies, system), %s without permission, "
             "%s links, %s beyond the depth limit." % (st.get("dirs_pruned"), st.get("dirs_denied"),
                                                         st.get("dir_links_skipped"), st.get("depth_limited")))
    for sm in scan.get("skipped_network_mounts") or []:
        L.append("- Network mount not scanned: `%s` (%s)" % (sm["path"], sm["fstype"]))
    L.append("")
    if data.get("notes"):
        L.append("### Notes")
        L.append("")
        for n in data["notes"]:
            L.append("- %s" % n)
        L.append("")
    if data.get("errors"):
        L.append("### Errors")
        L.append("")
        for e in data["errors"]:
            L.append("- step `%s`: %s" % (e.get("step"), e.get("error")))
        L.append("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(
        description="Read-only inventory of AI-assistant configuration and project folders on this computer.")
    p.add_argument("--root", action="append", metavar="PATH",
                   help="also scan this folder (repeatable); the home folder is always scanned")
    p.add_argument("--all-drives", action="store_true",
                   help="also scan every fixed drive (Windows) or mounted disk under /media, /mnt (Linux)")
    p.add_argument("--no-auto-roots", action="store_true",
                   help="do not add folders found in assistant history as scan roots")
    p.add_argument("--max-depth", type=int, default=9, metavar="N",
                   help="how many folder levels to go below each root (default 9)")
    p.add_argument("--max-minutes", type=float, default=30, metavar="N",
                   help="stop scanning after this many minutes and write a partial report (default 30)")
    p.add_argument("--out", default=os.path.join("~", "ai-audit-reports"), metavar="DIR",
                   help="where to create the report folder (default ~/ai-audit-reports)")
    p.add_argument("--label", metavar="NAME", help="name for this computer in the report (default: host name)")
    p.add_argument("--no-content", action="store_true",
                   help="record file names, sizes and hashes only, not file contents")
    p.add_argument("--no-git", action="store_true", help="do not run git; list repositories only")
    p.add_argument("--no-exec", action="store_true",
                   help="do not run 'claude --version' and similar version checks")
    p.add_argument("--quiet", action="store_true", help="print nothing but the final location")
    p.add_argument("--version", action="version", version="ai_audit.py " + VERSION)
    return p


def open_private(path, errors):
    """A new text file that only its owner can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", errors=errors, newline="\n")


def main(argv=None):
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    audit = Audit(args)
    try:
        audit.run()
    except KeyboardInterrupt:
        audit.interrupted = audit.partial = True
    data = audit.data()
    label = re.sub(r"[^A-Za-z0-9._\-]+", "_", str(data["machine"].get("label") or "machine")).strip("_") or "machine"
    stamp = datetime.datetime.fromtimestamp(audit.started).strftime("%Y%m%d-%H%M%S")
    out_dir = os.path.join(os.path.abspath(os.path.expanduser(args.out)), "%s-%s" % (label, stamp))
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    json_path = os.path.join(out_dir, "report.json")
    md_path = os.path.join(out_dir, "report.md")
    with open_private(json_path, "backslashreplace") as f:
        json.dump(data, f, indent=1, ensure_ascii=False, default=str)
        f.write("\n")
    try:
        md = render_markdown(data)
    except Exception as e:
        md = "# AI configuration audit\n\nThe summary could not be rendered (%r). See report.json.\n" % (e,)
    with open_private(md_path, "replace") as f:
        f.write(md)
    st = data["scan"]["stats"]
    print("")
    print("Done%s: %d folders scanned, %d assistant files, %d git repositories, %d secrets redacted." % (
        " (INCOMPLETE)" if data["scan"]["partial"] else "", st["dirs_scanned"], len(data["items"]),
        len(data["repos"]), st["redactions"]))
    if data["notes"] or data["errors"]:
        print("%d notes and %d errors are listed at the end of report.md." % (len(data["notes"]), len(data["errors"])))
    print("Report folder: %s" % out_dir)
    print("  report.md    summary to read")
    print("  report.json  full data (private: review it before sharing, never publish it)")
    if audit.find_repo_upward(out_dir, through_home=True):
        print("WARNING: the report folder is inside a git repository. Do not commit it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
