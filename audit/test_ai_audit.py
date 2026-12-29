#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for ai_audit.py.  Standard library only:  python3 test_ai_audit.py

The full-run tests build a throw-away home folder full of fake configuration and
fake secrets, run the audit against it, and check three things above all:
nothing in the fixture changed, no planted secret reached the report, and the
files that matter were found.
"""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ai_audit as A  # noqa: E402

GIT = shutil.which("git")


def fake(prefix, body):
    """A token-shaped test value.  It is put together at run time, so this file holds
    nothing that a secret scanner could take for a real credential."""
    return prefix + body


T_API = fake("sk-ant-", "api03-" + "A" * 28)
T_OAUTH = fake("sk-ant-", "oat01-NEVERREADTHIS0000000000")
T_GH_A, T_GH_B, T_GH_C = (fake("gh" + "p_", letter * 36) for letter in "ABC")
KEY_BEGIN, KEY_END = ("-----" + word + " %s PRIVATE KEY-----" for word in ("BEGIN", "END"))

# Every one of these is written somewhere into the fixture.  None may appear in a report.
SECRETS = [
    "Hunter2!x",                                              # prose password in CLAUDE.md
    T_API,                                                    # env value in settings.json
    "proxypass99",                                            # password inside a URL
    "SUPERSECRETTOKEN123",                                    # --token argument in a hook command
    T_OAUTH,                                                  # .credentials.json
    T_GH_A,                                                   # MCP args in ~/.claude.json
    T_GH_B,                                                   # MCP env in ~/.claude.json
    "codexMcpKey-9f8a7b6c5d4e3f2a1b0c",                       # [mcp_servers.x.env] in config.toml
    "inlineHeaderValue-1234567890",                           # inline http_headers table
    "NEVERREADCODEXTOKEN",                                    # ~/.codex/auth.json
    "NEVERREADGEMINIOAUTH",                                   # ~/.gemini/oauth_creds.json
    "desktopsecret123456",                                    # claude_desktop_config.json env
    "mcpjsonsecret-0011223344",                               # project .mcp.json env
    "tok3nvalue",                                             # git remote URL
    "SECRET CONVERSATION TEXT",                               # Claude session transcript
    "CODEX CONVERSATION SECRET",                              # Codex rollout
    "PRIVATEKEYBODYAAAA",                                     # ~/.ssh/id_rsa
    "dotenv-secret-value",                                    # project .env
    "9f8a7b6c5d4e3f2a1b0cdeadbeef",                           # "API key: ..." prose
    T_GH_C,                                                   # nested front matter of an agent file
]

PERSIAN = "\u0647\u0645\u06cc\u0634\u0647 \u0641\u0627\u0631\u0633\u06cc \u062c\u0648\u0627\u0628 \u0628\u062f\u0647"


def write(path, text, encoding="utf-8"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding=encoding, newline="\n") as f:
        f.write(text)


def write_json(path, obj):
    write(path, json.dumps(obj, indent=2))


def git(cwd, *args, env=None):
    subprocess.run([GIT] + list(args), cwd=cwd, check=True, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fake_repo(path, remote_url=None, branch="main"):
    """A .git folder written by hand, for machines without git."""
    os.makedirs(os.path.join(path, ".git"), exist_ok=True)
    write(os.path.join(path, ".git", "HEAD"), "ref: refs/heads/%s\n" % branch)
    cfg = "[core]\n\trepositoryformatversion = 0\n"
    if remote_url:
        cfg += '[remote "origin"]\n\turl = %s\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n' % remote_url
    write(os.path.join(path, ".git", "config"), cfg)


def try_symlink(target, link, is_dir=False):
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError, AttributeError):
        return False
    return os.path.islink(link)          # some emulators report success and create nothing


def build_fixture(base):
    home = os.path.join(base, "home")
    outside = os.path.join(base, "outside")
    info = {"home": home, "outside": outside, "symlinks": False, "junction": False}
    j = os.path.join

    # ---- Claude Code, user level
    c = j(home, ".claude")
    write(j(c, "CLAUDE.md"), "# Global rules\n- Always answer in English\n@~/dotrules/style.md\n"
                             "@missing/nowhere.md\nContact me at someone@example.com or @colleague.\n"
                             "My sudo password is Hunter2!x\nAPI key: 9f8a7b6c5d4e3f2a1b0cdeadbeef\n"
                             "```\n@not/an/import.md\n```\n")
    write(j(home, "dotrules", "style.md"), "Write short sentences.\n")
    write_json(j(c, "settings.json"), {
        "model": "big-model",
        "permissions": {"allow": ["Bash(git status)"], "deny": ["Read(./.env)"], "defaultMode": "acceptEdits"},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "~/.claude/hooks/guard.sh --token SUPERSECRETTOKEN123"}]}]},
        "env": {"ANTHROPIC_API_KEY": T_API,
                "MAX_THINKING_TOKENS": "10000", "ANTHROPIC_MODEL": "example-model-4-5-20251101",
                "HTTP_PROXY": "http://proxyuser:proxypass99@proxy.local:8080"},
        "enabledPlugins": {"doc-style@own": True, "docs@claude-plugins-official": False},
    })
    write_json(j(c, "settings.local.json"), {"permissions": {"allow": ["Bash(ls)"]}})
    write(j(c, "hooks", "guard.sh"), "#!/bin/sh\nexit 0\n")
    write(j(c, "rules", "git.md"), "Never force-push.\n")
    write(j(c, "commands", "ship.md"), "---\ndescription: Ship it\n---\nRun the release.\n")
    write(j(c, "agents", "reviewer.md"),
          "---\nname: reviewer\ndescription: Reviews code\nmcpServers:\n  github:\n    env:\n"
          "      GITHUB_TOKEN: " + T_GH_C + "\n---\nBe strict.\n")
    write(j(c, "skills", "release-notes", "SKILL.md"),
          "---\nname: release-notes\ndescription: >\n  Writes the notes\n  in two pages\n---\nNotes rules: two pages.\n")
    write(j(c, "skills", "release-notes", "reference.md"), "Reference.\n")
    write(j(c, "skills", ".trash", "old", "SKILL.md"), "---\nname: old\n---\nREMOVED SKILL\n")
    write_json(j(c, ".credentials.json"), {"claudeAiOauth": {"accessToken": T_OAUTH}})
    p = j(c, "plugins")
    write_json(j(p, "installed_plugins.json"), {"version": 2, "plugins": {
        "doc-style@own": [{"scope": "user", "version": "1.0.0",
                          "installPath": j(p, "cache", "own", "doc-style", "1.0.0")}]}})
    write_json(j(p, "known_marketplaces.json"), {
        "own": {"source": {"source": "github", "repo": "alice/own-plugins"}},
        "claude-plugins-official": {"source": {"source": "github", "repo": "anthropics/claude-plugins-official"}}})
    write_json(j(p, "cache", "own", "doc-style", "1.0.0", ".claude-plugin", "plugin.json"),
               {"name": "doc-style", "version": "1.0.0"})
    write(j(p, "cache", "own", "doc-style", "1.0.0", "skills", "doc-style", "SKILL.md"),
          "---\nname: doc-style\ndescription: Document style\n---\nOWN PLUGIN SKILL BODY\n")
    write_json(j(p, "cache", "claude-plugins-official", "docs", "2.0.0", ".claude-plugin", "plugin.json"),
               {"name": "docs", "version": "2.0.0"})
    write(j(p, "cache", "claude-plugins-official", "docs", "2.0.0", "skills", "docx", "SKILL.md"),
          "---\nname: docx\ndescription: Word files\n---\nVENDOR SKILL BODY\n")
    sid = "aaaa1111_bbbb2222"                 # claude.ai keeps one folder per account
    write_json(j(p, "synced", sid, "manifest.json"), {"lastUpdated": 1, "plugins": [
        {"pluginId": "plugin_01", "name": "report-kit", "version": "0003", "marketplaceName": "My Uploads",
         "marketplaceKind": "account_uploads", "updatedAt": "2026-10-12T17:41:34Z"}]})
    write_json(j(p, "synced", sid, "report-kit", ".claude-plugin", "plugin.json"), {"name": "report-kit"})
    write(j(p, "synced", sid, "report-kit", "skills", "build-report", "SKILL.md"),
          "---\nname: build-report\ndescription: Builds the weekly report\n---\nSYNCED SKILL BODY\n")
    write_json(j(c, "skills", "synced", sid, "manifest.json"), {"lastUpdated": 1, "skills": [
        {"skillId": "pdf", "name": "pdf", "source": "anthropic-example", "updatedAt": "2026-09-30T00:33:27Z"},
        {"skillId": "meeting-notes", "name": "meeting-notes", "source": "user", "updatedAt": "2026-11-02T10:00:00Z"}]})
    write(j(c, "skills", "synced", sid, "pdf", "SKILL.md"), "---\nname: pdf\n---\nANTHROPIC SYNCED BODY\n")
    write(j(c, "skills", "synced", sid, "meeting-notes", "SKILL.md"), "---\nname: meeting-notes\n---\nMY SYNCED NOTES SKILL\n")
    alpha = j(home, "work", "alpha")
    write(j(c, "projects", "-fake-proj-alpha", "aaaa.jsonl"),
          json.dumps({"type": "summary", "summary": "x"}) + "\n" +
          json.dumps({"type": "user", "cwd": alpha, "message": {"content": "SECRET CONVERSATION TEXT"}}) + "\n")
    write(j(c, "projects", "-fake-proj-alpha", "memory", "MEMORY.md"), "- user prefers short answers\n")
    write(j(c, "projects", "-gone", "bbbb.jsonl"),
          json.dumps({"type": "user", "cwd": j(home, "work", "deleted-project")}) + "\n")
    for name in ("projA", "projB"):
        write(j(c, "projects", "-outside-" + name, "cccc.jsonl"),
              json.dumps({"type": "user", "cwd": j(outside, name)}) + "\n")
    write_json(j(home, ".claude.json"), {
        "numStartups": 12,
        "oauthAccount": {"emailAddress": "alice@example.com", "organizationName": "Alice Org",
                         "accountUuid": "1111-2222"},
        "remoteControl": {"machineId": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"},
        "mcpServers": {"gh": {"command": "npx",
                              "args": ["-y", "server-github", "--token", T_GH_A],
                              "env": {"GITHUB_TOKEN": T_GH_B}}},
        "projects": {alpha: {"allowedTools": ["Bash"], "hasTrustDialogAccepted": True},
                     j(home, "loose-notes"): {}},
    })

    # ---- Codex, user level
    x = j(home, ".codex")
    write(j(x, "AGENTS.md"), "Global codex rules\n")
    write(j(x, "config.toml"),
          'model = "gpt-5"\napproval_policy = "on-request"\n'
          'model_instructions_file = "extra-instructions.md"\n\n'
          '[mcp_servers.search]\ncommand = "npx"\nargs = ["-y", "search-mcp"]\n\n'
          '[mcp_servers.search.env]\nSEARCH_KEY = "codexMcpKey-9f8a7b6c5d4e3f2a1b0c"\nREGION = "eu"\n\n'
          '[mcp_servers.web]\nurl = "https://example.com/mcp"\n'
          'http_headers = { "X-Thing" = "inlineHeaderValue-1234567890" }\n\n'
          '[projects.%s]\ntrust_level = "trusted"\n' % json.dumps(j(home, "work", "beta")))
    write(j(x, "extra-instructions.md"), "Extra model instructions.\n")
    write_json(j(x, "auth.json"), {"tokens": {"access_token": "NEVERREADCODEXTOKEN"}})
    write(j(x, "skills", ".system", "builtin", "SKILL.md"), "---\nname: builtin\n---\nBUNDLED SKILL BODY\n")
    write(j(x, "skills", "mine", "SKILL.md"), "---\nname: mine\ndescription: My codex skill\n---\nMINE BODY\n")
    write(j(x, "prompts", "review.md"), "Review this.\n")
    write(j(x, "rules", "default.rules"), 'prefix_rule(pattern=["git", "status"], decision="allow")\n')
    beta = j(home, "work", "beta")
    write(j(x, "sessions", "2026", "12", "01", "rollout-2026-12-01T10-00-00-aaaa.jsonl"),
          json.dumps({"timestamp": "t", "type": "session_meta", "payload": {"id": "a", "cwd": beta}}) + "\n" +
          json.dumps({"type": "response_item", "payload": {"text": "CODEX CONVERSATION SECRET"}}) + "\n")
    os.makedirs(j(x, "sessions", "2026", "12", "02"), exist_ok=True)
    with open(j(x, "sessions", "2026", "12", "02", "rollout-2026-12-02T10-00-00-bbbb.jsonl.zst"), "wb") as f:
        f.write(b"\x28\xb5\x2f\xfd\x00\x01\x02\x03")
    gamma = j(home, "work", "gamma")
    con = sqlite3.connect(j(x, "state_5.sqlite"))
    con.execute("CREATE TABLE threads (id TEXT, rollout_path TEXT, cwd TEXT)")
    con.executemany("INSERT INTO threads VALUES (?,?,?)", [("1", "r1", gamma), ("2", "r2", gamma), ("3", "r3", beta)])
    con.commit()
    con.close()

    # ---- other assistants, user level
    write(j(home, ".agents", "skills", "shared", "SKILL.md"), "---\nname: shared\n---\nShared skill.\n")
    write(j(home, ".gemini", "GEMINI.md"), "Gemini global.\n")
    write_json(j(home, ".gemini", "oauth_creds.json"), {"refresh_token": "NEVERREADGEMINIOAUTH"})
    write_json(j(home, ".cursor", "mcp.json"), {"mcpServers": {"c1": {"url": "https://example.com/c1"}}})
    write(j(home, ".cursor", "rules", "global.mdc"), "---\ndescription: g\nalwaysApply: true\n---\nCursor rule.\n")
    write(j(home, ".ssh", "id_rsa"), KEY_BEGIN % "OPENSSH" + "\nPRIVATEKEYBODYAAAA\n" + KEY_END % "OPENSSH" + "\n")
    if os.name == "nt":
        desk = j(home, "AppData", "Roaming", "Claude")
    else:
        desk = j(home, ".config", "Claude")
    info["desktop"] = desk
    write_json(j(desk, "claude_desktop_config.json"),
               {"mcpServers": {"fs": {"command": "npx", "args": ["fs-server"],
                                      "env": {"SECRET_KEY": "desktopsecret123456"}}}})
    write(j(desk, "local-agent-mode-sessions", "a", "b", "skills", "desk-skill", "SKILL.md"),
          "---\nname: desk-skill\n---\nDesktop skill.\n")
    write(j(desk, "Cache", "junk", "SKILL.md"), "cache junk\n")
    plug = j(desk, "local-agent-mode-sessions", "skills-plugin", "p1")
    write_json(j(plug, "manifest.json"), {"skills": [
        {"skillId": "docx", "name": "docx", "creatorType": "anthropic"},
        {"skillId": "notes-fr", "name": "notes-fr", "creatorType": "user"}]})
    for session in ("s1", "s2", "s3"):               # each session keeps its own copy
        write(j(plug, session, "skills", "docx", "SKILL.md"), "---\nname: docx\n---\nDESKTOP VENDOR BODY\n")
        write(j(plug, session, "skills", "notes-fr", "SKILL.md"), "---\nname: notes-fr\n---\nFrench notes rules.\n")
    os.makedirs(j(desk, "Claude Extensions", "ant.dir.filesystem"))

    # ---- projects
    write(j(alpha, "CLAUDE.md"), "# Alpha\n@AGENTS.md\nUse pytest.\n")
    write(j(alpha, "AGENTS.md"), "# Alpha agents\nRun make test.\n")
    write_json(j(alpha, ".claude", "settings.json"), {"permissions": {"allow": ["Bash(make test)"]}})
    write(j(alpha, ".claude", "commands", "x.md"), "Do x.\n")
    write(j(alpha, ".claude", "skills", "s1", "SKILL.md"), "---\nname: s1\n---\nSkill one.\n")
    write(j(alpha, ".claude", "worktrees", "wt1", "CLAUDE.md"), "WORKTREE COPY\n")
    write_json(j(alpha, ".mcp.json"), {"mcpServers": {"db": {"command": "db-mcp",
                                                               "env": {"DB_PASSWORD": "mcpjsonsecret-0011223344"}}}})
    write(j(alpha, "sub", "CLAUDE.md"), "Nested rules.\n")
    write(j(alpha, "node_modules", "pkg", "CLAUDE.md"), "DEPENDENCY COPY\n")
    write(j(alpha, ".env"), "TOKEN=dotenv-secret-value\n")
    write(j(alpha, "a.txt"), "a\n")
    write(j(alpha, "b.txt"), "b\n")

    write(j(beta, "CLAUDE.md"), "Beta for Claude: use tabs.\n")
    write(j(beta, "AGENTS.md"), "Beta for Codex: use spaces.\n")
    write(j(beta, ".codex", "config.toml"), 'model = "gpt-5-codex"\n')
    write(j(beta, ".github", "copilot-instructions.md"), "Copilot rules.\n")
    write(j(beta, ".github", "workflows", "ci.yml"), "name: ci\n")
    write(j(beta, ".cursor", "rules", "a.mdc"), "---\nglobs: '*.py'\n---\nCursor project rule.\n")
    write(j(beta, ".cursorrules"), "Old cursor rules.\n")

    write(j(gamma, "README.md"), "gamma\n")
    delta = j(home, "work", "delta")
    write(j(delta, "AGENTS.md"), "Rule line.\n" * 4000)          # 44 KB, over Codex's limit
    eps = j(home, "work", "epsilon")
    write(j(eps, "AGENTS.md"), "Epsilon shared rules.\n")
    info["symlinks"] = try_symlink("AGENTS.md", j(eps, "CLAUDE.md"))
    if info["symlinks"]:
        try_symlink(alpha, j(home, "work", "linked"), is_dir=True)
        try_symlink("nowhere.md", j(home, "work", "delta", "CLAUDE.md"))      # broken link
    write(j(home, "work", "venvproj", ".venv", "pyvenv.cfg"), "home = /usr\n")
    write(j(home, "work", "venvproj", ".venv", "CLAUDE.md"), "VENV COPY\n")
    write(j(home, "loose-notes", "n1.txt"), "note\n")
    write(j(home, "loose-notes", "n2.txt"), "note two\n")
    src = j(home, "work", "plugin-src")
    write_json(j(src, ".claude-plugin", "plugin.json"), {"name": "report-kit-source", "version": "0.1.0"})
    write_json(j(src, ".claude-plugin", "marketplace.json"),
               {"name": "own", "plugins": [{"name": "report-kit-source", "source": "./"}]})
    write(j(src, "skills", "a", "SKILL.md"), "---\nname: a\n---\nA.\n")
    write(j(src, "commands", "c.md"), "C.\n")
    write(j(src, "agents", "ag.md"), "---\nname: ag\n---\nAG.\n")
    write_json(j(src, "hooks", "hooks.json"), {"hooks": {}})
    write(j(home, "work", "utf16", "CLAUDE.md"), PERSIAN + "\n", encoding="utf-16")
    deep = j(home, "work", "deep")
    for i in range(12):
        deep = j(deep, "l%d" % i)
    write(j(deep, "CLAUDE.md"), "TOO DEEP\n")
    write(j(outside, "projA", "a.txt"), "a\n")
    write(j(outside, "projB", "b.txt"), "b\n")
    write(j(outside, "projC", "AGENTS.md"), "Never opened with an assistant.\n")

    if os.name == "nt":
        try:
            subprocess.run(["cmd", "/c", "mklink", "/J", j(home, "work", "junc"), alpha],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            info["junction"] = os.path.isdir(j(home, "work", "junc"))
        except (OSError, subprocess.SubprocessError):
            info["junction"] = False

    # ---- git
    remote = j(home, "remotes", "alpha.git")
    gitconfig = j(base, "gitconfig")
    write(gitconfig, "[user]\n\tname = Test User\n\temail = tester@example.com\n[init]\n\tdefaultBranch = main\n")
    info["gitconfig"] = gitconfig
    if GIT:
        env = dict(os.environ, GIT_CONFIG_GLOBAL=gitconfig, GIT_CONFIG_NOSYSTEM="1", HOME=home)
        os.makedirs(remote)
        git(remote, "init", "-q", "--bare", env=env)
        git(alpha, "init", "-q", env=env)
        git(alpha, "symbolic-ref", "HEAD", "refs/heads/main", env=env)
        write(j(alpha, ".gitignore"), ".env\n")
        git(alpha, "add", "CLAUDE.md", "AGENTS.md", "a.txt", "b.txt", ".gitignore", env=env)
        git(alpha, "commit", "-q", "-m", "first", env=env)
        git(alpha, "remote", "add", "origin", remote, env=env)
        git(alpha, "push", "-q", "-u", "origin", "main", env=env)
        write(j(alpha, "a.txt"), "a2\n")
        git(alpha, "commit", "-q", "-am", "second, not pushed", env=env)
        write(j(alpha, "a.txt"), "a3\n")
        git(alpha, "stash", "-q", env=env)
        write(j(alpha, "b.txt"), "b2\n")
        git(beta, "init", "-q", env=env)
        git(beta, "symbolic-ref", "HEAD", "refs/heads/main", env=env)
        git(beta, "add", "CLAUDE.md", "AGENTS.md", env=env)
        git(beta, "commit", "-q", "-m", "beta", env=env)
        git(gamma, "init", "-q", env=env)
        git(gamma, "remote", "add", "origin", "https://user:tok3nvalue@example.com/x.git", env=env)
        git(eps, "init", "-q", env=env)
    else:
        fake_repo(alpha, remote)
        fake_repo(beta)
        fake_repo(gamma, "https://user:tok3nvalue@example.com/x.git")
        fake_repo(eps)
        write(j(remote, "HEAD"), "ref: refs/heads/main\n")
        os.makedirs(j(remote, "objects"))
        os.makedirs(j(remote, "refs"))
    return info


def snapshot(root, skip):
    """Every file and folder below root: size, modification time and content hash."""
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if os.path.join(d, x) != skip]
        for name in dirs:
            out[os.path.join(d, name)] = "dir"
        for name in files:
            p = os.path.join(d, name)
            if os.path.islink(p):
                out[p] = ("link", os.readlink(p))
                continue
            st = os.stat(p)
            with open(p, "rb") as f:
                out[p] = (st.st_size, st.st_mtime_ns, hashlib.sha256(f.read()).hexdigest())
    return out


class RedactionTests(unittest.TestCase):
    def red(self, text):
        counter = [0]
        return A.redact_text(text, counter), counter[0]

    def test_known_token_formats(self):
        for secret in (T_API, fake("sk-", "proj-abcdefghijklmnopqrstuvwx"),
                       T_GH_A, fake("github_", "pat_11AAAAAAA0abcdefghijklmn"),
                       fake("gl", "pat-abcdefghijklmnopqrst"), fake("xox", "b-1234567890-abcdefghij"),
                       fake("AK", "IAABCDEFGHIJKLMNOP"), fake("AI", "zaSyA-abcdefghijklmnopqrstuvwxyz012345"),
                       fake("eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456")):
            out, n = self.red("value is " + secret + " ok")
            self.assertNotIn(secret, out, secret)
            self.assertGreaterEqual(n, 1)

    def test_private_key_block(self):
        text = "x\n" + KEY_BEGIN % "RSA" + "\nMIIabc\ndef\n" + KEY_END % "RSA" + "\ny"
        out, _ = self.red(text)
        self.assertNotIn("MIIabc", out)
        self.assertIn("y", out)

    def test_assignments(self):
        cases = {
            "export GITHUB_TOKEN=abcd1234efgh": "abcd1234efgh",
            "password: hunter2": "hunter2",
            "**Password**: hunter2": "hunter2",
            "**Password:** hunter2": "hunter2",
            'api_key = "9f8a7b6c5d4e"': "9f8a7b6c5d4e",
            '"apiKey": "9f8a7b6c5d4e"': "9f8a7b6c5d4e",
            "curl -H 'X-Api-Key: abc123456789' https://x": "abc123456789",
            "https://example.com/?token=abcdef123456": "abcdef123456",
            "my sudo password is Hunter2!x": "Hunter2!x",
            "API key: 9f8a7b6c5d4e3f2a1b0c": "9f8a7b6c5d4e3f2a1b0c",
            "run tool --token SUPERSECRET123 now": "SUPERSECRET123",
            "run tool --api-key=SUPERSECRET123": "SUPERSECRET123",
            "Authorization: Bearer abcdefghij0123456789": "abcdefghij0123456789",
            "git clone https://user:pa55word@example.com/r.git": "pa55word",
        }
        for text, secret in cases.items():
            out, n = self.red(text)
            self.assertNotIn(secret, out, text)
            self.assertGreaterEqual(n, 1, text)

    def test_more_ways_of_writing_a_secret(self):
        cases = {
            "password: 123456": "123456",
            'password = "correct horse battery"': "horse",
            "PGPASSWORD=tiger12 psql -h db": "tiger12",
            "Password for the lab box: Winter2024!": "Winter2024!",
            "The sudo password is tiger": "tiger",
            "sshpass -p hunter2pw ssh lab@10.0.0.5": "hunter2pw",
            "echo 'hunter2pw' | sudo -S apt update": "hunter2pw",
            "echo hunter2pw | sudo -kS apt update": "hunter2pw",
            "sudo -S true <<< hunter2pw": "hunter2pw",
            "curl -u admin:hunter2pw https://example.com/api": "hunter2pw",
            "Passwort: geheim123": "geheim123",
            "Kennwort = abc12345": "abc12345",
            "\u0631\u0645\u0632 \u0639\u0628\u0648\u0631: abc12345": "abc12345",
            "\u067e\u0633\u0648\u0631\u062f \u0633\u0631\u0648\u0631: abc12345": "abc12345",
            "\u062a\u0648\u06a9\u0646: abcd1234efgh5678": "abcd1234efgh5678",
            "the staging token 9f8a7b6c5d4e3f2a1b0c9f8a7b6c goes in the header": "9f8a7b6c5d4e3f2a1b0c9f8a7b6c",
            "API key for OpenWeather: 9f8a7b6c5d4e3f2a1b0c": "9f8a7b6c5d4e3f2a1b0c",
            "url: https://mcp.zapier.com/api/mcp/s/NjE4ZDk5YmUtOGQ3Ni00YWJj/mcp": "NjE4ZDk5YmUtOGQ3Ni00YWJj",
            "https://hook.eu1.make.com/abcd1234efgh5678ijkl9012mnop.": "abcd1234efgh5678ijkl9012mnop",
            "https://mcp.example.net/3f2a1b0c-9f8a-4b6c-8d4e-3f2a1b0c9f8a/github":
                "3f2a1b0c-9f8a-4b6c-8d4e-3f2a1b0c9f8a",
        }
        for text, secret in cases.items():
            out, n = self.red(text)
            self.assertNotIn(secret, out, text)
            self.assertGreaterEqual(n, 1, text)

    def test_tables(self):
        text = ("| Host | User | Password |\n|---|---|---|\n| lab1 | sam | tiger |\n| lab2 | root | `Winter24` |\n"
                "\nplain line\n\n| Item | Value |\n| :--- | ---: |\n| sudo password | tiger |\n| shell | bash |\n")
        out, n = self.red(text)
        self.assertEqual(n, 3)
        self.assertNotIn("tiger", out)
        self.assertNotIn("Winter24", out)
        for kept in ("| Host | User | Password |", "| lab1 | sam | <redacted> |", "| shell | bash |",
                     "| sudo password | <redacted> |", "plain line"):
            self.assertIn(kept, out)

    def test_more_ordinary_text_is_left_alone(self):
        for text in (
            "echo hello | sudo tee /etc/hosts",
            "git push -u origin main:main",
            "docker run -u 1000:1000 image",
            "cat a.txt | grep b | wc -l",
            "https://github.com/someone/ieee1588-ptp4l-netconf-plugin",
            "https://github.com/someone/linuxkernel6x-mirror-20250101",
            "Password policy: minimum 12 characters",
            "| Password | Notes |",
            "The key idea is simple.",
            "token usage for the model: claude-example-4-5-20251101",
            "pin_version: 1.2.3",
            "const API_KEY = process.env.EXAMPLE_API_KEY;",
            "const requireAuth = requireBearerAuth({ verifier, requiredScopes });",
            "headers: { Authorization: `Bearer ${API_KEY}`, Accept: \"application/json\" },",
            "Use the keyboard shortcut and the keyring.",
            "\u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc: AES-256",
        ):
            out, n = self.red(text)
            self.assertEqual(out, text)
            self.assertEqual(n, 0, text)
        name = "https://github.com/Org/MyRepo-Name2024-BackendService.git"
        self.assertEqual(A.redact_remote(name), name)
        self.assertEqual(A.redact_remote("https://user:tok3n@github.com/a/b.git"), "https://<redacted>@github.com/a/b.git")

    def test_json_values_by_name(self):
        counter = [0]
        out = A.redact_json_value({
            "password": "123456", "pin": "1234", "maxTokens": "4096", "dbPassword": "ab",
            "env": {"TAVILY_KEY": "tvly-short1", "DB_PASSWORD": "123456", "RETRIES": "3",
                    "MAX_THINKING_TOKENS": "10000", "PGPASSWORD": "x1"},
        }, counter)
        self.assertEqual(out["password"], "<redacted>")
        self.assertEqual(out["dbPassword"], "<redacted>")
        self.assertEqual(out["maxTokens"], "4096")
        self.assertEqual(out["pin"], "1234")
        self.assertEqual(out["env"], {"TAVILY_KEY": "<redacted>", "DB_PASSWORD": "<redacted>", "RETRIES": "3",
                                      "MAX_THINKING_TOKENS": "10000", "PGPASSWORD": "<redacted>"})

    def test_env_values_that_only_look_random(self):
        random_looking = "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0L"
        long_name = "qwen2.5-coder-32b-instruct-q4km"
        self.assertTrue(A.looks_secret(random_looking) and A.looks_secret(long_name))
        counter = [0]
        out = A.redact_json_value({"env": {
            "SOMETHING": random_looking, "LOCAL_MODEL": long_name, "BASE_IMAGE": "python-3.12.8-slim-bookworm-2025",
            "MODEL_API_KEY": long_name}}, counter)
        self.assertEqual(out["env"], {"SOMETHING": "<redacted>", "LOCAL_MODEL": long_name,
                                      "BASE_IMAGE": "python-3.12.8-slim-bookworm-2025", "MODEL_API_KEY": "<redacted>"})
        self.assertEqual(counter[0], 2)

    def test_ordinary_text_is_left_alone(self):
        for text in (
            "MAX_THINKING_TOKENS=10000",
            "max_tokens: 4096",
            "author: Jane Doe",
            "The token is required for the API.",
            "password is stored in the vault",
            "Token usage: keep it low",
            "auth_method = chatgpt",
            "model: example-model-4-5-20251101",
            "GITHUB_TOKEN=${GITHUB_TOKEN}",
            "api_key: <your-key-here>",
            "see https://example.com/docs/tokens for details",
            "allowed-tools: Read, Grep",
            "bearer_token_env_var = MY_TOKEN_VAR",
            "Run the basic troubleshooting steps first.",
            "C:\\Users\\me\\project and /home/me/project",
            "git@github.com:someone/repo.git",
        ):
            out, n = self.red(text)
            self.assertEqual(out, text)
            self.assertEqual(n, 0, text)

    def test_secret_key_names(self):
        for key in ("apiKey", "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "password", "sudoPassword", "client_secret",
                    "Authorization", "X-Api-Key", "authToken", "AWS_SECRET_ACCESS_KEY", "oauthAccount"):
            self.assertTrue(A.is_secret_key(key), key)
        for key in ("author", "MAX_THINKING_TOKENS_LIMIT", "apiKeyHelper", "keybindings", "permissions",
                    "bypassPermissions", "token_type", "auth_method", "bearer_token_env_var", "env_key",
                    "AWS_ACCESS_KEY_ID", "tokenizer", "model", "passive"):
            self.assertFalse(A.is_secret_key(key), key)

    def test_json(self):
        obj = {
            "model": "big-model",
            "env": {"ANTHROPIC_API_KEY": T_API, "MAX_THINKING_TOKENS": "10000",
                    "ANTHROPIC_MODEL": "example-model-4-5-20251101", "DEBUG": "1",
                    "OPAQUE": "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0L"},
            "mcpServers": {"a": {"command": "npx", "args": ["--token", "plainvalue", "--verbose"],
                                 "headers": {"X-Custom": "whatever-value"}}},
            "apiKeyHelper": "/usr/local/bin/get-key.sh",
            "nested": {"password": "pw", "list": [{"secret": "s3cr3t-value"}]},
            "maxTokens": 4096,
        }
        counter = [0]
        out = A.redact_json_value(obj, counter)
        text = json.dumps(out)
        for gone in ("sk-ant-api03", "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0L", "plainvalue", "whatever-value", "s3cr3t-value"):
            self.assertNotIn(gone, text)
        self.assertEqual(out["env"]["MAX_THINKING_TOKENS"], "10000")
        self.assertEqual(out["env"]["ANTHROPIC_MODEL"], "example-model-4-5-20251101")
        self.assertEqual(out["env"]["DEBUG"], "1")
        self.assertEqual(out["mcpServers"]["a"]["args"], ["--token", "<redacted>", "--verbose"])
        self.assertEqual(out["apiKeyHelper"], "/usr/local/bin/get-key.sh")
        self.assertEqual(out["maxTokens"], 4096)
        self.assertEqual(out["model"], "big-model")
        self.assertIn("ANTHROPIC_API_KEY", out["env"])          # names stay, values go
        self.assertGreaterEqual(counter[0], 5)

    def test_toml(self):
        text = ('model = "gpt-5"\n[mcp_servers.s.env]\nSEARCH_KEY = "codexMcpKey-9f8a7b6c5d4e3f2a1b0c"\n'
                'REGION = "eu"\nPLAIN = "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0L"\n[mcp_servers.w]\n'
                'http_headers = { "X-Thing" = "inlineHeaderValue-1234567890" }\nbearer_token = "abcd1234abcd"\n'
                '[model_providers.p]\nenv_key = "MY_KEY_VAR"\n')
        counter = [0]
        out = A.redact_toml(text, counter)
        for gone in ("codexMcpKey", "Zx9Qw3Er7Ty1Ui5Op2As8Df4Gh6Jk0L", "inlineHeaderValue", "abcd1234abcd"):
            self.assertNotIn(gone, out)
        for kept in ('model = "gpt-5"', 'REGION = "eu"', "SEARCH_KEY", 'env_key = "MY_KEY_VAR"', "X-Thing"):
            self.assertIn(kept, out)

    def test_broken_json_falls_back_to_text(self):
        counter = [0]
        out, obj = A.redact_by_type('{ // comment\n "apiKey": "9f8a7b6c5d4e3f2a",\n}', "x.json", counter)
        self.assertIsNone(obj)
        self.assertNotIn("9f8a7b6c5d4e3f2a", out)


class HelperTests(unittest.TestCase):
    def test_frontmatter(self):
        fm = A.parse_frontmatter("---\nname: x\ndescription: >\n  two\n  lines\nallowed-tools: Read\n---\nbody")
        self.assertEqual(fm["name"], "x")
        self.assertEqual(fm["description"], "two lines")
        self.assertEqual(fm["allowed-tools"], "Read")
        self.assertIsNone(A.parse_frontmatter("no front matter"))

    def test_imports(self):
        text = ("See @AGENTS.md and @~/rules/style.md, also (@./docs/a.md).\nmail someone@example.com\n"
                "`@inline/code.md`\n```\n@fenced/block.md\n```\n@docs/b.md.")
        self.assertEqual(A.find_imports(text), ["AGENTS.md", "~/rules/style.md", "./docs/a.md", "docs/b.md"])

    def test_key_words(self):
        self.assertEqual(A.split_key_words("ANTHROPIC_API_KEY"), ["anthropic", "api", "key"])
        self.assertEqual(A.split_key_words("apiKeyHelper"), ["api", "key", "helper"])
        self.assertEqual(A.split_key_words("X-Api-Key"), ["x", "api", "key"])

    def test_decode(self):
        self.assertEqual(A.decode_bytes("h\u00e9".encode("utf-8")), ("h\u00e9", "utf-8"))
        self.assertEqual(A.decode_bytes("\ufeffabc".encode("utf-8"))[0], "abc")
        self.assertEqual(A.decode_bytes(PERSIAN.encode("utf-16"))[0], PERSIAN)
        self.assertIsNone(A.decode_bytes(b"\x00\x01\x02binary")[0])
        cut = PERSIAN.encode("utf-8")[:-1]                       # ends inside a character
        self.assertEqual(A.decode_bytes(cut, truncated=True)[1], "utf-8")

    def test_cwd_from_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jsonl")
            write(p, json.dumps({"type": "x"}) + "\n" + json.dumps({"payload": {"cwd": "/work/p"}}) + "\n")
            self.assertEqual(A.cwd_from_jsonl(p), "/work/p")
            write(p, json.dumps({"id": "1", "instructions": "..."}) + "\n" +
                  json.dumps({"content": "<environment_context><cwd>/legacy/p</cwd></environment_context>"}) + "\n")
            self.assertEqual(A.cwd_from_jsonl(p), "/legacy/p")
            write(p, '{"cwd": "C:\\\\Users\\\\me\\\\proj", "big": "' + "x" * 50 + "\n")   # cut-off line
            self.assertEqual(A.cwd_from_jsonl(p), "C:\\Users\\me\\proj")
            write(p, json.dumps({"type": "x"}) + "\n")
            self.assertIsNone(A.cwd_from_jsonl(p))

    CODEX_CONFIG = "\n".join([
        '# my config',
        'model = "gpt-5"   # comment',
        'approval_policy = "on-request"',
        'project_doc_max_bytes = 65_536',
        'project_doc_fallback_filenames = ["CLAUDE.md", \'README.md\']',
        'model_instructions_file = \'C:\\Users\\me\\rules.md\'',
        'developer_instructions = ' + '"' * 3,
        'model = "not-a-setting"',
        '[not.a.table]',
        '"' * 3,
        'mcp_servers.dotted.command = "uvx"',
        '',
        '[features]',
        'web_search = true',
        '',
        '[mcp_servers.search]',
        'command = "/usr/local/bin/npx"',
        'args = ["-y", "search-mcp"]',
        'env = { SEARCH_KEY = "abc", "REGION" = "eu" }',
        '',
        '[mcp_servers."my server"]',
        'url = "https://example.com/mcp"',
        '',
        '[mcp_servers.multi]',
        'command = "node"',
        'args = [',
        '  "server.js",',
        ']',
        '',
        '[mcp_servers.multi.env]',
        'TOKEN = "x"',
        '',
        '[projects."/work/a b"]',
        'trust_level = "trusted"',
        '',
        '[projects.\'C:\\Users\\me\\proj\']',
        'trust_level = "untrusted"',
        '',
        '[profiles.fast]',
        'model = "gpt-5-mini"',
        '',
    ])

    def check_codex_summary(self, s):
        self.assertEqual(s["model"], "gpt-5")
        self.assertEqual(s["approval_policy"], "on-request")
        self.assertEqual(s["project_doc_max_bytes"], 65536)
        self.assertEqual(s["project_doc_fallback_filenames"], ["CLAUDE.md", "README.md"])
        self.assertEqual(s["model_instructions_file"], "C:\\Users\\me\\rules.md")
        self.assertEqual(s["inline_instructions"], ["developer_instructions"])
        self.assertEqual(s["features"], {"web_search": True})
        self.assertEqual(sorted(s["mcp_servers"]), ["dotted", "multi", "my server", "search"])
        self.assertEqual(s["mcp_servers"]["search"]["command"], "npx")
        self.assertEqual(s["mcp_servers"]["search"]["env_keys"], ["REGION", "SEARCH_KEY"])
        self.assertEqual(s["mcp_servers"]["my server"], {"url": "https://example.com/mcp"})
        self.assertEqual(s["mcp_servers"]["multi"]["env_keys"], ["TOKEN"])
        self.assertEqual(s["mcp_servers"]["dotted"], {"command": "uvx"})
        self.assertEqual(s["projects"], {"/work/a b": "trusted", "C:\\Users\\me\\proj": "untrusted"})
        self.assertEqual(s["profiles"], ["fast"])
        self.assertNotIn("not", s["keys"])
        self.assertIn("mcp_servers", s["keys"])

    def test_codex_config_summary(self):
        self.check_codex_summary(A.summarize_codex_config(self.CODEX_CONFIG))

    def test_codex_config_summary_without_tomllib(self):
        with mock.patch.dict(sys.modules, {"tomllib": None}):       # as on Python 3.8 to 3.10
            s = A.summarize_codex_config(self.CODEX_CONFIG)
        self.check_codex_summary(s)
        broken = 'model = "gpt-5"\nthis line is not toml\n[mcp_servers.a]\ncommand = "x"\n'
        self.assertEqual(A.summarize_codex_config(broken)["mcp_servers"], {"a": {"command": "x"}})

    def test_remote_kinds(self):
        for url in ("/srv/git/x.git", "../x.git", "~/x.git", "C:\\repos\\x.git", "D:/repos/x.git",
                    "file:///srv/x.git", "x.git"):
            self.assertTrue(A.remote_is_local(url), url)
        for url in ("https://github.com/a/b.git", "git@github.com:a/b.git", "ssh://git@host/a/b.git",
                    "host:a/b.git", "\\\\server\\share\\x.git", "//server/share/x.git", ""):
            self.assertFalse(A.remote_is_local(url), url)

    def test_temp_paths(self):
        self.assertTrue(A.is_temp_path(os.path.join(tempfile.gettempdir(), "x", "y")))
        self.assertFalse(A.is_temp_path(os.path.expanduser(os.path.join("~", "projects", "x"))))

    def test_windows_link_folders(self):
        class Entry(object):
            def __init__(self, attrs, tag=None, fail=False):
                self.attrs, self.tag, self.fail = attrs, tag, fail

            def stat(self, follow_symlinks=True):
                if self.fail:
                    raise OSError("denied")
                fields = {"st_file_attributes": self.attrs}
                if self.tag is not None:
                    fields["st_reparse_tag"] = self.tag
                return mock.Mock(spec=list(fields), **fields)

        audit = A.Audit.__new__(A.Audit)
        with mock.patch.object(A, "IS_WINDOWS", True):
            self.assertFalse(audit.is_link_dir(Entry(0x10)))                    # plain folder
            self.assertTrue(audit.is_link_dir(Entry(0x410, 0xA0000003)))        # junction
            self.assertTrue(audit.is_link_dir(Entry(0x410, 0xA000000C)))        # folder symlink
            self.assertFalse(audit.is_link_dir(Entry(0x410, 0x9000701A)))       # cloud-synced folder
            self.assertTrue(audit.is_link_dir(Entry(0x410)))                    # unknown kind: stay out
            self.assertTrue(audit.is_link_dir(Entry(0x10, fail=True)))
        with mock.patch.object(A, "IS_WINDOWS", False):
            self.assertFalse(audit.is_link_dir(Entry(0x410, 0xA0000003)))

    def test_paths(self):
        self.assertTrue(A.is_under(os.path.join("a", "b", "c"), os.path.join("a", "b")))
        self.assertFalse(A.is_under(os.path.join("a", "bc"), os.path.join("a", "b")))
        self.assertEqual(A.mask_email("alice@example.com"), "a***@example.com")
        self.assertIsNone(A.mask_email("not an email"))


class FullRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        cls.info = build_fixture(cls.base)
        cls.home = cls.info["home"]
        cls.out = os.path.join(cls.base, "out")
        env = {"HOME": cls.home, "USERPROFILE": cls.home,
               "APPDATA": os.path.join(cls.home, "AppData", "Roaming"),
               "LOCALAPPDATA": os.path.join(cls.home, "AppData", "Local"),
               "GIT_CONFIG_GLOBAL": cls.info["gitconfig"], "GIT_CONFIG_NOSYSTEM": "1"}
        cls.before = snapshot(cls.base, cls.out)
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env):
            for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "CODEX_SQLITE_HOME", "XDG_CONFIG_HOME",
                         "CLAUDE_CODE_PLUGIN_CACHE_DIR", "HOMEDRIVE", "HOMEPATH"):
                os.environ.pop(name, None)
            with redirect_stdout(buf):
                cls.rc = A.main(["--out", cls.out, "--label", "test box", "--no-exec"])
        cls.stdout = buf.getvalue()
        cls.after = snapshot(cls.base, cls.out)
        folders = os.listdir(cls.out)
        cls.report_dir = os.path.join(cls.out, folders[0])
        with open(os.path.join(cls.report_dir, "report.json"), encoding="utf-8") as f:
            cls.json_text = f.read()
        with open(os.path.join(cls.report_dir, "report.md"), encoding="utf-8") as f:
            cls.md_text = f.read()
        cls.data = json.loads(cls.json_text)
        cls.items = cls.data["items"]

    @classmethod
    def tearDownClass(cls):
        if os.environ.get("AI_AUDIT_KEEP_FIXTURE"):
            print("fixture kept at", cls.base)
        else:
            shutil.rmtree(cls.base, ignore_errors=True)

    # -- helpers
    def rel(self, *parts):
        return os.path.join(self.home, *parts)

    def item(self, *parts):
        want = A.norm(self.rel(*parts))
        hits = [i for i in self.items if A.norm(i["path"]) == want]
        self.assertEqual(len(hits), 1, "expected exactly one item for %s, got %d" % (want, len(hits)))
        return hits[0]

    def no_item(self, *parts):
        want = A.norm(self.rel(*parts))
        self.assertFalse([i for i in self.items if A.norm(i["path"]) == want], want)

    def body(self, it):
        if "content" in it:
            return it["content"]
        if "same_content_as" in it:
            return self.items[it["same_content_as"]]["content"]
        return None

    # -- the three promises
    def test_run_completed(self):
        self.assertEqual(self.rc, 0)
        self.assertEqual(self.data["errors"], [])
        self.assertFalse(self.data["scan"]["partial"])
        self.assertEqual(self.data["machine"]["label"], "test box")
        self.assertTrue(os.path.basename(self.report_dir).startswith("test_box-"))
        self.assertIn("Report folder:", self.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_report_is_private(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.report_dir).st_mode), 0o700)
        for name in ("report.json", "report.md"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.report_dir, name)).st_mode), 0o600)

    def test_nothing_in_the_fixture_changed(self):
        added = sorted(set(self.after) - set(self.before))
        removed = sorted(set(self.before) - set(self.after))
        changed = sorted(p for p in self.before if p in self.after and self.before[p] != self.after[p])
        self.assertEqual((added, removed, changed), ([], [], []))

    def test_no_planted_secret_in_reports(self):
        for secret in SECRETS:
            self.assertNotIn(secret, self.json_text, "in report.json: " + secret)
            self.assertNotIn(secret, self.md_text, "in report.md: " + secret)
        desk = os.path.relpath(self.info["desktop"], self.home).split(os.sep)
        expected = {(".claude", "CLAUDE.md"): 2, (".claude", "settings.json"): 3, (".codex", "config.toml"): 2,
                    (".claude", "agents", "reviewer.md"): 1,
                    ("work", "alpha", ".mcp.json"): 1, tuple(desk + ["claude_desktop_config.json"]): 1}
        for parts, n in expected.items():
            self.assertEqual(self.item(*parts)["redactions"], n, parts)
        self.assertEqual(self.data["scan"]["stats"]["redactions"], 10)
        self.assertNotIn("ghp_", json.dumps(self.item(".claude", "agents", "reviewer.md")["frontmatter"]))

    def test_credential_files_are_not_items(self):
        for i in self.items:
            name = i["name"].lower()
            self.assertNotIn(name, (".credentials.json", "auth.json", "oauth_creds.json", "id_rsa", ".env"), i["path"])

    # -- Claude Code, user level
    def test_claude_user_instructions_and_imports(self):
        it = self.item(".claude", "CLAUDE.md")
        self.assertEqual((it["tool"], it["kind"], it["scope"]), ("claude-code", "instructions", "user"))
        self.assertIn("Always answer in English", it["content"])
        self.assertIn("someone@example.com", it["content"])
        self.assertEqual([A.norm(p) for p in it["imports_resolved"]], [A.norm(self.rel("dotrules", "style.md"))])
        self.assertEqual(it["imports_missing"], ["missing/nowhere.md"])
        style = self.item("dotrules", "style.md")
        self.assertEqual(style["kind"], "imported")
        self.assertEqual(style["imported_by"], [it["id"]])
        dangling = self.data["analysis"]["dangling_imports"]
        self.assertEqual([d["missing"] for d in dangling], [["missing/nowhere.md"]])

    def test_claude_user_settings(self):
        it = self.item(".claude", "settings.json")
        s = it["summary"]
        self.assertEqual(s["permissions"], {"allow": 1, "deny": 1, "defaultMode": "acceptEdits"})
        self.assertEqual(s["hooks"], {"PreToolUse": 1})
        self.assertEqual(s["model"], "big-model")
        self.assertEqual(s["enabledPlugins"], ["doc-style@own"])
        self.assertIn("ANTHROPIC_API_KEY", s["env_keys"])
        kept = json.loads(it["content"])
        self.assertEqual(kept["env"]["MAX_THINKING_TOKENS"], "10000")
        self.assertEqual(kept["env"]["ANTHROPIC_MODEL"], "example-model-4-5-20251101")
        self.assertEqual(kept["env"]["ANTHROPIC_API_KEY"], "<redacted>")
        self.assertIn("proxy.local:8080", kept["env"]["HTTP_PROXY"])
        self.assertGreaterEqual(it["redactions"], 3)
        self.assertEqual(self.item(".claude", "settings.local.json")["kind"], "settings-local")

    def test_claude_user_extensions(self):
        self.assertEqual(self.item(".claude", "rules", "git.md")["kind"], "rules")
        self.assertEqual(self.item(".claude", "commands", "ship.md")["frontmatter"]["description"], "Ship it")
        self.assertEqual(self.item(".claude", "agents", "reviewer.md")["frontmatter"]["name"], "reviewer")
        self.assertEqual(self.item(".claude", "hooks", "guard.sh")["kind"], "hook-script")
        skill = self.item(".claude", "skills", "release-notes", "SKILL.md")
        self.assertEqual(skill["frontmatter"]["description"], "Writes the notes in two pages")
        self.assertEqual(skill["files"], ["reference.md"])
        self.no_item(".claude", "skills", ".trash", "old", "SKILL.md")

    def test_claude_plugins(self):
        own = self.item(".claude", "plugins", "cache", "own", "doc-style", "1.0.0", "skills", "doc-style", "SKILL.md")
        self.assertIn("OWN PLUGIN SKILL BODY", own["content"])
        vendor = self.item(".claude", "plugins", "cache", "claude-plugins-official", "docs", "2.0.0",
                           "skills", "docx", "SKILL.md")
        self.assertNotIn("content", vendor)
        self.assertEqual(vendor["frontmatter"]["name"], "docx")
        self.assertNotIn("VENDOR SKILL BODY", self.json_text)
        sid = "aaaa1111_bbbb2222"
        synced = self.item(".claude", "plugins", "synced", sid, "report-kit", "skills", "build-report", "SKILL.md")
        self.assertIn("SYNCED SKILL BODY", synced["content"])
        self.assertEqual(synced["origin"], "synced from claude.ai")
        cc = self.data["tools"]["claude-code"]
        rows = {r["plugin"]: r for r in cc["plugins_cached"]}
        self.assertEqual(sorted(rows), ["doc-style", "docs", "report-kit"])
        self.assertEqual((rows["docs"]["vendor"], rows["doc-style"]["vendor"]), (True, False))
        self.assertEqual(rows["doc-style"]["skills"], ["doc-style"])
        self.assertEqual((rows["report-kit"]["marketplace"], rows["report-kit"]["version"]),
                         ("claude.ai: My Uploads", "0003"))
        self.assertEqual(cc["synced_plugins"][0]["marketplaceKind"], "account_uploads")
        self.assertEqual(sorted(cc["plugins_installed"]), ["doc-style@own"])
        self.assertEqual(sorted(cc["marketplaces"]), ["claude-plugins-official", "own"])

    def test_claude_synced_skills(self):
        sid = "aaaa1111_bbbb2222"
        mine = self.item(".claude", "skills", "synced", sid, "meeting-notes", "SKILL.md")
        self.assertIn("MY SYNCED NOTES SKILL", mine["content"])
        self.assertEqual(mine["origin"], "synced from claude.ai")
        theirs = self.item(".claude", "skills", "synced", sid, "pdf", "SKILL.md")
        self.assertNotIn("content", theirs)
        self.assertEqual(theirs["frontmatter"]["name"], "pdf")
        self.assertNotIn("ANTHROPIC SYNCED BODY", self.json_text)
        rows = {r["name"]: r["source"] for r in self.data["tools"]["claude-code"]["synced_skills"]}
        self.assertEqual(rows, {"pdf": "anthropic-example", "meeting-notes": "user"})
        self.assertIn("### Synced from the claude.ai account", self.md_text)
        self.assertIn("| skill | meeting-notes | user |", self.md_text)
        self.assertNotIn("synced%s%s%spdf" % (os.sep, sid, os.sep), self.md_text)

    def test_claude_memory_and_history(self):
        mem = self.item(".claude", "projects", "-fake-proj-alpha", "memory", "MEMORY.md")
        self.assertEqual((mem["kind"], mem["scope"]), ("memory", "user-memory"))
        self.assertIn("short answers", mem["content"])
        used = {A.norm(u["path"]): u for u in self.data["used_folders"]}
        alpha = used[A.norm(self.rel("work", "alpha"))]
        self.assertEqual(alpha["tools"]["claude-code"]["sessions"], 1)
        self.assertIn("claude state file", alpha["sources"])
        self.assertEqual(self.data["tools"]["claude-code"]["sessions_total"], 4)
        self.assertIn(self.rel("work", "deleted-project"), self.data["analysis"]["history_folders_missing"])

    def test_claude_state_file(self):
        state = self.data["tools"]["claude-code"]["state_file"]
        self.assertEqual(state["account"]["email_masked"], "a***@example.com")
        self.assertEqual(state["account"]["organizationName"], "Alice Org")
        self.assertNotIn("alice@example.com", self.json_text)
        self.assertNotIn("1111-2222", self.json_text)
        self.assertEqual(state["machine_ids"], {"remoteControl.machineId": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"})
        self.assertEqual(state["mcp_servers"]["gh"]["args"], ["-y", "server-github", "--token", "<redacted>"])
        self.assertEqual(state["mcp_servers"]["gh"]["env_keys"], ["GITHUB_TOKEN"])
        self.assertEqual(state["projects"][self.rel("work", "alpha")]["allowed_tools"], 1)

    # -- Codex
    def test_codex_user(self):
        self.assertIn("Global codex rules", self.item(".codex", "AGENTS.md")["content"])
        cfg = self.item(".codex", "config.toml")
        self.assertEqual(sorted(cfg["summary"]["mcp_servers"]), ["search", "web"])
        self.assertIn("SEARCH_KEY", cfg["content"])
        self.assertIn('REGION = "eu"', cfg["content"])
        self.assertIn('model = "gpt-5"', cfg["content"])
        extra = self.item(".codex", "extra-instructions.md")
        self.assertEqual(extra["referenced_by"], "model_instructions_file")
        self.assertNotIn("content", self.item(".codex", "skills", ".system", "builtin", "SKILL.md"))
        self.assertNotIn("BUNDLED SKILL BODY", self.json_text)
        self.assertIn("MINE BODY", self.item(".codex", "skills", "mine", "SKILL.md")["content"])
        self.assertEqual(self.item(".codex", "prompts", "review.md")["kind"], "prompt")
        self.assertEqual(self.item(".codex", "rules", "default.rules")["kind"], "rules")

    def test_codex_history(self):
        cx = self.data["tools"]["codex"]
        self.assertEqual((cx["sessions_total"], cx["sessions_compressed"]), (2, 1))
        used = {A.norm(u["path"]): u for u in self.data["used_folders"]}
        beta = used[A.norm(self.rel("work", "beta"))]
        self.assertEqual(beta["tools"]["codex"]["sessions"], 1)
        self.assertEqual(sorted(beta["sources"]), ["codex config", "codex sessions"])
        gamma = used[A.norm(self.rel("work", "gamma"))]
        self.assertEqual(gamma["tools"]["codex"]["sessions"], 2)
        self.assertEqual(gamma["sources"], ["codex thread index"])

    # -- other assistants
    def test_other_assistants(self):
        self.assertEqual(self.item(".agents", "skills", "shared", "SKILL.md")["tool"], "agents-std")
        self.assertEqual(self.item(".gemini", "GEMINI.md")["tool"], "gemini")
        self.assertEqual(self.item(".cursor", "rules", "global.mdc")["frontmatter"]["alwaysApply"], "true")
        self.assertEqual(self.item(".cursor", "mcp.json")["summary"]["mcp_servers"], {"c1": {"url": "https://example.com/c1"}})
        for tool in ("claude-code", "codex", "cursor", "gemini", "agents-std", "claude-desktop"):
            self.assertTrue(self.data["tools"][tool]["present"], tool)
        self.assertFalse(self.data["tools"]["copilot"]["present"])

    def test_claude_desktop(self):
        desk = os.path.relpath(self.info["desktop"], self.home).split(os.sep)
        cfg = self.item(*(desk + ["claude_desktop_config.json"]))
        self.assertEqual(cfg["summary"]["mcp_servers"]["fs"]["env_keys"], ["SECRET_KEY"])
        skill = self.item(*(desk + ["local-agent-mode-sessions", "a", "b", "skills", "desk-skill", "SKILL.md"]))
        self.assertEqual(skill["tool"], "claude-desktop")
        self.no_item(*(desk + ["Cache", "junk", "SKILL.md"]))
        info = self.data["tools"]["claude-desktop"]
        self.assertEqual(info["extensions"], ["ant.dir.filesystem"])
        self.assertEqual(info["duplicate_copies_skipped"], 4)
        mine = [i for i in self.items if i["tool"] == "claude-desktop" and (i.get("frontmatter") or {}).get("name") == "notes-fr"]
        self.assertEqual(len(mine), 1)
        self.assertIn("French notes rules.", mine[0]["content"])
        theirs = [i for i in self.items if i["tool"] == "claude-desktop" and (i.get("frontmatter") or {}).get("name") == "docx"]
        self.assertEqual(len(theirs), 1)
        self.assertNotIn("content", theirs[0])
        self.assertNotIn("DESKTOP VENDOR BODY", self.json_text)
        self.assertIn({"name": "notes-fr", "skillId": "notes-fr", "creatorType": "user"}, info["skill_manifests"])

    # -- projects
    def test_project_alpha(self):
        a = ("work", "alpha")
        claude = self.item(*(a + ("CLAUDE.md",)))
        self.assertEqual(claude["scope"], "project")
        self.assertEqual(A.norm(claude["project"]), A.norm(self.rel(*a)))
        self.assertEqual([A.norm(p) for p in claude["imports_resolved"]], [A.norm(self.rel(*(a + ("AGENTS.md",))))])
        self.assertEqual(self.item(*(a + ("AGENTS.md",)))["tool"], "agents-md")
        self.assertEqual(self.item(*(a + (".claude", "settings.json")))["summary"]["permissions"], {"allow": 1})
        self.assertEqual(self.item(*(a + (".claude", "commands", "x.md")))["kind"], "command")
        self.assertEqual(self.item(*(a + (".claude", "skills", "s1", "SKILL.md")))["tool"], "claude-code")
        mcp = self.item(*(a + (".mcp.json",)))
        self.assertEqual(mcp["summary"]["mcp_servers"]["db"]["env_keys"], ["DB_PASSWORD"])
        self.assertEqual(A.norm(self.item(*(a + ("sub", "CLAUDE.md")))["project"]), A.norm(self.rel(*a)))
        self.no_item(*(a + ("node_modules", "pkg", "CLAUDE.md")))
        self.no_item(*(a + (".claude", "worktrees", "wt1", "CLAUDE.md")))
        self.assertEqual(self.data["analysis"]["claude_worktrees"][self.rel(*a)], 1)
        for leaked in ("DEPENDENCY COPY", "WORKTREE COPY", "VENV COPY", "TOO DEEP", "REMOVED SKILL"):
            self.assertNotIn(leaked, self.json_text)

    def project(self, *parts):
        want = A.norm(self.rel(*parts))
        hits = [p for p in self.data["analysis"]["projects"] if A.norm(p["root"]) == want]
        self.assertEqual(len(hits), 1, want)
        return hits[0]

    def test_claude_and_agents_relationship(self):
        self.assertEqual(self.project("work", "alpha")["claude_agents"], "imported")
        self.assertEqual(self.project("work", "beta")["claude_agents"], "separate")
        self.assertEqual(self.project("work", "delta")["claude_agents"], "agents-only")
        self.assertEqual(self.project("work", "utf16")["claude_agents"], "claude-only")
        if self.info["symlinks"]:
            self.assertEqual(self.project("work", "epsilon")["claude_agents"], "symlink")
            self.assertEqual(self.item("work", "epsilon", "CLAUDE.md")["symlink_to"], "AGENTS.md")
        names = self.data["analysis"]["instruction_names"]
        self.assertGreaterEqual(names["CLAUDE.md"]["files"], 5)
        self.assertIn("separate, unlinked files: 1", self.md_text)

    def test_project_beta_other_tools(self):
        b = ("work", "beta")
        self.assertEqual(self.item(*(b + (".codex", "config.toml")))["summary"]["model"], "gpt-5-codex")
        self.assertEqual(self.item(*(b + (".github", "copilot-instructions.md")))["tool"], "copilot")
        self.assertEqual(self.item(*(b + (".cursor", "rules", "a.mdc")))["tool"], "cursor")
        self.assertEqual(self.item(*(b + (".cursorrules",)))["tool"], "cursor")
        self.no_item(*(b + (".github", "workflows", "ci.yml")))
        self.assertEqual(sorted(self.project(*b)["tools"]), ["agents-md", "claude-code", "codex", "copilot", "cursor"])

    def test_plugin_source_project(self):
        s = ("work", "plugin-src")
        self.assertEqual(self.item(*(s + (".claude-plugin", "plugin.json")))["summary"]["name"], "report-kit-source")
        self.assertEqual(self.item(*(s + (".claude-plugin", "marketplace.json")))["summary"]["plugins"],
                         ["report-kit-source"])
        self.assertEqual(self.item(*(s + ("skills", "a", "SKILL.md")))["kind"], "skill")
        self.assertEqual(self.item(*(s + ("commands", "c.md")))["kind"], "command")
        self.assertEqual(self.item(*(s + ("agents", "ag.md")))["kind"], "agent")
        self.assertEqual(self.item(*(s + ("hooks", "hooks.json")))["kind"], "hooks")

    def test_encodings_limits_and_pruning(self):
        u = self.item("work", "utf16", "CLAUDE.md")
        self.assertEqual(u["encoding"], "utf-16")
        self.assertIn(PERSIAN, u["content"])
        self.assertIn(PERSIAN, self.json_text)                    # stored readable, not escaped
        self.no_item("work", "venvproj", ".venv", "CLAUDE.md")
        self.assertGreaterEqual(self.data["scan"]["stats"]["depth_limited"], 1)
        big = self.data["analysis"]["agents_md_over_codex_limit"]
        self.assertEqual([A.norm(b["path"]) for b in big], [A.norm(self.rel("work", "delta", "AGENTS.md"))])
        self.assertEqual(self.data["analysis"]["codex_project_doc_max_bytes"], 32768)

    def test_links_are_not_followed(self):
        if not self.info["symlinks"]:
            self.skipTest("symbolic links are not available here")
        self.assertFalse([i for i in self.items if os.sep + "linked" + os.sep in i["path"]])
        self.assertGreaterEqual(self.data["scan"]["stats"]["dir_links_skipped"], 1)
        broken = self.item("work", "delta", "CLAUDE.md")
        self.assertIn("broken link", broken["error"])

    def test_junctions_are_not_followed(self):
        if not self.info["junction"]:
            self.skipTest("no directory junction in this fixture")
        self.assertFalse([i for i in self.items if os.sep + "junc" + os.sep in i["path"]])

    # -- folders outside git, roots from history
    def test_folders_not_in_git(self):
        rows = {A.norm(r["path"]): r for r in self.data["analysis"]["folders_not_in_git"]}
        loose = rows[A.norm(self.rel("loose-notes"))]
        self.assertEqual((loose["files"], loose["bytes"]), (2, 14))
        self.assertIn("| ~%sloose-notes | claude-code | 2 files, 14 bytes |" % os.sep, self.md_text)
        self.assertIn("claude-code", loose["used_by"])
        self.assertIn(A.norm(self.rel("work", "delta")), rows)
        self.assertNotIn(A.norm(self.rel("work", "alpha")), rows)
        self.assertNotIn(A.norm(self.rel("work", "alpha", "sub")), rows)

    def test_roots_from_history(self):
        roots = [A.norm(r) for r in self.data["scan"]["roots"]]
        self.assertEqual(roots, [A.norm(self.home), A.norm(self.info["outside"])])
        hits = [i for i in self.items if A.norm(i["path"]) == A.norm(os.path.join(self.info["outside"], "projC", "AGENTS.md"))]
        self.assertEqual(len(hits), 1)
        self.assertTrue(any("Added scan root" in n for n in self.data["notes"]))

    # -- git
    def repo(self, *parts):
        want = A.norm(self.rel(*parts))
        hits = [r for r in self.data["repos"] if A.norm(r["path"]) == want]
        self.assertEqual(len(hits), 1, want)
        return hits[0]

    def test_repositories_found(self):
        found = {A.norm(r["path"]) for r in self.data["repos"]}
        for parts in (("work", "alpha"), ("work", "beta"), ("work", "gamma"), ("work", "epsilon"),
                      ("remotes", "alpha.git")):
            self.assertIn(A.norm(self.rel(*parts)), found)
        self.assertEqual(self.repo("remotes", "alpha.git")["kind"], "bare")
        self.assertEqual(self.repo("work", "gamma")["remotes"], {"origin": "https://<redacted>@example.com/x.git"})

    @unittest.skipUnless(GIT, "git is not installed")
    def test_repository_state(self):
        alpha = self.repo("work", "alpha")
        for flag in ("UNPUSHED", "DIRTY", "UNTRACKED", "STASH", "LOCAL_REMOTE"):
            self.assertIn(flag, alpha["flags"])
        self.assertEqual(alpha["unpushed_commits"], 1)
        self.assertEqual((alpha["branch"], alpha["upstream"], alpha["ahead"], alpha["behind"]),
                         ("main", "origin/main", 1, 0))
        self.assertEqual(alpha["dirty"]["modified"], 1)
        self.assertGreaterEqual(alpha["dirty"]["untracked"], 1)
        self.assertEqual(alpha["stashes"], 1)
        self.assertEqual(alpha["user_email_masked"], "t***@example.com")
        beta = self.repo("work", "beta")
        self.assertIn("NO_REMOTE", beta["flags"])
        self.assertEqual(beta["local_only_commits"], 1)
        self.assertIn("NO_COMMITS", self.repo("work", "gamma")["flags"])
        attention = [A.norm(p) for p in self.data["analysis"]["repos_attention"]]
        self.assertEqual(attention[0], A.norm(self.rel("work", "alpha")))            # most serious first
        self.assertEqual(attention[-1], A.norm(self.rel("work", "gamma")))           # empty but for one file
        self.assertNotIn("LOCAL_REMOTE", self.repo("work", "gamma")["flags"])
        self.assertEqual(self.data["machine"]["git_identity"], {"user.name": "Test User", "user.email": "t***@example.com"})

    @unittest.skipIf(GIT, "only without git")
    def test_repositories_without_git(self):
        alpha = self.repo("work", "alpha")
        self.assertIn("GIT_ERROR", alpha["flags"])
        self.assertEqual(alpha["branch"], "main")
        self.assertEqual(list(alpha["remotes"]), ["origin"])

    # -- the summary
    def test_markdown_summary(self):
        for heading in ("# AI configuration audit: test box", "## 1. Needs attention", "## 2. Assistants found",
                        "## 3. User-level files", "## 4. Instruction files by project", "## 5. Git repositories",
                        "## 6. Scan details"):
            self.assertIn(heading, self.md_text)
        self.assertIn("~%swork%salpha" % (os.sep, os.sep), self.md_text)
        self.assertIn("a***@example.com", self.md_text)
        self.assertNotIn("could not be rendered", self.md_text)


class CommandLineTests(unittest.TestCase):
    def test_help_and_version(self):
        here = os.path.dirname(os.path.abspath(__file__))
        script = os.path.join(here, "ai_audit.py")
        out = subprocess.run([sys.executable, script, "--version"], stdout=subprocess.PIPE, check=True)
        self.assertIn(A.VERSION.encode(), out.stdout)
        out = subprocess.run([sys.executable, script, "--help"], stdout=subprocess.PIPE, check=True)
        self.assertIn(b"--all-drives", out.stdout)

    def test_time_limit_gives_partial_report(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        try:
            home = os.path.join(base, "home")
            write(os.path.join(home, "p", "CLAUDE.md"), "x\n")
            env = {"HOME": home, "USERPROFILE": home, "APPDATA": os.path.join(home, "r"),
                   "LOCALAPPDATA": os.path.join(home, "l")}
            buf = io.StringIO()
            with mock.patch.dict(os.environ, env), redirect_stdout(buf):
                for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "HOMEDRIVE", "HOMEPATH"):
                    os.environ.pop(name, None)
                rc = A.main(["--out", os.path.join(base, "out"), "--max-minutes", "0", "--no-exec", "--no-git",
                             "--quiet"])
            self.assertEqual(rc, 0)
            self.assertIn("INCOMPLETE", buf.getvalue())
            folder = os.path.join(base, "out", os.listdir(os.path.join(base, "out"))[0])
            with open(os.path.join(folder, "report.json"), encoding="utf-8") as f:
                data = json.load(f)
            self.assertTrue(data["scan"]["partial"])
            self.assertTrue(any("Time limit" in n for n in data["notes"]))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def run_in(self, base, extra, patch=None, out=None):
        out = out or os.path.join(base, "out")
        home = os.path.join(base, "home")
        os.makedirs(home, exist_ok=True)
        env = {"HOME": home, "USERPROFILE": home, "APPDATA": os.path.join(home, "r"),
               "LOCALAPPDATA": os.path.join(home, "l")}
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), redirect_stdout(buf):
            for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "HOMEDRIVE", "HOMEPATH"):
                os.environ.pop(name, None)
            if patch:
                with patch:
                    rc = A.main(["--out", out, "--no-exec", "--quiet"] + extra)
            else:
                rc = A.main(["--out", out, "--no-exec", "--quiet"] + extra)
        folder = os.path.join(out, os.listdir(out)[0])
        with open(os.path.join(folder, "report.json"), encoding="utf-8") as f:
            return rc, buf.getvalue(), json.load(f)

    def test_interrupt_still_writes_a_report(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        try:
            write(os.path.join(base, "home", ".claude", "CLAUDE.md"), "rules\n")
            stop = mock.patch.object(A.Audit, "scan_roots", side_effect=KeyboardInterrupt)
            rc, out, data = self.run_in(base, ["--no-git"], stop)
            self.assertEqual(rc, 0)
            self.assertIn("INCOMPLETE", out)
            self.assertTrue(data["scan"]["partial"] and data["scan"]["interrupted"])
            self.assertEqual(len(data["items"]), 1)
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_network_mounts(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        try:
            home = os.path.join(base, "home")
            write(os.path.join(home, "local", "CLAUDE.md"), "local\n")
            write(os.path.join(home, "nas", "proj", "CLAUDE.md"), "on the network\n")
            share = os.path.join(base, "share")
            write(os.path.join(share, "p", "CLAUDE.md"), "asked for\n")
            real = A.Audit.collect_machine

            def fake(audit):
                real(audit)
                audit.mounts[A.norm(os.path.join(home, "nas"))] = "nfs4"
                audit.mounts[A.norm(share)] = "cifs"
            rc, out, data = self.run_in(base, ["--no-git", "--root", share],
                                        mock.patch.object(A.Audit, "collect_machine", fake))
            names = sorted(os.path.relpath(i["path"], base) for i in data["items"])
            self.assertEqual(names, [os.path.join("home", "local", "CLAUDE.md"), os.path.join("share", "p", "CLAUDE.md")])
            self.assertEqual([m["fstype"] for m in data["scan"]["skipped_network_mounts"]], ["nfs4"])
            self.assertTrue(any("network file system (cifs)" in n for n in data["notes"]))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    @unittest.skipUnless(GIT and hasattr(os, "geteuid") and os.geteuid() == 0, "needs git and root")
    def test_repository_of_another_user(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        try:
            repo = os.path.join(base, "home", "usb", "proj")
            os.makedirs(repo)
            git(repo, "init", "-q")
            git(repo, "remote", "add", "origin", "https://example.com/a/b.git")
            for d, dirs, files in os.walk(os.path.join(base, "home", "usb")):
                for n in [d] + [os.path.join(d, f) for f in files]:
                    os.chown(n, 65534, 65534)
            rc, out, data = self.run_in(base, [])
            r = data["repos"][0]
            self.assertIn("GIT_ERROR", r["flags"])
            self.assertIn("dubious ownership", r["git_error"])
            self.assertEqual(r["remotes"], {"origin": "https://example.com/a/b.git"})     # read from .git/config
            self.assertTrue(any("safe.directory" in n for n in data["notes"]))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_home_folder_that_is_a_repository(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        try:
            home = os.path.join(base, "home")
            fake_repo(home, "https://example.com/me/dotfiles.git")
            write(os.path.join(home, "notes", "CLAUDE.md"), "notes rules\n")
            fake_repo(os.path.join(home, "code", "app"), "https://example.com/me/app.git")
            write(os.path.join(home, "code", "app", "AGENTS.md"), "app rules\n")
            rc, out, data = self.run_in(base, ["--no-git"], out=os.path.join(home, "ai-audit-reports"))
            self.assertIn("WARNING: the report folder is inside a git repository", out)
            self.assertFalse([i for i in data["items"] if "ai-audit-reports" in i["path"]])
            loose = [A.norm(r["path"]) for r in data["analysis"]["folders_not_in_git"]]
            self.assertEqual(loose, [A.norm(os.path.join(home, "notes"))])
            in_git = {os.path.basename(p["root"]): p["in_git"] for p in data["analysis"]["projects"]}
            self.assertEqual(in_git, {"notes": False, "app": True})
            self.assertTrue(any("home folder is itself a git repository" in n for n in data["notes"]))
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_no_content_option(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ai-audit-test-"))
        try:
            home = os.path.join(base, "home")
            write(os.path.join(home, ".claude", "CLAUDE.md"), "PRIVATE RULE TEXT\n@AGENTS.md\n")
            env = {"HOME": home, "USERPROFILE": home, "APPDATA": os.path.join(home, "r"),
                   "LOCALAPPDATA": os.path.join(home, "l")}
            with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()):
                for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "HOMEDRIVE", "HOMEPATH"):
                    os.environ.pop(name, None)
                A.main(["--out", os.path.join(base, "out"), "--no-content", "--no-exec", "--no-git", "--quiet"])
            folder = os.path.join(base, "out", os.listdir(os.path.join(base, "out"))[0])
            with open(os.path.join(folder, "report.json"), encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn("PRIVATE RULE TEXT", text)
            data = json.loads(text)
            self.assertEqual(len(data["items"]), 1)
            self.assertEqual(len(data["items"][0]["sha256"]), 64)
            self.assertEqual(data["items"][0]["imports_missing"], ["AGENTS.md"])
        finally:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
