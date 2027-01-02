#!/usr/bin/env python3
"""Dependency-free secret scanner used locally, in the pre-commit hook and in CI.

Modes:
  --staged   scan lines added to the git index (pre-commit hook)
  --all      scan every tracked file in the working tree
  --history  scan every line ever added in any commit

Exit code 1 when a finding exists. Add the marker ``secret-scan:allow`` to a line
that is a deliberate, harmless fixture.
"""
from __future__ import annotations

import argparse
import codecs
import fnmatch
import os
import re
import subprocess
import sys
from dataclasses import dataclass

ALLOW_MARKER = "secret-scan:allow"

# Where a token starts and ends, as in apps/llm_gateway/guard.py. Not at a \b: _ and the letters of Chinese and Japanese are
# word characters, and so is the last one of an escape before the token: \n, \r and \t in a notebook or a JSON log, \u003d
# there and %3D in a URL.
START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"
END = r"(?![A-Za-z0-9])"

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key-id", re.compile(START + r"(AKIA|ASIA)[0-9A-Z]{16}" + END)),
    ("github-token", re.compile(START + r"gh[pousr]_[A-Za-z0-9]{36,}" + END)),
    ("github-fine-grained-token", re.compile(START + r"github_pat_[A-Za-z0-9_]{50,}" + END)),
    # Hugs and kisses are written xoxo- too, so that one needs the numbers that follow it in a token.
    ("slack-token", re.compile(START + r"(?:xox[abprs]-[A-Za-z0-9-]{10,}|xoxo-[0-9]+-[0-9]+-[A-Za-z0-9-]+"
                               r"|xapp-[0-9]-[A-Za-z0-9]+-[0-9]+-[A-Za-z0-9]+)" + END)),
    # Not \b at the end: the last character may be "-", and after a hyphen a quote or a space is no word boundary.
    ("google-api-key", re.compile(START + r"AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")),
    ("anthropic-api-key", re.compile(START + r"sk-ant-[A-Za-z0-9_\-]{20,}" + END)),
    ("openai-api-key", re.compile(START + r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}" + END)),
    ("stripe-live-key", re.compile(START + r"[sr]k_live_[A-Za-z0-9]{16,}" + END)),
    ("huggingface-token", re.compile(START + r"hf_[A-Za-z0-9]{30,}" + END)),
    # Any kind: RSA, EC, DSA, OPENSSH, PGP, and PKCS#8's ENCRYPTED PRIVATE KEY, which the passphrase does not make safe.
    ("private-key-block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("jwt", re.compile(START + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" + END)),
    (
        # The search starts at the word itself, and the rest of the name is bounded. With "[a-z0-9_.-]*" on both sides
        # every character of a long run of name characters (base64, hex, a minified bundle) was tried as the start of a
        # name and read to the end of the run: 40 KB on one line took 20 seconds, 1 MB hours.
        "hardcoded-credential",
        re.compile(
            # A tokenizer (tokenization, tokeniser) is not a token: its name is in every model's configuration.
            r"(?i)(?P<name>(?:password|passwd|secret|token(?!i[sz])|api[_-]?key|access[_-]?key)[a-z0-9_.-]{0,64})"
            # The name may be in quotes of its own, as a JSON or dictionary key and as a subscript: "password": "..."
            # and env["API_TOKEN"] = "..." end the name with a quote, or a quote and a bracket, before the : or =.
            r"(?P<quoted>['\"]?)\]?"
            # Between the name and the value: a declared type (key: str = "...", token: &str = "..."), then = or :,
            # Go's := or the => of a PHP or Ruby map.
            r"(?:\s*:\s*&?[a-z_][\w.<>\[\], |?]{0,40}?)?\s*(?::=|=>|[:=])\s*['\"](?P<value>[^'\"\s]{12,})['\"]"
        ),
    ),
    (
        # Without quotes, only a line that is nothing but NAME=value: a properties or env file, an item of a compose
        # list, a Dockerfile's ENV, a shell export. The value holds a letter and a digit and does not start like a path;
        # a call, a reference or a comma makes it code.
        "hardcoded-credential",
        re.compile(
            r"^\s*(?:-\s+['\"]?|export\s+|ENV\s+|ARG\s+)?"
            r"(?P<name>[A-Za-z0-9_.-]*(?i:password|passwd|secret|token|api[._-]?key|access[._-]?key)(?i:[._-]?key)?)"
            r"(?P<quoted>)=(?=\S*[0-9])(?=\S*[A-Za-z])(?P<value>[A-Za-z0-9+_][A-Za-z0-9+/_=.!@#%^&*-]{11,})['\"]?\s*$"
        ),
    ),
]

PLACEHOLDER = re.compile(r"(?i)(example|changeme|replace[_-]|placeholder|dummy|your[_-]|<[^>]+>|\$\{|\$\(|x{4,}|\*{4,}|redacted)")
# Under a name in quotes the value is often the name of something else: "token_type": "access_token" in every OAuth
# answer, "secret_name": "gateway-api-key". Lower-case words joined by _ or - are taken for such a name there.
WORDS = re.compile(r"[a-z]+(?:[_-][a-z]+)+")
# A name whose last word is one of these holds where the credential is, or what it is called: password_file, secretName.
ABOUT = re.compile(r"(?:[_.-](?i:file|path|dir|name|type|header)|(?:File|Path|Dir|Name|Type|Header))$")
ADDRESS = re.compile(r"(?:[_.-](?i:url|uri|endpoint)|(?:U[Rr][Ll]|U[Rr][Ii]|Endpoint))$")
# An address with a login, a query or a long run of letters and digits may carry the credential in it.
PLAIN_URL = re.compile(r"https?://(?!.*[A-Za-z0-9]{20})[^@?]+")

FORBIDDEN_FILES = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*",
    "*.tfstate", "*.tfstate.*", "kubeconfig", "*.kubeconfig", "credentials.json", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials",
]
FORBIDDEN_ALLOW = {".env.example"}


@dataclass(frozen=True)
class Finding:
    rule: str
    where: str
    line: str

    def render(self) -> str:
        # Never echo the offending line: a CI log must not become a second leak.
        return f"  [{self.rule}] {self.where}"


def scan_line(line: str) -> list[str]:
    line = line.replace("\0", "")  # UTF-16, which PowerShell writes, puts a NUL beside every ASCII letter
    line = line.lstrip("\ufeff\ufffd")  # a byte order mark, or UTF-16's, which is not UTF-8 and was replaced
    if ALLOW_MARKER in line:
        return []
    hits = []
    for name, pattern in RULES:
        # Every match: a placeholder early in the line says nothing about a credential after it. The search goes on from
        # the end of the name, not of the match: in {secretName: tls, password: "..."} what looks like the first name's
        # type is a setting and the name of the next.
        match = pattern.search(line)
        while match and name == "hardcoded-credential" and harmless(match):
            match = pattern.search(line, match.end("name"))
        if match:
            hits.append(name)
    return hits


def harmless(match: re.Match[str]) -> bool:
    """Whether what the hardcoded-credential rule matched is a placeholder or a reference, not a credential."""
    name, value = match.group("name"), match.group("value")
    return bool(PLACEHOLDER.search(value) or (match.group("quoted") and WORDS.fullmatch(value))
                or ABOUT.search(name) or (ADDRESS.search(name) and PLAIN_URL.fullmatch(value)))


def forbidden_name(path: str) -> bool:
    # In lower case: fnmatch.fnmatch ignores case only on Windows, so elsewhere Server.PEM and .ENV were let through.
    base = path.rsplit("/", 1)[-1].lower()
    if base in FORBIDDEN_ALLOW:
        return False
    return any(fnmatch.fnmatchcase(base, pat) for pat in FORBIDDEN_FILES)


# Set for every call, over the user's own settings. quotePath: git otherwise prints a name outside ASCII as
# "cl\303\251.pem", quotes included, which is no file. Set by the user, the others leave out what is not below the
# current directory, and all of the first commit, or print what git finds of a signature before the first file's name.
SETTINGS = ("core.quotePath=false", "diff.relative=false", "log.showRoot=true", "log.showSignature=false")


def git(*args: str) -> str:
    options = [part for setting in SETTINGS for part in ("-c", setting)]
    # Decoded here, not by subprocess, whose text mode turns a carriage return inside a line into a line end.
    out = subprocess.run(["git", *options, *args], check=True, capture_output=True).stdout
    return out.decode("utf-8", "replace")


def names(*args: str) -> list[str]:
    """The file names a git command lists; with -z they are separated by NUL and never quoted, whatever they hold."""
    return [name for name in git(*args, "-z").split("\0") if name]


# Diffs as the parser below reads them, whatever the user's git is set to: an external diff tool prints no diff at all,
# and git leaves out the lines of a file it takes for binary, by its content or by a "-diff" attribute.
DIFF = ("-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--src-prefix=a/", "--dst-prefix=b/")


def file_name(header: str) -> str:
    """The name in a "+++ b/name" line. git ends one that holds a space with a tab, and puts one that holds a quote, a
    backslash or a control character in quotes, with C's escapes, whatever core.quotePath says."""
    header = header.rstrip("\t")
    if header.startswith('"'):
        header = codecs.escape_decode(header[1:-1].encode())[0].decode("utf-8", "replace")
    return header[2:]


def added_lines(diff: str) -> list[tuple[str, str]]:
    """The lines a diff adds, with their file. Between a hunk's "@@" and the next file's "diff " every line is content, so
    an added line that itself starts with "++" (it shows as "+++...") is scanned and not taken for a file header.
    A merge commit is shown against all its parents at once, "@@@" for two, and each has a column of its own: "++" is a
    line that neither parent has. The line counts are not used: with -U0 git gets them wrong in a merge."""
    current, out = "?", []
    columns = 0  # outside a hunk
    for raw in diff.split("\n"):  # not splitlines(), which also ends a line at a form feed or U+2028 inside it
        if raw.startswith("diff "):
            columns = 0
        elif raw.startswith("@@"):
            columns = len(raw) - len(raw.lstrip("@")) - 1
        elif columns:
            if raw.startswith("+" * columns):
                out.append((current, raw[columns:]))
        elif raw.startswith(("+++ b/", '+++ "b/')):
            current = file_name(raw[4:])
        elif raw.startswith("+") and not raw.startswith("+++"):
            out.append((current, raw[1:]))
    return out


def scan_added(diff: str, label: str = "") -> list[Finding]:
    findings = []
    for path, line in added_lines(diff):
        for rule in scan_line(line):
            findings.append(Finding(rule, f"{label}{path}", line))
    return findings


def run_staged() -> list[Finding]:
    findings = [Finding("forbidden-file", p, p) for p in names("diff", "--cached", "--name-only", "--diff-filter=ACMR") if forbidden_name(p)]
    return findings + scan_added(git("diff", "--cached", *DIFF))


def run_all() -> list[Finding]:
    findings = []
    root = git("rev-parse", "--show-toplevel").rstrip("\n")
    for path in names("-C", root, "ls-files"):  # from the top: git lists only what is below the directory it runs in
        if forbidden_name(path):
            findings.append(Finding("forbidden-file", path, path))
        file = os.path.join(root, path)
        if os.path.islink(file):  # git stores where it points; the file there may be in no repository, or be scanned itself
            findings += [Finding(r, f"{path}:1", path) for r in scan_line(os.readlink(file))]
            continue
        try:
            # One byte that is not UTF-8 (a latin-1 accent) must not hide the rest of the file, as it does not in a diff.
            with open(file, encoding="utf-8", errors="replace") as handle:
                for number, line in enumerate(handle, 1):
                    findings += [Finding(r, f"{path}:{number}", line) for r in scan_line(line)]
        except (IsADirectoryError, FileNotFoundError):
            continue
    return findings


def run_history() -> list[Finding]:
    findings = []
    for commit in git("rev-list", "--all").split():
        short = commit[:8]
        for path in names("show", "--name-only", "--format=", commit):
            if forbidden_name(path):
                findings.append(Finding("forbidden-file", f"{short}:{path}", path))
        findings += scan_added(git("show", *DIFF, "--format=", commit), f"{short}:")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--all", action="store_true")
    mode.add_argument("--history", action="store_true")
    args = parser.parse_args(argv)
    findings = run_staged() if args.staged else run_all() if args.all else run_history()
    if findings:
        print(f"Secret scan FAILED: {len(findings)} finding(s)", file=sys.stderr)
        for finding in findings:
            print(finding.render(), file=sys.stderr)
        return 1
    print("Secret scan passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
