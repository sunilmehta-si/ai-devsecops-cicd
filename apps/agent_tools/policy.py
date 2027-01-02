"""Deny-by-default permission policy for agent tool calls."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import urlparse


# urlparse drops tabs, line breaks and what precedes the scheme, so with these the URL it judges is not the one opened.
UNREAD_IN_URL = re.compile(r"^ |[\x00-\x1f\x7f]")

# Names protected by how they start (.env.production, id_rsa_old) or end: private keys and key stores, and Terraform's state,
# which has every password it set in plain text. In lower case. scripts/check_secrets.py forbids the same files in git.
PROTECTED_STARTS = (".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
PROTECTED_ENDS = (".kubeconfig", ".pem", ".key", ".p12", ".pfx", ".jks", ".tfstate")


class PolicyDenied(PermissionError):
    """Raised when a tool call violates policy."""


@dataclass(frozen=True)
class ToolPolicy:
    workspace: str = "/workspace"
    allowed_tools: frozenset[str] = frozenset({"read_file", "http_get"})
    approval_required: frozenset[str] = frozenset({"write_file"})
    allowed_hosts: frozenset[str] = frozenset({"api.github.com"})
    # Files and directories that hold credentials: SSH keys of every type (and the whole .ssh directory), GnuPG,
    # netrc, Docker's registry logins (.docker/config.json), npm and PyPI upload tokens, cloud and cluster logins
    # (a kubeconfig is any file kubectl is pointed at, so *.kubeconfig is blocked too), git's plain-text password store.
    blocked_names: tuple[str, ...] = field(default=(
        ".env", "credentials", ".aws", ".kube", ".git", ".ssh", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
        "id_ecdsa_sk", "id_ed25519_sk", ".gnupg", ".netrc", ".docker", ".npmrc", ".pypirc",
        "credentials.json", "kubeconfig", ".git-credentials",
    ))

    def check_tool(self, tool: str, approved: bool = False) -> None:
        if tool in self.approval_required:
            if approved is not True:  # "false", "no" and {"approved": false} are true values, and not an approval
                raise PolicyDenied(f"{tool} requires human approval")
            return
        if tool not in self.allowed_tools:
            raise PolicyDenied(f"tool {tool!r} is not allowed")

    def resolve_path(self, requested: str) -> str:
        if "\x00" in requested:
            raise PolicyDenied("invalid path")
        root = PurePosixPath(self.workspace)
        # A backslash separates directories on Windows, so "docs\\..\\.env" must resolve like "docs/../.env".
        candidate = PurePosixPath(requested.replace("\\", "/"))
        parts: list[str] = []
        for part in (candidate if candidate.is_absolute() else root / candidate).parts[1:]:
            if part == "..":
                if parts:
                    parts.pop()
            elif part != ".":
                parts.append(part)
        resolved = PurePosixPath("/", *parts)
        if resolved != root and root not in resolved.parents:
            raise PolicyDenied("path escapes the workspace")
        # macOS and Windows file systems ignore case by default, so ".ENV" opens ".env". APFS compares names case-folded,
        # so a long s (U+017F) is an "s" to it, which lower() leaves alone. Windows also drops trailing
        # dots and spaces from a name, and "name::$DATA" opens the file's main stream, so "id_rsa." and
        # ".git::$INDEX_ALLOCATION" name protected files too.
        blocked = {name.casefold() for name in self.blocked_names}
        names = [part.split(":", 1)[0].rstrip(". ").casefold() or part for part in resolved.parts]
        if any(name in blocked or name.startswith(PROTECTED_STARTS) or name.endswith(PROTECTED_ENDS) or ".tfstate." in name
               for name in names):
            raise PolicyDenied("path targets a protected file")
        return str(resolved)

    def check_url(self, url: str) -> None:
        if UNREAD_IN_URL.search(url):
            raise PolicyDenied("invalid URL")
        try:
            parsed = urlparse(url)
        except ValueError:  # an unclosed "[" of an IPv6 address, or characters that normalise to "/" or "@"
            raise PolicyDenied("invalid URL") from None
        if parsed.scheme != "https":
            raise PolicyDenied("only https is allowed")
        if parsed.username or parsed.password:
            raise PolicyDenied("credentials in URLs are not allowed")
        if parsed.hostname not in self.allowed_hosts:
            raise PolicyDenied(f"host {parsed.hostname!r} is not allowlisted")
        try:
            port = parsed.port
        except ValueError:
            raise PolicyDenied("invalid port") from None
        if port not in (None, 443):  # an allowlisted name says nothing about other services on that machine
            raise PolicyDenied(f"port {port} is not allowed")
