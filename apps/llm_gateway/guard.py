"""Request validation and output redaction for the sample LLM gateway."""
from __future__ import annotations

import re
from typing import Any

MAX_MESSAGES = 32
MAX_CHARS_PER_MESSAGE = 4000
ALLOWED_ROLES = {"system", "user", "assistant"}
# Every control character except tab and the line breaks (\n, \r and U+0085). U+0080-U+009F are controls as much as
# those below space: U+009B alone starts a terminal escape sequence, as ESC [ does.
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]")
# Characters a reader does not see but a model reads. Unicode tag characters (U+E0000-U+E007F) mirror ASCII, so
# whole instructions can be hidden in them ("ASCII smuggling"); bidirectional overrides make text display in a
# different order than it is read; zero-width spaces and soft hyphens split words that a filter would match, and so do
# the format characters Unicode has given up (U+206A-U+206F) or keeps for annotations (U+FFF9-U+FFFB). Marks of direction
# and the combining grapheme joiner show nothing either, nor does what Unicode reserves for more such characters (U+2065,
# U+FFF0-U+FFF8 and what follows the tag characters, up to U+E0FFF). Zero-width joiner and
# non-joiner are kept: Indic and Persian scripts and emoji sequences need them. Variation selectors, below, are drawn no
# more than these, and there are 256, one for each byte, so a run of them after any letter spells out a text. One is kept
# right after a character, whose form it chooses in emoji and in Chinese and Japanese; every other one is removed.
INVISIBLE_CHARS = re.compile("[\u00ad\u034f\u061c\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff0-\ufffb"
                             "\U000e0000-\U000e00ff\U000e01f0-\U000e0fff]")
VARIATION_SELECTORS = "\ufe00-\ufe0f\U000e0100-\U000e01ef"
EXTRA_SELECTORS = re.compile(rf"(?<![^\s\u200c\u200d{VARIATION_SELECTORS}])[{VARIATION_SELECTORS}]")

# Output redaction: credentials must never leave the gateway, even if a model emits one. A key starts where no ASCII letter
# or digit comes before it. Not at a \b: Chinese and Japanese put no space before the key and their characters are word
# characters, and so is the _ of Markdown's _key_. It also starts right after a character written as an escape, whose last
# letter or digit is not part of the word: \n, \r and \t where a model prints JSON or code, \u003d there and %3D in a URL.
START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"
END = r"(?![A-Za-z0-9])"
OUTPUT_SECRETS = [
    re.compile(START + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + END),
    re.compile(START + r"gh[pousr]_[A-Za-z0-9]{36,}" + END),
    re.compile(START + r"github_pat_[A-Za-z0-9_]{80,}" + END),  # GitHub fine-grained personal access token
    re.compile(START + r"xox[abprs]-[A-Za-z0-9-]{10,}"),  # Slack bot, user and other workspace tokens
    re.compile(START + r"xoxo-[0-9]+-[0-9]+-[A-Za-z0-9-]+"),  # and a legacy one; xoxo- alone is also hugs and kisses
    re.compile(START + r"xapp-[0-9]-[A-Za-z0-9]+-[0-9]+-[A-Za-z0-9]+"),  # Slack app-level token
    re.compile(START + r"AIza[0-9A-Za-z_\-]{35}"),  # Google API key
    re.compile(START + r"hf_[A-Za-z0-9]{34,}" + END),  # Hugging Face access token
    re.compile(START + r"[rs]k_live_[0-9A-Za-z]{24,}" + END),  # Stripe live secret and restricted keys
    re.compile(START + r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}" + END),
    # The whole block, not just its first line: the key is the base64 between BEGIN and END. Any kind (RSA, EC, DSA,
    # OPENSSH, ENCRYPTED, PGP ... KEY BLOCK); a block cut off before its END is redacted to the end of the text.
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
               re.DOTALL),
]
REDACTION = "[REDACTED]"


class ValidationError(ValueError):
    """Raised when a chat request does not meet the gateway contract."""


def validate_chat_request(payload: Any) -> list[dict[str, str]]:
    if not isinstance(payload, dict):
        raise ValidationError("body must be a JSON object")
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise ValidationError("messages must be a non-empty list")
    if len(messages) > MAX_MESSAGES:
        raise ValidationError(f"at most {MAX_MESSAGES} messages are allowed")
    clean = []
    for item in messages:
        if not isinstance(item, dict):
            raise ValidationError("each message must be an object")
        role, content = item.get("role"), item.get("content")
        if not isinstance(role, str) or role not in ALLOWED_ROLES:  # a list or object cannot be looked up in a set
            raise ValidationError("unsupported role")
        if not isinstance(content, str):
            raise ValidationError("content must be a non-empty string")
        if len(content) > MAX_CHARS_PER_MESSAGE:
            raise ValidationError("message too long")
        visible = EXTRA_SELECTORS.sub("", INVISIBLE_CHARS.sub("", CONTROL_CHARS.sub("", content)))
        # Checked after stripping: a message of only hidden characters would otherwise reach the model empty.
        # The joiners that are kept join nothing in a message without a letter.
        if not visible.replace("\u200c", "").replace("\u200d", "").strip():
            raise ValidationError("content must be a non-empty string")
        clean.append({"role": role, "content": visible})
    return clean


def redact_output(text: str) -> str:
    for pattern in OUTPUT_SECRETS:
        text = pattern.sub(REDACTION, text)
    return text
