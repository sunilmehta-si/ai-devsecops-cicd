"""Pin a hash-locked requirements file to the versions an overrides file names, with their hashes from PyPI.

pip-compile resolves what a tool's own pins allow; when a tool pins a dependency to a version with a security
advisory and no release of the tool allows the fix, the fix goes in an overrides file and this script writes it into
the lock. The lock is then installed with --no-deps, so pip keeps the overridden versions.
An override older than what the lock already has is refused: the tool allows a newer version by then, and the override
would bring the advisory back.

    python3 scripts/override_lock.py .github/requirements/semgrep.overrides .github/requirements/semgrep.txt
"""
import json
import re
import sys
import urllib.request
from pathlib import Path

PIN = re.compile(r"^([A-Za-z0-9._-]+)==(\S+)\s*$")
RELEASE = re.compile(r"(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)")  # a version's epoch, which is rare, and its numbers


def canonical(name: str) -> str:
    """The name as pip compares it, and as pip-compile writes it: PEP 503's lower case with one hyphen for ., _ and -."""
    return re.sub(r"[-_.]+", "-", name).lower()


def release(version: str) -> tuple[int, list[int]]:
    """The part of a version that puts releases in order: 1.30 and 1.30.0 are equal, 1.9 comes before 1.30. What follows
    the numbers (rc1, .post1) is not compared."""
    m = RELEASE.match(version)
    if not m:
        raise SystemExit(f"{version!r} is not a version")
    numbers = [int(n) for n in m.group(2).split(".")]
    while numbers and not numbers[-1]:
        numbers.pop()
    return int(m.group(1) or 0), numbers


def overrides(text: str) -> dict[str, str]:
    out = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", raw).strip()
        if not line:
            continue
        m = PIN.match(line)
        if not m:  # skipped, it would leave the version with the advisory in the lock
            raise SystemExit(f"overrides line {number}: {line!r} is not a name==version pin")
        name = canonical(m.group(1))
        if name in out:
            raise SystemExit(f"overrides line {number}: {name} is pinned already")
        out[name] = m.group(2)
    return out


def hashes(name: str, version: str) -> list[str]:
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=30) as r:
        files = json.load(r)["urls"]
    if not files:
        raise SystemExit(f"{name}=={version}: no files on PyPI")
    return sorted(f["digests"]["sha256"] for f in files)


def block(name: str, version: str, digests: list[str], source: str, old: str = "") -> str:
    """The lock entry for name==version; the old entry's environment marker (; sys_platform == "win32") and its "# via"
    lines are kept, and the override noted."""
    marker = re.search(r"\s*;[^\\]*[^\\\s]", old.split("\n", 1)[0])
    lines = [f"{name}=={version}{marker.group() if marker else ''} \\"] + [f"    --hash=sha256:{d} \\" for d in digests]
    lines[-1] = lines[-1].rstrip(" \\")
    lines += [l for l in old.splitlines() if l.lstrip().startswith("#") and "# overridden by" not in l]
    lines.append(f"    # overridden by {source}: a security fix the resolved pins hold back")
    return "\n".join(lines) + "\n"


def apply(lock: str, wanted: dict[str, str], get_hashes=hashes, source: str = "overrides") -> str:
    parts = re.split(r"^(?=[A-Za-z0-9._-]+==)", lock, flags=re.M)
    head, blocks = parts[0], parts[1:]
    done = set()
    for i, b in enumerate(blocks):
        name = canonical(b.split("==", 1)[0])
        if name in wanted:
            locked = re.match(r"[^\s;\\]+", b.split("==", 1)[1]).group()
            if release(locked) > release(wanted[name]):  # the tool allows a newer one by now, which has the fix too
                raise SystemExit(f"{name}: the lock already has {locked}, newer than {wanted[name]}; drop the line from {source}")
            blocks[i] = block(name, wanted[name], get_hashes(name, wanted[name]), source, b)
            done.add(name)
    missing = set(wanted) - done
    if missing:
        raise SystemExit(f"not in the lock, so nothing to override: {', '.join(sorted(missing))}")
    return head + "".join(blocks)


def main() -> None:
    over, lock = Path(sys.argv[1]), Path(sys.argv[2])
    lock.write_text(apply(lock.read_text(), overrides(over.read_text()), source=over.name))


if __name__ == "__main__":
    main()
