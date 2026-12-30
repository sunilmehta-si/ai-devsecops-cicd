#!/usr/bin/env python3
"""Parses every YAML file and applies repo rules (no tabs, workflows declare read-only permissions, their jobs name
what they write, and none leaves its token on disk)."""
from __future__ import annotations

import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP = {".git", "node_modules", ".venv", "reports"}


def yaml_files():
    for path in ROOT.rglob("*"):
        if path.suffix in {".yml", ".yaml"} and not SKIP & set(path.relative_to(ROOT).parts):
            yield path


def read_only(permissions) -> bool:
    if isinstance(permissions, dict):
        return all(access in ("read", "none") for access in permissions.values())
    return permissions == "read-all"


def workflow_problems(doc) -> list[str]:
    if not isinstance(doc, dict):
        return ["is not a workflow, which is a map with jobs"]
    problems = []
    if "permissions" not in doc:
        problems.append("workflow must declare top-level permissions")
    elif not read_only(doc["permissions"]):
        problems.append("top-level permissions may only read; grant write in the job that needs it")
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return problems + ["jobs must be a map"]
    for name, job in jobs.items():
        if not isinstance(job, dict):
            problems.append(f"job {name} must be a map")
            continue
        if job.get("permissions") == "write-all":
            problems.append(f"job {name}: permissions must name what it may write, not write-all")
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            problems.append(f"job {name}: steps must be a list")
            continue
        for number, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                problems.append(f"job {name}: step {number} must be a map")
                continue
            # By default checkout leaves the token on disk. In lower case: GitHub runs Actions/Checkout as the same action.
            # An input reaches the action as text, so "false" in quotes is the same to it.
            inputs = step.get("with")
            if str(step.get("uses", "")).lower().startswith("actions/checkout@") \
                    and (not isinstance(inputs, dict) or str(inputs.get("persist-credentials")).lower() != "false"):
                problems.append(f"job {name}: checkout must set persist-credentials: false")
    return problems


def check(path: pathlib.Path) -> list[str]:
    rel = path.relative_to(ROOT)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [f"{rel}: is not UTF-8"]
    problems = []
    if "\t" in text:
        problems.append(f"{rel}: contains tab characters")
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except (yaml.YAMLError, ValueError) as exc:  # ValueError: 2026-02-30 is read as a date, and there is none
        return problems + [f"{rel}: invalid YAML ({exc.__class__.__name__})"]
    if rel.parts[:2] == (".github", "workflows"):
        for doc in docs or [None]:  # an empty file is no workflow either
            problems += [f"{rel}: {problem}" for problem in workflow_problems(doc)]
    return problems


def main() -> int:
    files = list(yaml_files())
    problems = [p for f in files for p in check(f)]
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"Checked {len(files)} YAML file(s): {'FAILED' if problems else 'ok'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
