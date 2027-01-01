#!/usr/bin/env python3
"""Generates a CycloneDX 1.6 AI bill of materials from models.yaml."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHA256 = re.compile(r"[0-9a-f]{64}")
# The formats scripts/model_manifest.py refuses by file suffix; compared without a leading dot and in any case.
UNSAFE_SERIALIZATION = {"pickle", "pkl", "pt", "pth", "bin", "ckpt", "joblib"}
# The SPDX ids that models, data and code are usually given, by their lower case, which is how Hugging Face writes them.
# CycloneDX refuses an id that SPDX does not have or spells otherwise, so any license not listed here is written as a name.
SPDX_IDS = {spdx.lower(): spdx for spdx in """
    0BSD AFL-3.0 AGPL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-2.0 Artistic-2.0 BSD-2-Clause BSD-3-Clause
    BSD-3-Clause-Clear BSL-1.0 CC-BY-2.0 CC-BY-3.0 CC-BY-4.0 CC-BY-NC-2.0 CC-BY-NC-3.0 CC-BY-NC-4.0 CC-BY-NC-ND-4.0
    CC-BY-NC-SA-4.0 CC-BY-ND-4.0 CC-BY-SA-3.0 CC-BY-SA-4.0 CC0-1.0 CDLA-Permissive-1.0 CDLA-Permissive-2.0
    CDLA-Sharing-1.0 ECL-2.0 EPL-1.0 EPL-2.0 EUPL-1.1 EUPL-1.2 GPL-2.0 GPL-2.0-only GPL-2.0-or-later GPL-3.0
    GPL-3.0-only GPL-3.0-or-later ISC LGPL-2.1 LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0 LGPL-3.0-only LGPL-3.0-or-later
    MIT MIT-0 MPL-2.0 MS-PL NCSA ODbL-1.0 ODC-By-1.0 OFL-1.1 OSL-3.0 PDDL-1.0 PostgreSQL Unlicense WTFPL Zlib
""".split()}
FIRST_PARTY, TRUSTED_HOSTS = "first-party", ("huggingface.co/",)


def sha256_of(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def in_repository(path) -> bool:
    if not isinstance(path, str) or not path:
        return False
    file = (ROOT / path).resolve()  # after any ".." and symlink
    return file.is_file() and ROOT in file.parents


def read_inventory(path: pathlib.Path) -> list:
    try:
        inventory = yaml.safe_load(path.read_text())
    except OSError as exc:
        raise ValueError(f"{path}: {exc.strerror}") from None
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: is not YAML: {exc}") from None
    models = inventory.get("models") if isinstance(inventory, dict) else None
    if not isinstance(models, list):  # taken for no models, it would give a bill of materials that names none
        raise ValueError(f'{path}: must hold a list of models under "models:"')
    return models


def validate(entry: dict) -> list[str]:
    if not isinstance(entry, dict):
        return [f"{entry!r}: is not a model, which has an id, a name and the rest"]
    problems, ident = [], entry.get("id", "<missing id>")
    for key in ("id", "name", "version", "source", "license", "serialization"):
        if not entry.get(key):
            problems.append(f"{ident}: missing {key}")
    # The checks below compare text, and CycloneDX takes nothing else here: [pickle] was not found among the unsafe formats.
    for key in ("id", "name", "source", "license", "serialization", "purpose", "sha256"):
        if entry.get(key) is not None and not isinstance(entry[key], str):
            problems.append(f"{ident}: {key} must be text, YAML read it as {entry[key]!r}")
    # Without quotes YAML reads 1.10 as the number 1.1, 010 as 8 and 1_0 as 10, and the bill of materials would name
    # a version that is not the model's.
    if isinstance(entry.get("version"), (int, float)):
        problems.append(f"{ident}: version must be in quotes, YAML read it as {entry['version']!r}")
    elif isinstance(entry.get("version"), (list, dict)):  # a date is left: its text is what was written
        problems.append(f"{ident}: version must be text, YAML read it as {entry['version']!r}")
    source = str(entry.get("source", ""))
    if source and source != FIRST_PARTY and not source.startswith(TRUSTED_HOSTS):
        problems.append(f"{ident}: source {source!r} is not in the trusted list")
    if str(entry.get("serialization")).strip().lower().removeprefix(".") in UNSAFE_SERIALIZATION:
        problems.append(f"{ident}: unsafe serialization {entry['serialization']!r}; use safetensors or gguf")
    if "path" in entry:
        if not in_repository(entry["path"]):
            problems.append(f"{ident}: path {entry['path']!r} is not a file in this repository")
        elif pathlib.PurePath(entry["path"]).suffix.lower().removeprefix(".") in UNSAFE_SERIALIZATION:
            problems.append(f"{ident}: path {entry['path']!r} is a pickle format; use safetensors or gguf")
        elif entry.get("sha256") and entry["sha256"] != sha256_of(ROOT / entry["path"]):
            problems.append(f"{ident}: sha256 is not that of the file {entry['path']!r}")
    elif not SHA256.fullmatch(str(entry.get("sha256", ""))):
        problems.append(f"{ident}: external models must pin a 64-character sha256")
    return problems


def license_of(text: str) -> dict:
    spdx = SPDX_IDS.get(text.strip().lower())
    return {"id": spdx} if spdx else {"name": text}


def build_bom(entries: list[dict]) -> dict:
    components = []
    for entry in entries:
        digest = sha256_of(ROOT / entry["path"]) if "path" in entry else entry["sha256"]
        components.append({
            "type": "machine-learning-model",
            "bom-ref": entry["id"],
            "name": entry["name"],
            "version": str(entry["version"]),
            "licenses": [{"license": license_of(entry["license"])}],
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [
                {"name": "source", "value": entry["source"]},
                {"name": "serialization", "value": entry["serialization"]},
                {"name": "purpose", "value": entry.get("purpose") or ""},
            ],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", default=str(ROOT / "models.yaml"))
    parser.add_argument("--output", default=str(ROOT / "reports" / "aibom.cdx.json"))
    args = parser.parse_args(argv)
    try:
        entries = read_inventory(pathlib.Path(args.inventory))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    problems = [p for e in entries for p in validate(e)]
    # An id becomes the component's bom-ref, and CycloneDX requires every bom-ref to be unique within the document.
    ids = [str(e["id"]) for e in entries if isinstance(e, dict) and e.get("id")]
    problems += [f"{i}: id is used by {ids.count(i)} models" for i in sorted(set(ids)) if ids.count(i) > 1]
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_bom(entries), indent=2))
    print(f"AI-BOM written to {out} ({len(entries)} model(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
