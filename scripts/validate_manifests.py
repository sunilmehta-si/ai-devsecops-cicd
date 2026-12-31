#!/usr/bin/env python3
"""Offline check that Kubernetes manifests satisfy the same rules the Kyverno policies enforce at admission.

This is a fast shift-left mirror for pull requests; Kyverno remains the enforcement point in the cluster.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
# The one image the signature policy verifies; any other image would run unsigned.
IMAGE_REPOSITORY = "ghcr.io/sunilmehta-si/ai-devsecops-cicd"
NO_NAME = "<no name>"
WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"}

# A quantity that is more than zero has a digit other than 0 before its exponent or unit: 100m and 0.5, not 0Mi or 0e3.
MORE_THAN_ZERO = re.compile(r"\s*\+?[0.]*[1-9]")


def as_map(value) -> dict:
    """The value, or an empty map in place of null or of what Kubernetes would not take there, so a rule that needs
    something in it finds it missing."""
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    """The value, nothing for null, or what stands where a list belongs as its one item, so it is judged, not skipped."""
    return value if isinstance(value, list) else [] if value is None else [value]


def pod_spec(doc: dict) -> dict | None:
    """The pod a workload runs, empty if it does not say; None for a document of any other kind."""
    if not isinstance(doc, dict):
        return None
    if doc.get("kind") == "Pod":
        return as_map(doc.get("spec"))
    if doc.get("kind") in WORKLOAD_KINDS:
        spec = as_map(doc.get("spec"))
        if doc["kind"] == "CronJob":  # it holds a Job, which holds the pod
            spec = as_map(as_map(spec.get("jobTemplate")).get("spec"))
        return as_map(as_map(spec.get("template")).get("spec"))
    return None


def containers_in(spec: dict, *lists: str) -> list[dict]:
    return [{**c, "name": c.get("name") or NO_NAME} for key in lists for c in map(as_map, as_list(spec.get(key)))]


def all_containers(spec: dict) -> list[dict]:
    return containers_in(spec, "containers", "initContainers", "ephemeralContainers")


def hardening_problems(spec: dict, name: str) -> list[str]:
    """policies/kyverno/pod-hardening.yaml"""
    problems = [] if as_list(spec.get("containers")) else [f"{name}: a pod needs at least one container"]
    if as_map(spec.get("securityContext")).get("runAsNonRoot") is not True:
        problems.append(f"{name}: pod securityContext.runAsNonRoot must be true")
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(key):
            problems.append(f"{name}: {key} is not allowed")
    for c in all_containers(spec):
        cname, sc = f"{name}/{c['name']}", as_map(c.get("securityContext"))
        if c["name"] == NO_NAME:
            problems.append(f"{cname}: name is required")
        if sc.get("runAsNonRoot", True) is not True:  # a container's own value overrides the pod's
            problems.append(f"{cname}: runAsNonRoot must not be false")
        if sc.get("privileged") is not False:
            problems.append(f"{cname}: privileged must be explicitly false")
        if sc.get("allowPrivilegeEscalation") is not False:
            problems.append(f"{cname}: allowPrivilegeEscalation must be false")
        if sc.get("readOnlyRootFilesystem") is not True:
            problems.append(f"{cname}: readOnlyRootFilesystem must be true")
        drop = as_map(sc.get("capabilities")).get("drop")
        if not isinstance(drop, list) or "ALL" not in drop:
            problems.append(f"{cname}: capabilities must drop ALL")
        if as_map(sc.get("capabilities")).get("add"):  # added back after the drop
            problems.append(f"{cname}: capabilities must not be added")
    return problems


def registry_problems(spec: dict, name: str) -> list[str]:
    """policies/kyverno/registry-and-resources.yaml. Ephemeral containers cannot set resources."""
    problems = []
    for c in all_containers(spec):
        cname, image = f"{name}/{c['name']}", str(c.get("image") or "")
        if not image.startswith((f"{IMAGE_REPOSITORY}:", f"{IMAGE_REPOSITORY}@")):
            problems.append(f"{cname}: image must be {IMAGE_REPOSITORY}")
        if image.endswith(":latest") or (":" not in image.rsplit("/", 1)[-1] and "@" not in image):
            problems.append(f"{cname}: image must use an immutable tag or digest, not latest")
    for c in containers_in(spec, "containers", "initContainers"):
        cname, res = f"{name}/{c['name']}", as_map(c.get("resources"))
        # Kubernetes sets a missing request to the limit before admission, so a limit alone is a request too.
        requests = {**as_map(res.get("limits")), **as_map(res.get("requests"))}
        # A request of zero stays zero beside a limit, and nothing is reserved for the container.
        if not all(MORE_THAN_ZERO.match(str(requests.get(key, ""))) for key in ("cpu", "memory")):
            problems.append(f"{cname}: cpu and memory requests are required")
        limits = as_map(res.get("limits"))  # Kubernetes takes a limit of zero, and starts the container without one
        if not all(MORE_THAN_ZERO.match(str(limits.get(key, ""))) for key in ("cpu", "memory")):
            problems.append(f"{cname}: cpu and memory limits are required")
    return problems


def check_by_policy(doc: dict) -> dict[str, list[str]]:
    """The problems with a workload, under the name of the Kyverno policy that would refuse it."""
    spec = pod_spec(doc)
    if spec is None:
        return {}
    metadata = as_map(doc.get("metadata"))
    name = f"{doc['kind']}/{metadata.get('name') or metadata.get('generateName') or NO_NAME}"
    return {"pod-hardening": hardening_problems(spec, name), "registry-and-resources": registry_problems(spec, name)}


def check_workload(doc: dict) -> list[str]:
    return [p for problems in check_by_policy(doc).values() for p in problems]


def objects(doc) -> list:
    """The document, or the objects in it if it is a List or a list of one kind, which kubectl applies one by one."""
    kind = doc.get("kind") if isinstance(doc, dict) else None
    if not isinstance(kind, str) or not kind.endswith("List"):
        return [doc]
    items = as_list(doc.get("items"))
    if kind != "List":  # the items of a DeploymentList may leave out that they are Deployments, as the API's answers do
        same = {"apiVersion": doc.get("apiVersion"), "kind": kind.removesuffix("List")}
        items = [{**same, **i} if isinstance(i, dict) and not i.get("kind") else i for i in items]
    return [o for item in items for o in objects(item)]


def main(argv: list[str]) -> int:
    base = pathlib.Path(argv[0]) if argv else ROOT / "deploy" / "base"
    files = sorted(f for f in base.glob("*") if f.suffix in {".yaml", ".yml", ".json"})
    docs, unread = [], []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
            found = [o for d in ([json.loads(text)] if f.suffix == ".json" else yaml.safe_load_all(text)) for o in objects(d)]
        except (yaml.YAMLError, ValueError) as exc:  # a ValueError for a byte that is not UTF-8 and for a date there is not
            unread.append(f"{f.name}: is not {'JSON' if f.suffix == '.json' else 'YAML'} in UTF-8: {exc}")
            continue
        for o in found:
            if isinstance(o, dict) and isinstance(o.get("kind"), (dict, list)):
                unread.append(f"{f.name}: kind must be text, not {o['kind']!r}")
            else:
                docs.append(o)
    workloads = [d for d in docs if pod_spec(d) is not None]
    if not workloads and not unread:
        print(f"no workloads found under {base}", file=sys.stderr)
        return 1
    problems = unread + [p for d in workloads for p in check_workload(d)]
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"Validated {len(workloads)} workload(s): {'FAILED' if problems else 'ok'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
