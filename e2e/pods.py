"""The test pods of policies/tests for e2e/kind.sh: names, expected verdicts, and each pod as YAML.

  pods.py --names                     every test pod
  pods.py --verdict NAME              "admit", or the name of the first policy that must refuse it
  pods.py NAME [--image REF] [--init-image REF] [--as-deployment]
"""
from __future__ import annotations

import argparse
import copy
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICIES = ("pod-hardening", "registry-and-resources")


def pods() -> dict[str, dict]:
    docs = yaml.safe_load_all((ROOT / "policies/tests/pods.yaml").read_text())
    return {d["metadata"]["name"]: d for d in docs if d}


def verdict(pod: dict) -> str:
    notes = pod["metadata"]["annotations"]
    return next((p for p in POLICIES if notes[f"expect.policies.test/{p}"] == "fail"), "admit")


def render(pod: dict, image: str | None, as_deployment: bool, init_image: str | None = None) -> dict:
    pod = copy.deepcopy(pod)
    if image:
        pod["spec"]["containers"][0]["image"] = image
    if init_image:  # an init container like the first container, running this image
        pod["spec"]["initContainers"] = [{**copy.deepcopy(pod["spec"]["containers"][0]), "name": "init", "image": init_image}]
    if not as_deployment:
        return pod
    name, labels = pod["metadata"]["name"], {"app.kubernetes.io/name": pod["metadata"]["name"]}
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": pod["metadata"]["namespace"]},
            "spec": {"replicas": 1, "selector": {"matchLabels": labels},
                     "template": {"metadata": {"labels": labels}, "spec": pod["spec"]}}}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("name", nargs="?")
    parser.add_argument("--names", action="store_true")
    parser.add_argument("--verdict")
    parser.add_argument("--image")
    parser.add_argument("--init-image")
    parser.add_argument("--as-deployment", action="store_true")
    args = parser.parse_args(argv)
    every = pods()
    if args.names:
        print(" ".join(every))
    elif args.verdict:
        print(verdict(every[args.verdict]))
    else:
        print(yaml.safe_dump(render(every[args.name], args.image, args.as_deployment, args.init_image), sort_keys=False))


if __name__ == "__main__":
    main()
