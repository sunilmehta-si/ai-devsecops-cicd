import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("e2e_pods", ROOT / "e2e" / "pods.py")
pods = importlib.util.module_from_spec(spec)
sys.modules["e2e_pods"] = pods
spec.loader.exec_module(pods)

VERSIONS = dict(re.findall(r"^(\w+)=(\S+)$", (ROOT / "e2e/versions.env").read_text(), re.M))


class KindTests(unittest.TestCase):
    def test_a_pod_is_refused_by_the_first_policy_it_breaks_or_admitted(self):
        every = pods.pods()
        self.assertEqual(pods.verdict(every["compliant"]), "admit")
        self.assertEqual(pods.verdict(every["elsewhere"]), "admit")  # outside ai-gateway
        self.assertEqual(pods.verdict(every["privileged"]), "pod-hardening")
        self.assertEqual(pods.verdict(every["no-tag"]), "registry-and-resources")

    def test_a_pod_as_a_deployment_keeps_its_spec(self):
        pod = pods.pods()["privileged"]
        deployment = pods.render(pod, "ghcr.io/sunilmehta-si/x:1", as_deployment=True)
        template = deployment["spec"]["template"]
        self.assertEqual(template["metadata"]["labels"], deployment["spec"]["selector"]["matchLabels"])
        self.assertEqual(template["spec"]["containers"][0]["image"], "ghcr.io/sunilmehta-si/x:1")
        self.assertTrue(template["spec"]["containers"][0]["securityContext"]["privileged"])
        self.assertEqual(pod["spec"]["containers"][0]["image"], "ghcr.io/sunilmehta-si/ai-devsecops-cicd:0.3.0")

    def test_an_init_container_can_be_given_its_own_image(self):
        pod = pods.render(pods.pods()["compliant"], "ghcr.io/sunilmehta-si/ai-devsecops-cicd:a", False, "x:b")
        init = pod["spec"]["initContainers"][0]
        self.assertEqual((init["name"], init["image"]), ("init", "x:b"))
        self.assertEqual(init["securityContext"], pod["spec"]["containers"][0]["securityContext"])
        script = (ROOT / "e2e/kind.sh").read_text()
        self.assertIn('--image "$repo:0.3.0" --init-image "$signed"', script)
        self.assertIn('--init-image "$repo:not-a-signed-tag"', script)

    def test_every_download_is_pinned_by_checksum(self):
        for key in ("KYVERNO_CLI_SHA256_LINUX_X86_64", "KYVERNO_INSTALL_SHA256", "KIND_SHA256_LINUX_AMD64"):
            self.assertRegex(VERSIONS[key], r"^[0-9a-f]{64}$", key)
        self.assertRegex(VERSIONS["KIND_NODE_IMAGE"], r"@sha256:[0-9a-f]{64}$")
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        script = (ROOT / "e2e/kind.sh").read_text()
        for text, checks in ((workflow, 2), (script, 1)):
            self.assertEqual(len(re.findall(r"curl -sSfL -o", text)), checks)
            self.assertEqual(len(re.findall(r"sha256sum -c -", text)), checks)

    def test_the_script_never_uses_the_current_kubectl_context(self):
        script = (ROOT / "e2e/kind.sh").read_text()
        commands = [line.strip() for line in script.splitlines() if re.search(r"\bkubectl\b", line)]
        self.assertEqual(commands, ['k() { kubectl --context "kind-$KIND_CLUSTER" "$@"; }'])

    def newest_signed(self, commits: str, served: dict[str, str]) -> tuple[int, str]:
        """Runs the script's choice of image, with a git that lists these commits and a registry that serves these
        paths: a manifest is its digest, a referrers list its JSON."""
        script = (ROOT / "e2e/kind.sh").read_text()
        functions = re.search(r"^registry\(\) \{.*?^newest_signed\(\) \{.*?^\}\n", script, re.M | re.S)
        self.assertIsNotNone(functions, "e2e/kind.sh chooses the image in newest_signed")
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in served.items():
                path = pathlib.Path(tmp, name)
                path.parent.mkdir(exist_ok=True)
                path.write_text(body)
            stubs = f"""set -euo pipefail
token=t
git() {{ echo "{commits}"; }}
curl() {{
  local url="${{@: -1}}" file
  file="{tmp}/${{url#https://ghcr.io/v2/sunilmehta-si/ai-devsecops-cicd/}}"
  [ -f "$file" ] || return 22
  case "$url" in */manifests/*) printf 'HTTP/2 200\\r\\nDocker-Content-Digest: %s\\r\\n' "$(cat "$file")" ;; *) cat "$file" ;; esac
}}
"""
            done = subprocess.run(["bash", "-c", stubs + functions.group(0) + "newest_signed"], capture_output=True, text=True)
        return done.returncode, done.stdout.strip()

    def test_the_image_it_runs_is_the_newest_with_a_signature(self):
        """build-sign.yml pushes the commit's tag, then scans, then signs; on main it runs while this script does."""
        images = {"manifests/new": "sha256:aa", "manifests/old": "sha256:bb"}
        none_listed = {"referrers/sha256:aa": '{"schemaVersion":2,"manifests":[]}'}
        for stored in ({"manifests/sha256-bb": "sha256:01"}, {"manifests/sha256-bb.sig": "sha256:01"},
                       {"referrers/sha256:bb": '{"manifests":[{"digest":"sha256:01"}]}'}):
            with self.subTest(signature=next(iter(stored))):
                self.assertEqual(self.newest_signed("unbuilt new old", {**images, **none_listed, **stored}), (0, "old sha256:bb"))
        both = {**images, "manifests/sha256-aa": "sha256:02", "manifests/sha256-bb": "sha256:01"}
        self.assertEqual(self.newest_signed("unbuilt new old", both), (0, "new sha256:aa"))
        self.assertEqual(self.newest_signed("unbuilt new old", {**images, **none_listed}), (1, ""))

    def test_kind_job_runs_the_script_with_the_whole_history(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
        steps = jobs["kind"]["steps"]
        self.assertEqual(steps[0]["with"]["fetch-depth"], 0)
        self.assertIn({"run": "e2e/kind.sh"}, steps)
        self.assertIn({"run": "$RUNNER_TEMP/kyverno test policies/tests"}, jobs["policies"]["steps"])


if __name__ == "__main__":
    unittest.main()
