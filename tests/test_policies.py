import importlib.util
import pathlib
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("validate_manifests", ROOT / "scripts" / "validate_manifests.py")
vm = importlib.util.module_from_spec(spec)
sys.modules["validate_manifests"] = vm
spec.loader.exec_module(vm)

PODS = [p for p in yaml.safe_load_all((ROOT / "policies/tests/pods.yaml").read_text()) if p]
POLICIES = {p["metadata"]["name"]: p for f in sorted((ROOT / "policies/kyverno").glob("*.yaml"))
            for p in yaml.safe_load_all(f.read_text()) if p}
VALIDATING = ("pod-hardening", "registry-and-resources")


def expected(pod: dict, policy: str) -> str:
    return pod["metadata"]["annotations"][f"expect.policies.test/{policy}"]


class PolicyTests(unittest.TestCase):
    def test_the_offline_check_agrees_with_every_expected_verdict(self):
        for pod in PODS:
            if pod["metadata"]["namespace"] != "ai-gateway":
                continue
            found = vm.check_by_policy(pod)
            for policy in VALIDATING:
                with self.subTest(pod=pod["metadata"]["name"], policy=policy):
                    self.assertEqual("fail" if found[policy] else "pass", expected(pod, policy), found[policy])

    def test_no_pod_is_one_that_kubernetes_itself_refuses(self):
        """Privileged with allowPrivilegeEscalation: false is invalid, so the policy would never see such a pod."""
        for pod in PODS:
            for c in vm.all_containers(pod["spec"]):
                sc = c.get("securityContext") or {}
                with self.subTest(pod=pod["metadata"]["name"], container=c["name"]):
                    self.assertFalse(sc.get("privileged") and sc.get("allowPrivilegeEscalation") is False)

    def test_each_rule_is_broken_by_some_pod(self):
        for policy in VALIDATING:
            verdicts = {expected(pod, policy) for pod in PODS}
            self.assertEqual(verdicts, {"pass", "fail", "skip"}, policy)

    def test_the_kyverno_test_lists_the_same_verdicts(self):
        test = yaml.safe_load((ROOT / "policies/tests/kyverno-test.yaml").read_text())
        listed = {(r["policy"], name): r["result"] for r in test["results"] for name in r["resources"]}
        wanted = {(policy, pod["metadata"]["name"]): expected(pod, policy) for pod in PODS for policy in VALIDATING}
        self.assertEqual(listed, wanted)
        self.assertEqual(sorted(pathlib.Path(p).stem for p in test["policies"]), sorted(VALIDATING))

    def test_policies_use_the_types_kyverno_still_runs(self):
        """Kyverno 1.20 refuses kyverno.io/v1 ClusterPolicies at apply time and no longer enforces them."""
        self.assertEqual(set(POLICIES), {*VALIDATING, "verify-image-signature"})
        for name, policy in POLICIES.items():
            with self.subTest(policy=name):
                self.assertEqual(policy["apiVersion"], "policies.kyverno.io/v1")
                self.assertIn(policy["kind"], {"ValidatingPolicy", "ImageValidatingPolicy"})
                self.assertEqual(policy["spec"]["validationActions"], ["Deny"])
                self.assertEqual(policy["spec"]["failurePolicy"], "Fail")

    def test_policies_apply_only_in_the_gateway_namespace(self):
        namespace = yaml.safe_load((ROOT / "deploy/base/namespace.yaml").read_text())["metadata"]["name"]
        for name, policy in POLICIES.items():
            with self.subTest(policy=name):
                selector = policy["spec"]["matchConstraints"]["namespaceSelector"]
                self.assertEqual(selector, {"matchLabels": {"kubernetes.io/metadata.name": namespace}})

    def test_the_signature_must_come_from_the_build_workflow_on_main_or_a_tag(self):
        import re

        identity = POLICIES["verify-image-signature"]["spec"]["attestors"][0]["cosign"]["keyless"]["identities"][0]
        self.assertEqual(identity["issuer"], "https://token.actions.githubusercontent.com")
        workflow = "https://github.com/sunilmehta-si/ai-devsecops-cicd/.github/workflows/build-sign.yml@"
        for ref, ok in [("refs/heads/main", True), ("refs/tags/v0.3.0", True), ("refs/heads/feature", False),
                        ("refs/pull/9/merge", False)]:
            with self.subTest(ref=ref):
                self.assertEqual(bool(re.match(identity["subjectRegExp"], workflow + ref)), ok)
        other = "https://github.com/someone/ai-devsecops-cicd/.github/workflows/build-sign.yml@refs/heads/main"
        self.assertIsNone(re.match(identity["subjectRegExp"], other))

    def test_every_policy_sees_debug_containers(self):
        """kubectl debug writes pods/ephemeralcontainers; a rule that lists only pods is never asked."""
        for name, policy in POLICIES.items():
            with self.subTest(policy=name):
                rules = policy["spec"]["matchConstraints"]["resourceRules"]
                self.assertIn("pods/ephemeralcontainers", [r for rule in rules for r in rule["resources"]])
        script = (ROOT / "e2e/kind.sh").read_text()
        self.assertIn('pods/$pod/ephemeralcontainers?dryRun=All', script)

    def test_the_signature_is_checked_for_every_kind_of_container(self):
        """Kyverno's pod image groups (pkg/cel/compiler/images.go); required: true refuses any matched image left out."""
        spec = POLICIES["verify-image-signature"]["spec"]
        self.assertTrue(spec["validationConfigurations"]["required"])
        expression = " ".join(v["expression"] for v in spec["validations"])
        for group in ("containers", "initContainers", "ephemeralContainers"):
            self.assertIn(f"images.{group}", expression)


if __name__ == "__main__":
    unittest.main()
