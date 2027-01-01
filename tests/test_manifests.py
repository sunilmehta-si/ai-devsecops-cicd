import contextlib
import copy
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("validate_manifests", ROOT / "scripts" / "validate_manifests.py")
vm = importlib.util.module_from_spec(spec)
sys.modules["validate_manifests"] = vm
spec.loader.exec_module(vm)

GOOD = yaml.safe_load((ROOT / "deploy" / "base" / "deployment.yaml").read_text())


def mutate(fn):
    doc = copy.deepcopy(GOOD)
    fn(doc["spec"]["template"]["spec"])
    return vm.check_workload(doc)


class ManifestTests(unittest.TestCase):
    def test_shipped_deployment_is_compliant(self):
        self.assertEqual(vm.check_workload(GOOD), [])

    def test_each_violation_is_caught(self):
        cases = {
            "privileged": lambda s: s["containers"][0]["securityContext"].update(privileged=True),
            "latest tag": lambda s: s["containers"][0].update(image="ghcr.io/sunilmehta-si/app:latest"),
            "untagged": lambda s: s["containers"][0].update(image="ghcr.io/sunilmehta-si/app"),
            "foreign registry": lambda s: s["containers"][0].update(image="docker.io/library/nginx:1.27"),
            "writable root": lambda s: s["containers"][0]["securityContext"].update(readOnlyRootFilesystem=False),
            "no limits": lambda s: s["containers"][0].pop("resources"),
            "no cpu limit": lambda s: s["containers"][0]["resources"]["limits"].pop("cpu"),
            "keeps capabilities": lambda s: s["containers"][0]["securityContext"].pop("capabilities"),
            "runs as root": lambda s: s["securityContext"].update(runAsNonRoot=False),
            "host network": lambda s: s.update(hostNetwork=True),
            "privileged init container": lambda s: s.update(initContainers=[
                {**copy.deepcopy(s["containers"][0]), "name": "init",
                 "securityContext": {**s["containers"][0]["securityContext"], "privileged": True}}]),
            "init container from another registry": lambda s: s.update(initContainers=[
                {**copy.deepcopy(s["containers"][0]), "name": "init", "image": "docker.io/library/busybox:1.37"}]),
            "debug container that can write its root": lambda s: s.update(ephemeralContainers=[
                {"name": "debug", "image": "ghcr.io/sunilmehta-si/debug:1.0",
                 "securityContext": {**s["containers"][0]["securityContext"], "readOnlyRootFilesystem": False}}]),
        }
        for label, fn in cases.items():
            with self.subTest(label=label):
                self.assertTrue(mutate(fn), f"{label} should be rejected")

    def test_a_limit_of_zero_is_no_limit(self):
        """Kubernetes accepts a zero limit and starts the container without one."""
        for name in ("cpu", "memory"):
            for zero in ("0", 0, "0m", "0Mi", "0.0", "0e3"):
                with self.subTest(limit=name, value=zero):
                    self.assertEqual(mutate(lambda s: s["containers"][0]["resources"]["limits"].update({name: zero})),
                                     ["Deployment/llm-gateway/gateway: cpu and memory limits are required"])
            for value in ("100m", "0.5", 1, 0.5, "10Mi", "1e3"):
                with self.subTest(limit=name, value=value):
                    self.assertEqual(mutate(lambda s: s["containers"][0]["resources"]["limits"].update({name: value})), [])

    def test_a_request_of_zero_is_no_request(self):
        """A request that is given is not set to the limit, so with a zero the scheduler reserves nothing for the pod."""
        for name in ("cpu", "memory"):
            for value, refused in (("0", True), (0, True), ("0m", True), ("1m", False), (1, False)):
                with self.subTest(request=name, value=value):
                    self.assertEqual(mutate(lambda s: s["containers"][0]["resources"]["requests"].update({name: value})),
                                     ["Deployment/llm-gateway/gateway: cpu and memory requests are required"] if refused else [])

    def test_only_true_makes_the_pod_run_as_non_root(self):
        """The text "false" counts as true in Python, so a pod that says it passed here and is refused by the cluster."""
        for value in ("false", "true", 1, None, False, {"a": "b"}):
            doc = copy.deepcopy(GOOD)
            doc["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"] = value
            with self.subTest(value=value):
                self.assertEqual(vm.check_workload(doc), ["Deployment/llm-gateway: pod securityContext.runAsNonRoot must be true"])

    def test_a_malformed_workload_is_a_problem_not_a_traceback(self):
        def problems(change) -> list[str]:
            doc = copy.deepcopy(GOOD)
            change(doc)
            return vm.check_workload(doc)

        def pod(doc):
            return doc["spec"]["template"]["spec"]

        self.assertEqual(problems(lambda d: pod(d)["containers"][0].pop("name")), ["Deployment/llm-gateway/<no name>: name is required"])
        self.assertEqual(problems(lambda d: pod(d)["containers"][0].update(image=None)),
                         [f"Deployment/llm-gateway/gateway: image must be {vm.IMAGE_REPOSITORY}",
                          "Deployment/llm-gateway/gateway: image must use an immutable tag or digest, not latest"])
        for change in (lambda d: pod(d).update(containers=None), lambda d: pod(d).update(containers=[]),
                       lambda d: pod(d).pop("containers")):
            self.assertEqual(problems(change), ["Deployment/llm-gateway: a pod needs at least one container"])
        self.assertEqual(problems(lambda d: pod(d).update(initContainers=None)), [])  # as Kubernetes reads it
        # Without a pod it was skipped as something that runs no containers.
        for change in (lambda d: d.pop("spec"), lambda d: d["spec"].update(template=None)):
            self.assertIn("Deployment/llm-gateway: a pod needs at least one container", problems(change))
        # A generated name is a valid one.
        self.assertEqual(problems(lambda d: d.update(metadata={"generateName": "gateway-"})), [])
        self.assertEqual(problems(lambda d: (d.pop("metadata"), pod(d).update(hostPID=True))),
                         ["Deployment/<no name>: hostPID is not allowed"])

    def test_every_controller_kyverno_covers_is_checked(self):
        """Kyverno writes its pod rules for these too; a kind skipped here would first be refused in the cluster."""
        spec = copy.deepcopy(GOOD["spec"]["template"]["spec"])
        spec["containers"][0]["securityContext"]["privileged"] = True
        template = {"template": {"spec": spec}}
        for kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"):
            with self.subTest(kind=kind):
                self.assertTrue(vm.check_workload({"kind": kind, "metadata": {"name": "x"}, "spec": template}))
        cron = {"kind": "CronJob", "metadata": {"name": "x"}, "spec": {"jobTemplate": {"spec": template}}}
        self.assertEqual(vm.check_workload(cron), ["CronJob/x/gateway: privileged must be explicitly false"])

    def test_every_manifest_is_in_the_kustomization_and_selects_the_gateway(self):
        base = ROOT / "deploy" / "base"
        listed = yaml.safe_load((base / "kustomization.yaml").read_text())["resources"]
        self.assertEqual(sorted(listed), sorted(p.name for p in base.glob("*.yaml") if p.name != "kustomization.yaml"))
        labels = GOOD["spec"]["template"]["metadata"]["labels"]
        budget = yaml.safe_load((base / "poddisruptionbudget.yaml").read_text())
        self.assertEqual(budget["spec"]["selector"]["matchLabels"], labels)
        self.assertLess(budget["spec"]["maxUnavailable"], GOOD["spec"]["replicas"])

    def test_argo_cd_may_sync_only_the_kinds_deploy_base_holds(self):
        """An AppProject without namespaceResourceWhitelist permits every namespaced kind (Argo CD's
        IsGroupKindNamePermitted: a nil list allows all)."""
        base = ROOT / "deploy" / "base"
        docs = [d for f in base.glob("*.yaml") if f.name != "kustomization.yaml" for d in yaml.safe_load_all(f.read_text()) if d]
        kinds = {(d["apiVersion"].rpartition("/")[0], d["kind"]) for d in docs}
        project = next(d for d in yaml.safe_load_all((ROOT / "deploy/argocd/application.yaml").read_text())
                       if d["kind"] == "AppProject")["spec"]
        allowed = {(r["group"], r["kind"]) for r in project["namespaceResourceWhitelist"]}
        cluster = {(r["group"], r["kind"]) for r in project["clusterResourceWhitelist"]}
        self.assertEqual(allowed | cluster, kinds)
        self.assertEqual(cluster, {("", "Namespace")})

    def test_a_yml_file_and_a_list_are_checked_too(self):
        """kubectl and kustomize take both; skipped here, they passed beside a workload that was checked."""
        bad = copy.deepcopy(GOOD)
        bad["spec"]["template"]["spec"]["hostNetwork"] = True
        problem = "Deployment/llm-gateway: hostNetwork is not allowed\n"
        for name, doc in (("b.yml", bad), ("b.yaml", {"apiVersion": "v1", "kind": "List", "items": [GOOD, bad]}),
                          ("b.yaml", {"kind": "List", "items": [{"kind": "List", "items": [bad]}]})):
            with self.subTest(file=name, kind=doc["kind"]), tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, "a.yaml").write_text(yaml.safe_dump(GOOD))
                pathlib.Path(tmp, name).write_text(yaml.safe_dump(doc))
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual((vm.main([tmp]), err.getvalue()), (1, problem))
        with tempfile.TemporaryDirectory() as tmp:  # an empty list holds no workload
            pathlib.Path(tmp, "a.yaml").write_text("kind: List\nitems:\n---\n- not an object\n")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(vm.main([tmp]), 1)
            self.assertIn("no workloads found", err.getvalue())

    def test_a_json_manifest_is_checked_too(self):
        """kubectl, kustomize and Argo CD read .json beside .yaml. Indented with tabs it is JSON, but not YAML."""
        bad = copy.deepcopy(GOOD)
        bad["spec"]["template"]["spec"]["hostNetwork"] = True
        for text, problem in ((json.dumps(bad, indent="\t"), "Deployment/llm-gateway: hostNetwork is not allowed\n"),
                              ('{"kind": ', "b.json: is not JSON in UTF-8: ")):
            with self.subTest(text=text[:9]), tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, "a.yaml").write_text(yaml.safe_dump(GOOD))
                pathlib.Path(tmp, "b.json").write_text(text)
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(vm.main([tmp]), 1)
                self.assertTrue(err.getvalue().startswith(problem), err.getvalue())

    def test_the_items_of_a_list_of_one_kind_are_checked(self):
        """What the API answers for a list of Deployments has its own kind, and its items leave out theirs. kubectl applies
        it, and here it was no workload."""
        bad = copy.deepcopy(GOOD)
        bad["spec"]["template"]["spec"]["hostNetwork"] = True
        bare = {k: v for k, v in bad.items() if k not in ("apiVersion", "kind")}
        for item in (bad, bare):
            with self.subTest(keys=sorted(item)):
                found = vm.objects({"apiVersion": "apps/v1", "kind": "DeploymentList", "items": [item]})
                self.assertEqual([p for o in found for p in vm.check_workload(o)], ["Deployment/llm-gateway: hostNetwork is not allowed"])
        self.assertEqual(vm.objects({"apiVersion": "v1", "kind": "ServiceList", "items": [{"spec": {}}]}),
                         [{"apiVersion": "v1", "kind": "Service", "spec": {}}])
        self.assertEqual(vm.objects({"kind": "List", "items": [{"spec": {}}]}), [{"spec": {}}])  # List says nothing of its items

    def test_a_file_that_cannot_be_read_as_manifests_is_a_message(self):
        """One such file ended the check in a traceback, and the problems of the others were not reported."""
        bad = copy.deepcopy(GOOD)
        bad["spec"]["template"]["spec"]["hostNetwork"] = True
        for text in (b"a: [\n", b"a: caf\xe9\n", b"expires: 2026-02-30\n"):  # YAML reads the last as a date, and there is none
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, "a.yaml").write_bytes(text)
                pathlib.Path(tmp, "b.yaml").write_text(yaml.safe_dump(bad))
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(vm.main([tmp]), 1)
                self.assertRegex(err.getvalue(), "^a.yaml: is not YAML in UTF-8")
                self.assertIn("Deployment/llm-gateway: hostNetwork is not allowed\n", err.getvalue())

    def test_a_kind_that_is_not_text_is_a_problem(self):
        for kind in (["Deployment"], {"a": "b"}):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, "a.yaml").write_text(yaml.safe_dump(GOOD))
                pathlib.Path(tmp, "b.yaml").write_text(yaml.safe_dump({**GOOD, "kind": kind}))
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(vm.main([tmp]), 1)
                self.assertEqual(err.getvalue(), f"b.yaml: kind must be text, not {kind!r}\n")

    def test_a_part_of_the_wrong_type_is_a_problem_not_a_traceback(self):
        for path in (["spec"], ["spec", "template"], ["spec", "template", "spec"], ["spec", "template", "spec", "containers"],
                     ["spec", "template", "spec", "initContainers"], ["spec", "template", "spec", "ephemeralContainers"],
                     ["spec", "template", "spec", "containers", 0], ["spec", "template", "spec", "securityContext"],
                     *(["spec", "template", "spec", "containers", 0, *rest] for rest in (
                         ["image"], ["securityContext"], ["securityContext", "capabilities"], ["securityContext", "capabilities", "drop"],
                         ["resources"], ["resources", "limits"]))):
            for value in ("ALL", 7, ["x"], {"a": "b"}):
                doc = copy.deepcopy(GOOD)
                parent = doc
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value
                with self.subTest(path=path, value=value):
                    self.assertTrue(vm.check_workload(doc))
        self.assertEqual(vm.objects({"kind": "List", "items": GOOD}), [GOOD])
        self.assertEqual(vm.objects({"kind": "List", "items": 7}), [7])

    def test_empty_directory_fails_closed(self):
        self.assertEqual(vm.main(["/nonexistent-dir"]), 1)

    def test_shipped_manifests_pass_cli(self):
        self.assertEqual(vm.main([]), 0)


if __name__ == "__main__":
    unittest.main()
