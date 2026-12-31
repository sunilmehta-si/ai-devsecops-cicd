import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import yaml

path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "generate_aibom.py"
spec = importlib.util.spec_from_file_location("generate_aibom", path)
aibom = importlib.util.module_from_spec(spec)
sys.modules["generate_aibom"] = aibom
spec.loader.exec_module(aibom)

GOOD = {"id": "m", "name": "M", "version": "1", "source": "huggingface.co/org/model",
        "license": "Apache-2.0", "serialization": "safetensors", "sha256": "a" * 64}
IN_REPO = {k: v for k, v in GOOD.items() if k != "sha256"} | {"source": "first-party"}  # with a path, it is hashed here


class ValidationTests(unittest.TestCase):
    def test_valid_entry(self):
        self.assertEqual(aibom.validate(GOOD), [])

    def test_unpinned_external_model_rejected(self):
        bad = {**GOOD, "sha256": "latest"}
        self.assertTrue(any("sha256" in p for p in aibom.validate(bad)))

    def test_a_digest_is_64_hex_digits_and_nothing_more(self):
        """A YAML block ("sha256: |") ends in a newline, which $ lets pass and the bill of materials then carried."""
        for digest in ("a" * 64 + "\n", "a" * 63, "a" * 65, "A" * 64, None):
            with self.subTest(sha256=digest):
                self.assertEqual(aibom.validate({**GOOD, "sha256": digest}),
                                 ["m: external models must pin a 64-character sha256"])

    def test_untrusted_source_rejected(self):
        bad = {**GOOD, "source": "downloads.example/model.bin"}
        self.assertTrue(any("trusted" in p for p in aibom.validate(bad)))

    def test_a_source_that_only_starts_like_first_party_is_rejected(self):
        for source in ("first-party-models.example/m", "first-partyish", "huggingface.co.evil.example/m"):
            with self.subTest(source=source):
                self.assertTrue(any("trusted" in p for p in aibom.validate({**GOOD, "source": source})))
        self.assertEqual(aibom.validate({**GOOD, "source": "first-party"}), [])

    def test_the_pickle_formats_the_model_manifest_refuses_are_rejected_in_any_spelling(self):
        manifest = importlib.util.spec_from_file_location("model_manifest", path.with_name("model_manifest.py"))
        module = importlib.util.module_from_spec(manifest)
        manifest.loader.exec_module(module)
        for name in ["ckpt", *module.UNSAFE_SUFFIXES, *(s.lstrip(".").upper() for s in module.UNSAFE_SUFFIXES), "Pickle"]:
            with self.subTest(serialization=name):
                self.assertTrue(any("unsafe serialization" in p for p in aibom.validate({**GOOD, "serialization": name})))

    def test_pickle_serialization_rejected(self):
        bad = {**GOOD, "serialization": "pickle"}
        self.assertTrue(any("unsafe serialization" in p for p in aibom.validate(bad)))

    def test_missing_license_rejected(self):
        bad = {k: v for k, v in GOOD.items() if k != "license"}
        self.assertTrue(any("license" in p for p in aibom.validate(bad)))


class InventoryTests(unittest.TestCase):
    """models.yaml as YAML reads it, through the command."""

    def run_inventory(self, text: str) -> tuple[int, str, list[dict] | None]:
        with tempfile.TemporaryDirectory() as tmp:
            inventory, out = pathlib.Path(tmp, "models.yaml"), pathlib.Path(tmp, "bom.json")
            inventory.write_text(text)
            with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                status = aibom.main(["--inventory", str(inventory), "--output", str(out)])
            return status, err.getvalue(), json.loads(out.read_text())["components"] if out.exists() else None

    def entry(self, **changes) -> str:
        fields = {**GOOD, "version": '"1.10"', **changes}
        return "models:\n- " + "\n  ".join(f"{key}: {value}" for key, value in fields.items()) + "\n"

    def test_a_version_yaml_reads_as_a_number_is_refused(self):
        """Without quotes 1.10 is the number 1.1 to YAML, and the bill of materials named a version that is not the
        model's."""
        status, _, components = self.run_inventory(self.entry())
        self.assertEqual((status, components[0]["version"]), (0, "1.10"))
        for written, read in (("1.10", "1.1"), ("2.0", "2.0"), ("3", "3"), ("010", "8"), ("1_0", "10"), ("yes", "True")):
            with self.subTest(version=written):
                status, err, components = self.run_inventory(self.entry(version=written))
                self.assertEqual((status, components), (1, None))
                self.assertIn(f"m: version must be in quotes, YAML read it as {read}\n", err)

    def test_a_field_that_is_not_text_is_refused(self):
        """A list of formats was not looked up among the pickle ones, and a date ended the command in a traceback."""
        for field, value, read in (("serialization", "[pickle]", "['pickle']"), ("serialization", "{pickle: 1}", "{'pickle': 1}"),
                                   ("purpose", "2026-12-28", "datetime.date(2026, 12, 28)"), ("name", "1.10", "1.1"),
                                   ("id", "010", "8"), ("license", "[MIT]", "['MIT']"), ("source", "yes", "True"),
                                   ("sha256", "1" * 64, "1" * 64)):
            entry = {**{k: repr(v) for k, v in GOOD.items()}, field: value}
            with self.subTest(field=field, value=value):
                problems = aibom.validate(yaml.safe_load("\n".join(f"{k}: {v}" for k, v in entry.items())))
                self.assertTrue(any(p.endswith(f": {field} must be text, YAML read it as {read}") for p in problems), problems)
        for version in (["1.0"], {"major": 1}):  # written into the bill of materials as "['1.0']"
            self.assertEqual(aibom.validate({**GOOD, "version": version}), [f"m: version must be text, YAML read it as {version!r}"])
        for purpose in ("", None, "Summaries"):
            self.assertEqual(aibom.validate({**GOOD, "purpose": purpose}), [])
        for name in ("pickle ", " .PKL"):
            self.assertTrue(any("unsafe serialization" in p for p in aibom.validate({**GOOD, "serialization": name})))

    def test_an_inventory_without_a_list_of_models_is_refused(self):
        """A misspelt or empty "models:" left a bill of materials that names no model, which CI would attest; the
        others ended in a traceback."""
        for text in ("", "model:\n- id: m\n", "models:\n", "models: gateway\n", "models: {id: m}\n", "- id: m\n", "just text\n"):
            with self.subTest(inventory=text):
                status, err, components = self.run_inventory(text)
                self.assertEqual((status, components), (1, None))
                self.assertRegex(err, r"models\.yaml: must hold a list of models under \"models:\"\n$")
        self.assertEqual(self.run_inventory(self.entry() + "- gateway-mock-model\n"),
                         (1, "'gateway-mock-model': is not a model, which has an id, a name and the rest\n", None))
        status, err, components = self.run_inventory("models:\n- {id: m\n")
        self.assertEqual((status, components), (1, None))
        self.assertIn("models.yaml: is not YAML: ", err)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(aibom.main(["--inventory", "/nonexistent/models.yaml"]), 1)
        self.assertEqual(err.getvalue(), "/nonexistent/models.yaml: No such file or directory\n")

    def test_two_models_may_not_share_an_id(self):
        """The id becomes the component's bom-ref, which CycloneDX requires to be unique within a document."""
        second = self.entry(name="Another").replace("models:\n", "")
        status, err, components = self.run_inventory(self.entry() + second)
        self.assertEqual((status, components), (1, None))
        self.assertEqual(err, "m: id is used by 2 models\n")
        status, _, components = self.run_inventory(self.entry() + second.replace("id: m", "id: n"))
        self.assertEqual((status, [c["bom-ref"] for c in components]), (0, ["m", "n"]))


class PathTests(unittest.TestCase):
    def test_a_path_that_is_not_a_file_of_the_repository_is_a_problem(self):
        for value in (None, "", 5, "apps", "apps/no-such-model.bin", "../outside.bin", __file__ + "/../../../..", "/etc/hosts"):
            with self.subTest(path=value):
                problems = aibom.validate({**IN_REPO, "path": value})
                self.assertEqual(problems, [f"m: path {value!r} is not a file in this repository"])

    def test_a_pickle_file_is_refused_whatever_the_entry_calls_it(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(aibom, "ROOT", pathlib.Path(tmp).resolve()):
            for name, refused in (("model.pkl", True), ("weights.PT", True), ("pytorch_model.bin", True),
                                  ("last.ckpt", True), ("model.safetensors", False)):
                pathlib.Path(tmp, name).write_bytes(b"x")
                with self.subTest(path=name):
                    problems = aibom.validate({**IN_REPO, "path": name})
                    self.assertEqual(problems, [f"m: path {name!r} is a pickle format; use safetensors or gguf"] if refused else [])

    def test_a_sha256_beside_a_path_must_be_that_of_the_file(self):
        """The file was hashed and the pin beside it ignored, so weights swapped after they were pinned went into the bill of
        materials under their new digest."""
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(aibom, "ROOT", pathlib.Path(tmp).resolve()):
            pathlib.Path(tmp, "m.gguf").write_bytes(b"weights-v1")
            digest = hashlib.sha256(b"weights-v1").hexdigest()
            entry = {**IN_REPO, "path": "m.gguf"}
            for pin in ({}, {"sha256": digest}, {"sha256": None}):
                with self.subTest(pin=pin):
                    self.assertEqual(aibom.validate({**entry, **pin}), [])
            pathlib.Path(tmp, "m.gguf").write_bytes(b"weights-v2")
            self.assertEqual(aibom.validate({**entry, "sha256": digest}), ["m: sha256 is not that of the file 'm.gguf'"])
            self.assertEqual(aibom.validate({**entry, "sha256": digest, "path": "gone.gguf"}),
                             ["m: path 'gone.gguf' is not a file in this repository"])

    def test_the_command_reports_it_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            inventory, out = pathlib.Path(tmp, "models.yaml"), pathlib.Path(tmp, "bom.json")
            inventory.write_text(json.dumps({"models": [{**GOOD, "path": "apps/moved.py"}]}))
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(aibom.main(["--inventory", str(inventory), "--output", str(out)]), 1)
            self.assertIn("m: path 'apps/moved.py' is not a file in this repository", err.getvalue())
            self.assertFalse(out.exists())


class BomTests(unittest.TestCase):
    def test_cyclonedx_shape(self):
        bom = aibom.build_bom([GOOD])
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        component = bom["components"][0]
        self.assertEqual(component["type"], "machine-learning-model")
        self.assertEqual(component["hashes"][0]["content"], "a" * 64)

    def test_a_license_that_is_no_spdx_id_is_written_as_a_name(self):
        """CycloneDX takes only SPDX's own ids as a license's id, in SPDX's spelling. The names of model licenses are not
        among them, and a document that holds one there is refused by whoever validates it."""
        for written, expected in (("Apache-2.0", {"id": "Apache-2.0"}), ("apache-2.0", {"id": "Apache-2.0"}),
                                  (" mit ", {"id": "MIT"}), ("CC-BY-NC-4.0", {"id": "CC-BY-NC-4.0"}),
                                  ("llama3.1", {"name": "llama3.1"}), ("Apache 2.0", {"name": "Apache 2.0"}),
                                  ("Apache-2.0 OR MIT", {"name": "Apache-2.0 OR MIT"})):
            with self.subTest(license=written):
                component = aibom.build_bom([{**GOOD, "license": written}])["components"][0]
                self.assertEqual(component["licenses"], [{"license": expected}])

    def test_first_party_model_is_hashed_from_repo(self):
        entry = {**GOOD, "source": "first-party", "path": "apps/llm_gateway/guard.py"}
        entry.pop("sha256")
        digest = aibom.build_bom([entry])["components"][0]["hashes"][0]["content"]
        self.assertRegex(digest, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
