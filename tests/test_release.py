import os
import pathlib
import re
import subprocess
import tempfile
import unittest

import yaml

import apps

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ReleaseTests(unittest.TestCase):
    def test_the_deployment_runs_the_version_a_release_tag_publishes(self):
        deployment = yaml.safe_load((ROOT / "deploy/base/deployment.yaml").read_text())
        image = deployment["spec"]["template"]["spec"]["containers"][0]["image"]
        self.assertEqual(image, f"ghcr.io/sunilmehta-si/ai-devsecops-cicd:{apps.__version__}")

    def test_a_release_tag_publishes_its_version_and_must_match_the_code(self):
        workflow = (ROOT / ".github/workflows/build-sign.yml").read_text()
        self.assertIn('tags: ["v*"]', workflow)
        self.assertIn('version="${GITHUB_REF_NAME#v}"', workflow)
        self.assertIn('echo "${IMAGE}:${version}"', workflow)
        self.assertIn("apps.__version__", workflow)
        self.assertIn("tags: ${{ steps.tags.outputs.list }}", workflow)

    def test_a_release_tag_does_not_move_the_commit_tag_main_signed(self):
        workflow = (ROOT / ".github/workflows/build-sign.yml").read_text()
        step = workflow.split("- name: Image tags", 1)[1].split("\n      - ", 1)[0]
        on_tag, on_branch = step.split("else", 1)
        self.assertNotIn("GITHUB_SHA", on_tag)
        self.assertIn('echo "${IMAGE}:${GITHUB_SHA}"', on_branch)
        # without the SHA tag, the scan and the SBOM read the pushed image by its digest
        self.assertIn('echo "ref=${IMAGE}@${DIGEST}"', workflow)
        self.assertEqual(workflow.count("${{ steps.ref.outputs.ref }}"), 2)
        self.assertNotIn("${{ env.IMAGE }}:${{ github.sha }}", workflow)

    def test_a_tag_that_does_not_match_the_code_says_so_in_the_log(self):
        """All that the step prints goes into the step's output file, and so did the reason it stopped: the release
        failed with exit code 1 and not a word."""
        jobs = yaml.safe_load((ROOT / ".github/workflows/build-sign.yml").read_text())["jobs"]
        script = next(s["run"] for job in jobs.values() for s in job["steps"] if s.get("id") == "tags")
        for tag, status, said in ((f"v{apps.__version__}", 0, ""),
                                  ("v0.0.9", 1, "::error::tag v0.0.9 does not match apps.__version__\n")):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as tmp:
                env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": f"{tmp}/output", "IMAGE": "ghcr.io/x/y",
                       "GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag, "GITHUB_SHA": "a" * 40, "PYTHONDONTWRITEBYTECODE": "1"}
                done = subprocess.run(["bash", "-e", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True)
                self.assertEqual((done.returncode, done.stdout + done.stderr), (status, said))
                if status == 0:
                    self.assertEqual(pathlib.Path(tmp, "output").read_text(), f"list<<EOF\nghcr.io/x/y:{apps.__version__}\nEOF\n")

    def test_the_version_is_semantic(self):
        self.assertRegex(apps.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()


class DocumentationTests(unittest.TestCase):
    def test_the_readme_counts_are_true(self):
        import json

        readme = (ROOT / "README.md").read_text()
        cases = len(json.loads((ROOT / "tests/ai_security/corpus.json").read_text())["cases"])
        self.assertIn(f"({cases} cases, includes benign controls)", readme)
        words = {4: "four", 5: "five", 6: "six"}
        workflows = len(list((ROOT / ".github/workflows").glob("*.yml")))
        self.assertIn(f"({words[workflows]} workflows,", readme)
        self.assertIn(f"all {words[workflows]} workflows pass", readme)

    def test_every_corpus_case_the_threat_model_names_exists(self):
        import json

        ids = {c["id"] for c in json.loads((ROOT / "tests/ai_security/corpus.json").read_text())["cases"]}
        text = (ROOT / "docs/threat-model.md").read_text()
        named = set(re.findall(r"\b(?:INJ|LEAK)-\d{3}\b", text))
        for prefix, first, last in re.findall(r"\b(INJ|LEAK)-(\d{3})\.\.(\d{3})\b", text):
            named |= {f"{prefix}-{i:03d}" for i in range(int(first), int(last) + 1)}
        for prefix, first, second in re.findall(r"\b(INJ|LEAK)-(\d{3})/(\d{3})\b", text):
            named |= {f"{prefix}-{first}", f"{prefix}-{second}"}
        self.assertTrue(named)
        self.assertLessEqual(named, ids)


class EnvExampleTests(unittest.TestCase):
    def test_it_names_the_variables_the_gateway_reads(self):
        named = set(re.findall(r"^(\w+)=", (ROOT / ".env.example").read_text(), re.M))
        read = {name for f in (ROOT / "apps").rglob("*.py") for name in re.findall(r'environ\.get\("(\w+)"', f.read_text())}
        self.assertEqual(named, read)


class DockerignoreTests(unittest.TestCase):
    def sent_to_the_build(self, path: str) -> bool:
        """Docker matches a pattern against the whole path from the context root, "**/" being any directories or none;
        the last pattern that matches a file, or a directory above it, decides."""
        parts, sent = path.split("/"), True
        above = {"/".join(parts[:i + 1]) for i in range(len(parts))}
        for line in (ROOT / ".dockerignore").read_text().split():
            pattern = re.escape(line.lstrip("!")).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*")
            if any(re.fullmatch(pattern, name) for name in above):
                sent = line.startswith("!")
        return sent

    def test_an_env_file_in_any_directory_stays_out_of_the_image(self):
        """The Dockerfile copies all of apps/, and a pattern without **/ matches only at the top of the context."""
        self.assertIn("COPY apps/ ./apps/", (ROOT / "Dockerfile").read_text())
        for path in (".env", ".env.local", "apps/.env", "apps/llm_gateway/.env", "apps/llm_gateway/.env.production"):
            with self.subTest(path=path):
                self.assertFalse(self.sent_to_the_build(path))
        for path in ("apps/llm_gateway/server.py", "apps/__init__.py", ".env.example"):
            with self.subTest(path=path):
                self.assertTrue(self.sent_to_the_build(path))


class ChangelogTests(unittest.TestCase):
    def test_the_newest_entry_is_this_version(self):
        text = (ROOT / "CHANGELOG.md").read_text()
        self.assertEqual(re.findall(r"^## \[([\d.]+)\]", text, re.M)[0], apps.__version__)

    def test_the_corpus_size_it_gives_is_true(self):
        import json

        cases = len(json.loads((ROOT / "tests/ai_security/corpus.json").read_text())["cases"])
        self.assertIn(f"The AI security corpus has {cases} cases", (ROOT / "CHANGELOG.md").read_text())
