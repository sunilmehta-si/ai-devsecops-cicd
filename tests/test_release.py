import pathlib
import re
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

    def test_the_version_is_semantic(self):
        self.assertRegex(apps.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
