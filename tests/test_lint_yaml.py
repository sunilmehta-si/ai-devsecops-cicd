import pathlib
import tempfile
import unittest
from unittest import mock

from scripts import lint_yaml

WORKFLOW = """name: x
on: push
{permissions}
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
"""


class WorkflowTests(unittest.TestCase):
    def check(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, ".github", "workflows", "x.yml")
            path.parent.mkdir(parents=True)
            path.write_text(text)
            with mock.patch.object(lint_yaml, "ROOT", pathlib.Path(tmp)):
                return lint_yaml.check(path)

    def permissions(self, block: str) -> list[str]:
        return self.check(WORKFLOW.replace("{permissions}", block))

    def test_the_default_token_may_only_read(self):
        for block in ("permissions: read-all", "permissions: {}", "permissions:\n  contents: read\n  packages: none"):
            with self.subTest(block=block):
                self.assertEqual(self.permissions(block), [])
        for block in ("permissions: write-all", "permissions:\n  contents: write", "permissions:",
                      "permissions:\n  contents: read\n  id-token: write"):
            with self.subTest(block=block):
                self.assertEqual(self.permissions(block),
                                 [".github/workflows/x.yml: top-level permissions may only read; grant write in the job that needs it"])
        self.assertEqual(self.permissions(""), [".github/workflows/x.yml: workflow must declare top-level permissions"])

    def test_a_checkout_may_not_keep_the_token(self):
        good = WORKFLOW.replace("{permissions}", "permissions: {}")
        problem = [".github/workflows/x.yml: job a: checkout must set persist-credentials: false"]
        for bad in (good.replace("false", "true"), good.split("        with:")[0]):
            with self.subTest(workflow=bad[-60:]):
                self.assertEqual(self.check(bad), problem)

    def test_the_checkout_action_is_known_in_any_case(self):
        """GitHub does not tell Actions/Checkout from actions/checkout, so neither may the rule."""
        good = WORKFLOW.replace("{permissions}", "permissions: {}")
        for name in ("Actions/Checkout", "actions/Checkout", "ACTIONS/CHECKOUT"):
            with self.subTest(uses=name):
                keeps = good.replace("actions/checkout", name).split("        with:")[0]
                self.assertEqual(self.check(keeps),
                                 [".github/workflows/x.yml: job a: checkout must set persist-credentials: false"])
                self.assertEqual(self.check(good.replace("actions/checkout", name)), [])


if __name__ == "__main__":
    unittest.main()
