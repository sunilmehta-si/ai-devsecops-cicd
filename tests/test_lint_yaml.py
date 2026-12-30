import contextlib
import io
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

    def test_a_job_may_not_take_every_write_permission(self):
        """A job names the writes it needs; write-all hands its steps the whole token, as at the top level."""
        good = WORKFLOW.replace("{permissions}", "permissions: {}")
        for block, refused in (("write-all", True), ("read-all", False), ("{}", False), ("{contents: read, id-token: write}", False)):
            with self.subTest(permissions=block):
                self.assertEqual(self.check(good.replace("    runs-on:", f"    permissions: {block}\n    runs-on:")),
                                 [".github/workflows/x.yml: job a: permissions must name what it may write, not write-all"] if refused else [])

    def test_a_checkout_may_not_keep_the_token(self):
        good = WORKFLOW.replace("{permissions}", "permissions: {}")
        problem = [".github/workflows/x.yml: job a: checkout must set persist-credentials: false"]
        for bad in (good.replace("false", "true"), good.split("        with:")[0]):
            with self.subTest(workflow=bad[-60:]):
                self.assertEqual(self.check(bad), problem)

    def test_a_checkout_may_say_false_in_quotes(self):
        """An action gets each input as text, so checkout reads "false" and false alike, in any case, and drops the token."""
        good = WORKFLOW.replace("{permissions}", "permissions: {}")
        for value, kept in (('"false"', False), ("'False'", False), ('"true"', True), ('"no"', True), ('""', True), ("", True), ("0", True)):
            with self.subTest(value=value):
                self.assertEqual(self.check(good.replace("credentials: false", f"credentials: {value}")),
                                 [".github/workflows/x.yml: job a: checkout must set persist-credentials: false"] if kept else [])

    def test_the_checkout_action_is_known_in_any_case(self):
        """GitHub does not tell Actions/Checkout from actions/checkout, so neither may the rule."""
        good = WORKFLOW.replace("{permissions}", "permissions: {}")
        for name in ("Actions/Checkout", "actions/Checkout", "ACTIONS/CHECKOUT"):
            with self.subTest(uses=name):
                keeps = good.replace("actions/checkout", name).split("        with:")[0]
                self.assertEqual(self.check(keeps),
                                 [".github/workflows/x.yml: job a: checkout must set persist-credentials: false"])
                self.assertEqual(self.check(good.replace("actions/checkout", name)), [])

    def test_a_file_that_is_not_a_workflow_is_a_problem_not_a_traceback(self):
        nothing = [".github/workflows/x.yml: is not a workflow, which is a map with jobs"]
        for text in ("- a\n- b\n", "just text\n", "7\n", "", "# nothing but a comment\n", "---\n"):
            with self.subTest(text=text):
                self.assertEqual(self.check(text), nothing)
        for jobs, where in (("[a, b]", "jobs"), ("text", "jobs"), ("{a: text}", "job a"), ("{a: [b]}", "job a"), ("{a:}", "job a"),
                            ("{a: {steps: text}}", "job a: steps"), ("{a: {steps: {b: c}}}", "job a: steps"),
                            ("{a: {steps: [text]}}", "job a: step 1"), ("{a: {steps: [{run: x}, null]}}", "job a: step 2")):
            kind = "list" if where.endswith("steps") else "map"
            with self.subTest(jobs=jobs):
                self.assertEqual(self.check("permissions: {}\njobs: " + jobs), [f".github/workflows/x.yml: {where} must be a {kind}"])
        keeps = "permissions: {}\njobs: {a: {steps: [{uses: actions/checkout@v7, with: text}]}}"
        self.assertEqual(self.check(keeps), [".github/workflows/x.yml: job a: checkout must set persist-credentials: false"])

    def test_a_file_that_cannot_be_read_is_a_problem_and_the_others_are_checked(self):
        """A byte that is not UTF-8, or a value that looks like a date or a number and is none, ended the lint in a
        traceback that did not name the file."""
        for text, problem in ((b"name: caf\xe9\n", "a.yml: is not UTF-8"), (b"expires: 2026-02-30\n", "a.yml: invalid YAML (ValueError)"),
                              (b"mask: 0b_\n", "a.yml: invalid YAML (ValueError)"), (b"a: [\n", "a.yml: invalid YAML (ParserError)")):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                pathlib.Path(tmp, "a.yml").write_bytes(text)
                pathlib.Path(tmp, "b.yaml").write_text("b:\t1\n")
                with mock.patch.object(lint_yaml, "ROOT", pathlib.Path(tmp)), contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(lint_yaml.main(), 1)
                self.assertEqual(sorted(err.getvalue().splitlines())[:2], [problem, "b.yaml: contains tab characters"])


if __name__ == "__main__":
    unittest.main()
