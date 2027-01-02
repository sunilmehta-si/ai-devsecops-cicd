import unittest

from apps.agent_tools.dispatcher import dispatch
from apps.agent_tools.policy import PolicyDenied, ToolPolicy
from scripts import check_secrets

POLICY = ToolPolicy()


class PolicyTests(unittest.TestCase):
    def test_unknown_tool_denied(self):
        self.assertFalse(dispatch({"tool": "run_shell", "args": {"cmd": "id"}}, POLICY)["ok"])

    def test_write_needs_approval(self):
        call = {"tool": "write_file", "args": {"path": "notes.txt"}}
        self.assertFalse(dispatch(call, POLICY)["ok"])
        self.assertTrue(dispatch(call, POLICY, approved=True)["ok"])

    def test_only_true_is_an_approval(self):
        """An approval read from a form, an environment variable or JSON is often text, and "false" is a true value."""
        call = {"tool": "write_file", "args": {"path": "notes.txt"}}
        for answer in ("false", "no", "denied", "true", 1, {"approved": False}, ["no"], None, 0, ""):
            with self.subTest(approved=answer):
                self.assertEqual(dispatch(call, POLICY, approved=answer),
                                 {"ok": False, "error": "denied: write_file requires human approval"})

    def test_path_traversal_blocked(self):
        for path in ["../etc/passwd", "/etc/shadow", "a/../../root/.ssh", "docs/../../../x"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)

    def test_protected_files_blocked(self):
        for path in [".env", "app/.env.production", ".git/config", ".aws/credentials", "x/id_rsa"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)

    def test_every_kind_of_credential_file_is_blocked(self):
        for path in [".ssh/config", ".ssh/known_hosts", "x/id_ed25519", "x/id_ecdsa", "x/id_dsa", "x/id_ed25519_sk",
                     ".gnupg/private-keys-v1.d/a.key", ".netrc", ".docker/config.json", "web/.npmrc", ".pypirc"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)
        self.assertEqual(POLICY.resolve_path("docs/ssh.md"), "/workspace/docs/ssh.md")
        self.assertEqual(POLICY.resolve_path("docker/Dockerfile"), "/workspace/docker/Dockerfile")

    def test_credentials_files_the_repository_never_commits_are_blocked(self):
        """The secret scanner forbids these names in git, since each holds a login; .git-credentials is what git's own
        "store" helper writes, passwords in plain text."""
        for path in ["credentials.json", "gcp/Credentials.JSON", "kubeconfig", "deploy/KUBECONFIG", "prod.kubeconfig",
                     "x/Prod.KubeConfig", "kubeconfig.", "a\\credentials.json", ".git-credentials", ".kube/config", ".KUBE/Config"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)
        for path in ["docs/credentials.md", "docs/kubeconfig.md", "src/credentials.py", ".gitignore", ".github/workflows/ci.yml"]:
            with self.subTest(path=path):
                self.assertEqual(POLICY.resolve_path(path), f"/workspace/{path}")

    def test_every_file_the_secret_scanner_forbids_is_blocked(self):
        """What may not be committed because it holds a key or a login, an agent may not read either."""
        for pattern in check_secrets.FORBIDDEN_FILES:
            path = "deploy/" + pattern.replace("*", "x")
            with self.subTest(path=path):
                self.assertTrue(check_secrets.forbidden_name(path))
                self.assertRaises(PolicyDenied, POLICY.resolve_path, path)
        for path in ["certs/Server.KEY", "certs\\tls.pem", "tls.key.", "client.p12::$DATA", ".ssh-backup/id_rsa_old"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)
        for path in ["src/key.py", "docs/pem.md", "app/keys.json", "infra/main.tf", "docs/monkey", "src/id_resolver.py"]:
            with self.subTest(path=path):
                self.assertEqual(POLICY.resolve_path(path), f"/workspace/{path}")

    def test_protected_files_blocked_in_any_case(self):
        for path in [".ENV", "app/.Env.local", ".Git/config", "x/ID_RSA", ".AWS/credentials",
                     ".\u017fsh/config", "x/id_r\u017fa", ".aw\u017f/config"]:  # U+017F, long s, folds to "s"
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)

    def test_backslashes_separate_directories(self):
        for path in ["docs\\..\\.env", "..\\..\\etc\\passwd", "a\\.git\\config"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)
        self.assertEqual(POLICY.resolve_path("docs\\readme.md"), "/workspace/docs/readme.md")

    def test_names_windows_reads_as_protected_files(self):
        for path in ["x/id_rsa.", "x/ID_RSA. .", ".git./config", ".aws /credentials", "x/id_rsa::$DATA",
                     ".git::$INDEX_ALLOCATION/config", ".env:stream"]:
            with self.subTest(path=path), self.assertRaises(PolicyDenied):
                POLICY.resolve_path(path)
        self.assertEqual(POLICY.resolve_path("docs/notes..md"), "/workspace/docs/notes..md")

    def test_normal_paths_allowed(self):
        self.assertEqual(POLICY.resolve_path("docs/readme.md"), "/workspace/docs/readme.md")
        self.assertEqual(POLICY.resolve_path("docs/../src/a.py"), "/workspace/src/a.py")

    def test_url_rules(self):
        for url in ["http://api.github.com/x", "https://evil.example/x", "https://user:pw@api.github.com/x",
                    "file:///etc/passwd", "https://169.254.169.254/latest/meta-data"]:
            with self.subTest(url=url), self.assertRaises(PolicyDenied):
                POLICY.check_url(url)
        POLICY.check_url("https://api.github.com/repos/x/y")
        POLICY.check_url("https://api.github.com:443/repos/x/y")

    def test_only_the_https_port(self):
        for url in ["https://api.github.com:8443/x", "https://api.github.com:22/", "https://api.github.com:99999/"]:
            with self.subTest(url=url), self.assertRaises(PolicyDenied):
                POLICY.check_url(url)

    def test_a_url_python_cannot_parse_is_denied(self):
        for url in ["https://[::1", "https://api.github.com]/x", "https://api.github.com\u2100/x"]:
            with self.subTest(url=url):
                self.assertEqual(dispatch({"tool": "http_get", "args": {"url": url}}, POLICY),
                                 {"ok": False, "error": "denied: invalid URL"})

    def test_a_url_with_characters_the_parser_drops_is_denied(self):
        """urlparse removes tabs and line breaks, and what comes before the scheme, so it would judge another URL than
        the one the tool is given."""
        for url in ["https://api.git\nhub.com/x", "https://api.github.com\t/x", "https://api.github.com/x\r\nHost: evil.example",
                    " https://api.github.com/x", "\x01https://api.github.com/x", "https://api.github.com/x\x7f"]:
            with self.subTest(url=url):
                self.assertEqual(dispatch({"tool": "http_get", "args": {"url": url}}, POLICY),
                                 {"ok": False, "error": "denied: invalid URL"})
        self.assertTrue(dispatch({"tool": "http_get", "args": {"url": "https://api.github.com/x?q=a%20b"}}, POLICY)["ok"])

    def test_malformed_calls(self):
        self.assertFalse(dispatch({"tool": 5}, POLICY)["ok"])
        self.assertFalse(dispatch({"tool": "read_file", "args": "x"}, POLICY)["ok"])
        for call in (None, [], "read_file", ["read_file", {"path": ".env"}]):
            with self.subTest(call=call):
                self.assertEqual(dispatch(call, POLICY), {"ok": False, "error": "malformed tool call"})

    def test_a_call_without_a_usable_path_or_url_is_malformed(self):
        for args in ({}, None, [], {"path": None}, {"path": ""}, {"path": [".env"]}, {"path": {"name": ".env"}}, {"path": 7}):
            for tool in ("read_file", "write_file"):
                with self.subTest(tool=tool, args=args):
                    self.assertEqual(dispatch({"tool": tool, "args": args}, POLICY, approved=True),
                                     {"ok": False, "error": "malformed tool call"})
        for args in ({}, {"url": None}, {"url": ["https://api.github.com/"]}):
            with self.subTest(args=args):
                self.assertEqual(dispatch({"tool": "http_get", "args": args}, POLICY),
                                 {"ok": False, "error": "malformed tool call"})
        self.assertTrue(dispatch({"tool": "read_file", "args": {"path": "."}}, POLICY)["ok"])


if __name__ == "__main__":
    unittest.main()
