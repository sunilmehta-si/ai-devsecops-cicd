import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "check_secrets", pathlib.Path(__file__).resolve().parents[1] / "scripts" / "check_secrets.py"
)
cs = importlib.util.module_from_spec(SPEC)
sys.modules["check_secrets"] = cs
SPEC.loader.exec_module(cs)

# Fake tokens are assembled at runtime so this file never contains a real-looking secret.
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
FAKE_ANTHROPIC = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123"
FAKE_KEY_BLOCK = "-----BEGIN " + "RSA PRIVATE KEY-----"


class ScanLineTests(unittest.TestCase):
    def test_detects_known_token_formats(self):
        for label, value in [
            ("aws-access-key-id", FAKE_AWS),
            ("github-token", FAKE_GH),
            ("anthropic-api-key", FAKE_ANTHROPIC),
            ("private-key-block", FAKE_KEY_BLOCK),
        ]:
            with self.subTest(label=label):
                self.assertIn(label, cs.scan_line(f"value = {value}"))

    def test_detects_a_google_api_key_that_ends_in_a_hyphen(self):
        """The last of its 39 characters may be "-", and \\b finds no word boundary between a hyphen and a quote."""
        for last in ("Q", "_", "-"):
            key = "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6" + last
            for line in (f'GOOGLE_KEY="{key}"', f"key: {key}", f"https://maps.example/api?key={key}&v=3"):
                with self.subTest(last=last, line=line[:12]):
                    self.assertIn("google-api-key", cs.scan_line(line))
        self.assertNotIn("google-api-key", cs.scan_line("AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9"))  # longer: not a key

    def test_detects_a_token_right_after_an_escape_or_beside_an_underscore(self):
        """A notebook or a JSON log writes a line break as \\n, whose n is a word character, and so are _ and the letters of
        Chinese and Japanese, so \\b found no start. The gateway redacts a key in each of these places."""
        tokens = (("aws-access-key-id", FAKE_AWS), ("github-token", FAKE_GH), ("anthropic-api-key", FAKE_ANTHROPIC),
                  ("slack-token", "xoxb-" + "1234567890-" + "AbCdEfGhIjKl"), ("google-api-key", "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"),
                  ("github-fine-grained-token", "github_pat_" + "11ABCDEFG0" * 6), ("huggingface-token", "hf_" + "AbCdEfGhIj" * 4),
                  ("stripe-live-key", "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"), ("jwt", "eyJ" + "hbGciOiJIUzI1" + ".eyJ" + "zdWIiOiIxMjM0" + ".c2lnbmF0dXJl"))
        for rule, token in tokens:
            for before, after in (("\\n", '"'), ("\\t", "\\n"), ("\\u003d", '"'), ("?k%3D", "&"), ("_", "."), ("\u5bc6\u94a5", "\u3002")):
                with self.subTest(rule=rule, before=ascii(before)):
                    self.assertIn(rule, cs.scan_line(f'"text{before}{token}{after}'))
        self.assertEqual(cs.scan_line(f"Use _{FAKE_GH}_ here"), ["github-token"])  # Markdown's emphasis
        # A letter or a digit before it makes it part of a longer word, as does one after a token of fixed length.
        for line in ("x" + FAKE_AWS, "task-" + "management-and-scheduling-overview-page", FAKE_AWS + "7", "7" + FAKE_GH):
            with self.subTest(line=line[:8]):
                self.assertEqual(cs.scan_line(line), [])

    def test_detects_a_slack_app_level_token(self):
        self.assertEqual(cs.scan_line("app = " + "xapp-" + "1-A0123456789-" + "9876543210987-" + "ab12cd34" * 8), ["slack-token"])
        self.assertEqual(cs.scan_line("pip install xapp-framework-python"), [])

    def test_detects_a_slack_legacy_workspace_token(self):
        """The gateway redacts xoxo- with the other kinds of Slack token. Two numbers follow it; words do not make a token."""
        self.assertEqual(cs.scan_line("bot = " + "xoxo-" + "523423234235-" + "253423534535-" + "ab12cd34" * 4), ["slack-token"])
        self.assertEqual(cs.scan_line('<ul class="xoxo-blogroll-sidebar">'), [])

    def test_detects_every_kind_of_private_key_block(self):
        for kind in ("ENCRYPTED PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
            with self.subTest(kind=kind):
                self.assertIn("private-key-block", cs.scan_line("-----BEGIN " + kind + "-----"))
        self.assertEqual(cs.scan_line("-----BEGIN " + "PUBLIC KEY-----"), [])

    def test_detects_hardcoded_credential_assignment(self):
        line = 'db_password = "hunter2hunter2hunter2"'  # secret-scan:allow
        self.assertIn("hardcoded-credential", cs.scan_line(line))

    def test_detects_a_credential_under_a_name_in_quotes(self):
        """JSON, a dictionary and a subscript put the name in quotes, which end before the colon or the equals sign."""
        value = "hunter2" * 3
        for line in (f'"password": "{value}"', f"  'api_key': '{value}',", f'config["db_password"] = "{value}"',
                     f"os.environ['API_TOKEN'] = '{value}'", f'{{"user": "admin", "secret": "{value}"}}'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])
        for line in ('"api_key": "your-api-key-goes-here"', '"token": "${GITHUB_TOKEN}"', '"password": "short"',
                     '"password_help": "At least twelve characters"', '["token", "password", "0123456789abcdef"]',
                     # The value names something: the kind of token, a Kubernetes secret, a case of this repository.
                     '"token_type": "access_token"', '"secret_name": "gateway-api-key"',
                     '"synth_secret": "github_fine_grained"'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])

    def test_detects_a_credential_however_the_language_assigns_it(self):
        """Go declares with :=, PHP and Ruby map with =>, and typed languages put the type between name and value."""
        value = "hunter2" * 3
        for line in (f'password := "{value}"', f"'db_password' => '{value}',", f':api_key => "{value}"',
                     f'API_KEY: str = "{value}"', f'password: Optional[str] = "{value}"',
                     f'const apiKey: string = "{value}";', f'val password: String = "{value}"',
                     f'let token: &str = "{value}";'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])
        for line in ('password := os.Getenv("DATABASE_PASSWORD")', 'token: str = os.environ["GATEWAY_API_TOKEN"]',
                     "'password' => env('DATABASE_PASSWORD'),", 'password: str = "<set-in-secret-manager>"',
                     'tokens.map(token => "t-" + token)'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])

    def test_ignores_placeholders_and_references(self):
        for line in [
            'api_key = "your-api-key-goes-here"',
            'token: "${GITHUB_TOKEN}"',
            'password = "<set-in-secret-manager>"',
            "token: ${{ secrets.GITHUB_TOKEN }}",
        ]:
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])

    def test_a_placeholder_does_not_hide_a_credential_later_in_the_line(self):
        line = "{user_password: 'changeme-please', admin_password: 'hunter2hunter2'}"  # secret-scan:allow
        self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])

    def test_a_setting_that_is_no_credential_does_not_hide_the_one_after_it(self):
        """A declared type may hold a comma and spaces, so "secretName: tls, password" read as a name with its type."""
        value = "hunter2" * 3
        for line in (f'{{secretName: tls, password: "{value}"}}', f'connect(token_type: String, password: "{value}")',
                     f'def connect(password_file: str, password="{value}"):', f'{{passwordFile: a, tokenType: b, apiKey: "{value}"}}'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])
        for line in ('password_file: str = "/run/secrets/db_password"', '{secretName: tls, password: "${DB_PASSWORD_V2}"}',
                     'def connect(user: str, password_file="/run/secrets/db_password"):'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])

    def test_a_long_line_is_scanned_in_time_that_grows_with_its_length(self):
        """An image in base64, a hex dump or a minified bundle is one line of name characters. The credential rule
        looked for a name from every character of it to its end: these two lines took 13 seconds each, 1 MB hours."""
        for label, line in (("hex", "0123456789abcdef" * 2000), ("names", "token" * 600)):
            with self.subTest(line=label):
                start = time.perf_counter()
                self.assertEqual(cs.scan_line(line), [])
                self.assertLess(time.perf_counter() - start, 2)
        line = "0123456789abcdef" * 2000 + ' db.password = "hunter2hunter2hunter2"'  # secret-scan:allow
        self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])

    def test_a_tokenizer_is_not_a_token(self):
        """The name of a model's tokenizer is in every LLM configuration, and "token" is only how the word starts."""
        for line in ('tokenizer = "bert-base-uncased"', 'tokenizer_class: "PreTrainedTokenizerFast"',
                     'TOKENIZER_NAME = "sentence-transformers/all-MiniLM-L6-v2"', "tokenization = 'whitespace-and-punct'",
                     'tokeniser: "cl100k_base_tiktoken"'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])
        for line in ('tokenizer_token = "hunter2hunter2hunter2"', 'hf_token = "hunter2hunter2hunter2"'):  # secret-scan:allow
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])

    def test_detects_a_credential_without_quotes_in_a_name_value_line(self):
        """Properties and env files, a compose environment list, a Dockerfile and a shell export quote nothing."""
        value = "hunter2" * 3
        for line in (f"spring.datasource.password={value}", f"      - POSTGRES_PASSWORD={value}", f'  - "API_TOKEN={value}"',
                     f"export AWS_SECRET_ACCESS_KEY={value}", f"ENV DJANGO_SECRET_KEY={value}", f"DB_PASSWORD={value}\r\n",
                     f"api.key={value}", f"RABBITMQ_PASSWD={value}#1!"):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])
        # References, placeholders, paths, other settings and code; "|" stands for "=", so no scanner reads them as keys.
        harmless = """GATEWAY_API_KEY|
            DB_PASSWORD|${DB_PASSWORD_V2}
            TOKEN|$(vault read -field|token kv2/ci)
            API_KEY|your-api-key-1234
            API_KEY|replace-with-24-characters
            DB_PASSWORD|changeme12345
            DB_PASSWORD_FILE|/run/secrets/db2_password
            API_TOKEN|/run/secrets/token2
            MAX_TOKENS|16384
            TOKENIZER|bert-base-uncased-v2
            SECRET_STORE|aws-secretsmanager-eu-west-1
            password|read_password2()
            api_key|settings.api_key_v2,
            token|os.environ['TOKEN_V2_NAME']
            TOKEN|release-token make publish2
            password || password2password2
            api_key|api_key_from_vault
            if token|0123456789abcdef in line"""
        for line in harmless.replace("|", "=").splitlines():
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])

    def test_where_a_credential_is_kept_is_not_the_credential(self):
        """The name says the value is a file, a path, an address or a name: what to write in place of a secret."""
        for line in ('token_url: "https://login.example-idp.com/oauth2/token"', 'tokenEndpoint = "https://idp.corp.dev/token"',
                     'password_file = "/run/secrets/db_password"', 'API_KEY_PATH="/etc/gateway/api-key.txt"',
                     'secretName: "gateway-tls-cert"', '"passwordFile": "/run/secrets/postgres.txt"',
                     'secret.name = "gateway-api-key"', 'token_type = "urn:ietf:params:oauth:access"',
                     'ACCESS_KEY_HEADER: "X-Gateway-Access-Key"'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), [])
        value = "hunter2" * 3
        for line in (f'password_file_token = "{value}"', f'secret_profile = "{value}"', f'token_filed = "{value}"',
                     # An address can carry the credential itself.
                     f'token_url = "https://admin:{value}@db.corp.dev/x"', f'secret_url = "https://api.corp.dev/x?sig={value}"',  # secret-scan:allow
                     f'secret_url = "https://hooks.corp.dev/T01/{value}"', f'token_url = "{value}"'):
            with self.subTest(line=line):
                self.assertEqual(cs.scan_line(line), ["hardcoded-credential"])
        self.assertEqual(cs.scan_line(f'token_file = "{FAKE_GH}"'), ["github-token"])  # a known format counts under any name

    def test_allow_marker_suppresses_finding(self):
        self.assertEqual(cs.scan_line(f"x = {FAKE_AWS}  # secret-scan:allow"), [])


class FilenameTests(unittest.TestCase):
    def test_forbidden_names(self):
        for name in [".env", ".env.production", "deploy/tls.key", "ca.pem", "terraform.tfstate", "kubeconfig",
                     "keys/id_ecdsa", "keys/id_dsa", "home/.git-credentials"]:
            with self.subTest(name=name):
                self.assertTrue(cs.forbidden_name(name))

    def test_forbidden_names_in_any_case(self):
        """Windows tools write SERVER.PFX and Cert.PEM, and on macOS and Windows .ENV is the file .env names."""
        for name in ["Server.PEM", "backup/CLIENT.PFX", ".ENV", ".Env.Production", "keys/ID_RSA", "Terraform.TFSTATE",
                     "tls.Key", "KUBECONFIG"]:
            with self.subTest(name=name):
                self.assertTrue(cs.forbidden_name(name))
        for name in [".ENV.EXAMPLE", "README.MD", "KEYS.md"]:
            with self.subTest(name=name):
                self.assertFalse(cs.forbidden_name(name))

    def test_git_ignores_every_kind_of_file_the_scanner_forbids(self):
        """SECURITY.md says .gitignore blocks keys, env files and state files; the scanner is only the second net."""
        ignored = set((pathlib.Path(cs.__file__).parents[1] / ".gitignore").read_text().split())
        self.assertEqual([pattern for pattern in cs.FORBIDDEN_FILES if pattern not in ignored], [])

    def test_allowed_names(self):
        for name in [".env.example", "README.md", "app/main.py"]:
            with self.subTest(name=name):
                self.assertFalse(cs.forbidden_name(name))


class DiffParsingTests(unittest.TestCase):
    def test_only_added_lines_are_scanned(self):
        diff = f"+++ b/app.py\n-old = {FAKE_AWS}\n+new = {FAKE_GH}\n"
        findings = cs.scan_added(diff)
        self.assertEqual([f.rule for f in findings], ["github-token"])
        self.assertEqual(findings[0].where, "app.py")

    def test_an_added_line_starting_with_plus_plus_is_scanned(self):
        diff = (f"diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,3 @@\n ctx\n-gone\n"
                f"+++ key = {FAKE_AWS}\n+x = 1\n\\ No newline at end of file\n"
                f"diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -0,0 +1 @@\n+t = {FAKE_GH}\n")
        self.assertEqual([(f.rule, f.where) for f in cs.scan_added(diff)],
                         [("aws-access-key-id", "a.py"), ("github-token", "b.py")])

    def test_only_a_newline_ends_a_line_of_a_diff(self):
        """str.splitlines also splits at a form feed, a lone carriage return and U+2028, which git keeps in the line."""
        for char in ("\f", "\r", "\v", "\x1c", "\x85", "\u2028"):
            with self.subTest(char=ascii(char)):
                diff = (f"diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,2 @@\n+x{char}k = {FAKE_AWS}\n"
                        f"+++ t = {FAKE_GH}\n")
                self.assertEqual([f.rule for f in cs.scan_added(diff)], ["aws-access-key-id", "github-token"])

    def test_rendered_finding_never_prints_full_secret(self):
        rendered = cs.Finding("github-token", "a.py", "x = " + FAKE_GH).render()
        self.assertNotIn(FAKE_GH, rendered)


class RepositoryTests(unittest.TestCase):
    """The three modes in a repository of their own."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        # Nothing of the caller's git: inside a hook GIT_DIR and GIT_INDEX_FILE name the repository being committed to.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.git("init", "-q")

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], check=True, capture_output=True)

    def scan(self, files: dict[str, bytes]) -> dict[str, list[tuple[str, str]]]:
        """Adds the files, scans them staged, in the working tree and, once committed, in the history."""
        for name, content in files.items():
            pathlib.Path(name).write_bytes(content)
        self.git("add", "-A")
        found = {"staged": cs.run_staged(), "all": cs.run_all()}
        self.git("commit", "-q", "-m", "x")
        found["history"] = cs.run_history()
        return {mode: [(f.rule, f.where.split(":", 1)[1] if mode == "history" else f.where) for f in findings]
                for mode, findings in found.items()}

    def test_a_file_name_outside_ascii_is_scanned(self):
        found = self.scan({"cl\u00e9.pem": b"x\n", "a.txt": b"x\n", "r\u00e9glages.txt": f"k = {FAKE_AWS}\n".encode()})
        for mode, where in (("staged", "r\u00e9glages.txt"), ("all", "r\u00e9glages.txt:1"), ("history", "r\u00e9glages.txt")):
            with self.subTest(mode=mode):
                self.assertEqual(found[mode], [("forbidden-file", "cl\u00e9.pem"), ("aws-access-key-id", where)])

    def test_a_file_name_with_spaces_is_one_name(self):
        found = self.scan({"how to use .env files.md": b"x\n", "my notes.txt": f"k = {FAKE_AWS}\n".encode()})
        for mode, where in (("staged", "my notes.txt"), ("all", "my notes.txt:1"), ("history", "my notes.txt")):
            with self.subTest(mode=mode):
                self.assertEqual(found[mode], [("aws-access-key-id", where)])

    def test_a_file_name_git_puts_in_quotes_is_named(self):
        """A quote, a backslash or a tab in a name still puts it in quotes in a diff, with core.quotePath off. The name was
        not read, and the finding named the file before it, which is all a developer is told."""
        for name in ('a "b" \u00e9.txt', "a\\b.txt", "a\tb.txt", "a\\303.txt"):
            with self.subTest(name=name):
                found = self.scan({"a": f"{name}\n".encode(), name: f"{name!r} k = {FAKE_AWS}\n".encode()})
                self.assertEqual(found["staged"], [("aws-access-key-id", name)])
                self.assertIn(("aws-access-key-id", name), found["history"])

    def test_a_line_only_a_merge_adds_is_scanned_whole(self):
        """git shows a merge commit against all its parents at once, with a + for each of them before the line."""
        self.scan({"app.env.txt": b"a=1\n"})
        branch = subprocess.run(["git", "branch", "--show-current"], check=True, capture_output=True, text=True).stdout.strip()
        self.git("checkout", "-q", "-b", "side")
        self.scan({"app.env.txt": b"a=2\n"})
        self.git("checkout", "-q", branch)
        self.scan({"app.env.txt": b"a=3\n"})
        self.git("merge", "-q", "-s", "ours", "--no-commit", "side")
        line = "DB_PASS" + "WORD=" + "hunter2" * 3
        self.scan({"app.env.txt": f"a=3\n{line}\n".encode()})
        pathlib.Path("app.env.txt").write_text("a=4\n")
        self.git("commit", "-q", "-a", "-m", "removed")
        self.assertEqual([(f.rule, f.where.split(":", 1)[1]) for f in cs.run_history()], [("hardcoded-credential", "app.env.txt")])

    def test_the_users_diff_settings_do_not_hide_a_line(self):
        config = pathlib.Path(".git/config")
        plain = config.read_text()
        for setting in ('[diff]\n\texternal = true\n', "[diff]\n\tnoprefix = true\n", "[diff]\n\tmnemonicPrefix = true\n"):
            with self.subTest(setting=setting.split()[1]):
                config.write_text(plain + setting)
                name = setting.split()[1] + ".txt"
                found = self.scan({name: f"k = {FAKE_AWS}\n".encode()})
                self.assertEqual(found["staged"], [("aws-access-key-id", name)])
                self.assertIn(("aws-access-key-id", name), found["history"])

    def test_the_users_settings_do_not_hide_the_first_commit_or_a_directory(self):
        """git show can be set to show nothing of the first commit, and a diff to stop at the current directory: with either
        the scan passed."""
        config = pathlib.Path(".git/config")
        plain = config.read_text()
        pathlib.Path("docs").mkdir()
        pathlib.Path("docs", "a.txt").write_text("a\n")
        found = self.scan({"a.txt": f"k = {FAKE_AWS}\n".encode(), "b.pem": b"b\n"})["history"]
        self.assertEqual(found, [("forbidden-file", "b.pem"), ("aws-access-key-id", "a.txt")])
        pathlib.Path("a.txt").write_text(f"k = {FAKE_AWS}\nt = {FAKE_GH}\n")
        self.git("add", "a.txt")
        os.chdir("docs")
        config = pathlib.Path("..", config)
        for setting in ("[log]\n\tshowRoot = false\n", "[diff]\n\trelative = true\n"):
            with self.subTest(setting=setting):
                config.write_text(plain + setting)
                self.assertEqual([(f.rule, f.where.split(":", 1)[1]) for f in cs.run_history()], found)
                self.assertEqual([(f.rule, f.where) for f in cs.run_staged()], [("github-token", "a.txt")])

    def test_a_signature_git_shows_does_not_hide_a_forbidden_file(self):
        """With log.showSignature, git show prints what it finds of a commit's signature first, and that text ran into the
        name of the commit's first file: a signed commit of .env passed."""
        config = pathlib.Path(".git/config")
        self.scan({".env": b"x\n"})
        tree = subprocess.run(["git", "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
        # Signed with nothing that verifies, so that the test needs no key: git says so where it would name the signer.
        signature = "".join(f"\n {line}" for line in ("AAAA", "-----END " + "SSH SIGNATURE-----"))
        commit = (f"tree {tree}\nauthor t <t@example.com> 1 +0000\ncommitter t <t@example.com> 1 +0000\n"
                  f"gpgsig -----BEGIN SSH SIGNATURE-----{signature}\n\nsigned\n")
        signed = subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--stdin"], input=commit.encode(), check=True,
                                capture_output=True).stdout.decode().strip()
        self.git("reset", "-q", "--hard", signed)
        self.git("reflog", "expire", "--expire=now", "--all")
        config.write_text(config.read_text() + "[log]\n\tshowSignature = true\n")
        self.assertEqual([(f.rule, f.where) for f in cs.run_history()], [("forbidden-file", f"{signed[:8]}:.env")])

    def test_a_link_is_scanned_as_git_stores_it(self):
        """git stores where a link points, not the file there. --all read that file: a key in a file outside the repository
        was a finding, one in the target itself was not, and a link to itself ended in a traceback."""
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        pathlib.Path(outside.name, "login").write_text(f"k = {FAKE_AWS}\n")
        for name, target in (("elsewhere", f"{outside.name}/login"), ("key", f"/srv/{FAKE_AWS}/x"), ("loop", "loop"),
                             ("gone", "nowhere"), ("directory", outside.name)):
            os.symlink(target, name)
        found = self.scan({"a.txt": b"x\n"})
        self.assertEqual(found, {"staged": [("aws-access-key-id", "key")], "all": [("aws-access-key-id", "key:1")],
                                 "history": [("aws-access-key-id", "key")]})

    def test_a_file_git_takes_for_binary_is_scanned(self):
        found = self.scan({".gitattributes": b"*.lock -diff\n", "a.lock": f"k = {FAKE_AWS}\n".encode(),
                           "utf16.txt": f"k = {FAKE_AWS}\r\n".encode("utf-16")})  # what PowerShell's > writes
        for mode in found:
            with self.subTest(mode=mode):
                self.assertEqual([where.split(":")[0] for _, where in found[mode]], ["a.lock", "utf16.txt"])

    def test_the_first_line_of_a_file_with_a_byte_order_mark_is_scanned(self):
        """Notepad and PowerShell put the mark at the start, and a NAME=value line is one that nothing comes before."""
        line = "DB_PASS" + "WORD=" + "hunter2" * 3 + "\r\n"
        found = self.scan({f"{code}.txt": line.encode(code) for code in ("utf-16", "utf-8", "utf-8-sig")})
        for mode in found:
            with self.subTest(mode=mode):
                self.assertEqual([where.split(":")[0] for _, where in found[mode]], ["utf-16.txt", "utf-8-sig.txt", "utf-8.txt"])

    def test_a_line_with_a_page_break_or_a_lone_carriage_return_is_scanned(self):
        """Through git itself: Python's text mode would turn the carriage return into a newline before the parser."""
        found = self.scan({"a.txt": f"x\rk = {FAKE_AWS}\n".encode(), "b.txt": f"x\fk = {FAKE_AWS}\n".encode()})
        for mode in found:
            with self.subTest(mode=mode):
                self.assertEqual([where.split(":")[0] for _, where in found[mode]], ["a.txt", "b.txt"])

    def test_every_mode_scans_the_whole_repository_from_a_subdirectory(self):
        """git ls-files lists only what is below the current directory, so --all passed with a key in the file beside."""
        pathlib.Path("docs", "notes").mkdir(parents=True)
        self.scan({"app.py": f"k = {FAKE_AWS}\n".encode(), "docs/a.txt": f"k = {FAKE_AWS}\n".encode()})
        os.chdir("docs/notes")
        self.assertEqual([f.where for f in cs.run_all()], ["app.py:1", "docs/a.txt:1"])
        self.assertEqual([f.where.split(":", 1)[1] for f in cs.run_history()], ["app.py", "docs/a.txt"])

    def test_the_hook_is_installed_in_the_repository_of_the_script(self):
        """Run from another repository, it set that one's hooks path, which switches off the hooks it has."""
        source = pathlib.Path(cs.__file__).parents[1]
        for name in ("scripts/install-hooks.sh", "scripts/check_secrets.py", ".githooks/pre-commit"):
            pathlib.Path("clone", name).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path("clone", name).write_bytes((source / name).read_bytes())
        self.git("-C", "clone", "init", "-q")
        subprocess.run(["sh", "clone/scripts/install-hooks.sh"], check=True, capture_output=True)
        self.assertNotIn("hooksPath", pathlib.Path(".git/config").read_text())
        pathlib.Path("clone", "a.txt").write_text(f"k = {FAKE_AWS}\n")
        self.git("-C", "clone", "add", "a.txt")
        with self.assertRaises(subprocess.CalledProcessError) as refused:
            self.git("-C", "clone", "commit", "-q", "-m", "x")
        self.assertIn(b"[aws-access-key-id] a.txt", refused.exception.stderr)

    def test_a_file_that_is_not_utf8_is_scanned(self):
        found = self.scan({"legacy.ini": b"; caf\xe9\nkey = " + FAKE_AWS.encode() + b"\n"})
        for mode in found:
            with self.subTest(mode=mode):
                self.assertEqual([rule for rule, _ in found[mode]], ["aws-access-key-id"])


if __name__ == "__main__":
    unittest.main()
