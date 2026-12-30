"""scripts/override_lock.py puts an overridden version, with its hashes, in place of the resolved one."""
import unittest

from scripts import override_lock

LOCK = """#
# header
#
mcp==1.29.0 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
    # via semgrep
wcmatch==8.5.2 \\
    --hash=sha256:cccc
    # via semgrep
"""


class OverrideLockTests(unittest.TestCase):
    def test_replaces_the_entry_and_keeps_the_rest(self):
        out = override_lock.apply(LOCK, {"mcp": "1.30.0"}, get_hashes=lambda n, v: ["1111", "2222"], source="o.txt")
        self.assertIn("mcp==1.30.0 \\\n    --hash=sha256:1111 \\\n    --hash=sha256:2222\n    # via semgrep\n    # overridden by o.txt", out)
        self.assertNotIn("1.29.0", out)
        self.assertIn("wcmatch==8.5.2 \\\n    --hash=sha256:cccc\n    # via semgrep\n", out)
        self.assertTrue(out.startswith("#\n# header\n#\n"))
        # Running it again changes nothing.
        self.assertEqual(override_lock.apply(out, {"mcp": "1.30.0"}, get_hashes=lambda n, v: ["1111", "2222"], source="o.txt"), out)

    def test_the_environment_marker_of_the_entry_is_kept(self):
        """Without it pip installs the package everywhere, here on Linux a package the tool needs only on Windows."""
        for marker in (' ; sys_platform == "win32"', '; python_version < "3.11" and os_name == "nt"'):
            with self.subTest(marker=marker):
                lock = LOCK + f"zipp==3.1.0{marker} \\\n    --hash=sha256:dddd\n    # via semgrep\n"
                out = override_lock.apply(lock, {"zipp": "3.2.0"}, get_hashes=lambda n, v: ["1111"], source="o.txt")
                self.assertIn(f"\nzipp==3.2.0{marker} \\\n    --hash=sha256:1111\n    # via semgrep\n", out)
                self.assertEqual(override_lock.apply(out, {"zipp": "3.2.0"}, get_hashes=lambda n, v: ["1111"], source="o.txt"), out)

    def test_a_package_is_found_under_each_spelling_of_its_name(self):
        """pip takes typing_extensions, as PyPI shows it, and typing-extensions, as the lock has it, for one package."""
        lock = LOCK + "ruamel-yaml-clib==0.2.15 \\\n    --hash=sha256:dddd\n    # via ruamel-yaml\n"
        for name in ("ruamel-yaml-clib", "ruamel.yaml.clib", "ruamel_yaml_clib", "Ruamel.Yaml__clib"):
            with self.subTest(name=name):
                out = override_lock.apply(lock, override_lock.overrides(f"{name}==0.2.16\n"), lambda n, v: ["1111"], "o.txt")
                self.assertIn("\nruamel-yaml-clib==0.2.16 \\\n    --hash=sha256:1111\n    # via ruamel-yaml\n", out)
        with self.assertRaisesRegex(SystemExit, "line 2: ruamel-yaml is pinned already"):
            override_lock.overrides("ruamel.yaml==0.19.2\nruamel_yaml==0.19.3\n")

    def test_an_override_older_than_the_lock_is_an_error(self):
        """Once the tool allows a newer version, the line left in the overrides put the older one back, with its advisories."""
        def run(locked: str, wanted: str) -> str:
            return override_lock.apply(f"mcp=={locked} \\\n    --hash=sha256:aaaa\n", {"mcp": wanted}, lambda n, v: ["1111"], "o.txt")

        for locked, wanted in (("1.32.0", "1.30.0"), ("1.30.1", "1.30"), ("1.30.0", "1.9.9"), ("2026.10", "2026.9.1"), ("1!0.1", "3.0")):
            with self.subTest(locked=locked, wanted=wanted):
                with self.assertRaisesRegex(SystemExit, f"^mcp: the lock already has {locked}, newer than {wanted}; drop the line from o.txt$"):
                    run(locked, wanted)
        for locked, wanted in (("1.29.0", "1.30.0"), ("1.9.9", "1.30.0"), ("1.30.0", "1.30.0"), ("1.30.0", "1.30"), ("8.5.2", "13.0")):
            with self.subTest(locked=locked, wanted=wanted):
                self.assertIn(f"mcp=={wanted} ", run(locked, wanted))

    def test_a_package_named_twice_is_an_error(self):
        """The last line won, so an older pin below a newer one was the one written."""
        with self.assertRaisesRegex(SystemExit, "line 3: mcp is pinned already"):
            override_lock.overrides("mcp==1.31.0\nwcmatch==11.2\nMCP==1.30.0\n")

    def test_an_override_the_lock_does_not_hold_is_an_error(self):
        with self.assertRaises(SystemExit):
            override_lock.apply(LOCK, {"jinja2": "3.1.6"}, get_hashes=lambda n, v: ["1111"])

    def test_reads_pins_and_skips_comments(self):
        self.assertEqual(override_lock.overrides("# why\nmcp==1.30.0\n\nwcmatch==11.2\n"), {"mcp": "1.30.0", "wcmatch": "11.2"})


    def test_a_line_that_is_not_a_pin_is_an_error_not_a_comment(self):
        """Skipped, it would leave the version with the advisory in the lock and nobody told."""
        self.assertEqual(override_lock.overrides("mcp==1.30.0  # GHSA-qx49-fqc8-xw99\n  # note\n"), {"mcp": "1.30.0"})
        for line in ("mcp>=1.30.0", "mcp 1.30.0", "mcp==", "mcp[cli]==1.30.0"):
            with self.subTest(line=line), self.assertRaisesRegex(SystemExit, "line 2: .*name==version"):
                override_lock.overrides(f"wcmatch==11.2\n{line}\n")


if __name__ == "__main__":
    unittest.main()
