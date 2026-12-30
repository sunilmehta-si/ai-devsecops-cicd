import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "model_manifest.py"
spec = importlib.util.spec_from_file_location("model_manifest", path)
mm = importlib.util.module_from_spec(spec)
sys.modules["model_manifest"] = mm
spec.loader.exec_module(mm)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "model.safetensors").write_bytes(b"weights-v1")
        (self.root / "config.json").write_text("{}")
        self.manifest = mm.create(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_directory_verifies(self):
        self.assertEqual(mm.verify(self.root, self.manifest), [])

    def test_tampered_weights_detected(self):
        (self.root / "model.safetensors").write_bytes(b"weights-v1-backdoor")
        self.assertEqual(mm.verify(self.root, self.manifest), ["modified: model.safetensors"])

    def test_added_and_removed_files_detected(self):
        (self.root / "config.json").unlink()
        (self.root / "extra.py").write_text("print('x')")
        self.assertEqual(mm.verify(self.root, self.manifest), ["missing: config.json", "unexpected: extra.py"])

    def test_only_the_manifest_itself_is_left_out(self):
        """A file of that name in a subdirectory is one of the model's files."""
        (self.root / "adapter").mkdir()
        (self.root / "adapter" / "MANIFEST.json").write_text('{"loader": "x"}')
        self.assertEqual(mm.verify(self.root, self.manifest), ["unexpected: adapter/MANIFEST.json"])
        manifest = mm.create(self.root)
        self.assertIn("adapter/MANIFEST.json", manifest["files"])
        (self.root / "adapter" / "MANIFEST.json").write_text('{"loader": "y"}')
        self.assertEqual(mm.verify(self.root, manifest), ["modified: adapter/MANIFEST.json"])

    def test_a_linked_directory_is_refused(self):
        """The files behind it are not hashed, so neither create nor verify can vouch for them."""
        with tempfile.TemporaryDirectory() as outside:
            pathlib.Path(outside, "weights.pkl").write_bytes(b"x")
            (self.root / "extra").symlink_to(outside, target_is_directory=True)
            self.assertEqual(mm.verify(self.root, self.manifest), ["linked directory, not covered: extra"])
            with self.assertRaisesRegex(ValueError, "extra"):
                mm.create(self.root)

    def test_pickle_formats_refused(self):
        (self.root / "weights.pkl").write_bytes(b"x")
        with self.assertRaises(ValueError):
            mm.create(self.root)

    def test_a_lightning_checkpoint_is_a_pickle_too(self):
        """torch.load opens a .ckpt file as it does a .pt file, and runs the code pickled in it."""
        for name in ("epoch=3-step=900.ckpt", "LAST.CKPT"):
            with self.subTest(name=name):
                (self.root / name).write_bytes(b"x")
                with self.assertRaisesRegex(ValueError, "unsafe serialization formats refused: " + name):
                    mm.create(self.root)
                (self.root / name).unlink()

    def test_cli_round_trip(self):
        self.assertEqual(mm.main(["create", str(self.root)]), 0)
        self.assertEqual(mm.main(["verify", str(self.root)]), 0)
        (self.root / "config.json").write_text('{"tampered": true}')
        self.assertEqual(mm.main(["verify", str(self.root)]), 1)

    def run_cli(self, *argv: str) -> tuple[int, str]:
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            return mm.main(list(argv)), err.getvalue()

    def test_verify_says_what_is_wrong_with_a_manifest_it_cannot_use(self):
        """Each of these ended in a traceback (FileNotFoundError, JSONDecodeError, KeyError, TypeError)."""
        manifest = self.root / "MANIFEST.json"
        self.assertEqual(self.run_cli("verify", str(self.root)), (1, f"cannot read {manifest}: No such file or directory\n"))
        for text, problem in (("", "is not JSON"), ("{not json", "is not JSON"), ("[]", "has no map of files"),
                              ('{"version": 1}', "has no map of files"), ('{"files": null}', "has no map of files"),
                              ('{"files": ["model.safetensors"]}', "has no map of files")):
            with self.subTest(manifest=text):
                manifest.write_text(text)
                status, err = self.run_cli("verify", str(self.root))
                self.assertEqual(status, 1)
                self.assertIn(f"{manifest} {problem}", err)

    def test_a_file_that_cannot_be_read_is_the_one_named(self):
        """verify said it could not read the manifest, whichever file it was, and create ended in a traceback."""
        self.assertEqual(self.run_cli("create", str(self.root))[0], 0)
        weights = self.root / "model.safetensors"
        read = pathlib.Path.open

        def refuse(path, *args, **kwargs):  # chmod 0 would not stop a test that runs as root
            if path == weights:
                raise PermissionError(13, "Permission denied", str(path))
            return read(path, *args, **kwargs)

        with mock.patch.object(pathlib.Path, "open", refuse):
            for command in ("create", "verify"):
                with self.subTest(command=command):
                    self.assertEqual(self.run_cli(command, str(self.root)), (1, f"cannot read {weights}: Permission denied\n"))
        self.assertEqual(self.run_cli("verify", str(self.root)), (0, ""))
        with mock.patch.object(pathlib.Path, "write_text", side_effect=OSError(30, "Read-only file system", str(self.root / "MANIFEST.json"))):
            self.assertEqual(self.run_cli("create", str(self.root)), (1, f"cannot write {self.root / 'MANIFEST.json'}: Read-only file system\n"))

    def test_a_manifest_of_no_files_vouches_for_nothing(self):
        """A download that failed leaves an empty directory; it was given a manifest, and that manifest verified."""
        with tempfile.TemporaryDirectory() as empty:
            manifest = pathlib.Path(empty, "MANIFEST.json")
            self.assertEqual(self.run_cli("create", empty), (1, f"{empty} holds no files\n"))
            self.assertFalse(manifest.exists())
            manifest.write_text('{"files": {}, "version": 1}')
            self.assertEqual(self.run_cli("verify", empty), (1, f"{manifest} names no files\n"))

    def test_a_directory_that_is_not_there_is_reported(self):
        missing = self.root / "no-such-model"
        for command in ("create", "verify"):
            with self.subTest(command=command):
                self.assertEqual(self.run_cli(command, str(missing)), (1, f"{missing} is not a directory\n"))
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
