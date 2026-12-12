from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().with_name("bwrap-root-ids.py")
SPEC = importlib.util.spec_from_file_location("bwrap_root_ids", SCRIPT)
ids = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ids)
FIXTURES = SCRIPT.parents[2] / "src/mxc-sdk/tests/fixtures/bubblewrap/root_allocations.json"


class RootIdFixtures(unittest.TestCase):
    def test_existing_allocations_match_the_runtime_fixtures(self):
        fixtures = json.loads(FIXTURES.read_text())
        names, uids, gids = ids.accounts(fixtures["passwd"], fixtures["group"])
        for case in fixtures["cases"]:
            for occupied in (uids, gids):
                with self.subTest(allocations=case["allocations"]):
                    if case["expect"] == "invalid":
                        with self.assertRaises(ValueError):
                            ids.existing_range(ids.allocations(case["allocations"]), occupied, names)
                    else:
                        expected = None if case["expect"] == "missing" else case["expect"]
                        self.assertEqual(
                            ids.existing_range(ids.allocations(case["allocations"]), occupied, names),
                            expected,
                        )

    def test_selects_independent_nonconflicting_ranges(self):
        records = ids.allocations("user:100000:65536\n")
        self.assertEqual(ids.free_range(records, {0, 1000}, 100000, 500000), 165536)
        self.assertEqual(ids.free_range(records, {170000}, 100000, 500000), 170001)
        with self.assertRaises(ValueError):
            ids.free_range(records, set(), 100000, 200000)

    def test_existing_root_allocation_must_not_contain_host_accounts(self):
        records = ids.allocations("root:100000:65536\n")
        self.assertEqual(ids.existing_range(records, {1000, 165536}, {"root"}), 100000)
        with self.assertRaises(ValueError):
            ids.existing_range(records, {101000}, {"root"})

    def test_validates_both_account_databases_and_the_pool(self):
        names, uids, gids = ids.accounts("root:x:0:0::/:/bin/sh\nu:x:1000:300000::/:/bin/sh\n",
                                       "root:x:0:\ng:x:400000:\n")
        self.assertEqual(names, {"root"})
        self.assertEqual(uids, {0, 1000})
        self.assertEqual(gids, {0, 300000, 400000})
        for text in ("SUB_UID_MIN 0\n", "SUB_UID_MIN 100000\nSUB_UID_MAX 100001\n",
                     "SUB_UID_MIN 100000\nSUB_UID_MIN 200000\nSUB_UID_MAX 500000\n"):
            with self.assertRaises(ValueError):
                ids.pool_limits(text, "subuid")

    def test_omitted_pool_settings_use_shadow_defaults(self):
        for kind, prefix in (("subuid", "SUB_UID_"), ("subgid", "SUB_GID_")):
            for contents, expected in (
                ("# SUB_UID_MIN 100000\n# SUB_GID_MAX 600100000\n", (100000, 600100001)),
                (f"{prefix}MIN 200000\n", (200000, 600100001)),
                (f"{prefix}MAX 300000\n", (100000, 300001)),
            ):
                with self.subTest(kind=kind, contents=contents):
                    self.assertEqual(ids.pool_limits(contents, kind), expected)

    def test_default_pool_still_excludes_allocations_and_host_accounts(self):
        minimum, limit = ids.pool_limits("", "subuid")
        records = ids.allocations("user:100000:65536\n")
        self.assertEqual(ids.free_range(records, {170000}, minimum, limit), 170001)
        with self.assertRaises(ValueError):
            ids.pool_limits("SUB_UID_MAX 100001\n", "subuid")

    def test_configuration_restores_contents_modes_and_original_absence(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            root = Path(directory)
            etc, backup = root / "etc", root / "backup"
            etc.mkdir()
            original = b"# existing reservation\nuser:100000:65536"
            (etc / "subuid").write_bytes(original)
            (etc / "subuid").chmod(0o640)
            (etc / "login.defs").write_text(
                "SUB_UID_MIN 100000\nSUB_UID_MAX 500000\n"
                "SUB_GID_MIN 300000\nSUB_GID_MAX 500000\n"
            )
            with mock.patch.object(ids, "require_root_file"):
                ids.configure(etc, backup, ({"root"}, {0, 1000}, {0, 300000}))
            self.assertEqual((etc / "subuid").read_text(), original.decode() + "\n0:165536:65536\n")
            self.assertEqual((etc / "subgid").read_text(), "0:300001:65536\n")
            ids.restore(etc, backup)
            self.assertEqual((etc / "subuid").read_bytes(), original)
            self.assertEqual((etc / "subuid").stat().st_mode & 0o777, 0o640)
            self.assertFalse((etc / "subgid").exists())
            self.assertFalse(backup.exists())

    def test_configuration_with_omitted_limits_avoids_host_identities(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            root = Path(directory)
            etc, backup = root / "etc", root / "backup"
            etc.mkdir()
            (etc / "login.defs").write_text("# SUB_UID_MIN 100000\n")
            with mock.patch.object(ids, "require_root_file"):
                ids.configure(etc, backup, ({"root"}, {0, 100010}, {0, 100020}))
            self.assertEqual((etc / "subuid").read_text(), "0:100011:65536\n")
            self.assertEqual((etc / "subgid").read_text(), "0:100021:65536\n")

    def test_partial_setup_failure_restores_both_files(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            root = Path(directory)
            etc, backup = root / "etc", root / "backup"
            etc.mkdir()
            for kind in ids.KINDS:
                (etc / kind).write_text("# original\n")
            (etc / "login.defs").write_text(
                "SUB_UID_MIN 100000\nSUB_UID_MAX 500000\n"
                "SUB_GID_MIN 300000\nSUB_GID_MAX 500000\n"
            )
            real_open = os.open

            def failing_open(path, flags, mode=0o777, **kwargs):
                if Path(path) == etc / "subgid" and flags & os.O_TRUNC:
                    raise OSError("fixture: second allocation write failed")
                return real_open(path, flags, mode, **kwargs)

            with mock.patch.object(ids, "require_root_file"), \
                    mock.patch.object(ids.os, "open", side_effect=failing_open):
                with self.assertRaisesRegex(OSError, "second allocation"):
                    ids.configure(etc, backup, ({"root"}, {0}, {0}))
            for kind in ids.KINDS:
                self.assertEqual((etc / kind).read_text(), "# original\n")
            self.assertFalse(backup.exists())

    def test_existing_root_ranges_need_no_new_allocation_or_pool_defaults(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            root = Path(directory)
            etc, backup = root / "etc", root / "backup"
            etc.mkdir()
            for kind, base in zip(ids.KINDS, (200000, 400000)):
                (etc / kind).write_text(f"root:{base}:65536\n")
            with mock.patch.object(ids, "require_root_file"):
                ids.configure(etc, backup, ({"root"}, {0, 1000}, {0, 1000}))
            for kind, base in zip(ids.KINDS, (200000, 400000)):
                self.assertEqual((etc / kind).read_text(), f"root:{base}:65536\n")
            ids.restore(etc, backup)

    def test_interruption_before_the_manifest_does_not_change_live_configuration(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            root = Path(directory)
            etc, backup = root / "etc", root / "backup"
            etc.mkdir()
            backup.mkdir(mode=0o700)
            (etc / "subuid").write_text("unchanged")
            (backup / "subuid").write_text("snapshot")
            (backup / "originals.pending.json").write_text('{"subuid":')
            ids.restore(etc, backup)
            self.assertEqual((etc / "subuid").read_text(), "unchanged")
            self.assertFalse(backup.exists())

    def test_cleanup_after_an_interrupted_setup_keeps_recovery_evidence_on_failure(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            root = Path(directory)
            etc, backup = root / "etc", root / "backup"
            etc.mkdir()
            backup.mkdir(mode=0o700)
            (etc / "subuid").write_text("changed")
            (backup / "subuid").write_text("original")
            (backup / "originals.json").write_text(json.dumps({"subuid": True, "subgid": False}))
            with mock.patch.object(ids.subprocess, "run", side_effect=OSError("restore failed")):
                with self.assertRaisesRegex(RuntimeError, "backups retained"):
                    ids.restore(etc, backup)
            self.assertTrue((backup / "subuid").exists())
            ids.restore(etc, backup)
            self.assertEqual((etc / "subuid").read_text(), "original")

    def test_command_refuses_a_non_ci_host_before_touching_files(self):
        with tempfile.TemporaryDirectory(prefix="mxc-bwrap-ci-ids-") as directory:
            backup = Path(directory) / "backup"
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "setup", "--disposable-ci-host",
                 "--backup-directory", str(backup)],
                env={**os.environ, "GITHUB_ACTIONS": "false", "TF_BUILD": "False"},
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("only for explicitly designated disposable", result.stderr)
            self.assertFalse(backup.exists())

    def test_command_accepts_an_azure_pipelines_host(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "setup", "--disposable-ci-host",
             "--backup-directory", "relative-backup"],
            env={**os.environ, "GITHUB_ACTIONS": "false", "TF_BUILD": "True"},
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("only for explicitly designated disposable", result.stderr)
        self.assertRegex(result.stderr, "root is required|backup-directory must be absolute")


class LxcRootIdConfiguration(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="mxc-lxc-ci-ids-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.etc, self.backup = root / "etc", root / "backup"
        (self.etc / "lxc").mkdir(parents=True)
        self.lxc = self.etc / "lxc/default.conf"
        self.host_accounts = ({"root"}, {0, 1000}, {0, 300000})
        self.live_files = [self.etc / "subuid", self.etc / "subgid", self.lxc]
        contents = [
            b"user:100000:65536\n",
            b"# Existing group reservations.\n",
            (
                b"# Existing LXC settings.\n"
                b"lxc.include = /usr/share/lxc/config/common.conf\n"
                b"lxc.net.0.type = veth\n"
                b"lxc.net.0.link = lxcbr0\n"
                b"lxc.idmap = u 0 0 65536\n"
                b"  lxc.idmap = g 0 0 65536\n"
                b"lxc.idmap = u 65536 800000 65536\n"
                b"# lxc.idmap = g 0 123 1\n"
            ),
        ]
        for index, (path, data, mode) in enumerate(zip(self.live_files, contents, (0o640, 0o600, 0o644))):
            path.write_bytes(data)
            path.chmod(mode)
            os.utime(path, ns=(1600000000000000000 + index, 1600000000000000000 + index))
        (self.etc / "login.defs").write_text(
            "SUB_UID_MIN 100000\nSUB_UID_MAX 500000\n"
            "SUB_GID_MIN 300000\nSUB_GID_MAX 500000\n"
        )
        self.snapshot_original_files()

    def snapshot_original_files(self):
        self.originals = {}
        for path in self.live_files:
            data = path.read_bytes()
            info = path.stat()
            self.originals[path] = (
                data, (info.st_mode & 0o777, info.st_uid, info.st_gid, info.st_mtime_ns),
            )

    def assert_original_files(self):
        for path, (data, metadata) in self.originals.items():
            with self.subTest(path=str(path)):
                info = path.stat()
                self.assertEqual(
                    (info.st_mode & 0o777, info.st_uid, info.st_gid, info.st_mtime_ns),
                    metadata,
                )
                self.assertEqual(path.read_bytes(), data)

    def assert_lxc_configuration(self, uid, gid):
        mappings, unrelated = [], []
        for line in self.lxc.read_text().splitlines():
            key, separator, value = line.partition("#")[0].partition("=")
            if separator and key.strip() == "lxc.idmap":
                mappings.append(tuple(value.split()))
            elif line.strip():
                self.assertFalse(mappings, "new mappings must follow the retained LXC settings")
                unrelated.append(line)
        self.assertTrue(mappings, "the LXC default has no active mappings")
        self.assertEqual(mappings[0], (), "inherited mappings must be reset before adding the selected ranges")
        self.assertCountEqual(mappings[1:], [
            ("u", "0", str(uid), "65536"),
            ("g", "0", str(gid), "65536"),
        ])
        self.assertEqual(unrelated, [
            line for line in self.originals[self.lxc][0].decode().splitlines()
            if line.strip() and line.partition("#")[0].partition("=")[0].strip() != "lxc.idmap"
        ])

    def forbid_lxc_access(self):
        def guarded(operation):
            def invoke(path, *args, **kwargs):
                self.assertNotEqual(str(path), str(self.lxc), "an unflagged caller accessed LXC defaults")
                return operation(path, *args, **kwargs)
            return invoke

        stack = ExitStack()
        for owner, name in [(Path, "open"), (os, "open"), (os, "stat"), (os, "lstat"), (os, "access")]:
            stack.enter_context(mock.patch.object(
                owner, name, autospec=True, side_effect=guarded(getattr(owner, name)),
            ))
        real_run = subprocess.run

        def run_without_lxc(command, *args, **kwargs):
            self.assertNotIn(str(self.lxc), [str(argument) for argument in command])
            return real_run(command, *args, **kwargs)

        stack.enter_context(mock.patch.object(ids.subprocess, "run", side_effect=run_without_lxc))
        return stack

    def test_opt_in_replaces_old_maps_with_the_selected_independent_ranges(self):
        with mock.patch.object(ids, "require_root_file"):
            ids.configure(self.etc, self.backup, self.host_accounts, configure_lxc=True)
        self.assert_lxc_configuration(165536, 300001)

    def test_existing_ranges_and_all_three_files_metadata_survive_a_round_trip(self):
        (self.etc / "subuid").write_text("root:200000:65536\n")
        (self.etc / "subgid").write_text("0:400000:65536\n")
        self.lxc.write_text("lxc.include = /usr/share/lxc/config/common.conf\nlxc.net.0.type = veth\n")
        for path in self.live_files:
            os.utime(path, ns=(1600000000000000000, 1600000000000000000))
        self.snapshot_original_files()
        with mock.patch.object(ids, "require_root_file"):
            ids.configure(self.etc, self.backup, self.host_accounts, configure_lxc=True)
        self.assert_lxc_configuration(200000, 400000)
        for path in self.live_files:
            path.chmod(0o666)
            os.utime(path, ns=(1700000000000000000, 1700000000000000000))
        ids.restore(self.etc, self.backup)
        self.assert_original_files()
        self.assertFalse(self.backup.exists())

    def test_missing_lxc_defaults_fail_before_either_subordinate_file_is_written(self):
        self.lxc.unlink()
        del self.originals[self.lxc]
        with mock.patch.object(ids, "require_root_file"), \
                mock.patch.object(ids.os, "open", wraps=os.open) as opened:
            with self.assertRaises(Exception) as failure:
                ids.configure(self.etc, self.backup, self.host_accounts, configure_lxc=True)
        self.assertNotIsInstance(
            failure.exception, TypeError, "missing LXC defaults must be checked by the opted-in operation",
        )
        for call in opened.call_args_list:
            if str(call.args[0]) in {str(path) for path in self.live_files}:
                self.assertFalse(
                    call.args[1] & (os.O_WRONLY | os.O_RDWR | os.O_TRUNC | os.O_CREAT),
                    f"live file opened for mutation before rejecting missing defaults: {call.args[0]}",
                )
        self.assert_original_files()
        self.assertFalse(self.lxc.exists())

    def test_failure_writing_lxc_defaults_rolls_back_all_three_files(self):
        real_open = os.open
        failures = []

        def failing_open(path, flags, mode=0o777, **kwargs):
            if str(path) == str(self.lxc) and flags & (os.O_WRONLY | os.O_RDWR | os.O_TRUNC):
                if not failures:
                    failures.append(str(path))
                    raise OSError("fixture: LXC mapping write failed")
            return real_open(path, flags, mode, **kwargs)

        with mock.patch.object(ids, "require_root_file"), \
                mock.patch.object(ids.os, "open", side_effect=failing_open):
            with self.assertRaisesRegex(OSError, "LXC mapping write failed"):
                ids.configure(self.etc, self.backup, self.host_accounts, configure_lxc=True)
        self.assertEqual(failures, [str(self.lxc)])
        self.assert_original_files()
        self.assertFalse(self.backup.exists())

    def test_failed_lxc_restore_retains_allocations_and_recovery_files_until_retry(self):
        with mock.patch.object(ids, "require_root_file"):
            ids.configure(self.etc, self.backup, self.host_accounts, configure_lxc=True)
        allocations = {path: path.read_bytes() for path in self.live_files[:2]}
        evidence = {
            path.relative_to(self.backup): path.read_bytes()
            for path in self.backup.rglob("*") if path.is_file()
        }
        self.assertTrue(evidence, "opted-in setup must leave recovery evidence")
        real_run = subprocess.run
        attempts = []

        def failing_restore(command, *args, **kwargs):
            if str(self.lxc) in [str(argument) for argument in command]:
                attempts.append({path: path.read_bytes() for path in allocations})
                raise OSError("fixture: LXC restoration failed")
            return real_run(command, *args, **kwargs)

        with mock.patch.object(ids.subprocess, "run", side_effect=failing_restore):
            with self.assertRaises(Exception):
                ids.restore(self.etc, self.backup)
        self.assertEqual(attempts, [allocations], "LXC restoration must precede either allocation's release")
        self.assertEqual({path: path.read_bytes() for path in allocations}, allocations)
        self.assertEqual({
            path.relative_to(self.backup): path.read_bytes()
            for path in self.backup.rglob("*") if path.is_file()
        }, evidence)
        ids.restore(self.etc, self.backup)
        self.assert_original_files()
        self.assertFalse(self.backup.exists())

    def test_unflagged_configuration_and_restore_never_access_lxc_defaults(self):
        lxc_contents = self.lxc.read_bytes()
        with mock.patch.object(ids, "require_root_file"), self.forbid_lxc_access():
            ids.configure(self.etc, self.backup, self.host_accounts)
            ids.restore(self.etc, self.backup)
        self.assertEqual(self.lxc.read_bytes(), lxc_contents)
        self.assertFalse(self.backup.exists())

    def test_legacy_two_file_manifest_never_accesses_lxc_defaults(self):
        self.backup.mkdir(mode=0o700)
        for path in self.live_files[:2]:
            (self.backup / path.name).write_bytes(self.originals[path][0])
            path.write_text("0:900000:65536\n")
        (self.backup / "originals.json").write_text(json.dumps({"subuid": True, "subgid": True}))
        lxc_contents = self.lxc.read_bytes()
        with self.forbid_lxc_access():
            ids.restore(self.etc, self.backup)
        for path in self.live_files[:2]:
            self.assertEqual(path.read_bytes(), self.originals[path][0])
        self.assertEqual(self.lxc.read_bytes(), lxc_contents)
        self.assertFalse(self.backup.exists())


if __name__ == "__main__":
    unittest.main()
