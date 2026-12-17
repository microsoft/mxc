import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().with_name("seed_feed.py")
OVERLAY = SCRIPT.with_name("overlay_pr_lockfile.sh")
SPEC = importlib.util.spec_from_file_location("seed_feed", SCRIPT)
seed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(seed)

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
DOWNLOAD_TEMPLATE = "https://feed.example/download/{crate}/{version}/crate"


def lockfile(*packages):
    lines = ["version = 4"]
    for package in packages:
        lines.append("[[package]]")
        lines.extend(f"{key} = {json.dumps(value)}" for key, value in package.items())
    return "\n".join(lines) + "\n"


class SeedFeedTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.lock_path = Path(directory.name) / "Cargo.lock"
        self.enterContext(mock.patch.object(seed, "CARGO_LOCK", str(self.lock_path)))
        self.enterContext(mock.patch.dict(os.environ, {"SYSTEM_ACCESSTOKEN": "token"}))
        self.get = self.enterContext(mock.patch.object(seed, "_authenticated_get"))
        self.urlopen = self.enterContext(
            mock.patch.object(
                seed.urllib.request,
                "urlopen",
                side_effect=lambda *args, **kwargs: io.BytesIO(
                    json.dumps({"dl": DOWNLOAD_TEMPLATE}).encode()
                ),
            )
        )

    def write_lock(self, *packages):
        self.lock_path.write_text(lockfile(*packages), encoding="utf-8")

    def run_main(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = seed.main()
        return result, output.getvalue()

    def test_invalid_entries_fail_before_any_request(self):
        cases = [
            ("../../_apis/projects", "1.0.0"),
            ("serde?api-version=7.1", "1.0.0"),
            ("serde#x", "1.0.0"),
            ("a/b", "1.0.0"),
            ("serde\u0000", "1.0.0"),
            ("serde\n", "1.0.0"),
            ("", "1.0.0"),
            ("1serde", "1.0.0"),
            ("s" * 65, "1.0.0"),
            ("serde", "1.0"),
            ("serde", "01.0.0"),
            ("serde", "1.0.0/../../x"),
            ("serde", "1.0.0?x"),
            ("serde", "1.0.0\n"),
        ]
        for name, version in cases:
            with self.subTest(name=name, version=version):
                self.get.reset_mock()
                self.urlopen.reset_mock()
                self.write_lock(
                    {"name": "libc", "version": "0.2.0", "source": CRATES_IO},
                    {"name": name, "version": version, "source": CRATES_IO},
                )
                result, output = self.run_main()
                self.assertEqual(result, 1)
                self.assertIn(repr(name), output)
                self.get.assert_not_called()
                self.urlopen.assert_not_called()

    def test_lockfile_errors_cannot_emit_logging_commands(self):
        marker = "##vso[task.setvariable variable=Injected;]x"
        lockfiles = {
            "invalid entry": lockfile({"name": marker, "version": marker, "source": CRATES_IO}),
            "malformed TOML": f"[{json.dumps(marker)}]\n[{json.dumps(marker)}]\n",
        }
        for label, text in lockfiles.items():
            with self.subTest(label):
                self.lock_path.write_text(text, encoding="utf-8")
                result, output = self.run_main()
                self.assertEqual(result, 1)
                self.assertIn("Injected", output)
                self.assertNotIn("##vso[", output)
                self.get.assert_not_called()
                self.urlopen.assert_not_called()

    def test_download_template_failure_fails_before_any_crate_request(self):
        responses = [
            ("unreachable", seed.urllib.error.URLError("unreachable")),
            ("missing dl", io.BytesIO(b"{}")),
            ("not JSON", io.BytesIO(b"<html>")),
            ("null", io.BytesIO(b"null")),
            ("array", io.BytesIO(b"[]")),
            ("null dl", io.BytesIO(b'{"dl": null}')),
            ("empty dl", io.BytesIO(b'{"dl": ""}')),
        ]
        self.write_lock({"name": "serde", "version": "1.0.0", "source": CRATES_IO})
        for label, response in responses:
            with self.subTest(label):
                self.urlopen.side_effect = [response]
                result, output = self.run_main()
                self.assertEqual(result, 1)
                self.assertIn("Failed to read the feed's download URL template", output)
                self.get.assert_not_called()

    def test_only_exact_crates_io_sources_are_seeded(self):
        self.write_lock(
            {"name": "serde", "version": "1.0.0", "source": CRATES_IO},
            {"name": "tokio", "version": "1.0.0", "source": "sparse+https://index.crates.io/"},
            {"name": "evil", "version": "1.0.0", "source": "registry+https://evil/crates.io"},
            {"name": "evil2", "version": "1.0.0", "source": "sparse+https://index.crates.io.evil/"},
            {"name": "local", "version": "0.1.0"},
        )
        self.assertEqual(
            seed._read_locked_crates(),
            [seed.Crate("serde", "1.0.0"), seed.Crate("tokio", "1.0.0")],
        )

    def test_valid_crates_request_index_and_download_urls(self):
        self.write_lock(
            {"name": "a", "version": "1.0.0", "source": CRATES_IO},
            {"name": "ab", "version": "0.1.0", "source": CRATES_IO},
            {"name": "abc", "version": "2.0.0-rc.1", "source": CRATES_IO},
            {"name": "Serde_JSON-x", "version": "1.0.0+build.5", "source": CRATES_IO},
        )
        result, _ = self.run_main()
        self.assertEqual(result, 0)
        self.assertEqual(self.urlopen.call_args.kwargs["timeout"], seed.REQUEST_TIMEOUT)
        index = seed.FEED_INDEX_URL
        self.assertCountEqual(
            [call.args for call in self.get.call_args_list],
            [
                (f"{index}/1/a", "token"),
                ("https://feed.example/download/a/1.0.0/crate", "token"),
                (f"{index}/2/ab", "token"),
                ("https://feed.example/download/ab/0.1.0/crate", "token"),
                (f"{index}/3/a/abc", "token"),
                ("https://feed.example/download/abc/2.0.0-rc.1/crate", "token"),
                (f"{index}/se/rd/serde_json-x", "token"),
                ("https://feed.example/download/Serde_JSON-x/1.0.0+build.5/crate", "token"),
            ],
        )

    def test_unexpected_crate_failure_fails_the_run(self):
        self.write_lock(
            {"name": "serde", "version": "1.0.0", "source": CRATES_IO},
            {"name": "tokio", "version": "1.0.0", "source": CRATES_IO},
        )

        def fail_serde(url, token):
            if "serde" in url:
                raise ValueError("unexpected")

        self.get.side_effect = fail_serde
        result, output = self.run_main()
        self.assertEqual(result, 1)
        self.assertIn("serde 1.0.0: unexpected", output)
        self.assertIn(("https://feed.example/download/tokio/1.0.0/crate", "token"),
                      [call.args for call in self.get.call_args_list])


@unittest.skipIf(os.name == "nt", "bash on Windows may not use the fake git on PATH")
class OverlayPrLockfileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.git_log = self.work / "git.log"
        fake_bin = self.work / "bin"
        fake_bin.mkdir()
        git = fake_bin / "git"
        git.write_text(
            '#!/bin/sh\nfor arg in "$@"; do printf "[%s]" "$arg"; done >> "$GIT_LOG"\necho >> "$GIT_LOG"\n',
            encoding="utf-8",
        )
        git.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
            "GIT_LOG": str(self.git_log),
        }
        self.env.pop("PR_NUMBER", None)

    def run_overlay(self, pr_number=None):
        env = dict(self.env)
        if pr_number is not None:
            env["PR_NUMBER"] = pr_number
        return subprocess.run(
            ["bash", str(OVERLAY)], cwd=self.work, env=env, capture_output=True, text=True
        )

    def git_calls(self):
        return self.git_log.read_text(encoding="utf-8").splitlines() if self.git_log.exists() else []

    def test_rejects_non_digit_pr_numbers_before_any_git_call(self):
        for value in [None, "", "1924; touch pwned", "$(touch pwned)", "1924\n", "-1", "1 2", "0x10"]:
            with self.subTest(pr_number=value):
                result = self.run_overlay(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.git_calls(), [])
                self.assertFalse((self.work / "pwned").exists())

    def test_fetches_only_the_pr_lockfile(self):
        result = self.run_overlay("1924")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.git_calls(),
            ["[fetch][origin][pull/1924/head]", "[checkout][FETCH_HEAD][--][src/Cargo.lock]"],
        )


if __name__ == "__main__":
    unittest.main()
