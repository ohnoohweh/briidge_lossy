#!/usr/bin/env python3
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

from obstacle_bridge import bridge_swift_tun_helper as swift_helper


class SwiftTunHelperBuildTests(unittest.TestCase):
    def test_identity_matches_only_embedded_commit_dirty_and_diff(self):
        expected = {"commit": "abc123", "dirty": False, "diff_sha": "def456"}
        self.assertTrue(swift_helper._identity_matches(dict(expected), expected))
        self.assertFalse(swift_helper._identity_matches({**expected, "commit": "old"}, expected))
        self.assertFalse(swift_helper._identity_matches({**expected, "dirty": True}, expected))
        self.assertFalse(swift_helper._identity_matches({**expected, "diff_sha": "other"}, expected))

    def test_dirty_checkout_reuses_matching_embedded_identity(self):
        root = pathlib.Path("/repo")
        artifact = root / "build/linux/ObstacleBridgeLinux"
        expected = {"commit": "abc123", "dirty": True, "diff_sha": "def456"}
        completed = mock.Mock()
        with mock.patch.object(swift_helper.sys, "platform", "linux"), \
             mock.patch.object(swift_helper, "_repository_root", return_value=root), \
             mock.patch.object(swift_helper, "expected_build_identity", return_value=expected), \
             mock.patch.object(swift_helper, "_artifact_path", return_value=artifact), \
             mock.patch.object(swift_helper, "_embedded_build_identity", return_value=dict(expected)), \
             mock.patch.object(swift_helper.subprocess, "run", return_value=completed) as run:
            self.assertEqual(swift_helper.ensure_linux_swift_tun_helper(), str(artifact))
        run.assert_not_called()

    def test_clean_matching_checkout_reuses_embedded_artifact(self):
        root = pathlib.Path("/repo")
        artifact = root / "build/linux/ObstacleBridgeLinux"
        expected = {"commit": "abc123", "dirty": False, "diff_sha": ""}
        with mock.patch.object(swift_helper.sys, "platform", "linux"), \
             mock.patch.object(swift_helper, "_repository_root", return_value=root), \
             mock.patch.object(swift_helper, "expected_build_identity", return_value=expected), \
             mock.patch.object(swift_helper, "_artifact_path", return_value=artifact), \
             mock.patch.object(swift_helper, "_embedded_build_identity", return_value=dict(expected)), \
             mock.patch.object(swift_helper.subprocess, "run") as run:
            self.assertEqual(swift_helper.ensure_linux_swift_tun_helper(), str(artifact))
        run.assert_not_called()

    def test_elevated_rebuild_uses_private_shared_scratch_and_tmp(self):
        expected = {"commit": "abc123", "dirty": True, "diff_sha": "def456"}
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            artifact = root / "build/linux/ObstacleBridgeLinux"
            with mock.patch.object(swift_helper.sys, "platform", "linux"), \
                 mock.patch.object(swift_helper.os, "geteuid", return_value=0), \
                 mock.patch.dict(swift_helper.os.environ, {}, clear=True), \
                 mock.patch.object(swift_helper, "_repository_root", return_value=root), \
                 mock.patch.object(swift_helper, "expected_build_identity", return_value=expected), \
                 mock.patch.object(swift_helper, "_embedded_build_identity", side_effect=[None, dict(expected)]), \
                 mock.patch.object(swift_helper.subprocess, "run") as run:
                self.assertEqual(swift_helper.ensure_linux_swift_tun_helper(), str(artifact))
            env = run.call_args.kwargs["env"]
            scratch = root / "build/linux/.swift-build-root"
            self.assertEqual(env["OBSTACLEBRIDGE_LINUX_SCRATCH_DIR"], str(scratch))
            self.assertEqual(env["TMPDIR"], str(scratch / ".tmp"))
            self.assertTrue((scratch / ".tmp").is_dir())

    def test_darwin_selector_builds_packaged_helper_when_identity_is_stale(self):
        root = pathlib.Path("/repo")
        expected = {"commit": "abc123", "dirty": False, "diff_sha": ""}
        with mock.patch.object(swift_helper.sys, "platform", "darwin"), \
             mock.patch.object(swift_helper, "_repository_root", return_value=root), \
             mock.patch.object(swift_helper, "expected_build_identity", return_value=expected), \
             mock.patch.object(swift_helper, "_embedded_build_identity", side_effect=[None, dict(expected)]), \
             mock.patch.object(swift_helper.subprocess, "run") as run:
            artifact = swift_helper.ensure_darwin_swift_tun_helper()
        self.assertEqual(artifact, str(root / "ios/build/macos/ObstacleBridge.app/Contents/MacOS/ObstacleBridgeTunHelper"))
        self.assertEqual(run.call_args.args[0], [str(root / "ios/scripts/build_macos_app.sh")])

    def test_embedded_identity_is_read_from_binary_protocol(self):
        artifact = pathlib.Path("/opt/ObstacleBridgeLinux")
        completed = subprocess.CompletedProcess(
            args=[str(artifact), "--helper-build-info"],
            returncode=0,
            stdout=json.dumps({"commit": "abc123", "dirty": False, "diff_sha": ""}),
            stderr="",
        )
        with mock.patch.object(pathlib.Path, "is_file", return_value=True), \
             mock.patch.object(pathlib.Path, "__fspath__", return_value=str(artifact)), \
             mock.patch.object(swift_helper.os, "access", return_value=True), \
             mock.patch.object(swift_helper.subprocess, "run", return_value=completed) as run:
            self.assertEqual(swift_helper._embedded_build_identity(artifact)["commit"], "abc123")
        self.assertEqual(run.call_args.args[0], [str(artifact), "--helper-build-info"])
