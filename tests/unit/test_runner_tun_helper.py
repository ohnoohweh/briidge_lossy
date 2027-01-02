#!/usr/bin/env python3
import asyncio
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from obstacle_bridge.bridge import Runner, SessionMetrics, build_runtime_args_from_config
import obstacle_bridge.bridge_runner as bridge_runner
from obstacle_bridge.bridge_tun_helper_linux import LinuxTunHelperInMemoryBackend


class _FakeSession:
    def __init__(self) -> None:
        self.peer_proto = "udp"

    def set_on_state_change(self, _cb): pass
    def set_on_peer_rx(self, _cb): pass
    def set_on_peer_tx(self, _cb): pass
    def set_on_peer_set(self, _cb): pass
    def set_on_transport_epoch_change(self, _cb): pass
    async def start(self): return None
    async def stop(self): return None
    def is_connected(self) -> bool: return False
    def get_metrics(self): return SessionMetrics()


class _FakeMux:
    def __init__(self, *, on_stop=None) -> None:
        self._on_stop = on_stop

    def udp_open_count(self) -> int: return 0
    def tcp_open_count(self) -> int: return 0
    def tun_open_count(self) -> int: return 0
    def set_on_connection_rotation_result(self, _cb): pass
    async def start(self): return None
    async def stop(self, reason: str = ""):
        if self._on_stop is not None:
            result = self._on_stop(reason)
            if asyncio.iscoroutine(result):
                await result
        return None
    def snapshot_connections(self) -> dict:
        return {
            "udp": [],
            "tcp": [],
            "tun": [],
            "counts": {"udp": 0, "tcp": 0, "tun": 0, "udp_listening": 0, "tcp_listening": 0, "tun_listening": 0},
        }


class RunnerTunHelperTests(unittest.IsolatedAsyncioTestCase):
    def _helper_args(self):
        helper_dir = tempfile.mkdtemp(prefix="obstaclebridge-test-tun-helper-")
        self.addCleanup(lambda: shutil.rmtree(helper_dir, ignore_errors=True))
        args = build_runtime_args_from_config(
            {
                "admin_web": {"admin_web": False},
                "tun_execution": {
                    "mode": "helper",
                    "helper_backend": "linux-python",
                    "helper_socket": os.path.join(helper_dir, "helper.sock"),
                    "helper_apply_network": True,
                },
            }
        )
        args.own_servers = [{
            "listen": {"protocol": "tun", "ifname": "obtun0"},
            "target": {"protocol": "tun", "ifname": "obtun1"},
        }]
        return args

    def _inline_args(self):
        return build_runtime_args_from_config(
            {
                "admin_web": {"admin_web": False},
                "tun_execution": {
                    "mode": "inline",
                },
            }
        )

    async def test_no_local_tun_does_not_wait_for_configured_helper_at_startup(self):
        args = self._helper_args()
        args.own_servers = [{
            "listen": {"protocol": "tcp", "bind": "127.0.0.1", "port": 3128},
            "target": {"protocol": "tcp", "host": "127.0.0.1", "port": 3128},
        }]
        runner = Runner(args)
        fake_session = _FakeSession()
        fake_mux = _FakeMux()

        with mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[("fake", fake_session)]), \
             mock.patch.object(bridge_runner.ChannelMux, "from_args", return_value=fake_mux), \
             mock.patch.object(runner, "_wait_for_tun_helper_socket_ready", new=mock.AsyncMock(side_effect=AssertionError("unexpected TUN wait"))):
            await runner.start()
            try:
                self.assertIsNone(runner._tun_helper_client)
            finally:
                await runner.stop(reason="unit-test")

    async def test_deferred_helper_starts_once_when_tun_is_requested(self):
        args = self._helper_args()
        args.own_servers = []
        runner = Runner(args)
        fake_session = _FakeSession()
        fake_mux = _FakeMux()

        with mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[("fake", fake_session)]), \
             mock.patch.object(bridge_runner.ChannelMux, "from_args", return_value=fake_mux):
            await runner.start()
            try:
                self.assertIsNone(runner._tun_helper_client)
                with mock.patch.object(runner, "_launch_tun_helper_process", wraps=runner._launch_tun_helper_process) as launch:
                    await asyncio.gather(fake_mux._ensure_tun_helper(), fake_mux._ensure_tun_helper())
                launch.assert_awaited_once()
                self.assertIs(fake_mux._tun_helper_client, runner._tun_helper_client)
                self.assertIsNotNone(runner._tun_helper_client)
            finally:
                await runner.stop(reason="unit-test")

    async def test_local_tun_starts_helper_even_when_included_routes_are_suspended(self):
        args = self._helper_args()
        args.enabled_on_startup = False
        runner = Runner(args)
        with mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[("fake", _FakeSession())]), \
             mock.patch.object(bridge_runner.ChannelMux, "from_args", return_value=_FakeMux()):
            await runner.start()
            try:
                self.assertIsNotNone(runner._tun_helper_client)
            finally:
                await runner.stop(reason="unit-test")

    async def test_runner_starts_tun_helper_and_exposes_status_snapshot(self):
        args = self._helper_args()
        runner = Runner(args)
        fake_session = _FakeSession()
        fake_mux = _FakeMux()

        with mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[("fake", fake_session)]), \
             mock.patch.object(bridge_runner.ChannelMux, "from_args", return_value=fake_mux):
            await runner.start()
            try:
                self.assertIsNotNone(runner._tun_helper_client)
                self.assertIs(args._tun_helper_client, runner._tun_helper_client)
                self.assertIsNotNone(runner._tun_helper_process)
                opened = await runner._tun_helper_client.open_tun({"ifname": "obtun0", "mtu": 1400})
                applied = await runner._tun_helper_client.apply_network({"ifname": "obtun0", "mtu": 1400})
                snapshot = await runner._tun_helper_client.snapshot()
                status = runner.get_status_snapshot()
            finally:
                await runner.stop(reason="unit-test")

        self.assertEqual(opened["ifname"], "obtun0")
        self.assertEqual(opened["mtu"], 1400)
        self.assertTrue(applied["applied"])
        self.assertEqual(snapshot["backend"], "linux-python-memory")
        self.assertEqual(snapshot["apply_calls"], 1)
        self.assertFalse(hasattr(args, "_tun_helper_client"))
        self.assertFalse(hasattr(args, "_tun_helper_backend"))
        self.assertTrue(status["tun_helper"]["enabled"])
        self.assertTrue(status["tun_helper"]["connected"])
        self.assertTrue(status["tun_helper"]["server_started"])
        self.assertEqual(status["tun_helper"]["lifecycle_phase"], "connected")
        self.assertGreater(status["tun_helper"]["pid"], 0)
        self.assertEqual(status["tun_helper"]["runtime"]["backend"], "linux-python-memory")
        self.assertEqual(status["tun_helper"]["runtime"]["ifname"], "obtun0")

    async def test_runner_rejects_helper_mode_on_unsupported_platform(self):
        args = self._helper_args()
        runner = Runner(args)

        with mock.patch.object(bridge_runner.sys, "platform", "win32"), \
             mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "supported on Linux/macOS, and on Windows only for the windows-native backend"):
                await runner.start()

    async def test_runner_can_toggle_tun_enabled_state_through_helper_backend(self):
        args = self._helper_args()
        runner = Runner(args)
        backend = LinuxTunHelperInMemoryBackend()
        backend.local_open_tun({"ifname": "obtun0", "mtu": 1400})
        backend.local_apply_network(
            {
                "ifname": "obtun0",
                "tun_routing": {
                    "enabled_on_startup": False,
                    "included_routes": ["0.0.0.0/0"],
                },
            }
        )
        runner._tun_helper_backend = backend
        runner._tun_helper_runtime_snapshot = backend.local_snapshot()

        enabled = await runner.request_tun_enabled(True)
        disabled = await runner.request_tun_enabled(False)

        self.assertTrue(enabled["ok"])
        self.assertTrue(enabled["enabled"])
        self.assertTrue(enabled["status"]["runtime"]["included_routes_active"])
        self.assertTrue(disabled["ok"])
        self.assertFalse(disabled["enabled"])
        self.assertFalse(disabled["status"]["runtime"]["included_routes_active"])

    async def test_runner_allows_windows_native_helper_mode_past_platform_gate(self):
        args = self._helper_args()
        args.tun_helper_backend = "windows-native"
        runner = Runner(args)

        async def _fake_launch() -> object:
            return mock.Mock(returncode=None, pid=12345)

        with mock.patch.object(bridge_runner.sys, "platform", "win32"), \
             mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[]), \
             mock.patch.object(bridge_runner.Runner, "_launch_tun_helper_process", side_effect=_fake_launch), \
             mock.patch.object(bridge_runner.Runner, "_stop_tun_helper_process", new=mock.AsyncMock()), \
             mock.patch.object(bridge_runner.Runner, "_reap_stale_tun_helper_processes", new=mock.AsyncMock()), \
             mock.patch.object(
                 bridge_runner.Runner,
                 "_wait_for_tun_helper_socket_ready",
                 new=mock.AsyncMock(side_effect=RuntimeError("expected helper readiness failure")),
             ):
            with self.assertRaisesRegex(RuntimeError, "expected helper readiness failure"):
                await runner.start()

    def test_windows_native_helper_uses_longer_control_timeout(self):
        args = self._helper_args()
        args.tun_helper_backend = "windows-native"
        runner = Runner(args)

        with mock.patch.object(bridge_runner.sys, "platform", "win32"):
            self.assertEqual(runner._tun_helper_response_timeout_s(), 20.0)

    async def test_launch_tun_helper_process_uses_shell_execute_for_windows_native_backend_when_not_admin(self):
        args = self._helper_args()
        args.tun_helper_backend = "windows-native"
        runner = Runner(args)
        runner._tun_helper_socket_path = r"\\.\pipe\obstaclebridge-helper-test"
        runner._tun_helper_session_token = "secret-token"

        shell32 = mock.Mock()
        shell32.ShellExecuteW.return_value = 42

        with mock.patch.dict(bridge_runner.os.environ, {"WINTUN_DIR": r"C:\Users\me\wintun\bin\amd64"}, clear=False), \
             mock.patch.object(bridge_runner.sys, "platform", "win32"), \
             mock.patch.object(bridge_runner, "_is_windows_admin", return_value=False), \
             mock.patch.object(bridge_runner.ctypes, "windll", mock.Mock(shell32=shell32), create=True), \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock()) as create_exec:
            proc = await runner._launch_tun_helper_process()

        self.assertEqual(proc.returncode, None)
        self.assertEqual(proc.pid, 0)
        create_exec.assert_not_awaited()
        shell32.ShellExecuteW.assert_called_once()
        self.assertEqual(shell32.ShellExecuteW.call_args.args[1], "runas")
        self.assertEqual(shell32.ShellExecuteW.call_args.args[2], "powershell.exe")
        encoded = shell32.ShellExecuteW.call_args.args[3].split()[-1]
        script = bridge_runner.base64.b64decode(encoded).decode("utf-16le")
        self.assertIn("$env:OBSTACLEBRIDGE_WINDOWS_TUN_HELPER_ELEVATED = '1'", script)
        self.assertIn("$env:WINTUN_DIR = 'C:\\Users\\me\\wintun\\bin\\amd64'", script)
        self.assertIn("$env:PYTHONPATH = ", script)
        self.assertIn("obstacle_bridge.bridge_tun_helper_server", script)
        with open(runner._tun_helper_config_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["backend"], "windows-native")
        self.assertEqual(payload["socket_path"], r"\\.\pipe\obstaclebridge-helper-test")
        self.assertEqual(payload["session_token"], "secret-token")
        runner._cleanup_tun_helper_launch_config()

    async def test_launch_tun_helper_process_uses_sudo_for_native_backend_when_unprivileged(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)
        runner._tun_helper_socket_path = "/tmp/obstaclebridge-helper.sock"
        runner._tun_helper_session_token = "secret-token"

        fake_proc = mock.Mock()
        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
               mock.patch.object(bridge_runner.os, "geteuid", return_value=1000, create=True), \
             mock.patch.object(bridge_runner, "_linux_native_tun_helper_can_launch_without_sudo", return_value=False), \
             mock.patch.object(bridge_runner.shutil, "which", return_value="/usr/bin/sudo"), \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock(return_value=fake_proc)) as create_exec:
            proc = await runner._launch_tun_helper_process()

        self.assertIs(proc, fake_proc)
        cmd = list(create_exec.await_args.args)
        self.assertEqual(cmd[:2], ["sudo", "-E"])
        self.assertIn("--preserve-env=PYTHONPATH,VIRTUAL_ENV,XDG_RUNTIME_DIR", cmd[2])
        self.assertEqual(cmd[3:6], [bridge_runner.sys.executable, "-m", "obstacle_bridge.bridge_tun_helper_server"])
        self.assertIn("--config-path", cmd)
        config_path = cmd[cmd.index("--config-path") + 1]
        with open(config_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["backend"], "linux-native")
        self.assertEqual(payload["socket_path"], "/tmp/obstaclebridge-helper.sock")
        self.assertEqual(payload["session_token"], "secret-token")
        self.assertEqual(payload["log_level"], str(args.tun_helper_log_level or "INFO"))
        runner._cleanup_tun_helper_launch_config()

    async def test_launch_tun_helper_process_builds_and_launches_swift_protocol_v1_helper(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-swift"
        runner = Runner(args)
        runner._tun_helper_socket_path = "/tmp/obstaclebridge-swift-helper.sock"
        runner._tun_helper_session_token = "swift-secret-token"
        fake_proc = mock.Mock()

        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=0, create=True), \
             mock.patch.object(bridge_runner, "ensure_linux_swift_tun_helper", return_value="/opt/ObstacleBridgeLinux") as ensure_helper, \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock(return_value=fake_proc)) as create_exec:
            proc = await runner._launch_tun_helper_process()

        self.assertIs(proc, fake_proc)
        ensure_helper.assert_called_once_with()
        self.assertEqual(
            list(create_exec.await_args.args),
            [
                "/opt/ObstacleBridgeLinux", "--tun-helper-server", "/tmp/obstaclebridge-swift-helper.sock",
                "swift-secret-token", "--idle-sec", "5",
            ],
        )
        self.assertEqual(runner._tun_helper_config_path, "")

    async def test_launch_tun_helper_process_builds_and_launches_macos_swift_protocol_v1_helper(self):
        args = self._helper_args()
        args.tun_helper_backend = "darwin-swift"
        runner = Runner(args)
        runner._tun_helper_socket_path = "/tmp/obstaclebridge-macos-swift-helper.sock"
        runner._tun_helper_session_token = "macos-swift-token"
        fake_proc = mock.Mock()
        with mock.patch.object(bridge_runner.sys, "platform", "darwin"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=0, create=True), \
             mock.patch.object(bridge_runner, "ensure_darwin_swift_tun_helper", return_value="/Applications/ObstacleBridge.app/Contents/MacOS/ObstacleBridgeTunHelper") as ensure_helper, \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock(return_value=fake_proc)) as create_exec:
            self.assertIs(await runner._launch_tun_helper_process(), fake_proc)
        ensure_helper.assert_called_once_with()
        self.assertEqual(list(create_exec.await_args.args)[0:2], ["/Applications/ObstacleBridge.app/Contents/MacOS/ObstacleBridgeTunHelper", "--tun-helper-server"])

    async def test_launch_tun_helper_process_skips_sudo_when_python_has_linux_capability(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)
        runner._tun_helper_socket_path = "/tmp/obstaclebridge-helper.sock"
        runner._tun_helper_session_token = "secret-token"

        fake_proc = mock.Mock()
        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
               mock.patch.object(bridge_runner.os, "geteuid", return_value=1000, create=True), \
             mock.patch.object(bridge_runner, "_linux_native_tun_helper_can_launch_without_sudo", return_value=True), \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock(return_value=fake_proc)) as create_exec:
            proc = await runner._launch_tun_helper_process()

        self.assertIs(proc, fake_proc)
        cmd = list(create_exec.await_args.args)
        self.assertEqual(cmd[:3], [bridge_runner.sys.executable, "-m", "obstacle_bridge.bridge_tun_helper_server"])
        self.assertNotIn("sudo", cmd)
        self.assertIn("--config-path", cmd)
        runner._cleanup_tun_helper_launch_config()

    async def test_launch_tun_helper_process_uses_override_helper_executable(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)
        runner._tun_helper_socket_path = "/tmp/obstaclebridge-helper.sock"
        runner._tun_helper_session_token = "secret-token"

        fake_proc = mock.Mock()
        with mock.patch.dict(bridge_runner.os.environ, {"OBSTACLEBRIDGE_TUN_HELPER_EXECUTABLE": "/opt/ob/helper-python/bin/python3"}, clear=False), \
             mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=1000, create=True), \
             mock.patch.object(bridge_runner, "_linux_native_tun_helper_can_launch_without_sudo", return_value=True) as can_launch, \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock(return_value=fake_proc)) as create_exec:
            proc = await runner._launch_tun_helper_process()

        self.assertIs(proc, fake_proc)
        can_launch.assert_called_once_with("/opt/ob/helper-python/bin/python3")
        cmd = list(create_exec.await_args.args)
        self.assertEqual(cmd[:3], ["/opt/ob/helper-python/bin/python3", "-m", "obstacle_bridge.bridge_tun_helper_server"])
        runner._cleanup_tun_helper_launch_config()

    async def test_launch_tun_helper_process_uses_sudo_for_darwin_native_backend_when_unprivileged(self):
        args = self._helper_args()
        args.tun_helper_backend = "darwin-native"
        runner = Runner(args)
        runner._tun_helper_socket_path = "/tmp/obstaclebridge-helper.sock"
        runner._tun_helper_session_token = "secret-token"

        fake_proc = mock.Mock()
        with mock.patch.object(bridge_runner.sys, "platform", "darwin"), \
               mock.patch.object(bridge_runner.os, "geteuid", return_value=501, create=True), \
             mock.patch.object(bridge_runner.shutil, "which", return_value="/usr/bin/sudo"), \
             mock.patch.object(bridge_runner.asyncio, "create_subprocess_exec", new=mock.AsyncMock(return_value=fake_proc)) as create_exec:
            proc = await runner._launch_tun_helper_process()

        self.assertIs(proc, fake_proc)
        cmd = list(create_exec.await_args.args)
        self.assertEqual(cmd[:2], ["sudo", "-E"])
        self.assertIn("--preserve-env=PYTHONPATH,VIRTUAL_ENV,XDG_RUNTIME_DIR", cmd[2])
        self.assertEqual(cmd[3:6], [bridge_runner.sys.executable, "-m", "obstacle_bridge.bridge_tun_helper_server"])
        self.assertIn("--config-path", cmd)
        config_path = cmd[cmd.index("--config-path") + 1]
        with open(config_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(payload["backend"], "darwin-native")
        self.assertEqual(payload["socket_path"], "/tmp/obstaclebridge-helper.sock")
        self.assertEqual(payload["session_token"], "secret-token")
        runner._cleanup_tun_helper_launch_config()

    def test_linux_native_tun_helper_can_launch_without_sudo_when_file_capabilities_present(self):
        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner, "_linux_effective_capability_names", return_value=set()), \
             mock.patch.object(bridge_runner, "_linux_executable_capability_names", return_value={"cap_net_admin"}):
            self.assertTrue(bridge_runner._linux_native_tun_helper_can_launch_without_sudo("/usr/bin/python3"))

    def test_linux_native_tun_helper_requires_sudo_without_effective_or_file_capabilities(self):
        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner, "_linux_effective_capability_names", return_value=set()), \
             mock.patch.object(bridge_runner, "_linux_executable_capability_names", return_value=set()):
            self.assertFalse(bridge_runner._linux_native_tun_helper_can_launch_without_sudo("/usr/bin/python3"))

    def test_tun_helper_socket_ready_timeout_extends_for_sudo_prompt(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)

        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=1000), \
             mock.patch.object(bridge_runner, "_linux_native_tun_helper_can_launch_without_sudo", return_value=False):
            self.assertEqual(runner._tun_helper_socket_ready_timeout_s(), 30.0)

    def test_tun_helper_socket_ready_timeout_stays_short_without_sudo(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)

        with mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=1000), \
             mock.patch.object(bridge_runner, "_linux_native_tun_helper_can_launch_without_sudo", return_value=True):
            self.assertEqual(runner._tun_helper_socket_ready_timeout_s(), 2.0)

    def test_tun_helper_socket_ready_timeout_checks_override_helper_executable(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)

        with mock.patch.dict(bridge_runner.os.environ, {"OBSTACLEBRIDGE_TUN_HELPER_EXECUTABLE": "/opt/ob/helper-python/bin/python3"}, clear=False), \
             mock.patch.object(bridge_runner.sys, "platform", "linux"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=1000), \
             mock.patch.object(bridge_runner, "_linux_native_tun_helper_can_launch_without_sudo", return_value=True) as can_launch:
            self.assertEqual(runner._tun_helper_socket_ready_timeout_s(), 2.0)
        can_launch.assert_called_once_with("/opt/ob/helper-python/bin/python3")

    def test_tun_helper_snapshot_reports_main_process_identity_for_inline_mode(self):
        args = self._inline_args()
        runner = Runner(args)

        with mock.patch.object(bridge_runner.Runner, "_current_process_identity_snapshot", return_value={
            "uid": 270532,
            "gid": 270532,
            "user": "obstaclebridge",
            "group": "obstaclebridge",
            "is_root": False,
        }):
            helper_status = runner._tun_helper_snapshot()

        self.assertFalse(helper_status["enabled"])
        self.assertEqual(helper_status["mode"], "inline")
        self.assertEqual(helper_status["process_identity"]["user"], "obstaclebridge")
        self.assertFalse(helper_status["process_identity"]["is_root"])

    async def test_runner_attaches_to_prestarted_tun_helper_from_env_config(self):
        args = self._helper_args()
        runner = Runner(args)
        attach_dir = tempfile.mkdtemp(prefix="obstaclebridge-prestarted-helper-")
        self.addCleanup(lambda: shutil.rmtree(attach_dir, ignore_errors=True))
        attach_path = os.path.join(attach_dir, "attach.json")
        payload = {
            "socket_path": os.path.join(attach_dir, "helper.sock"),
            "session_token": "prestarted-token",
        }
        with open(attach_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)

        fake_client = mock.AsyncMock()
        fake_client.connection_status.return_value = {"connected": True, "last_error": ""}
        fake_client.cached_snapshot.return_value = {"backend": "linux-python-memory"}

        with mock.patch.dict(bridge_runner.os.environ, {"OBSTACLEBRIDGE_PRESTARTED_TUN_HELPER_CONFIG": attach_path}, clear=False), \
             mock.patch.object(bridge_runner.Runner, "_reap_stale_tun_helper_processes", new=mock.AsyncMock()) as reap, \
             mock.patch.object(bridge_runner.Runner, "_wait_for_tun_helper_socket_ready", new=mock.AsyncMock()) as wait_ready, \
             mock.patch.object(bridge_runner, "TunHelperClient", return_value=fake_client) as client_cls, \
             mock.patch.object(bridge_runner.Runner, "_launch_tun_helper_process", new=mock.AsyncMock()) as launch_proc:
            await runner._start_tun_helper()

        launch_proc.assert_not_awaited()
        reap.assert_awaited_once_with(payload["socket_path"])
        wait_ready.assert_awaited()
        client_cls.assert_called_once()
        self.assertTrue(runner._tun_helper_prestarted)
        self.assertEqual(runner._tun_helper_session_token, "prestarted-token")
        self.assertEqual(runner._tun_helper_socket_path, payload["socket_path"])
        self.assertEqual(runner._tun_helper_lifecycle_phase, "connected")
        self.assertIs(runner._tun_helper_client, fake_client)
        self.assertEqual(runner._tun_helper_authenticated_client_idle_timeout_s(), 30.0)

    async def test_stop_tun_helper_process_is_noop_for_prestarted_helper(self):
        args = self._helper_args()
        runner = Runner(args)
        runner._tun_helper_prestarted = True
        runner._tun_helper_config_path = "/tmp/unused-helper-launch.json"

        with mock.patch.object(bridge_runner.Runner, "_cleanup_tun_helper_launch_config") as cleanup:
            await runner._stop_tun_helper_process()

        cleanup.assert_called_once_with()

    def test_tun_helper_socket_ready_timeout_extends_for_darwin_sudo_prompt(self):
        args = self._helper_args()
        args.tun_helper_backend = "darwin-native"
        runner = Runner(args)

        with mock.patch.object(bridge_runner.sys, "platform", "darwin"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=501):
            self.assertEqual(runner._tun_helper_socket_ready_timeout_s(), 30.0)

    def test_macos_tun_elevation_skips_whole_runtime_reexec_when_helper_mode_enabled(self):
        args = build_runtime_args_from_config(
            {
                "own_servers": [{"listen": {"protocol": "tun", "ifname": "obtun0"}}],
                "tun_execution": {"mode": "helper", "helper_backend": "darwin-native"},
            }
        )

        with mock.patch.object(bridge_runner.sys, "platform", "darwin"), \
             mock.patch.object(bridge_runner.os, "geteuid", return_value=501), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(bridge_runner._needs_macos_tun_elevation(args))

    async def test_runner_status_reports_post_start_helper_disconnect(self):
        args = self._helper_args()
        runner = Runner(args)
        fake_session = _FakeSession()
        fake_mux = _FakeMux()

        with mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[("fake", fake_session)]), \
             mock.patch.object(bridge_runner.ChannelMux, "from_args", return_value=fake_mux):
            await runner.start()
            try:
                self.assertIsNotNone(runner._tun_helper_client)
                self.assertIsNotNone(runner._tun_helper_process)
                await runner._tun_helper_client.open_tun({"ifname": "obtun0", "mtu": 1400})
                runner._tun_helper_process.kill()
                await asyncio.wait_for(runner._tun_helper_process.wait(), timeout=1.0)
                await asyncio.sleep(0.1)
                status = runner.get_status_snapshot()
            finally:
                await runner.stop(reason="unit-test")

        self.assertTrue(status["tun_helper"]["enabled"])
        self.assertFalse(status["tun_helper"]["connected"])
        self.assertFalse(status["tun_helper"]["server_started"])
        self.assertEqual(status["tun_helper"]["lifecycle_phase"], "process_exited")
        self.assertIsInstance(status["tun_helper"]["process_returncode"], int)
        self.assertIn("connection closed", status["tun_helper"]["last_error"].lower())
        self.assertEqual(status["tun_helper"]["runtime"]["ifname"], "obtun0")
        self.assertFalse(status["tun_helper"].get("recovery"))

    async def test_runner_reaps_stale_helper_with_no_other_authenticated_clients(self):
        args = self._helper_args()
        runner = Runner(args)

        runtime_dir = tempfile.mkdtemp(prefix="obstaclebridge-reaper-")
        self.addCleanup(lambda: shutil.rmtree(runtime_dir, ignore_errors=True))
        planned_socket = os.path.join(runtime_dir, "planned.sock")
        stale_socket = os.path.join(runtime_dir, "stale.sock")
        stale_config = os.path.join(runtime_dir, "tun-helper-launch-stale.json")
        with open(stale_socket, "wb"):
            pass
        with open(stale_config, "w", encoding="utf-8") as handle:
            json.dump({"socket_path": stale_socket, "session_token": "stale-token"}, handle)

        class _FakeReaperClient:
            instances: list["_FakeReaperClient"] = []

            def __init__(self, *, socket_path: str, session_token: str, response_timeout_s: float = 1.0, logger=None) -> None:
                self.socket_path = socket_path
                self.session_token = session_token
                self.response_timeout_s = response_timeout_s
                self.logger = logger
                self.calls: list[tuple[str, dict]] = []
                _FakeReaperClient.instances.append(self)

            async def connect(self) -> None:
                return None

            async def snapshot(self) -> dict:
                return {"active_authenticated_clients": 1}

            async def request(self, op: str, payload: dict | None = None):
                self.calls.append((op, dict(payload or {})))
                return mock.Mock(op="STOP_OK", payload={"stopping": True})

            async def close(self) -> None:
                return None

        with mock.patch.object(bridge_runner, "TunHelperClient", _FakeReaperClient):
            await runner._reap_stale_tun_helper_processes(planned_socket)

        self.assertEqual(len(_FakeReaperClient.instances), 1)
        self.assertEqual(_FakeReaperClient.instances[0].socket_path, stale_socket)
        self.assertEqual(_FakeReaperClient.instances[0].calls, [("STOP", {})])
        self.assertFalse(os.path.exists(stale_config))

    async def test_runner_does_not_reap_helper_owned_by_live_bridge_process(self):
        args = self._helper_args()
        runner = Runner(args)

        runtime_dir = tempfile.mkdtemp(prefix="obstaclebridge-reaper-live-")
        self.addCleanup(lambda: shutil.rmtree(runtime_dir, ignore_errors=True))
        planned_socket = os.path.join(runtime_dir, "planned.sock")
        sibling_socket = os.path.join(runtime_dir, "sibling.sock")
        sibling_config = os.path.join(runtime_dir, "tun-helper-launch-sibling.json")
        with open(sibling_socket, "wb"):
            pass
        with open(sibling_config, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "socket_path": sibling_socket,
                    "session_token": "sibling-token",
                    "owner_pid": os.getpid(),
                },
                handle,
            )

        with mock.patch.object(type(runner._tun_helper_settings), "resolved_runtime_dir", return_value=runtime_dir), \
             mock.patch.object(bridge_runner, "TunHelperClient") as client_cls:
            await runner._reap_stale_tun_helper_processes(planned_socket)

        client_cls.assert_not_called()
        self.assertTrue(os.path.exists(sibling_config))

    def test_tun_helper_launch_record_identifies_its_owning_bridge_process(self):
        runner = Runner(self._helper_args())
        self.assertEqual(runner._tun_helper_launch_config_payload()["owner_pid"], os.getpid())

    def test_darwin_native_helper_uses_extended_control_timeout(self):
        args = self._helper_args()
        args.tun_helper_backend = "darwin-native"
        runner = Runner(args)

        with mock.patch.object(bridge_runner.sys, "platform", "darwin"):
            self.assertEqual(runner._tun_helper_response_timeout_s(), 10.0)

    async def test_runner_reaps_stale_windows_pipe_helper_with_no_other_authenticated_clients(self):
        args = self._helper_args()
        args.tun_helper_backend = "windows-native"
        runner = Runner(args)

        runtime_dir = tempfile.mkdtemp(prefix="obstaclebridge-reaper-win-")
        self.addCleanup(lambda: shutil.rmtree(runtime_dir, ignore_errors=True))
        planned_socket = r"\\.\pipe\obstaclebridge-planned"
        stale_socket = r"\\.\pipe\obstaclebridge-stale"
        stale_config = os.path.join(runtime_dir, "tun-helper-launch-stale.json")
        with open(stale_config, "w", encoding="utf-8") as handle:
            json.dump({"socket_path": stale_socket, "session_token": "stale-token"}, handle)

        class _FakeReaperClient:
            instances: list["_FakeReaperClient"] = []

            def __init__(self, *, socket_path: str, session_token: str, response_timeout_s: float = 1.0, logger=None) -> None:
                self.socket_path = socket_path
                self.session_token = session_token
                self.response_timeout_s = response_timeout_s
                self.logger = logger
                self.calls: list[tuple[str, dict]] = []
                _FakeReaperClient.instances.append(self)

            async def connect(self) -> None:
                return None

            async def snapshot(self) -> dict:
                return {"active_authenticated_clients": 1}

            async def request(self, op: str, payload: dict | None = None):
                self.calls.append((op, dict(payload or {})))
                return mock.Mock(op="STOP_OK", payload={"stopping": True})

            async def close(self) -> None:
                return None

        with mock.patch.object(type(runner._tun_helper_settings), "resolved_runtime_dir", return_value=runtime_dir), \
             mock.patch.object(bridge_runner, "TunHelperClient", _FakeReaperClient):
            await runner._reap_stale_tun_helper_processes(planned_socket)

        self.assertEqual(len(_FakeReaperClient.instances), 1)
        self.assertEqual(_FakeReaperClient.instances[0].socket_path, stale_socket)
        self.assertEqual(_FakeReaperClient.instances[0].calls, [("STOP", {})])
        self.assertFalse(os.path.exists(stale_config))

    def test_helper_endpoint_candidate_exists_accepts_windows_pipe_without_filesystem_entry(self):
        self.assertTrue(bridge_runner.Runner._helper_endpoint_candidate_exists(r"\\.\pipe\obstaclebridge-test"))
        self.assertTrue(bridge_runner.Runner._helper_endpoint_candidate_exists("tcp://127.0.0.1:42310"))
        self.assertFalse(bridge_runner.Runner._helper_endpoint_candidate_exists(""))

    def test_runner_status_reports_helper_recovery_warning_when_cached_runtime_may_need_cleanup(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)
        runner._tun_helper_last_error = "TUN helper connection closed"
        runner._tun_helper_runtime_snapshot = {
            "backend": "linux-native",
            "ifname": "obtun0",
            "firewall_manager": "iptables",
            "applied_firewall_rules": ["iptables -A FORWARD -i obtun0 -o eth0 -j ACCEPT"],
            "network_applied": True,
            "applied_ipv4_cidr": "198.18.40.1/24",
            "applied_ipv4_routes": ["198.18.41.0/24"],
        }
        runner._tun_helper_process = mock.Mock(pid=1234, returncode=92)
        runner._tun_helper_client = None

        status = runner.get_status_snapshot()

        recovery = dict(status["tun_helper"].get("recovery") or {})
        self.assertTrue(recovery["needs_manual_cleanup"])
        self.assertTrue(recovery["stale_firewall_possible"])
        self.assertTrue(recovery["stale_network_possible"])
        self.assertIn("firewall_rules_may_remain", recovery["warnings"])
        self.assertIn("helper_owned_network_state_may_remain", recovery["warnings"])
        self.assertIn("manual cleanup", recovery["repair_hint"].lower())

    def test_runner_request_tun_helper_repair_uses_linux_native_snapshot_cleanup(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)
        runner._tun_helper_last_error = "TUN helper connection closed"
        runner._tun_helper_runtime_snapshot = {
            "backend": "linux-native",
            "ifname": "obtun0",
            "firewall_manager": "iptables",
            "applied_firewall_rules": ["iptables -A FORWARD -i obtun0 -o eth0 -j ACCEPT"],
            "network_applied": True,
            "applied_ipv4_cidr": "198.18.40.1/24",
        }
        runner._tun_helper_process = mock.Mock(pid=1234, returncode=92)
        runner._tun_helper_client = None

        with mock.patch.object(
            bridge_runner.LinuxTunHelperBackend,
            "repair_runtime_snapshot",
            return_value={
                "ok": True,
                "repaired": ["firewall", "ipv4_addr"],
                "failed": [],
                "runtime": {"backend": "linux-native", "ifname": "obtun0", "network_applied": False, "firewall_manager": "", "applied_firewall_rules": []},
            },
        ) as repair_runtime_snapshot, \
             mock.patch.object(
                 bridge_runner.LinuxTunHelperBackend,
                 "verify_runtime_snapshot_repaired",
                 return_value={
                     "ok": True,
                     "checked": ["firewall", "ipv4_addr"],
                     "remaining": [],
                     "skipped": [],
                     "stale_state_remaining": False,
                     "summary": "Post-repair verification did not find remaining helper-owned host state.",
                 },
             ) as verify_runtime_snapshot_repaired:
            result = runner.request_tun_helper_repair()

        self.assertTrue(result["ok"])
        self.assertTrue(result["cleanup_ok"])
        self.assertEqual(result["repaired"], ["firewall", "ipv4_addr"])
        repair_runtime_snapshot.assert_called_once()
        verify_runtime_snapshot_repaired.assert_called_once()
        self.assertEqual(runner._tun_helper_runtime_snapshot["ifname"], "obtun0")
        self.assertEqual(runner._tun_helper_runtime_snapshot["firewall_manager"], "")
        helper_status = runner._tun_helper_snapshot()
        self.assertFalse(helper_status.get("recovery"))
        last_repair = dict(helper_status.get("last_repair") or {})
        self.assertTrue(last_repair["attempted"])
        self.assertTrue(last_repair["ok"])
        self.assertTrue(last_repair["cleanup_ok"])
        self.assertFalse(last_repair["stale_state_remaining"])
        self.assertEqual(last_repair["verified_state"], "stale_state_cleared")
        self.assertEqual(last_repair["verification"]["remaining"], [])
        self.assertIn("repair succeeded", last_repair["summary"].lower())

    def test_runner_request_tun_helper_repair_reports_remaining_stale_state_when_cleanup_incomplete(self):
        args = self._helper_args()
        args.tun_helper_backend = "linux-native"
        runner = Runner(args)
        runner._tun_helper_last_error = "TUN helper connection closed"
        runner._tun_helper_runtime_snapshot = {
            "backend": "linux-native",
            "ifname": "obtun0",
            "firewall_manager": "iptables",
            "applied_firewall_rules": ["iptables -A FORWARD -i obtun0 -o eth0 -j ACCEPT"],
            "network_applied": True,
            "applied_ipv4_cidr": "198.18.40.1/24",
        }
        runner._tun_helper_process = mock.Mock(pid=1234, returncode=92)
        runner._tun_helper_client = None

        with mock.patch.object(
            bridge_runner.LinuxTunHelperBackend,
            "repair_runtime_snapshot",
            return_value={
                "ok": False,
                "repaired": ["firewall"],
                "failed": [{"step": "ipv4_addr", "error": "busy", "error_type": "RuntimeError"}],
                "runtime": {},
            },
        ), \
             mock.patch.object(
                 bridge_runner.LinuxTunHelperBackend,
                 "verify_runtime_snapshot_repaired",
                 return_value={
                     "ok": False,
                     "checked": ["firewall", "ipv4_addr"],
                     "remaining": [{"step": "ipv4_addr", "detail": "198.18.40.1/24"}],
                     "skipped": [],
                     "stale_state_remaining": True,
                     "summary": "Post-repair verification could not confirm that all helper-owned host state was cleared.",
                 },
             ):
            result = runner.request_tun_helper_repair()

        self.assertFalse(result["ok"])
        self.assertFalse(result["cleanup_ok"])
        helper_status = runner._tun_helper_snapshot()
        self.assertTrue(helper_status.get("recovery"))
        last_repair = dict(helper_status.get("last_repair") or {})
        self.assertTrue(last_repair["attempted"])
        self.assertFalse(last_repair["ok"])
        self.assertFalse(last_repair["cleanup_ok"])
        self.assertTrue(last_repair["stale_state_remaining"])
        self.assertEqual(last_repair["verified_state"], "stale_state_may_remain")
        self.assertEqual(last_repair["verification"]["remaining"][0]["step"], "ipv4_addr")
        self.assertIn("may still remain", last_repair["summary"].lower())

    def test_runner_request_tun_helper_repair_uses_windows_native_snapshot_cleanup(self):
        args = self._helper_args()
        args.tun_helper_backend = "windows-native"
        runner = Runner(args)
        runner._tun_helper_last_error = "TUN helper connection closed"
        runner._tun_helper_runtime_snapshot = {
            "backend": "windows-native",
            "ifname": "obtunw0",
            "ifindex": 55,
            "network_applied": True,
            "applied_ipv4_cidr": "198.18.40.1/24",
            "applied_ipv4_routes": ["198.18.41.0/24"],
        }
        runner._tun_helper_process = mock.Mock(pid=1234, returncode=92)
        runner._tun_helper_client = None

        with mock.patch.object(
            bridge_runner.WindowsTunHelperBackend,
            "repair_runtime_snapshot",
            return_value={
                "ok": True,
                "repaired": ["included_routes", "ipv4_addr"],
                "failed": [],
                "runtime": {"backend": "windows-native", "ifname": "obtunw0", "ifindex": 55, "network_applied": False, "applied_ipv4_routes": []},
            },
        ) as repair_runtime_snapshot, \
             mock.patch.object(
                 bridge_runner.WindowsTunHelperBackend,
                 "verify_runtime_snapshot_repaired",
                 return_value={
                     "ok": True,
                     "checked": ["included_routes", "ipv4_addr"],
                     "remaining": [],
                     "skipped": [],
                     "stale_state_remaining": False,
                     "summary": "Post-repair verification did not find remaining helper-owned host state.",
                 },
             ) as verify_runtime_snapshot_repaired:
            result = runner.request_tun_helper_repair()

        self.assertTrue(result["ok"])
        self.assertTrue(result["cleanup_ok"])
        self.assertEqual(result["repaired"], ["included_routes", "ipv4_addr"])
        repair_runtime_snapshot.assert_called_once()
        verify_runtime_snapshot_repaired.assert_called_once()
        self.assertEqual(runner._tun_helper_runtime_snapshot["ifname"], "obtunw0")
        self.assertEqual(runner._tun_helper_runtime_snapshot["backend"], "windows-native")
        helper_status = runner._tun_helper_snapshot()
        self.assertFalse(helper_status.get("recovery"))
        last_repair = dict(helper_status.get("last_repair") or {})
        self.assertTrue(last_repair["attempted"])
        self.assertTrue(last_repair["ok"])
        self.assertTrue(last_repair["cleanup_ok"])
        self.assertFalse(last_repair["stale_state_remaining"])
        self.assertEqual(last_repair["verified_state"], "stale_state_cleared")

    async def test_runner_stop_keeps_helper_available_until_mux_stop_finishes(self):
        args = self._helper_args()
        runner = Runner(args)
        fake_session = _FakeSession()
        helper_seen_during_mux_stop = {"value": False}

        async def _on_mux_stop(_reason: str) -> None:
            helper_seen_during_mux_stop["value"] = runner._tun_helper_client is not None

        fake_mux = _FakeMux(on_stop=_on_mux_stop)

        with mock.patch.object(bridge_runner.Runner, "build_sessions_from_overlay", return_value=[("fake", fake_session)]), \
             mock.patch.object(bridge_runner.ChannelMux, "from_args", return_value=fake_mux):
            await runner.start()
            await runner.stop(reason="unit-test")

        self.assertTrue(helper_seen_during_mux_stop["value"])
        self.assertIsNone(runner._tun_helper_client)


if __name__ == "__main__":
    unittest.main()
