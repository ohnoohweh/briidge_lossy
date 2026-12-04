import argparse
import asyncio
import contextlib
import json
import logging
import socket
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from obstacle_bridge.bridge import AdminWebUI, ConfigAwareCLI, DebugLoggingConfigurator, SecureLinkPskSession, parse_runtime_args
from obstacle_bridge.bridge_logging_ipc import NonBlockingUdpLogHandler, UdpLogQueryClient, UdpLogReceiver


def test_log_ws_session_applies_to_websockets_library_loggers():
    debug_cfg = DebugLoggingConfigurator(level_name="WARNING", console_level_name="CRITICAL")
    debug_cfg.apply()

    cfg = ConfigAwareCLI(description="test")
    args = argparse.Namespace(log_ws_session="CRITICAL")
    cfg._apply_per_section_overrides(args)

    assert logging.getLogger("ws_session").level == logging.CRITICAL
    assert logging.getLogger("websockets").level == logging.CRITICAL
    assert logging.getLogger("websockets.client").level == logging.CRITICAL
    assert logging.getLogger("websockets.server").level == logging.CRITICAL


def test_legacy_udp_log_level_placeholder_disables_the_sink_without_stderr(tmp_path, capsys):
    config_path = tmp_path / "ObstacleBridge.cfg"
    config_path.write_text(
        json.dumps({"debug_logging": {"log_udp_target": "CRITICAL"}}), encoding="utf-8"
    )

    args = parse_runtime_args(["--config", str(config_path)], apply_logging=True)

    assert args.log_udp_target is None
    assert DebugLoggingConfigurator.from_args(args).udp_target is None
    assert "Failed to configure UDP log target" not in capsys.readouterr().err


def test_secure_link_logger_defaults_to_warning_until_overridden():
    debug_cfg = DebugLoggingConfigurator(level_name="WARNING", console_level_name="INFO")
    debug_cfg.apply()
    logging.getLogger("secure_link").setLevel(logging.NOTSET)

    inner = argparse.Namespace()
    args = argparse.Namespace(
        tcp_peer="127.0.0.1",
        secure_link_psk="lab-secret",
        secure_link_rekey_after_frames=0,
        secure_link_rekey_after_seconds=0.0,
        secure_link_retry_backoff_initial_ms=1000,
        secure_link_retry_backoff_max_ms=5000,
    )
    SecureLinkPskSession(inner, args, "tcp")

    assert logging.getLogger("secure_link").level == logging.WARNING


def test_log_secure_link_override_can_raise_verbosity():
    debug_cfg = DebugLoggingConfigurator(level_name="WARNING", console_level_name="INFO")
    debug_cfg.apply()

    cfg = ConfigAwareCLI(description="test")
    args = argparse.Namespace(log_secure_link="INFO")
    cfg._apply_per_section_overrides(args)

    assert logging.getLogger("secure_link").level == logging.INFO


def test_log_channel_mux_also_controls_delivery_fence_diagnostics():
    debug_cfg = DebugLoggingConfigurator(level_name="DEBUG", console_level_name="CRITICAL")
    debug_cfg.apply()

    cfg = ConfigAwareCLI(description="test")
    args = argparse.Namespace(log_channel_mux="WARNING")
    cfg._apply_per_section_overrides(args)

    assert logging.getLogger("channel_mux").level == logging.WARNING
    assert logging.getLogger("delivery_fence").level == logging.WARNING


def test_log_file_moves_previous_session_to_lastsession_on_start():
    with tempfile.TemporaryDirectory() as tmpdir:
        log_path = Path(tmpdir) / "bridge.log"
        lastsession_path = Path(tmpdir) / "bridge.log.lastsession"
        log_path.write_text("old-line\n", encoding="utf-8")
        lastsession_path.write_text("older-line\n", encoding="utf-8")

        debug_cfg = DebugLoggingConfigurator(
            level_name="INFO",
            console_level_name="CRITICAL",
            file_level_name="INFO",
            file_path=str(log_path),
            truncate_on_start=True,
        )
        debug_cfg.apply()
        logging.getLogger("truncate-test").info("new-line")

        contents = log_path.read_text(encoding="utf-8")
        assert "new-line" in contents
        assert "old-line" not in contents

        lastsession_contents = lastsession_path.read_text(encoding="utf-8")
        assert "old-line" in lastsession_contents
        assert "older-line" not in lastsession_contents


def test_udp_receiver_serves_bounded_admin_log_query():
    async def exercise() -> None:
        receiver = UdpLogReceiver("127.0.0.1:0")
        port = receiver._socket.getsockname()[1]
        task = asyncio.create_task(receiver.serve())
        from obstacle_bridge import bridge_debug_logging

        original_ring = bridge_debug_logging.DEBUG_LOG_RING
        bridge_debug_logging.DEBUG_LOG_RING = type(original_ring)(["first", "last"], maxlen=original_ring.maxlen)
        try:
            await asyncio.sleep(0)
            assert await asyncio.to_thread(UdpLogQueryClient("127.0.0.1:%s" % port, timeout_sec=0.2).fetch, 1) == {
                "available": True, "lines": ["last"], "error": ""
            }
        finally:
            bridge_debug_logging.DEBUG_LOG_RING = original_ring
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    asyncio.run(exercise())


def test_udp_log_query_ignores_a_stale_reply_before_its_matching_reply():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def respond() -> None:
            request, address = server.recvfrom(4096)
            request_id = json.loads(request.decode("utf-8"))["request_id"]
            for response in (
                {"v": 1, "kind": "logs.reply", "ok": True, "request_id": "stale", "lines": []},
                {"v": 1, "kind": "logs.reply", "ok": True, "request_id": request_id, "lines": ["matching"]},
            ):
                server.sendto(json.dumps(response).encode("utf-8"), address)

        responder = threading.Thread(target=respond)
        responder.start()
        result = UdpLogQueryClient(f"127.0.0.1:{port}", timeout_sec=0.2).fetch(1)
        responder.join(timeout=1)

    assert result == {"available": True, "lines": ["matching"], "error": ""}


def test_udp_log_sender_drops_transport_failure_without_raising():
    handler = NonBlockingUdpLogHandler("127.0.0.1:15140")
    try:
        original_socket = handler._socket
        handler._socket = mock.Mock(send=mock.Mock(side_effect=BlockingIOError))
        handler.emit(logging.makeLogRecord({"name": "test", "msg": "fast path", "levelno": logging.INFO}))
        handler._socket = original_socket
        assert handler.dropped_records == 1
    finally:
        handler.close()


def test_admin_logs_udp_only_reports_logger_unavailable_without_runner_call():
    ui = AdminWebUI(SimpleNamespace(log_udp_only=True), mock.Mock())
    ui._send_json = mock.AsyncMock()
    ui._log_api_response = mock.Mock()
    ui._call_runner = mock.Mock()
    with mock.patch(
        "obstacle_bridge.bridge_logging_ipc.fetch_remote_log_lines",
        return_value={"available": False, "lines": [], "error": "logger unavailable"},
    ):
        asyncio.run(ui._handle_logs(mock.Mock(), "/api/logs?limit=10"))
    ui._call_runner.assert_not_called()
    payload = ui._send_json.await_args.args[2]
    assert payload["ok"] and not payload["available"]
    assert payload["lines"] == [] and payload["count"] == 0 and payload["source"] == "remote_udp"
    assert payload["error"] == "logger unavailable" and payload["logging_worker"]["state"] == "off"


def test_admin_telemetry_status_is_redacted_and_reports_worker_liveness(tmp_path):
    from obstacle_bridge.bridge_telemetry import TelemetrySpool

    spool = TelemetrySpool(str(tmp_path / "spool"))
    assert spool.append({"v": 1, "kind": "telemetry.event", "installation_id": "install", "session_id": "session", "sequence": 1, "monotonic_ns": 1, "wall_time": 1.0, "priority": "normal", "event": "runtime.load", "fields": {"queue_depth": 1}})
    runner = mock.Mock()
    runner.get_telemetry_client_snapshot.return_value = {"enabled": True, "worker_state": "running"}
    ui = AdminWebUI(SimpleNamespace(telemetry_spool_directory=str(spool.directory)), runner)
    ui._send_json = mock.AsyncMock(); ui._log_api_response = mock.Mock(); ui._call_runner = mock.Mock()
    asyncio.run(ui._handle_telemetry(mock.Mock()))
    ui._call_runner.assert_called_once_with(runner.get_telemetry_client_snapshot, timeout=0.2)
    payload = ui._send_json.await_args.args[2]
    assert payload["ok"] and payload["telemetry"]["pending_events"] == 1
    assert "installation_id" not in payload["telemetry"]
    assert payload["client"] == ui._call_runner.return_value
