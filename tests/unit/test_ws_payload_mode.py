#!/usr/bin/env python3
import argparse
import asyncio
import contextlib
import socket
import sys
import tempfile
import types
import unittest
from unittest import mock

from obstacle_bridge.bridge import WebSocketSession
from obstacle_bridge.bridge_proxy_common import (
    parse_proxy_authority,
    proxy_basic_auth_from_spec,
    resolve_proxy_endpoint,
)


def _args(ws_payload_mode: str) -> argparse.Namespace:
    return argparse.Namespace(
        ws_bind="0.0.0.0",
        ws_own_port=0,
        ws_peer=None,
        ws_peer_port=0,
        ws_path="/",
        ws_subprotocol=None,
        ws_tls=False,
        ws_max_size=65535,
        ws_payload_mode=ws_payload_mode,
        ws_static_dir="",
        ws_send_timeout=3.0,
        ws_tcp_user_timeout_ms=10000,
        ws_reconnect_grace=3.0,
        ws_proxy_mode="off",
        ws_proxy_host="",
        ws_proxy_port=8080,
        ws_proxy_auth="none",
    )


class _FakeReader:
    def __init__(self, lines, body=b""):
        self._lines = list(lines)
        self._body = body

    async def readline(self):
        if self._lines:
            return self._lines.pop(0)
        return b""

    async def read(self, n=-1):
        if n < 0:
            out, self._body = self._body, b""
            return out
        out = self._body[:n]
        self._body = self._body[n:]
        return out

    async def readexactly(self, n):
        if len(self._body) < n:
            raise asyncio.IncompleteReadError(partial=self._body, expected=n)
        out = self._body[:n]
        self._body = self._body[n:]
        return out


class _FakeWriter:
    def __init__(self):
        self.buffer = bytearray()
        self.closed = False
        self.wait_closed_called = False
        self.transport = _ProbeTransport()

    def write(self, data):
        self.buffer.extend(data)

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.wait_closed_called = True

    def get_extra_info(self, name):
        return self.transport.get_extra_info(name)




class _FakeWs:
    def __init__(self):
        self.sent = []
        self.close_calls = 0
        self.recv_calls = 0

    async def send(self, payload):
        self.sent.append(payload)

    async def close(self):
        self.close_calls += 1

    async def recv(self):
        self.recv_calls += 1
        await asyncio.Future()

    async def wait_closed(self):
        return None


class _QueuedRecvWs(_FakeWs):
    def __init__(self, frames):
        super().__init__()
        self._frames = list(frames)

    async def recv(self):
        self.recv_calls += 1
        if self._frames:
            return self._frames.pop(0)
        await asyncio.Future()


class _HangingWs(_FakeWs):
    async def send(self, payload):
        await asyncio.Future()


class _FakeSocket:
    def __init__(self):
        self.calls = []

    def setsockopt(self, level, optname, value):
        self.calls.append((level, optname, value))


class _FakeTransport:
    def __init__(self, sock):
        self._sock = sock

    def get_extra_info(self, name):
        if name == "socket":
            return self._sock
        return None


class _SockoptWs(_FakeWs):
    def __init__(self, sock):
        super().__init__()
        self.transport = _FakeTransport(sock)


class _ProbeTransport:
    def __init__(self, *, write_buffer_size=0):
        self._sockname = ("127.0.0.1", 8080)
        self._peername = ("127.0.0.1", 40000)
        self._write_buffer_size = int(write_buffer_size)

    def get_write_buffer_size(self):
        return self._write_buffer_size

    def is_closing(self):
        return False

    def get_extra_info(self, name):
        if name == "sockname":
            return self._sockname
        if name == "peername":
            return self._peername
        return None


class _ProbeConnection:
    def __init__(self, *, write_buffer_size=0):
        self.transport = _ProbeTransport(write_buffer_size=write_buffer_size)


class _FakeLoop:
    def __init__(self):
        self.calls = []

    def call_soon(self, cb, *args):
        self.calls.append(("soon", 0.0, cb, args))

    def call_later(self, delay, cb, *args):
        self.calls.append(("later", delay, cb, args))


class _FakeResponse:
    def __init__(self, *args):
        self.args = args

class WebSocketPayloadModeTests(unittest.TestCase):
    def test_binary_mode_keeps_bytes_on_send(self):
        session = WebSocketSession(_args("binary"))
        wire = b"\x00hello"
        self.assertEqual(session._ws_payload_codec.encode(wire), wire)

    def test_base64_mode_encodes_and_decodes_text_frames(self):
        session = WebSocketSession(_args("base64"))
        wire = b"\x01hello\x00world"
        encoded = session._ws_payload_codec.encode(wire)
        self.assertIsInstance(encoded, str)
        self.assertEqual(session._decode_ws_message(encoded), wire)

    def test_json_base64_mode_encodes_and_decodes_text_frames(self):
        session = WebSocketSession(_args("json-base64"))
        wire = b"\x02pong"
        encoded = session._ws_payload_codec.encode(wire)
        self.assertEqual(encoded, '{"data":"AnBvbmc="}')
        self.assertEqual(session._decode_ws_message(encoded), wire)

    def test_semi_text_shape_mode_encodes_and_decodes_text_frames(self):
        session = WebSocketSession(_args("semi-text-shape"))
        wire = b"\x02pong"
        encoded = session._ws_payload_codec.encode(wire)
        self.assertEqual(encoded, "AnBvbmc")
        self.assertEqual(session._decode_ws_message(encoded), wire)

    def test_semi_text_shape_mode_groups_output_runs(self):
        session = WebSocketSession(_args("semi-text-shape"))
        wire = b"abcdefghijkl"
        encoded = session._ws_payload_codec.encode(wire)
        self.assertEqual(encoded, "YWJjZGVm Z2hpamts")
        self.assertEqual(session._decode_ws_message(encoded), wire)

    def test_invalid_text_frames_are_rejected(self):
        session = WebSocketSession(_args("json-base64"))
        self.assertIsNone(session._decode_ws_message("not json"))

    def test_invalid_semi_text_shape_frames_are_rejected(self):
        session = WebSocketSession(_args("semi-text-shape"))
        self.assertIsNone(session._decode_ws_message("not_valid!"))

    def test_binary_frames_are_still_accepted_in_text_modes(self):
        for mode in ("base64", "json-base64", "semi-text-shape"):
            session = WebSocketSession(_args(mode))
            wire = b"\x02pong"
            self.assertEqual(session._decode_ws_message(wire), wire)

    def test_text_payload_modes_expand_effective_frame_limit(self):
        binary_session = WebSocketSession(_args("binary"))
        self.assertEqual(binary_session._ws_frame_max_size, 65535)

        for mode in ("base64", "json-base64", "semi-text-shape"):
            session = WebSocketSession(_args(mode))
            self.assertGreater(session._ws_frame_max_size, session._ws_max_size)

    def test_semi_text_shape_limit_covers_full_raw_wire_budget(self):
        session = WebSocketSession(_args("semi-text-shape"))
        wire = bytes([0x01]) + (b"a" * 65534)
        encoded = session._ws_payload_codec.encode(wire)
        self.assertLessEqual(len(encoded), session._ws_frame_max_size)

    def test_early_flush_preserves_websocket_message_boundaries(self):
        session = WebSocketSession(_args("binary"))
        session._ws = object()
        sent = []
        session._schedule_send = lambda wire, on_sent=None: sent.append((wire, on_sent))
        session._bump_tx = lambda wire: None
        session._buffer_early(b"\x01first")
        session._buffer_early(b"\x02second")

        session._flush_early()

        self.assertEqual([wire for wire, _ in sent], [b"\x01first", b"\x02second"])
        self.assertEqual([on_sent for _, on_sent in sent], [None, None])
        self.assertEqual(len(session._early_buf), 0)
        self.assertEqual(session._early_buf_bytes, 0)


class WebSocketTxLoopTests(unittest.IsolatedAsyncioTestCase):
    async def test_early_buffered_send_notifies_peer_tx_after_flush(self):
        args = _args("binary")
        args.peer = "127.0.0.1"
        args.peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._peer_tuple = ("127.0.0.1", 54321)
        sent_sizes = []
        session.set_on_peer_tx(sent_sizes.append)

        session._ws = None
        session.send_app(b"hello")
        self.assertEqual(session._early_buf_bytes, 6)

        session._ws = _FakeWs()
        session._flush_early()
        await asyncio.wait_for(session._tx_queue.join(), timeout=1.0)
        session._flush_early()
        await asyncio.wait_for(session._tx_queue.join(), timeout=1.0)

        self.assertEqual(session._tx_bytes, 6)
        self.assertEqual(sent_sizes, [6])
        self.assertEqual(session._ws.sent, [b"\x00hello"])

        session._tx_task.cancel()
        await session._tx_task

    async def test_tx_accounting_happens_after_successful_send(self):
        session = WebSocketSession(_args("binary"))
        session._loop = asyncio.get_running_loop()
        session._ws = _FakeWs()
        sent_sizes = []
        session.set_on_peer_tx(sent_sizes.append)

        session.send_app(b"hello")
        await asyncio.wait_for(session._tx_queue.join(), timeout=1.0)

        self.assertEqual(session._tx_bytes, 6)
        self.assertEqual(sent_sizes, [6])
        self.assertEqual(session._ws.sent, [b"\x00hello"])

        session._tx_task.cancel()
        await session._tx_task

    async def test_tx_timeout_forces_websocket_close(self):
        args = _args("binary")
        args.ws_send_timeout = 0.01
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        hanging = _HangingWs()
        session._ws = hanging

        session.send_app(b"hello")
        await asyncio.sleep(0.05)
        await asyncio.wait_for(session._tx_queue.join(), timeout=1.0)

        self.assertEqual(session._tx_bytes, 0)
        self.assertEqual(hanging.close_calls, 1)

        session._tx_task.cancel()
        await session._tx_task


class WebSocketSocketConfigTests(unittest.TestCase):
    def test_configure_ws_socket_sets_keepalive_and_tcp_user_timeout(self):
        session = WebSocketSession(_args("binary"))
        sock = _FakeSocket()
        session._configure_ws_socket(_SockoptWs(sock))

        self.assertIn((socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1), sock.calls)
        tcp_user_timeout = getattr(socket, "TCP_USER_TIMEOUT", None)
        if tcp_user_timeout is not None:
            self.assertIn((socket.IPPROTO_TCP, tcp_user_timeout, 10000), sock.calls)

    def test_configure_ws_socket_skips_missing_socket(self):
        session = WebSocketSession(_args("binary"))
        ws = type("NoSockWs", (), {"transport": None})()
        session._configure_ws_socket(ws)


class WebSocketReconnectGraceTests(unittest.IsolatedAsyncioTestCase):
    async def test_zero_grace_disconnects_immediately(self):
        args = _args("binary")
        args.ws_reconnect_grace = 0.0
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._overlay_connected = True

        session._schedule_overlay_disconnect()

        self.assertFalse(session._overlay_connected)
        self.assertIsNone(session._disconnect_task)

    async def test_quick_reconnect_cancels_pending_disconnect(self):
        args = _args("binary")
        args.ws_reconnect_grace = 0.05
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._overlay_connected = True
        session._schedule_overlay_disconnect()

        self.assertIsNotNone(session._disconnect_task)

        session._ws = object()
        await session._on_accept(_SockoptWs(_FakeSocket()))
        await asyncio.sleep(0.08)

        self.assertTrue(session._overlay_connected)
        self.assertIsNone(session._disconnect_task)

        session._rx_task.cancel()
        await session._rx_task
        session._tx_task.cancel()
        await session._tx_task

    async def test_disconnect_fires_after_grace_when_not_reconnected(self):
        args = _args("binary")
        args.ws_reconnect_grace = 0.05
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._overlay_connected = True
        session._schedule_overlay_disconnect()

        await asyncio.sleep(0.08)

        self.assertFalse(session._overlay_connected)
        self.assertIsNone(session._disconnect_task)

    async def test_client_accept_resets_stale_rtt_state_before_new_transport_establishes(self):
        args = _args("binary")
        args.peer = "127.0.0.1"
        args.peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_host = "127.0.0.1"
        session._peer_port = 54321
        session._rtt_rt.attach(send_ping_fn=None, on_state_change=session._on_rtt_state_change)
        state_changes = []
        session.set_on_state_change(state_changes.append)

        session._overlay_connected = True
        session._rtt.last_rtt_ok_ns = 1
        session._rtt_rt._conn_state = True

        ping_frame = bytes([session._K_PING]) + session._rtt.build_ping_bytes()
        ws = _QueuedRecvWs([ping_frame])

        await session._on_accept(ws)
        await asyncio.sleep(0.05)

        self.assertTrue(session._run_flag)
        self.assertTrue(session._ws is ws)
        self.assertTrue(session._overlay_connected)
        self.assertEqual(state_changes, [])
        self.assertEqual(session._rtt.last_rtt_ok_ns, 0)

        session._rtt_rt.detach()
        session._rx_task.cancel()
        await session._rx_task
        session._tx_task.cancel()
        await session._tx_task

    def test_get_metrics_reports_waiting_count_from_tx_backlog(self):
        session = WebSocketSession(_args("binary"))
        session._early_buf.append((b"a", None))
        session._tx_queue.put_nowait((b"b", None))
        session._tx_inflight = True

        metrics = session.get_metrics()

        self.assertEqual(metrics.waiting_count, 3)

    def test_get_metrics_reports_waiting_count_from_transport_write_buffer(self):
        session = WebSocketSession(_args("binary"))
        session._ws = _ProbeConnection(write_buffer_size=4096)

        metrics = session.get_metrics()

        self.assertEqual(metrics.waiting_count, 1)


class WebSocketHttpPreflightTests(unittest.IsolatedAsyncioTestCase):
    async def test_http_preflight_requests_default_page(self):
        session = WebSocketSession(_args("binary"))
        reader = _FakeReader(
            [
                b"HTTP/1.1 200 OK\r\n",
                b"Content-Length: 13\r\n",
                b"Content-Type: text/html\r\n",
                b"\r\n",
            ],
            body=b"<html></html>",
        )
        writer = _FakeWriter()

        with mock.patch("obstacle_bridge.bridge.asyncio.open_connection", mock.AsyncMock(return_value=(reader, writer))) as open_conn:
            await session._load_default_http_page(host="127.0.0.1", port=54321, host_header="example.test")

        open_conn.assert_awaited_once_with(host="127.0.0.1", port=54321)
        request = writer.buffer.decode("ascii")
        self.assertIn("GET / HTTP/1.1\r\n", request)
        self.assertIn("Host: example.test\r\n", request)
        self.assertTrue(writer.closed)
        self.assertTrue(writer.wait_closed_called)

    async def test_http_preflight_downloads_full_body_before_upgrade(self):
        session = WebSocketSession(_args("binary"))
        reader = _FakeReader(
            [
                b"HTTP/1.1 200 OK\r\n",
                b"Content-Length: 16\r\n",
                b"Content-Type: text/html\r\n",
                b"\r\n",
            ],
            body=b"<html>ok!</html>",
        )
        writer = _FakeWriter()

        with mock.patch("obstacle_bridge.bridge.asyncio.open_connection", mock.AsyncMock(return_value=(reader, writer))):
            await session._load_default_http_page(host="127.0.0.1", port=54321)

        self.assertEqual(reader._body, b"")

    async def test_http_preflight_requires_success_status(self):
        session = WebSocketSession(_args("binary"))
        reader = _FakeReader([b"HTTP/1.1 404 Not Found\r\n", b"\r\n"])
        writer = _FakeWriter()

        with mock.patch("obstacle_bridge.bridge.asyncio.open_connection", mock.AsyncMock(return_value=(reader, writer))):
            with self.assertRaisesRegex(RuntimeError, "unexpected HTTP status 404"):
                await session._load_default_http_page(host="127.0.0.1", port=54321)


class WebSocketCompressionConfigTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_server_disables_websocket_compression(self):
        session = WebSocketSession(_args("binary"))
        session._loop = asyncio.get_running_loop()
        session._run_flag = True

        fake_server = types.SimpleNamespace(
            sockets=[types.SimpleNamespace(getsockname=lambda: ("127.0.0.1", 54321))]
        )
        start_server = mock.AsyncMock(return_value=fake_server)

        with mock.patch("obstacle_bridge.bridge.asyncio.start_server", start_server):
            await session._start_server()

        self.assertIs(session._server, fake_server)
        self.assertEqual(start_server.await_args.kwargs["host"], "0.0.0.0")
        self.assertEqual(start_server.await_args.kwargs["port"], 0)
        self.assertIsNone(start_server.await_args.kwargs["ssl"])
        self.assertNotIn("sock", start_server.await_args.kwargs)

    async def test_start_server_ipv6_wildcard_uses_dual_stack_socket(self):
        args = _args("binary")
        args.ws_bind = "::"
        args.ws_own_port = 8080
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True

        class _FakeListenSocket:
            def __init__(self):
                self.options = []
                self.bound = None
                self.blocking = True
                self.closed = False

            def setsockopt(self, *args):
                self.options.append(args)

            def bind(self, address):
                self.bound = address

            def setblocking(self, enabled):
                self.blocking = enabled

            def close(self):
                self.closed = True

        fake_sock = _FakeListenSocket()
        fake_server = types.SimpleNamespace(
            sockets=[types.SimpleNamespace(getsockname=lambda: ("::", 8080, 0, 0))]
        )
        start_server = mock.AsyncMock(return_value=fake_server)

        with mock.patch("obstacle_bridge.bridge_transport_ws.socket.socket", return_value=fake_sock) as socket_ctor:
            with mock.patch("obstacle_bridge.bridge.asyncio.start_server", start_server):
                await session._start_server()

        socket_ctor.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
        self.assertIn((socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0), fake_sock.options)
        self.assertEqual(fake_sock.bound, ("::", 8080))
        self.assertFalse(fake_sock.blocking)
        self.assertFalse(fake_sock.closed)
        self.assertIs(session._server, fake_server)
        self.assertIs(start_server.await_args.kwargs["sock"], fake_sock)
        self.assertIsNone(start_server.await_args.kwargs["ssl"])
        self.assertNotIn("host", start_server.await_args.kwargs)
        self.assertNotIn("port", start_server.await_args.kwargs)

    async def test_connect_disables_websocket_compression(self):
        args = _args("binary")
        args.peer = "127.0.0.1"
        args.peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        fake_ws = types.SimpleNamespace(
            local_address=("127.0.0.1", 40000),
            remote_address=("127.0.0.1", 54321),
        )
        connect = mock.AsyncMock(return_value=fake_ws)
        fake_websockets = types.SimpleNamespace(connect=connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                    await session._connect_to("127.0.0.1", 54321)

        preflight.assert_awaited_once()
        on_accept.assert_awaited_once_with(fake_ws)
        self.assertEqual(connect.await_args.kwargs["compression"], None)

    async def test_connect_advertises_payload_mode_in_upgrade_request(self):
        args = _args("semi-text-shape")
        args.peer = "127.0.0.1"
        args.peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        fake_ws = types.SimpleNamespace(
            local_address=("127.0.0.1", 40000),
            remote_address=("127.0.0.1", 54321),
        )
        seen = {}

        async def fake_connect(uri, ssl=None, subprotocols=None, max_size=None, compression=None, ping_interval=None, ping_timeout=None, additional_headers=None, **kwargs):
            seen["uri"] = uri
            seen["additional_headers"] = additional_headers
            seen["kwargs"] = kwargs
            return fake_ws

        fake_websockets = types.SimpleNamespace(connect=fake_connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                    await session._connect_to("127.0.0.1", 54321)

        preflight.assert_awaited_once()
        on_accept.assert_awaited_once_with(fake_ws)
        self.assertEqual(
            {
                "X-ObstacleBridge-WS-Payload-Mode": seen["additional_headers"]["X-ObstacleBridge-WS-Payload-Mode"],
                "X-ObstacleBridge-WS-Max-Size": seen["additional_headers"]["X-ObstacleBridge-WS-Max-Size"],
            },
            {
                "X-ObstacleBridge-WS-Payload-Mode": "semi-text-shape",
                "X-ObstacleBridge-WS-Max-Size": "65535",
            },
        )
        self.assertTrue(seen["additional_headers"].get("X-ObstacleBridge-WS-Resume-Token"))
        self.assertIsNone(seen["kwargs"].get("proxy"))

    def test_listener_uses_advertised_maximum_per_peer_and_configured_fallback(self):
        session = WebSocketSession(_args("binary"))

        advertised = session._resolve_inbound_ws_max_size("123", "binary")
        fallback = session._resolve_inbound_ws_max_size(None, "binary")

        self.assertEqual(advertised, 123)
        self.assertEqual(fallback, 65535)
        self.assertEqual(session._resolve_inbound_ws_max_size("not-a-size", "binary"), fallback)

    def test_stream_record_limit_reserves_websocket_kind_byte(self):
        args = _args("semi-text-shape")
        args.ws_max_size = 160
        session = WebSocketSession(args)

        self.assertEqual(session.get_max_app_payload_size(), 159)
        self.assertEqual(session.get_stream_record_limit(), 159)

    async def test_connect_tolerates_oversized_peer_frames_for_text_payload_modes(self):
        for mode in ("base64", "json-base64", "semi-text-shape"):
            with self.subTest(mode=mode):
                args = _args(mode)
                args.peer = "127.0.0.1"
                args.peer_port = 54321
                session = WebSocketSession(args)
                session._loop = asyncio.get_running_loop()
                session._run_flag = True
                session._peer_tuple = ("127.0.0.1", 54321)
                session._peer_name_host = "overlay.example"
                session._peer_name_port = 54321

                fake_ws = types.SimpleNamespace(
                    local_address=("127.0.0.1", 40000),
                    remote_address=("127.0.0.1", 54321),
                )
                seen = {}

                async def fake_connect(uri, ssl=None, subprotocols=None, max_size=None, compression=None, ping_interval=None, ping_timeout=None, **kwargs):
                    seen["uri"] = uri
                    seen["max_size"] = max_size
                    seen["kwargs"] = kwargs
                    return fake_ws

                fake_websockets = types.SimpleNamespace(connect=fake_connect)

                with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
                    with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                        with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                            await session._connect_to("127.0.0.1", 54321)

                preflight.assert_awaited_once()
                on_accept.assert_awaited_once_with(fake_ws)
                self.assertIsNone(seen["max_size"])
                self.assertGreater(session._ws_frame_max_size, session._ws_max_size)

    async def test_listener_peer_uses_advertised_payload_mode_for_rx_and_tx(self):
        session = WebSocketSession(_args("binary"))
        session._loop = asyncio.get_running_loop()

        peer_ws = _FakeWs()
        peer_ws.payload_mode = "base64"
        peer_ws.frame_max_size = 123
        peer_ws.local_address = ("127.0.0.1", 8080)
        peer_ws.remote_address = ("127.0.0.1", 54321)

        await session._on_accept(peer_ws)

        ctx = session._server_peers[1]
        self.assertEqual(ctx["payload_mode"], "base64")
        self.assertEqual(ctx["ws_frame_max_size"], 123)
        self.assertEqual(session._decode_ws_message("AnBvbmc=", ctx=ctx), b"\x02pong")

        session._schedule_server_send(ctx, b"\x02pong")
        await asyncio.wait_for(ctx["tx_queue"].join(), timeout=1.0)

        self.assertEqual(peer_ws.sent, ["AnBvbmc="])

        ctx["rx_task"].cancel()
        await ctx["rx_task"]
        ctx["tx_task"].cancel()
        await ctx["tx_task"]

    async def test_connect_refuses_upgrade_when_http_preflight_is_not_200(self):
        args = _args("binary")
        args.peer = "127.0.0.1"
        args.peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        connect = mock.AsyncMock()
        fake_websockets = types.SimpleNamespace(connect=connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(
                session,
                "_load_default_http_page",
                mock.AsyncMock(side_effect=RuntimeError("unexpected HTTP status 426")),
            ) as preflight:
                with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                    await session._connect_to("127.0.0.1", 54321)

        preflight.assert_awaited_once()
        connect.assert_not_awaited()
        on_accept.assert_not_awaited()

    async def test_connect_uses_proxy_socket_when_proxy_mode_enabled(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "manual"
        args.ws_proxy_host = "proxy.example"
        args.ws_proxy_port = 8080
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        fake_sock = mock.Mock()
        fake_ws = types.SimpleNamespace(
            local_address=("127.0.0.1", 40000),
            remote_address=("127.0.0.1", 54321),
        )
        connect = mock.AsyncMock(return_value=fake_ws)
        fake_websockets = types.SimpleNamespace(connect=connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_open_ws_proxy_socket", mock.AsyncMock(return_value=fake_sock)) as open_proxy:
                with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                    with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                        with mock.patch.object(session, "_get_ws_proxy_endpoint", return_value=("proxy.example", 8080)):
                            await session._connect_to("127.0.0.1", 54321)

        open_proxy.assert_awaited_once_with("overlay.example", 54321)
        preflight.assert_not_awaited()
        on_accept.assert_awaited_once_with(fake_ws)
        self.assertIs(connect.await_args.kwargs["sock"], fake_sock)
        self.assertNotIn("host", connect.await_args.kwargs)
        self.assertNotIn("port", connect.await_args.kwargs)

    async def test_connect_multi_ws_peer_uses_resolved_candidate_for_uri_and_preflight(self):
        args = _args("binary")
        args.ws_peer = "203.0.113.30,[2001:db8::2]"
        args.ws_peer_port = 8080
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True

        fake_ws = types.SimpleNamespace(
            local_address=("2001:db8::100", 40000),
            remote_address=("2001:db8::2", 8080),
        )
        seen = {}

        async def fake_connect(uri, **kwargs):
            seen["uri"] = uri
            seen["kwargs"] = kwargs
            return fake_ws

        fake_websockets = types.SimpleNamespace(connect=fake_connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                    await session._connect_to("2001:db8::2", 8080)

        preflight.assert_awaited_once()
        self.assertEqual(seen["uri"], "ws://[2001:db8::2]:8080/")
        self.assertEqual(seen["kwargs"]["host"], "2001:db8::2")
        self.assertEqual(seen["kwargs"]["port"], 8080)
        self.assertNotIn("203.0.113.30", seen["uri"])
        self.assertEqual(preflight.await_args.kwargs["host"], "2001:db8::2")
        self.assertEqual(preflight.await_args.kwargs["host_header"], "2001:db8::2")
        on_accept.assert_awaited_once_with(fake_ws)

    async def test_connect_peer_address_override_keeps_logical_host_for_uri_tls_and_http(self):
        args = _args("binary")
        args.ws_peer = "ohnoohweh.synology.me"
        args.ws_peer_port = 443
        args.ws_peer_addresses = ["192.0.2.44", "2001:db8::44"]
        args.ws_peer_resolve_family = "prefer-ipv6"
        args.ws_bind = "::"
        args.ws_tls = True

        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS must not be used")):
            session = WebSocketSession(args)

        self.assertEqual(
            session._peer_candidates,
            [("2001:db8::44", 443, socket.AF_INET6), ("192.0.2.44", 443, socket.AF_INET)],
        )
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        fake_ws = types.SimpleNamespace(
            local_address=("2001:db8::100", 40000),
            remote_address=("2001:db8::44", 443),
        )
        seen = {}

        async def fake_connect(uri, **kwargs):
            seen["uri"] = uri
            seen["kwargs"] = kwargs
            return fake_ws

        fake_websockets = types.SimpleNamespace(connect=fake_connect)
        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                    await session._connect_to("2001:db8::44", 443)

        self.assertEqual(seen["uri"], "wss://ohnoohweh.synology.me:443/")
        self.assertEqual(seen["kwargs"]["host"], "2001:db8::44")
        self.assertEqual(seen["kwargs"]["port"], 443)
        self.assertEqual(seen["kwargs"]["server_hostname"], "ohnoohweh.synology.me")
        preflight.assert_awaited_once_with(
            host="2001:db8::44",
            port=443,
            ssl_ctx=mock.ANY,
            server_hostname="ohnoohweh.synology.me",
            host_header="ohnoohweh.synology.me",
        )
        on_accept.assert_awaited_once_with(fake_ws)

    async def test_initial_failed_address_override_advances_before_reconnect(self):
        args = _args("binary")
        args.ws_peer = "bridge.example.test"
        args.ws_peer_port = 8080
        args.ws_peer_addresses = ["192.0.2.44", "2001:db8::44"]
        args.ws_peer_resolve_family = "prefer-ipv6"
        args.ws_bind = "::"
        args.overlay_reconnect_retry_delay_ms = 1
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True

        attempts: list[tuple[str, int]] = []

        async def fake_connect(host: str, port: int) -> None:
            attempts.append((host, port))
            if host == "192.0.2.44":
                session._ws = object()

        session._connect_to = fake_connect  # type: ignore[method-assign]
        session._ensure_connect_once()
        for _ in range(20):
            if session._ws is not None:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(
            attempts[:2],
            [("2001:db8::44", 8080), ("192.0.2.44", 8080)],
        )
        self.assertEqual(session._peer_candidate_index, 1)

        session._run_flag = False
        for task in (session._connecting_task, session._reconnect_task):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    def test_peer_address_override_rejects_dns_names(self):
        args = _args("binary")
        args.ws_peer = "ohnoohweh.synology.me"
        args.ws_peer_port = 443
        args.ws_peer_addresses = ["not-an-ip.example"]

        with self.assertRaisesRegex(RuntimeError, "not an IPv4 or IPv6 literal"):
            WebSocketSession(args)

    def test_empty_peer_address_override_resolves_ws_peer_as_before(self):
        resolved = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::55", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.55", 443)),
        ]
        for empty_value in ([], ""):
            with self.subTest(empty_value=empty_value):
                args = _args("binary")
                args.ws_bind = "::"
                args.ws_peer = "ohnoohweh.synology.me"
                args.ws_peer_port = 443
                args.ws_peer_addresses = empty_value
                args.ws_peer_resolve_family = "prefer-ipv6"

                with mock.patch("socket.getaddrinfo", return_value=resolved) as getaddrinfo:
                    session = WebSocketSession(args)

                getaddrinfo.assert_called_once_with(
                    "ohnoohweh.synology.me",
                    443,
                    family=socket.AF_UNSPEC,
                    type=socket.SOCK_STREAM,
                )
                self.assertEqual(session._ws_peer_addresses, [])
                self.assertEqual(
                    session._peer_candidates,
                    [("2001:db8::55", 443, socket.AF_INET6), ("192.0.2.55", 443, socket.AF_INET)],
                )

    async def test_proxy_multi_ws_peer_uses_resolved_candidate_for_lookup_and_connect(self):
        args = _args("binary")
        args.ws_peer = "203.0.113.30,[2001:db8::2]"
        args.ws_peer_port = 8080
        args.ws_proxy_mode = "manual"
        args.ws_proxy_host = "proxy.example"
        args.ws_proxy_port = 8080
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True

        fake_sock = mock.Mock()
        fake_ws = types.SimpleNamespace(
            local_address=("127.0.0.1", 40000),
            remote_address=("2001:db8::2", 8080),
        )
        seen = {}

        async def fake_connect(uri, **kwargs):
            seen["uri"] = uri
            seen["kwargs"] = kwargs
            return fake_ws

        fake_websockets = types.SimpleNamespace(connect=fake_connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_get_ws_proxy_endpoint", return_value=("proxy.example", 8080)) as get_proxy:
                with mock.patch.object(session, "_open_ws_proxy_socket", mock.AsyncMock(return_value=fake_sock)) as open_proxy:
                    with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()) as preflight:
                        with mock.patch.object(session, "_on_accept", mock.AsyncMock()) as on_accept:
                            await session._connect_to("2001:db8::2", 8080)

        get_proxy.assert_called_once_with("2001:db8::2", 8080)
        open_proxy.assert_awaited_once_with("2001:db8::2", 8080)
        preflight.assert_not_awaited()
        self.assertEqual(seen["uri"], "ws://[2001:db8::2]:8080/")
        self.assertIs(seen["kwargs"]["sock"], fake_sock)
        self.assertNotIn("203.0.113.30", seen["uri"])
        on_accept.assert_awaited_once_with(fake_ws)

    async def test_client_accept_rejects_overlapping_websocket_without_closing_active(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)

        current_ws = _FakeWs()
        current_ws.local_address = ("127.0.0.1", 40000)
        current_ws.remote_address = ("127.0.0.1", 54321)
        session._ws = current_ws

        overlapping_ws = _FakeWs()
        overlapping_ws.local_address = ("127.0.0.1", 40002)
        overlapping_ws.remote_address = ("127.0.0.1", 54321)

        await session._on_accept(overlapping_ws)

        self.assertIs(session._ws, current_ws)
        self.assertEqual(current_ws.close_calls, 0)
        self.assertEqual(overlapping_ws.close_calls, 1)

    async def test_stale_client_rx_pump_does_not_clear_newer_websocket(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_reconnect_grace = 0.0
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)

        stale_ws = _FakeWs()
        stale_ws.local_address = ("127.0.0.1", 40000)
        stale_ws.remote_address = ("127.0.0.1", 54321)
        current_ws = _FakeWs()
        current_ws.local_address = ("127.0.0.1", 40002)
        current_ws.remote_address = ("127.0.0.1", 54321)
        session._ws = current_ws

        reconnect_calls = []
        session._start_reconnect_loop = lambda: reconnect_calls.append("called")  # type: ignore[method-assign]

        task = asyncio.create_task(session._rx_pump(ws=stale_ws))
        await asyncio.sleep(0)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

        self.assertIs(session._ws, current_ws)
        self.assertEqual(current_ws.close_calls, 0)
        self.assertEqual(stale_ws.close_calls, 0)
        self.assertEqual(reconnect_calls, [])

    async def test_concurrent_client_connect_attempts_only_promote_one_websocket(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        first_gate = asyncio.Event()
        first_release = asyncio.Event()
        connect_calls = {"count": 0}
        created = []

        async def fake_connect(uri, ssl=None, subprotocols=None, max_size=None, compression=None, ping_interval=None, ping_timeout=None, **kwargs):
            connect_calls["count"] += 1
            ws = _FakeWs()
            ws.local_address = ("127.0.0.1", 40000 + connect_calls["count"])
            ws.remote_address = ("127.0.0.1", 54321)
            created.append(ws)
            if connect_calls["count"] == 1:
                first_gate.set()
                await first_release.wait()
            return ws

        fake_websockets = types.SimpleNamespace(connect=fake_connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_load_default_http_page", mock.AsyncMock()):
                t1 = asyncio.create_task(session._connect_to("127.0.0.1", 54321))
                await asyncio.wait_for(first_gate.wait(), timeout=1.0)
                t2 = asyncio.create_task(session._connect_to("127.0.0.1", 54321))
                first_release.set()
                await asyncio.gather(t1, t2)

        self.assertEqual(connect_calls["count"], 1)
        self.assertIs(session._ws, created[0])

    async def test_connect_reports_dns_resolution_failures_as_failed(self):
        args = _args("binary")
        args.peer = "127.0.0.1"
        args.peer_port = 54321
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        connect = mock.AsyncMock()
        fake_websockets = types.SimpleNamespace(connect=connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(
                session,
                "_load_default_http_page",
                mock.AsyncMock(side_effect=socket.gaierror(-2, "Name or service not known")),
            ):
                await session._connect_to("bad-host.invalid", 54321)

        snapshot = session.get_connection_failure_snapshot()
        self.assertTrue(snapshot["failed"])
        self.assertEqual(snapshot["reason"], "dns_resolution_failed")
        self.assertIn("Name or service not known", snapshot["detail"])
        self.assertEqual(snapshot["last_event"], "connect_failed")
        connect.assert_not_awaited()

    async def test_connect_reports_proxy_negotiation_failures_as_failed(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "manual"
        args.ws_proxy_host = "proxy.example"
        args.ws_proxy_port = 8080
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321

        connect = mock.AsyncMock()
        fake_websockets = types.SimpleNamespace(connect=connect)

        with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
            with mock.patch.object(session, "_get_ws_proxy_endpoint", return_value=("proxy.example", 8080)):
                with mock.patch.object(
                    session,
                    "_open_ws_proxy_socket",
                    mock.AsyncMock(side_effect=RuntimeError("proxy refused CONNECT")),
                ):
                    await session._connect_to("127.0.0.1", 54321)

        snapshot = session.get_connection_failure_snapshot()
        self.assertTrue(snapshot["failed"])
        self.assertEqual(snapshot["reason"], "proxy_negotiation_failed")
        self.assertIn("proxy refused CONNECT", snapshot["detail"])
        self.assertEqual(snapshot["last_event"], "connect_failed")
        connect.assert_not_awaited()

    async def test_connect_proxy_open_timeout_cancels_without_asyncio_callback_error(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "manual"
        args.ws_proxy_host = "proxy.example"
        args.ws_proxy_port = 8080
        session = WebSocketSession(args)
        session._loop = asyncio.get_running_loop()
        session._run_flag = True
        session._peer_tuple = ("127.0.0.1", 54321)
        session._peer_name_host = "overlay.example"
        session._peer_name_port = 54321
        session._ws_connect_timeout_s = 0.01

        connect = mock.AsyncMock()
        fake_websockets = types.SimpleNamespace(connect=connect)
        loop = asyncio.get_running_loop()
        captured_contexts = []
        previous_handler = loop.get_exception_handler()

        async def never_open_proxy(_host, _port):
            await asyncio.Future()

        def capture_exception(_loop, context):
            captured_contexts.append(context)

        loop.set_exception_handler(capture_exception)
        try:
            with mock.patch.dict(sys.modules, {"websockets": fake_websockets}):
                with mock.patch.object(session, "_get_ws_proxy_endpoint", return_value=("proxy.example", 8080)):
                    with mock.patch.object(session, "_open_ws_proxy_socket", side_effect=never_open_proxy):
                        await session._connect_to("127.0.0.1", 54321)
            await asyncio.sleep(0)
        finally:
            loop.set_exception_handler(previous_handler)

        snapshot = session.get_connection_failure_snapshot()
        self.assertTrue(snapshot["failed"])
        self.assertEqual(snapshot["reason"], "proxy_negotiation_failed")
        self.assertIn("timed out opening proxy tunnel", snapshot["detail"])
        self.assertEqual(captured_contexts, [])
        connect.assert_not_awaited()


class WebSocketProxyHelpersTests(unittest.TestCase):
    def test_register_cli_defaults_ws_proxy_mode_to_env_on_linux(self):
        parser = argparse.ArgumentParser()
        with mock.patch.object(sys, "platform", "linux"):
            WebSocketSession.register_cli(parser)

        args = parser.parse_args([])

        self.assertEqual(args.ws_proxy_mode, "env")

    def test_register_cli_defaults_ws_proxy_mode_to_system_on_windows(self):
        parser = argparse.ArgumentParser()
        with mock.patch.object(sys, "platform", "win32"):
            WebSocketSession.register_cli(parser)

        args = parser.parse_args([])

        self.assertEqual(args.ws_proxy_mode, "system")

    def test_missing_ws_proxy_mode_uses_platform_default_in_constructor(self):
        args = _args("binary")
        delattr(args, "ws_proxy_mode")

        with mock.patch.object(sys, "platform", "win32"):
            session = WebSocketSession(args)

        self.assertEqual(session._ws_proxy_mode, "system")

    def test_parse_proxy_spec_prefers_matching_scheme(self):
        parsed = WebSocketSession._parse_proxy_spec("http=proxy-http:8080;https=proxy-https:8443", secure=True)
        self.assertEqual(parsed, ("proxy-https", 8443))

    def test_build_proxy_connect_request_includes_authorization(self):
        session = WebSocketSession(_args("binary"))
        request = session._build_proxy_connect_request("2001:db8::1", 443, auth_header="Negotiate abc123").decode("ascii")
        self.assertIn("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n", request)
        self.assertIn("Host: [2001:db8::1]:443\r\n", request)
        self.assertIn("Proxy-Authorization: Negotiate abc123\r\n", request)

    def test_manual_proxy_mode_returns_endpoint_off_windows(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "manual"
        args.ws_proxy_host = "proxy.example"
        args.ws_proxy_port = 8080
        session = WebSocketSession(args)
        session._peer_tuple = ("127.0.0.1", 54321)

        with mock.patch.object(sys, "platform", "linux"):
            endpoint = session._get_ws_proxy_endpoint("overlay.example", 54321)

        self.assertEqual(endpoint, ("proxy.example", 8080))

    def test_proxy_uri_credentials_are_separated_from_endpoint_and_encoded_for_basic_auth(self):
        self.assertEqual(parse_proxy_authority("user:passw@proxy.example:8081"), ("proxy.example", 8081))
        self.assertEqual(proxy_basic_auth_from_spec("http://user%40name:pa%3Ass@proxy.example:8081"), "Basic dXNlckBuYW1lOnBhOnNz")

    def test_manual_proxy_uri_credentials_are_forwarded_as_basic_authorization(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"; args.ws_peer_port = 54321
        args.ws_proxy_mode = "manual"; args.ws_proxy_host = "user:passw@proxy.example"; args.ws_proxy_port = 8080
        session = WebSocketSession(args); session._peer_tuple = ("127.0.0.1", 54321)
        with mock.patch("obstacle_bridge.bridge_transport_ws.open_http_connect_tunnel") as tunnel:
            session._open_ws_proxy_socket_blocking("overlay.example", 443)
        self.assertEqual(tunnel.call_args.kwargs["proxy"], ("proxy.example", 8080))
        self.assertEqual(tunnel.call_args.kwargs["basic_auth"], "Basic dXNlcjpwYXNzdw==")

    def test_system_proxy_mode_falls_back_to_direct_when_no_endpoint_is_found(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "system"
        session = WebSocketSession(args)
        session._peer_tuple = ("127.0.0.1", 54321)
        session._log = mock.Mock()

        with mock.patch.object(sys, "platform", "win32"):
            with mock.patch("obstacle_bridge.bridge_proxy_common.win_get_proxy_for_url", return_value=None):
                endpoint = session._get_ws_proxy_endpoint("overlay.example", 54321)

        self.assertIsNone(endpoint)

        debug_messages = [call.args[0] for call in session._log.debug.call_args_list if call.args]
        self.assertTrue(any("endpoint lookup" in msg for msg in debug_messages))
        self.assertTrue(any("system proxy lookup url=" in msg for msg in debug_messages))
        self.assertTrue(any("returned no endpoint" in msg for msg in debug_messages))

    def test_env_proxy_mode_uses_http_proxy_for_ws(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "env"
        session = WebSocketSession(args)
        session._peer_tuple = ("127.0.0.1", 54321)

        with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.proxy_bypass", return_value=False):
            with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.getproxies", return_value={"http": "http://proxy.example:8080"}):
                endpoint = session._get_ws_proxy_endpoint("overlay.example", 54321)

        self.assertEqual(endpoint, ("proxy.example", 8080))

    def test_env_proxy_mode_uses_https_proxy_for_wss(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "env"
        args.ws_tls = True
        session = WebSocketSession(args)
        session._peer_tuple = ("127.0.0.1", 54321)

        with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.proxy_bypass", return_value=False):
            with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.getproxies", return_value={"https": "https://secure-proxy.example:8443"}):
                endpoint = session._get_ws_proxy_endpoint("overlay.example", 54321)

        self.assertEqual(endpoint, ("secure-proxy.example", 8443))

    def test_env_proxy_mode_honors_no_proxy_bypass(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "env"
        session = WebSocketSession(args)
        session._peer_tuple = ("127.0.0.1", 54321)

        with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.proxy_bypass", return_value=True):
            with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.getproxies", return_value={"http": "http://proxy.example:8080"}):
                endpoint = session._get_ws_proxy_endpoint("overlay.example", 54321)

        self.assertIsNone(endpoint)

    def test_system_proxy_mode_on_linux_uses_http_proxy_env(self):
        with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.proxy_bypass", return_value=False):
            with mock.patch(
                "obstacle_bridge.bridge_proxy_common.urllib.request.getproxies",
                return_value={"http": "http://proxy.example:8080"},
            ):
                endpoint = resolve_proxy_endpoint(
                    mode="system",
                    target_host="overlay.example",
                    target_port=54321,
                    platform="linux",
                )

        self.assertEqual(endpoint, ("proxy.example", 8080))

    def test_system_proxy_mode_on_linux_honors_no_proxy_env(self):
        with mock.patch("obstacle_bridge.bridge_proxy_common.urllib.request.proxy_bypass", return_value=True):
            with mock.patch(
                "obstacle_bridge.bridge_proxy_common.urllib.request.getproxies",
                return_value={"http": "http://proxy.example:8080"},
            ):
                endpoint = resolve_proxy_endpoint(
                    mode="system",
                    target_host="overlay.example",
                    target_port=54321,
                    platform="linux",
                )

        self.assertIsNone(endpoint)

    def test_open_ws_proxy_socket_blocking_establishes_connect_tunnel(self):
        args = _args("binary")
        args.ws_peer = "127.0.0.1"
        args.ws_peer_port = 54321
        args.ws_proxy_mode = "manual"
        args.ws_proxy_host = "proxy.example"
        args.ws_proxy_port = 8080
        session = WebSocketSession(args)
        session._peer_tuple = ("127.0.0.1", 54321)
        session._log = mock.Mock()

        fake_sock = mock.Mock()
        fake_sock.send.return_value = 65_536
        with mock.patch("obstacle_bridge.bridge_proxy_common.socket.create_connection", return_value=fake_sock) as create_connection:
            with mock.patch("obstacle_bridge.bridge_proxy_common.read_http_proxy_response", return_value=(200, {})):
                sock = session._open_ws_proxy_socket_blocking("overlay.example", 54321)

        self.assertIs(sock, fake_sock)
        create_connection.assert_called_once_with(("proxy.example", 8080), timeout=5.0)
        fake_sock.send.assert_called_once()
        fake_sock.setblocking.assert_called_once_with(False)
        debug_messages = [call.args[0] for call in session._log.debug.call_args_list if call.args]
        self.assertTrue(any("opening proxy tunnel" in msg for msg in debug_messages))
        self.assertTrue(any("CONNECT attempt=" in msg for msg in debug_messages))
        self.assertTrue(any("CONNECT response status=" in msg for msg in debug_messages))
        self.assertTrue(any("CONNECT tunnel established" in msg for msg in debug_messages))


class WebSocketStaticHttpDebugTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_server_schedules_static_http_probes_for_modern_requests(self):
        args = _args("binary")
        with tempfile.TemporaryDirectory() as tmpdir:
            icon_path = f"{tmpdir}/icon.png"
            with open(icon_path, "wb") as fh:
                fh.write(b"\x89PNG" + b"x" * 32)

            args.ws_static_dir = tmpdir
            session = WebSocketSession(args)
            session._loop = _FakeLoop()
            session._run_flag = True
            session._log = mock.Mock()

            fake_server = types.SimpleNamespace(
                sockets=[types.SimpleNamespace(getsockname=lambda: ("127.0.0.1", 54321))]
            )
            start_server = mock.AsyncMock(return_value=fake_server)

            with mock.patch("obstacle_bridge.bridge.asyncio.start_server", start_server):
                await session._start_server()

            handler = start_server.await_args.args[0]
            reader = _FakeReader(
                [
                    b"GET /icon.png HTTP/1.1\r\n",
                    b"Host: 127.0.0.1\r\n",
                    b"\r\n",
                ]
            )
            writer = _FakeWriter()

            await handler(reader, writer)

            self.assertIn(b"HTTP/1.1 200 OK", writer.buffer)
            self.assertEqual(
                [kind for kind, *_ in session._loop.calls],
                ["soon", "later", "later", "later"],
            )
            self.assertEqual(
                [delay for _, delay, _, _ in session._loop.calls],
                [0.0, 0.05, 0.25, 1.0],
            )
            debug_messages = [
                call.args[0]
                for call in session._log.debug.call_args_list
                if call.args
            ]
            self.assertTrue(any("[WS/HTTP]" in msg and "static-hit" in msg for msg in debug_messages))


if __name__ == "__main__":
    unittest.main()
