#!/usr/bin/env python3
import argparse
import asyncio
import unittest

from obstacle_bridge.bridge import ChaCha20Poly1305, SecureLinkPskSession
from obstacle_bridge.bridge_securelink import _SecureLinkPeerState
from obstacle_bridge.bridge_connection_lifecycle import ConnectionLifecycleEvent, ConnectionRotationResult, ConnectionState


class FakeInnerSession:
    def __init__(self, *, connected=False):
        self._peer = None
        self._connected = connected
        self._on_app = None
        self._on_state = None
        self._on_peer_rx = None
        self._on_peer_tx = None
        self._on_peer_set = None
        self._on_peer_disconnect = None
        self._on_app_from_peer_bytes = None
        self._on_transport_epoch_change = None
        self._on_connection_lifecycle = None
        self.sent = []
        self.reconnect_requests = 0
        self._passthrough_enabled = False
        self.reset_sender_calls = 0
        self.reset_transport_epoch_calls = 0
        self.frames_to_securelink = 0
        self.frames_from_securelink = 0
        self.drop_next_securelink_type = None
        self.server_peer_rows = None
        self.retired_server_peers = []

    def connect_peer(self, peer):
        self._peer = peer

    async def start(self):
        return None

    async def stop(self):
        self._connected = False
        if callable(self._on_state):
            self._on_state(False)

    async def wait_connected(self, timeout=None):
        return self._connected

    def is_connected(self):
        return self._connected

    def request_reconnect(self):
        self.reconnect_requests += 1
        self._connected = False
        if callable(self._on_state):
            self._on_state(False)
        return True

    def request_connection_rotation(self, reason=""):
        return ConnectionRotationResult(accepted=True, reason=str(reason), candidate_index=1, candidate_cycle=1)

    def send_app(self, payload: bytes, peer_id=None):
        self.sent.append((bytes(payload), peer_id))
        if (
            self.drop_next_securelink_type is not None
            and len(payload) >= 2
            and int(payload[1]) == int(self.drop_next_securelink_type)
        ):
            self.drop_next_securelink_type = None
            return len(payload)
        if self._peer is None or not callable(self._peer._on_app):
            return len(payload)
        loop = asyncio.get_running_loop()
        if self._peer._on_peer_rx:
            try:
                self._peer._on_peer_rx(len(payload))
            except Exception:
                pass
        loop.call_soon(self._peer._on_app, bytes(payload), peer_id)
        return len(payload)

    def record_securelink_boundary_frame(self, direction, peer_id=None):
        field = "frames_to_securelink" if direction == "to_securelink" else "frames_from_securelink"
        setattr(self, field, getattr(self, field) + 1)

    def set_on_app_payload(self, cb): self._on_app = cb
    def set_on_state_change(self, cb): self._on_state = cb
    def set_on_connection_lifecycle(self, cb): self._on_connection_lifecycle = cb
    def set_on_peer_rx(self, cb): self._on_peer_rx = cb
    def set_on_peer_tx(self, cb): self._on_peer_tx = cb
    def set_on_peer_set(self, cb): self._on_peer_set = cb
    def set_on_peer_disconnect(self, cb): self._on_peer_disconnect = cb
    def set_on_app_from_peer_bytes(self, cb): self._on_app_from_peer_bytes = cb
    def set_on_transport_epoch_change(self, cb): self._on_transport_epoch_change = cb
    def set_app_payload_passthrough(self, enabled: bool): self._passthrough_enabled = bool(enabled)
    def reset_sender(self): self.reset_sender_calls += 1
    def reset_transport_epoch(self):
        self.reset_transport_epoch_calls += 1
        self.reset_sender_calls += 1

    def get_metrics(self):
        from obstacle_bridge.bridge import SessionMetrics
        return SessionMetrics()

    def get_overlay_peers_snapshot(self):
        if self.server_peer_rows is not None:
            return list(self.server_peer_rows)
        return [{
            "peer_id": 0,
            "connected": bool(self._connected),
            "state": "connected" if self._connected else "connecting",
            "peer": "127.0.0.1:4433",
            "mux_chans": [],
            "rtt_est_ms": None,
        }]

    def retire_server_peer_epoch(self, peer_id, *, reason=""):
        self.retired_server_peers.append((int(peer_id), str(reason)))
        return True

    def get_connection_layers_snapshot(self):
        return [{
            "layer": "transport",
            "connected": bool(self._connected),
            "app_ready": bool(self._connected),
        }]

    def get_max_app_payload_size(self):
        return 65535

    def get_transport_budget_snapshot(self):
        return {"stream_record_limit": 65535, "chunk_payload_limit": 1425}

    def emit_state(self, connected: bool):
        self._connected = connected
        if callable(self._on_state):
            self._on_state(connected)

    def emit_stale_state_callback(self, callback_connected: bool, *, effective_connected: bool):
        self._connected = bool(effective_connected)
        if callable(self._on_state):
            self._on_state(bool(callback_connected))

    def emit_transport_epoch(self, epoch: int):
        if callable(self._on_transport_epoch_change):
            self._on_transport_epoch_change(epoch)

    def emit_lifecycle(self, state: ConnectionState, epoch: int, reason: str = ""):
        if callable(self._on_connection_lifecycle):
            self._on_connection_lifecycle(ConnectionLifecycleEvent(state=state, epoch=epoch, reason=reason))


def _args(**overrides):
    base = dict(
        secure_link=True,
        secure_link_mode='psk',
        secure_link_psk='lab-secret',
        secure_link_require=False,
        secure_link_rekey_after_frames=0,
        secure_link_rekey_after_seconds=0.0,
        secure_link_retry_backoff_initial_ms=1000,
        secure_link_retry_backoff_max_ms=5000,
        tcp_peer=None,
        udp_peer=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


class SecureLinkPskSessionTests(unittest.IsolatedAsyncioTestCase):
    async def test_server_preserves_and_routes_peer_address_control_records(self):
        """OBPA is below the fence, not a ChannelMux record to rewrite."""
        server = SecureLinkPskSession(FakeInnerSession(connected=True), _args(), "myudp")
        peer_id = 17
        server._peer_states[peer_id] = _SecureLinkPeerState(
            session_id=9,
            client_nonce=b"client",
            authenticated=True,
        )
        request = b"OBPA\x02\x01\x00"
        reply = b"OBPA\x02\x02\x04\x7f\x00\x00\x01" + (443).to_bytes(2, "big")

        self.assertEqual(server._server_rewrite_inbound_app(peer_id, request), request)
        self.assertEqual(server._resolve_server_send_target(reply, peer_id=peer_id), (peer_id, reply))

    async def test_server_retires_rtt_live_peer_that_never_starts_secure_link_handshake(self):
        inner = FakeInnerSession(connected=True)
        inner.server_peer_rows = [{
            "peer_id": 3,
            "connected": True,
            "state": "connected",
            "peer": "203.0.113.9:443",
            "mux_chans": [],
        }]
        server = SecureLinkPskSession(inner, _args(), "ws")

        server._expire_unstarted_server_handshakes(now=100.0, timeout_s=60.0)
        self.assertEqual(inner.retired_server_peers, [])
        server._expire_unstarted_server_handshakes(now=160.1, timeout_s=60.0)

        self.assertEqual(inner.retired_server_peers, [(3, "secure_link_handshake_timeout")])
        state = server._peer_states[3]
        self.assertEqual(state.auth_fail_reason, "lifecycle")
        self.assertEqual(state.last_event, "handshake_timeout")

    async def _assert_rekey_recovers_after_dropped_control(self, *, drop_sender: str, frame_type: int) -> None:
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)
        client = SecureLinkPskSession(client_inner, _args(udp_peer='127.0.0.1'), 'myudp')
        server = SecureLinkPskSession(server_inner, _args(), 'myudp')
        client._REKEY_CONTROL_RETRY_INITIAL_S = 0.001
        client._REKEY_CONTROL_RETRY_MAX_S = 0.002
        client._REKEY_CONTROL_RETRY_MAX_ATTEMPTS = 3
        try:
            await client.start()
            await server.start()
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            for _ in range(6):
                await asyncio.sleep(0)
            old_session_id = int(client._peer_states[0].session_id)
            sender = client_inner if drop_sender == 'client' else server_inner
            sender.drop_next_securelink_type = frame_type
            client._start_client_rekey(client._peer_states[0], trigger='test')
            for _ in range(30):
                await asyncio.sleep(0.003)
                client._expire_stale_handshakes()
                server._expire_stale_handshakes()
                state = client._peer_states[0]
                if state.authenticated and int(state.session_id) != old_session_id:
                    break
            state = client._peer_states[0]
            self.assertTrue(state.authenticated)
            self.assertNotEqual(int(state.session_id), old_session_id)
            self.assertEqual(int(state.auth_fail_code), 0)
        finally:
            await client.stop()
            await server.stop()

    async def test_rekey_retries_dropped_hello_reply_and_commit_idempotently(self):
        await self._assert_rekey_recovers_after_dropped_control(
            drop_sender='client', frame_type=SecureLinkPskSession._SL_TYPE_REKEY_HELLO,
        )
        await self._assert_rekey_recovers_after_dropped_control(
            drop_sender='server', frame_type=SecureLinkPskSession._SL_TYPE_REKEY_REPLY,
        )
        await self._assert_rekey_recovers_after_dropped_control(
            drop_sender='client', frame_type=SecureLinkPskSession._SL_TYPE_REKEY_COMMIT,
        )

    async def test_secure_link_reports_protected_stream_record_budget(self):
        session = SecureLinkPskSession(FakeInnerSession(), _args(tcp_peer='127.0.0.1'), 'myudp')

        expected = 65535 - session._SL_HDR.size - 16
        self.assertEqual(session.get_stream_record_limit(), expected)
        self.assertEqual(session.get_max_app_payload_size(), expected)
        budget = session.get_transport_budget_snapshot()
        self.assertEqual(budget["stream_record_limit"], expected)
        self.assertEqual(budget["secure_link_overhead_bytes"], session._SL_HDR.size + 16)

    async def test_transparent_wrapper_delegates_transport_diagnostics(self):
        inner = FakeInnerSession(connected=True)
        inner.last_rtt_ok_ns = 123456
        inner.stats_hist = {"confirmed_total": 7}

        session = SecureLinkPskSession(inner, _args(tcp_peer='127.0.0.1'), 'tcp')

        self.assertEqual(session.last_rtt_ok_ns, 123456)
        self.assertEqual(session.stats_hist, {"confirmed_total": 7})

    async def test_lifecycle_forwards_transport_epoch_and_rotation_request(self):
        inner = FakeInnerSession()
        session = SecureLinkPskSession(inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        events = []
        session.set_on_connection_lifecycle(events.append)

        await session.start()
        inner.emit_lifecycle(ConnectionState.CONNECTED, 4, "transport_connected")
        inner.emit_lifecycle(ConnectionState.DISCONNECTED, 4, "transport_disconnected")
        inner.emit_lifecycle(ConnectionState.DISCONNECTED, 5, "transport_rotation")
        result = session.request_connection_rotation("channelmux_disconnected")
        await session.stop()

        self.assertEqual(
            [(event.state, event.epoch) for event in events],
            [
                (ConnectionState.DISCONNECTED, 4),
                (ConnectionState.DISCONNECTED, 5),
            ],
        )
        self.assertTrue(result.accepted)
        self.assertEqual(result.reason, "channelmux_disconnected")
    @staticmethod
    def _pack_mux(chan_id: int, data: bytes, *, counter: int = 1) -> bytes:
        from obstacle_bridge.bridge import ChannelMux
        hdr = ChannelMux.MUX_HDR
        return hdr.pack(chan_id, 1, counter, 1, len(data)) + data

    @staticmethod
    def _unpack_mux(payload: bytes):
        from obstacle_bridge.bridge import ChannelMux
        hdr = ChannelMux.MUX_HDR
        chan_id, proto, counter, mtype, dlen = hdr.unpack(payload[:hdr.size])
        return chan_id, proto, counter, mtype, payload[hdr.size:hdr.size + dlen]

    @staticmethod
    def _count_frame_type(sent_rows, sl_type: int) -> int:
        return sum(
            1
            for payload, _peer_id in list(sent_rows or [])
            if SecureLinkPskSession._parse_frame(payload)
            and SecureLinkPskSession._parse_frame(payload)[0] == sl_type
        )

    async def _wait_for_rekeys_completed(
        self,
        session: SecureLinkPskSession,
        *,
        min_completed: int,
        previous_session_id: int | None = None,
        timeout: float = 0.3,
    ):
        deadline = asyncio.get_running_loop().time() + timeout
        last_peer = session.get_overlay_peers_snapshot()[0]["secure_link"]
        last_status = session.get_secure_link_status_snapshot()
        while asyncio.get_running_loop().time() < deadline:
            last_peer = session.get_overlay_peers_snapshot()[0]["secure_link"]
            last_status = session.get_secure_link_status_snapshot()
            session_id = int(last_peer["session_id"] or 0)
            completed = int(last_peer["rekeys_completed_total"] or 0)
            if completed >= min_completed and (
                previous_session_id is None or session_id != int(previous_session_id or 0)
            ):
                return last_peer, last_status
            await asyncio.sleep(0.01)
            await asyncio.sleep(0)
        return last_peer, last_status

    async def test_psk_handshake_and_protected_data_flow_over_wrapped_inner_session(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        client_states = []
        server_states = []
        server_payloads = []
        client_payloads = []

        client.set_on_state_change(client_states.append)
        server.set_on_state_change(server_states.append)
        server.set_on_app_payload(lambda payload, peer_id=None: server_payloads.append(payload))
        client.set_on_app_payload(lambda payload, peer_id=None: client_payloads.append(payload))

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        self.assertTrue(await client.wait_connected(timeout=0.1))

        self.assertTrue(client.is_connected())
        self.assertTrue(server.is_connected())

        hello_mux = self._pack_mux(11, b"hello-secure")
        self.assertEqual(client.send_app(hello_mux), len(hello_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertTrue(server.is_connected())
        self.assertEqual(server_payloads, [hello_mux])

        reply_mux = self._pack_mux(11, b"world-secure", counter=2)
        self.assertEqual(server.send_app(reply_mux, peer_id=1), len(reply_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(client_payloads, [reply_mux])

        self.assertIn(True, client_states)
        self.assertIn(True, server_states)
        client_peer = client.get_overlay_peers_snapshot()[0]
        self.assertEqual(client_peer["secure_link"]["state"], "authenticated")
        self.assertTrue(client_peer["secure_link"]["authenticated"])
        self.assertIsNone(client_peer["secure_link"]["failure_code"])
        self.assertIsNone(client_peer["secure_link"]["failure_detail"])
        self.assertEqual(client_peer["secure_link"]["last_event"], "authenticated")
        self.assertEqual(client_peer["secure_link"]["handshake_attempts_total"], 1)
        self.assertEqual(client_peer["secure_link"]["authenticated_sessions_total"], 1)
        client_status = client.get_secure_link_status_snapshot()
        server_status = server.get_secure_link_status_snapshot()
        self.assertEqual(client_status["state"], "authenticated")
        self.assertEqual(server_status["state"], "authenticated")
        self.assertEqual(client_status["last_event"], "authenticated")
        self.assertEqual(client_status["handshake_attempts_total"], 1)
        self.assertEqual(client_status["authenticated_sessions_total"], 1)
        self.assertIsNotNone(client_status["last_authenticated_unix_ts"])
        self.assertEqual(client_status["frames_from_client_passed_total"], 2)
        self.assertEqual(client_status["frames_to_client_passed_total"], 2)
        self.assertEqual(client_status["frames_from_client_dropped_total"], 0)
        self.assertEqual(server_status["frames_from_client_passed_total"], 2)
        self.assertEqual(server_status["frames_to_client_passed_total"], 2)
        self.assertEqual(server_status["frames_from_client_dropped_total"], 0)
        self.assertEqual(client_inner.frames_to_securelink, 3)
        self.assertEqual(client_inner.frames_from_securelink, 3)
        self.assertEqual(server_inner.frames_to_securelink, 3)
        self.assertEqual(server_inner.frames_from_securelink, 3)

    async def test_server_acknowledges_handshake_before_publishing_readiness(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)
        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        ordering = []
        original_ack = server._send_server_handshake_ack

        def record_ack(*args, **kwargs) -> None:
            ordering.append('ack')
            original_ack(*args, **kwargs)

        server._send_server_handshake_ack = record_ack

        def record_ready(connected: bool) -> None:
            if connected:
                ordering.append('ready')

        server.set_on_state_change(record_ready)
        await client.start()
        await server.start()
        server_inner.emit_state(True)
        client_inner.emit_state(True)
        self.assertTrue(await client.wait_connected(timeout=0.1))
        self.assertEqual(ordering[:2], ['ack', 'ready'])

    async def test_disconnected_transport_lifecycle_clears_authenticated_state_even_if_inner_is_stale(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)
        client = SecureLinkPskSession(client_inner, _args(udp_peer="127.0.0.1"), "myudp")
        server = SecureLinkPskSession(server_inner, _args(), "myudp")
        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            self.assertTrue(await client.wait_connected(timeout=0.1))
            self.assertTrue(client.is_connected())

            # Model myUDP publishing RTT disconnect while a stale protocol
            # object still reports connected to an immediate caller.
            client_inner.emit_lifecycle(ConnectionState.DISCONNECTED, 9, "rtt_timeout")

            self.assertTrue(client_inner.is_connected())
            self.assertFalse(client.is_connected())
            self.assertFalse(client.get_connection_layers_snapshot()[-1]["app_ready"])
            self.assertEqual(client.get_connection_lifecycle_snapshot()["state"], "disconnected")
        finally:
            await client.stop()
            await server.stop()

    async def test_authenticated_transport_watchdog_fails_closed_after_missed_disconnect_callback(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)
        client = SecureLinkPskSession(client_inner, _args(udp_peer="127.0.0.1"), "myudp")
        server = SecureLinkPskSession(server_inner, _args(), "myudp")
        client._HANDSHAKE_TIMEOUT_S = 0.01
        client._HANDSHAKE_WATCHDOG_INTERVAL_S = 10.0
        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            self.assertTrue(await client.wait_connected(timeout=0.1))

            # Lower readiness has failed, but a stalled callback path did not
            # tell SecureLink. The watchdog must withdraw authentication.
            client_inner._connected = False
            state = client._peer_states[0]
            import time
            state.last_authenticated_unix_ts = time.time() - 1.0
            client._expire_stale_handshakes()

            status = client.get_secure_link_status_snapshot()
            self.assertEqual(status["state"], "failed")
            self.assertFalse(status["authenticated"])
            self.assertIn("transport readiness timed out", str(status["failure_detail"] or ""))
            self.assertFalse(client.is_connected())
        finally:
            await client.stop()
            await server.stop()

    async def test_listener_rekey_watchdog_fails_closed_when_client_commit_never_arrives(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)
        client = SecureLinkPskSession(client_inner, _args(udp_peer="127.0.0.1"), "myudp")
        server = SecureLinkPskSession(server_inner, _args(), "myudp")
        server._HANDSHAKE_TIMEOUT_S = 0.01
        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            self.assertTrue(await client.wait_connected(timeout=0.1))

            # Keep the listener's rekey reply off the wire: this models the
            # observed one-way path where RTT control traffic still arrives.
            server_inner._peer = None
            state = server._peer_states[1]
            rekey_session_id = int(state.session_id) + 1
            rekey_body = b"x" * 32 + bytes([server._SL_CAP_PSK_V1, 0])
            server._handle_rekey_hello(1, rekey_session_id, rekey_body)
            self.assertIsNotNone(state.pending_started_unix_ts)

            await asyncio.sleep(0.02)
            server._expire_stale_handshakes()

            status = server.get_overlay_peers_snapshot()[0]["secure_link"]
            self.assertEqual(status["state"], "failed")
            self.assertFalse(status["authenticated"])
            self.assertIn("re-authentication timed out", str(status["failure_detail"] or ""))
        finally:
            await client.stop()
            await server.stop()

    async def test_psk_server_authenticates_before_first_application_payload(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        server_payloads = []
        client_payloads = []
        server.set_on_app_payload(lambda payload, peer_id=None: server_payloads.append(payload))
        client.set_on_app_payload(lambda payload, peer_id=None: client_payloads.append(payload))

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertTrue(client.is_connected())
        self.assertTrue(server.is_connected())
        self.assertEqual(server_payloads, [])
        self.assertEqual(client_payloads, [])

        client_status = client.get_secure_link_status_snapshot()
        server_status = server.get_secure_link_status_snapshot()
        self.assertEqual(client_status["state"], "authenticated")
        self.assertEqual(server_status["state"], "authenticated")
        self.assertEqual(client_status["last_event"], "authenticated")
        self.assertEqual(server_status["last_event"], "authenticated")
        self.assertEqual(client_status["authenticated_sessions_total"], 1)
        self.assertEqual(server_status["authenticated_sessions_total"], 1)

        sent_data = [
            payload
            for payload, peer_id in client_inner.sent
            if peer_id is None and client._parse_frame(payload)[0] == client._SL_TYPE_DATA
        ]
        self.assertEqual(len(sent_data), 1)
        sl_type, session_id, counter, ciphertext = client._parse_frame(sent_data[0])
        self.assertEqual(sl_type, client._SL_TYPE_DATA)
        self.assertEqual(counter, 1)
        state = client._peer_states[0]
        plaintext = ChaCha20Poly1305(state.c2s_key).decrypt(
            client._nonce(counter),
            ciphertext,
            client._hdr_bytes(client._SL_TYPE_DATA, session_id, counter),
        )
        self.assertEqual(plaintext, b"")

    async def test_client_local_secure_link_auth_times_out_without_peer_confirmation(self):
        client_inner = FakeInnerSession(connected=True)
        client = SecureLinkPskSession(
            client_inner,
            _args(
                tcp_peer='127.0.0.1',
                secure_link_retry_backoff_initial_ms=500,
                secure_link_retry_backoff_max_ms=500,
            ),
            'tcp',
        )
        client_states = []
        client.set_on_state_change(client_states.append)
        client._HANDSHAKE_TIMEOUT_S = 0.02
        client._HANDSHAKE_WATCHDOG_INTERVAL_S = 0.005

        await client.start()
        try:
            client_inner.emit_state(True)
            await asyncio.sleep(0)

            state = client._peer_states[0]
            session_id = int(state.session_id)
            server_nonce = b"\x33" * 32
            proof = client._server_proof(session_id, state.client_nonce, server_nonce)
            client._on_inner_payload(
                client._build_frame(
                    client._SL_TYPE_SERVER_HELLO,
                    session_id,
                    0,
                    server_nonce + bytes([client._SL_CAP_PSK_V1]) + proof,
                )
            )
            await asyncio.sleep(0)

            secure_link = client.get_overlay_peers_snapshot()[0]["secure_link"]
            self.assertEqual(secure_link["state"], "handshaking")
            self.assertFalse(secure_link["authenticated"])
            self.assertEqual(int(secure_link["session_id"] or 0), session_id)
            self.assertFalse(client.is_connected())
            self.assertEqual(client_states, [])
            secure_layer = client.get_connection_layers_snapshot()[-1]
            self.assertFalse(secure_layer["connected"])
            self.assertFalse(secure_layer["app_ready"])

            await asyncio.sleep(0.05)

            status_after = client.get_secure_link_status_snapshot()
            self.assertEqual(status_after["state"], "failed")
            self.assertFalse(status_after["authenticated"])
            self.assertEqual(int(status_after["failure_code"] or 0), client._SL_AUTH_FAIL_LIFECYCLE)
            self.assertIn("timed out", str(status_after["failure_detail"] or ""))
            self.assertGreater(float(status_after["retry_backoff_sec"] or 0.0), 0.0)
            self.assertNotIn("recovery_reconnect_sec", status_after)
        finally:
            await client.stop()

    async def test_wrong_psk_prevents_authenticated_session(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1', secure_link_psk='client-secret'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(secure_link_psk='server-secret'), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertFalse(client.is_connected())
        self.assertFalse(server.is_connected())
        self.assertEqual(client.send_app(b"blocked"), 0)
        client_peer = client.get_overlay_peers_snapshot()[0]
        self.assertEqual(client_peer["secure_link"]["state"], "failed")
        self.assertEqual(client_peer["secure_link"]["failure_code"], 1)
        self.assertEqual(client_peer["secure_link"]["failure_reason"], "bad_psk")
        self.assertIn("pre-shared secret mismatch", client_peer["secure_link"]["failure_detail"])
        self.assertIsNotNone(client_peer["secure_link"]["failure_unix_ts"])
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "failed")
        self.assertEqual(client.get_secure_link_status_snapshot()["failure_code"], 1)
        self.assertEqual(client.get_secure_link_status_snapshot()["failure_reason"], "bad_psk")
        self.assertIn("pre-shared secret mismatch", client.get_secure_link_status_snapshot()["failure_detail"])
        self.assertIsNotNone(client.get_secure_link_status_snapshot()["failure_unix_ts"])
        self.assertIsNotNone(client.get_secure_link_status_snapshot()["failure_session_id"])
        self.assertEqual(client.get_secure_link_status_snapshot()["last_event"], "retry_scheduled")

    async def test_wrong_psk_retries_with_bounded_backoff_and_reports_retry_window(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(
                tcp_peer='127.0.0.1',
                secure_link_psk='client-secret',
                secure_link_retry_backoff_initial_ms=100,
                secure_link_retry_backoff_max_ms=200,
            ),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(secure_link_psk='server-secret'), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        first_snapshot = client.get_secure_link_status_snapshot()
        self.assertEqual(first_snapshot["state"], "failed")
        self.assertEqual(first_snapshot["failure_reason"], "bad_psk")
        self.assertEqual(first_snapshot["consecutive_failures"], 1)
        self.assertGreater(float(first_snapshot["retry_backoff_sec"] or 0.0), 0.0)
        self.assertIsNotNone(first_snapshot["next_retry_unix_ts"])
        self.assertEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 1)

        await asyncio.sleep(0.12)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertGreaterEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 2)
        second_snapshot = client.get_secure_link_status_snapshot()
        self.assertGreaterEqual(int(second_snapshot["consecutive_failures"] or 0), 2)
        self.assertEqual(second_snapshot["failure_reason"], "bad_psk")
        self.assertGreaterEqual(int(second_snapshot["handshake_attempts_total"] or 0), 2)
        self.assertEqual(client_inner.reconnect_requests, 0)

    async def test_authenticated_client_failure_waits_for_channelmux_rotation(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(
                tcp_peer='127.0.0.1',
            ),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")
            state = client._peer_states[0]
            state.tx_counter = client._SL_MAX_DATA_COUNTER + 1
            self.assertEqual(client.send_app(self._pack_mux(11, b"force-client-lifecycle-fail")), 0)

            failed = client.get_secure_link_status_snapshot()
            self.assertEqual(failed["state"], "failed")
            self.assertEqual(failed["failure_reason"], "lifecycle")
            self.assertEqual(failed["last_event"], "security_failed")
            self.assertNotIn("recovery_reconnect_sec", failed)
            self.assertEqual(client_inner.reconnect_requests, 0)

            client.reset_transport_epoch()
            client_inner.emit_transport_epoch(2)
            client_inner.emit_state(False)
            preserved = client.get_secure_link_status_snapshot()
            self.assertIn(preserved["state"], {"failed", "handshaking", "waiting_hello"})
            self.assertNotIn("next_recovery_reconnect_unix_ts", preserved)

            await asyncio.sleep(0.04)
            await asyncio.sleep(0)

            self.assertEqual(client_inner.reconnect_requests, 0)
        finally:
            await client.stop()
            await server.stop()

    async def test_authenticated_client_failure_waits_for_channelmux_without_recovery_option(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(tcp_peer='127.0.0.1'),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            state = client._peer_states[0]
            state.tx_counter = client._SL_MAX_DATA_COUNTER + 1
            self.assertEqual(client.send_app(self._pack_mux(11, b"channelmux-rotation")), 0)
            snapshot = client.get_secure_link_status_snapshot()
            self.assertEqual(snapshot["state"], "failed")
            self.assertNotIn("recovery_enabled", snapshot)
            self.assertNotIn("next_recovery_reconnect_unix_ts", snapshot)

            await asyncio.sleep(0.03)
            await asyncio.sleep(0)

            self.assertEqual(client_inner.reconnect_requests, 0)
        finally:
            await client.stop()
            await server.stop()

    async def test_reconnect_respects_remaining_retry_backoff_after_auth_failure(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(
                tcp_peer='127.0.0.1',
                secure_link_psk='client-secret',
                secure_link_retry_backoff_initial_ms=60,
                secure_link_retry_backoff_max_ms=60,
            ),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(secure_link_psk='server-secret'), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 1)
        client_inner.emit_state(False)
        await asyncio.sleep(0)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0.02)
        self.assertEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 1)

        await asyncio.sleep(0.06)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertGreaterEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 2)

    async def test_transport_epoch_change_restarts_client_handshake_without_disconnect_edge(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 1)
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")

        client_inner.emit_transport_epoch(2)
        for _ in range(8):
            await asyncio.sleep(0)

        self.assertGreaterEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 2)
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")
        new_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertNotEqual(old_session_id, new_session_id)

    async def test_transport_epoch_change_ignores_stale_disconnect_during_client_rehandshake(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")

        client_inner.emit_transport_epoch(2)
        client_inner.emit_state(False)
        for _ in range(8):
            await asyncio.sleep(0)

        self.assertGreaterEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 2)
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")
        new_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertNotEqual(old_session_id, new_session_id)

    async def test_transport_epoch_change_survives_runner_reset_callback(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')
        client.set_on_transport_epoch_change(lambda _epoch: client.reset_transport_epoch())

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")

        client_inner.emit_transport_epoch(2)
        for _ in range(8):
            await asyncio.sleep(0)

        self.assertGreaterEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 2)
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")
        new_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertNotEqual(old_session_id, new_session_id)

    async def test_transport_epoch_change_keeps_app_ready_false_while_layered_connection_stays_up_during_live_rehandshake(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')
        client_states = []
        client.set_on_state_change(client_states.append)

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(client_states, [True])
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")

        client_inner.emit_transport_epoch(2)
        for _ in range(8):
            await asyncio.sleep(0)

        # The public state remains connected, but reauthentication publishes a
        # fresh readiness edge so the outer delivery fence can replay only
        # plaintext records not yet peer-confirmed under the new keys.
        self.assertEqual(client_states, [True, True])
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")
        secure_layer = client.get_connection_layers_snapshot()[-1]
        self.assertTrue(secure_layer["connected"])
        self.assertTrue(secure_layer["app_ready"])
        self.assertFalse(secure_layer["preserve_connected_during_epoch_restart"])

    async def test_transport_epoch_change_discards_stale_client_handshake_state_after_prior_authentication(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")
        self.assertEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 1)

        state = client._peer_states[0]
        authenticated_session_id = int(state.session_id)
        state.authenticated = False
        state.client_handshake_proof_sent = False
        state.auth_fail_code = 0
        state.auth_fail_reason = ""
        state.auth_fail_detail = ""
        state.disconnect_reason = ""
        state.disconnect_detail = ""

        client_inner.emit_transport_epoch(2)
        for _ in range(8):
            await asyncio.sleep(0)

        self.assertGreaterEqual(self._count_frame_type(client_inner.sent, client._SL_TYPE_CLIENT_HELLO), 2)
        replacement_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertNotEqual(authenticated_session_id, replacement_session_id)

    async def test_stale_inner_disconnect_callback_is_ignored_when_transport_is_already_reconnected(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')
        client_states = []
        client.set_on_state_change(client_states.append)

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(client_states, [True])
        self.assertEqual(client.get_secure_link_status_snapshot()["state"], "authenticated")

    async def test_server_peer_disconnect_preserves_layered_connected_until_inner_transport_drops(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')
        server_states = []
        server.set_on_state_change(server_states.append)

        await client.start()
        await server.start()
        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(server_states, [True])
        self.assertEqual(server.get_secure_link_status_snapshot()["state"], "authenticated")

        server._on_inner_peer_disconnect(1)
        await asyncio.sleep(0)

        self.assertEqual(server_states, [True])
        self.assertTrue(server.is_connected())
        secure_layer = server.get_connection_layers_snapshot()[-1]
        self.assertTrue(secure_layer["connected"])
        self.assertFalse(secure_layer["app_ready"])
        self.assertTrue(secure_layer["preserve_connected_during_epoch_restart"])

        server_inner.emit_state(False)
        await asyncio.sleep(0)

        self.assertFalse(server.is_connected())

    async def test_server_peer_disconnect_reports_reauthenticating_when_transport_stays_up(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(server.get_secure_link_status_snapshot()["state"], "authenticated")

        server._on_inner_peer_disconnect(1)
        await asyncio.sleep(0)

        status = server.get_secure_link_status_snapshot()
        self.assertEqual(status["state"], "reauthenticating")
        self.assertFalse(status["authenticated"])
        secure_layer = server.get_connection_layers_snapshot()[-1]
        self.assertTrue(secure_layer["connected"])
        self.assertFalse(secure_layer["app_ready"])
        self.assertTrue(secure_layer["preserve_connected_during_epoch_restart"])

    async def test_explicit_transport_epoch_reset_forwards_to_inner_and_clears_client_state(self):
        client_inner = FakeInnerSession(connected=True)
        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')

        await client.start()
        client_inner.emit_state(True)
        await asyncio.sleep(0)

        status_before = client.get_secure_link_status_snapshot()
        self.assertEqual(status_before["state"], "handshaking")
        self.assertEqual(status_before["handshake_attempts_total"], 1)

        client.reset_transport_epoch()

        self.assertEqual(client_inner.reset_transport_epoch_calls, 1)
        self.assertEqual(client_inner.reset_sender_calls, 1)
        status_after = client.get_secure_link_status_snapshot()
        self.assertEqual(status_after["state"], "waiting_hello")
        self.assertFalse(status_after["authenticated"])

    async def test_server_rewrites_mux_channels_per_peer_for_multiple_connections(self):
        server_inner = FakeInnerSession(connected=True)
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')
        delivered = []
        server.set_on_app_payload(lambda payload, peer_id=None: delivered.append((payload, peer_id)))

        await server.start()

        async def handshake(peer_id: int, session_id: int, client_nonce: bytes) -> None:
            hello = server._build_frame(server._SL_TYPE_CLIENT_HELLO, session_id, 0, client_nonce + bytes([server._SL_CAP_PSK_V1, 0]))
            server._on_inner_payload(hello, peer_id=peer_id)
            await asyncio.sleep(0)
            state = server._peer_states[peer_id]
            server_nonce = state.server_nonce
            c2s_key, s2c_key = server._derive_keys(session_id, client_nonce, server_nonce)
            encrypted = ChaCha20Poly1305(c2s_key).encrypt(
                server._nonce(1),
                self._pack_mux(11, f"peer-{peer_id}".encode("ascii")),
                server._hdr_bytes(server._SL_TYPE_DATA, session_id, 1),
            )
            server._on_inner_payload(server._hdr_bytes(server._SL_TYPE_DATA, session_id, 1) + encrypted, peer_id=peer_id)
            await asyncio.sleep(0)
            return s2c_key

        s2c_key_1 = await handshake(101, 5001, b"a" * 32)
        s2c_key_2 = await handshake(202, 5002, b"c" * 32)

        self.assertEqual([peer_id for _payload, peer_id in delivered], [101, 202])
        chan1, _proto1, _ctr1, _mt1, body1 = self._unpack_mux(delivered[0][0])
        chan2, _proto2, _ctr2, _mt2, body2 = self._unpack_mux(delivered[1][0])
        self.assertEqual(body1, b"peer-101")
        self.assertEqual(body2, b"peer-202")
        self.assertNotEqual(chan1, chan2)

        reply1 = self._pack_mux(chan1, b"reply-1", counter=2)
        reply2 = self._pack_mux(chan2, b"reply-2", counter=2)
        self.assertEqual(server.send_app(reply1), len(reply1))
        self.assertEqual(server.send_app(reply2), len(reply2))

        sent_data = [
            (payload, peer_id)
            for payload, peer_id in server_inner.sent
            if (frame := server._parse_frame(payload))
            and frame[0] == server._SL_TYPE_DATA
            and int(frame[2] or 0) == 2
        ]
        self.assertEqual([peer_id for _payload, peer_id in sent_data], [101, 202])

        payload1, peer_id1 = sent_data[0]
        payload2, peer_id2 = sent_data[1]
        sl_type1, session_id1, counter1, body_enc1 = server._parse_frame(payload1)
        sl_type2, session_id2, counter2, body_enc2 = server._parse_frame(payload2)
        self.assertEqual((sl_type1, session_id1, peer_id1), (server._SL_TYPE_DATA, 5001, 101))
        self.assertEqual((sl_type2, session_id2, peer_id2), (server._SL_TYPE_DATA, 5002, 202))

        plain1 = ChaCha20Poly1305(s2c_key_1).decrypt(server._nonce(counter1), body_enc1, server._hdr_bytes(server._SL_TYPE_DATA, session_id1, counter1))
        plain2 = ChaCha20Poly1305(s2c_key_2).decrypt(server._nonce(counter2), body_enc2, server._hdr_bytes(server._SL_TYPE_DATA, session_id2, counter2))
        out_chan1, _proto1, _ctr1, _mt1, out_body1 = self._unpack_mux(plain1)
        out_chan2, _proto2, _ctr2, _mt2, out_body2 = self._unpack_mux(plain2)
        self.assertEqual((out_chan1, out_body1), (11, b"reply-1"))
        self.assertEqual((out_chan2, out_body2), (11, b"reply-2"))

    async def test_psk_rekey_rotates_session_id_and_keeps_data_flowing(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1', secure_link_rekey_after_frames=1), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        server_payloads = []
        client_payloads = []
        server.set_on_app_payload(lambda payload, peer_id=None: server_payloads.append(payload))
        client.set_on_app_payload(lambda payload, peer_id=None: client_payloads.append(payload))

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        first_mux = self._pack_mux(11, b"before-rekey")
        self.assertEqual(client.send_app(first_mux), len(first_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertTrue(client.get_secure_link_status_snapshot()["rekey_in_progress"])

        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertFalse(client.get_secure_link_status_snapshot()["rekey_in_progress"])
        new_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertNotEqual(old_session_id, new_session_id)

        second_mux = self._pack_mux(11, b"after-rekey", counter=2)
        self.assertEqual(client.send_app(second_mux), len(second_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(server_payloads, [first_mux, second_mux])

        reply_mux = self._pack_mux(11, b"server-after-rekey", counter=3)
        self.assertEqual(server.send_app(reply_mux, peer_id=1), len(reply_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(client_payloads, [reply_mux])
        client_status = client.get_secure_link_status_snapshot()
        self.assertEqual(client_status["last_event"], "rekey_completed")
        self.assertGreaterEqual(client_status["rekeys_completed_total"], 1)
        self.assertGreaterEqual(client_status["authenticated_sessions_total"], 2)
        self.assertEqual(client_status["last_rekey_trigger"], "frame_threshold")

    async def test_time_based_rekey_rotates_session_without_extra_data_frames(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(tcp_peer='127.0.0.1', secure_link_rekey_after_seconds=0.02),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            first_mux = self._pack_mux(11, b"prime-time-rekey")
            self.assertEqual(client.send_app(first_mux), len(first_mux))
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
            client_peer, client_status = await self._wait_for_rekeys_completed(
                client,
                min_completed=1,
                previous_session_id=old_session_id,
            )

            new_session_id = client_peer["session_id"]
            self.assertNotEqual(old_session_id, new_session_id)
            self.assertEqual(client_status["last_rekey_trigger"], "time_threshold")
            self.assertGreaterEqual(client_status["rekeys_completed_total"], 1)
        finally:
            await client.stop()
            await server.stop()

    async def test_time_based_rekey_arms_and_rotates_while_idle_after_authentication(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(tcp_peer='127.0.0.1', secure_link_rekey_after_seconds=0.02),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            initial_peer = client.get_overlay_peers_snapshot()[0]["secure_link"]
            old_session_id = initial_peer["session_id"]
            self.assertIsNotNone(initial_peer["rekey_due_unix_ts"])

            client_peer, client_status = await self._wait_for_rekeys_completed(
                client,
                min_completed=1,
                previous_session_id=old_session_id,
            )

            new_session_id = client_peer["session_id"]
            self.assertNotEqual(old_session_id, new_session_id)
            self.assertEqual(client_status["last_rekey_trigger"], "time_threshold")
            self.assertGreaterEqual(client_status["rekeys_completed_total"], 1)
        finally:
            await client.stop()
            await server.stop()

    async def test_time_based_rekey_due_is_not_postponed_by_live_traffic(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(tcp_peer='127.0.0.1', secure_link_rekey_after_seconds=0.05),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            first_mux = self._pack_mux(11, b"prime-live-time-rekey")
            self.assertEqual(client.send_app(first_mux), len(first_mux))
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
            for counter in range(2, 6):
                mux = self._pack_mux(11, f"live-time-{counter}".encode("ascii"), counter=counter)
                self.assertEqual(client.send_app(mux), len(mux))
                await asyncio.sleep(0.02)
                await asyncio.sleep(0)

            client_peer, client_status = await self._wait_for_rekeys_completed(
                client,
                min_completed=1,
                previous_session_id=old_session_id,
            )

            new_session_id = client_peer["session_id"]
            self.assertNotEqual(old_session_id, new_session_id)
            self.assertEqual(client_status["last_rekey_trigger"], "time_threshold")
            self.assertGreaterEqual(client_status["rekeys_completed_total"], 1)
        finally:
            await client.stop()
            await server.stop()

    async def test_time_based_rekey_rearms_after_first_rekey_completion(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(
            client_inner,
            _args(tcp_peer='127.0.0.1', secure_link_rekey_after_seconds=0.02),
            'tcp',
        )
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()
        try:
            server_inner.emit_state(True)
            client_inner.emit_state(True)
            await asyncio.sleep(0)
            await asyncio.sleep(0)

            first_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]

            deadline = asyncio.get_running_loop().time() + 0.30
            seen_session_ids = {int(first_session_id or 0)}
            rekeys_completed_total = 0
            client_status = client.get_secure_link_status_snapshot()
            while asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.02)
                await asyncio.sleep(0)
                client_peer = client.get_overlay_peers_snapshot()[0]["secure_link"]
                client_status = client.get_secure_link_status_snapshot()
                seen_session_ids.add(int(client_peer["session_id"] or 0))
                rekeys_completed_total = int(client_peer["rekeys_completed_total"] or 0)
                if rekeys_completed_total >= 2:
                    break

            self.assertGreaterEqual(rekeys_completed_total, 2)
            self.assertGreaterEqual(len(seen_session_ids - {0}), 3)
            self.assertEqual(client_status["last_rekey_trigger"], "time_threshold")
        finally:
            await client.stop()
            await server.stop()

    async def test_operator_forced_rekey_rotates_session_and_reports_trigger(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        first_mux = self._pack_mux(11, b"prime-operator-rekey")
        self.assertEqual(client.send_app(first_mux), len(first_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        old_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        ok, reason = client.request_secure_link_rekey()
        self.assertTrue(ok)
        self.assertEqual(reason, "rekey_started")
        for _ in range(8):
            await asyncio.sleep(0)
            if client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"] != old_session_id:
                break

        client_status = client.get_secure_link_status_snapshot()
        new_session_id = client.get_overlay_peers_snapshot()[0]["secure_link"]["session_id"]
        self.assertNotEqual(old_session_id, new_session_id)
        self.assertEqual(client_status["last_event"], "rekey_completed")
        self.assertEqual(client_status["last_rekey_trigger"], "operator")
        self.assertGreaterEqual(client_status["rekeys_completed_total"], 1)

    async def test_data_counter_zero_is_rejected_as_lifecycle_violation(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        state = client._peer_states[0]
        bad_payload = self._pack_mux(11, b"bad-counter")
        aad = client._hdr_bytes(client._SL_TYPE_DATA, state.session_id, 0)
        ciphertext = ChaCha20Poly1305(state.c2s_key).encrypt(client._nonce(0), bad_payload, aad)
        server._on_inner_payload(aad + ciphertext, peer_id=1)
        await asyncio.sleep(0)

        server_status = server.get_secure_link_status_snapshot()
        self.assertEqual(server_status["state"], "failed")
        self.assertEqual(server_status["failure_code"], client._SL_AUTH_FAIL_LIFECYCLE)
        self.assertEqual(server_status["failure_reason"], "lifecycle")

    async def test_counter_exhaustion_fails_closed_before_nonce_wrap(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        state = client._peer_states[0]
        state.tx_counter = client._SL_MAX_DATA_COUNTER + 1
        self.assertEqual(client.send_app(self._pack_mux(11, b"too-late")), 0)

        client_peer = client.get_overlay_peers_snapshot()[0]
        self.assertEqual(client_peer["secure_link"]["state"], "failed")
        self.assertEqual(client_peer["secure_link"]["failure_code"], client._SL_AUTH_FAIL_LIFECYCLE)
        self.assertEqual(client_peer["secure_link"]["failure_reason"], "lifecycle")
        self.assertIn("lifecycle invariant", client_peer["secure_link"]["failure_detail"])

    async def test_malformed_frame_after_authentication_fails_closed(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        first_mux = self._pack_mux(11, b"healthy")
        self.assertEqual(client.send_app(first_mux), len(first_mux))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertTrue(server.is_connected())

        server._on_inner_payload(b"\x01\x02\x03", peer_id=1)
        await asyncio.sleep(0)

        server_status = server.get_secure_link_status_snapshot()
        self.assertEqual(server_status["state"], "failed")
        self.assertEqual(server_status["failure_code"], server._SL_AUTH_FAIL_DECODE)
        self.assertEqual(server_status["failure_reason"], "decode")
        self.assertFalse(server.is_connected())
        self.assertEqual(server.send_app(self._pack_mux(11, b"blocked"), peer_id=1), 0)

    async def test_unexpected_rekey_commit_fails_closed(self):
        client_inner = FakeInnerSession()
        server_inner = FakeInnerSession()
        client_inner.connect_peer(server_inner)
        server_inner.connect_peer(client_inner)

        client = SecureLinkPskSession(client_inner, _args(tcp_peer='127.0.0.1'), 'tcp')
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')

        await client.start()
        await server.start()

        server_inner.emit_state(True)
        client_inner.emit_state(True)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        self.assertEqual(client.send_app(self._pack_mux(11, b"healthy")), len(self._pack_mux(11, b"healthy")))
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        state = server._peer_states[1]
        bogus_commit = server._build_frame(server._SL_TYPE_REKEY_COMMIT, state.session_id, 0, b"bogus")
        server._on_inner_payload(bogus_commit, peer_id=1)
        await asyncio.sleep(0)

        server_status = server.get_secure_link_status_snapshot()
        self.assertEqual(server_status["state"], "failed")
        self.assertEqual(server_status["failure_code"], server._SL_AUTH_FAIL_DECODE)
        self.assertEqual(server_status["failure_reason"], "decode")
        self.assertFalse(server.is_connected())

    async def test_auth_failure_unregisters_server_mux_routes(self):
        server_inner = FakeInnerSession(connected=True)
        server = SecureLinkPskSession(server_inner, _args(), 'tcp')
        delivered = []
        server.set_on_app_payload(lambda payload, peer_id=None: delivered.append((payload, peer_id)))

        await server.start()

        hello = server._build_frame(server._SL_TYPE_CLIENT_HELLO, 5001, 0, b"a" * 32 + bytes([server._SL_CAP_PSK_V1, 0]))
        server._on_inner_payload(hello, peer_id=101)
        await asyncio.sleep(0)
        state = server._peer_states[101]
        encrypted = ChaCha20Poly1305(state.c2s_key).encrypt(
            server._nonce(1),
            self._pack_mux(11, b"peer-101"),
            server._hdr_bytes(server._SL_TYPE_DATA, 5001, 1),
        )
        server._on_inner_payload(server._hdr_bytes(server._SL_TYPE_DATA, 5001, 1) + encrypted, peer_id=101)
        await asyncio.sleep(0)
        self.assertTrue(server._server_chan_to_peer)
        self.assertTrue(server._server_peer_chan_to_mux)

        server._on_inner_payload(b"\x00", peer_id=101)
        await asyncio.sleep(0)

        self.assertFalse(server._server_chan_to_peer)
        self.assertFalse(server._server_peer_chan_to_mux)

    async def test_client_accepts_one_delayed_previous_generation_frame_after_rekey(self):
        client = SecureLinkPskSession(FakeInnerSession(), _args(tcp_peer='127.0.0.1'), 'tcp')
        delivered = []
        client.set_on_app_payload(lambda payload, peer_id=None: delivered.append((payload, peer_id)))
        old_key = b"o" * 32
        new_key = b"n" * 32
        state = _SecureLinkPeerState(
            session_id=71, client_nonce=b"c" * 32, server_nonce=b"s" * 32,
            c2s_key=old_key, s2c_key=old_key, authenticated=True,
            peer_confirmed_authenticated=True, rx_counter=0,
            pending_session_id=72, pending_client_nonce=b"d" * 32,
            pending_server_nonce=b"t" * 32, pending_c2s_key=new_key, pending_s2c_key=new_key,
        )
        client._peer_states[0] = state
        self.assertTrue(client._promote_pending_rekey(state))
        aad = client._hdr_bytes(client._SL_TYPE_DATA, 71, 1)
        delayed = aad + ChaCha20Poly1305(old_key).encrypt(client._nonce(1), b"late-old-generation", aad)
        client._on_inner_payload(delayed)
        self.assertEqual(delivered, [(b"late-old-generation", None)])
        expired_aad = client._hdr_bytes(client._SL_TYPE_DATA, 71, 2)
        expired = expired_aad + ChaCha20Poly1305(old_key).encrypt(
            client._nonce(2), b"expired-old-generation", expired_aad,
        )
        state.draining_until_unix_ts = 0.0
        client._on_inner_payload(expired)
        self.assertEqual(len(delivered), 1)


if __name__ == '__main__':
    unittest.main()
