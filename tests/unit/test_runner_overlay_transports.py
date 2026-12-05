#!/usr/bin/env python3
import atexit
import argparse
import pathlib
import tempfile
import unittest
from unittest import mock

from obstacle_bridge.bridge import (
    Runner,
    TcpStreamSession,
    UdpSession,
    QuicSession,
    WebSocketSession,
    SecureLinkPskSession,
    CompressLayerSession,
)
from obstacle_bridge.bridge_peer_address import PeerAddressProtocolSession
from obstacle_bridge.bridge_delivery_fence import DeliveryFenceSession
from tests.fixtures.secure_link_cert import materialize_secure_link_cert_fixture_set

_FIXTURES_TMPDIR = tempfile.TemporaryDirectory()
atexit.register(_FIXTURES_TMPDIR.cleanup)
FIXTURES = materialize_secure_link_cert_fixture_set(pathlib.Path(_FIXTURES_TMPDIR.name))


def _below_delivery_fence(session):
    return session._inner if isinstance(session, DeliveryFenceSession) else session


def _args(**overrides):
    base = dict(
        overlay_transport='myudp',
        udp_own_port=4433,
        udp_peer=None,
        tcp_own_port=8081,
        quic_own_port=443,
        ws_own_port=8080,
        overlay_port_myudp=None,
        overlay_port_tcp=None,
        overlay_port_quic=None,
        overlay_port_ws=None,
        secure_link=False,
        secure_link_mode='off',
        secure_link_psk='',
        secure_link_require=False,
        secure_link_rekey_after_frames=0,
        secure_link_root_pub='',
        secure_link_cert_body='',
        secure_link_cert_sig='',
        secure_link_private_key='',
        secure_link_revoked_serials='',
        secure_link_cert_reload_on_restart=True,
        compress_layer=True,
        compress_layer_algo='zlib',
        compress_layer_level=3,
        compress_layer_min_bytes=64,
        compress_layer_types='data,data_frag',
    )
    base.update(overrides)
    return argparse.Namespace(**base)


class RunnerOverlayTransportTests(unittest.TestCase):
    def test_myudp_candidate_recovery_defers_restart_until_cycles_exhausted(self):
        class _Session:
            def __init__(self, cycle):
                self.cycle = cycle

            def get_connection_layers_snapshot(self):
                return [{
                    "transport": "myudp",
                    "candidate_count": 2,
                    "candidate_cycle": self.cycle,
                    "candidate_restart_cycle_limit": 3,
                }]

        self.assertTrue(Runner._myudp_candidate_recovery_pending(_Session(0)))
        self.assertTrue(Runner._myudp_candidate_recovery_pending(_Session(2)))
        self.assertFalse(Runner._myudp_candidate_recovery_pending(_Session(3)))

    def test_request_overlay_reconnect_targets_matching_peer_id_only(self):
        class _Session:
            def __init__(self, peer_ids):
                self._peer_ids = peer_ids
                self.requests = 0

            def get_overlay_peers_snapshot(self):
                return [{"peer_id": peer_id} for peer_id in self._peer_ids]

            def request_reconnect(self):
                self.requests += 1
                return True

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session([1]), _Session([2])]
        runner._session_labels = ["tcp", "ws"]

        payload = Runner.request_overlay_reconnect(runner, target_peer_id="1:2")

        self.assertTrue(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "1:2")
        self.assertEqual(payload["requested"], 1)
        self.assertEqual(runner._sessions[0].requests, 0)
        self.assertEqual(runner._sessions[1].requests, 1)
        self.assertEqual(payload["transports"], ["ws"])

    def test_request_overlay_reconnect_rejects_unknown_peer_id(self):
        class _Session:
            def get_overlay_peers_snapshot(self):
                return [{"peer_id": 1}]

            def request_reconnect(self):
                raise AssertionError("should not be called for unknown peer")

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session()]
        runner._session_labels = ["tcp"]

        payload = Runner.request_overlay_reconnect(runner, target_peer_id="0:99")

        self.assertFalse(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "0:99")
        self.assertEqual(payload["requested"], 0)
        self.assertEqual(payload["transports"], [])
        self.assertEqual(payload["reason"], "unknown_peer_id")

    def test_request_overlay_reconnect_myudp_target_falls_back_to_runner_restart(self):
        class _Session:
            def get_overlay_peers_snapshot(self):
                return [{"peer_id": 0}]

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session()]
        runner._session_labels = ["myudp"]
        restart_reasons = []
        runner.request_restart = lambda reason="": restart_reasons.append(str(reason))

        payload = Runner.request_overlay_reconnect(runner, target_peer_id="0:0")

        self.assertTrue(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "0:0")
        self.assertEqual(payload["requested"], 1)
        self.assertEqual(payload["transports"], ["myudp"])
        self.assertTrue(payload["reconnect_requested"])
        self.assertTrue(payload["reconnect_supported"])
        self.assertTrue(payload["restart_requested"])
        self.assertFalse(payload["restart_embedded"])
        self.assertEqual(restart_reasons, ["admin_web:/api/reconnect myudp target=0:0"])

    def test_request_overlay_reconnect_myudp_global_falls_back_to_runner_restart(self):
        class _Session:
            def get_overlay_peers_snapshot(self):
                return [{"peer_id": 0}]

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session()]
        runner._session_labels = ["myudp"]
        restart_reasons = []
        runner.request_restart = lambda reason="": restart_reasons.append(str(reason))

        payload = Runner.request_overlay_reconnect(runner)

        self.assertTrue(payload["ok"])
        self.assertIsNone(payload["target_peer_id"])
        self.assertEqual(payload["requested"], 1)
        self.assertEqual(payload["transports"], ["myudp"])
        self.assertEqual(restart_reasons, ["admin_web:/api/reconnect myudp target=all"])

    def test_request_secure_link_rekey_targets_matching_peer_id_only(self):
        class _Session:
            def __init__(self, peer_ids):
                self._peer_ids = peer_ids
                self.requests = 0

            def get_overlay_peers_snapshot(self):
                return [{"peer_id": peer_id} for peer_id in self._peer_ids]

            def request_secure_link_rekey(self):
                self.requests += 1
                return (True, "rekey_started")

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session([1]), _Session([2])]
        runner._session_labels = ["tcp", "ws"]

        payload = Runner.request_secure_link_rekey(runner, target_peer_id="1:2")

        self.assertTrue(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "1:2")
        self.assertEqual(payload["requested"], 1)
        self.assertEqual(payload["skipped"], 0)
        self.assertEqual(runner._sessions[0].requests, 0)
        self.assertEqual(runner._sessions[1].requests, 1)
        self.assertEqual(payload["results"][0]["peer_ids"], ["1:2"])

    def test_request_secure_link_rekey_rejects_unknown_peer_id(self):
        class _Session:
            def get_overlay_peers_snapshot(self):
                return [{"peer_id": 1}]

            def request_secure_link_rekey(self):
                raise AssertionError("should not be called for unknown peer")

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session()]
        runner._session_labels = ["tcp"]

        payload = Runner.request_secure_link_rekey(runner, target_peer_id="0:99")

        self.assertFalse(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "0:99")
        self.assertEqual(payload["requested"], 0)
        self.assertEqual(payload["skipped"], 0)
        self.assertEqual(payload["results"], [])
        self.assertEqual(payload["error"], "unknown peer_id")

    def test_request_secure_link_reload_targets_matching_peer_id_only(self):
        class _Session:
            def __init__(self, peer_ids):
                self._peer_ids = peer_ids
                self.requests = []

            def get_overlay_peers_snapshot(self):
                return [{"peer_id": peer_id} for peer_id in self._peer_ids]

            def request_secure_link_reload(self, *, scope, target_peer_id=None):
                self.requests.append((scope, target_peer_id))
                return {"ok": True, "scope": scope, "dropped": 1}

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session([1]), _Session([2])]
        runner._session_labels = ["tcp", "ws"]

        payload = Runner.request_secure_link_reload(runner, scope="revocation", target_peer_id="1:2")

        self.assertTrue(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "1:2")
        self.assertEqual(payload["requested"], 1)
        self.assertEqual(payload["reloaded"], 1)
        self.assertEqual(payload["dropped"], 1)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(runner._sessions[0].requests, [])
        self.assertEqual(runner._sessions[1].requests, [("revocation", "1:2")])

    def test_request_secure_link_reload_rejects_unknown_peer_id(self):
        class _Session:
            def get_overlay_peers_snapshot(self):
                return [{"peer_id": 1}]

            def request_secure_link_reload(self, *, scope, target_peer_id=None):
                raise AssertionError("should not be called for unknown peer")

        runner = Runner.__new__(Runner)
        runner._sessions = [_Session()]
        runner._session_labels = ["tcp"]

        payload = Runner.request_secure_link_reload(runner, scope="all", target_peer_id="0:99")

        self.assertFalse(payload["ok"])
        self.assertEqual(payload["target_peer_id"], "0:99")
        self.assertEqual(payload["requested"], 0)
        self.assertEqual(payload["reloaded"], 0)
        self.assertEqual(payload["dropped"], 0)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["reason"], "unknown_peer_id")

    def test_parse_overlay_transports_accepts_comma_separated_values(self):
        args = _args(overlay_transport='myudp, tcp,quic,ws')
        self.assertEqual(Runner._parse_overlay_transports(args), ['myudp', 'tcp', 'quic', 'ws'])

    def test_parse_overlay_transports_rejects_multi_transport_clients(self):
        args = _args(overlay_transport='myudp,ws', udp_peer='127.0.0.1')
        with self.assertRaises(ValueError):
            Runner._parse_overlay_transports(args)

    def test_overlay_port_for_uses_transport_port(self):
        args = _args(udp_own_port=9000)
        self.assertEqual(Runner._overlay_port_for(args, 'myudp', 4), 9000)
        self.assertEqual(Runner._overlay_port_for(args, 'tcp', 4), 8081)
        self.assertEqual(Runner._overlay_port_for(args, 'quic', 4), 443)
        self.assertEqual(Runner._overlay_port_for(args, 'ws', 4), 8080)

    def test_build_sessions_from_overlay_uses_per_transport_ports(self):
        args = _args(overlay_transport='myudp,tcp,quic,ws', udp_own_port=7000, tcp_own_port=7000, quic_own_port=7000, ws_own_port=7000)
        seen = []

        def _factory(name):
            def _inner(ns):
                port = ns.udp_own_port if name == 'myudp' else ns.tcp_own_port if name == 'tcp' else ns.quic_own_port if name == 'quic' else ns.ws_own_port
                seen.append((name, port))
                return {'transport': name, 'port': port}
            return _inner

        with mock.patch.object(UdpSession, 'from_args', side_effect=_factory('myudp')), \
             mock.patch.object(TcpStreamSession, 'from_args', side_effect=_factory('tcp')), \
             mock.patch.object(QuicSession, 'from_args', side_effect=_factory('quic')), \
             mock.patch.object(WebSocketSession, 'from_args', side_effect=_factory('ws')):
            sessions = Runner.build_sessions_from_overlay(args)

        self.assertEqual([name for name, _ in sessions], ['myudp', 'tcp', 'quic', 'ws'])
        self.assertEqual(
            [s[1] for s in seen],
            [7000, 7000, 7000, 7000],
        )

    def test_build_sessions_from_overlay_wraps_supported_transports_with_secure_link_psk(self):
        cases = [
            ('myudp', 'udp_peer', UdpSession, '127.0.0.1'),
            ('tcp', 'tcp_peer', TcpStreamSession, '127.0.0.1'),
            ('quic', 'quic_peer', QuicSession, '127.0.0.1'),
            ('ws', 'ws_peer', WebSocketSession, '127.0.0.1'),
        ]
        for overlay_transport, peer_attr, cls, peer_value in cases:
            with self.subTest(overlay_transport=overlay_transport):
                args = _args(
                    overlay_transport=overlay_transport,
                    secure_link=True,
                    secure_link_mode='psk',
                    secure_link_psk='lab-secret',
                    compress_layer=False,
                    **{peer_attr: peer_value},
                )
                with mock.patch.object(cls, 'from_args', return_value=mock.Mock(spec=cls)) as factory:
                    sessions = Runner.build_sessions_from_overlay(args)
                self.assertEqual([name for name, _ in sessions], [overlay_transport])
                top = _below_delivery_fence(sessions[0][1])
                self.assertIsInstance(top, PeerAddressProtocolSession)
                self.assertIsInstance(top._inner, SecureLinkPskSession)
                factory.assert_called_once()

    def test_build_sessions_from_overlay_wraps_all_transports_with_peer_address_protocol_without_secure_link(self):
        cases = [
            ('myudp', 'udp_peer', UdpSession),
            ('tcp', 'tcp_peer', TcpStreamSession),
            ('quic', 'quic_peer', QuicSession),
            ('ws', 'ws_peer', WebSocketSession),
        ]
        for overlay_transport, peer_attr, cls in cases:
            with self.subTest(overlay_transport=overlay_transport):
                args = _args(
                    overlay_transport=overlay_transport,
                    secure_link=False,
                    secure_link_mode='off',
                    compress_layer=False,
                    **{peer_attr: '127.0.0.1'},
                )
                with mock.patch.object(cls, 'from_args', return_value=mock.Mock(spec=cls)):
                    sessions = Runner.build_sessions_from_overlay(args)
                self.assertIsInstance(_below_delivery_fence(sessions[0][1]), PeerAddressProtocolSession)

    def test_build_sessions_from_overlay_wraps_supported_transports_with_secure_link_cert(self):
        cases = [
            ('myudp', 'udp_peer', UdpSession, '127.0.0.1'),
            ('tcp', 'tcp_peer', TcpStreamSession, '127.0.0.1'),
            ('quic', 'quic_peer', QuicSession, '127.0.0.1'),
            ('ws', 'ws_peer', WebSocketSession, '127.0.0.1'),
        ]
        for overlay_transport, peer_attr, cls, peer_value in cases:
            with self.subTest(overlay_transport=overlay_transport):
                args = _args(
                    overlay_transport=overlay_transport,
                    secure_link=True,
                    secure_link_mode='cert',
                    compress_layer=False,
                    secure_link_root_pub=str(FIXTURES / 'root_a_pub.pem'),
                    secure_link_cert_body=str(FIXTURES / 'client_valid_cert_body.json'),
                    secure_link_cert_sig=str(FIXTURES / 'client_valid_cert.sig'),
                    secure_link_private_key=str(FIXTURES / 'client_valid_key.pem'),
                    **{peer_attr: peer_value},
                )
                with mock.patch.object(cls, 'from_args', return_value=mock.Mock(spec=cls)) as factory:
                    sessions = Runner.build_sessions_from_overlay(args)
                self.assertEqual([name for name, _ in sessions], [overlay_transport])
                top = _below_delivery_fence(sessions[0][1])
                self.assertIsInstance(top, PeerAddressProtocolSession)
                self.assertIsInstance(top._inner, SecureLinkPskSession)
                factory.assert_called_once()

    def test_build_sessions_from_overlay_rejects_missing_cert_material(self):
        args = _args(
            overlay_transport='tcp',
            secure_link=True,
            secure_link_mode='cert',
            compress_layer=False,
            tcp_peer='127.0.0.1',
            secure_link_root_pub=str(FIXTURES / 'root_a_pub.pem'),
            secure_link_cert_body='',
            secure_link_cert_sig=str(FIXTURES / 'client_valid_cert.sig'),
            secure_link_private_key=str(FIXTURES / 'client_valid_key.pem'),
        )
        with mock.patch.object(TcpStreamSession, 'from_args', return_value=mock.Mock(spec=TcpStreamSession)):
            with self.assertRaises(ValueError):
                Runner.build_sessions_from_overlay(args)

    def test_build_sessions_from_overlay_wraps_supported_transports_with_compress_layer(self):
        cases = [
            ('myudp', 'udp_peer', UdpSession, '127.0.0.1'),
            ('tcp', 'tcp_peer', TcpStreamSession, '127.0.0.1'),
            ('quic', 'quic_peer', QuicSession, '127.0.0.1'),
            ('ws', 'ws_peer', WebSocketSession, '127.0.0.1'),
        ]
        for overlay_transport, peer_attr, cls, peer_value in cases:
            with self.subTest(overlay_transport=overlay_transport):
                args = _args(
                    overlay_transport=overlay_transport,
                    compress_layer=True,
                    **{peer_attr: peer_value},
                )
                with mock.patch.object(cls, 'from_args', return_value=mock.Mock(spec=cls)) as factory:
                    sessions = Runner.build_sessions_from_overlay(args)
                self.assertEqual([name for name, _ in sessions], [overlay_transport])
                top = _below_delivery_fence(sessions[0][1])
                self.assertIsInstance(top, PeerAddressProtocolSession)
                self.assertIsInstance(top._inner, CompressLayerSession)
                factory.assert_called_once()

    def test_build_sessions_from_overlay_enables_compress_layer_by_default(self):
        args = _args(overlay_transport='tcp', tcp_peer='127.0.0.1')
        with mock.patch.object(TcpStreamSession, 'from_args', return_value=mock.Mock(spec=TcpStreamSession)):
            sessions = Runner.build_sessions_from_overlay(args)
        self.assertEqual([name for name, _ in sessions], ['tcp'])
        top = _below_delivery_fence(sessions[0][1])
        self.assertIsInstance(top, PeerAddressProtocolSession)
        self.assertIsInstance(top._inner, CompressLayerSession)

    def test_build_sessions_from_overlay_keeps_passive_compress_decoder_on_listener(self):
        args = _args(overlay_transport='tcp', tcp_peer=None, compress_layer=False)
        with mock.patch.object(TcpStreamSession, 'from_args', return_value=mock.Mock(spec=TcpStreamSession)):
            sessions = Runner.build_sessions_from_overlay(args)
        self.assertEqual([name for name, _ in sessions], ['tcp'])
        top = _below_delivery_fence(sessions[0][1])
        self.assertIsInstance(top, PeerAddressProtocolSession)
        self.assertIsInstance(top._inner, CompressLayerSession)
        self.assertFalse(top._inner.get_compress_layer_status_snapshot()["enabled"])

    def test_build_sessions_from_overlay_wraps_peer_address_above_compress_and_secure_link(self):
        args = _args(
            overlay_transport='tcp',
            secure_link=True,
            secure_link_mode='psk',
            secure_link_psk='lab-secret',
            compress_layer=True,
            tcp_peer='127.0.0.1',
        )
        with mock.patch.object(TcpStreamSession, 'from_args', return_value=mock.Mock(spec=TcpStreamSession)):
            sessions = Runner.build_sessions_from_overlay(args)
        self.assertEqual([name for name, _ in sessions], ['tcp'])
        top = _below_delivery_fence(sessions[0][1])
        self.assertIsInstance(top, PeerAddressProtocolSession)
        self.assertIsInstance(top._inner, CompressLayerSession)
        self.assertIsInstance(top._inner._inner, SecureLinkPskSession)

    def test_build_sessions_from_overlay_wraps_myudp_with_delivery_fence(self):
        args = _args(overlay_transport='myudp', compress_layer=False, udp_peer='127.0.0.1')
        with mock.patch.object(UdpSession, 'from_args', return_value=mock.Mock(spec=UdpSession)):
            sessions = Runner.build_sessions_from_overlay(args)

        self.assertIsInstance(sessions[0][1], DeliveryFenceSession)


if __name__ == '__main__':
    unittest.main()
