import argparse
import asyncio
import time
import types
import unittest
from unittest.mock import patch

from obstacle_bridge.bridge import ChannelMux, ProcessSharedTunRegistry, Runner, SessionMetrics, TcpStreamSession, QuicSession, UdpSession, WebSocketSession


def _peer_endpoint(host: str, port: int) -> dict:
    return {"host": host, "port": port}


class _FakeSession:
    def is_connected(self):
        return False

    def set_on_app_payload(self, _cb):
        pass

    def set_on_peer_disconnect(self, _cb):
        pass


class _FakeDatagramTransport:
    def __init__(self, sockname, peername=None):
        self._sockname = sockname
        self._peername = peername

    def get_extra_info(self, key):
        if key == "sockname":
            return self._sockname
        if key == "peername":
            return self._peername
        return None

    def close(self):
        pass


class _FakeSocket:
    def __init__(self, sockname):
        self._sockname = sockname

    def getsockname(self):
        return self._sockname


class _FakeTcpServer:
    def __init__(self, sockets):
        self.sockets = sockets


class _FakeWriterTransport:
    def __init__(self, sockname, peername):
        self._sockname = sockname
        self._peername = peername

    def get_extra_info(self, key):
        if key == "sockname":
            return self._sockname
        if key == "peername":
            return self._peername
        return None


class _FakeWriter:
    def __init__(self, sockname, peername):
        self.transport = _FakeWriterTransport(sockname, peername)


class ChannelMuxSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.loop = asyncio.new_event_loop()
        self.mux = ChannelMux(_FakeSession(), self.loop)
        self.udp_spec = ChannelMux.ServiceSpec(1, "udp", "0.0.0.0", 1111, "udp", "192.0.2.10", 9991, name="lab-udp")
        self.tcp_spec = ChannelMux.ServiceSpec(2, "tcp", "0.0.0.0", 2222, "tcp", "192.0.2.20", 9992, name="lab-tcp")
        self.tun_spec = ChannelMux.ServiceSpec(3, "tun", "obtun0", 1400, "tun", "obtun1", 1400, name="lab-tun")
        self.udp_key = ("local", 0, 1)
        self.tcp_key = ("local", 0, 2)
        self.tun_key = ("local", 0, 3)
        self.mux._local_services[self.udp_key] = self.udp_spec
        self.mux._local_services[self.tcp_key] = self.tcp_spec
        self.mux._local_services[self.tun_key] = self.tun_spec

    def tearDown(self):
        self.loop.close()

    def test_snapshot_counts_listeners_when_no_clients_connected(self):
        self.mux._svc_udp_servers[self.udp_key] = _FakeDatagramTransport(("0.0.0.0", 1111))
        self.mux._svc_tcp_servers[self.tcp_key] = _FakeTcpServer([_FakeSocket(("0.0.0.0", 2222))])

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["counts"]["udp"], 0)
        self.assertEqual(snap["counts"]["tcp"], 0)
        self.assertEqual(snap["counts"]["udp_listening"], 1)
        self.assertEqual(snap["counts"]["tcp_listening"], 1)

        udp_listener = [row for row in snap["udp"] if row.get("state") == "listening"]
        tcp_listener = [row for row in snap["tcp"] if row.get("state") == "listening"]
        self.assertEqual(len(udp_listener), 1)
        self.assertEqual(len(tcp_listener), 1)
        self.assertIsNone(udp_listener[0]["chan_id"])
        self.assertIsNone(tcp_listener[0]["chan_id"])
        self.assertEqual(udp_listener[0]["service_name"], "lab-udp")
        self.assertEqual(tcp_listener[0]["service_name"], "lab-tcp")

    def test_snapshot_exposes_requested_remote_servers_as_client_listeners(self):
        remote_udp = ChannelMux.ServiceSpec(
            4,
            "udp",
            "0.0.0.0",
            4444,
            "udp",
            "10.20.30.40",
            16666,
            name="remote-udp",
        )
        remote_tcp = ChannelMux.ServiceSpec(
            5,
            "tcp",
            "0.0.0.0",
            5555,
            "tcp",
            "10.20.30.50",
            18090,
            name="remote-tcp",
        )
        self.mux._overlay_connected = True
        self.mux._accepting_enabled = True
        self.mux._remote_services_requested = [remote_udp, remote_tcp]

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["counts"]["udp"], 0)
        self.assertEqual(snap["counts"]["tcp"], 0)
        self.assertEqual(snap["counts"]["udp_listening"], 1)
        self.assertEqual(snap["counts"]["tcp_listening"], 1)

        udp_listener = next(row for row in snap["udp"] if row.get("service_name") == "remote-udp")
        tcp_listener = next(row for row in snap["tcp"] if row.get("service_name") == "remote-tcp")
        self.assertEqual(udp_listener["role"], "client")
        self.assertEqual(tcp_listener["role"], "client")
        self.assertEqual(udp_listener["state"], "listening")
        self.assertEqual(tcp_listener["state"], "listening")
        self.assertEqual(udp_listener["local_port"], 4444)
        self.assertEqual(tcp_listener["local_port"], 5555)
        self.assertEqual(udp_listener["remote_destination"], {"host": "10.20.30.40", "port": 16666})
        self.assertEqual(tcp_listener["remote_destination"], {"host": "10.20.30.50", "port": 18090})

    def test_snapshot_hides_requested_remote_servers_when_overlay_disconnected(self):
        self.mux._overlay_connected = False
        self.mux._accepting_enabled = False
        self.mux._remote_services_requested = [
            ChannelMux.ServiceSpec(4, "tcp", "0.0.0.0", 5555, "tcp", "10.20.30.50", 18090, name="remote-tcp"),
        ]

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["tcp"], [])
        self.assertEqual(snap["counts"]["tcp_listening"], 0)

    def test_snapshot_counts_idle_tun_interface_as_listening_not_open(self):
        self.mux._svc_tun_devices[self.tun_key] = ChannelMux.TunDevice(
            fd=-1,
            ifname="obtun0",
            mtu=1400,
            service_key=self.tun_key,
        )

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["counts"]["tun"], 0)
        self.assertEqual(snap["counts"]["tun_listening"], 1)
        self.assertEqual(len(snap["tun"]), 1)
        row = snap["tun"][0]
        self.assertEqual(row["state"], "listening")
        self.assertIsNone(row["chan_id"])
        self.assertEqual(row["service_name"], "lab-tun")
        self.assertEqual(row["local"]["ifname"], "obtun0")
        self.assertEqual(row["remote_destination"]["ifname"], "obtun1")
        self.assertIsNone(row["shared_tun_ownership"])

    def test_snapshot_counts_active_tun_channel_as_open(self):
        dev = ChannelMux.TunDevice(fd=-1, ifname="obtun0", mtu=1400, service_key=self.tun_key)
        dev.chan_id = 301
        self.mux._svc_tun_devices[self.tun_key] = dev
        self.mux._tun_by_chan[301] = dev
        ctr = self.mux._ctr(ChannelMux.Proto.TUN, 301)
        ctr.msgs_in = 2
        ctr.msgs_out = 3
        ctr.bytes_in = 100
        ctr.bytes_out = 200

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["counts"]["tun"], 1)
        self.assertEqual(snap["counts"]["tun_listening"], 0)
        self.assertEqual(len(snap["tun"]), 1)
        row = snap["tun"][0]
        self.assertEqual(row["state"], "connected")
        self.assertEqual(row["chan_id"], 301)
        self.assertEqual(row["service_name"], "lab-tun")
        self.assertEqual(row["stats"]["rx_msgs"], 3)
        self.assertEqual(row["stats"]["tx_msgs"], 2)
        self.assertIsNone(row["shared_tun_ownership"])

    def test_snapshot_exposes_shared_tun_ownership_and_active_binding(self):
        self.tun_spec = ChannelMux.ServiceSpec(
            3,
            "tun",
            "obtun0",
            1400,
            "tun",
            "obtun1",
            1400,
            name="lab-tun",
            options={
                "shared_tun_ownership": {
                    "mode": "server_shared",
                    "peers": [
                        {"peer_ref": "linux-client", "ipv4": ["192.168.107.2"], "ipv6": ["fd20:107::2"]},
                        {"peer_ref": "ios-client", "ipv4": ["192.168.107.4"], "ipv6": ["fd20:107::4"]},
                    ],
                }
            },
        )
        self.mux._local_services[self.tun_key] = self.tun_spec
        self.mux._install_shared_tun_ownership_for_service(self.tun_key, self.tun_spec)
        dev = ChannelMux.TunDevice(fd=-1, ifname="obtun0", mtu=1400, service_key=self.tun_key)
        self.mux._svc_tun_devices[self.tun_key] = dev
        self.mux._chan_owner_peer_id[301] = 7
        self.mux._shared_tun_peer_ref_by_peer[(self.tun_key, 7)] = "linux-client"
        self.mux._shared_tun_peer_id_by_ref[(self.tun_key, "linux-client")] = 7
        with patch.object(self.mux, "_register_tun_reader"):
            self.mux._bind_tun_channel(301, dev)
        peer_packet = bytes.fromhex("450000140000000040010000c0a86b02c0a86b01")
        reply_packet = bytes.fromhex("450000140000000040010000c0a86b01c0a86b02")
        self.mux._record_shared_tun_peer_traffic(self.tun_key, 7, 301, peer_packet, direction="rx")
        self.mux._record_shared_tun_peer_traffic(self.tun_key, 7, 301, reply_packet, direction="tx")

        snap = self.mux.snapshot_connections()

        row = snap["tun"][0]
        self.assertEqual(
            row["shared_tun_ownership"],
            {
                "mode": "server_shared",
                "peer_count": 2,
                "address_count": 4,
                "peer_refs": ["linux-client", "ios-client"],
                "peers": [
                    {
                        "peer_ref": "linux-client",
                        "ipv4": ["192.168.107.2"],
                        "ipv6": ["fd20:107::2"],
                        "address_count": 2,
                    },
                    {
                        "peer_ref": "ios-client",
                        "ipv4": ["192.168.107.4"],
                        "ipv6": ["fd20:107::4"],
                        "address_count": 2,
                    },
                ],
                "owner_by_ipv4": {
                    "192.168.107.2": "linux-client",
                    "192.168.107.4": "ios-client",
                },
                "owner_by_ipv6": {
                    "fd20:107::2": "linux-client",
                    "fd20:107::4": "ios-client",
                },
                "local_virtual_peers": [],
                "active_peer_bindings": [
                    {
                        "peer_id": 7,
                        "peer_ref": "linux-client",
                        "preferred_chan_id": 301,
                        "bound_chan_ids": [301],
                        "ipv4": ["192.168.107.2"],
                        "ipv6": ["fd20:107::2"],
                        "address_count": 2,
                        "local_virtual": False,
                        "rx_packets": 1,
                        "rx_bytes": 20,
                        "tx_packets": 1,
                        "tx_bytes": 20,
                        "learned_ipv4": ["192.168.107.2"],
                        "learned_ipv6": [],
                        "throttle_prev_window_bytes": 0,
                        "throttle_curr_window_bytes": 0,
                        "throttle_drop_count": 0,
                    }
                ],
                "throttle_scopes": [],
                "drop_counters": {
                    "total": 0,
                    "by_reason": {},
                },
                "recent_drops": [],
            },
        )

    def test_shared_tun_binding_traffic_is_mirrored_to_each_process_holder(self):
        self.tun_spec = ChannelMux.ServiceSpec(
            3,
            "tun",
            "obtun0",
            1400,
            "tun",
            "obtun1",
            1400,
            options={
                "shared_tun_ownership": {
                    "mode": "server_shared",
                    "peers": [{"peer_ref": "linux-client", "ipv4": ["192.168.107.2"]}],
                }
            },
        )
        reader_loop = asyncio.new_event_loop()
        reader_mux = ChannelMux(_FakeSession(), reader_loop)
        registry = ProcessSharedTunRegistry()
        dev = ChannelMux.TunDevice(fd=-1, ifname="obtun0", mtu=1400, service_key=self.tun_key)
        try:
            for mux in (self.mux, reader_mux):
                mux._local_services[self.tun_key] = self.tun_spec
                mux._install_shared_tun_ownership_for_service(self.tun_key, self.tun_spec)
                mux._process_shared_tun_registry = registry
            registry.register(reader_mux, self.tun_key, dev)
            registry.attach_existing(self.mux, "obtun0", 1400)

            packet = bytes.fromhex("450000140000000040010000c0a86b01c0a86b02")
            reader_mux._record_shared_tun_peer_traffic_for_device(dev, 7, 301, packet, direction="tx")
            self.mux._record_shared_tun_peer_traffic_for_device(dev, 7, 301, packet, direction="rx")

            for mux in (self.mux, reader_mux):
                binding = mux._shared_tun_runtime_by_peer[(self.tun_key, 7)]
                self.assertEqual((binding["rx_packets"], binding["tx_packets"]), (1, 1))
                self.assertEqual((binding["rx_bytes"], binding["tx_bytes"]), (20, 20))
        finally:
            reader_loop.close()

    def test_snapshot_collapses_tun_channel_aliases_into_one_logical_connection(self):
        dev = ChannelMux.TunDevice(fd=-1, ifname="obtun0", mtu=1400, service_key=self.tun_key)
        dev.chan_id = 302
        self.mux._svc_tun_devices[self.tun_key] = dev
        self.mux._tun_by_chan[302] = dev
        self.mux._tun_by_chan[301] = dev
        ctr_a = self.mux._ctr(ChannelMux.Proto.TUN, 302)
        ctr_a.msgs_in = 2
        ctr_a.bytes_in = 100
        ctr_b = self.mux._ctr(ChannelMux.Proto.TUN, 301)
        ctr_b.msgs_out = 3
        ctr_b.bytes_out = 200

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["counts"]["tun"], 1)
        self.assertEqual(len(snap["tun"]), 1)
        row = snap["tun"][0]
        self.assertEqual(row["chan_id"], 302)
        self.assertEqual(row["channel_aliases"], [301, 302])
        self.assertEqual(row["stats"]["rx_msgs"], 3)
        self.assertEqual(row["stats"]["tx_msgs"], 2)
        self.assertEqual(row["stats"]["rx_bytes"], 200)
        self.assertEqual(row["stats"]["tx_bytes"], 100)
        self.assertEqual(self.mux.tun_open_count(), 1)

    def test_snapshot_mixed_listeners_and_active_connections(self):
        self.mux._svc_udp_servers[self.udp_key] = _FakeDatagramTransport(("0.0.0.0", 1111))
        self.mux._svc_tcp_servers[self.tcp_key] = _FakeTcpServer([_FakeSocket(("0.0.0.0", 2222))])

        self.mux._udp_by_chan[101] = (self.udp_key, ("10.10.10.10", 40001))
        self.mux._tcp_by_chan[201] = (2, _FakeWriter(("0.0.0.0", 2222), ("10.10.10.20", 40002)))
        self.mux._tcp_role_by_chan[201] = "server"

        snap = self.mux.snapshot_connections()

        self.assertEqual(snap["counts"]["udp"], 1)
        self.assertEqual(snap["counts"]["tcp"], 1)
        udp_connected = [row for row in snap["udp"] if row.get("state") == "connected"]
        tcp_connected = [row for row in snap["tcp"] if row.get("state") == "connected"]
        self.assertEqual(udp_connected[0]["service_name"], "lab-udp")
        self.assertEqual(tcp_connected[0]["service_name"], "lab-tcp")
        self.assertEqual(snap["counts"]["udp_listening"], 1)
        self.assertEqual(snap["counts"]["tcp_listening"], 1)
        self.assertIn("connected", {row.get("state") for row in snap["udp"]})
        self.assertIn("connected", {row.get("state") for row in snap["tcp"]})

    def test_udp_and_tcp_rows_expose_directional_idle_durations_without_timestamps(self):
        self.mux._udp_by_chan[101] = (self.udp_key, ("10.10.10.10", 40001))
        self.mux._tcp_by_chan[201] = (2, _FakeWriter(("0.0.0.0", 2222), ("10.10.10.20", 40002)))
        self.mux._tcp_role_by_chan[201] = "server"
        now_ns = time.monotonic_ns()
        udp_ctr = self.mux._ctr(ChannelMux.Proto.UDP, 101)
        udp_ctr.last_rx_activity_ns = now_ns - 2_000_000_000
        udp_ctr.last_tx_activity_ns = now_ns - 1_000_000_000
        tcp_ctr = self.mux._ctr(ChannelMux.Proto.TCP, 201)
        tcp_ctr.last_rx_activity_ns = now_ns - 3_000_000_000
        tcp_ctr.last_tx_activity_ns = now_ns - 500_000_000

        snap = self.mux.snapshot_connections()
        udp_stats = next(row for row in snap["udp"] if row.get("chan_id") == 101)["stats"]
        tcp_stats = next(row for row in snap["tcp"] if row.get("chan_id") == 201)["stats"]

        self.assertGreaterEqual(udp_stats["rx_idle_seconds"], 1.9)
        self.assertGreaterEqual(udp_stats["tx_idle_seconds"], 0.9)
        self.assertGreaterEqual(tcp_stats["rx_idle_seconds"], 2.9)
        self.assertGreaterEqual(tcp_stats["tx_idle_seconds"], 0.4)
        self.assertNotIn("last_rx_activity_ns", udp_stats)
        self.assertNotIn("last_tx_activity_ns", tcp_stats)

    def test_snapshot_uses_peer_service_spec_when_peer_svc_id_collides_with_local(self):
        local_shared_tun = ChannelMux.ServiceSpec(
            1,
            "tun",
            "obtun0",
            1600,
            "tun",
            "obtun0",
            1600,
            name="Shared TUN server",
        )
        peer_webadmin = ChannelMux.ServiceSpec(
            1,
            "tcp",
            "0.0.0.0",
            13081,
            "tcp",
            "127.0.0.1",
            18090,
            name="WebAdmin iphone",
        )
        peer_key = ("peer", 13, 1)
        self.mux._local_services[("local", 0, 1)] = local_shared_tun
        self.mux._peer_installed_services[peer_key] = peer_webadmin
        self.mux._svc_tcp_servers[peer_key] = _FakeTcpServer([_FakeSocket(("0.0.0.0", 13081))])
        self.mux._tcp_by_chan[134] = (1, _FakeWriter(("198.51.100.5", 13081), ("39.144.43.105", 23428)))
        self.mux._tcp_role_by_chan[134] = "server"
        self.mux._chan_owner_peer_id[134] = 13

        snap = self.mux.snapshot_connections()

        connected = next(row for row in snap["tcp"] if row.get("chan_id") == 134)
        listener = next(row for row in snap["tcp"] if row.get("state") == "listening" and row.get("svc_owner_peer_id") == 13)
        self.assertEqual(connected["service_name"], "WebAdmin iphone")
        self.assertEqual(connected["remote_destination"], {"host": "127.0.0.1", "port": 18090})
        self.assertEqual(listener["service_name"], "WebAdmin iphone")
        self.assertEqual(listener["remote_destination"], {"host": "127.0.0.1", "port": 18090})

    def test_snapshot_active_udp_connection_includes_throttle_summary(self):
        self.mux._svc_udp_servers[self.udp_key] = _FakeDatagramTransport(("0.0.0.0", 1111))
        self.mux._udp_by_chan[101] = (self.udp_key, ("10.10.10.10", 40001))
        self.mux._local_ingress_throttle_snapshot_for_scope = lambda scope_key, now_ns=None: {  # type: ignore[method-assign]
            "applicable": True,
            "active": True,
            "stalled": False,
            "backpressure_active": True,
            "disabled": False,
            "budget_bytes": 2048,
            "used_bytes": 1536,
            "remaining_bytes": 512,
            "aggregate": {
                "scope_id": "aggregate",
                "budget_bytes": 2048,
                "used_bytes": 1536,
                "remaining_bytes": 512,
                "prev_window_bytes": 2048,
                "throttle_drop_count": 1,
            },
            "scope": {
                "scope_id": "udp:101",
                "budget_bytes": 2048,
                "used_bytes": 1536,
                "remaining_bytes": 512,
                "prev_window_bytes": 2048,
                "throttle_drop_count": 1,
            },
        }

        snap = self.mux.snapshot_connections()

        row = next(row for row in snap["udp"] if row.get("state") == "connected")
        self.assertTrue(row["throttle"]["applicable"])
        self.assertTrue(row["throttle"]["active"])
        self.assertEqual(row["throttle"]["remaining_bytes"], 512)

    def test_closed_channel_stats_are_archived_by_owner_peer(self):
        self.mux._chan_owner_peer_id[201] = 7
        ctr = self.mux._ctr(ChannelMux.Proto.TCP, 201)
        ctr.msgs_in = 2
        ctr.msgs_out = 3
        ctr.bytes_in = 123
        ctr.bytes_out = 456

        self.mux._finalize_channel_stats(201, ChannelMux.Proto.TCP)

        totals = self.mux.snapshot_peer_payload_totals()
        self.assertEqual(totals[7]["rx_msgs"], 2)
        self.assertEqual(totals[7]["tx_msgs"], 3)
        self.assertEqual(totals[7]["rx_bytes"], 123)
        self.assertEqual(totals[7]["tx_bytes"], 456)
        self.assertNotIn((201, ChannelMux.Proto.TCP), self.mux._chan_stats)

    def test_live_channel_ownership_is_exposed_by_peer(self):
        self.mux._chan_owner_peer_id[201] = 7
        self.mux._chan_owner_peer_id[203] = 7
        self.mux._chan_owner_peer_id[205] = 9

        self.assertEqual(
            self.mux.snapshot_peer_owned_channels(),
            {7: {201, 203}, 9: {205}},
        )


class _PeerSession:
    def __init__(self):
        self._metrics = SessionMetrics()

    def get_metrics(self):
        return self._metrics

    def is_connected(self):
        return True

    def get_overlay_peers_snapshot(self):
        return [
            {
                "peer_id": 7,
                "connected": True,
                "peer": "198.51.100.7:4433",
                "mux_chans": [101],
            }
        ]


class _MuxWithListeners:
    def snapshot_connections(self):
        return {
            "udp": [
                {
                    "protocol": "udp",
                    "state": "listening",
                    "chan_id": None,
                    "stats": {"rx_bytes": 0, "tx_bytes": 0},
                },
                {
                    "protocol": "udp",
                    "state": "connected",
                    "chan_id": 101,
                    "stats": {"rx_bytes": 1234, "tx_bytes": 4321},
                },
            ],
            "tcp": [
                {
                    "protocol": "tcp",
                    "state": "listening",
                    "chan_id": None,
                    "stats": {"rx_bytes": 0, "tx_bytes": 0},
                }
            ],
            "counts": {"udp": 1, "tcp": 0, "udp_listening": 1, "tcp_listening": 1},
        }


class _MuxWithMutableTun:
    def __init__(self):
        self.rx_bytes = 100
        self.tx_bytes = 200

    def snapshot_connections(self):
        return {
            "udp": [],
            "tcp": [],
            "tun": [
                {
                    "protocol": "tun",
                    "state": "connected",
                    "chan_id": 101,
                    "stats": {"rx_bytes": self.rx_bytes, "tx_bytes": self.tx_bytes},
                }
            ],
            "counts": {"udp": 0, "tcp": 0, "tun": 1, "udp_listening": 0, "tcp_listening": 0},
        }


class _MuxWithOpenCounts:
    def __init__(self, udp=0, tcp=0, tun=0):
        self.udp = udp
        self.tcp = tcp
        self.tun = tun

    def udp_open_count(self):
        return self.udp

    def tcp_open_count(self):
        return self.tcp

    def tun_open_count(self):
        return self.tun


class _MuxWithArchivedPeerTotals:
    def snapshot_connections(self):
        return {
            "udp": [],
            "tcp": [
                {
                    "protocol": "tcp",
                    "state": "connected",
                    "chan_id": 101,
                    "stats": {"rx_bytes": 10, "tx_bytes": 20},
                }
            ],
            "tun": [],
            "counts": {"udp": 0, "tcp": 1, "tun": 0, "udp_listening": 0, "tcp_listening": 0},
        }

    def snapshot_peer_payload_totals(self):
        return {
            7: {
                "rx_msgs": 2,
                "tx_msgs": 2,
                "rx_bytes": 300,
                "tx_bytes": 400,
            }
        }

    def snapshot_peer_owned_channels(self):
        return {7: {101}}


class RunnerPeerSnapshotTests(unittest.TestCase):
    def test_myudp_stats_expose_stream_batch_budget_and_diagnostics(self):
        class _Inner:
            stats_hist = {"confirmed_total": 3, "once": 2, "twice": 1}
            batch_datagrams_sent = 2
            batch_chunks_sent = 3
            batch_datagrams_received = 1
            batch_chunks_received = 2
            batch_stream_bytes_sent = 128
            batch_stream_bytes_received = 64
            retransmitted_chunks = 1
            malformed_batches = 0
            stream_decode_errors = 1

            def waiting_count(self):
                return 4

            def _queued_stream_bytes(self):
                return 32

            def stream_queue_age_ms(self):
                return 1.5

        class _Session:
            inner_session = _Inner()

            def get_transport_budget_snapshot(self):
                return {
                    "stream_record_limit": 65535,
                    "chunk_payload_limit": 1425,
                    "batch_payload_limit": 1433,
                }

        stats = Runner(argparse.Namespace(no_dashboard=True, overlay_transport="myudp"))._session_retransmit_stats(_Session())

        self.assertEqual(stats["batch_chunks_sent"], 3)
        self.assertEqual(stats["batch_stream_bytes_received"], 64)
        self.assertEqual(stats["stream_decode_errors"], 1)
        self.assertEqual(stats["budget"]["stream_record_limit"], 65535)

    def test_peer_open_connections_excludes_idle_listeners(self):
        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        runner._sessions = [_PeerSession()]
        runner._muxes = [_MuxWithListeners()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        self.assertEqual(len(out["peers"]), 1)
        peer = out["peers"][0]
        self.assertEqual(peer["open_connections"]["udp"], 1)
        self.assertEqual(peer["open_connections"]["tcp"], 0)
        self.assertEqual(peer["traffic"]["rx_bytes"], 1234)
        self.assertEqual(peer["traffic"]["tx_bytes"], 4321)

    def test_peer_snapshot_includes_archived_closed_channel_payload_totals(self):
        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        runner._sessions = [_PeerSession()]
        runner._muxes = [_MuxWithArchivedPeerTotals()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        peer = out["peers"][0]

        self.assertEqual(peer["open_connections"]["tcp"], 1)
        self.assertEqual(peer["traffic"]["rx_bytes"], 310)
        self.assertEqual(peer["traffic"]["tx_bytes"], 420)

    def test_listener_peer_uses_mux_ownership_when_fence_hides_transport_channels(self):
        class _FencedListenerSession:
            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return [
                    {"peer_id": -1, "connected": False, "listening": True, "mux_chans": []},
                    {"peer_id": 7, "connected": True, "state": "connected", "mux_chans": []},
                ]

        runner = Runner(argparse.Namespace(no_dashboard=True, overlay_transport="myudp"))
        runner._sessions = [_FencedListenerSession()]
        runner._muxes = [_MuxWithArchivedPeerTotals()]
        runner._session_labels = ["myudp"]

        peer = next(row for row in runner.get_peer_connections_snapshot()["peers"] if row["id"] == "0:7")
        self.assertEqual(peer["open_connections"]["tcp"], 1)
        self.assertEqual(peer["traffic"]["rx_bytes"], 310)
        self.assertEqual(peer["traffic"]["tx_bytes"], 420)

    def test_peer_snapshot_includes_tun_payload_and_rates(self):
        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        mux = _MuxWithMutableTun()
        runner._sessions = [_PeerSession()]
        runner._muxes = [mux]
        runner._session_labels = ["myudp"]

        first = runner.get_peer_connections_snapshot()["peers"][0]
        self.assertEqual(first["open_connections"]["tun"], 1)
        self.assertEqual(first["traffic"]["rx_bytes"], 100)
        self.assertEqual(first["traffic"]["tx_bytes"], 200)
        self.assertEqual(first["traffic"]["rx_bytes_per_sec"], 0.0)
        self.assertEqual(first["traffic"]["tx_bytes_per_sec"], 0.0)

        mux.rx_bytes = 612
        mux.tx_bytes = 712
        second = runner.get_peer_connections_snapshot()["peers"][0]
        self.assertEqual(second["traffic"]["rx_bytes"], 612)
        self.assertEqual(second["traffic"]["tx_bytes"], 712)
        self.assertGreater(second["traffic"]["rx_bytes_per_sec"], 0.0)
        self.assertGreater(second["traffic"]["tx_bytes_per_sec"], 0.0)

    def test_client_peer_keeps_local_tun_when_ownership_ledger_only_has_tcp(self):
        class _ClientMux:
            def snapshot_connections(self):
                return {
                    "udp": [],
                    "tcp": [{"protocol": "tcp", "state": "connected", "chan_id": 101, "stats": {}}],
                    "tun": [{"protocol": "tun", "state": "connected", "chan_id": 102, "stats": {}}],
                    "counts": {"udp": 0, "tcp": 1, "tun": 1},
                }

            def snapshot_peer_owned_channels(self):
                return {7: {101}}

        runner = Runner(argparse.Namespace(no_dashboard=True, overlay_transport="myudp"))
        runner._sessions = [_PeerSession()]
        runner._muxes = [_ClientMux()]
        runner._session_labels = ["myudp"]

        peer = runner.get_peer_connections_snapshot()["peers"][0]
        self.assertEqual(peer["open_connections"], {"udp": 0, "tcp": 1, "tun": 1})

    def test_listener_peer_without_mux_channel_does_not_claim_unowned_tun(self):
        class _ListenerSession:
            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return [
                    {"peer_id": -1, "connected": False, "listening": True, "mux_chans": []},
                    {"peer_id": 1, "connected": True, "state": "connected", "mux_chans": []},
                ]

        runner = Runner(argparse.Namespace(no_dashboard=True, overlay_transport="ws"))
        runner._sessions = [_ListenerSession()]
        runner._muxes = [_MuxWithMutableTun()]
        runner._session_labels = ["ws"]

        peer = next(row for row in runner.get_peer_connections_snapshot()["peers"] if row["id"] == "0:1")

        self.assertEqual(peer["open_connections"]["tun"], 0)

    def test_listener_snapshot_includes_myudp_listener_row(self):
        class _ListenerSession:
            def __init__(self):
                self._metrics = SessionMetrics()

            def get_metrics(self):
                return self._metrics

            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return [
                    {
                        "peer_id": -1,
                        "connected": False,
                        "peer": None,
                        "mux_chans": [],
                        "rtt_est_ms": None,
                        "listening": True,
                    },
                    {
                        "peer_id": 7,
                        "connected": True,
                        "peer": "198.51.100.7:4433",
                        "mux_chans": [101],
                        "secure_link": {
                            "enabled": True,
                            "mode": "psk",
                            "state": "authenticated",
                            "authenticated": True,
                            "session_id": 77,
                            "connected_since_unix_ts": 1700000000.0,
                            "failure_reason": None,
                            "transport": "myudp",
                        },
                    },
                ]

        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        runner._sessions = [_ListenerSession()]
        runner._muxes = [_MuxWithListeners()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        self.assertEqual(len(out["peers"]), 2)
        listener = next(p for p in out["peers"] if p["id"] == "0:-1")
        peer = next(p for p in out["peers"] if p["id"] == "0:7")

        self.assertFalse(listener["connected"])
        self.assertIsNone(listener["peer"])
        self.assertEqual(listener["open_connections"]["udp"], 0)
        self.assertEqual(listener["open_connections"]["tcp"], 0)
        self.assertEqual(listener["secure_link"]["state"], "disabled")

        self.assertTrue(peer["connected"])
        self.assertEqual(peer["open_connections"]["udp"], 1)
        self.assertEqual(peer["traffic"]["rx_bytes"], 1234)
        self.assertEqual(peer["traffic"]["tx_bytes"], 4321)
        self.assertEqual(peer["secure_link"]["state"], "authenticated")
        self.assertTrue(peer["secure_link"]["authenticated"])
        self.assertEqual(peer["secure_link"]["connected_since_unix_ts"], 1700000000.0)
        self.assertEqual(peer["connected_since_unix_ts"], 1700000000.0)

    def test_connected_peer_snapshot_exposes_transport_connected_since_without_secure_link(self):
        class _PlainSession:
            def __init__(self):
                self._metrics = SessionMetrics(
                    rtt_est_ms=42.0,
                    transmit_delay_sample_ms=11.0,
                    transmit_delay_est_ms=12.0,
                    inflight=3,
                )
                self.last_peer_id = None

            def get_metrics(self):
                return self._metrics

            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return [
                    {
                        "peer_id": 7,
                        "connected": True,
                        "state": "connected",
                        "peer": "198.51.100.7:4433",
                        "mux_chans": [101],
                    }
                ]

            def get_transport_connected_since_unix_ts(self, peer_id=None):
                self.last_peer_id = peer_id
                return 1700000000.0

        class _MuxWithOnePeer:
            def snapshot_connections(self):
                return {
                    "udp": [
                        {
                            "chan_id": 101,
                            "state": "connected",
                            "stats": {"rx_bytes": 12, "tx_bytes": 34},
                        }
                    ],
                    "tcp": [],
                    "tun": [],
                    "counts": {
                        "udp": 1,
                        "tcp": 0,
                        "tun": 0,
                        "udp_listening": 0,
                        "tcp_listening": 0,
                        "tun_listening": 0,
                    },
                }

        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        session = _PlainSession()
        runner = Runner(args)
        runner._sessions = [session]
        runner._muxes = [_MuxWithOnePeer()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        peer = out["peers"][0]

        self.assertEqual(peer["connected_since_unix_ts"], 1700000000.0)
        self.assertEqual(session.last_peer_id, 7)

    def test_listener_snapshot_shows_invalid_myudp_sender_as_connecting_peer(self):
        class _EmptyMux:
            def snapshot_connections(self):
                return {
                    "udp": [],
                    "tcp": [],
                    "counts": {"udp": 0, "tcp": 0, "udp_listening": 0, "tcp_listening": 0},
                }

        args = argparse.Namespace(
            no_dashboard=True,
            overlay_transport="myudp",
            max_inflight=32,
            udp_bind="0.0.0.0",
            udp_own_port=4443,
            udp_peer=None,
            udp_peer_port=4433,
            udp_peer_resolve_family="prefer-ipv6",
        )
        session = UdpSession(args)
        session._listener_mode = True
        session._transport = _FakeDatagramTransport(("0.0.0.0", 4443))

        session._dispatch_listener_datagram(b"port-scan-junk", ("198.51.100.5", 50227))

        overlay_rows = session.get_overlay_peers_snapshot()
        self.assertEqual(len(overlay_rows), 2)
        peer_row = next(row for row in overlay_rows if row["peer_id"] != -1)
        self.assertFalse(peer_row["connected"])
        self.assertEqual(peer_row["peer"], _peer_endpoint("198.51.100.5", 50227))
        self.assertIsNotNone(peer_row["last_incoming_age_seconds"])
        self.assertGreaterEqual(peer_row["last_incoming_age_seconds"], 0)

        ctx = session._server_peers[peer_row["peer_id"]]
        self.assertFalse(ctx["connected"])
        self.assertEqual(ctx["peer_proto"].unidentified_frames, 1)

        runner = Runner(args)
        runner._sessions = [session]
        runner._muxes = [_EmptyMux()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        self.assertEqual(len(out["peers"]), 2)
        peer = next(p for p in out["peers"] if p["id"] != "0:-1")
        self.assertEqual(peer["id"], f"0:{peer_row['peer_id']}")
        self.assertFalse(peer["connected"])
        self.assertEqual(peer["state"], "connecting")
        self.assertEqual(peer["peer"], {"host": "198.51.100.5", "port": 50227})
        self.assertIsNotNone(peer["last_incoming_age_seconds"])
        self.assertGreaterEqual(peer["last_incoming_age_seconds"], 0)
        self.assertEqual(peer["decode_errors"], 1)
        self.assertEqual(peer["open_connections"]["udp"], 0)
        self.assertEqual(peer["open_connections"]["tcp"], 0)

    def test_wrapped_myudp_client_snapshot_uses_inner_configured_peer_endpoint(self):
        class _EmptyMux:
            def snapshot_connections(self):
                return {
                    "udp": [],
                    "tcp": [],
                    "tun": [],
                    "counts": {"udp": 0, "tcp": 0, "udp_listening": 0, "tcp_listening": 0},
                }

        class _InnerSession:
            def __init__(self):
                self._args = argparse.Namespace(
                    udp_bind="::",
                    udp_own_port=0,
                    udp_peer="198.51.100.5",
                    udp_peer_port=4433,
                )
                self._peer_host = "198.51.100.5"
                self._peer_port = 4433
                self.peer_proto = None

            def get_metrics(self):
                return SessionMetrics()

            def is_connected(self):
                return False

        class _WrappedSession:
            def __init__(self):
                self._inner = _InnerSession()

            def get_metrics(self):
                return SessionMetrics()

            def is_connected(self):
                return False

        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        runner._sessions = [_WrappedSession()]
        runner._muxes = [_EmptyMux()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()

        self.assertEqual(len(out["peers"]), 1)
        self.assertEqual(out["peers"][0]["state"], "connecting")
        self.assertEqual(out["peers"][0]["peer"], {"host": "198.51.100.5", "port": 4433})

    def test_peer_snapshot_formats_structured_peer_endpoint_for_webadmin(self):
        class _StructuredPeerSession:
            def get_metrics(self):
                return SessionMetrics(inflight=0)

            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return [
                    {
                        "peer_id": 1,
                        "connected": True,
                        "peer": {"host": "198.51.100.1", "port": 4433},
                        "mux_chans": [101],
                    },
                ]

        args = argparse.Namespace(no_dashboard=True, overlay_transport="tcp")
        runner = Runner(args)
        runner._sessions = [_StructuredPeerSession()]
        runner._muxes = []
        runner._session_labels = ["tcp"]

        out = runner.get_peer_connections_snapshot()
        self.assertEqual(len(out["peers"]), 1)
        self.assertEqual(out["peers"][0]["peer"], {"host": "198.51.100.1", "port": 4433})

    def test_listener_peer_snapshot_uses_child_myudp_session_stats(self):
        class _InnerStats:
            def __init__(self, inflight, confirmed_total):
                self.max_in_flight = 32
                self.rtt_est_ms = None
                self.last_rtt_ok_ns = None
                self.last_ack_peer = None
                self.last_sent_ctr = None
                self.expected = None
                self.peer_missed_count = None
                self.missing = []
                self.stats_hist = {"confirmed_total": confirmed_total}
                self._inflight = inflight

            def in_flight(self):
                return self._inflight

            def waiting_count(self):
                return 0

        class _ListenerSession:
            def __init__(self):
                self.inner_session = _InnerStats(inflight=0, confirmed_total=0)
                self._server_peers = {
                    1: {
                        "session": _InnerStats(inflight=7, confirmed_total=11),
                    }
                }

            def get_metrics(self):
                return SessionMetrics(inflight=7)

            def is_connected(self):
                return True

            def get_connection_layers_snapshot(self):
                return [
                    {"layer": "transport", "state": "connected", "connected": True, "app_ready": True},
                    {"layer": "secure_link", "state": "authenticated", "connected": True, "app_ready": True},
                    {"layer": "compression", "state": "connected", "connected": True, "app_ready": True, "enabled": True},
                ]

            def get_compress_layer_status_snapshot(self, peer_id=None):
                return {"enabled": True, "transport": "myudp"}

            def get_overlay_peers_snapshot(self):
                return [
                    {
                        "peer_id": -1,
                        "connected": False,
                        "peer": None,
                        "mux_chans": [],
                        "rtt_est_ms": None,
                        "listening": True,
                    },
                    {
                        "peer_id": 1,
                        "connected": True,
                        "peer": "198.51.100.1:4433",
                        "mux_chans": [101],
                        "secure_link": {"enabled": True, "state": "authenticated", "authenticated": True},
                    },
                ]

        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        runner._sessions = [_ListenerSession()]
        runner._muxes = [_MuxWithListeners()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        listener = next(p for p in out["peers"] if p["id"] == "0:-1")
        peer = next(p for p in out["peers"] if p["id"] == "0:1")

        self.assertEqual(listener["inflight"], 0)
        self.assertEqual(listener["myudp"]["confirmed_total"], 0)
        self.assertEqual(peer["inflight"], 7)
        self.assertEqual(peer["myudp"]["confirmed_total"], 11)
        self.assertEqual([layer["state"] for layer in peer["connection_layers"]], ["connected", "authenticated", "connected"])
        self.assertTrue(all(layer["connected"] for layer in peer["connection_layers"]))

    def test_listener_peer_snapshot_unwraps_secure_link_wrapper_for_myudp_stats(self):
        class _InnerStats:
            def __init__(self, inflight, confirmed_total):
                self.max_in_flight = 32
                self.rtt_est_ms = None
                self.last_rtt_ok_ns = None
                self.last_ack_peer = None
                self.last_sent_ctr = None
                self.expected = None
                self.peer_missed_count = None
                self.missing = []
                self.stats_hist = {"confirmed_total": confirmed_total, "once": confirmed_total}
                self._inflight = inflight

            def in_flight(self):
                return self._inflight

            def waiting_count(self):
                return 0

        class _UdpSessionLike:
            def __init__(self):
                self.inner_session = _InnerStats(inflight=0, confirmed_total=0)
                self._server_peers = {
                    1: {
                        "session": _InnerStats(inflight=5, confirmed_total=9),
                    }
                }

            def get_metrics(self):
                return SessionMetrics(inflight=5)

            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return [
                    {
                        "peer_id": -1,
                        "connected": False,
                        "peer": None,
                        "mux_chans": [],
                        "rtt_est_ms": None,
                        "listening": True,
                    },
                    {
                        "peer_id": 1,
                        "connected": True,
                        "peer": "198.51.100.1:4433",
                        "mux_chans": [101],
                        "secure_link": {
                            "enabled": True,
                            "mode": "psk",
                            "state": "authenticated",
                            "authenticated": True,
                        },
                    },
                ]

        class _SecureLinkWrapper:
            def __init__(self):
                self._real = _UdpSessionLike()
                self._inner = self._real

            def get_metrics(self):
                return self._inner.get_metrics()

            def is_connected(self):
                return True

            def get_overlay_peers_snapshot(self):
                return self._inner.get_overlay_peers_snapshot()

        args = argparse.Namespace(no_dashboard=True, overlay_transport="myudp")
        runner = Runner(args)
        runner._sessions = [_SecureLinkWrapper()]
        runner._muxes = [_MuxWithListeners()]
        runner._session_labels = ["myudp"]

        out = runner.get_peer_connections_snapshot()
        listener = next(p for p in out["peers"] if p["id"] == "0:-1")
        peer = next(p for p in out["peers"] if p["id"] == "0:1")

        self.assertEqual(listener["myudp"]["confirmed_total"], 0)
        self.assertEqual(peer["myudp"]["confirmed_total"], 9)
        self.assertEqual(peer["myudp"]["first_pass"], 9)


class TransportPeerSnapshotLastIncomingTests(unittest.TestCase):
    def test_tcp_client_snapshot_includes_last_incoming_age_seconds(self):
        session = TcpStreamSession.__new__(TcpStreamSession)
        session._peer_tuple = ("127.0.0.1", 8081)
        session._peer_host = "127.0.0.1"
        session._peer_port = 8081
        session._rtt = types.SimpleNamespace(rtt_est_ms=1.5, _last_rx_wall_ns=time.monotonic_ns())
        session.is_connected = lambda: True

        rows = session.get_overlay_peers_snapshot()

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["peer"], _peer_endpoint("127.0.0.1", 8081))
        self.assertIsNotNone(rows[0]["last_incoming_age_seconds"])
        self.assertGreaterEqual(rows[0]["last_incoming_age_seconds"], 0.0)

    def test_tcp_server_snapshot_includes_last_incoming_age_seconds(self):
        session = TcpStreamSession.__new__(TcpStreamSession)
        session._peer_tuple = None
        session._server_chan_to_peer = {101: (1, 7)}
        session._server_peers = {
            1: {
                "addr": ("198.51.100.10", 5000),
                "connected": True,
                "rtt": types.SimpleNamespace(rtt_est_ms=2.5, _last_rx_wall_ns=time.monotonic_ns()),
            }
        }

        rows = session.get_overlay_peers_snapshot()

        peer_row = next(row for row in rows if row["peer_id"] == 1)
        self.assertEqual(peer_row["peer"], _peer_endpoint("198.51.100.10", 5000))
        self.assertIsNotNone(peer_row["last_incoming_age_seconds"])
        self.assertGreaterEqual(peer_row["last_incoming_age_seconds"], 0.0)

    def test_quic_client_snapshot_includes_last_incoming_age_seconds(self):
        session = QuicSession.__new__(QuicSession)
        session._peer_tuple = ("127.0.0.1", 443)
        session._peer_host = "127.0.0.1"
        session._peer_port = 443
        session._rtt = types.SimpleNamespace(rtt_est_ms=3.5, _last_rx_wall_ns=time.monotonic_ns())
        session.is_connected = lambda: True

        rows = session.get_overlay_peers_snapshot()

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["peer"], _peer_endpoint("127.0.0.1", 443))
        self.assertIsNotNone(rows[0]["last_incoming_age_seconds"])
        self.assertGreaterEqual(rows[0]["last_incoming_age_seconds"], 0.0)

    def test_quic_server_snapshot_includes_last_incoming_age_seconds(self):
        session = QuicSession.__new__(QuicSession)
        session._peer_tuple = None
        session._server_chan_to_peer = {201: (2, 9)}
        session._server_peers = {
            2: {
                "peer_host": "203.0.113.20",
                "peer_port": 8443,
                "rtt": types.SimpleNamespace(rtt_est_ms=4.5, _last_rx_wall_ns=time.monotonic_ns()),
            }
        }

        rows = session.get_overlay_peers_snapshot()

        peer_row = next(row for row in rows if row["peer_id"] == 2)
        self.assertEqual(peer_row["peer"], _peer_endpoint("203.0.113.20", 8443))
        self.assertIsNotNone(peer_row["last_incoming_age_seconds"])
        self.assertGreaterEqual(peer_row["last_incoming_age_seconds"], 0.0)

    def test_ws_client_snapshot_prefers_applied_peer_over_multi_host_config(self):
        session = types.SimpleNamespace()
        session._peer_tuple = ("203.0.113.30", 8080)
        session._peer_name_host = "203.0.113.30,[2a00:c98:2010:a007:0:1:0:2]"
        session._peer_name_port = 8080
        session._peer_host = "203.0.113.30"
        session._peer_port = 8080
        session._rtt = types.SimpleNamespace(rtt_est_ms=1.25, _last_rx_wall_ns=time.monotonic_ns())
        session.is_connected = lambda: True
        session.get_connecting_timer_snapshot = lambda: {}
        session._format_peer_endpoint = WebSocketSession._format_peer_endpoint

        rows = WebSocketSession.get_overlay_peers_snapshot(session)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["peer"], _peer_endpoint("203.0.113.30", 8080))

    def test_quic_client_snapshot_prefers_applied_peer_over_multi_host_config(self):
        session = types.SimpleNamespace()
        session._peer_tuple = ("203.0.113.30", 8080)
        session._peer_name_host = "203.0.113.30,[2a00:c98:2010:a007:0:1:0:2]"
        session._peer_name_port = 8080
        session._peer_host = "203.0.113.30"
        session._peer_port = 8080
        session._rtt = types.SimpleNamespace(rtt_est_ms=1.5, _last_rx_wall_ns=time.monotonic_ns())
        session.is_connected = lambda: True
        session.get_connecting_timer_snapshot = lambda: {}
        session._format_peer_endpoint = QuicSession._format_peer_endpoint

        rows = QuicSession.get_overlay_peers_snapshot(session)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["peer"], _peer_endpoint("203.0.113.30", 8080))

    def test_shared_tun_snapshot_labels_bound_and_unbound_overlay_connections(self):
        class _Session:
            def get_overlay_peers_snapshot(self):
                return [
                    {"peer_id": 7, "connected": True, "state": "connected", "open_connections": {"tun": 1}},
                    {"peer_id": 8, "connected": True, "state": "connected", "open_connections": {"tun": 0}},
                ]

        class _Mux:
            def snapshot_connections(self):
                return {
                    "udp": [],
                    "tcp": [],
                    "tun": [
                        {
                            "state": "connected",
                            "chan_id": 301,
                            "channel_aliases": [301],
                            "shared_tun_ownership": {
                                "active_peer_bindings": [{"peer_id": 7, "bound_chan_ids": [301]}],
                            },
                        }
                    ],
                    "counts": {"udp": 0, "tcp": 0, "tun": 1, "udp_listening": 0, "tcp_listening": 0, "tun_listening": 0},
                }

        runner = Runner(argparse.Namespace(no_dashboard=True, overlay_transport="ws"))
        runner._sessions = [_Session()]
        runner._muxes = [_Mux()]
        runner._session_labels = ["ws"]

        shared = runner.get_connections_snapshot()["tun"][0]["shared_tun_ownership"]
        self.assertEqual(shared["active_peer_bindings"][0]["connection_id"], "0:7")
        self.assertEqual(shared["active_peer_bindings"][0]["transport"], "ws")
        self.assertEqual(
            shared["unbound_overlay_connections"],
            [{"connection_id": "0:8", "transport": "ws", "peer_id": 8, "state": "connected", "tun_channels": 0}],
        )


if __name__ == "__main__":
    unittest.main()
