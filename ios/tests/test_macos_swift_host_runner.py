from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import signal
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import contextlib
import http.cookiejar
import textwrap
import uuid
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from obstacle_bridge.bridge import AdminWebUI, CONFIG_SECRET_PREFIX, _decrypt_config_secret, _encrypt_config_secret
from obstacle_bridge.bridge import Runner, build_runtime_args_from_config


def test_shared_tcp_owner_recognizes_channelmux_service_reject() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeChannelMuxTCPTransportOwner.swift").read_text(encoding="utf-8")
    assert "case .serviceReject:" in owner
    assert "tcp_service_reject_received" in owner
from obstacle_bridge.bridge_peer_worker import PeerStackWorker
from obstacle_bridge.bridge_logging_worker import activate_managed_logging
from obstacle_bridge.core import ObstacleBridgeClient
from obstacle_bridge.onboarding import decode_invite_token, encode_invite_token
from obstacle_bridge.bridge_tun_helper_macos import DarwinTunHelperBackend
from tests.fixtures.localhost_tls import materialize_localhost_tls_fixture_set

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from swift_test_support import _configured_macos_app_artifact, build_macos_swift_artifact


ROOT = Path(__file__).resolve().parents[2]


def test_macos_build_uses_core_websocket_payload_source() -> None:
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeWebSocketPayloadCodec.swift" in build_script
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayEnvelope.swift" in build_script
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeOverlayBackpressure.swift" in build_script
    assert "swift/Sources/ObstacleBridgeCore/ObstacleBridgeCompression.swift" in build_script
    assert build_script.count("swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeProxyWorkerSupervisor.swift") == 2
    assert build_script.count("swift/Sources/ObstacleBridgeDesktopShared/ObstacleBridgeLogWorkerSupervisor.swift") == 2
    assert '"${APP_MACOS_DIR}/ObstacleBridgeLogCollector"' in build_script
    assert '"${APP_MACOS_DIR}/ObstacleBridgeProxyWorker"' in build_script
    assert "swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeWebSocketPayloadCodec.swift" not in build_script


def test_macos_host_runner_builds_native_peer_worker_with_private_capabilities() -> None:
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    entrypoint = (APP_NATIVE_DIR / "ObstacleBridgeHostRunnerMain.swift").read_text(encoding="utf-8")
    worker = (APP_NATIVE_DIR / "ObstacleBridgeNativePeerWorker.swift").read_text(encoding="utf-8")
    runner = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    common_ipc = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeWorkerIPC.swift").read_text(encoding="utf-8")
    helper_service = (ROOT / "swift" / "Sources" / "ObstacleBridgeAppleShared" / "ObstacleBridgeMacOSTunHelperService.swift").read_text(encoding="utf-8")
    proxy_worker = (ROOT / "swift" / "Sources" / "ObstacleBridgeProxyWorker" / "main.swift").read_text(encoding="utf-8")
    proxy_supervisor = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeProxyWorkerSupervisor.swift").read_text(encoding="utf-8")

    assert build_script.count("ObstacleBridgeNativePeerWorker.swift") == 2
    assert build_script.count("ObstacleBridgeWorkerIPC.swift") == 5
    assert build_script.count("ObstacleBridgeNativeAdminWorker.swift") == 1
    assert '"--peer-worker-control-fd"' in entrypoint
    assert '"--log-fd"' in entrypoint
    assert "FileHandle(fileDescriptor: controlFD, closeOnDealloc: true)" in worker
    assert "Darwin.fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)" in worker
    assert "Darwin.read(handle.fileDescriptor, &buffer, buffer.count) // O_NONBLOCK readiness owner" in worker
    assert "isolated native peer control owner has no host event loop" in worker
    assert "ObstacleBridgeLogProducer(inheritedFD: $0, minimumLevel: rootLogLevel)" in worker
    assert '"peer.ready"' in worker and '"peer.snapshot.reply"' in worker
    assert "startPeerWorker()" in runner and "stopPeerWorker()" in runner
    assert "native peer worker cannot own shared desktop services" in runner
    assert "private func recordOperationalLog(" in runner
    assert "diagnosticSink: { [weak self] level, event, _ in" in runner
    assert "level: level.name, levelNumber: level.rawValue" in runner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_host_runner_service_catalog_stays_on_service_queue" in runner
    assert 'fields["severity"] as? String == "warning"' in runner
    assert 'level: isWarning ? "WARNING" : "INFO"' in runner
    assert "ObstacleBridgePeerAddressProtocolRuntime" in runner
    assert runner.count("NSLog(") == 1
    assert "ObstacleBridgeWorkerIPC.frameSize(header)" in worker
    assert "ObstacleBridgeWorkerIPC.encodeControl" in worker
    assert '"peer.binary-data", "peer.control"' in worker
    assert "frame.kind == .data" in worker
    assert "writeData(control, generation: generation, payload: frame.payload)" in worker
    assert "ObstacleBridgeWorkerIPC.decodeControl" in proxy_worker
    assert "ObstacleBridgeWorkerIPC.encodeControl" in proxy_supervisor
    assert "public static let maximumFrameBytes = 1_048_576" in common_ipc
    assert "ControlJSONScanner" in common_ipc
    assert "hasDuplicateObjectKey" in common_ipc
    assert "ObstacleBridgeWorkerIPCStreamDecoder" in common_ipc
    assert "ObstacleBridgeWorkerIPC.decode(buffered)" in common_ipc
    assert "nativeAdminChildControlArgument" in entrypoint
    assert 'nativeAdminChildControlArgument = "--admin-worker-control-fd"' in helper_service
    assert 'nativeAdminChildLogArgument = "--log-fd"' in helper_service
    assert "ObstacleBridgeNativeAdminMacOSService.run" in entrypoint
    assert "ObstacleBridgeNativeAdminMacOSService.swift" in build_script


def test_macos_logging_producer_inventory_has_no_private_mode_direct_sink() -> None:
    """Keep every IPC-2M-1 producer on its inherited collector capability."""
    runner = (ROOT / "src" / "obstacle_bridge" / "bridge_runner.py").read_text(encoding="utf-8")
    admin = (ROOT / "src" / "obstacle_bridge" / "bridge_admin_worker.py").read_text(encoding="utf-8")
    proxy = (ROOT / "src" / "obstacle_bridge" / "bridge_proxy_worker.py").read_text(encoding="utf-8")
    peer = (ROOT / "src" / "obstacle_bridge" / "bridge_peer_worker.py").read_text(encoding="utf-8")
    host = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    native_peer = (APP_NATIVE_DIR / "ObstacleBridgeNativePeerWorker.swift").read_text(encoding="utf-8")
    native_proxy = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeProxyWorkerSupervisor.swift").read_text(encoding="utf-8")

    # Python runner owns collector selection; its child producers receive only
    # the inherited record relay and cannot create a direct logging sink.
    assert "with activate_managed_logging(args):" in runner
    for producer in (admin, proxy, peer):
        assert "install_child_log_handler" in producer
        assert "logging.StreamHandler" not in producer
        assert "logging.FileHandler" not in producer
    assert "stderr=asyncio.subprocess.DEVNULL if self._log_relay is not None else None" in peer
    assert "if log_fd is not None:" in peer and "else:\n            logging.basicConfig" in peer

    # Native host, proxy, and peer producers use the selected collector or an
    # inherited record descriptor. The host additionally owns the configured
    # bounded local diagnostic file; the one NSLog is its no-collector fallback.
    assert "worker.emit(name: \"macos.host\"" in host
    assert "if let worker = activeLoggingWorker()" in host
    assert "else {\n            NSLog(\"[ObstacleBridgeHostRunner][%@]\", event)" in host
    assert host.count("NSLog(") == 1
    assert "private var managedDiagnosticLog: ObstacleBridgeManagedLogFile?" in host
    assert "configureManagedDiagnosticLog()" in host
    assert "sink.prepareForStart()" in host
    assert "appendManagedDiagnosticLog(name:" in host
    assert "loggingWorker.makeProducerRelay()" in native_proxy
    assert "--log-fd" in native_proxy
    assert "ObstacleBridgeLogProducer(inheritedFD: $0" in native_peer


def test_macos_proxy_worker_control_descriptor_survives_exec() -> None:
    supervisor = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeProxyWorkerSupervisor.swift").read_text(encoding="utf-8")

    assert "fcntl(parentFD, F_SETFD, FD_CLOEXEC) == 0" in supervisor
    assert "fcntl(childFD, F_SETFD, FD_CLOEXEC)" not in supervisor
    assert "private proxy worker to exit before its ready frame" in supervisor
    assert "public final class ObstacleBridgeProxyWorkerSupervisor {" in supervisor
    assert "public final class ObstacleBridgeSupervisedProxyWorker {" in supervisor


def test_macos_log_worker_control_descriptors_survive_exec() -> None:
    supervisor = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeLogWorkerSupervisor.swift").read_text(encoding="utf-8")

    assert "fcntl(descriptors[0], F_SETFD, FD_CLOEXEC) == 0" in supervisor
    assert "fcntl(descriptors[1], F_SETFD, FD_CLOEXEC)" not in supervisor
    assert "standard input or standard error during exec" in supervisor
    assert "public final class ObstacleBridgeLogWorkerSupervisor {" in supervisor
    assert "snapshotRefreshRequestID" in supervisor


@pytest.mark.skipif(sys.platform != "darwin", reason="native peer worker is macOS-only")
def test_macos_native_peer_worker_uses_private_control_logs_and_interoperates_with_python_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    async def exercise() -> None:
        monkeypatch.setattr(logging.getLogger(), "level", logging.INFO)
        artifact = build_macos_swift_artifact()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            overlay_port = int(reservation.getsockname()[1])
        secret = "macos-native-peer-worker-test-secret"
        listener_args = build_runtime_args_from_config({
            "runner": {"overlay_transport": "tcp"},
            "tcp_session": {"tcp_bind": "127.0.0.1", "tcp_own_port": overlay_port},
            "secure_link": {"secure_link": True, "secure_link_mode": "psk", "secure_link_psk": secret},
            "TUN_routing": {"enabled_on_startup": False},
        })
        listener_args.admin_web = listener_args.status = False
        listener = Runner(listener_args)
        worker = PeerStackWorker(
            "macos-native-peer", implementation="native", native_executable=str(artifact.binary_path)
        )
        try:
            await listener.start()
            with activate_managed_logging(argparse.Namespace(log_worker="python", log_file=None)) as collector:
                await worker.start({
                    "runner": {"overlay_transport": "tcp"},
                    "tcp_session": {"tcp_peer": "127.0.0.1", "tcp_peer_port": overlay_port},
                    "secure_link": {"secure_link": True, "secure_link_mode": "psk", "secure_link_psk": secret},
                    "TUN_routing": {"enabled_on_startup": False},
                })
                assert await worker.echo_data(b"macos-native-data\x00") == b"macos-native-data\x00"
                for _ in range(100):
                    records = collector.fetch(100)
                    if any("peer_worker.started" in line for line in records["lines"]):
                        break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("native peer worker did not use the record-only logging capability")
            process = worker.process
            assert process is not None and process.pid != os.getpid()
            command = subprocess.check_output(["ps", "-p", str(process.pid), "-o", "command="], text=True)
            assert secret not in command
            for _ in range(100):
                snapshot = await worker.snapshot()
                runtime = snapshot.get("transport_runtime", {}).get("tcp", {})
                if runtime.get("app_ready") is True:
                    break
                await asyncio.sleep(0.05)
            else:
                pytest.fail("native peer worker did not establish SecureLink with Python listener")
            assert secret not in json.dumps(snapshot)
            assert (await worker.control("rekey"))["reason"] == "native_peer_control_not_supported"
        finally:
            await worker.stop()
            await listener.stop(reason="macos-native-peer-worker-test")

    asyncio.run(exercise())


def test_macos_webadmin_uses_core_canonical_json_serializer() -> None:
    webadmin = (SHARED_NATIVE_DIR / "ObstacleBridgeWebAdminServer.swift").read_text(encoding="utf-8")
    service_codec = (CORE_SWIFT_DIR / "ObstacleBridgeServiceCodec.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeCanonicalJSON.data(fromJSONObject: value)" in webadmin
    assert "public enum ObstacleBridgeCanonicalJSON" in service_codec
    assert "guard value.isFinite else { return \"null\" }" in service_codec
    assert "value <= Double(Int64.max)" in service_codec


def test_macos_build_includes_mtls_telemetry_transport() -> None:
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTelemetryMTLSUploader.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgeTelemetryMTLSUploader.swift" in build_script
    assert "NSURLAuthenticationMethodClientCertificate" in source
    assert "connectionProxyDictionary = [:]" in source
    assert "SecItemCopyMatching" in source
    assert "return telemetryIdentities.count == 1 ? telemetryIdentities[0] : nil" in source
    assert "session.invalidateAndCancel()" in source


def test_macos_host_runner_projects_shared_runtime_metrics() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert '"runtime_metrics": runtimeMetricsSnapshot()' in source
    assert "private var runtimeMetrics: [String: Any] = [:]" in source
    assert "let snapshot = await ObstacleBridgeRuntimeMetrics.shared.snapshotPayload()" in source
    assert "ObstacleBridgeAppleRuntimeMetricsSampler.recordProcessMetrics()" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=projectsPythonCompatibleBoundedMemoryMetrics" in source
    assert "ObstacleBridgeRuntimeHealthRing" not in source
    assert '"runtime_health_recent_records"' not in source
    assert 'deliveryFenceEnabled: true' in source


def test_macos_runtime_metrics_keep_atomic_leaf_boundaries() -> None:
    metrics = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeMetrics.swift").read_text(encoding="utf-8")
    compression = (CORE_SWIFT_DIR / "ObstacleBridgeCompressLayerRuntime.swift").read_text(encoding="utf-8")
    adapter = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    for category in ("securelink", "compression_encode", "compression_decode", "compression_frame", "apple_transport_parse_dispatch", "apple_transport_egress", "apple_transport_securelink_route", "apple_transport_mux_dispatch", "apple_transport_tun_data_guard", "apple_transport_tun_fragment_reassembly", "apple_transport_tun_peer_relay", "apple_transport_tun_system_enqueue", "apple_transport_tun_system_write", "apple_transport_udp_payload", "apple_transport_tcp_server_data", "apple_transport_tcp_client_open", "apple_transport_tcp_client_data", "apple_transport_tcp_write_enqueue", "apple_transport_tcp_close", "apple_transport_tcp_client_open_core", "apple_transport_tcp_client_open_publication", "apple_transport_tcp_connection_start", "apple_transport_tcp_receive_registration", "apple_transport_lifecycle"):
        assert category in metrics
    assert "apple_transport_owner_queue" not in metrics
    assert "apple_transport_payload_route" not in metrics
    assert "apple_transport_delivered_payload" not in metrics
    assert "apple_transport_tcp_payload" not in metrics
    assert "apple_transport_tun_payload" not in metrics
    assert ".compressionEncode" in compression
    assert ".compressionDecode" in compression
    assert ".compressionFrame" in compression
    assert "securelink_worker" not in metrics
    assert ".secureLinkWorker" not in adapter
    assert "drainOnePendingSecureLinkPayload" in adapter
    assert ".appleTransportOwnerQueue" not in owner
    assert "DispatchSource.makeReadSource" in owner
    assert "recvfrom(socketFD, &buffer, buffer.count, Int32(MSG_DONTWAIT)" in owner
    assert ".appleTransportParseDispatch" in owner
    assert ".appleTransportEgress" in owner
    assert ".appleTransportPayloadRoute" not in owner
    assert ".appleTransportSecureLinkRoute" in owner
    assert ".appleTransportDeliveredPayload" not in owner
    assert ".appleTransportMuxDispatch" in owner
    assert ".appleTransportTunPayload" not in owner
    core = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
    packet_flow = (IOS_SWIFT_DIR / "ObstacleBridgePacketFlowBridge.swift").read_text(encoding="utf-8")
    assert ".appleTransportTunDataGuard" in core
    assert ".appleTransportTunFragmentReassembly" in core
    assert ".appleTransportTunPeerRelay" in core
    assert ".appleTransportTunSystemEnqueue" in (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    assert ".appleTransportTunSystemWrite" in packet_flow
    provider_source = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgePacketFlowBridge.activate(" in provider_source
    assert "pcapEnabled: captureEnabled" in provider_source
    assert "ObstacleBridgePacketFlowBridge.deactivate()" in provider_source
    assert "maxOutgoingQueuedPackets = ObstacleBridgeRuntimeConfig.packetFlowFIFOQueueCapacity" in packet_flow
    assert "outgoingDrainGeneration" in packet_flow
    assert ".appleTransportTcpPayload" not in owner
    assert ".appleTransportUdpPayload" in owner
    tcp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeChannelMuxTCPTransportOwner.swift").read_text(encoding="utf-8")
    assert ".appleTransportTcpServerData" in tcp_owner
    assert ".appleTransportTcpClientOpen" in tcp_owner
    assert ".appleTransportTcpClientData" in tcp_owner
    assert ".appleTransportTcpWriteEnqueue" in tcp_owner
    assert ".appleTransportTcpClose" in tcp_owner
    assert ".appleTransportTcpClientOpenCore" in tcp_owner
    assert ".appleTransportTcpClientOpenPublication" in tcp_owner
    assert ".appleTransportTcpConnectionStart" in tcp_owner
    assert ".appleTransportTcpReceiveRegistration" in tcp_owner
    assert ".appleTransportLifecycle" in owner


def test_macos_host_runner_converts_portable_runtime_service_specs_at_the_host_boundary() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    native_service_spec = (CORE_SWIFT_DIR / "ObstacleBridgeNativeServiceSpec.swift").read_text(encoding="utf-8")

    assert "func nativeServiceSpec() -> ObstacleBridgeNativeServiceSpec" in native_service_spec
    assert "channelMuxSpec: .init(" in native_service_spec
    assert "lifecycleHooks: lifecycleHooks" in native_service_spec
    assert "options: options" in native_service_spec
    assert ".map { $0.nativeServiceSpec() }" in source


def test_macos_host_runner_exposes_only_redacted_telemetry_status() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    runtime_config_policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")
    app_main = (APP_NATIVE_DIR / "ObstacleBridgeMacAppMain.swift").read_text(encoding="utf-8")
    assert '"telemetry": telemetryStatusSnapshot()' in source
    assert "ObstacleBridgeTelemetryAdminStatus.snapshot(" in source
    assert "uploader: telemetryUploader" in source
    assert '"telemetry_client": [' in runtime_config_policy
    assert 'schemaItem(key: "telemetry_enabled"' in runtime_config_policy
    assert 'defaultValue: "https://127.0.0.1:18443/v1/telemetry/batches"' in runtime_config_policy
    assert 'defaultValue: "/var/lib/obstaclebridge/telemetry-client"' in runtime_config_policy
    assert '"telemetry_client": ObstacleBridgeRuntimeConfig.defaultTelemetryConfig()' in app_main


def test_macos_host_runner_schedules_telemetry_off_the_service_queue() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert 'DispatchQueue(label: "ObstacleBridgeHostRunner.Telemetry")' in source
    assert "startTelemetryIfConfigured()" in source
    assert "private func flushTelemetry(startUpload: Bool = true)" in source
    assert "private func enqueueTelemetryHealth(state: String, counter: UInt64)" in source
    assert 'event: "runtime.health"' in source
    assert '"counter": .integer(Int64(clamping: counter))' in source
    assert "enqueueTelemetryHealth(state: event, counter: sequence)" in source
    assert 'enqueueTelemetryHealth(state: "startup_failed", counter: 0)' in source
    assert "flushTelemetry(startUpload: false)" in source
    assert "telemetryUploader?.cancel()" in source


def test_macos_shared_channelmux_codec_preserves_reserved_local_tun_service_id() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift").read_text(encoding="utf-8")

    assert "(0...Int(UInt16.max)).contains(value.svcID)" in codec


def test_macos_host_runner_uses_shared_peer_client_channel_allocation() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert source.count("ObstacleBridgeChannelMuxTcpRuntime(allocation: .peerClient())") == 2
SHARED_NATIVE_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeAppleShared"
CORE_SWIFT_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeCore"
IOS_SWIFT_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeiOS"
APP_NATIVE_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeMacOS"
IOS_NATIVE_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeiOS"


def test_macos_build_uses_shared_peer_address_resolver() -> None:
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    resolver = (SHARED_NATIVE_DIR / "ObstacleBridgePeerAddressResolver.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgePeerAddressResolver.swift" in build_script
    assert "import Darwin" in resolver
    assert "import Glibc" not in resolver


def test_macos_swift_host_runner_uses_shared_pending_rekey_timeout_guard() -> None:
    source = (CORE_SWIFT_DIR / "ObstacleBridgeSecureLinkPskRuntime.swift").read_text(encoding="utf-8")

    # The timeout belongs to the portable Core lifecycle, not to the Apple
    # transport adapter.  Keep this guard aligned with that ownership boundary.
    assert "try c.expireHandshakeIfNeeded()" in source
    assert "try s.expireHandshakeIfNeeded()" in source
    assert "pendingRekeyStartedAt" not in source


def test_macos_swift_host_runner_exposes_distinct_transport_and_rekey_counters() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert '"authenticated_session_total": snapshot.authenticatedSessionsTotal' in source
    assert '"secure_link_rekey_total": snapshot.rekeysCompletedTotal' in source
    assert '"transport_disconnect_total": 0' in source
    assert '"udp_peer_endpoint_change_total": 0' in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_macos_swift_host_runner" in source


def test_macos_swift_host_runner_keeps_shared_tun_hooks_bound_to_adapter_lifecycle() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert "private func teardownSharedMacOSTunAdapter(runLifecycleHook: Bool)" in source
    assert "Keep the shared adapter alive across overlay reconnects." in source
    assert 'teardownSharedMacOSTunAdapter(runLifecycleHook: true)' in source
    assert 'runMacOSTunLifecycleHook(for: tunService, event: "on_channel_connected")' in source


def test_macos_utun_adapter_requires_nonblocking_reads_before_starting_dispatch_drain() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunAdapter.swift").read_text(encoding="utf-8")

    assert "case nonBlockingConfigurationFailed(Int32)" in source
    assert "try Self.configureNonBlockingRead(fd: socketFD)" in source
    assert "private static func configureNonBlockingRead(fd: Int32) throws" in source
    assert "Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0" in source
    assert source.index("try Self.configureNonBlockingRead(fd: socketFD)") < source.index(
        "DispatchSource.makeReadSource(fileDescriptor: socketFD, queue: queue)"
    )


def test_macos_swift_host_runner_passes_python_parity_hook_env() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert 'env["OB_OVERLAY_UNDERLAY_GW"] = context["overlay_underlay_gateway"] ?? ""' in source
    assert 'env["OB_OVERLAY_UNDERLAY_IF"] = context["overlay_underlay_interface"] ?? ""' in source
    assert 'env[index == 0 ? "DNS1" : "DNS2"] = dns' in source
    assert 'let startupEnabled = tunRouting.enabledOnStartup ?? true' in source
    assert 'env["INCLUDED_ROUTES"] = startupEnabled ? includedRoutes.joined(separator: ",") : ""' in source
    assert 'env["EXCLUDED_ROUTES"] = effectiveExcludedRoutes.ipv4.joined(separator: ",")' in source
    assert 'env["INCLUDED_ROUTES6"] = startupEnabled ? includedRoutes6.joined(separator: ",") : ""' in source
    assert 'env["EXCLUDED_ROUTES6"] = effectiveExcludedRoutes.ipv6.joined(separator: ",")' in source


def test_macos_swift_host_runner_exposes_python_shaped_tun_helper_status() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    helper_source = (CORE_SWIFT_DIR / "ObstacleBridgeTunHelperContract.swift").read_text(encoding="utf-8")
    macos_helper_client = (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperClient.swift").read_text(encoding="utf-8")
    xpc_transport = (SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift").read_text(encoding="utf-8")

    assert "private var macOSTunHelperClient: ObstacleBridgeTunHelperClienting?" in source
    assert 'private var macOSTunHelperTransportKind = "none"' in source
    assert "typealias MacOSTunHelperClientFactory" in source
    assert "private let macOSTunHelperClientFactory: MacOSTunHelperClientFactory" in source
    assert "macOSTunHelperClientFactory ?? Self.makeDefaultMacOSTunHelperClient" in source
    assert "private static func makeDefaultMacOSTunHelperClient(" in source
    assert '"OBSTACLEBRIDGE_MACOS_TUN_HELPER_TRANSPORT"' in source
    assert 'if forcedTransport == "loopback"' in source
    assert 'if (package["xpc_reachable"] as? Bool) == true' in source
    assert "ObstacleBridgeNSXPCTunHelperCommandTransport(" in source
    assert "packetSink: packetSink" in source
    assert "eventSink: eventSink" in source
    assert 'transportKind: "xpc"' in source
    assert "ObstacleBridgeAsyncXPCTunHelperClient(transport: transport, transportKind: \"xpc\")" in source
    assert "private static func makeLoopbackMacOSTunHelperClient(" in source
    assert 'transportKind: "loopback"' in source
    assert "let backend = ObstacleBridgeInProcessMacOSTunHelperClient(" in source
    assert source.index("ObstacleBridgeNSXPCTunHelperCommandTransport(") < source.index(
        "private static func makeLoopbackMacOSTunHelperClient("
    )
    assert '"tun_helper": macOSTunHelperStatusSnapshot(),' in source
    assert "private func macOSTunHelperStatusSnapshot(refreshPackage: Bool = false) -> [String: Any]" in source
    assert "func adminTunHelperStatus(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse" in source
    assert "func adminTunHelperAction(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse" in source
    assert "func adminTunHelperRepair(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse" in source
    assert 'case "register", "install", "enable":' in source
    assert "ObstacleBridgeMacOSTunHelperService.registerResult()" in source
    assert "ObstacleBridgeMacOSTunHelperService.startResult()" in source
    assert "ObstacleBridgeMacOSTunHelperService.stopResult(action: action)" in source
    assert "ObstacleBridgeMacOSTunHelperService.openApprovalSettingsResult()" in source
    assert 'result["tun_helper"] = macOSTunHelperStatusSnapshot()' in source
    assert '"mode": ObstacleBridgeTunHelperPlatformScope.desktopHelperMode' in source
    assert '"backend": ObstacleBridgeTunHelperPlatformScope.macOSBackend' in source
    assert '"apply_network": networkApplied' in source
    assert 'let xpcMachServiceName = String(describing: package["xpc_mach_service_name"] ?? "")' in source
    assert '"socket_path": socketDisplay' in source
    assert '"xpc_mach_service_name": xpcMachServiceName' in source
    assert "macOSTunHelperRecoverySnapshot(" in source
    assert '"needs_manual_cleanup": true' in source
    assert '"stale_network_possible": true' in source
    assert '"repair_supported": false' in source
    assert '"repair_supported_only_for_linux_native_helper"' in source
    assert "let package = ObstacleBridgeMacOSTunHelperService.statusSnapshot()" in source
    assert "private func macOSTunHelperStatusSnapshot(refreshPackage: Bool = false)" in source
    assert "cachedMacOSTunHelperPackage" in source
    assert '"tun_helper": macOSTunHelperStatusSnapshot(refreshPackage: true)' in source
    assert 'if let package = result["status"] as? [String: Any]' in source
    assert '"package": package' in source
    assert '"runtime": state.runtime' in source
    assert '"transport": state.transport' in source
    assert "macOSTunHelperClient?.transportKind ?? macOSTunHelperTransportKind" in source
    assert '"actual_ifname": state.runtime["ifname"] ?? ""' in source
    assert '"runtime_mtu": state.runtime["mtu"] ?? 0' in source
    assert '"packets_from_runtime": state.runtime["packets_from_runtime"] ?? 0' in source
    assert '"packets_to_runtime": state.runtime["packets_to_runtime"] ?? 0' in source
    assert '"helper_disconnect": helperDisconnect' in source
    assert '"disconnect_reason": disconnectReason' in source
    assert '"cleanup": [' in source
    assert '"needed": cleanupNeeded' in source
    assert "ObstacleBridgeLoopbackTunHelperClient(" in source
    assert "let server = ObstacleBridgeTunHelperCommandServer(backend: backend)" in source
    assert "let transport = ObstacleBridgeXPCShapedTunHelperCommandTransport(server: server)" in source
    assert 'ObstacleBridgeLoopbackTunHelperClient(transport: transport, transportKind: "loopback")' in source
    assert "let helperClient = macOSTunHelperClientFactory(" in source
    assert "macOSTunHelperTransportKind = helperClient.transportKind" in source
    assert "try helperClient.openTun(ObstacleBridgeTunHelperOpenRequest(" in source
    assert "macOSTunHelperClient?.applyNetwork(action: event, argv: argv, env: helperEnvSnapshot)" in source
    assert "macOSTunHelperClient?.removeNetwork(action: event, argv: argv, env: helperEnvSnapshot)" in source
    assert "private func defaultMacOSTunHookArgv(" in source
    assert 'event == "on_created"' in source
    assert 'action = "up"' in source
    assert 'event == "on_stopped"' in source
    assert 'action = "down"' in source
    assert 'serverSide ? "./scripts/server-tun-hook-macos.sh" : "./scripts/client-tun-hook-macos.sh"' in source
    assert "configured?.0 ?? defaultMacOSTunHookArgv" in source
    assert "try helperClient.writePacket(packet)" in source
    assert "if let xpcClient = helperClient as? ObstacleBridgeAsyncXPCTunHelperClient" in source
    assert "xpcClient.openTun(ObstacleBridgeTunHelperOpenRequest" in source
    assert "xpcClient.applyNetwork(action: event, argv: argv, env: helperEnvSnapshot, completion: completed)" in source
    assert "xpcClient.removeNetwork(action: event, argv: argv, env: helperEnvSnapshot, completion: completed)" in source
    assert "xpcClient.writePacket(packet)" in source
    assert "xpcClient.stop" in source
    assert "DispatchSemaphore" not in xpc_transport
    assert "let helperEnvSnapshot = Self.macOSTunHelperHookEnvSnapshot(from: env)" in source
    assert "try process.run()" not in source[source.index("private func runMacOSTunLifecycleHook"):]
    assert "self?.emitPacketFromHelper(packet)" in macos_helper_client
    assert "ObstacleBridgeTunHelperPacketEnvelope.packetFromHelper(packet)" in macos_helper_client
    assert "transport.sendPacketToHelper(packet)" in helper_source
    assert "ObstacleBridgeTunHelperPacketEnvelope.packetToHelper(packet)" in helper_source
    assert "self?.emitEventFromHelper(event: event, payload: payload)" in macos_helper_client
    assert "ObstacleBridgeTunHelperEventEnvelope(event: event, payload: payload)" in macos_helper_client
    assert "private func runHook(action: String, argv: [String], env: [String: String], removing: Bool)" in macos_helper_client
    assert "#if os(macOS)\n        let process = Process()" in macos_helper_client
    assert "try process.run()" in macos_helper_client
    assert "macOS TUN hook execution is not available on iOS" in macos_helper_client
    assert 'emitEventFromHelper(event: "macos_tun_hook_completed"' in macos_helper_client
    assert "runtimeSnapshot.markNetworkApplied(action: action, argv: argv, env: env)" in macos_helper_client
    assert 'stage: "macos_tun_hook_\\(action)"' in macos_helper_client
    assert 'DispatchQueue(label: "ObstacleBridgeTunHelperClient.Operations")' in helper_source
    assert "var transportKind: String { get }" in helper_source
    assert "var applyCalls = 0" in helper_source
    assert "var removeCalls = 0" in helper_source
    assert "var lastApplyPayload: [String: Any] = [:]" in helper_source
    assert "var lastRemovePayload: [String: Any] = [:]" in helper_source
    assert "var stopped = false" in helper_source
    assert "var cleanupAttempted = false" in helper_source
    assert "var cleanupOK = false" in helper_source
    assert '"apply_calls": applyCalls' in helper_source
    assert '"remove_calls": removeCalls' in helper_source
    assert '"last_apply_payload": lastApplyPayload' in helper_source
    assert '"last_remove_payload": lastRemovePayload' in helper_source
    assert '"stopped": stopped' in helper_source
    assert '"cleanup_attempted": cleanupAttempted' in helper_source
    assert '"cleanup_ok": cleanupOK' in helper_source
    assert 'var transportKind: String { "in_process" }' in macos_helper_client
    assert 'init(transport: ObstacleBridgeTunHelperCommandTransport, transportKind: String = "loopback")' in helper_source
    assert 'recordFailureUnlocked(stage: "apply_network", error: "TUN helper is not open")' in helper_source
    assert 'recordFailureUnlocked(stage: "write_packet", error: "TUN helper is not open")' in helper_source
    assert '"seq": sequence' in helper_source
    assert "helper response sequence mismatch" in helper_source
    assert "helper packet response sequence mismatch" in helper_source
    assert 'helperClient.recordFailure(\n                stage: "macos_utun_write"' in source
    assert "macOSTunHelperHookEnvSnapshot(from: env)" in source
    assert "macOSTunHelperRuntimeSnapshot.recordPacketToRuntime()" in source
    assert "let helperRuntimeLost = configured" in source
    assert 'disconnectReason = xpcReachable ? "xpc_runtime_lost" : "xpc_unreachable"' in source
    packet_callback = source[source.index("private func deliverLocalTunPacketToActiveOverlay"):source.index("private func deliverRemoteTunPacketToLocalAdapter")]
    assert "if macOSTunHelperClient != nil" in packet_callback
    assert "macOSTunHelperRuntimeSnapshot.recordPacketToRuntime()" in packet_callback
    assert "macOSTunHelperRuntimeSnapshot = client.runtimeSnapshot" not in packet_callback


def test_macos_tun_helper_package_skeleton_sources_exist() -> None:
    service = (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperService.swift").read_text(encoding="utf-8")
    xpc_source = (SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift").read_text(encoding="utf-8")
    helper_main = (APP_NATIVE_DIR / "ObstacleBridgeTunPrivilegedHelperMain.swift").read_text(encoding="utf-8")
    protocol_server = (APP_NATIVE_DIR / "ObstacleBridgeMacOSProtocolV1TunHelperServer.swift").read_text(encoding="utf-8")
    protocol_v1 = (CORE_SWIFT_DIR / "ObstacleBridgeTunHelperProtocolV1.swift").read_text(encoding="utf-8")
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")

    assert 'helperBundleIdentifier = "com.obstaclebridge.macos.ObstacleBridge.TunHelper"' in service
    assert 'helperExecutableName = "ObstacleBridgeTunHelper"' in service
    assert 'expectedHelperVersion = "1"' in service
    assert 'xpcMachServiceName = "\\(helperBundleIdentifier).xpc"' in service
    assert 'helperExecutableRelativePath = "Contents/MacOS/\\(helperExecutableName)"' in service
    assert 'helperLaunchDaemonRelativePath = "Contents/Library/LaunchDaemons/\\(helperLaunchDaemonPlistName)"' in service
    assert "statusSnapshot(appBundleURL explicitAppBundleURL: URL? = nil)" in service
    assert "SMAppService.daemon(plistName: helperLaunchDaemonPlistName)" in service
    assert "try daemonService().register()" in service
    assert "try daemonService().unregister()" in service
    assert 'static func stopResult(action: String = "stop", appBundleURL: URL? = nil)' in service
    assert '"smappservice_status": serviceStatus' in service
    assert '"install_supported": installSupported' in service
    assert '"expected_helper_version": expectedHelperVersion' in service
    assert '"bundled_helper_version": helperVersion' in service
    assert '"bundled_helper_status_ok": helperStatusOK' in service
    assert '"helper_version_matches_expected": helperVersionMatches' in service
    assert '"helper_package_valid": helperPresent && plistPresent && helperVersionMatches' in service
    assert "bundledHelperSelfCheck(helperURL: helperURL, helperPresent: helperPresent)" in service
    assert 'process.arguments = ["--status-json"]' in service
    assert 'return "helper_version_mismatch"' in service
    assert "let helperVersionMismatch = helperPresent && plistPresent && helperStatusOK && !helperVersionMatches" in service
    assert '"repair_action": helperVersionMismatch ? "stop_then_register" : ""' in service
    assert "readFrame(fd, timeoutMS: authenticated ? nil" in protocol_server
    assert "var descriptor = pollfd(fd: fd, events: Int16(POLLIN)" in protocol_server
    assert '"HELLO is accepted only once"' in protocol_server
    assert "Stop/unregister the helper, rebuild or replace the app bundle, then register it again." in service
    assert '"approval_required": approvalRequired' in service
    assert '"approval_action": approvalRequired ? "open_system_settings_login_items" : ""' in service
    assert "Approve the ObstacleBridge TUN helper in System Settings" in service
    assert 'case .enabled:' in service
    assert 'return "requires_approval"' in service
    assert "openApprovalSettingsResult(appBundleURL:" in service
    assert "SMAppService.openSystemSettingsLoginItems()" in service
    assert '"xpc_mach_service_name": xpcMachServiceName' in service
    assert '"xpc_reachable": xpcReachability["ok"] as? Bool ?? false' in service
    assert '"xpc_last_error": xpcReachability["error"] as? String ?? ""' in service
    assert 'result["xpc_helper_pid"] = helperPID' in service
    assert 'result["xpc_runtime"] = runtime' in service
    assert "ObstacleBridgeTunHelperXPC.ping(machServiceName: xpcMachServiceName)" in service
    assert '"helper_pid": ProcessInfo.processInfo.processIdentifier' in xpc_source
    assert '"python_helper_protocol_version": ObstacleBridgeMacOSTunHelperService.pythonHelperProtocolVersion' in xpc_source
    assert "registerSkeletonResult(appBundleURL:" in service
    assert "startSkeletonResult(appBundleURL:" in service
    assert "stopSkeletonResult(appBundleURL:" in service
    assert "registerResult(appBundleURL:" in service
    assert "startResult(appBundleURL:" in service
    assert "stopResult(appBundleURL:" in service
    assert "smAppServiceAvailable" in service

    admin_api = (CORE_SWIFT_DIR / "ObstacleBridgeAdminAPI.swift").read_text(encoding="utf-8")
    assert "func adminTunHelperStatus(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse" in admin_api
    assert "func adminTunHelperAction(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse" in admin_api
    assert "func adminTunHelperRepair(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse" in admin_api
    assert 'case ("GET", "/api/tun-helper/status"):' in admin_api
    assert 'case ("POST", "/api/tun-helper/action"):' in admin_api
    assert 'case ("POST", "/api/tun-helper/repair"):' in admin_api

    assert "@main" in helper_main
    assert "ObstacleBridgeTunPrivilegedHelperMain" in helper_main
    assert '"--status-json"' in helper_main
    assert "ObstacleBridgeMacOSTunHelperService.helperBundleIdentifier" in helper_main
    assert "ObstacleBridgeMacOSTunHelperService.expectedHelperVersion" in helper_main
    assert "ObstacleBridgeTunHelperCommand.allCases.map" in helper_main
    assert "ObstacleBridgeTunHelperFrameKind.allCases.map" in helper_main
    assert '"python_helper_protocol_version": ObstacleBridgeMacOSTunHelperService.pythonHelperProtocolVersion' in helper_main
    assert "runXPCListener()" in helper_main
    assert "NSXPCListener(machServiceName: ObstacleBridgeMacOSTunHelperService.xpcMachServiceName)" in helper_main
    assert "ObstacleBridgeTunHelperXPCListenerDelegate()" in helper_main
    assert "dispatchMain()" in helper_main
    assert 'values[0] == "--tun-helper-server"' in helper_main
    assert 'args.contains("--helper-build-info")' in helper_main
    assert "ObstacleBridgeGeneratedBuildStamp.providerBuildCommit" in helper_main
    assert "ObstacleBridgeMacOSProtocolV1TunHelperServer" in helper_main
    assert "ObstacleBridgeWorkerIPC.negotiatedCapabilities" in protocol_server
    assert "ObstacleBridgeWorkerIPC.decodeControl" in protocol_server
    assert "ObstacleBridgeWorkerIPCStreamDecoder" in protocol_server
    assert "DispatchSource.makeReadSource(fileDescriptor: fd" in protocol_server
    assert "recv(state.fd, &buffer, buffer.count, MSG_DONTWAIT)" in protocol_server
    assert "readExactly(" not in protocol_server
    assert "ownerLossAcceptPollMilliseconds" in protocol_server
    assert "obstacleBridgeUnixSocketPathBytes(socketPath, capacity:" in protocol_server
    assert "destination.initialize(repeating: 0, count: bytes.count)" in protocol_server
    assert "destination.update(from: path, count: path.count)" in protocol_server
    assert 'control.operation == "HELLO"' in protocol_server
    assert 'case "APPLY_NETWORK"' in protocol_server
    assert "applyPythonNetwork" in protocol_server
    assert "backend.setPacketSink" in protocol_server
    assert "backend.setEventSink" in protocol_server
    assert "frame.kind == .data" in protocol_server
    assert ".event" in protocol_server
    assert "clientGenerations" in protocol_server
    assert "authenticatedClients" in protocol_server
    assert "writerLock" in protocol_server
    assert "expireIfIdle" in protocol_server
    assert 'values[3] == "--idle-sec"' in helper_main
    assert "defaultGateway(address: address, prefix: prefix, ipv6: false)" in (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperClient.swift").read_text(encoding="utf-8")
    assert "func obstacleBridgeUnixSocketPathBytes(_ path: String, capacity: Int) -> [UInt8]?" in (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperClient.swift").read_text(encoding="utf-8")
    assert "public enum ObstacleBridgeTunHelperProtocolV1" in protocol_v1
    assert "case controlRequest = 1" in protocol_v1

    assert "@objc protocol ObstacleBridgeTunHelperXPCServicing" in xpc_source
    assert "@objc protocol ObstacleBridgeTunHelperXPCClientCallbacks" in xpc_source
    assert "func ping(_ reply:" in xpc_source
    assert "static let requestTimeoutSeconds: TimeInterval = 15.0" in xpc_source
    assert "func handleCommand(_ message: NSDictionary" in xpc_source
    assert "func handlePacketToHelper(_ message: NSDictionary" in xpc_source
    assert "func handlePacketFromHelper(_ message: NSDictionary)" in xpc_source
    assert "func handleEventFromHelper(_ message: NSDictionary)" in xpc_source
    assert "NSXPCConnection(machServiceName: machServiceName" in xpc_source
    assert "NSXPCConnection(machServiceName: machServiceName, options: [.privileged])" in xpc_source
    assert "remoteObjectProxyWithErrorHandler" in xpc_source
    assert "static func callbackInterface() -> NSXPCInterface" in xpc_source
    assert "self.connection.exportedInterface = ObstacleBridgeTunHelperXPC.callbackInterface()" in xpc_source
    assert "self.connection.exportedObject = handler" in xpc_source
    assert "final class ObstacleBridgeNSXPCTunHelperCommandTransport" in xpc_source
    assert "final class ObstacleBridgeTunHelperXPCClientCallbackHandler" in xpc_source
    assert "ObstacleBridgeTunHelperPacketEnvelope.packetFromHelperPacket(" in xpc_source
    assert "ObstacleBridgeTunHelperEventEnvelope.decode(" in xpc_source
    assert "helper response sequence mismatch" in xpc_source
    assert "helper packet response sequence mismatch" in xpc_source
    assert "final class ObstacleBridgeTunHelperXPCService" in xpc_source
    assert "private var server: ObstacleBridgeTunHelperCommandServer!" in xpc_source
    assert "ObstacleBridgeInProcessMacOSTunHelperClient(" in xpc_source
    assert 'queue: DispatchQueue(label: "ObstacleBridgeTunHelperXPCService.Backend")' in xpc_source
    assert "try server.handleXPCPayload(raw)" in xpc_source


def test_macos_packaged_xpc_btm_rejection_is_a_qualification_failure() -> None:
    elevated = (ROOT / "tests" / "integration" / "test_macos_swift_elevated.py").read_text(encoding="utf-8")
    xpc_source = (SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift").read_text(encoding="utf-8")
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    tunnel_control = (IOS_NATIVE_DIR / "ObstacleBridgeTunnelControl.swift").read_text(encoding="utf-8")

    # The strict packet-carry lane starts the built app bundle and requires an
    # actual XPC transport. The separate HostRunner functional lane starts the
    # same bundled executable after explicit elevation and verifies its normal
    # XPC-or-loopback choice. The /Applications copy is only for destructive
    # stale-package repair coverage and cannot mask either result.
    assert "def test_macos_swift_elevated_packaged_xpc_helper_carries_packets_when_approved" in elevated
    assert "_run_swift_elevated_packet_carry(tmp_path, require_packaged_xpc=True)" in elevated
    assert 'transportKind: "xpc"' in (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert "'fullPath is nil'; this is a failing packaged-XPC qualification result, not an approval skip" in elevated
    assert "SMAppServiceActivationTest.app" in elevated
    elevated_wrapper = (ROOT / "scripts" / "run_macos_swift_elevated_tests.sh").read_text(encoding="utf-8")
    assert "--app-bundle" in elevated_wrapper
    assert "--interactive-elevation" in elevated_wrapper
    assert "--run-packaged-xpc-qualification" in elevated_wrapper
    assert 'MARK_EXPRESSION="macos_elevated and not macos_xpc_qualification"' in elevated_wrapper
    assert "exec sudo \"$0\" \"$@\"" in elevated_wrapper
    assert 'OBSTACLEBRIDGE_GITHUB_ACTIONS="${GITHUB_ACTIONS:-}"' in elevated_wrapper
    assert "OBSTACLEBRIDGE_MACOS_APP_BUNDLE" in elevated_wrapper
    runtime_config = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    assert "OBSTACLEBRIDGE_APP_RUNTIME_CONFIG" in elevated
    assert "ObstacleBridgeRuntimeConfig.appRuntimeConfigOverrideEnvironmentKey" in tunnel_control
    assert "ObstacleBridgeRuntimeConfig.appRuntimeConfigOverrideEnvironmentKey" in (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert "appRuntimeConfigOverrideEnvironmentKey = \"OBSTACLEBRIDGE_APP_RUNTIME_CONFIG\"" in runtime_config
    assert '"iOS_TUN_connector": {"packetflow_connector": "swift_host_runner"}' in elevated
    assert "launch_via_launchservices" in elevated
    assert '"/usr/bin/open"' in elevated
    assert '"/bin/launchctl", "asuser"' in elevated
    assert 'if package.get("xpc_reachable") is True:' in elevated
    assert 'assert swift_helper["transport"] == "loopback"' in elevated
    assert "force_loopback_transport: bool = False" in elevated
    assert "try server.handleXPCPacketPayload(raw)" in xpc_source
    assert "self?.sendPacketFromHelper(packet)" in xpc_source
    assert "self?.sendEventFromHelper(event: event, payload: payload)" in xpc_source
    assert "clientCallbackProxy()?.handlePacketFromHelper" in xpc_source
    assert "clientCallbackProxy()?.handleEventFromHelper" in xpc_source
    assert "backend.runtimeSnapshot.payload()" in xpc_source
    assert "privileged helper XPC command handling is not implemented yet" not in xpc_source
    assert "final class ObstacleBridgeTunHelperXPCListenerDelegate" in xpc_source
    assert "NSXPCListenerDelegate" in xpc_source
    assert "newConnection.remoteObjectInterface = ObstacleBridgeTunHelperXPC.callbackInterface()" in xpc_source
    assert "bundledPrivilegedHostRunnerURL()" in tunnel_control
    assert "with administrator privileges" in tunnel_control
    assert "privilegedHostRunnerExecutableName = \"ObstacleBridgeHostRunner\"" in tunnel_control
    assert elevated.count("@pytest.mark.macos_xpc_qualification") == 3
    assert 'status = _local_admin_json(admin_port, "/api/tun-routing/status", timeout=5.0)' in elevated
    assert 'last_admin_error = f"{type(exc).__name__}: {exc}"' in elevated

    assert 'HELPER_BINARY_PATH="${BUILD_DIR}/ObstacleBridgeTunHelper"' in build_script
    assert 'APP_LAUNCHDAEMONS_DIR="${APP_CONTENTS_DIR}/Library/LaunchDaemons"' in build_script
    assert 'codesign --force --sign "${APP_CODESIGN_IDENTITY}" --identifier "${HELPER_BUNDLE_ID}" --timestamp=none "${APP_MACOS_DIR}/${HELPER_EXECUTABLE_NAME}"' in build_script
    assert 'codesign --force --sign "${APP_CODESIGN_IDENTITY}" --identifier "${APP_BUNDLE_ID}.HostRunner" --timestamp=none "${APP_MACOS_DIR}/ObstacleBridgeHostRunner"' in build_script
    assert "--deep" not in build_script
    assert "compiling macOS TUN privileged helper skeleton" in build_script
    assert "ObstacleBridgeTunPrivilegedHelperMain.swift" in build_script
    assert "ObstacleBridgeTunHelperXPCTransport.swift" in build_script
    helper_build = build_script[build_script.index('echo "[build_macos_app] compiling macOS TUN privileged helper skeleton"'):build_script.index('echo "[build_macos_app] preparing macOS app bundle"')]
    assert "ObstacleBridgeMacOSProtocolV1TunHelperServer.swift" in helper_build
    assert "ObstacleBridgeTunPrivilegedHelperMain.swift" in helper_build
    assert 'cp "${HELPER_BINARY_PATH}" "${APP_MACOS_DIR}/${HELPER_EXECUTABLE_NAME}"' in build_script
    assert 'cat > "${HELPER_PLIST}" <<EOF' in build_script
    assert "<key>AssociatedBundleIdentifiers</key>" in build_script
    assert "<string>${APP_BUNDLE_ID}</string>" in build_script
    assert "<key>BundleProgram</key>" in build_script
    assert "Contents/MacOS/${HELPER_EXECUTABLE_NAME}" in build_script
    assert "<key>${HELPER_BUNDLE_ID}.xpc</key>" in build_script


def test_macos_explicit_app_bundle_artifact_requires_complete_packaged_helper(tmp_path: Path) -> None:
    app_bundle = tmp_path / "ObstacleBridge.app"
    macos_dir = app_bundle / "Contents" / "MacOS"
    plist_dir = app_bundle / "Contents" / "Library" / "LaunchDaemons"
    for path in (
        macos_dir / "ObstacleBridge",
        macos_dir / "ObstacleBridgeHostRunner",
        macos_dir / "ObstacleBridgeTunHelper",
        plist_dir / "com.obstaclebridge.macos.ObstacleBridge.TunHelper.plist",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture", encoding="utf-8")
        path.chmod(0o755)

    artifact = _configured_macos_app_artifact(
        {"OBSTACLEBRIDGE_MACOS_APP_BUNDLE": str(app_bundle)}, variant="normal"
    )

    assert artifact is not None
    assert artifact.app_bundle == app_bundle.resolve()
    assert artifact.binary_path == macos_dir / "ObstacleBridgeHostRunner"


def test_macos_tun_helper_package_status_validates_bundled_helper_version(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    helper_path = artifact.app_bundle / "Contents" / "MacOS" / "ObstacleBridgeTunHelper"
    completed = subprocess.run(
        [str(helper_path), "--status-json"],
        capture_output=True,
        text=True,
        check=True,
    )
    helper_status = json.loads(completed.stdout)
    assert helper_status["ok"] is True
    assert helper_status["helper_version"] == "1"
    assert "OPEN_TUN" in helper_status["supported_commands"]
    assert "PACKET_TO_HELPER" in helper_status["supported_frame_kinds"]

    source_path = tmp_path / "helper_package_status_probe.swift"
    binary_path = tmp_path / "helper_package_status_probe"
    source_path.write_text(
        textwrap.dedent(
            """
            import Foundation

            @main
            struct HelperPackageStatusProbe {
                static func main() throws {
                    let appBundleURL = URL(fileURLWithPath: CommandLine.arguments[1])
                    let status = ObstacleBridgeMacOSTunHelperService.statusSnapshot(appBundleURL: appBundleURL)
                    let data = try JSONSerialization.data(withJSONObject: status, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_tun_helper_contract_probe(source_path, binary_path)
    status_completed = subprocess.run(
        [str(binary_path), str(artifact.app_bundle)],
        capture_output=True,
        text=True,
        check=True,
    )
    status = json.loads(status_completed.stdout)
    assert status["bundled_helper_present"] is True
    assert status["launch_daemon_plist_present"] is True
    assert status["bundled_helper_status_ok"] is True
    assert status["bundled_helper_version"] == status["expected_helper_version"] == "1"
    assert status["helper_version_matches_expected"] is True
    assert status["helper_package_valid"] is True
    assert status["repair_action"] == ""
    assert status["repair_hint"] == ""


def test_macos_packaged_tun_helper_interoperates_with_python_common_ipc() -> None:
    artifact = build_macos_swift_artifact()
    helper_path = artifact.app_bundle / "Contents" / "MacOS" / "ObstacleBridgeTunHelper"
    # Darwin's sockaddr_un path is limited to 104 bytes. pytest's per-test
    # directory can exceed that, so keep this real Unix socket path short.
    socket_path = Path("/tmp") / f"ob-ipc1h-{uuid.uuid4().hex}.sock"
    process = subprocess.Popen(
        [str(helper_path), "--tun-helper-server", str(socket_path), "test-token", "--idle-sec", "5"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 5
        while not socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert socket_path.exists()

        from obstacle_bridge.bridge_tun_helper_client import TunHelperClient

        async def probe() -> dict:
            client = TunHelperClient(socket_path=str(socket_path), session_token="test-token")
            await client.connect()
            try:
                return await client.snapshot()
            finally:
                await client.close()

        assert asyncio.run(probe())["backend"] == "darwin-native"
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        with contextlib.suppress(FileNotFoundError):
            socket_path.unlink()


def test_macos_packaged_tun_helper_exits_after_authenticated_owner_loss() -> None:
    artifact = build_macos_swift_artifact()
    helper_path = artifact.app_bundle / "Contents" / "MacOS" / "ObstacleBridgeTunHelper"
    socket_path = Path("/tmp") / f"ob-ipc1h-owner-loss-{uuid.uuid4().hex}.sock"
    process = subprocess.Popen(
        [str(helper_path), "--tun-helper-server", str(socket_path), "test-token", "--idle-sec", "0.5"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 5
        while not socket_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert socket_path.exists()

        from obstacle_bridge.bridge_tun_helper_client import TunHelperClient

        async def connect_and_release() -> None:
            client = TunHelperClient(socket_path=str(socket_path), session_token="test-token")
            await client.connect()
            await client.close()

        asyncio.run(connect_and_release())
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert process.poll() == 0
        assert not socket_path.exists()
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)
        with contextlib.suppress(FileNotFoundError):
            socket_path.unlink()


def test_macos_packaged_host_runner_bootstraps_native_admin_child_and_exits_on_owner_loss(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    admin_web_dir = tmp_path / "admin_web"
    admin_web_dir.mkdir()
    (admin_web_dir / "index.html").write_text("<main>native-admin-browser</main>", encoding="utf-8")
    parent_control, child_control = socket.socketpair()
    parent_lifetime, child_lifetime = socket.socketpair()
    parent_log, child_log = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    process = subprocess.Popen(
        [
            str(artifact.binary_path),
            "--admin-worker-control-fd", str(child_control.fileno()),
            "--admin-worker-lifetime-fd", str(child_lifetime.fileno()),
            "--generation", "7",
            "--log-fd", str(child_log.fileno()),
        ],
        pass_fds=(child_control.fileno(), child_lifetime.fileno(), child_log.fileno()),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    child_control.close()
    child_lifetime.close()
    child_log.close()
    parent_control.settimeout(3)
    parent_log.settimeout(3)
    try:
        from obstacle_bridge.worker_ipc import WorkerIPCFrameKind, decode_control, encode_control, frame_size, try_decode_frame

        def receive_control() -> dict:
            header = parent_control.recv(20)
            assert len(header) == 20
            size = frame_size(header)
            assert size is not None
            body = parent_control.recv(size)
            assert len(body) == size
            decoded = try_decode_frame(header + body)
            assert decoded is not None and not decoded[1]
            return decode_control(decoded[0])

        parent_control.sendall(encode_control(WorkerIPCFrameKind.HELLO, 7, {
            "v": 1, "kind": "worker.hello", "role": "supervisor", "capabilities": ["admin.control"], "generation": 7,
        }))
        assert receive_control() == {
            "v": 1, "kind": "worker.hello", "role": "admin", "capabilities": ["admin.control"], "generation": 7,
        }
        parent_control.sendall(encode_control(WorkerIPCFrameKind.REQUEST, 7, {"v": 1, "kind": "admin.start", "args": {"admin_web_bind": "127.0.0.1", "admin_web_port": 0, "admin_web_dir": str(admin_web_dir), "telemetry_spool_directory": str(tmp_path / "telemetry"), "admin_web_auth_disable": False, "admin_web_username": "admin", "admin_web_password": "secret"}, "log_root_level": 0}))
        request = receive_control()
        assert request["kind"] == "admin.call"
        assert request["id"] == "bootstrap-status"
        assert request["method"] == "get_status_snapshot"
        assert request["args"] == [] and request["kwargs"] == {}
        assert isinstance(request["deadline"], float)
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": request["id"], "ok": True, "result": {},
        }))
        ready = receive_control()
        assert ready["v"] == 1 and ready["kind"] == "admin.ready"
        assert ready["implementation"] == "native" and ready["generation"] == 7
        assert isinstance(ready["port"], int) and ready["port"] > 0
        assert process.poll() is None
        assert json.loads(parent_log.recv(8192)) == {
            "v": 1, "name": "admin.native", "level": "INFO", "levelno": 20,
            "message": "native_admin_ready", "process": process.pid, "thread": "native",
            "created": pytest.approx(time.time(), abs=3),
        }
        result: dict[str, object] = {}
        failures: list[BaseException] = []

        def reject_system_proxy_lookup() -> dict:
            raise AssertionError("local child qualification must not consult system proxies")

        monkeypatch.setattr(urllib.request, "getproxies", reject_system_proxy_lookup)
        local_cookies = http.cookiejar.CookieJar()
        local_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(local_cookies),
        )

        def local_json(path: str) -> dict[str, object]:
            with local_opener.open(f"http://127.0.0.1:{ready['port']}{path}", timeout=3) as response:
                return json.loads(response.read())

        def local_text(path: str) -> str:
            with local_opener.open(f"http://127.0.0.1:{ready['port']}{path}", timeout=3) as response:
                return response.read().decode("utf-8")

        def local_post_json(path: str, payload: dict[str, object], timeout: int = 3) -> dict[str, object]:
            request = urllib.request.Request(
                f"http://127.0.0.1:{ready['port']}{path}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with local_opener.open(request, timeout=timeout) as response:
                return json.loads(response.read())

        auth_state = local_json("/api/auth/state")
        assert auth_state["auth_required"] is True and auth_state["authenticated"] is False
        challenge = local_json("/api/auth/challenge")
        proof = hashlib.sha256(f"{challenge['seed']}:admin:secret".encode("utf-8")).hexdigest()
        assert local_post_json("/api/auth/login", {"challenge_id": challenge["challenge_id"], "proof": proof})["authenticated"] is True
        assert local_json("/api/health") == {"ok": True}

        legacy_live: dict[str, object] = {}

        def fetch_legacy_live_snapshot() -> None:
            try:
                legacy_live.update(local_json("/api/live?topic=peers"))
            except BaseException as error:
                failures.append(error)

        legacy_live_thread = threading.Thread(target=fetch_legacy_live_snapshot)
        legacy_live_thread.start()
        legacy_live_request = receive_control()
        assert legacy_live_request["method"] == "get_peer_connections_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": legacy_live_request["id"], "ok": True,
            "result": {"peers": [{"id": "legacy-live"}]},
        }))
        legacy_live_thread.join(timeout=3)
        assert not legacy_live_thread.is_alive() and not failures
        assert legacy_live == {"peers": [{"id": "legacy-live"}]}

        # Native Admin starts with Python's browser-default snapshots and adds
        # its bounded metadata/TUN documents only when requested.
        session_cookie = next(f"{cookie.name}={cookie.value}" for cookie in local_cookies)
        live_messages: list[dict[str, object]] = []

        def fetch_native_live_session() -> None:
            try:
                with contextlib.closing(_websocket_connect(
                    "127.0.0.1", int(ready["port"]), headers={"Cookie": session_cookie}
                )) as live_socket:
                    live_messages.append(_recv_ws_json(live_socket))
                    for _ in range(4):
                        live_messages.append(_recv_ws_json(live_socket))
                    _send_ws_close(live_socket)
            except BaseException as error:
                failures.append(error)

        live_thread = threading.Thread(target=fetch_native_live_session)
        live_thread.start()
        live_payloads = {
            "get_status_snapshot": {"state": "native-live", "build": {"version": "live"}, "tun": ["native-live-tun"]},
            "get_connections_snapshot": {"tcp": [], "udp": []},
            "get_peer_connections_snapshot": {"peers": []},
        }
        for _ in range(4):
            live_request = receive_control()
            assert live_request["method"] in live_payloads
            parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
                "v": 1, "kind": "admin.reply", "id": live_request["id"], "ok": True,
                "result": live_payloads[live_request["method"]],
            }))
        live_thread.join(timeout=3)
        assert not live_thread.is_alive() and not failures
        assert live_messages[0]["type"] == "hello"
        assert live_messages[0]["topics"] == ["connections", "meta", "peers", "status"]
        assert {message["type"] for message in live_messages[1:]} == {"status", "connections", "peers", "meta"}

        scoped_live_messages: list[dict[str, object]] = []

        def fetch_scoped_native_live_session() -> None:
            try:
                with contextlib.closing(_websocket_connect(
                    "127.0.0.1", int(ready["port"]), "/api/live?topic=tun_routing", headers={"Cookie": session_cookie}
                )) as live_socket:
                    scoped_live_messages.append(_recv_ws_json(live_socket))
                    scoped_live_messages.append(_recv_ws_json(live_socket))
            except BaseException as error:
                failures.append(error)

        scoped_live_thread = threading.Thread(target=fetch_scoped_native_live_session)
        scoped_live_thread.start()
        # The prior socket may have queued one final poll while its close frame
        # crosses Network.framework. Service every bounded outstanding request
        # until the scoped browser closes after receiving its TUN document.
        for _ in range(8):
            scoped_live_request = receive_control()
            assert scoped_live_request["method"] in live_payloads
            parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
                "v": 1, "kind": "admin.reply", "id": scoped_live_request["id"], "ok": True,
                "result": live_payloads[scoped_live_request["method"]],
            }))
            scoped_live_thread.join(timeout=0.1)
            if not scoped_live_thread.is_alive():
                break
        scoped_live_thread.join(timeout=3)
        assert not scoped_live_thread.is_alive() and not failures
        assert scoped_live_messages[0]["type"] == "hello"
        assert scoped_live_messages[0]["topics"] == ["tun_routing"]
        assert scoped_live_messages[1]["type"] == "tun_routing"
        assert scoped_live_messages[1]["data"]["tun"] == ["native-live-tun"]

        def fetch_status() -> None:
            try:
                # This is a direct inherited-child listener probe. macOS system
                # proxy discovery can block before any TCP connection is made.
                result.update(local_json("/api/status"))
            except BaseException as error:
                failures.append(error)

        request_thread = threading.Thread(target=fetch_status)
        request_thread.start()
        status_request = receive_control()
        assert status_request["kind"] == "admin.call"
        assert status_request["method"] == "get_status_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": status_request["id"], "ok": True, "result": {"state": "native-child"},
        }))
        request_thread.join(timeout=3)
        assert not request_thread.is_alive() and not failures
        assert result == {"state": "native-child"}

        metadata: dict[str, object] = {}

        def fetch_metadata() -> None:
            try:
                metadata.update(local_json("/api/meta"))
            except BaseException as error:
                failures.append(error)

        metadata_thread = threading.Thread(target=fetch_metadata)
        metadata_thread.start()
        metadata_request = receive_control()
        assert metadata_request["method"] == "get_status_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": metadata_request["id"], "ok": True,
            "result": {"build": {"version": "native-test"}},
        }))
        metadata_thread.join(timeout=3)
        assert not metadata_thread.is_alive() and not failures
        assert metadata["app"] == "ObstacleBridgeMacOS"
        assert metadata["platform"] == "macos"
        assert metadata["pid"] == process.pid
        assert isinstance(metadata["uptime_sec"], int) and metadata["uptime_sec"] >= 0
        assert "dashboard_enabled" not in metadata
        assert "milestone" not in metadata
        assert metadata["build"] == {"version": "native-test"}

        def fetch_snapshot(path: str, destination: dict[str, object]) -> None:
            try:
                destination.update(local_json(path))
            except BaseException as error:
                failures.append(error)

        connections: dict[str, object] = {}
        connections_thread = threading.Thread(target=fetch_snapshot, args=("/api/connections", connections))
        connections_thread.start()
        connections_request = receive_control()
        assert connections_request["method"] == "get_connections_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": connections_request["id"], "ok": True,
            "result": {"tcp": [{"id": "native-connection"}], "udp": []},
        }))
        connections_thread.join(timeout=3)
        assert not connections_thread.is_alive() and not failures
        assert connections == {"tcp": [{"id": "native-connection"}], "udp": []}

        peers: dict[str, object] = {}
        peers_thread = threading.Thread(target=fetch_snapshot, args=("/api/peers", peers))
        peers_thread.start()
        peers_request = receive_control()
        assert peers_request["method"] == "get_peer_connections_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": peers_request["id"], "ok": True,
            "result": {"peers": [{"id": "native-peer"}]},
        }))
        peers_thread.join(timeout=3)
        assert not peers_thread.is_alive() and not failures
        assert peers == {"peers": [{"id": "native-peer"}]}

        tun_routing: dict[str, object] = {}
        tun_routing_thread = threading.Thread(target=fetch_snapshot, args=("/api/tun-routing/status", tun_routing))
        tun_routing_thread.start()
        tun_routing_request = receive_control()
        assert tun_routing_request["method"] == "get_status_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": tun_routing_request["id"], "ok": True,
            "result": {"tun": [{"id": "native-tun"}], "tun_helper": {"state": "ready"}},
        }))
        tun_routing_thread.join(timeout=3)
        assert not tun_routing_thread.is_alive() and not failures
        assert tun_routing["tun"] == [{"id": "native-tun"}]
        assert tun_routing["tun_helper"] == {"state": "ready"}

        concurrent_results: list[dict[str, object]] = []

        def fetch_concurrent_status() -> None:
            try:
                concurrent_results.append(local_json("/api/status"))
            except BaseException as error:
                failures.append(error)

        first_concurrent = threading.Thread(target=fetch_concurrent_status)
        second_concurrent = threading.Thread(target=fetch_concurrent_status)
        first_concurrent.start()
        second_concurrent.start()
        for index in range(2):
            concurrent_request = receive_control()
            assert concurrent_request["kind"] == "admin.call"
            assert concurrent_request["method"] == "get_status_snapshot"
            parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
                "v": 1, "kind": "admin.reply", "id": concurrent_request["id"], "ok": True,
                "result": {"state": "native-child", "request": index},
            }))
        first_concurrent.join(timeout=3)
        second_concurrent.join(timeout=3)
        assert not first_concurrent.is_alive() and not second_concurrent.is_alive() and not failures
        assert {item["request"] for item in concurrent_results} == {0, 1}

        assert "native-admin-browser" in local_text("/")

        config: dict[str, object] = {}

        def fetch_config() -> None:
            try:
                config.update(local_json("/api/config"))
            except BaseException as error:
                failures.append(error)

        config_thread = threading.Thread(target=fetch_config)
        config_thread.start()
        config_request = receive_control()
        assert config_request["method"] == "get_config_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": config_request["id"], "ok": True, "result": {"admin_web_bind": "127.0.0.1"},
        }))
        schema_request = receive_control()
        assert schema_request["method"] == "get_config_schema_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": schema_request["id"], "ok": True, "result": {"admin_web_bind": {"type": "string"}},
        }))
        config_thread.join(timeout=3)
        assert not config_thread.is_alive() and not failures
        assert config["ok"] is True
        assert config["config"] == {"admin_web_bind": "127.0.0.1"}
        assert config["schema"] == {"admin_web_bind": {"type": "string"}}

        telemetry: dict[str, object] = {}

        def fetch_telemetry() -> None:
            try:
                telemetry.update(local_json("/api/telemetry"))
            except BaseException as error:
                failures.append(error)

        telemetry_thread = threading.Thread(target=fetch_telemetry)
        telemetry_thread.start()
        telemetry_request = receive_control()
        assert telemetry_request["method"] == "get_telemetry_client_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": telemetry_request["id"], "ok": True,
            "result": {"enabled": True, "worker_state": "running"},
        }))
        telemetry_thread.join(timeout=3)
        assert not telemetry_thread.is_alive() and not failures
        assert telemetry == {"ok": True, "client": {"enabled": True, "worker_state": "running"}}

        updates = {"admin_web_name": "native-admin"}
        config_challenge = local_post_json("/api/config/challenge", {"updates": updates})
        updates_digest = hashlib.sha256(json.dumps(updates, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        config_proof = hashlib.sha256(
            f"{config_challenge['seed']}:admin:secret:{updates_digest}".encode("utf-8")
        ).hexdigest()
        update_result: dict[str, object] = {}

        def post_config_update() -> None:
            try:
                update_result.update(local_post_json("/api/config", {
                    "updates": updates,
                    "challenge_id": config_challenge["challenge_id"],
                    "proof": config_proof,
                }))
            except BaseException as error:
                failures.append(error)

        update_thread = threading.Thread(target=post_config_update)
        update_thread.start()
        update_request = receive_control()
        assert update_request["method"] == "update_config" and update_request["args"] == [updates]
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": update_request["id"], "ok": True, "result": [True, ""],
        }))
        updated_snapshot_request = receive_control()
        assert updated_snapshot_request["method"] == "get_config_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": updated_snapshot_request["id"], "ok": True, "result": updates,
        }))
        update_thread.join(timeout=3)
        assert not update_thread.is_alive() and not failures
        assert update_result == {"ok": True, "config": updates}

        profiles: dict[str, object] = {}

        def fetch_connection_profiles() -> None:
            try:
                profiles.update(local_json("/api/onboarding/connection-profiles"))
            except BaseException as error:
                failures.append(error)

        profiles_thread = threading.Thread(target=fetch_connection_profiles)
        profiles_thread.start()
        profiles_request = receive_control()
        assert profiles_request["method"] == "get_peer_connections_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": profiles_request["id"], "ok": True,
            "result": {"peers": [{"id": "0:1", "transport": "tcp", "state": "connected", "peer": "198.51.100.7:443"}]},
        }))
        profiles_thread.join(timeout=3)
        assert not profiles_thread.is_alive() and not failures
        assert profiles == {
            "ok": True, "count": 1,
            "profiles": [{
                "id": "live:tcp:0:1", "source": "live", "transport": "tcp", "role": "client",
                "endpoint_host": "198.51.100.7", "endpoint_port": 443,
                "label": "TCP client 198.51.100.7:443", "peer_host": "198.51.100.7", "peer_port": 443,
            }],
        }

        blueprints: dict[str, object] = {}

        def fetch_blueprints() -> None:
            try:
                blueprints.update(local_json("/api/onboarding/blueprints"))
            except BaseException as error:
                failures.append(error)

        blueprints_thread = threading.Thread(target=fetch_blueprints)
        blueprints_thread.start()
        blueprints_request = receive_control()
        assert blueprints_request["method"] == "get_connections_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": blueprints_request["id"], "ok": True,
            "result": {"tcp": [{"peer_id": "0:1", "state": "open", "local_port": 23001, "remote_destination": "198.51.100.7:443"}]},
        }))
        blueprints_thread.join(timeout=3)
        assert not blueprints_thread.is_alive() and not failures
        assert blueprints == {
            "ok": True, "count": 1,
            "blueprints": [{"peer_id": "0:1", "own_servers": [{
                "name": "bp-0:1-tcp-23001",
                "listen": {"protocol": "tcp", "bind": "0.0.0.0", "port": 23001},
                "target": {"protocol": "tcp", "host": "198.51.100.7", "port": 443},
            }]}],
        }

        invite: dict[str, object] = {}

        def generate_invite() -> None:
            try:
                invite.update(local_post_json("/api/onboarding/invite/generate", {"connection_id": "live:tcp:0:1"}))
            except BaseException as error:
                failures.append(error)

        invite_thread = threading.Thread(target=generate_invite)
        invite_thread.start()
        invite_config_request = receive_control()
        assert invite_config_request["method"] == "get_onboarding_config_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": invite_config_request["id"], "ok": True,
            "result": {"overlay_transport": "tcp", "secure_link_mode": "psk", "secure_link_psk": "portable-peer-secret"},
        }))
        invite_peers_request = receive_control()
        assert invite_peers_request["method"] == "get_peer_connections_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": invite_peers_request["id"], "ok": True,
            "result": {"peers": [{"id": "0:1", "transport": "tcp", "state": "connected", "peer": "198.51.100.7:443"}]},
        }))
        invite_thread.join(timeout=3)
        assert not invite_thread.is_alive() and not failures
        invite_token = str(invite["invite_token"])
        assert invite["ok"] is True and invite_token.startswith("ob1.")
        preview = local_post_json("/api/onboarding/invite/preview", {"invite_token": invite_token})
        assert preview["ok"] is True
        assert preview["preview"]["secure_link_psk"] == "***hidden***"
        assert preview["suggested_updates"]["secure_link_psk"] == "portable-peer-secret"

        reveal_challenge = local_post_json("/api/config/secret/secure-link-psk/challenge", {})
        reveal_proof = hashlib.sha256(
            f"{reveal_challenge['seed']}:admin:secret:secure_link_psk".encode("utf-8")
        ).hexdigest()
        reveal: dict[str, object] = {}

        def request_secret_reveal() -> None:
            try:
                reveal.update(local_post_json("/api/config/secret/secure-link-psk", {
                    "challenge_id": reveal_challenge["challenge_id"], "proof": reveal_proof,
                }, timeout=12))
            except BaseException as error:
                failures.append(error)

        reveal_thread = threading.Thread(target=request_secret_reveal)
        reveal_thread.start()
        reveal_request = receive_control()
        assert reveal_request["method"] == "get_onboarding_config_snapshot"
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": reveal_request["id"], "ok": True,
            "result": {"secure_link_psk": "portable-peer-secret"},
        }))
        reveal_thread.join(timeout=12)
        assert not reveal_thread.is_alive() and not failures
        assert reveal["ok"] is True and reveal["secret_name"] == "secure_link_psk"
        assert "portable-peer-secret" not in json.dumps(reveal)
        assert reveal["encrypted"]["algorithm"] == "AES-GCM"

        logs: dict[str, object] = {}

        def fetch_logs() -> None:
            try:
                logs.update(local_json("/api/logs?limit=7"))
            except BaseException as error:
                failures.append(error)

        logs_thread = threading.Thread(target=fetch_logs)
        logs_thread.start()
        logs_request = receive_control()
        assert logs_request["method"] == "fetch_logs" and logs_request["args"] == [7]
        parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
            "v": 1, "kind": "admin.reply", "id": logs_request["id"], "ok": True,
            "result": {"available": True, "lines": ["native-admin-ready"], "error": ""},
        }))
        logs_thread.join(timeout=3)
        assert not logs_thread.is_alive() and not failures
        assert logs["lines"] == ["native-admin-ready"]
        assert logs["available"] is True and logs["source"] == "managed"

        def invoke_control(path: str, payload: dict[str, object], method: str, *, kwargs: dict[str, object] | None = None, result: object = None) -> dict[str, object]:
            response: dict[str, object] = {}

            def post() -> None:
                try:
                    response.update(local_post_json(path, payload))
                except BaseException as error:
                    failures.append(error)

            thread = threading.Thread(target=post)
            thread.start()
            control_request = receive_control()
            assert control_request["method"] == method
            assert control_request["kwargs"] == (kwargs if kwargs is not None else payload)
            parent_control.sendall(encode_control(WorkerIPCFrameKind.RESPONSE, 7, {
                "v": 1, "kind": "admin.reply", "id": control_request["id"], "ok": True,
                "result": {"ok": True} if result is None else result,
            }))
            thread.join(timeout=3)
            assert not thread.is_alive() and not failures
            return response

        remote_services = invoke_control(
            "/api/channelmux/remote-services",
            {"remote_servers": []},
            "replace_remote_services_catalog",
            kwargs={},
            result=[True],
        )
        assert remote_services == {"ok": True, "remote_servers": []}
        assert invoke_control(
            "/api/reconnect", {"peer_id": "native-peer"}, "request_overlay_reconnect",
            kwargs={"target_peer_id": "native-peer"},
        )["ok"] is True
        assert invoke_control(
            "/api/secure-link/rekey", {"peer_id": "native-peer"}, "request_secure_link_rekey",
            kwargs={"target_peer_id": "native-peer"},
        )["ok"] is True
        assert invoke_control(
            "/api/secure-link/reload", {"peer_id": "native-peer", "scope": "all"}, "request_secure_link_reload",
            kwargs={"target_peer_id": "native-peer", "scope": "all"},
        )["ok"] is True
        assert invoke_control(
            "/api/tun-routing/control", {"enabled": True}, "request_tun_enabled",
        )["ok"] is True
        assert invoke_control(
            "/api/tun-helper/repair", {}, "request_tun_helper_repair",
        )["ok"] is True
        assert invoke_control(
            "/api/restart", {}, "request_restart", kwargs={"reason": "admin_web:/api/restart"},
        )["ok"] is True
        assert invoke_control(
            "/api/shutdown", {}, "request_shutdown", kwargs={"exit_code": 76, "reason": "admin_web:/api/shutdown"},
        )["ok"] is True
        assert local_post_json("/api/auth/logout", {}) == {"ok": True, "authenticated": False}
        parent_lifetime.close()
        assert process.wait(timeout=3) == 0
    finally:
        parent_control.close()
        parent_log.close()
        with contextlib.suppress(OSError):
            parent_lifetime.close()
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=5)


def test_macos_tun_helper_package_status_reports_stale_helper_version(tmp_path: Path) -> None:
    app_bundle = tmp_path / "ObstacleBridge.app"
    helper_dir = app_bundle / "Contents" / "MacOS"
    plist_dir = app_bundle / "Contents" / "Library" / "LaunchDaemons"
    helper_dir.mkdir(parents=True)
    plist_dir.mkdir(parents=True)
    helper_path = helper_dir / "ObstacleBridgeTunHelper"
    helper_path.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--status-json\" ]; then\n"
        "  printf '%s\\n' '{\"ok\":true,\"helper_version\":\"0\",\"supported_commands\":[\"OPEN_TUN\"],\"supported_frame_kinds\":[\"CONTROL_REQUEST\"]}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 2\n",
        encoding="utf-8",
    )
    helper_path.chmod(0o755)
    (plist_dir / "com.obstaclebridge.macos.ObstacleBridge.TunHelper.plist").write_text(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict></dict></plist>\n",
        encoding="utf-8",
    )

    source_path = tmp_path / "helper_stale_status_probe.swift"
    binary_path = tmp_path / "helper_stale_status_probe"
    source_path.write_text(
        textwrap.dedent(
            """
            import Foundation

            @main
            struct HelperStaleStatusProbe {
                static func main() throws {
                    let appBundleURL = URL(fileURLWithPath: CommandLine.arguments[1])
                    let status = ObstacleBridgeMacOSTunHelperService.statusSnapshot(appBundleURL: appBundleURL)
                    let data = try JSONSerialization.data(withJSONObject: status, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_tun_helper_contract_probe(source_path, binary_path)
    completed = subprocess.run(
        [str(binary_path), str(app_bundle)],
        capture_output=True,
        text=True,
        check=True,
    )
    status = json.loads(completed.stdout)
    assert status["bundled_helper_present"] is True
    assert status["launch_daemon_plist_present"] is True
    assert status["bundled_helper_status_ok"] is True
    assert status["bundled_helper_version"] == "0"
    assert status["expected_helper_version"] == "1"
    assert status["helper_version_matches_expected"] is False
    assert status["helper_package_valid"] is False
    assert status["install_supported"] is False
    assert status["lifecycle_phase"] == "helper_version_mismatch"
    assert status["repair_action"] == "stop_then_register"
    assert "Stop/unregister the helper" in status["repair_hint"]
    assert "does not match expected 1" in status["last_error"]


def test_macos_swift_host_runner_routes_tun_and_local_accepts_through_active_overlay_owner() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "private protocol ObstacleBridgeOverlayTransportOwning: AnyObject" in source
    assert "private func currentOverlayOwner() -> ActiveOverlayOwner?" in source
    assert 'if let activeOwner = currentOverlayOwner(),' in source
    assert "activeOwner.owner.acceptLocalUDPConnection(" in source
    assert "activeOwner.owner.acceptLocalTCPConnection(" in source
    assert "currentOverlayOwner()?.owner.sendLocalTunPacket(packet)" in source
    assert "private func overlayCurrentlyConnected() -> Bool?" in source
    assert "currentOverlayOwner()?.owner.appReady()" in source


def test_macos_host_runner_applies_core_catalog_listener_replacements() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    admin_snapshot_support = (CORE_SWIFT_DIR / "ObstacleBridgeAdminSnapshotSupport.swift").read_text(encoding="utf-8")
    for owner in (
        "ObstacleBridgeTcpOverlayTransportOwner",
        "ObstacleBridgeUdpOverlayTransportOwner",
        "ObstacleBridgeWebSocketOverlayTransportOwner",
        "ObstacleBridgeQuicOverlayTransportOwner",
    ):
        owner_source = (SHARED_NATIVE_DIR / f"{owner}.swift").read_text(encoding="utf-8")
        assert "ObstacleBridgeAppleServiceCatalog" in owner_source
        assert "serviceCatalogSink?(install)" in owner_source
        assert "withdrawRemoteServiceCatalog" in owner_source

    assert "private func applyRemoteServiceCatalog(_ install: ObstacleBridgeAppleServiceCatalog.Install)" in source
    assert "catalogTCPServiceListeners" in source
    assert "catalogUDPServiceListeners" in source
    assert "startCatalogTCPService(native)" in source
    assert "startCatalogUDPService(native)" in source
    assert "serviceCatalogSink: { [weak self] install in" in source
    assert "ObstacleBridgeRuntimeConfig.ownServiceCatalog" in source
    assert "ObstacleBridgeRuntimeConfig.remoteServiceCatalog" in source
    assert "ObstacleBridgeAdminSnapshotSupport.serviceConnectionRole(catalog: catalog)" in source
    assert "func serviceConnectionRole(catalog: String) -> String" in admin_snapshot_support


def test_macos_swift_host_runner_uses_shared_overlay_peer_endpoint_lookup() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "private func configuredOverlayPeerEndpoint(for transport: String? = nil) -> OverlayPeerEndpoint" in source
    assert "let overlayPeer = configuredOverlayPeerEndpoint(for: overlayTransport)" in source
    assert 'configuredOverlayPeerEndpoint().host' in source


def test_swift_overlay_owners_share_channelmux_tun_core() -> None:
    core = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
    adapter = (SHARED_NATIVE_DIR / "ObstacleBridgeAppleOverlayChannelAdapter.swift").read_text(encoding="utf-8")
    tcp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    ws_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    quic_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeQuicOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "enum ObstacleBridgeOverlayChannelCore" in core
    assert "static func sendLocalTunPacket(" in core
    assert "shouldDropTunDataBeforeCounterAllocation(" in core
    assert "static func handleInboundTunMuxFrame(" in core
    for owner in [tcp_owner, udp_owner, ws_owner, quic_owner]:
        assert "func handleLifecycleRotationIfDue" in owner
        assert "reportTransportLiveness(delayMilliseconds:" in owner
        assert "setCoreEffectSink" in owner
        assert "startCoreLifecycle" in owner
        assert "func applyCoreEffects(_ effects: [ObstacleBridgeOverlayCoordinatorEffect])" in owner
    assert "static func handleTCPTransportEvent(" in adapter

    for source in (tcp_owner, udp_owner, ws_owner, quic_owner):
        assert "ObstacleBridgeOverlayChannelCore.tunRows(" in source
        assert "ObstacleBridgeOverlayChannelCore.sendLocalTunPacket(" in source
        assert "ObstacleBridgeOverlayChannelCore.handleInboundTunMuxFrame(" in source
        assert "ObstacleBridgeOverlayChannelCore.handleTCPTransportEvent(" in source


def test_swift_tun_rows_include_throttle_snapshot_like_python() -> None:
    core = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
    tun_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTunRuntime.swift").read_text(encoding="utf-8")
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "bufferedFrames: Int = 0" in core
    assert 'row["throttle"] = throttle' in core
    assert 'return tunRuntime.sharedTunThrottleSnapshot(snapshot: backpressure, nowNS: nowNS)' in core
    assert 'return tunRuntime.directTunThrottleSnapshot(snapshot: backpressure, nowNS: nowNS)' in core
    assert "func directTunThrottleSnapshot(snapshot: OverlayBackpressureSnapshot, nowNS: UInt64) -> [String: Any]" in tun_runtime
    assert "func sharedTunThrottleSnapshot(snapshot: OverlayBackpressureSnapshot, nowNS: UInt64) -> [String: Any]" in tun_runtime
    assert '"applicable": true' in tun_runtime
    assert '"remaining_bytes": remainingBytes' in tun_runtime
    assert 'bufferedFrames: Int(protocolStats["buffered_frames"] as? Int ?? 0)' in udp_owner
    assert 'waitingCount: Int(protocolStats["waiting_count"] as? Int ?? 0)' in udp_owner
    assert 'inflight: Int(protocolStats["inflight"] as? Int ?? 0)' in udp_owner
    assert 'maxInflight: Int(protocolStats["max_inflight"] as? Int ?? 0)' in udp_owner
    assert "shouldDropTunDataBeforeCounterAllocation(" in core
    assert "tunPostMuxTransportDelayThresholdMS: Double = 5_000.0" in core
    assert "guard localTunSendAllowed" not in tun_runtime


def test_swift_udp_overlay_reconnect_uses_rtt_and_securelink_epoch_reset_like_python() -> None:
    peer_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayPeerRuntime.swift").read_text(encoding="utf-8")
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    secure_adapter = (CORE_SWIFT_DIR / "ObstacleBridgeSecureLinkPskTransportAdapter.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeMyUDPHeartbeatPolicy.isConnected" in peer_runtime
    assert "lastRTTOkNanoseconds != 0" in (
        ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeMyUDPCodec.swift"
    ).read_text(encoding="utf-8")
    assert "rttEstimateMilliseconds: rttEstMS" in peer_runtime
    assert "lastControlSentNanoseconds: lastControlSentNS" in peer_runtime
    assert "max(lastRttOkNS, lastRxWallNS)" not in peer_runtime
    assert "func resetTransportEpoch()" in peer_runtime
    assert "peerEngine.resetEpoch()" in peer_runtime
    assert "receiveState.reset()" in (
        ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeMyUDPCodec.swift"
    ).read_text(encoding="utf-8")
    assert "private static let secureLinkHandshakeStaleNS" in udp_owner
    assert "private static let lowerLayerUnavailableFallbackNS" in udp_owner
    assert "static let outerReadinessGrace: TimeInterval = 15.0" in (
        (CORE_SWIFT_DIR / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")
    )
    assert "maybeRecoverUnavailableAppReady(nowNS:" in udp_owner
    assert "private func appReadinessRecoveryInSeconds" in udp_owner
    assert 'snapshot["next_address_attempt_in_seconds"] = appReadinessRecoveryInSeconds() ?? NSNull()' in udp_owner
    assert 'snapshot["restart_in_seconds"] = appReadinessRecoveryInSeconds() ?? NSNull()' in udp_owner
    assert "guard rebuildSocketForPeerRotation() else" in udp_owner
    assert "adapter.handleTransportDisconnected()" in udp_owner
    assert 'resetOverlayTransportEpoch(reason: "liveness_lost")' in udp_owner
    assert 'resetOverlayTransportEpoch(reason: "peer_candidate_rotated")' in udp_owner
    assert "overlayRuntime.resetTransportEpoch()" in udp_owner
    assert "overlayLayerTransportAdapter?.beginTransportEpoch(reason: reason)" in udp_owner
    assert "runtime.handleTransportDisconnected()" in secure_adapter


def test_swift_myudp_missed_list_recovery_is_bounded_in_shared_core() -> None:
    core = (CORE_SWIFT_DIR / "ObstacleBridgeMyUDPCodec.swift").read_text(encoding="utf-8")
    assert "public static let retransmissionSweepBatchSize = 32" in core
    assert "reportedMissingSweepPending" in core
    assert "unconfirmedSweepPending" in core
    assert "nextReportedMissingSweepCandidates()" in core
    tcp_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTcpRuntime.swift").read_text(encoding="utf-8")
    assert "guard acceptingEnabled else" in tcp_runtime
    overlay_adapter = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")
    assert "enforceAuthenticatedTransportReadiness(transportConnected: transportConnected)" in overlay_adapter
    assert "secureLinkAdapter?.statusSnapshot().authenticated == true" in overlay_adapter
    assert "handleTransportDisconnected()" in overlay_adapter
    assert "reportTransportLiveness(delayMilliseconds: Double)" in overlay_adapter
    assert "defaultTransportDelayRotationGrace: TimeInterval = 30.0" in overlay_adapter
    assert "let transportDelayRotationGrace: TimeInterval" in overlay_adapter
    host_runner = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert 'ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["channelmux_transport_delay_threshold_ms"])' in host_runner
    assert 'ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["channelmux_transport_delay_rotation_delay_ms"])' in host_runner


def test_swift_websocket_reconnect_retains_logical_epoch_before_transport_generation() -> None:
    ws_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    host_runner = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    reconnect = host_runner[host_runner.index("    private func requestReconnect()") : host_runner.index("    private func requestShutdown()")]
    connect_overlay = ws_owner[
        ws_owner.index("    private func connectOverlay(coreCandidateIndex:") : ws_owner.index("    private func connectNetworkWebSocket(")
    ]

    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_macos_swift_host_runner" in reconnect
    assert "sharedWebSocketOverlayTransportOwner" in reconnect
    assert "requestTransportReconnect()" in reconnect
    assert "logicalEpochRetainedForResume" in connect_overlay
    assert "if !logicalEpochRetainedForResume { resetOverlayTransportEpoch(notifyCore: false) }" in connect_overlay
    assert connect_overlay.index("if !logicalEpochRetainedForResume") < connect_overlay.index(
        "websocketTransportGeneration += 1"
    )
    assert "private func detachLowerTransportForResume()" in ws_owner
    assert "logicalEpochRetainedForResume = true" in ws_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_swift_websocket_reconnect_retains_logical_epoch_before_transport_generation" in ws_owner


def test_swift_websocket_synchronous_open_failure_uses_core_candidate_fallback() -> None:
    ws_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    connect_overlay = ws_owner[
        ws_owner.index("    private func connectOverlay(coreCandidateIndex:") : ws_owner.index("    private func currentResolvedPeer")
    ]

    assert "overlayLayerTransportAdapter?.handleTransportDisconnected()" in connect_overlay
    assert connect_overlay.index("overlayLayerTransportAdapter?.handleTransportDisconnected()") < connect_overlay.index(
        "scheduleReconnect()"
    )


def test_swift_websocket_client_oversize_compatibility_does_not_close_transport() -> None:
    ws_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "webSocketOptions.maximumMessageSize = Int.max" in ws_owner
    assert "reportOversizedWebSocketMessageIfNeeded" in ws_owner
    assert '"ws_overlay_oversized_message_accepted"' in ws_owner


def test_swift_tcp_synchronous_open_failure_uses_core_candidate_fallback() -> None:
    tcp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    connect_overlay = tcp_owner[
        tcp_owner.index("    private func connectOverlay(coreCandidateIndex:") : tcp_owner.index("    private func startOverlayListener")
    ]

    assert 'eventSink?("tcp_overlay_connect_failed"' in connect_overlay
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_tcp_overlay_owner_serializes_public_and_network_callbacks" in connect_overlay
    assert connect_overlay.count("overlayLayerTransportAdapter?.handleTransportDisconnected()") == 2
    assert connect_overlay.index("overlayLayerTransportAdapter?.handleTransportDisconnected()") < connect_overlay.index(
        "scheduleReconnect()"
    )


def test_swift_tcp_reconnect_retains_logical_epoch_and_sends_resume_record() -> None:
    tcp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "private let tcpResumeToken = UUID().uuidString.lowercased()" in tcp_owner
    assert "sendRawOverlayWire(tcpResumeWire())" in tcp_owner
    assert "private func detachLowerTransportForResume()" in tcp_owner
    assert "logicalEpochRetainedForResume = true" in tcp_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_tcp_overlay_owner_serializes_public_and_network_callbacks" in tcp_owner


def test_swift_quic_reconnect_retains_logical_epoch_and_sends_resume_record() -> None:
    quic_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeQuicOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "private let quicResumeToken = UUID().uuidString.lowercased()" in quic_owner
    assert "enqueueOutboundWire(quicResumeWire())" in quic_owner
    assert "private func detachLowerTransportForResume()" in quic_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_quic_overlay_owner_keeps_callbacks_on_owner_queue" in quic_owner


def test_swift_stream_transports_report_throttle_metrics_like_python() -> None:
    core = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
    backpressure = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeOverlayBackpressure.swift").read_text(encoding="utf-8")
    snapshot_support = (CORE_SWIFT_DIR / "ObstacleBridgeAdminSnapshotSupport.swift").read_text(encoding="utf-8")
    tcp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    ws_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    quic_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeQuicOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "typealias OverlayEgressWindowState = ObstacleBridgeOverlayBackpressureState" in core
    assert "public enum ObstacleBridgeOverlayBackpressurePolicy" in backpressure
    assert "public static func recordEgress" in backpressure
    assert "public static func snapshot(" in backpressure
    assert "static func overlayProtocolStats(" in core
    assert "ObstacleBridgeOverlayBackpressurePolicy.snapshot" in core
    assert "static func selectedTransportRuntime(" in snapshot_support
    assert "static func selectedProtocolStats(" in snapshot_support
    assert "static func peerMetric(_ key: String" in snapshot_support
    assert "private static let lowerLayerUnavailableFallbackNS" in tcp_owner
    assert "private static let lowerLayerUnavailableFallbackNS" in ws_owner
    assert "private static let lowerLayerUnavailableFallbackNS" in quic_owner
    assert "updateLowerLayerFallback()" in tcp_owner
    assert "updateLowerLayerFallback()" in ws_owner
    assert "updateLowerLayerFallback()" in quic_owner
    assert 'scheduleReconnect()' in tcp_owner
    assert 'scheduleReconnect()' in ws_owner
    assert 'scheduleReconnect()' in quic_owner
    assert "static func peerLastIncomingAgeSeconds(" in snapshot_support

    for source in (tcp_owner, ws_owner, quic_owner):
        assert "private var lastOverlayRxWallNS: UInt64 = 0" in source
        assert '"last_rx_wall_ns": lastOverlayRxWallNS' in source
        assert "private func overlayWaitingCount() -> Int" in source
        assert "private func overlayBackpressureSnapshot() -> ObstacleBridgeChannelMuxTunRuntime.OverlayBackpressureSnapshot" in source
        assert "private func overlayProtocolStats() -> [String: Any]" in source
        assert '"protocol_stats": protocolStats' in source
        assert "bufferedFrames: overlayWaitingCount()" in source
        assert "backpressure: overlayBackpressureSnapshot()" in source
        assert "maxInflight: 1" in source
        assert "ObstacleBridgeOverlayChannelCore.recordOverlayEgress(" in source
    assert "private var rttEstMS: Double?" in ws_owner
    assert "func encodeClientPing(txNS: UInt64, echoNS: UInt64)" in (
        CORE_SWIFT_DIR / "ObstacleBridgeWebSocketOverlayRuntime.swift"
    ).read_text(encoding="utf-8")
    assert "scheduleNextRTTPing(generation: generation)" in ws_owner
    assert '"rtt_est_ms": rttEstMS ?? NSNull()' in ws_owner
    assert '"transmit_delay_est_ms": transmitDelayEstMSValue() ?? NSNull()' in ws_owner


def test_swift_udp_status_reports_inflight_separately_from_buffered_frames() -> None:
    host_runner = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    packet_tunnel = (IOS_NATIVE_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    udp_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayPeerRuntime.swift").read_text(encoding="utf-8")
    runtime_config = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    runtime_config_policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")

    assert '"inflight": protocolStats["inflight"] ?? 0' in host_runner
    assert '"inflight": protocolStats["inflight"] ?? 0' in packet_tunnel
    assert '"buffered_frames": core.waitingRecordCount' in udp_runtime
    assert '"waiting_count": core.waitingRecordCount' in udp_runtime
    assert '"inflight": core.outstandingCounters.count' in udp_runtime
    assert '"max_inflight": core.maximumInFlight' in udp_runtime
    assert 'schemaItem(key: "max_inflight"' in runtime_config_policy
    assert "static func overlayMaxInflight(from payload: [String: Any]) -> Int" in runtime_config
    assert "maxInFlight: ObstacleBridgeRuntimeConfig.overlayMaxInflight(from: settings.runtimeConfig)" in packet_tunnel
    assert "maxInFlight: ObstacleBridgeRuntimeConfig.overlayMaxInflight(from: runtimeConfig)" in host_runner


def test_swift_runtime_config_keeps_component_log_levels_concrete() -> None:
    runtime_config = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    runtime_policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")

    assert 'payload["log_proxy_provider"] = "WARNING"' in runtime_config
    assert 'payload["proxy_provider_worker_native_executable"] = NSNull()' in runtime_config
    assert 'schemaItem(key: "log_file", description: "Optional debug log file path; null disables file logging.", defaultValue: NSNull())' in runtime_policy
    assert 'schemaItem(key: "ws_peer", description: "Optional remote WebSocket peer host", defaultValue: NSNull())' in runtime_policy
    assert 'schemaItem(key: "proxy_provider_worker_native_executable", description: "Optional private native proxy worker executable.", defaultValue: NSNull())' in runtime_policy
    assert 'key: "log_channel_mux"' in runtime_policy
    assert 'defaultValue: "WARNING"' in runtime_policy
    assert "private static func loggingLevelValue" in runtime_policy


def test_swift_peer_status_includes_direct_tun_throttle_for_single_peer_mode() -> None:
    support = (CORE_SWIFT_DIR / "ObstacleBridgeAdminSnapshotSupport.swift").read_text(encoding="utf-8")

    assert "rowMatchesPeer(row, peerID: peerID, protocolKey: key)" in support
    assert 'protocolKey == "tun"' in support
    assert "peerID == 1" in support
    assert 'String(describing: row["state"] ?? "connected").lowercased() != "listening"' in support


def test_macos_swift_host_runner_serves_admin_from_snapshot_cache() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    shared_probe_support = (CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsSupport.swift").read_text(encoding="utf-8")
    probe_resolver = (SHARED_NATIVE_DIR / "ObstacleBridgeTunProbeAddressResolver.swift").read_text(encoding="utf-8")
    core_probe_policy = (CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsPolicy.swift").read_text(encoding="utf-8")

    assert "private let adminSnapshotQueue = DispatchQueue(label: \"ObstacleBridgeHostRunner.AdminSnapshots\")" in source
    assert "private var adminSnapshotTimer: DispatchSourceTimer?" in source
    assert "private func startAdminSnapshotPublisher()" in source
    assert "private func refreshAdminSnapshotCache(sync: Bool = false)" in source
    assert "func adminStatusSnapshot() -> [String: Any] {\n        refreshAdminSnapshotCache(sync: true)\n        return snapshot()\n    }" in source
    assert "func snapshot() -> [String: Any] {\n        cachedStatusOrBuild()\n    }" in source
    assert "func adminConnectionsSnapshot() -> [String: Any] {\n        refreshAdminSnapshotCache(sync: true)\n        return connectionsSnapshot()\n    }" in source
    assert "private func connectionsSnapshot() -> [String: Any] {\n        cachedConnectionsOrBuild()\n    }" in source
    assert "func adminTunRoutingSnapshot() -> [String: Any] {\n        refreshAdminSnapshotCache(sync: true)\n        return tunRoutingSnapshotWithVerification(cachedTunRoutingOrBuild())\n    }" in source
    assert "private func tunRoutingVerificationPayload(payload: [String: Any]) -> [String: Any]" in source
    assert '"tun_config": configCheck' in source
    assert '"tun_connectivity": macOSInternalTunVerification(' in source
    assert '"tun_global_connectivity": macOSInternalTunVerification(' in source
    assert 'let resolvedPeer = resolvedPeerSnapshot(transport: transport, transportRuntime: transportRuntime)' in source
    assert '"peer": resolvedPeer ?? configuredPeerEndpoint' in source
    assert '"resolved_peer": resolvedPeer ?? NSNull()' in source
    assert '"resolved_peer_family": resolvedPeer?["family"] ?? NSNull()' in source
    assert "private func resolvedPeerSnapshot(transport: String, transportRuntime: [String: Any]) -> [String: Any]?" in source
    assert 'target: peerTarget' in source
    assert 'target: globalHost' in source
    assert 'private func macOSInternalTunVerification(probeKind: String, target: String, ifname: String, timeoutSeconds: TimeInterval) -> [String: Any]' in source
    assert '"method": "internal_icmp_echo"' in core_probe_policy
    assert '"resolved_target": resolvedTarget' in core_probe_policy
    assert '"name_resolution": nameResolution' in core_probe_policy
    assert 'private func tunProbeNameResolution(status: String, resolvedIP: String = "", detail: String = "") -> [String: Any]' not in source
    assert '"last_success_ago_s": NSNull()' in core_probe_policy
    assert "let payload = ObstacleBridgeTunPing.probePayload(" in source
    assert 'private var tunICMPStageCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeTunICMPStageCounts()' in source
    assert 'private var tunProbeBoundaryCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeTunProbeBoundaryCounts()' in source
    assert 'private var localReplyStageCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeLocalReplyStageCounts()' in source
    assert 'private var tunProbeLastTimeoutDiag: [String: Any] = [:]' in source
    assert '"tun_icmp_stage_counts": tunICMPStageCounts,' in source
    assert '"tun_probe_boundary_counts": tunProbeBoundaryCounts,' in source
    assert '"tun_local_reply_stage_counts": localReplyStageCounts,' in source
    assert '"tun_probe_last_timeout_diag": tunProbeLastTimeoutDiag,' in source
    assert 'recordTunProbeBoundary("probe_attempt_started")' in source
    assert 'recordTunProbeBoundary("probe_waiter_registered")' in source
    assert 'recordTunProbeBoundary("probe_injected_local_virtual")' in source
    assert 'recordTunICMPStage("from_local_tun_read")' in source
    assert 'recordTunICMPStage("overlay_tx_before_send_app")' in source
    assert 'recordTunICMPStage("local_reply_before_overlay_send")' in source
    assert 'recordTunProbeBoundary("probe_send_completed")' in source
    assert 'recordTunProbeBoundary("probe_timeout")' in source
    assert 'recordTunProbeBoundary("probe_reply_consumed_before_local_write")' in source
    assert 'recordTunICMPStage("from_peer_before_local_write")' in source
    assert 'recordTunICMPStage("to_local_tun_written")' in source
    assert 'recordTunICMPStage("local_reply_virtual_probe_delivery")' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.recordTunICMPStage(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.recordTunProbeBoundary(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeLabel(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeCacheKey(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeKindCode(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.sourceProbeFamilies(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.sourceAddressForProbeFamily(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.resolveTunProbeTarget(' in source
    assert 'resolver: ObstacleBridgeTunProbeAddressResolver.resolveHost' in source
    assert 'getaddrinfo' in probe_resolver
    assert 'private func sourceProbeFamilies() -> [Int32]' not in source
    assert 'private func sourceAddressForProbeFamily(_ family: Int32) -> String' not in source
    assert 'private func resolveTunProbeTarget(_ target: String, candidateFamilies: [Int32]) -> (target: String?, family: Int32, error: String)' not in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.observeTunProbeReply(' in source
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeRuntimeDiagSnapshot(' in source
    assert 'private var tunProbeWaiters: [ObstacleBridgeTunProbeWaiterKey: ObstacleBridgeTunProbeWaiterState] = [:]' in source
    assert 'private var tunProbeHistory: [String: ObstacleBridgeTunProbeHistory] = [:]' in source
    assert '"probe_reply_matched"' in shared_probe_support
    assert '"probe_reply_unmatched"' in shared_probe_support
    assert '"overlay_rx_after_unpack"' in shared_probe_support
    assert "currentOverlayOwner()?.owner.sendLocalTunPacket(packet)" in source
    assert 'let tunHelper = status["tun_helper"] as? [String: Any] ?? macOSTunHelperStatusSnapshot()' in source
    assert 'tunRouting["tun_helper"] = tunHelper' in source
    assert 'tunRouting["tun_control"] = tunControlSnapshot(for: tunHelper, routing: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: runtimeConfig))' in source
    assert 'let tunHelper = snapshotUncached()["tun_helper"] as? [String: Any] ?? macOSTunHelperStatusSnapshot()' in source
    assert 'payload["tun_helper"] = tunHelper' in source
    assert 'payload["tun_control"] = tunControlSnapshot(for: tunHelper, routing: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: runtimeConfig))' in source


def test_macos_swift_host_runner_keeps_quic_owner_iOS13_compilable() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "func stop()\n    func connectionRows()" in source
    assert "@available(iOS 15.0, *)\nextension ObstacleBridgeQuicOverlayTransportOwner: ObstacleBridgeOverlayTransportOwning {}" in source
    assert "private var sharedQuicOverlayTransportOwner: ObstacleBridgeOverlayTransportOwning?" in source
    assert 'guard #available(iOS 15.0, *) else {' in source
    assert 'handleSharedOverlayOwnerEvent(event: "quic_overlay_unavailable"' in source


def test_macos_swift_host_runner_peer_status_aggregates_connection_traffic_like_python() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "private let peerTrafficRateLock = NSLock()" in source
    assert "private var peerTrafficRateState: [String: (timestamp: TimeInterval, rxBytes: Int, txBytes: Int)] = [:]" in source
    assert "private func peerTrafficTotals(from connections: [String: Any]) -> (rxBytes: Int, txBytes: Int)" in source
    assert 'for key in ["udp", "tcp", "tun"]' in source
    assert 'rxBytes += Self.intValue(from: stats["rx_bytes"]) ?? 0' in source
    assert 'txBytes += Self.intValue(from: stats["tx_bytes"]) ?? 0' in source
    assert "private func trafficSnapshot(peerID: String, rxBytes rawRXBytes: Int, txBytes rawTXBytes: Int) -> [String: Any]" in source
    assert '"rx_bytes_per_sec": rxRate' in source
    assert '"tx_bytes_per_sec": txRate' in source
    assert '"traffic": trafficSnapshot(peerID: "1", rxBytes: trafficTotals.rxBytes, txBytes: trafficTotals.txBytes)' in source
    assert "peerTrafficRateLock.lock()" in source


def test_macos_swift_host_runner_peer_status_reports_python_reconnect_timer_fields() -> None:
    host_runner = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    transport_sources = [
        (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8"),
        (SHARED_NATIVE_DIR / "ObstacleBridgeQuicOverlayTransportOwner.swift").read_text(encoding="utf-8"),
        (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8"),
    ]

    assert '"next_address_attempt_in_seconds": ObstacleBridgeAdminSnapshotSupport.peerMetric(' in host_runner
    assert '"restart_in_seconds": ObstacleBridgeAdminSnapshotSupport.peerMetric(' in host_runner
    assert "let protocolConnected = connectionLayers.first(where:" in host_runner
    assert '"connected": protocolConnected' in host_runner
    for source in transport_sources:
        assert "private var nextReconnectAttemptDeadlineNS: UInt64?" in source
        assert '"next_address_attempt_in_seconds": nextAddressAttemptInSeconds() ?? NSNull()' in source
        assert '"restart_in_seconds": NSNull()' in source
        assert "private func nextAddressAttemptInSeconds() -> Double?" in source
        assert "DispatchTime.now().uptimeNanoseconds + UInt64(reconnectRetryDelayMS) * 1_000_000" in source


def test_macos_swift_host_runner_keeps_secure_link_connection_time_stable() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "private var secureLinkSnapshotSessionID: UInt64 = 0" in source
    assert "private var transportConnectedSinceUnixTs: Int?" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_macos_swift_host_runner_keeps_secure_link_connection_time_stable" in source
    assert "private var secureLinkLastAuthenticatedUnixTs: Int?" in source
    assert "secureLinkSnapshotSessionID != snapshot.sessionID" in source
    assert "transportConnected: protocolConnected" in source
    assert "if let transportConnected" in source
    assert '"connected_since_unix_ts": transportConnectedSinceUnixTs ?? NSNull()' in source


def test_swift_peer_resolution_maps_ipv4_fallback_on_ipv6_socket_like_python() -> None:
    resolver = (SHARED_NATIVE_DIR / "ObstacleBridgePeerAddressResolver.swift").read_text(encoding="utf-8")
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    packet_tunnel = (IOS_NATIVE_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")

    assert "resolveMode: ResolveMode" in resolver
    assert "guard resolveMode == .ipv6 else {" not in resolver
    assert "resolveAddress(host: ipv4MappedIPv6(candidate.host)" in resolver
    assert "let resolveMode = ObstacleBridgePeerAddressResolver.ResolveMode(rawValue: peerResolveFamily)" in udp_owner
    assert "resolveMode: resolveMode," in udp_owner
    assert "setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY" in udp_owner
    assert "EAFNOSUPPORT" in udp_owner
    assert "resolveMode: ObstacleBridgePeerAddressResolver.ResolveMode(rawValue: peerResolveFamily)" in packet_tunnel
    assert "candidatesUsableOnCurrentNetwork" in resolver
    assert "hasGlobalIPv6InterfaceAddress" in resolver
    assert "isLinkLocal" in resolver
    assert "isUniqueLocal" in resolver
    assert "candidatesUsableOnCurrentNetwork(try ObstacleBridgePeerAddressResolver.resolvePeerAddresses(" in packet_tunnel


def test_swift_peer_address_protocol_normalizes_ipv4_mapped_ipv6() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgePeerAddressProtocolRuntime.swift").read_text(encoding="utf-8")

    assert "ipv6.prefix(10).allSatisfy({ $0 == 0 })" in runtime
    assert "ipv6[10] == 0xff, ipv6[11] == 0xff" in runtime
    assert "return (4, Data(ipv6.suffix(4)))" in runtime
    assert "private(set) var observedPublicPort: Int?" in runtime
    assert "private static func encodePort(_ port: Int) -> Data" in runtime


def test_macos_shared_udp_retry_policy_remains_nonterminal() -> None:
    coordinator = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeOverlayCoordinator.swift").read_text(encoding="utf-8")
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "maximumAttempts: Int = .max" in coordinator
    assert "handleTransportDisconnected()" in udp_owner
    assert "guard rebuildSocketForPeerRotation(installReceiveSource: false) else" in udp_owner
    assert "Core will advance to the next resolved candidate" in udp_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_macos_shared_udp_retry_policy_remains_nonterminal" in udp_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects" in udp_owner
    assert "resetOverlayTransportEpoch(reason:" in udp_owner


def test_swift_peer_resolution_probe_keeps_ipv4_fallback_for_prefer_ipv6(tmp_path: Path) -> None:
    source_path = tmp_path / "PeerResolutionProbe.swift"
    binary_path = tmp_path / "peer-resolution-probe"
    source_path.write_text(
        textwrap.dedent(
            r"""
            import Foundation
            import Darwin

            @main
            struct PeerResolutionProbeMain {
                static func main() throws {
                    let candidates = try ObstacleBridgePeerAddressResolver.resolvePeerAddresses(
                        host: "[2001:db8::10],198.51.100.10",
                        port: 4433,
                        resolveFamily: "prefer-ipv6",
                        bindHost: "::",
                        errorDomain: "PeerResolutionProbe"
                    )
                    let mode = ObstacleBridgePeerAddressResolver.ResolveMode(rawValue: "prefer-ipv6")
                    let normalized = try candidates.map {
                        try ObstacleBridgePeerAddressResolver.normalizePeerCandidate(
                            $0,
                            socketFamily: AF_INET6,
                            resolveMode: mode,
                            errorDomain: "PeerResolutionProbe"
                        )
                    }
                    let excluded = ObstacleBridgeRuntimeConfig.effectiveExcludedRoutes(
                        from: [
                            "overlay_transport": "myudp",
                            "udp_session": [
                                "peer_resolve_family": "prefer-ipv6",
                                "udp_bind": "::",
                                "udp_peer": "[2001:db8::10],198.51.100.10",
                                "udp_peer_port": 4433,
                            ],
                        ],
                        baseIPv4: ["127.0.0.0/8"],
                        baseIPv6: ["::1/128"]
                    )
                    let payload: [String: Any] = [
                        "candidate_count": candidates.count,
                        "candidate_families": candidates.map { ObstacleBridgePeerAddressResolver.familyName($0.family) },
                        "excluded4": excluded.ipv4,
                        "excluded6": excluded.ipv6,
                        "normalized_hosts": normalized.map { $0.host },
                        "normalized_families": normalized.map { ObstacleBridgePeerAddressResolver.familyName($0.family) },
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_runtime_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=True)
    payload = json.loads(completed.stdout)
    assert payload["candidate_count"] == 2
    assert payload["candidate_families"] == ["ipv6", "ipv4"]
    assert payload["normalized_families"] == ["ipv6", "ipv6"]
    assert payload["normalized_hosts"][0] == "2001:db8::10"
    assert payload["normalized_hosts"][1].startswith("::ffff:")
    assert payload["excluded4"] == ["127.0.0.0/8", "198.51.100.10/32"]
    assert payload["excluded6"] == ["::1/128", "2001:db8::10/128", "::ffff:198.51.100.10/128"]


def test_swift_peer_resolution_prefer_ipv6_keeps_ipv4_literal_native_until_socket_normalization(
    tmp_path: Path,
) -> None:
    source_path = tmp_path / "PeerResolutionIPv4LiteralProbe.swift"
    binary_path = tmp_path / "peer-resolution-ipv4-literal-probe"
    source_path.write_text(
        textwrap.dedent(
            r"""
            import Foundation
            import Darwin

            @main
            struct PeerResolutionIPv4LiteralProbeMain {
                static func main() throws {
                    let candidates = try ObstacleBridgePeerAddressResolver.resolvePeerAddresses(
                        host: "198.51.100.5",
                        port: 8080,
                        resolveFamily: "prefer-ipv6",
                        bindHost: "::",
                        errorDomain: "PeerResolutionIPv4LiteralProbe"
                    )
                    let mode = ObstacleBridgePeerAddressResolver.ResolveMode(rawValue: "prefer-ipv6")
                    let normalized = try candidates.map {
                        try ObstacleBridgePeerAddressResolver.normalizePeerCandidate(
                            $0,
                            socketFamily: AF_INET6,
                            resolveMode: mode,
                            errorDomain: "PeerResolutionIPv4LiteralProbe"
                        )
                    }
                    let payload: [String: Any] = [
                        "candidate_count": candidates.count,
                        "candidate_host": candidates.first?.host ?? "",
                        "candidate_family": candidates.first.map { ObstacleBridgePeerAddressResolver.familyName($0.family) } ?? "",
                        "normalized_host": normalized.first?.host ?? "",
                        "normalized_family": normalized.first.map { ObstacleBridgePeerAddressResolver.familyName($0.family) } ?? "",
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_runtime_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=True)
    payload = json.loads(completed.stdout)
    assert payload == {
        "candidate_count": 1,
        "candidate_host": "198.51.100.5",
        "candidate_family": "ipv4",
        "normalized_host": "::ffff:198.51.100.5",
        "normalized_family": "ipv6",
    }


def test_macos_app_bundle_embeds_latest_macos_tun_hook() -> None:
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")

    assert 'cp "${REPO_ROOT}/scripts/client-tun-hook-macos.sh" "${APP_RESOURCES_DIR}/scripts/client-tun-hook-macos.sh"' in build_script
    assert 'chmod 755 "${APP_RESOURCES_DIR}/scripts/client-tun-hook-macos.sh"' in build_script


def test_macos_app_main_explicitly_owns_ui_state_on_main_actor() -> None:
    source = (APP_NATIVE_DIR / "ObstacleBridgeMacAppMain.swift").read_text(encoding="utf-8")

    assert "@MainActor\nfinal class ObstacleBridgeMacAppMain" in source
    assert "Task { @MainActor in\n                self?.probeAndLoadWebAdmin()" in source


def test_macos_build_enables_complete_strict_concurrency_for_every_swiftc_product() -> None:
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")

    assert 'SWIFT_EXTRA_FLAGS=("-strict-concurrency=complete")' in build_script
    assert build_script.count('"${SWIFT_EXTRA_FLAGS_EXPANDED[@]}"') == 5


def test_macos_telemetry_uploader_requires_sendable_upload_completions() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTelemetryMTLSUploader.swift").read_text(encoding="utf-8")

    assert "completion: @escaping @Sendable (Bool) -> Void" in source


def test_macos_telemetry_uploader_uses_audited_synchronous_state() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTelemetryMTLSUploader.swift").read_text(encoding="utf-8")

    assert "private final class ObstacleBridgeTelemetryLockedUploadState: @unchecked Sendable" in source
    assert "private let lock = NSLock()" in source
    assert "[weak self]" not in source
    assert "completion(uploadState.finishUpload" in source


class _AsyncBridgeClientThread:
    def __init__(self, config: dict) -> None:
        self.client = ObstacleBridgeClient(_group_python_peer_config(config))
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        loop.run_forever()
        pending = asyncio.all_tasks(loop)
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._thread_main, name="macos-swift-hostrunner-peer", daemon=True)
            self._thread.start()
            self._ready.wait(timeout=5.0)
        self._submit(self.client.start()).result(timeout=20.0)

    def stop(self) -> None:
        if self._loop is None:
            return
        try:
            self._submit(self.client.stop()).result(timeout=10.0)
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            if self._thread is not None:
                self._thread.join(timeout=5.0)
            self._thread = None
            self._loop = None
            self._ready.clear()

    def snapshot(self) -> dict:
        return dict(self.client.snapshot() or {})

    def _submit(self, coro) -> Future:
        if self._loop is None:
            raise RuntimeError("bridge client loop not started")
        return asyncio.run_coroutine_threadsafe(coro, self._loop)


def _group_python_peer_config(config: dict) -> dict:
    """Translate test peer fixtures to the runner's canonical grouped schema."""
    sections = {
        "runner": {"overlay_transport", "overlay_reconnect_retry_delay_ms"},
        "admin_web": {"admin_web", "admin_web_bind", "admin_web_port", "admin_web_dir", "admin_web_auth_disable"},
        "channel_mux": {"own_servers", "remote_servers"},
        "secure_link": {"secure_link", "secure_link_mode", "secure_link_psk"},
        "compress_layer": {
            "compress_layer", "compress_layer_algo", "compress_layer_level",
            "compress_layer_min_bytes", "compress_layer_types",
        },
        "stats_board": {"status"},
        "udp_session": {"udp_bind", "udp_own_port", "udp_peer", "udp_peer_port"},
        "tcp_session": {"tcp_bind", "tcp_own_port", "tcp_peer", "tcp_peer_port"},
        "ws_session": {"ws_bind", "ws_own_port", "ws_peer", "ws_peer_port", "ws_tls", "ws_path"},
        "quic_session": {
            "quic_bind", "quic_own_port", "quic_peer", "quic_peer_port", "quic_cert",
            "quic_key", "quic_alpn", "quic_insecure",
        },
    }
    grouped: dict[str, dict[str, object]] = {}
    for section, keys in sections.items():
        values = {key: value for key, value in config.items() if key in keys}
        if values:
            grouped[section] = values
    unknown = set(config) - set().union(*sections.values())
    if unknown:
        raise ValueError(f"unassigned Python peer config keys: {sorted(unknown)}")
    return grouped


def _unused_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _unused_tcp_ports(count: int) -> list[int]:
    """Reserve a distinct loopback TCP port set until every member is chosen."""
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [int(sock.getsockname()[1]) for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def _unused_udp_port() -> int:
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.bind(("::1", 0))
        return int(sock.getsockname()[1])


def _mixed_overlay_python_peer_config(
    *,
    transport: str,
    overlay_port: int,
    admin_port: int,
    cert_dir: Path | None = None,
    wrapped: bool = True,
) -> dict:
    config: dict[str, object] = {
        "overlay_transport": transport,
        "admin_web": True,
        "admin_web_bind": "127.0.0.1",
        "admin_web_port": admin_port,
        "admin_web_auth_disable": True,
        "status": False,
    }
    if wrapped:
        config.update({
            "secure_link": True,
            "secure_link_mode": "psk",
            "secure_link_psk": f"remote-admin-{transport}-burst-psk",
            "compress_layer": True,
            "compress_layer_algo": "zlib",
            "compress_layer_level": 5,
            "compress_layer_min_bytes": 64,
            "compress_layer_types": "data",
        })
    if transport == "tcp":
        config.update({
            "tcp_bind": "127.0.0.1",
            "tcp_own_port": overlay_port,
        })
    elif transport == "myudp":
        config.update({
            "udp_bind": "127.0.0.1",
            "udp_own_port": overlay_port,
        })
    elif transport == "ws":
        config.update({
            "ws_bind": "127.0.0.1",
            "ws_own_port": overlay_port,
            "ws_path": "/",
            "ws_tls": False,
        })
    elif transport == "quic":
        assert cert_dir is not None
        config.update({
            "quic_bind": "127.0.0.1",
            "quic_own_port": overlay_port,
            "quic_cert": str(cert_dir / "cert.pem"),
            "quic_key": str(cert_dir / "key.pem"),
            "quic_alpn": "hq-29",
        })
    else:
        raise ValueError(f"unsupported transport {transport}")
    return _group_python_peer_config(config)


def _mixed_overlay_hostrunner_runtime_config(
    *,
    transport: str,
    overlay_port: int,
    admin_port: int,
    remote_tcp_port: int | None = None,
    own_servers: list[dict[str, object]] | None = None,
    remote_servers: list[dict[str, object]] | None = None,
    wrapped: bool = True,
) -> dict:
    config: dict[str, object] = {
        "overlay_transport": transport,
        "overlay_reconnect_retry_delay_ms": 250,
        "admin_web": True,
        "admin_web_bind": "127.0.0.1",
        "admin_web_port": admin_port,
        "admin_web_dir": str((ROOT / "admin_web").resolve()),
        "admin_web_auth_disable": True,
    }
    if wrapped:
        config.update({
            "secure_link": True,
            "secure_link_mode": "psk",
            "secure_link_psk": f"remote-admin-{transport}-burst-psk",
            "compress_layer": True,
            "compress_layer_algo": "zlib",
            "compress_layer_level": 5,
            "compress_layer_min_bytes": 64,
            "compress_layer_types": "data",
        })
    if own_servers is not None:
        config["own_servers"] = own_servers
    if remote_servers is not None:
        config["remote_servers"] = remote_servers
    elif remote_tcp_port is not None:
        config["remote_servers"] = [
            {
                "name": f"Remote Admin Burst {transport}",
                "listen": {
                    "protocol": "tcp",
                    "bind": "127.0.0.1",
                    "port": remote_tcp_port,
                },
                "target": {
                    "protocol": "tcp",
                    "host": "127.0.0.1",
                    "port": admin_port,
                },
            }
        ]
    if transport == "tcp":
        config.update({
            "tcp_peer": "127.0.0.1",
            "tcp_peer_port": overlay_port,
        })
    elif transport == "myudp":
        config.update({
            "udp_bind": "127.0.0.1",
            "udp_own_port": 0,
            "udp_peer": "127.0.0.1",
            "udp_peer_port": overlay_port,
        })
    elif transport == "ws":
        config.update({
            "ws_peer": "127.0.0.1",
            "ws_peer_port": overlay_port,
            "ws_bind": "127.0.0.1",
            "ws_own_port": 0,
            "ws_tls": False,
            "ws_path": "/",
        })
    elif transport == "quic":
        config.update({
            "quic_peer": "127.0.0.1",
            "quic_peer_port": overlay_port,
            "quic_bind": "127.0.0.1",
            "quic_own_port": 0,
            "quic_alpn": "hq-29",
            "quic_insecure": True,
        })
    else:
        raise ValueError(f"unsupported transport {transport}")
    return config


def _start_python_bridge_process(
    *,
    name: str,
    config: dict,
    tmp_path: Path,
    env_extra: dict[str, str] | None = None,
) -> tuple[subprocess.Popen[str], Path, object]:
    config_path = tmp_path / f"{name}.json"
    config_path.write_text(json.dumps(config, sort_keys=True), encoding="utf-8")
    log_path = tmp_path / f"{name}.log"
    log_fp = log_path.open("w", encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    if env_extra:
        env.update(env_extra)
    process = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "ObstacleBridge.py"),
            "--config",
            str(config_path),
        ],
        cwd=str(ROOT),
        stdout=log_fp,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )
    return process, log_path, log_fp


def _compile_swift_runtime_probe(source_path: Path, binary_path: Path) -> None:
    swiftc = shutil.which("swiftc")
    if not swiftc:
        pytest.skip("swiftc is required for shared Swift runtime config tests")
    command = [
        swiftc,
        "-o",
        str(binary_path),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeBinaryCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeChannelMuxFrameCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeControlChunkCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeServiceCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxSession.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeOverlayStackPlanner.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminSnapshotSupport.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminAPI.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminConfigSupport.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeAdminWebSupport.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeNativeServiceSpec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeOnboarding.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgePeerAddressPolicy.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgePeerAddressResolver.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeOverlayFrameCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgePacketTunnelRoutePolicy.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift"),
        str(source_path),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise AssertionError(f"swiftc failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}")


def _compile_swift_udp_overlay_peer_probe(source_path: Path, binary_path: Path) -> None:
    swiftc = shutil.which("swiftc")
    if not swiftc:
        pytest.skip("swiftc is required for shared Swift UDP overlay runtime tests")
    command = [
        swiftc,
        "-o",
        str(binary_path),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeBinaryCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeChannelMuxFrameCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeControlChunkCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeServiceCodec.swift"),
        str(ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeMyUDPCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayCodec.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeRuntimeMetrics.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayPeerRuntime.swift"),
        str(source_path),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise AssertionError(f"swiftc failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}")


def test_macos_udp_overlay_codec_uses_core_layout_constants() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayCodec.swift").read_text(encoding="utf-8")

    assert "batchHeaderSize = ObstacleBridgeMyUDPCodec.batchHeaderSize" in codec
    assert "batchRecordLengthSize = ObstacleBridgeMyUDPCodec.batchRecordLengthSize" in codec
    assert "chunkHeaderSize = ObstacleBridgeMyUDPCodec.chunkHeaderSize" in codec


def _compile_swift_macos_tun_probe(source_path: Path, binary_path: Path) -> None:
    swiftc = shutil.which("swiftc")
    if not swiftc:
        pytest.skip("swiftc is required for macOS utun adapter tests")
    command = [
        swiftc,
        "-o",
        str(binary_path),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunAdapter.swift"),
        str(source_path),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise AssertionError(f"swiftc failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}")


def _compile_swift_tun_helper_contract_probe(source_path: Path, binary_path: Path) -> None:
    swiftc = shutil.which("swiftc")
    if not swiftc:
        pytest.skip("swiftc is required for macOS TUN helper contract tests")
    command = [
        swiftc,
        "-o",
        str(binary_path),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunAdapter.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperService.swift"),
        str(CORE_SWIFT_DIR / "ObstacleBridgeTunHelperContract.swift"),
            str(CORE_SWIFT_DIR / "ObstacleBridgeTunHelperProtocolV1.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift"),
        str(SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperClient.swift"),
        str(source_path),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise AssertionError(f"swiftc failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}")


def _python_darwin_helper_snapshot_for_parity() -> dict:
    backend = DarwinTunHelperBackend()
    backend._opened = True
    backend._ifname = "utun7"
    backend._mtu = 1500
    backend._network_applied = True
    backend._apply_calls = 1
    backend._packets_from_runtime = 1
    backend._packets_to_runtime = 2
    backend._last_hook_action = "up"
    backend._last_hook_argv = ["/app/client-tun-hook-macos.sh", "up", "utun7"]
    backend._last_hook_env = {
        "MTU": "1500",
        "TUN_ADDR": "198.18.70.1/30",
        "DNS1": "9.9.9.9",
        "WAN_IF": "en0",
    }
    backend._last_apply_payload = {
        "action": "up",
        "argv": ["/app/client-tun-hook-macos.sh", "up", "utun7"],
        "env": {
            "MTU": "1500",
            "TUN_ADDR": "198.18.70.1/30",
            "DNS1": "9.9.9.9",
            "WAN_IF": "en0",
        },
    }
    return backend.local_snapshot()


def _http_json(url: str, *, timeout_sec: float = 2.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout_sec) as response:
        return json.loads(response.read().decode("utf-8"))


def _http_request_json(url: str, *, method: str = "GET", payload: dict | None = None, timeout_sec: float = 2.0) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=timeout_sec) as response:
        return json.loads(response.read().decode("utf-8"))


def _http_request(
    url: str,
    *,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout_sec: float = 2.0,
) -> tuple[int, dict[str, str], bytes]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request_headers = dict(headers or {})
    if data is not None and "Content-Type" not in request_headers:
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout_sec) as response:
            return int(response.status), {str(key): str(value) for key, value in response.headers.items()}, response.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), {str(key): str(value) for key, value in exc.headers.items()}, exc.read()


def _http_text(url: str, *, timeout_sec: float = 2.0) -> str:
    with urllib.request.urlopen(url, timeout=timeout_sec) as response:
        return response.read().decode("utf-8")


def _wait_http_json(url: str, *, timeout_sec: float = 10.0) -> dict:
    deadline = time.time() + timeout_sec
    last_error = "unknown"
    while time.time() < deadline:
        try:
            return _http_json(url, timeout_sec=1.0)
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            time.sleep(0.1)
    raise AssertionError(f"timed out waiting for {url}: {last_error}")


def _wait_for_condition(condition: Callable[[], bool], *, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if condition():
                return
        except Exception:
            pass
        time.sleep(0.05)
    assert condition(), "timed out waiting for condition"


def _wait_snapshot_condition(snapshot_getter, predicate, *, timeout_sec: float = 12.0):
    deadline = time.time() + timeout_sec
    last_snapshot = None
    while time.time() < deadline:
        snapshot = snapshot_getter()
        last_snapshot = snapshot
        if predicate(snapshot):
            return snapshot
        time.sleep(0.1)
    raise AssertionError(f"timed out waiting for snapshot condition; last={last_snapshot!r}")


def _wait_process_exit(process: subprocess.Popen[str], *, timeout_sec: float = 5.0) -> int:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        exit_code = process.poll()
        if exit_code is not None:
            return int(exit_code)
        time.sleep(0.05)
    raise AssertionError(f"process did not exit within {timeout_sec} seconds")


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise AssertionError(f"socket closed while waiting for {size} bytes")
        data.extend(chunk)
    return bytes(data)


def _websocket_connect(
    host: str,
    port: int,
    path: str = "/api/live",
    *,
    headers: dict[str, str] | None = None,
) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=2.0)
    sock.settimeout(2.0)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    for header_key, header_value in (headers or {}).items():
        request_lines.append(f"{header_key}: {header_value}")
    request = "\r\n".join(request_lines) + "\r\n\r\n"
    sock.sendall(request.encode("utf-8"))
    response = bytearray()
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            raise AssertionError("websocket handshake response closed early")
        response.extend(chunk)
    header_text = response.decode("utf-8", errors="replace")
    if "101 Switching Protocols" not in header_text:
        raise AssertionError(f"unexpected websocket handshake response: {header_text}")
    return sock


def _websocket_handshake_response(
    host: str,
    port: int,
    *,
    path: str = "/api/live",
    headers: dict[str, str] | None = None,
) -> tuple[str, socket.socket]:
    sock = socket.create_connection((host, port), timeout=2.0)
    sock.settimeout(2.0)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    for header_key, header_value in (headers or {}).items():
        request_lines.append(f"{header_key}: {header_value}")
    request = "\r\n".join(request_lines) + "\r\n\r\n"
    sock.sendall(request.encode("utf-8"))
    response = bytearray()
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response.extend(chunk)
    return response.decode("utf-8", errors="replace"), sock


def _recv_ws_json(sock: socket.socket) -> dict:
    while True:
        header = _recv_exact(sock, 2)
        b1, b2 = header[0], header[1]
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = int.from_bytes(_recv_exact(sock, 2), "big")
        elif length == 127:
            length = int.from_bytes(_recv_exact(sock, 8), "big")
        mask = _recv_exact(sock, 4) if masked else b""
        payload = bytearray(_recv_exact(sock, length))
        if masked:
            for index in range(len(payload)):
                payload[index] ^= mask[index % 4]
        if opcode == 0xA:
            continue
        if opcode == 0x8:
            raise AssertionError("websocket closed before expected message")
        if opcode != 0x1:
            raise AssertionError(f"unexpected websocket opcode: {opcode}")
        return json.loads(payload.decode("utf-8"))


def _send_ws_json(sock: socket.socket, payload: dict) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    mask = os.urandom(4)
    frame = bytearray([0x81])
    if len(raw) < 126:
        frame.append(0x80 | len(raw))
    elif len(raw) <= 0xFFFF:
        frame.append(0x80 | 126)
        frame.extend(len(raw).to_bytes(2, "big"))
    else:
        frame.append(0x80 | 127)
        frame.extend(len(raw).to_bytes(8, "big"))
    frame.extend(mask)
    for index, byte in enumerate(raw):
        frame.append(byte ^ mask[index % 4])
    sock.sendall(frame)


def _send_ws_close(sock: socket.socket) -> None:
    # Browser-to-server frames are masked, including an empty close frame.
    sock.sendall(b"\x88\x80" + os.urandom(4))


def _wait_ws_message(sock: socket.socket, predicate, *, timeout_sec: float = 5.0) -> dict:
    deadline = time.time() + timeout_sec
    last_message = None
    while time.time() < deadline:
        last_message = _recv_ws_json(sock)
        if predicate(last_message):
            return last_message
    raise AssertionError(f"timed out waiting for websocket message: {last_message!r}")


class _PythonAdminWebRunnerStub:
    pass


def _python_admin_web_payloads(config: dict) -> tuple[dict, dict]:
    args = argparse.Namespace(
        admin_web=True,
        admin_web_bind="127.0.0.1",
        admin_web_port=18080,
        admin_web_path="/",
        admin_web_landing_page_disable=False,
        admin_web_security_advisor_disable=False,
        admin_web_security_advisor_startup_disable=False,
        admin_web_first_tab="home",
        admin_web_token="",
        admin_web_auth_disable=False,
        admin_web_username="",
        admin_web_password="",
        secure_link_mode="off",
        secure_link_psk="",
        _first_start_detected=False,
        _config_file_state="unknown",
    )
    for key, value in config.items():
        setattr(args, key, value)
    admin_ui = AdminWebUI(args, _PythonAdminWebRunnerStub())
    return admin_ui._build_admin_ui_payload(), admin_ui._build_security_advisor_payload()


def _build_open_payload(
    *,
    svc_id: int,
    l_proto: str,
    l_bind: str,
    l_port: int,
    r_proto: str,
    r_host: str,
    r_port: int,
    name: str | None = None,
) -> bytes:
    proto_code = {"udp": 0, "tcp": 1, "tun": 2}
    left = l_bind.encode("utf-8")
    right = r_host.encode("utf-8")
    meta = json.dumps(
        {"name": name, "lifecycle_hooks": None, "options": None},
        separators=(",", ":"),
    ).encode("utf-8")
    return (
        b"O5"
        + struct.pack(">QIHBH", 0, 0, svc_id, proto_code[l_proto], len(left))
        + left
        + struct.pack(">HBH", l_port, proto_code[r_proto], len(right))
        + right
        + struct.pack(">HI", r_port, len(meta))
        + meta
    )


def _pack_mux_frame(chan_id: int, proto: int, counter: int, mtype: int, body: bytes) -> bytes:
    return struct.pack(">HBHBH", chan_id, proto, counter & 0xFFFF, mtype, len(body)) + body


def _pack_tcp_overlay_payload(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 1) + b"\x00" + payload


def _recv_tcp_overlay_payload(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    body = _recv_exact(sock, length)
    assert body[:1] == b"\x00"
    return body[1:]


_PEER_ADDRESS_REQUEST = b"OBPA\x02\x01\x00"


def _handle_peer_address_request(conn: socket.socket, payload: bytes) -> bool:
    """Reply to the transport-level public-address discovery control frame."""
    if payload != _PEER_ADDRESS_REQUEST:
        return False
    host, port = conn.getpeername()[:2]
    try:
        address = socket.inet_pton(socket.AF_INET, host)
        family = b"\x04"
    except OSError:
        address = socket.inet_pton(socket.AF_INET6, host)
        family = b"\x06"
    reply = b"OBPA\x02\x02" + family + address + struct.pack(">H", port)
    conn.sendall(_pack_tcp_overlay_payload(reply))
    return True


def _recv_mux_frame(sock: socket.socket) -> tuple[int, int, int, int, bytes]:
    while True:
        payload = _recv_tcp_overlay_payload(sock)
        if _handle_peer_address_request(sock, payload):
            continue
        chan_id, proto, counter, mtype, size = struct.unpack(">HBHBH", payload[:8])
        return chan_id, proto, counter, mtype, payload[8 : 8 + size]


class _TCPOverlayPeer:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((host, port))
        self._server.listen(1)
        self._server.settimeout(0.2)
        self._accepted = threading.Event()
        self._stop = threading.Event()
        self._conn: socket.socket | None = None
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._echo_thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.disconnect()
        with contextlib.suppress(OSError):
            self._server.close()
        self._thread.join(timeout=2.0)

    def disconnect(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(OSError):
                self._conn.close()
            self._conn = None

    def wait_connected(self, *, timeout_sec: float = 5.0) -> socket.socket:
        if not self._accepted.wait(timeout=timeout_sec):
            raise AssertionError("timed out waiting for TCP overlay peer connection")
        assert self._conn is not None
        return self._conn

    def send_mux(self, chan_id: int, proto: int, counter: int, mtype: int, body: bytes) -> None:
        conn = self.wait_connected()
        conn.sendall(_pack_tcp_overlay_payload(_pack_mux_frame(chan_id, proto, counter, mtype, body)))

    def recv_mux(self) -> tuple[int, int, int, int, bytes]:
        conn = self.wait_connected()
        return _recv_mux_frame(conn)

    def start_mux_echo_loop(self) -> None:
        if self._echo_thread is not None:
            return
        self.wait_connected()
        self._echo_thread = threading.Thread(target=self._echo_loop, daemon=True)
        self._echo_thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._server.accept()
            except (TimeoutError, socket.timeout, OSError):
                continue
            conn.settimeout(2.0)
            self._conn = conn
            self._accepted.set()
            return

    def _echo_loop(self) -> None:
        conn = self.wait_connected()
        while not self._stop.is_set():
            try:
                chan_id, proto, _counter, mtype, body = _recv_mux_frame(conn)
            except (AssertionError, OSError, TimeoutError, socket.timeout):
                return
            if mtype == 0:
                try:
                    conn.sendall(_pack_tcp_overlay_payload(_pack_mux_frame(chan_id, proto, 1, 0, body)))
                except OSError:
                    return


class _WrappedTCPOverlayPeer(_TCPOverlayPeer):
    _SL_HDR = struct.Struct(">BBBBQQ")

    def __init__(self, host: str, port: int, *, psk: str, compress_level: int = 3, compress_min_bytes: int = 64) -> None:
        super().__init__(host, port)
        self._psk = psk.encode("utf-8")
        self._compress_level = compress_level
        self._compress_min_bytes = compress_min_bytes
        self._session_id = 0
        self._client_nonce = b""
        self._server_nonce = b""
        self._c2s_key = b""
        self._s2c_key = b""
        self._authenticated = False
        self._server_tx_counter = 1

    @classmethod
    def _sl_hdr(cls, sl_type: int, session_id: int, counter: int, flags: int = 0) -> bytes:
        return cls._SL_HDR.pack(1, int(sl_type), int(flags), 0, int(session_id), int(counter))

    @classmethod
    def _parse_sl_frame(cls, payload: bytes) -> tuple[int, int, int, bytes]:
        version, sl_type, _flags, _reserved, session_id, counter = cls._SL_HDR.unpack(payload[: cls._SL_HDR.size])
        assert version == 1
        return int(sl_type), int(session_id), int(counter), payload[cls._SL_HDR.size :]

    @staticmethod
    def _nonce(counter: int) -> bytes:
        return b"\x00\x00\x00\x00" + int(counter).to_bytes(8, "big")

    def _derive_keys(self, session_id: int, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
        transcript = b"obstaclebridge-securelink-psk-v1|" + int(session_id).to_bytes(8, "big") + client_nonce + server_nonce
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=hashlib.sha256(self._psk).digest(),
            info=transcript,
        )
        material = hkdf.derive(self._psk + client_nonce + server_nonce)
        return material[:32], material[32:]

    def _server_proof(self, session_id: int, client_nonce: bytes, server_nonce: bytes) -> bytes:
        return hmac.new(
            self._psk,
            b"obstaclebridge-securelink-server-proof-v1|" + int(session_id).to_bytes(8, "big") + client_nonce + server_nonce,
            hashlib.sha256,
        ).digest()

    def _open_secure(self, sl_type: int, session_id: int, counter: int, ciphertext: bytes, key: bytes) -> bytes:
        aad = self._sl_hdr(sl_type, session_id, counter)
        return ChaCha20Poly1305(key).decrypt(self._nonce(counter), ciphertext, aad)

    def _seal_secure(self, sl_type: int, session_id: int, counter: int, payload: bytes, key: bytes) -> bytes:
        aad = self._sl_hdr(sl_type, session_id, counter)
        ciphertext = ChaCha20Poly1305(key).encrypt(self._nonce(counter), payload, aad)
        return aad + ciphertext

    def _compress_mux_if_profitable(self, payload: bytes) -> bytes:
        chan_id, proto, counter, mtype, size = struct.unpack(">HBHBH", payload[:8])
        body = payload[8 : 8 + size]
        if mtype != 0 or len(body) < self._compress_min_bytes:
            return payload
        compressed = zlib.compress(body, self._compress_level)
        if len(compressed) >= len(body):
            return payload
        return _pack_mux_frame(chan_id, proto, counter, mtype | 0x80, compressed)

    def _decompress_mux_if_needed(self, payload: bytes) -> bytes:
        chan_id, proto, counter, mtype, size = struct.unpack(">HBHBH", payload[:8])
        body = payload[8 : 8 + size]
        if mtype < 0x80:
            return payload
        return _pack_mux_frame(chan_id, proto, counter, mtype - 0x80, zlib.decompress(body))

    def _send_server_data(self, conn: socket.socket, payload: bytes) -> None:
        wrapped = self._compress_mux_if_profitable(payload) if payload else b""
        frame = self._seal_secure(4, self._session_id, self._server_tx_counter, wrapped, self._s2c_key)
        self._server_tx_counter += 1
        conn.sendall(_pack_tcp_overlay_payload(frame))

    def recv_secure_mux(self) -> tuple[int, int, int, int, bytes]:
        conn = self.wait_connected()
        while not self._stop.is_set():
            payload = _recv_tcp_overlay_payload(conn)
            if _handle_peer_address_request(conn, payload):
                continue
            sl_type, session_id, counter, body = self._parse_sl_frame(payload)
            if sl_type == 1:
                if len(body) < 34 or body[32] != 1:
                    raise AssertionError("invalid client hello")
                self._session_id = session_id
                self._client_nonce = body[:32]
                self._server_nonce = bytes([0x22]) * 32
                self._c2s_key, self._s2c_key = self._derive_keys(self._session_id, self._client_nonce, self._server_nonce)
                proof = self._server_proof(self._session_id, self._client_nonce, self._server_nonce)
                conn.sendall(_pack_tcp_overlay_payload(self._sl_hdr(2, self._session_id, 0) + self._server_nonce + b"\x01" + proof))
                continue
            if sl_type != 4 or not self._c2s_key:
                raise AssertionError(f"unexpected secure-link frame type {sl_type}")
            plaintext = self._open_secure(4, session_id, counter, body, self._c2s_key)
            if not self._authenticated:
                self._authenticated = True
                if not plaintext:
                    self._send_server_data(conn, b"")
                    continue
            if not plaintext:
                continue
            mux_payload = self._decompress_mux_if_needed(plaintext)
            chan_id, proto, mux_counter, mtype, size = struct.unpack(">HBHBH", mux_payload[:8])
            return chan_id, proto, mux_counter, mtype, mux_payload[8 : 8 + size]
        raise AssertionError("stopped before secure mux frame arrived")

    def _echo_loop(self) -> None:
        conn = self.wait_connected()
        while not self._stop.is_set():
            try:
                payload = _recv_tcp_overlay_payload(conn)
                if _handle_peer_address_request(conn, payload):
                    continue
                sl_type, session_id, counter, body = self._parse_sl_frame(payload)
            except (AssertionError, OSError, TimeoutError, socket.timeout, struct.error):
                return
            if sl_type == 1:
                if len(body) < 34 or body[32] != 1:
                    return
                self._session_id = session_id
                self._client_nonce = body[:32]
                self._server_nonce = bytes([0x22]) * 32
                self._c2s_key, self._s2c_key = self._derive_keys(self._session_id, self._client_nonce, self._server_nonce)
                proof = self._server_proof(self._session_id, self._client_nonce, self._server_nonce)
                try:
                    conn.sendall(_pack_tcp_overlay_payload(self._sl_hdr(2, self._session_id, 0) + self._server_nonce + b"\x01" + proof))
                except OSError:
                    return
                continue
            if sl_type != 4 or not self._c2s_key:
                return
            try:
                plaintext = self._open_secure(4, session_id, counter, body, self._c2s_key)
            except Exception:
                return
            if not self._authenticated:
                self._authenticated = True
                if not plaintext:
                    try:
                        self._send_server_data(conn, b"")
                    except OSError:
                        return
                    continue
            if not plaintext:
                continue
            mux_payload = self._decompress_mux_if_needed(plaintext)
            chan_id, proto, _mux_counter, mtype, size = struct.unpack(">HBHBH", mux_payload[:8])
            body = mux_payload[8 : 8 + size]
            if mtype == 0:
                try:
                    self._send_server_data(conn, _pack_mux_frame(chan_id, proto, 1, 0, body))
                except OSError:
                    return


def test_shared_runtime_config_parses_remote_tun_specs_and_preserves_metadata(tmp_path: Path) -> None:
    source_path = tmp_path / "RuntimeProbe.swift"
    binary_path = tmp_path / "runtime-probe"
    source_path.write_text(
        """
import Foundation

@main
struct RuntimeProbe {
    static func main() throws {
        let payload: [String: Any] = [
            "channel_mux": [
                "own_servers": [
                    [
                        "name": "tcp_echo",
                        "listen": ["protocol": "tcp", "bind": "127.0.0.1", "port": 7001],
                        "target": ["protocol": "tcp", "host": "127.0.0.1", "port": 7002],
                        "lifecycle_hooks": [
                            "listener": [
                                "on_created": [
                                    "env": ["HOOK_FLAG": "yes"]
                                ]
                            ]
                        ],
                        "options": ["mode": "fast"]
                    ],
                    [
                        "name": "ios_tun",
                        "listen": ["protocol": "tun", "ifname": "ios-utun", "mtu": 1400],
                        "target": ["protocol": "tun", "ifname": "obtun1", "mtu": 1400],
                        "lifecycle_hooks": [
                            "listener": [
                                "on_created": [
                                    "env": ["TUN_ADDR": "192.168.105.1/30"]
                                ]
                            ]
                        ]
                    ]
                ],
                "remote_servers": [
                    [
                        "name": "peer_tun",
                        "listen": ["protocol": "tun", "ifname": "obtun1", "mtu": 1280],
                        "target": ["protocol": "tun", "ifname": "ios-utun", "mtu": 1280],
                        "lifecycle_hooks": [
                            "listener": [
                                "on_created": [
                                    "env": ["PEER_ADDR": "192.168.105.1", "TUN_SUBNET": "192.168.105.0/30"]
                                ]
                            ]
                        ]
                    ]
                ]
            ]
        ]

        let own = ObstacleBridgeRuntimeConfig.ownServerSpecs(from: payload, preserveInputIndices: true)
        let remote = ObstacleBridgeRuntimeConfig.remoteServerSpecs(from: payload, preserveInputIndices: true)
        let localTCP = ObstacleBridgeRuntimeConfig.localTCPServiceSpecs(from: payload)
        let localDerived = own.last?.derivedLocalTunnelSettings(
            defaultTunnelAddress6: "fd20:106::1",
            defaultTunnelPrefix6: 126,
            defaultIncludedRoutes: ["0.0.0.0/0"],
            defaultExcludedRoutes: ["127.0.0.0/8"],
            defaultIncludedRoutes6: ["::/0"],
            defaultExcludedRoutes6: ["::1/128"],
            defaultDNS: ["1.1.1.1"],
            fallbackMTU: 1600
        )
        let overridden = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: [
            "TUN_routing": [
                "included_routes": ["198.18.0.254/32"],
                "excluded_routes": ["0.0.0.0/0"],
                "dns_servers": ["9.9.9.9"],
                "mtu": 1600,
                "enable_tcpmss": true,
                "enable_tun_tcpdump": true,
                "tun_tcpdump_pcap_path": "/tmp/swift-runtime-probe.pcap",
            ]
        ]).map { localDerived?.applying($0) }
        let flattenedOverride = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: [
            "tunnel_address": "192.168.107.1",
            "tunnel_prefix": 30,
            "tunnel_gateway": "192.168.107.2",
            "dns_servers": ["8.8.8.8"],
            "mtu": 1400,
        ])
        let flattenedEmptyGateway = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: [
            "tunnel_gateway": "",
            "tunnel_gateway6": "",
        ])
        let tcpdumpOverride = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: [
            "TUN_routing": [
                "enable_tcpmss": true,
                "enable_tun_tcpdump": true,
                "tun_tcpdump_pcap_path": "/tmp/swift-runtime-probe.pcap",
            ]
        ])
        let flattenedAlias = ObstacleBridgeRuntimeConfig.flatten([
            "udp_session": [
                "peer_resolve_family": "prefer-ipv6",
                "udp_bind": "::",
                "udp_peer": "[2001:db8::10],198.51.100.10",
                "udp_peer_port": 4433,
            ]
        ])
        let loopbackTun = ObstacleBridgeRuntimeConfig.localTunServiceSpec(ifname: "ios-utun", mtu: 1400)
        let result: [String: Any] = [
            "own_count": own.count,
            "own_tun_ifname": own.last?.listenIfname ?? "",
            "own_tun_env_blocks": own.last?.listenerHookEnvBlocks().count ?? -1,
            "local_derived_addr": localDerived?.tunnelAddress ?? "",
            "local_derived_prefix6": localDerived?.tunnelPrefix6 ?? -1,
            "local_derived_mtu": localDerived?.mtu ?? -1,
            "remote_count": remote.count,
            "remote_target_ifname": remote.first?.targetIfname ?? "",
            "remote_mtu": remote.first?.mtu(fallback: 0) ?? -1,
            "remote_peer_addr": remote.first?.listenerHookEnvBlocks().first?["PEER_ADDR"] as? String ?? "",
            "override_dns": overridden??.dnsServers ?? [],
            "override_mtu": overridden??.mtu ?? -1,
            "override_included_routes": overridden??.includedRoutes ?? [],
            "flattened_override_addr": flattenedOverride?.tunnelAddress ?? "",
            "flattened_override_gateway": flattenedOverride?.tunnelGateway ?? "",
            "flattened_empty_gateway": flattenedEmptyGateway?.tunnelGateway ?? "nil",
            "flattened_empty_gateway6": flattenedEmptyGateway?.tunnelGateway6 ?? "nil",
            "flattened_override_dns": flattenedOverride?.dnsServers ?? [],
            "flattened_override_mtu": flattenedOverride?.mtu ?? -1,
            "flattened_alias_peer_resolve_family": flattenedAlias["udp_peer_resolve_family"] as? String ?? "",
            "override_enable_tcpmss": tcpdumpOverride?.enableTCPMSS ?? false,
            "override_enable_tun_tcpdump": tcpdumpOverride?.enableTunTcpdump ?? false,
            "override_tun_tcpdump_pcap_path": tcpdumpOverride?.tunTcpdumpPcapPath ?? "",
            "loopback_tun_bind": loopbackTun.lBind,
            "loopback_tun_port": loopbackTun.lPort,
            "loopback_tun_proto": loopbackTun.lProto,
            "local_tcp_hooks_present": localTCP.first?.lifecycleHooks != nil,
            "local_tcp_options_present": localTCP.first?.options != nil
        ]
        let data = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
        FileHandle.standardOutput.write(data)
    }
}
""",
        encoding="utf-8",
    )
    _compile_swift_runtime_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise AssertionError(f"runtime probe failed with exit code {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}")
    payload = json.loads(completed.stdout)

    assert payload == {
        "local_tcp_hooks_present": True,
        "local_tcp_options_present": True,
        "local_derived_addr": "192.168.105.1",
        "local_derived_mtu": 1400,
        "local_derived_prefix6": 126,
        "own_count": 2,
        "own_tun_env_blocks": 1,
        "own_tun_ifname": "ios-utun",
        "loopback_tun_bind": "ios-utun",
        "loopback_tun_port": 1400,
        "loopback_tun_proto": "tun",
        "flattened_override_addr": "192.168.107.1",
        "flattened_override_dns": ["8.8.8.8"],
        "flattened_empty_gateway": "",
        "flattened_empty_gateway6": "",
        "flattened_override_gateway": "192.168.107.2",
        "flattened_override_mtu": 1400,
        "flattened_alias_peer_resolve_family": "prefer-ipv6",
        "override_enable_tcpmss": True,
        "override_enable_tun_tcpdump": True,
        "override_dns": ["9.9.9.9"],
        "override_included_routes": ["198.18.0.254/32"],
        "override_mtu": 1600,
        "override_tun_tcpdump_pcap_path": "/tmp/swift-runtime-probe.pcap",
        "remote_count": 1,
        "remote_mtu": 1280,
        "remote_peer_addr": "192.168.105.1",
        "remote_target_ifname": "ios-utun",
    }


def test_shared_udp_overlay_peer_runtime_requires_rtt_echo_for_connected_state(tmp_path: Path) -> None:
    source_path = tmp_path / "UdpOverlayPeerRuntimeProbe.swift"
    binary_path = tmp_path / "udp-overlay-peer-runtime-probe"
    source_path.write_text(
        textwrap.dedent(
            r"""
            import Foundation

            @main
            struct UdpOverlayPeerRuntimeProbeMain {
                static func main() throws {
                    let runtime = ObstacleBridgeUdpOverlayPeerRuntime()
                    let now = DispatchTime.now().uptimeNanoseconds
                    let txNS = now > 5_000_000 ? now - 5_000_000 : now
                    _ = try runtime.handleInboundIdleFrame(
                        nowNS: now,
                        txNS: txNS,
                        echoNS: 0,
                        sendPortPresent: false
                    )
                    let connected = runtime.isConnected(nowNS: now + 1_000_000_000)
                    let payload: [String: Any] = [
                        "connected": connected,
                        "last_rx_wall_ns": runtime.lastRxWallNS,
                        "last_rtt_ok_ns": runtime.lastRttOkNS,
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_udp_overlay_peer_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=True)
    payload = json.loads(completed.stdout)
    assert payload["connected"] is False
    assert int(payload["last_rx_wall_ns"]) > 0
    assert int(payload["last_rtt_ok_ns"]) == 0


def test_macos_utun_adapter_frame_codec_probe(tmp_path: Path) -> None:
    source_path = tmp_path / "MacOSTunAdapterProbe.swift"
    binary_path = tmp_path / "macos-utun-adapter-probe"
    source_path.write_text(
        textwrap.dedent(
            r"""
            import Foundation

            @main
            struct MacOSTunAdapterProbeMain {
                static func main() throws {
                    let ipv4Packet = Data([0x45, 0x00, 0x00, 0x14] + Array(repeating: 0, count: 16))
                    let ipv6Packet = Data([0x60, 0x00, 0x00, 0x00] + Array(repeating: 0, count: 36))
                    let ipv4Frame = try ObstacleBridgeMacOSTunAdapter.utunFrame(for: ipv4Packet)
                    let ipv6Frame = try ObstacleBridgeMacOSTunAdapter.utunFrame(for: ipv6Packet)
                    let decoded4 = ObstacleBridgeMacOSTunAdapter.packet(fromUTUNFrame: ipv4Frame) ?? Data()
                    let decoded6 = ObstacleBridgeMacOSTunAdapter.packet(fromUTUNFrame: ipv6Frame) ?? Data()
                    let payload: [String: Any] = [
                        "ipv4_frame_prefix": Array(ipv4Frame.prefix(4)),
                        "ipv6_frame_prefix": Array(ipv6Frame.prefix(4)),
                        "ipv4_roundtrip": decoded4 == ipv4Packet,
                        "ipv6_roundtrip": decoded6 == ipv6Packet,
                        "ipv4_zero_based": decoded4[0] == 0x45,
                        "ipv6_zero_based": decoded6[0] == 0x60,
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_macos_tun_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=True)
    payload = json.loads(completed.stdout)
    assert payload["ipv4_frame_prefix"] == [0, 0, 0, 2]
    assert payload["ipv6_frame_prefix"] == [0, 0, 0, 30]
    assert payload["ipv4_roundtrip"] is True
    assert payload["ipv6_roundtrip"] is True
    assert payload["ipv4_zero_based"] is True
    assert payload["ipv6_zero_based"] is True


def test_macos_tun_helper_contract_snapshot_matches_python_darwin_helper(tmp_path: Path) -> None:
    source_path = tmp_path / "TunHelperContractProbe.swift"
    binary_path = tmp_path / "tun-helper-contract-probe"
    source_path.write_text(
        textwrap.dedent(
            r"""
            import Foundation

            final class RecordingTunHelperClient: ObstacleBridgeTunHelperClienting {
                var operations: [String] = []
                var requestedIfname: String { runtimeSnapshot.requestedIfname }
                var actualIfname: String { runtimeSnapshot.ifname }
                var mtu: Int { runtimeSnapshot.mtu }
                var isOpen: Bool { runtimeSnapshot.opened }
                var transportKind: String { "recording" }
                var runtimeSnapshot = ObstacleBridgeTunHelperRuntimeSnapshot()
                var snapshots: [[String: Any]] = []

                func openTun(_ request: ObstacleBridgeTunHelperOpenRequest) throws -> [String: Any] {
                    operations.append("open:\(request.requestedIfname)")
                    runtimeSnapshot.markOpened(
                        requestedIfname: request.requestedIfname,
                        actualIfname: "utun9",
                        mtu: request.mtu
                    )
                    snapshots.append(runtimeSnapshot.payload())
                    return runtimeSnapshot.payload()
                }

                func applyNetwork(action: String, argv: [String], env: [String: String]) {
                    operations.append("apply:\(action):\(actualIfname)")
                    runtimeSnapshot.markNetworkApplied(action: action, argv: argv, env: env)
                    snapshots.append(runtimeSnapshot.payload())
                }

                func removeNetwork(action: String, argv: [String], env: [String: String]) {
                    operations.append("remove:\(action):\(actualIfname)")
                    runtimeSnapshot.markNetworkApplied(action: action, argv: argv, env: env)
                    runtimeSnapshot.networkApplied = false
                    snapshots.append(runtimeSnapshot.payload())
                }

                func writePacket(_ packet: Data) throws {
                    operations.append("write:\(packet.count)")
                    runtimeSnapshot.recordPacketFromRuntime()
                    snapshots.append(runtimeSnapshot.payload())
                }

                func recordFailure(stage: String, error: String) {
                    operations.append("failure:\(stage)")
                    runtimeSnapshot.markFailure(stage: stage, error: error)
                    snapshots.append(runtimeSnapshot.payload())
                }

                func stop() {
                    operations.append("stop")
                    runtimeSnapshot.opened = false
                    runtimeSnapshot.networkApplied = false
                    snapshots.append(runtimeSnapshot.payload())
                }
            }

            @main
            struct TunHelperContractProbeMain {
                static func main() throws {
                    var snapshot = ObstacleBridgeTunHelperRuntimeSnapshot()
                    snapshot.markOpened(requestedIfname: "obtun0", actualIfname: "utun7", mtu: 1500)
                    snapshot.markNetworkApplied(
                        action: "up",
                        argv: ["/app/client-tun-hook-macos.sh", "up", "utun7"],
                        env: [
                            "MTU": "1500",
                            "TUN_ADDR": "198.18.70.1/30",
                            "DNS1": "9.9.9.9",
                            "WAN_IF": "en0",
                        ]
                    )
                    snapshot.recordPacketFromRuntime()
                    snapshot.recordPacketToRuntime()
                    snapshot.recordPacketToRuntime()
                    let openRequest = ObstacleBridgeTunHelperOpenRequest(
                        requestedIfname: "obtun0",
                        mtu: 1500
                    ).payload()
                    let networkRequest = ObstacleBridgeTunHelperNetworkRequest(
                        ifname: "utun7",
                        mtu: 1500,
                        tunRouting: ["dns_servers": ["9.9.9.9"]],
                        listenerHookEnv: ["WAN_IF": "en0"]
                    ).payload()
                    let hookDir = URL(fileURLWithPath: NSTemporaryDirectory())
                        .appendingPathComponent("obstaclebridge-hook-probe-\(UUID().uuidString)", isDirectory: true)
                    try FileManager.default.createDirectory(at: hookDir, withIntermediateDirectories: true)
                    let successHook = hookDir.appendingPathComponent("hook-ok.sh")
                    let failureHook = hookDir.appendingPathComponent("hook-fail.sh")
                    let envRecord = hookDir.appendingPathComponent("env.txt")
                    try "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$1\" \"$2\" \"$TUN_ADDR\" \"$WAN_IF\" > \"\(envRecord.path)\"\necho hook-ok\nexit 0\n"
                        .write(to: successHook, atomically: true, encoding: .utf8)
                    try "#!/bin/sh\necho hook-fail\nexit 7\n"
                        .write(to: failureHook, atomically: true, encoding: .utf8)
                    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: successHook.path)
                    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: failureHook.path)
                    let fakeBackend = RecordingTunHelperClient()
                    let fakeServer = ObstacleBridgeTunHelperCommandServer(backend: fakeBackend)
                    let fakeTransport = ObstacleBridgeXPCShapedTunHelperCommandTransport(server: fakeServer)
                    let fakeLoopbackTransport = ObstacleBridgeLoopbackTunHelperCommandTransport(server: fakeServer)
                    let fakeClient = ObstacleBridgeLoopbackTunHelperClient(transport: fakeTransport)
                    let packetBackend = RecordingTunHelperClient()
                    let packetServer = ObstacleBridgeTunHelperCommandServer(backend: packetBackend)
                    let packetTransport = ObstacleBridgeXPCShapedTunHelperCommandTransport(server: packetServer)
                    let packetLoopbackTransport = ObstacleBridgeLoopbackTunHelperCommandTransport(server: packetServer)
                    var hookEvents: [[String: Any]] = []
                    let hookBackend = ObstacleBridgeInProcessMacOSTunHelperClient(
                        queue: DispatchQueue(label: "HookProbe"),
                        packetSink: { _ in },
                        eventSink: { event, payload in
                            hookEvents.append(["event": event, "payload": payload])
                        }
                    )
                    hookBackend.applyNetwork(
                        action: "on_created",
                        argv: [successHook.path, "up", "utun-probe"],
                        env: ["TUN_ADDR": "198.18.70.1/30", "WAN_IF": "en0"]
                    )
                    let hookSuccessSnapshot = hookBackend.runtimeSnapshot.payload()
                    let hookEnvRecord = (try? String(contentsOf: envRecord, encoding: .utf8)
                        .trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
                    hookBackend.removeNetwork(
                        action: "on_stopped",
                        argv: [successHook.path, "down", "utun-probe"],
                        env: ["TUN_ADDR": "198.18.70.1/30", "WAN_IF": "en0"]
                    )
                    let hookRemoveSnapshot = hookBackend.runtimeSnapshot.payload()
                    hookBackend.applyNetwork(
                        action: "on_channel_connected",
                        argv: [failureHook.path, "up", "utun-probe"],
                        env: ["TUN_ADDR": "198.18.70.1/30"]
                    )
                    let hookFailureSnapshot = hookBackend.runtimeSnapshot.payload()
                    let xpcBackend = RecordingTunHelperClient()
                    let xpcService = ObstacleBridgeTunHelperXPCService(backend: xpcBackend)
                    var xpcPing: [String: Any] = [:]
                    xpcService.ping { payload in
                        xpcPing = payload as? [String: Any] ?? [:]
                    }
                    var xpcOpenResponse: [String: Any] = [:]
                    xpcService.handleCommand(
                        ObstacleBridgeTunHelperCommandEnvelope(
                            command: .openTun,
                            payload: ObstacleBridgeTunHelperOpenRequest(
                                requestedIfname: "obtun-xpc",
                                mtu: 1400
                            ).payload(),
                            sequence: 41
                        ).xpcPayload() as NSDictionary
                    ) { payload in
                        xpcOpenResponse = payload as? [String: Any] ?? [:]
                    }
                    var xpcApplyResponse: [String: Any] = [:]
                    xpcService.handleCommand(
                        ObstacleBridgeTunHelperCommandEnvelope(
                            command: .applyNetwork,
                            payload: [
                                "action": "up",
                                "argv": ["/app/client-tun-hook-macos.sh", "up", "utun9"],
                                "env": ["MTU": "1400"],
                            ],
                            sequence: 42
                        ).xpcPayload() as NSDictionary
                    ) { payload in
                        xpcApplyResponse = payload as? [String: Any] ?? [:]
                    }
                    var xpcPacketResponse: [String: Any] = [:]
                    xpcService.handlePacketToHelper(
                        ObstacleBridgeTunHelperPacketEnvelope.packetToHelper(
                            Data([0x45, 0x00, 0x01]),
                            sequence: 43
                        ).xpcPayload() as NSDictionary
                    ) { payload in
                        xpcPacketResponse = payload as? [String: Any] ?? [:]
                    }
                    var xpcBadCommandResponse: [String: Any] = [:]
                    xpcService.handleCommand([
                        "command": "NOPE",
                        "seq": 44,
                        "payload": [:],
                    ] as NSDictionary) { payload in
                        xpcBadCommandResponse = payload as? [String: Any] ?? [:]
                    }
                    var callbackPackets: [[UInt8]] = []
                    var callbackEvents: [[String: Any]] = []
                    let callbackHandler = ObstacleBridgeTunHelperXPCClientCallbackHandler(
                        packetSink: { packet in
                            callbackPackets.append(Array(packet))
                        },
                        eventSink: { event, payload in
                            callbackEvents.append([
                                "event": event,
                                "payload": payload,
                            ])
                        }
                    )
                    callbackHandler.handlePacketFromHelper(
                        ObstacleBridgeTunHelperPacketEnvelope.packetFromHelper(
                            Data([0x45, 0x66, 0x01])
                        ).xpcPayload() as NSDictionary
                    )
                    callbackHandler.handleEventFromHelper(
                        ObstacleBridgeTunHelperEventEnvelope(
                            event: "macos_utun_started",
                            payload: ["ifname": "utun9", "mtu": 1400]
                        ).xpcPayload() as NSDictionary
                    )
                    let badSequenceTransport = ObstacleBridgeXPCShapedTunHelperCommandTransport(
                        sendEnvelope: { message in
                            [
                                "ok": true,
                                "op": message["command"] ?? "",
                                "seq": 999,
                                "payload": ["opened": false],
                            ]
                        },
                        sendPacketEnvelope: { _ in
                            [
                                "ok": true,
                                "op": "WRITE_PACKET",
                                "seq": 999,
                                "payload": ["opened": false],
                            ]
                        }
                    )
                    let gatedBackend = RecordingTunHelperClient()
                    let gatedServer = ObstacleBridgeTunHelperCommandServer(backend: gatedBackend)
                    let gatedClient = ObstacleBridgeLoopbackTunHelperClient(
                        transport: ObstacleBridgeXPCShapedTunHelperCommandTransport(server: gatedServer)
                    )
                    gatedClient.applyNetwork(
                        action: "up",
                        argv: ["/app/client-tun-hook-macos.sh", "up", "utun9"],
                        env: ["MTU": "1500"]
                    )
                    let gatedApplyFailure = gatedClient.runtimeSnapshot.payload()["last_failure"] ?? [:]
                    var gatedWriteError = ""
                    do {
                        try gatedClient.writePacket(Data([0x45]))
                    } catch {
                        gatedWriteError = error.localizedDescription
                    }
                    let gatedWriteFailure = gatedClient.runtimeSnapshot.payload()["last_failure"] ?? [:]
                    _ = try fakeClient.openTun(ObstacleBridgeTunHelperOpenRequest(
                        requestedIfname: "obtun0",
                        mtu: 1500
                    ))
                    fakeClient.applyNetwork(
                        action: "up",
                        argv: ["/app/client-tun-hook-macos.sh", "up", fakeClient.actualIfname],
                        env: ["MTU": "1500"]
                    )
                    try fakeClient.writePacket(Data([0x45, 0x00, 0x00]))
                    fakeClient.removeNetwork(
                        action: "down",
                        argv: ["/app/client-tun-hook-macos.sh", "down", fakeClient.actualIfname],
                        env: ["MTU": "1500"]
                    )
                    let transportResponse = try fakeTransport.send(command: .snapshot, payload: [:])
                    let loopbackResponse = try fakeLoopbackTransport.send(command: .snapshot, payload: [:])
                    let xpcEnvelope = ObstacleBridgeTunHelperCommandEnvelope(
                        command: .snapshot,
                        payload: ["probe": true]
                    ).xpcPayload()
                    let decodedEnvelope = try ObstacleBridgeTunHelperCommandEnvelope.decode(xpcEnvelope)
                    let xpcEnvelopeCommand = decodedEnvelope.command.rawValue
                    let packetEventEnvelope = ObstacleBridgeTunHelperPacketEnvelope.packetFromHelper(
                        Data([0x45, 0x23, 0x01])
                    ).xpcPayload()
                    let decodedPacket = try ObstacleBridgeTunHelperPacketEnvelope.packetFromHelperPacket(
                        from: packetEventEnvelope
                    )
                    let packetToHelperEnvelope = ObstacleBridgeTunHelperPacketEnvelope.packetToHelper(
                        Data([0x60, 0x00, 0x02, 0x01])
                    ).xpcPayload()
                    let decodedPacketToHelper = try ObstacleBridgeTunHelperPacketEnvelope.packetToHelperPacket(
                        from: packetToHelperEnvelope
                    )
                    let helperEventEnvelope = ObstacleBridgeTunHelperEventEnvelope(
                        event: "utun_started",
                        payload: ["ifname": "utun9", "mtu": 1500]
                    ).xpcPayload()
                    let decodedHelperEvent = try ObstacleBridgeTunHelperEventEnvelope.decode(
                        helperEventEnvelope
                    )
                    let packetTransportResponse = try packetTransport.sendPacketToHelper(
                        Data([0x60, 0x00, 0x02, 0x01])
                    )
                    let packetLoopbackResponse = try packetLoopbackTransport.sendPacketToHelper(
                        Data([0x45, 0x02])
                    )
                    let packetFrameKinds = ObstacleBridgeTunHelperFrameKind.allCases.map { $0.rawValue }
                    var badSequenceError = ""
                    do {
                        _ = try badSequenceTransport.send(command: .snapshot, payload: [:])
                    } catch {
                        badSequenceError = error.localizedDescription
                    }
                    var badPacketSequenceError = ""
                    do {
                        _ = try badSequenceTransport.sendPacketToHelper(Data([0x45, 0x00]))
                    } catch {
                        badPacketSequenceError = error.localizedDescription
                    }
                    var badCommandError = ""
                    do {
                        _ = try fakeServer.handleXPCPayload(["command": "NOPE", "payload": [:]])
                    } catch {
                        badCommandError = error.localizedDescription
                    }
                    var badFrameError = ""
                    do {
                        _ = try ObstacleBridgeTunHelperPacketEnvelope.decode([
                            "frame_kind": "NOPE",
                            "payload": [:],
                        ])
                    } catch {
                        badFrameError = error.localizedDescription
                    }
                    var badEventError = ""
                    do {
                        _ = try ObstacleBridgeTunHelperEventEnvelope.decode([
                            "frame_kind": "EVENT",
                            "payload": [:],
                        ])
                    } catch {
                        badEventError = error.localizedDescription
                    }
                    fakeClient.stop()
                    let commandNames = ObstacleBridgeTunHelperCommand.allCases.map { $0.rawValue }
                    let payload: [String: Any] = [
                        "commands": commandNames,
                        "desktop_helper_mode": ObstacleBridgeTunHelperPlatformScope.desktopHelperMode,
                        "ios_network_extension_boundary": ObstacleBridgeTunHelperPlatformScope.iOSUsesNetworkExtensionBoundary,
                        "fake_client_snapshot": fakeClient.runtimeSnapshot.payload(),
                        "fake_operations": fakeBackend.operations,
                        "fake_snapshots": fakeBackend.snapshots,
                        "open_request": openRequest,
                        "network_request": networkRequest,
                        "hook_success_snapshot": hookSuccessSnapshot,
                        "hook_remove_snapshot": hookRemoveSnapshot,
                        "hook_failure_snapshot": hookFailureSnapshot,
                        "hook_env_record": hookEnvRecord,
                        "hook_events": hookEvents,
                        "transport_response": transportResponse,
                        "loopback_response": loopbackResponse,
                        "xpc_envelope": xpcEnvelope,
                        "xpc_envelope_command": xpcEnvelopeCommand,
                        "frame_kinds": packetFrameKinds,
                        "packet_event": [
                            "frame_kind": packetEventEnvelope["frame_kind"] ?? "",
                            "seq": packetEventEnvelope["seq"] ?? -1,
                            "len": (packetEventEnvelope["payload"] as? [String: Any])?["len"] ?? 0,
                            "packet": Array(decodedPacket),
                        ],
                        "packet_to_helper_event": [
                            "frame_kind": packetToHelperEnvelope["frame_kind"] ?? "",
                            "seq": packetToHelperEnvelope["seq"] ?? -1,
                            "len": (packetToHelperEnvelope["payload"] as? [String: Any])?["len"] ?? 0,
                            "packet": Array(decodedPacketToHelper),
                        ],
                        "helper_event": [
                            "frame_kind": helperEventEnvelope["frame_kind"] ?? "",
                            "seq": helperEventEnvelope["seq"] ?? -1,
                            "event": decodedHelperEvent.event,
                            "payload": decodedHelperEvent.payload,
                        ],
                        "packet_transport_response": packetTransportResponse,
                        "packet_loopback_response": packetLoopbackResponse,
                        "packet_transport_operations": packetBackend.operations,
                        "xpc_ping": xpcPing,
                        "xpc_open_response": xpcOpenResponse,
                        "xpc_apply_response": xpcApplyResponse,
                        "xpc_packet_response": xpcPacketResponse,
                        "xpc_operations": xpcBackend.operations,
                        "xpc_bad_command_response": xpcBadCommandResponse,
                        "callback_packets": callbackPackets,
                        "callback_events": callbackEvents,
                        "bad_sequence_error": badSequenceError,
                        "bad_packet_sequence_error": badPacketSequenceError,
                        "gated_operations": gatedBackend.operations,
                        "gated_apply_failure": gatedApplyFailure,
                        "gated_write_error": gatedWriteError,
                        "gated_write_failure": gatedWriteFailure,
                        "bad_command_error": badCommandError,
                        "bad_frame_error": badFrameError,
                        "bad_event_error": badEventError,
                        "snapshot": snapshot.payload(),
                    ]
                    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
                    FileHandle.standardOutput.write(data)
                }
            }
            """
        ),
        encoding="utf-8",
    )
    _compile_swift_tun_helper_contract_probe(source_path, binary_path)
    completed = subprocess.run([str(binary_path)], capture_output=True, text=True, check=True)
    payload = json.loads(completed.stdout)
    swift_snapshot = payload["snapshot"]
    python_snapshot = _python_darwin_helper_snapshot_for_parity()
    parity_keys = [
        "backend",
        "ifname",
        "mtu",
        "opened",
        "network_applied",
        "apply_calls",
        "remove_calls",
        "last_apply_payload",
        "last_remove_payload",
        "packets_from_runtime",
        "packets_to_runtime",
        "last_hook_action",
        "last_hook_argv",
        "last_hook_env",
        "last_failure",
        "stopped",
    ]
    assert payload["commands"] == [
        "OPEN_TUN",
        "APPLY_NETWORK",
        "REMOVE_NETWORK",
        "WRITE_PACKET",
        "SNAPSHOT",
        "STOP",
    ]
    assert payload["desktop_helper_mode"] == "helper"
    assert payload["ios_network_extension_boundary"] is True
    assert payload["transport_response"]["ok"] is True
    assert payload["transport_response"]["op"] == "SNAPSHOT"
    assert payload["transport_response"]["payload"]["network_applied"] is False
    assert payload["transport_response"]["payload"]["packets_from_runtime"] == 1
    assert payload["loopback_response"]["ok"] is True
    assert payload["loopback_response"]["op"] == "SNAPSHOT"
    assert payload["xpc_envelope"] == {"command": "SNAPSHOT", "seq": 0, "payload": {"probe": True}}
    assert payload["xpc_envelope_command"] == "SNAPSHOT"
    assert payload["bad_command_error"] == "unsupported helper command"
    assert payload["frame_kinds"] == [
        "CONTROL_REQUEST",
        "CONTROL_RESPONSE",
        "PACKET_FROM_HELPER",
        "PACKET_TO_HELPER",
        "EVENT",
    ]
    assert payload["packet_event"] == {
        "frame_kind": "PACKET_FROM_HELPER",
        "seq": 0,
        "len": 3,
        "packet": [0x45, 0x23, 0x01],
    }
    assert payload["packet_to_helper_event"] == {
        "frame_kind": "PACKET_TO_HELPER",
        "seq": 0,
        "len": 4,
        "packet": [0x60, 0x00, 0x02, 0x01],
    }
    assert payload["helper_event"] == {
        "frame_kind": "EVENT",
        "seq": 0,
        "event": "utun_started",
        "payload": {"ifname": "utun9", "mtu": 1500},
    }
    assert payload["transport_response"]["seq"] == 5
    assert payload["packet_transport_response"]["ok"] is True
    assert payload["packet_transport_response"]["op"] == "WRITE_PACKET"
    assert payload["packet_transport_response"]["seq"] == 1
    assert payload["packet_transport_response"]["payload"]["packets_from_runtime"] == 1
    assert payload["packet_loopback_response"]["ok"] is True
    assert payload["packet_loopback_response"]["op"] == "WRITE_PACKET"
    assert payload["packet_loopback_response"]["seq"] == 0
    assert payload["packet_loopback_response"]["payload"]["packets_from_runtime"] == 2
    assert payload["packet_transport_operations"] == ["write:4", "write:2"]
    assert payload["xpc_ping"]["ok"] is True
    assert payload["xpc_ping"]["backend"] == "darwin-native"
    assert payload["xpc_open_response"]["ok"] is True
    assert payload["xpc_open_response"]["op"] == "OPEN_TUN"
    assert payload["xpc_open_response"]["seq"] == 41
    assert payload["xpc_open_response"]["payload"]["ifname"] == "utun9"
    assert payload["xpc_open_response"]["payload"]["mtu"] == 1400
    assert payload["xpc_apply_response"]["ok"] is True
    assert payload["xpc_apply_response"]["op"] == "APPLY_NETWORK"
    assert payload["xpc_apply_response"]["seq"] == 42
    assert payload["xpc_apply_response"]["payload"]["network_applied"] is True
    assert payload["xpc_packet_response"]["ok"] is True
    assert payload["xpc_packet_response"]["op"] == "WRITE_PACKET"
    assert payload["xpc_packet_response"]["seq"] == 43
    assert payload["xpc_packet_response"]["payload"]["packets_from_runtime"] == 1
    assert payload["xpc_operations"] == ["open:obtun-xpc", "apply:up:utun9", "write:3"]
    assert payload["xpc_bad_command_response"]["ok"] is False
    assert payload["xpc_bad_command_response"]["seq"] == 44
    assert payload["xpc_bad_command_response"]["payload"]["error"] == "unsupported helper command"
    assert payload["callback_packets"] == [[0x45, 0x66, 0x01]]
    assert payload["callback_events"] == [
        {
            "event": "macos_utun_started",
            "payload": {"ifname": "utun9", "mtu": 1400},
        }
    ]
    assert payload["bad_sequence_error"] == "helper response sequence mismatch"
    assert payload["bad_packet_sequence_error"] == "helper packet response sequence mismatch"
    assert payload["gated_operations"] == []
    assert payload["gated_apply_failure"] == {
        "stage": "apply_network",
        "error": "TUN helper is not open",
    }
    assert payload["gated_write_error"] == "TUN helper is not open"
    assert payload["gated_write_failure"] == {
        "stage": "write_packet",
        "error": "TUN helper is not open",
    }
    assert payload["bad_frame_error"] == "unsupported helper frame"
    assert payload["bad_event_error"] == "EVENT requires event"
    assert payload["fake_operations"] == [
        "open:obtun0",
        "apply:up:utun9",
        "write:3",
        "remove:down:utun9",
        "stop",
    ]
    fake_snapshots = payload["fake_snapshots"]
    assert fake_snapshots[0]["opened"] is True
    assert fake_snapshots[0]["ifname"] == "utun9"
    assert fake_snapshots[1]["network_applied"] is True
    assert fake_snapshots[2]["packets_from_runtime"] == 1
    assert fake_snapshots[3]["network_applied"] is False
    assert fake_snapshots[4]["opened"] is False
    assert payload["fake_client_snapshot"]["opened"] is False
    assert payload["fake_client_snapshot"]["packets_from_runtime"] == 1
    assert payload["open_request"] == {"ifname": "obtun0", "mtu": 1500}
    assert payload["network_request"]["ifname"] == "utun7"
    assert payload["network_request"]["listener_hook_env"] == {"WAN_IF": "en0"}
    assert payload["hook_success_snapshot"]["network_applied"] is True
    assert payload["hook_success_snapshot"]["apply_calls"] == 1
    assert payload["hook_success_snapshot"]["last_hook_action"] == "on_created"
    assert payload["hook_success_snapshot"]["last_hook_argv"][1:] == ["up", "utun-probe"]
    assert payload["hook_success_snapshot"]["last_hook_env"] == {
        "TUN_ADDR": "198.18.70.1/30",
        "WAN_IF": "en0",
    }
    assert payload["hook_remove_snapshot"]["network_applied"] is False
    assert payload["hook_remove_snapshot"]["remove_calls"] == 1
    assert payload["hook_remove_snapshot"]["last_hook_action"] == "on_stopped"
    assert payload["hook_remove_snapshot"]["last_remove_payload"]["action"] == "on_stopped"
    assert payload["hook_failure_snapshot"]["last_failure"] == {
        "stage": "macos_tun_hook_on_channel_connected",
        "error": "exit_status=7",
    }
    assert payload["hook_failure_snapshot"]["cleanup_attempted"] is False
    assert payload["hook_env_record"] == "up|utun-probe|198.18.70.1/30|en0"
    assert [event["event"] for event in payload["hook_events"]] == [
        "macos_tun_hook_completed",
        "macos_tun_hook_completed",
        "macos_tun_hook_completed",
    ]
    assert payload["hook_events"][0]["payload"]["status"] == 0
    assert payload["hook_events"][2]["payload"]["status"] == 7
    assert swift_snapshot["requested_ifname"] == "obtun0"
    assert {key: swift_snapshot[key] for key in parity_keys} == {
        key: python_snapshot[key] for key in parity_keys
    }


class _TCPEchoServer:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.received: list[bytes] = []
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((host, port))
        self._server.listen()
        self._server.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._server.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._server.accept()
            except (TimeoutError, socket.timeout, OSError):
                continue
            thread = threading.Thread(target=self._handle_client, args=(conn, self.received), daemon=True)
            thread.start()

    @staticmethod
    def _handle_client(conn: socket.socket, received: list[bytes]) -> None:
        with conn:
            while True:
                try:
                    data = conn.recv(65535)
                except OSError:
                    return
                if not data:
                    return
                received.append(data)
                try:
                    conn.sendall(data)
                except OSError:
                    return


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS HostRunner qualification")
def test_macos_swift_host_runner_myudp_python_tcp_service_survives_ten_rekeys_with_two_clients(tmp_path: Path) -> None:
    """Exercise TCP client -> macOS Swift -> myUDP -> Python -> TCP echo.

    The second client is deliberately opened only after the first completed
    rekey, so a completed control exchange must also resume queued service
    data for independently active ChannelMux channels.
    """
    artifact = build_macos_swift_artifact()
    overlay_port, swift_udp_port, echo_port, service_port, admin_port = _unused_tcp_ports(5)
    psk = "macos-myudp-python-ten-rekeys-psk"
    echo = _TCPEchoServer("127.0.0.1", echo_port)
    python_peer = _AsyncBridgeClientThread({
        "overlay_transport": "myudp", "udp_bind": "127.0.0.1", "udp_own_port": overlay_port,
        "secure_link": True, "secure_link_mode": "psk", "secure_link_psk": psk,
        "admin_web": False, "status": False,
    })
    config_path = tmp_path / "macos_myudp_python_ten_rekeys.json"
    config_path.write_text(json.dumps({
        "overlay_transport": "myudp", "udp_bind": "127.0.0.1", "udp_own_port": swift_udp_port,
        "udp_peer": "127.0.0.1", "udp_peer_port": overlay_port,
        "secure_link": True, "secure_link_mode": "psk", "secure_link_psk": psk,
        "admin_web": True, "admin_web_bind": "127.0.0.1", "admin_web_port": admin_port,
        "admin_web_dir": str((ROOT / "admin_web").resolve()), "admin_web_auth_disable": True,
        "own_servers": [{
            "name": "macos-myudp-python-rekey-tcp",
            "listen": {"protocol": "tcp", "bind": "127.0.0.1", "port": service_port},
            "target": {"protocol": "tcp", "host": "127.0.0.1", "port": echo_port},
        }],
    }, sort_keys=True), encoding="utf-8")
    process = None
    clients: list[tuple[threading.Event, threading.Thread, list[str], list[int]]] = []

    def start_client(marker: bytes) -> None:
        stop, errors, exchanges = threading.Event(), [], [0]
        def run() -> None:
            try:
                with socket.create_connection(("127.0.0.1", service_port), timeout=5.0) as client:
                    client.settimeout(1.0)
                    while not stop.is_set():
                        client.sendall(marker)
                        if _recv_exact(client, len(marker)) != marker:
                            raise AssertionError("TCP echo payload mismatch")
                        exchanges[0] += 1
                        stop.wait(0.02)
            except Exception as exc:
                if not stop.is_set(): errors.append(repr(exc))
        thread = threading.Thread(target=run, daemon=True)
        clients.append((stop, thread, errors, exchanges)); thread.start()

    try:
        echo.start(); python_peer.start()
        process = subprocess.Popen([str(artifact.binary_path), "--runtime-config", str(config_path), "--hold-sec", "180"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        _wait_http_json(f"http://127.0.0.1:{admin_port}/api/status", timeout_sec=30.0)
        _wait_http_condition(f"http://127.0.0.1:{admin_port}/api/peers", lambda doc: bool(doc.get("peers")) and bool(doc["peers"][0].get("secure_link", {}).get("authenticated")), timeout_sec=30.0)
        _wait_tcp_port_ready("127.0.0.1", service_port, timeout_sec=30.0)
        start_client(b"one")
        for expected in range(1, 11):
            response = _http_request_json(f"http://127.0.0.1:{admin_port}/api/secure-link/rekey", method="POST", payload={"peer_id": "configured-peer"}, timeout_sec=5.0)
            assert response.get("ok") is True, response
            _wait_http_condition(f"http://127.0.0.1:{admin_port}/api/peers", lambda doc, expected=expected: int(doc["peers"][0]["secure_link"].get("rekeys_completed_total", 0)) >= expected, timeout_sec=15.0)
            if expected == 1:
                start_client(b"two")
            _wait_for_condition(
                lambda: all(not errors and exchanges[0] >= expected for _stop, _thread, errors, exchanges in clients),
                timeout=15.0,
            )
            for _stop, _thread, errors, exchanges in clients:
                assert not errors, errors
                assert exchanges[0] >= expected
        assert len(clients) == 2
        assert all(exchanges[0] >= 10 for _stop, _thread, _errors, exchanges in clients)
    finally:
        for stop, thread, _errors, _exchanges in clients:
            stop.set(); thread.join(timeout=3.0)
        python_peer.stop(); echo.stop()
        if process is not None:
            if process.poll() is None: process.terminate()
            try: stdout, stderr = process.communicate(timeout=10.0)
            except subprocess.TimeoutExpired: process.kill(); stdout, stderr = process.communicate(timeout=5.0)
            if process.returncode not in (0, -15):
                raise AssertionError(f"macOS HostRunner exited with {process.returncode}:\\n{stdout}\\n{stderr}")


def _read_proxy_head(conn: socket.socket) -> bytes:
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = conn.recv(4096)
        if not chunk:
            raise AssertionError(f"proxy closed before response head: {response!r}")
        response += chunk
    return response


def _macos_host_http_connect_echo(proxy_port: int, target_port: int) -> None:
    token = base64.b64encode(b"user:private-proxy-token").decode("ascii")
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as conn:
        conn.settimeout(3)
        conn.sendall(
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n"
            f"Proxy-Authorization: Basic {token}\r\n\r\n".encode("ascii")
        )
        assert _read_proxy_head(conn).startswith(b"HTTP/1.1 200")
        payload = b"macos-host-http-connect"
        conn.sendall(payload)
        assert conn.recv(len(payload)) == payload


def _macos_host_socks5_echo(proxy_port: int, target_port: int) -> None:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as conn:
        conn.settimeout(3)
        conn.sendall(b"\x05\x01\x02")
        assert conn.recv(2) == b"\x05\x02"
        conn.sendall(b"\x01\x04user\x13private-proxy-token")
        assert conn.recv(2) == b"\x01\x00"
        conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big"))
        assert conn.recv(10)[:2] == b"\x05\x00"
        payload = b"macos-host-socks5"
        conn.sendall(payload)
        assert conn.recv(len(payload)) == payload


class _UDPEchoServer:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self._server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._server.bind((host, port))
        self._server.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._server.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._server.recvfrom(65535)
            except (TimeoutError, socket.timeout, OSError):
                continue
            try:
                self._server.sendto(data, addr)
            except OSError:
                continue


def _wait_http_condition(url: str, predicate, *, timeout_sec: float = 10.0) -> dict:
    deadline = time.time() + timeout_sec
    last_doc = None
    last_error = None
    while time.time() < deadline:
        try:
            last_doc = _http_json(url)
            if predicate(last_doc):
                return last_doc
        except Exception as exc:
            last_error = exc
        time.sleep(0.1)
    raise AssertionError(f"timed out waiting for condition on {url}: last_doc={last_doc!r} last_error={last_error!r}")


def _wait_tcp_port_ready(host: str, port: int, *, timeout_sec: float = 10.0) -> None:
    deadline = time.time() + timeout_sec
    last_error = None
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.1)
    raise AssertionError(f"timed out waiting for tcp port {host}:{port}: {last_error!r}")


def test_macos_swift_host_runner_reports_python_style_build_payload(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path
    build_info_payload = json.loads(artifact.build_info_path.read_text(encoding="utf-8"))

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "ws",
                "ws_peer": "build.example.net",
                "ws_peer_port": 9443,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")

        expected_build = {
            "commit": build_info_payload["commit"],
            "source": build_info_payload["source"],
            "repo_root": build_info_payload["repo_root"],
            "tainted": build_info_payload["tainted"],
            "tracked_changes": build_info_payload["tracked_changes"],
            "untracked_changes": build_info_payload["untracked_changes"],
            "available": build_info_payload["available"],
            "diff_sha": build_info_payload["diff_sha"],
            "build_timestamp_utc": build_info_payload["build_timestamp_utc"],
        }
        assert status["build"] == expected_build
        assert meta["build"] == expected_build
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_myudp_remote_tcp_admin_web_handles_multiple_connections(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    hostrunner_admin_port = _unused_tcp_port()
    python_peer_admin_port = _unused_tcp_port()
    remote_tcp_port = _unused_tcp_port()
    hostrunner_udp_port = _unused_tcp_port()

    python_peer = _AsyncBridgeClientThread(
        {
            "overlay_transport": "myudp",
            "udp_bind": "127.0.0.1",
            "udp_own_port": overlay_port,
            "secure_link": True,
            "secure_link_mode": "psk",
            "secure_link_psk": "remote-admin-myudp-burst-psk",
            "compress_layer": True,
            "compress_layer_algo": "zlib",
            "compress_layer_level": 5,
            "compress_layer_min_bytes": 64,
            "compress_layer_types": "data",
            "admin_web": True,
            "admin_web_bind": "127.0.0.1",
            "admin_web_port": python_peer_admin_port,
            "admin_web_auth_disable": True,
            "status": False,
        }
    )

    runtime_config_path = tmp_path / "runtime_remote_admin_myudp_burst.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "myudp",
                "udp_bind": "127.0.0.1",
                "udp_own_port": hostrunner_udp_port,
                "udp_peer": "127.0.0.1",
                "udp_peer_port": overlay_port,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "remote-admin-myudp-burst-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 64,
                "compress_layer_types": "data",
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": hostrunner_admin_port,
                "admin_web_dir": str((ROOT / "admin_web").resolve()),
                "admin_web_auth_disable": True,
                "remote_servers": [
                    {
                        "name": "Remote Admin Burst myUDP",
                        "listen": {
                            "protocol": "tcp",
                            "bind": "127.0.0.1",
                            "port": remote_tcp_port,
                        },
                        "target": {
                            "protocol": "tcp",
                            "host": "127.0.0.1",
                            "port": hostrunner_admin_port,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    python_peer.start()
    _wait_http_json(f"http://127.0.0.1:{python_peer_admin_port}/api/status", timeout_sec=20.0)
    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "45",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/status", timeout_sec=20.0)
        _wait_http_condition(
            f"http://127.0.0.1:{hostrunner_admin_port}/api/peers",
            lambda doc: bool(doc.get("peers")) and bool(doc["peers"][0].get("secure_link", {}).get("authenticated")),
            timeout_sec=20.0,
        )
        _wait_http_json(f"http://127.0.0.1:{remote_tcp_port}/api/status", timeout_sec=20.0)

        def _fetch_path(path: str) -> tuple[str, object]:
            url = f"http://127.0.0.1:{remote_tcp_port}{path}"
            if path in {"/", "/app.js", "/style.css"}:
                deadline = time.time() + 10.0
                last_error = "unknown"
                while time.time() < deadline:
                    try:
                        return path, _http_text(url, timeout_sec=3.0)
                    except Exception as exc:
                        last_error = f"{type(exc).__name__}: {exc}"
                        time.sleep(0.1)
                raise AssertionError(f"timed out waiting for text response from {url}: {last_error}")
            return path, _wait_http_json(url, timeout_sec=10.0)

        paths = ["/api/status", "/api/meta", "/api/connections", "/api/peers", "/", "/app.js", "/style.css", "/api/status"]
        with ThreadPoolExecutor(max_workers=min(4, len(paths))) as executor:
            results = list(executor.map(_fetch_path, paths))

        result_map = {path: payload for path, payload in results}
        status = result_map["/api/status"]
        meta = result_map["/api/meta"]
        connections = result_map["/api/connections"]
        peers = result_map["/api/peers"]
        root_html = result_map["/"]
        app_js = result_map["/app.js"]
        style_css = result_map["/style.css"]

        assert isinstance(status, dict) and ("admin_ui" in status or "build" in status)
        assert isinstance(meta, dict) and "transport_runtime" in meta
        assert isinstance(connections, dict) and "counts" in connections
        assert isinstance(peers, dict) and "peers" in peers
        peer_row = peers["peers"][0]
        assert peer_row["transport"] == "myudp"
        assert peer_row["runtime"]["kind"] == "myudp"
        assert peer_row["peer"]["host"] == "127.0.0.1"
        assert peer_row["peer"] == peer_row["resolved_peer"]
        assert peer_row["resolved_peer"]["host"] == "127.0.0.1"
        assert peer_row["resolved_peer_family"] == "ipv4"
        assert int(peer_row["open_connections"]["tcp"]) >= 1
        assert isinstance(root_html, str) and ("ObstacleBridge" in root_html or "Admin Web" in root_html)
        assert isinstance(app_js, str) and "async function loadStatus()" in app_js
        assert isinstance(style_css, str) and "--bg:" in style_css
    finally:
        python_peer.stop()
        if process.poll() is None:
            process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate(timeout=5.0)
        else:
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )



def test_macos_swift_host_runner_bootstraps_ws_stack_and_serves_status(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    proxy_http_port = _unused_tcp_port()
    proxy_socks5_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "ws",
                "ws_peer": "bridge.example.net",
                "ws_peer_port": 8443,
                "ws_payload_mode": "base64",
                "ws_send_timeout": 7.5,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "mac-host-runner-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 96,
                "compress_layer_types": "data,data_ack",
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "proxy_provider": {
                    "enabled": True,
                    "bind": "127.0.0.1",
                    "http_port": proxy_http_port,
                    "socks5_port": proxy_socks5_port,
                    "protocols": ["http-connect", "socks5-connect"],
                    "auth": {
                        "mode": "token",
                        "username": "obproxy",
                        "token": "obproxy-local-test",
                    },
                    "egress": {
                        "mode": "direct",
                        "address_families": ["ipv4", "ipv6"],
                    },
                    "policy": {
                        "allow_private_destinations": False,
                        "blocked_host_patterns": [],
                    },
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        html = _http_text(f"http://127.0.0.1:{status_port}/")
        app_js = _http_text(f"http://127.0.0.1:{status_port}/app.js")
        style_css = _http_text(f"http://127.0.0.1:{status_port}/style.css")
        auth_state = _http_json(f"http://127.0.0.1:{status_port}/api/auth/state")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")
        with contextlib.closing(_websocket_connect("127.0.0.1", status_port)) as live_socket:
            hello = _recv_ws_json(live_socket)
            _send_ws_json(live_socket, {"request": ["status", "connections"]})
            live_status = _wait_ws_message(live_socket, lambda message: message.get("type") == "status")
            live_connections = _wait_ws_message(live_socket, lambda message: message.get("type") == "connections")
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")
        config = _http_json(f"http://127.0.0.1:{status_port}/api/config")
        logs = _http_json(f"http://127.0.0.1:{status_port}/api/logs?limit=5")
        restart = _http_request_json(f"http://127.0.0.1:{status_port}/api/restart", method="POST")
        reconnect = _http_request_json(f"http://127.0.0.1:{status_port}/api/reconnect", method="POST")
        status_after_controls = _http_json(f"http://127.0.0.1:{status_port}/api/status")
        shutdown = _http_request_json(f"http://127.0.0.1:{status_port}/api/shutdown", method="POST")
        exit_code = _wait_process_exit(process)

        assert status["ok"] is True
        assert status["mode"] == "swift_host_runner"
        assert status["admin_port"] == status_port
        assert status["admin_url"] == f"http://127.0.0.1:{status_port}/"
        assert isinstance(status["uptime_sec"], int)
        assert status["transport_runtime"]["kind"] == "ws"
        assert status["transport_runtime"]["websocket"]["uri"] == "ws://bridge.example.net:8443/"
        assert status["transport_runtime"]["websocket"]["payload_mode"] == "base64"
        assert status["compress_layer"]["algorithm"] == "zlib"
        assert status["compress_layer"]["min_bytes"] == 96
        assert status["proxy_provider"]["enabled"] is True
        assert status["proxy_provider"]["configured"]["enabled"] is True
        assert status["proxy_provider"]["configured"]["bind"] == "127.0.0.1"
        assert status["proxy_provider"]["configured"]["http_port"] == proxy_http_port
        assert status["proxy_provider"]["configured"]["socks5_port"] == proxy_socks5_port
        assert status["proxy_provider"]["configured"]["protocols"] == ["http-connect", "socks5-connect"]
        assert status["proxy_provider"]["configured"]["auth"]["mode"] == "token"
        assert status["proxy_provider"]["configured"]["auth"]["username"] == "obproxy"
        assert status["proxy_provider"]["last_error"] == ""
        assert set(status["proxy_provider"]["listeners"]) == {"http", "socks5"}
        assert status["proxy_provider"]["listeners"]["http"]["bind_host"] == "127.0.0.1"
        assert status["proxy_provider"]["listeners"]["http"]["port"] == proxy_http_port
        assert status["proxy_provider"]["listeners"]["http"]["http_enabled"] is True
        assert status["proxy_provider"]["listeners"]["http"]["socks5_enabled"] is False
        assert status["proxy_provider"]["listeners"]["http"]["auth_required"] is True
        assert status["proxy_provider"]["listeners"]["socks5"]["bind_host"] == "127.0.0.1"
        assert status["proxy_provider"]["listeners"]["socks5"]["port"] == proxy_socks5_port
        assert status["proxy_provider"]["listeners"]["socks5"]["http_enabled"] is False
        assert status["proxy_provider"]["listeners"]["socks5"]["socks5_enabled"] is True
        assert status["proxy_provider"]["listeners"]["socks5"]["auth_required"] is True
        assert isinstance(status["proxy_provider"]["listeners"]["http"]["rx_bytes"], int)
        assert isinstance(status["proxy_provider"]["listeners"]["socks5"]["tx_bytes"], int)
        bootstrap = status["bootstrap_state"]
        assert bootstrap["status"] == "prepared"
        assert bootstrap["transport"] == "ws"
        assert bootstrap["secure_link_mode"] == "psk"
        assert bootstrap["compress_runtime"] == "ready"
        assert bootstrap["websocket_runtime"] == "ready"
        assert bootstrap["compress_layer_types"] == "data,data_ack"
        assert bootstrap["ws_payload_mode"] == "base64"
        assert "ObstacleBridge" in html
        assert "Network Appliance" in html
        assert "async function loadStatus()" in app_js
        assert ".shell" in style_css
        assert auth_state == {
            "ok": True,
            "auth_required": False,
            "authenticated": True,
            "username": "",
        }
        assert meta["transport_runtime"]["websocket"]["uri"] == "ws://bridge.example.net:8443/"
        assert meta["compress_layer"]["level"] == 5
        assert hello["type"] == "hello"
        assert sorted(hello["topics"]) == ["connections", "meta", "peers", "status", "tun_routing"]
        assert live_status["data"]["mode"] == "swift_host_runner"
        assert live_connections["data"]["counts"]["tcp"] == 0
        assert peers["peers"][0]["transport"] == "ws"
        assert peers["peers"][0]["peer"] == {"host": "bridge.example.net", "port": 8443}
        assert peers["peers"][0]["runtime"]["websocket"]["proxy_mode"] == "off"
        assert peers["peers"][0]["compress_layer"]["enabled"] is False
        assert config["config"]["overlay_transport"] == "ws"
        assert config["config"]["proxy_provider_enabled"] is True
        assert config["config"]["proxy_provider_bind"] == "127.0.0.1"
        assert config["config"]["proxy_provider_http_port"] == proxy_http_port
        assert config["config"]["proxy_provider_socks5_port"] == proxy_socks5_port
        assert config["config"]["proxy_provider_protocols"] == ["http-connect", "socks5-connect"]
        assert config["config"]["proxy_provider_auth"]["mode"] == "token"
        assert config["config"]["proxy_provider_auth"]["username"] == "obproxy"
        assert config["config"]["proxy_provider_egress"]["mode"] == "direct"
        assert config["config"]["proxy_provider_policy"]["allow_private_destinations"] is False
        assert "admin_web" in config["schema"]
        assert "runner" in config["schema"]
        assert "udp_session" in config["schema"]
        assert "tcp_session" in config["schema"]
        assert "channel_mux" in config["schema"]
        assert "proxy_provider" in config["schema"]
        runner_keys = {str(item["key"]) for item in config["schema"]["runner"]}
        assert {"overlay_transport", "client_restart_if_disconnected", "overlay_reconnect_retry_delay_ms"}.issubset(runner_keys)
        udp_session_keys = {str(item["key"]) for item in config["schema"]["udp_session"]}
        assert {"udp_bind", "udp_own_port", "udp_peer", "udp_peer_port"}.issubset(udp_session_keys)
        tcp_session_keys = {str(item["key"]) for item in config["schema"]["tcp_session"]}
        assert {"tcp_bind", "tcp_own_port", "tcp_peer", "tcp_peer_port"}.issubset(tcp_session_keys)
        ws_session_keys = {str(item["key"]) for item in config["schema"]["ws_session"]}
        assert {"ws_bind", "ws_own_port", "ws_peer", "ws_peer_port", "ws_path"}.issubset(ws_session_keys)
        assert "overlay_transport" not in ws_session_keys
        channel_mux_keys = {str(item["key"]) for item in config["schema"]["channel_mux"]}
        assert channel_mux_keys == {
            "own_servers",
            "remote_servers",
            "mux_tcp_bp_threshold",
            "mux_tcp_bp_latency_ms",
            "mux_tcp_bp_poll_interval_ms",
            "channelmux_transport_delay_threshold_ms",
            "channelmux_transport_delay_rotation_delay_ms",
        }
        proxy_provider_keys = {str(item["key"]) for item in config["schema"]["proxy_provider"]}
        assert {
            "proxy_provider_enabled",
            "proxy_provider_bind",
            "proxy_provider_http_port",
            "proxy_provider_socks5_port",
            "proxy_provider_protocols",
            "proxy_provider_auth",
            "proxy_provider_egress",
            "proxy_provider_policy",
            "log_proxy_provider",
        }.issubset(proxy_provider_keys)
        assert config["config"]["udp_bind"] == "::"
        assert config["config"]["udp_own_port"] == 4433
        assert config["config"]["udp_peer"] == ""
        assert config["config"]["udp_peer_port"] == 4433
        assert config["config"]["tcp_bind"] == "::"
        assert config["config"]["tcp_own_port"] == 8081
        assert config["config"]["tcp_peer"] == ""
        assert config["config"]["tcp_peer_port"] == 8081
        assert isinstance(config["config"]["own_servers"], list)
        assert isinstance(config["config"]["remote_servers"], list)
        assert logs == {"lines": []}
        assert restart["ok"] is True
        assert restart["restart_requested"] is True
        assert restart["control_actions"]["restart_count"] == 1
        assert reconnect["ok"] is True
        assert reconnect["reconnect_requested"] is True
        assert reconnect["control_actions"]["reconnect_count"] == 1
        assert status_after_controls["control_actions"]["restart_count"] == 1
        assert status_after_controls["control_actions"]["reconnect_count"] == 1
        assert shutdown["ok"] is True
        assert shutdown["shutdown_requested"] is True
        assert shutdown["control_actions"]["shutdown_requested"] is True
        assert exit_code == 0
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


@pytest.mark.parametrize("implementation", ["python", "native"])
def test_macos_host_supervises_logging_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, implementation: str) -> None:
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    artifact = build_macos_swift_artifact()
    status_port = _unused_tcp_port()
    config_path = tmp_path / "runtime.json"
    config_path.write_text(json.dumps({
        "admin_web": True, "admin_web_bind": "127.0.0.1", "admin_web_port": status_port,
        "debug_logging": {"log_worker": implementation, "log_worker_python_executable": sys.executable},
    }), encoding="utf-8")
    process = subprocess.Popen([str(artifact.binary_path), "--runtime-config", str(config_path), "--status-port", str(status_port), "--hold-sec", "45"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stdout = stderr = ""
    try:
        status_url = f"http://127.0.0.1:{status_port}/api/status"
        status = _wait_http_condition(status_url, lambda item: item.get("logging_worker", {}).get("state") == "running", timeout_sec=20)
        worker = status["logging_worker"]
        assert {"state", "implementation", "pid", "generation", "restarts", "failed_starts", "dropped_records"} <= worker.keys()
        assert worker["implementation"] == implementation and worker["pid"] > 1 and worker["pid"] != process.pid
        logs = _wait_http_condition(f"http://127.0.0.1:{status_port}/api/logs?limit=20", lambda item: any("runtime.started" in line for line in item.get("lines", [])), timeout_sec=10)
        assert any("runtime.started" in line for line in logs["lines"])
        os.kill(worker["pid"], signal.SIGKILL)
        recovered = _wait_http_condition(status_url, lambda item: item.get("logging_worker", {}).get("state") == "running" and item["logging_worker"]["generation"] > worker["generation"], timeout_sec=20)
        assert recovered["logging_worker"]["restarts"] >= 1
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5)
    assert "runtime.started" not in stdout
    assert "runtime.started" not in stderr


@pytest.mark.parametrize("implementation", [
    pytest.param("python", id="python-worker"),
    pytest.param("native", id="packaged-native-worker"),
])
def test_macos_host_supervises_proxy_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, implementation: str) -> None:
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    artifact = build_macos_swift_artifact()
    config_path = tmp_path / "runtime.json"
    process: subprocess.Popen[str] | None = None
    echo: _TCPEchoServer | None = None
    for attempt in range(3):
        status_port, proxy_http_port, proxy_socks5_port, echo_port = _unused_tcp_ports(4)
        echo = _TCPEchoServer("127.0.0.1", echo_port)
        echo.start()
        config_path.write_text(json.dumps({
            "admin_web": True, "admin_web_bind": "127.0.0.1", "admin_web_port": status_port,
            "debug_logging": {"log_worker": "python", "log_worker_python_executable": sys.executable},
            "proxy_provider": {
                "enabled": True, "bind": "127.0.0.1", "http_port": proxy_http_port,
                "socks5_port": proxy_socks5_port, "protocols": ["http-connect", "socks5-connect"], "worker": implementation,
                "worker_python_executable": sys.executable,
                "auth": {"mode": "basic", "username": "user", "token": "private-proxy-token"},
                "egress": {"mode": "direct"},
                "policy": {"allow_private_destinations": True, "blocked_host_patterns": []},
            },
        }), encoding="utf-8")
        process = subprocess.Popen([str(artifact.binary_path), "--runtime-config", str(config_path), "--status-port", str(status_port), "--hold-sec", "45"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        url = f"http://127.0.0.1:{status_port}/api/status"
        try:
            status = _wait_http_condition(url, lambda item: item.get("proxy_provider", {}).get("worker", {}).get("state") == "running" and item.get("logging_worker", {}).get("state") == "running", timeout_sec=20)
            break
        except AssertionError:
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=8)
            echo.stop()
            if attempt == 2:
                raise
    try:
        assert process is not None and echo is not None
        url = f"http://127.0.0.1:{status_port}/api/status"
        proxy = status["proxy_provider"]
        assert proxy["worker"]["implementation"] == implementation
        assert proxy["worker"]["pid"] > 1 and proxy["worker"]["pid"] != process.pid
        assert status["logging_worker"]["implementation"] == "python"
        assert proxy["listeners"]["http"]["bound_port"] == proxy_http_port
        assert proxy["listeners"]["socks5"]["bound_port"] == proxy_socks5_port
        assert "private-proxy-token" not in json.dumps(status)
        _macos_host_http_connect_echo(proxy_http_port, echo_port)
        _macos_host_socks5_echo(proxy_socks5_port, echo_port)
        logs = _wait_http_condition(f"http://127.0.0.1:{status_port}/api/logs?limit=100", lambda item: any("[PROXY] listener started" in line for line in item.get("lines", [])), timeout_sec=10)
        assert "private-proxy-token" not in json.dumps(logs)
        os.kill(proxy["worker"]["pid"], signal.SIGKILL)
        status = _wait_http_condition(url, lambda item: item.get("proxy_provider", {}).get("worker", {}).get("state") == "running" and item["proxy_provider"]["worker"]["generation"] > proxy["worker"]["generation"], timeout_sec=20)
        assert status["proxy_provider"]["worker"]["restarts"] >= 1
        assert status["proxy_provider"]["listeners"]["http"]["bound_port"] == proxy_http_port
        assert status["proxy_provider"]["listeners"]["socks5"]["bound_port"] == proxy_socks5_port
        _macos_host_http_connect_echo(proxy_http_port, echo_port)
        _macos_host_socks5_echo(proxy_socks5_port, echo_port)
        process.terminate()
        process.communicate(timeout=8)
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", proxy_http_port), timeout=1)
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", proxy_socks5_port), timeout=1)
    finally:
        assert process is not None and echo is not None
        process.terminate()
        try:
            process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)
        echo.stop()


@pytest.mark.parametrize("proxy_implementation", ["python", "native"])
@pytest.mark.parametrize("log_implementation", ["python", "native"])
def test_macos_host_proxy_logs_follow_collector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, proxy_implementation: str, log_implementation: str) -> None:
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    artifact = build_macos_swift_artifact()
    config_path = tmp_path / "runtime.json"
    config: dict[str, object] = {
        "admin_web": True, "admin_web_bind": "127.0.0.1",
        "debug_logging": {"log_worker": log_implementation, "log_worker_python_executable": sys.executable},
        "proxy_provider": {
            "enabled": True, "bind": "127.0.0.1",
            "socks5_port": 0, "protocols": ["http-connect"], "worker": proxy_implementation,
            "worker_python_executable": sys.executable,
            "auth": {"mode": "basic", "username": "user", "token": "private-proxy-token"},
            "egress": {"mode": "direct"},
            "policy": {"allow_private_destinations": True, "blocked_host_patterns": []},
        },
    }
    process = None
    status_port = proxy_port = 0
    # The hosted macOS image can briefly retain a just-released loopback port
    # from a preceding worker test.  A host runner which cannot bind its Admin
    # endpoint exits before it can expose the useful startup error, so retry
    # only that address-in-use race with a fresh, distinct pair.
    for attempt in range(3):
        status_port, proxy_port = _unused_tcp_ports(2)
        config["admin_web_port"] = status_port
        proxy_config = config["proxy_provider"]
        assert isinstance(proxy_config, dict)
        proxy_config["http_port"] = proxy_port
        config_path.write_text(json.dumps(config), encoding="utf-8")
        process = subprocess.Popen([str(artifact.binary_path), "--runtime-config", str(config_path), "--status-port", str(status_port), "--hold-sec", "45"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            _wait_http_condition(f"http://127.0.0.1:{status_port}/api/status", lambda _item: True, timeout_sec=2)
            break
        except AssertionError:
            if process.poll() is None:
                raise
            _stdout, stderr = process.communicate(timeout=2)
            if attempt == 2 or "address already in use" not in stderr.lower():
                raise AssertionError(f"macOS host runner exited before Admin startup: {stderr.strip()}")
    assert process is not None
    try:
        url = f"http://127.0.0.1:{status_port}/api/status"
        logs_url = f"http://127.0.0.1:{status_port}/api/logs?limit=100"
        status = _wait_http_condition(url, lambda item: item.get("logging_worker", {}).get("state") == "running" and item.get("proxy_provider", {}).get("worker", {}).get("state") == "running", timeout_sec=20)
        logger, proxy = status["logging_worker"], status["proxy_provider"]["worker"]
        assert logger["implementation"] == log_implementation and proxy["implementation"] == proxy_implementation
        logs = _wait_http_condition(logs_url, lambda item: any("[PROXY] listener started" in line for line in item.get("lines", [])), timeout_sec=10)
        assert "private-proxy-token" not in json.dumps(logs)
        assert logger["pid"] > 1 and logger["pid"] != process.pid
        os.kill(logger["pid"], signal.SIGKILL)
        status = _wait_http_condition(url, lambda item: item.get("logging_worker", {}).get("state") == "running" and item["logging_worker"]["generation"] > logger["generation"], timeout_sec=20)
        assert status["proxy_provider"]["worker"]["pid"] == proxy["pid"]
        assert proxy["pid"] > 1 and proxy["pid"] != process.pid
        os.kill(proxy["pid"], signal.SIGKILL)
        _wait_http_condition(url, lambda item: item.get("proxy_provider", {}).get("worker", {}).get("state") == "running" and item["proxy_provider"]["worker"]["generation"] > proxy["generation"], timeout_sec=20)
        logs = _wait_http_condition(logs_url, lambda item: any("[PROXY] listener started" in line for line in item.get("lines", [])), timeout_sec=10)
        assert "private-proxy-token" not in json.dumps(logs)
    finally:
        process.terminate()
        try:
            process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)


@pytest.mark.parametrize("proxy_implementation", ["python", "native"])
@pytest.mark.parametrize("log_implementation", ["python", "native"])
def test_macos_host_proxy_component_log_level(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, proxy_implementation: str, log_implementation: str) -> None:
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    artifact = build_macos_swift_artifact()
    status_port, proxy_port = _unused_tcp_port(), _unused_tcp_port()
    while proxy_port == status_port:
        proxy_port = _unused_tcp_port()
    config_path = tmp_path / "runtime.json"
    config_path.write_text(json.dumps({
        "admin_web": True, "admin_web_bind": "127.0.0.1", "admin_web_port": status_port,
        "debug_logging": {"log_worker": log_implementation, "log_worker_python_executable": sys.executable},
        "proxy_provider": {"enabled": True, "bind": "127.0.0.1", "http_port": proxy_port,
            "socks5_port": 0, "protocols": ["http-connect"], "worker": proxy_implementation,
            "worker_python_executable": sys.executable, "log_proxy_provider": "WARNING",
            "auth": {"mode": "basic", "username": "user", "token": "private-proxy-token"},
            "egress": {"mode": "direct"}, "policy": {"allow_private_destinations": True, "blocked_host_patterns": []}},
    }), encoding="utf-8")
    process = subprocess.Popen([str(artifact.binary_path), "--runtime-config", str(config_path), "--status-port", str(status_port), "--hold-sec", "45"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        url = f"http://127.0.0.1:{status_port}/api/status"
        _wait_http_condition(url, lambda item: item.get("logging_worker", {}).get("state") == "running" and item.get("proxy_provider", {}).get("worker", {}).get("state") == "running", timeout_sec=20)
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=2) as client:
            client.sendall(b"invalid-request\r\n\r\n")
            client.shutdown(socket.SHUT_WR)
            client.recv(4096)
        logs = _wait_http_condition(f"http://127.0.0.1:{status_port}/api/logs?limit=100", lambda item: any("[PROXY] client failed" in line for line in item.get("lines", [])), timeout_sec=10)
        assert not any("[PROXY] listener started" in line for line in logs["lines"])
        assert "private-proxy-token" not in json.dumps(logs)
    finally:
        process.terminate()
        try:
            process.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)


def test_macos_swift_host_runner_empty_config_serves_onboarding_without_peer(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime_empty_onboarding.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        profiles = _http_json(f"http://127.0.0.1:{status_port}/api/onboarding/connection-profiles")
        blueprints = _http_json(f"http://127.0.0.1:{status_port}/api/onboarding/blueprints")
        html = _http_text(f"http://127.0.0.1:{status_port}/")

        assert status["ok"] is True
        assert status["mode"] == "swift_host_runner"
        assert isinstance(status.get("admin_ui"), dict)
        assert status["admin_ui"]["home_tab_enabled"] is True
        assert status["admin_ui"]["first_start_detected"] is True
        assert status["admin_ui"]["config_file_state"] == "empty"
        assert profiles["ok"] is True
        assert isinstance(profiles["profiles"], list)
        assert blueprints["ok"] is True
        assert isinstance(blueprints["blueprints"], list)
        assert "Setup Assistant" in html or "Open Setup Assistant" in html
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_restart_reloads_runtime_config_from_disk(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": 9,
                "admin_web": True,
                "admin_web_auth_disable": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "status": False,
            }
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        initial = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        assert initial["transport_runtime"]["kind"] == "tcp"
        uptime_before = int(initial.get("uptime_sec") or 0)
        if uptime_before < 1:
            time.sleep(1.2)
            initial = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
            uptime_before = int(initial.get("uptime_sec") or 0)

        runtime_config_path.write_text(
            json.dumps(
                {
                    "overlay_transport": "ws",
                    "ws_peer": "bridge.example.net",
                    "ws_peer_port": 8443,
                    "admin_web": True,
                    "admin_web_auth_disable": True,
                    "admin_web_bind": "127.0.0.1",
                    "admin_web_port": status_port,
                    "status": False,
                }
            ),
            encoding="utf-8",
        )

        restart = _http_request_json(f"http://127.0.0.1:{status_port}/api/restart", method="POST")
        assert restart["ok"] is True
        assert restart["restart_requested"] is True
        assert restart["restart_supported"] is True
        assert restart["restart_mode"] == "immediate"
        assert restart["restart_embedded"] is True

        reloaded = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/status",
            lambda doc: doc["transport_runtime"].get("kind") == "ws",
            timeout_sec=5.0,
        )
        assert reloaded["transport_runtime"]["kind"] == "ws"
        assert reloaded["transport_runtime"]["websocket"]["uri"] == "ws://bridge.example.net:8443/"
        assert reloaded["control_actions"]["restart_count"] >= 1
        assert int(reloaded.get("uptime_sec") or 0) <= uptime_before
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_requires_admin_auth_when_credentials_configured(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "ws",
                "ws_peer": "bridge.example.net",
                "ws_peer_port": 8443,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_username": "admin",
                "admin_web_password": "s3cr3t-passphrase",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/auth/state")

        auth_state = _http_json(f"http://127.0.0.1:{status_port}/api/auth/state")
        status_code, _status_headers, status_body = _http_request(f"http://127.0.0.1:{status_port}/api/status")
        challenge = _http_json(f"http://127.0.0.1:{status_port}/api/auth/challenge")
        proof = hashlib.sha256(f"{challenge['seed']}:admin:s3cr3t-passphrase".encode("utf-8")).hexdigest()
        login_code, login_headers, login_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/auth/login",
            method="POST",
            payload={"challenge_id": challenge["challenge_id"], "proof": proof},
        )
        cookie = login_headers.get("Set-Cookie", "")
        session_cookie = cookie.split(";", 1)[0]
        status_after_code, _status_after_headers, status_after_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/status",
            headers={"Cookie": session_cookie},
        )
        config_code, _config_headers, config_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/config",
            headers={"Cookie": session_cookie},
        )
        config = json.loads(config_body.decode("utf-8"))

        assert auth_state["auth_required"] is True
        assert auth_state["authenticated"] is False
        assert auth_state["username"] == "admin"
        assert status_code == 401
        assert json.loads(status_body.decode("utf-8")) == {"ok": False, "authenticated": False, "error": "authentication required"}
        assert challenge["algorithm"] == "sha256(seed:username:password)"
        assert login_code == 200
        assert json.loads(login_body.decode("utf-8")) == {"authenticated": True, "ok": True}
        assert cookie.startswith("admin_web_session_")
        assert status_after_code == 200
        assert json.loads(status_after_body.decode("utf-8"))["mode"] == "swift_host_runner"
        assert config_code == 200
        assert config["config"]["admin_web_password"] == ""
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_matches_python_admin_web_payloads_and_token_controls(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config = {
        "overlay_transport": "ws",
        "ws_peer": "bridge.example.net",
        "ws_peer_port": 8443,
        "admin_web": True,
        "admin_web_bind": "127.0.0.1",
        "admin_web_port": status_port,
        "admin_web_path": "/swift-admin",
        "admin_web_landing_page_disable": True,
        "admin_web_security_advisor_disable": False,
        "admin_web_security_advisor_startup_disable": True,
        "admin_web_first_tab": "logs",
        "admin_web_token": "swift-token",
        "admin_web_auth_disable": True,
        "secure_link_mode": "psk",
        "secure_link_psk": "short-psk",
    }
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(json.dumps(runtime_config, sort_keys=True), encoding="utf-8")
    expected_admin_ui, expected_security_advisor = _python_admin_web_payloads(runtime_config)

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        config = _http_json(f"http://127.0.0.1:{status_port}/api/config")

        admin_schema_keys = {str(item["key"]) for item in config["schema"]["admin_web"]}
        assert {
            "admin_web_landing_page_disable",
            "admin_web_security_advisor_disable",
            "admin_web_security_advisor_startup_disable",
            "admin_web_first_tab",
            "admin_web_token",
        }.issubset(admin_schema_keys)

        for key in [
            "home_tab_enabled",
            "landing_page_enabled",
            "security_advisor_enabled",
            "security_advisor_startup_enabled",
            "first_tab",
            "first_start_detected",
            "config_file_state",
        ]:
            assert status["admin_ui"][key] == expected_admin_ui[key]
        assert status["security_advisor"] == expected_security_advisor

        restart_unauthorized_code, _restart_unauthorized_headers, restart_unauthorized_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/restart",
            method="POST",
        )
        reconnect_unauthorized_code, _reconnect_unauthorized_headers, reconnect_unauthorized_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/reconnect",
            method="POST",
        )
        shutdown_unauthorized_code, _shutdown_unauthorized_headers, shutdown_unauthorized_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/shutdown",
            method="POST",
        )
        assert restart_unauthorized_code == 403
        assert reconnect_unauthorized_code == 403
        assert shutdown_unauthorized_code == 403
        assert restart_unauthorized_body.decode("utf-8") == "Forbidden"
        assert reconnect_unauthorized_body.decode("utf-8") == "Forbidden"
        assert shutdown_unauthorized_body.decode("utf-8") == "Forbidden"

        token_headers = {"Authorization": "Bearer swift-token"}
        restart_code, _restart_headers, restart_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/restart",
            method="POST",
            headers=token_headers,
        )
        reconnect_code, _reconnect_headers, reconnect_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/reconnect",
            method="POST",
            headers=token_headers,
        )
        shutdown_code, _shutdown_headers, shutdown_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/shutdown",
            method="POST",
            headers=token_headers,
        )

        assert restart_code == 200
        assert json.loads(restart_body.decode("utf-8"))["ok"] is True
        assert reconnect_code == 200
        assert json.loads(reconnect_body.decode("utf-8"))["ok"] is True
        assert shutdown_code == 200
        assert json.loads(shutdown_body.decode("utf-8"))["ok"] is True
        assert _wait_process_exit(process) == 0
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_accepts_python_invite_tokens_without_app_path_leakage(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    udp_port = _unused_udp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "myudp",
                "udp_bind": "::",
                "udp_own_port": udp_port,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_dir": str(tmp_path / "admin_web"),
                "ws_static_dir": str(tmp_path / "web"),
                "log_file": str(tmp_path / "logs" / "obstaclebridge.log"),
                "secure_link_mode": "psk",
                "secure_link_psk": "swift-host-secret",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    invite_token = encode_invite_token(
        {
            "version": 1,
            "admin_web_name": "Imported Swift Node",
            "connection": {
                "transport": "tcp",
                "endpoint_host": "bridge.example.net",
                "endpoint_port": 4433,
            },
            "secure_link_mode": "psk",
            "secure_link_psk": "python-side-secret",
            "compress_layer": True,
            "compress_layer_algo": "zlib",
            "compress_layer_level": 5,
            "compress_layer_min_bytes": 96,
            "compress_layer_types": "data,data_ack",
            "TUN_routing": {
                "dns_servers": ["9.9.9.9"],
                "included_routes": ["0.0.0.0/0"],
            },
            "own_servers": [
                {
                    "name": "HTTP bridge",
                    "listen": {"protocol": "tcp", "bind": "127.0.0.1", "port": 18010},
                    "target": {"protocol": "tcp", "host": "127.0.0.1", "port": 8010},
                }
            ],
            "remote_servers": [],
        }
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        profiles_doc = _wait_http_json(f"http://127.0.0.1:{status_port}/api/onboarding/connection-profiles")
        blueprints_doc = _http_json(f"http://127.0.0.1:{status_port}/api/onboarding/blueprints")
        preview_doc = _http_request_json(
            f"http://127.0.0.1:{status_port}/api/onboarding/invite/preview",
            method="POST",
            payload={"invite_token": invite_token},
        )

        assert profiles_doc["ok"] is True
        assert isinstance(profiles_doc["profiles"], list)
        assert blueprints_doc == {"ok": True, "count": 0, "blueprints": []}

        assert preview_doc["ok"] is True
        assert preview_doc["preview"]["secure_link_psk"] == "***hidden***"
        assert preview_doc["preview"]["secure_link_psk_present"] is True
        assert preview_doc["suggested_updates"]["overlay_transport"] == "tcp"
        assert preview_doc["suggested_updates"]["tcp_peer"] == "bridge.example.net"
        assert preview_doc["suggested_updates"]["tcp_peer_port"] == 4433
        assert preview_doc["suggested_updates"]["secure_link_psk"] == "python-side-secret"
        assert preview_doc["suggested_updates"]["admin_web_name"] == "Imported Swift Node"
        assert preview_doc["suggested_updates"]["compress_layer"] is True
        assert preview_doc["suggested_updates"]["compress_layer_level"] == 5
        assert preview_doc["suggested_updates"]["compress_layer_types"] == "data,data_ack"
        assert preview_doc["suggested_updates"]["TUN_routing"]["dns_servers"] == ["9.9.9.9"]
        assert preview_doc["suggested_updates"]["own_servers"][0]["name"] == "HTTP bridge"
        assert "admin_web_dir" not in preview_doc["suggested_updates"]
        assert "ws_static_dir" not in preview_doc["suggested_updates"]
        assert "log_file" not in preview_doc["suggested_updates"]
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_applies_invite_updates_with_tun_routing_section(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "admin_web": {
                    "admin_web": True,
                    "admin_web_bind": "127.0.0.1",
                    "admin_web_port": status_port,
                    "admin_web_dir": str(tmp_path / "admin_web"),
                    "admin_web_auth_disable": True,
                    "admin_web_security_advisor_startup_disable": True,
                },
                "ws_session": {
                    "ws_static_dir": str(tmp_path / "web"),
                },
                "debug_logging": {
                    "log_file": str(tmp_path / "logs" / "obstaclebridge.log"),
                },
                "TUN_routing": {
                    "tunnel_address": ["192.168.106.1"],
                    "tunnel_prefix": 30,
                    "tunnel_gateway": "192.168.106.2",
                    "included_routes": ["0.0.0.0/0"],
                    "excluded_routes": ["127.0.0.0/8"],
                    "tunnel_address6": ["fd20:106::1"],
                    "tunnel_prefix6": 126,
                    "tunnel_gateway6": "fd20:106::2",
                    "included_routes6": ["::/0"],
                    "excluded_routes6": ["::1/128"],
                    "dns_servers": ["1.1.1.1"],
                    "mtu": 1600,
                    "log_TUN_routing": "CRITICAL",
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    invite_token = encode_invite_token(
        {
            "version": 1,
            "admin_web_name": "Imported Swift Node",
            "connection": {
                "transport": "udp",
                "endpoint_host": "bridge.example.net",
                "endpoint_port": 4433,
            },
            "secure_link_mode": "psk",
            "secure_link_psk": "python-side-secret",
            "TUN_routing": {
                "dns_servers": ["9.9.9.9"],
                "included_routes": ["0.0.0.0/0"],
                "excluded_routes": ["127.0.0.0/8"],
            },
            "own_servers": [
                {
                    "name": "HTTP bridge",
                    "listen": {"protocol": "tcp", "bind": "127.0.0.1", "port": 18010},
                    "target": {"protocol": "tcp", "host": "127.0.0.1", "port": 8010},
                }
            ],
            "remote_servers": [],
        }
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        config_before = _wait_http_json(f"http://127.0.0.1:{status_port}/api/config")
        assert config_before["config"]["tunnel_address"] == "192.168.106.1"
        assert config_before["config"]["tunnel_address6"] == "fd20:106::1"

        preview_doc = _http_request_json(
            f"http://127.0.0.1:{status_port}/api/onboarding/invite/preview",
            method="POST",
            payload={"invite_token": invite_token},
        )
        assert preview_doc["ok"] is True
        assert preview_doc["suggested_updates"]["TUN_routing"]["dns_servers"] == ["9.9.9.9"]

        save_doc = _http_request_json(
            f"http://127.0.0.1:{status_port}/api/config",
            method="POST",
            payload={"updates": preview_doc["suggested_updates"]},
        )
        assert save_doc["ok"] is True
        assert save_doc["config"]["udp_peer"] == "bridge.example.net"
        assert save_doc["config"]["udp_peer_port"] == 4433
        assert save_doc["config"]["dns_servers"] == ["9.9.9.9"]
        assert save_doc["config"]["included_routes"] == ["0.0.0.0/0"]
        assert save_doc["config"]["tunnel_address"] == "192.168.106.1"
        assert save_doc["config"]["tunnel_address6"] == "fd20:106::1"
        assert save_doc["config"]["own_servers"][0]["name"] == "HTTP bridge"

        persisted = json.loads(runtime_config_path.read_text(encoding="utf-8"))
        assert persisted["runner"]["overlay_transport"] == "myudp"
        assert "overlay_transport" not in persisted
        assert persisted["udp_session"]["udp_peer"] == "bridge.example.net"
        assert persisted["udp_session"]["udp_peer_port"] == 4433
        assert persisted["TUN_routing"]["dns_servers"] == ["9.9.9.9"]
        assert persisted["TUN_routing"]["tunnel_address"] == ["192.168.106.1"]
        assert persisted["TUN_routing"]["tunnel_address6"] == ["fd20:106::1"]
        assert persisted["channel_mux"]["own_servers"][0]["name"] == "HTTP bridge"
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_generates_invite_token_with_override_name_and_extended_fields(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_bind": "::",
                "tcp_own_port": 4433,
                "tcp_peer": "bridge.example.net",
                "tcp_peer_port": 4433,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_name": "Origin Node",
                "admin_web_dir": str(tmp_path / "admin_web"),
                "ws_static_dir": str(tmp_path / "web"),
                "log_file": str(tmp_path / "logs" / "obstaclebridge.log"),
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 4,
                "compress_layer_min_bytes": 80,
                "compress_layer_types": "data,data_ack",
                "TUN_routing": {
                    "dns_servers": ["1.1.1.1"],
                    "included_routes": ["0.0.0.0/0"],
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        profiles_doc = _wait_http_json(f"http://127.0.0.1:{status_port}/api/onboarding/connection-profiles")
        profile_id = str((profiles_doc.get("profiles") or [{}])[0].get("id", "") or "")
        invite_doc = _http_request_json(
            f"http://127.0.0.1:{status_port}/api/onboarding/invite/generate",
            method="POST",
            payload={
                "connection_id": profile_id,
                "admin_web_name": "Invite Alias",
                "TUN_routing": {
                    "dns_servers": ["9.9.9.9"],
                    "tunnel_address": ["192.168.250.1"],
                    "tunnel_prefix": 30,
                    "tunnel_gateway": "192.168.250.2",
                },
            },
        )

        assert invite_doc["ok"] is True
        payload = decode_invite_token(invite_doc["invite_token"])
        assert payload["generated_by"] == "Invite Alias"
        assert payload["admin_web_name"] == "Invite Alias"
        assert payload["compress_layer"] is True
        assert payload["compress_layer_level"] == 4
        assert payload["compress_layer_types"] == "data,data_ack"
        assert payload["TUN_routing"]["dns_servers"] == ["9.9.9.9"]
        assert payload["TUN_routing"]["tunnel_address"] == ["192.168.250.1"]
        assert payload["TUN_routing"]["tunnel_gateway"] == "192.168.250.2"
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_rejects_legacy_encrypted_invite_psk(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    udp_port = _unused_udp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "myudp",
                "udp_bind": "::",
                "udp_own_port": udp_port,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_dir": str(tmp_path / "admin_web"),
                "ws_static_dir": str(tmp_path / "web"),
                "log_file": str(tmp_path / "logs" / "obstaclebridge.log"),
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    invite_token = encode_invite_token(
        {
            "version": 1,
            "connection": {
                "transport": "tcp",
                "endpoint_host": "bridge.example.net",
                "endpoint_port": 4433,
            },
            "secure_link_mode": "psk",
            "secure_link_psk": "enc:v1:not-portable-across-hosts",
        }
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        status_code, _, body = _http_request(
            f"http://127.0.0.1:{status_port}/api/onboarding/invite/preview",
            method="POST",
            payload={"invite_token": invite_token},
        )
        preview_doc = json.loads(body.decode("utf-8"))

        assert status_code == 400
        assert preview_doc["ok"] is False
        assert "legacy encrypted secure_link_psk" in preview_doc["error"]
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_saves_admin_credentials_via_admin_web(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "ws",
                "ws_peer": "bridge.example.net",
                "ws_peer_port": 8443,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_username": "admin",
                "admin_web_password": "old-passphrase",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/auth/state")

        login_challenge = _http_json(f"http://127.0.0.1:{status_port}/api/auth/challenge")
        login_proof = hashlib.sha256(
            f"{login_challenge['seed']}:admin:old-passphrase".encode("utf-8")
        ).hexdigest()
        login_code, login_headers, login_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/auth/login",
            method="POST",
            payload={"challenge_id": login_challenge["challenge_id"], "proof": login_proof},
        )
        session_cookie = login_headers["Set-Cookie"].split(";", 1)[0]
        assert login_code == 200
        assert json.loads(login_body.decode("utf-8")) == {"authenticated": True, "ok": True}

        updates = {
            "admin_web_username": "operator",
            "admin_web_password": "new-passphrase",
        }
        challenge_code, _challenge_headers, challenge_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/config/challenge",
            method="POST",
            headers={"Cookie": session_cookie},
            payload={"updates": updates},
        )
        challenge_doc = json.loads(challenge_body.decode("utf-8"))
        assert challenge_code == 200
        assert challenge_doc["auth_required"] is True
        proof = hashlib.sha256(
            f"{challenge_doc['seed']}:admin:old-passphrase:{challenge_doc['updates_digest']}".encode("utf-8")
        ).hexdigest()

        save_code, _save_headers, save_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/config",
            method="POST",
            headers={"Cookie": session_cookie},
            payload={
                "updates": updates,
                "challenge_id": challenge_doc["challenge_id"],
                "proof": proof,
            },
        )
        save_doc = json.loads(save_body.decode("utf-8"))
        assert save_code == 200
        assert save_doc["ok"] is True
        assert save_doc["config"]["admin_web_username"] == "operator"
        assert save_doc["config"]["admin_web_password"] == ""

        auth_state = _http_json(f"http://127.0.0.1:{status_port}/api/auth/state")
        assert auth_state["auth_required"] is True
        assert auth_state["authenticated"] is False
        assert auth_state["username"] == "operator"

        stale_code, _stale_headers, stale_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/config",
            headers={"Cookie": session_cookie},
        )
        assert stale_code == 401
        assert json.loads(stale_body.decode("utf-8")) == {
            "ok": False,
            "authenticated": False,
            "error": "authentication required",
        }

        old_login_challenge = _http_json(f"http://127.0.0.1:{status_port}/api/auth/challenge")
        old_login_proof = hashlib.sha256(
            f"{old_login_challenge['seed']}:operator:old-passphrase".encode("utf-8")
        ).hexdigest()
        old_login_code, _old_login_headers, old_login_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/auth/login",
            method="POST",
            payload={"challenge_id": old_login_challenge["challenge_id"], "proof": old_login_proof},
        )
        assert old_login_code == 403
        assert json.loads(old_login_body.decode("utf-8"))["error"] == "authentication failed"

        new_login_challenge = _http_json(f"http://127.0.0.1:{status_port}/api/auth/challenge")
        new_login_proof = hashlib.sha256(
            f"{new_login_challenge['seed']}:operator:new-passphrase".encode("utf-8")
        ).hexdigest()
        new_login_code, new_login_headers, new_login_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/auth/login",
            method="POST",
            payload={"challenge_id": new_login_challenge["challenge_id"], "proof": new_login_proof},
        )
        new_session_cookie = new_login_headers["Set-Cookie"].split(";", 1)[0]
        assert new_login_code == 200
        assert json.loads(new_login_body.decode("utf-8")) == {"authenticated": True, "ok": True}

        config_code, _config_headers, config_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/config",
            headers={"Cookie": new_session_cookie},
        )
        config_doc = json.loads(config_body.decode("utf-8"))
        assert config_code == 200
        assert config_doc["config"]["admin_web_username"] == "operator"
        assert config_doc["config"]["admin_web_password"] == ""

        persisted = json.loads(runtime_config_path.read_text(encoding="utf-8"))
        assert persisted["admin_web_username"] == "operator"
        assert persisted["admin_web_password"].startswith(CONFIG_SECRET_PREFIX)
        assert _decrypt_config_secret(persisted["admin_web_password"]) == "new-passphrase"
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_loads_and_persists_encrypted_secure_link_psk(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "ws",
                "ws_peer": "bridge.example.net",
                "ws_peer_port": 8443,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_auth_disable": True,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": _encrypt_config_secret("initial-shared-secret"),
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        config_before = _http_json(f"http://127.0.0.1:{status_port}/api/config")
        assert status["security_advisor"]["enabled"] is True
        assert config_before["config"]["secure_link_mode"] == "psk"
        assert config_before["config"]["secure_link_psk"] == ""

        save_code, _save_headers, save_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/config",
            method="POST",
            payload={"updates": {"secure_link_psk": "rotated-shared-secret"}},
        )
        save_doc = json.loads(save_body.decode("utf-8"))
        assert save_code == 200
        assert save_doc["ok"] is True
        assert save_doc["config"]["secure_link_psk"] == ""
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )

    persisted = json.loads(runtime_config_path.read_text(encoding="utf-8"))
    assert persisted["secure_link_psk"].startswith(CONFIG_SECRET_PREFIX)
    assert _decrypt_config_secret(persisted["secure_link_psk"]) == "rotated-shared-secret"

    restarted_port = _unused_tcp_port()
    persisted["admin_web_port"] = restarted_port
    runtime_config_path.write_text(json.dumps(persisted, sort_keys=True), encoding="utf-8")

    restart_process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(restarted_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        restarted_config = _wait_http_json(f"http://127.0.0.1:{restarted_port}/api/config")
        assert restarted_config["config"]["secure_link_mode"] == "psk"
        assert restarted_config["config"]["secure_link_psk"] == ""
    finally:
        restart_process.terminate()
        try:
            stdout, stderr = restart_process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            restart_process.kill()
            stdout, stderr = restart_process.communicate(timeout=5.0)
        if restart_process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {restart_process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_runner_knobs_drive_tcp_retry_and_restart_watchdog(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "overlay_reconnect_retry_delay_ms": 50,
                "client_restart_if_disconnected": 0.3,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "5",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        config = _http_json(f"http://127.0.0.1:{status_port}/api/config")
        runner_keys = {str(item["key"]) for item in config["schema"]["runner"]}
        assert {"overlay_transport", "client_restart_if_disconnected", "overlay_reconnect_retry_delay_ms"}.issubset(runner_keys)
        assert config["config"]["client_restart_if_disconnected"] == 0.3
        assert config["config"]["overlay_reconnect_retry_delay_ms"] == 50

        retrying_status = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/status",
            lambda doc: int(doc["transport_runtime"]["tcp"].get("reconnect_attempts", 0)) >= 2,
            timeout_sec=5.0,
        )
        tcp_runtime = retrying_status["transport_runtime"]["tcp"]
        assert tcp_runtime["reconnect_retry_delay_ms"] == 50
        assert tcp_runtime["overlay_connected"] is False

        restarted_status = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/status",
            lambda doc: int(doc["control_actions"].get("restart_count", 0)) >= 1,
            timeout_sec=5.0,
        )
        assert restarted_status["control_actions"]["restart_count"] >= 1
        assert restarted_status["transport_runtime"]["tcp"]["reconnect_retry_delay_ms"] == 50
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_live_websocket_requires_auth_when_credentials_configured(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "ws",
                "ws_peer": "bridge.example.net",
                "ws_peer_port": 8443,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "admin_web_username": "admin",
                "admin_web_password": "s3cr3t-passphrase",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--status-port",
            str(status_port),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/auth/state")

        unauth_response, unauth_socket = _websocket_handshake_response("127.0.0.1", status_port)
        unauth_socket.close()

        challenge = _http_json(f"http://127.0.0.1:{status_port}/api/auth/challenge")
        proof = hashlib.sha256(f"{challenge['seed']}:admin:s3cr3t-passphrase".encode("utf-8")).hexdigest()
        login_code, login_headers, _login_body = _http_request(
            f"http://127.0.0.1:{status_port}/api/auth/login",
            method="POST",
            payload={"challenge_id": challenge["challenge_id"], "proof": proof},
        )
        session_cookie = login_headers.get("Set-Cookie", "").split(";", 1)[0]

        assert "401 Unauthorized" in unauth_response
        assert login_code == 200
        with contextlib.closing(
            _websocket_connect("127.0.0.1", status_port, headers={"Cookie": session_cookie})
        ) as live_socket:
            hello = _wait_ws_message(live_socket, lambda message: message.get("type") == "hello")
            assert hello["type"] == "hello"
            assert sorted(hello["topics"]) == ["connections", "meta", "peers", "status", "tun_routing"]
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_accepts_grouped_obstaclebridge_config(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    documents_root = tmp_path / "documents"
    config_dir = documents_root / "config"
    config_dir.mkdir(parents=True)
    runtime_config_path = config_dir / "ObstacleBridge.cfg"
    runtime_config_path.write_text(
        json.dumps(
            {
                "admin_web": {
                    "admin_web": True,
                    "admin_web_bind": "127.0.0.1",
                    "admin_web_port": status_port,
                    "admin_web_dir": str(ROOT / "admin_web"),
                    "admin_web_path": "/",
                    "admin_web_name": "Grouped Config",
                },
                "ws_session": {
                    "overlay_transport": "ws",
                    "ws_peer": "grouped.example.net",
                    "ws_peer_port": 9443,
                    "ws_payload_mode": "binary",
                    "ws_static_dir": str(ROOT / "web"),
                },
                "secure_link": {
                    "secure_link": True,
                    "secure_link_mode": "psk",
                    "secure_link_psk": "grouped-psk",
                },
                "compress_layer": {
                    "compress_layer": True,
                    "compress_layer_algo": "zlib",
                    "compress_layer_level": 4,
                    "compress_layer_min_bytes": 80,
                    "compress_layer_types": "data,data_ack",
                },
                "channel_mux": {
                    "own_servers": [
                        {
                            "listen": {"protocol": "tcp", "bind": "127.0.0.1", "port": 18010},
                            "target": {"protocol": "tcp", "host": "127.0.0.1", "port": 8010},
                            "name": "grouped tcp own_server",
                        }
                    ],
                    "remote_servers": [
                        {
                            "listen": {"protocol": "udp", "bind": "127.0.0.1", "port": 18011},
                            "target": {"protocol": "udp", "host": "127.0.0.1", "port": 8011},
                            "name": "grouped udp remote_server",
                        }
                    ],
                },
                "debug_logging": {
                    "log": "INFO",
                    "file_level": "INFO",
                    "console_level": "WARNING",
                    "log_file": "",
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")
        config = _http_json(f"http://127.0.0.1:{status_port}/api/config")
        html = _http_text(f"http://127.0.0.1:{status_port}/")

        assert status["admin_port"] == status_port
        assert status["bootstrap_state"]["runtime_config_grouped"] is True
        assert status["bootstrap_state"]["peer_host"] == "grouped.example.net"
        assert status["transport_runtime"]["websocket"]["uri"] == "ws://grouped.example.net:9443/"
        assert config["config"]["admin_web_name"] == "Grouped Config"
        assert config["config"]["ws_peer"] == "grouped.example.net"
        assert config["config"]["compress_layer_level"] == 4
        assert config["config"]["secure_link_mode"] == "psk"
        assert len(config["config"]["own_servers"]) == 1
        assert config["config"]["own_servers"][0]["name"] == "grouped tcp own_server"
        assert len(config["config"]["remote_servers"]) == 1
        assert config["config"]["remote_servers"][0]["name"] == "grouped udp remote_server"
        assert meta["compress_layer"]["min_bytes"] == 80
        assert peers["peers"][0]["peer"] == {"host": "grouped.example.net", "port": 9443}
        assert "ObstacleBridge" in html
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_defaults_to_cwd_obstaclebridge_cfg(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "ObstacleBridge.cfg"
    runtime_config_path.write_text(
        json.dumps(
            {
                "admin_web": {
                    "admin_web": True,
                    "admin_web_bind": "127.0.0.1",
                    "admin_web_port": status_port,
                    "admin_web_dir": str(ROOT / "admin_web"),
                    "admin_web_path": "/",
                    "admin_web_name": "cwd default config",
                },
                "ws_session": {
                    "overlay_transport": "ws",
                    "ws_peer": "cwd-default.example.net",
                    "ws_peer_port": 9443,
                    "ws_payload_mode": "binary",
                    "ws_static_dir": str(ROOT / "web"),
                },
                "debug_logging": {
                    "log": "INFO",
                    "file_level": "INFO",
                    "console_level": "WARNING",
                    "log_file": "",
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--hold-sec",
            "20",
        ],
        cwd=str(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")

        assert status["runtime_config_path"] == str(runtime_config_path)
        assert status["bootstrap_state"]["peer_host"] == "cwd-default.example.net"
        assert meta["admin_web_name"] == "cwd default config"
    finally:
        process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_tcp_ownserver_proxies_traffic_and_reports_connections(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    target_port = _unused_tcp_port()
    listen_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    overlay_peer = _TCPOverlayPeer("127.0.0.1", overlay_port)
    overlay_peer.start()

    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "own_servers": [
                    {
                        "name": "Local Echo Bridge",
                        "listen": {
                            "protocol": "tcp",
                            "bind": "127.0.0.1",
                            "port": listen_port,
                        },
                        "target": {
                            "protocol": "tcp",
                            "host": "127.0.0.1",
                            "port": target_port,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    client = None
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        overlay_peer.wait_connected()
        overlay_peer.start_mux_echo_loop()
        listening_connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("tcp_listening", 0)) == 1,
        )
        assert listening_connections["counts"]["tcp"] == 0
        assert listening_connections["tcp"][0]["state"] == "listening"
        assert listening_connections["tcp"][0]["service_name"] == "Local Echo Bridge"

        client = socket.create_connection(("127.0.0.1", listen_port), timeout=2.0)
        client.sendall(b"swift-ownserver-test")
        echoed = client.recv(65535)
        assert echoed == b"swift-ownserver-test"

        active_connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("tcp", 0)) == 1,
        )
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")

        connected_rows = [row for row in active_connections["tcp"] if row["state"] == "connected"]
        assert len(connected_rows) == 1
        connected = connected_rows[0]
        assert connected["service_name"] == "Local Echo Bridge"
        assert connected["local_port"] == listen_port
        assert connected["remote_destination"] == {"host": "127.0.0.1", "port": target_port}
        assert connected["stats"]["tx_bytes"] >= len(b"swift-ownserver-test")
        assert connected["stats"]["rx_bytes"] >= len(b"swift-ownserver-test")
        assert peers["peers"][0]["open_connections"]["tcp"] == 1
        assert peers["peers"][0]["runtime"]["tcp"]["overlay_connected"] is True
    finally:
        if client is not None:
            with contextlib.suppress(OSError):
                client.close()
        overlay_peer.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_udp_ownserver_proxies_traffic_and_reports_connections(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    target_port = _unused_tcp_port()
    listen_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    overlay_peer = _TCPOverlayPeer("127.0.0.1", overlay_port)
    overlay_peer.start()

    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "own_servers": [
                    {
                        "name": "Local UDP Echo Bridge",
                        "listen": {
                            "protocol": "udp",
                            "bind": "127.0.0.1",
                            "port": listen_port,
                        },
                        "target": {
                            "protocol": "udp",
                            "host": "127.0.0.1",
                            "port": target_port,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    client = None
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        overlay_peer.wait_connected()
        overlay_peer.start_mux_echo_loop()
        listening_connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("udp_listening", 0)) == 1,
        )
        assert listening_connections["counts"]["udp"] == 0
        assert listening_connections["udp"][0]["state"] == "listening"
        assert listening_connections["udp"][0]["service_name"] == "Local UDP Echo Bridge"

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2.0)
        client.sendto(b"swift-udp-ownserver-test", ("127.0.0.1", listen_port))
        echoed, _addr = client.recvfrom(65535)
        assert echoed == b"swift-udp-ownserver-test"

        active_connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("udp", 0)) == 1,
        )
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")

        connected_rows = [row for row in active_connections["udp"] if row["state"] == "connected"]
        assert len(connected_rows) == 1
        connected = connected_rows[0]
        assert connected["service_name"] == "Local UDP Echo Bridge"
        assert connected["local_port"] == listen_port
        assert connected["remote_destination"] == {"host": "127.0.0.1", "port": target_port}
        assert connected["stats"]["tx_bytes"] >= len(b"swift-udp-ownserver-test")
        assert connected["stats"]["rx_bytes"] >= len(b"swift-udp-ownserver-test")
        assert peers["peers"][0]["open_connections"]["udp"] == 1
        assert peers["peers"][0]["runtime"]["tcp"]["overlay_connected"] is True
    finally:
        if client is not None:
            with contextlib.suppress(OSError):
                client.close()
        overlay_peer.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_tcp_overlay_owner_forwards_inbound_tcp_and_udp_mux(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    tcp_target_port = _unused_tcp_port()
    udp_target_port = _unused_tcp_port()
    overlay_peer = _TCPOverlayPeer("127.0.0.1", overlay_port)
    tcp_echo = _TCPEchoServer("127.0.0.1", tcp_target_port)
    udp_echo = _UDPEchoServer("127.0.0.1", udp_target_port)
    overlay_peer.start()
    tcp_echo.start()
    udp_echo.start()

    runtime_config_path = tmp_path / "runtime.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        overlay_peer.wait_connected()

        tcp_open = _build_open_payload(
            svc_id=41,
            l_proto="tcp",
            l_bind="127.0.0.1",
            l_port=18001,
            r_proto="tcp",
            r_host="127.0.0.1",
            r_port=tcp_target_port,
            name="Overlay TCP Client",
        )
        overlay_peer.send_mux(41, 1, 0, 1, tcp_open)
        overlay_peer.send_mux(41, 1, 1, 0, b"overlay-tcp-test")

        tcp_chan, tcp_proto, _tcp_counter, tcp_mtype, tcp_body = overlay_peer.recv_mux()
        assert (tcp_chan, tcp_proto, tcp_mtype, tcp_body) == (41, 1, 0, b"overlay-tcp-test")

        udp_open = _build_open_payload(
            svc_id=42,
            l_proto="udp",
            l_bind="127.0.0.1",
            l_port=18002,
            r_proto="udp",
            r_host="127.0.0.1",
            r_port=udp_target_port,
            name="Overlay UDP Client",
        )
        overlay_peer.send_mux(42, 0, 0, 1, udp_open)
        overlay_peer.send_mux(42, 0, 1, 0, b"overlay-udp-test")

        udp_chan, udp_proto, _udp_counter, udp_mtype, udp_body = overlay_peer.recv_mux()
        assert (udp_chan, udp_proto, udp_mtype, udp_body) == (42, 0, 0, b"overlay-udp-test")

        connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("tcp", 0)) >= 1 and int(doc["counts"].get("udp", 0)) >= 1,
        )
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")

        tcp_rows = [row for row in connections["tcp"] if row["state"] == "connected"]
        udp_rows = [row for row in connections["udp"] if row["state"] == "connected"]
        assert any(row["remote_destination"] == {"host": "127.0.0.1", "port": tcp_target_port} for row in tcp_rows)
        assert any(row["remote_destination"] == {"host": "127.0.0.1", "port": udp_target_port} for row in udp_rows)
        assert peers["peers"][0]["open_connections"]["tcp"] >= 1
        assert peers["peers"][0]["open_connections"]["udp"] >= 1
        assert peers["peers"][0]["runtime"]["tcp"]["overlay_connected"] is True
    finally:
        overlay_peer.stop()
        tcp_echo.stop()
        udp_echo.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_tcp_ownserver_proxies_wrapped_overlay_chain(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    target_port = _unused_tcp_port()
    listen_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    overlay_peer = _WrappedTCPOverlayPeer(
        "127.0.0.1",
        overlay_port,
        psk="ownserver-chain-psk",
        compress_level=5,
        compress_min_bytes=64,
    )
    overlay_peer.start()

    runtime_config_path = tmp_path / "runtime_wrapped.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "ownserver-chain-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 64,
                "compress_layer_types": "data",
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "own_servers": [
                    {
                        "name": "Wrapped Echo Bridge",
                        "listen": {
                            "protocol": "tcp",
                            "bind": "127.0.0.1",
                            "port": listen_port,
                        },
                        "target": {
                            "protocol": "tcp",
                            "host": "127.0.0.1",
                            "port": target_port,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    client = None
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        overlay_peer.wait_connected()
        overlay_peer.start_mux_echo_loop()
        _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/peers",
            lambda doc: bool(doc.get("peers")) and bool(doc["peers"][0].get("secure_link", {}).get("authenticated")),
            timeout_sec=20.0,
        )

        client = socket.create_connection(("127.0.0.1", listen_port), timeout=2.0)
        message = b"wrapped-chain-" + (b"A" * 256)
        client.sendall(message)
        echoed = client.recv(65535)
        assert echoed == message

        active_connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("tcp", 0)) == 1,
        )
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")

        connected_rows = [row for row in active_connections["tcp"] if row["state"] == "connected"]
        assert len(connected_rows) == 1
        connected = connected_rows[0]
        assert connected["service_name"] == "Wrapped Echo Bridge"
        assert connected["local_port"] == listen_port
        assert connected["remote_destination"] == {"host": "127.0.0.1", "port": target_port}
        assert peers["peers"][0]["runtime"]["tcp"]["overlay_connected"] is True
        assert peers["peers"][0]["secure_link"]["authenticated"] is True
        assert peers["peers"][0]["secure_link"]["state"] == "authenticated"
        assert peers["peers"][0]["secure_link"]["session_id"] is not None
        assert meta["compress_layer"]["compress_applied_total"] >= 1
        assert meta["compress_layer"]["decompress_ok_total"] >= 1
    finally:
        if client is not None:
            with contextlib.suppress(OSError):
                client.close()
        overlay_peer.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_udp_ownserver_proxies_wrapped_overlay_chain(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    target_port = _unused_tcp_port()
    listen_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    overlay_peer = _WrappedTCPOverlayPeer(
        "127.0.0.1",
        overlay_port,
        psk="ownserver-udp-chain-psk",
        compress_level=5,
        compress_min_bytes=64,
    )
    overlay_peer.start()

    runtime_config_path = tmp_path / "runtime_udp_wrapped.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "ownserver-udp-chain-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 64,
                "compress_layer_types": "data",
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "own_servers": [
                    {
                        "name": "Wrapped UDP Echo Bridge",
                        "listen": {
                            "protocol": "udp",
                            "bind": "127.0.0.1",
                            "port": listen_port,
                        },
                        "target": {
                            "protocol": "udp",
                            "host": "127.0.0.1",
                            "port": target_port,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    client = None
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        overlay_peer.wait_connected()
        overlay_peer.start_mux_echo_loop()
        _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/peers",
            lambda doc: bool(doc.get("peers")) and bool(doc["peers"][0].get("secure_link", {}).get("authenticated")),
            timeout_sec=20.0,
        )

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2.0)
        message = b"wrapped-udp-chain-" + (b"B" * 256)
        client.sendto(message, ("127.0.0.1", listen_port))
        echoed, _addr = client.recvfrom(65535)
        assert echoed == message

        active_connections = _wait_http_condition(
            f"http://127.0.0.1:{status_port}/api/connections",
            lambda doc: int(doc["counts"].get("udp", 0)) == 1,
        )
        peers = _http_json(f"http://127.0.0.1:{status_port}/api/peers")
        meta = _http_json(f"http://127.0.0.1:{status_port}/api/meta")

        connected_rows = [row for row in active_connections["udp"] if row["state"] == "connected"]
        assert len(connected_rows) == 1
        connected = connected_rows[0]
        assert connected["service_name"] == "Wrapped UDP Echo Bridge"
        assert connected["local_port"] == listen_port
        assert connected["remote_destination"] == {"host": "127.0.0.1", "port": target_port}
        assert peers["peers"][0]["open_connections"]["udp"] == 1
        assert peers["peers"][0]["runtime"]["tcp"]["overlay_connected"] is True
        assert peers["peers"][0]["secure_link"]["authenticated"] is True
        assert peers["peers"][0]["secure_link"]["state"] == "authenticated"
        assert peers["peers"][0]["secure_link"]["session_id"] is not None
        assert meta["compress_layer"]["compress_applied_total"] >= 1
        assert meta["compress_layer"]["decompress_ok_total"] >= 1
    finally:
        if client is not None:
            with contextlib.suppress(OSError):
                client.close()
        overlay_peer.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_pushes_remote_service_catalog_after_secure_link_auth(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    overlay_peer = _WrappedTCPOverlayPeer(
        "127.0.0.1",
        overlay_port,
        psk="remote-catalog-psk",
        compress_level=5,
        compress_min_bytes=64,
    )
    overlay_peer.start()

    runtime_config_path = tmp_path / "runtime_remote_catalog.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "remote-catalog-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 64,
                "compress_layer_types": "data",
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": status_port,
                "remote_servers": [
                    {
                        "name": "Remote Admin",
                        "listen": {
                            "protocol": "tcp",
                            "bind": "0.0.0.0",
                            "port": 14081,
                        },
                        "target": {
                            "protocol": "tcp",
                            "host": "127.0.0.1",
                            "port": 18090,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        chan_id, proto, _counter, mtype, body = overlay_peer.recv_secure_mux()
        assert chan_id == 0
        assert proto == 0
        assert mtype == 4
        assert body.startswith(b"RS3")
        payload_len = struct.unpack(">I", body[15:19])[0]
        doc = json.loads(body[19 : 19 + payload_len].decode("utf-8"))
        assert isinstance(doc, list)
        assert len(doc) == 1
        assert doc[0]["name"] == "Remote Admin"
        assert doc[0]["l_port"] == 14081
        assert doc[0]["r_port"] == 18090
    finally:
        overlay_peer.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_installs_and_replaces_inbound_remote_catalog(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    overlay_port = _unused_tcp_port()
    status_port = _unused_tcp_port()
    first_port = _unused_tcp_port()
    replacement_port = _unused_tcp_port()
    peer = _TCPOverlayPeer("127.0.0.1", overlay_port)
    peer.start()

    def catalog(instance_id: int, sequence: int, service_port: int) -> bytes:
        rows = [{
            "svc_id": 71,
            "l_proto": "tcp",
            "l_bind": "127.0.0.1",
            "l_port": service_port,
            "r_proto": "tcp",
            "r_host": "127.0.0.1",
            "r_port": 7,
            "name": "Peer catalog echo",
            "lifecycle_hooks": None,
            "options": None,
        }]
        body = json.dumps(rows, separators=(",", ":")).encode("utf-8")
        return b"RS3" + struct.pack(">QII", instance_id, sequence, len(body)) + body

    config_path = tmp_path / "inbound_remote_catalog.json"
    config_path.write_text(json.dumps({
        "overlay_transport": "tcp",
        "tcp_peer": "127.0.0.1",
        "tcp_peer_port": overlay_port,
        "admin_web": True,
        "admin_web_bind": "127.0.0.1",
        "admin_web_port": status_port,
    }), encoding="utf-8")
    process = subprocess.Popen(
        [str(artifact.binary_path), "--runtime-config", str(config_path), "--hold-sec", "20"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{status_port}/api/status")
        peer.wait_connected()
        peer.start_mux_echo_loop()
        peer.send_mux(0, 0, 0, 4, catalog(9, 1, first_port))

        _wait_for_condition(
            lambda: any(
                row.get("local", {}).get("port") == first_port
                for row in _http_json(f"http://127.0.0.1:{status_port}/api/connections")["tcp"]
            ),
            timeout=5.0,
        )
        with socket.create_connection(("127.0.0.1", first_port), timeout=2.0) as client:
            client.settimeout(2.0)
            client.sendall(b"catalog-one")
            assert client.recv(32) == b"catalog-one"

        peer.send_mux(0, 0, 1, 4, catalog(9, 2, replacement_port))
        _wait_for_condition(
            lambda: any(
                row.get("local", {}).get("port") == replacement_port
                for row in _http_json(f"http://127.0.0.1:{status_port}/api/connections")["tcp"]
            ),
            timeout=5.0,
        )
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", first_port), timeout=0.4)
        with socket.create_connection(("127.0.0.1", replacement_port), timeout=2.0) as client:
            client.settimeout(2.0)
            client.sendall(b"catalog-two")
            assert client.recv(32) == b"catalog-two"

        peer.disconnect()
        _wait_for_condition(
            lambda: not any(
                row.get("local", {}).get("port") == replacement_port
                for row in _http_json(f"http://127.0.0.1:{status_port}/api/connections")["tcp"]
            ),
            timeout=5.0,
        )
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", replacement_port), timeout=0.4)
    finally:
        peer.stop()
        if process.poll() is None:
            process.terminate()
        stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_remote_tcp_admin_web_handles_multiple_connections(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port()
    hostrunner_admin_port = _unused_tcp_port()
    python_peer_admin_port = _unused_tcp_port()
    remote_tcp_port = _unused_tcp_port()

    python_peer = _AsyncBridgeClientThread(
        {
            "overlay_transport": "tcp",
            "tcp_bind": "127.0.0.1",
            "tcp_own_port": overlay_port,
            "secure_link": True,
            "secure_link_mode": "psk",
            "secure_link_psk": "remote-admin-burst-psk",
            "compress_layer": True,
            "compress_layer_algo": "zlib",
            "compress_layer_level": 5,
            "compress_layer_min_bytes": 64,
            "compress_layer_types": "data",
            "admin_web": True,
            "admin_web_bind": "127.0.0.1",
            "admin_web_port": python_peer_admin_port,
            "admin_web_auth_disable": True,
            "status": False,
        }
    )

    runtime_config_path = tmp_path / "runtime_remote_admin_burst.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "tcp",
                "tcp_peer": "127.0.0.1",
                "tcp_peer_port": overlay_port,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "remote-admin-burst-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 64,
                "compress_layer_types": "data",
                "overlay_reconnect_retry_delay_ms": 250,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": hostrunner_admin_port,
                "admin_web_dir": str((ROOT / "admin_web").resolve()),
                "admin_web_auth_disable": True,
                "remote_servers": [
                    {
                        "name": "Remote Admin Burst",
                        "listen": {
                            "protocol": "tcp",
                            "bind": "127.0.0.1",
                            "port": remote_tcp_port,
                        },
                        "target": {
                            "protocol": "tcp",
                            "host": "127.0.0.1",
                            "port": hostrunner_admin_port,
                        },
                    }
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    python_peer.start()
    _wait_http_json(f"http://127.0.0.1:{python_peer_admin_port}/api/status", timeout_sec=20.0)
    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "45",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/status", timeout_sec=20.0)
        _wait_http_condition(
            f"http://127.0.0.1:{hostrunner_admin_port}/api/peers",
            lambda doc: bool(doc.get("peers")) and bool(doc["peers"][0].get("secure_link", {}).get("authenticated")),
            timeout_sec=20.0,
        )
        _wait_http_json(f"http://127.0.0.1:{remote_tcp_port}/api/status", timeout_sec=20.0)

        def _fetch_path(path: str) -> tuple[str, object]:
            url = f"http://127.0.0.1:{remote_tcp_port}{path}"
            if path in {"/", "/app.js", "/style.css"}:
                deadline = time.time() + 10.0
                last_error = "unknown"
                while time.time() < deadline:
                    try:
                        return path, _http_text(url, timeout_sec=3.0)
                    except Exception as exc:
                        last_error = f"{type(exc).__name__}: {exc}"
                        time.sleep(0.1)
                raise AssertionError(f"timed out waiting for text response from {url}: {last_error}")
            return path, _wait_http_json(url, timeout_sec=10.0)

        paths = ["/api/status", "/api/meta", "/api/connections", "/api/peers", "/", "/app.js", "/style.css", "/api/status"]
        with ThreadPoolExecutor(max_workers=min(4, len(paths))) as executor:
            results = list(executor.map(_fetch_path, paths))

        result_map = {path: payload for path, payload in results}
        status = result_map["/api/status"]
        meta = result_map["/api/meta"]
        connections = result_map["/api/connections"]
        peers = result_map["/api/peers"]
        root_html = result_map["/"]
        app_js = result_map["/app.js"]
        style_css = result_map["/style.css"]

        assert isinstance(status, dict) and ("admin_ui" in status or "build" in status)
        assert isinstance(meta, dict) and "transport_runtime" in meta
        assert isinstance(connections, dict) and "counts" in connections
        assert isinstance(peers, dict) and "peers" in peers
        peer_row = peers["peers"][0]
        assert peer_row["transport"] == "tcp"
        assert peer_row["runtime"]["kind"] == "tcp"
        assert peer_row["peer"]["host"] == "127.0.0.1"
        if peer_row["resolved_peer"] is not None:
            assert peer_row["resolved_peer"]["host"] == "127.0.0.1"
        assert int(peer_row["open_connections"]["tcp"]) >= 1
        assert isinstance(root_html, str) and ("ObstacleBridge" in root_html or "Admin Web" in root_html)
        assert isinstance(app_js, str) and "async function loadStatus()" in app_js
        assert isinstance(style_css, str) and "--bg:" in style_css
    finally:
        python_peer.stop()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


@pytest.mark.parametrize(
    "transport",
    [
        "ws",
        "quic",
    ],
)
def test_macos_swift_host_runner_tcp_ownserver_proxies_mixed_python_peer_for_ws_and_quic(
    tmp_path: Path,
    transport: str,
) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_tcp_port() if transport == "ws" else _unused_udp_port()
    hostrunner_admin_port = _unused_tcp_port()
    python_peer_admin_port = _unused_tcp_port()
    listen_port = _unused_tcp_port()
    target_port = _unused_tcp_port()
    cert_dir = materialize_localhost_tls_fixture_set(tmp_path / f"{transport}-localhost-fixtures") if transport == "quic" else None

    python_peer_config = _mixed_overlay_python_peer_config(
        transport=transport,
        overlay_port=overlay_port,
        admin_port=python_peer_admin_port,
        cert_dir=cert_dir,
        wrapped=False,
    )
    python_peer_env = {}
    if transport == "ws":
        python_peer_env = {
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
        }

    hostrunner_config = _mixed_overlay_hostrunner_runtime_config(
        transport=transport,
        overlay_port=overlay_port,
        admin_port=hostrunner_admin_port,
        wrapped=False,
        own_servers=[
            {
                "name": f"Mixed TCP Echo {transport}",
                "listen": {
                    "protocol": "tcp",
                    "bind": "127.0.0.1",
                    "port": listen_port,
                },
                "target": {
                    "protocol": "tcp",
                    "host": "127.0.0.1",
                    "port": target_port,
                },
            }
        ],
    )
    if transport == "ws":
        hostrunner_config["ws_peer"] = "ws-peer-address-override.invalid"
        hostrunner_config["ws_peer_addresses"] = ["127.0.0.1"]

    runtime_config_path = tmp_path / f"runtime_remote_admin_burst_{transport}.json"
    runtime_config_path.write_text(
        json.dumps(hostrunner_config, sort_keys=True),
        encoding="utf-8",
    )

    python_peer_proc, python_peer_log_path, python_peer_log_fp = _start_python_bridge_process(
        name=f"python_peer_remote_admin_burst_{transport}",
        config=python_peer_config,
        tmp_path=tmp_path,
        env_extra=python_peer_env,
    )
    _wait_http_json(f"http://127.0.0.1:{python_peer_admin_port}/api/status", timeout_sec=20.0)
    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    target_server: _TCPEchoServer | None = None
    clients: list[socket.socket] = []
    try:
        _wait_http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/status", timeout_sec=20.0)
        _wait_http_condition(
            f"http://127.0.0.1:{hostrunner_admin_port}/api/peers",
            lambda doc: bool(doc.get("peers")) and str(doc["peers"][0].get("state") or "").strip().lower() == "connected",
            timeout_sec=20.0,
        )
        target_server = _TCPEchoServer("127.0.0.1", target_port)
        target_server.start()
        _wait_tcp_port_ready("127.0.0.1", listen_port)

        payloads = [
            b"\x01mixed-wsquic-tcp-" + transport.encode("utf-8") + b"-client1-" + (b"A" * 2048) + b"\n",
            b"\x01mixed-wsquic-tcp-" + transport.encode("utf-8") + b"-client2-" + (b"B" * 3072) + b"\n",
            b"\x01mixed-wsquic-tcp-" + transport.encode("utf-8") + b"-client3-" + (b"C" * 4096) + b"\n",
        ]
        echoed_payloads: list[bytes] = []
        for payload in payloads:
            client = socket.create_connection(("127.0.0.1", listen_port), timeout=5.0)
            clients.append(client)
            client.sendall(payload)
        for client, payload in zip(clients, payloads):
            client.settimeout(5.0)
            chunks = bytearray()
            while len(chunks) < len(payload):
                chunk = client.recv(len(payload) - len(chunks))
                if not chunk:
                    break
                chunks.extend(chunk)
            echoed_payloads.append(bytes(chunks))

        connections = _wait_http_condition(
            f"http://127.0.0.1:{hostrunner_admin_port}/api/connections",
            lambda doc: int(doc["counts"].get("tcp", 0)) >= 3,
            timeout_sec=20.0,
        )
        peers = _http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/peers")
        meta = _http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/meta")

        assert echoed_payloads == payloads
        assert sorted(target_server.received) == sorted(payloads)
        assert isinstance(connections, dict) and "counts" in connections
        assert isinstance(peers, dict) and "peers" in peers
        peer_row = peers["peers"][0]
        assert peer_row["transport"] == transport
        assert peer_row["runtime"]["kind"] == transport
        assert peer_row["peer"]["host"] == "127.0.0.1"
        assert int(peer_row["open_connections"]["tcp"]) >= 3
        assert meta["transport_runtime"]["kind"] == transport
    finally:
        for client in clients:
            with contextlib.suppress(OSError):
                client.close()
        if target_server is not None:
            target_server.stop()
        if python_peer_proc.poll() is None:
            python_peer_proc.terminate()
        python_peer_proc.wait(timeout=10.0)
        python_peer_log_fp.close()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if python_peer_proc.returncode not in (0, -15, 143):
            raise AssertionError(
                f"Python bridge peer exited unexpectedly with code {python_peer_proc.returncode}. "
                f"Log file: {python_peer_log_path}\n{python_peer_log_path.read_text(encoding='utf-8', errors='replace')}"
            )
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


@pytest.mark.parametrize("transport", ["tcp", "myudp", "ws", "quic"])
def test_macos_swift_host_runner_exposes_shared_tun_control_plane_against_python_peer(
    tmp_path: Path,
    transport: str,
) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    overlay_port = _unused_udp_port() if transport in {"myudp", "quic"} else _unused_tcp_port()
    hostrunner_admin_port = _unused_tcp_port()
    python_peer_admin_port = _unused_tcp_port()
    cert_dir = materialize_localhost_tls_fixture_set(tmp_path / f"shared-tun-{transport}-certs") if transport == "quic" else None

    python_peer_config = _mixed_overlay_python_peer_config(
        transport=transport,
        overlay_port=overlay_port,
        admin_port=python_peer_admin_port,
        cert_dir=cert_dir,
        wrapped=False,
    )

    runtime_config_path = tmp_path / f"runtime_shared_tun_control_plane_{transport}.json"
    runtime_config_path.write_text(
        json.dumps(
            _mixed_overlay_hostrunner_runtime_config(
                transport=transport,
                overlay_port=overlay_port,
                admin_port=hostrunner_admin_port,
                wrapped=False,
                own_servers=[
                    {
                        "name": "Shared TUN Control Plane",
                        "listen": {
                            "protocol": "tun",
                            "ifname": "obtun0",
                            "mtu": 1500,
                        },
                        "target": {
                            "protocol": "tun",
                            "ifname": "obtun1",
                            "mtu": 1500,
                        },
                        "options": {
                            "shared_tun_ownership": {
                                "mode": "server_shared",
                                "peers": [
                                    {
                                        "peer_ref": "linux-client",
                                        "ipv4": ["192.168.107.2"],
                                        "ipv6": ["fd20:107::2"],
                                    }
                                ],
                            }
                        },
                    }
                ],
            ),
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    python_peer_proc, python_peer_log_path, python_peer_log_fp = _start_python_bridge_process(
        name=f"python_peer_shared_tun_control_plane_{transport}",
        config=python_peer_config,
        tmp_path=tmp_path,
    )
    _wait_http_json(f"http://127.0.0.1:{python_peer_admin_port}/api/status", timeout_sec=20.0)
    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/status", timeout_sec=20.0)
        _wait_http_condition(
            f"http://127.0.0.1:{hostrunner_admin_port}/api/peers",
            lambda doc: bool(doc.get("peers")) and str(doc["peers"][0].get("state") or "").strip().lower() == "connected",
            timeout_sec=20.0,
        )
        tun_status = _wait_http_condition(
            f"http://127.0.0.1:{hostrunner_admin_port}/api/tun-routing/status",
            lambda doc: int(((doc.get("summary") or {}).get("shared_services") or 0)) >= 1,
            timeout_sec=20.0,
        )
        connections = _http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/connections")

        assert tun_status["summary"]["shared_services"] == 1
        # A configured Swift TUN endpoint announces OPEN as soon as the overlay
        # is app-ready, so the shared physical interface is already connected.
        assert tun_status["summary"]["tun_open"] >= 1
        assert tun_status["summary"]["tun_listening"] == 0
        assert tun_status["summary"]["shared_active_peer_bindings"] == 0
        assert tun_status["summary"]["shared_drop_by_reason"] == {}
        assert len(tun_status["shared_tun"]) == 1
        shared_row = tun_status["shared_tun"][0]
        ownership = shared_row["shared_tun_ownership"]
        assert shared_row["state"] == "connected"
        assert shared_row["service_name"] == "Shared TUN Control Plane"
        assert ownership["mode"] == "server_shared"
        assert ownership["peer_refs"] == ["linux-client"]
        assert ownership["owner_by_ipv4"] == {"192.168.107.2": "linux-client"}
        assert ownership["owner_by_ipv6"] == {"fd20:107::2": "linux-client"}
        assert ownership["active_peer_bindings"] == []
        assert ownership["throttle_scopes"] == []
        assert ownership["drop_counters"] == {"total": 0, "by_reason": {}}
        assert ownership["recent_drops"] == []

        assert connections["counts"]["tun_listening"] >= 1
        tun_rows = connections["tun"]
        assert any(
            row.get("service_name") == "Shared TUN Control Plane"
            and isinstance(row.get("shared_tun_ownership"), dict)
            for row in tun_rows
        )
    finally:
        if python_peer_proc.poll() is None:
            python_peer_proc.terminate()
        python_peer_proc.wait(timeout=10.0)
        python_peer_log_fp.close()
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if python_peer_proc.returncode not in (0, -15, 143):
            raise AssertionError(
                f"Python bridge peer exited unexpectedly with code {python_peer_proc.returncode}. "
                f"Log file: {python_peer_log_path}\n{python_peer_log_path.read_text(encoding='utf-8', errors='replace')}"
            )
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_exposes_redacted_telemetry_configuration(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    status_port = _unused_tcp_port()
    runtime_config_path = tmp_path / "runtime_telemetry_configuration.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "runner": {"overlay_transport": "myudp"},
                "udp_session": {"udp_bind": "127.0.0.1", "udp_own_port": 0},
                "admin_web": {
                    "admin_web": True,
                    "admin_web_bind": "127.0.0.1",
                    "admin_web_port": status_port,
                    "admin_web_dir": str((ROOT / "admin_web").resolve()),
                    "admin_web_auth_disable": True,
                },
                "telemetry_client": {
                    "telemetry_enabled": True,
                    "telemetry_endpoint": "https://collector.example.invalid/telemetry/v1",
                    "telemetry_spool_directory": str(tmp_path / "private-spool"),
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    process = subprocess.Popen(
        [str(artifact.binary_path), "--runtime-config", str(runtime_config_path), "--hold-sec", "20"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{status_port}/api/status", timeout_sec=20.0)
        config = _http_json(f"http://127.0.0.1:{status_port}/api/config")
        telemetry = status["telemetry"]
        assert telemetry == {
            "enabled": True,
            "configured": False,
            "runtime_state": "not_running",
            "endpoint_scheme": "https",
            "endpoint_host": "collector.example.invalid",
            "identity_available": False,
            "emitter": {"available": False},
            "spool": {"available": False},
            "uploader": {"available": False},
        }
        telemetry_keys = {str(item["key"]) for item in config["schema"]["telemetry_client"]}
        assert telemetry_keys == {
            "telemetry_enabled",
            "telemetry_endpoint",
            "telemetry_spool_directory",
        }
        assert config["config"]["telemetry_enabled"] is True
        assert config["config"]["telemetry_endpoint"] == "https://collector.example.invalid/telemetry/v1"
        assert config["config"]["telemetry_spool_directory"] == str(tmp_path / "private-spool")
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )


def test_macos_swift_host_runner_bootstraps_quic_stack_and_serves_status(tmp_path: Path) -> None:
    artifact = build_macos_swift_artifact()
    binary_path = artifact.binary_path

    hostrunner_admin_port = _unused_tcp_port()
    overlay_port = _unused_udp_port()

    runtime_config_path = tmp_path / "runtime_remote_admin_burst_quic.json"
    runtime_config_path.write_text(
        json.dumps(
            {
                "overlay_transport": "quic",
                "quic_peer": "::1",
                "quic_peer_port": overlay_port,
                "quic_bind": "::",
                "quic_own_port": 0,
                "quic_alpn": "hq-29",
                "quic_insecure": True,
                "secure_link": True,
                "secure_link_mode": "psk",
                "secure_link_psk": "remote-admin-burst-psk",
                "compress_layer": True,
                "compress_layer_algo": "zlib",
                "compress_layer_level": 5,
                "compress_layer_min_bytes": 64,
                "compress_layer_types": "data",
                "overlay_reconnect_retry_delay_ms": 250,
                "admin_web": True,
                "admin_web_bind": "127.0.0.1",
                "admin_web_port": hostrunner_admin_port,
                "admin_web_dir": str((ROOT / "admin_web").resolve()),
                "admin_web_auth_disable": True,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    process = subprocess.Popen(
        [
            str(binary_path),
            "--runtime-config",
            str(runtime_config_path),
            "--hold-sec",
            "20",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status = _wait_http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/status", timeout_sec=20.0)
        meta = _http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/meta")
        peers = _http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/peers")
        config = _http_json(f"http://127.0.0.1:{hostrunner_admin_port}/api/config")
        root_html = _http_text(f"http://127.0.0.1:{hostrunner_admin_port}/", timeout_sec=3.0)
        app_js = _http_text(f"http://127.0.0.1:{hostrunner_admin_port}/app.js", timeout_sec=3.0)
        style_css = _http_text(f"http://127.0.0.1:{hostrunner_admin_port}/style.css", timeout_sec=3.0)

        peer_row = peers["peers"][0]
        assert peer_row["transport"] == "quic"
        assert peer_row["runtime"]["kind"] == "quic"
        assert peer_row["peer"]["host"] in {"::1", "127.0.0.1"}
        assert peer_row["peer"] == peer_row["resolved_peer"]
        assert peer_row["resolved_peer"]["host"] in {"::1", "127.0.0.1"}
        assert peer_row["resolved_peer_family"] in {"ipv4", "ipv6"}
        assert status["transport_runtime"]["kind"] == "quic"
        assert status["transport_runtime"]["quic"]["overlay_alpn"] == "hq-29"
        assert meta["transport_runtime"]["quic"]["overlay_insecure"] is True
        assert config["config"]["overlay_transport"] == "quic"
        assert "quic_session" in config["schema"]
        assert isinstance(root_html, str) and ("ObstacleBridge" in root_html or "Admin Web" in root_html)
        assert isinstance(app_js, str) and "async function loadStatus()" in app_js
        assert isinstance(style_css, str) and "--bg:" in style_css
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5.0)
        if process.returncode not in (0, -15):
            raise AssertionError(
                f"macOS Swift host runner exited unexpectedly with code {process.returncode}:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
            )
