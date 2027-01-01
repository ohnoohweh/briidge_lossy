from __future__ import annotations

from pathlib import Path
import tomllib


ROOT = Path(__file__).resolve().parents[2]


def test_shared_worker_ipc_source_rejects_duplicate_control_members() -> None:
    common_ipc = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeWorkerIPC.swift").read_text(encoding="utf-8")
    assert "ControlJSONScanner" in common_ipc
    assert "hasDuplicateObjectKey" in common_ipc
    assert "JSONSerialization.jsonObject" in common_ipc


def test_shared_worker_ipc_source_exposes_incremental_readiness_framing() -> None:
    common_ipc = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeWorkerIPC.swift").read_text(encoding="utf-8")
    assert "struct ObstacleBridgeWorkerIPCStreamDecoder" in common_ipc
    assert "mutating func append(_ bytes: Data)" in common_ipc
    assert "ObstacleBridgeWorkerIPC.decode(buffered)" in common_ipc


def test_shared_native_admin_child_source_uses_inherited_control_and_lifetime_descriptors() -> None:
    child = (ROOT / "swift" / "Sources" / "ObstacleBridgeDesktopShared" / "ObstacleBridgeNativeAdminWorker.swift").read_text(encoding="utf-8")
    macos_service = (ROOT / "swift" / "Sources" / "ObstacleBridgeMacOS" / "ObstacleBridgeNativeAdminMacOSService.swift").read_text(encoding="utf-8")
    assert "run(controlFD: Int32, lifetimeFD: Int32, logFD: Int32? = nil, generation: Int," in child
    assert '"admin.control"' in child
    assert '"get_onboarding_config_snapshot"' in child
    assert '"admin.ready"' in child
    assert "DispatchSource.makeReadSource(fileDescriptor: lifetimeFD" in child
    assert "O_NONBLOCK" in child
    assert "ObstacleBridgeWebAdminServer" in macos_service
    assert '"/api/status"' in macos_service
    assert "staticAssetResponse" in macos_service
    assert "normalizedConfigUpdateResult" in macos_service
    assert '"/api/onboarding/connection-profiles"' in macos_service
    assert '"/api/onboarding/blueprints"' in macos_service
    assert '"/api/telemetry"' in macos_service
    assert '"/api/onboarding/invite/generate"' in macos_service
    assert '"/api/onboarding/invite/preview"' in macos_service
    assert '"/api/config/secret/secure-link-psk"' in macos_service
    assert '"/api/reconnect"' in macos_service
    assert '"/api/secure-link/rekey"' in macos_service
    assert '"/api/secure-link/reload"' in macos_service
    assert '"/api/channelmux/remote-services"' in macos_service
    assert '"/api/tun-routing/control"' in macos_service
    assert '"/api/tun-helper/repair"' in macos_service
    assert '"/api/restart"' in macos_service
    assert '"/api/shutdown"' in macos_service
    assert 'kwargs["target_peer_id"] = peerID' in macos_service
    assert "auth.validateBearer(headers: headers)" in macos_service
    assert "issueSecretRevealChallenge" in child or "issueSecretRevealChallenge" in (CORE_SWIFT_DIR / "ObstacleBridgeAdminAuth.swift").read_text(encoding="utf-8")
SHARED_NATIVE_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeAppleShared"
CORE_SWIFT_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeCore"
APP_NATIVE_DIR = ROOT / "ios" / "native" / "ObstacleBridgeApp"
IPSERVER_DIR = ROOT / "ios" / "build" / "obstacle_bridge_ios" / "ios" / "xcode" / "IPServer"
IPSERVER_NATIVE_DIR = ROOT / "ios" / "native" / "IPServer"
MACOS_SWIFT_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeMacOS"
IOS_SWIFT_DIR = ROOT / "swift" / "Sources" / "ObstacleBridgeiOS"


def test_shared_packet_tunnel_configuration_source_exists() -> None:
    shared = (SHARED_NATIVE_DIR / "ObstacleBridgePacketTunnelConfiguration.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgePacketTunnelRoutePolicy.swift").read_text(encoding="utf-8")

    assert "struct ObstacleBridgePacketTunnelDefaults" in shared
    assert "struct ObstacleBridgePacketTunnelConfiguration" in shared
    assert "func makeNetworkSettings(includeRoutes: Bool = true) -> NEPacketTunnelNetworkSettings" in shared
    assert "let enabledOnStartup: Bool" in shared
    assert "import Glibc" not in shared
    assert "enum ObstacleBridgePacketTunnelRoutePolicy" in policy
    assert "ObstacleBridgePacketTunnelRoutePolicy.routes(" in shared
    assert "static func ipv4RouteContains" in policy
    assert "static func ipv6RouteContains" in policy
    assert "import Darwin" not in shared
    assert "static func routeDiagnostics" in policy
    assert "ObstacleBridgePacketTunnelRoutePolicy.routeDiagnostics(" in shared
    assert "routingOverride?.enabledOnStartup ?? true" in shared
    assert "NEIPv6Settings" in shared
    assert "includedRoutes6" in shared
    assert "excludedRoutes6" in shared
    assert "ObstacleBridgeRuntimeConfig.tunnelRoutingOverride" in shared
    assert 'schema: String = "obstaclebridge.ios.packet-tunnel.v1"' in shared


def test_shared_mtls_telemetry_transport_source_exists() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTelemetryMTLSUploader.swift").read_text(encoding="utf-8")
    runtime_config = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")
    assert "SecIdentity" in source
    assert "private final class ObstacleBridgeTelemetryMTLSDelegate" in source
    assert "final class ObstacleBridgeTelemetryMTLSUploader {" in source
    assert "delegate: sessionDelegate" in source
    assert "NSURLAuthenticationMethodClientCertificate" in source
    assert "performDefaultHandling" in source
    assert "ObstacleBridgeTelemetryAdminStatus" in source
    assert "SecItemCopyMatching" in source
    assert "static func telemetryIdentity()" in source
    assert "SecCertificateCopyCommonName" in source
    assert "SecPKCS12Import" in source
    assert "importStagedIdentityIfPresent" in source
    assert "keychain-access-groups" in (APP_NATIVE_DIR / "ObstacleBridge.entitlements").read_text(encoding="utf-8")
    assert "keychain-access-groups" in (IPSERVER_NATIVE_DIR / "IPServer.entitlements").read_text(encoding="utf-8")
    assert "telemetryIdentities.count == 1" in source
    assert "func cancel()" in source
    assert "session.invalidateAndCancel()" in source
    assert '"identity_available": identityAvailable' in source
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    assert '"telemetry": ObstacleBridgeTelemetryAdminStatus.snapshot(' in provider
    assert "emitter: telemetryEmitter" in provider
    assert "spool: telemetrySpool" in provider
    assert "uploader: telemetryUploader" in provider
    assert "func statusSnapshot() -> [String: Any]" in source
    assert "private let telemetryQueue = DispatchQueue(label: \"PacketTunnelProvider.Telemetry\")" in provider
    assert "startTelemetryIfConfigured(providerConfiguration: callbackProviderConfiguration)" in provider
    control = (IOS_SWIFT_DIR / "ObstacleBridgeTunnelControl.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgeTelemetryIdentityStore.importStagedIdentityIfPresent()" in control
    assert "@objc class func clearSharedLogs()" in control
    assert "ObstacleBridgeTelemetryIdentityStore.clearAppGroupDiagnosticLogs()" in control
    assert "static func clearAppGroupDiagnosticLogs()" in source
    assert 'appendingPathComponent("logs", isDirectory: true)' in source
    assert 'appendingPathComponent("telemetry-v1", isDirectory: true)' in provider
    assert "private func flushTelemetry(startUpload: Bool = true)" in provider
    assert "flushTelemetry(startUpload: false)" in provider
    assert "telemetryUploader?.cancel()" in provider
    assert "private func enqueueTelemetryHealth(" in provider
    assert 'event: "runtime.health"' in provider
    assert "let memoryBytes = Int64(clamping:" in provider
    assert '"memory_bytes": .integer(memoryBytes)' in provider
    assert '"queue_depth": .integer(queueDepth)' in provider
    assert '"dropped": .integer(dropped)' in provider
    assert "private func enqueueTelemetryFailure(errorCode: String)" in provider
    assert 'enqueueTelemetryFailure(errorCode: "bridge_start")' in provider
    for key in [
        "telemetry_endpoint",
        "telemetry_spool_directory",
    ]:
        assert f'"{key}",' in policy
    assert '"telemetry_client",' in policy
    assert '"telemetry_client": [' in policy
    assert 'schemaItem(key: "telemetry_enabled"' in policy
    assert "static func defaultTelemetryConfig()" in runtime_config
    assert "static func defaultTelemetryConfig()" in policy
    assert "ObstacleBridgeRuntimeConfigPolicy.defaultTelemetryConfig()" in runtime_config
    assert '"telemetry_endpoint": "https://127.0.0.1:18443/v1/telemetry/batches"' in policy
    assert '"telemetry_spool_directory": "/var/lib/obstaclebridge/telemetry-client"' in policy
    assert "for (key, defaultValue) in defaultTelemetryConfig()" in runtime_config
    assert "payload[key] == nil || payload[key] is NSNull" in runtime_config


def test_ipserver_packet_tunnel_provider_source_exists() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    snapshot_support = (CORE_SWIFT_DIR / "ObstacleBridgeAdminSnapshotSupport.swift").read_text(encoding="utf-8")

    assert "NEPacketTunnelProvider" in provider
    assert "nativeProviderLogQueue" in provider
    assert "nativeProviderLogMaximumPendingWrites" in provider
    assert "tailNativeProviderLog" in provider
    assert "packetBridgeDiagnosticEventSink" in provider
    assert "nativeChannelMuxDiagnosticsEnabled" in provider
    assert "nativeRuntimeDiagnosticEnabled" in provider
    assert "recordNativeRuntimeDiagnostic" in provider
    assert "diagnosticEnabled: { level in" in provider
    assert "ObstacleBridgeRuntimeConfig.nativeRuntimeDiagnosticEnabled" in provider
    assert "eventSink: packetBridgeDiagnosticEventSink()" in provider
    assert "the transport owner never constructs per-frame diagnostic fields" in provider
    assert "ObstacleBridgeAdminAPI" in provider
    assert '"admin_api_request"' in provider
    assert "setTunnelNetworkSettings" in provider
    assert "OB_IPSERVER_SWIFT_SMOKE" in provider
    assert "startTunnel_completed_swift_udp" in provider
    assert "startTunnel_completed_swift_simple_udp" in provider
    assert "handleAppMessage" in provider
    assert "packet_pump_forwarded_packets" in provider
    packet_pump = provider[provider.index("private func readPackets()"):provider.index("private static func stopReasonText")]
    assert "updateProviderState(" not in packet_pump
    assert "(self.heartbeatTickCount % 30) == 0" in provider
    assert "ipserver-native-provider-state.json" in provider
    assert "ObstacleBridgeRuntimeHealthRing" not in provider
    assert '"runtime_health_recent_records"' not in provider
    assert "updateProviderState(" in provider
    assert "bridge_state" in provider
    assert "processMemorySnapshot()" in provider
    assert "resident_size" in provider
    assert "phys_footprint" in provider
    assert "task_vm_info_kern_return" in provider
    assert "malloc_zone_statistics(malloc_default_zone(), &mallocStats)" in provider
    assert '"memory_diagnostics"' in provider
    assert '"size_in_use": mallocStats.size_in_use' in provider
    assert "SwiftSimpleUDPPeerBridge" in provider
    assert "private static let maximumSocketDrainPackets = 64" in provider
    assert "private static let maximumSocketDrainBytes = 512 * 1024" in provider
    assert "packets.count < Self.maximumSocketDrainPackets" in provider
    assert "totalBytes < Self.maximumSocketDrainBytes" in provider
    xcode_patcher = (ROOT / "ios" / "scripts" / "patch_ios_xcode_project.py").read_text(encoding="utf-8")
    assert r"ObstacleBridgeBufferCounters\.swift" in xcode_patcher
    assert "Remove every reference left by the temporary memory-counter experiment" in xcode_patcher
    assert "ObstacleBridgeUdpOverlayTransportOwner" in provider
    assert "ObstacleBridgeTcpOverlayTransportOwner" in provider
    assert "ObstacleBridgeWebSocketOverlayTransportOwner" in provider
    assert "ObstacleBridgeQuicOverlayTransportOwner" in provider
    assert "let protocolConnected = connectionLayers.first(where:" in provider
    assert '"connected": protocolConnected' in provider
    assert "swift_simple_udp" in provider
    assert "swift_udp" in provider
    assert "packetflow_connector_mode_selected" in provider
    assert "ObstacleBridgeOverlayLayerTransportAdapter" in provider
    assert 'deliveryFenceEnabled: true' in provider
    assert "connectionRows() -> (tcp: [[String: Any]], udp: [[String: Any]], tun: [[String: Any]])" in provider
    assert "startTCPServices()" in provider
    assert "localTCPServiceSpecs(providerConfiguration:" in provider
    assert "swift_udp_tcp_listener_ready" in provider
    assert "sendLocalTunPacket(packet)" in provider
    assert "loadSharedRuntimeConfigJSON" in provider
    assert "packet_pump_dropped_packets" not in provider
    assert "obstaclebridge.ios.packet-tunnel.v1" in provider
    assert "tunnel_address6" in provider
    assert "included_routes6" in provider
    assert "excluded_routes6" in provider
    assert "fallbackRuntimeConfig: loadSharedRuntimeConfigJSON()" in provider
    assert "ObstacleBridgePacketTunnelConfiguration(" in provider
    assert '"effective_tunnel_network_settings"' in provider
    assert '"shared_overlay_bootstrap_state"' in provider
    assert "configuration.makeNetworkSettings(includeRoutes: tunRoutingEnabled)" in provider
    assert "private var nativeRuntimeActive: Bool" in provider
    assert 'runtimeMode == "swift_simple_udp" || runtimeMode == "swift_udp"' in provider
    assert "private func nativeAppMessageResponse(for payload: [String: Any]) throws -> [String: Any]" in provider
    assert "adminUIPayload(runtimeConfig:" in provider
    assert "securityAdvisorPayload(runtimeConfig:" in provider
    assert "scheduleEmbeddedRuntimeReload(action:" in provider
    assert '"restart_embedded": true' in provider
    assert '"embedded_runtime_reload_completed"' in provider
    assert "startTunnel_completed_swift_udp" in provider
    assert "startTunnel_completed_swift_simple_udp" in provider
    assert "startTunnel_unsupported_runtime_mode" in provider
    assert "startTunnel_waiting_for_onboarding" in provider
    assert 'if !nativeRuntimeActive {' in provider
    assert "private static func decodedProviderRuntimeConfig" in provider
    assert "ObstacleBridgeConfigSecretCodec.decryptPayload(runtimeConfig)" in provider
    assert "if let runtimeConfig = Self.decodedProviderRuntimeConfig(providerConfiguration)" in provider
    assert '"myudp_runtime": selectedTransport == "myudp" ? selectedRuntime : [:]' in provider
    assert 'summary["websocket_runtime"] = "ready"' in provider
    assert 'summary["quic_runtime"] = "ready"' in provider
    assert "ObstacleBridgeAdminSnapshotSupport.transportRuntimeEnvelope(" in provider
    assert "provider?.recordPacketBridgeEvent(" in provider
    assert "private func nativePacketDiagnosticsEnabled() -> Bool" in provider
    assert 'fields["severity"] as? String == "warning"' in provider
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    assert '"udp_overlay_protocol_error_detected"' in udp_owner
    assert "logInboundProtocolRejection" in udp_owner
    assert "if shouldRecordHeartbeat, self.nativePacketDiagnosticsEnabled()" in provider
    assert "private let peerTrafficRateLock = NSLock()" in provider
    assert "private var peerTrafficRateState:" in provider
    assert "peerTrafficRateLock.lock()" in provider
    assert "private var transportConnectedSinceUnixTS:" in provider
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ipserver_packet_tunnel_provider_source_exists" in provider
    assert '"rx_bytes_per_sec": rxRate' in provider
    assert "transportConnected: protocolConnected" in provider
    assert "if let transportConnected" in provider
    assert "if previousSessionID != snapshot.sessionID ||" not in provider
    assert '"connected_since_unix_ts": transportConnectedSinceUnixTS ?? NSNull()' in provider
    assert '"rekey_supported": snapshot.rekeySupported' in provider
    assert '"rekey_in_progress": snapshot.rekeyInProgress' in provider
    assert '"last_event": snapshot.lastEvent' in provider
    assert '"last_event_unix_ts": snapshot.lastEventUnixTs ?? NSNull()' in provider
    assert '"authenticated_sessions_total": snapshot.authenticatedSessionsTotal' in provider
    assert '"rekeys_completed_total": snapshot.rekeysCompletedTotal' in provider
    assert '"authenticated_session_total": snapshot.authenticatedSessionsTotal' in provider
    assert '"secure_link_rekey_total": snapshot.rekeysCompletedTotal' in provider
    assert '"transport_disconnect_total": transportRuntime["transport_disconnect_total"] ?? 0' in provider
    assert '"udp_peer_endpoint_change_total": transportRuntime["udp_peer_endpoint_change_total"] ?? 0' in provider
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_owner_keeps_callbacks_on_owner_queue" in udp_owner
    assert '"last_rekey_trigger": snapshot.lastRekeyTrigger' in provider
    assert '"trust_validation_state": snapshot.trustValidationState' in provider
    assert '"disconnect_reason": snapshot.disconnectReason' in provider
    assert '"disconnect_detail": snapshot.disconnectDetail' in provider
    assert '"throttle": ObstacleBridgeAdminSnapshotSupport.peerThrottleSnapshot(peerID: 1, connectionsSnapshot: connections)' in provider
    assert 'summary["secure_link_rekey_after_frames"] = rekeyAfterFrames' in provider
    assert 'summary["secure_link_rekey_after_seconds"] = rekeyAfterSeconds' in provider
    assert 'summary["secure_link_retry_backoff_initial_ms"] = retryBackoffInitialMS' in provider
    assert 'summary["secure_link_retry_backoff_max_ms"] = retryBackoffMaxMS' in provider
    assert 'ObstacleBridgeRuntimeConfig.intValue(from: payload["channelmux_transport_delay_threshold_ms"])' in provider
    assert 'ObstacleBridgeRuntimeConfig.intValue(from: payload["channelmux_transport_delay_rotation_delay_ms"])' in provider
    assert 'summary["secure_link_recover_after_failure"]' not in provider
    assert 'summary["secure_link_recover_delay_seconds"]' not in provider
    assert "static func peerThrottleSnapshot(peerID: Int, connectionsSnapshot: [String: Any]) -> [String: Any]" in snapshot_support
    assert "public static func peerEnvelope(" in snapshot_support
    assert "public static func canonicalPeerEnvelope(_ peer: [String: Any]) -> [String: Any]" in snapshot_support
    assert "public static func peersSnapshotForAPI(_ peers: [[String: Any]]) -> [[String: Any]]" in snapshot_support
    assert "ObstacleBridgeAdminSnapshotSupport.canonicalPeerEnvelope(peer)" in provider
    assert "peerThrottleRatio" not in snapshot_support
    assert '"budget_bytes", "used_bytes", "remaining_bytes"' in snapshot_support

    runtime_config = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    runtime_policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")
    admin_web = (CORE_SWIFT_DIR / "ObstacleBridgeAdminWebSupport.swift").read_text(encoding="utf-8")
    assert "struct ObstacleBridgeAdminUIBootstrapState" in admin_web
    assert "static func adminUIBootstrapState" in runtime_config
    assert "ObstacleBridgeRuntimeConfigPolicy.configSchemaSnapshot()" in runtime_config
    assert 'payload["log_proxy_provider"] = "WARNING"' in runtime_config
    assert 'key == "log_file" ? value' in runtime_policy
    assert "private static func loggingLevelValue" in runtime_policy
    assert 'payload["proxy_provider_worker_native_executable"] = NSNull()' in runtime_config
    assert 'schemaItem(key: "ws_peer", description: "Optional remote WebSocket peer host", defaultValue: NSNull())' in runtime_policy
    assert 'schemaItem(key: "proxy_provider_worker_native_executable", description: "Optional private native proxy worker executable.", defaultValue: NSNull())' in runtime_policy
    for key in ("ws_bind", "ws_own_port", "ws_path", "ws_peer", "ws_peer_addresses", "tun_execution_mode", "tun_helper_backend", "tun_helper_apply_network", "proxy_provider_enabled", "proxy_provider_http_port", "proxy_provider_socks5_port", "proxy_provider_worker_native_executable", "secure_link_rekey_after_frames", "secure_link_rekey_after_seconds", "secure_link_retry_backoff_initial_ms", "secure_link_retry_backoff_max_ms", "proxy_provider_egress", "log_proxy_provider", "log_admin_web", "log_compress_layer", "log_TUN_routing", "mux_tcp_bp_threshold", "channelmux_transport_delay_threshold_ms", "channelmux_transport_delay_rotation_delay_ms", "max_inflight"):
        assert f'schemaItem(key: "{key}"' in runtime_policy
    assert '"tun_execution"' in runtime_policy
    assert "static let tunExecutionCompatibilityAliasKeys" in runtime_policy
    assert '"mode": "tun_execution_mode"' in runtime_policy
    assert '"helper_backend": "tun_helper_backend"' in runtime_policy
    assert '"proxy_provider"' in runtime_policy
    assert 'schemaItem(key: "secure_link_recover_after_failure"' not in runtime_policy
    assert 'schemaItem(key: "secure_link_recover_delay_seconds"' not in runtime_policy
    assert '"mode": "system"' in runtime_policy
    assert 'flatPayload["proxy_provider_http_port"]) ?? 13881' in provider
    assert 'flatPayload["proxy_provider_socks5_port"]) ?? 13882' in provider
    assert '"mode": "system"' in provider
    host_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert 'let egress = (section?["egress"] ?? runtimeConfig["proxy_provider_egress"]) as? [String: Any] ?? [' in host_runner
    assert '"mode": "system"' in host_runner
    assert 'let rekeyAfterFrames = Self.intValue(from: runtimeConfig["secure_link_rekey_after_frames"]) ?? 0' in host_runner
    assert 'let rekeyAfterSeconds = Self.doubleValue(from: runtimeConfig["secure_link_rekey_after_seconds"]) ?? 0.0' in host_runner
    assert 'let retryBackoffInitialMS = Self.intValue(from: runtimeConfig["secure_link_retry_backoff_initial_ms"]) ?? 1000' in host_runner
    assert 'let retryBackoffMaxMS = Self.intValue(from: runtimeConfig["secure_link_retry_backoff_max_ms"]) ?? 5000' in host_runner
    assert 'secure_link_recover_after_failure' not in host_runner
    assert 'secure_link_recover_delay_seconds' not in host_runner


def test_ios_packet_tunnel_probe_exercises_nonterminal_udp_retry_lifecycle() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "func forceTransportDisconnectForProbe()" in provider
    assert "bridge.forceTransportDisconnectForProbe()" in provider
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects" in provider
    assert "#if OB_IPSERVER_SWIFT_PROBE" in udp_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects" in udp_owner
    assert 'resetOverlayTransportEpoch(reason: "probe_transport_disconnect")' in udp_owner


def test_native_packet_flow_bridge_source_exists() -> None:
    bridge = (IOS_SWIFT_DIR / "ObstacleBridgePacketFlowBridge.swift").read_text(encoding="utf-8")

    assert "@objc(ObstacleBridgePacketFlowBridge)" in bridge
    assert "ObstacleBridgePacketFlowBridge: NSObject, @unchecked Sendable" in bridge
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_native_packet_flow_bridge_source_exists" in bridge
    assert "PacketFlowPCAPWriter" in bridge
    assert "dequeueIncomingPacket" in bridge
    assert "writePacket" in bridge
    assert "registerWakeupFD" in bridge
    assert "resetWakeupFD" in bridge
    assert "bridgeStateJSONData" in bridge
    assert "bridgeStateSnapshot" in bridge
    assert "packet_bridge_activated" in bridge
    assert "packet_bridge_outgoing_write_completed" in bridge
    assert "packet_bridge_outgoing_write_slow" in bridge
    assert "dropped_outgoing_packets" in bridge
    assert "outgoingDrainGeneration" in bridge
    assert "scheduleOutgoingDrain(provider: provider, generation: outcome.8)" in bridge
    assert "shared.outgoingDrainGeneration == generation" in bridge
    assert "incoming_pcap_path" in bridge
    assert "outgoing_pcap_path" in bridge
    assert "packetflow_pcap" in bridge
    assert '"queued_bytes": incomingPackets.byteCount' in bridge
    assert "ObstacleBridgeBoundedFIFO<PacketRecord>" in bridge
    assert "maximumBytes: 8 * 1_024 * 1_024" in bridge
    assert '"outgoing_queued_bytes": outgoingPendingPackets.byteCount' in bridge
    assert "guard enabled else" in bridge
    assert "maximumPendingPackets = 64" in bridge
    assert "bytesWritten - lastSyncBytes >= 1_024 * 1_024" in bridge
    assert "prunePCAPFiles" in bridge
    assert "ipserver-nepacketflow-in-" in bridge
    assert "ipserver-nepacketflow-out-" in bridge

    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    assert 'payload["packet_flow_capture"] = bridgeSnapshot["packetflow_pcap"]' in provider


def test_ios_native_provider_log_reads_are_bounded_and_tail_chunked() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    managed_log = (CORE_SWIFT_DIR / "ObstacleBridgeManagedLogFile.swift").read_text(encoding="utf-8")

    shared = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    assert "nativeProviderLogMaximumBytes = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogMaximumBytes" in provider
    assert "nativeProviderLogBackupCount = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogBackupCount" in provider
    assert "nativeProviderLogTailMaximumBytes = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogTailMaximumBytes" in provider
    assert "nativeProviderLogTailReadBlockBytes = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogTailReadBlockBytes" in provider
    assert "nativeProviderDiagnosticLogMaximumBytes = 1_048_576" in shared
    assert "nativeProviderDiagnosticLogBackupCount = 2" in shared
    assert "nativeProviderDiagnosticLogTailMaximumBytes = 256 * 1_024" in shared
    assert "nativeProviderDiagnosticLogTailReadBlockBytes = 16 * 1_024" in shared
    assert 'label: "PacketTunnelProvider.NativeProviderLog"' in provider
    assert "nativeProviderLogMaximumPendingWrites = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogMaximumPendingWrites" in provider
    assert "nativeProviderDiagnosticLogMaximumPendingWrites = 64" in shared
    assert "nativeProviderLogQueue.async" in provider
    log_writer = provider[provider.index("private func writeNativeProviderLog"):]
    assert log_writer.index("nativeProviderLogPendingWrites += 1") < log_writer.index("JSONSerialization.data(withJSONObject: payload")
    assert "rotateNativeProviderLog(at: logURL" in provider
    assert "nativeProviderLogQueue.sync" in provider
    assert "private var nativeProviderManagedLog: ObstacleBridgeManagedLogFile?" in provider
    assert "configureNativeProviderManagedLog(providerConfiguration: providerConfiguration)" in provider
    assert "managedLog.append(line)" in provider
    assert "settings: .debugLogging(from: root)" in provider
    assert "func prepareForStart()" in managed_log
    assert 'appendingPathExtension("lastsession")' in managed_log
    assert "func append(_ data: Data)" in managed_log
    assert "FileHandle(forReadingFrom: url)" in provider
    assert "handle.readData(ofLength: count)" in provider
    assert "older native provider diagnostic lines omitted" in provider
    assert "String(contentsOf: url, encoding: .utf8)" not in provider


def test_linux_tun_failure_keeps_authenticated_overlay_available() -> None:
    runtime = (ROOT / "swift" / "Sources" / "ObstacleBridgeLinux" / "Adapters" / "ObstacleBridgeLinuxLiveRuntime.swift").read_text(encoding="utf-8")

    assert "Packet TUN setup is a facility layered on an already authenticated" in runtime
    assert "_ = startPacketDeviceIfNeeded()" in runtime
    assert 'emitDiagnostic("packet_tunnel.start_failed", fields: fields, level: .warning)' in runtime
    assert 'fields["errno_name"] = "EBUSY"' in runtime
    assert 'fields["hint"] = "the configured interface is already owned; stop the other TUN owner or select a distinct ifname"' in runtime
    assert '"last_error": lastTunError ?? ""' in runtime
    assert '"degraded": configured.packetTunnelEnabled && !packetTunnelActive' in runtime


def test_ios_runtime_status_projects_shared_runtime_metrics() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    shared = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    assert '"runtime_metrics": runtimeMetricsSnapshot()' in provider
    assert "private var cachedRuntimeMetricsSnapshot: [String: Any] = [:]" in provider
    assert "let snapshot = await ObstacleBridgeRuntimeMetrics.shared.snapshotPayload()" in provider
    assert '"runtime_fifos"' in provider
    assert "ObstacleBridgeAppleRuntimeMetricsSampler.recordProcessMetrics(" in provider
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=projectsPythonCompatibleBoundedMemoryMetrics" in provider
    assert "enum ObstacleBridgeAppleRuntimeMetricsSampler" in shared
    assert "task_info(mach_task_self_" in shared
    assert "memoryMeasurement: .physicalFootprint" in provider
    assert "physicalFootprintTerminationRiskBytes: UInt64 = 50 * 1_024 * 1_024" in provider
    assert "measurementKind: .physicalFootprint" in shared
    assert "UInt64(info.phys_footprint)" in shared
    assert "packetFlowPCAPDefaultMaximumBytes" in shared
    assert "packetFlowPCAPDefaultRetentionFiles" in shared


def test_ios_runtime_metrics_include_atomic_leaf_boundaries() -> None:
    metrics = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeRuntimeMetrics.swift").read_text(encoding="utf-8")
    compression = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeCompressLayerRuntime.swift").read_text(encoding="utf-8")
    adapter = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")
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
    assert "scheduleOutboundMuxFrameDrain" in owner
    assert "scheduleInboundOverlayPayloadDrain" in owner
    assert "DispatchSource.makeReadSource" in owner
    assert "recvfrom(socketFD, &buffer, buffer.count, Int32(MSG_DONTWAIT)" in owner
    assert ".appleTransportOwnerQueue" not in owner
    assert ".appleTransportParseDispatch" in owner
    assert ".appleTransportEgress" in owner
    assert ".appleTransportPayloadRoute" not in owner
    assert ".appleTransportSecureLinkRoute" in owner
    assert ".appleTransportDeliveredPayload" not in owner
    assert ".appleTransportMuxDispatch" in owner
    assert ".appleTransportTunPayload" not in owner
    core = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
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
    assert "outgoingQueuedPacketsMaxSinceStart" in packet_flow
    assert "outgoingQueueLevelBuckets" in packet_flow
    assert "outgoing_queue_max_last_2_seconds" in packet_flow
    assert "shared.observeOutgoingQueueLevel(shared.outgoingQueuedPackets)" in packet_flow
    shared_runtime_config = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    assert "packetFlowFIFOQueueCapacity = 2048" in shared_runtime_config
    assert "ObstacleBridgeRuntimeConfig.packetFlowFIFOQueueCapacity" in packet_flow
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


def test_ipserver_extension_plist_and_entitlements_exist() -> None:
    info_plist = (IPSERVER_NATIVE_DIR / "Info.plist").read_text(encoding="utf-8")
    entitlements = (IPSERVER_NATIVE_DIR / "IPServer.entitlements").read_text(encoding="utf-8")
    app_entitlements = (APP_NATIVE_DIR / "ObstacleBridge.entitlements").read_text(encoding="utf-8")

    assert "com.apple.networkextension.packet-tunnel" in info_plist
    assert "PacketTunnelProvider" in info_plist
    assert "$(PRODUCT_MODULE_NAME).PacketTunnelProvider" not in info_plist
    assert "com.apple.developer.networking.networkextension" in entitlements
    assert "packet-tunnel-provider" in entitlements
    assert "com.apple.developer.networking.vpn.api" in entitlements
    assert "allow-vpn" in entitlements
    assert "com.apple.security.application-groups" in entitlements
    assert "com.apple.developer.networking.networkextension" in app_entitlements
    assert "packet-tunnel-provider" in app_entitlements
    assert "com.apple.developer.networking.vpn.api" in app_entitlements
    assert "allow-vpn" in app_entitlements


def test_native_crypto_bridge_source_exists() -> None:
    bridge = (SHARED_NATIVE_DIR / "ObstacleBridgeNativeCrypto.swift").read_text(encoding="utf-8")

    assert "CryptoKit" not in bridge
    assert "CommonCrypto" not in bridge
    assert "@objc(ObstacleBridgeNativeCrypto)" in bridge
    assert "aesGCMEncryptKey" in bridge
    assert "chaCha20Poly1305EncryptKey" in bridge
    assert "generateEd25519PrivateKey" in bridge
    assert "generateX25519PrivateKey" in bridge
    assert "ObstacleBridgeCrypto.hkdfSHA256" in bridge
    assert "ObstacleBridgeCrypto.pbkdf2SHA256" in bridge
    assert "ObstacleBridgeCrypto.aesGCMSeal" in bridge
    assert "ObstacleBridgeCrypto.chaChaPolySeal" in bridge
    assert "ObstacleBridgeCrypto.ed25519Sign" in bridge
    assert "ObstacleBridgeCrypto.x25519SharedSecret" in bridge
    assert "Curve25519." not in bridge


def test_channel_mux_codec_source_exists() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift").read_text(encoding="utf-8")

    assert "extension ObstacleBridgeChannelMuxCodec" in codec
    assert "enum Proto: Int" in codec
    assert "enum MType: Int" in codec
    assert "packMux(" in codec
    assert "unpackMux(" in codec
    assert "buildOpenPayload(" in codec
    assert "parseOpenPayload(" in codec
    assert "encodeRemoteServicesSetV2(" in codec
    assert "decodeRemoteServicesSetV2(" in codec
    assert "chunkControlPayload(" in codec
    assert "ControlChunkReassembler" in codec
    assert "ObstacleBridgeChannelMuxFrameCodec.encode(" in codec
    assert "ObstacleBridgeChannelMuxFrameCodec.decode(" in codec
    assert "parseOpenV5" not in codec
    assert "decodeRemoteServicesRS3" not in codec
    assert "readUInt64(from" not in codec


def test_channel_mux_tun_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTunRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeChannelMuxTunRuntime" in runtime
    assert "struct LocalTunSendSnapshot" in runtime
    assert "struct LocalTunOpenSnapshot" in runtime
    assert "struct InboundTunOpenSnapshot" in runtime
    assert "struct InboundTunOpenChunkSnapshot" in runtime
    assert "struct InboundTunDataSnapshot" in runtime
    assert "struct InboundTunFragmentSnapshot" in runtime
    assert "struct CloseSnapshot" in runtime
    assert "handleLocalTunPacket(" in runtime
    assert "openLocalTunChannelIfNeeded(" in runtime
    assert "handleInboundTunOpen(" in runtime
    assert "handleInboundTunOpenChunk(" in runtime
    assert "handleInboundTunData(" in runtime
    assert "handleInboundTunFragment(" in runtime
    assert "handleInboundTunClose(" in runtime
    assert "func resetTransportEpoch()" in runtime


def test_swift_overlay_epoch_reset_reopens_local_tun_channels() -> None:
    for owner_name in (
        "ObstacleBridgeUdpOverlayTransportOwner.swift",
        "ObstacleBridgeTcpOverlayTransportOwner.swift",
        "ObstacleBridgeWebSocketOverlayTransportOwner.swift",
        "ObstacleBridgeQuicOverlayTransportOwner.swift",
    ):
        owner = (SHARED_NATIVE_DIR / owner_name).read_text(encoding="utf-8")
        assert "tunRuntime?.resetTransportEpoch()" in owner
        assert "activeTunChanIDs.removeAll()" in owner


def test_swift_tun_reconnect_open_replay_is_owned_by_udp_and_linux_runtime() -> None:
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    linux_adapter = (ROOT / "swift" / "Sources" / "ObstacleBridgeLinux" / "Adapters" / "ObstacleBridgeLinuxOverlayChannelAdapter.swift").read_text(encoding="utf-8")
    linux_runtime = (ROOT / "swift" / "Sources" / "ObstacleBridgeLinux" / "Adapters" / "ObstacleBridgeLinuxLiveRuntime.swift").read_text(encoding="utf-8")

    assert "private func maybeReplayTunOpen(nowNS: UInt64)" in udp_owner
    assert "lastTunOutboundNS > lastTunInboundNS" in udp_owner
    assert "tunRuntime.reannounceLocalTunChannel" in udp_owner
    assert "func reannounceStalledTunOpen(nowNanoseconds:" in linux_adapter
    assert "lastTunOutboundNS > lastTunInboundNS" in linux_adapter
    assert "runtime.reannounceLocalTunChannel()" in linux_adapter
    assert "startTunOpenReplayTimer()" in linux_runtime
    assert "reannounceStalledTunOpen()" in linux_runtime


def test_swift_myudp_missed_list_recovery_is_bounded_in_shared_core() -> None:
    core = (CORE_SWIFT_DIR / "ObstacleBridgeMyUDPCodec.swift").read_text(encoding="utf-8")
    assert "public static let retransmissionSweepBatchSize = 32" in core
    assert "nextReportedMissingSweepCandidates(limit:" in core
    assert "let unconfirmedBudget = max(0, Self.retransmissionSweepBatchSize - reported.count)" in core
    assert "nextUnconfirmedSweepCandidates(limit: unconfirmedBudget)" in core
    assert "let reportedMissing = Set(sender.peerReportedMissing)" in core
    assert "sender.outstandingCounters.filter { !reportedMissing.contains($0) }" in core
    assert "reportedMissingSweepPending = Array(sender.peerReportedMissing.dropFirst(immediateCandidates.count))" in core
    tcp_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTcpRuntime.swift").read_text(encoding="utf-8")
    assert "guard acceptingEnabled else" in tcp_runtime
    assert "Local TCP admission is independent of momentary overlay readiness" in tcp_runtime


def test_apple_myudp_egress_retains_recoverable_socket_pressure_in_fifo() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    assert "private let pendingOutboundDatagrams = ObstacleBridgeBoundedDataFIFO" in owner
    assert "private func drainPendingOutboundDatagrams()" in owner
    assert "drainPendingOutboundDatagrams()" in owner
    assert "err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS" in owner
    assert "enqueueDeferredDatagram(packet, reason: \"would_block\")" in owner


def test_swift_websocket_reconnect_retains_logical_epoch_before_new_task() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    reconnect_function = owner.index("    func requestTransportReconnect()")
    reconnect = owner[
        owner.rfind("    // OBSTACLEBRIDGE-CONCURRENCY:", 0, reconnect_function) : owner.index("    private func stopOnOwnerQueue()")
    ]
    connect_overlay = owner[owner.index("    private func connectOverlay(") : owner.index("    private func connectNetworkWebSocket(")]

    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_swift_websocket_reconnect_retains_logical_epoch_before_transport_generation" in reconnect
    assert "withOwnerQueue" in reconnect
    assert "logicalEpochRetainedForResume" in connect_overlay
    assert "if !logicalEpochRetainedForResume { resetOverlayTransportEpoch(notifyCore: false) }" in connect_overlay
    assert connect_overlay.index("if !logicalEpochRetainedForResume") < connect_overlay.index(
        "websocketTransportGeneration += 1"
    )
    assert "private func detachLowerTransportForResume()" in owner
    assert "logicalEpochRetainedForResume = true" in owner


def test_swift_websocket_synchronous_open_failure_advances_core_candidate() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    connect_overlay = owner[owner.index("    private func connectOverlay(") : owner.index("    private func currentResolvedPeer")]

    assert "overlayLayerTransportAdapter?.handleTransportDisconnected()" in connect_overlay
    assert connect_overlay.index("overlayLayerTransportAdapter?.handleTransportDisconnected()") < connect_overlay.index(
        "scheduleReconnect()"
    )


def test_swift_websocket_clients_advertise_their_configured_message_limit() -> None:
    core = (CORE_SWIFT_DIR / "ObstacleBridgeWebSocketOverlayRuntime.swift").read_text(encoding="utf-8")
    linux_client = (ROOT / "swift" / "Sources" / "ObstacleBridgeLinux" / "Adapters" / "ObstacleBridgeLinuxOverlayTransport.swift").read_text(encoding="utf-8")

    assert '"X-ObstacleBridge-WS-Max-Size": String(wsMaxSize)' in core
    assert 'X-ObstacleBridge-WS-Max-Size: \\(wsMaxSize)' in linux_client


def test_swift_websocket_clients_accept_and_report_oversized_peer_messages() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "webSocketOptions.maximumMessageSize = Int.max" in owner
    assert 'eventSink?("ws_overlay_oversized_message_accepted"' in owner
    assert "reportOversizedWebSocketMessageIfNeeded(content.count)" in owner


def test_swift_tls_websocket_listener_keeps_a_message_limit_per_connection() -> None:
    listener = (ROOT / "swift" / "Sources" / "ObstacleBridgeLinux" / "Adapters" / "ObstacleBridgeLinuxTLSWebSocketListener.swift").read_text(encoding="utf-8")

    assert "var webSocketMaxSize = 65535" in listener
    assert "c.webSocketMaxSize = advertised.map" in listener
    assert "guard n <= c.webSocketMaxSize" in listener


def test_swift_tcp_synchronous_open_failure_advances_core_candidate() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    connect_overlay = owner[owner.index("    private func connectOverlay(") : owner.index("    private func startOverlayListener")]

    assert 'eventSink?("tcp_overlay_connect_failed"' in connect_overlay
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_tcp_overlay_owner_serializes_public_and_network_callbacks" in connect_overlay
    assert connect_overlay.count("overlayLayerTransportAdapter?.handleTransportDisconnected()") == 2
    assert connect_overlay.index("overlayLayerTransportAdapter?.handleTransportDisconnected()") < connect_overlay.index(
        "scheduleReconnect()"
    )


def test_swift_overlay_remote_service_catalog_uses_current_tun_epoch() -> None:
    tun_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTunRuntime.swift").read_text(encoding="utf-8")
    overlay_core = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
    host_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")

    owners = [
        (SHARED_NATIVE_DIR / name).read_text(encoding="utf-8")
        for name in (
            "ObstacleBridgeUdpOverlayTransportOwner.swift",
            "ObstacleBridgeTcpOverlayTransportOwner.swift",
            "ObstacleBridgeWebSocketOverlayTransportOwner.swift",
            "ObstacleBridgeQuicOverlayTransportOwner.swift",
        )
    ]

    assert "typealias ObstacleBridgeChannelMuxStartupFramesProvider" in tun_runtime
    assert "func currentConnectionSeq() -> UInt32" in tun_runtime
    assert "startupMuxFramesForNewTunOpen: (() -> [Data])? = nil" in overlay_core
    assert "shouldDropTunDataBeforeCounterAllocation(" in overlay_core
    assert "sendMuxFrames(startupFrames + localSnapshot.frames)" in overlay_core
    assert "openConfiguredLocalTunIfReady(" in overlay_core
    for owner in owners:
        assert "startupMuxFramesProvider: ObstacleBridgeChannelMuxStartupFramesProvider?" in owner
        assert "tunRuntime?.currentConnectionSeq() ?? muxConnectionSeq" in owner
        assert "startupMuxFramesProvider?(muxInstanceID, connectionSeq) ?? startupMuxFrames" in owner
        assert "startupMuxFramesReplayedWithTunOpen = false" in owner
        assert "private func startupMuxFramesForNewTunOpen() -> [Data]" in owner
        assert "startupMuxFramesForNewTunOpen: startupMuxFramesForNewTunOpen" in owner
        assert "private func maybeOpenConfiguredTunIfReady()" in owner
        assert "maybeOpenConfiguredTunIfReady()" in owner

    assert host_runner.count("startupMuxFramesProvider: { [weak self] instanceID, connectionSeq in") == 4
    assert provider.count("startupMuxFramesProvider: { [weak self] instanceID, connectionSeq in") == 4
    assert provider.count("startupMuxFrames: self.startupMuxFrames.snapshot(),") == 4
    assert "startupMuxFrames: startupMuxFrames.snapshot()," not in provider


def test_channel_mux_udp_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxUdpRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeChannelMuxUdpRuntime" in runtime
    assert "struct LocalServerDatagramSnapshot" in runtime
    assert "struct InboundServerDatagramSnapshot" in runtime
    assert "struct InboundServerFragmentSnapshot" in runtime
    assert "struct InboundClientOpenSnapshot" in runtime
    assert "struct InboundClientDataSnapshot" in runtime
    assert "struct InboundClientFragmentSnapshot" in runtime
    assert "struct ClientConnectSnapshot" in runtime
    assert "struct LocalClientDatagramSnapshot" in runtime
    assert "struct CloseSnapshot" in runtime
    assert "struct ClientCloseSnapshot" in runtime
    assert "handleLocalServerDatagram(" in runtime
    assert "handleInboundServerData(" in runtime
    assert "handleInboundServerFragment(" in runtime
    assert "handleInboundClientOpen(" in runtime
    assert "handleInboundClientData(" in runtime
    assert "handleInboundClientFragment(" in runtime
    assert "handleClientConnected(" in runtime
    assert "handleLocalClientDatagram(" in runtime
    assert "handleInboundClientClose(" in runtime
    assert "handleInboundClose(" in runtime


def test_channel_mux_tcp_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTcpRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeChannelMuxTcpRuntime" in runtime
    assert "struct LocalServerAcceptSnapshot" in runtime
    assert "struct LocalServerDataSnapshot" in runtime
    assert "struct InboundServerDataSnapshot" in runtime
    assert "struct InboundClientOpenSnapshot" in runtime
    assert "struct InboundClientDataSnapshot" in runtime
    assert "struct ClientConnectSnapshot" in runtime
    assert "struct LocalClientDataSnapshot" in runtime
    assert "struct LocalClientCloseSnapshot" in runtime
    assert "struct ClientCloseSnapshot" in runtime
    assert "struct ServerCloseSnapshot" in runtime
    assert "localConnectionClosed" in runtime
    assert "handleAcceptedServerConnection(" in runtime
    assert "handleLocalServerData(" in runtime
    assert "handleInboundServerData(" in runtime
    assert "handleLocalServerEOF(" in runtime
    assert "handleInboundServerClose(" in runtime
    assert "handleInboundClientOpen(" in runtime
    assert "handleInboundClientData(" in runtime
    assert "handleClientConnected(" in runtime
    assert "handleLocalClientData(" in runtime
    assert "handleLocalClientEOF(" in runtime
    assert "handleInboundClientClose(" in runtime
    assert "struct ObstacleBridgeChannelMuxChannelIDAllocation" in runtime
    assert "case peerClient" in runtime
    assert "case listener" in runtime
    assert "public static func peerClient" in runtime
    assert "public static func listener" in runtime


def test_apple_tcp_overlay_owners_use_shared_peer_client_channel_allocation() -> None:
    for name in (
        "ObstacleBridgeUdpOverlayTransportOwner.swift",
        "ObstacleBridgeTcpOverlayTransportOwner.swift",
        "ObstacleBridgeWebSocketOverlayTransportOwner.swift",
        "ObstacleBridgeQuicOverlayTransportOwner.swift",
    ):
        source = (SHARED_NATIVE_DIR / name).read_text(encoding="utf-8")
        assert "ObstacleBridgeChannelMuxTcpRuntime(" in source
        assert "allocation: .peerClient()" in source


def test_compress_layer_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeCompressLayerRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeCompressLayerRuntime" in runtime
    assert "struct StatusSnapshot" in runtime
    assert "struct SendSnapshot" in runtime
    assert "struct ReceiveSnapshot" in runtime
    assert "ObstacleBridgeChannelMuxFrameCodec.decode(" in runtime
    assert "ObstacleBridgeMuxCompression.protect(" in runtime
    assert "ObstacleBridgeMuxCompression.unprotect(" in runtime
    assert "readUInt16BE" not in runtime
    assert "appendUInt16BE" not in runtime
    assert "parseAllowedMTypes(" in runtime
    assert "handleInboundPayload(" in runtime
    assert "handleSendPayload(" in runtime
    assert "statusSnapshot(peerID:" in runtime
    assert "import zlib" not in runtime
    assert "safeCompress(" not in runtime
    assert "safeDecompress(" not in runtime
    assert "compress2" not in runtime
    assert "inflateInit_" not in runtime


def test_core_import_guard_allows_only_the_common_compression_binding() -> None:
    guard = (ROOT / "scripts" / "check_obstaclebridge_core_imports.py").read_text(encoding="utf-8")

    assert 'module == "zlib" and path.name == "ObstacleBridgeCompression.swift"' in guard


def test_overlay_stack_planner_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayStackPlanner.swift").read_text(encoding="utf-8")

    assert "enum ObstacleBridgeOverlayStackPlannerError" in runtime
    assert "final class ObstacleBridgeOverlayStackPlanner" in runtime
    assert "struct TransportPlan" in runtime
    assert "parseOverlayTransports(" in runtime
    assert "planTransport(" in runtime
    assert "unsupportedSecureLinkMode" in runtime
    assert "unsupportedCompressAlgo" in runtime


def test_runtime_config_source_exists() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")
    native_spec = (CORE_SWIFT_DIR / "ObstacleBridgeNativeServiceSpec.swift").read_text(encoding="utf-8")
    admin_web = (CORE_SWIFT_DIR / "ObstacleBridgeAdminWebSupport.swift").read_text(encoding="utf-8")

    assert "enum ObstacleBridgeRuntimeConfig" in runtime
    assert "extension ObstacleBridgeOverlayBootstrapSettings" not in runtime
    assert "struct ObstacleBridgeRuntimeServiceSpec" in native_spec
    assert "struct ObstacleBridgeDerivedTunnelSettings" in native_spec
    assert "struct ObstacleBridgeTunnelRoutingOverride" in native_spec
    assert "struct ObstacleBridgeOverlayBootstrapSettings" in native_spec
    assert "init(payload: [String: Any]) throws" in native_spec
    assert "struct ObstacleBridgeAdminUIBootstrapState" in admin_web
    assert "ObstacleBridgeAdminWebSupport.bootstrapState(" in runtime
    assert "static func flatten(" in runtime
    assert "static func privateWorkerLogLevel(from value: Any?, fallback: Int = 30) -> Int" in runtime
    assert "static func ownServerSpecs(" in runtime
    assert "static func remoteServerSpecs(" in runtime
    assert "static func tunnelRoutingOverride(" in runtime
    assert "static func overlayPeerExcludedRoutes(" in runtime
    assert "ObstacleBridgeRuntimeConfigPolicy.overlayPeerExcludedRoutes(from: flatten(payload))" in runtime
    assert "static func effectiveExcludedRoutes(" in runtime
    assert "ObstacleBridgeRuntimeConfigPolicy.effectiveExcludedRoutes(" in runtime
    assert "static func localTunServiceSpec(" in runtime
    assert "static func packetflowConnectorSelection(" in runtime
    assert "static func runtimeExecutionMode(" in runtime
    assert "static func swiftUDPPeerConfig(" in runtime
    assert '"TUN_routing"' in runtime
    assert "tunnel_gateway" in runtime
    assert "tunnel_gateway6" in runtime
    assert "enableTCPMSS" in runtime
    assert "enableTunTcpdump" in runtime
    assert "tunTcpdumpPcapPath" in runtime
    assert "optionalStringValueAllowEmpty" in runtime
    assert "static func configSchemaSnapshot()" in runtime
    assert "ObstacleBridgeRuntimeConfigPolicy.configSchemaSnapshot()" in runtime
    assert '"admin_web": [' not in runtime
    assert "included_routes6" in runtime
    assert "listenerHookEnvBlocks()" in native_spec
    assert "derivedLocalTunnelSettings(" in native_spec
    assert "derivedRemoteTunnelSettings(" not in runtime
    assert "import Darwin" in runtime
    assert "import Glibc" not in runtime
    assert "enum ObstacleBridgeRuntimeConfigPolicy" in policy
    assert "static func overlaySessionMaxAppPayload" in policy
    assert "static func configSchemaSnapshot()" in policy
    assert "static func defaultFlatConfig()" in policy
    assert "static func completingMissingDefaults(in payload: [String: Any])" in policy
    assert "return ObstacleBridgeRuntimeConfigPolicy.completingMissingDefaults(in: merged)" in policy
    assert '"admin_web": [' in policy
    assert "log_TUN_routing" in policy
    assert "static func wsPeerAddresses(" in policy
    assert "static func overlayPeerExcludedRoutes(" in policy
    assert "static func enforceAdminAuthenticationUpdate(" in policy
    assert "static func looksGrouped(" in policy
    assert "ObstacleBridgePacketTunnelRoutePolicy.hostRouteCIDR" in policy
    assert "ObstacleBridgeRuntimeConfigPolicy.overlaySessionMaxAppPayload" in runtime


def test_shared_peer_address_resolver_is_darwin_specific() -> None:
    resolver = (SHARED_NATIVE_DIR / "ObstacleBridgePeerAddressResolver.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgePeerAddressPolicy.swift").read_text(encoding="utf-8")

    assert "import Darwin" in resolver
    assert "import Glibc" not in resolver
    assert "var hints = addrinfo()" in resolver
    assert "ObstacleBridgePeerAddressPolicy.literalResolution" in resolver
    assert "orderedCandidateIndices" in policy


def test_webadmin_server_source_exists() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeWebAdminServer.swift").read_text(encoding="utf-8")
    live_policy = (CORE_SWIFT_DIR / "ObstacleBridgeWebAdminLiveTopicPolicy.swift").read_text(encoding="utf-8")
    service_codec = (CORE_SWIFT_DIR / "ObstacleBridgeServiceCodec.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeWebAdminServer" in runtime
    assert "func startAndWait(timeout: TimeInterval = 1) throws -> Int" in runtime
    assert "guard startupSignal.wait(timeout: .now() + timeout) == .success else {\n            stop()" in runtime
    assert "guard !startupFailed, startupPort > 0 else {\n            stop()" in runtime
    assert "normalizedListenerHost(" in runtime
    assert 'host == "0.0.0.0"' in runtime
    assert 'host == "localhost"' in runtime
    assert '"/api/status"' in runtime
    assert "ObstacleBridgeCanonicalJSON.data(fromJSONObject: value)" in runtime
    assert "public enum ObstacleBridgeCanonicalJSON" in service_codec
    assert '"/api/live"' in runtime
    assert "101 Switching Protocols" in runtime
    assert "Sec-WebSocket-Accept" in runtime
    assert "broadcastLiveTopic(" in runtime
    assert "ObstacleBridgeWebAdminLiveTopicPolicy.interval" in runtime
    assert "type\": \"hello\"" in runtime
    assert 'label: "ObstacleBridgeWebAdminServer.StaticFileRead"' in runtime
    assert "static func staticAssetResponse(path: String, assetDirectory: String)" in runtime
    assert "candidate.path.hasPrefix(root.path + \"/\")" in runtime
    assert "static func normalizedConfigUpdateResult(_ result: Any?)" in runtime
    assert "static func apiResponse(_ response: ObstacleBridgeAdminLinuxResponse)" in runtime
    assert "static func unavailableSecretResponse(_ secretName: String)" in runtime
    assert "static func onboardingConnectionProfiles(snapshot: [String: Any])" in runtime
    assert "staticFileReadQueue.async" in runtime
    assert "respondWithStaticFile(for: request, connection: connection)" in runtime
    assert "self.queue.async" in runtime
    assert '"tun_routing"' in live_policy


def test_proxy_server_source_exists() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeProxyServer.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgeProxyProtocolPolicy.swift").read_text(encoding="utf-8")
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    host_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    native_connections = (SHARED_NATIVE_DIR / "ObstacleBridgeNativeProxyConnections.swift").read_text(encoding="utf-8")
    python_runtime = (ROOT / "src" / "obstacle_bridge" / "bridge_proxy_server.py").read_text(encoding="utf-8")

    assert "enum ObstacleBridgeProxyProtocolCodec" in policy
    assert "final class ObstacleBridgeProxyServer" in runtime
    assert "NWListener" in runtime
    assert "NWConnection" in runtime
    assert "CONNECT" in runtime
    assert "parseHTTPRequestHead" in policy
    assert "rewriteHTTPRequestForOriginServer" in policy
    assert "parseSOCKS5ConnectRequest" in policy
    assert "basicAuthorizationHeader" in policy
    assert "Proxy-Authenticate" in runtime
    assert "UDP ASSOCIATE" not in runtime
    assert "private var proxyServers: [String: ObstacleBridgeProxyServer]" in provider
    assert "private var proxyProviderLastError" in provider
    assert "startProxyProviderIfConfigured(providerConfiguration:" in provider
    assert "stopProxyProvider()" in provider
    assert "proxyProviderSnapshot()" in provider
    assert '"proxy_provider"' in provider
    assert '"configured": config.configuredPayload()' in provider
    assert '"last_error": proxyProviderLastError' in provider
    assert "public enum ObstacleBridgeProxyLifecycleErrorCode" in native_connections
    assert "public enum ObstacleBridgeProxyStatusProjection" in native_connections
    assert "ObstacleBridgeProxyLifecycleErrorCode.startupFailed" in host_runner
    assert "ObstacleBridgeProxyStatusProjection.configuredEnabled(config.enabled)" in host_runner
    assert 'flatPayload["proxy_provider_auth"]) as? [String: Any]' in provider
    assert 'flatPayload["proxy_provider_egress"]) as? [String: Any]' in provider
    assert 'flatPayload["proxy_provider_policy"]) as? [String: Any]' in provider
    assert '"rekey_supported": snapshot.rekeySupported' in host_runner
    assert '"rekey_in_progress": snapshot.rekeyInProgress' in host_runner
    assert '"last_event": snapshot.lastEvent' in host_runner
    assert '"last_event_unix_ts": snapshot.lastEventUnixTs ?? NSNull()' in host_runner
    assert '"authenticated_sessions_total": snapshot.authenticatedSessionsTotal' in host_runner
    assert '"rekeys_completed_total": snapshot.rekeysCompletedTotal' in host_runner
    assert '"authenticated_session_total": snapshot.authenticatedSessionsTotal' in host_runner
    assert '"secure_link_rekey_total": snapshot.rekeysCompletedTotal' in host_runner
    assert '"last_rekey_trigger": snapshot.lastRekeyTrigger' in host_runner
    assert '"trust_validation_state": snapshot.trustValidationState' in host_runner
    assert '"disconnect_reason": snapshot.disconnectReason' in host_runner
    assert '"disconnect_detail": snapshot.disconnectDetail' in host_runner
    provider_js = (ROOT / "admin_web" / "app.js").read_text(encoding="utf-8")
    assert "const rekeySupported = secureLink.rekey_supported !== false;" in provider_js
    assert "renderMetric('last_rekey_trigger', rekeySupported ? secureLink.last_rekey_trigger : 'n/a')" in provider_js
    assert "class ObstacleBridgeProxyProtocolCodec" in python_runtime
    assert "class ObstacleBridgeProxyServer" in python_runtime
    assert "parse_http_request_head" in python_runtime
    assert "rewrite_http_request_for_origin_server" in python_runtime
    assert "parse_socks5_connect_request" in python_runtime


def test_admin_api_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeAdminAPI.swift").read_text(encoding="utf-8")

    assert "protocol ObstacleBridgeAdminAPIStateProvider" in runtime
    assert "struct ObstacleBridgeAdminAPIRequest" in runtime
    assert "struct ObstacleBridgeAdminAPIResponse" in runtime
    assert "enum ObstacleBridgeAdminAPI" in runtime
    assert "static func tunControlSnapshot(enabled: Bool, startupEnabled: Bool, supported: Bool)" in runtime
    assert '"/api/meta"' in runtime
    assert '"/api/connections"' in runtime
    assert '"/api/tun-routing/status"' in runtime
    assert '"/api/tun-routing/control"' in runtime
    assert '"/api/peers"' in runtime
    assert '"tun_routing"' in runtime
    assert "adminTunRoutingSnapshot()" in runtime
    assert "adminTunRoutingControl(request:" in runtime
    assert "tunRoutingSnapshot(fromConnections:" in runtime
    assert "physicalSharedTunRows(from: sharedRows)" in runtime
    assert 'physical["physical_interface"] = true' in runtime
    assert 'physical["peer_id"] = "physical"' in runtime
    assert 'physical["chan_id"] = NSNull()' in runtime
    assert '"shared_drop_by_reason": sharedDropByReason' in runtime
    assert '"icmp_stage_counts": icmpStageCounts' in runtime
    assert '"probe_boundary_counts": probeBoundaryCounts' in runtime
    assert '"local_reply_stage_counts": localReplyStageCounts' in runtime
    assert '"admin_api_request"' in runtime


def test_tun_probe_diagnostics_support_source_exists() -> None:
    support = (CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsSupport.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsPolicy.swift").read_text(encoding="utf-8")

    assert "struct ObstacleBridgeTunProbeWaiterKey: Hashable" in support
    assert "final class ObstacleBridgeTunProbeWaiterState" in support
    assert "struct ObstacleBridgeTunProbeReply" in support
    assert "struct ObstacleBridgeTunProbeHistory" in support
    assert "enum ObstacleBridgeTunProbeDiagnosticsSupport" in support
    assert "ObstacleBridgeTunProbeDiagnosticsPolicy.localReplyStageKeys" in support
    assert "static let localReplyStageKeys = [" in policy
    assert "static let tunICMPStageKeys = [" in policy
    assert "static let tunProbeBoundaryKeys = [" in policy
    assert 'static func makeTunICMPStageCounts() -> [String: Int]' in support
    assert 'static func makeTunProbeBoundaryCounts() -> [String: Int]' in support
    assert 'static func makeLocalReplyStageCounts() -> [String: Int]' in support
    assert 'static func recordTunICMPStage(' in support
    assert 'static func recordTunProbeBoundary(_ key: String, tunProbeBoundaryCounts: inout [String: Int])' in support
    assert 'static func tunProbeCacheKey(probeKind: String, ifname: String, target: String) -> String' in support
    assert 'static func tunProbeLabel(_ probeKind: String) -> String' in support
    assert 'static func tunProbeKindCode(_ probeKind: String) -> UInt8' in support
    assert 'static func tunProbeNameResolution(status: String, resolvedIP: String = "", detail: String = "") -> [String: Any]' in support
    assert 'static func tunProbeResult(' in support
    assert 'static func sourceProbeFamilies(tunnelAddress: String, tunnelAddress6: String) -> [Int32]' in support
    assert 'static func sourceAddressForProbeFamily(_ family: Int32, tunnelAddress: String, tunnelAddress6: String) -> String' in support
    assert 'resolver: (String, Int32) -> String?' in support
    assert 'import Darwin' not in support
    assert 'static func observeTunProbeReply(' in support
    assert 'static func tunProbeRuntimeDiagSnapshot(' in support
    assert "ObstacleBridgeTunProbeDiagnosticsPolicy.result(" in support
    assert "static func runtimeSnapshot(" in policy


def test_ios_packet_tunnel_tun_routing_verification_source_exists() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    build_script = (ROOT / "ios" / "scripts" / "build_ios_app.sh").read_text(encoding="utf-8")
    support = (CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsSupport.swift").read_text(encoding="utf-8")
    resolver = (SHARED_NATIVE_DIR / "ObstacleBridgeTunProbeAddressResolver.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsPolicy.swift").read_text(encoding="utf-8")
    packet_tunnel_probe_tests = (ROOT / "ios" / "tests" / "test_ios_packet_tunnel_provider_probe.py").read_text(encoding="utf-8")

    assert 'private enum ObstacleBridgeGeneratedBuildStamp {' in provider
    assert 'static let providerBuildTimestampUTC = "unknown"' in provider
    assert 'static let providerBuildCommit = "unknown"' in provider
    assert "ObstacleBridgeGeneratedBuildStamp.providerBuildCommit" in provider
    assert "ObstacleBridgeGeneratedBuildStamp.providerBuildDirty" in provider
    assert "ObstacleBridgeGeneratedBuildStamp.providerBuildDiffSHA" in provider
    assert 'private func buildSummary() -> [String: Any]' in provider
    assert '"source": "embedded-build-info"' in provider
    assert '"commit": commit' in provider
    assert '"diff_sha": diffSHA' in provider
    assert '"build_timestamp_utc": timestamp' in provider
    build_info_writer = (ROOT / "scripts" / "write_build_info.py").read_text(encoding="utf-8")
    linux_build_script = (ROOT / "scripts" / "build_linux_app.sh").read_text(encoding="utf-8")
    python_bridge = (ROOT / "src" / "obstacle_bridge" / "bridge.py").read_text(encoding="utf-8")
    swift_tun_helper = (ROOT / "src" / "obstacle_bridge" / "bridge_swift_tun_helper.py").read_text(encoding="utf-8")
    assert '["rev-parse", "--short=8", "HEAD"]' in build_info_writer
    assert 'rev-parse --short=8 HEAD' in build_script
    assert 'rev-parse --short=8 HEAD' in linux_build_script
    assert '["git", "-c", f"safe.directory={repo_root}", "rev-parse", "--short=8", "HEAD"]' in python_bridge
    apple_owner_counts = {
        "ObstacleBridgeUdpOverlayTransportOwner.swift": 2,
        "ObstacleBridgeTcpOverlayTransportOwner.swift": 2,
        "ObstacleBridgeWebSocketOverlayTransportOwner.swift": 2,
        "ObstacleBridgeQuicOverlayTransportOwner.swift": 1,
    }
    for filename, expected_count in apple_owner_counts.items():
        owner = (ROOT / "swift" / "Sources" / "ObstacleBridgeAppleShared" / filename).read_text(encoding="utf-8")
        assert owner.count("sessionMaxAppPayload: self.sessionMaxAppPayload") >= expected_count
    assert '_git(root, "rev-parse", "--short=8", "HEAD")' in swift_tun_helper
    assert "Set :CFBundleVersion $(CURRENT_PROJECT_VERSION)" in build_script
    assert "Set :CFBundleShortVersionString $(MARKETING_VERSION)" in build_script
    assert 'private func adminSnapshotCachingEnabled() -> Bool' in provider
    assert 'ObstacleBridgeRuntimeConfig.boolValue(from: runtimeConfig["admin_snapshot_cache_enabled"]) ?? false' in provider
    assert "func adminStatusSnapshot() -> [String: Any] {\n        guard adminSnapshotCachingEnabled() else {\n            return adminStatusSnapshotUncached()\n        }" in provider
    assert "func adminConnectionsSnapshot() -> [String: Any] {\n        guard adminSnapshotCachingEnabled() else {\n            return adminConnectionsSnapshotUncached()\n        }" in provider
    assert "func adminTunRoutingSnapshot() -> [String: Any] {\n        guard adminSnapshotCachingEnabled() else {\n            return adminTunRoutingSnapshotUncached()\n        }" in provider
    assert "func adminPeersSnapshot() -> [[String: Any]] {\n        guard adminSnapshotCachingEnabled() else {\n            return adminPeersSnapshotUncached()\n        }" in provider
    assert "func adminMetaSnapshot() -> [String: Any] {\n        guard adminSnapshotCachingEnabled() else {\n            return adminMetaSnapshotUncached()\n        }" in provider
    assert 'let resolvedPeer = adminResolvedPeerSnapshot(transport: transport, transportRuntime: transportRuntime)' in provider
    assert '"peer": resolvedPeer ?? configuredEndpoint' in provider
    assert '"resolved_peer": resolvedPeer ?? NSNull()' in provider
    assert '"resolved_peer_family": resolvedPeer?["family"] ?? NSNull()' in provider
    assert "private func adminResolvedPeerSnapshot(transport: String, transportRuntime: [String: Any]) -> [String: Any]?" in provider
    assert 'ObstacleBridgeRuntimeConfig.stringValue(from: selectedRuntime["overlay_peer_host"])' in provider
    assert 'ObstacleBridgeRuntimeConfig.stringValue(from: selectedRuntime["resolved_peer_host"])' in provider
    assert 'private let adminSnapshotRefreshQueue = DispatchQueue(label: "PacketTunnelProvider.AdminSnapshotRefresh", qos: .utility)' in provider
    assert "let timer = DispatchSource.makeTimerSource(queue: adminSnapshotRefreshQueue)" in provider
    assert "private func adminPacketProcessingActive(bridgeSnapshot: [String: Any]? = nil) -> Bool" in provider
    assert 'if let active = snapshot["active"] as? Bool {' in provider
    assert 'payload["verification"] = adminTunRoutingVerificationPayload(payload: payload)' in provider
    assert 'payload["packet_flow_fifo"] = [' in provider
    assert '"max_queued_packets_since_start": bridgeSnapshot["outgoing_queue_max_since_start"] ?? 0' in provider
    assert '"max_queued_packets_last_2_seconds": bridgeSnapshot["outgoing_queue_max_last_2_seconds"] ?? 0' in provider
    assert 'payload["tun_control"] = ObstacleBridgeAdminAPI.tunControlSnapshot(' in provider
    assert 'private var packetTunnelConfiguration: ObstacleBridgePacketTunnelConfiguration?' in provider
    assert 'private var tunRoutingEnabled = false' in provider
    assert 'packetTunnelConfiguration = configuration' in provider
    assert 'tunRoutingEnabled = configuration.enabledOnStartup' in provider
    assert 'let settings = configuration.makeNetworkSettings(includeRoutes: enabled)' in provider
    assert 'setTunnelNetworkSettings(settings)' in provider
    assert 'effectivePacketTunnelSettingsState = Self.packetTunnelSettingsSnapshot(' in provider
    assert 'startupEnabled: packetTunnelConfiguration?.enabledOnStartup ?? true' in provider
    assert 'func adminTunRoutingControl(request: ObstacleBridgeAdminAPIRequest)' in provider
    assert 'enabled: tunRoutingEnabled && adminPacketProcessingActive()' in provider
    assert '"enabled_on_startup": configuration.enabledOnStartup' in provider
    assert 'supported: true' in provider
    assert "private func adminTunRoutingVerificationPayload(payload: [String: Any]) -> [String: Any]" in provider
    assert 'private let adminTunVerificationRefreshQueue = DispatchQueue(label: "PacketTunnelProvider.AdminTunVerificationRefresh", qos: .utility)' in provider
    assert "private func startAdminTunVerificationPublisher()" in provider
    assert "private func refreshAdminTunVerificationCache(sync: Bool = false)" in provider
    assert 'state: "pending"' in provider
    assert 'if !adminPacketProcessingActive() {' in provider
    assert 'state: "skipped"' in provider
    assert '"ifname": "NEPacketTunnelFlow"' in provider
    assert '"tun_config": Self.iOSVerificationResult(' in provider
    assert '"tun_connectivity": cachedTunConnectivityVerificationOrProbe(' in provider
    assert '"tun_global_connectivity": cachedTunConnectivityVerificationOrProbe(' in provider
    assert '?? "google.de")' in provider
    assert 'method: "network_extension_settings"' in provider
    assert '"name_resolution": nameResolution' in provider
    assert 'private func tunProbeNameResolution(status: String, resolvedIP: String = "", detail: String = "") -> [String: Any]' not in provider
    assert "} else if addressesPresent && !adminPacketProcessingActive() {" in provider
    assert '"Packet processing is not active yet."' in provider
    assert "guard adminPacketProcessingActive() else {" in provider
    assert 'return bridge.probeTunConnectivity(' in provider
    assert 'private var tunICMPStageCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeTunICMPStageCounts()' in provider
    assert 'private var tunProbeBoundaryCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeTunProbeBoundaryCounts()' in provider
    assert 'private var localReplyStageCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeLocalReplyStageCounts()' in provider
    assert 'private var tunProbeLastTimeoutDiag: [String: Any] = [:]' in provider
    assert 'recordTunProbeBoundary("probe_attempt_started")' in provider
    assert 'recordTunProbeBoundary("probe_waiter_registered")' in provider
    assert 'recordTunProbeBoundary("probe_injected_local_virtual")' in provider
    assert 'recordTunICMPStage("from_local_tun_read")' in provider
    assert 'recordTunICMPStage("overlay_tx_before_send_app")' in provider
    assert 'recordTunICMPStage("local_reply_before_overlay_send")' in provider
    assert 'recordTunProbeBoundary("probe_send_completed")' in provider
    assert 'recordTunProbeBoundary("probe_timeout")' in provider
    assert 'recordTunProbeBoundary("probe_reply_consumed_before_local_write")' in provider
    assert 'recordTunICMPStage("from_peer_before_local_write")' in provider
    assert 'recordTunICMPStage("to_local_tun_written")' in provider
    assert 'recordTunICMPStage("local_reply_virtual_probe_delivery")' in provider
    assert '"tun_icmp_stage_counts": tunICMPStageCounts,' in provider
    assert '"tun_probe_boundary_counts": tunProbeBoundaryCounts,' in provider
    assert '"tun_local_reply_stage_counts": localReplyStageCounts,' in provider
    assert '"tun_probe_last_timeout_diag": tunProbeLastTimeoutDiag,' in provider
    assert '"tun_icmp_stage_counts": bridgeSnapshot["tun_icmp_stage_counts"] as? [String: Any] ?? [:],' in provider
    assert '"tun_probe_boundary_counts": bridgeSnapshot["tun_probe_boundary_counts"] as? [String: Any] ?? [:],' in provider
    assert '"tun_local_reply_stage_counts": bridgeSnapshot["tun_local_reply_stage_counts"] as? [String: Any] ?? [:],' in provider
    assert '"tun_probe_last_timeout_diag": bridgeSnapshot["tun_probe_last_timeout_diag"] as? [String: Any] ?? [:],' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.recordTunICMPStage(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.recordTunProbeBoundary(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeLabel(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeCacheKey(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeKindCode(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.sourceProbeFamilies(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.sourceAddressForProbeFamily(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.resolveTunProbeTarget(' in provider
    assert 'resolver: ObstacleBridgeTunProbeAddressResolver.resolveHost' in provider
    assert 'getaddrinfo' in resolver
    assert 'import Darwin' in resolver
    assert 'import Glibc' not in resolver
    assert 'private func sourceProbeFamilies() -> [Int32]' not in provider
    assert 'private func sourceAddressForProbeFamily(_ family: Int32) -> String' not in provider
    assert 'private func resolveTunProbeTarget(_ target: String, candidateFamilies: [Int32]) -> (target: String?, family: Int32, error: String)' not in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.observeTunProbeReply(' in provider
    assert 'ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeRuntimeDiagSnapshot(' in provider
    assert 'struct PreparedProbe {' in provider
    assert 'let waiter: ObstacleBridgeTunProbeWaiterState' in provider
    assert 'let waiterKey: ObstacleBridgeTunProbeWaiterKey' in provider
    assert '"probe_reply_matched"' in support
    assert '"probe_reply_unmatched"' in support
    assert '"overlay_rx_after_unpack"' in support

    app_js = (ROOT / "admin_web" / "app.js").read_text(encoding="utf-8")
    assert "const buildTimestampUTC = String(build.build_timestamp_utc || '').trim();" in app_js
    assert "return `build ${buildTimestampUTC}`;" in app_js
    assert "function fmtHostPort(host, port) {" in app_js
    assert "const bracketedHost = hostText.includes(':') && !hostText.startsWith('[') ? `[${hostText}]` : hostText;" in app_js
    assert "if (Array.isArray(ep) && ep.length >= 2) return fmtHostPort(ep[0], ep[1]);" in app_js
    assert "if (dest.host != null && dest.port != null) return fmtHostPort(dest.host, dest.port);" in app_js
    assert '"method": "internal_icmp_echo"' in policy
    assert "ObstacleBridgeTunPing.parseEchoReply(packet)" in support
    assert "ObstacleBridgeTunPing.buildIPv4EchoRequest(" in provider
    assert "ObstacleBridgeTunPing.buildIPv6EchoRequest(" in provider
    assert 'str(CORE_SWIFT_DIR / "ObstacleBridgeTunProbeDiagnosticsSupport.swift")' in packet_tunnel_probe_tests
    assert 'str(SHARED_NATIVE_DIR / "ObstacleBridgeTunProbeAddressResolver.swift")' in packet_tunnel_probe_tests


def test_macos_swift_host_runner_source_exists() -> None:
    wrapper = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunnerMain.swift").read_text(encoding="utf-8")
    runtime = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    shared_runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    runtime_policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")
    native_spec = (CORE_SWIFT_DIR / "ObstacleBridgeNativeServiceSpec.swift").read_text(encoding="utf-8")

    assert "@main" in wrapper
    assert "ObstacleBridgeHostRunnerMain" in wrapper
    assert "ObstacleBridgeHostRunner.runMain" in wrapper
    assert "ObstacleBridgeHostRunner" in runtime
    assert "makeAppScopedRunner" in runtime
    assert "makeRunner(cli:" in runtime
    assert "appScopedRuntimeConfigPath" in runtime
    assert "ObstacleBridgeHostRunnerCLI.parse" in runtime
    assert "dispatchMain()" in runtime
    assert "ObstacleBridgeAdminAPI" in runtime
    assert "ObstacleBridgeWebAdminServer" in runtime
    assert "sharedTunOwnershipSnapshot(for: spec.toChannelMuxServiceSpec())" in runtime
    assert '"shared_tun_ownership"' in runtime
    assert "ObstacleBridgeRuntimeConfig.flatten" in runtime
    assert "ObstacleBridgeOverlayBootstrapSettings" in runtime
    assert "ObstacleBridgeCompressLayerRuntime" in runtime
    assert "ObstacleBridgeSecureLinkPskRuntime" in runtime
    assert "ObstacleBridgeWebSocketOverlayRuntime" in runtime
    assert '"throttle": ObstacleBridgeAdminSnapshotSupport.peerThrottleSnapshot(peerID: 1, connectionsSnapshot: connections)' in runtime
    assert "ObstacleBridgeTcpOverlayRuntime" in runtime
    assert "ObstacleBridgeTcpOverlayTransportOwner" in runtime
    assert "ObstacleBridgeSecureLinkPskTransportAdapter" in runtime
    assert "ObstacleBridgeRuntimeConfigPolicy.configSchemaSnapshot()" in shared_runtime
    assert '"TUN_routing"' in runtime_policy
    assert "tunnel_gateway" in runtime_policy
    assert "tunnel_gateway6" in runtime_policy
    assert "log_TUN_routing" in runtime_policy
    assert 'env["EXCLUDED_ROUTES"]' in runtime
    assert 'env["EXCLUDED_ROUTES6"]' in runtime
    assert '"swift_host_runner"' in runtime
    assert 'env["OBSTACLEBRIDGE_BUILD_TIMESTAMP_UTC"]' in runtime
    assert '"build_timestamp_utc": timestamp' in runtime
    assert "let lifecycleHooks: [String: ObstacleBridgeChannelMuxCodec.JSONValue]?" in native_spec
    assert "let options: [String: ObstacleBridgeChannelMuxCodec.JSONValue]?" in native_spec
    assert "self.lifecycleHooks = channelMuxSpec.lifecycleHooks" in native_spec
    assert "self.options = channelMuxSpec.options" in native_spec
    assert "lifecycleHooks: lifecycleHooks" in native_spec
    assert "options: options" in native_spec


def test_shared_admin_api_exposes_status_and_bootstrap_routes() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeAdminAPI.swift").read_text(encoding="utf-8")

    assert 'case ("GET", "/api/status")' in runtime
    assert 'provider.adminStatusSnapshot()' in runtime
    assert 'case ("GET", "/api/bootstrap")' in runtime
    assert 'provider.adminMetaSnapshot()["bootstrap_state"] ?? [:]' in runtime


def test_macos_app_main_source_exists() -> None:
    app_main = (MACOS_SWIFT_DIR / "ObstacleBridgeMacAppMain.swift").read_text(encoding="utf-8")
    build_script = (ROOT / "ios" / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    package_script = (ROOT / "ios" / "scripts" / "package_macos_app.sh").read_text(encoding="utf-8")
    integration_workflow = (ROOT / ".github" / "workflows" / "bridge-py-integration-gate.yml").read_text(encoding="utf-8")
    release_workflow = (ROOT / ".github" / "workflows" / "publish-macos-preview.yml").read_text(encoding="utf-8")
    control = (IOS_SWIFT_DIR / "ObstacleBridgeTunnelControl.swift").read_text(encoding="utf-8")
    runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    macos_tun = (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunAdapter.swift").read_text(encoding="utf-8")
    tun_helper_contract = (CORE_SWIFT_DIR / "ObstacleBridgeTunHelperContract.swift").read_text(encoding="utf-8")
    tun_helper_protocol = (CORE_SWIFT_DIR / "ObstacleBridgeTunHelperProtocolV1.swift").read_text(encoding="utf-8")
    macos_helper_client = (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunHelperClient.swift").read_text(encoding="utf-8")

    assert "@main" in app_main
    assert "WKWebView" in app_main
    assert "ObstacleBridgeTunnelControl.startIPServerTunnel" in app_main
    assert "buildMenu()" in app_main
    assert 'NSButton(title: "Reload"' in app_main
    assert "@objc\n    private func reloadWebAdmin()" in app_main
    assert 'appMenu.addItem(withTitle: "Reload", action: #selector(reloadWebAdmin), keyEquivalent: "r")' in app_main
    assert "seedDocumentsSurfaceIfNeeded" in app_main
    assert ".applicationSupportDirectory" in app_main
    assert '.appendingPathComponent("ObstacleBridge"' in app_main
    assert ".applicationSupportDirectory" in control
    assert "let root = base" in control
    assert "#if os(macOS)" in control
    assert "return loadSharedRuntimeConfigJSON() ?? [:]" in control
    assert 'remoteAdminPort = 13081' in control
    assert 'remoteAdminName = "WebAdmin iphone"' in control
    assert '"admin_snapshot_cache_enabled": false' in control
    assert 'privilegedHostRunnerExecutableName = "ObstacleBridgeHostRunner"' in control
    assert "do shell script" in control
    assert "with administrator privileges" in control
    assert "bundledPrivilegedHostRunnerURL" in control
    assert "ensurePrivilegedSwiftHostRunnerRunning" in control
    assert "privilegedHostRunnerProcessPattern" in control
    assert 'process.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")' in control
    assert '/usr/bin/pkill -TERM -f' in control
    assert '/usr/bin/pkill -KILL -f' in control
    assert ".applicationSupportDirectory" in runner
    assert '.appendingPathComponent("ObstacleBridge"' in runner
    assert 'ObstacleBridgeHostRunnerError.unreadableRuntimeConfig("Documents")' in runner
    assert "ObstacleBridge.app" in build_script
    assert "ObstacleBridgeMacAppMain.swift" in build_script
    assert "ObstacleBridgeMacOSTunAdapter.swift" in build_script
    assert build_script.count("ObstacleBridgeManagedLogFile.swift") == 2
    assert "ObstacleBridgeTunHelperContract.swift" in build_script
    assert "ObstacleBridgeTunHelperProtocolV1.swift" in build_script
    assert "ObstacleBridgeMacOSTunHelperClient.swift" in build_script
    assert "ObstacleBridgeMacOSTunAdapter" in macos_helper_client
    assert "ObstacleBridgeTunHelperXPCTransport.swift" in build_script
    assert "ObstacleBridgeTunHelperProtocolV1" in tun_helper_protocol
    assert "ObstacleBridgeMacOSTunHelperService.swift" in build_script
    assert "ObstacleBridgeTunPrivilegedHelperMain.swift" in build_script
    assert "ObstacleBridgeMacOSProtocolV1TunHelperServer.swift" in build_script
    assert '"${GENERATED_BUILD_STAMP_SWIFT}"' in build_script
    assert "ObstacleBridgeTunHelper" in build_script
    assert "Contents/MacOS/${HELPER_EXECUTABLE_NAME}" in build_script
    assert "Library/LaunchDaemons" in build_script
    assert 'cp "${BINARY_PATH}" "${APP_MACOS_DIR}/ObstacleBridgeHostRunner"' in build_script
    assert "codesign" in build_script
    assert 'APP_ENTITLEMENTS="${OBSTACLEBRIDGE_CODESIGN_ENTITLEMENTS:-}"' in build_script
    assert 'BUILD_VARIANT="${OBSTACLEBRIDGE_MACOS_BUILD_VARIANT:-normal}"' in build_script
    assert 'OBSTACLEBRIDGE_SWIFT_FAILURE_INJECTION' in build_script
    assert 'SWIFT_EXTRA_FLAGS+=("-I" "${CORE_CRYPTO_MODULE_DIR}")' in build_script
    assert '"-lCrypto"' not in build_script
    assert 'SWIFT_EXTRA_FLAGS+=("-DOBSTACLEBRIDGE_FAILURE_INJECTION")' in build_script
    assert "tunServiceSpec: tunService?.toChannelMuxServiceSpec()" in runner
    assert 'case openTun = "OPEN_TUN"' in tun_helper_contract
    assert "iOSUsesNetworkExtensionBoundary = true" in tun_helper_contract
    assert "codesign --verify --strict" in package_script
    assert "plutil -lint" in package_script
    assert "ditto -c -k --keepParent" in package_script
    assert 'shasum -a 256 "${ARCHIVE_NAME}"' in package_script
    assert "ios/scripts/build_macos_app.sh" in integration_workflow
    assert "ios/scripts/package_macos_app.sh" in integration_workflow
    assert "OBSTACLEBRIDGE_REUSE_MACOS_BUILD" in integration_workflow
    assert "actions/upload-artifact@v4" in integration_workflow
    assert "branches: [main]" in release_workflow
    assert "gh release upload macos-preview" in release_workflow
    assert "--prerelease" in release_workflow


def test_macos_xpc_helper_transport_uses_completion_callbacks() -> None:
    xpc_transport = (SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift").read_text(encoding="utf-8")

    assert "static func ping(" in xpc_transport
    assert "completion: @escaping ([String: Any]) -> Void" in xpc_transport
    assert "func send(command: ObstacleBridgeTunHelperCommand, payload: [String: Any], completion:" in xpc_transport
    assert "func sendPacketToHelper(_ packet: Data, completion:" in xpc_transport
    assert "final class ObstacleBridgeAsyncXPCTunHelperClient" in xpc_transport
    assert "XPC commands require completion-based lifecycle ownership" in xpc_transport
    assert "DispatchSemaphore" not in xpc_transport
    assert "semaphore.wait" not in xpc_transport


def test_websocket_payload_codec_has_one_core_owner() -> None:
    core = (ROOT / "swift" / "Sources" / "ObstacleBridgeCore" / "ObstacleBridgeWebSocketPayloadCodec.swift").read_text(encoding="utf-8")

    assert "public enum ObstacleBridgeWebSocketPayloadCodec" in core
    assert "public enum ObstacleBridgeWebSocketPayloadMode" in core
    assert "maximumEncodedSize(" in core
    assert not (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketPayloadCodec.swift").exists()


def test_shared_websocket_runtime_uses_core_payload_codec() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeWebSocketOverlayRuntime.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgeWebSocketPayloadCodec.decode(" in runtime
    assert "ObstacleBridgeWebSocketPayloadCodec.encode(" in runtime
    assert "ObstacleBridgeOverlayEnvelope.encodeWebSocket(" in runtime
    assert "ObstacleBridgeOverlayFrameCodec.decodeBody(" in runtime
    assert "ObstacleBridgeOverlayFrameCodec.pingPayload(" in runtime
    assert "ObstacleBridgeWebSocketPayloadCodecFactory" not in runtime
    assert "private static let appKind" not in runtime
    assert "private func appendUInt64BE" not in runtime


def test_shared_overlay_lifecycle_reports_to_core_coordinator() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")
    assert "private let coreCoordinator: ObstacleBridgeOverlayCoordinator" in runtime
    assert "applyCore(.start)" in runtime
    assert "applyCore(.transportConnected" in runtime
    assert "applyCore(.authenticated" in runtime
    assert "applyCore(.transportFailed" in runtime
    assert "let transition = coreCoordinator.handle(input)" in runtime
    assert "let coreReady = coreCoordinator.snapshot.appReady" in runtime


def test_shared_channelmux_codec_uses_core_control_chunk_owner() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgeControlChunkCodec.chunk(" in codec
    assert "ObstacleBridgeControlChunkCodec.nextTransactionID(" in codec
    assert "ObstacleBridgeControlChunkReassembler" in codec
    assert "private var states: [ControlChunkKey: ControlChunkState]" not in codec


def test_shared_channelmux_codec_uses_core_service_catalog_owner() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxCompatibilityCodec.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgeServiceCodec.encodeRemoteServices(" in codec
    assert "ObstacleBridgeServiceCodec.encodeOpen(" in codec
    assert "ObstacleBridgeServiceCodec.decodeRemoteServices(" in codec
    assert "ObstacleBridgeServiceCodec.decodeOpen(" in codec
    assert "(0...Int(UInt16.max)).contains(value.svcID)" in codec
    assert "let rows = services.map" not in codec


def test_websocket_overlay_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeWebSocketOverlayRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeWebSocketOverlayRuntime" in runtime
    assert "struct ConnectPlan" in runtime
    assert "struct SendSnapshot" in runtime
    assert "struct SocketConfigSnapshot" in runtime
    assert "struct DisconnectSnapshot" in runtime
    assert "struct HTTPPreflightSnapshot" in runtime
    assert "listenerPeerSnapshot(" in runtime
    assert "buildConnectPlan(" in runtime
    assert "validateHTTPPreflight(" in runtime
    assert "parseProxySpec(" in runtime
    assert "buildProxyConnectRequest(" in runtime


def test_websocket_overlay_transport_owner_source_exists() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")
    host_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeWebSocketOverlayTransportOwner" in runtime
    assert "URLSessionWebSocketTask" in runtime
    assert "NWProtocolWebSocket.Options" in runtime
    assert "sec_protocol_options_set_tls_server_name" in runtime
    assert 'headers.append((name: "Host"' in runtime
    assert "let useNetworkWebSocket = useTLS || !peerAddresses.isEmpty" in runtime
    assert "peerAddresses.isEmpty" in runtime
    assert 'peerAddresses: ObstacleBridgeRuntimeConfig.wsPeerAddresses(from: settings.runtimeConfig["ws_peer_addresses"])' in provider
    assert 'let peerAddresses = ObstacleBridgeRuntimeConfig.wsPeerAddresses(from: runtimeConfig["ws_peer_addresses"])' in host_runner
    assert "peerAddresses: peerAddresses" in host_runner
    assert "handleInboundTCPMuxFrame(" in runtime
    assert "handleInboundUDPMuxFrame(" in runtime
    assert "sendMuxFrames(" in runtime


def test_onboarding_invites_keep_all_client_transport_options() -> None:
    onboarding = (CORE_SWIFT_DIR / "ObstacleBridgeOnboarding.swift").read_text(encoding="utf-8")

    for key in [
        "udp_bind",
        "udp_own_port",
        "udp_peer_resolve_family",
        "max_inflight",
        "tcp_bind",
        "tcp_own_port",
        "tcp_peer_resolve_family",
        "tcp_bp_wbuf_threshold",
        "quic_bind",
        "quic_own_port",
        "quic_peer_resolve_family",
        "quic_alpn",
        "quic_insecure",
        "quic_max_size",
        "ws_bind",
        "ws_own_port",
        "ws_peer_addresses",
        "ws_path",
        "ws_payload_mode",
        "ws_peer_resolve_family",
        "ws_proxy_auth",
        "ws_proxy_host",
        "ws_proxy_mode",
        "ws_proxy_port",
        "ws_reconnect_grace",
        "ws_send_timeout",
        "ws_subprotocol",
        "ws_tcp_user_timeout_ms",
        "ws_tls",
        "ws_max_size",
    ]:
        assert f'"{key}"' in onboarding
    assert 'profile["transport_options"]' in onboarding
    assert 'connection["transport_options"]' in onboarding


def test_tcp_overlay_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeTcpOverlayRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeTcpOverlayRuntime" in runtime
    assert "struct SendSnapshot" in runtime
    assert "struct ConnectSnapshot" in runtime
    assert "struct SocketConfigSnapshot" in runtime
    assert "struct ReconnectSnapshot" in runtime
    assert "struct AcceptSnapshot" in runtime
    assert "struct ServerOverlaySnapshot" in runtime
    assert "struct BackpressureSnapshot" in runtime
    assert "struct ReceiveSnapshot" in runtime
    assert "sendApp(payload:" in runtime
    assert "connect(host:" in runtime
    assert "handleInboundBytes(" in runtime
    assert "socketConfigSnapshot(" in runtime
    assert "requestReconnect(" in runtime
    assert "acceptServerPeer(" in runtime
    assert "closeServerPeer(" in runtime
    assert "backpressureSnapshot(" in runtime
    assert "ObstacleBridgeOverlayFrameCodec.encodeTCP(" in runtime
    assert "ObstacleBridgeOverlayFrameCodec.decodeTCPBodyLength(" in runtime
    assert "ObstacleBridgeOverlayFrameCodec.decodeTCP(" in runtime
    assert "readUInt32" not in runtime

def test_tcp_overlay_transport_owner_source_exists() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeTcpOverlayTransportOwner" in runtime
    assert "handleInboundTCPMuxFrame(" in runtime
    assert "handleInboundUDPMuxFrame(" in runtime
    assert "ObstacleBridgeChannelMuxTCPTransportOwner" in runtime
    assert "ObstacleBridgeChannelMuxUdpRuntime" in runtime
    assert "ObstacleBridgeOverlayLayerTransportAdapter" in runtime
    assert "handleInboundBytes(" in runtime
    assert "sendMuxFrames(" in runtime
    assert "private let tcpResumeToken = UUID().uuidString.lowercased()" in runtime
    assert "private func detachLowerTransportForResume()" in runtime
    assert "sendRawOverlayWire(tcpResumeWire())" in runtime
    assert "RTT PONG on the new" in runtime
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_tcp_overlay_owner_serializes_public_and_network_callbacks" in runtime


def test_quic_overlay_transport_owner_retains_logical_epoch_for_resume() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeQuicOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "private let quicResumeToken = UUID().uuidString.lowercased()" in runtime
    assert "enqueueOutboundWire(quicResumeWire())" in runtime
    assert "private func detachLowerTransportForResume()" in runtime
    assert "logicalEpochRetainedForResume = true" in runtime
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_quic_overlay_owner_keeps_callbacks_on_owner_queue" in runtime


def test_channel_mux_tcp_transport_owner_source_exists() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeChannelMuxTCPTransportOwner.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeChannelMuxTCPTransportOwner" in runtime
    assert "handleInboundClientOpenChunk(" in runtime
    assert "acceptLocalConnection(" in runtime
    assert "handleInboundMuxFrame(" in runtime
    assert "ObstacleBridgeChannelMuxTcpRuntime" in runtime
    assert "TransportEvent" in runtime
    assert "struct BackpressureSnapshot" in runtime
    assert "private struct PendingTCPWrites" in runtime
    assert "private var pendingTCPWrites: [Int: PendingTCPWrites] = [:]" in runtime
    assert "func backpressureSnapshot(chanID: Int) -> BackpressureSnapshot" in runtime
    assert "private func enqueueTCPWrite(" in runtime
    assert "private func drainTCPWrites(" in runtime
    assert "private func cancelTCPWriteDrain(chanID: Int)" in runtime
    assert "pendingTCPWrites.removeAll()" in runtime
    assert "cancelTCPWriteDrain(chanID: frame.chanID)" in runtime
    assert "cancelTCPWriteDrain(chanID: chanID)" in runtime
    assert "case .serviceReject:" in runtime
    assert "tcp_service_reject_received" in runtime
    assert "sendOnTCPConnection(" not in runtime


def test_secure_link_psk_codec_source_exists() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeSecureLinkPskCodec.swift").read_text(encoding="utf-8")

    assert "struct ObstacleBridgeSecureLinkPskCodec" in codec
    assert "ObstacleBridgeSecureLinkPSKCrypto" not in codec
    assert "CryptoKit" not in codec
    assert "buildFrame(" in codec
    assert "parseFrame(" in codec
    assert "deriveKeys(" not in codec
    assert "nonce(counter:" in codec
    assert "buildJSONPayload(" in codec
    assert "parseJSONPayload(" in codec


def test_secure_link_psk_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeSecureLinkPskRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeSecureLinkPskRuntime" in runtime
    assert "beginClientHandshake(" in runtime
    assert "handleInboundFrame(" in runtime
    assert "sendApp(" in runtime
    assert "ObstacleBridgeSecureLinkPskCodec.buildFrame" in runtime
    assert "ObstacleBridgeCrypto.chaChaPolySeal" not in runtime
    assert "ObstacleBridgeCrypto.chaChaPolyOpen" not in runtime
    assert "serverProof(" not in runtime
    assert "CryptoKit" not in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.clientHello" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.serverHello" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.authFail" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.authenticatedData" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.rekeyHello" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.rekeyReply" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.rekeyCommit" in runtime
    assert "ObstacleBridgeSecureLinkPSKFrameType.rekeyDone" in runtime
    assert "Int(ObstacleBridgeSecureLinkPSKFrameType.clientHello)" in runtime
    assert "Int(ObstacleBridgeSecureLinkPSKFrameType.capabilityPSKV1)" in runtime
    assert "private var coreClient: ObstacleBridgeSecureLinkPSKClient?" in runtime
    assert "c.handleServerHello(wire)" in runtime
    assert "c.handleServerAcknowledgement(wire)" in runtime
    assert "coreClient.protect(payload)" in runtime
    assert "c.handleRekeyReply(wire)" in runtime
    assert "c.handleRekeyDone(wire)" in runtime
    assert "c.expireHandshakeIfNeeded()" in runtime
    assert "private var coreServer: ObstacleBridgeSecureLinkPSKServer?" in runtime
    assert "s.handleClientHello(wire" in runtime
    assert "s.handleClientProof(wire)" in runtime
    assert "s.unprotect(wire)" in runtime
    assert "coreServer.protect(payload)" in runtime
    assert "s.handleRekeyHello(wire" in runtime
    assert "s.handleRekeyCommit(wire)" in runtime
    assert "s.expireHandshakeIfNeeded()" in runtime
    assert "var isAuthenticated: Bool { coreState?.authenticated ?? false }" in runtime
    assert "private var authenticated = false" not in runtime
    assert "private var peerConfirmedAuthenticated = false" not in runtime
    assert "private var txCounter: UInt64 =" not in runtime
    assert "private var rxCounter: UInt64 =" not in runtime
    assert "private var pendingSessionID: UInt64 =" not in runtime
    assert "private var clientRekeyHoldAfterCommit =" not in runtime
    assert "private var sessionID: UInt64 { coreState?.sessionID ?? failedSessionID }" in runtime
    assert "authenticated: isAuthenticated" in runtime
    assert "private var coreState: ObstacleBridgeSecureLinkPSKState?" in runtime
    assert "state?.authenticatedGenerationsTotal" in runtime
    assert "state?.rekeysCompletedTotal" in runtime
    assert "authenticatedSessionsTotal &+=" not in runtime
    assert "rekeysCompletedTotal &+=" not in runtime
    assert "framesFromClientPassedTotal" in runtime
    assert "framesFromClientDroppedTotal" in runtime
    assert "framesToClientPassedTotal" in runtime
    assert "pendingRekeyStartedAt" not in runtime
    assert "handshakeTimeoutSeconds" not in runtime
    for removed_fallback in (
        "private func handleClientHello(",
        "private func handleServerHello(",
        "private func handleData(",
        "private func handleRekeyHello(",
        "private func handleRekeyReply(",
        "private func handleRekeyCommit(",
        "private func handleRekeyDone(",
        "private func serverProof(",
        "private func clientRekeyCommitProof(",
        "private func seal(",
        "private func open(",
        "private func startClientRekey(",
    ):
        assert removed_fallback not in runtime


def test_secure_link_psk_transport_adapter_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeSecureLinkPskTransportAdapter.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeSecureLinkPskTransportAdapter" in runtime
    assert "handleOutboundPayload(" in runtime
    assert "handleInboundFrame(" in runtime
    assert "drainOnePendingPayload(" in runtime
    assert "flushPendingPayloads(" not in runtime
    assert "beginClientHandshake(" in runtime
    assert "ObstacleBridgeSecureLinkPSKRetryState" in runtime
    assert "retryState.recordUnauthenticatedFailure" in runtime
    assert "retryState.isDue" in runtime
    assert "retryBackoffInitialSec" not in runtime
    assert "retryBackoffMaxSec" not in runtime
    assert "authenticatedSessionsTotal &+=" not in runtime
    assert "rekeysCompletedTotal &+=" not in runtime


def test_swift_secure_link_admin_snapshots_use_python_state_vocabulary() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    host_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert '"frames_from_client_passed_total": snapshot.framesFromClientPassedTotal' in host_runner
    assert '"frames_from_client_dropped_total": snapshot.framesFromClientDroppedTotal' in host_runner
    assert '"frames_to_client_passed_total": snapshot.framesToClientPassedTotal' in host_runner
    assert '"frames_from_client_passed_total": snapshot.framesFromClientPassedTotal' in provider
    assert '"frames_from_client_dropped_total": snapshot.framesFromClientDroppedTotal' in provider
    assert '"frames_to_client_passed_total": snapshot.framesToClientPassedTotal' in provider

    assert 'secureState = "failed"' in provider
    assert 'secureState = "waiting_transport"' in provider
    assert 'secureState = "listening"' in provider
    assert 'secureState = "auth_failed"' not in provider

    assert 'state = "failed"' in host_runner
    assert 'state = "waiting_transport"' in host_runner
    assert 'state = "listening"' in host_runner
    assert 'state = "auth_failed"' not in host_runner


def test_overlay_layer_transport_adapter_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeOverlayLayerTransportAdapter" in runtime
    assert "handleOutboundPayload(" in runtime
    assert "handleInboundFrame(" in runtime
    assert "ObstacleBridgeCompressLayerRuntime" in runtime
    assert "ObstacleBridgeSecureLinkPskTransportAdapter" in runtime
    assert "struct ObstacleBridgeConnectionLifecycleEvent" in runtime
    assert "func reportTransportLiveness(delayMilliseconds: Double)" in runtime
    assert "transportLivenessSample" in runtime
    assert "defaultTransportDelayRotationGrace: TimeInterval = 30.0" in runtime
    assert "let transportDelayRotationGrace: TimeInterval" in runtime
    assert "transportDelayRotationThresholdMS: Double = ObstacleBridgeOverlayLayerTransportAdapter.defaultTransportDelayRotationThresholdMS" in runtime
    assert "transportDelayRotationGrace: TimeInterval = ObstacleBridgeOverlayLayerTransportAdapter.defaultTransportDelayRotationGrace" in runtime
    assert "enforceAuthenticatedTransportReadiness(transportConnected: transportConnected)" in runtime
    assert "private func enforceAuthenticatedTransportReadiness(transportConnected: Bool)" in runtime
    assert "secureLinkAdapter?.statusSnapshot().authenticated == true" in runtime


def test_peer_address_protocol_source_exists_and_is_below_secure_link() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgePeerAddressProtocolRuntime.swift").read_text(encoding="utf-8")
    adapter = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayLayerTransportAdapter.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgePeerAddressProtocolRuntime" in runtime
    assert "handleTransportConnected()" in runtime
    assert "observedPeerPort: Int? = nil" in runtime
    assert "private(set) var observedPublicPort: Int?" in runtime
    assert "private static func encodePort(_ port: Int) -> Data" in runtime
    assert "private static func ipv4Bytes(_ host: String) -> Data?" in runtime
    assert "private static func ipv6Bytes(_ host: String) -> Data?" in runtime
    assert "private static func ipv6Text(_ bytes: Data) -> String?" in runtime
    assert "ipv6.prefix(10).allSatisfy({ $0 == 0 })" in runtime
    assert "return (4, Data(ipv6.suffix(4)))" in runtime
    assert "peerAddressRuntime?.handleTransportConnected()" in adapter
    assert "peerAddressRuntime.handleInboundFrame(" in adapter


def test_udp_overlay_codec_source_exists() -> None:
    codec = (CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayCodec.swift").read_text(encoding="utf-8")

    assert "struct ObstacleBridgeUdpOverlayCodec" in codec
    assert "buildProtocolFrame(" in codec
    assert "parseProtocolFrame(" in codec
    assert "buildControlFrame(" in codec
    assert "parseControlFrame(" in codec
    assert "ObstacleBridgeMyUDPCodec.encodeControl(" in codec
    assert "ObstacleBridgeMyUDPCodec.decodeControl(" in codec
    assert "ObstacleBridgeMyUDPCodec.encodeDataBatchPayload(" in codec
    assert "ObstacleBridgeMyUDPCodec.decodeDataBatchPayload(" in codec
    assert "ObstacleBridgeMyUDPCodec.encodeWire(" in codec
    assert "ObstacleBridgeMyUDPCodec.decodeWire(" in codec
    assert "batchHeaderSize = ObstacleBridgeMyUDPCodec.batchHeaderSize" in codec
    assert "batchRecordLengthSize = ObstacleBridgeMyUDPCodec.batchRecordLengthSize" in codec
    assert "chunkHeaderSize = ObstacleBridgeMyUDPCodec.chunkHeaderSize" in codec
    assert "maxBatchPayloadBytes = ObstacleBridgeMyUDPCodec.maximumBatchPayloadSize" in codec

    assert "encodeStreamRecord(" in codec
    assert "encodeDataBatch(" in codec
    assert "decodeDataBatch(" in codec
    assert "buildDataFrame(" not in codec
    assert "parseDataFrame(" not in codec
    assert "struct DataPacket" not in codec


def test_secure_link_frame_codec_source_delegates_to_core() -> None:
    secure_link = (CORE_SWIFT_DIR / "ObstacleBridgeSecureLinkPskCodec.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeSecureLinkFrameCodec.header(" in secure_link
    assert "ObstacleBridgeSecureLinkFrameCodec.encode(" in secure_link
    assert "ObstacleBridgeSecureLinkFrameCodec.decode(" in secure_link


def test_udp_overlay_peer_rotation_rebuilds_the_native_socket() -> None:
    owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    assert "ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(" in owner

    assert "private func rebuildSocketForPeerRotation(installReceiveSource: Bool = true) -> Bool" in owner
    assert "Darwin.close(socketFD)" in owner
    assert "installReadSource()" in owner
    assert "udp_overlay_socket_rebuilt" in owner
    assert "guard rebuildSocketForPeerRotation(installReceiveSource: false) else" in owner
    # A peer that completed its initial handshake must still rotate after a
    # later receive outage; anchoring only at selection time permanently
    # suppresses that recovery path.
    assert "let idleAnchorNS = max(currentPeerSelectedAtNS, lastInboundDatagramNS)" in owner
    assert "nowNS - idleAnchorNS < peerIdleTimeoutNS" in owner
    assert "overlayLayerTransportAdapter.handleTransportDisconnected()" in owner
    assert "Core owns candidate rotation for the shared Apple runtime" in owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_macos_shared_udp_retry_policy_remains_nonterminal" in owner
    assert "candidatesUsableOnCurrentNetwork" in owner
    assert 'snapshot["tun_mux_frame_counters"] = tunMuxFrameCounters' in owner
    assert 'snapshot["shared_tun"] = tunRuntime?.sharedTunRuntimeSnapshot() ?? [:]' in owner
    assert 'tunMuxFrameCounters["data_delivered", default: 0] += 1' in owner
    assert 'tunMuxFrameCounters["data_dropped", default: 0] += 1' in owner
    assert 'tunMuxFrameCounters["data_counter_discontinuity", default: 0] += 1' in owner
    assert '"udp_overlay_tun_data_counter_discontinuity"' in owner


def test_shared_tun_counter_discontinuity_is_diagnostic_not_delivery_gate() -> None:
    tun_runtime = (CORE_SWIFT_DIR / "ObstacleBridgeChannelMuxTunRuntime.swift").read_text(encoding="utf-8")
    overlay_core = (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")

    assert "catch ObstacleBridgeChannelMuxSessionError.invalidCounter" in tun_runtime
    assert "var counterDiscontinuity = false" in tun_runtime
    assert "counterDiscontinuity = true" in tun_runtime
    assert "guard isBound, body.count <= mtu" in tun_runtime
    assert "onInboundCounterDiscontinuity" in overlay_core
    assert "if snapshot.counterDiscontinuity" in overlay_core


def test_udp_overlay_session_codec_has_no_compatibility_fixture() -> None:
    assert not (ROOT / "tests" / "fixtures" / "ObstacleBridgeUdpOverlaySessionCodec.swift").exists()
    assert not (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlaySessionCodec.swift").exists()


def test_udp_overlay_peer_runtime_source_exists() -> None:
    runtime = (CORE_SWIFT_DIR / "ObstacleBridgeUdpOverlayPeerRuntime.swift").read_text(encoding="utf-8")

    assert "final class ObstacleBridgeUdpOverlayPeerRuntime" in runtime
    assert "private let peerEngine: ObstacleBridgeMyUDPPeerEngine" in runtime
    assert "heartbeat: .init(" in runtime
    assert "lastSentLastInOrder: UInt16(exactly: lastSentLastInOrder) ?? 0" in runtime
    assert "peerEngine.receiveWire(" in runtime
    assert "private let receiverEngine" not in runtime
    assert "ObstacleBridgeUdpOverlaySessionCodec" not in runtime
    assert "ObstacleBridgeMyUDPConfirmationMetricsPolicy" not in runtime
    assert "recordTransmitDelaySample(" not in runtime
    assert "tallyConfirmedCounter(" not in runtime
    assert "struct InboundControlSnapshot" in runtime
    assert "struct InboundIdleSnapshot" in runtime
    assert "struct InboundDataSnapshot" in runtime
    assert "struct ControlTimerSnapshot" in runtime
    assert "private var sendMeta" not in runtime
    assert "private var sendTXNS" not in runtime
    assert "private var sendBuffer" not in runtime
    assert "waitQueue" not in runtime
    assert "waitQueueStartNS" not in runtime
    assert "struct RetransmitTimerSnapshot" in runtime
    assert "struct OutboundDataSnapshot" in runtime
    assert "struct OutboundControlSnapshot" in runtime
    assert "handleInboundControlPacket(" in runtime
    assert "handleControlTimerTick(" in runtime
    assert "handleRetransmitTimerTick(" in runtime
    assert "handleInboundIdleFrame(" in runtime
    assert "handleInboundDataFrame(" in runtime
    assert "sendApplicationPayload(" in runtime
    assert "enqueueApplicationPayload(" in runtime
    assert "flushSendQueue(" in runtime
    assert "buildOutboundControl(" in runtime
    assert "updateControlTracking(" in runtime
    assert '"frames_to_securelink": framesToSecureLink' in runtime
    assert '"frames_from_securelink": framesFromSecureLink' in runtime
    assert "recordSecureLinkBoundaryFrame(direction:" in runtime
    assert "noteControlSent(" in runtime


def test_ios_packaging_config_includes_native_bridge_and_local_webadmin_ats() -> None:
    pyproject = tomllib.loads((ROOT / "ios" / "pyproject.toml").read_text(encoding="utf-8"))

    app_sources = pyproject["tool"]["briefcase"]["app"]["obstacle_bridge_ios"]["sources"]
    app_requires = pyproject["tool"]["briefcase"]["app"]["obstacle_bridge_ios"]["requires"]
    ios_info = pyproject["tool"]["briefcase"]["app"]["obstacle_bridge_ios"]["iOS"]["info"]

    assert "../admin_web" in app_sources
    assert "rubicon-objc>=0.5.3" in app_requires
    assert ios_info["NSAppTransportSecurity"] == {"NSAllowsLocalNetworking": True}


def test_ipserver_extension_sources_are_swift_only() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    entitlements = (IPSERVER_NATIVE_DIR / "IPServer.entitlements").read_text(encoding="utf-8")
    info_plist = (IPSERVER_NATIVE_DIR / "Info.plist").read_text(encoding="utf-8")
    shim = (ROOT / "ios" / "src" / "obstacle_bridge_ios" / "ipserver_extension.py").read_text(encoding="utf-8")
    shim_runtime = (ROOT / "ios" / "src" / "obstacle_bridge_ios" / "ipserver_runtime.py").read_text(encoding="utf-8")
    config_support = (CORE_SWIFT_DIR / "ObstacleBridgeAdminConfigSupport.swift").read_text(encoding="utf-8")

    assert "NEPacketTunnelProvider" in provider
    assert "@objc(PacketTunnelProvider)" in provider
    assert "class PacketTunnelProvider: NEPacketTunnelProvider" in provider
    assert "handleAppMessage" in provider
    assert "recordNativeEvent" in provider
    assert "stopTunnel_entered" in provider
    assert "ObstacleBridgeRuntimeConfig.flatten" in provider
    assert "ObstacleBridgeOverlayBootstrapSettings" in provider
    assert "ObstacleBridgeCompressLayerRuntime" in provider
    assert "ObstacleBridgeSecureLinkPskRuntime" in provider
    assert "diagnosticSink: { [weak self] level, event, fields in" in provider
    assert "recordNativeRuntimeDiagnostic(level: level, event: event, fields: fields)" in provider
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics" in provider
    assert "ObstacleBridgePeerAddressProtocolRuntime" in provider
    assert "ObstacleBridgeWebSocketOverlayRuntime" in provider
    assert "ObstacleBridgeTcpOverlayRuntime" in provider
    assert "shared_overlay_runtime_prepared" in provider
    assert "shared_overlay_bootstrap_state" in provider
    assert "adminOnboardingConnectionProfiles()" in provider
    assert "adminOnboardingInviteGenerate(request:" in provider
    assert "adminOnboardingInvitePreview(request:" in provider
    assert "if let payload = loadSharedRuntimeConfigJSON()" in provider
    assert "invite_token" in config_support
    assert "ObstacleBridgePythonBridge" not in provider
    assert not (IPSERVER_NATIVE_DIR / "ObstacleBridgePythonBridge.m").exists()
    assert not (IPSERVER_NATIVE_DIR / "ObstacleBridgePythonBridge.h").exists()
    assert not (IPSERVER_NATIVE_DIR / "IPServer-Bridging-Header.h").exists()
    assert "Python-side stand-in for the iOS packet-tunnel extension used in E2E tests." in shim
    assert "ObstacleBridgeClient" in shim
    assert "handle_message" in shim
    assert "Minimal Python runtime shim used by iOS extension-style integration tests." in shim_runtime
    assert "LAST_PROVIDER_CONFIGURATION" in shim_runtime
    assert "com.apple.security.application-groups" in entitlements
    assert "com.apple.networkextension.packet-tunnel" in info_plist


def test_app_tunnel_control_manages_ipserver_profile_without_blocking_main_thread() -> None:
    control = (IOS_SWIFT_DIR / "ObstacleBridgeTunnelControl.swift").read_text(encoding="utf-8")
    macos_tun = (SHARED_NATIVE_DIR / "ObstacleBridgeMacOSTunAdapter.swift").read_text(encoding="utf-8")
    ios_app = (ROOT / "ios" / "src" / "obstacle_bridge_ios" / "app.py").read_text(encoding="utf-8")

    assert "ObstacleBridgeTunnelControl" in control
    assert "ObstacleBridgeWebAdminServer" in control
    assert "admin_api_request" in control
    assert "NETunnelProviderManager.loadAllFromPreferences" in control
    assert "queue.async" in control
    assert "prepareIPServerTunnel" in control
    assert "startIPServerTunnel" in control
    assert "stopIPServerTunnel" in control
    assert "enableIPServerTunRouting" in control
    assert "suspendIPServerTunRouting" in control
    assert "tunRoutingStatus" in control
    assert '"/api/tun-routing/control"' in control
    assert '"/api/tun-routing/status"' in control
    assert "iOS displays the extension's Admin API directly; no foreground proxy." in control
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")
    assert "tunnelInflowAllowed()" in provider
    assert "packet_pump_dropped_before_overlay_ready" in provider
    assert "swift_simple_udp_packetflow_dropped_before_overlay_ready" in provider
    assert "TUN verification waits for the connected overlay state." in provider
    assert "TUN verification is suspended while local TUN throttling is active." not in provider
    assert "shouldDropTunDataBeforeCounterAllocation(" in (CORE_SWIFT_DIR / "ObstacleBridgeOverlayChannelCore.swift").read_text(encoding="utf-8")
    assert "prepare_runtime()" in ios_app
    assert "Network extension active" in ios_app
    assert "Network tunneling active" not in ios_app
    assert "_refresh_native_controls_until_settled" in ios_app
    assert "extension_state = _extension_state(extension)" in ios_app
    assert "_monitor_extension_state" in ios_app
    assert "await asyncio.sleep(5.0)" in ios_app
    assert "_start_extension_state_monitor()" in ios_app
    assert "_refresh_webadmin(force=True)" in ios_app
    assert 'MainWindow(title="")' in ios_app
    assert 'background_color="#15233b"' in ios_app
    assert "_set_operational_surface" in ios_app
    assert "Turn on Network Extension" in ios_app
    assert 'font_size=14, color="#e6edf7"' in ios_app
    assert "OFFLINE" in ios_app
    assert "_resolve_toga_switch_class" in ios_app
    assert "start_runtime if enabled else stop_runtime" in ios_app
    assert 'return _TogaObstacleBridgeApp("ObstacleBridge", "com.obstaclebridge")' in ios_app
    assert "harvestSharedLogs" in control
    assert "runtimeExecutionMode()" in control
    assert "ObstacleBridgeRuntimeConfig.runtimeExecutionMode" in control
    assert "loadSharedRuntimeConfigJSON()" in control
    assert "startSwiftHostRunner()" in control
    assert "prepareSwiftHostRunner()" in control
    assert "refreshSwiftHostRunnerStatus()" in control
    assert "waitForPrivilegedHostRunnerSnapshot" in control
    assert "terminatePrivilegedHostRunnerProcesses" in control
    assert '"swift_host_runner"' in control
    assert "shared_logs_harvested" in control
    assert "syncConfigurationFileInternal" in control
    assert "shared_semantically_newer" in control
    assert "isSemanticallyConfiguredConfig" in control
    assert "if !overlayPeerConfigured(payload: flattenedPayload)" in control
    assert "includedRoutes: []" in control
    assert "includedRoutes6: []" in control
    assert "config_sync_completed" in control
    assert "config_sync_before_prepare" in control
    assert 'app-documents-root.json' in control
    assert 'ObstacleBridge.cfg' in control
    assert "profile_prepared" in control
    assert "startVPNTunnel" in control
    assert "sendProviderMessage" in control
    assert "requestProviderSnapshot" in control
    assert "requestProviderMessage" in control
    assert "stopVPNTunnel" in control
    assert 'path == "/api/ios/vpn/status"' in control
    assert 'path == "/api/ios/vpn/control"' in control
    assert "private func appProxyStatusPayload(_ payload: [String: Any]) -> [String: Any]" in control
    assert 'adminUI["platform"] = "ios"' in control
    assert "scheduleAdminTunnelReload" in control
    assert "restart_after_save" in control
    assert "selectCanonicalManager" in control
    assert "removeFromPreferences" in control
    assert "duplicate_cleanup_stop_requested" in control
    assert "preferences_reused" in control
    assert "desiredLocalizedDescription()" in control
    assert "ObstacleBridgeGeneratedBuildStamp.providerBuildTimestampUTC" in control
    assert "legacyLocalizedDescription" not in control
    assert "applyIdentity(" in control
    assert "tunnelProtocol.providerBundleIdentifier = providerBundleIdentifier" in control
    assert '"provider_configuration_mode": "config_derived_profile_persistence"' in control
    assert "needsConfigurationRepair" in control
    assert "desiredManagers" in control
    assert "let desiredManagers = managers.filter { hasCurrentProviderConfiguration($0) }" in control
    assert "let duplicates = managers.filter { $0 !== canonical }" in control
    assert "overlayPeerConfigured(payload:" in control
    assert "includedRoutes: []" in control
    assert "includedRoutes6: []" in control
    assert "configuration_version" in control
    assert "provider_configuration_version" in control
    assert "localized_description" in control
    assert "protocol_server_address" in control
    assert "protocol_username" in control
    assert "restoreProtocolIdentityIfNeeded" in control
    assert "protocol_identity_repaired" in control
    assert "provider_snapshot_received" in control
    assert "provider_message_received" in control
    assert "provider_response" in control
    assert 'let runtimeConfig = ObstacleBridgeTunnelControl.loadRuntimeConfigJSON()' in control
    assert 'payload["runtime_config"] = runtimeConfig' in control
    assert "applyingRemoteAdminDefaultsToGroupedPayload" in control
    assert "admin_web_remote_publish" in control
    assert 'channelMux["remote_servers"] = remoteServers' in control
    assert "runtimeConfigForProviderConfiguration(" not in control
    assert "swiftUDPRuntimeConfig(payload: payload)" not in control
    assert "tunnelProtocol.username" in control
    assert "tunnelProtocol.username = nil" in control
    assert "manager.localizedDescription = desiredLocalizedDescription()" in control
    assert 'tunnelProtocol.serverAddress = derived.tunnelAddress' in control
    assert "tunnelProtocol.providerConfiguration = derived.providerConfiguration" in control
    assert 'defaultTunnelAddress6 = "fd20:106::1"' in control
    assert "TUN_ADDR6" not in control
    assert "PEER_ADDR6" not in control
    assert "TUN_SUBNET6" not in control
    assert "ObstacleBridgeRuntimeConfig.tunnelRoutingOverride" in control
    assert "let routingOverride = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: payload)" in control
    assert "derivedLocalTunnelSettings(" not in control
    assert "derivedRemoteTunnelSettings(" not in control
    assert "findLocalIOSTunnelService" not in control
    assert "findRemoteTunnelServiceTargetingIOS" not in control
    assert "applyNetworkOverride(" not in control
    assert "loadRuntimeConfigJSON" in control
    assert "ios-native-tunnel-control.jsonl" in control
    assert 'tunRouting["enable_tcpmss"] = false' in control
    assert 'tunRouting["enable_tun_tcpdump"] = false' in control
    assert 'tunRouting["tun_tcpdump_pcap_path"] = ""' in control
    assert "DispatchSemaphore" in control
    assert "timed out loading VPN preferences" not in control

    host_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert "private func requestRestart()" in host_runner
    assert "private func requestReconnect()" in host_runner
    assert "private func reloadRuntimeStateForControlAction()" in host_runner
    assert '"restart_supported": true' in host_runner
    assert '"restart_mode": "immediate"' in host_runner
    assert '"restart_embedded": true' in host_runner
    assert '"reconnect_supported": true' in host_runner
    assert "ObstacleBridgeAdminSnapshotSupport.selectedProtocolStats(" in host_runner
    assert 'ObstacleBridgeAdminSnapshotSupport.peerMetric(\n                "rtt_est_ms"' in host_runner
    assert '"confirmed_total": myudpProtocolStats["confirmed_total"] ?? 0' in host_runner
    assert "let tunService = ownServerSpecs.first { $0.listenProtocol == \"tun\" && $0.targetProtocol == \"tun\" }" in host_runner
    assert "tunIfname: tunService?.listenBind" in host_runner
    assert "tunPacketSink: { [weak self] packet in" in host_runner
    assert "ensureSharedMacOSTunAdapter(for: tunService)" in host_runner
    assert "deliverLocalTunPacketToActiveOverlay" in host_runner
    assert "deliverRemoteTunPacketToLocalAdapter" in host_runner
    assert '"tun": tunRows' in host_runner
    assert 'tunRouting["tun_control"] = tunControlSnapshot(for: tunHelper, routing: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: runtimeConfig))' in host_runner
    assert 'payload["tun_control"] = tunControlSnapshot(for: tunHelper, routing: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: runtimeConfig))' in host_runner
    assert 'routing: ObstacleBridgeTunnelRoutingOverride?' in host_runner
    assert 'let startupEnabled = routing?.enabledOnStartup ?? true' in host_runner
    assert 'env["INCLUDED_ROUTES"] = startupEnabled ? includedRoutes.joined(separator: ",") : ""' in host_runner
    assert 'env["INCLUDED_ROUTES6"] = startupEnabled ? includedRoutes6.joined(separator: ",") : ""' in host_runner
    assert "final class ObstacleBridgeMacOSTunAdapter" in macos_tun
    assert "packet(fromUTUNFrame:" in macos_tun
    assert "utunFrame(for:" in macos_tun


def test_ios_packet_tunnel_provider_owns_restart_without_app_process() -> None:
    provider = (IOS_SWIFT_DIR / "PacketTunnelProvider.swift").read_text(encoding="utf-8")

    assert "private var runtimeReloadInProgress = false" in provider
    assert "private func stopEmbeddedRuntimeForReload()" in provider
    assert "private func scheduleEmbeddedRuntimeReload(action: String)" in provider
    assert 'recordNativeEvent("embedded_runtime_reload_requested"' in provider
    assert 'recordNativeEvent("embedded_runtime_reload_completed"' in provider
    assert 'self.startTunnel(options: nil)' in provider
    assert 'scheduleEmbeddedRuntimeReload(action: "restart")' in provider
    assert 'scheduleEmbeddedRuntimeReload(action: "reconnect")' in provider
    assert 'swiftSimpleUDPPeerBridge?.requestTransportReconnect()' in provider
    assert '"reconnect_mode": "transport_epoch"' in provider
    assert 'scheduleEmbeddedRuntimeReload(action: "restart_after_save")' in provider
    assert '"restart_embedded": true' in provider
    udp_owner = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")
    udp_reconnect_function = udp_owner.index("    func requestTransportReconnect()")
    udp_reconnect = udp_owner[
        udp_owner.rfind("    // OBSTACLEBRIDGE-CONCURRENCY:", 0, udp_reconnect_function) : udp_owner.index("    func transportSnapshot()")
    ]
    assert "let protocolStats = overlayRuntime.protocolStatsSnapshot()" in udp_owner
    assert 'snapshot["protocol_stats"] = protocolStats' in udp_owner
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_owns_restart_without_app_process" in udp_reconnect
    assert "withOwnerQueue" in udp_reconnect
    assert "adapter.requestSecureLinkRekey()" in udp_reconnect
    assert "adapter.refreshAuthenticatedEpoch()" in udp_reconnect


def test_native_ios_tun_connector_schema_is_shared_with_macos_host_runner() -> None:
    runtime = (SHARED_NATIVE_DIR / "ObstacleBridgeRuntimeConfig.swift").read_text(encoding="utf-8")
    policy = (CORE_SWIFT_DIR / "ObstacleBridgeRuntimeConfigPolicy.swift").read_text(encoding="utf-8")
    macos_runner = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeRuntimeConfigPolicy.configSchemaSnapshot()" in runtime
    assert '"iOS_TUN_connector": [' in policy
    for key in (
        "packetflow_connector", "bind_host", "bind_port", "peer_host", "peer_port", "ifname", "mtu",
        "packetflow_pcap_enabled", "packetflow_pcap_max_bytes", "packetflow_pcap_retention_files",
    ):
        assert f'schemaItem(key: "{key}"' in policy
    assert "ObstacleBridgeRuntimeConfig.configSchemaSnapshot()" in macos_runner
    assert "_ = try controlServer.startAndWait(timeout: 5)" in macos_runner


def test_overlay_connection_drivers_keep_callbacks_on_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeOverlayConnectionSupport.swift").read_text(encoding="utf-8")

    assert source.count("OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_overlay_connection_drivers_keep_callbacks_on_owner_queue") == 2
    assert "final class ObstacleBridgeUDPServerConnectionDriver: @unchecked Sendable" in source
    assert "final class ObstacleBridgeUDPClientConnectionDriver: @unchecked Sendable" in source
    assert "guard let driver = self else { return }" in source
    assert "driver.queue.async" in source


def test_native_proxy_connections_keep_callbacks_on_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeNativeProxyConnections.swift").read_text(encoding="utf-8")

    assert source.count("OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_native_proxy_connections_keep_callbacks_on_owner_queue") == 3
    assert "final class ObstacleBridgeTCPProxyConnection: @unchecked Sendable" in source
    assert "final class ObstacleBridgeUDPProxyConnection: @unchecked Sendable" in source
    assert "localConnection.start(queue: queue)" in source
    assert "remoteConnection.start(queue: queue)" in source
    assert "final class ObstacleBridgeBoundedConnectionDataSender: @unchecked Sendable" in source
    assert "private struct PendingWrite: @unchecked Sendable" in source
    assert "maximumItems: Int = 128, maximumBytes: Int = 2 * 1_024 * 1_024" in source
    assert "private lazy var localSender = ObstacleBridgeBoundedConnectionDataSender" in source
    assert "private lazy var remoteSender = ObstacleBridgeBoundedConnectionDataSender" in source
    assert source.count("private var lastRXActivityNS: UInt64 = 0") == 2
    assert source.count("private var lastTXActivityNS: UInt64 = 0") == 2
    assert source.count("rxIdleSeconds: idleSeconds(since: lastRXActivityNS)") == 2
    assert source.count("txIdleSeconds: idleSeconds(since: lastTXActivityNS)") == 2


def test_web_admin_server_callbacks_keep_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeWebAdminServer.swift").read_text(encoding="utf-8")

    assert source.count("OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_web_admin_server_callbacks_keep_owner_queue") == 3
    assert "final class ObstacleBridgeWebAdminServer: @unchecked Sendable" in source
    assert "private final class LiveSession: @unchecked Sendable" in source
    assert "private actor HTTPRequestReceiveState" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: actor; test=test_web_admin_server_callbacks_keep_owner_queue" in source
    assert "listener.start(queue: queue)" in source
    assert "private var outboundSendInFlight = false" in source
    assert "private let pendingOutboundFrames = ObstacleBridgeBoundedKeyedDataStore<String>" in source
    assert "guard !outboundSendInFlight else" in source
    assert "pendingOutboundFrames.replace(frame, for: coalescingKey)" in source
    assert "self.submitOutboundFrame(next)" in source
    assert "private func shouldBuildLiveFrame(coalescingKey: String) -> Bool" in source
    assert "guard shouldBuildLiveFrame(coalescingKey: coalescingKey) else" in source
    assert "self.stop()" in source


def test_tun_helper_xpc_reachability_state_is_synchronous_and_owned() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeTunHelperReachabilityState: @unchecked Sendable" in source
    assert "private static let reachabilityState = ObstacleBridgeTunHelperReachabilityState()" in source
    assert "return reachabilityState.snapshot()" in source
    assert "reachabilityState.replace(with: result)" in source


def test_tun_helper_xpc_request_state_completes_once() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTunHelperXPCTransport.swift").read_text(encoding="utf-8")

    assert source.count("OBSTACLEBRIDGE-CONCURRENCY: lock; test=test_tun_helper_xpc_request_state_completes_once") == 2
    assert "ObstacleBridgeTunHelperPingRequestState: @unchecked Sendable" in source
    assert "ObstacleBridgeTunHelperCommandRequestState: @unchecked Sendable" in source
    assert "guard !completed else { return nil }" in source
    assert "completion?(result)" in source
    assert "requestState.finish" in source


def test_tcp_overlay_owner_serializes_public_and_network_callbacks() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeTcpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeTcpOverlayTransportOwner: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_tcp_overlay_owner_serializes_public_and_network_callbacks" in source
    assert "withOwnerQueue { startOnOwnerQueue() }" in source
    assert "withOwnerQueue { stopOnOwnerQueue() }" in source
    assert "withOwnerQueue { sendLocalTunPacketOnOwnerQueue(packet) }" in source
    assert "acceptLocalTCPConnectionOnOwnerQueue(" in source
    assert "acceptLocalUDPConnectionOnOwnerQueue(" in source
    assert "owner.queue.async" in source


def test_websocket_overlay_owner_serializes_public_and_delegate_callbacks() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeWebSocketOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "URLSessionTaskDelegate, @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_websocket_overlay_owner_serializes_public_and_delegate_callbacks" in source
    assert "withOwnerQueue { startOnOwnerQueue() }" in source
    assert "withOwnerQueue { stopOnOwnerQueue() }" in source
    assert "withOwnerQueue { sendLocalTunPacketOnOwnerQueue(packet) }" in source
    assert "acceptLocalTCPConnectionOnOwnerQueue(" in source
    assert "acceptLocalUDPConnectionOnOwnerQueue(" in source


def test_proxy_server_sessions_stay_on_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeProxyServer.swift").read_text(encoding="utf-8")

    assert source.count("OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_proxy_server_sessions_stay_on_owner_queue") == 3
    assert "ObstacleBridgeProxyServer: @unchecked Sendable" in source
    assert "ProxySession: @unchecked Sendable" in source
    assert "private func withOwnerQueue<T>" in source
    assert "return queue.sync(execute: body)" in source
    assert "inbound.start(queue: queue)" in source


def test_channel_mux_tcp_owner_keeps_network_callbacks_on_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeChannelMuxTCPTransportOwner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeChannelMuxTCPTransportOwner: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_channel_mux_tcp_owner_keeps_network_callbacks_on_owner_queue" in source
    assert "connection.start(queue: queue)" in source


def test_quic_overlay_owner_keeps_callbacks_on_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeQuicOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeQuicOverlayTransportOwner: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_quic_overlay_owner_keeps_callbacks_on_owner_queue" in source
    assert "connection.start(queue: queue)" in source


def test_udp_overlay_owner_keeps_callbacks_on_owner_queue() -> None:
    source = (SHARED_NATIVE_DIR / "ObstacleBridgeUdpOverlayTransportOwner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeUdpOverlayTransportOwner: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_owner_keeps_callbacks_on_owner_queue" in source
    assert "queue.setSpecific" in source


def test_tunnel_control_state_serializes_shared_references() -> None:
    source = (IOS_SWIFT_DIR / "ObstacleBridgeTunnelControl.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeTunnelControlState: @unchecked Sendable" in source
    assert "ObstacleBridgeTunnelControlResponseState: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: lock; test=test_tunnel_control_state_serializes_shared_references" in source
    assert "private static let state = ObstacleBridgeTunnelControlState()" in source
    assert "@preconcurrency import NetworkExtension" in source


def test_host_runner_telemetry_state_owns_timer_callbacks() -> None:
    source = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeHostRunnerTelemetryState: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: lock; test=test_host_runner_telemetry_state_owns_timer_callbacks" in source
    assert "timer.setEventHandler { [weak self] in self?.flush(startUpload: true) }" in source
    assert "private let telemetryState = ObstacleBridgeHostRunnerTelemetryState()" in source


def test_host_runner_admin_snapshot_state_owns_async_metrics_cache() -> None:
    source = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")

    assert "ObstacleBridgeHostRunnerAdminSnapshotState: @unchecked Sendable" in source
    assert "OBSTACLEBRIDGE-CONCURRENCY: lock; test=test_host_runner_admin_snapshot_state_owns_async_metrics_cache" in source
    assert "private let adminSnapshotState = ObstacleBridgeHostRunnerAdminSnapshotState()" in source
    assert "state.replaceRuntimeMetrics(snapshot)" in source


def test_host_runner_service_catalog_stays_on_service_queue() -> None:
    source = (MACOS_SWIFT_DIR / "ObstacleBridgeHostRunner.swift").read_text(encoding="utf-8")
    assert "OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_host_runner_service_catalog_stays_on_service_queue" in source
    assert "private func applyRemoteServiceCatalog" in source
    assert "withServiceStateQueue {" in source


def test_simulator_overlay_test_runtime_is_excluded_from_release_build():
    root = Path(__file__).resolve().parents[2]
    source = (root / 'swift/Sources/ObstacleBridgeiOS/ObstacleBridgeSimulatorOverlayTestRuntime.swift').read_text()
    assert '#if OB_IPSERVER_SWIFT_PROBE && targetEnvironment(simulator)' in source
    assert 'PacketTunnelProviderSwiftUDPBridgeProbe' in source
    assert 'ObstacleBridgeSimulatorPacketQueue' in source
    assert 'ObstacleBridgeProxyServer' in source
    assert 'simulatorTestOverlayAdapter' in source
    shared = (root / 'swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeAppleOverlayChannelAdapter.swift').read_text()
    assert 'ObstacleBridgeSecureLinkPskRuntime' in shared
    assert 'ObstacleBridgePeerAddressProtocolRuntime(clientMode: true)' in shared
    assert 'deliveryFenceEnabled: true' in shared
    provider = (root / 'swift/Sources/ObstacleBridgeiOS/PacketTunnelProvider.swift').read_text()
    assert 'test_simulator_packet_queue_preserves_boundaries_and_reports_overflow' in provider
    assert 'udpOverlayTransportOwner?.forceTransportDisconnectForProbe()' in provider
    assert 'overlayLayerTransportAdapter?.secureLinkStatusSnapshot() != nil' in provider
    assert 'OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_simulator_swift_tun_packet_overlay' in provider
    assert 'withState { stop() }' in provider
