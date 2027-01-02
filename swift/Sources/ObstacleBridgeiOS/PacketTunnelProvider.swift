import Foundation
import Network
@preconcurrency import NetworkExtension
import Darwin

#if OB_IPSERVER_SWIFT_SMOKE
private enum ObstacleBridgeGeneratedBuildStamp {
    static let providerBuildTimestampUTC = "unknown"
    static let providerBuildCommit = "unknown"
    static let providerBuildDirty = false
    static let providerBuildDiffSHA = ""
}
#endif

private enum PacketTunnelProviderOnboardingError: LocalizedError {
    case invalidArgument(String)

    var errorDescription: String? {
        switch self {
        case .invalidArgument(let message):
            return message
        }
    }
}

// OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
// NetworkExtension owns the lifecycle callback. This immutable cell transfers
// only its completion across that imported-framework boundary.
private final class PacketTunnelCompletion: @unchecked Sendable {
    private let handler: (Error?) -> Void

    init(_ handler: @escaping (Error?) -> Void) {
        self.handler = handler
    }

    func finish(_ error: Error?) {
        handler(error)
    }
}

// OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
// A routing update callback reads this immutable snapshot after the imported
// NetworkExtension completion re-enters the provider owner.
private final class PacketTunnelSettingsSnapshot: @unchecked Sendable {
    let value: [String: Any]

    init(_ value: [String: Any]) {
        self.value = value
    }
}

@objc(PacketTunnelProvider)
// OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
// NetworkExtension serializes provider lifecycle callbacks; private queues own
// the independently scheduled telemetry, snapshot, and health state.
class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_runtime_status_projects_shared_runtime_metrics
    static let defaultTunnelAddress = "192.168.106.1"
    static let defaultTunnelPrefix = 30
    static let defaultIncludedRoutes = ["0.0.0.0/0"]
    static let defaultExcludedRoutes = ["127.0.0.0/8"]
    static let defaultTunnelAddress6 = "fd20:106::1"
    static let defaultTunnelPrefix6 = 126
    static let defaultIncludedRoutes6 = ["::/0"]
    static let defaultExcludedRoutes6 = ["::1/128"]
    /// Native provider events are diagnostic-only.  Keep their file bounded so
    /// an on-demand Admin log request cannot turn a long-running tunnel into a
    /// large allocation or an unbounded App Group write.
    private static let nativeProviderLogMaximumBytes = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogMaximumBytes
    private static let nativeProviderLogBackupCount = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogBackupCount
    private static let nativeProviderLogTailMaximumBytes = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogTailMaximumBytes
    private static let nativeProviderLogTailReadBlockBytes = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogTailReadBlockBytes
    private static let nativeProviderLogMaximumPendingWrites = ObstacleBridgeRuntimeConfig.nativeProviderDiagnosticLogMaximumPendingWrites

    private static let packetTunnelDefaults = ObstacleBridgePacketTunnelDefaults(
        tunnelAddress: defaultTunnelAddress,
        tunnelPrefix: defaultTunnelPrefix,
        includedRoutes: defaultIncludedRoutes,
        excludedRoutes: defaultExcludedRoutes,
        tunnelAddress6: defaultTunnelAddress6,
        tunnelPrefix6: defaultTunnelPrefix6,
        includedRoutes6: defaultIncludedRoutes6,
        excludedRoutes6: defaultExcludedRoutes6,
    )
    private let errorDomain = "ObstacleBridge.IPServer"
    /// Device observations show Network Extension termination around this
    /// physical-footprint level. It is a risk threshold for WebAdmin, not an
    /// assertion about iOS's undocumented per-device memory budget.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_runtime_status_projects_shared_runtime_metrics
    private static let physicalFootprintTerminationRiskBytes: UInt64 = 50 * 1_024 * 1_024
    private var packetPumpRunning = false
    private var packetPumpDroppedBeforeOverlay = 0
    private var providerStateUpdateCount = 0
    private var heartbeatTickCount = 0
    private let nativeProviderLogQueue = DispatchQueue(
        label: "PacketTunnelProvider.NativeProviderLog",
        qos: .utility
    )
    private let nativeProviderLogPendingLock = NSLock()
    private var nativeProviderLogPendingWrites = 0
    private var nativeProviderManagedLog: ObstacleBridgeManagedLogFile?
    private let telemetryQueue = DispatchQueue(label: "PacketTunnelProvider.Telemetry")
    private var telemetryTimer: DispatchSourceTimer?
    private var telemetryEmitter: ObstacleBridgeTelemetryEmitter?
    private var telemetrySpool: ObstacleBridgeTelemetrySpool?
    private var telemetryUploader: ObstacleBridgeTelemetryMTLSUploader?
    private var runtimeMode = "unconfigured"
    private var swiftSimpleUDPPeerBridge: SwiftSimpleUDPPeerBridge?
    private var sharedOverlayBootstrapState: [String: Any] = [:]
    private var effectivePacketTunnelSettingsState: [String: Any] = [:]
    private var packetTunnelConfiguration: ObstacleBridgePacketTunnelConfiguration?
    private var tunRoutingEnabled = false
    private var sharedCompressLayerRuntime: ObstacleBridgeCompressLayerRuntime?
    private var sharedSecureLinkPskTransportAdapter: ObstacleBridgeSecureLinkPskTransportAdapter?
    private var sharedOverlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter?
    private var sharedWebSocketOverlayRuntime: ObstacleBridgeWebSocketOverlayRuntime?
    private var sharedTcpOverlayRuntime: ObstacleBridgeTcpOverlayRuntime?
    private var controlServer: ObstacleBridgeWebAdminServer?
    private var proxyServers: [String: ObstacleBridgeProxyServer] = [:]
    private var proxyProviderLastError = ""
    private var providerStartedAt = Date().timeIntervalSince1970
    private var runtimeReloadInProgress = false
    /// The cache publisher and an on-demand admin request can both calculate
    /// traffic rates, so serialize access to the rate-history state.
    private let peerTrafficRateLock = NSLock()
    private var peerTrafficRateState: (timestamp: TimeInterval, rxBytes: Int, txBytes: Int)?
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ipserver_packet_tunnel_provider_source_exists
    // Peer connection uptime belongs to the lower transport, not a
    // SecureLink generation. Rekeying intentionally changes the latter.
    private var transportConnectedSinceUnixTS: Int?
    private var secureLinkLastAuthenticatedUnixTS: Int?
    private var secureLinkLastSessionID: UInt64 = 0
    private let adminSnapshotRefreshQueue = DispatchQueue(label: "PacketTunnelProvider.AdminSnapshotRefresh", qos: .utility)
    private let adminSnapshotQueue = DispatchQueue(label: "PacketTunnelProvider.AdminSnapshot")
    private var adminSnapshotTimer: DispatchSourceTimer?
    private var cachedStatusSnapshot: [String: Any] = [:]
    private var cachedConnectionsSnapshot: [String: Any] = [:]
    private var cachedTunRoutingSnapshot: [String: Any] = [:]
    private var cachedPeersSnapshot: [[String: Any]] = []
    private var cachedMetaSnapshot: [String: Any] = [:]
    private var cachedRuntimeMetricsSnapshot: [String: Any] = [:]
    private let adminTunVerificationRefreshQueue = DispatchQueue(label: "PacketTunnelProvider.AdminTunVerificationRefresh", qos: .utility)
    private let adminTunVerificationQueue = DispatchQueue(label: "PacketTunnelProvider.AdminTunVerification")
    private var adminTunVerificationTimer: DispatchSourceTimer?
    private var adminTunVerificationRefreshInFlight = false
    private var cachedTunConnectivityVerification: [String: Any] = [:]
    private var cachedTunGlobalConnectivityVerification: [String: Any] = [:]
    private lazy var adminAuth = ObstacleBridgeAdminAuth(
        queueLabel: "PacketTunnelProvider.AdminAuth",
        authRequiredProvider: { [weak self] in
            self?.adminAuthRequired() ?? false
        },
        usernameProvider: { [weak self] in
            self?.adminAuthUsername() ?? ""
        },
        passwordProvider: { [weak self] in
            self?.adminAuthPassword() ?? ""
        },
        bearerTokenProvider: { [weak self] in
            self?.adminWebToken() ?? ""
        },
        cookieScopeProvider: { [weak self] in
            self?.adminSessionCookieScope() ?? ""
        }
    )
    private lazy var adminConfigChallengeStore = ObstacleBridgeAdminConfigChallenge(
        queueLabel: "PacketTunnelProvider.AdminConfigChallenge",
        usernameProvider: { [weak self] in
            self?.adminAuthUsername() ?? ""
        },
        passwordProvider: { [weak self] in
            self?.adminAuthPassword() ?? ""
        }
    )

    override init() {
        super.init()
        NSLog("ObstacleBridge IPServer init provider pid=%d", ProcessInfo.processInfo.processIdentifier)
    }

    deinit {
        NSLog("ObstacleBridge IPServer deinit provider pid=%d", ProcessInfo.processInfo.processIdentifier)
    }

    private func recordNativeEvent(_ event: String, fields: [String: Any] = [:]) {
        NSLog("ObstacleBridge IPServer event=%@ fields=%@", event, fields)
        writeNativeProviderLog(event, fields: fields)
    }

    /// Packet and heartbeat traces carry high-rate snapshots. They are useful
    /// only while diagnosing a ChannelMux data path, never as normal INFO
    /// operational logging.
    private func nativePacketDiagnosticsEnabled() -> Bool {
        ObstacleBridgeRuntimeConfig.nativeChannelMuxDiagnosticsEnabled(
            runtimeConfig: adminRuntimeConfigPayload() ?? [:]
        )
    }

    /// SecureLink observes every data frame. Keep warning evidence available,
    /// but do not even materialize debug/info diagnostic dictionaries unless
    /// the operator explicitly enables high-rate ChannelMux diagnostics.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
    private func nativeRuntimeDiagnosticEnabled(_ level: ObstacleBridgeRuntimeDiagnosticLevel) -> Bool {
        ObstacleBridgeRuntimeConfig.nativeRuntimeDiagnosticEnabled(
            levelName: level.name,
            runtimeConfig: adminRuntimeConfigPayload() ?? [:]
        )
    }

    private func recordNativeRuntimeDiagnostic(
        level: ObstacleBridgeRuntimeDiagnosticLevel,
        event: String,
        fields: [String: Any]
    ) {
        guard nativeRuntimeDiagnosticEnabled(level) else { return }
        recordNativeEvent(event, fields: fields.merging(["log_level": level.name]) { _, latest in latest })
    }

    private func providerStateURL() -> URL? {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared"
        ) else {
            return nil
        }
        let logDirectory = containerURL.appendingPathComponent("logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: logDirectory, withIntermediateDirectories: true)
        return logDirectory.appendingPathComponent("ipserver-native-provider-state.json")
    }

    private static func unsignedIntegerValue(_ value: Any?) -> UInt64? {
        if let value = value as? UInt64 { return value }
        if let value = value as? Int, value >= 0 { return UInt64(value) }
        if let value = value as? NSNumber { return value.uint64Value }
        return nil
    }

    private func updateProviderState(_ state: String, extraFields: [String: Any] = [:]) {
        guard let url = providerStateURL() else {
            return
        }
        providerStateUpdateCount += 1
        let bridgeSnapshot = swiftSimpleUDPPeerBridge?.snapshot() ?? [:]
        var payload: [String: Any] = [
            "pid": ProcessInfo.processInfo.processIdentifier,
            "timestamp": ISO8601DateFormatter().string(from: Date()),
            "state": state,
            "runtime_mode": runtimeMode,
            "packet_pump_running": adminPacketProcessingActive(bridgeSnapshot: bridgeSnapshot),
            "provider_state_update_count": providerStateUpdateCount,
            "system_uptime": ProcessInfo.processInfo.systemUptime,
            "physical_memory": ProcessInfo.processInfo.physicalMemory,
            "bridge_state": ObstacleBridgePacketFlowBridge.bridgeStateSnapshot(),
        ]
        if !bridgeSnapshot.isEmpty {
            payload["swift_udp_bridge_state"] = bridgeSnapshot
        }
        let proxySnapshot = proxyProviderSnapshot()
        if !proxySnapshot.isEmpty {
            payload["proxy_provider"] = proxySnapshot
        }
        if !sharedOverlayBootstrapState.isEmpty {
            payload["shared_overlay_bootstrap_state"] = sharedOverlayBootstrapState
        }
        if !effectivePacketTunnelSettingsState.isEmpty {
            payload["effective_tunnel_network_settings"] = effectivePacketTunnelSettingsState
        }
        let processMemory = Self.processMemorySnapshot()
        for (key, value) in processMemory {
            payload[key] = value
        }
        for (key, value) in extraFields {
            payload[key] = value
        }
        guard JSONSerialization.isValidJSONObject(payload),
              let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys, .prettyPrinted])
        else {
            return
        }
        try? data.write(to: url, options: [.atomic])
    }

    func recordPacketBridgeEvent(_ event: String, fields: [String: Any] = [:]) {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_m3_native_sources
        // Warning-level transport failures remain visible with ordinary UDP
        // session logging. Packet/ChannelMux tracing is still opt-in.
        guard nativePacketDiagnosticsEnabled() || fields["severity"] as? String == "warning" else { return }
        recordNativeEvent(event, fields: fields)
    }

    private func writeNativeProviderLog(_ event: String, fields: [String: Any] = [:]) {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared"
        ) else {
            return
        }
        // Claim a bounded slot before constructing JSON or Data.  This method
        // can be called from a packet callback, where allocating a discarded
        // log record for every packet would itself look like traffic-linked
        // memory growth.
        nativeProviderLogPendingLock.lock()
        guard nativeProviderLogPendingWrites < Self.nativeProviderLogMaximumPendingWrites else {
            nativeProviderLogPendingLock.unlock()
            return
        }
        nativeProviderLogPendingWrites += 1
        nativeProviderLogPendingLock.unlock()
        func releasePendingWriteSlot() {
            nativeProviderLogPendingLock.lock()
            nativeProviderLogPendingWrites -= 1
            nativeProviderLogPendingLock.unlock()
        }
        let logURL = containerURL
            .appendingPathComponent("logs", isDirectory: true)
            .appendingPathComponent("ipserver-native-provider.jsonl")
        var payload = fields
        payload["native_event"] = event
        payload["pid"] = ProcessInfo.processInfo.processIdentifier
        payload["timestamp"] = ISO8601DateFormatter().string(from: Date())
        guard JSONSerialization.isValidJSONObject(payload),
              let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
              let text = String(data: data, encoding: .utf8)
        else {
            releasePendingWriteSlot()
            return
        }
        let line = Data((text + "\n").utf8)
        nativeProviderLogQueue.async { [weak self] in
            guard let self else { return }
            defer {
                self.nativeProviderLogPendingLock.lock()
                self.nativeProviderLogPendingWrites -= 1
                self.nativeProviderLogPendingLock.unlock()
            }
            if let managedLog = self.nativeProviderManagedLog {
                managedLog.append(line)
            } else {
                self.appendNativeProviderLogLine(line, to: logURL)
            }
        }
    }

    /// Runs only on `nativeProviderLogQueue`.  Rotation happens before an
    /// append, so the current file never grows beyond one log line over the
    /// configured bound.
    private func appendNativeProviderLogLine(_ line: Data, to logURL: URL) {
        let fileManager = FileManager.default
        try? fileManager.createDirectory(at: logURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let currentSize = (try? logURL.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        if currentSize > 0, currentSize + line.count > Self.nativeProviderLogMaximumBytes {
            rotateNativeProviderLog(at: logURL, fileManager: fileManager)
        }
        if let handle = try? FileHandle(forWritingTo: logURL) {
            defer { try? handle.close() }
            handle.seekToEndOfFile()
            handle.write(line)
        } else {
            try? line.write(to: logURL, options: .atomic)
        }
    }

    /// Runs only on `nativeProviderLogQueue`.
    private func rotateNativeProviderLog(at logURL: URL, fileManager: FileManager) {
        guard fileManager.fileExists(atPath: logURL.path) else { return }
        for index in stride(from: Self.nativeProviderLogBackupCount, through: 1, by: -1) {
            let destination = logURL.appendingPathExtension("\(index)")
            try? fileManager.removeItem(at: destination)
            let source = index == 1 ? logURL : logURL.appendingPathExtension("\(index - 1)")
            if fileManager.fileExists(atPath: source.path) {
                try? fileManager.moveItem(at: source, to: destination)
            }
        }
    }

    private func configureNativeProviderManagedLog(providerConfiguration: [String: Any]?) {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared"
        ) else { return }
        let root = rawRuntimeConfigPayload(providerConfiguration: providerConfiguration) ?? [:]
        let logURL = containerURL
            .appendingPathComponent("logs", isDirectory: true)
            .appendingPathComponent("ipserver-native-provider.jsonl")
        let managedLog = ObstacleBridgeManagedLogFile(
            url: logURL,
            settings: .debugLogging(from: root)
        )
        nativeProviderLogQueue.sync { managedLog.prepareForStart() }
        nativeProviderManagedLog = managedLog
    }

    private var heartbeatTimer: DispatchSourceTimer?

    private var swiftUDPRuntimeActive: Bool {
        runtimeMode == "swift_udp"
    }

    private var nativeRuntimeActive: Bool {
        runtimeMode == "swift_simple_udp" || runtimeMode == "swift_udp"
    }

    private func startProxyProviderIfConfigured(providerConfiguration: [String: Any]?) throws {
        stopProxyProvider()
        let config = proxyProviderConfiguration(providerConfiguration: providerConfiguration)
        guard config.enabled else {
            proxyProviderLastError = ""
            return
        }

        var started: [String: ObstacleBridgeProxyServer] = [:]
        do {
            if config.httpEnabled {
                let server = try ObstacleBridgeProxyServer(
                    configuration: ObstacleBridgeProxyServer.Configuration(
                        bindHost: config.bindHost,
                        port: config.httpPort,
                        credentials: config.credentials,
                        allowHTTP: true,
                        allowSOCKS5: config.socks5Enabled && config.socks5Port == config.httpPort
                    )
                )
                server.start()
                started["http"] = server
            }
            if config.socks5Enabled && (!config.httpEnabled || config.socks5Port != config.httpPort) {
                let server = try ObstacleBridgeProxyServer(
                    configuration: ObstacleBridgeProxyServer.Configuration(
                        bindHost: config.bindHost,
                        port: config.socks5Port,
                        credentials: config.credentials,
                        allowHTTP: false,
                        allowSOCKS5: true
                    )
                )
                server.start()
                started["socks5"] = server
            }
        } catch {
            for server in started.values {
                server.stop()
            }
            proxyProviderLastError = error.localizedDescription
            throw error
        }
        proxyServers = started
        proxyProviderLastError = ""
        if !started.isEmpty {
            recordNativeEvent("proxy_provider_started", fields: proxyProviderSnapshot())
            updateProviderState("proxy_provider_started")
        }
    }

    private func stopProxyProvider() {
        guard !proxyServers.isEmpty else {
            return
        }
        for server in proxyServers.values {
            server.stop()
        }
        proxyServers.removeAll()
        recordNativeEvent("proxy_provider_stopped")
    }

    private func proxyProviderSnapshot() -> [String: Any] {
        let config = proxyProviderConfiguration(providerConfiguration: nil)
        var listeners: [String: Any] = [:]
        for key in proxyServers.keys.sorted() {
            if let server = proxyServers[key] {
                listeners[key] = server.snapshot()
            }
        }
        return [
            "enabled": !proxyServers.isEmpty,
            "configured": config.configuredPayload(),
            "listeners": listeners,
            "last_error": proxyProviderLastError,
        ]
    }

    private struct ProxyProviderConfig {
        let enabled: Bool
        let bindHost: String
        let httpPort: Int
        let socks5Port: Int
        let protocols: [String]
        let auth: [String: Any]
        let egress: [String: Any]
        let policy: [String: Any]
        let credentials: ObstacleBridgeProxyServer.Credentials?

        var httpEnabled: Bool {
            protocols.contains("http-connect") || protocols.contains("http")
        }

        var socks5Enabled: Bool {
            protocols.contains("socks5-connect") || protocols.contains("socks5")
        }

        func configuredPayload() -> [String: Any] {
            [
                "enabled": enabled,
                "bind": bindHost,
                "http_port": httpPort,
                "socks5_port": socks5Port,
                "protocols": protocols,
                "auth": auth,
                "egress": egress,
                "policy": policy,
            ]
        }
    }

    private func proxyProviderConfiguration(providerConfiguration: [String: Any]?) -> ProxyProviderConfig {
        let rawPayload = rawRuntimeConfigPayload(providerConfiguration: providerConfiguration) ?? [:]
        let flatPayload = runtimeConfigPayload(providerConfiguration: providerConfiguration) ?? [:]
        let section = rawPayload["proxy_provider"] as? [String: Any]
        let enabled = ObstacleBridgeRuntimeConfig.boolValue(from: section?["enabled"] ?? flatPayload["proxy_provider_enabled"]) ?? false
        let bindHost = ObstacleBridgeRuntimeConfig.stringValue(from: section?["bind"] ?? flatPayload["proxy_provider_bind"]) ?? "127.0.0.1"
        let httpPort = ObstacleBridgeRuntimeConfig.intValue(from: section?["http_port"] ?? flatPayload["proxy_provider_http_port"]) ?? 13881
        let socks5Port = ObstacleBridgeRuntimeConfig.intValue(from: section?["socks5_port"] ?? flatPayload["proxy_provider_socks5_port"]) ?? 13882
        let protocols = Self.proxyProviderProtocols(section?["protocols"] ?? flatPayload["proxy_provider_protocols"])
        let auth = (section?["auth"] ?? flatPayload["proxy_provider_auth"]) as? [String: Any] ?? [
            "mode": "none",
            "username": "",
            "token": "",
        ]
        let egress = (section?["egress"] ?? flatPayload["proxy_provider_egress"]) as? [String: Any] ?? [
            "mode": "system",
            "address_families": ["ipv4", "ipv6"],
        ]
        let policy = (section?["policy"] ?? flatPayload["proxy_provider_policy"]) as? [String: Any] ?? [
            "allow_private_destinations": false,
            "blocked_host_patterns": [],
        ]
        let authMode = (ObstacleBridgeRuntimeConfig.stringValue(from: auth["mode"] ?? flatPayload["proxy_provider_auth_mode"]) ?? "none").lowercased()
        let username = ObstacleBridgeRuntimeConfig.stringValue(from: auth["username"] ?? flatPayload["proxy_provider_username"]) ?? ""
        let password = ObstacleBridgeRuntimeConfig.stringValue(from: auth["token"] ?? auth["password"] ?? flatPayload["proxy_provider_token"] ?? flatPayload["proxy_provider_password"]) ?? ""
        let credentials: ObstacleBridgeProxyServer.Credentials?
        if authMode == "token" || authMode == "basic" || authMode == "password" {
            credentials = username.isEmpty || password.isEmpty ? nil : ObstacleBridgeProxyServer.Credentials(username: username, password: password)
        } else {
            credentials = nil
        }
        return ProxyProviderConfig(
            enabled: enabled,
            bindHost: bindHost,
            httpPort: httpPort,
            socks5Port: socks5Port,
            protocols: protocols,
            auth: auth,
            egress: egress,
            policy: policy,
            credentials: credentials
        )
    }

    private static func proxyProviderProtocols(_ value: Any?) -> [String] {
        let values: [String]
        if let array = value as? [Any] {
            values = array.compactMap { ObstacleBridgeRuntimeConfig.stringValue(from: $0)?.lowercased() }
        } else if let text = ObstacleBridgeRuntimeConfig.stringValue(from: value) {
            values = text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        } else {
            values = ["http-connect", "socks5-connect"]
        }
        let filtered = values.filter { !$0.isEmpty }
        return filtered.isEmpty ? ["http-connect", "socks5-connect"] : filtered
    }

    private func nativeAppMessageResponse(for payload: [String: Any]) throws -> [String: Any] {
        let command = String(describing: payload["command"] ?? "")
        switch command {
        case "", "snapshot":
            return [
                "ok": true,
                "started": true,
                "mode": runtimeMode,
                "status": adminStatusSnapshot(),
                "connections": adminConnectionsSnapshot(),
                "peers": adminPeersSnapshot(),
                "config": adminRuntimeConfigPayload() ?? [:],
                "proxy_provider": proxyProviderSnapshot(),
                "swift_udp_bridge_state": swiftSimpleUDPPeerBridge?.snapshot() ?? [:],
            ]
        case "stop":
            return [
                "ok": true,
                "stopped": true,
                "mode": runtimeMode,
            ]
        default:
            return [
                "ok": true,
                "mode": runtimeMode,
                "status": "provider alive",
                "command": command,
                "swift_udp_bridge_state": swiftSimpleUDPPeerBridge?.snapshot() ?? [:],
            ]
        }
    }

    private func startProviderHeartbeat() {
        heartbeatTimer?.cancel()
        heartbeatTickCount = 0

        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now(), repeating: 1.0)

        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.heartbeatTickCount += 1
            let shouldRecordHeartbeat: Bool
            let shouldUpdateState: Bool
            if self.swiftUDPRuntimeActive {
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
                shouldRecordHeartbeat = self.heartbeatTickCount <= 3 || (self.heartbeatTickCount % 5) == 0
                // Persisting a full provider snapshot is intentionally a
                // low-rate lifecycle/health operation.  It includes atomic
                // file writes and JSON encoding, so it must never track the
                // packet rate.
                shouldUpdateState = self.heartbeatTickCount <= 3 || (self.heartbeatTickCount % 30) == 0
            } else {
                shouldRecordHeartbeat = true
                shouldUpdateState = true
            }
            if shouldRecordHeartbeat, self.nativePacketDiagnosticsEnabled() {
                let processMemory = Self.processMemorySnapshot()
                let bridgeSnapshot = self.swiftSimpleUDPPeerBridge?.snapshot() ?? [:]
                var fields: [String: Any] = [
                    "uptime": ProcessInfo.processInfo.systemUptime,
                    "physical_memory": ProcessInfo.processInfo.physicalMemory,
                    "runtime_mode": self.runtimeMode,
                    "packet_pump_running": self.adminPacketProcessingActive(bridgeSnapshot: bridgeSnapshot),
                    "bridge_state": ObstacleBridgePacketFlowBridge.bridgeStateSnapshot(),
                ]
                if !bridgeSnapshot.isEmpty {
                    fields["swift_udp_bridge_state"] = bridgeSnapshot
                }
                for (key, value) in processMemory {
                    fields[key] = value
                }
                self.recordNativeEvent(
                    "provider_heartbeat",
                    fields: fields
                )
            }
            if shouldUpdateState {
                let processMemory = Self.processMemorySnapshot()
                self.enqueueTelemetryHealth(
                    counter: self.heartbeatTickCount,
                    bridgeSnapshot: ObstacleBridgePacketFlowBridge.bridgeStateSnapshot(),
                    processMemory: processMemory
                )
            }
            if shouldUpdateState {
                self.updateProviderState("heartbeat")
            }
        }

        heartbeatTimer = timer
        timer.resume()
    }


    public override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        runtimeMode = "unconfigured"
        swiftSimpleUDPPeerBridge = nil
        effectivePacketTunnelSettingsState = [:]
        packetTunnelConfiguration = nil
        tunRoutingEnabled = false
        providerStartedAt = Date().timeIntervalSince1970
        let providerConfiguration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        configureNativeProviderManagedLog(providerConfiguration: providerConfiguration)
        recordNativeEvent(
            "startTunnel_entered",
            fields: [
                "has_options": options != nil,
                "pid": ProcessInfo.processInfo.processIdentifier,
                "low_power_mode": ProcessInfo.processInfo.isLowPowerModeEnabled,
                "physical_memory": ProcessInfo.processInfo.physicalMemory,
                "system_uptime": ProcessInfo.processInfo.systemUptime,
            ]
        )
        updateProviderState("startTunnel_entered")
        do {
            let configuration = try ObstacleBridgePacketTunnelConfiguration(
                providerConfiguration,
                fallbackRuntimeConfig: loadSharedRuntimeConfigJSON(),
                defaults: Self.packetTunnelDefaults
            )
            packetTunnelConfiguration = configuration
            tunRoutingEnabled = configuration.enabledOnStartup
            let settingsPayload = Self.packetTunnelSettingsSnapshot(
                configuration,
                includeRoutes: tunRoutingEnabled
            )
            effectivePacketTunnelSettingsState = settingsPayload
            recordNativeEvent(
                "tunnel_network_settings_prepared",
                fields: settingsPayload
            )
            let settings = configuration.makeNetworkSettings(includeRoutes: tunRoutingEnabled)
            let completion = PacketTunnelCompletion(completionHandler)
            setTunnelNetworkSettings(settings) { [weak self] error in
                guard let self else { return }
                if let error {
                    self.recordNativeEvent(
                        "setTunnelNetworkSettings_failed",
                        fields: ["error": error.localizedDescription]
                    )
                    self.updateProviderState("setTunnelNetworkSettings_failed", extraFields: ["error": error.localizedDescription])
                    completion.finish(error)
                    return
                }
                self.recordNativeEvent(
                    "tunnel_network_settings_applied",
                    fields: self.effectivePacketTunnelSettingsState
                )
                let callbackProviderConfiguration = (self.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
                guard let callbackConfiguration = self.packetTunnelConfiguration else {
                    completion.finish(NSError(
                        domain: self.errorDomain,
                        code: 4,
                        userInfo: [NSLocalizedDescriptionKey: "Tunnel configuration was cleared before network settings completed"]
                    ))
                    return
                }
                do {
                    try self.startProxyProviderIfConfigured(providerConfiguration: callbackProviderConfiguration)
                } catch {
                    self.recordNativeEvent(
                        "startTunnel_proxy_provider_failed",
                        fields: ["error": error.localizedDescription]
                    )
                    self.updateProviderState(
                        "startTunnel_proxy_provider_failed",
                        extraFields: ["error": error.localizedDescription]
                    )
                    completion.finish(error)
                    return
                }
                self.prepareSharedOverlayBootstrap(providerConfiguration: callbackProviderConfiguration)
                self.startTelemetryIfConfigured(providerConfiguration: callbackProviderConfiguration)
                let connectorMode = self.packetflowConnectorMode(providerConfiguration: callbackProviderConfiguration) ?? ""
                guard let swiftSettings = self.swiftSimpleUDPPeerSettings(
                    providerConfiguration: callbackProviderConfiguration,
                    defaultMTU: callbackConfiguration.mtu
                ) else {
                    if connectorMode == "swift_udp" {
                        self.runtimeMode = "swift_udp"
                        do {
                            try self.startControlServer()
                        } catch {
                            self.recordNativeEvent(
                                "startTunnel_admin_web_failed",
                                fields: ["error": error.localizedDescription]
                            )
                            self.updateProviderState(
                                "startTunnel_admin_web_failed",
                                extraFields: ["error": error.localizedDescription]
                            )
                            self.enqueueTelemetryFailure(errorCode: "admin_web_start")
                            self.stopProxyProvider()
                            completion.finish(error)
                            return
                        }
                        self.startProviderHeartbeat()
                        self.recordNativeEvent(
                            "startTunnel_waiting_for_onboarding",
                            fields: ["mode": connectorMode]
                        )
                        self.updateProviderState(
                            "startTunnel_waiting_for_onboarding",
                            extraFields: ["mode": connectorMode]
                        )
                        completion.finish(nil)
                        return
                    }
                    let error = NSError(
                        domain: self.errorDomain,
                        code: 3,
                        userInfo: [NSLocalizedDescriptionKey: "IPServer requires packetflow_connector to be swift_udp or swift_simple_udp"]
                    )
                    self.recordNativeEvent(
                        "startTunnel_unsupported_runtime_mode",
                        fields: ["mode": connectorMode]
                    )
                    self.updateProviderState(
                        "startTunnel_unsupported_runtime_mode",
                        extraFields: ["mode": connectorMode]
                    )
                    self.enqueueTelemetryFailure(errorCode: "unsupported_runtime_mode")
                    self.stopProxyProvider()
                    completion.finish(error)
                    return
                }
                self.runtimeMode = swiftSettings.runtimeMode
                self.recordNativeEvent(
                    "packetflow_connector_mode_selected",
                    fields: ["mode": swiftSettings.runtimeMode]
                )
                self.updateProviderState(
                    "packetflow_connector_mode_selected",
                    extraFields: ["mode": swiftSettings.runtimeMode]
                )
                do {
                    let muxInstanceID = UInt64.random(in: 1...UInt64.max)
                    let muxConnectionSeq = UInt32.random(in: 1...UInt32.max)
                    let tcpServiceSpecs = self.localTCPServiceSpecs(providerConfiguration: callbackProviderConfiguration)
                    let udpServiceSpecs = self.localUDPServiceSpecs(providerConfiguration: callbackProviderConfiguration)
                    let startupMuxFrames = self.remoteServiceCatalogMuxFrames(
                        providerConfiguration: callbackProviderConfiguration,
                        instanceID: muxInstanceID,
                        connectionSeq: muxConnectionSeq
                    )
                    let bridge = try SwiftSimpleUDPPeerBridge(
                        provider: self,
                        settings: swiftSettings,
                        tunnelAddress: callbackConfiguration.tunnelAddress,
                        tunnelAddress6: callbackConfiguration.tunnelAddress6,
                        tcpServiceSpecs: tcpServiceSpecs,
                        udpServiceSpecs: udpServiceSpecs,
                        startupMuxFrames: startupMuxFrames,
                        muxInstanceID: muxInstanceID,
                        muxConnectionSeq: muxConnectionSeq,
                        overlayLayerTransportAdapter: self.sharedOverlayLayerTransportAdapter
                    )
                    self.swiftSimpleUDPPeerBridge = bridge
                    bridge.start()
                    do {
                        try self.startControlServer()
                    } catch {
                        self.recordNativeEvent(
                            "startTunnel_admin_web_failed",
                            fields: ["error": error.localizedDescription]
                        )
                        self.updateProviderState(
                            "startTunnel_admin_web_failed",
                            extraFields: ["error": error.localizedDescription]
                        )
                        self.enqueueTelemetryFailure(errorCode: "admin_web_start")
                        self.stopProxyProvider()
                        completion.finish(error)
                        return
                    }
                    self.recordNativeEvent(
                        swiftSettings.runtimeMode == "swift_udp"
                            ? "startTunnel_swift_udp_bridge_started"
                            : "startTunnel_completed_swift_simple_udp",
                        fields: [
                            "mode": swiftSettings.runtimeMode,
                            "peer_host": swiftSettings.peerHost,
                            "peer_port": swiftSettings.peerPort,
                            "bind_host": swiftSettings.bindHost,
                            "bind_port": swiftSettings.bindPort,
                            "mtu": swiftSettings.mtu,
                        ]
                    )
                    if swiftSettings.runtimeMode == "swift_simple_udp" {
                        self.startProviderHeartbeat()
                        self.updateProviderState("startTunnel_completed_swift_simple_udp")
                        completion.finish(nil)
                        return
                    }
                    self.startProviderHeartbeat()
                    self.recordNativeEvent("startTunnel_completed_swift_udp")
                    self.updateProviderState(
                        "startTunnel_completed_swift_udp",
                        extraFields: ["mode": swiftSettings.runtimeMode]
                    )
                    completion.finish(nil)
                    return
                } catch {
                    self.recordNativeEvent(
                        swiftSettings.runtimeMode == "swift_udp"
                            ? "startTunnel_swift_udp_bridge_failed"
                            : "startTunnel_swift_simple_udp_failed",
                        fields: [
                            "mode": swiftSettings.runtimeMode,
                            "error": error.localizedDescription,
                            "error_type": String(describing: type(of: error)),
                        ]
                    )
                    self.updateProviderState(
                        swiftSettings.runtimeMode == "swift_udp"
                            ? "startTunnel_swift_udp_bridge_failed"
                            : "startTunnel_swift_simple_udp_failed",
                        extraFields: [
                            "error": error.localizedDescription,
                            "mode": swiftSettings.runtimeMode,
                        ]
                    )
                    self.enqueueTelemetryFailure(errorCode: "bridge_start")
                    self.stopProxyProvider()
                    completion.finish(error)
                    return
                }
            }
        } catch {
            recordNativeEvent(
                "startTunnel_configuration_failed",
                fields: ["error": error.localizedDescription]
            )
            updateProviderState("startTunnel_configuration_failed", extraFields: ["error": error.localizedDescription])
            completionHandler(error)
        }
    }

    public override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        recordNativeEvent(
            "stopTunnel_entered",
            fields: [
                "reason": reason.rawValue,
                "reason_text": Self.stopReasonText(reason),
                "pid": ProcessInfo.processInfo.processIdentifier,
                "system_uptime": ProcessInfo.processInfo.systemUptime,
            ]
        )
        updateProviderState(
            "stopTunnel_entered",
            extraFields: [
                "reason": reason.rawValue,
                "reason_text": Self.stopReasonText(reason),
            ]
        )
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
        stopTelemetry()
        controlServer?.stop()
        controlServer = nil
        stopProxyProvider()
        swiftSimpleUDPPeerBridge?.stop()
        swiftSimpleUDPPeerBridge = nil
        packetPumpRunning = false
        packetTunnelConfiguration = nil
        tunRoutingEnabled = false
        if !nativeRuntimeActive {
            ObstacleBridgePacketFlowBridge.deactivate()
        }
        stopAdminSnapshotPublisher()
        recordNativeEvent("stopTunnel_completed", fields: ["reason": reason.rawValue])
        updateProviderState("stopTunnel_completed", extraFields: ["reason": reason.rawValue])
        completionHandler()
    }

    private func stopEmbeddedRuntimeForReload() {
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
        controlServer?.stop()
        controlServer = nil
        stopProxyProvider()
        swiftSimpleUDPPeerBridge?.stop()
        swiftSimpleUDPPeerBridge = nil
        packetPumpRunning = false
        if !nativeRuntimeActive {
            ObstacleBridgePacketFlowBridge.deactivate()
        }
        stopAdminSnapshotPublisher()
    }

    private func scheduleEmbeddedRuntimeReload(action: String) {
        guard !runtimeReloadInProgress else {
            recordNativeEvent("embedded_runtime_reload_already_in_progress", fields: ["action": action])
            return
        }
        runtimeReloadInProgress = true
        recordNativeEvent("embedded_runtime_reload_requested", fields: ["action": action])
        updateProviderState("embedded_runtime_reload_requested", extraFields: ["action": action])
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.2) { [weak self] in
            guard let self else { return }
            self.stopEmbeddedRuntimeForReload()
            self.startTunnel(options: nil) { error in
                self.runtimeReloadInProgress = false
                if let error {
                    self.recordNativeEvent("embedded_runtime_reload_failed", fields: [
                        "action": action,
                        "error": error.localizedDescription,
                    ])
                    self.updateProviderState("embedded_runtime_reload_failed", extraFields: [
                        "action": action,
                        "error": error.localizedDescription,
                    ])
                    return
                }
                self.recordNativeEvent("embedded_runtime_reload_completed", fields: ["action": action])
                self.updateProviderState("embedded_runtime_reload_completed", extraFields: ["action": action])
            }
        }
    }

    public override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let payload: [String: Any]
        if messageData.isEmpty {
            payload = ["command": "snapshot"]
        } else if
            let json = try? JSONSerialization.jsonObject(with: messageData),
            let dict = json as? [String: Any]
        {
            payload = dict
        } else {
            let errorPayload: [String: Any] = [
                "ok": false,
                "error": "invalid JSON app message",
            ]
            let data = try? JSONSerialization.data(withJSONObject: errorPayload)
            completionHandler?(data)
            return
        }

        do {
            if let adminRequest = ObstacleBridgeAdminAPI.request(fromMessagePayload: payload) {
                let response = ObstacleBridgeAdminAPI.appMessageResponse(for: adminRequest, provider: self)
                recordNativeEvent(
                    "handleAppMessage_completed",
                    fields: [
                        "command": "admin_api_request",
                        "path": adminRequest.path,
                        "method": adminRequest.method,
                    ]
                )
                let data = try JSONSerialization.data(withJSONObject: response)
                completionHandler?(data)
                return
            }
            #if OB_IPSERVER_SWIFT_SMOKE
            let response: [String: Any] = [
                "ok": true,
                "mode": "swift_smoke",
                "status": "provider alive",
                "command": String(describing: payload["command"] ?? ""),
            ]
            #else
            guard nativeRuntimeActive else {
                throw NSError(
                    domain: errorDomain,
                    code: 4,
                    userInfo: [NSLocalizedDescriptionKey: "IPServer Swift runtime is not active"]
                )
            }
            let response = try nativeAppMessageResponse(for: payload)
            #endif
            recordNativeEvent(
                "handleAppMessage_completed",
                fields: ["command": String(describing: payload["command"] ?? "")]
            )
            let data = try JSONSerialization.data(withJSONObject: response)
            completionHandler?(data)
        } catch {
            recordNativeEvent(
                "handleAppMessage_failed",
                fields: [
                    "command": String(describing: payload["command"] ?? ""),
                    "error": error.localizedDescription,
                ]
            )
            let errorPayload: [String: Any] = [
                "ok": false,
                "error": error.localizedDescription,
            ]
            let data = try? JSONSerialization.data(withJSONObject: errorPayload)
            completionHandler?(data)
        }
    }

    private func startPacketPump() {
        guard !packetPumpRunning else {
            return
        }
        packetPumpRunning = true
        recordNativeEvent("packet_pump_started")
        updateProviderState("packet_pump_started")
        readPackets()
    }

    private func readPackets() {
        guard packetPumpRunning else {
            return
        }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else {
                return
            }
            if !packets.isEmpty {
                guard self.swiftSimpleUDPPeerBridge?.tunnelInflowAllowed() == true else {
                    self.packetPumpDroppedBeforeOverlay += packets.count
                    if self.packetPumpDroppedBeforeOverlay <= 3 || self.packetPumpDroppedBeforeOverlay % 128 == 0 {
                        self.recordNativeEvent(
                            "packet_pump_dropped_before_overlay_ready",
                            fields: ["packet_count": packets.count, "dropped_total": self.packetPumpDroppedBeforeOverlay]
                        )
                    }
                    self.readPackets()
                    return
                }
                var totalBytes = 0
                for (index, packet) in packets.enumerated() {
                    totalBytes += packet.count
                    let proto = index < protocols.count ? protocols[index] : NSNumber(value: AF_INET)
                    ObstacleBridgePacketFlowBridge.enqueueIncomingPacket(packet, protocolFamily: proto)
                }
                // This callback is directly proportional to traffic and is
                // shared by every overlay transport.  Keep the record strictly
                // opt-in; otherwise NSLog and JSON serialization become a
                // per-packet allocation source.
                if self.nativePacketDiagnosticsEnabled() {
                    self.recordNativeEvent(
                        "packet_pump_forwarded_packets",
                        fields: [
                            "packet_count": packets.count,
                            "protocol_count": protocols.count,
                            "total_bytes": totalBytes,
                        ]
                    )
                }
                // Do not persist provider state from this callback.  Large
                // traffic batches are normal and used to trigger full JSON
                // snapshots plus two atomic file writes per batch.  WebAdmin
                // already reads the aggregate packet/byte counters from the
                // bounded bridge snapshot; lifecycle state is persisted by
                // the 30-second heartbeat instead.
            }
            self.readPackets()
        }
    }

    private static func stopReasonText(_ reason: NEProviderStopReason) -> String {
        switch reason {
        case .none:
            return "none"
        case .userInitiated:
            return "userInitiated"
        case .providerFailed:
            return "providerFailed"
        case .noNetworkAvailable:
            return "noNetworkAvailable"
        case .unrecoverableNetworkChange:
            return "unrecoverableNetworkChange"
        case .providerDisabled:
            return "providerDisabled"
        case .authenticationCanceled:
            return "authenticationCanceled"
        case .configurationFailed:
            return "configurationFailed"
        case .idleTimeout:
            return "idleTimeout"
        case .configurationDisabled:
            return "configurationDisabled"
        case .configurationRemoved:
            return "configurationRemoved"
        case .superceded:
            return "superceded"
        case .userLogout:
            return "userLogout"
        case .userSwitch:
            return "userSwitch"
        case .connectionFailed:
            return "connectionFailed"
        case .sleep:
            return "sleep"
        case .appUpdate:
            return "appUpdate"
        case .internalError:
            return "internalError"
        @unknown default:
            return "unknown"
        }
    }

    private static func processMemorySnapshot() -> [String: Any] {
        var payload: [String: Any] = [:]

        var basicInfo = mach_task_basic_info()
        var basicCount = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
        let basicKernReturn: kern_return_t = withUnsafeMutablePointer(to: &basicInfo) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(basicCount)) { rebound in
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), rebound, &basicCount)
            }
        }
        payload["mach_task_basic_info_kern_return"] = basicKernReturn
        if basicKernReturn == KERN_SUCCESS {
            payload["resident_size"] = basicInfo.resident_size
            payload["virtual_size"] = basicInfo.virtual_size
            payload["resident_size_mb"] = Double(basicInfo.resident_size) / 1_048_576.0
            payload["virtual_size_mb"] = Double(basicInfo.virtual_size) / 1_048_576.0
        }

        var vmInfo = task_vm_info_data_t()
        var vmCount = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let vmKernReturn: kern_return_t = withUnsafeMutablePointer(to: &vmInfo) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(vmCount)) { rebound in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), rebound, &vmCount)
            }
        }
        payload["task_vm_info_kern_return"] = vmKernReturn
        if vmKernReturn == KERN_SUCCESS {
            payload["phys_footprint"] = vmInfo.phys_footprint
            payload["phys_footprint_mb"] = Double(vmInfo.phys_footprint) / 1_048_576.0
            payload["internal_bytes"] = vmInfo.internal
            payload["compressed_bytes"] = vmInfo.compressed
            payload["reusable_bytes"] = vmInfo.reusable
        }

        // `phys_footprint` says whether iOS is approaching its extension
        // budget, but it cannot tell whether the growth is live Swift/CF heap
        // state or VM/allocator retention.  The default-zone totals are cheap
        // to sample and let WebAdmin distinguish those cases without retaining
        // allocation histories in the extension.
        var mallocStats = malloc_statistics_t()
        malloc_zone_statistics(malloc_default_zone(), &mallocStats)
        payload["memory_diagnostics"] = [
            "malloc_default_zone": [
                "blocks_in_use": mallocStats.blocks_in_use,
                "size_in_use": mallocStats.size_in_use,
                "size_allocated": mallocStats.size_allocated,
                "max_size_in_use": mallocStats.max_size_in_use,
            ],
            "vm": [
                "resident_size": payload["resident_size"] ?? NSNull(),
                "phys_footprint": payload["phys_footprint"] ?? NSNull(),
                "internal_bytes": payload["internal_bytes"] ?? NSNull(),
                "compressed_bytes": payload["compressed_bytes"] ?? NSNull(),
                "reusable_bytes": payload["reusable_bytes"] ?? NSNull(),
            ],
        ]

        return payload
    }

    private func runtimeConfigURL() -> URL? {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared"
        ) else {
            return nil
        }
        return containerURL.appendingPathComponent("config/ObstacleBridge.cfg", isDirectory: false)
    }

    private func startTelemetryIfConfigured(providerConfiguration: [String: Any]?) {
        stopTelemetry()
        guard let config = runtimeConfigPayload(providerConfiguration: providerConfiguration),
              ObstacleBridgeRuntimeConfig.boolValue(from: config["telemetry_enabled"]) ?? false,
              let endpointText = ObstacleBridgeRuntimeConfig.stringValue(from: config["telemetry_endpoint"]),
              let endpoint = URL(string: endpointText), endpoint.scheme?.lowercased() == "https",
              let telemetryIdentity = ObstacleBridgeTelemetryIdentityStore.telemetryIdentity(),
              let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared")
        else { return }
        let spoolURL = container.appendingPathComponent("telemetry-v1", isDirectory: true)
        guard let emitter = try? ObstacleBridgeTelemetryEmitter(installationID: telemetryIdentity.installationID, sessionID: UUID().uuidString),
              let spool = try? ObstacleBridgeTelemetrySpool(directory: spoolURL),
              let policy = try? ObstacleBridgeTelemetryUploadPolicy(spool: spool, endpoint: endpoint)
        else { return }
        let timer = DispatchSource.makeTimerSource(queue: telemetryQueue)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(5))
        timer.setEventHandler { [weak self] in self?.flushTelemetry() }
        telemetryQueue.sync {
            telemetryEmitter = emitter
            telemetrySpool = spool
            telemetryUploader = ObstacleBridgeTelemetryMTLSUploader(policy: policy, identity: telemetryIdentity.identity)
            _ = emitter.emit(event: "runtime.lifecycle", fields: ["state": .string("started")], priority: .critical)
            telemetryTimer = timer
            timer.resume()
        }
    }

    private func flushTelemetry(startUpload: Bool = true) {
        guard let emitter = telemetryEmitter, let spool = telemetrySpool, let uploader = telemetryUploader else { return }
        for event in emitter.drain() { _ = spool.append(event) }
        if startUpload { uploader.uploadOnce() }
    }

    private func stopTelemetry() {
        telemetryTimer?.cancel(); telemetryTimer = nil
        telemetryQueue.sync { [weak self] in
            self?.telemetryEmitter?.emit(event: "runtime.lifecycle", fields: ["state": .string("stopped")], priority: .critical)
            self?.flushTelemetry(startUpload: false)
            self?.telemetryUploader?.cancel()
        }
        telemetryEmitter = nil; telemetrySpool = nil; telemetryUploader = nil
    }

    private func enqueueTelemetryHealth(
        counter: Int,
        bridgeSnapshot: [String: Any],
        processMemory: [String: Any]
    ) {
        let queueDepth = Int64(clamping: (Self.unsignedIntegerValue(bridgeSnapshot["queued_packets"]) ?? 0)
            + (Self.unsignedIntegerValue(bridgeSnapshot["outgoing_queued_packets"]) ?? 0))
        let dropped = Int64(clamping: (Self.unsignedIntegerValue(bridgeSnapshot["dropped_incoming_packets"]) ?? 0)
            + (Self.unsignedIntegerValue(bridgeSnapshot["dropped_outgoing_packets"]) ?? 0))
        let memoryBytes = Int64(clamping: Self.unsignedIntegerValue(processMemory["phys_footprint"])
            ?? Self.unsignedIntegerValue(processMemory["resident_size"])
            ?? 0)
        telemetryQueue.async { [weak self] in
            guard let emitter = self?.telemetryEmitter else { return }
            _ = emitter.emit(
                event: "runtime.health",
                fields: [
                    "counter": .integer(Int64(counter)),
                    "dropped": .integer(dropped),
                    "memory_bytes": .integer(memoryBytes),
                    "queue_depth": .integer(queueDepth),
                    "state": .string("heartbeat"),
                ],
                priority: .low
            )
        }
    }

    private func enqueueTelemetryFailure(errorCode: String) {
        telemetryQueue.async { [weak self] in
            guard let emitter = self?.telemetryEmitter else { return }
            _ = emitter.emit(
                event: "runtime.lifecycle",
                fields: [
                    "error_code": .string(errorCode),
                    "state": .string("failed"),
                ],
                priority: .critical
            )
        }
    }

    private func sharedAdminWebDirectoryURL() -> URL? {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared"
        ) else {
            return nil
        }
        let directory = containerURL.appendingPathComponent("admin_web", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func loadSharedRuntimeConfigJSON() -> [String: Any]? {
        guard let url = runtimeConfigURL(),
              let data = try? Data(contentsOf: url),
              let rawJSON = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return nil
        }
        return (try? ObstacleBridgeConfigSecretCodec.decryptPayload(rawJSON)) ?? rawJSON
    }

    private func swiftSimpleUDPPeerSettings(
        providerConfiguration: [String: Any]?,
        defaultMTU: Int
    ) -> SwiftSimpleUDPPeerSettings? {
        if let payload = runtimeConfigPayload(providerConfiguration: providerConfiguration),
           let settings = Self.swiftSimpleUDPPeerSettings(from: payload, defaultMTU: defaultMTU) {
            return settings
        }
        return nil
    }

    private func packetflowConnectorMode(providerConfiguration: [String: Any]?) -> String? {
        if let payload = runtimeConfigPayload(providerConfiguration: providerConfiguration),
           let mode = Self.packetflowConnectorMode(from: payload) {
            return mode
        }
        return nil
    }

    private func localTCPServiceSpecs(providerConfiguration: [String: Any]?) -> [ObstacleBridgeChannelMuxCodec.ServiceSpec] {
        if let payload = runtimeConfigPayload(providerConfiguration: providerConfiguration) {
            return Self.localTCPServiceSpecs(from: payload)
        }
        return []
    }

    private func localUDPServiceSpecs(providerConfiguration: [String: Any]?) -> [ObstacleBridgeChannelMuxCodec.ServiceSpec] {
        if let payload = runtimeConfigPayload(providerConfiguration: providerConfiguration) {
            return Self.localUDPServiceSpecs(from: payload)
        }
        return []
    }

    private func remoteServiceCatalogMuxFrames(
        providerConfiguration: [String: Any]?,
        instanceID: UInt64 = 0,
        connectionSeq: UInt32 = 0
    ) -> [Data] {
        guard let payload = runtimeConfigPayload(providerConfiguration: providerConfiguration) else {
            return []
        }
        return ObstacleBridgeRuntimeConfig.remoteServiceCatalogMuxFrames(
            from: payload,
            instanceID: instanceID,
            connectionSeq: connectionSeq
        )
    }

    private static func decodedProviderRuntimeConfig(_ providerConfiguration: [String: Any]?) -> [String: Any]? {
        guard let runtimeConfig = providerConfiguration?["runtime_config"] as? [String: Any] else {
            return nil
        }
        if let decrypted = try? ObstacleBridgeConfigSecretCodec.decryptPayload(runtimeConfig) {
            return decrypted
        }
        return runtimeConfig
    }

    private func runtimeConfigPayload(providerConfiguration: [String: Any]?) -> [String: Any]? {
        if let payload = loadSharedRuntimeConfigJSON() {
            return ObstacleBridgeRuntimeConfig.flatten(payload)
        }
        if let runtimeConfig = Self.decodedProviderRuntimeConfig(providerConfiguration) {
            return ObstacleBridgeRuntimeConfig.flatten(runtimeConfig)
        }
        return nil
    }

    private func rawRuntimeConfigPayload(providerConfiguration: [String: Any]?) -> [String: Any]? {
        if let payload = loadSharedRuntimeConfigJSON() {
            return payload
        }
        return Self.decodedProviderRuntimeConfig(providerConfiguration)
    }

    private func prepareSharedOverlayBootstrap(providerConfiguration: [String: Any]?) {
        sharedCompressLayerRuntime = nil
        sharedSecureLinkPskTransportAdapter = nil
        sharedOverlayLayerTransportAdapter = nil
        sharedWebSocketOverlayRuntime = nil
        sharedTcpOverlayRuntime = nil
        sharedOverlayBootstrapState = [:]

        guard let payload = runtimeConfigPayload(providerConfiguration: providerConfiguration) else {
            return
        }

        do {
            let settings = try ObstacleBridgeOverlayBootstrapSettings(payload: payload)
            var summary = settings.summary()

            if settings.compressWrapped {
                let allowedMTypes = ObstacleBridgeRuntimeConfig.stringValue(from: payload["compress_layer_types"]) ?? "data,data_frag"
                let level = ObstacleBridgeRuntimeConfig.intValue(from: payload["compress_layer_level"]) ?? 3
                let minBytes = ObstacleBridgeRuntimeConfig.intValue(from: payload["compress_layer_min_bytes"]) ?? 64
                sharedCompressLayerRuntime = ObstacleBridgeCompressLayerRuntime(
                    algorithm: settings.compressAlgo,
                    level: level,
                    minBytes: minBytes,
                    allowedMTypesRaw: allowedMTypes,
                    peerSelectedAllowedMTypesRaw: allowedMTypes
                )
                summary["compress_runtime"] = "ready"
                summary["compress_layer_types"] = allowedMTypes
            }

            if settings.secureLinkMode == "psk" {
                let rekeyAfterFrames = ObstacleBridgeRuntimeConfig.intValue(from: payload["secure_link_rekey_after_frames"]) ?? 0
                let rekeyAfterSeconds = ObstacleBridgeRuntimeConfig.doubleValue(from: payload["secure_link_rekey_after_seconds"]) ?? 0.0
                let retryBackoffInitialMS = ObstacleBridgeRuntimeConfig.intValue(from: payload["secure_link_retry_backoff_initial_ms"]) ?? 1000
                let retryBackoffMaxMS = ObstacleBridgeRuntimeConfig.intValue(from: payload["secure_link_retry_backoff_max_ms"]) ?? 5000
                sharedSecureLinkPskTransportAdapter = ObstacleBridgeSecureLinkPskTransportAdapter(
                    runtime: ObstacleBridgeSecureLinkPskRuntime(
                        clientMode: settings.peerHost != nil,
                        psk: settings.secureLinkPSK,
                        rekeyAfterFrames: rekeyAfterFrames,
                        rekeyAfterSeconds: rekeyAfterSeconds
                    ),
                    retryBackoffInitialMS: retryBackoffInitialMS,
                    retryBackoffMaxMS: retryBackoffMaxMS,
                    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
                    diagnosticSink: { [weak self] level, event, fields in
                        self?.recordNativeRuntimeDiagnostic(level: level, event: event, fields: fields)
                    },
                    diagnosticEnabled: { level in
                        ObstacleBridgeRuntimeConfig.nativeRuntimeDiagnosticEnabled(
                            levelName: level.name,
                            runtimeConfig: payload
                        )
                    }
                )
                summary["secure_link_runtime"] = "ready"
                summary["secure_link_rekey_after_frames"] = rekeyAfterFrames
                summary["secure_link_rekey_after_seconds"] = rekeyAfterSeconds
                summary["secure_link_retry_backoff_initial_ms"] = retryBackoffInitialMS
                summary["secure_link_retry_backoff_max_ms"] = retryBackoffMaxMS
            }

            // This protocol sits directly above transport. Keep it active even
            // when the optional SecureLink and compression layers are absent.
            sharedOverlayLayerTransportAdapter = ObstacleBridgeOverlayLayerTransportAdapter(
                compressRuntime: sharedCompressLayerRuntime,
                secureLinkAdapter: sharedSecureLinkPskTransportAdapter,
                peerAddressRuntime: ObstacleBridgePeerAddressProtocolRuntime(
                    clientMode: settings.peerHost != nil
                ),
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
                // myUDP needs the same protected delivery fence as Python so
                // a Swift/iOS peer can complete the listener's readiness
                // probe and retain TCP streams through a reconnect.
                deliveryFenceEnabled: true,
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
                transportDelayRotationThresholdMS: Double(ObstacleBridgeRuntimeConfig.intValue(from: payload["channelmux_transport_delay_threshold_ms"]) ?? 5000),
                transportDelayRotationGrace: Double(ObstacleBridgeRuntimeConfig.intValue(from: payload["channelmux_transport_delay_rotation_delay_ms"]) ?? 30000) / 1000.0,
                diagnosticSink: { [weak self] level, event, fields in
                    self?.recordNativeRuntimeDiagnostic(level: level, event: event, fields: fields)
                }
            )
            summary["peer_address_protocol_runtime"] = "ready"

            if settings.transport == "ws" {
                let payloadMode = ObstacleBridgeRuntimeConfig.stringValue(from: payload["ws_payload_mode"]) ?? "binary"
                let maxSize = ObstacleBridgeRuntimeConfig.intValue(from: payload["ws_max_size"]) ?? 65535
                let sendTimeout = ObstacleBridgeRuntimeConfig.doubleValue(from: payload["ws_send_timeout"]) ?? 3.0
                let tcpUserTimeout = ObstacleBridgeRuntimeConfig.intValue(from: payload["ws_tcp_user_timeout_ms"]) ?? 10000
                let reconnectGrace = ObstacleBridgeRuntimeConfig.doubleValue(from: payload["ws_reconnect_grace"]) ?? 3.0
                sharedWebSocketOverlayRuntime = try ObstacleBridgeWebSocketOverlayRuntime(
                    payloadMode: payloadMode,
                    wsMaxSize: maxSize,
                    sendTimeoutS: sendTimeout,
                    tcpUserTimeoutMS: tcpUserTimeout,
                    reconnectGraceS: reconnectGrace
                )
                summary["websocket_runtime"] = "ready"
                summary["ws_payload_mode"] = payloadMode
            }

            if settings.transport == "tcp" {
                let threshold = ObstacleBridgeRuntimeConfig.intValue(from: payload["tcp_bp_wbuf_threshold"]) ?? 128 * 1024
                sharedTcpOverlayRuntime = ObstacleBridgeTcpOverlayRuntime(wbufThreshold: threshold)
                summary["tcp_runtime"] = "ready"
                summary["tcp_bp_wbuf_threshold"] = threshold
            }

            if settings.transport == "quic" {
                summary["quic_runtime"] = "ready"
                summary["quic_alpn"] = ObstacleBridgeRuntimeConfig.stringValue(from: payload["quic_alpn"]) ?? "hq-29"
                summary["quic_insecure"] = ObstacleBridgeRuntimeConfig.boolValue(from: payload["quic_insecure"]) ?? false
            }

            sharedOverlayBootstrapState = summary
            recordNativeEvent("shared_overlay_runtime_prepared", fields: summary)
        } catch {
            let summary: [String: Any] = [
                "status": "failed",
                "overlay_transport": ObstacleBridgeRuntimeConfig.stringValue(from: payload["overlay_transport"]) ?? "myudp",
                "error": error.localizedDescription,
            ]
            sharedOverlayBootstrapState = summary
            recordNativeEvent("shared_overlay_runtime_prepare_failed", fields: summary)
        }
    }

    private func startControlServer() throws {
        controlServer?.stop()
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        let bindHost = ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["admin_web_bind"]) ?? "127.0.0.1"
        let port = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["admin_web_port"]) ?? 18080
        let server = try ObstacleBridgeWebAdminServer(
            bindHost: bindHost,
            port: port,
            fallbackIndexTitle: "ObstacleBridge iOS Network Extension",
            fallbackIndexSubtitle: "Network-extension hosted WebAdmin backed directly by the packet-tunnel runtime.",
            statusProvider: { [weak self] in
                self?.adminStatusSnapshot() ?? ["ok": false, "error": "provider unavailable"]
            },
            apiProvider: { [weak self] method, path, headers, body in
                guard let self else {
                    return nil
                }
                let request = ObstacleBridgeAdminAPIRequest(method: method, path: path, headers: headers, body: body)
                return ObstacleBridgeAdminAPI.response(for: request, provider: self)
            },
            staticFileProvider: { [weak self] path in
                self?.staticFileResponse(path: path)
            },
            liveTopicProvider: { [weak self] topic in
                guard let self else {
                    return nil
                }
                return ObstacleBridgeAdminAPI.liveTopicPayload(topic: topic, provider: self)
            },
            authRequiredProvider: { [weak self] in
                self?.adminAuthRequired() ?? false
            },
            authenticatedProvider: { [weak self] headers in
                self?.adminIsAuthenticated(headers: headers) ?? false
            }
        )
        controlServer = server
        startAdminSnapshotPublisher()
        startAdminTunVerificationPublisher()
        server.start()
        recordNativeEvent(
            "admin_web_started",
            fields: [
                "bind_host": bindHost,
                "port": port,
                "admin_web_dir": sharedAdminWebDirectoryURL()?.path ?? "",
            ]
        )
    }

    private func staticFileResponse(path: String) -> (contentType: String, body: Data)? {
        guard let adminWebDirectory = sharedAdminWebDirectoryURL() else {
            return nil
        }
        return ObstacleBridgeAdminWebSupport.staticFileResponse(baseDirectoryURL: adminWebDirectory, path: path)
    }

    private static func packetflowConnectorMode(from payload: [String: Any]) -> String? {
        ObstacleBridgeRuntimeConfig.packetflowConnectorMode(from: payload)
    }

    private static func localTCPServiceSpecs(from payload: [String: Any]) -> [ObstacleBridgeChannelMuxCodec.ServiceSpec] {
        ObstacleBridgeRuntimeConfig.localTCPServiceSpecs(from: payload)
    }

    private static func localUDPServiceSpecs(from payload: [String: Any]) -> [ObstacleBridgeChannelMuxCodec.ServiceSpec] {
        ObstacleBridgeRuntimeConfig.localUDPServiceSpecs(from: payload)
    }

    private static func intValue(from value: Any?) -> Int? {
        ObstacleBridgeRuntimeConfig.intValue(from: value)
    }

    private static func doubleValue(from value: Any?) -> Double? {
        ObstacleBridgeRuntimeConfig.doubleValue(from: value)
    }

    private static func boolValue(from value: Any?) -> Bool? {
        ObstacleBridgeRuntimeConfig.boolValue(from: value)
    }

    private static func stringValue(from value: Any?) -> String? {
        ObstacleBridgeRuntimeConfig.stringValue(from: value)
    }

    private static func peerHost(for transport: String, payload: [String: Any]) -> String? {
        ObstacleBridgeRuntimeConfig.peerHost(for: transport, payload: payload)
    }

    /// A myUDP client must acquire a new endpoint after its Network Extension
    /// process restarts. The listener keys its reliability state by UDP
    /// endpoint, whereas the restarted client begins a new stream sequence.
    /// `udp_own_port`, when explicitly configured, is the source-port
    /// authority; the packet-flow connector bind port is not.
    static func myUDPClientSourceBindPort(runtimeConfig: [String: Any]) -> Int {
        if let configuredSourcePort = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["udp_own_port"]),
           configuredSourcePort >= 0 {
            return configuredSourcePort
        }
        return 0
    }

    private static func jsonDictionary(from value: Any?) -> [String: ObstacleBridgeChannelMuxCodec.JSONValue]? {
        guard let value else {
            return nil
        }
        guard let json = ObstacleBridgeChannelMuxCodec.jsonValue(from: value) else {
            return nil
        }
        if case .object(let object) = json {
            return object
        }
        return nil
    }

    private static func swiftSimpleUDPPeerSettings(
        from payload: [String: Any],
        defaultMTU: Int
    ) -> SwiftSimpleUDPPeerSettings? {
        guard let config = ObstacleBridgeRuntimeConfig.swiftUDPPeerConfig(from: payload, defaultMTU: defaultMTU) else {
            return nil
        }
        let tunServiceSpec = ObstacleBridgeRuntimeConfig.ownServerSpecs(from: payload, preserveInputIndices: true)
            .first(where: { $0.listenProtocol == "tun" && $0.targetProtocol == "tun" })?
            .toChannelMuxServiceSpec()
        return SwiftSimpleUDPPeerSettings(
            runtimeMode: config.runtimeMode,
            bindHost: config.bindHost,
            overlayBindHost: config.overlayBindHost,
            bindPort: config.bindPort,
            peerHost: config.peerHost,
            peerPort: config.peerPort,
            peerResolveFamily: config.peerResolveFamily,
            mtu: config.mtu,
            tunIfname: config.tunIfname,
            tunServiceSpec: tunServiceSpec,
            tunnelAddress6: (ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: payload)?.tunnelAddress6 ?? PacketTunnelProvider.defaultTunnelAddress6),
            runtimeConfig: payload
        )
    }
}

extension PacketTunnelProvider: ObstacleBridgeAdminAPIStateProvider {
    private func adminSnapshotCachingEnabled() -> Bool {
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        return ObstacleBridgeRuntimeConfig.boolValue(from: runtimeConfig["admin_snapshot_cache_enabled"]) ?? false
    }

    private func startAdminSnapshotPublisher() {
        guard adminSnapshotCachingEnabled() else {
            stopAdminSnapshotPublisher()
            return
        }
        adminSnapshotTimer?.cancel()
        refreshAdminSnapshotCache(sync: true)
        let timer = DispatchSource.makeTimerSource(queue: adminSnapshotRefreshQueue)
        timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(500))
        timer.setEventHandler { [weak self] in
            self?.refreshAdminSnapshotCache()
        }
        adminSnapshotTimer = timer
        timer.resume()
    }

    private func startAdminTunVerificationPublisher() {
        adminTunVerificationTimer?.cancel()
        refreshAdminTunVerificationCache(sync: false)
        let timer = DispatchSource.makeTimerSource(queue: adminTunVerificationRefreshQueue)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(5))
        timer.setEventHandler { [weak self] in
            self?.refreshAdminTunVerificationCache()
        }
        adminTunVerificationTimer = timer
        timer.resume()
    }

    private func stopAdminSnapshotPublisher() {
        adminSnapshotTimer?.cancel()
        adminSnapshotTimer = nil
        adminSnapshotQueue.sync {
            cachedStatusSnapshot = [:]
            cachedConnectionsSnapshot = [:]
            cachedTunRoutingSnapshot = [:]
            cachedPeersSnapshot = []
            cachedMetaSnapshot = [:]
        }
        stopAdminTunVerificationPublisher()
    }

    private func stopAdminTunVerificationPublisher() {
        adminTunVerificationTimer?.cancel()
        adminTunVerificationTimer = nil
        adminTunVerificationQueue.sync {
            adminTunVerificationRefreshInFlight = false
            cachedTunConnectivityVerification = [:]
            cachedTunGlobalConnectivityVerification = [:]
        }
    }

    private func refreshAdminTunVerificationCache(sync: Bool = false) {
        var shouldRefresh = false
        adminTunVerificationQueue.sync {
            if !adminTunVerificationRefreshInFlight {
                adminTunVerificationRefreshInFlight = true
                shouldRefresh = true
            }
        }
        guard shouldRefresh else {
            return
        }

        if sync {
            performAdminTunVerificationRefresh()
        } else {
            adminTunVerificationRefreshQueue.async { [weak self] in
                self?.performAdminTunVerificationRefresh()
            }
        }
    }

    private func performAdminTunVerificationRefresh() {
        defer {
            adminTunVerificationQueue.sync {
                adminTunVerificationRefreshInFlight = false
            }
        }
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        let tunRouting = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: runtimeConfig)
        let peerTarget = {
            let gateway4 = (tunRouting?.tunnelGateway ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !gateway4.isEmpty {
                return gateway4
            }
            return (tunRouting?.tunnelGateway6 ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        }()
        let globalHost = (ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["global_connectivity_host"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: (runtimeConfig["TUN_routing"] as? [String: Any])?["global_connectivity_host"])
            ?? "google.de")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let peerVerification = probeTunConnectivityVerification(
            probeKind: "peer",
            target: peerTarget,
            timeoutSeconds: 2.0
        )
        let globalVerification = probeTunConnectivityVerification(
            probeKind: "global",
            target: globalHost,
            timeoutSeconds: 2.5
        )
        adminTunVerificationQueue.sync {
            cachedTunConnectivityVerification = peerVerification
            cachedTunGlobalConnectivityVerification = globalVerification
        }
    }

    private func refreshAdminSnapshotCache(sync: Bool = false) {
        guard adminSnapshotCachingEnabled() else {
            return
        }
        let status = adminStatusSnapshotUncached()
        let connections = adminConnectionsSnapshotUncached()
        let peers = adminPeersSnapshotUncached(
            bridgeSnapshot: status["swift_udp_bridge_state"] as? [String: Any] ?? [:],
            connections: connections
        )
        let meta = adminMetaSnapshotUncached(bridgeSnapshot: status["swift_udp_bridge_state"] as? [String: Any] ?? [:])
        let tunRouting = adminTunRoutingSnapshotUncached(connections: connections)
        // The cache queue is the sole owner of these mutable snapshots. A
        // synchronous re-entry keeps heterogeneous admin dictionaries out of
        // an escaping Dispatch closure.
        adminSnapshotQueue.sync {
            cachedStatusSnapshot = status
            cachedConnectionsSnapshot = connections
            cachedPeersSnapshot = peers
            cachedMetaSnapshot = meta
            cachedTunRoutingSnapshot = tunRouting
        }
    }

    private func withCurrentUptime(_ snapshot: [String: Any]) -> [String: Any] {
        var updated = snapshot
        let bridgeSnapshot = adminBridgeSnapshot()
        let startedAt = adminStartedAt(bridgeSnapshot: bridgeSnapshot)
        updated["uptime_ms"] = Int(Date().timeIntervalSince1970 * 1000) - Int(startedAt * 1000)
        updated["uptime_sec"] = adminUptimeSeconds(startedAt: startedAt)
        return updated
    }

    private func cachedStatusOrBuild() -> [String: Any] {
        let cached = adminSnapshotQueue.sync { cachedStatusSnapshot }
        if cached.isEmpty {
            return adminStatusSnapshotUncached()
        }
        return withCurrentUptime(cached)
    }

    private func runtimeMetricsSnapshot() -> [String: Any] {
        let cached = adminSnapshotQueue.sync { cachedRuntimeMetricsSnapshot }
        Task { [weak self] in
            let snapshot = await ObstacleBridgeRuntimeMetrics.shared.snapshotPayload()
            self?.adminSnapshotQueue.sync {
                self?.cachedRuntimeMetricsSnapshot = snapshot
            }
        }
        return cached.isEmpty ? ObstacleBridgeRuntimeMetrics.Reporter.emptySnapshotPayload() : cached
    }

    private func cachedConnectionsOrBuild() -> [String: Any] {
        let cached = adminSnapshotQueue.sync { cachedConnectionsSnapshot }
        return cached.isEmpty ? adminConnectionsSnapshotUncached() : cached
    }

    private func cachedTunRoutingOrBuild() -> [String: Any] {
        let cached = adminSnapshotQueue.sync { cachedTunRoutingSnapshot }
        return cached.isEmpty ? adminTunRoutingSnapshotUncached(connections: adminConnectionsSnapshotUncached()) : cached
    }

    private func cachedPeersOrBuild() -> [[String: Any]] {
        let cached = adminSnapshotQueue.sync { cachedPeersSnapshot }
        if !cached.isEmpty {
            return cached
        }
        let bridgeSnapshot = adminBridgeSnapshot()
        let connections = adminConnectionsSnapshotUncached(bridgeSnapshot: bridgeSnapshot)
        return adminPeersSnapshotUncached(bridgeSnapshot: bridgeSnapshot, connections: connections)
    }

    private func cachedMetaOrBuild() -> [String: Any] {
        let cached = adminSnapshotQueue.sync { cachedMetaSnapshot }
        if cached.isEmpty {
            return adminMetaSnapshotUncached()
        }
        var updated = cached
        let bridgeSnapshot = adminBridgeSnapshot()
        updated["uptime_sec"] = adminUptimeSeconds(startedAt: adminStartedAt(bridgeSnapshot: bridgeSnapshot))
        return updated
    }

    private func adminPacketProcessingActive(bridgeSnapshot: [String: Any]? = nil) -> Bool {
        if packetPumpRunning {
            return true
        }
        let snapshot = bridgeSnapshot ?? adminBridgeSnapshot()
        if let active = snapshot["active"] as? Bool {
            return active
        }
        if let active = snapshot["active"] as? NSNumber {
            return active.boolValue
        }
        return false
    }

    private func buildSummary() -> [String: Any] {
        let timestamp = ObstacleBridgeGeneratedBuildStamp.providerBuildTimestampUTC
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let commit = ObstacleBridgeGeneratedBuildStamp.providerBuildCommit
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let diffSHA = ObstacleBridgeGeneratedBuildStamp.providerBuildDiffSHA
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let available = !commit.isEmpty && commit != "unknown"
        return [
            "commit": commit,
            "source": "embedded-build-info",
            "repo_root": "",
            "tainted": ObstacleBridgeGeneratedBuildStamp.providerBuildDirty,
            "tracked_changes": 0,
            "untracked_changes": 0,
            "available": available,
            "diff_sha": diffSHA,
            "build_timestamp_utc": timestamp,
        ]
    }

    private func adminStatusSnapshotUncached(bridgeSnapshot: [String: Any]? = nil) -> [String: Any] {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=projectsPythonCompatibleBoundedMemoryMetrics
        ObstacleBridgeAppleRuntimeMetricsSampler.recordProcessMetrics(
            memoryMeasurement: .physicalFootprint,
            memoryWarningLimitBytes: Self.physicalFootprintTerminationRiskBytes
        )
        let bridgeSnapshot = bridgeSnapshot ?? adminBridgeSnapshot()
        let packetProcessingActive = adminPacketProcessingActive(bridgeSnapshot: bridgeSnapshot)
        let startedAt = adminStartedAt(bridgeSnapshot: bridgeSnapshot)
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        var payload = ObstacleBridgeAdminSnapshotSupport.statusEnvelope(
            runtimeOwner: "IPServer Network Extension",
            runtimeMode: runtimeMode,
            adminWebName: ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["admin_web_name"]) ?? "",
            adminUI: adminUIPayload(runtimeConfig: runtimeConfig),
            securityAdvisor: securityAdvisorPayload(runtimeConfig: runtimeConfig),
            startedAt: startedAt,
            uptimeSec: adminUptimeSeconds(startedAt: startedAt),
            bootstrapState: sharedOverlayBootstrapState,
            transportRuntime: adminTransportRuntimeSnapshot(bridgeSnapshot: bridgeSnapshot),
            compressLayer: adminCompressLayerSnapshot() ?? NSNull(),
            extra: [
                "packet_pump_running": packetProcessingActive,
                "provider_state_update_count": providerStateUpdateCount,
                "heartbeat_tick_count": heartbeatTickCount,
                "runtime_metrics": runtimeMetricsSnapshot(),
                "runtime_fifos": ((bridgeSnapshot["transport_runtime"] as? [String: Any])?["fifo_levels"] as? [String: Any]) ?? [:],
                "bridge_state": ObstacleBridgePacketFlowBridge.bridgeStateSnapshot(),
                "shared_overlay_bootstrap_state": sharedOverlayBootstrapState,
                "proxy_provider": proxyProviderSnapshot(),
                "telemetry": ObstacleBridgeTelemetryAdminStatus.snapshot(
                    runtimeConfig: runtimeConfig,
                    emitter: telemetryEmitter,
                    spool: telemetrySpool,
                    uploader: telemetryUploader
                ),
                "build": buildSummary(),
            ]
        )
        if !bridgeSnapshot.isEmpty {
            payload["swift_udp_bridge_state"] = bridgeSnapshot
        }
        if !effectivePacketTunnelSettingsState.isEmpty {
            payload["effective_tunnel_network_settings"] = effectivePacketTunnelSettingsState
        }
        for (key, value) in Self.processMemorySnapshot() {
            payload[key] = value
        }
        return payload
    }

    private func adminConnectionsSnapshotUncached(bridgeSnapshot: [String: Any]? = nil) -> [String: Any] {
        let bridgeSnapshot = bridgeSnapshot ?? adminBridgeSnapshot()
        return PacketTunnelProviderAdminSnapshotBuilder.connectionsSnapshot(
            runtimeConfig: adminRuntimeConfigPayload() ?? [:],
            packetPumpRunning: adminPacketProcessingActive(bridgeSnapshot: bridgeSnapshot),
            bridgeSnapshot: bridgeSnapshot,
            bridgeRows: swiftSimpleUDPPeerBridge?.connectionRows()
        )
    }

    private func adminTunRoutingSnapshotUncached(connections: [String: Any]? = nil) -> [String: Any] {
        var payload = ObstacleBridgeAdminAPI.tunRoutingSnapshot(fromConnections: connections ?? adminConnectionsSnapshotUncached())
        let bridgeSnapshot = ObstacleBridgePacketFlowBridge.bridgeStateSnapshot()
        payload["packet_flow_fifo"] = [
            "queued_packets": bridgeSnapshot["outgoing_queued_packets"] ?? 0,
            "capacity_packets": ObstacleBridgeRuntimeConfig.packetFlowFIFOQueueCapacity,
            "max_queued_packets_since_start": bridgeSnapshot["outgoing_queue_max_since_start"] ?? 0,
            "max_queued_packets_last_2_seconds": bridgeSnapshot["outgoing_queue_max_last_2_seconds"] ?? 0,
        ]
        payload["packet_flow_capture"] = bridgeSnapshot["packetflow_pcap"] ?? ["enabled": false]
        if !effectivePacketTunnelSettingsState.isEmpty {
            payload["included_routes"] = Self.ipv4RouteCIDRList(effectivePacketTunnelSettingsState["included_routes"])
            payload["excluded_routes"] = Self.ipv4RouteCIDRList(effectivePacketTunnelSettingsState["excluded_routes"])
            payload["included_routes6"] = Self.ipv6RouteCIDRList(effectivePacketTunnelSettingsState["included_routes6"])
            payload["excluded_routes6"] = Self.ipv6RouteCIDRList(effectivePacketTunnelSettingsState["excluded_routes6"])
        }
        payload["tun_control"] = ObstacleBridgeAdminAPI.tunControlSnapshot(
            enabled: tunRoutingEnabled && adminPacketProcessingActive(),
            startupEnabled: packetTunnelConfiguration?.enabledOnStartup ?? true,
            supported: true
        )
        payload["verification"] = adminTunRoutingVerificationPayload(payload: payload)
        return payload
    }

    private func pendingTunConnectivityVerification(probeKind: String, target: String) -> [String: Any] {
        let label = probeKind == "global" ? "TUN global connectivity verified" : "TUN connectivity verified"
        return Self.iOSVerificationResult(
            label: label,
            ok: false,
            state: "pending",
            summary: "\(label): pending",
            detail: "Probe is warming up in the background.",
            target: target.trimmingCharacters(in: .whitespacesAndNewlines),
            method: "internal_icmp_echo"
        )
    }

    private func cachedTunConnectivityVerificationOrProbe(
        probeKind: String,
        target: String,
        timeoutSeconds: TimeInterval
    ) -> [String: Any] {
        let bridgePresent = swiftSimpleUDPPeerBridge != nil
        if !bridgePresent {
            return probeTunConnectivityVerification(
                probeKind: probeKind,
                target: target,
                timeoutSeconds: timeoutSeconds
            )
        }
        let cached = adminTunVerificationQueue.sync {
            probeKind == "global" ? cachedTunGlobalConnectivityVerification : cachedTunConnectivityVerification
        }
        if !cached.isEmpty {
            return cached
        }
        refreshAdminTunVerificationCache(sync: false)
        if !adminPacketProcessingActive() {
            return Self.iOSVerificationResult(
                label: probeKind == "global" ? "TUN global connectivity verified" : "TUN connectivity verified",
                ok: false,
                state: "skipped",
                summary: "\(probeKind == "global" ? "TUN global connectivity verified" : "TUN connectivity verified"): skipped",
                detail: "Packet processing is not active yet.",
                target: target.trimmingCharacters(in: .whitespacesAndNewlines),
                method: "internal_icmp_echo"
            )
        }
        return pendingTunConnectivityVerification(probeKind: probeKind, target: target)
    }

    private func adminPeersSnapshotUncached(
        bridgeSnapshot: [String: Any]? = nil,
        connections: [String: Any]? = nil
    ) -> [[String: Any]] {
        let bridgeSnapshot = bridgeSnapshot ?? adminBridgeSnapshot()
        let connections = connections ?? adminConnectionsSnapshotUncached(bridgeSnapshot: bridgeSnapshot)
        let traffic = adminPeerTraffic(bridgeSnapshot: bridgeSnapshot)
        let openConnections = adminOpenConnections(bridgeSnapshot: bridgeSnapshot)
        let state = adminTransportConnectedState(bridgeSnapshot: bridgeSnapshot) ? "connected" : "connecting"
        let runtimeConfig = adminRuntimeConfigPayload()
        let transport = ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig?["overlay_transport"]) ?? "myudp"
        let configuredEndpoint = adminPeerEndpoint(runtimeConfig: runtimeConfig)
        let transportRuntime = adminTransportRuntimeSnapshot(bridgeSnapshot: bridgeSnapshot)
        let resolvedPeer = adminResolvedPeerSnapshot(transport: transport, transportRuntime: transportRuntime)
        let connectionLayers = ObstacleBridgeAdminSnapshotSupport.connectionLayers(
            from: transportRuntime,
            preferredKind: transport
        )
        let protocolConnected = connectionLayers.first(where: {
            ObstacleBridgeRuntimeConfig.stringValue(from: $0["layer"])?.lowercased() == "transport"
        })?["connected"] as? Bool
            ?? adminBoolValue(transportRuntime["overlay_connected"])
        let myudpRuntime = transportRuntime["myudp"] as? [String: Any] ?? [:]
        let protocolStats = ObstacleBridgeAdminSnapshotSupport.selectedProtocolStats(
            from: transportRuntime,
            preferredKind: transport
        )
        let myudpProtocolStats = myudpRuntime["protocol_stats"] as? [String: Any] ?? [:]
        let peer: [String: Any] = [
            "id": 1,
            "transport": transport,
            "state": state,
            "connected": protocolConnected,
            "listen": NSNull(),
            "peer": resolvedPeer ?? configuredEndpoint,
            "resolved_peer": resolvedPeer ?? NSNull(),
            "resolved_peer_host": resolvedPeer?["host"] ?? NSNull(),
            "resolved_peer_port": resolvedPeer?["port"] ?? NSNull(),
            "resolved_peer_family": resolvedPeer?["family"] ?? NSNull(),
            "observed_public_ip": sharedOverlayLayerTransportAdapter?.observedPublicIPSnapshot() ?? "",
            "observed_public_port": sharedOverlayLayerTransportAdapter?.observedPublicPortSnapshot() ?? NSNull(),
            "decode_errors": 0,
            "inflight": protocolStats["inflight"] ?? 0,
            "last_incoming_age_seconds": ObstacleBridgeAdminSnapshotSupport.peerLastIncomingAgeSeconds(
                from: transportRuntime,
                preferredKind: transport
            ),
            "rtt_est_ms": ObstacleBridgeAdminSnapshotSupport.peerMetric(
                "rtt_est_ms",
                from: transportRuntime,
                preferredKind: transport
            ),
            "transmit_delay_est_ms": ObstacleBridgeAdminSnapshotSupport.peerMetric(
                "transmit_delay_est_ms",
                from: transportRuntime,
                preferredKind: transport
            ),
            "traffic": traffic,
            "open_connections": openConnections,
            "connection_layers": connectionLayers,
            "secure_link": adminSecureLinkSnapshot(
                state: state,
                transportRuntime: transportRuntime,
                transportConnected: protocolConnected
            ),
            "compress_layer": adminCompressLayerSnapshot() ?? NSNull(),
            "throttle": ObstacleBridgeAdminSnapshotSupport.peerThrottleSnapshot(peerID: 1, connectionsSnapshot: connections),
            "runtime": transportRuntime,
            "myudp": [
                "buffered_frames": myudpProtocolStats["buffered_frames"] ?? 0,
                "first_pass": myudpProtocolStats["first_pass"] ?? 0,
                "repeated_once": myudpProtocolStats["repeated_once"] ?? 0,
                "repeated_multiple": myudpProtocolStats["repeated_multiple"] ?? 0,
                "confirmed_total": myudpProtocolStats["confirmed_total"] ?? 0,
                "frames_to_securelink": myudpProtocolStats["frames_to_securelink"] ?? 0,
                "frames_from_securelink": myudpProtocolStats["frames_from_securelink"] ?? 0,
            ],
        ]
        return [ObstacleBridgeAdminSnapshotSupport.canonicalPeerEnvelope(peer)]
    }

    private func adminTransportConnectedState(bridgeSnapshot: [String: Any]) -> Bool {
        guard adminBoolValue(bridgeSnapshot["active"]) else {
            return false
        }
        let transport = ObstacleBridgeRuntimeConfig.stringValue(from: adminRuntimeConfigPayload()?["overlay_transport"]) ?? "myudp"
        let transportRuntime = bridgeSnapshot["transport_runtime"] as? [String: Any] ?? [:]
        let layeredReady = ObstacleBridgeAdminSnapshotSupport.appReady(
            from: transportRuntime,
            preferredKind: transport
        )
        if transport != "myudp" {
            return layeredReady
        }
        let myudpRuntime = bridgeSnapshot["myudp_runtime"] as? [String: Any] ?? transportRuntime
        return ObstacleBridgeAdminSnapshotSupport.transportConnected(
            lastRttOKNSValue: myudpRuntime["last_rtt_ok_ns"],
            lastRxWallNSValue: myudpRuntime["last_rx_wall_ns"],
            fallbackConnected: layeredReady || adminBoolValue(myudpRuntime["connected"])
        )
    }

    private func adminMetaSnapshotUncached(bridgeSnapshot: [String: Any]? = nil) -> [String: Any] {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
        let bridgeSnapshot = bridgeSnapshot ?? adminBridgeSnapshot()
        let startedAt = adminStartedAt(bridgeSnapshot: bridgeSnapshot)
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        var metadata = ObstacleBridgeAdminSnapshotSupport.metaEnvelope(
            runtimeOwner: "IPServer Network Extension",
            runtimeMode: runtimeMode,
            adminWebName: ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["admin_web_name"]) ?? "",
            adminUI: adminUIPayload(runtimeConfig: runtimeConfig),
            securityAdvisor: securityAdvisorPayload(runtimeConfig: runtimeConfig),
            startedAt: startedAt,
            uptimeSec: adminUptimeSeconds(startedAt: startedAt),
            bootstrapState: sharedOverlayBootstrapState,
            transportRuntime: adminTransportRuntimeSnapshot(bridgeSnapshot: bridgeSnapshot),
            compressLayer: adminCompressLayerSnapshot() ?? NSNull(),
            extra: [
                "effective_tunnel_network_settings": effectivePacketTunnelSettingsState,
                "control_actions": [
                "restart_supported": true,
                "reconnect_supported": true,
                "shutdown_supported": false,
                ],
                "secure_link": adminSecureLinkSnapshot(state: packetPumpRunning ? "connected" : "idle"),
                "proxy_provider": proxyProviderSnapshot(),
                "build": buildSummary(),
            ]
        )
        metadata.removeValue(forKey: "dashboard_enabled")
        metadata.removeValue(forKey: "milestone")
        return metadata
    }

    func adminStatusSnapshot() -> [String: Any] {
        guard adminSnapshotCachingEnabled() else {
            return adminStatusSnapshotUncached()
        }
        refreshAdminSnapshotCache(sync: true)
        return cachedStatusOrBuild()
    }

    func adminConnectionsSnapshot() -> [String: Any] {
        guard adminSnapshotCachingEnabled() else {
            return adminConnectionsSnapshotUncached()
        }
        refreshAdminSnapshotCache(sync: true)
        return cachedConnectionsOrBuild()
    }

    func adminTunRoutingSnapshot() -> [String: Any] {
        guard adminSnapshotCachingEnabled() else {
            return adminTunRoutingSnapshotUncached()
        }
        refreshAdminSnapshotCache(sync: true)
        return cachedTunRoutingOrBuild()
    }

    func adminTunRoutingControl(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        guard request.method.uppercased() == "POST" else {
            return ObstacleBridgeAdminAPI.plainTextResponse(statusLine: "HTTP/1.1 405 Method Not Allowed", body: "Method Not Allowed")
        }
        guard let body = request.body,
              let payload = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let enabled = payload["enabled"] as? Bool else {
            return ObstacleBridgeAdminAPI.jsonResponse([
                "ok": false,
                "error": "enabled is required",
            ], statusLine: "HTTP/1.1 400 Bad Request")
        }
        guard adminPacketProcessingActive(), let configuration = packetTunnelConfiguration else {
            return ObstacleBridgeAdminAPI.jsonResponse([
                "ok": false,
                "enabled": false,
                "startup_enabled": true,
                "supported": true,
                "error": "Network extension is not active",
            ], statusLine: "HTTP/1.1 409 Conflict")
        }

        let previousEnabled = tunRoutingEnabled
        let previousSettingsState = PacketTunnelSettingsSnapshot(effectivePacketTunnelSettingsState)
        tunRoutingEnabled = enabled
        effectivePacketTunnelSettingsState = Self.packetTunnelSettingsSnapshot(
            configuration,
            includeRoutes: enabled
        )
        let settings = configuration.makeNetworkSettings(includeRoutes: enabled)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.tunRoutingEnabled = previousEnabled
                self.effectivePacketTunnelSettingsState = previousSettingsState.value
                self.recordNativeEvent(
                    "tun_routing_control_failed",
                    fields: ["enabled": enabled, "error": error.localizedDescription]
                )
                self.updateProviderState(
                    "tun_routing_control_failed",
                    extraFields: ["enabled": enabled, "error": error.localizedDescription]
                )
                return
            }
            self.recordNativeEvent("tun_routing_control_applied", fields: ["enabled": enabled])
            self.updateProviderState("tun_routing_control_applied", extraFields: ["enabled": enabled])
        }
        return ObstacleBridgeAdminAPI.jsonResponse([
            "ok": true,
            "enabled": enabled,
            "startup_enabled": true,
            "supported": true,
        ])
    }

    func adminPeersSnapshot() -> [[String: Any]] {
        guard adminSnapshotCachingEnabled() else {
            return adminPeersSnapshotUncached()
        }
        refreshAdminSnapshotCache(sync: true)
        return cachedPeersOrBuild()
    }

    func adminMetaSnapshot() -> [String: Any] {
        guard adminSnapshotCachingEnabled() else {
            return adminMetaSnapshotUncached()
        }
        refreshAdminSnapshotCache(sync: true)
        return cachedMetaOrBuild()
    }

    func adminConfigSnapshot() -> [String: Any] {
        ObstacleBridgeAdminSnapshotSupport.configEnvelope(
            config: ObstacleBridgeRuntimeConfig.maskedConfigSnapshot(adminRuntimeConfigPayload() ?? [:]),
            schema: ObstacleBridgeRuntimeConfig.configSchemaSnapshot()
        )
    }

    func adminConfigChallenge(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        ObstacleBridgeAdminConfigSupport.configChallengeResponse(
            request: request,
            authRequired: adminAuthRequired(),
            authenticated: adminIsAuthenticated(headers: request.headers),
            challengeIssuer: { [weak self] updates in
                guard let self else {
                    throw NSError(domain: "ObstacleBridge.IPServer", code: 27, userInfo: [NSLocalizedDescriptionKey: "provider unavailable"])
                }
                return try self.adminConfigChallengeStore.issueChallenge(updates: updates)
            }
        )
    }

    func adminAuthRequired() -> Bool {
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        if ObstacleBridgeRuntimeConfig.boolValue(from: runtimeConfig["admin_web_auth_disable"]) ?? false {
            return false
        }
        return !adminAuthUsername().isEmpty && !adminAuthPassword().isEmpty
    }

    func adminIsAuthenticated(headers: [String: String]) -> Bool {
        adminAuth.isAuthenticated(headers: headers)
    }

    func adminAuthState(headers: [String: String]) -> [String: Any] {
        adminAuth.authState(headers: headers)
    }

    func adminAuthChallenge(method: String) -> ObstacleBridgeAdminAPIResponse {
        adminAuth.authChallenge(method: method)
    }

    func adminAuthLogin(method: String, body: Data?) -> ObstacleBridgeAdminAPIResponse {
        adminAuth.authLogin(method: method, body: body)
    }

    func adminAuthLogout(method: String, headers: [String: String]) -> ObstacleBridgeAdminAPIResponse {
        adminAuth.authLogout(method: method, headers: headers)
    }

    func adminOnboardingConnectionProfiles() -> [[String: Any]] {
        ObstacleBridgeOnboarding.connectionProfiles(runtimeConfig: adminRuntimeConfigPayload() ?? [:])
    }

    func adminOnboardingBlueprints() -> [[String: Any]] {
        []
    }

    func adminOnboardingInviteGenerate(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        let profiles = adminOnboardingConnectionProfiles()
        return ObstacleBridgeAdminConfigSupport.inviteGenerateResponse(
            method: request.method,
            body: request.body,
            runtimeConfig: adminRuntimeConfigPayload() ?? [:],
            profiles: profiles,
            encryptSecrets: ObstacleBridgeConfigSecretCodec.encryptPayload
        )
    }

    func adminOnboardingInvitePreview(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        ObstacleBridgeAdminConfigSupport.invitePreviewResponse(
            method: request.method,
            body: request.body,
            decryptSecrets: ObstacleBridgeConfigSecretCodec.decryptPayload
        )
    }

    func adminUpdateConfig(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        let payload: [String: Any]
        switch ObstacleBridgeAdminConfigSupport.jsonObjectBody(method: request.method, expectedMethod: "POST", body: request.body) {
        case .response(let response):
            return response
        case .payload(let value):
            payload = value
        }
        let updates: [String: Any]
        switch ObstacleBridgeAdminConfigSupport.updatesObject(from: payload) {
        case .response(let response):
            return response
        case .payload(let value):
            updates = value
        }

        if let response = ObstacleBridgeAdminConfigSupport.validateConfigChallengePayload(
            payload: payload,
            updates: updates,
            authRequired: adminAuthRequired(),
            challengeValidator: { [weak self] challengeID, proof, updates in
                self?.adminConfigChallengeStore.validate(challengeID: challengeID, proof: proof, updates: updates)
            }
        ) {
            return response
        }

        do {
            try persistAdminConfigUpdates(updates)
        } catch {
            return ObstacleBridgeAdminAPI.jsonResponse([
                "ok": false,
                "error": error.localizedDescription,
            ], statusLine: "HTTP/1.1 400 Bad Request")
        }

        let restartAfterSave = (payload["restart_after_save"] as? Bool) ?? false
        if restartAfterSave {
            scheduleEmbeddedRuntimeReload(action: "restart_after_save")
        }
        if updates.keys.contains(where: { ["admin_web_auth_disable", "admin_web_username", "admin_web_password", "secure_link_psk"].contains($0) }) {
            adminConfigChallengeStore.reset()
            adminAuth.resetState()
        }
        return ObstacleBridgeAdminConfigSupport.configUpdateSuccessResponse(
            maskedConfig: ObstacleBridgeRuntimeConfig.maskedConfigSnapshot(adminRuntimeConfigPayload() ?? [:]),
            restartAfterSave: restartAfterSave,
            restartEmbedded: restartAfterSave
        )
    }

    func adminLogLines(limit: Int) -> [String] {
        guard let url = adminNativeProviderLogURL() else {
            return []
        }
        let boundedLimit = max(1, min(limit, 1000))
        return nativeProviderLogQueue.sync {
            Self.tailNativeProviderLog(at: url, limit: boundedLimit)
        }
    }

    /// Reads at most `nativeProviderLogTailMaximumBytes` from the end of the
    /// current file.  This intentionally returns fewer than `limit` lines if
    /// the requested history exceeds that byte budget.
    private static func tailNativeProviderLog(at url: URL, limit: Int) -> [String] {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return [] }
        defer { try? handle.close() }
        let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard fileSize > 0 else { return [] }

        var offset = UInt64(fileSize)
        var tail = Data()
        while offset > 0, tail.count < nativeProviderLogTailMaximumBytes {
            let count = min(nativeProviderLogTailReadBlockBytes, Int(offset), nativeProviderLogTailMaximumBytes - tail.count)
            offset -= UInt64(count)
            try? handle.seek(toOffset: offset)
            let block = handle.readData(ofLength: count)
            tail.insert(contentsOf: block, at: 0)
            if tail.reduce(into: 0, { $0 += $1 == 0x0A ? 1 : 0 }) > limit {
                break
            }
        }

        var text = String(decoding: tail, as: UTF8.self)
        if offset > 0, let newline = text.firstIndex(of: "\n") {
            text.removeSubrange(...newline)
        }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        if offset > 0 {
            let retained = Array(lines.suffix(max(0, limit - 1)))
            return ["[older native provider diagnostic lines omitted by bounded Admin tail read]"] + retained
        }
        return Array(lines.suffix(limit))
    }

    func adminLoggingWorkerStatus() -> [String: Any] {
        // iOS has no private desktop collector, but preserves the shared
        // Admin shape so WebAdmin never branches by product.
        ["state": "off"]
    }

    func adminRequestRestart() -> [String: Any] {
        scheduleEmbeddedRuntimeReload(action: "restart")
        return [
            "ok": true,
            "restart_requested": true,
            "restart_supported": true,
            "restart_delay_sec": 0,
            "restart_embedded": true,
            "restart_mode": "immediate",
        ]
    }

    func adminRequestReconnect() -> [String: Any] {
        // A myUDP reconnect must not recreate the packet-tunnel runtime: that
        // tears down its ChannelMux owner and closes all local TCP services.
        if let result = swiftSimpleUDPPeerBridge?.requestTransportReconnect(),
           result["ok"] as? Bool == true {
            return [
                "ok": true,
                "reconnect_requested": true,
                "reconnect_supported": true,
                "restart_embedded": false,
                "reconnect_mode": "transport_epoch",
                "preserved_service_channels": true,
            ]
        }
        scheduleEmbeddedRuntimeReload(action: "reconnect")
        return [
            "ok": true,
            "reconnect_requested": true,
            "reconnect_supported": true,
            "restart_embedded": true,
        ]
    }

    func adminRequestRestart(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        guard request.method.uppercased() == "POST" else {
            return ObstacleBridgeAdminAPI.plainTextResponse(statusLine: "HTTP/1.1 405 Method Not Allowed", body: "Method Not Allowed")
        }
        if let forbidden = adminAuth.validateBearer(headers: request.headers) {
            return forbidden
        }
        return ObstacleBridgeAdminAPI.jsonResponse(adminRequestRestart())
    }

    func adminRequestReconnect(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        guard request.method.uppercased() == "POST" else {
            return ObstacleBridgeAdminAPI.plainTextResponse(statusLine: "HTTP/1.1 405 Method Not Allowed", body: "Method Not Allowed")
        }
        if let forbidden = adminAuth.validateBearer(headers: request.headers) {
            return forbidden
        }
        return ObstacleBridgeAdminAPI.jsonResponse(adminRequestReconnect())
    }

    func adminRequestSecureLinkRekey(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        guard request.method.uppercased() == "POST" else {
            return ObstacleBridgeAdminAPI.plainTextResponse(statusLine: "HTTP/1.1 405 Method Not Allowed", body: "Method Not Allowed")
        }
        if let forbidden = adminAuth.validateBearer(headers: request.headers) {
            return forbidden
        }
        guard let payload = swiftSimpleUDPPeerBridge?.requestSecureLinkRekey() else {
            return ObstacleBridgeAdminAPI.jsonResponse([
                "ok": false,
                "reason": "runtime_unavailable",
            ], statusLine: "HTTP/1.1 400 Bad Request")
        }
        let statusLine = (payload["ok"] as? Bool) == true ? "HTTP/1.1 200 OK" : "HTTP/1.1 400 Bad Request"
        return ObstacleBridgeAdminAPI.jsonResponse(payload, statusLine: statusLine)
    }

    func adminRequestShutdown(request: ObstacleBridgeAdminAPIRequest) -> ObstacleBridgeAdminAPIResponse {
        guard request.method.uppercased() == "POST" else {
            return ObstacleBridgeAdminAPI.plainTextResponse(statusLine: "HTTP/1.1 405 Method Not Allowed", body: "Method Not Allowed")
        }
        if let forbidden = adminAuth.validateBearer(headers: request.headers) {
            return forbidden
        }
        return ObstacleBridgeAdminAPI.jsonResponse(adminRequestShutdown())
    }

    private func adminRuntimeDependenciesPayload() -> [String: Any] {
        ObstacleBridgeAdminWebSupport.adminRuntimeDependenciesPayload()
    }

    private func adminUIPayload(runtimeConfig: [String: Any]) -> [String: Any] {
        ObstacleBridgeAdminWebSupport.adminUIPayload(
            runtimeConfig: runtimeConfig,
            platform: "ios",
            runtimeDependencies: adminRuntimeDependenciesPayload()
        )
    }

    private func securityAdvisorPayload(runtimeConfig: [String: Any]) -> [String: Any] {
        ObstacleBridgeAdminWebSupport.securityAdvisorPayload(
            runtimeConfig: runtimeConfig,
            bindHostFallback: "127.0.0.1"
        )
    }

    private func adminAuthUsername() -> String {
        ObstacleBridgeRuntimeConfig.stringValue(from: adminRuntimeConfigPayload()?["admin_web_username"]) ?? ""
    }

    private func adminAuthPassword() -> String {
        ObstacleBridgeRuntimeConfig.stringValue(from: adminRuntimeConfigPayload()?["admin_web_password"]) ?? ""
    }

    private func adminWebToken() -> String {
        ObstacleBridgeRuntimeConfig.stringValue(from: adminRuntimeConfigPayload()?["admin_web_token"]) ?? ""
    }

    private func adminSessionCookieScope() -> String {
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        let bindHost = ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["admin_web_bind"]) ?? "127.0.0.1"
        let port = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["admin_web_port"]) ?? 18080
        let path = ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["admin_web_path"]) ?? "/"
        return [bindHost, String(port), path].joined(separator: "|")
    }

    private func adminRuntimeConfigPayload() -> [String: Any]? {
        if let payload = loadSharedRuntimeConfigJSON() {
            return ObstacleBridgeRuntimeConfig.flatten(payload)
        }
        let providerConfiguration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        if let runtimeConfig = Self.decodedProviderRuntimeConfig(providerConfiguration) {
            return ObstacleBridgeRuntimeConfig.flatten(runtimeConfig)
        }
        return nil
    }

    private func adminRuntimeConfigRawPayload() -> [String: Any] {
        if let payload = loadSharedRuntimeConfigJSON() {
            return payload
        }
        let providerConfiguration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        if let runtimeConfig = Self.decodedProviderRuntimeConfig(providerConfiguration) {
            return runtimeConfig
        }
        return [:]
    }

    private func persistAdminConfigUpdates(_ updates: [String: Any]) throws {
        let currentRawConfig = adminRuntimeConfigRawPayload()
        let currentRuntimeConfig = ObstacleBridgeRuntimeConfig.flatten(currentRawConfig)
        let result = try ObstacleBridgeAdminConfigSupport.validatedNextRawConfig(
            currentRawConfig: currentRawConfig,
            currentRuntimeConfig: currentRuntimeConfig,
            updates: updates,
            configurationPolicy: ObstacleBridgeRuntimeConfig.adminConfigPolicy()
        )
        let nextRawConfig = result.nextRawConfig
        try persistSharedRuntimeConfigJSON(nextRawConfig)
        recordNativeEvent("admin_config_updated", fields: ["keys": result.normalizedKeys])
    }

    private func persistSharedRuntimeConfigJSON(_ payload: [String: Any]) throws {
        guard let url = runtimeConfigURL() else {
            throw NSError(domain: errorDomain, code: 26, userInfo: [NSLocalizedDescriptionKey: "shared config location unavailable"])
        }
        let directoryURL = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        let persistedPayload = try ObstacleBridgeConfigSecretCodec.encryptPayload(payload)
        let data = try JSONSerialization.data(withJSONObject: persistedPayload, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: url, options: [.atomic])
    }

    private func adminBridgeSnapshot() -> [String: Any] {
        swiftSimpleUDPPeerBridge?.snapshot() ?? [:]
    }

    private func adminStartedAt(bridgeSnapshot: [String: Any]) -> TimeInterval {
        if let startedAt = bridgeSnapshot["started_at"] as? TimeInterval {
            return startedAt
        }
        if let startedAt = bridgeSnapshot["started_at"] as? NSNumber {
            return startedAt.doubleValue
        }
        return providerStartedAt
    }

    private func adminUptimeSeconds(startedAt: TimeInterval) -> Int {
        max(0, Int(Date().timeIntervalSince1970 - startedAt))
    }

    private func adminTransportRuntimeSnapshot(bridgeSnapshot: [String: Any]) -> [String: Any] {
        let overlayConnected = adminTransportConnectedState(bridgeSnapshot: bridgeSnapshot)
        let transport = ObstacleBridgeRuntimeConfig.stringValue(from: adminRuntimeConfigPayload()?["overlay_transport"]) ?? "myudp"
        let transportRuntime = bridgeSnapshot["transport_runtime"] as? [String: Any] ?? [:]
        let myudpRuntime = bridgeSnapshot["myudp_runtime"] as? [String: Any] ?? (transport == "myudp" ? transportRuntime : [:])
        let tcpRuntime: [String: Any]? = transport == "tcp"
            ? transportRuntime
            : [
                "overlay_connected": overlayConnected,
                "listener_count": adminIntValue(bridgeSnapshot["tcp_listener_count"]),
                "server_connection_count": adminIntValue(bridgeSnapshot["tcp_server_connection_count"]),
                "client_connection_count": adminIntValue(bridgeSnapshot["tcp_client_connection_count"]),
            ]
        let websocketRuntime: [String: Any]? = transport == "ws" ? transportRuntime : nil
        let quicRuntime: [String: Any]? = transport == "quic" ? transportRuntime : nil
        return ObstacleBridgeAdminSnapshotSupport.transportRuntimeEnvelope(
            kind: transport,
            status: sharedOverlayBootstrapState["status"] ?? "unknown",
            myudp: myudpRuntime,
            tcp: tcpRuntime,
            quic: quicRuntime,
            websocket: websocketRuntime,
            extra: [
                "packetflow_bridge": ObstacleBridgePacketFlowBridge.bridgeStateSnapshot(),
                "swift_udp_bridge_state": bridgeSnapshot,
            ]
        )
    }

    private func adminPeerTraffic(bridgeSnapshot: [String: Any]) -> [String: Any] {
        let bridgeRows = swiftSimpleUDPPeerBridge?.connectionRows()
        let tcpRows = bridgeRows?.tcp ?? []
        let udpRows = bridgeRows?.udp ?? []
        let tunRows = bridgeRows?.tun ?? []

        var rxBytes = adminIntValue(bridgeSnapshot["bytes_to_system"])
        var txBytes = adminIntValue(bridgeSnapshot["bytes_from_system"])
        for row in tcpRows + udpRows + tunRows {
            guard let stats = row["stats"] as? [String: Any] else {
                continue
            }
            rxBytes += adminIntValue(stats["rx_bytes"])
            txBytes += adminIntValue(stats["tx_bytes"])
        }

        peerTrafficRateLock.lock()
        defer { peerTrafficRateLock.unlock() }

        let now = Date().timeIntervalSince1970
        var rxRate = 0.0
        var txRate = 0.0
        if let previous = peerTrafficRateState {
            let dt = now - previous.timestamp
            if dt > 0 {
                rxRate = Double(max(0, rxBytes - previous.rxBytes)) / dt
                txRate = Double(max(0, txBytes - previous.txBytes)) / dt
            }
        }
        peerTrafficRateState = (timestamp: now, rxBytes: rxBytes, txBytes: txBytes)

        return [
            "rx_bytes": rxBytes,
            "tx_bytes": txBytes,
            "rx_bytes_per_sec": rxRate,
            "tx_bytes_per_sec": txRate,
        ]
    }

    private func adminOpenConnections(bridgeSnapshot: [String: Any]) -> [String: Any] {
        let transportRuntime = bridgeSnapshot["transport_runtime"] as? [String: Any] ?? [:]
        return [
            "udp": 0,
            "tcp": adminIntValue(bridgeSnapshot["tcp_server_connection_count"]) + adminIntValue(bridgeSnapshot["tcp_client_connection_count"]),
            "tun": max(packetPumpRunning ? 1 : 0, adminIntValue(transportRuntime["tun_channels"])),
        ]
    }

    private func adminConnectionRow(
        for spec: ObstacleBridgeRuntimeServiceSpec,
        state: String,
        stats: [String: Any] = [
            "tx_bytes": 0,
            "rx_bytes": 0,
        ]
    ) -> [String: Any] {
        [
            "svc_id": spec.svcID,
            "service_name": spec.name ?? "svc_\(spec.svcID)",
            "state": state,
            "listen_protocol": spec.listenProtocol,
            "local_bind": spec.listenBind,
            "local_port": spec.listenPort,
            "remote_destination": [
                "host": spec.targetHost,
                "port": spec.targetPort,
            ],
            "stats": stats,
        ]
    }

    private func adminIntValue(_ value: Any?) -> Int {
        if let value = value as? Int {
            return value
        }
        if let value = value as? NSNumber {
            return value.intValue
        }
        return 0
    }

    private func adminBoolValue(_ value: Any?) -> Bool {
        if let value = value as? Bool {
            return value
        }
        if let value = value as? NSNumber {
            return value.boolValue
        }
        return false
    }

    private func adminPeerEndpoint(runtimeConfig: [String: Any]?) -> Any {
        guard let runtimeConfig else {
            return NSNull()
        }
        let transport = ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["overlay_transport"]) ?? "myudp"
        let host = ObstacleBridgeRuntimeConfig.peerHost(for: transport, payload: runtimeConfig) ?? ""
        let port: Any
        switch transport {
        case "tcp":
            port = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["tcp_peer_port"]) ?? NSNull()
        case "ws":
            port = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["ws_peer_port"]) ?? NSNull()
        case "quic":
            port = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["quic_peer_port"]) ?? NSNull()
        default:
            port = ObstacleBridgeRuntimeConfig.intValue(from: runtimeConfig["udp_peer_port"]) ?? NSNull()
        }
        guard !host.isEmpty else {
            return NSNull()
        }
        return ["host": host, "port": port]
    }

    private func adminResolvedPeerSnapshot(transport: String, transportRuntime: [String: Any]) -> [String: Any]? {
        let selectedRuntime = ObstacleBridgeAdminSnapshotSupport.selectedTransportRuntime(
            from: transportRuntime,
            preferredKind: transport
        )
        let host =
            ObstacleBridgeRuntimeConfig.stringValue(from: selectedRuntime["overlay_peer_host"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: selectedRuntime["resolved_peer_host"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: transportRuntime["overlay_peer_host"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: transportRuntime["resolved_peer_host"])
            ?? ""
        guard !host.isEmpty else {
            return nil
        }
        let port =
            ObstacleBridgeRuntimeConfig.intValue(from: selectedRuntime["overlay_peer_port"])
            ?? ObstacleBridgeRuntimeConfig.intValue(from: selectedRuntime["resolved_peer_port"])
            ?? ObstacleBridgeRuntimeConfig.intValue(from: transportRuntime["overlay_peer_port"])
            ?? ObstacleBridgeRuntimeConfig.intValue(from: transportRuntime["resolved_peer_port"])
        let family =
            ObstacleBridgeRuntimeConfig.stringValue(from: selectedRuntime["overlay_peer_family"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: selectedRuntime["resolved_peer_family"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: transportRuntime["overlay_peer_family"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: transportRuntime["resolved_peer_family"])
            ?? ""
        var snapshot: [String: Any] = [
            "host": host,
            "port": port ?? NSNull(),
        ]
        if !family.isEmpty {
            snapshot["family"] = family
        }
        return snapshot
    }

    private func adminTunRoutingVerificationPayload(payload: [String: Any]) -> [String: Any] {
        let runtimeConfig = adminRuntimeConfigPayload() ?? [:]
        let tunRouting = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: runtimeConfig)
        let expected4 = (tunRouting?.tunnelAddress ?? PacketTunnelProvider.defaultTunnelAddress)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let expected6 = (tunRouting?.tunnelAddress6 ?? PacketTunnelProvider.defaultTunnelAddress6)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let observed = Self.iOSTunObservedAddresses(from: effectivePacketTunnelSettingsState)
        let observed4 = observed["ipv4"] as? [String] ?? []
        let observed6 = observed["ipv6"] as? [String] ?? []
        let addressesPresent = !effectivePacketTunnelSettingsState.isEmpty
            && (expected4.isEmpty || observed4.contains(expected4))
            && (expected6.isEmpty || observed6.contains(expected6))
        let configOK = addressesPresent
        let configDetail: String
        if effectivePacketTunnelSettingsState.isEmpty {
            configDetail = "Network Extension tunnel settings are not applied yet."
        } else if addressesPresent && !adminPacketProcessingActive() {
            configDetail = "Observed Network Extension addresses: IPv4 \(observed4.isEmpty ? "-" : observed4.joined(separator: ", ")), IPv6 \(observed6.isEmpty ? "-" : observed6.joined(separator: ", ")). Packet processing is not active yet."
        } else {
            configDetail = "Observed Network Extension addresses: IPv4 \(observed4.isEmpty ? "-" : observed4.joined(separator: ", ")), IPv6 \(observed6.isEmpty ? "-" : observed6.joined(separator: ", "))."
        }
        let peerTarget = {
            let gateway4 = (tunRouting?.tunnelGateway ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !gateway4.isEmpty {
                return gateway4
            }
            return (tunRouting?.tunnelGateway6 ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        }()
        let globalHost = (ObstacleBridgeRuntimeConfig.stringValue(from: runtimeConfig["global_connectivity_host"])
            ?? ObstacleBridgeRuntimeConfig.stringValue(from: (runtimeConfig["TUN_routing"] as? [String: Any])?["global_connectivity_host"])
            ?? "google.de")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return [
            "ifname": "NEPacketTunnelFlow",
            "observed_addresses": observed,
            "global_connectivity_host": globalHost,
            "tun_config": Self.iOSVerificationResult(
                label: "TUN config verified",
                ok: configOK,
                state: configOK ? "verified" : "failed",
                summary: "TUN config verified\(configOK ? "" : ": failed")",
                detail: configDetail,
                method: "network_extension_settings"
            ),
            "tun_connectivity": cachedTunConnectivityVerificationOrProbe(
                probeKind: "peer",
                target: peerTarget,
                timeoutSeconds: 2.0
            ),
            "tun_global_connectivity": cachedTunConnectivityVerificationOrProbe(
                probeKind: "global",
                target: globalHost,
                timeoutSeconds: 2.5
            ),
        ]
    }

    private static func iOSTunObservedAddresses(from settings: [String: Any]) -> [String: Any] {
        var ipv4: [String] = []
        var ipv6: [String] = []
        if let address = settings["tunnel_address"] as? String,
           !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            ipv4.append(address)
        }
        if let address = settings["tunnel_address6"] as? String,
           !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            ipv6.append(address)
        }
        return [
            "ok": !settings.isEmpty,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "detail": settings.isEmpty ? "Network Extension tunnel settings are not applied yet." : "",
        ]
    }

    private static func iOSVerificationResult(
        label: String,
        ok: Bool,
        state: String,
        summary: String,
        detail: String,
        target: String = "",
        method: String,
        nameResolution: [String: Any] = [:],
        port: Int? = nil
    ) -> [String: Any] {
        var payload: [String: Any] = [
            "label": label,
            "ok": ok,
            "state": state,
            "summary": summary,
            "detail": detail,
            "target": target,
            "method": method,
            "name_resolution": nameResolution,
            "checked_at_unix_ts": Date().timeIntervalSince1970,
        ]
        if let port {
            payload["port"] = port
        }
        return payload
    }

    private func probeTunConnectivityVerification(
        probeKind: String,
        target: String,
        timeoutSeconds: TimeInterval
    ) -> [String: Any] {
        let label = probeKind == "global" ? "TUN global connectivity verified" : "TUN connectivity verified"
        let trimmedTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let bridge = swiftSimpleUDPPeerBridge else {
            return Self.iOSVerificationResult(
                label: label,
                ok: false,
                state: "skipped",
                summary: "\(label): skipped",
                detail: "Swift TUN bridge is not active.",
                target: trimmedTarget,
                method: "internal_icmp_echo",
                nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(status: "unknown")
            )
        }
        guard adminPacketProcessingActive() else {
            return Self.iOSVerificationResult(
                label: label,
                ok: false,
                state: "skipped",
                summary: "\(label): skipped",
                detail: "Packet processing is not active yet.",
                target: trimmedTarget,
                method: "internal_icmp_echo",
                nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(status: "unknown")
            )
        }
        return bridge.probeTunConnectivity(
            ifname: "NEPacketTunnelFlow",
            target: trimmedTarget,
            timeoutSeconds: timeoutSeconds,
            probeKind: probeKind
        )
    }

    private static func packetTunnelSettingsSnapshot(
        _ configuration: ObstacleBridgePacketTunnelConfiguration,
        includeRoutes: Bool
    ) -> [String: Any] {
        [
            "peer_host": configuration.peerHost,
            "peer_port": configuration.peerPort.map { Int($0) } ?? NSNull(),
            "tunnel_address": configuration.tunnelAddress,
            "tunnel_subnet_mask": configuration.tunnelSubnetMask,
            "included_routes": (includeRoutes ? configuration.includedRoutes : []).map { ["destination": $0.destinationAddress, "subnet_mask": $0.subnetMask] },
            "excluded_routes": configuration.excludedRoutes.map { ["destination": $0.destinationAddress, "subnet_mask": $0.subnetMask] },
            "tunnel_address6": configuration.tunnelAddress6,
            "tunnel_prefix6": configuration.tunnelPrefix6,
            "included_routes6": (includeRoutes ? configuration.includedRoutes6 : []).map { ["destination": $0.destinationAddress, "network_prefix_length": $0.networkPrefixLength] },
            "excluded_routes6": configuration.excludedRoutes6.map { ["destination": $0.destinationAddress, "network_prefix_length": $0.networkPrefixLength] },
            "dns_servers": configuration.dnsServers,
            "mtu": configuration.mtu,
            "enabled_on_startup": configuration.enabledOnStartup,
            "route_diagnostics": configuration.routeDiagnostics,
        ]
    }

    private static func ipv4RouteCIDRList(_ value: Any?) -> [String] {
        guard let rows = value as? [[String: Any]] else {
            return []
        }
        return rows.compactMap { row in
            guard let destination = row["destination"] as? String, !destination.isEmpty else {
                return nil
            }
            guard let subnetMask = row["subnet_mask"] as? String,
                  let prefix = ipv4PrefixLength(fromSubnetMask: subnetMask)
            else {
                return destination
            }
            return "\(destination)/\(prefix)"
        }
    }

    private static func ipv6RouteCIDRList(_ value: Any?) -> [String] {
        guard let rows = value as? [[String: Any]] else {
            return []
        }
        return rows.compactMap { row in
            guard let destination = row["destination"] as? String, !destination.isEmpty else {
                return nil
            }
            guard let prefix = ObstacleBridgeRuntimeConfig.intValue(from: row["network_prefix_length"]) else {
                return destination
            }
            return "\(destination)/\(prefix)"
        }
    }

    private static func ipv4PrefixLength(fromSubnetMask subnetMask: String) -> Int? {
        let octets = subnetMask.split(separator: ".").compactMap { UInt8(String($0)) }
        guard octets.count == 4 else {
            return nil
        }
        var prefix = 0
        var sawZero = false
        for octet in octets {
            for bit in stride(from: 7, through: 0, by: -1) {
                let set = ((Int(octet) >> bit) & 1) == 1
                if set {
                    guard !sawZero else {
                        return nil
                    }
                    prefix += 1
                } else {
                    sawZero = true
                }
            }
        }
        return prefix
    }

    private func adminCompressLayerSnapshot() -> [String: Any]? {
        guard let runtime = sharedCompressLayerRuntime else {
            return nil
        }
        let snapshot = runtime.statusSnapshot(peerID: nil)
        return [
            "enabled": snapshot.enabled,
            "algorithm": snapshot.algorithm,
            "transport": snapshot.transport,
            "level": snapshot.level,
            "min_bytes": snapshot.minBytes,
            "compress_attempts_total": snapshot.compressAttemptsTotal,
            "compress_applied_total": snapshot.compressAppliedTotal,
            "compress_skipped_no_gain_total": snapshot.compressSkippedNoGainTotal,
            "compress_input_bytes_total": snapshot.compressInputBytesTotal,
            "compress_output_bytes_total": snapshot.compressOutputBytesTotal,
            "decompress_ok_total": snapshot.decompressOKTotal,
            "decompress_fail_total": snapshot.decompressFailTotal,
        ]
    }

    private func adminSecureLinkSnapshot(
        state: String,
        transportRuntime: [String: Any] = [:],
        transportConnected: Bool? = nil
    ) -> [String: Any] {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ipserver_packet_tunnel_provider_source_exists
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_runtime_status_projects_shared_runtime_metrics
        let enabled = ObstacleBridgeRuntimeConfig.boolValue(from: adminRuntimeConfigPayload()?["secure_link"]) ?? false
        let mode = ObstacleBridgeRuntimeConfig.stringValue(from: adminRuntimeConfigPayload()?["secure_link_mode"]) ?? "off"
        guard enabled, let adapter = sharedSecureLinkPskTransportAdapter else {
            transportConnectedSinceUnixTS = nil
            secureLinkLastAuthenticatedUnixTS = nil
            secureLinkLastSessionID = 0
            return [
                "enabled": enabled,
                "mode": mode,
                "state": state,
                "authenticated": false,
                "session_id": NSNull(),
                "rekey_supported": false,
                "rekey_in_progress": false,
                "last_event": "bootstrap",
                "last_event_unix_ts": NSNull(),
                "last_authenticated_unix_ts": NSNull(),
                "connected_since_unix_ts": NSNull(),
                "authenticated_sessions_total": 0,
                "rekeys_completed_total": 0,
                "authenticated_session_total": 0,
                "secure_link_rekey_total": 0,
                "transport_disconnect_total": transportRuntime["transport_disconnect_total"] ?? 0,
                "udp_peer_endpoint_change_total": transportRuntime["udp_peer_endpoint_change_total"] ?? 0,
                "handshake_attempts_total": 0,
                "consecutive_failures": 0,
                "retry_backoff_sec": 0.0,
                "next_retry_unix_ts": NSNull(),
                "frames_from_client_passed_total": 0,
                "frames_from_client_dropped_total": 0,
                "frames_to_client_passed_total": 0,
                "peer_subject_id": "",
                "peer_subject_name": "",
                "peer_roles": [],
                "peer_deployment_id": "",
                "peer_serial": "",
                "issuer_id": "",
                "trust_validation_state": "n/a",
                "trust_failure_reason": "",
                "trust_failure_detail": "",
                "active_material_generation": 0,
                "last_material_reload_unix_ts": NSNull(),
                "last_material_reload_scope": "",
                "last_material_reload_result": "",
                "last_material_reload_detail": "",
                "trust_enforced_unix_ts": NSNull(),
                "disconnect_reason": "",
                "disconnect_detail": "",
            ]
        }

        let snapshot = adapter.statusSnapshot()
        let nowUnixTS = Int(Date().timeIntervalSince1970)
        let displayAuthenticated = snapshot.peerConfirmedAuthenticated
        let previousSessionID = secureLinkLastSessionID
        if let transportConnected {
            if transportConnected {
                if transportConnectedSinceUnixTS == nil {
                    transportConnectedSinceUnixTS = nowUnixTS
                }
            } else {
                transportConnectedSinceUnixTS = nil
            }
        }
        if snapshot.sessionID == 0 {
            secureLinkLastSessionID = 0
        } else {
            if transportConnectedSinceUnixTS == nil {
                transportConnectedSinceUnixTS = nowUnixTS
            }
            secureLinkLastSessionID = snapshot.sessionID
        }
        if displayAuthenticated {
            if secureLinkLastAuthenticatedUnixTS == nil || previousSessionID != snapshot.sessionID {
                secureLinkLastAuthenticatedUnixTS = nowUnixTS
            }
        } else if snapshot.authFailCode != 0 {
            secureLinkLastAuthenticatedUnixTS = nil
        }
        let secureState: String
        if displayAuthenticated {
            secureState = "authenticated"
        } else if snapshot.authFailCode != 0 {
            secureState = "failed"
        } else if state == "listening" {
            secureState = "listening"
        } else if snapshot.sessionID != 0 {
            secureState = "handshaking"
        } else {
            secureState = "waiting_transport"
        }

        return [
            "enabled": true,
            "mode": mode,
            "state": secureState,
            "authenticated": displayAuthenticated,
            "session_id": snapshot.sessionID == 0 ? NSNull() : snapshot.sessionID,
            "rekey_supported": snapshot.rekeySupported,
            "rekey_in_progress": snapshot.rekeyInProgress,
            "last_event": snapshot.lastEvent,
            "last_event_unix_ts": snapshot.lastEventUnixTs ?? NSNull(),
            "last_authenticated_unix_ts": displayAuthenticated ? (secureLinkLastAuthenticatedUnixTS ?? nowUnixTS) : NSNull(),
            "connected_since_unix_ts": transportConnectedSinceUnixTS ?? NSNull(),
            "authenticated_sessions_total": snapshot.authenticatedSessionsTotal,
            "rekeys_completed_total": snapshot.rekeysCompletedTotal,
            "authenticated_session_total": snapshot.authenticatedSessionsTotal,
            "secure_link_rekey_total": snapshot.rekeysCompletedTotal,
            "transport_disconnect_total": transportRuntime["transport_disconnect_total"] ?? 0,
            "udp_peer_endpoint_change_total": transportRuntime["udp_peer_endpoint_change_total"] ?? 0,
            "handshake_attempts_total": snapshot.handshakeAttemptsTotal,
            "consecutive_failures": snapshot.consecutiveFailures,
            "retry_backoff_sec": snapshot.retryBackoffSec,
            "next_retry_unix_ts": snapshot.nextRetryUnixTs ?? NSNull(),
            "last_rekey_trigger": snapshot.lastRekeyTrigger,
            "frames_from_client_passed_total": snapshot.framesFromClientPassedTotal,
            "frames_from_client_dropped_total": snapshot.framesFromClientDroppedTotal,
            "frames_to_client_passed_total": snapshot.framesToClientPassedTotal,
            "peer_subject_id": "",
            "peer_subject_name": "",
            "peer_roles": [],
            "peer_deployment_id": "",
            "peer_serial": "",
            "issuer_id": "",
            "trust_validation_state": snapshot.trustValidationState,
            "trust_failure_reason": snapshot.authFailCode == 0 ? "" : "psk_auth_failed",
            "trust_failure_detail": snapshot.authFailCode == 0 ? "" : "code=\(snapshot.authFailCode)",
            "active_material_generation": snapshot.sessionID == 0 ? 0 : 1,
            "last_material_reload_unix_ts": NSNull(),
            "last_material_reload_scope": "",
            "last_material_reload_result": "",
            "last_material_reload_detail": "",
            "trust_enforced_unix_ts": NSNull(),
            "disconnect_reason": snapshot.disconnectReason,
            "disconnect_detail": snapshot.disconnectDetail,
        ]
    }

    private func adminNativeProviderLogURL() -> URL? {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.com.obstaclebridge.shared"
        ) else {
            return nil
        }
        return containerURL.appendingPathComponent("logs", isDirectory: true).appendingPathComponent("ipserver-native-provider.jsonl")
    }
}

private enum PacketTunnelProviderAdminSnapshotBuilder {
    static func connectionsSnapshot(
        runtimeConfig: [String: Any],
        packetPumpRunning: Bool,
        bridgeSnapshot: [String: Any],
        bridgeRows: (tcp: [[String: Any]], udp: [[String: Any]], tun: [[String: Any]])?
    ) -> [String: Any] {
        let serviceSpecs = ObstacleBridgeRuntimeConfig.ownServerSpecs(from: runtimeConfig, preserveInputIndices: true)
        let tcpConnectedRows = bridgeRows?.tcp ?? []
        let tcpListening = max(intValue(bridgeSnapshot["tcp_listener_count"]), serviceSpecs.filter { $0.listenProtocol == "tcp" }.count)
        let myudpRuntime = bridgeSnapshot["myudp_runtime"] as? [String: Any] ?? [:]
        let tunConnectedRows = bridgeRows?.tun ?? []
        let tunActive = max(packetPumpRunning ? 1 : 0, intValue(myudpRuntime["tun_channels"]), tunConnectedRows.count)
        let tunStats = (myudpRuntime["tun_stats"] as? [String: Int]) ?? [
            "rx_msgs": 0,
            "tx_msgs": 0,
            "rx_bytes": intValue(bridgeSnapshot["bytes_to_system"]),
            "tx_bytes": intValue(bridgeSnapshot["bytes_from_system"]),
        ]

        var tcpRows = serviceSpecs
            .filter { $0.listenProtocol == "tcp" }
            .map { connectionRow(for: $0, state: "listening") }
        tcpRows.append(contentsOf: tcpConnectedRows)
        tcpRows.sort { lhs, rhs in
            let leftListening = String(describing: lhs["state"] ?? "") == "listening"
            let rightListening = String(describing: rhs["state"] ?? "") == "listening"
            if leftListening != rightListening {
                return !leftListening && rightListening
            }
            let leftChan = lhs["chan_id"] as? Int ?? -1
            let rightChan = rhs["chan_id"] as? Int ?? -1
            return leftChan < rightChan
        }

        let udpRows = serviceSpecs
            .filter { $0.listenProtocol == "udp" }
            .map { connectionRow(for: $0, state: "listening") }

        var tunRows = serviceSpecs
            .filter { $0.listenProtocol == "tun" }
            .map { connectionRow(for: $0, state: "listening") }
        tunRows.append(contentsOf: tunConnectedRows)
        if tunConnectedRows.isEmpty, tunActive > 0, let primaryTun = serviceSpecs.first(where: { $0.listenProtocol == "tun" }) {
            tunRows.append(connectionRow(for: primaryTun, state: "connected", stats: tunStats))
        }

        return [
            "counts": [
                "udp": 0,
                "tcp": tcpConnectedRows.count,
                "tun": tunActive,
                "udp_listening": udpRows.count,
                "tcp_listening": tcpListening,
                "tun_listening": tunRows.filter { ($0["state"] as? String) == "listening" }.count,
            ],
            "udp": udpRows,
            "tcp": tcpRows,
            "tun": tunRows,
            "tun_icmp_stage_counts": bridgeSnapshot["tun_icmp_stage_counts"] as? [String: Any] ?? [:],
            "tun_probe_boundary_counts": bridgeSnapshot["tun_probe_boundary_counts"] as? [String: Any] ?? [:],
            "tun_local_reply_stage_counts": bridgeSnapshot["tun_local_reply_stage_counts"] as? [String: Any] ?? [:],
            "tun_probe_last_timeout_diag": bridgeSnapshot["tun_probe_last_timeout_diag"] as? [String: Any] ?? [:],
        ]
    }

    private static func connectionRow(
        for spec: ObstacleBridgeRuntimeServiceSpec,
        state: String,
        stats: [String: Any] = [
            "tx_bytes": 0,
            "rx_bytes": 0,
        ]
    ) -> [String: Any] {
        var row: [String: Any] = [
            "svc_id": spec.svcID,
            "service_name": spec.name ?? "svc_\(spec.svcID)",
            "state": state,
            "listen_protocol": spec.listenProtocol,
            "local_bind": spec.listenBind,
            "local_port": spec.listenPort,
            "remote_destination": [
                "host": spec.targetHost,
                "port": spec.targetPort,
            ],
            "stats": stats,
        ]
        if spec.listenProtocol == "tun",
           spec.targetProtocol == "tun",
           let ownershipValue = ObstacleBridgeChannelMuxCodec.sharedTunOwnershipSnapshot(for: spec.toChannelMuxServiceSpec()),
           let ownership = ObstacleBridgeChannelMuxCodec.foundationObject(from: ownershipValue) as? [String: Any] {
            var runtime = ownership
            runtime["active_peer_bindings"] = []
            runtime["throttle_scopes"] = []
            runtime["drop_counters"] = ["total": 0, "by_reason": [:] as [String: Int]]
            runtime["recent_drops"] = []
            row["shared_tun_ownership"] = runtime
        }
        return row
    }

    private static func intValue(_ value: Any?) -> Int {
        if let value = value as? Int {
            return value
        }
        if let value = value as? NSNumber {
            return value.intValue
        }
        return 0
    }
}

private struct IPv4RouteSpec {
    let destinationAddress: String
    let subnetMask: String
}

private struct IPv6RouteSpec {
    let destinationAddress: String
    let networkPrefixLength: Int
}

private struct TunnelProviderConfiguration {
    let peerHost: String
    let tunnelAddress: String
    let tunnelSubnetMask: String
    let includedRoutes: [IPv4RouteSpec]
    let excludedRoutes: [IPv4RouteSpec]
    let tunnelAddress6: String
    let tunnelPrefix6: Int
    let includedRoutes6: [IPv6RouteSpec]
    let excludedRoutes6: [IPv6RouteSpec]
    let dnsServers: [String]
    let mtu: Int

    private static func normalizePeerHost(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return ""
        }
        let token: String
        if trimmed.contains(",") || trimmed.contains(";") {
            token = trimmed
                .replacingOccurrences(of: ";", with: ",")
                .split(separator: ",")
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                .first(where: { !$0.isEmpty }) ?? trimmed
        } else {
            token = trimmed
        }
        if token.hasPrefix("[") && token.hasSuffix("]") {
            return String(token.dropFirst().dropLast())
        }
        return token
    }

    init(
        _ providerConfiguration: [String: Any]?,
        fallbackRuntimeConfig: [String: Any]? = nil
    ) throws {
        let payload = providerConfiguration ?? [:]
        if let schema = payload["schema"] as? String, !schema.isEmpty,
           schema != "obstaclebridge.ios.packet-tunnel.v1" {
            throw TunnelError.unsupportedSchema
        }

        let runtimeConfig = (payload["runtime_config"] as? [String: Any]) ?? fallbackRuntimeConfig ?? [:]
        let runtimeNetworkFallback = Self.runtimeNetworkFallback(from: runtimeConfig)

        if let peer = payload["peer"] as? [String: Any],
           let host = peer["host"] as? String {
            let normalizedHost = Self.normalizePeerHost(host)
            peerHost = normalizedHost.isEmpty ? "127.0.0.1" : normalizedHost
        } else {
            peerHost = "127.0.0.1"
        }

        let network = payload["network_settings"] as? [String: Any] ?? [:]
        tunnelAddress = (network["tunnel_address"] as? String) ?? PacketTunnelProvider.defaultTunnelAddress
        let prefix = (network["tunnel_prefix"] as? NSNumber)?.intValue ?? PacketTunnelProvider.defaultTunnelPrefix
        tunnelSubnetMask = Self.subnetMask(prefix)
        includedRoutes = try Self.routes(network["included_routes"] as? [String] ?? PacketTunnelProvider.defaultIncludedRoutes)
        excludedRoutes = try Self.routes(network["excluded_routes"] as? [String] ?? PacketTunnelProvider.defaultExcludedRoutes)
        tunnelAddress6 = (network["tunnel_address6"] as? String) ?? PacketTunnelProvider.defaultTunnelAddress6
        tunnelPrefix6 = (network["tunnel_prefix6"] as? NSNumber)?.intValue ?? PacketTunnelProvider.defaultTunnelPrefix6
        includedRoutes6 = try Self.routes6(network["included_routes6"] as? [String] ?? (tunnelAddress6.isEmpty ? [] : PacketTunnelProvider.defaultIncludedRoutes6))
        excludedRoutes6 = try Self.routes6(network["excluded_routes6"] as? [String] ?? (tunnelAddress6.isEmpty ? [] : PacketTunnelProvider.defaultExcludedRoutes6))
        dnsServers = (network["dns_servers"] as? [String]) ?? runtimeNetworkFallback.dnsServers
        mtu = ((network["mtu"] as? NSNumber)?.intValue ?? (network["mtu"] as? Int))
            ?? runtimeNetworkFallback.mtu
            ?? 1500
    }

    private struct RuntimeNetworkFallback {
        let dnsServers: [String]
        let mtu: Int?
    }

    private static func runtimeNetworkFallback(from payload: [String: Any]) -> RuntimeNetworkFallback {
        let routingOverride = ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: payload)
        let dnsServers = routingOverride?.dnsServers
            ?? (payload["dns_servers"] as? [String])
            ?? []
        let mtu = routingOverride?.mtu
            ?? ObstacleBridgeRuntimeConfig.intValue(from: payload["mtu"])
        return RuntimeNetworkFallback(dnsServers: dnsServers, mtu: mtu)
    }

    private static func routes(_ values: [String]) throws -> [IPv4RouteSpec] {
        try values.map { cidr in
            let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
            guard parts.count == 2, let prefix = Int(parts[1]), prefix >= 0, prefix <= 32 else {
                throw TunnelError.invalidRoute(cidr)
            }
            return IPv4RouteSpec(destinationAddress: parts[0], subnetMask: subnetMask(prefix))
        }
    }

    private static func routes6(_ values: [String]) throws -> [IPv6RouteSpec] {
        try values.map { cidr in
            let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
            guard parts.count == 2, let prefix = Int(parts[1]), prefix >= 0, prefix <= 128 else {
                throw TunnelError.invalidRoute(cidr)
            }
            return IPv6RouteSpec(destinationAddress: parts[0], networkPrefixLength: prefix)
        }
    }

    private static func subnetMask(_ prefix: Int) -> String {
        let mask = prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix)
        return [
            (mask >> 24) & 0xff,
            (mask >> 16) & 0xff,
            (mask >> 8) & 0xff,
            mask & 0xff,
        ].map(String.init).joined(separator: ".")
    }
}

private struct SwiftSimpleUDPPeerSettings {
    let runtimeMode: String
    let bindHost: String
    let overlayBindHost: String
    let bindPort: Int
    let peerHost: String
    let peerPort: Int
    let peerResolveFamily: String
    let mtu: Int
    let tunIfname: String
    let tunServiceSpec: ObstacleBridgeChannelMuxCodec.ServiceSpec?
    let tunnelAddress6: String
    let runtimeConfig: [String: Any]
}

// OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_strict_concurrency_build_requires_zero_diagnostics
private final class SwiftSimpleUDPPeerBridge: @unchecked Sendable {
    private static let queueKey = DispatchSpecificKey<UInt8>()
    private static let tunProbeIdentifier: UInt16 = UInt16.random(in: 1...UInt16.max)
    // A socket can remain readable indefinitely under sustained traffic.  The
    // packet-device API takes an owned `[Data]`, so draining until EAGAIN would
    // materialize an unbounded temporary batch in the Network Extension heap.
    private static let maximumSocketDrainPackets = 64
    private static let maximumSocketDrainBytes = 512 * 1024
    private weak var provider: PacketTunnelProvider?
    private let settings: SwiftSimpleUDPPeerSettings
    private let selectedTransport: String
    private let tunnelAddress: String
    private let tunnelAddress6: String
    private let tcpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec]
    private let udpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec]
    #if OB_IPSERVER_SWIFT_PROBE
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_simulator_packet_queue_preserves_boundaries_and_reports_overflow
    // OBSTACLEBRIDGE-MEMORY-ALLOW: reason=callback owns no packet data; bounds=simulator sink uses bounded FIFO; test=test_simulator_packet_queue_preserves_boundaries_and_reports_overflow
    private var probePacketSink: ((Data) -> Void)?
    #endif
    private let startupMuxFrames: ObstacleBridgeBoundedDataFIFO
    private let muxInstanceID: UInt64
    private let muxConnectionSeq: UInt32
    private let queue = DispatchQueue(label: "com.obstaclebridge.ipserver.swift-simple-udp-peer")
    private var udpOverlayTransportOwner: ObstacleBridgeUdpOverlayTransportOwner?
    private var tcpOverlayTransportOwner: ObstacleBridgeTcpOverlayTransportOwner?
    private var wsOverlayTransportOwner: ObstacleBridgeWebSocketOverlayTransportOwner?
    private var quicOverlayTransportOwnerBox: AnyObject?
    private var socketFD: Int32 = -1
    private var socketFamily: Int32
    private var peerCandidates: [ResolvedAddress]
    private var peerCandidateIndex = 0
    private var peerAddress: ResolvedAddress
    private var overlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter?
    private var tcpListeners: [Int: NWListener] = [:]
    private var readSource: DispatchSourceRead?
    private var peerFallbackTimer: DispatchSourceTimer?
    private var started = false
    private var startedAt = Date().timeIntervalSince1970
    private var currentPeerSelectedAtNS: UInt64 = 0
    private var lastInboundDatagramNS: UInt64 = 0
    private var packetsFromSystem = 0
    private var packetsToSystem = 0
    private var bytesFromSystem = 0
    private var bytesToSystem = 0
    private var readBatches = 0
    private var writeBatches = 0

    private var peerFallbackIdleNS: UInt64 {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects
        UInt64(max(4.0, ObstacleBridgeRuntimeConfig.doubleValue(from: settings.runtimeConfig["udp_peer_idle_timeout_s"]) ?? 30.0) * 1_000_000_000)
    }

    /// High-rate native transport events are opt-in. Returning `nil` means
    /// the transport owner never constructs per-frame diagnostic fields.
    private func packetBridgeDiagnosticEventSink() -> ((String, [String: Any]) -> Void)? {
        let highRateDiagnosticsEnabled = ObstacleBridgeRuntimeConfig.nativeChannelMuxDiagnosticsEnabled(
            runtimeConfig: settings.runtimeConfig
        )
        return { [weak self] event, fields in
            // Parser/protocol rejections are warning-level operational
            // diagnostics, not high-rate packet tracing.  Preserve them even
            // when native ChannelMux diagnostics are disabled.
            guard highRateDiagnosticsEnabled || fields["severity"] as? String == "warning" else { return }
            self?.provider?.recordPacketBridgeEvent(event, fields: fields)
        }
    }

    private var sendFailures = 0
    private var recvFailures = 0
    private var packetFlowCallbacks = 0
    private var lastFromSystemAt = 0.0
    private var lastToSystemAt = 0.0
    private var tcpListenerFailures = 0
    private var tunProbeSequence: UInt16 = 1
    private var tunProbeWaiters: [ObstacleBridgeTunProbeWaiterKey: ObstacleBridgeTunProbeWaiterState] = [:]
    private var tunProbeHistory: [String: ObstacleBridgeTunProbeHistory] = [:]
    private var tunICMPStageCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeTunICMPStageCounts()
    private var tunProbeBoundaryCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeTunProbeBoundaryCounts()
    private var localReplyStageCounts = ObstacleBridgeTunProbeDiagnosticsSupport.makeLocalReplyStageCounts()
    private var tunProbeLastTimeoutDiag: [String: Any] = [:]

    @available(iOS 15.0, *)
    private var quicOverlayTransportOwner: ObstacleBridgeQuicOverlayTransportOwner? {
        get { quicOverlayTransportOwnerBox as? ObstacleBridgeQuicOverlayTransportOwner }
        set { quicOverlayTransportOwnerBox = newValue }
    }

    init(
        provider: PacketTunnelProvider? = nil,
        settings: SwiftSimpleUDPPeerSettings,
        tunnelAddress: String,
        tunnelAddress6: String,
        tcpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec],
        udpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec] = [],
        startupMuxFrames: [Data] = [],
        muxInstanceID: UInt64 = UInt64.random(in: 1...UInt64.max),
        muxConnectionSeq: UInt32 = UInt32.random(in: 1...UInt32.max),
        overlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter? = nil
    ) throws {
        self.provider = provider
        self.settings = settings
        let configuredTransport = ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["overlay_transport"]) ?? "myudp"
        self.selectedTransport = configuredTransport
            .split(separator: ",")
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .first(where: { !$0.isEmpty }) ?? "myudp"
        self.tunnelAddress = tunnelAddress
        self.tunnelAddress6 = tunnelAddress6
        self.tcpServiceSpecs = tcpServiceSpecs
        self.udpServiceSpecs = udpServiceSpecs
        let boundedStartupMuxFrames = ObstacleBridgeBoundedDataFIFO(limits: .init(maximumItems: 128, maximumBytes: 2 * 1_024 * 1_024))
        for frame in startupMuxFrames { _ = boundedStartupMuxFrames.append(frame) }
        self.startupMuxFrames = boundedStartupMuxFrames
        self.muxInstanceID = muxInstanceID
        self.muxConnectionSeq = muxConnectionSeq
        self.overlayLayerTransportAdapter = overlayLayerTransportAdapter
        let sessionMaxAppPayload = ObstacleBridgeRuntimeConfig.overlaySessionMaxAppPayload(from: settings.runtimeConfig)
        self.queue.setSpecific(key: Self.queueKey, value: 1)
        if settings.runtimeMode == "swift_udp" {
            self.socketFD = -1
            self.socketFamily = AF_INET
            self.peerCandidates = []
            self.peerAddress = try Self.placeholderResolvedAddress()
            if selectedTransport == "tcp" {
                let threshold = ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["tcp_bp_wbuf_threshold"]) ?? 128 * 1024
                let runtime = ObstacleBridgeTcpOverlayRuntime(wbufThreshold: threshold)
                self.tcpOverlayTransportOwner = ObstacleBridgeTcpOverlayTransportOwner(
                    peerHost: settings.peerHost,
                    peerPort: settings.peerPort,
                    peerResolveFamily: settings.peerResolveFamily,
                    bindHost: ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["tcp_bind"]) ?? "0.0.0.0",
                    bindPort: ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["tcp_own_port"]) ?? 0,
                    overlayRuntime: runtime,
                    reconnectRetryDelayMS: ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["overlay_reconnect_retry_delay_ms"]) ?? 30000,
                    sessionMaxAppPayload: sessionMaxAppPayload,
                    overlayLayerTransportAdapter: overlayLayerTransportAdapter,
                    startupMuxFrames: self.startupMuxFrames.snapshot(),
                    startupMuxFramesProvider: { [weak self] instanceID, connectionSeq in
                        guard let self else { return [] }
                        return ObstacleBridgeRuntimeConfig.remoteServiceCatalogMuxFrames(
                            from: self.settings.runtimeConfig,
                            instanceID: instanceID,
                            connectionSeq: connectionSeq
                        )
                    },
                    queue: queue,
                    serviceNameByID: Dictionary(uniqueKeysWithValues: tcpServiceSpecs.map { ($0.svcID, $0.name ?? "") }),
                    tunServiceSpec: settings.tunServiceSpec,
                    tunIfname: settings.tunIfname,
                    tunMTU: settings.mtu,
                    tunLocalAddress: tunnelAddress,
                    tunLocalAddress6: tunnelAddress6,
                    sharedTunDisableOutgoingNormalization: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutgoingNormalization ?? false,
                    sharedTunDisableInflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableInflowFilter ?? false,
                    sharedTunDisableOutflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutflowFilter ?? false,
                    sharedTunDisableScopedThrottle: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableScopedThrottle ?? false,
                    tunPacketSink: { [weak self] packet in self?.deliverPacketToSystem(packet) },
                    muxInstanceID: muxInstanceID,
                    muxConnectionSeq: muxConnectionSeq,
                    eventSink: packetBridgeDiagnosticEventSink()
                )
            } else if selectedTransport == "ws" {
                let payloadMode = ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["ws_payload_mode"]) ?? "binary"
                let maxSize = ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["ws_max_size"]) ?? 65535
                let sendTimeout = ObstacleBridgeRuntimeConfig.doubleValue(from: settings.runtimeConfig["ws_send_timeout"]) ?? 3.0
                let tcpUserTimeout = ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["ws_tcp_user_timeout_ms"]) ?? 10000
                let reconnectGrace = ObstacleBridgeRuntimeConfig.doubleValue(from: settings.runtimeConfig["ws_reconnect_grace"]) ?? 3.0
                let runtime = try ObstacleBridgeWebSocketOverlayRuntime(
                    payloadMode: payloadMode,
                    wsMaxSize: maxSize,
                    sendTimeoutS: sendTimeout,
                    tcpUserTimeoutMS: tcpUserTimeout,
                    reconnectGraceS: reconnectGrace
                )
                self.wsOverlayTransportOwner = ObstacleBridgeWebSocketOverlayTransportOwner(
                    peerHost: settings.peerHost,
                    peerAddresses: ObstacleBridgeRuntimeConfig.wsPeerAddresses(from: settings.runtimeConfig["ws_peer_addresses"]),
                    peerPort: settings.peerPort,
                    peerResolveFamily: settings.peerResolveFamily,
                    useTLS: ObstacleBridgeRuntimeConfig.boolValue(from: settings.runtimeConfig["ws_tls"]) ?? (settings.peerPort == 443),
                    wsPath: ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["ws_path"]) ?? "/",
                    wsSubprotocol: ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["ws_subprotocol"]),
                    overlayRuntime: runtime,
                    reconnectRetryDelayMS: ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["overlay_reconnect_retry_delay_ms"]) ?? 30000,
                    sessionMaxAppPayload: sessionMaxAppPayload,
                    overlayLayerTransportAdapter: overlayLayerTransportAdapter,
                    startupMuxFrames: self.startupMuxFrames.snapshot(),
                    startupMuxFramesProvider: { [weak self] instanceID, connectionSeq in
                        guard let self else { return [] }
                        return ObstacleBridgeRuntimeConfig.remoteServiceCatalogMuxFrames(
                            from: self.settings.runtimeConfig,
                            instanceID: instanceID,
                            connectionSeq: connectionSeq
                        )
                    },
                    queue: queue,
                    serviceNameByID: Dictionary(uniqueKeysWithValues: tcpServiceSpecs.map { ($0.svcID, $0.name ?? "") }),
                    tunServiceSpec: settings.tunServiceSpec,
                    tunIfname: settings.tunIfname,
                    tunMTU: settings.mtu,
                    tunLocalAddress: tunnelAddress,
                    tunLocalAddress6: tunnelAddress6,
                    sharedTunDisableOutgoingNormalization: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutgoingNormalization ?? false,
                    sharedTunDisableInflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableInflowFilter ?? false,
                    sharedTunDisableOutflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutflowFilter ?? false,
                    sharedTunDisableScopedThrottle: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableScopedThrottle ?? false,
                    tunPacketSink: { [weak self] packet in self?.deliverPacketToSystem(packet) },
                    muxInstanceID: muxInstanceID,
                    muxConnectionSeq: muxConnectionSeq,
                    eventSink: packetBridgeDiagnosticEventSink()
                )
            } else if selectedTransport == "quic" {
                if #available(iOS 15.0, *) {
                    self.quicOverlayTransportOwner = ObstacleBridgeQuicOverlayTransportOwner(
                        peerHost: settings.peerHost,
                        peerPort: settings.peerPort,
                        bindHost: ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["quic_bind"]) ?? "::",
                        bindPort: ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["quic_own_port"]) ?? 0,
                        peerResolveFamily: settings.peerResolveFamily,
                        alpn: ObstacleBridgeRuntimeConfig.stringValue(from: settings.runtimeConfig["quic_alpn"]) ?? "hq-29",
                        insecure: ObstacleBridgeRuntimeConfig.boolValue(from: settings.runtimeConfig["quic_insecure"]) ?? false,
                        overlayRuntime: ObstacleBridgeQuicOverlayRuntime(wbufThreshold: 128 * 1024),
                        reconnectRetryDelayMS: ObstacleBridgeRuntimeConfig.intValue(from: settings.runtimeConfig["overlay_reconnect_retry_delay_ms"]) ?? 30000,
                        sessionMaxAppPayload: sessionMaxAppPayload,
                        overlayLayerTransportAdapter: overlayLayerTransportAdapter,
                        startupMuxFrames: self.startupMuxFrames.snapshot(),
                        startupMuxFramesProvider: { [weak self] instanceID, connectionSeq in
                            guard let self else { return [] }
                            return ObstacleBridgeRuntimeConfig.remoteServiceCatalogMuxFrames(
                                from: self.settings.runtimeConfig,
                                instanceID: instanceID,
                                connectionSeq: connectionSeq
                            )
                        },
                        queue: queue,
                        serviceNameByID: Dictionary(uniqueKeysWithValues: tcpServiceSpecs.map { ($0.svcID, $0.name ?? "") }),
                        tunServiceSpec: settings.tunServiceSpec,
                        tunIfname: settings.tunIfname,
                        tunMTU: settings.mtu,
                        tunLocalAddress: tunnelAddress,
                        tunLocalAddress6: tunnelAddress6,
                        sharedTunDisableOutgoingNormalization: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutgoingNormalization ?? false,
                        sharedTunDisableInflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableInflowFilter ?? false,
                        sharedTunDisableOutflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutflowFilter ?? false,
                        sharedTunDisableScopedThrottle: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableScopedThrottle ?? false,
                        tunPacketSink: { [weak self] packet in self?.deliverPacketToSystem(packet) },
                        muxInstanceID: muxInstanceID,
                        muxConnectionSeq: muxConnectionSeq,
                        eventSink: packetBridgeDiagnosticEventSink()
                    )
                }
            } else {
                let resolvedPeers = try Self.resolvePeerCandidates(
                    bindHost: settings.overlayBindHost,
                    peerHost: settings.peerHost,
                    peerPort: settings.peerPort,
                    peerResolveFamily: settings.peerResolveFamily
                )
                self.socketFamily = resolvedPeers.socketFamily
                self.peerCandidates = resolvedPeers.peerCandidates
                self.peerAddress = resolvedPeers.peerAddress
                let overlaySourceBindPort = PacketTunnelProvider.myUDPClientSourceBindPort(
                    runtimeConfig: settings.runtimeConfig
                )
                self.udpOverlayTransportOwner = ObstacleBridgeUdpOverlayTransportOwner(
                    bindHost: settings.overlayBindHost,
                    bindPort: overlaySourceBindPort,
                    peerHost: settings.peerHost,
                    peerPort: settings.peerPort,
                    peerResolveFamily: settings.peerResolveFamily,
                    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects
                    peerIdleTimeoutSeconds: max(4.0, ObstacleBridgeRuntimeConfig.doubleValue(from: settings.runtimeConfig["udp_peer_idle_timeout_s"]) ?? 30.0),
                    sessionMaxAppPayload: sessionMaxAppPayload,
                    maxInFlight: ObstacleBridgeRuntimeConfig.overlayMaxInflight(from: settings.runtimeConfig),
                    overlayLayerTransportAdapter: overlayLayerTransportAdapter,
                    startupMuxFrames: self.startupMuxFrames.snapshot(),
                    startupMuxFramesProvider: { [weak self] instanceID, connectionSeq in
                        guard let self else { return [] }
                        return ObstacleBridgeRuntimeConfig.remoteServiceCatalogMuxFrames(
                            from: self.settings.runtimeConfig,
                            instanceID: instanceID,
                            connectionSeq: connectionSeq
                        )
                    },
                    queue: queue,
                    serviceNameByID: Dictionary(uniqueKeysWithValues: tcpServiceSpecs.map { ($0.svcID, $0.name ?? "") }),
                    tunServiceSpec: settings.tunServiceSpec,
                    tunIfname: settings.tunIfname,
                    tunMTU: settings.mtu,
                    tunLocalAddress: tunnelAddress,
                    tunLocalAddress6: tunnelAddress6,
                    sharedTunDisableOutgoingNormalization: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutgoingNormalization ?? false,
                    sharedTunDisableInflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableInflowFilter ?? false,
                    sharedTunDisableOutflowFilter: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableOutflowFilter ?? false,
                    sharedTunDisableScopedThrottle: ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: settings.runtimeConfig)?.sharedTunDisableScopedThrottle ?? false,
                    tunPacketSink: { [weak self] packet in
                        self?.deliverPacketToSystem(packet)
                    },
                    muxInstanceID: muxInstanceID,
                    muxConnectionSeq: muxConnectionSeq,
                    eventSink: packetBridgeDiagnosticEventSink()
                )
            }
        } else {
            let boundSocket = try Self.makeBoundSocket(
                bindHost: settings.bindHost,
                bindPort: settings.bindPort,
                peerHost: settings.peerHost,
                peerPort: settings.peerPort,
                peerResolveFamily: settings.peerResolveFamily
            )
            self.socketFD = boundSocket.socketFD
            self.socketFamily = boundSocket.socketFamily
            self.peerCandidates = boundSocket.peerCandidates
            self.peerAddress = boundSocket.peerAddress
        }
    }

    deinit {
        stop()
    }

    func start() {
        guard !started, let provider else { return }
        started = true
        let captureEnabled = ObstacleBridgeRuntimeConfig.boolValue(
            from: settings.runtimeConfig["packetflow_pcap_enabled"]
        ) ?? false
        let captureMaxBytes = ObstacleBridgeRuntimeConfig.intValue(
            from: settings.runtimeConfig["packetflow_pcap_max_bytes"]
        ) ?? ObstacleBridgeRuntimeConfig.packetFlowPCAPDefaultMaximumBytes
        let captureRetentionFiles = ObstacleBridgeRuntimeConfig.intValue(
            from: settings.runtimeConfig["packetflow_pcap_retention_files"]
        ) ?? ObstacleBridgeRuntimeConfig.packetFlowPCAPDefaultRetentionFiles
        ObstacleBridgePacketFlowBridge.activate(
            provider: provider,
            tunnelAddress: tunnelAddress,
            mtu: settings.mtu,
            pcapEnabled: captureEnabled,
            pcapMaximumBytes: captureMaxBytes,
            pcapRetentionFiles: captureRetentionFiles
        )
        startedAt = Date().timeIntervalSince1970
        currentPeerSelectedAtNS = monotonicNowNS()
        lastInboundDatagramNS = 0

        if settings.runtimeMode == "swift_udp" {
            try? udpOverlayTransportOwner?.start()
            tcpOverlayTransportOwner?.start()
            wsOverlayTransportOwner?.start()
            if #available(iOS 15.0, *) {
                quicOverlayTransportOwner?.start()
            }
            recordServiceCatalog()
            startTCPServices()
        } else {
            let source = DispatchSource.makeReadSource(fileDescriptor: socketFD, queue: queue)
            source.setEventHandler { [weak self] in
                self?.drainSocket()
            }
            readSource = source
            source.resume()
            startPeerFallbackTimer()
        }

        provider.recordPacketBridgeEvent(
            "swift_simple_udp_started",
            fields: [
                "packetflow_bind_host": settings.bindHost,
                "overlay_bind_host": settings.overlayBindHost,
                "packetflow_bind_port": settings.bindPort,
                "overlay_source_bind_port": udpOverlayTransportOwner?.configuredSourceBindPort ?? NSNull(),
                "peer_host": settings.peerHost,
                "peer_port": settings.peerPort,
                "peer_resolve_family": settings.peerResolveFamily,
                "mtu": settings.mtu,
                "tunnel_address": tunnelAddress,
            ]
        )
        beginPacketFlowReadLoop()
    }

    func startForProbe() {
        guard !started else { return }
        started = true
        startedAt = Date().timeIntervalSince1970
        currentPeerSelectedAtNS = monotonicNowNS()
        lastInboundDatagramNS = 0

        if settings.runtimeMode == "swift_udp" {
            do {
                try udpOverlayTransportOwner?.start()
                tcpOverlayTransportOwner?.start()
                wsOverlayTransportOwner?.start()
                if #available(iOS 15.0, *) {
                    quicOverlayTransportOwner?.start()
                }
            } catch {
                started = false
                fatalError("swift_udp probe start failed: \(error.localizedDescription)")
            }
            recordServiceCatalog()
            startTCPServices()
        } else {
            let source = DispatchSource.makeReadSource(fileDescriptor: socketFD, queue: queue)
            source.setEventHandler { [weak self] in
                self?.drainSocket()
            }
            readSource = source
            source.resume()
            startPeerFallbackTimer()
        }
    }

    func stop() {
        guard started else { return }
        started = false
        // Fence and discard deferred PacketFlow writes before stopping the
        // transport owners, so a queued packet cannot cross a tunnel restart.
        ObstacleBridgePacketFlowBridge.deactivate()
        peerFallbackTimer?.cancel()
        peerFallbackTimer = nil
        readSource?.cancel()
        readSource = nil
        udpOverlayTransportOwner?.stop()
        tcpOverlayTransportOwner?.stop()
        wsOverlayTransportOwner?.stop()
        if #available(iOS 15.0, *) {
            quicOverlayTransportOwner?.stop()
        }
        stopTCPServices()
        if socketFD >= 0 {
            Darwin.close(socketFD)
            socketFD = -1
        }
        provider?.recordPacketBridgeEvent(
            "swift_simple_udp_stopped",
            fields: snapshot()
        )
    }

    func snapshot() -> [String: Any] {
        withState {
            let selectedRuntime =
                udpOverlayTransportOwner?.transportSnapshot()
                ?? tcpOverlayTransportOwner?.transportSnapshot()
                ?? wsOverlayTransportOwner?.transportSnapshot()
                ?? {
                    if #available(iOS 15.0, *) {
                        return quicOverlayTransportOwner?.transportSnapshot()
                    }
                    return nil
                }()
                ?? [:]
            let resolvedPeerHost = Self.runtimeStringValue(selectedRuntime["overlay_peer_host"]) ?? peerAddress.host
            let resolvedPeerPort = Self.runtimeIntValue(selectedRuntime["overlay_peer_port"]) ?? peerAddress.port
            let resolvedPeerFamily = Self.runtimeStringValue(selectedRuntime["overlay_peer_family"]) ?? Self.familyName(peerAddress.family)
            let resolvedPeerIndex = Self.runtimeIntValue(selectedRuntime["overlay_peer_candidate_index"]) ?? peerCandidateIndex
            let resolvedPeerCandidateCount = Self.runtimeIntValue(selectedRuntime["overlay_peer_candidate_count"]) ?? peerCandidates.count
            return [
                "active": started,
                "packetflow_bind_host": settings.bindHost,
                "overlay_bind_host": settings.overlayBindHost,
                "packetflow_bind_port": settings.bindPort,
                "overlay_source_bind_port": udpOverlayTransportOwner?.configuredSourceBindPort ?? NSNull(),
                "peer_host": settings.peerHost,
                "peer_port": settings.peerPort,
                "peer_resolve_family": settings.peerResolveFamily,
                "resolved_peer_host": resolvedPeerHost,
                "resolved_peer_port": resolvedPeerPort,
                "resolved_peer_family": resolvedPeerFamily,
                "resolved_peer_index": resolvedPeerIndex,
                "resolved_peer_candidate_count": resolvedPeerCandidateCount,
                "resolved_peer_candidates": peerCandidates.map { "\($0.host):\($0.port)/\(Self.familyName($0.family))" },
                "mtu": settings.mtu,
                "tunnel_address": tunnelAddress,
                "socket_fd": socketFD,
                "socket_family": Self.familyName(socketFamily),
                "packets_from_system": packetsFromSystem,
                "packets_to_system": packetsToSystem,
                "bytes_from_system": bytesFromSystem,
                "bytes_to_system": bytesToSystem,
                "packetflow_callbacks": packetFlowCallbacks,
                "read_batches": readBatches,
                "write_batches": writeBatches,
                "send_failures": sendFailures,
                "recv_failures": recvFailures,
                "overlay_mode": settings.runtimeMode,
                "tcp_listener_count": tcpListeners.count,
                "mux_instance_id": muxInstanceID,
                "mux_connection_seq": muxConnectionSeq,
                "tcp_server_connection_count": selectedRuntime["server_tcp_channels"] ?? 0,
                "tcp_client_connection_count": selectedRuntime["client_tcp_channels"] ?? 0,
                "tcp_listener_failures": tcpListenerFailures,
                "last_from_system_at": lastFromSystemAt,
                "last_to_system_at": lastToSystemAt,
                "started_at": startedAt,
                "tun_icmp_stage_counts": tunICMPStageCounts,
                "tun_probe_boundary_counts": tunProbeBoundaryCounts,
                "tun_local_reply_stage_counts": localReplyStageCounts,
                "tun_probe_last_timeout_diag": tunProbeLastTimeoutDiag,
                "transport_runtime": selectedRuntime,
                "myudp_runtime": selectedTransport == "myudp" ? selectedRuntime : [:],
            ]
        }
    }

    func connectionRows() -> (tcp: [[String: Any]], udp: [[String: Any]], tun: [[String: Any]]) {
        withState {
            if let udpOverlayTransportOwner {
                let rows = udpOverlayTransportOwner.connectionRows()
                return (rows.tcp, rows.udp, rows.tun)
            }
            if let tcpOverlayTransportOwner {
                let rows = tcpOverlayTransportOwner.connectionRows()
                return (rows.tcp, rows.udp, rows.tun)
            }
            if let wsOverlayTransportOwner {
                let rows = wsOverlayTransportOwner.connectionRows()
                return (rows.tcp, rows.udp, rows.tun)
            }
            if #available(iOS 15.0, *), let quicOverlayTransportOwner {
                let rows = quicOverlayTransportOwner.connectionRows()
                return (rows.tcp, rows.udp, rows.tun)
            }
            return ([], [], [])
        }
    }

    func overlayEstablishedForProbe() -> Bool {
        withState {
            if let udpOverlayTransportOwner {
                return udpOverlayTransportOwner.overlayConnected
            }
            if let tcpOverlayTransportOwner {
                return (tcpOverlayTransportOwner.transportSnapshot()["overlay_connected"] as? Bool) ?? false
            }
            if let wsOverlayTransportOwner {
                return (wsOverlayTransportOwner.transportSnapshot()["overlay_connected"] as? Bool) ?? false
            }
            if #available(iOS 15.0, *), let quicOverlayTransportOwner {
                return (quicOverlayTransportOwner.transportSnapshot()["overlay_connected"] as? Bool) ?? false
            }
            return false
        }
    }

    func tunnelInflowAllowed() -> Bool {
        withState {
            if let udpOverlayTransportOwner { return udpOverlayTransportOwner.inflowAllowed() }
            if let tcpOverlayTransportOwner { return tcpOverlayTransportOwner.inflowAllowed() }
            if let wsOverlayTransportOwner { return wsOverlayTransportOwner.inflowAllowed() }
            if #available(iOS 15.0, *), let quicOverlayTransportOwner { return quicOverlayTransportOwner.inflowAllowed() }
            return false
        }
    }

    func tunConnectivityTestsAllowed() -> Bool {
        withState {
            if let udpOverlayTransportOwner { return udpOverlayTransportOwner.tunConnectivityTestsAllowed() }
            if let tcpOverlayTransportOwner { return tcpOverlayTransportOwner.tunConnectivityTestsAllowed() }
            if let wsOverlayTransportOwner { return wsOverlayTransportOwner.tunConnectivityTestsAllowed() }
            if #available(iOS 15.0, *), let quicOverlayTransportOwner { return quicOverlayTransportOwner.tunConnectivityTestsAllowed() }
            return false
        }
    }

    func sendTunPacketForProbe(_ packet: Data) {
        withState {
            guard started, tunnelInflowAllowed() else {
                return
            }
            if let udpOverlayTransportOwner {
                udpOverlayTransportOwner.sendLocalTunPacket(packet)
                return
            }
            if let tcpOverlayTransportOwner {
                tcpOverlayTransportOwner.sendLocalTunPacket(packet)
                return
            }
            if let wsOverlayTransportOwner {
                wsOverlayTransportOwner.sendLocalTunPacket(packet)
                return
            }
            if #available(iOS 15.0, *), let quicOverlayTransportOwner {
                quicOverlayTransportOwner.sendLocalTunPacket(packet)
            }
        }
    }

    func secureLinkStatusForProbe() -> [String: Any] {
        withState {
            guard let snapshot = overlayLayerTransportAdapter?.secureLinkStatusSnapshot() else {
                return ["configured": false, "authenticated": false, "session_id": 0, "auth_fail_code": 0]
            }
            return [
                "configured": true,
                "authenticated": snapshot.authenticated,
                "session_id": snapshot.sessionID,
                "auth_fail_code": snapshot.authFailCode,
            ]
        }
    }

    func requestSecureLinkRekey() -> [String: Any] {
        withState {
            if let udpOverlayTransportOwner {
                return udpOverlayTransportOwner.requestSecureLinkRekey()
            }
            if let tcpOverlayTransportOwner {
                return tcpOverlayTransportOwner.requestSecureLinkRekey()
            }
            if let wsOverlayTransportOwner {
                return wsOverlayTransportOwner.requestSecureLinkRekey()
            }
            if #available(iOS 15.0, *), let quicOverlayTransportOwner {
                return quicOverlayTransportOwner.requestSecureLinkRekey()
            }
            return ["ok": false, "reason": "transport_unavailable"]
        }
    }

    func requestTransportReconnect() -> [String: Any]? {
        withState {
            guard settings.runtimeMode == "swift_udp", let udpOverlayTransportOwner else {
                return nil
            }
            return udpOverlayTransportOwner.requestTransportReconnect()
        }
    }

    func probeTunConnectivity(
        ifname: String,
        target: String,
        timeoutSeconds: TimeInterval,
        probeKind: String
    ) -> [String: Any] {
        struct PreparedProbe {
            let waiter: ObstacleBridgeTunProbeWaiterState
            let waiterKey: ObstacleBridgeTunProbeWaiterKey
            let sentMonotonicNS: UInt64
            let resolvedTarget: String
            let cacheKey: String
            let label: String
            let trimmedTarget: String
        }

        let prepared: PreparedProbe?
        let immediateResult: [String: Any]?

        (prepared, immediateResult) = withState {
            let trimmedTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedIfname = ifname.trimmingCharacters(in: .whitespacesAndNewlines)
            let label = ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeLabel(probeKind)
            let cacheKey = ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeCacheKey(
                probeKind: probeKind,
                ifname: trimmedIfname,
                target: trimmedTarget
            )
            recordTunProbeBoundary("probe_attempt_started")
            guard !trimmedTarget.isEmpty else {
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "skipped",
                    summary: "\(label): skipped",
                    detail: "Verification target is not configured.",
                    nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(
                        status: "skipped",
                        detail: "Verification target is not configured."
                    )
                ))
            }
            guard !trimmedIfname.isEmpty else {
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "skipped",
                    summary: "\(label): skipped",
                    detail: "TUN interface name unavailable.",
                    nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(status: "unknown")
                ))
            }
            guard started else {
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "skipped",
                    summary: "\(label): skipped",
                    detail: "Swift TUN bridge is not active.",
                    nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(status: "unknown")
                ))
            }
            // Do not resolve names or inject verification packets until the shared
            // ChannelMux admission state reports the lower stack as connected.
            guard tunnelInflowAllowed() else {
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "skipped",
                    summary: "\(label): skipped",
                    detail: "TUN verification waits for the connected overlay state.",
                    nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(
                        status: "skipped",
                        detail: "Name resolution waits for the connected overlay state."
                    )
                ))
            }
            let candidateFamilies = ObstacleBridgeTunProbeDiagnosticsSupport.sourceProbeFamilies(
                tunnelAddress: tunnelAddress,
                tunnelAddress6: tunnelAddress6
            )
            let resolved = ObstacleBridgeTunProbeDiagnosticsSupport.resolveTunProbeTarget(
                trimmedTarget,
                candidateFamilies: candidateFamilies,
                resolver: ObstacleBridgeTunProbeAddressResolver.resolveHost
            )
            guard let resolvedTarget = resolved.target else {
                let history = tunProbeHistorySnapshot(cacheKey: cacheKey)
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "failed",
                    summary: "\(label): failed",
                    detail: "Probe target resolution failed: \(resolved.error)",
                    nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(
                        status: "failed",
                        detail: "Probe target resolution failed: \(resolved.error)"
                    ),
                    lastSuccessAgoS: history.lastSuccessAgoS,
                    lastSuccessRTTMS: history.lastSuccessRTTMS
                ))
            }
            let nameResolution = ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(
                status: "successful",
                resolvedIP: resolvedTarget,
                detail: "Resolved \(trimmedTarget) to \(resolvedTarget)."
            )
            let family = resolved.family
            let sourceIP = ObstacleBridgeTunProbeDiagnosticsSupport.sourceAddressForProbeFamily(
                family,
                tunnelAddress: tunnelAddress,
                tunnelAddress6: tunnelAddress6
            )
            guard !sourceIP.isEmpty else {
                let history = tunProbeHistorySnapshot(cacheKey: cacheKey)
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "skipped",
                    summary: "\(label): skipped",
                    detail: "No configured tunnel source address is available for \(resolvedTarget).",
                    resolvedTarget: resolvedTarget,
                    nameResolution: nameResolution,
                    lastSuccessAgoS: history.lastSuccessAgoS,
                    lastSuccessRTTMS: history.lastSuccessRTTMS
                ))
            }
            let sentMonotonicNS = DispatchTime.now().uptimeNanoseconds
            let nonce = Data((0..<8).map { _ in UInt8.random(in: 0...255) })
            let payload = ObstacleBridgeTunPing.probePayload(
                probeKind: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeKindCode(probeKind),
                nonce: nonce,
                sentMonotonicNS: sentMonotonicNS
            )
            let identity = allocateTunProbeIdentity()
            let packet: Data?
            if family == AF_INET6 {
                packet = ObstacleBridgeTunPing.buildIPv6EchoRequest(
                    sourceIP: sourceIP,
                    destinationIP: resolvedTarget,
                    identifier: identity.identifier,
                    sequence: identity.sequence,
                    payload: payload
                )
            } else {
                packet = ObstacleBridgeTunPing.buildIPv4EchoRequest(
                    sourceIP: sourceIP,
                    destinationIP: resolvedTarget,
                    identifier: identity.identifier,
                    sequence: identity.sequence,
                    payload: payload
                )
            }
            guard let packet else {
                let history = tunProbeHistorySnapshot(cacheKey: cacheKey)
                return (nil, ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: trimmedTarget,
                    ok: false,
                    state: "failed",
                    summary: "\(label): failed",
                    detail: "Internal probe failed: unable to build ICMP echo request.",
                    resolvedTarget: resolvedTarget,
                    nameResolution: nameResolution,
                    lastSuccessAgoS: history.lastSuccessAgoS,
                    lastSuccessRTTMS: history.lastSuccessRTTMS
                ))
            }
            let waiter = ObstacleBridgeTunProbeWaiterState()
            let waiterKey = ObstacleBridgeTunProbeWaiterKey(
                family: family,
                identifier: identity.identifier,
                sequence: identity.sequence,
                nonce: nonce
            )
            tunProbeWaiters[waiterKey] = waiter
            recordTunProbeBoundary("probe_waiter_registered")
            recordTunProbeBoundary("probe_injected_local_virtual")
            recordTunICMPStage("from_local_tun_read")
            recordTunICMPStage("overlay_tx_before_send_app")
            recordTunICMPStage("local_reply_before_overlay_send")
            sendTunPacketForProbe(packet)
            recordTunProbeBoundary("probe_send_completed")
            return (
                PreparedProbe(
                    waiter: waiter,
                    waiterKey: waiterKey,
                    sentMonotonicNS: sentMonotonicNS,
                    resolvedTarget: resolvedTarget,
                    cacheKey: cacheKey,
                    label: label,
                    trimmedTarget: trimmedTarget
                ),
                nil
            )
        }

        if let immediateResult {
            return immediateResult
        }
        guard let prepared else {
            return ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                probeKind: probeKind,
                target: target.trimmingCharacters(in: .whitespacesAndNewlines),
                ok: false,
                state: "failed",
                summary: "\(ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeLabel(probeKind)): failed",
                detail: "Internal probe setup failed."
            )
        }

        let timedOut = prepared.waiter.semaphore.wait(timeout: .now() + max(0.1, timeoutSeconds)) == .timedOut
        return withState {
            let reply = prepared.waiter.reply
            tunProbeWaiters.removeValue(forKey: prepared.waiterKey)
            guard !timedOut, let reply else {
                recordTunProbeBoundary("probe_timeout")
                tunProbeLastTimeoutDiag = tunProbeRuntimeDiagSnapshot(
                    probeKind: probeKind,
                    ifname: ifname,
                    target: prepared.trimmedTarget,
                    resolvedTarget: prepared.resolvedTarget,
                    timeoutSeconds: timeoutSeconds
                )
                let history = tunProbeHistorySnapshot(cacheKey: prepared.cacheKey)
                return ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                    probeKind: probeKind,
                    target: prepared.trimmedTarget,
                    ok: false,
                    state: "failed",
                    summary: "\(prepared.label): failed",
                    detail: String(format: "No ICMP echo reply received from %@ within %.1fs.", prepared.resolvedTarget, timeoutSeconds),
                    resolvedTarget: prepared.resolvedTarget,
                    nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(
                        status: "successful",
                        resolvedIP: prepared.resolvedTarget,
                        detail: "Resolved \(prepared.trimmedTarget) to \(prepared.resolvedTarget)."
                    ),
                    lastSuccessAgoS: history.lastSuccessAgoS,
                    lastSuccessRTTMS: history.lastSuccessRTTMS
                )
            }
            tunProbeLastTimeoutDiag = [:]
            let rttMS = max(0.0, Double(reply.receivedMonotonicNS &- prepared.sentMonotonicNS) / 1_000_000.0)
            recordTunProbeSuccess(cacheKey: prepared.cacheKey, rttMS: rttMS)
            return ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeResult(
                probeKind: probeKind,
                target: prepared.trimmedTarget,
                ok: true,
                state: "verified",
                summary: "\(prepared.label): verified",
                detail: "ICMP echo reply received from \(prepared.resolvedTarget).",
                resolvedTarget: prepared.resolvedTarget,
                nameResolution: ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeNameResolution(
                    status: "successful",
                    resolvedIP: prepared.resolvedTarget,
                    detail: "Resolved \(prepared.trimmedTarget) to \(prepared.resolvedTarget)."
                ),
                valueMS: rttMS,
                lastSuccessAgoS: 0.0,
                lastSuccessRTTMS: rttMS
            )
        }
    }

    private func withState<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: Self.queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    #if OB_IPSERVER_SWIFT_PROBE
    func setProbePacketSink(_ sink: @escaping (Data) -> Void) {
        withState { probePacketSink = sink }
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects
    func forceTransportDisconnectForProbe() {
        withState { udpOverlayTransportOwner?.forceTransportDisconnectForProbe() }
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_simulator_swift_proxy_provider_via_remote_service
    func stopForProbe() {
        withState { stop() }
    }
    #endif

    private func deliverPacketToSystem(_ packet: Data) {
        #if OB_IPSERVER_SWIFT_PROBE
        if let probePacketSink {
            probePacketSink(packet)
            return
        }
        #endif
        let matchedProbeReply = observeTunProbeReply(packet)
        if matchedProbeReply {
            recordTunProbeBoundary("probe_reply_consumed_before_local_write")
            recordTunICMPStage("from_peer_before_local_write")
            recordTunICMPStage("local_reply_virtual_probe_delivery")
        }
        let accepted = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportTunSystemEnqueue) {
            ObstacleBridgePacketFlowBridge.writePacket(packet as NSData)
        }
        guard accepted else {
            sendFailures += 1
            return
        }
        packetsToSystem += 1
        bytesToSystem += packet.count
        writeBatches += 1
        lastToSystemAt = Date().timeIntervalSince1970
        if matchedProbeReply {
            recordTunICMPStage("to_local_tun_written")
        }
    }

    private func beginPacketFlowReadLoop() {
        guard started, let provider else { return }
        provider.packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.queue.async { [weak self] in
                guard let self, self.started else { return }
                self.packetFlowCallbacks += 1
                self.handlePacketFlowRead(packets: packets, protocols: protocols)
                if self.packetFlowCallbacks <= 3 || (self.packetFlowCallbacks % 128) == 0 {
                    self.provider?.recordPacketBridgeEvent(
                        "swift_simple_udp_packetflow_batch",
                        fields: [
                            "callback_index": self.packetFlowCallbacks,
                            "packet_count": packets.count,
                            "protocol_count": protocols.count,
                        ]
                    )
                }
                self.beginPacketFlowReadLoop()
            }
        }
    }

    private func handlePacketFlowRead(packets: [Data], protocols: [NSNumber]) {
        guard started, let provider else { return }
        if packets.isEmpty {
            return
        }
        guard tunnelInflowAllowed() else {
            provider.recordPacketBridgeEvent(
                "swift_simple_udp_packetflow_dropped_before_overlay_ready",
                fields: ["packet_count": packets.count]
            )
            return
        }
        var totalBytes = 0
        for packet in packets {
            if settings.runtimeMode == "swift_udp" {
                if let udpOverlayTransportOwner {
                    udpOverlayTransportOwner.sendLocalTunPacket(packet)
                } else if let tcpOverlayTransportOwner {
                    tcpOverlayTransportOwner.sendLocalTunPacket(packet)
                } else if let wsOverlayTransportOwner {
                    wsOverlayTransportOwner.sendLocalTunPacket(packet)
                } else if #available(iOS 15.0, *), let quicOverlayTransportOwner {
                    quicOverlayTransportOwner.sendLocalTunPacket(packet)
                }
            } else {
                sendDatagram(packet)
            }
            totalBytes += packet.count
        }
        withState {
            packetsFromSystem += packets.count
            bytesFromSystem += totalBytes
            readBatches += 1
            lastFromSystemAt = Date().timeIntervalSince1970
        }
        if packetsFromSystem <= 3 || (packetsFromSystem % 128) == 0 {
            provider.recordPacketBridgeEvent(
                "swift_simple_udp_packetflow_read",
                fields: [
                    "packet_count": packets.count,
                    "protocol_count": protocols.count,
                    "total_bytes": totalBytes,
                ]
            )
        }
    }

    private func drainSocket() {
        guard started else { return }
        var packets: [Data] = []
        var protocols: [NSNumber] = []
        var totalBytes = 0
        var buffer = [UInt8](repeating: 0, count: 65535)

        while started,
              packets.count < Self.maximumSocketDrainPackets,
              totalBytes < Self.maximumSocketDrainBytes {
            var fromStorage = sockaddr_storage()
            var fromLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = withUnsafeMutablePointer(to: &fromStorage) { fromPtr -> Int in
                fromPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                    recvfrom(socketFD, &buffer, buffer.count, 0, sockaddrPtr, &fromLength)
                }
            }
            if received > 0 {
                lastInboundDatagramNS = monotonicNowNS()
                let packet = Data(buffer[0..<received])
                packets.append(packet)
                protocols.append(NSNumber(value: Self.protocolFamily(for: packet)))
                totalBytes += Int(received)
                continue
            }
            if received == 0 {
                break
            }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                break
            }
            provider?.recordPacketBridgeEvent(
                "swift_simple_udp_recv_failed",
                fields: ["errno": errno]
            )
            withState {
                recvFailures += 1
            }
            break
        }

        guard !packets.isEmpty else {
            return
        }
        provider?.packetFlow.writePackets(packets, withProtocols: protocols)
        withState {
            packetsToSystem += packets.count
            bytesToSystem += totalBytes
            writeBatches += 1
            lastToSystemAt = Date().timeIntervalSince1970
        }
        if packetsToSystem <= 3 || (packetsToSystem % 128) == 0 {
            provider?.recordPacketBridgeEvent(
                "swift_simple_udp_socket_read",
                fields: [
                    "packet_count": packets.count,
                    "total_bytes": totalBytes,
                ]
            )
        }
    }

    private func startPeerFallbackTimer() {
        guard peerCandidates.count > 1 else {
            return
        }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1))
        timer.setEventHandler { [weak self] in
            self?.handlePeerFallbackTimer()
        }
        timer.resume()
        peerFallbackTimer = timer
    }

    private func allocateTunProbeIdentity() -> (identifier: UInt16, sequence: UInt16) {
        let current = tunProbeSequence == 0 ? 1 : tunProbeSequence
        tunProbeSequence = current &+ 1
        if tunProbeSequence == 0 {
            tunProbeSequence = 1
        }
        return (Self.tunProbeIdentifier, current)
    }

    private func recordTunProbeSuccess(cacheKey: String, rttMS: Double) {
        ObstacleBridgeTunProbeDiagnosticsSupport.recordTunProbeSuccess(
            cacheKey: cacheKey,
            rttMS: rttMS,
            tunProbeHistory: &tunProbeHistory,
            currentUptime: ProcessInfo.processInfo.systemUptime
        )
    }

    private func recordTunICMPStage(_ key: String) {
        ObstacleBridgeTunProbeDiagnosticsSupport.recordTunICMPStage(
            key,
            tunICMPStageCounts: &tunICMPStageCounts,
            localReplyStageCounts: &localReplyStageCounts
        )
    }

    private func recordTunProbeBoundary(_ key: String) {
        ObstacleBridgeTunProbeDiagnosticsSupport.recordTunProbeBoundary(
            key,
            tunProbeBoundaryCounts: &tunProbeBoundaryCounts
        )
    }

    private func tunProbeHistorySnapshot(cacheKey: String) -> (lastSuccessAgoS: Double?, lastSuccessRTTMS: Double?) {
        ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeHistorySnapshot(
            cacheKey: cacheKey,
            tunProbeHistory: tunProbeHistory,
            currentUptime: ProcessInfo.processInfo.systemUptime
        )
    }

    private func observeTunProbeReply(_ packet: Data) -> Bool {
        ObstacleBridgeTunProbeDiagnosticsSupport.observeTunProbeReply(
            packet,
            tunProbeWaiters: &tunProbeWaiters,
            tunICMPStageCounts: &tunICMPStageCounts,
            localReplyStageCounts: &localReplyStageCounts,
            tunProbeBoundaryCounts: &tunProbeBoundaryCounts,
            receivedMonotonicNS: DispatchTime.now().uptimeNanoseconds
        )
    }

    private func tunProbeRuntimeDiagSnapshot(
        probeKind: String,
        ifname: String,
        target: String,
        resolvedTarget: String,
        timeoutSeconds: TimeInterval
    ) -> [String: Any] {
        let secure = secureLinkStatusForProbe()
        let selectedRuntime =
            udpOverlayTransportOwner?.transportSnapshot()
            ?? tcpOverlayTransportOwner?.transportSnapshot()
            ?? wsOverlayTransportOwner?.transportSnapshot()
            ?? {
                if #available(iOS 15.0, *) {
                    return quicOverlayTransportOwner?.transportSnapshot()
                }
                return nil
            }()
            ?? [:]
        return ObstacleBridgeTunProbeDiagnosticsSupport.tunProbeRuntimeDiagSnapshot(
            probeKind: probeKind,
            ifname: ifname,
            target: target,
            resolvedTarget: resolvedTarget,
            timeoutSeconds: timeoutSeconds,
            overlayTransport: selectedTransport,
            overlayConnected: overlayEstablishedForProbe(),
            sessionConnected: Bool(selectedRuntime["overlay_connected"] as? Bool ?? false),
            sessionAppReady: Bool(selectedRuntime["app_ready"] as? Bool ?? false),
            acceptingEnabled: Bool(selectedRuntime["app_ready"] as? Bool ?? false),
            secureLinkState: secure["authenticated"] as? Bool == true ? "authenticated" : "inactive",
            secureLinkLastEvent: "",
            secureLinkFailureReason: "",
            backpressure: selectedRuntime["protocol_stats"] as? [String: Any] ?? [:]
        )
    }

    private func handlePeerFallbackTimer() {
        guard started, peerCandidateIndex + 1 < peerCandidates.count else {
            return
        }
        let nowNS = monotonicNowNS()
        let idleAnchorNS = max(currentPeerSelectedAtNS, lastInboundDatagramNS)
        guard nowNS >= idleAnchorNS,
              nowNS - idleAnchorNS >= peerFallbackIdleNS
        else {
            return
        }
        rotateToNextPeerCandidate(nowNS: nowNS)
    }

    private func rotateToNextPeerCandidate(nowNS: UInt64) {
        guard peerCandidateIndex + 1 < peerCandidates.count else {
            return
        }
        peerCandidateIndex += 1
        peerAddress = peerCandidates[peerCandidateIndex]
        currentPeerSelectedAtNS = nowNS
        lastInboundDatagramNS = 0
        provider?.recordPacketBridgeEvent(
            "swift_simple_udp_fallback_rotate",
            fields: [
                "candidate_index": peerCandidateIndex,
                "resolved_peer_host": peerAddress.host,
                "resolved_peer_port": peerAddress.port,
                "resolved_peer_family": Self.familyName(peerAddress.family),
            ]
        )
    }

    private func handleImmediatePeerFallback(sendErrno: Int32) {
        guard started, peerCandidateIndex + 1 < peerCandidates.count else {
            return
        }
        switch sendErrno {
        case ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL:
            provider?.recordPacketBridgeEvent(
                "swift_simple_udp_send_error_fallback",
                fields: [
                    "errno": sendErrno,
                    "candidate_index": peerCandidateIndex,
                    "resolved_peer_host": peerAddress.host,
                    "resolved_peer_port": peerAddress.port,
                    "resolved_peer_family": Self.familyName(peerAddress.family),
                ]
            )
            rotateToNextPeerCandidate(nowNS: monotonicNowNS())
        default:
            break
        }
    }

    private func startTCPServices() {
        guard settings.runtimeMode == "swift_udp" else {
            return
        }
        for spec in tcpServiceSpecs {
            guard tcpListeners[spec.svcID] == nil else {
                continue
            }
            guard let port = NWEndpoint.Port(rawValue: UInt16(spec.lPort)) else {
                provider?.recordPacketBridgeEvent(
                    "swift_udp_tcp_listener_invalid_port",
                    fields: ["service_id": spec.svcID, "port": spec.lPort]
                )
                tcpListenerFailures += 1
                continue
            }
            do {
                let parameters = NWParameters.tcp
                parameters.allowLocalEndpointReuse = true
                parameters.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(spec.lBind), port: port)
                let listener = try NWListener(using: parameters)
                listener.stateUpdateHandler = { [weak self] state in
                    guard let owner = self else { return }
                    owner.queue.async {
                        owner.handleTCPListenerState(state, spec: spec)
                    }
                }
                listener.newConnectionHandler = { [weak self] connection in
                    guard let owner = self else { return }
                    owner.queue.async {
                        owner.handleAcceptedTCPConnection(connection, spec: spec)
                    }
                }
                tcpListeners[spec.svcID] = listener
                listener.start(queue: queue)
                provider?.recordPacketBridgeEvent(
                    "swift_udp_tcp_listener_starting",
                    fields: serviceFields(spec)
                )
            } catch {
                provider?.recordPacketBridgeEvent(
                    "swift_udp_tcp_listener_start_failed",
                    fields: [
                        "service_id": spec.svcID,
                        "bind": spec.lBind,
                        "port": spec.lPort,
                        "error": error.localizedDescription,
                    ]
                )
                tcpListenerFailures += 1
            }
        }
    }

    private func stopTCPServices() {
        for listener in tcpListeners.values {
            listener.stateUpdateHandler = nil
            listener.newConnectionHandler = nil
            listener.cancel()
        }
        tcpListeners.removeAll()
    }

    private func handleTCPListenerState(_ state: NWListener.State, spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) {
        switch state {
        case .ready:
            provider?.recordPacketBridgeEvent(
                "swift_udp_tcp_listener_ready",
                fields: serviceFields(spec)
            )
        case .failed(let error):
            tcpListenerFailures += 1
            provider?.recordPacketBridgeEvent(
                "swift_udp_tcp_listener_failed",
                fields: [
                    "service_id": spec.svcID,
                    "bind": spec.lBind,
                    "port": spec.lPort,
                    "error": error.localizedDescription,
                ]
            )
        default:
            break
        }
    }

    private func handleAcceptedTCPConnection(_ connection: NWConnection, spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) {
        var acceptedFields = serviceFields(spec)
        acceptedFields["remote_endpoint"] = Self.endpointLogValue(connection.endpoint)
        acceptedFields["selected_transport"] = selectedTransport
        provider?.recordPacketBridgeEvent("swift_udp_tcp_listener_accepted", fields: acceptedFields)
        if let owner = udpOverlayTransportOwner {
            guard owner.acceptLocalTCPConnection(connection, spec: spec, listenerHost: spec.lBind, listenerPort: spec.lPort) else {
                provider?.recordPacketBridgeEvent("swift_udp_tcp_listener_accept_rejected", fields: acceptedFields.merging(["owner": "myudp"]) { current, _ in current })
                cancelConnection(connection)
                return
            }
            return
        }
        if let owner = tcpOverlayTransportOwner {
            guard owner.acceptLocalTCPConnection(connection, spec: spec, listenerHost: spec.lBind, listenerPort: spec.lPort) else {
                provider?.recordPacketBridgeEvent("swift_udp_tcp_listener_accept_rejected", fields: acceptedFields.merging(["owner": "tcp"]) { current, _ in current })
                cancelConnection(connection)
                return
            }
            return
        }
        if let owner = wsOverlayTransportOwner {
            guard owner.acceptLocalTCPConnection(connection, spec: spec, listenerHost: spec.lBind, listenerPort: spec.lPort) else {
                provider?.recordPacketBridgeEvent("swift_udp_tcp_listener_accept_rejected", fields: acceptedFields.merging(["owner": "ws"]) { current, _ in current })
                cancelConnection(connection)
                return
            }
            return
        }
        if #available(iOS 15.0, *), let owner = quicOverlayTransportOwner {
            guard owner.acceptLocalTCPConnection(connection, spec: spec, listenerHost: spec.lBind, listenerPort: spec.lPort) else {
                provider?.recordPacketBridgeEvent("swift_udp_tcp_listener_accept_rejected", fields: acceptedFields.merging(["owner": "quic"]) { current, _ in current })
                cancelConnection(connection)
                return
            }
            return
        }
        provider?.recordPacketBridgeEvent("swift_udp_tcp_listener_accept_no_transport_owner", fields: acceptedFields)
        cancelConnection(connection)
    }

    private func recordServiceCatalog() {
        provider?.recordPacketBridgeEvent(
            "swift_udp_service_catalog",
            fields: [
                "selected_transport": selectedTransport,
                "tcp_service_count": tcpServiceSpecs.count,
                "udp_service_count": udpServiceSpecs.count,
                "tcp_services": tcpServiceSpecs.map { serviceFields($0) },
                "udp_services": udpServiceSpecs.map { serviceFields($0) },
                "udp_own_servers_hosted": false,
            ]
        )
        for spec in udpServiceSpecs {
            provider?.recordPacketBridgeEvent(
                "swift_udp_udp_own_server_not_hosted",
                fields: serviceFields(spec).merging([
                    "reason": "Network Extension currently starts TCP own_servers only; UDP own_server listener support is not wired here yet"
                ]) { current, _ in current }
            )
        }
    }

    private func serviceFields(_ spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) -> [String: Any] {
        [
            "service_id": spec.svcID,
            "service_name": spec.name ?? "",
            "listen_protocol": spec.lProto,
            "listen_host": spec.lBind,
            "listen_port": spec.lPort,
            "target_protocol": spec.rProto,
            "target_host": spec.rHost,
            "target_port": spec.rPort,
        ]
    }

    private static func endpointLogValue(_ endpoint: Network.NWEndpoint) -> String {
        switch endpoint {
        case .hostPort(let host, let port):
            return "\(host):\(port.rawValue)"
        case .service(let name, let type, let domain, _):
            return "\(name).\(type).\(domain)"
        case .unix(let path):
            return path
        case .url(let url):
            return url.absoluteString
        case .opaque(let endpoint):
            return "opaque:\(endpoint)"
        @unknown default:
            return "\(endpoint)"
        }
    }

    private func sendDatagram(_ packet: Data) {
        packet.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            peerAddress.storage.withUnsafeBytes { peerBuffer in
                guard let peerBase = peerBuffer.baseAddress else { return }
                let sockaddrPtr = peerBase.assumingMemoryBound(to: sockaddr.self)
                let sent = Darwin.sendto(socketFD, base, rawBuffer.count, 0, sockaddrPtr, peerAddress.length)
                if sent < 0 {
                    let err = errno
                    withState {
                        sendFailures += 1
                    }
                    provider?.recordPacketBridgeEvent(
                        "swift_simple_udp_send_failed",
                        fields: [
                            "errno": err,
                            "packet_bytes": rawBuffer.count,
                        ]
                    )
                    handleImmediatePeerFallback(sendErrno: err)
                }
            }
        }
    }

    private func cancelConnection(_ connection: NWConnection) {
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    private func monotonicNowNS() -> UInt64 {
        return DispatchTime.now().uptimeNanoseconds
    }

    private static func protocolFamily(for packet: Data) -> Int32 {
        guard let first = packet.first else {
            return AF_INET
        }
        let version = (first & 0xF0) >> 4
        return version == 6 ? AF_INET6 : AF_INET
    }

    private static func familyName(_ family: Int32) -> String {
        ObstacleBridgePeerAddressResolver.familyName(family)
    }

    private static func runtimeStringValue(_ value: Any?) -> String? {
        guard let text = value as? String, !text.isEmpty else {
            return nil
        }
        return text
    }

    private static func runtimeIntValue(_ value: Any?) -> Int? {
        if let number = value as? NSNumber {
            return number.intValue
        }
        return value as? Int
    }

    private static func makeBoundSocket(
        bindHost: String,
        bindPort: Int,
        peerHost: String,
        peerPort: Int,
        peerResolveFamily: String
    ) throws -> (socketFD: Int32, socketFamily: Int32, peerCandidates: [ResolvedAddress], peerAddress: ResolvedAddress) {
        let resolved = try resolvePeerCandidates(
            bindHost: bindHost,
            peerHost: peerHost,
            peerPort: peerPort,
            peerResolveFamily: peerResolveFamily
        )
        let socketFamily = resolved.socketFamily
        let peerCandidates = resolved.peerCandidates
        let peer = resolved.peerAddress

        let sock = socket(socketFamily, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else {
            throw NSError(domain: "ObstacleBridge.IPServer", code: 31, userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
        }
        let flags = fcntl(sock, F_GETFL, 0)
        _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
        if socketFamily == AF_INET6 {
            var dualStackOff: Int32 = 0
            _ = withUnsafePointer(to: &dualStackOff) { ptr in
                setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, ptr, socklen_t(MemoryLayout<Int32>.size))
            }
        }
        var noSigPipe: Int32 = 1
        _ = withUnsafePointer(to: &noSigPipe) { ptr in
            setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, ptr, socklen_t(MemoryLayout<Int32>.size))
        }

        do {
            let resolvedBindHost: String
            if socketFamily == AF_INET6 && bindHost == "0.0.0.0" {
                resolvedBindHost = "::"
            } else {
                resolvedBindHost = bindHost
            }
            let bindAddr = try ObstacleBridgePeerAddressResolver.resolveAddress(
                host: resolvedBindHost,
                port: bindPort,
                passive: true,
                family: socketFamily,
                errorDomain: "ObstacleBridge.IPServer"
            )
            let bindResult = bindAddr.storage.withUnsafeBytes { rawBuffer -> Int32 in
                let sockaddrPtr = rawBuffer.baseAddress!.assumingMemoryBound(to: sockaddr.self)
                return Darwin.bind(sock, sockaddrPtr, bindAddr.length)
            }
            guard bindResult == 0 else {
                throw NSError(domain: "ObstacleBridge.IPServer", code: 32, userInfo: [NSLocalizedDescriptionKey: "bind() failed errno=\(errno)"])
            }
            return (sock, socketFamily, peerCandidates, peer)
        } catch {
            Darwin.close(sock)
            throw error
        }
    }

    private static func resolvePeerCandidates(
        bindHost: String,
        peerHost: String,
        peerPort: Int,
        peerResolveFamily: String
    ) throws -> (socketFamily: Int32, peerCandidates: [ResolvedAddress], peerAddress: ResolvedAddress) {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_swift_peer_resolution_maps_ipv4_fallback_on_ipv6_socket_like_python
        let resolvedCandidates = ObstacleBridgePeerAddressResolver.candidatesUsableOnCurrentNetwork(try ObstacleBridgePeerAddressResolver.resolvePeerAddresses(
            host: peerHost,
            port: peerPort,
            resolveFamily: peerResolveFamily,
            bindHost: bindHost,
            errorDomain: "ObstacleBridge.IPServer"
        ), resolveFamily: peerResolveFamily)
        let socketFamily: Int32
        if let bindFamily = ObstacleBridgePeerAddressResolver.bindFamilyConstraint(bindHost) {
            socketFamily = bindFamily
        } else {
            socketFamily = resolvedCandidates[0].family
        }

        var peerCandidates: [ResolvedAddress] = []
        for candidate in resolvedCandidates {
            let normalized = try ObstacleBridgePeerAddressResolver.normalizePeerCandidate(
                candidate,
                socketFamily: socketFamily,
                resolveMode: ObstacleBridgePeerAddressResolver.ResolveMode(rawValue: peerResolveFamily),
                errorDomain: "ObstacleBridge.IPServer"
            )
            if !peerCandidates.contains(where: {
                $0.family == normalized.family && $0.host == normalized.host && $0.port == normalized.port
            }) {
                peerCandidates.append(normalized)
            }
        }
        guard let peer = peerCandidates.first else {
            throw NSError(
                domain: "ObstacleBridge.IPServer",
                code: 36,
                userInfo: [NSLocalizedDescriptionKey: "Could not resolve overlay peer '\(peerHost)'"]
            )
        }
        return (socketFamily, peerCandidates, peer)
    }

    private static func placeholderResolvedAddress() throws -> ResolvedAddress {
        try ObstacleBridgePeerAddressResolver.resolveAddress(
            host: "127.0.0.1",
            port: 0,
            passive: false,
            family: AF_INET,
            errorDomain: "ObstacleBridge.IPServer"
        )
    }

    private typealias ResolvedAddress = ObstacleBridgeResolvedAddress
}

#if OB_IPSERVER_SWIFT_PROBE
extension PacketTunnelProvider {
    fileprivate static func makeSwiftUDPBridgeProbeComponents(
        runtimeMode: String,
        bindHost: String,
        bindPort: Int,
        peerHost: String,
        peerPort: Int,
        peerResolveFamily: String = "prefer-ipv6",
        mtu: Int,
        tunIfname: String,
        tunnelAddress: String,
        tcpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec],
        udpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec] = [],
        overlayTransport: String = "myudp",
        runtimeConfigOverrides: [String: Any] = [:],
        overlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter? = nil
    ) throws -> SwiftSimpleUDPPeerBridge {
        var runtimeConfig: [String: Any] = [
            "overlay_transport": overlayTransport,
            "secure_link": overlayLayerTransportAdapter?.secureLinkStatusSnapshot() != nil,
        ]
        for (key, value) in runtimeConfigOverrides {
            runtimeConfig[key] = value
        }
        let flattenedRuntimeConfig = ObstacleBridgeRuntimeConfig.flatten(runtimeConfig)
        let tunOwnServerSpec = ObstacleBridgeRuntimeConfig.ownServerSpecs(from: flattenedRuntimeConfig, preserveInputIndices: true)
            .first(where: { $0.listenProtocol == "tun" && $0.targetProtocol == "tun" })
        let tunServiceSpec = tunOwnServerSpec?.toChannelMuxServiceSpec()
        let settings = SwiftSimpleUDPPeerSettings(
            runtimeMode: runtimeMode,
            bindHost: bindHost,
            overlayBindHost: bindHost,
            bindPort: bindPort,
            peerHost: peerHost,
            peerPort: peerPort,
            peerResolveFamily: peerResolveFamily,
            mtu: mtu,
            tunIfname: tunIfname,
            tunServiceSpec: tunServiceSpec,
            tunnelAddress6: (ObstacleBridgeRuntimeConfig.tunnelRoutingOverride(from: flattenedRuntimeConfig)?.tunnelAddress6 ?? PacketTunnelProvider.defaultTunnelAddress6),
            runtimeConfig: flattenedRuntimeConfig
        )
        let bridge = try SwiftSimpleUDPPeerBridge(
            provider: nil,
            settings: settings,
            tunnelAddress: tunnelAddress,
            tunnelAddress6: settings.tunnelAddress6,
            tcpServiceSpecs: tcpServiceSpecs,
            udpServiceSpecs: udpServiceSpecs,
            overlayLayerTransportAdapter: overlayLayerTransportAdapter
        )
        return bridge
    }

    static func probeEncodedProviderRuntimeConfig(
        runtimeConfig: [String: Any]
    ) throws -> [String: Any] {
        try ObstacleBridgeConfigSecretCodec.encryptPayload(runtimeConfig)
    }

    static func probeDecodedProviderRuntimeConfig(
        providerConfiguration: [String: Any]
    ) -> [String: Any]? {
        decodedProviderRuntimeConfig(providerConfiguration)
    }
}

final class PacketTunnelProviderSwiftUDPBridgeProbe {
    private let bridge: SwiftSimpleUDPPeerBridge

    init(
        runtimeMode: String,
        bindHost: String,
        bindPort: Int,
        peerHost: String,
        peerPort: Int,
        peerResolveFamily: String = "prefer-ipv6",
        mtu: Int,
        tunIfname: String,
        tunnelAddress: String,
        tcpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec],
        udpServiceSpecs: [ObstacleBridgeChannelMuxCodec.ServiceSpec] = [],
        overlayTransport: String = "myudp",
        runtimeConfigOverrides: [String: Any] = [:],
        overlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter? = nil
    ) throws {
        let components = try PacketTunnelProvider.makeSwiftUDPBridgeProbeComponents(
            runtimeMode: runtimeMode,
            bindHost: bindHost,
            bindPort: bindPort,
            peerHost: peerHost,
            peerPort: peerPort,
            peerResolveFamily: peerResolveFamily,
            mtu: mtu,
            tunIfname: tunIfname,
            tunnelAddress: tunnelAddress,
            tcpServiceSpecs: tcpServiceSpecs,
            udpServiceSpecs: udpServiceSpecs,
            overlayTransport: overlayTransport,
            runtimeConfigOverrides: runtimeConfigOverrides,
            overlayLayerTransportAdapter: overlayLayerTransportAdapter
        )
        self.bridge = components
    }

    func start() {
        bridge.startForProbe()
    }

    func stop() {
        bridge.stopForProbe()
    }

    func overlayEstablished() -> Bool {
        bridge.overlayEstablishedForProbe()
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_simulator_swift_tun_packet_overlay
    func applicationReady() -> Bool {
        bridge.tunnelInflowAllowed()
    }

    func sendTunPacket(_ packet: Data) {
        bridge.sendTunPacketForProbe(packet)
    }

    func setPacketSink(_ sink: @escaping (Data) -> Void) {
        bridge.setProbePacketSink(sink)
    }

    func bridgeSnapshot() -> [String: Any] {
        bridge.snapshot()
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects
    func forceTransportDisconnectForProbe() {
        bridge.forceTransportDisconnectForProbe()
    }

    func secureLinkStatus() -> [String: Any] {
        bridge.secureLinkStatusForProbe()
    }

    func adminConnectionsSnapshot(runtimeConfig: [String: Any] = [:], packetPumpRunning: Bool = false) -> [String: Any] {
        PacketTunnelProviderAdminSnapshotBuilder.connectionsSnapshot(
            runtimeConfig: runtimeConfig,
            packetPumpRunning: packetPumpRunning,
            bridgeSnapshot: bridge.snapshot(),
            bridgeRows: bridge.connectionRows()
        )
    }
}
#endif

private enum TunnelError: LocalizedError {
    case unsupportedSchema
    case invalidRoute(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedSchema:
            return "Unsupported ObstacleBridge packet tunnel provider configuration schema"
        case .invalidRoute(let route):
            return "Invalid ObstacleBridge packet tunnel route: \(route)"
        }
    }
}
