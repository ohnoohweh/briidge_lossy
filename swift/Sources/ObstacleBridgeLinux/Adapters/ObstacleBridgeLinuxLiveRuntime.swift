import Dispatch
import Foundation
import ObstacleBridgeCore
import ObstacleBridgeDesktopShared

public struct ObstacleBridgeLinuxLiveRuntimeSnapshot: Equatable, Sendable {
    public let state: String
    public let attempts: Int
    public let failureReason: String?
    public let nextRetryMilliseconds: Int?
}

public enum ObstacleBridgeLinuxLiveRuntimeError: Error, Equatable, LocalizedError {
    case notRunning

    public var errorDescription: String? {
        switch self {
        case .notRunning: return "Linux overlay runtime is not application ready"
        }
    }
}

/// Owns one configured lower transport epoch. Core assigns the epoch through
/// an `openTransport` effect; this owner ensures that a late completion or a
/// stale cancellation cannot replace or tear down a newer epoch.
private class ObstacleBridgeLinuxTransportLifecycleOwner: @unchecked Sendable {
    private let runtime: ObstacleBridgeLinuxConfiguredRuntime
    private let expectedTransport: ObstacleBridgeLinuxTransport
    /// Candidate rotation, in-flight cancellation, authenticated-session
    /// publication, and connection epoch are per concrete owner. The
    /// configured runtime only reads this admission for its redacted status.
    private let admission: ObstacleBridgeLinuxConnectionAdmission
    /// Belongs to this logical lifecycle owner rather than a concrete socket.
    /// A WebSocket reconnect therefore identifies the same peer at a listener
    /// during its resume grace interval.
    private let wsResumeToken = UUID().uuidString.lowercased()
    private let lock = NSLock()
    private var activeEpoch: UInt64?
    private var retryTimer: DispatchSourceTimer?
    private var receiveWorker: ObstacleBridgeLinuxReceiveWorker?

    init(runtime: ObstacleBridgeLinuxConfiguredRuntime, expectedTransport: ObstacleBridgeLinuxTransport) {
        self.runtime = runtime
        self.expectedTransport = expectedTransport
        self.admission = runtime.makeConnectionAdmission()
    }

    func open(epoch: UInt64, sessionID: UInt64, clientNonce: Data) throws -> ObstacleBridgeLinuxConfiguredSession {
        guard runtime.configuration.transport == expectedTransport else {
            throw ObstacleBridgeLinuxOverlayTransportError.invalidEndpoint
        }
        lock.lock()
        guard activeEpoch == nil || activeEpoch! < epoch else {
            lock.unlock()
            throw ObstacleBridgeLinuxOverlayTransportError.cancelled
        }
        activeEpoch = epoch
        lock.unlock()
        do {
            let session = try runtime.connect(sessionID: sessionID, clientNonce: clientNonce, admission: admission) { [expectedTransport, runtime] host in
                // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeLinuxOverlayTransportTests
                let configuration = runtime.configuration
                let lower = try ObstacleBridgeLinuxOverlayTransportClient(
                    host: host, port: configuration.port, transport: expectedTransport,
                    wsPath: configuration.webSocketPath, wsPayloadMode: configuration.webSocketPayloadMode, wsMaxSize: configuration.webSocketMaxSize,
                    wsTLS: configuration.webSocketTLS, wsTrustRootsPath: configuration.webSocketTrustRootsPath,
                    wsProxy: configuration.webSocketProxy, quicALPN: configuration.quicALPN,
                    quicInsecure: configuration.quicInsecure, quicTrustRootsPath: configuration.quicTrustRootsPath,
                    receiveTimeoutMilliseconds: configuration.receiveIdleTimeoutMilliseconds,
                    wsResumeToken: expectedTransport == .ws ? self.wsResumeToken : nil,
                    diagnosticSink: { [weak runtime] level, event, fields in
                        runtime?.recordCoreDiagnostic(level, event: event, fields: fields)
                    }
                )
                return (lower, try lower.openSession())
            }
            lock.lock()
            let admitted = activeEpoch == epoch
            lock.unlock()
            guard admitted else {
                session.close()
                throw ObstacleBridgeLinuxOverlayTransportError.cancelled
            }
            return session
        } catch {
            lock.lock()
            if activeEpoch == epoch { activeEpoch = nil }
            lock.unlock()
            throw error
        }
    }

    func cancel(epoch: UInt64) {
        lock.lock()
        // A connect failure clears `activeEpoch` before Core emits its
        // matching cancellation effect. Accept that cleanup, but never let a
        // retired epoch close a newer in-flight connection.
        guard activeEpoch == nil || activeEpoch == epoch else { lock.unlock(); return }
        activeEpoch = nil
        lock.unlock()
        runtime.disconnect()
    }

    func cancelInFlightConnection() {
        runtime.cancelInFlightConnection()
    }

    /// Core lifecycle effects are dispatched to the selected resource owner,
    /// not retained by the shared coordinator adapter.  Each concrete owner
    /// therefore fences its own reader and retry callback with its epoch.
    func replaceReceiveWorker(with worker: ObstacleBridgeLinuxReceiveWorker?) {
        lock.lock()
        let previous = receiveWorker
        receiveWorker = worker
        lock.unlock()
        previous?.stop()
    }

    func receiveSnapshot() -> ObstacleBridgeLinuxReceiveWorkerSnapshot? {
        lock.lock()
        let worker = receiveWorker
        lock.unlock()
        return worker?.snapshot()
    }

    func scheduleRetry(on queue: DispatchQueue, token: UInt64, afterMilliseconds delay: Int, fired: @escaping () -> Void) {
        cancelRetry()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        lock.lock()
        retryTimer = timer
        lock.unlock()
        timer.schedule(deadline: .now() + .milliseconds(delay))
        timer.setEventHandler { [weak self] in
            self?.cancelRetry()
            fired()
        }
        timer.resume()
    }

    func cancelRetry() {
        lock.lock()
        let timer = retryTimer
        retryTimer = nil
        lock.unlock()
        timer?.setEventHandler {}
        timer?.cancel()
    }
}

private final class ObstacleBridgeLinuxTCPLifecycleOwner: ObstacleBridgeLinuxTransportLifecycleOwner, @unchecked Sendable {
    init(runtime: ObstacleBridgeLinuxConfiguredRuntime) { super.init(runtime: runtime, expectedTransport: .tcp) }
}

private final class ObstacleBridgeLinuxQUICLifecycleOwner: ObstacleBridgeLinuxTransportLifecycleOwner, @unchecked Sendable {
    init(runtime: ObstacleBridgeLinuxConfiguredRuntime) { super.init(runtime: runtime, expectedTransport: .quic) }
}

private final class ObstacleBridgeLinuxWebSocketLifecycleOwner: ObstacleBridgeLinuxTransportLifecycleOwner, @unchecked Sendable {
    init(runtime: ObstacleBridgeLinuxConfiguredRuntime) { super.init(runtime: runtime, expectedTransport: .ws) }
}

/// Foreground owner for one admitted overlay epoch. All session, retry, and
/// shutdown work is serialized here so lower transport callbacks cannot revive
/// a stopped runtime or retain a stale SecureLink epoch.
public final class ObstacleBridgeLinuxLiveRuntime: @unchecked Sendable {
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
    // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeLinuxLiveRuntimeTests (transport subclasses inherit this owner)
    public var onSnapshot: ((ObstacleBridgeLinuxLiveRuntimeSnapshot) -> Void)?
    public var onDiagnostic: ((ObstacleBridgeRuntimeDiagnosticLevel, String, [String: String]) -> Void)?
    public var onDebugDiagnostic: ((String, [String: String]) -> Void)?

    public let configuredRuntime: ObstacleBridgeLinuxConfiguredRuntime
    private let transportLifecycleOwner: ObstacleBridgeLinuxTransportLifecycleOwner
    private let coordinator: ObstacleBridgeOverlayCoordinator
    private let queue = DispatchQueue(label: "org.obstaclebridge.linux.live-runtime")
    private let statusLock = NSLock()
    private var statusProjection: ObstacleBridgeLinuxRuntimeStatus
    private var session: ObstacleBridgeLinuxConfiguredSession?
    private var channelMux: ObstacleBridgeLinuxChannelMuxSession?
    private var tunDevice: (any ObstacleBridgeLinuxPacketDevice)?
    private var tunHelperPacketDevice: ObstacleBridgeLinuxTunHelperPacketDevice?
    private var managedTunHelper: ObstacleBridgeLinuxManagedTunHelper?
    private var tunChannelAdapter: ObstacleBridgeLinuxOverlayChannelAdapter?
    private var tunNetworkApplied = false
    // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeLinuxLiveRuntimeTests
    /// Set when optional packet-tunnel setup fails after the authenticated
    /// overlay and service listeners are already usable. Published under
    /// `statusLock` because the Admin snapshot must not enter `queue`.
    private var tunLastError: String?
    private var serviceOwners: [ObstacleBridgeLinuxServiceSocketOwner] = []
    private var remoteServiceOwners: [ObstacleBridgeLinuxServiceSocketOwner] = []
    private var channelOwners: [String: ObstacleBridgeLinuxServiceSocketOwner] = [:]
    private let muxEgressScheduler = ObstacleBridgeChannelMuxEgressSequencer<ObstacleBridgeChannelMuxFrame>()
    private var muxEgressDrainScheduled = false
    private var proxyProvider: ObstacleBridgeLinuxProxyProvider?
    /// Published under statusLock so Admin never waits for the transport queue.
    private var proxyWorker: ObstacleBridgeSupervisedProxyWorker?
    private let remoteCatalogStore = ObstacleBridgeLinuxServiceCatalogStore()
    private let catalogInstanceID: UInt64
    private var stopped = true
    private let loggingWorker: ObstacleBridgeLogWorkerSupervisor?
    private var livenessProbeTimer: DispatchSourceTimer?
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxOverlayChannelAdapterTests
    // The timer and adapter are both confined to `queue`.
    private var tunOpenReplayTimer: DispatchSourceTimer?
    private var activeCoordinatorEpoch: UInt64?
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
    /// The service/mux lifetime is intentionally distinct from the socket
    /// lifetime. Today all transports still select `.retire`, but keeping the
    /// decision at this boundary lets WS, TCP and QUIC adopt resumable lower
    /// connections without making a socket interruption redefine service
    /// ownership or channel identity.
    private enum LogicalEpochInterruptionPolicy {
        case retire
        case retainForResume
    }
    private var lastFailureDiagnosticSignature: String?
    /// Listener-owned child sessions are retired by their shared listener;
    /// they must never turn a peer close into an outbound reconnect attempt.
    private var inboundOnly = false
    private var liveSnapshotProjection = ObstacleBridgeLinuxLiveRuntimeSnapshot(state: "stopped", attempts: 0, failureReason: nil, nextRetryMilliseconds: nil)
    private(set) public var snapshot = ObstacleBridgeLinuxLiveRuntimeSnapshot(state: "stopped", attempts: 0, failureReason: nil, nextRetryMilliseconds: nil)

    public init(configuration: ObstacleBridgeLinuxRuntimeConfiguration, policy: ObstacleBridgeLinuxReconnectPolicy = .init(), loggingWorker: ObstacleBridgeLogWorkerSupervisor? = nil) {
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: configuration)
        self.configuredRuntime = runtime
        switch configuration.transport {
        case .tcp:
            self.transportLifecycleOwner = ObstacleBridgeLinuxTCPLifecycleOwner(runtime: runtime)
        case .quic:
            self.transportLifecycleOwner = ObstacleBridgeLinuxQUICLifecycleOwner(runtime: runtime)
        case .ws:
            self.transportLifecycleOwner = ObstacleBridgeLinuxWebSocketLifecycleOwner(runtime: runtime)
        case .myudp:
            self.transportLifecycleOwner = ObstacleBridgeLinuxTransportLifecycleOwner(runtime: runtime, expectedTransport: .myudp)
        }
        self.statusProjection = runtime.status()
        self.coordinator = .init(candidateCount: configuration.peerCandidates.count, policy: policy)
        self.loggingWorker = loggingWorker
        var generator = SystemRandomNumberGenerator()
        self.catalogInstanceID = UInt64.random(in: 1...UInt64.max, using: &generator)
        runtime.onDiagnostic = { [weak self] level, event, fields in
            // Core emits this while it owns SecureLink mutable state.  Defer
            // the health projection because it reads that same state through
            // the configured session; re-entering it synchronously violates
            // Swift exclusivity during a rekey transition.
            self?.queue.async { [weak self] in
                self?.emitDiagnostic(event, fields: fields, level: level)
            }
        }
        runtime.onDebugDiagnostic = { [weak self] event, fields in
            self?.emitDebugDiagnostic(event, fields)
        }
    }

    /// A redacted snapshot that Admin workers may read without touching the
    /// serialized transport owner.
    public func status() -> ObstacleBridgeLinuxRuntimeStatus {
        statusLock.lock()
        let receive = transportLifecycleOwner.receiveSnapshot()
        let summaries = (serviceOwners + remoteServiceOwners).map { $0.snapshot() }
        let activeTCPChannels = summaries.reduce(0) { $0 + $1.activeTCPChannels }
        let activeUDPChannels = summaries.reduce(0) { $0 + $1.activeUDPChannels }
        let queuedServiceFrames = summaries.reduce(0) { $0 + $1.queuedFrames }
        let droppedServiceFrames = summaries.reduce(0) { $0 + $1.droppedFrames }
        let malformedServiceFrames = summaries.reduce(0) { $0 + $1.malformedFrames }
        let serviceFailures = summaries.reduce(0) { $0 + $1.serviceFailures }
        let openedTCPChannels = summaries.reduce(0) { $0 + $1.openedTCPChannels }
        let openedUDPChannels = summaries.reduce(0) { $0 + $1.openedUDPChannels }
        let base = statusProjection
        let live = liveSnapshotProjection
        statusLock.unlock()
        return .init(
            // The configured transport is deliberately reset during failed
            // epoch cleanup.  The coordinator remains the authority for the
            // live lifecycle, retry count, and actionable failure reason;
            // publishing the reset projection here hid a terminal connect
            // failure from the Admin Web UI.
            transport: base.transport, state: live.state, attempts: live.attempts,
            failureReason: live.failureReason, configuredCandidates: base.configuredCandidates,
            activeHost: base.activeHost, port: base.port, secureLinkMode: base.secureLinkMode,
            secureLinkState: base.secureLinkState, appReady: base.appReady,
            activeTCPChannels: activeTCPChannels, activeUDPChannels: activeUDPChannels,
            queuedServiceFrames: queuedServiceFrames, droppedServiceFrames: droppedServiceFrames,
            malformedServiceFrames: malformedServiceFrames, serviceFailures: serviceFailures,
            openedTCPChannels: openedTCPChannels, openedUDPChannels: openedUDPChannels,
            receiveLoopState: receive?.state ?? "stopped",
            receiveEpoch: receive?.epoch ?? base.receiveEpoch,
            receivedFrames: receive?.receivedFrames ?? 0,
            droppedReceiveFrames: receive?.droppedFrames ?? 0,
            receiveQueueDepth: receive?.queueDepth ?? 0,
            receiveFailureReason: receive?.failureReason,
            peer: .init(
                transport: base.peer.transport,
                lifecycleState: live.state,
                secureLinkState: base.peer.secureLinkState,
                connectionEpoch: base.peer.connectionEpoch,
                sessionID: base.peer.sessionID,
                pendingRekeySessionID: base.peer.pendingRekeySessionID,
                ready: live.state == "connected" && base.peer.ready,
                authenticated: base.peer.authenticated,
                applicationSendingBlocked: base.peer.applicationSendingBlocked,
                attempts: live.attempts,
                nextRetryMilliseconds: live.nextRetryMilliseconds,
                protectedTxCounter: base.peer.protectedTxCounter,
                protectedRxCounter: base.peer.protectedRxCounter,
                protectedFramesSentTotal: base.peer.protectedFramesSentTotal,
                protectedFramesReceivedTotal: base.peer.protectedFramesReceivedTotal,
                authenticatedGenerationsTotal: base.peer.authenticatedGenerationsTotal,
                rekeysCompletedTotal: base.peer.rekeysCompletedTotal,
                connectedSinceUnixTS: base.peer.connectedSinceUnixTS,
                // A receive-worker timestamp only advances for an application
                // payload. Prefer the lower transport's accepted-record time,
                // which also covers myUDP CONTROL/IDLE liveness traffic.
                lastIncomingAgeSeconds: base.peer.lastIncomingAgeSeconds
                    ?? receive?.lastReceivedUnixTS.map { max(0, Date().timeIntervalSince1970 - $0) },
                observedPublicIP: base.peer.observedPublicIP,
                observedPublicPort: base.peer.observedPublicPort,
                myudpStats: base.peer.myudpStats,
                // Compression telemetry changes on the live ChannelMux data
                // path, so do not reuse the connection-start status cache.
                // Core remains the single counter owner.
                compression: configuredRuntime.compressionTelemetry.snapshot()
            )
        )
    }

    public func start() {
        queue.async { [weak self] in
            guard let self else { return }
            self.stopped = false
            do {
                let config = self.configuredRuntime.configuration.proxyProvider
                if config.enabled && config.worker != "off" {
                    guard let bootstrap = config.workerBootstrap,
                          let payload = try JSONSerialization.jsonObject(with: bootstrap) as? [String: Any] else {
                        throw ObstacleBridgeProxyWorkerSupervisor.Failure.invalidConfiguration
                    }
                    let executable = config.workerExecutable ?? (config.worker == "python" ? "/usr/bin/python3" : (Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])).deletingLastPathComponent().appendingPathComponent("ObstacleBridgeProxyWorker").path)
                    let worker = try ObstacleBridgeSupervisedProxyWorker(implementation: config.worker, executable: executable, loggingWorker: self.loggingWorker)
                    try worker.start(config: payload)
                    self.statusLock.lock(); self.proxyWorker = worker; self.statusLock.unlock()
                } else {
                    let provider = ObstacleBridgeLinuxProxyProvider(configuration: config)
                    try provider.start()
                    self.proxyProvider = provider
                }
            } catch {
                self.stopped = true
                self.publish(state: "failed", attempts: 0, nextRetryMilliseconds: nil, failureReason: "proxy provider: \(error.localizedDescription)")
                return
            }
            self.apply(self.coordinator.handle(.start))
            self.startLivenessProbes()
            self.startTunOpenReplayTimer()
        }
    }

    /// Listener-side entry point. The TCP/WS/myudp acceptor authenticates the
    /// peer first, then hands the resulting configured session to the same
    /// ChannelMux, receive-worker, service-owner, and Admin lifecycle used by
    /// an outgoing epoch.
    public func adoptInboundSession(_ connectedSession: ObstacleBridgeLinuxConfiguredSession, host: String = "listener") {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
        // Keep the accepted session alive until this serialized adoption work
        // installs its callbacks; nested callbacks capture it weakly to avoid
        // retaining the session through the runtime.
        queue.async { [weak self, connectedSession] in
            guard let self else { return }
            self.apply(self.coordinator.handle(.stop))
            self.inboundOnly = true
            self.configuredRuntime.disconnect()
            self.stopped = false
            self.configuredRuntime.adoptInbound(connectedSession, host: host)
            do {
                self.session = connectedSession
                connectedSession.onDebugDiagnostic = { [weak self] event, fields in
                    self?.emitDebugDiagnostic(event, fields)
                }
                connectedSession.onSecureLinkStateChange = { [weak self] in
                    self?.queue.async { [weak self] in self?.refreshStatusProjection() }
                }
                connectedSession.onPendingSecureLinkPayloadWork = { [weak self, weak connectedSession] in
                    guard let self, let connectedSession else { return }
                    self.queue.async { [weak self, weak connectedSession] in
                        guard let self, let connectedSession else { return }
                        self.drainPendingSecureLinkPayload(from: connectedSession)
                    }
                }
                let mux = try ObstacleBridgeLinuxChannelMuxSession(
                    runtime: self.configuredRuntime, session: connectedSession,
                    diagnosticSink: { [weak self] level, event, fields in
                        self?.queue.async { [weak self] in self?.emitChannelMuxDiagnostic(level, event: event, fields: fields) }
                    }
                )
                mux.onUnsolicitedFrame = { [weak self] frame in self?.queue.async { [weak self] in self?.routeInboundFrame(frame) } }
                mux.activateReceiveOwner(); connectedSession.activateReceiveOwner()
                self.channelMux = mux
                self.refreshStatusProjection()
                self.apply(self.coordinator.handle(.adoptAuthenticated))
                guard let epoch = self.coordinator.snapshot.epoch else { return }
                self.activeCoordinatorEpoch = epoch
                // An accepted child is a full-duplex authenticated epoch just
                // like an outbound connection. Start its receiver before
                // publishing the configured catalog so the child can install
                // the control message immediately rather than waiting for an
                // unrelated later read.
                self.startReceiveWorker(session: connectedSession, mux: mux, coordinatorEpoch: epoch)
                try self.publishRemoteCatalog(); try self.startOwnServiceOwners()
            } catch {
                connectedSession.close(); self.session = nil; self.channelMux = nil
                self.replaceReceiveWorker(with: nil); self.stopServiceOwners(); self.stopRemoteServiceOwners()
                self.refreshStatusProjection(); self.publish(state: "failed", attempts: 1, nextRetryMilliseconds: nil, failureReason: error.localizedDescription)
            }
        }
    }

    public func stop() {
        // A SecureLink handshake performs synchronous lower-transport I/O on
        // `queue`.  Cancel its published session before entering that queue so
        // shutdown cannot wait for the receive timeout.
        transportLifecycleOwner.cancelInFlightConnection()
        queue.sync {
            stopped = true
            muxEgressScheduler.removeAll()
            muxEgressDrainScheduled = false
            apply(coordinator.handle(.stop))
            stopTunOpenReplayTimer()
            stopLivenessProbes()
            stopServiceOwners()
            proxyProvider?.stop(); proxyProvider = nil
            statusLock.lock(); let worker = proxyWorker; proxyWorker = nil; statusLock.unlock()
            worker?.stop()
        }
    }

    /// Sends on the live epoch. A transport or authentication failure tears
    /// down that epoch and starts the bounded reconnect policy.
    public func send(_ payload: Data) throws -> Data {
        try queue.sync {
            guard !stopped, let session, configuredRuntime.status().appReady else {
                throw ObstacleBridgeLinuxLiveRuntimeError.notRunning
            }
            do {
                let reply = try session.send(payload)
                refreshStatusProjection()
                return reply
            } catch {
                if inboundOnly {
                    apply(coordinator.handle(.stop))
                } else if let epoch = activeCoordinatorEpoch {
                    apply(coordinator.handle(.transportFailed(epoch: epoch, reason: error.localizedDescription)))
                }
                throw error
            }
        }
    }

    /// Queues an application record without reserving the receive owner's
    /// compatibility-reply slot. Kept internal so integration coverage can
    /// qualify that owner without adding another public request/reply API.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
    func sendOneWay(_ payload: Data) throws {
        try queue.sync {
            guard !stopped, let session, configuredRuntime.status().appReady else {
                throw ObstacleBridgeLinuxLiveRuntimeError.notRunning
            }
            do {
                try session.sendOneWay(payload)
                refreshStatusProjection()
            } catch {
                if inboundOnly {
                    apply(coordinator.handle(.stop))
                } else if let epoch = activeCoordinatorEpoch {
                    apply(coordinator.handle(.transportFailed(epoch: epoch, reason: error.localizedDescription)))
                }
                throw error
            }
        }
    }

    /// Forces a fresh authenticated epoch without allowing callbacks from the
    /// previous session to become current again.
    public func reconnect() {
        queue.async { [weak self] in
            guard let self, !self.stopped else { return }
            if self.inboundOnly {
                self.apply(self.coordinator.handle(.stop))
            } else if let epoch = self.activeCoordinatorEpoch {
                self.apply(self.coordinator.handle(.transportFailed(epoch: epoch, reason: "manual reconnect")))
            } else {
                self.apply(self.coordinator.handle(.start))
            }
        }
    }

    /// Starts a PSK rekey on the current authenticated client epoch. Control
    /// replies stay with the existing receive owner, preserving channel and
    /// transport identity rather than turning an operator rekey into a full
    /// reconnect.
    public func requestSecureLinkRekey(peerID: String) -> [String: Any] {
        queue.sync {
            guard peerID == "configured-peer" else {
                return ["ok": false, "reason": "unknown_peer_id"]
            }
            guard !stopped, !inboundOnly, let session, configuredRuntime.status().appReady else {
                return ["ok": false, "reason": "transport_not_connected"]
            }
            guard session.isProtected else {
                return ["ok": false, "reason": "secure_link_not_enabled"]
            }
            var generator = SystemRandomNumberGenerator()
            let sessionID = UInt64.random(in: 1...UInt64.max, using: &generator)
            let nonce = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
            do {
                emitDebugDiagnostic("secure_link.rekey.request", [
                    "peer": peerID,
                    "state": configuredRuntime.status().secureLinkState,
                ])
                let count = try session.requestSecureLinkRekey(sessionID: sessionID, clientNonce: nonce)
                emitDebugDiagnostic("secure_link.rekey.frames_emitted", ["count": String(count)])
                refreshStatusProjection()
                return ["ok": true, "reason": "rekey_started", "requested": 1, "skipped": 0, "emitted_frames": count]
            } catch {
                emitDebugDiagnostic("secure_link.rekey.failed", ["reason": error.localizedDescription])
                return ["ok": false, "reason": "rekey_request_failed", "detail": error.localizedDescription]
            }
        }
    }

    /// Bound ports for configured local services. This supports operational
    /// discovery when a service deliberately requests port zero in tests or a
    /// managed deployment; it contains no peer, payload, or secret material.
    public func localServicePorts() -> [UInt16: Int] {
        queue.sync { Dictionary(uniqueKeysWithValues: serviceOwners.map { ($0.specification.serviceID, $0.port) }) }
    }

    /// Redacted correlation of foreground-owned resource state with lifecycle
    /// health. Resource locators and helper authentication material stay in
    /// their owners and never reach Admin.
    public func resourceHealthForAdmin() -> [String: Any] {
        // Admin workers must never synchronously enter the serialized
        // transport queue: a lower-layer connection attempt can be blocked on
        // network I/O. Derive a redacted, non-blocking projection from the
        // immutable configuration and already-published status instead.
        let configured = configuredRuntime.configuration
        let current = status()
        statusLock.lock()
        let worker = proxyWorker
        let lastTunError = tunLastError
        statusLock.unlock()
        var proxy: [String: Any] = [
            "configured": configured.proxyProvider.enabled,
            "http_port": configured.proxyProvider.httpEnabled ? configured.proxyProvider.httpPort : 0,
            "socks5_port": configured.proxyProvider.socks5Enabled ? configured.proxyProvider.socks5Port : 0,
            "starts_before_overlay": configured.proxyProvider.enabled,
        ]
        if let worker {
            let workerStatus = worker.snapshot()
            proxy["worker"] = workerStatus["worker"]
            proxy["listeners"] = workerStatus["listeners"]
            proxy["last_error"] = workerStatus["last_error"]
        }
        let managedHelperRunning = managedTunHelper?.isRunning ?? false
        // An auto-managed helper owns the device and policy. Do not present a
        // configured foreground as active after that child has exited.
        let packetTunnelActive = current.appReady && configured.packetTunnelEnabled && tunDevice != nil && tunNetworkApplied &&
            (!configured.launchSwiftTunHelper || managedHelperRunning)
        return [
            "packet_tunnel": [
                "configured": configured.packetTunnelEnabled,
                "helper_configured": configured.tunHelperSocketPath != nil,
                "managed_helper": configured.launchSwiftTunHelper,
                "managed_helper_running": configured.launchSwiftTunHelper ? managedHelperRunning : false,
                "device_open": packetTunnelActive,
                "network_policy_applied": packetTunnelActive,
                "last_error": lastTunError ?? "",
                "degraded": configured.packetTunnelEnabled && !packetTunnelActive,
            ],
            "service_sockets": [
                "configured_local": configured.ownServices.count,
                "active_local": current.appReady ? configured.ownServices.count : 0,
                "active_remote": current.appReady ? current.activeTCPChannels + current.activeUDPChannels : 0,
            ],
            "proxy_provider": proxy,
        ]
    }

    /// Redacted packet-tunnel state for the shared Admin routing panel.
    public func tunRoutingForAdmin() -> [String: Any] {
        queue.sync { tunRoutingForAdminLocked() }
    }

    private func tunRoutingForAdminLocked() -> [String: Any] {
        let configured = configuredRuntime.configuration
        let plan = configured.packetTunnelPlan
        // Core owns the table/summary envelope used by the shared Admin Web.
        // Linux adds only its resource-owner facts and configured route plan.
        var payload = ObstacleBridgeAdminAPI.tunRoutingSnapshot(fromConnections: connectionsForAdminLocked())
        let helperRunning = managedTunHelper?.isRunning ?? false
        payload["ok"] = tunLastError == nil
        payload["configured"] = configured.packetTunnelEnabled
        payload["device_open"] = tunDevice != nil
        payload["network_policy_applied"] = tunNetworkApplied
        payload["helper_configured"] = configured.tunHelperSocketPath != nil
        payload["managed_helper"] = configured.launchSwiftTunHelper
        payload["managed_helper_running"] = helperRunning
        payload["last_error"] = tunLastError ?? ""
        payload["included_routes"] = plan?.includedRoutes ?? []
        payload["excluded_routes"] = plan?.excludedRoutes ?? []
        payload["included_routes6"] = plan?.includedRoutes6 ?? []
        payload["excluded_routes6"] = plan?.excludedRoutes6 ?? []
        payload["tun_control"] = ObstacleBridgeAdminAPI.tunControlSnapshot(
            enabled: tunDevice != nil && tunNetworkApplied,
            startupEnabled: plan?.enabledOnStartup ?? false,
            supported: configured.packetTunnelEnabled
        )
        payload["tun_helper"] = [
            "enabled": configured.tunHelperSocketPath != nil,
            "mode": configured.launchSwiftTunHelper ? "helper" : "inline",
            "backend": "linux-swift-native",
            "connected": tunDevice != nil,
            "server_started": helperRunning,
            "apply_network": tunNetworkApplied,
            "runtime": [
                "ifname": configured.tunInterfaceName,
                "mtu": plan?.mtu ?? 0,
                "network_applied": tunNetworkApplied,
            ],
        ]
        return payload
    }

    /// Applies or removes only the selected configuration's helper-owned TUN
    /// plan. It never accepts route or helper credentials from HTTP.
    public func requestTunEnabled(_ enabled: Bool) -> [String: Any] {
        queue.sync {
            let configured = configuredRuntime.configuration
            guard configured.packetTunnelEnabled, configured.packetTunnelPlan != nil else {
                return ["ok": false, "enabled": false, "reason": "packet_tunnel_not_configured"]
            }
            if enabled {
                guard status().appReady else {
                    return ["ok": false, "enabled": false, "reason": "overlay_not_ready"]
                }
                guard startPacketDeviceIfNeeded(), tunDevice != nil, tunNetworkApplied else {
                    return ["ok": false, "enabled": false, "reason": "tun_control_failed", "detail": tunLastError ?? "packet tunnel did not start"]
                }
            } else {
                stopPacketDevice()
                setTunLastError(nil)
            }
            var result = tunRoutingForAdminLocked()
            result["ok"] = enabled ? tunLastError == nil : true
            return result
        }
    }

    /// Repairs the existing helper/device lifecycle without accepting a new
    /// socket, token, route set, or hook from the browser.
    public func repairTunHelperForAdmin() -> [String: Any] {
        queue.sync {
            let configured = configuredRuntime.configuration
            guard configured.packetTunnelEnabled, configured.packetTunnelPlan != nil else {
                return ["ok": false, "repaired": [], "failed": ["packet_tunnel_not_configured"]]
            }
            guard status().appReady else {
                return ["ok": false, "repaired": [], "failed": ["overlay_not_ready"]]
            }
            stopPacketDevice()
            guard startPacketDeviceIfNeeded(), tunDevice != nil, tunNetworkApplied else {
                return ["ok": false, "repaired": [], "failed": [tunLastError ?? "packet tunnel did not start"]]
            }
            return ["ok": true, "repaired": ["packet_tunnel", "helper_connection"], "failed": []]
        }
    }

    /// Delivers one authenticated ChannelMux frame from the overlay reader.
    /// The current lower transport supplies replies synchronously; this API is
    /// also the receive-side handoff used by a future duplex reader.
    public func receiveChannelMuxFrame(_ frame: ObstacleBridgeChannelMuxFrame) {
        queue.async { [weak self] in self?.routeInboundFrame(frame) }
    }

    public func remoteServicePorts() -> [UInt16: Int] {
        queue.sync { Dictionary(uniqueKeysWithValues: remoteServiceOwners.map { ($0.specification.serviceID, $0.port) }) }
    }

    /// Shared Admin-Web connection-table shape.  A configured local service
    /// is visible as a listening row even before a client opens a ChannelMux
    /// channel, which distinguishes a bound port from an absent service.
    public func connectionsForAdmin() -> [String: Any] {
        queue.sync { connectionsForAdminLocked() }
    }

    private func connectionsForAdminLocked() -> [String: Any] {
        var tcp: [[String: Any]] = []
        var udp: [[String: Any]] = []
        for owner in serviceOwners {
            let rows = owner.adminConnectionRows(peerID: "configured-peer")
            if owner.specification.listenProtocol == .tcp { tcp.append(contentsOf: rows) } else { udp.append(contentsOf: rows) }
        }
        for owner in remoteServiceOwners {
            let rows = owner.adminConnectionRows(peerID: "configured-peer", catalog: "remote_servers")
            if owner.specification.listenProtocol == .tcp { tcp.append(contentsOf: rows) } else { udp.append(contentsOf: rows) }
        }
        // ObstacleBridgeOverlayChannelAdapter delegates row construction to
        // Core, the same source used by the Apple products.
        return ["tcp": tcp, "udp": udp, "tun": tunChannelAdapter?.connectionRows() ?? []]
    }

    /// The peer page is a peer-scoped summary of the same ChannelMux service
    /// rows exposed by `/api/connections`; do not substitute SecureLink frame
    /// counts for locally observed service bytes.
    public func peerTrafficForAdmin() -> [String: UInt64] {
        ObstacleBridgeAdminSnapshotSupport.aggregateConnectionTraffic(connectionsForAdmin())
    }

    private func openTransport(epoch: UInt64) {
        guard !stopped, coordinator.snapshot.epoch == epoch else { return }
        var phase = "transport"
        do {
            let sessionID = freshSessionID()
            let nonce = freshNonce()
            let connectedSession = try transportLifecycleOwner.open(epoch: epoch, sessionID: sessionID, clientNonce: nonce)
            session = connectedSession
            connectedSession.onDebugDiagnostic = { [weak self] event, fields in
                self?.emitDebugDiagnostic(event, fields)
            }
            connectedSession.onSecureLinkStateChange = { [weak self] in
                self?.queue.async { [weak self] in self?.refreshStatusProjection() }
            }
            connectedSession.onPendingSecureLinkPayloadWork = { [weak self, weak connectedSession] in
                guard let self, let connectedSession else { return }
                self.queue.async { [weak self, weak connectedSession] in
                    guard let self, let connectedSession else { return }
                    self.drainPendingSecureLinkPayload(from: connectedSession)
                }
            }
            let resumingLogicalEpoch = interruptionPolicy() == .retainForResume && channelMux != nil
            let mux: ObstacleBridgeLinuxChannelMuxSession
            if resumingLogicalEpoch, let retainedMux = channelMux {
                try retainedMux.resume(on: connectedSession)
                mux = retainedMux
                emitDiagnostic("overlay.logical_epoch.resumed", fields: ["epoch": String(epoch)])
            } else {
                mux = try ObstacleBridgeLinuxChannelMuxSession(
                    runtime: configuredRuntime, session: connectedSession,
                    diagnosticSink: { [weak self] level, event, fields in
                        self?.queue.async { [weak self] in self?.emitChannelMuxDiagnostic(level, event: event, fields: fields) }
                    }
                )
                mux.onUnsolicitedFrame = { [weak self] frame in
                    self?.queue.async { [weak self] in self?.routeInboundFrame(frame) }
                }
                mux.activateReceiveOwner()
                channelMux = mux
            }
            connectedSession.activateReceiveOwner()
            // Refresh the adapter projection before Core publishes ready so
            // an Admin reader cannot observe a connected lifecycle paired
            // with the preceding transport epoch.
            refreshStatusProjection()
            // The peer may send a post-authentication datagram immediately.
            // Admit the Core-owned receive effect before optional service
            // publication so the Linux socket never drops that notification.
            activeCoordinatorEpoch = epoch
            connectedSession.onTransportLivenessSample = { [weak self] delayMilliseconds in
                self?.queue.async { [weak self] in
                    guard let self, self.activeCoordinatorEpoch == epoch else { return }
                    self.apply(self.coordinator.handle(.transportLivenessSample(
                        epoch: epoch,
                        delayMilliseconds: delayMilliseconds,
                        nowMilliseconds: UInt64(ProcessInfo.processInfo.systemUptime * 1_000)
                    )))
                }
            }
            apply(coordinator.handle(.transportConnected(epoch: epoch)))
            // Do not advertise the lifecycle as `connected` until all local
            // facilities promised by that state are usable.  In particular,
            // callers use the connected notification to discover and connect
            // configured service listeners; publishing it before binding
            // those listeners races a local TCP connect with `ECONNREFUSED`.
            // The session is already cryptographically admitted, so its
            // receive owner can safely start before the public transition.
            startReceiveWorker(session: connectedSession, mux: mux, coordinatorEpoch: epoch)
            if !resumingLogicalEpoch {
                phase = "remote_catalog"
                try publishRemoteCatalog()
                phase = "service_owners"
                try startOwnServiceOwners()
                phase = "packet_tunnel"
                _ = startPacketDeviceIfNeeded()
            }
            apply(coordinator.handle(.authenticated(epoch: epoch)))
            emitDiagnostic("overlay.post_auth.ready", fields: ["epoch": String(epoch)])
        } catch ObstacleBridgeLinuxOverlayTransportError.cancelled {
            // `stop()` has already interrupted the in-flight lower session.
            // Do not publish a retry that could briefly outlive shutdown.
            return
        } catch {
            emitDiagnostic("overlay.post_auth.failed", fields: [
                "epoch": String(epoch), "phase": phase, "reason": error.localizedDescription,
            ])
            apply(coordinator.handle(.transportFailed(epoch: epoch, reason: error.localizedDescription)))
        }
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
    private func interruptionPolicy() -> LogicalEpochInterruptionPolicy {
        // TCP, WebSocket, and QUIC now carry a stable lower-stream resume token;
        // their replacement sockets therefore retain the live ChannelMux
        // epoch until RTT confirms the new lower stream. QUIC stays
        // QUIC uses the same record framing after TLS admission.
        switch configuredRuntime.configuration.transport {
        case .tcp, .ws, .quic: return .retainForResume
        case .myudp: return .retire
        }
    }

    /// Drops only the lower transport/session. A resumable transport will use
    /// this path while retaining `channelMux` and service owners.
    private func detachLowerTransport(epoch: UInt64) {
        session?.close()
        session = nil
        replaceReceiveWorker(with: nil)
        transportLifecycleOwner.cancel(epoch: epoch)
        configuredRuntime.advanceCandidate()
    }

    /// Retires the logical ChannelMux/service epoch. This is deliberately
    /// separate from lower-transport cleanup so it is never implicit in a
    /// WebSocket, TCP, or QUIC socket callback.
    private func retireLogicalServiceEpoch() {
        channelMux = nil
        muxEgressScheduler.removeAll()
        muxEgressDrainScheduled = false
        stopPacketDevice()
        activeCoordinatorEpoch = nil
        stopServiceOwners()
        stopRemoteServiceOwners()
        _ = remoteCatalogStore.withdraw()
    }

    private func scheduleRetry(token: UInt64, afterMilliseconds delay: Int) {
        emitDiagnostic("overlay.retry.scheduled", fields: ["delay_ms": String(delay)])
        transportLifecycleOwner.scheduleRetry(on: queue, token: token, afterMilliseconds: delay) { [weak self] in
            guard let self else { return }
            self.apply(self.coordinator.handle(.retryTimerFired(token: token)))
        }
    }

    private func cancelRetry() {
        transportLifecycleOwner.cancelRetry()
    }

    /// Executes only platform mechanics requested by Core.  The coordinator
    /// owns epoch admission, candidate selection, retry bounds, and stale
    /// callback rejection; this adapter owns Dispatch and socket teardown.
    private func apply(_ transition: ObstacleBridgeOverlayCoordinatorTransition) {
        // An outbound open can block while the lower transport performs its
        // SecureLink handshake. Publish Core's transition first so Admin sees
        // `connecting` and its attempt count instead of the stale `stopped`
        // snapshot for the whole handshake window.
        publishCoordinatorSnapshot()
        let coreSnapshot = coordinator.snapshot
        if let retiredEpoch = transition.effects.compactMap({ effect -> UInt64? in
            if case .cancelTransport(let epoch) = effect { return epoch }
            return nil
        }).first,
           let reason = coreSnapshot.failureReason {
            let signature = "\(retiredEpoch):\(reason)"
            if lastFailureDiagnosticSignature != signature {
                lastFailureDiagnosticSignature = signature
                emitDiagnostic("overlay.epoch.failure_reconnect_started", fields: [
                    "epoch": String(retiredEpoch),
                    "reason": reason,
                    "attempts": String(coreSnapshot.attempts),
                    "next_retry_ms": coreSnapshot.nextRetryMilliseconds.map(String.init) ?? "none",
                ], level: .warning)
            }
        }
        for effect in transition.effects {
            switch effect {
            case .openTransport(let epoch, _, _):
                openTransport(epoch: epoch)
            case .cancelTransport(let epoch):
                guard activeCoordinatorEpoch == nil || activeCoordinatorEpoch == epoch else { continue }
                detachLowerTransport(epoch: epoch)
                if interruptionPolicy() == .retire {
                    retireLogicalServiceEpoch()
                }
                refreshStatusProjection()
            case .startReceive(let epoch):
                guard coordinator.snapshot.epoch == epoch, let session, let channelMux else { continue }
                startReceiveWorker(session: session, mux: channelMux, coordinatorEpoch: epoch)
            case .cancelReceive:
                replaceReceiveWorker(with: nil)
            case .scheduleRetry(let token, let delay):
                scheduleRetry(token: token, afterMilliseconds: delay)
            case .cancelRetry:
                cancelRetry()
            }
        }
        publishCoordinatorSnapshot()
    }

    private func publishCoordinatorSnapshot() {
        let core = coordinator.snapshot
        publish(
            state: core.state.rawValue,
            attempts: core.attempts,
            nextRetryMilliseconds: core.nextRetryMilliseconds,
            failureReason: core.failureReason
        )
    }

    private func publish(state: String, attempts: Int, nextRetryMilliseconds: Int?, failureReason: String?) {
        let value = ObstacleBridgeLinuxLiveRuntimeSnapshot(state: state, attempts: attempts, failureReason: failureReason, nextRetryMilliseconds: nextRetryMilliseconds)
        statusLock.lock()
        liveSnapshotProjection = value
        statusLock.unlock()
        snapshot = value
        onSnapshot?(value)
    }

    private func refreshStatusProjection() {
        let value = configuredRuntime.status()
        statusLock.lock()
        statusProjection = value
        statusLock.unlock()
    }

    /// Fans a diagnostic out to the public Admin/log observer.
    private func emitDiagnostic(
        _ event: String,
        fields: [String: String],
        level: ObstacleBridgeRuntimeDiagnosticLevel = .info
    ) {
        onDiagnostic?(level, event, fields)
    }

    private func startOwnServiceOwners() throws {
        stopServiceOwners()
        let sequence = UInt32(truncatingIfNeeded: configuredRuntime.connectionEpoch)
        let specs = configuredRuntime.configuration.ownServices
        for (index, spec) in specs.enumerated() {
            let owner = ObstacleBridgeLinuxServiceSocketOwner(spec: spec, maximumApplicationPayload: configuredRuntime.configuration.channelMuxMaximumApplicationPayload, instanceID: catalogInstanceID, connectionSequence: sequence, channelIDAllocation: .peerClient(ownerIndex: index, ownerCount: specs.count), debugEnabled: configuredRuntime.configuration.debugLoggingEnabled, debugSink: { [weak self] event, fields in self?.emitDebugDiagnostic(event, fields) }) { [weak self] owner, frames in
                guard let runtime = self else { return }
                runtime.queue.async { [weak runtime] in runtime?.sendServiceFrames(frames, from: owner) }
            }
            do {
                try owner.start()
            } catch {
                let protocolName: String = spec.listenProtocol == .tcp ? "tcp" : "udp"
                let fields: [String: String] = [
                    "service_id": String(spec.serviceID),
                    "name": spec.name ?? "unnamed",
                    "host": spec.listenHost,
                    "port": String(spec.listenPort),
                    "protocol": protocolName,
                    "reason": error.localizedDescription,
                ]
                emitDiagnostic("service.listener.failed", fields: fields)
                throw error
            }
            serviceOwners.append(owner)
        }
    }

    private func stopServiceOwners() {
        for owner in serviceOwners { owner.stop() }
        serviceOwners.removeAll()
    }

    /// Packet TUN setup is a facility layered on an already authenticated
    /// overlay. Its failure must not withdraw usable TCP/UDP services.
    @discardableResult
    private func startPacketDeviceIfNeeded() -> Bool {
        guard tunDevice == nil,
              let plan = configuredRuntime.configuration.packetTunnelPlan,
              configuredRuntime.configuration.packetTunnelEnabled,
              channelMux != nil
        else { return tunDevice != nil && tunNetworkApplied }
        var setupStage = "helper_start"
        do {
            let runtime = self
            if configuredRuntime.configuration.launchSwiftTunHelper, managedTunHelper == nil {
                guard let socketPath = configuredRuntime.configuration.tunHelperSocketPath,
                      let token = configuredRuntime.configuration.tunHelperSessionToken else {
                    throw ObstacleBridgeLinuxRuntimeConfigurationError.unavailableTransport("managed Swift TUN helper requires an explicit socket and session token")
                }
                let owner = try ObstacleBridgeLinuxManagedTunHelper(socketPath: socketPath, sessionToken: token, executable: configuredRuntime.configuration.tunHelperExecutable)
                try owner.start()
                managedTunHelper = owner
            }
            setupStage = "helper_connect"
            guard let helper = try configuredRuntime.configuration.makeTunHelperAdapter() else {
                throw ObstacleBridgeLinuxRuntimeConfigurationError.unavailableTransport("Linux packet-tunnel startup requires an explicit helper owner")
            }
            let device = ObstacleBridgeLinuxTunHelperPacketDevice(
                adapter: helper,
                packetSink: { packet in runtime.queue.async { runtime.tunChannelAdapter?.receivedPacketFromDevice(packet) } },
                eventSink: { detail in runtime.emitDebugDiagnostic("tun_helper.event", ["detail": detail]) }
            )
            let adapter = ObstacleBridgeLinuxOverlayChannelAdapter(
                interfaceName: configuredRuntime.configuration.tunInterfaceName,
                mtu: plan.mtu,
                instanceID: catalogInstanceID,
                connectionSequence: UInt32(truncatingIfNeeded: configuredRuntime.connectionEpoch),
                packetDevice: device,
                localAddress: plan.tunnelAddress,
                localAddress6: plan.tunnelAddress6,
                backpressureSnapshot: { .init(bufferedFrames: 0) },
                startupFrames: { [] },
                sendMuxFrames: { frames in
                    runtime.queue.async {
                        for data in frames {
                            guard let frame = try? ObstacleBridgeChannelMuxCodec.decode(data) else { continue }
                            guard let mux = runtime.channelMux else { return }
                            do { try mux.sendUnsolicited(frame) }
                            catch {
                                if let epoch = runtime.activeCoordinatorEpoch {
                                    runtime.apply(runtime.coordinator.handle(.transportFailed(epoch: epoch, reason: error.localizedDescription)))
                                }
                                return
                            }
                        }
                    }
                },
                diagnosticSink: { event, _ in runtime.emitDebugDiagnostic(event, [:]) }
            )
            tunDevice = device
            tunHelperPacketDevice = device
            tunChannelAdapter = adapter
            setupStage = "open_tun"
            _ = try helper.send(command: .openTun, payload: ["ifname": configuredRuntime.configuration.tunInterfaceName, "mtu": plan.mtu])
            setupStage = "packet_endpoint"
            try device.start()
            setupStage = "apply_network"
            _ = try configuredRuntime.configuration.applyPacketTunnelPlanThroughHelper(interfaceName: configuredRuntime.configuration.tunInterfaceName)
            tunNetworkApplied = true
            setupStage = "overlay_ready"
            adapter.overlayLifecycleChanged(ready: true)
            setTunLastError(nil)
            emitDiagnostic("packet_tunnel.ready", fields: ["ifname": configuredRuntime.configuration.tunInterfaceName])
            return true
        } catch {
            let reason = error.localizedDescription
            let fields = tunFailureFields(stage: setupStage, reason: reason)
            setTunLastError(reason)
            emitDiagnostic("packet_tunnel.start_failed", fields: fields, level: .warning)
            stopPacketDevice()
            return false
        }
    }

    private func setTunLastError(_ value: String?) {
        statusLock.lock()
        tunLastError = value
        statusLock.unlock()
    }

    private func tunFailureFields(stage: String, reason: String) -> [String: String] {
        var fields = [
            "stage": stage,
            "ifname": configuredRuntime.configuration.tunInterfaceName,
            "reason": reason,
        ]
        if reason.contains("errno=16") {
            fields["errno"] = "16"
            fields["errno_name"] = "EBUSY"
            fields["hint"] = "the configured interface is already owned; stop the other TUN owner or select a distinct ifname"
        }
        return fields
    }

    private func stopPacketDevice() {
        tunChannelAdapter?.stop()
        tunChannelAdapter = nil
        if tunNetworkApplied {
            _ = try? configuredRuntime.configuration.removePacketTunnelPlanThroughHelper(interfaceName: configuredRuntime.configuration.tunInterfaceName)
            tunNetworkApplied = false
        }
        tunHelperPacketDevice?.stop()
        tunHelperPacketDevice = nil
        tunDevice = nil
        managedTunHelper?.stop()
        managedTunHelper = nil
    }

    private func startRemoteServiceOwners(_ specs: [ObstacleBridgeLinuxServiceSpec]) throws {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
        // This method always runs on `queue`, so a catalog handoff is one
        // serialized ownership transaction. `stop()` synchronously closes the
        // old descriptor before any replacement bind below.
        stopRemoteServiceOwners()
        let sequence = UInt32(truncatingIfNeeded: configuredRuntime.connectionEpoch)
        var endpoints = Set<String>()
        for (index, spec) in specs.enumerated() {
            let endpoint = "\(spec.listenProtocol.rawValue)|\(spec.listenHost.lowercased())|\(spec.listenPort)"
            guard endpoints.insert(endpoint).inserted else {
                throw NSError(domain: "ObstacleBridgeLinuxLiveRuntime", code: Int(EADDRINUSE), userInfo: [NSLocalizedDescriptionKey: "remote catalog duplicates listener endpoint \(endpoint)"])
            }
            var owner: ObstacleBridgeLinuxServiceSocketOwner?
            var lastError: Error?
            for delay in [0, 50, 150, 350] {
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
                if delay > 0 { Thread.sleep(forTimeInterval: Double(delay) / 1_000) } // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests; OBSTACLEBRIDGE-ASYNC-IO-EXCEPTION: bounded listener-bind backoff runs on the serial catalog handoff queue.
                let candidate = ObstacleBridgeLinuxServiceSocketOwner(spec: spec, maximumApplicationPayload: configuredRuntime.configuration.channelMuxMaximumApplicationPayload, instanceID: catalogInstanceID, connectionSequence: sequence, channelIDAllocation: .listener(ownerIndex: index, ownerCount: specs.count), debugEnabled: configuredRuntime.configuration.debugLoggingEnabled, debugSink: { [weak self] event, fields in self?.emitDebugDiagnostic(event, fields) }) { [weak self] owner, frames in
                    guard let runtime = self else { return }
                    runtime.queue.async { [weak runtime] in runtime?.sendServiceFrames(frames, from: owner) }
                }
                do {
                    try candidate.start()
                    owner = candidate
                    break
                } catch ObstacleBridgeLinuxServiceSocketOwnerError.bindFailure(let code) where code == EADDRINUSE {
                    lastError = ObstacleBridgeLinuxServiceSocketOwnerError.bindFailure(code)
                } catch {
                    throw error
                }
            }
            guard let owner else {
                emitDiagnostic("channel_mux.catalog_listener_bind_failed", fields: [
                    "endpoint": endpoint,
                    "reason": lastError?.localizedDescription ?? "address_in_use",
                ], level: .warning)
                throw lastError ?? ObstacleBridgeLinuxServiceSocketOwnerError.bindFailure(EADDRINUSE)
            }
            remoteServiceOwners.append(owner)
        }
    }

    private func stopRemoteServiceOwners() {
        for owner in remoteServiceOwners { owner.stop() }
        remoteServiceOwners.removeAll()
        channelOwners.removeAll()
    }

    private func publishRemoteCatalog() throws {
        guard let channelMux, !configuredRuntime.configuration.remoteServices.isEmpty else { return }
        let sequence = UInt32(truncatingIfNeeded: configuredRuntime.connectionEpoch)
        let frames = try ObstacleBridgeLinuxServiceCatalog.frames(
            instanceID: catalogInstanceID, connectionSequence: sequence,
            services: configuredRuntime.configuration.remoteServices
        )
        emitDiagnostic("channel_mux.catalog_publishing", fields: [
            "epoch": String(configuredRuntime.connectionEpoch),
            "service_count": String(configuredRuntime.configuration.remoteServices.count),
            "frame_count": String(frames.count),
        ])
        for frame in frames {
            try channelMux.sendUnsolicited(frame)
        }
    }

    private func sendServiceFrames(_ frames: [ObstacleBridgeChannelMuxFrame], from owner: ObstacleBridgeLinuxServiceSocketOwner) {
        guard !stopped, channelMux != nil else { return }
        for frame in frames {
            muxEgressScheduler.enqueue(frame, from: .init(frame))
            if frame.messageType == .open { channelOwners[channelKey(frame)] = owner }
        }
        scheduleMuxEgressDrain()
    }

    private func scheduleMuxEgressDrain() {
        guard !muxEgressDrainScheduled else { return }
        muxEgressDrainScheduled = true
        queue.async { [weak self] in
            guard let self else { return }
            self.muxEgressDrainScheduled = false
            // `sendUnsolicited` performs a datagram write, not a receive wait.
            // Send a bounded fair batch in this turn so an OPEN and its
            // immediately queued DATA are not separated by arbitrary queue
            // work.  The bound retains an interruption point for other
            // lifecycle callbacks and preserves the persistent Core
            // round-robin order across sources.
            for _ in 0..<32 {
                guard !self.stopped, let channelMux = self.channelMux,
                      let frame = self.muxEgressScheduler.dequeueNext() else { return }
                self.emitDebugDiagnostic("myudp.channel_mux.send", [
                    "message_type": String(frame.messageType.rawValue),
                    "channel": String(frame.channelID),
                    "body_bytes": String(frame.body.count),
                ])
                do { try channelMux.sendUnsolicited(frame) }
                catch {
                    self.emitDebugDiagnostic("myudp.channel_mux.send_failed", [
                        "message_type": String(frame.messageType.rawValue),
                        "channel": String(frame.channelID),
                        "reason": error.localizedDescription,
                    ])
                    if let epoch = self.activeCoordinatorEpoch {
                        self.apply(self.coordinator.handle(.transportFailed(epoch: epoch, reason: error.localizedDescription)))
                    }
                    return
                }
            }
            if !self.muxEgressScheduler.isEmpty { self.scheduleMuxEgressDrain() }
        }
    }

    /// SecureLink queues application records while its rekey commit is in
    /// flight.  Drain one record per owner-queue turn once `REKEY_DONE`
    /// installs the new generation, so a busy service cannot remain stalled
    /// behind a completed rekey or monopolize lifecycle work.
    private func drainPendingSecureLinkPayload(from session: ObstacleBridgeLinuxConfiguredSession) {
        guard !stopped, self.session === session else { return }
        do {
            let remaining = try session.drainOnePendingSecureLinkPayload()
            emitDebugDiagnostic("secure_link.pending_payload_drain", [
                "remaining_payloads": String(remaining),
            ])
            if remaining > 0 {
                queue.async { [weak self, weak session] in
                    guard let self, let session else { return }
                    self.drainPendingSecureLinkPayload(from: session)
                }
            }
        } catch {
            emitDebugDiagnostic("secure_link.pending_payload_drain_failed", [
                "reason": error.localizedDescription,
            ])
            guard let epoch = activeCoordinatorEpoch else { return }
            apply(coordinator.handle(.transportFailed(epoch: epoch, reason: "secure-link pending payload drain failed: \(error.localizedDescription)")))
        }
    }

    private func startReceiveWorker(session: ObstacleBridgeLinuxConfiguredSession, mux: ObstacleBridgeLinuxChannelMuxSession, coordinatorEpoch: UInt64) {
        guard session.supportsDuplexReceive else { return }
        let epoch = configuredRuntime.connectionEpoch
        if let current = transportLifecycleOwner.receiveSnapshot(),
           current.epoch == epoch,
           current.state == "running" {
            return
        }
        let worker = ObstacleBridgeLinuxReceiveWorker(
            epoch: epoch,
            receive: {
                while true {
                    if let payload = try session.receiveForOwner() { return payload }
                }
            },
            asyncReceive: session.supportsAsyncReceive ? { completion in
                session.startAsyncReceiveOwner(completion)
            } : nil,
            cancelReceive: { session.cancelReceive() },
            sink: { [weak self] workerEpoch, payload in
                guard let self, self.configuredRuntime.connectionEpoch == workerEpoch else { return }
                do {
                    mux.receive(try mux.decodeInbound(payload))
                } catch {
                    // Compression and ChannelMux framing are Core decisions.
                    // A rejected protected record cannot be discarded as if it
                    // were benign traffic: retire this epoch through the same
                    // Core retry effects as any other receive-path failure.
                    guard session.isProtected else { return }
                    self.queue.async { [weak self] in
                        self?.receiveFailed(
                            workerEpoch: workerEpoch,
                            coordinatorEpoch: coordinatorEpoch,
                            reason: "protected ChannelMux decode failed: \(error.localizedDescription)"
                        )
                    }
                }
            },
            onFailure: { [weak self] workerEpoch, reason in
                self?.queue.async { [weak self] in self?.receiveFailed(workerEpoch: workerEpoch, coordinatorEpoch: coordinatorEpoch, reason: reason) }
            }
        )
        replaceReceiveWorker(with: worker)
        worker.start()
    }

    /// The Admin queue may snapshot this reference while the serialized runtime
    /// replaces an epoch. Keep the publication atomic and cancel an old reader
    /// only after no status reader can retain the mutable owner slot.
    private func replaceReceiveWorker(with worker: ObstacleBridgeLinuxReceiveWorker?) {
        transportLifecycleOwner.replaceReceiveWorker(with: worker)
    }

    private func receiveFailed(workerEpoch: UInt64, coordinatorEpoch: UInt64, reason: String) {
        guard !stopped, configuredRuntime.connectionEpoch == workerEpoch,
              activeCoordinatorEpoch == coordinatorEpoch else { return }
        emitDebugDiagnostic("overlay.receive_failed", [
            "worker_epoch": String(workerEpoch),
            "coordinator_epoch": String(coordinatorEpoch),
            "reason": reason,
        ])
        if inboundOnly { apply(coordinator.handle(.stop)) }
        else { apply(coordinator.handle(.receiveFinished(epoch: coordinatorEpoch, reason: reason))) }
    }

    private func emitDebugDiagnostic(_ event: String, _ fields: @autoclosure () -> [String: String]) {
        guard configuredRuntime.configuration.debugLoggingEnabled else { return }
        onDebugDiagnostic?(event, fields())
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
    private func emitChannelMuxDiagnostic(
        _ level: ObstacleBridgeRuntimeDiagnosticLevel,
        event: String,
        fields: [String: String]
    ) {
        if level == .debug { emitDebugDiagnostic(event, fields) }
        else { emitDiagnostic(event, fields: fields, level: level) }
    }

    private func routeInboundFrame(_ frame: ObstacleBridgeChannelMuxFrame) {
        if frame.protocolType == .tun, let tunChannelAdapter {
            tunChannelAdapter.receivedMuxFrame(frame)
            return
        }
        if frame.messageType == .remoteServicesSetV2 {
            guard let decoded = try? ObstacleBridgeLinuxServiceCatalog.decode(frame.body) else {
                emitDiagnostic("channel_mux.catalog_rejected", fields: ["reason": "decode_failed", "body_bytes": String(frame.body.count)], level: .warning)
                return
            }
            guard let install = try? remoteCatalogStore.install(instanceID: decoded.instanceID, connectionSequence: decoded.connectionSequence, services: decoded.services), install.accepted else {
                emitDiagnostic("channel_mux.catalog_rejected", fields: ["reason": "stale_or_invalid", "service_count": String(decoded.services.count)], level: .warning)
                return
            }
            emitDiagnostic("channel_mux.catalog_installed", fields: [
                "service_count": String(install.installed.count),
                "connection_sequence": String(decoded.connectionSequence),
            ])
            do { try startRemoteServiceOwners(install.installed) }
            catch { publishCoordinatorSnapshot() }
            return
        }
        let key = channelKey(frame)
        if frame.messageType == .open {
            if let existing = channelOwners[key] {
                existing.handleInbound(frame)
                return
            }
            guard let owner = remoteServiceOwners.first(where: { $0.acceptsInboundOpen(frame) }) else { return }
            channelOwners[key] = owner
            owner.handleInbound(frame)
            return
        }
        guard let owner = channelOwners[key] else { return }
        owner.handleInbound(frame)
        if frame.messageType == .close { channelOwners.removeValue(forKey: key) }
    }

    private func channelKey(_ frame: ObstacleBridgeChannelMuxFrame) -> String { "\(frame.protocolType.rawValue):\(frame.channelID)" }

    private func freshSessionID() -> UInt64 {
        var generator = SystemRandomNumberGenerator()
        return UInt64.random(in: 1...UInt64.max, using: &generator)
    }

    private func freshNonce() -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    private func startLivenessProbes() {
        stopLivenessProbes()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(15), repeating: .seconds(15))
        timer.setEventHandler { [weak self] in
            guard let self, !self.stopped, let session = self.session, session.supportsLivenessProbes else { return }
            do { try session.probeLiveness() }
            catch {
                guard let epoch = self.activeCoordinatorEpoch else { return }
                self.apply(self.coordinator.handle(.transportFailed(epoch: epoch, reason: "liveness probe failed: \(error.localizedDescription)")))
            }
        }
        livenessProbeTimer = timer
        timer.resume()
    }

    private func startTunOpenReplayTimer() {
        stopTunOpenReplayTimer()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(5), repeating: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self, !self.stopped else { return }
            _ = self.tunChannelAdapter?.reannounceStalledTunOpen()
        }
        tunOpenReplayTimer = timer
        timer.resume()
    }

    private func stopLivenessProbes() {
        livenessProbeTimer?.setEventHandler {}
        livenessProbeTimer?.cancel()
        livenessProbeTimer = nil
    }

    private func stopTunOpenReplayTimer() {
        tunOpenReplayTimer?.setEventHandler {}
        tunOpenReplayTimer?.cancel()
        tunOpenReplayTimer = nil
    }

    deinit {
        livenessProbeTimer?.cancel()
        tunOpenReplayTimer?.cancel()
        transportLifecycleOwner.cancelRetry()
        transportLifecycleOwner.replaceReceiveWorker(with: nil)
        stopServiceOwners()
        stopRemoteServiceOwners()
        configuredRuntime.disconnect()
    }
}
