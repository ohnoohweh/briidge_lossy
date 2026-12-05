import Foundation
import ObstacleBridgeCore

/// One redacted peer projection assembled from the Core SecureLink state and
/// the adapter-owned transport lifecycle. It deliberately has no PSK, nonce,
/// key, or raw frame material, so the Linux Admin surface can publish one
/// authoritative peer row without independently rebuilding protocol fields.
public struct ObstacleBridgeLinuxPeerSnapshot: Codable, Equatable, Sendable {
    public let transport: String
    public let lifecycleState: String
    /// SecureLink's protocol state is deliberately distinct from the outer
    /// transport lifecycle: an admitted protected epoch is `connected` while
    /// SecureLink itself is `authenticated`.
    public let secureLinkState: String
    public let connectionEpoch: UInt64
    public let sessionID: UInt64?
    public let pendingRekeySessionID: UInt64?
    public let ready: Bool
    public let authenticated: Bool
    public let applicationSendingBlocked: Bool
    public let attempts: Int
    public let nextRetryMilliseconds: Int?
    public let protectedTxCounter: UInt64
    public let protectedRxCounter: UInt64
    public let protectedFramesSentTotal: UInt64
    public let protectedFramesReceivedTotal: UInt64
    public let authenticatedGenerationsTotal: UInt64
    public let rekeysCompletedTotal: UInt64
    public let connectedSinceUnixTS: TimeInterval?
    public let lastIncomingAgeSeconds: TimeInterval?
    public let observedPublicIP: String
    public let observedPublicPort: Int?
    public let myudpStats: [String: UInt64]
    public let compression: ObstacleBridgeMuxCompressionSnapshot
}

public struct ObstacleBridgeLinuxRuntimeStatus: Codable, Equatable, Sendable {
    public let transport: String
    public let state: String
    public let attempts: Int
    public let failureReason: String?
    public let configuredCandidates: [String]
    public let activeHost: String?
    public let port: Int
    public let secureLinkMode: String
    public let secureLinkState: String
    public let appReady: Bool
    public let activeTCPChannels: Int
    public let activeUDPChannels: Int
    public let queuedServiceFrames: Int
    public let droppedServiceFrames: Int
    public let malformedServiceFrames: Int
    public let serviceFailures: Int
    public let openedTCPChannels: Int
    public let openedUDPChannels: Int
    public let receiveLoopState: String
    public let receiveEpoch: UInt64
    public let receivedFrames: Int
    public let droppedReceiveFrames: Int
    public let receiveQueueDepth: Int
    public let receiveFailureReason: String?
    public let peer: ObstacleBridgeLinuxPeerSnapshot
}

/// Config-driven lower transport plus optional SecureLink PSK state. The
/// session is explicit: callers must close it when their higher-level runtime
/// decides the transport epoch has ended.
public final class ObstacleBridgeLinuxConfiguredSession: @unchecked Sendable {
    // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeLinuxLiveRuntimeTests (connection admission is confined to its lifecycle owner)
    // The lower session's closures deliberately retain the client weakly to
    // avoid a client/session cycle. Keep the client alive for this configured
    // epoch so those closures remain usable after `connect` returns.
    private let lower: ObstacleBridgeLinuxOverlayTransportClient?
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
    /// Immutable configuration consulted by the single handshake owner.
    private let transport: ObstacleBridgeLinuxTransport
    private let lowerSession: ObstacleBridgeLinuxOverlayTransportSession
    private let secureLink: ObstacleBridgeSecureLinkPSKClient?
    private let overlayAdapter: ObstacleBridgeOverlayLayerTransportAdapter?
    private let secureLinkServer: ObstacleBridgeSecureLinkPSKServer?
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=myudpForegroundOwnerRetainsDistinctAuthenticatedPeerProjections
    /// A listener receives peer-address controls after SecureLink decrypts
    /// them. Keeping this Core runtime here prevents ciphertext from being
    /// mistaken for a lower-transport control record.
    private let peerAddressRuntime: ObstacleBridgePeerAddressProtocolRuntime?
    private let observedPeerEndpoint: (host: String, port: Int)?
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
    /// Stream listeners complete their server-side SecureLink handshake before
    /// handing the session to this owner. They still need the same outer
    /// delivery fence as configured client sessions.
    private let deliveryFence: ObstacleBridgeDeliveryFenceRuntime?
    private let requestLock = NSLock()
    /// SecureLink and the overlay adapter maintain directional protocol state.
    /// A readiness callback receives on its own queue while service owners may
    /// send from theirs, so serialize that state without moving socket waits
    /// back onto a blocking worker.
    private let protocolLock = NSLock()
    private var receiveOwnerActive = false
    private var pendingCompatibilityReply: (signal: DispatchSemaphore, value: Data?)?
    /// A peer can publish its first authenticated ChannelMux control frame
    /// while the client is still completing the lower peer-address exchange.
    /// Keep that frame until the single receive owner is active rather than
    /// treating it as handshake-only traffic.
    // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeLinuxLiveRuntimeTests
    private let handshakeDeliveredPayloads = ObstacleBridgeBoundedDataFIFO(limits: .init(
        maximumItems: 128, maximumBytes: 2 * 1_024 * 1_024, maximumAge: 60
    ))
    /// The resource owner supplies measured request/reply latency. The Core
    /// lifecycle decides whether sustained delay retires the epoch.
    public var onTransportLivenessSample: ((Double) -> Void)?
    /// Called after Core consumes a protected control record.  The foreground
    /// owner uses this to refresh its redacted Admin projection after a
    /// rekey, whose control exchange deliberately carries no ChannelMux data.
    public var onSecureLinkStateChange: (() -> Void)?
    /// Core calls this after a rekey completes when application records were
    /// queued while its commit was in flight.  The live owner must schedule a
    /// drain on its serial queue; invoking it inline from the receive path
    /// would re-enter `protocolLock`.
    public var onPendingSecureLinkPayloadWork: (() -> Void)?
    /// Optional foreground-owned, payload-free debug sink. It is nil in the
    /// normal path, so its fields are never constructed unless enabled.
    public var onDebugDiagnostic: ((String, [String: String]) -> Void)?
    private(set) public var snapshot: ObstacleBridgeLinuxOverlaySnapshot

    init(lower: ObstacleBridgeLinuxOverlayTransportClient, lowerSession: ObstacleBridgeLinuxOverlayTransportSession, secureLink: ObstacleBridgeSecureLinkPSKClient?, secureLinkServer: ObstacleBridgeSecureLinkPSKServer? = nil, transport: ObstacleBridgeLinuxTransport, observedPeerEndpoint: (host: String, port: Int)? = nil) {
        self.lower = lower
        self.transport = transport
        self.lowerSession = lowerSession
        self.secureLink = secureLink
        self.overlayAdapter = nil
        self.secureLinkServer = secureLinkServer
        self.peerAddressRuntime = observedPeerEndpoint == nil ? nil : .init(clientMode: false)
        self.observedPeerEndpoint = observedPeerEndpoint
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=myudpForegroundOwnerRetainsDistinctAuthenticatedPeerProjections
        self.deliveryFence = secureLinkServer != nil ? .init() : nil
        self.snapshot = .init(transport: transport.rawValue, state: "connected", attempts: 1, failureReason: nil)
        lowerSession.onLivenessSample = { [weak self] delayMilliseconds in
            self?.onTransportLivenessSample?(delayMilliseconds)
        }
    }

    init(lowerSession: ObstacleBridgeLinuxOverlayTransportSession, secureLink: ObstacleBridgeSecureLinkPSKClient?, secureLinkServer: ObstacleBridgeSecureLinkPSKServer? = nil, transport: ObstacleBridgeLinuxTransport, observedPeerEndpoint: (host: String, port: Int)? = nil) {
        self.lower = nil
        self.transport = transport
        self.lowerSession = lowerSession
        self.secureLink = secureLink
        self.overlayAdapter = nil
        self.secureLinkServer = secureLinkServer
        self.peerAddressRuntime = observedPeerEndpoint == nil ? nil : .init(clientMode: false)
        self.observedPeerEndpoint = observedPeerEndpoint
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=myudpForegroundOwnerRetainsDistinctAuthenticatedPeerProjections
        self.deliveryFence = secureLinkServer != nil ? .init() : nil
        self.snapshot = .init(transport: transport.rawValue, state: "connected", attempts: 1, failureReason: nil)
        lowerSession.onLivenessSample = { [weak self] delayMilliseconds in
            self?.onTransportLivenessSample?(delayMilliseconds)
        }
    }

    init(lower: ObstacleBridgeLinuxOverlayTransportClient, lowerSession: ObstacleBridgeLinuxOverlayTransportSession, overlayAdapter: ObstacleBridgeOverlayLayerTransportAdapter, transport: ObstacleBridgeLinuxTransport) {
        self.lower = lower
        self.transport = transport
        self.lowerSession = lowerSession
        self.secureLink = nil
        self.overlayAdapter = overlayAdapter
        self.secureLinkServer = nil
        self.peerAddressRuntime = nil
        self.observedPeerEndpoint = nil
        self.deliveryFence = nil
        self.snapshot = .init(transport: transport.rawValue, state: "connected", attempts: 1, failureReason: nil)
        lowerSession.onLivenessSample = { [weak self] delayMilliseconds in
            self?.onTransportLivenessSample?(delayMilliseconds)
        }
        overlayAdapter.setPendingSecureLinkPayloadWorkSink { [weak self] in
            self?.onPendingSecureLinkPayloadWork?()
        }
    }

    init(lowerSession: ObstacleBridgeLinuxOverlayTransportSession, overlayAdapter: ObstacleBridgeOverlayLayerTransportAdapter, transport: ObstacleBridgeLinuxTransport) {
        self.lower = nil
        self.transport = transport
        self.lowerSession = lowerSession
        self.secureLink = nil
        self.overlayAdapter = overlayAdapter
        self.secureLinkServer = nil
        self.peerAddressRuntime = nil
        self.observedPeerEndpoint = nil
        self.deliveryFence = nil
        self.snapshot = .init(transport: transport.rawValue, state: "connected", attempts: 1, failureReason: nil)
        lowerSession.onLivenessSample = { [weak self] delayMilliseconds in
            self?.onTransportLivenessSample?(delayMilliseconds)
        }
        overlayAdapter.setPendingSecureLinkPayloadWorkSink { [weak self] in
            self?.onPendingSecureLinkPayloadWork?()
        }
    }

    public func send(_ payload: Data) throws -> Data {
        do {
            requestLock.lock()
            let ownerActive = receiveOwnerActive
            requestLock.unlock()
            if ownerActive { return try sendThroughReceiveOwner(payload) }
            let startedAt = ProcessInfo.processInfo.systemUptime
            if let overlayAdapter {
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
                let delivered = try exchangeAdapterFrames(
                    try overlayAdapter.handleOutboundPayload(payload).emittedFrames,
                    requireDeliveredPayload: true
                )
                guard let reply = delivered.first else { throw ObstacleBridgeLinuxOverlayTransportError.unexpectedEOF }
                recordTransportLiveness(since: startedAt)
                return reply
            }
            if let secureLink { let reply = try secureLink.unprotect(lowerSession.exchange(secureLink.protect(payload))); recordTransportLiveness(since: startedAt); return reply }
            if let secureLinkServer {
                let fenced = deliveryFence?.enqueue(payload) ?? payload
                let reply = try secureLinkServer.unprotect(lowerSession.exchange(secureLinkServer.protect(fenced)))
                guard let delivered = try handleLegacyServerPayload(reply, server: secureLinkServer) else {
                    throw ObstacleBridgeLinuxOverlayTransportError.unexpectedEOF
                }
                recordTransportLiveness(since: startedAt)
                return delivered
            }
            let reply = try lowerSession.exchange(payload)
            recordTransportLiveness(since: startedAt)
            return reply
        } catch {
            snapshot = .init(transport: snapshot.transport, state: "failed", attempts: snapshot.attempts, failureReason: error.localizedDescription)
            throw error
        }
    }

    /// Separately scheduled transport directions. SecureLink owns the
    /// directional counters, so the receive worker never observes ciphertext
    /// outside this boundary.
    public var supportsDuplexReceive: Bool { true }
    public var supportsAsyncReceive: Bool { lowerSession.supportsAsyncReceive }

    /// Installs a readiness-driven lower receive source after the synchronous
    /// bootstrap handshake. SecureLink remains the sole owner of protected
    /// records; only socket waiting moves out of the receive worker.
    public func startAsyncReceiveOwner(_ handler: @escaping (Result<Data?, Error>) -> Void) {
        // The synchronous authentication exchange can receive the peer's
        // first protected application record while completing its transcript.
        // Hand that retained record to the long-lived owner before arming the
        // lower readiness source; the worker will re-arm us for subsequent
        // records without a blocking compatibility read.
        if let payload = takeHandshakeDeliveredPayload() {
            handler(.success(payload))
            return
        }
        lowerSession.startAsyncReceive { [weak self] result in
            guard let self else { return }
            do {
                switch result {
                case .success(let wire):
                    // The readiness source is the receive owner just as the
                    // legacy blocking loop was.  In particular, compatibility
                    // `send()` calls wait for their reply through this owner;
                    // do not publish a received reply directly to ChannelMux
                    // and leave that waiter stranded.
                    handler(.success(self.deliverToReceiveOwner(try self.handleReceivedWire(wire))))
                case .failure(let error): handler(.failure(error))
                }
            } catch { handler(.failure(error)) }
        }
    }
    public func sendOneWay(_ payload: Data) throws {
        let started = DispatchTime.now().uptimeNanoseconds
        defer { ObstacleBridgeRuntimeMetrics.shared.record(.overlaySend, durationNS: DispatchTime.now().uptimeNanoseconds &- started) }
        do {
            protocolLock.lock()
            defer { protocolLock.unlock() }
            debug("secure_link.outbound", ["protected": isProtected ? "true" : "false", "application_bytes": String(payload.count)])
            if let overlayAdapter {
                for wire in try overlayAdapter.handleOutboundPayload(payload).emittedFrames {
                    try sendSecureLinkBoundaryFrame(wire)
                }
            }
            else if let secureLink { try lowerSession.send(secureLink.protect(payload)) }
            else if let secureLinkServer {
                let fenced = deliveryFence?.enqueue(payload) ?? payload
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
                // OBSTACLEBRIDGE-NETWORK-SEND-BOUNDS: inflight=1; queue=delivery-fence-bounded-owner; test=ObstacleBridgeLinuxRuntimeConfigurationTests
                try lowerSession.send(secureLinkServer.protect(fenced))
            }
            else { try lowerSession.send(payload) }
        } catch {
            debug("secure_link.outbound_failed", ["reason": error.localizedDescription])
            fail(error)
            throw error
        }
    }

    /// Sends one FIFO application record that SecureLink held while a rekey
    /// was pending.  The caller schedules this outside the receive callback;
    /// this method shares the normal protocol/send serialization boundary.
    @discardableResult
    public func drainOnePendingSecureLinkPayload() throws -> Int {
        protocolLock.lock()
        defer { protocolLock.unlock() }
        guard let overlayAdapter else { return 0 }
        let outbound = try overlayAdapter.drainOnePendingSecureLinkPayload()
        for frame in outbound.emittedFrames {
            try sendSecureLinkBoundaryFrame(frame)
        }
        debug("secure_link.pending_payload_drained", [
            "emitted_frames": String(outbound.emittedFrames.count),
            "queued_payloads": String(outbound.queuedPayloads),
        ])
        return outbound.queuedPayloads
    }

    public func receiveInbound() throws -> Data {
        do {
            if let payload = takeHandshakeDeliveredPayload() { return payload }
            let wire = try lowerSession.receive()
            if let overlayAdapter {
                let inbound = handleSecureLinkBoundaryFrame(wire, adapter: overlayAdapter)
                for reply in inbound.emittedFrames { try sendSecureLinkBoundaryFrame(reply) }
                guard let payload = inbound.deliveredPayloads.first else { throw ObstacleBridgeLinuxOverlayTransportError.unexpectedEOF }
                return payload
            }
            if let secureLink { return try secureLink.unprotect(wire) }
            if let secureLinkServer {
                var candidate = wire
                while true {
                    if let payload = try handleLegacyServerPayload(try secureLinkServer.unprotect(candidate), server: secureLinkServer) {
                        return payload
                    }
                    candidate = try lowerSession.receive()
                }
            }
            return wire
        } catch {
            debug("secure_link.inbound_failed", ["reason": error.localizedDescription])
            fail(error)
            throw error
        }
    }

    /// Rotates the authenticated PSK generation while preserving this lower
    /// transport epoch. The role-neutral SecureLink Core owns transcript
    /// validation and atomic key cutover; this adapter only performs the
    /// request/response exchanges required by its platform transport.
    public func rekey(sessionID: UInt64, clientNonce: Data) throws {
        if let overlayAdapter {
            _ = try exchangeAdapterFrames(try overlayAdapter.requestSecureLinkRekey(sessionID: sessionID, clientNonce: clientNonce).emittedFrames)
            return
        }
        guard let secureLink else { throw ObstacleBridgeLinuxOverlayTransportError.invalidFrame }
        do {
            let reply = try lowerSession.exchange(secureLink.beginRekey(sessionID: sessionID, clientNonce: clientNonce))
            let commit = try secureLink.handleRekeyReply(reply)
            try secureLink.handleRekeyDone(lowerSession.exchange(commit))
        } catch {
            debug("secure_link.rekey.exchange_failed", ["reason": error.localizedDescription])
            fail(error)
            throw error
        }
    }

    /// Starts a live owner-driven rekey without creating a competing reader.
    /// The receive owner consumes the reply/commit/done control frames and
    /// forwards any Core-emitted response on the existing lower transport.
    public func requestSecureLinkRekey(sessionID: UInt64, clientNonce: Data) throws -> Int {
        guard let overlayAdapter else { throw ObstacleBridgeLinuxOverlayTransportError.invalidFrame }
        do {
            let outbound = try overlayAdapter.requestSecureLinkRekey(sessionID: sessionID, clientNonce: clientNonce).emittedFrames
            debug("secure_link.rekey.owner_started", ["frames": String(outbound.count)])
            for frame in outbound { try sendSecureLinkBoundaryFrame(frame) }
            return outbound.count
        } catch {
            debug("secure_link.rekey.owner_failed", ["reason": error.localizedDescription])
            fail(error)
            throw error
        }
    }

    /// Used exclusively by the epoch's receive worker. Compatibility request
    /// replies are consumed here, so an older diagnostic caller cannot create
    /// a second descriptor reader beside ChannelMux dispatch.
    public func receiveForOwner() throws -> Data? {
        do {
            while true {
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
                if overlayAdapter?.deliveryFenceReadyForBootstrap ?? true,
                   let payload = takeHandshakeDeliveredPayload() { return payload }
                let payload: Data?
                do {
                    payload = try handleReceivedWire(lowerSession.receive())
                } catch ObstacleBridgeSecureLinkPSKClientError.replayedFrame where transport == .myudp {
                    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=myudpForegroundOwnerRetainsDistinctAuthenticatedPeerProjections
                    // The reliable myUDP engine can surface a duplicate
                    // authenticated delivery-fence acknowledgement while its
                    // send window drains.  SecureLink correctly rejects the
                    // duplicate counter; it is not an epoch failure.
                    continue
                }
                // SecureLink rekey controls have no application payload. They
                // are fully handled by Core above and must not retire a live
                // receive epoch merely because ChannelMux has nothing to read.
                guard let payload else { continue }
                return deliverToReceiveOwner(payload)
            }
        } catch {
            debug("secure_link.owner_receive_failed", ["reason": error.localizedDescription])
            fail(error)
            throw error
        }
    }

    private func handleReceivedWire(_ wire: Data) throws -> Data? {
        protocolLock.lock()
        defer { protocolLock.unlock() }
        let payload: Data?
        if let overlayAdapter {
            let inbound = handleSecureLinkBoundaryFrame(wire, adapter: overlayAdapter)
            for reply in inbound.emittedFrames { try sendSecureLinkBoundaryFrame(reply) }
            payload = inbound.deliveredPayloads.first
        } else if let secureLink {
            payload = try secureLink.unprotect(wire)
        } else if let secureLinkServer {
            payload = try handleLegacyServerPayload(try secureLinkServer.unprotect(wire), server: secureLinkServer)
        } else {
            payload = wire
        }
        onSecureLinkStateChange?()
        debug("secure_link.inbound", ["wire_bytes": String(wire.count), "delivered_application": payload == nil ? "false" : "true"])
        return payload
    }

    /// Delivers a decoded application payload to the single receive owner.
    /// A synchronous compatibility caller may be waiting for exactly one
    /// response; it must win over ChannelMux dispatch regardless of whether
    /// the lower transport reached us through a blocking read or a readiness
    /// callback.
    private func deliverToReceiveOwner(_ payload: Data?) -> Data? {
        guard let payload else { return nil }
        requestLock.lock()
        if let pending = pendingCompatibilityReply {
            pendingCompatibilityReply?.value = payload
            pending.signal.signal()
            requestLock.unlock()
            return nil
        }
        requestLock.unlock()
        return payload
    }

    public func activateReceiveOwner() {
        requestLock.lock(); receiveOwnerActive = true; requestLock.unlock()
    }

    public var supportsLivenessProbes: Bool { lowerSession.supportsLivenessProbes }

    /// Cleartext peers may carry diagnostics before a ChannelMux owner is
    /// installed. Protected records are authenticated and therefore a decode
    /// rejection must retire the epoch instead of being treated as noise.
    public var isProtected: Bool { overlayAdapter != nil || secureLink != nil || secureLinkServer != nil }

    private func debug(_ event: String, _ fields: @autoclosure () -> [String: String]) {
        guard let onDebugDiagnostic else { return }
        onDebugDiagnostic(event, fields())
    }

    public func probeLiveness() throws { try lowerSession.probeLiveness() }
    public func cancelReceive() { lowerSession.close() }

    /// Redacted Core-owned SecureLink state for the current adapter epoch.
    /// Neither role exposes its PSK, nonces, or traffic plaintext here.
    public var secureLinkProtocolState: ObstacleBridgeSecureLinkPSKState? {
        overlayAdapter?.secureLinkProtocolState() ?? secureLink?.state ?? secureLinkServer?.state
    }
    public var transportProtocolStats: [String: UInt64] { lowerSession.protocolStatsSnapshot }
    public var observedPublicIP: String { overlayAdapter?.observedPublicIPSnapshot() ?? "" }
    public var observedPublicPort: Int? { overlayAdapter?.observedPublicPortSnapshot() }

    public func close() {
        overlayAdapter?.handleTransportDisconnected()
        lowerSession.close()
        requestLock.lock()
        handshakeDeliveredPayloads.removeAll()
        requestLock.unlock()
        if snapshot.state != "failed" {
            snapshot = .init(transport: snapshot.transport, state: "disconnected", attempts: snapshot.attempts, failureReason: nil)
        }
    }

    deinit { close() }

    private func fail(_ error: Error) {
        snapshot = .init(transport: snapshot.transport, state: "failed", attempts: snapshot.attempts, failureReason: error.localizedDescription)
    }

    func completeClientHandshake(sessionID: UInt64, clientNonce: Data) throws {
        guard let overlayAdapter else { return }
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
        var delivered = try exchangeAdapterFrames(
            try overlayAdapter.handleTransportConnected(sessionID: sessionID, clientNonce: clientNonce).emittedFrames
        )
        // Use the same Core-owned post-authentication bootstrap as the Apple
        // UDP owner. A client can authenticate while emitting its proof, so
        // the protected peer-address request must not depend on a later
        // inbound record to be scheduled.
        delivered.append(contentsOf: try exchangeAdapterFrames(
            overlayAdapter.authenticatedBootstrapIfReady().emittedFrames
        ))
        if !delivered.isEmpty {
            requestLock.lock()
            for payload in delivered { _ = handshakeDeliveredPayloads.append(payload) }
            requestLock.unlock()
        }
        guard overlayAdapter.secureLinkProtocolState() == nil
                || overlayAdapter.secureLinkProtocolState()?.authenticated == true
        else {
            throw ObstacleBridgeLinuxOverlayTransportError.invalidFrame
        }
    }

    private func takeHandshakeDeliveredPayload() -> Data? {
        requestLock.lock()
        defer { requestLock.unlock() }
        return handshakeDeliveredPayloads.popFirst()
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
    private func exchangeAdapterFrames(
        _ initialFrames: [Data],
        requireDeliveredPayload: Bool = false
    ) throws -> [Data] {
        guard let overlayAdapter else { return [] }
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
        // A cleartext delivery-fence PONG is an acknowledgement, not a new
        // request.  Waiting for a reply to it before the receive owner has
        // started deadlocks peers that correctly send no further bootstrap
        // record (notably the WebSocket listener).  SecureLink's handshake,
        // in contrast, has an explicit request/response transcript and keeps
        // the exchange loop below.
        guard overlayAdapter.secureLinkProtocolState() != nil else {
            // A readiness-owned datagram transport is message-oriented:
            // bootstrap controls are independent
            // records, not request/reply turns.  Emitting the fence PING with
            // `exchange` made Linux wait for a reply before its receive owner
            // could process the peer's asynchronous CONTROL/PONG traffic.
            // Match the shared Apple UDP owner: publish every bootstrap frame
            // first, then consume inbound records until the shared adapter
            // declares its delivery fence ready.
            // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
            if transport == .myudp { // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
                for outbound in initialFrames {
                    try sendSecureLinkBoundaryFrame(outbound)
                }
                var delivered: [Data] = []
                // A UDP proxy can accept the first datagram while its
                // upstream side is still binding.  An idle receive is not a
                // failed epoch: drive Core's retransmission timer, which
                // preserves the original delivery-fence record and counter,
                // then allow a bounded number of subsequent receive turns.
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
                var idleReceiveTurns = 0
                while !overlayAdapter.deliveryFenceReadyForBootstrap || (requireDeliveredPayload && delivered.isEmpty) {
                    let wire: Data
                    do {
                        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxRuntimeConfigurationTests
                        wire = try lowerSession.receiveForBootstrap()
                        idleReceiveTurns = 0
                    } catch ObstacleBridgeLinuxMyUDPError.ioFailure(let errno)
                        where (errno == 11 || errno == 35) && idleReceiveTurns < 8 {
                        // Linux EAGAIN is 11 and Darwin EWOULDBLOCK is 35.
                        // The Linux runtime is also compiled by the macOS
                        // package checks, so avoid platform-specific imports.
                        idleReceiveTurns += 1
                        try lowerSession.probeLiveness()
                        continue
                    }
                    let inbound = handleSecureLinkBoundaryFrame(wire, adapter: overlayAdapter)
                    delivered.append(contentsOf: inbound.deliveredPayloads)
                    for reply in inbound.emittedFrames { try sendSecureLinkBoundaryFrame(reply) }
                }
                return delivered
            }
            var delivered: [Data] = []
            for outbound in initialFrames {
                lowerSession.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                let wire = try lowerSession.exchange(outbound)
                let inbound = handleSecureLinkBoundaryFrame(wire, adapter: overlayAdapter)
                delivered.append(contentsOf: inbound.deliveredPayloads)
                for reply in inbound.emittedFrames { try sendSecureLinkBoundaryFrame(reply) }
            }
            return delivered
        }
        var pending = initialFrames
        var delivered: [Data] = []
        var deferredAcknowledgements: [Data] = []
        while !pending.isEmpty || !deferredAcknowledgements.isEmpty || (requireDeliveredPayload && delivered.isEmpty) {
            // SecureLink counters are monotonic.  An inbound peer PING can
            // produce a PONG after this side has already created its own
            // bootstrap PING, so preserve wire-counter order by sending the
            // queued request/reply frames first and only then write the
            // acknowledgement one-way.
            if pending.isEmpty, !deferredAcknowledgements.isEmpty {
                for acknowledgement in deferredAcknowledgements {
                    try sendSecureLinkBoundaryFrame(acknowledgement)
                }
                deferredAcknowledgements.removeAll(keepingCapacity: true)
                continue
            }
            let wire: Data
            if !pending.isEmpty {
                let outbound = pending.removeFirst()
                lowerSession.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                wire = try lowerSession.exchange(outbound)
            } else {
                // Delivery-fence DATA is acknowledged before it is dispatched
                // to the peer application.  A synchronous caller can
                // therefore receive the PONG as its exchange reply and the
                // application response as the next lower record.
                wire = try lowerSession.receive()
            }
            let inbound = handleSecureLinkBoundaryFrame(wire, adapter: overlayAdapter)
            delivered.append(contentsOf: inbound.deliveredPayloads)
            // A fence PONG acknowledges an inbound record.  It is not a new
            // request, so writing it through `exchange` would consume the
            // reply for a queued peer-address or local fence probe.
            var repliesAwaitingResponse = inbound.emittedFrames
            for acknowledgement in inbound.acknowledgementFrames {
                deferredAcknowledgements.append(acknowledgement)
                if let index = repliesAwaitingResponse.firstIndex(of: acknowledgement) {
                    repliesAwaitingResponse.remove(at: index)
                }
            }
            pending.append(contentsOf: repliesAwaitingResponse)
        }
        return delivered
    }

    private func sendSecureLinkBoundaryFrame(_ frame: Data) throws {
        lowerSession.recordSecureLinkBoundaryFrame(direction: "from_securelink")
        try lowerSession.send(frame)
    }

    private func handleSecureLinkBoundaryFrame(
        _ wire: Data,
        adapter: ObstacleBridgeOverlayLayerTransportAdapter
    ) -> ObstacleBridgeOverlayLayerTransportAdapter.InboundSnapshot {
        lowerSession.recordSecureLinkBoundaryFrame(direction: "to_securelink")
        return adapter.handleInboundFrame(wire)
    }

    private func handleLegacyServerPayload(
        _ plaintext: Data,
        server: ObstacleBridgeSecureLinkPSKServer
    ) throws -> Data? {
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=myudpForegroundOwnerRetainsDistinctAuthenticatedPeerProjections
        if let peerAddressRuntime {
            let peerAddress = peerAddressRuntime.handleInboundFrame(
                plaintext,
                observedPeerHost: observedPeerEndpoint?.host,
                observedPeerPort: observedPeerEndpoint?.port
            )
            if peerAddress.consumed {
                for reply in peerAddress.emittedFrames {
                    try sendSecureLinkBoundaryFrame(server.protect(reply))
                }
                return nil
            }
        }
        guard let deliveryFence, let inbound = deliveryFence.handleInbound(plaintext) else {
            return plaintext
        }
        for reply in inbound.emittedRecords {
            try sendSecureLinkBoundaryFrame(server.protect(reply))
        }
        return inbound.deliveredPayloads.first
    }

    private func recordTransportLiveness(since startedAt: TimeInterval) {
        onTransportLivenessSample?(max(0, (ProcessInfo.processInfo.systemUptime - startedAt) * 1_000))
    }

    private func sendThroughReceiveOwner(_ payload: Data) throws -> Data {
        let startedAt = ProcessInfo.processInfo.systemUptime
        let signal = DispatchSemaphore(value: 0)
        requestLock.lock()
        guard pendingCompatibilityReply == nil else {
            requestLock.unlock()
            throw ObstacleBridgeLinuxOverlayTransportError.invalidFrame
        }
        pendingCompatibilityReply = (signal, nil)
        requestLock.unlock()
        do { try sendOneWay(payload) }
        catch {
            requestLock.lock(); pendingCompatibilityReply = nil; requestLock.unlock()
            throw error
        }
        guard signal.wait(timeout: .now() + 10) == .success else {
            requestLock.lock(); pendingCompatibilityReply = nil; requestLock.unlock()
            throw ObstacleBridgeLinuxOverlayTransportError.unexpectedEOF
        }
        requestLock.lock()
        let reply = pendingCompatibilityReply?.value
        pendingCompatibilityReply = nil
        requestLock.unlock()
        guard let reply else { throw ObstacleBridgeLinuxOverlayTransportError.unexpectedEOF }
        recordTransportLiveness(since: startedAt)
        return reply
    }
}

/// Mutable admission state belongs to one concrete transport lifecycle owner.
/// `ObstacleBridgeLinuxConfiguredRuntime` only publishes the active state's
/// redacted projection for Admin and ChannelMux consumers; it does not retain
/// candidate rotation or a SecureLink handshake across transport owners.
final class ObstacleBridgeLinuxConnectionAdmission {
    let configuration: ObstacleBridgeLinuxRuntimeConfiguration
    var snapshot: ObstacleBridgeLinuxOverlaySnapshot
    var activeSession: ObstacleBridgeLinuxConfiguredSession?
    var activeHost: String?
    var connectedSinceUnixTS: TimeInterval?
    var secureLinkState: String
    var connectionEpoch: UInt64 = 0
    var candidateStartIndex = 0
    // `connect` runs on the live runtime's serialized queue, but `stop` must
    // be able to interrupt an authenticated-handshake read from another
    // caller.  This slot is deliberately separate from `activeSession`: an
    // epoch becomes active only after peer confirmation succeeds.
    private let inFlightConnectionLock = NSLock()
    private var inFlightConnection: ObstacleBridgeLinuxConfiguredSession?
    private var inFlightConnectionCancelled = false

    init(configuration: ObstacleBridgeLinuxRuntimeConfiguration) {
        self.configuration = configuration
        self.snapshot = .init(transport: configuration.transport.rawValue, state: "disconnected", attempts: 0, failureReason: nil)
        self.secureLinkState = configuration.secureLinkPSK == nil ? "off" : "disconnected"
    }

    func cancelInFlightConnection() {
        inFlightConnectionLock.lock()
        inFlightConnectionCancelled = true
        let pending = inFlightConnection
        inFlightConnectionLock.unlock()
        pending?.close()
    }

    func beginInFlightConnection() {
        inFlightConnectionLock.lock()
        inFlightConnectionCancelled = false
        inFlightConnection = nil
        inFlightConnectionLock.unlock()
    }

    var isInFlightConnectionCancelled: Bool {
        inFlightConnectionLock.lock()
        let cancelled = inFlightConnectionCancelled
        inFlightConnectionLock.unlock()
        return cancelled
    }

    func installInFlightConnection(_ pending: ObstacleBridgeLinuxConfiguredSession) -> Bool {
        inFlightConnectionLock.lock()
        inFlightConnection = pending
        let cancelled = inFlightConnectionCancelled
        inFlightConnectionLock.unlock()
        if cancelled { pending.close() }
        return !cancelled
    }

    func clearInFlightConnection(_ pending: ObstacleBridgeLinuxConfiguredSession? = nil) {
        inFlightConnectionLock.lock()
        if pending == nil || inFlightConnection === pending { inFlightConnection = nil }
        inFlightConnectionLock.unlock()
    }
}

/// Config-driven session construction and redacted projection. Candidate
/// admission, SecureLink handshake state, cancellation, and epoch rotation are
/// held by the concrete lifecycle owner's `ObstacleBridgeLinuxConnectionAdmission`.
public final class ObstacleBridgeLinuxConfiguredRuntime {
    public let configuration: ObstacleBridgeLinuxRuntimeConfiguration
    private let defaultAdmission: ObstacleBridgeLinuxConnectionAdmission
    private var publishedAdmission: ObstacleBridgeLinuxConnectionAdmission
    let compressionTelemetry: ObstacleBridgeMuxCompressionTelemetry
    /// Redacted connection-attempt evidence supplied by the foreground owner.
    /// Values are restricted to transport metadata and error text; no key or
    /// packet data crosses this callback.
    public var onDiagnostic: ((ObstacleBridgeRuntimeDiagnosticLevel, String, [String: String]) -> Void)?
    /// Foreground-owned, payload-free diagnostics for opt-in debugging.
    public var onDebugDiagnostic: ((String, [String: String]) -> Void)?

    public var snapshot: ObstacleBridgeLinuxOverlaySnapshot { publishedAdmission.snapshot }
    public var connectionEpoch: UInt64 { publishedAdmission.connectionEpoch }

    public init(configuration: ObstacleBridgeLinuxRuntimeConfiguration) {
        self.configuration = configuration
        let admission = ObstacleBridgeLinuxConnectionAdmission(configuration: configuration)
        self.defaultAdmission = admission
        self.publishedAdmission = admission
        self.compressionTelemetry = .init(policy: configuration.compressionPolicy)
    }

    func makeConnectionAdmission() -> ObstacleBridgeLinuxConnectionAdmission {
        ObstacleBridgeLinuxConnectionAdmission(configuration: configuration)
    }

    public func connect(sessionID: UInt64, clientNonce: Data) throws -> ObstacleBridgeLinuxConfiguredSession {
        try connect(sessionID: sessionID, clientNonce: clientNonce, admission: defaultAdmission) { [weak self, configuration] host in
            // OBSTACLEBRIDGE-CONCURRENCY: lock; test=ObstacleBridgeLinuxOverlayTransportTests
            let lower = try ObstacleBridgeLinuxOverlayTransportClient(
                host: host, port: configuration.port, transport: configuration.transport,
                wsPath: configuration.webSocketPath, wsPayloadMode: configuration.webSocketPayloadMode, wsMaxSize: configuration.webSocketMaxSize,
                wsTLS: configuration.webSocketTLS, wsTrustRootsPath: configuration.webSocketTrustRootsPath,
                wsProxy: configuration.webSocketProxy, quicALPN: configuration.quicALPN,
                quicInsecure: configuration.quicInsecure, quicTrustRootsPath: configuration.quicTrustRootsPath,
                receiveTimeoutMilliseconds: configuration.receiveIdleTimeoutMilliseconds,
                diagnosticSink: { [weak self] level, event, fields in
                    self?.recordCoreDiagnostic(level, event: event, fields: fields)
                }
            )
            return (lower, try lower.openSession())
        }
    }

    /// The lifecycle owner supplies the native lower-session construction for
    /// a Core-assigned epoch. This runtime retains candidate admission and
    /// SecureLink state, while it no longer chooses the transport mechanism.
    func connect(
        sessionID: UInt64,
        clientNonce: Data,
        admission: ObstacleBridgeLinuxConnectionAdmission,
        openLowerSession: (String) throws -> (ObstacleBridgeLinuxOverlayTransportClient, ObstacleBridgeLinuxOverlayTransportSession)
    ) throws -> ObstacleBridgeLinuxConfiguredSession {
        publishedAdmission = admission
        admission.beginInFlightConnection()
        admission.activeSession?.close()
        admission.activeSession = nil
        admission.connectedSinceUnixTS = nil
        var lastError: Error?
        for offset in configuration.peerCandidates.indices {
            let index = (admission.candidateStartIndex + offset) % configuration.peerCandidates.count
            let host = configuration.peerCandidates[index]
            let startedAt = ProcessInfo.processInfo.systemUptime
            onDiagnostic?(.info, "overlay.connect.attempt", [
                "transport": configuration.transport.rawValue,
                "candidate_index": String(index), "candidate": host,
                "port": String(configuration.port),
            ])
            do {
                let (lower, lowerSession) = try openLowerSession(host)
                let session: ObstacleBridgeLinuxConfiguredSession
                // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeCryptoTests (the single configured-session owner serializes adapter protocol mutation under protocolLock)
                let adapter: ObstacleBridgeOverlayLayerTransportAdapter
                if let psk = configuration.secureLinkPSK {
                    debug("secure_link.handshake.started", ["transport": configuration.transport.rawValue])
                    adapter = ObstacleBridgeOverlayLayerTransportAdapter(
                        clientPSK: String(decoding: psk, as: UTF8.self),
                        rekeyAfterFrames: configuration.secureLinkRekeyAfterFrames,
                        rekeyAfterSeconds: configuration.secureLinkRekeyAfterSeconds,
                        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeCryptoTests
                        deliveryFenceEnabled: true,
                        diagnosticSink: { [weak self] level, event, fields in
                            self?.recordCoreDiagnostic(level, event: event, fields: fields)
                        }
                    )
                } else {
                    adapter = ObstacleBridgeOverlayLayerTransportAdapter(
                        cleartext: true,
                        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeCryptoTests
                        deliveryFenceEnabled: true
                    )
                }
                session = ObstacleBridgeLinuxConfiguredSession(lower: lower, lowerSession: lowerSession, overlayAdapter: adapter, transport: configuration.transport)
                guard admission.installInFlightConnection(session) else { throw ObstacleBridgeLinuxOverlayTransportError.cancelled }
                try session.completeClientHandshake(sessionID: sessionID, clientNonce: clientNonce)
                if configuration.secureLinkPSK != nil {
                    debug("secure_link.handshake.completed", ["transport": configuration.transport.rawValue])
                    admission.secureLinkState = "authenticated"
                } else {
                    admission.secureLinkState = "off"
                }
                admission.clearInFlightConnection(session)
                admission.snapshot = .init(transport: configuration.transport.rawValue, state: "connected", attempts: index + 1, failureReason: nil)
                admission.connectionEpoch &+= 1
                admission.activeHost = host
                admission.connectedSinceUnixTS = Date().timeIntervalSince1970
                admission.candidateStartIndex = index
                admission.activeSession = session
                onDiagnostic?(.info, "overlay.connect.authenticated", [
                    "transport": configuration.transport.rawValue,
                    "candidate_index": String(index), "candidate": host,
                    "elapsed_ms": String(Int((ProcessInfo.processInfo.systemUptime - startedAt) * 1_000)),
                ])
                return session
            } catch {
                debug("secure_link.handshake_or_transport_failed", [
                    "transport": configuration.transport.rawValue,
                    "reason": error.localizedDescription,
                ])
                if admission.isInFlightConnectionCancelled {
                    admission.clearInFlightConnection()
                    throw ObstacleBridgeLinuxOverlayTransportError.cancelled
                }
                lastError = error
                admission.activeHost = nil
                admission.secureLinkState = configuration.secureLinkPSK == nil ? "off" : "failed"
                admission.snapshot = .init(transport: configuration.transport.rawValue, state: "failed", attempts: index + 1, failureReason: error.localizedDescription)
                onDiagnostic?(.warning, "overlay.connect.failed", [
                    "transport": configuration.transport.rawValue,
                    "candidate_index": String(index), "candidate": host,
                    "elapsed_ms": String(Int((ProcessInfo.processInfo.systemUptime - startedAt) * 1_000)),
                    "reason": error.localizedDescription,
                ])
            }
        }
        throw lastError ?? ObstacleBridgeLinuxOverlayTransportError.invalidFrame
    }

    private func debug(_ event: String, _ fields: @autoclosure () -> [String: String]) {
        guard configuration.debugLoggingEnabled, let onDebugDiagnostic else { return }
        onDebugDiagnostic(event, fields())
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=ObstacleBridgeLinuxLiveRuntimeTests
    func recordCoreDiagnostic(
        _ level: ObstacleBridgeRuntimeDiagnosticLevel,
        event: String,
        fields: [String: Any]
    ) {
        let redacted = Dictionary(uniqueKeysWithValues: fields.map { key, value in
            (key, String(describing: value))
        })
        if level == .debug {
            debug(event, redacted)
        } else {
            onDiagnostic?(level, event, redacted)
        }
    }

    /// Interrupts an in-progress lower transport or SecureLink handshake
    /// without waiting for the live-runtime queue.  The next explicit
    /// connection attempt resets this cancellation state.
    public func cancelInFlightConnection() {
        publishedAdmission.cancelInFlightConnection()
    }

    /// Ends the current transport epoch and establishes a fresh one. A caller
    /// supplies fresh SecureLink identifiers so protected counters can never be
    /// reused across a reconnect.
    public func reconnect(sessionID: UInt64, clientNonce: Data) throws -> ObstacleBridgeLinuxConfiguredSession {
        disconnect()
        return try connect(sessionID: sessionID, clientNonce: clientNonce)
    }

    /// Promotes an already-authenticated listener-side epoch. The caller owns
    /// admission/handshake; subsequent ChannelMux, receive-worker, and close
    /// behavior shares the ordinary configured-session contract.
    func adoptInbound(_ session: ObstacleBridgeLinuxConfiguredSession, host: String = "listener") {
        let admission = publishedAdmission
        admission.activeSession?.close()
        admission.activeSession = session
        admission.connectionEpoch &+= 1
        admission.activeHost = host
        admission.connectedSinceUnixTS = Date().timeIntervalSince1970
        admission.secureLinkState = configuration.secureLinkPSK == nil ? "off" : "authenticated"
        admission.snapshot = .init(transport: configuration.transport.rawValue, state: "connected", attempts: 1, failureReason: nil)
    }

    /// Advances the configured peer order after a connected epoch proves
    /// unusable (for example, a myudp receive timeout).
    public func advanceCandidate() {
        guard !configuration.peerCandidates.isEmpty else { return }
        publishedAdmission.candidateStartIndex = (publishedAdmission.candidateStartIndex + 1) % configuration.peerCandidates.count
    }

    public func disconnect() {
        let admission = publishedAdmission
        admission.activeSession?.close()
        admission.activeSession = nil
        admission.activeHost = nil
        admission.connectedSinceUnixTS = nil
        admission.secureLinkState = configuration.secureLinkPSK == nil ? "off" : "disconnected"
        if admission.snapshot.state != "failed" {
            admission.snapshot = .init(transport: configuration.transport.rawValue, state: "disconnected", attempts: admission.snapshot.attempts, failureReason: nil)
        }
    }

    /// Redacted state suitable for an Admin/API adapter. It deliberately
    /// identifies only the configured secure-link mode, never its secret.
    public func status() -> ObstacleBridgeLinuxRuntimeStatus {
        let admission = publishedAdmission
        let coreState = admission.activeSession?.secureLinkProtocolState
        let appReady = ObstacleBridgeOverlayLayerTransportAdapter.applicationReady(
            transportConnected: admission.snapshot.state == "connected",
            secureLinkRequired: configuration.secureLinkPSK != nil,
            secureLinkAuthenticated: admission.secureLinkState == "authenticated",
            compressionHealthy: true
        )
        return .init(
            transport: configuration.transport.rawValue,
            state: admission.snapshot.state,
            attempts: admission.snapshot.attempts,
            failureReason: admission.snapshot.failureReason,
            configuredCandidates: configuration.peerCandidates,
            activeHost: admission.activeHost,
            port: configuration.port,
            secureLinkMode: configuration.secureLinkPSK == nil ? "off" : "psk",
            secureLinkState: admission.secureLinkState,
            appReady: appReady,
            activeTCPChannels: 0,
            activeUDPChannels: 0,
            queuedServiceFrames: 0,
            droppedServiceFrames: 0,
            malformedServiceFrames: 0,
            serviceFailures: 0,
            openedTCPChannels: 0,
            openedUDPChannels: 0,
            receiveLoopState: "stopped",
            receiveEpoch: admission.connectionEpoch,
            receivedFrames: 0,
            droppedReceiveFrames: 0,
            receiveQueueDepth: 0,
            receiveFailureReason: nil,
            peer: .init(
                transport: configuration.transport.rawValue,
                lifecycleState: admission.snapshot.state,
                secureLinkState: admission.secureLinkState,
                connectionEpoch: admission.connectionEpoch,
                sessionID: coreState.map { $0.sessionID == 0 ? nil : $0.sessionID } ?? nil,
                pendingRekeySessionID: coreState.map { $0.pendingRekeySessionID == 0 ? nil : $0.pendingRekeySessionID } ?? nil,
                ready: appReady,
                // Listener-owned sessions authenticate with the server role,
                // whose protocol state is intentionally not exposed through
                // the client-only Core projection.  Their admission state is
                // authoritative once the listener completed that handshake.
                authenticated: coreState?.authenticated ?? (admission.secureLinkState == "authenticated"),
                applicationSendingBlocked: coreState?.applicationSendingBlocked ?? false,
                attempts: admission.snapshot.attempts,
                nextRetryMilliseconds: nil,
                protectedTxCounter: coreState?.txCounter ?? 0,
                protectedRxCounter: coreState?.rxCounter ?? 0,
                protectedFramesSentTotal: coreState?.protectedFramesSentTotal ?? 0,
                protectedFramesReceivedTotal: coreState?.protectedFramesReceivedTotal ?? 0,
                authenticatedGenerationsTotal: coreState?.authenticatedGenerationsTotal ?? 0,
                rekeysCompletedTotal: coreState?.rekeysCompletedTotal ?? 0,
                connectedSinceUnixTS: admission.connectedSinceUnixTS,
                lastIncomingAgeSeconds: lastIncomingAgeSeconds(
                    admission.activeSession?.transportProtocolStats["last_rx_wall_ns"]
                ),
                observedPublicIP: admission.activeSession?.observedPublicIP ?? "",
                observedPublicPort: admission.activeSession?.observedPublicPort,
                myudpStats: admission.activeSession?.transportProtocolStats ?? [:],
                compression: compressionTelemetry.snapshot()
            )
        )
    }

    private func lastIncomingAgeSeconds(_ lastRxWallNS: UInt64?) -> TimeInterval? {
        guard let lastRxWallNS, lastRxWallNS > 0 else { return nil }
        let now = DispatchTime.now().uptimeNanoseconds
        guard now >= lastRxWallNS else { return nil }
        return TimeInterval(now - lastRxWallNS) / 1_000_000_000.0
    }

    /// Sends one payload with bounded fresh-epoch retries. This is a small
    /// synchronous admission primitive, not the timer-driven reconnect policy
    /// that a future long-lived ChannelMux runtime will own.
    public func roundTrip(_ payload: Data, sessionID: UInt64, clientNonce: Data, retryCount: Int = 1) throws -> Data {
        let totalAttempts = max(1, retryCount + 1)
        var lastError: Error?
        for attempt in 0..<totalAttempts {
            let retrySessionID = sessionID &+ UInt64(attempt)
            let effectiveSessionID = retrySessionID == 0 ? 1 : retrySessionID
            var retryNonce = clientNonce
            if attempt > 0, !retryNonce.isEmpty {
                retryNonce[retryNonce.count - 1] ^= UInt8(truncatingIfNeeded: attempt)
            }
            do {
                let session = try connect(sessionID: effectiveSessionID, clientNonce: retryNonce)
                let reply = try session.send(payload)
                disconnect()
                defaultAdmission.snapshot = .init(transport: configuration.transport.rawValue, state: "disconnected", attempts: attempt + 1, failureReason: nil)
                return reply
            } catch {
                lastError = error
                disconnect()
            }
        }
        defaultAdmission.snapshot = .init(transport: configuration.transport.rawValue, state: "failed", attempts: totalAttempts, failureReason: lastError?.localizedDescription)
        throw lastError ?? ObstacleBridgeLinuxOverlayTransportError.invalidFrame
    }

    deinit { disconnect() }
}
