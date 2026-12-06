import Foundation

enum ObstacleBridgeConnectionLifecycleState: String {
    case disconnected
    case connected
}

struct ObstacleBridgeConnectionLifecycleEvent {
    let state: ObstacleBridgeConnectionLifecycleState
    let epoch: UInt64
    let reason: String
    let changedAt: TimeInterval
}

public final class ObstacleBridgeOverlayLayerTransportAdapter {
    // This is the layered application-readiness grace used by every native
    // overlay owner. Transport-up alone never makes the overlay usable.
    static let outerReadinessGrace: TimeInterval = 15.0
    static let defaultTransportDelayRotationThresholdMS: Double = 5_000.0
    static let defaultTransportDelayRotationGrace: TimeInterval = 30.0

    public struct OutboundSnapshot {
        public let emittedFrames: [Data]
        public let queuedPayloads: Int

        public init(emittedFrames: [Data], queuedPayloads: Int = 0) {
            self.emittedFrames = emittedFrames
            self.queuedPayloads = queuedPayloads
        }
    }

    public struct InboundSnapshot {
        public let emittedFrames: [Data]
        /// Delivery-fence acknowledgements answer an already-received record.
        /// They must be written without consuming the next request/reply turn
        /// on a stream transport.
        public let acknowledgementFrames: [Data]
        public let deliveredPayloads: [Data]
    }

    private let compressRuntime: ObstacleBridgeCompressLayerRuntime?
    private let secureLinkAdapter: ObstacleBridgeSecureLinkPskTransportAdapter?
    private let deliveryFenceRuntime: ObstacleBridgeDeliveryFenceRuntime
    private let deliveryFenceEnabled: Bool
    private let peerAddressRuntime: ObstacleBridgePeerAddressProtocolRuntime?
    private let diagnosticSink: ObstacleBridgeSecureLinkPskTransportAdapter.DiagnosticSink?
    private let lifecycleTimeProvider: () -> TimeInterval
    private let coreCoordinator: ObstacleBridgeOverlayCoordinator
    // Shared with native queue metrics only; Core consumes the same values for
    // the lifecycle decision below.
    let transportDelayRotationThresholdMS: Double
    let transportDelayRotationGrace: TimeInterval
    // The owning TCP/WebSocket adapter supplies this native-effect executor.
    // Core never reaches into Network or URLSession directly.
    private var coreEffectSink: (([ObstacleBridgeOverlayCoordinatorEffect]) -> Void)?
    private var transportLifecycle: ObstacleBridgeConnectionLifecycleEvent
    private var outerLifecycle: ObstacleBridgeConnectionLifecycleEvent
    private var compressionFailureEpoch: UInt64?
    private var disconnectedSince: TimeInterval?
    private var transportDisconnectTotal: UInt64 = 0
    // SecureLink can replace a protected session while a listener keeps its
    // logical lower peer alive. The delivery fence must still replay retained
    // plaintext through that new protection epoch.
    private var deliveryFenceSecureLinkSessionID: UInt64?
    // A lost lowerReady probe needs a retry after a SecureLink epoch changes,
    // but inbound retransmission can otherwise emit an unbounded probe storm.
    // Keep the retry cadence in shared Core so Apple and Linux owners cannot
    // drift on this recovery behavior.
    private var deliveryFenceProbeSecureLinkSessionID: UInt64?
    private var deliveryFenceProbeLastSentNS: UInt64 = 0
    private static let deliveryFenceProbeRetryIntervalNS: UInt64 = 500_000_000

    init(
        compressRuntime: ObstacleBridgeCompressLayerRuntime? = nil,
        secureLinkAdapter: ObstacleBridgeSecureLinkPskTransportAdapter? = nil,
        peerAddressRuntime: ObstacleBridgePeerAddressProtocolRuntime? = nil,
        deliveryFenceEnabled: Bool = true,
        transportDelayRotationThresholdMS: Double = ObstacleBridgeOverlayLayerTransportAdapter.defaultTransportDelayRotationThresholdMS,
        transportDelayRotationGrace: TimeInterval = ObstacleBridgeOverlayLayerTransportAdapter.defaultTransportDelayRotationGrace,
        lifecycleTimeProvider: (() -> TimeInterval)? = nil,
        diagnosticSink: ObstacleBridgeSecureLinkPskTransportAdapter.DiagnosticSink? = nil
    ) {
        self.compressRuntime = compressRuntime
        self.secureLinkAdapter = secureLinkAdapter
        self.deliveryFenceRuntime = .init()
        self.deliveryFenceEnabled = deliveryFenceEnabled
        self.peerAddressRuntime = peerAddressRuntime
        self.diagnosticSink = diagnosticSink
        self.lifecycleTimeProvider = lifecycleTimeProvider ?? { Date().timeIntervalSince1970 }
        self.transportDelayRotationThresholdMS = max(0, transportDelayRotationThresholdMS)
        self.transportDelayRotationGrace = max(0, transportDelayRotationGrace)
        self.coreCoordinator = .init(
            candidateCount: 1,
            livenessPolicy: .init(
                transportDelayThresholdMilliseconds: self.transportDelayRotationThresholdMS,
                transportDelayGraceMilliseconds: Int(self.transportDelayRotationGrace * 1_000)
            )
        )
        let initial = ObstacleBridgeConnectionLifecycleEvent(
            state: .disconnected,
            epoch: 0,
            reason: "initial",
            changedAt: self.lifecycleTimeProvider()
        )
        self.transportLifecycle = initial
        self.outerLifecycle = initial
        self.disconnectedSince = initial.changedAt
    }

    /// Public Linux/Apple transport boundary for a PSK-protected overlay.
    /// The resource owner supplies only lower-transport I/O; this Core object
    /// owns SecureLink framing, layered readiness, and failure gating.
    public convenience init(
        clientPSK: String,
        rekeyAfterFrames: Int = 0,
        rekeyAfterSeconds: TimeInterval = 0,
        deliveryFenceEnabled: Bool = true,
        diagnosticSink: ObstacleBridgeSecureLinkPskTransportAdapter.DiagnosticSink? = nil
    ) {
        self.init(
            secureLinkAdapter: .init(
                clientPSK: clientPSK,
                rekeyAfterFrames: rekeyAfterFrames,
                rekeyAfterSeconds: rekeyAfterSeconds,
                diagnosticSink: diagnosticSink
            ),
            peerAddressRuntime: .init(clientMode: true),
            deliveryFenceEnabled: deliveryFenceEnabled,
            diagnosticSink: diagnosticSink
        )
    }

    /// Cleartext overlays still use the delivery fence.  SecureLink is an
    /// optional protection layer below it, not an alternate RTT mechanism.
    public convenience init(cleartext: Bool, deliveryFenceEnabled: Bool = true) {
        self.init(deliveryFenceEnabled: deliveryFenceEnabled)
    }

    func setCoreEffectSink(_ sink: @escaping ([ObstacleBridgeOverlayCoordinatorEffect]) -> Void) {
        coreEffectSink = sink
    }

    /// Installs the owner callback used to resume application delivery after
    /// SecureLink completes a rekey.  Platform owners must schedule the work
    /// outside their receive callback because that callback owns protocol
    /// state while it processes the rekey control frame.
    public func setPendingSecureLinkPayloadWorkSink(_ sink: @escaping () -> Void) {
        secureLinkAdapter?.setPendingPayloadWorkSink(sink)
    }

    /// Starts the portable lifecycle only after the native owner has installed
    /// its effect executor. This prevents a constructor-time connection from
    /// bypassing Core's epoch admission.
    func startCoreLifecycle() {
        applyCore(.start)
    }

    func configureCoreCandidateCount(_ count: Int) {
        coreCoordinator.configureCandidateCount(count)
    }

    func stopCoreLifecycle() {
        applyCore(.stop)
    }

    func retryTimerFired(token: UInt64) {
        applyCore(.retryTimerFired(token: token))
    }

    private func applyCore(_ input: ObstacleBridgeOverlayCoordinatorInput) {
        let transition = coreCoordinator.handle(input)
        guard !transition.effects.isEmpty else { return }
        coreEffectSink?(transition.effects)
    }

    static func appReady(from layers: [[String: Any]]) -> Bool {
        guard let last = layers.last else {
            return false
        }
        return (last["app_ready"] as? Bool) ?? false
    }

    /// The transport owner reports facts; Core owns the conjunction that
    /// admits application traffic across its configured layers.
    public static func applicationReady(
        transportConnected: Bool,
        secureLinkRequired: Bool,
        secureLinkAuthenticated: Bool,
        compressionHealthy: Bool
    ) -> Bool {
        transportConnected
            && (!secureLinkRequired || secureLinkAuthenticated)
            && compressionHealthy
    }

    static func inflowAllowed(from layers: [[String: Any]]) -> Bool {
        // A live lower transport is insufficient while SecureLink recovers.
        return appReady(from: layers)
    }

    private static func jsonEpochValue(_ value: UInt64) -> Any {
        if value <= UInt64(Int.max) {
            return Int(value)
        }
        return String(value)
    }

    static func connectionLayersSnapshot(
        transport: String,
        transportConnected: Bool,
        transportEpoch: UInt64 = 0,
        compressionEnabled: Bool,
        secureLinkStatus: ObstacleBridgeSecureLinkPskRuntime.StatusSnapshot?,
        preserveConnectedDuringEpochRestart: Bool = false
    ) -> [[String: Any]] {
        var layers: [[String: Any]] = [[
            "layer": "transport",
            "transport": transport,
            "state": transportConnected ? "connected" : "disconnected",
            "epoch": jsonEpochValue(transportEpoch),
            "connected": transportConnected,
            "app_ready": transportConnected,
        ]]
        if let secureLinkStatus {
            let appReady = secureLinkStatus.authenticated
            let connected = appReady || preserveConnectedDuringEpochRestart
            let state: String
            if appReady {
                state = "authenticated"
            } else if secureLinkStatus.authFailCode != 0 {
                state = "failed"
            } else if preserveConnectedDuringEpochRestart
                && (secureLinkStatus.authenticatedSessionsTotal > 0 || secureLinkStatus.peerConfirmedAuthenticated) {
                state = "reauthenticating"
            } else if secureLinkStatus.sessionID != 0 {
                state = "handshaking"
            } else {
                state = "waiting_transport"
            }
            layers.append([
                "layer": "secure_link",
                "transport": transport,
                "state": state,
                "epoch": jsonEpochValue(secureLinkStatus.sessionID),
                "connected": connected,
                "app_ready": appReady,
                "preserve_connected_during_epoch_restart": preserveConnectedDuringEpochRestart,
            ])
        }
        if compressionEnabled {
            let lowerReady = secureLinkStatus?.authenticated ?? transportConnected
            layers.append([
                "layer": "compression",
                "transport": transport,
                "state": lowerReady ? "connected" : "disconnected",
                "epoch": jsonEpochValue(transportEpoch),
                "connected": lowerReady,
                "app_ready": lowerReady,
                "enabled": true,
            ])
        }
        return layers
    }

    func lifecycleSnapshot() -> ObstacleBridgeConnectionLifecycleEvent {
        outerLifecycle
    }

    func coreLifecycleSnapshot() -> ObstacleBridgeOverlayCoordinatorSnapshot {
        coreCoordinator.snapshot
    }

    /// Native timers report a measurement only. Core owns the threshold,
    /// duration, candidate rotation, retry, and cancellation decision.
    func reportTransportLiveness(delayMilliseconds: Double) {
        guard let epoch = coreCoordinator.snapshot.epoch else { return }
        let now = UInt64(max(0, lifecycleTimeProvider()) * 1_000)
        applyCore(.transportLivenessSample(epoch: epoch, delayMilliseconds: delayMilliseconds, nowMilliseconds: now))
        if coreCoordinator.snapshot.failureReason == "transport_liveness_expired" {
            diagnosticSink?(.warning, "overlay_transport_liveness_expired", [
                "epoch": String(epoch), "delay_ms": delayMilliseconds,
            ])
        }
    }

    func secureLinkStatusSnapshot() -> ObstacleBridgeSecureLinkPskRuntime.StatusSnapshot? {
        secureLinkAdapter?.statusSnapshot()
    }

    /// Redacted protocol state for an adapter-owned session. It carries no
    /// secret material and is safe for the Linux Admin projection.
    public func secureLinkProtocolState() -> ObstacleBridgeSecureLinkPSKState? {
        secureLinkAdapter?.protocolState
    }

    public func observedPublicIPSnapshot() -> String {
        peerAddressRuntime?.observedPublicIP ?? ""
    }

    public func observedPublicPortSnapshot() -> Int? {
        peerAddressRuntime?.observedPublicPort
    }

    public func requestSecureLinkRekey(sessionID: UInt64? = nil, clientNonce: Data? = nil) throws -> OutboundSnapshot {
        guard let secureLinkAdapter else {
            return OutboundSnapshot(emittedFrames: [])
        }
        let snapshot = try secureLinkAdapter.requestSecureLinkRekey(sessionID: sessionID, clientNonce: clientNonce)
        return OutboundSnapshot(emittedFrames: snapshot.emittedFrames, queuedPayloads: snapshot.queuedPayloads)
    }

    public func pollSecureLinkDueFrames() throws -> OutboundSnapshot {
        guard let secureLinkAdapter else {
            return OutboundSnapshot(emittedFrames: [])
        }
        let snapshot = try secureLinkAdapter.pollDueFrames()
        return OutboundSnapshot(emittedFrames: snapshot.emittedFrames, queuedPayloads: snapshot.queuedPayloads)
    }

    func connectionLayersSnapshot(
        transport: String,
        transportConnected: Bool,
        transportEpoch: UInt64 = 0,
        preserveConnectedDuringEpochRestart: Bool = false
    ) -> [[String: Any]] {
        observeTransportState(connected: transportConnected)
        enforceAuthenticatedTransportReadiness(transportConnected: transportConnected)
        let secureStatus = secureLinkAdapter?.statusSnapshot()
        refreshOuterLifecycle(secureLinkStatus: secureStatus)
        var layers = Self.connectionLayersSnapshot(
            transport: transport,
            transportConnected: transportLifecycle.state == .connected,
            transportEpoch: max(transportEpoch, transportLifecycle.epoch),
            compressionEnabled: compressRuntime != nil,
            secureLinkStatus: secureStatus,
            preserveConnectedDuringEpochRestart: preserveConnectedDuringEpochRestart
        )
        if let peerAddressRuntime {
            layers.insert([
                "layer": "peer_address_protocol",
                "transport": transport,
                "state": peerAddressRuntime.observedPublicIP.isEmpty
                    ? (transportLifecycle.state == .connected ? "discovering" : "disconnected")
                    : "resolved",
                "epoch": Self.jsonEpochValue(max(transportEpoch, transportLifecycle.epoch)),
                "connected": transportLifecycle.state == .connected,
                "app_ready": transportLifecycle.state == .connected,
                "observed_public_ip": peerAddressRuntime.observedPublicIP,
                "observed_public_port": peerAddressRuntime.observedPublicPort ?? NSNull(),
            ], at: min(1, layers.count))
        }
        if compressionFailureEpoch == transportLifecycle.epoch, !layers.isEmpty {
            let index = layers.count - 1
            layers[index]["state"] = "disconnected"
            layers[index]["connected"] = false
            layers[index]["app_ready"] = false
            layers[index]["reason"] = "compression_failure"
        }
        if !layers.isEmpty {
            let index = layers.count - 1
            layers[index]["lifecycle_state"] = outerLifecycle.state.rawValue
            layers[index]["lifecycle_epoch"] = Self.jsonEpochValue(outerLifecycle.epoch)
            layers[index]["lifecycle_reason"] = outerLifecycle.reason
            layers[index]["lifecycle_changed_at"] = outerLifecycle.changedAt
        }
        if deliveryFenceEnabled {
            layers.append([
                "layer": "delivery_fence",
                "state": deliveryFenceRuntime.isConnected ? "connected" : "connecting",
                "connected": deliveryFenceRuntime.isConnected,
                "app_ready": deliveryFenceRuntime.isConnected,
                "pending_bytes": deliveryFenceRuntime.pendingByteCount,
            ])
        }
        return layers
    }

    public func handleTransportDisconnected() {
        if transportLifecycle.state == .connected {
            transportDisconnectTotal &+= 1
        }
        let epoch = coreCoordinator.snapshot.epoch
        diagnosticSink?(.warning, "overlay_epoch_failure_detected", [
            "epoch": epoch.map(String.init) ?? "none", "reason": "transport_disconnected",
        ])
        peerAddressRuntime?.handleTransportDisconnected()
        secureLinkAdapter?.handleTransportDisconnected()
        deliveryFenceRuntime.lowerDisconnected()
        deliveryFenceSecureLinkSessionID = nil
        deliveryFenceProbeSecureLinkSessionID = nil
        deliveryFenceProbeLastSentNS = 0
        observeTransportState(connected: false, reason: "transport_disconnected")
        if let epoch = coreCoordinator.snapshot.epoch {
            applyCore(.transportFailed(epoch: epoch, reason: "transport_disconnected"))
        }
        refreshOuterLifecycle(secureLinkStatus: secureLinkAdapter?.statusSnapshot())
    }

    /// Begin a fresh authenticated epoch without withdrawing the lower
    /// transport. myUDP keeps its reliable sequence space and source endpoint
    /// across an administrative reconnect, so resetting the socket/Core epoch
    /// here would make a Python listener see a different peer and retire its
    /// active ChannelMux service channels.
    public func refreshAuthenticatedEpoch() {
        peerAddressRuntime?.handleTransportDisconnected()
        secureLinkAdapter?.handleTransportDisconnected()
        deliveryFenceRuntime.lowerDisconnected()
        deliveryFenceSecureLinkSessionID = nil
        deliveryFenceProbeSecureLinkSessionID = nil
        deliveryFenceProbeLastSentNS = 0
        refreshOuterLifecycle(secureLinkStatus: secureLinkAdapter?.statusSnapshot())
    }

    /// Native owners publish this beside their transport snapshot.  It counts
    /// lower-layer state loss only; SecureLink rekeys never call it.
    func transportDisconnectCount() -> UInt64 { transportDisconnectTotal }

    // Owners publish lower transport state independently of SecureLink. If a
    // queued disconnect callback was missed, the next observed lower-state
    // snapshot is still authoritative: authenticated SecureLink must never
    // remain visible above a disconnected transport.
    private func enforceAuthenticatedTransportReadiness(transportConnected: Bool) {
        guard !transportConnected,
              secureLinkAdapter?.statusSnapshot().authenticated == true
        else {
            return
        }
        handleTransportDisconnected()
    }

    // A candidate rotation starts a new transport attempt while its reported
    // state remains disconnected. Publish the new epoch so ChannelMux can
    // schedule another attempt when this one does not recover.
    func beginTransportEpoch(reason: String) {
        diagnosticSink?(.info, "overlay_epoch_started", [
            "next_epoch": String(transportLifecycle.epoch + 1), "reason": reason,
        ])
        peerAddressRuntime?.handleTransportDisconnected()
        secureLinkAdapter?.handleTransportDisconnected()
        deliveryFenceRuntime.lowerDisconnected()
        deliveryFenceSecureLinkSessionID = nil
        deliveryFenceProbeSecureLinkSessionID = nil
        deliveryFenceProbeLastSentNS = 0
        applyCore(.start)
        transportLifecycle = ObstacleBridgeConnectionLifecycleEvent(
            state: .disconnected,
            epoch: transportLifecycle.epoch + 1,
            reason: reason,
            changedAt: lifecycleTimeProvider()
        )
        refreshOuterLifecycle(secureLinkStatus: secureLinkAdapter?.statusSnapshot())
    }

    public func handleTransportConnected(sessionID: UInt64? = nil, clientNonce: Data? = nil) throws -> OutboundSnapshot {
        observeTransportState(connected: true, reason: "transport_connected")
        if let epoch = coreCoordinator.snapshot.epoch {
            applyCore(.transportConnected(epoch: epoch))
        }
        guard let secureLinkAdapter else {
            refreshOuterLifecycle(secureLinkStatus: nil)
            var frames = peerAddressRuntime?.handleTransportConnected() ?? []
            if deliveryFenceEnabled {
                frames.append(contentsOf: protectFenceRecords(deliveryFenceRuntime.lowerReady(nowNanoseconds: DispatchTime.now().uptimeNanoseconds)))
            }
            return OutboundSnapshot(emittedFrames: frames)
        }
        let snapshot = try secureLinkAdapter.handleTransportConnected(sessionID: sessionID, clientNonce: clientNonce)
        refreshOuterLifecycle(secureLinkStatus: secureLinkAdapter.statusSnapshot())
        var emittedFrames = snapshot.emittedFrames
        // Owners may observe an already-authenticated datagram session on a
        // later lower-transport turn. Keep the post-authentication work in
        // this shared transition rather than asking each platform owner to
        // synthesize and route bootstrap frames itself.
        emittedFrames.append(contentsOf: authenticatedBootstrapFrames())
        return OutboundSnapshot(emittedFrames: emittedFrames, queuedPayloads: snapshot.queuedPayloads)
    }

    public func handleOutboundPayload(_ payload: Data) throws -> OutboundSnapshot {
        let fencedPayload: Data
        if deliveryFenceEnabled {
            guard let record = deliveryFenceRuntime.enqueue(payload) else {
                return OutboundSnapshot(emittedFrames: [], queuedPayloads: 1)
            }
            fencedPayload = record
        } else {
            fencedPayload = payload
        }
        let outboundPayload = compressRuntime?.handleSendPayload(fencedPayload).wirePayload ?? fencedPayload
        if let secureLinkAdapter {
            let snapshot = try secureLinkAdapter.handleOutboundPayload(outboundPayload)
            return OutboundSnapshot(emittedFrames: snapshot.emittedFrames, queuedPayloads: snapshot.queuedPayloads)
        }
        return OutboundSnapshot(emittedFrames: [outboundPayload])
    }

    /// Bootstrap payloads must remain private to the transport owner until
    /// the outer delivery probe is acknowledged. A peer may put a ChannelMux
    /// catalog in front of that acknowledgement on the same lower stream.
    /// SecureLink owns an authenticated bootstrap of its own, so this gate
    /// applies only to cleartext lower transports.
    public var deliveryFenceReadyForBootstrap: Bool {
        secureLinkAdapter != nil || !deliveryFenceEnabled || deliveryFenceRuntime.isConnected
    }

    public func handleInboundFrame(
        _ payload: Data,
        observedPeerHost: String? = nil,
        observedPeerPort: Int? = nil
    ) -> InboundSnapshot {
        var deliveredPayloads: [Data] = []
        var emittedFrames: [Data] = []
        var acknowledgementFrames: [Data] = []
        let secureDelivered: [Data]
        if let secureLinkAdapter {
            let snapshot = secureLinkAdapter.handleInboundFrame(payload)
            emittedFrames.append(contentsOf: snapshot.emittedFrames)
            secureDelivered = snapshot.deliveredPayloads
        } else {
            secureDelivered = [payload]
        }

        for delivered in secureDelivered {
            let decompressed: Data
            if let compressRuntime {
                let snapshot = compressRuntime.handleInboundPayload(delivered)
                if let payload = snapshot.deliveredPayload, !snapshot.dropped {
                    decompressed = payload
                } else if snapshot.dropped {
                    compressionFailureEpoch = transportLifecycle.epoch
                    continue
                } else {
                    continue
                }
            } else {
                decompressed = delivered
            }
            // Peer-address discovery is an application record below the
            // delivery fence, but it is still protected by SecureLink and
            // compression.  Python installs that layer inside its SecureLink
            // wrapper, so inspecting the raw transport payload here makes an
            // iOS client send OBPA outside SecureLink and prevents a Python
            // listener from replying.  Inspect only the decoded plaintext.
            if let peerAddressRuntime {
                let peerAddressSnapshot = peerAddressRuntime.handleInboundFrame(
                    decompressed,
                    observedPeerHost: observedPeerHost,
                    observedPeerPort: observedPeerPort
                )
                if peerAddressSnapshot.consumed {
                    emittedFrames.append(contentsOf: protectFenceRecords(peerAddressSnapshot.emittedFrames))
                    continue
                }
            }
            if deliveryFenceEnabled, let fence = deliveryFenceRuntime.handleInbound(decompressed) {
                let acknowledgements = protectFenceRecords(fence.emittedRecords)
                emittedFrames.append(contentsOf: acknowledgements)
                acknowledgementFrames.append(contentsOf: acknowledgements)
                deliveredPayloads.append(contentsOf: fence.deliveredPayloads)
            } else {
                // A mixed-version peer has no outer fence.  Preserve the
                // previous behavior while it negotiates out of the fleet.
                deliveredPayloads.append(decompressed)
            }
        }

        let secureLinkStatus = secureLinkAdapter?.statusSnapshot()
        refreshOuterLifecycle(secureLinkStatus: secureLinkStatus)
        if secureLinkStatus?.authenticated == true,
           let epoch = coreCoordinator.snapshot.epoch {
            let now = UInt64(max(0, lifecycleTimeProvider()) * 1_000)
            applyCore(.authenticatedReceiveProgress(epoch: epoch, nowMilliseconds: now))
        }
        emittedFrames.append(contentsOf: authenticatedBootstrapFrames())
        return InboundSnapshot(
            emittedFrames: emittedFrames,
            acknowledgementFrames: acknowledgementFrames,
            deliveredPayloads: deliveredPayloads
        )
    }

    /// The peer-address exchange is raw lower-transport control, whereas the
    /// fence probe is authenticated application traffic.  Keep them ordered:
    /// a Python stream peer can emit its first protected catalog before it
    /// drains the raw address request, so issuing both controls together lets
    /// a synchronous owner consume the address reply as the fence response.
    private func authenticatedBootstrapFrames() -> [Data] {
        guard secureLinkAdapter?.protocolState?.authenticated == true else { return [] }
        let secureSessionID = secureLinkAdapter?.statusSnapshot().sessionID ?? 0
        if deliveryFenceEnabled, deliveryFenceSecureLinkSessionID != secureSessionID {
            deliveryFenceSecureLinkSessionID = secureSessionID
            deliveryFenceProbeSecureLinkSessionID = nil
            deliveryFenceProbeLastSentNS = 0
            deliveryFenceRuntime.lowerDisconnected()
        }
        // The address exchange sits below the delivery fence, but is wrapped
        // by SecureLink/compression like the Python peer-address layer.  On a
        // synchronous stream owner, complete it before starting the outer
        // delivery-fence PING so their request/reply turns cannot overlap.
        var frames = peerAddressRuntime?.handleTransportConnected() ?? []
        frames = protectFenceRecords(frames)
        guard peerAddressRuntime?.clientDiscoveryComplete ?? true else { return frames }
        let nowNS = DispatchTime.now().uptimeNanoseconds
        let probeDue = deliveryFenceProbeSecureLinkSessionID != secureSessionID ||
            nowNS &- deliveryFenceProbeLastSentNS >= Self.deliveryFenceProbeRetryIntervalNS
        if deliveryFenceEnabled && !deliveryFenceRuntime.isConnected && probeDue {
            deliveryFenceProbeSecureLinkSessionID = secureSessionID
            deliveryFenceProbeLastSentNS = nowNS
            frames.append(contentsOf: protectFenceRecords(
                deliveryFenceRuntime.lowerReady(nowNanoseconds: nowNS)
            ))
        }
        return frames
    }

    private func protectFenceRecords(_ records: [Data]) -> [Data] {
        records.flatMap { record in
            let compressed = compressRuntime?.handleSendPayload(record).wirePayload ?? record
            if let secureLinkAdapter, let snapshot = try? secureLinkAdapter.handleOutboundPayload(compressed) {
                return snapshot.emittedFrames
            }
            return secureLinkAdapter == nil ? [compressed] : []
        }
    }

    /// Runs exactly one queued SecureLink application payload.  This method is
    /// deliberately not timed as a worker: the nested `securelink` scope is
    /// the atomic encrypt/decrypt operation reported to WebAdmin.
    /// Returns one FIFO application record that was held during a pending
    /// SecureLink rekey.  Owners call it from their serialized send path.
    public func drainOnePendingSecureLinkPayload() throws -> OutboundSnapshot {
        guard let secureLinkAdapter else { return OutboundSnapshot(emittedFrames: []) }
        let snapshot = try secureLinkAdapter.drainOnePendingPayload()
        return OutboundSnapshot(emittedFrames: snapshot.emittedFrames, queuedPayloads: snapshot.queuedPayloads)
    }

    func pendingSecureLinkPayloadCount() -> Int {
        secureLinkAdapter?.pendingPayloadCount() ?? 0
    }

    func pendingSecureLinkPayloadBytes() -> Int {
        secureLinkAdapter?.pendingPayloadBytes() ?? 0
    }

    private func observeTransportState(connected: Bool, reason: String = "transport_state") {
        let nextState: ObstacleBridgeConnectionLifecycleState = connected ? .connected : .disconnected
        guard transportLifecycle.state != nextState else {
            return
        }
        let epoch = connected ? transportLifecycle.epoch + 1 : transportLifecycle.epoch
        transportLifecycle = ObstacleBridgeConnectionLifecycleEvent(
            state: nextState,
            epoch: epoch,
            reason: reason,
            changedAt: lifecycleTimeProvider()
        )
        if connected {
            compressionFailureEpoch = nil
        }
    }

    private func refreshOuterLifecycle(secureLinkStatus: ObstacleBridgeSecureLinkPskRuntime.StatusSnapshot?) {
        let transportReady = transportLifecycle.state == .connected
        let secureReady = secureLinkStatus?.authenticated ?? transportReady
        if transportReady && secureReady, let epoch = coreCoordinator.snapshot.epoch {
            applyCore(.authenticated(epoch: epoch))
        }
        let coreReady = coreCoordinator.snapshot.appReady
        let compressionReady = compressionFailureEpoch != transportLifecycle.epoch
        let connected = transportReady && secureReady && coreReady && compressionReady && (!deliveryFenceEnabled || deliveryFenceRuntime.isConnected)
        let nextState: ObstacleBridgeConnectionLifecycleState = connected ? .connected : .disconnected
        guard outerLifecycle.state != nextState || outerLifecycle.epoch != transportLifecycle.epoch else {
            return
        }
        let reason: String
        if !transportReady {
            reason = "transport_disconnected"
        } else if !compressionReady {
            reason = "compression_failure"
        } else if secureLinkStatus?.authFailCode != 0 {
            reason = "secure_link_failed"
        } else if !secureReady {
            reason = "secure_link_handshaking"
        } else {
            reason = "connected"
        }
        outerLifecycle = ObstacleBridgeConnectionLifecycleEvent(
            state: nextState,
            epoch: transportLifecycle.epoch,
            reason: reason,
            changedAt: lifecycleTimeProvider()
        )
        if nextState == .connected {
            disconnectedSince = nil
        } else if disconnectedSince == nil {
            disconnectedSince = outerLifecycle.changedAt
        }
    }
}
