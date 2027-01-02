import Foundation
import Network
import Darwin

/// Owns socket, timer, and overlay state on its injected serial queue.
final class ObstacleBridgeUdpOverlayTransportOwner: @unchecked Sendable {
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_owner_keeps_callbacks_on_owner_queue
    typealias EventSink = (String, [String: Any]) -> Void
    typealias TunPacketSink = (Data) -> Void
    typealias ServiceCatalogSink = (ObstacleBridgeAppleServiceCatalog.Install) -> Void
    private static let queueSpecificKey = DispatchSpecificKey<Int>()

    private typealias ResolvedAddress = ObstacleBridgeResolvedAddress
    private static let reconnectProbeIntervalNS: UInt64 = 1_000_000_000
    private static let idleProbeIntervalNS: UInt64 = 2_000_000_000
    private static let tunOpenReplayIntervalNS: UInt64 = 10_000_000_000
    private static let secureLinkHandshakeRetryIntervalNS: UInt64 = 1_000_000_000
    private static let secureLinkHandshakeStaleNS: UInt64 = 5_000_000_000
    private static let lowerLayerUnavailableFallbackNS: UInt64 = UInt64(
        ObstacleBridgeOverlayLayerTransportAdapter.outerReadinessGrace * 1_000_000_000
    )

    private let bindHost: String
    private let bindPort: Int
    private let configuredPeerHost: String?
    private let configuredPeerPort: Int?
    private let configuredPeerResolveFamily: String
    private let peerIdleTimeoutNS: UInt64
    private let overlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter?
    private let startupMuxFrames: ObstacleBridgeBoundedDataFIFO
    private let startupMuxFramesProvider: ObstacleBridgeChannelMuxStartupFramesProvider?
    private let sessionMaxAppPayload: Int
    private let maxInFlight: Int
    private let queue: DispatchQueue
    private let eventSink: EventSink?
    private let serviceCatalogSink: ServiceCatalogSink?
    private let serviceNameByID: [Int: String]
    private let tunServiceSpec: ObstacleBridgeChannelMuxCodec.ServiceSpec?
    private let tunIfname: String?
    private let tunMTU: Int
    private let tunLocalAddress: String?
    private let tunLocalAddress6: String?
    private let sharedTunDisableOutgoingNormalization: Bool
    private let sharedTunDisableInflowFilter: Bool
    private let sharedTunDisableOutflowFilter: Bool
    private let sharedTunDisableScopedThrottle: Bool
    private let tunPacketSink: TunPacketSink?
    private let muxInstanceID: UInt64
    private let muxConnectionSeq: UInt32

    private var udpRuntime: ObstacleBridgeChannelMuxUdpRuntime
    private let serviceCatalog = ObstacleBridgeAppleServiceCatalog()
    private let overlayRuntime: ObstacleBridgeUdpOverlayPeerRuntime
    private var tunRuntime: ObstacleBridgeChannelMuxTunRuntime?
    private lazy var tcpTransportOwner = ObstacleBridgeChannelMuxTCPTransportOwner(
        runtime: ObstacleBridgeChannelMuxTcpRuntime(
            instanceID: muxInstanceID,
            connectionSeq: muxConnectionSeq,
            allocation: .peerClient(),
            sessionMaxAppPayload: sessionMaxAppPayload
        ),
        sessionMaxAppPayload: sessionMaxAppPayload,
        queue: queue,
        eventPrefix: "udp_overlay",
        eventSink: { [weak self] event, fields in
            self?.eventSink?(event, fields)
        },
        muxFrameSink: { [weak self] frames in
            self?.sendMuxFrames(frames)
        },
        transportEventSink: { [weak self] event in
            self?.handleTCPTransportEvent(event)
        },
        overlayConnectedProvider: { [weak self] in
            self?.inflowAllowed() ?? false
        },
        activateClientOnReady: true
    )

    private var socketFD: Int32 = -1
    private var socketFamily: Int32 = AF_INET
    private var peerCandidates: [ResolvedAddress] = []
    private var peerCandidateIndex = 0
    private var fixedPeerAddress: ResolvedAddress?
    private var currentPeerAddress: ResolvedAddress?
    private var readSource: DispatchSourceRead?
    private var controlTimer: DispatchSourceTimer?
    private var retransmitTimer: DispatchSourceTimer?
    private var peerFallbackTimer: DispatchSourceTimer?
    private var udpServerConnections: [Int: NWConnection] = [:]
    private var udpClientConnections: [Int: NWConnection] = [:]
    private var udpClientSenders: [Int: ObstacleBridgeBoundedConnectionDataSender] = [:]
    private var udpClientDrivers: [Int: ObstacleBridgeUDPClientConnectionDriver] = [:]
    private var udpConnectionStates: [Int: ObstacleBridgeOverlayConnectionState] = [:]
    private var tcpConnectionStates: [Int: ObstacleBridgeOverlayConnectionState] = [:]
    private var activeTunChanIDs: Set<Int> = []
    private var tunStats: [String: Int] = ["rx_msgs": 0, "tx_msgs": 0, "rx_bytes": 0, "tx_bytes": 0]
    private var lastTunOutboundNS: UInt64 = 0
    private var lastTunInboundNS: UInt64 = 0
    private var lastTunOpenAnnouncementNS: UInt64 = 0
    private var tunOpenReplayCount = 0
    // Bounded, payload-free evidence for the ChannelMux-to-packet-device
    // boundary.  This distinguishes an absent inbound frame from a rejected
    // or successfully delivered one when qualifying a physical tunnel.
    private var tunMuxFrameCounters: [String: Int] = [
        "inbound_open": 0,
        "inbound_open_chunk": 0,
        "inbound_data": 0,
        "inbound_data_frag": 0,
        "inbound_close": 0,
        "inbound_other": 0,
        "open_rejected": 0,
        "open_chunk_rejected": 0,
        "data_delivered": 0,
        "data_dropped": 0,
        "data_counter_discontinuity": 0,
    ]
    private var udpServerDrivers: [ObjectIdentifier: ObstacleBridgeUDPServerConnectionDriver] = [:]
    private var started = false
    private var secureLinkHandshakePrimed = false
    private var lastSecureLinkPrimeNS: UInt64 = 0
    private var startupMuxFramesSent = false
    private var startupMuxFramesReplayedWithTunOpen = false
    private var currentPeerSelectedAtNS: UInt64 = 0
    private var lastInboundDatagramNS: UInt64 = 0
    private var lastIdleProbeNS: UInt64 = 0
    private var lastOverlayConnectedState = false
    private var transportDisconnectTotal: UInt64 = 0
    private var udpPeerEndpointChangeTotal: UInt64 = 0
    private var disconnectEventSequence: UInt64 = 0
    private var lastDisconnectReason: [String: Any] = [:]
    private var batchFlushScheduled = false
    private var secureLinkPayloadDrainScheduled = false
    private var secureLinkPayloadQueuedMax = 0
    // These queues sit directly on the traffic path. DispatchQueue.async
    // schedules work but does not provide ownership bounds.
    private let pendingOutboundMuxFrames = ObstacleBridgeBoundedDataFIFO(limits: .init(
        maximumItems: 512, maximumBytes: 2 * 1_024 * 1_024, maximumAge: 60
    ))
    private var outboundMuxFrameDrainScheduled = false
    // Keep recoverable local UDP pressure below the common myUDP ledger. The
    // Linux owner retains the same bounded FIFO, so Core never has to infer
    // whether an emitted retransmission reached a platform socket.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_overlay_e2e_myudp_secure_link_compress_tcp_recovers_from_postconnect_missed_list_pressure
    private let pendingOutboundDatagrams = ObstacleBridgeBoundedDataFIFO(limits: .init(
        maximumItems: 512, maximumBytes: 2 * 1_024 * 1_024, maximumAge: 60
    ))
    private let pendingInboundOverlayPayloads = ObstacleBridgeBoundedDataFIFO(limits: .init(
        maximumItems: 512, maximumBytes: 2 * 1_024 * 1_024, maximumAge: 60
    ))
    private var inboundOverlayPayloadDrainScheduled = false
    private var coreRetryToken: UInt64?
    private var coreRetryWorkItem: DispatchWorkItem?
    private var coreReceiveEpoch: UInt64?

    init(
        bindHost: String,
        bindPort: Int,
        peerHost: String? = nil,
        peerPort: Int? = nil,
        peerResolveFamily: String = "prefer-ipv6",
        peerIdleTimeoutSeconds: Double = 30.0,
        sessionMaxAppPayload: Int = 65535,
        maxInFlight: Int = 200,
        overlayLayerTransportAdapter: ObstacleBridgeOverlayLayerTransportAdapter? = nil,
        startupMuxFrames: [Data] = [],
        startupMuxFramesProvider: ObstacleBridgeChannelMuxStartupFramesProvider? = nil,
        queue: DispatchQueue = DispatchQueue(label: "ObstacleBridgeUdpOverlayTransportOwner"),
        serviceNameByID: [Int: String] = [:],
        tunServiceSpec: ObstacleBridgeChannelMuxCodec.ServiceSpec? = nil,
        tunIfname: String? = nil,
        tunMTU: Int = 0,
        tunLocalAddress: String? = nil,
        tunLocalAddress6: String? = nil,
        sharedTunDisableOutgoingNormalization: Bool = false,
        sharedTunDisableInflowFilter: Bool = false,
        sharedTunDisableOutflowFilter: Bool = false,
        sharedTunDisableScopedThrottle: Bool = false,
        tunPacketSink: TunPacketSink? = nil,
        muxInstanceID: UInt64 = UInt64.random(in: 1...UInt64.max),
        muxConnectionSeq: UInt32 = UInt32.random(in: 1...UInt32.max),
        eventSink: EventSink? = nil,
        serviceCatalogSink: ServiceCatalogSink? = nil
    ) {
        self.bindHost = bindHost
        self.bindPort = bindPort
        self.sessionMaxAppPayload = max(0, sessionMaxAppPayload)
        self.maxInFlight = max(1, min(32767, maxInFlight))
        let trimmedPeerHost = peerHost?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.configuredPeerHost = (trimmedPeerHost?.isEmpty == false) ? trimmedPeerHost : nil
        self.configuredPeerPort = peerPort
        self.configuredPeerResolveFamily = peerResolveFamily
        // Do not reject a candidate before two normal idle probes have each
        // had an opportunity to solicit a reply.
        // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_macos_shared_udp_retry_policy_remains_nonterminal
        self.peerIdleTimeoutNS = UInt64(max(4.0, peerIdleTimeoutSeconds) * 1_000_000_000)
        self.overlayLayerTransportAdapter = overlayLayerTransportAdapter
        let boundedStartupMuxFrames = ObstacleBridgeBoundedDataFIFO(limits: .init(maximumItems: 128, maximumBytes: 2 * 1_024 * 1_024))
        for frame in startupMuxFrames { _ = boundedStartupMuxFrames.append(frame) }
        self.startupMuxFrames = boundedStartupMuxFrames
        self.startupMuxFramesProvider = startupMuxFramesProvider
        self.queue = queue
        self.serviceNameByID = serviceNameByID
        self.tunServiceSpec = tunServiceSpec
        self.tunIfname = tunIfname?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.tunMTU = max(0, tunMTU)
        self.tunLocalAddress = tunLocalAddress
        self.tunLocalAddress6 = tunLocalAddress6
        self.sharedTunDisableOutgoingNormalization = sharedTunDisableOutgoingNormalization
        self.sharedTunDisableInflowFilter = sharedTunDisableInflowFilter
        self.sharedTunDisableOutflowFilter = sharedTunDisableOutflowFilter
        self.sharedTunDisableScopedThrottle = sharedTunDisableScopedThrottle
        self.tunPacketSink = tunPacketSink
        self.muxInstanceID = muxInstanceID
        self.muxConnectionSeq = muxConnectionSeq
        self.eventSink = eventSink
        self.serviceCatalogSink = serviceCatalogSink
        self.overlayRuntime = ObstacleBridgeUdpOverlayPeerRuntime(maxInFlight: self.maxInFlight)
        self.queue.setSpecific(key: Self.queueSpecificKey, value: 1)
        self.udpRuntime = ObstacleBridgeChannelMuxUdpRuntime(
            instanceID: muxInstanceID,
            connectionSeq: muxConnectionSeq,
            sessionMaxAppPayload: self.sessionMaxAppPayload
        )
        if let tunIfname = self.tunIfname, !tunIfname.isEmpty, self.tunMTU > 0 {
            let localTunSpec = tunServiceSpec ?? ObstacleBridgeRuntimeConfig.localTunServiceSpec(ifname: tunIfname, mtu: self.tunMTU)
            self.tunRuntime = ObstacleBridgeChannelMuxTunRuntime(
                instanceID: muxInstanceID,
                connectionSeq: muxConnectionSeq,
                localSpec: localTunSpec,
                localTunnelAddress: self.tunLocalAddress,
                localTunnelAddress6: self.tunLocalAddress6,
                sharedTunDisableOutgoingNormalization: self.sharedTunDisableOutgoingNormalization,
                sharedTunDisableInflowFilter: self.sharedTunDisableInflowFilter,
                sharedTunDisableOutflowFilter: self.sharedTunDisableOutflowFilter,
                sharedTunDisableScopedThrottle: self.sharedTunDisableScopedThrottle,
                sessionMaxAppPayload: self.sessionMaxAppPayload
            )
        }
        overlayLayerTransportAdapter?.setCoreEffectSink { [weak self] effects in
            guard let owner = self else { return }
            owner.queue.async { owner.applyCoreEffects(effects) }
        }
        overlayLayerTransportAdapter?.setPendingSecureLinkPayloadWorkSink { [weak self] in
            self?.scheduleSecureLinkPayloadDrain()
        }
    }

    var overlayConnected: Bool {
        overlayRuntime.isConnected() && currentPeerAddress != nil
    }

    /// The requested local UDP source port. Zero asks the OS for an
    /// ephemeral port; the Packet Tunnel connector's local bind port is a
    /// separate contract and is not represented here.
    var configuredSourceBindPort: Int {
        bindPort
    }

    func start() throws {
        guard !started else {
            return
        }
        let socket = try Self.makeBoundSocket(
            bindHost: bindHost,
            bindPort: bindPort,
            peerHost: configuredPeerHost,
            peerPort: configuredPeerPort,
            peerResolveFamily: configuredPeerResolveFamily
        )
        socketFD = socket.socketFD
        socketFamily = socket.socketFamily
        peerCandidates = socket.peerCandidates
        peerCandidateIndex = 0
        fixedPeerAddress = configuredPeerHost == nil ? nil : socket.peerAddress
        currentPeerAddress = socket.peerAddress
        started = true
        currentPeerSelectedAtNS = monotonicNowNS()
        lastInboundDatagramNS = 0
        lastIdleProbeNS = 0
        lastOverlayConnectedState = false

        startOverlayTimers()
        startPeerFallbackTimer()
        if let overlayLayerTransportAdapter {
            overlayLayerTransportAdapter.configureCoreCandidateCount(max(1, peerCandidates.count))
            overlayLayerTransportAdapter.startCoreLifecycle()
        } else {
            installReadSource()
            sendInitialIdleProbe()
        }
    }

    private func installReadSource(coreEpoch: UInt64? = nil) {
        guard socketFD >= 0, readSource == nil else {
            return
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: socketFD, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self,
                  self.overlayLayerTransportAdapter == nil || self.coreReceiveEpoch == coreEpoch
            else { return }
            self.drainSocket()
        }
        readSource = source
        source.resume()
    }

    /// The datagram socket and Dispatch source are native mechanics. Core owns
    /// epoch allocation, candidate selection, retry timing, and the one
    /// admitted source owner for that epoch.
    private func applyCoreEffects(_ effects: [ObstacleBridgeOverlayCoordinatorEffect]) {
        for effect in effects {
            switch effect {
            case .openTransport(_, let candidateIndex, _):
                guard started else { continue }
                let previousPeer = currentPeerAddress
                if peerCandidates.indices.contains(candidateIndex) {
                    peerCandidateIndex = candidateIndex
                    currentPeerAddress = peerCandidates[candidateIndex]
                }
                currentPeerSelectedAtNS = monotonicNowNS()
                if previousPeer?.host != currentPeerAddress?.host
                    || previousPeer?.port != currentPeerAddress?.port
                    || previousPeer?.family != currentPeerAddress?.family {
                    guard rebuildSocketForPeerRotation(installReceiveSource: false) else {
                        overlayLayerTransportAdapter?.handleTransportDisconnected()
                        continue
                    }
                }
                sendInitialIdleProbe()
            case .cancelTransport:
                withdrawRemoteServiceCatalog()
                overlayRuntime.resetTransportEpoch()
                tunRuntime?.resetTransportEpoch()
                secureLinkHandshakePrimed = false
                lastSecureLinkPrimeNS = 0
                startupMuxFramesSent = false
                startupMuxFramesReplayedWithTunOpen = false
            case .startReceive(let epoch):
                guard coreReceiveEpoch == nil else { continue }
                coreReceiveEpoch = epoch
                installReadSource(coreEpoch: epoch)
            case .cancelReceive(let epoch):
                guard coreReceiveEpoch == epoch else { continue }
                coreReceiveEpoch = nil
                readSource?.cancel()
                readSource = nil
            case .scheduleRetry(let token, let delay):
                coreRetryWorkItem?.cancel()
                coreRetryToken = token
                let workItem = DispatchWorkItem { [weak self] in
                    guard let self, self.coreRetryToken == token else { return }
                    self.coreRetryWorkItem = nil
                    self.coreRetryToken = nil
                    self.overlayLayerTransportAdapter?.retryTimerFired(token: token)
                }
                coreRetryWorkItem = workItem
                queue.asyncAfter(deadline: .now() + .milliseconds(delay), execute: workItem)
            case .cancelRetry(let token):
                guard coreRetryToken == token else { continue }
                coreRetryWorkItem?.cancel()
                coreRetryWorkItem = nil
                coreRetryToken = nil
            }
        }
    }

    @discardableResult
    private func rebuildSocketForPeerRotation(installReceiveSource: Bool = true) -> Bool {
        let selectedIndex = peerCandidateIndex
        readSource?.cancel()
        readSource = nil
        if socketFD >= 0 {
            Darwin.close(socketFD)
            socketFD = -1
        }
        do {
            let socket = try Self.makeBoundSocket(
                bindHost: bindHost,
                bindPort: bindPort,
                peerHost: configuredPeerHost,
                peerPort: configuredPeerPort,
                peerResolveFamily: configuredPeerResolveFamily
            )
            socketFD = socket.socketFD
            socketFamily = socket.socketFamily
            peerCandidates = socket.peerCandidates
            if peerCandidates.indices.contains(selectedIndex) {
                peerCandidateIndex = selectedIndex
                currentPeerAddress = peerCandidates[selectedIndex]
            } else {
                peerCandidateIndex = 0
                currentPeerAddress = socket.peerAddress
            }
            if installReceiveSource {
                installReadSource()
            }
            eventSink?("udp_overlay_socket_rebuilt", [
                "candidate_index": peerCandidateIndex,
                "peer_host": currentPeerHostValue(),
                "peer_port": currentPeerPortValue(),
            ])
            return true
        } catch {
            eventSink?("udp_overlay_socket_rebuild_failed", ["error": error.localizedDescription])
            return false
        }
    }

    func stop() {
        guard started else {
            return
        }
        started = false
        discardPendingInboundOverlayPayloads()
        discardPendingOutboundMuxFrames()
        pendingOutboundDatagrams.removeAll(keepingCapacity: false)
        inboundOverlayPayloadDrainScheduled = false
        outboundMuxFrameDrainScheduled = false
        withdrawRemoteServiceCatalog()
        overlayLayerTransportAdapter?.stopCoreLifecycle()
        controlTimer?.cancel()
        controlTimer = nil
        retransmitTimer?.cancel()
        retransmitTimer = nil
        peerFallbackTimer?.cancel()
        peerFallbackTimer = nil
        readSource?.cancel()
        readSource = nil
        tcpTransportOwner.stop()
        for connection in udpServerConnections.values {
            cancelConnection(connection)
        }
        udpServerDrivers.removeAll()
        for connection in udpClientConnections.values {
            cancelConnection(connection)
        }
        for sender in udpClientSenders.values { sender.stop() }
        udpClientDrivers.removeAll()
        udpServerConnections.removeAll()
        udpClientConnections.removeAll()
        udpClientSenders.removeAll()
        udpConnectionStates.removeAll()
        tcpConnectionStates.removeAll()
        activeTunChanIDs.removeAll()
        tunStats = ["rx_msgs": 0, "tx_msgs": 0, "rx_bytes": 0, "tx_bytes": 0]
        lastTunOutboundNS = 0
        lastTunInboundNS = 0
        lastTunOpenAnnouncementNS = 0
        tunOpenReplayCount = 0
        tunMuxFrameCounters = [
            "inbound_open": 0,
            "inbound_open_chunk": 0,
            "inbound_data": 0,
            "inbound_data_frag": 0,
            "inbound_close": 0,
            "inbound_other": 0,
            "open_rejected": 0,
            "open_chunk_rejected": 0,
            "data_delivered": 0,
            "data_dropped": 0,
            "data_counter_discontinuity": 0,
        ]
        currentPeerAddress = fixedPeerAddress
        peerCandidates.removeAll()
        peerCandidateIndex = 0
        overlayRuntime.resetTransportEpoch()
        tunRuntime?.resetTransportEpoch()
        secureLinkHandshakePrimed = false
        lastSecureLinkPrimeNS = 0
        startupMuxFramesSent = false
        startupMuxFramesReplayedWithTunOpen = false
        currentPeerSelectedAtNS = 0
        lastInboundDatagramNS = 0
        lastIdleProbeNS = 0
        lastOverlayConnectedState = false
        coreRetryWorkItem?.cancel()
        coreRetryWorkItem = nil
        coreRetryToken = nil
        coreReceiveEpoch = nil
        tunRuntime?.cleanupSharedTunPeerStateOnDisconnect(peerID: currentTunPeerID())
        if socketFD >= 0 {
            Darwin.close(socketFD)
            socketFD = -1
        }
    }

    func connectionRows() -> (tcp: [[String: Any]], udp: [[String: Any]], tun: [[String: Any]]) {
        withOwnerQueue {
            let tcpRows = ObstacleBridgeOverlayConnectionSupport.connectionRows(from: tcpConnectionStates)
            let udpRows = ObstacleBridgeOverlayConnectionSupport.connectionRows(from: udpConnectionStates)
            let protocolStats = overlayRuntime.protocolStatsSnapshot()
            let tunRows = ObstacleBridgeOverlayChannelCore.tunRows(
                activeTunChanIDs: activeTunChanIDs,
                tunStats: tunStats,
                tunRuntime: tunRuntime,
                tunServiceSpec: tunServiceSpec,
                tunIfname: tunIfname,
                tunMTU: tunMTU,
                serviceNameByID: serviceNameByID,
                bufferedFrames: Int(protocolStats["buffered_frames"] as? Int ?? 0),
                backpressure: ObstacleBridgeOverlayChannelCore.backpressureSnapshot(
                    waitingCount: Int(protocolStats["waiting_count"] as? Int ?? 0),
                    inflight: Int(protocolStats["inflight"] as? Int ?? 0),
                    maxInflight: Int(protocolStats["max_inflight"] as? Int ?? 0),
                    egressWindow: ObstacleBridgeOverlayChannelCore.OverlayEgressWindowState(),
                    transmitDelayEstMS: overlayRuntime.transmitDelayEstMS
                )
            )
            return (tcpRows, udpRows, tunRows)
        }
    }

    func requestSecureLinkRekey() -> [String: Any] {
        withOwnerQueue {
            guard started, overlayConnected, let adapter = overlayLayerTransportAdapter else {
                return ["ok": false, "reason": "transport_not_connected"]
            }
            do {
                let snapshot = try adapter.requestSecureLinkRekey()
                for frame in snapshot.emittedFrames {
                    overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                    sendOverlayTransportPayload(frame)
                }
                return [
                    "ok": true,
                    "reason": "rekey_started",
                    "emitted_frames": snapshot.emittedFrames.count,
                ]
            } catch {
                return [
                    "ok": false,
                    "reason": "rekey_request_failed",
                    "detail": error.localizedDescription,
                ]
            }
        }
    }

    /// Rekey a protected retained myUDP session in place.  ChannelMux service
    /// owners, the UDP source socket, and myUDP's reliable sequence space stay
    /// live while the shared SecureLink transition accepts already-in-flight
    /// protected records before the delivery fence replays unconfirmed
    /// plaintext. Cleartext overlays retain the ordinary delivery-fence epoch
    /// refresh because they have no protected generation to coordinate.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_owns_restart_without_app_process
    func requestTransportReconnect() -> [String: Any] {
        withOwnerQueue {
            guard started, currentPeerAddress != nil, let adapter = overlayLayerTransportAdapter else {
                return ["ok": false, "reason": "transport_not_running"]
            }
            // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_owns_restart_without_app_process
            if adapter.secureLinkStatusSnapshot() != nil {
                do {
                    let snapshot = try adapter.requestSecureLinkRekey()
                    for frame in snapshot.emittedFrames {
                        overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                        sendOverlayTransportPayload(frame)
                    }
                    return [
                        "ok": true,
                        "reason": "secure_link_rekey_started",
                        "emitted_frames": snapshot.emittedFrames.count,
                        "preserved_service_channels": true,
                    ]
                } catch {
                    return [
                        "ok": false,
                        "reason": "secure_link_rekey_request_failed",
                        "detail": error.localizedDescription,
                    ]
                }
            }
            adapter.refreshAuthenticatedEpoch()
            secureLinkHandshakePrimed = false
            lastSecureLinkPrimeNS = 0
            sendInitialIdleProbe()
            maybePrimeSecureLinkHandshake()
            return [
                "ok": true,
                "reason": "authenticated_epoch_refreshed",
                "preserved_service_channels": true,
            ]
        }
    }

    func transportSnapshot() -> [String: Any] {
        withOwnerQueue {
            let peerHost: Any = currentPeerAddress?.host ?? NSNull()
            let peerPort: Any = currentPeerAddress?.port ?? NSNull()
            let peerFamily: Any
            if let currentPeerAddress {
                peerFamily = ObstacleBridgePeerAddressResolver.familyName(currentPeerAddress.family)
            } else {
                peerFamily = NSNull()
            }
            let fixedPeerHost: Any = configuredPeerHost ?? NSNull()
            let fixedPeerPort: Any = configuredPeerPort ?? NSNull()
            let protocolStats = overlayRuntime.protocolStatsSnapshot()
            let connectionLayers = connectionLayersSnapshot()
            var snapshot: [String: Any] = [:]
            snapshot["overlay_connected"] = overlayConnected
            snapshot["app_ready"] = ObstacleBridgeOverlayLayerTransportAdapter.appReady(from: connectionLayers)
            snapshot["connection_layers"] = connectionLayers
            snapshot["overlay_bind_host"] = bindHost
            snapshot["overlay_bind_port"] = bindPort
            snapshot["overlay_peer_host"] = peerHost
            snapshot["overlay_peer_port"] = peerPort
            snapshot["overlay_peer_family"] = peerFamily
            snapshot["overlay_peer_candidate_index"] = peerCandidateIndex
            snapshot["overlay_peer_candidate_count"] = peerCandidates.count
            snapshot["udp_peer_idle_timeout_s"] = Double(peerIdleTimeoutNS) / 1_000_000_000.0
            snapshot["fixed_peer_host"] = fixedPeerHost
            snapshot["fixed_peer_port"] = fixedPeerPort
            snapshot["mux_instance_id"] = muxInstanceID
            snapshot["mux_connection_seq"] = muxConnectionSeq
            snapshot["server_tcp_channels"] = tcpTransportOwner.serverConnectionCount
            snapshot["client_tcp_channels"] = tcpConnectionStates.count
            snapshot["server_udp_channels"] = udpServerConnections.count
            snapshot["client_udp_channels"] = udpConnectionStates.count
            snapshot["tun_channels"] = activeTunChanIDs.count
            snapshot["tun_stats"] = tunStats
            snapshot["tun_open_replay_count"] = tunOpenReplayCount
            snapshot["tun_mux_frame_counters"] = tunMuxFrameCounters
            snapshot["shared_tun"] = tunRuntime?.sharedTunRuntimeSnapshot() ?? [:]
            snapshot["established_ns"] = overlayRuntime.establishedNS
            snapshot["last_rx_wall_ns"] = overlayRuntime.lastRxWallNS
            snapshot["last_rtt_ok_ns"] = overlayRuntime.lastRttOkNS
            snapshot["rtt_est_ms"] = overlayRuntime.rttEstMS
            snapshot["transmit_delay_est_ms"] = overlayRuntime.transmitDelayEstMS
            snapshot["protocol_stats"] = protocolStats
            // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_owner_keeps_callbacks_on_owner_queue
            snapshot["transport_disconnect_total"] = overlayLayerTransportAdapter?.transportDisconnectCount() ?? transportDisconnectTotal
            snapshot["udp_peer_endpoint_change_total"] = udpPeerEndpointChangeTotal
            snapshot["myudp_disconnect_reason"] = lastDisconnectReason
            // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_owner_keeps_callbacks_on_owner_queue
            // All payload arrays are owned by `queue`; status only samples
            // their aggregate byte counts while on that same owner.
            snapshot["fifo_levels"] = [
                "secure_link_pending_payloads": [
                    "queued_messages": overlayLayerTransportAdapter?.pendingSecureLinkPayloadCount() ?? 0,
                    "queued_bytes": overlayLayerTransportAdapter?.pendingSecureLinkPayloadBytes() ?? 0,
                    "max_queued_messages_since_start": secureLinkPayloadQueuedMax,
                ],
                "outbound_mux_frames": [
                    "queued_messages": pendingOutboundMuxFrames.count,
                    "queued_bytes": pendingOutboundMuxFrames.byteCount,
                    "max_queued_messages_since_start": pendingOutboundMuxFrames.counters.peakRetainedItems,
                    "dropped_messages": pendingOutboundMuxFrames.counters.droppedItems,
                ],
                "inbound_overlay_payloads": [
                    "queued_messages": pendingInboundOverlayPayloads.count,
                    "queued_bytes": pendingInboundOverlayPayloads.byteCount,
                    "max_queued_messages_since_start": pendingInboundOverlayPayloads.counters.peakRetainedItems,
                    "dropped_messages": pendingInboundOverlayPayloads.counters.droppedItems,
                ],
            ]
            snapshot["next_address_attempt_in_seconds"] = appReadinessRecoveryInSeconds() ?? NSNull()
            snapshot["restart_in_seconds"] = appReadinessRecoveryInSeconds() ?? NSNull()
            return snapshot
        }
    }

    func connectionLayersSnapshot() -> [[String: Any]] {
        withOwnerQueue {
            if let overlayLayerTransportAdapter {
                return overlayLayerTransportAdapter.connectionLayersSnapshot(
                    transport: "myudp",
                    transportConnected: overlayConnected
                )
            }
            return ObstacleBridgeOverlayLayerTransportAdapter.connectionLayersSnapshot(
                transport: "myudp",
                transportConnected: overlayConnected,
                compressionEnabled: false,
                secureLinkStatus: nil
            )
        }
    }

    func appReady() -> Bool {
        ObstacleBridgeOverlayLayerTransportAdapter.appReady(from: connectionLayersSnapshot())
    }

    func inflowAllowed() -> Bool {
        ObstacleBridgeOverlayLayerTransportAdapter.inflowAllowed(from: connectionLayersSnapshot())
    }

    func tunConnectivityTestsAllowed() -> Bool {
        withOwnerQueue {
            let protocolStats = overlayRuntime.protocolStatsSnapshot()
            let backpressure = ObstacleBridgeOverlayChannelCore.backpressureSnapshot(
                waitingCount: Int(protocolStats["waiting_count"] as? Int ?? 0),
                inflight: Int(protocolStats["inflight"] as? Int ?? 0),
                maxInflight: Int(protocolStats["max_inflight"] as? Int ?? 0),
                egressWindow: ObstacleBridgeOverlayChannelCore.OverlayEgressWindowState(),
                transmitDelayEstMS: overlayRuntime.transmitDelayEstMS
            )
            return ObstacleBridgeOverlayChannelCore.tunConnectivityTestsAllowed(
                tunRuntime: tunRuntime,
                backpressure: backpressure
            )
        }
    }

    private func withOwnerQueue<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: Self.queueSpecificKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    func sendLocalTunPacket(_ packet: Data) {
        let previousTunTx = tunStats["tx_msgs", default: 0]
        let hadTunChannel = !activeTunChanIDs.isEmpty
        let protocolStats = overlayRuntime.protocolStatsSnapshot()
        let backpressure = ObstacleBridgeOverlayChannelCore.backpressureSnapshot(
            waitingCount: Int(protocolStats["waiting_count"] as? Int ?? 0),
            inflight: Int(protocolStats["inflight"] as? Int ?? 0),
            maxInflight: Int(protocolStats["max_inflight"] as? Int ?? 0),
            egressWindow: ObstacleBridgeOverlayChannelCore.OverlayEgressWindowState(),
            transmitDelayEstMS: overlayRuntime.transmitDelayEstMS
        )
        do {
            try ObstacleBridgeOverlayChannelCore.sendLocalTunPacket(
                packet,
                started: started,
                tunRuntime: tunRuntime,
                tunServiceSpec: tunServiceSpec,
                tunIfname: tunIfname,
                tunMTU: tunMTU,
                overlayConnected: inflowAllowed(),
                bufferedFrames: Int(protocolStats["buffered_frames"] as? Int ?? 0),
                backpressure: backpressure,
                transportDelayThresholdMS: overlayLayerTransportAdapter?.transportDelayRotationThresholdMS ?? ObstacleBridgeOverlayChannelCore.tunPostMuxTransportDelayThresholdMS,
                activeTunChanIDs: &activeTunChanIDs,
                tunStats: &tunStats,
                sendMuxFrames: sendMuxFrames,
                startupMuxFramesForNewTunOpen: startupMuxFramesForNewTunOpen
            )
            if tunStats["tx_msgs", default: 0] > previousTunTx {
                lastTunOutboundNS = monotonicNowNS()
                if !hadTunChannel && !activeTunChanIDs.isEmpty {
                    lastTunOpenAnnouncementNS = lastTunOutboundNS
                }
            }
        } catch {
            eventSink?("udp_overlay_tun_send_failed", [
                "error": error.localizedDescription,
                "packet_bytes": packet.count,
            ])
        }
    }

    #if OB_IPSERVER_SWIFT_PROBE
    /// Exercises the same epoch-withdrawal path used for a native lower-layer
    /// disconnect.  This exists only in the packet-tunnel probe build so CI
    /// can prove the Apple UDP owner retains an enabled client's lifecycle
    /// after repeated recovery attempts. The iOS provider probe forwards
    /// its simulated disconnect through this same owner-queue boundary.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_ios_packet_tunnel_provider_probe_keeps_udp_client_retryable_after_repeated_disconnects; caller=ios_provider_probe
    func forceTransportDisconnectForProbe() {
        withOwnerQueue {
            guard started else { return }
            resetOverlayTransportEpoch(reason: "probe_transport_disconnect")
        }
    }
    #endif

    @discardableResult
    func acceptLocalTCPConnection(
        _ connection: NWConnection,
        spec: ObstacleBridgeChannelMuxCodec.ServiceSpec,
        listenerHost: String,
        listenerPort: Int
    ) -> Bool {
        ObstacleBridgeOverlayChannelCore.acceptLocalTCPConnection(
            connection,
            spec: spec,
            listenerHost: listenerHost,
            listenerPort: listenerPort,
            tcpTransportOwner: tcpTransportOwner,
            tcpConnectionStates: &tcpConnectionStates,
            serviceNameByID: serviceNameByID,
            cancelConnection: cancelConnection
        )
    }

    @discardableResult
    func acceptLocalUDPConnection(
        _ connection: NWConnection,
        spec: ObstacleBridgeChannelMuxCodec.ServiceSpec,
        listenerHost: String,
        listenerPort: Int,
        serviceKey: String
    ) -> Bool {
        var driver: ObstacleBridgeUDPServerConnectionDriver!
        connection.stateUpdateHandler = { [weak self] state in
            guard let owner = self else { return }
            owner.queue.async {
                owner.handleUDPServerConnectionState(state)
            }
        }
        connection.start(queue: queue)
        driver = ObstacleBridgeUDPServerConnectionDriver(
            connection: connection,
            spec: spec,
            serviceKey: serviceKey,
            queue: queue,
            runtime: udpRuntime,
            startedProvider: { [weak self] in self?.started ?? false },
            overlayConnectedProvider: { [weak self] in self?.appReady() ?? false },
            handleSnapshot: { [weak self] event in
                guard let self else { return }
                self.udpServerConnections[event.chanID] = connection
                if self.udpConnectionStates[event.chanID] == nil {
                    self.udpConnectionStates[event.chanID] = ObstacleBridgeOverlayConnectionSupport.makeState(
                        proto: "udp",
                        role: "server",
                        chanID: event.chanID,
                        spec: spec,
                        serviceName: self.serviceName(spec),
                        state: "connected",
                        localHost: listenerHost,
                        localPort: listenerPort
                    )
                } else {
                    ObstacleBridgeOverlayConnectionSupport.updateConnectedState(
                        states: &self.udpConnectionStates,
                        proto: "udp",
                        chanID: event.chanID,
                        localHost: listenerHost,
                        localPort: listenerPort
                    )
                }
                self.sendMuxFrames(event.frames)
                self.recordOutbound(proto: "udp", chanID: event.chanID, bytes: event.bytes)
            },
            handleClosed: { [weak self] chanID in
                guard let self else { return }
                if let chanID {
                    self.udpServerConnections.removeValue(forKey: chanID)
                    self.udpConnectionStates.removeValue(forKey: chanID)
                }
                self.udpServerDrivers.removeValue(forKey: ObjectIdentifier(connection))
            },
            eventSink: { [weak self] event, fields in
                self?.eventSink?(event, fields)
            },
            eventPrefix: "udp_overlay"
        )
        udpServerDrivers[ObjectIdentifier(connection)] = driver
        driver.start()
        return true
    }

    private func startOverlayTimers() {
        let control = DispatchSource.makeTimerSource(queue: queue)
        control.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25))
        control.setEventHandler { [weak self] in
            self?.handleOverlayControlTimer()
        }
        control.resume()
        controlTimer = control

        let retransmit = DispatchSource.makeTimerSource(queue: queue)
        retransmit.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25))
        retransmit.setEventHandler { [weak self] in
            self?.handleOverlayRetransmitTimer()
        }
        retransmit.resume()
        retransmitTimer = retransmit
    }

    private func startPeerFallbackTimer() {
        guard !peerCandidates.isEmpty else {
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

    private func sendInitialIdleProbe() {
        let nowNS = monotonicNowNS()
        do {
            let frame = try ObstacleBridgeUdpOverlayCodec.buildProtocolFrame(
                ptype: ObstacleBridgeUdpOverlayCodec.ptypeIdle,
                payload: Data(),
                txNS: nowNS,
                echoNS: 0
            )
            lastIdleProbeNS = nowNS
            sendDatagram(frame)
        } catch {
            eventSink?("udp_overlay_idle_probe_failed", ["error": error.localizedDescription])
        }
    }

    private func handleOverlayControlTimer() {
        guard started else {
            return
        }
        let nowNS = monotonicNowNS()
        handleTransportLiveness(nowNS: nowNS)
        maybeReplayTunOpen(nowNS: nowNS)
        handleLifecycleRotationIfDue(nowNS: nowNS)
        flushDueSecureLinkFramesIfNeeded()
        let snapshot = overlayRuntime.handleControlTimerTick(nowNS: nowNS, sendPortPresent: currentPeerAddress != nil)
        guard snapshot.controlShouldEmit else {
            return
        }
        do {
            let control = try overlayRuntime.buildOutboundControl(nowNS: nowNS, echoNS: currentEchoNS(nowNS))
            sendDatagram(control.frame)
        } catch {
            eventSink?("udp_overlay_control_timer_failed", ["error": error.localizedDescription])
        }
    }

    private func flushDueSecureLinkFramesIfNeeded() {
        guard let adapter = overlayLayerTransportAdapter else {
            return
        }
        do {
            let snapshot = try adapter.pollSecureLinkDueFrames()
            guard !snapshot.emittedFrames.isEmpty else {
                return
            }
            for frame in snapshot.emittedFrames {
                overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                sendOverlayTransportPayload(frame)
            }
        } catch {
            eventSink?("udp_overlay_secure_link_due_frames_failed", ["error": error.localizedDescription])
        }
    }

    private func handleOverlayRetransmitTimer() {
        guard started else {
            return
        }
        do {
            drainPendingOutboundDatagrams()
            let snapshot = try overlayRuntime.handleRetransmitTimerTick(nowNS: monotonicNowNS(), sendPortPresent: currentPeerAddress != nil)
            sendDatagramsYielding(snapshot.emittedFrames)
        } catch {
            eventSink?("udp_overlay_retransmit_timer_failed", ["error": error.localizedDescription])
        }
    }

    private func drainSocket() {
        guard started else {
            return
        }
        var buffer = [UInt8](repeating: 0, count: 65535)
        while started {
            var fromStorage = sockaddr_storage()
            var fromLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = withUnsafeMutablePointer(to: &fromStorage) { fromPtr -> Int in
                fromPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                    // Readiness can be stale after a concurrent drain.  Keep
                    // this callback nonblocking even if fd flags change.
                    recvfrom(socketFD, &buffer, buffer.count, Int32(MSG_DONTWAIT), sockaddrPtr, &fromLength)
                }
            }
            if received > 0 {
                lastInboundDatagramNS = monotonicNowNS()
                if let inboundPeer = Self.resolvedAddress(from: fromStorage, length: fromLength) {
                    if fixedPeerAddress == nil {
                        currentPeerAddress = inboundPeer
                    }
                }
                handleOverlayDatagram(Data(buffer[0..<received]))
                continue
            }
            if received == 0 {
                break
            }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                break
            }
            eventSink?("udp_overlay_recv_failed", ["errno": errno])
            break
        }
        drainPendingOutboundDatagrams()
    }

    private func handlePeerFallbackTimer() {
        guard started, !peerCandidates.isEmpty else {
            return
        }
        let nowNS = monotonicNowNS()
        // A successful initial handshake must not suppress later recovery.
        // Once a peer stops delivering datagrams, rebuild the native socket
        // and try the next candidate after the same bounded idle interval.
        let idleAnchorNS = max(currentPeerSelectedAtNS, lastInboundDatagramNS)
        if nowNS <= idleAnchorNS {
            return
        }
        if nowNS - idleAnchorNS < peerIdleTimeoutNS {
            return
        }
        if let overlayLayerTransportAdapter {
            // Core owns candidate rotation for the shared Apple runtime.  Do
            // not rotate the native selector independently or it can diverge
            // from the Core retry epoch and skip an IPv4 fallback candidate.
            overlayLayerTransportAdapter.handleTransportDisconnected()
        } else {
            rotateToNextPeerCandidate(nowNS: nowNS, reason: "idle")
        }
    }

    private func handleOverlayDatagram(_ datagram: Data) {
        handleOverlayDatagramOnOwnerQueue(datagram)
    }

    /// The receive path records its individual uninterrupted work scopes rather
    /// than an inclusive owner-queue transaction. A queue transaction spans
    /// separately measurable subtasks and does not identify the blocking action.
    private func handleOverlayDatagramOnOwnerQueue(_ datagram: Data) {
        let wasConnected = overlayConnected
        let frame: ObstacleBridgeUdpOverlayCodec.ParsedProtocolFrame
        do {
            frame = try ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportParseDispatch, {
                try ObstacleBridgeUdpOverlayCodec.decodeProtocolFrame(datagram)
            })
        } catch {
            logInboundProtocolRejection(error, operation: "decode_wire", wireBytes: datagram.count)
            return
        }
        let nowNS = monotonicNowNS()
        switch frame.ptype {
        case ObstacleBridgeUdpOverlayCodec.ptypeData:
            do {
                let snapshot = try overlayRuntime.handleInboundDataFrame(
                    frame: datagram,
                    nowNS: nowNS,
                    txNS: frame.txNS,
                    echoNS: frame.echoNS,
                    sendPortPresent: currentPeerAddress != nil
                )
                if !snapshot.controlReasons.isEmpty {
                    snapshot.emittedFrames.forEach(sendDatagram)
                }
                routeOverlayPayloads(snapshot.completedPayloads)
            } catch {
                logInboundProtocolRejection(error, operation: "validate_data", wireBytes: datagram.count)
            }
        case ObstacleBridgeUdpOverlayCodec.ptypeControl:
            guard let control = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportParseDispatch, {
                ObstacleBridgeUdpOverlayCodec.parseControlFrame(datagram)
            }) else {
                logInboundProtocolRejection(nil, operation: "decode_control", wireBytes: datagram.count)
                return
            }
            do {
                let snapshot = try overlayRuntime.handleInboundControlPacket(
                    nowNS: nowNS,
                    txNS: frame.txNS,
                    echoNS: frame.echoNS,
                    packetLastInOrder: control.lastInOrderRX,
                    packetHighest: control.highestRX,
                    packetMissed: control.missed,
                    sendPortPresent: currentPeerAddress != nil,
                    flushEchoNS: currentEchoNS(nowNS)
                )
                sendDatagramsYielding(snapshot.emittedFrames)
                if snapshot.controlShouldEmit {
                    let outbound = try overlayRuntime.buildOutboundControl(nowNS: nowNS, echoNS: currentEchoNS(nowNS))
                    sendDatagram(outbound.frame)
                }
            } catch {
                eventSink?("udp_overlay_inbound_control_failed", ["error": error.localizedDescription])
            }
        case ObstacleBridgeUdpOverlayCodec.ptypeIdle:
            do {
                let snapshot = try overlayRuntime.handleInboundIdleFrame(
                    nowNS: nowNS,
                    txNS: frame.txNS,
                    echoNS: frame.echoNS,
                    sendPortPresent: currentPeerAddress != nil
                )
                if let reflected = snapshot.reflectedFrame {
                    sendDatagram(reflected)
                }
            } catch {
                eventSink?("udp_overlay_inbound_idle_failed", ["error": error.localizedDescription])
            }
        default:
            logInboundProtocolRejection(nil, operation: "validate_type", wireBytes: datagram.count)
        }
        if !wasConnected && overlayConnected {
            ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportLifecycle) {
                eventSink?("udp_overlay_connected", [
                    "peer_host": currentPeerHostValue(),
                    "peer_port": currentPeerPortValue(),
                    "resolved_peer_family": currentPeerFamilyValue(),
                ])
                maybePrimeSecureLinkHandshake()
                maybeSendStartupMuxFrames()
                maybeOpenConfiguredTunIfReady()
            }
        }
        lastOverlayConnectedState = overlayConnected
    }

    /// Protocol rejection diagnostics intentionally contain only bounded
    /// metadata; myUDP payloads may contain protected application traffic.
    /// `packetBridgeDiagnosticEventSink` and the macOS host event sink emit
    /// this event at their UDP-session warning level.
    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_owner_keeps_callbacks_on_owner_queue
    private func logInboundProtocolRejection(_ error: Error?, operation: String, wireBytes: Int) {
        var fields: [String: Any] = [
            "operation": operation,
            "wire_bytes": wireBytes,
            "severity": "warning",
        ]
        if let error { fields["reason"] = String(describing: error) }
        else { fields["reason"] = "invalid_myudp_frame" }
        eventSink?("udp_overlay_protocol_error_detected", fields)
    }

    private func handleTransportLiveness(nowNS: UInt64) {
        let connected = overlayConnected
        if lastOverlayConnectedState && !connected {
            tunRuntime?.cleanupSharedTunPeerStateOnDisconnect(peerID: currentTunPeerID())
            resetOverlayTransportEpoch(reason: "liveness_lost")
        }
        lastOverlayConnectedState = connected
        if connected {
            maybeSendIdleProbeForReceiveLiveness(nowNS: nowNS)
            if maybeRecoverUnavailableAppReady(nowNS: nowNS) {
                lastOverlayConnectedState = false
                sendInitialIdleProbe()
                return
            }
            maybePrimeSecureLinkHandshake(nowNS: nowNS)
            maybeSendStartupMuxFrames()
            maybeOpenConfiguredTunIfReady()
        }
        guard !connected, started, currentPeerAddress != nil else {
            return
        }
        if lastIdleProbeNS != 0, nowNS > lastIdleProbeNS, (nowNS - lastIdleProbeNS) < Self.reconnectProbeIntervalNS {
            return
        }
        sendInitialIdleProbe()
    }

    private func maybeSendIdleProbeForReceiveLiveness(nowNS: UInt64) {
        let idleAnchorNS = max(currentPeerSelectedAtNS, lastInboundDatagramNS)
        guard nowNS >= idleAnchorNS,
              nowNS - idleAnchorNS >= Self.idleProbeIntervalNS,
              (lastIdleProbeNS == 0 || nowNS >= lastIdleProbeNS && nowNS - lastIdleProbeNS >= Self.idleProbeIntervalNS)
        else {
            return
        }
        sendInitialIdleProbe()
    }

    @discardableResult
    private func maybeRecoverUnavailableAppReady(nowNS: UInt64) -> Bool {
        guard let adapter = overlayLayerTransportAdapter,
              let status = adapter.secureLinkStatusSnapshot(),
              status.clientMode,
              !status.peerConfirmedAuthenticated
        else {
            return false
        }
        guard secureLinkHandshakePrimed,
              lastSecureLinkPrimeNS != 0,
              nowNS >= lastSecureLinkPrimeNS,
              (nowNS - lastSecureLinkPrimeNS) >= Self.lowerLayerUnavailableFallbackNS
        else {
            return false
        }
        adapter.handleTransportDisconnected()
        return true
    }

    private func appReadinessRecoveryInSeconds(nowNS: UInt64? = nil) -> Double? {
        guard overlayConnected,
              secureLinkHandshakePrimed,
              lastSecureLinkPrimeNS != 0,
              let adapter = overlayLayerTransportAdapter,
              let status = adapter.secureLinkStatusSnapshot(),
              status.clientMode,
              !status.peerConfirmedAuthenticated
        else {
            return nil
        }
        let currentNS = nowNS ?? monotonicNowNS()
        guard currentNS >= lastSecureLinkPrimeNS else { return 0.0 }
        let elapsedNS = currentNS - lastSecureLinkPrimeNS
        return Double(Self.lowerLayerUnavailableFallbackNS > elapsedNS
            ? Self.lowerLayerUnavailableFallbackNS - elapsedNS
            : 0) / 1_000_000_000.0
    }

    private func resetOverlayTransportEpoch(reason: String) {
        recordDisconnectReason(reason: reason)
        withdrawRemoteServiceCatalog()
        overlayRuntime.resetTransportEpoch()
        tunRuntime?.resetTransportEpoch()
        activeTunChanIDs.removeAll()
        lastTunOutboundNS = 0
        lastTunInboundNS = 0
        lastTunOpenAnnouncementNS = 0
        secureLinkHandshakePrimed = false
        lastSecureLinkPrimeNS = 0
        startupMuxFramesSent = false
        startupMuxFramesReplayedWithTunOpen = false
        if overlayLayerTransportAdapter?.coreLifecycleSnapshot().epoch != nil {
            overlayLayerTransportAdapter?.handleTransportDisconnected()
        } else {
            overlayLayerTransportAdapter?.beginTransportEpoch(reason: reason)
        }
        eventSink?("udp_overlay_transport_epoch_reset", ["reason": reason])
    }

    /// Payload-free, monotonic disconnect evidence for field diagnosis.  The
    /// owner uses a BSD UDP socket rather than NWConnection for the overlay,
    /// so `nw_state` describes the owner-level readiness state explicitly.
    private func recordDisconnectReason(reason: String) {
        let nowNS = monotonicNowNS()
        let stats = overlayRuntime.protocolStatsSnapshot()
        disconnectEventSequence &+= 1
        transportDisconnectTotal &+= 1
        let lastRXAgeMS: Any = lastInboundDatagramNS == 0 || nowNS < lastInboundDatagramNS
            ? NSNull()
            : Int((nowNS - lastInboundDatagramNS) / 1_000_000)
        lastDisconnectReason = [
            "reason": reason,
            "event_sequence": disconnectEventSequence,
            "socket_state": socketFD >= 0 ? "open" : "closed",
            "nw_state": overlayConnected ? "ready" : "waiting",
            "candidate": [
                "index": peerCandidateIndex,
                "host": currentPeerHostValue(),
                "port": currentPeerPortValue(),
                "family": currentPeerFamilyValue(),
            ],
            "local_udp_port": localUDPSocketPort() ?? NSNull(),
            "last_rx_age_ms": lastRXAgeMS,
            "retransmit_count": Int(stats["retransmitted_chunks"] as? Int ?? 0),
            "inflight": Int(stats["inflight"] as? Int ?? 0),
        ]
    }

    /// Converts the optional peer family to the concrete value required by
    /// heterogeneous diagnostic payloads. Keeping the optional handling out
    /// of the dictionary literal avoids implicitly boxing `Any?` as `Any`.
    private func currentPeerFamilyValue() -> Any {
        guard let currentPeerAddress else { return NSNull() }
        return ObstacleBridgePeerAddressResolver.familyName(currentPeerAddress.family)
    }

    private func currentPeerHostValue() -> Any {
        currentPeerAddress?.host ?? NSNull()
    }

    private func currentPeerPortValue() -> Any {
        currentPeerAddress?.port ?? NSNull()
    }

    private func localUDPSocketPort() -> Int? {
        guard socketFD >= 0 else { return nil }
        var address = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let result = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(socketFD, $0, &length)
            }
        }
        guard result == 0 else { return nil }
        switch Int32(address.ss_family) {
        case AF_INET:
            return withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    Int(UInt16(bigEndian: $0.pointee.sin_port))
                }
            }
        case AF_INET6:
            return withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    Int(UInt16(bigEndian: $0.pointee.sin6_port))
                }
            }
        default:
            return nil
        }
    }

    private func withdrawRemoteServiceCatalog() {
        serviceCatalogSink?(serviceCatalog.withdraw())
    }

    private func handleLifecycleRotationIfDue(nowNS: UInt64) {
        guard let adapter = overlayLayerTransportAdapter else {
            return
        }
        _ = nowNS
        adapter.reportTransportLiveness(delayMilliseconds: overlayRuntime.transmitDelayEstMS)
    }

    private func routeOverlayPayloads(_ payloads: [Data]) {
        for payload in payloads {
            _ = pendingInboundOverlayPayloads.append(payload)
        }
        scheduleInboundOverlayPayloadDrain()
    }

    private func discardPendingInboundOverlayPayloads() {
        pendingInboundOverlayPayloads.removeAll()
    }

    private func scheduleInboundOverlayPayloadDrain() {
        guard !inboundOverlayPayloadDrainScheduled, !pendingInboundOverlayPayloads.isEmpty else { return }
        inboundOverlayPayloadDrainScheduled = true
        queue.async { [weak self] in
            guard let self else { return }
            self.inboundOverlayPayloadDrainScheduled = false
            guard let payload = self.pendingInboundOverlayPayloads.popFirst() else { return }
            if let adapter = self.overlayLayerTransportAdapter {
                let snapshot = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportSecureLinkRoute) {
                    self.overlayRuntime.recordSecureLinkBoundaryFrame(direction: "to_securelink")
                    let snapshot = adapter.handleInboundFrame(payload, observedPeerHost: self.currentPeerAddress?.host, observedPeerPort: self.currentPeerAddress?.port)
                    for emitted in snapshot.emittedFrames {
                        self.overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                        self.sendOverlayTransportPayload(emitted)
                    }
                    return snapshot
                }
                snapshot.deliveredPayloads.forEach(self.handleOverlayPayload)
            } else {
                self.handleOverlayPayload(payload)
            }
            self.scheduleInboundOverlayPayloadDrain()
        }
    }

    private func maybePrimeSecureLinkHandshake(nowNS: UInt64? = nil) {
        guard overlayConnected, let adapter = overlayLayerTransportAdapter else {
            return
        }
        let currentNS = nowNS ?? monotonicNowNS()
        if let status = adapter.secureLinkStatusSnapshot(), status.authenticated {
            secureLinkHandshakePrimed = true
            return
        }
        if secureLinkHandshakePrimed,
           lastSecureLinkPrimeNS != 0,
           currentNS > lastSecureLinkPrimeNS,
           (currentNS - lastSecureLinkPrimeNS) < Self.secureLinkHandshakeRetryIntervalNS {
            return
        }
        do {
            let snapshot = try adapter.handleTransportConnected()
            secureLinkHandshakePrimed = true
            lastSecureLinkPrimeNS = currentNS
            for frame in snapshot.emittedFrames {
                overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                sendOverlayTransportPayload(frame)
            }
        } catch {
            eventSink?("udp_overlay_secure_link_prime_failed", ["error": error.localizedDescription])
        }
    }

    private func maybeSendStartupMuxFrames() {
        guard appReady(), !startupMuxFramesSent else {
            return
        }
        let connectionSeq = tunRuntime?.currentConnectionSeq() ?? muxConnectionSeq
        let frames = startupMuxFramesProvider?(muxInstanceID, connectionSeq) ?? startupMuxFrames.snapshot()
        guard !frames.isEmpty else { return }
        startupMuxFramesSent = true
        sendMuxFrames(frames)
    }

    private func maybeOpenConfiguredTunIfReady() {
        do {
            guard let snapshot = try ObstacleBridgeOverlayChannelCore.openConfiguredLocalTunIfReady(
                started: started,
                tunRuntime: tunRuntime,
                tunServiceSpec: tunServiceSpec,
                tunIfname: tunIfname,
                tunMTU: tunMTU,
                overlayConnected: appReady(),
                activeTunChanIDs: &activeTunChanIDs
            ) else { return }
            let startupFrames = startupMuxFramesForNewTunOpen()
            sendMuxFrames(startupFrames + snapshot.frames)
            lastTunOpenAnnouncementNS = monotonicNowNS()
            eventSink?("udp_overlay_proactive_tun_open", ["chan_id": snapshot.chanID])
        } catch {
            eventSink?("udp_overlay_proactive_tun_open_failed", ["error": error.localizedDescription])
        }
    }

    private func maybeReplayTunOpen(nowNS: UInt64) {
        guard appReady(), !activeTunChanIDs.isEmpty,
              lastTunOutboundNS > lastTunInboundNS,
              lastTunOpenAnnouncementNS != 0,
              nowNS >= lastTunOpenAnnouncementNS,
              nowNS - lastTunOpenAnnouncementNS >= Self.tunOpenReplayIntervalNS,
              let tunRuntime, let tunIfname, tunMTU > 0 else { return }
        let spec = tunServiceSpec ?? ObstacleBridgeRuntimeConfig.localTunServiceSpec(ifname: tunIfname, mtu: tunMTU)
        do {
            guard let frame = try tunRuntime.reannounceLocalTunChannel(spec: spec) else { return }
            lastTunOpenAnnouncementNS = nowNS
            tunOpenReplayCount += 1
            sendMuxFrames([frame])
            eventSink?("udp_overlay_tun_open_replayed", ["count": tunOpenReplayCount])
        } catch {
            lastTunOpenAnnouncementNS = nowNS
            eventSink?("udp_overlay_tun_open_replay_failed", ["error": error.localizedDescription])
        }
    }

    private func startupMuxFramesForNewTunOpen() -> [Data] {
        guard appReady(), !startupMuxFramesReplayedWithTunOpen else { return [] }
        let connectionSeq = tunRuntime?.currentConnectionSeq() ?? muxConnectionSeq
        let frames = startupMuxFramesProvider?(muxInstanceID, connectionSeq) ?? startupMuxFrames.snapshot()
        guard !frames.isEmpty else { return [] }
        startupMuxFramesReplayedWithTunOpen = true
        eventSink?("udp_overlay_startup_mux_replayed_with_tun_open", [
            "connection_seq": String(connectionSeq),
            "frame_count": frames.count,
        ])
        return frames
    }

    private func handleOverlayPayload(_ payload: Data) {
        guard let result = ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportMuxDispatch, {
            () -> (ObstacleBridgeChannelMuxCodec.MuxFrame, ObstacleBridgeAppleServiceCatalog.Install?)? in
            guard let frame = ObstacleBridgeChannelMuxCodec.unpackMux(payload) else {
                return nil
            }
            return (frame, serviceCatalog.receive(frame))
        }) else {
            return
        }
        let (frame, install) = result
        if let install {
            serviceCatalogSink?(install)
            return
        }
        switch frame.proto {
        case .tun:
            handleInboundTunMuxFrame(frame)
        case .tcp:
            tcpTransportOwner.handleInboundMuxFrame(frame)
        case .udp:
            ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportUdpPayload) {
                handleInboundUDPMuxFrame(frame)
            }
        }
    }

    private func currentTunPeerID() -> Int? {
        appReady() ? 1 : nil
    }

    private func handleInboundTunMuxFrame(_ frame: ObstacleBridgeChannelMuxCodec.MuxFrame) {
        switch frame.mtype {
        case .open:
            tunMuxFrameCounters["inbound_open", default: 0] += 1
        case .openChunk:
            tunMuxFrameCounters["inbound_open_chunk", default: 0] += 1
        case .data:
            tunMuxFrameCounters["inbound_data", default: 0] += 1
        case .dataFrag:
            tunMuxFrameCounters["inbound_data_frag", default: 0] += 1
        case .close:
            tunMuxFrameCounters["inbound_close", default: 0] += 1
        default:
            tunMuxFrameCounters["inbound_other", default: 0] += 1
        }
        let protocolStats = overlayRuntime.protocolStatsSnapshot()
        ObstacleBridgeOverlayChannelCore.handleInboundTunMuxFrame(
            frame,
            tunRuntime: tunRuntime,
            tunServiceSpec: tunServiceSpec,
            tunIfname: tunIfname,
            tunMTU: tunMTU,
            overlayConnected: appReady(),
            bufferedFrames: Int(protocolStats["buffered_frames"] as? Int ?? 0),
            currentTunPeerID: currentTunPeerID(),
            activeTunChanIDs: &activeTunChanIDs,
            tunStats: &tunStats,
            tunPacketSink: tunPacketSink,
            sendMuxFrames: sendMuxFrames,
            onInboundDrop: { [weak self] _ in
                self?.tunMuxFrameCounters["data_dropped", default: 0] += 1
            },
            onInboundDeliver: { [weak self] _ in
                self?.tunMuxFrameCounters["data_delivered", default: 0] += 1
                self?.lastTunInboundNS = self?.monotonicNowNS() ?? 0
            },
            onInboundCounterDiscontinuity: { [weak self] chanID, counter in
                self?.tunMuxFrameCounters["data_counter_discontinuity", default: 0] += 1
                self?.eventSink?("udp_overlay_tun_data_counter_discontinuity", [
                    "chan_id": chanID,
                    "counter": counter,
                ])
            },
            onOpenRejected: { [weak self] chanID in
                self?.tunMuxFrameCounters["open_rejected", default: 0] += 1
                self?.eventSink?("udp_overlay_tun_open_rejected", ["chan_id": chanID])
            },
            onOpenChunkRejected: { [weak self] chanID in
                self?.tunMuxFrameCounters["open_chunk_rejected", default: 0] += 1
                self?.eventSink?("udp_overlay_tun_open_chunk_rejected", ["chan_id": chanID])
            }
        )
    }

    private func handleInboundUDPMuxFrame(_ frame: ObstacleBridgeChannelMuxCodec.MuxFrame) {
        if let connection = udpServerConnections[frame.chanID] {
            switch frame.mtype {
            case .data:
                let snapshot = udpRuntime.handleInboundServerData(chanID: frame.chanID, body: frame.body, counter: frame.counter)
                if let packet = snapshot.packet, snapshot.delivered {
                    sendOnUDPConnection(connection, payload: packet, chanID: frame.chanID)
                    recordInbound(proto: "udp", chanID: frame.chanID, bytes: packet.count)
                }
            case .dataFrag:
                let snapshot = udpRuntime.handleInboundServerFragment(chanID: frame.chanID, payload: frame.body, counter: frame.counter)
                if let packet = snapshot.packet, snapshot.delivered {
                    sendOnUDPConnection(connection, payload: packet, chanID: frame.chanID)
                    recordInbound(proto: "udp", chanID: frame.chanID, bytes: packet.count)
                }
            case .close:
                let snapshot = udpRuntime.handleInboundClose(chanID: frame.chanID, counter: frame.counter)
                if snapshot.closed {
                    udpServerConnections.removeValue(forKey: frame.chanID)
                    connection.cancel()
                    udpConnectionStates.removeValue(forKey: frame.chanID)
                }
            default:
                break
            }
            return
        }

        switch frame.mtype {
        case .open:
            handleInboundUDPClientOpen(chanID: frame.chanID, payload: frame.body, counter: frame.counter)
        case .data:
            let snapshot = udpRuntime.handleInboundClientData(chanID: frame.chanID, body: frame.body, counter: frame.counter)
            if let connection = udpClientConnections[frame.chanID] {
                for packet in snapshot.sentPackets {
                    sendOnUDPConnection(connection, payload: packet, chanID: frame.chanID)
                    recordInbound(proto: "udp", chanID: frame.chanID, bytes: packet.count)
                }
            }
        case .dataFrag:
            let snapshot = udpRuntime.handleInboundClientFragment(chanID: frame.chanID, payload: frame.body, counter: frame.counter)
            if let connection = udpClientConnections[frame.chanID] {
                for packet in snapshot.sentPackets {
                    sendOnUDPConnection(connection, payload: packet, chanID: frame.chanID)
                    recordInbound(proto: "udp", chanID: frame.chanID, bytes: packet.count)
                }
            }
        case .close:
            let snapshot = udpRuntime.handleInboundClientClose(chanID: frame.chanID, counter: frame.counter)
            if snapshot.closed {
                closeUDPClientConnection(chanID: frame.chanID)
            }
        default:
            break
        }
    }

    private func handleInboundUDPClientOpen(chanID: Int, payload: Data, counter: Int) {
        guard let parsed = ObstacleBridgeChannelMuxCodec.parseOpenPayload(payload) else {
            return
        }
        let snapshot = udpRuntime.handleInboundClientOpen(chanID: chanID, payload: payload, counter: counter)
        guard snapshot.accepted else {
            return
        }
        udpConnectionStates[chanID] = ObstacleBridgeOverlayConnectionSupport.makeState(
            proto: "udp",
            role: "client",
            chanID: chanID,
            spec: parsed.spec,
            serviceName: serviceName(parsed.spec),
            state: snapshot.connected ? "connected" : "connecting",
            localHost: nil,
            localPort: nil
        )
        if snapshot.connectRequested {
            startOutboundUDPConnection(chanID: chanID, spec: parsed.spec)
        }
    }

    private func startOutboundUDPConnection(chanID: Int, spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) {
        guard udpClientConnections[chanID] == nil else {
            return
        }
        let driver = ObstacleBridgeUDPClientConnectionDriver(
            chanID: chanID,
            spec: spec,
            queue: queue,
            runtime: udpRuntime,
            startedProvider: { [weak self] in self?.started ?? false },
            registerConnection: { [weak self] connection in
                self?.udpClientConnections[chanID] = connection
                self?.udpClientSenders[chanID] = ObstacleBridgeBoundedConnectionDataSender(connection: connection)
            },
            updateConnected: { [weak self] localHost, localPort in
                guard let self else { return }
                ObstacleBridgeOverlayConnectionSupport.updateConnectedState(
                    states: &self.udpConnectionStates,
                    proto: "udp",
                    chanID: chanID,
                    localHost: localHost,
                    localPort: localPort
                )
            },
            sendOnUDPConnection: { [weak self] connection, payload, chanID in
                self?.sendOnUDPConnection(connection, payload: payload, chanID: chanID)
            },
            sendMuxFrames: { [weak self] frames in
                self?.sendMuxFrames(frames)
            },
            recordInbound: { [weak self] bytes in
                self?.recordInbound(proto: "udp", chanID: chanID, bytes: bytes)
            },
            recordOutbound: { [weak self] bytes in
                self?.recordOutbound(proto: "udp", chanID: chanID, bytes: bytes)
            },
            eventSink: { [weak self] event, fields in
                self?.eventSink?(event, fields)
            },
            failureEvent: "udp_overlay_udp_client_failed",
            handleClosed: { [weak self] in
                self?.closeUDPClientConnection(chanID: chanID)
            }
        )
        udpClientDrivers[chanID] = driver
        driver.start()
    }

    private func closeUDPClientConnection(chanID: Int) {
        let driver = udpClientDrivers.removeValue(forKey: chanID)
        driver?.stop()
        let connection = udpClientConnections.removeValue(forKey: chanID)
        udpClientSenders.removeValue(forKey: chanID)?.stop()
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        udpConnectionStates.removeValue(forKey: chanID)
    }

    private func handleUDPServerConnectionState(_ state: NWConnection.State) {
        if case .failed(let error) = state {
            eventSink?("udp_overlay_udp_server_connection_failed", ["error": error.localizedDescription])
        }
    }

    private func sendMuxFrames(_ muxFrames: [Data]) {
        for frame in muxFrames {
            _ = pendingOutboundMuxFrames.append(frame)
        }
        scheduleOutboundMuxFrameDrain()
    }

    private func discardPendingOutboundMuxFrames() {
        pendingOutboundMuxFrames.removeAll()
    }

    private func scheduleOutboundMuxFrameDrain() {
        guard !outboundMuxFrameDrainScheduled, !pendingOutboundMuxFrames.isEmpty else { return }
        outboundMuxFrameDrainScheduled = true
        queue.async { [weak self] in
            guard let self else { return }
            self.outboundMuxFrameDrainScheduled = false
            guard let muxFrame = self.pendingOutboundMuxFrames.popFirst() else { return }
            if let adapter = self.overlayLayerTransportAdapter {
                do {
                    let snapshot = try adapter.handleOutboundPayload(muxFrame)
                    for secureFrame in snapshot.emittedFrames {
                        self.overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                        self.sendOverlayTransportPayload(secureFrame)
                    }
                    self.secureLinkPayloadQueuedMax = max(self.secureLinkPayloadQueuedMax, snapshot.queuedPayloads)
                    if snapshot.queuedPayloads > 0 { self.scheduleSecureLinkPayloadDrain() }
                } catch {
                    self.eventSink?("udp_overlay_overlay_layer_send_failed", ["error": error.localizedDescription, "packet_bytes": muxFrame.count])
                }
            } else {
                self.sendOverlayTransportPayload(muxFrame)
            }
            self.scheduleOutboundMuxFrameDrain()
        }
    }

    private func scheduleSecureLinkPayloadDrain() {
        guard !secureLinkPayloadDrainScheduled else { return }
        secureLinkPayloadDrainScheduled = true
        queue.async { [weak self] in
            guard let self else { return }
            self.secureLinkPayloadDrainScheduled = false
            guard let adapter = self.overlayLayerTransportAdapter else { return }
            do {
                let snapshot = try adapter.drainOnePendingSecureLinkPayload()
                for frame in snapshot.emittedFrames {
                    self.overlayRuntime.recordSecureLinkBoundaryFrame(direction: "from_securelink")
                    self.sendOverlayTransportPayload(frame)
                }
                self.secureLinkPayloadQueuedMax = max(self.secureLinkPayloadQueuedMax, snapshot.queuedPayloads)
                if snapshot.queuedPayloads > 0 { self.scheduleSecureLinkPayloadDrain() }
            } catch {
                self.eventSink?("udp_overlay_secure_link_pending_payload_failed", ["error": error.localizedDescription])
            }
        }
    }

    private func sendOverlayTransportPayload(_ payload: Data) {
        do {
            try overlayRuntime.enqueueApplicationPayload(payload, nowNS: monotonicNowNS())
            scheduleBatchFlush()
        } catch {
            eventSink?("udp_overlay_send_payload_failed", ["error": error.localizedDescription, "packet_bytes": payload.count])
        }
    }

    private func scheduleBatchFlush() {
        guard !batchFlushScheduled else { return }
        batchFlushScheduled = true
        queue.async { [weak self] in
            guard let self else { return }
            self.batchFlushScheduled = false
            do {
                let nowNS = self.monotonicNowNS()
                let snapshot = try self.overlayRuntime.flushSendQueue(
                    nowNS: nowNS,
                    echoNS: self.currentEchoNS(nowNS)
                )
                self.sendDatagramsYielding(snapshot.frames)
            } catch {
                self.eventSink?("udp_overlay_send_payload_failed", ["error": error.localizedDescription])
            }
        }
    }

    private func sendDatagram(_ packet: Data) {
        // Once one datagram waits for socket capacity, preserve FIFO order for
        // later CONTROL, rekey, and application frames instead of letting a
        // newer frame overtake it.
        guard pendingOutboundDatagrams.isEmpty else {
            enqueueDeferredDatagram(packet, reason: "prior_would_block")
            return
        }
        guard !trySendDatagram(packet) else { return }
        enqueueDeferredDatagram(packet, reason: "would_block")
    }

    private func drainPendingOutboundDatagrams() {
        while let packet = pendingOutboundDatagrams.snapshot().first {
            guard trySendDatagram(packet) else { return }
            _ = pendingOutboundDatagrams.popFirst()
        }
    }

    /// Returns false only for recoverable local socket pressure. Core retains
    /// the myUDP record while this owner preserves its emitted datagram FIFO.
    private func trySendDatagram(_ packet: Data) -> Bool {
        ObstacleBridgeRuntimeMetrics.shared.measure(.appleTransportEgress) {
            guard started, socketFD >= 0, let peerAddress = currentPeerAddress else {
                return true
            }
            return packet.withUnsafeBytes { rawBuffer in
                guard let base = rawBuffer.baseAddress else { return true }
                return peerAddress.storage.withUnsafeBytes { peerBuffer in
                    guard let peerBase = peerBuffer.baseAddress else { return true }
                    let sockaddrPtr = peerBase.assumingMemoryBound(to: sockaddr.self)
                    let sent = Darwin.sendto(socketFD, base, rawBuffer.count, 0, sockaddrPtr, peerAddress.length)
                    if sent == rawBuffer.count {
                        return true
                    }
                    let err = errno
                    if sent < 0 && (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS) {
                        eventSink?("udp_overlay_send_deferred", [
                            "errno": err,
                            "packet_bytes": rawBuffer.count,
                            "pending_datagram_count": pendingOutboundDatagrams.count,
                        ])
                        return false
                    }
                    eventSink?("udp_overlay_send_failed", ["errno": err, "packet_bytes": rawBuffer.count])
                    handleImmediatePeerFallback(sendErrno: err)
                    return true
                }
            }
        }
    }

    private func enqueueDeferredDatagram(_ packet: Data, reason: String) {
        guard pendingOutboundDatagrams.append(packet) else {
            eventSink?("udp_overlay_send_deferred_drop", [
                "reason": reason,
                "packet_bytes": packet.count,
                "pending_datagram_count": pendingOutboundDatagrams.count,
                "pending_datagram_limit": pendingOutboundDatagrams.limits.maximumItems,
            ])
            return
        }
        eventSink?("udp_overlay_send_deferred_queued", [
            "reason": reason,
            "packet_bytes": packet.count,
            "pending_datagram_count": pendingOutboundDatagrams.count,
        ])
    }

    // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_overlay_e2e_myudp_secure_link_compress_tcp_recovers_from_postconnect_missed_list_pressure
    /// Keep a loss-recovery burst from monopolizing the serialized socket
    /// queue.  myUDP can legitimately produce hundreds of retransmission
    /// datagrams after a missed-list report.  Sending all of them in one
    /// queue turn delays the read source that carries the peer's CONTROL
    /// acknowledgements, turning transient loss into a TCP service timeout.
    ///
    /// The Core has already retained these datagrams' plaintext records for
    /// reliable recovery; this only provides the same bounded, cooperative
    /// egress scheduling used by the Python transport owner.
    private func sendDatagramsYielding(_ packets: [Data], start: Int = 0) {
        guard start < packets.count else { return }
        let end = min(start + 32, packets.count)
        for index in start..<end {
            sendDatagram(packets[index])
        }
        guard end < packets.count else { return }
        queue.async { [weak self] in
            self?.sendDatagramsYielding(packets, start: end)
        }
    }

    private func handleImmediatePeerFallback(sendErrno: Int32) {
        guard started, peerCandidates.count > 1 else {
            return
        }
        switch sendErrno {
        case ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL, EAFNOSUPPORT, EPROTOTYPE, EINVAL:
            if let overlayLayerTransportAdapter {
                // An explicit route/address error proves this candidate cannot
                // work. Core will advance to the next resolved candidate
                // before any broader restart policy is considered.
                overlayLayerTransportAdapter.handleTransportDisconnected()
            } else {
                rotateToNextPeerCandidate(nowNS: monotonicNowNS(), reason: "send_error")
            }
        default:
            break
        }
    }

    private func rotateToNextPeerCandidate(nowNS: UInt64, reason: String) {
        guard !peerCandidates.isEmpty else {
            return
        }
        let previousPeer = currentPeerAddress
        peerCandidateIndex = (peerCandidateIndex + 1) % peerCandidates.count
        currentPeerAddress = peerCandidates[peerCandidateIndex]
        if previousPeer?.host != currentPeerAddress?.host || previousPeer?.port != currentPeerAddress?.port || previousPeer?.family != currentPeerAddress?.family {
            udpPeerEndpointChangeTotal &+= 1
        }
        currentPeerSelectedAtNS = nowNS
        lastInboundDatagramNS = 0
        guard rebuildSocketForPeerRotation() else {
            return
        }
        resetOverlayTransportEpoch(reason: "peer_candidate_rotated")
        eventSink?("udp_overlay_peer_candidate_rotated", [
            "reason": reason,
            "candidate_index": peerCandidateIndex,
            "peer_host": currentPeerHostValue(),
            "peer_port": currentPeerPortValue(),
            "peer_family": currentPeerFamilyValue(),
        ])
        sendInitialIdleProbe()
    }

    private func sendOnUDPConnection(_ connection: NWConnection, payload: Data, chanID: Int) {
        guard let sender = udpClientSenders[chanID], sender.submit(payload, completion: { [weak self] error in
            guard let self, let error else { return }
            self.queue.async {
                self.eventSink?("udp_overlay_udp_client_write_failed", ["chan_id": chanID, "error": error.localizedDescription])
            }
        }) else {
            eventSink?("udp_overlay_udp_client_write_queue_dropped", ["chan_id": chanID, "bytes": payload.count])
            return
        }
    }

    private func cancelConnection(_ connection: NWConnection) {
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    private func serviceName(_ spec: ObstacleBridgeChannelMuxCodec.ServiceSpec) -> String {
        ObstacleBridgeOverlayChannelCore.serviceName(spec, serviceNameByID: serviceNameByID)
    }

    private func recordInbound(proto: String, chanID: Int, bytes: Int) {
        switch proto {
        case "tcp":
            ObstacleBridgeOverlayChannelCore.recordTraffic(
                proto: proto,
                chanID: chanID,
                bytes: bytes,
                direction: "inbound",
                tcpConnectionStates: &tcpConnectionStates,
                udpConnectionStates: &udpConnectionStates
            )
        case "udp":
            ObstacleBridgeOverlayChannelCore.recordTraffic(
                proto: proto,
                chanID: chanID,
                bytes: bytes,
                direction: "inbound",
                tcpConnectionStates: &tcpConnectionStates,
                udpConnectionStates: &udpConnectionStates
            )
        case "tun":
            tunStats["rx_msgs", default: 0] += 1
            tunStats["rx_bytes", default: 0] += bytes
        default:
            break
        }
    }

    private func recordOutbound(proto: String, chanID: Int, bytes: Int) {
        switch proto {
        case "tcp":
            ObstacleBridgeOverlayChannelCore.recordTraffic(
                proto: proto,
                chanID: chanID,
                bytes: bytes,
                direction: "outbound",
                tcpConnectionStates: &tcpConnectionStates,
                udpConnectionStates: &udpConnectionStates
            )
        case "udp":
            ObstacleBridgeOverlayChannelCore.recordTraffic(
                proto: proto,
                chanID: chanID,
                bytes: bytes,
                direction: "outbound",
                tcpConnectionStates: &tcpConnectionStates,
                udpConnectionStates: &udpConnectionStates
            )
        case "tun":
            tunStats["tx_msgs", default: 0] += 1
            tunStats["tx_bytes", default: 0] += bytes
        default:
            break
        }
    }

    private func handleTCPTransportEvent(_ event: ObstacleBridgeChannelMuxTCPTransportOwner.TransportEvent) {
        ObstacleBridgeOverlayChannelCore.handleTCPTransportEvent(
            event,
            tcpConnectionStates: &tcpConnectionStates,
            serviceNameByID: serviceNameByID
        )
    }

    private func currentEchoNS(_ nowNS: UInt64) -> UInt64 {
        ObstacleBridgeMyUDPEchoPolicy.echoedNanoseconds(
            nowNanoseconds: nowNS,
            lastReceivedTransmitNanoseconds: overlayRuntime.lastRxTxNS,
            lastReceivedWallNanoseconds: overlayRuntime.lastRxWallNS
        )
    }

    private func monotonicNowNS() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds
    }

    private static func makeBoundSocket(
        bindHost: String,
        bindPort: Int,
        peerHost: String?,
        peerPort: Int?,
        peerResolveFamily: String
    ) throws -> (socketFD: Int32, socketFamily: Int32, peerCandidates: [ResolvedAddress], peerAddress: ResolvedAddress?) {
        let resolveMode = ObstacleBridgePeerAddressResolver.ResolveMode(rawValue: peerResolveFamily)
        let resolvedPeers: [ResolvedAddress]
        if let peerHost,
           !peerHost.isEmpty,
           let peerPort,
           peerPort > 0 {
            let resolved = try ObstacleBridgePeerAddressResolver.resolvePeerAddresses(
                host: peerHost,
                port: peerPort,
                resolveFamily: peerResolveFamily,
                bindHost: bindHost,
                errorDomain: "ObstacleBridge.UdpOverlayTransportOwner"
            )
            // OBSTACLEBRIDGE-CONCURRENCY: serial; test=test_udp_overlay_peer_rotation_rebuilds_the_native_socket
            resolvedPeers = ObstacleBridgePeerAddressResolver.candidatesUsableOnCurrentNetwork(
                resolved,
                resolveFamily: peerResolveFamily
            )
        } else {
            resolvedPeers = []
        }
        let bindFamily: Int32
        if let explicitBindFamily = ObstacleBridgePeerAddressResolver.bindFamilyConstraint(bindHost) {
            bindFamily = explicitBindFamily
        } else if let resolvedPeer = resolvedPeers.first {
            bindFamily = resolvedPeer.family
        } else {
            bindFamily = bindHost.contains(":") ? AF_INET6 : AF_INET
        }
        let resolvedBindHost: String
        if bindFamily == AF_INET6 && bindHost == "0.0.0.0" {
            resolvedBindHost = "::"
        } else {
            resolvedBindHost = bindHost
        }
        let bindAddr = try ObstacleBridgePeerAddressResolver.resolveAddress(
            host: resolvedBindHost,
            port: bindPort,
            passive: true,
            family: bindFamily,
            errorDomain: "ObstacleBridge.UdpOverlayTransportOwner"
        )
        let sock = socket(bindAddr.family, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else {
            throw NSError(domain: "ObstacleBridge.UdpOverlayTransportOwner", code: 41, userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
        }
        let flags = fcntl(sock, F_GETFL, 0)
        _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
        if bindAddr.family == AF_INET6 {
            var dualStackOff: Int32 = 0
            _ = withUnsafePointer(to: &dualStackOff) { ptr in
                setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, ptr, socklen_t(MemoryLayout<Int32>.size))
            }
        }
        var noSigPipe: Int32 = 1
        _ = withUnsafePointer(to: &noSigPipe) { ptr in
            setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, ptr, socklen_t(MemoryLayout<Int32>.size))
        }
        let bindResult = bindAddr.storage.withUnsafeBytes { rawBuffer -> Int32 in
            let sockaddrPtr = rawBuffer.baseAddress!.assumingMemoryBound(to: sockaddr.self)
            return Darwin.bind(sock, sockaddrPtr, bindAddr.length)
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(sock)
            throw NSError(domain: "ObstacleBridge.UdpOverlayTransportOwner", code: 42, userInfo: [NSLocalizedDescriptionKey: "bind() failed errno=\(err)"])
        }
        var normalizedPeers: [ResolvedAddress] = []
        for candidate in resolvedPeers {
            let normalized = try ObstacleBridgePeerAddressResolver.normalizePeerCandidate(
                candidate,
                socketFamily: bindFamily,
                resolveMode: resolveMode,
                errorDomain: "ObstacleBridge.UdpOverlayTransportOwner"
            )
            if !normalizedPeers.contains(where: {
                $0.family == normalized.family && $0.host == normalized.host && $0.port == normalized.port
            }) {
                normalizedPeers.append(normalized)
            }
        }
        return (sock, bindFamily, normalizedPeers, normalizedPeers.first)
    }

    private static func resolvedAddress(from storage: sockaddr_storage, length: socklen_t) -> ResolvedAddress? {
        ObstacleBridgePeerAddressResolver.resolvedAddress(from: storage, length: length)
    }
}
