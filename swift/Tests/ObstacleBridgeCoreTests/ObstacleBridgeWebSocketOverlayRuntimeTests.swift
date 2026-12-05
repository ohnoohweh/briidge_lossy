import Foundation
import Testing
@testable import ObstacleBridgeCore

struct ObstacleBridgeWebSocketOverlayRuntimeTests {
    @Test func overlayLayerReadinessRequiresEveryConfiguredLayer() {
        #expect(!ObstacleBridgeOverlayLayerTransportAdapter.applicationReady(
            transportConnected: true,
            secureLinkRequired: true,
            secureLinkAuthenticated: false,
            compressionHealthy: true
        ))
        #expect(ObstacleBridgeOverlayLayerTransportAdapter.applicationReady(
            transportConnected: true,
            secureLinkRequired: true,
            secureLinkAuthenticated: true,
            compressionHealthy: true
        ))
    }

    @Test func secureLinkAdapterHonorsInjectedHandshakeMaterial() throws {
        let client = ObstacleBridgeSecureLinkPskTransportAdapter(clientPSK: "adapter-psk")
        let server = ObstacleBridgeSecureLinkPskRuntime(clientMode: false, psk: "adapter-psk")
        let nonce = Data(repeating: 7, count: 32)

        let hello = try client.handleTransportConnected(sessionID: 91, clientNonce: nonce)
        #expect(hello.emittedFrames.count == 1)
        let serverHello = server.handleInboundFrame(hello.emittedFrames[0])
        let proof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let acknowledgement = server.handleInboundFrame(proof.emittedFrames[0])
        _ = client.handleInboundFrame(acknowledgement.emittedFrames[0])

        #expect(client.protocolState?.authenticated == true)
        #expect(client.protocolState?.sessionID == 91)
    }

    @Test func secureLinkDiagnosticsClassifyRekeyAndTransportFailure() throws {
        var events: [(ObstacleBridgeRuntimeDiagnosticLevel, String)] = []
        let client = ObstacleBridgeSecureLinkPskTransportAdapter(clientPSK: "adapter-psk") { level, event, _ in
            events.append((level, event))
        }
        let server = ObstacleBridgeSecureLinkPskRuntime(clientMode: false, psk: "adapter-psk")
        let hello = try client.handleTransportConnected(sessionID: 94, clientNonce: Data(repeating: 4, count: 32))
        let serverHello = server.handleInboundFrame(hello.emittedFrames[0])
        let proof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let acknowledgement = server.handleInboundFrame(proof.emittedFrames[0])
        _ = client.handleInboundFrame(acknowledgement.emittedFrames[0])

        let rekey = try client.requestSecureLinkRekey(sessionID: 95, clientNonce: Data(repeating: 5, count: 32))
        let reply = server.handleInboundFrame(rekey.emittedFrames[0])
        let commit = client.handleInboundFrame(reply.emittedFrames[0])
        let done = server.handleInboundFrame(commit.emittedFrames[0])
        _ = client.handleInboundFrame(done.emittedFrames[0])
        client.handleTransportDisconnected()

        #expect(events.contains { $0.0 == .info && $0.1 == "secure_link_rekey_started" })
        #expect(events.contains { $0.0 == .info && $0.1 == "secure_link_rekey_completed" })
        #expect(events.contains { $0.0 == .debug && $0.1 == "secure_link_frame_received" })
        #expect(events.contains { $0.0 == .warning && $0.1 == "secure_link_transport_disconnected" })
    }

    @Test func secureLinkDiagnosticLevelFilterSkipsPerFrameDebugRecords() throws {
        var events: [(ObstacleBridgeRuntimeDiagnosticLevel, String)] = []
        let client = ObstacleBridgeSecureLinkPskTransportAdapter(
            runtime: .init(clientMode: true, psk: "adapter-psk"),
            diagnosticSink: { level, event, _ in events.append((level, event)) },
            diagnosticEnabled: { $0 == .warning }
        )
        let server = ObstacleBridgeSecureLinkPskRuntime(clientMode: false, psk: "adapter-psk")
        let hello = try client.handleTransportConnected(sessionID: 97, clientNonce: Data(repeating: 6, count: 32))
        let serverHello = server.handleInboundFrame(hello.emittedFrames[0])
        let proof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let acknowledgement = server.handleInboundFrame(proof.emittedFrames[0])
        _ = client.handleInboundFrame(acknowledgement.emittedFrames[0])
        client.handleTransportDisconnected()

        #expect(!events.contains { $0.0 == .debug && $0.1 == "secure_link_frame_received" })
        #expect(events.contains { $0.0 == .warning && $0.1 == "secure_link_transport_disconnected" })
    }

    @Test func secureLinkTimeThresholdProducesAnAutomaticRekeyFrame() throws {
        var now: TimeInterval = 0
        let client = ObstacleBridgeSecureLinkPskTransportAdapter(
            runtime: .init(clientMode: true, psk: "adapter-psk", rekeyAfterSeconds: 60, timeProvider: { now }),
            timeProvider: { now }
        )
        let server = ObstacleBridgeSecureLinkPskRuntime(clientMode: false, psk: "adapter-psk", timeProvider: { now })
        let hello = try client.handleTransportConnected(sessionID: 96, clientNonce: Data(repeating: 6, count: 32))
        let serverHello = server.handleInboundFrame(hello.emittedFrames[0])
        let proof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let acknowledgement = server.handleInboundFrame(proof.emittedFrames[0])
        _ = client.handleInboundFrame(acknowledgement.emittedFrames[0])

        now = 60
        let due = try client.pollDueFrames()
        #expect(due.emittedFrames.count == 1)
        #expect(ObstacleBridgeSecureLinkPskCodec.parseFrame(due.emittedFrames[0])?.slType == 5)
    }

    @Test func clientLayerAdapterRequestsAndProjectsObservedPublicEndpoint() throws {
        let client = ObstacleBridgeOverlayLayerTransportAdapter(clientPSK: "adapter-psk")
        let started = try client.handleTransportConnected(
            sessionID: 93,
            clientNonce: Data(repeating: 9, count: 32)
        )
        #expect(started.emittedFrames.count == 1)
        let server = ObstacleBridgeOverlayLayerTransportAdapter(
            secureLinkAdapter: .init(
                runtime: .init(clientMode: false, psk: "adapter-psk")
            ),
            peerAddressRuntime: .init(clientMode: false)
        )
        let serverHello = server.handleInboundFrame(started.emittedFrames[0])
        let clientProof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let serverAcknowledgement = server.handleInboundFrame(clientProof.emittedFrames[0])
        let authenticated = client.handleInboundFrame(serverAcknowledgement.emittedFrames[0])
        let request = try #require(authenticated.emittedFrames.first)
        #expect(ObstacleBridgeSecureLinkPskCodec.parseFrame(request)?.slType == 4)

        let reply = server.handleInboundFrame(
            request,
            observedPeerHost: "2001:db8::47",
            observedPeerPort: 44321
        )
        #expect(!reply.emittedFrames.isEmpty)
        for frame in reply.emittedFrames {
            _ = client.handleInboundFrame(frame)
        }

        #expect(client.observedPublicIPSnapshot() == "2001:db8::47")
        #expect(client.observedPublicPortSnapshot() == 44321)

        // A later lower-transport observation uses the same shared Core
        // transition, but must not replay the unconfirmed delivery-fence
        // probe for this SecureLink session.
        let repeatedTransportTurn = try client.handleTransportConnected()
        #expect(repeatedTransportTurn.emittedFrames.isEmpty)
    }

    @Test func secureLinkBacklogDrainsOneFIFOMessagePerTurn() throws {
        let client = ObstacleBridgeSecureLinkPskTransportAdapter(clientPSK: "adapter-psk")
        let server = ObstacleBridgeSecureLinkPskRuntime(clientMode: false, psk: "adapter-psk")

        let hello = try client.handleTransportConnected(sessionID: 92, clientNonce: Data(repeating: 8, count: 32))
        let queued = try client.handleOutboundPayload(Data("first".utf8))
        #expect(queued.emittedFrames.isEmpty)
        #expect(queued.queuedPayloads == 1)
        let serverHello = server.handleInboundFrame(hello.emittedFrames[0])
        let proof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let acknowledgement = server.handleInboundFrame(proof.emittedFrames[0])
        _ = client.handleInboundFrame(acknowledgement.emittedFrames[0])

        let firstTurn = try client.drainOnePendingPayload()
        #expect(firstTurn.emittedFrames.count == 1)
        #expect(firstTurn.queuedPayloads == 0)
        #expect(server.handleInboundFrame(firstTurn.emittedFrames[0]).deliveredPayloads == [Data("first".utf8)])
    }

    @Test func secureLinkBacklogWaitsForRekeyDoneBeforeDraining() throws {
        let client = ObstacleBridgeSecureLinkPskTransportAdapter(clientPSK: "adapter-psk")
        let server = ObstacleBridgeSecureLinkPskRuntime(clientMode: false, psk: "adapter-psk")
        let hello = try client.handleTransportConnected(sessionID: 97, clientNonce: Data(repeating: 7, count: 32))
        let serverHello = server.handleInboundFrame(hello.emittedFrames[0])
        let proof = client.handleInboundFrame(serverHello.emittedFrames[0])
        let acknowledgement = server.handleInboundFrame(proof.emittedFrames[0])
        _ = client.handleInboundFrame(acknowledgement.emittedFrames[0])

        let rekey = try client.requestSecureLinkRekey(sessionID: 98, clientNonce: Data(repeating: 8, count: 32))
        let reply = server.handleInboundFrame(rekey.emittedFrames[0])
        let commit = client.handleInboundFrame(reply.emittedFrames[0])
        #expect(client.protocolState?.applicationSendingBlocked == true)

        let queued = try client.handleOutboundPayload(Data("during-rekey".utf8))
        #expect(queued.emittedFrames.isEmpty)
        #expect(queued.queuedPayloads == 1)
        let blockedDrain = try client.drainOnePendingPayload()
        #expect(blockedDrain.emittedFrames.isEmpty)
        #expect(blockedDrain.queuedPayloads == 1)

        let done = server.handleInboundFrame(commit.emittedFrames[0])
        _ = client.handleInboundFrame(done.emittedFrames[0])
        #expect(client.protocolState?.applicationSendingBlocked == false)
        let resumedDrain = try client.drainOnePendingPayload()
        #expect(resumedDrain.queuedPayloads == 0)
        #expect(server.handleInboundFrame(resumedDrain.emittedFrames[0]).deliveredPayloads == [Data("during-rekey".utf8)])
    }

    @Test func nativeServiceSpecRetainsPortableScalarConfiguration() {
        let spec = ObstacleBridgeNativeServiceSpec(
            svcID: 7,
            name: "dns",
            listenProtocol: "udp",
            listenBind: "127.0.0.1",
            listenPort: 53,
            targetProtocol: "udp",
            targetHost: "1.1.1.1",
            targetPort: 53
        )

        #expect(spec.svcID == 7)
        #expect(spec.listenProtocol == "udp")
        #expect(spec.targetHost == "1.1.1.1")
    }

    @Test func udpPeerRuntimeEmitsAndDeliversPortableRecordEffects() throws {
        let sender = ObstacleBridgeUdpOverlayPeerRuntime()
        try sender.enqueueApplicationPayload(Data("udp-core".utf8), nowNS: 10)
        let outbound = try sender.flushSendQueue(nowNS: 10)
        #expect(outbound.frames.count == 1)

        let receiver = ObstacleBridgeUdpOverlayPeerRuntime()
        let inbound = try receiver.receiveWire(outbound.frames[0], nowNS: 20)
        #expect(inbound.deliveredPayloads == [Data("udp-core".utf8)])
        #expect((receiver.protocolStatsSnapshot()["last_rx_wall_ns"] as? UInt64 ?? 0) > 0)
    }

    @Test func quicRuntimeProducesThePortableApplicationEnvelope() throws {
        let runtime = ObstacleBridgeQuicOverlayRuntime()
        let effect = runtime.sendApp(
            payload: Data("quic-core".utf8),
            writerPresent: true,
            peerConfigured: true
        )

        #expect(effect.writtenBuffers.count == 1)
        #expect(try ObstacleBridgeOverlayEnvelope.decodeTCP(effect.writtenBuffers[0]) == .application(Data("quic-core".utf8)))
    }

    @Test func streamEarlyBuffersBoundAndReleaseOnConnection() {
        let quic = ObstacleBridgeQuicOverlayRuntime(earlyMax: 12)
        _ = quic.sendApp(payload: Data("first".utf8), writerPresent: false, peerConfigured: true)
        let quicBuffered = quic.sendApp(payload: Data("second".utf8), writerPresent: false, peerConfigured: true)
        #expect(quicBuffered.earlyBufBytes <= 12)
        #expect(!quic.connectionOpened(host: "127.0.0.1", port: 443, socketPresent: true).isEmpty)

        let tcp = ObstacleBridgeTcpOverlayRuntime(earlyMax: 12)
        _ = tcp.sendApp(payload: Data("first".utf8), writerPresent: false, peerConfigured: true)
        let tcpBuffered = tcp.sendApp(payload: Data("second".utf8), writerPresent: false, peerConfigured: true)
        #expect(tcpBuffered.earlyBufBytes <= 12)
        #expect(!tcp.connectionOpened(host: "127.0.0.1", port: 443, socketPresent: true).isEmpty)
    }

    @Test func proxyConnectRequestPreservesIPv6AuthorityAndAuthorization() throws {
        let runtime = try ObstacleBridgeWebSocketOverlayRuntime(payloadMode: "binary")

        #expect(runtime.buildProxyConnectRequest(
            targetHost: "2001:db8::1",
            targetPort: 443,
            authHeader: "Basic dXNlcjpwYXNz"
        ) == "CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"
            + "Host: [2001:db8::1]:443\r\n"
            + "Connection: keep-alive\r\n"
            + "Proxy-Connection: keep-alive\r\n"
            + "User-Agent: ObstacleBridge-ws-proxy/1.0\r\n"
            + "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n")
    }

    @Test func webSocketConnectPlanAdvertisesConfiguredMaximumMessageSize() throws {
        let runtime = try ObstacleBridgeWebSocketOverlayRuntime(payloadMode: "semi-text-shape", wsMaxSize: 123)
        let plan = runtime.buildConnectPlan(
            host: "192.0.2.44",
            port: 8080,
            peerNameHost: nil,
            peerNamePort: nil,
            useTLS: false,
            wsPath: "/",
            wsSubprotocol: nil,
            proxyActive: false
        )

        #expect(plan.upgradeHeaders["X-ObstacleBridge-WS-Max-Size"] == "123")
        #expect(plan.upgradeHeaders["X-ObstacleBridge-WS-Payload-Mode"] == "semi-text-shape")
    }
}
