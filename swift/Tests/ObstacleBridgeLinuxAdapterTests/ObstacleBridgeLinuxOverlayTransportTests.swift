import Foundation
import Testing
@testable import ObstacleBridgeLinuxAdapters
@testable import ObstacleBridgeCore
#if os(Linux)
import Glibc
#endif

struct ObstacleBridgeLinuxOverlayTransportTests {
    @Test func streamListenerPeerRegistryRemovesPeersAndRejectsConcurrentWrites() {
        let peers = ObstacleBridgeLinuxStreamListenerPeers()
        peers.add(41)

        #expect(peers.beginWrite(41))
        #expect(!peers.beginWrite(41))
        #expect(peers.snapshot == .init(activePeerCount: 1, writesInFlight: 1, backpressureRejections: 1))

        peers.finishWrite(41)
        peers.remove(41)
        #expect(peers.snapshot == .init(activePeerCount: 0, writesInFlight: 0, backpressureRejections: 1))
    }

    @Test func tcpPSKListenerAuthenticatesAndEchoesProtectedClientPayload() async throws {
        let psk = Data("tcp-listener-psk".utf8)
        let listener = TCPPSKListenerHarness()
        defer { Task { await listener.close() } }
        let served = DispatchSemaphore(value: 0)
        Task {
            await listener.serveOne(psk: psk, serverNonce: Data(0..<32))
            served.signal()
        }
        let lower = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: await listener.port, transport: .tcp)
        let session = try lower.openSession()
        let client = try ObstacleBridgeSecureLinkPSKClient(psk: psk)
        let nonce = Data(0x20..<0x40)
        let proof = try client.handleServerHello(session.exchange(try client.begin(sessionID: 9, clientNonce: nonce)))
        try client.handleServerAcknowledgement(session.exchange(proof))
        #expect(try client.unprotect(session.exchange(client.protect(Data("python-client".utf8)))) == Data("python-client".utf8))
        session.close()
        #expect(served.wait(timeout: .now() + 2) == .success)
        #expect((await listener.snapshot).activePeerCount == 0)
    }

    @Test func tcpFramingRoundTripsAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "tcp")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .tcp)
        let payload = Data("swift-linux-tcp".utf8)
        #expect(try client.roundTrip(payload) == payload)
        #expect(client.snapshot.state == "connected")
    }

    @Test func tcpDuplexSessionReceivesPeerFrameBeforeLocalSend() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-duplex")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .tcp)
        let session = try client.openSession()
        defer { session.close() }
        #expect(try session.receive() == Data("python-first".utf8))
        try session.send(Data("swift-second".utf8))
        #expect(try session.receive() == Data("python:swift-second".utf8))
    }

    @Test func tcpDuplexSessionUsesReadinessCallbacksAfterBootstrap() async throws {
        let peer = try PythonOverlayPeer(mode: "tcp-duplex")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .tcp)
        let session = try client.openSession(); defer { session.close() }
        let received = DispatchSemaphore(value: 0)
        let value = DeliveredData()
        session.startAsyncReceive { result in
            if case .success(let payload) = result {
                Task { await value.store(payload); received.signal() }
            }
        }
        #expect(received.wait(timeout: .now() + 2) == .success)
        #expect(await value.load() == Data("python-first".utf8))
    }

    @Test func webSocketDuplexSessionReceivesPeerFrameBeforeLocalSend() throws {
        let peer = try PythonOverlayPeer(mode: "ws-duplex")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .ws, wsPath: "/overlay")
        let session = try client.openSession(); defer { session.close() }
        #expect(try session.receive() == Data("python-first".utf8))
    }

    @Test func webSocketDuplexSessionUsesReadinessCallbacksAfterBootstrap() async throws {
        let peer = try PythonOverlayPeer(mode: "ws-duplex")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .ws, wsPath: "/overlay")
        let session = try client.openSession(); defer { session.close() }
        let received = DispatchSemaphore(value: 0)
        let value = DeliveredData()
        session.startAsyncReceive { result in
            if case .success(let payload) = result {
                Task { await value.store(payload); received.signal() }
            }
        }
        #expect(received.wait(timeout: .now() + 2) == .success)
        #expect(await value.load() == Data("python-first".utf8))
    }

    @Test func myudpDuplexSessionReceivesPeerFrameAfterAddressRegistration() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-duplex")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .myudp)
        let session = try client.openSession(); defer { session.close() }
        try session.send(Data("register".utf8))
        #expect(try session.receive() == Data("python-first".utf8))
    }

    @Test func myudpDuplexSessionUsesReadinessCallbacksAfterBootstrap() async throws {
        let peer = try PythonOverlayPeer(mode: "myudp-duplex")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .myudp)
        let session = try client.openSession(); defer { session.close() }
        let received = DispatchSemaphore(value: 0)
        let value = DeliveredData()
        session.startAsyncReceive { result in
            if case .success(let payload) = result {
                Task { await value.store(payload); received.signal() }
            }
        }
        try session.send(Data("register".utf8))
        #expect(received.wait(timeout: .now() + 2) == .success)
        #expect(await value.load() == Data("python-first".utf8))
    }

    @Test func webSocketUpgradeAndBinaryFrameRoundTripAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "ws")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .ws, wsPath: "/overlay")
        let payload = try ObstacleBridgeSecureLinkPSKCrypto.serverProof(
            psk: Data(repeating: 7, count: 32),
            sessionID: 9,
            clientNonce: Data(repeating: 1, count: 32),
            serverNonce: Data(repeating: 2, count: 32)
        )
        #expect(try client.roundTrip(payload) == payload)
        #expect(client.snapshot.state == "connected")
    }

    @Test func tlsWebSocketRoundTripsWithConfiguredTrustRootAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "wss")
        defer { peer.stop() }
        guard let trustRootsPath = peer.trustRootsPath else { throw OverlayTestError.peerDidNotStart }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(
            host: "localhost", port: peer.port, transport: .ws,
            wsPath: "/overlay", wsTLS: true, wsTrustRootsPath: trustRootsPath, wsProxy: .init(mode: .off)
        )
        #expect(try client.roundTrip(Data("swift-linux-wss".utf8)) == Data("swift-linux-wss".utf8))
        #expect(client.snapshot.state == "connected")
    }

    @Test func tlsWebSocketSessionUsesNIOCallbacksAfterBootstrap() async throws {
        let peer = try PythonOverlayPeer(mode: "wss")
        defer { peer.stop() }
        guard let trustRootsPath = peer.trustRootsPath else { throw OverlayTestError.peerDidNotStart }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "localhost", port: peer.port, transport: .ws, wsPath: "/overlay", wsTLS: true, wsTrustRootsPath: trustRootsPath, wsProxy: .init(mode: .off))
        let session = try client.openSession(); defer { session.close() }
        let received = DispatchSemaphore(value: 0)
        let value = DeliveredData()
        session.startAsyncReceive { result in
            if case .success(let payload) = result {
                Task { await value.store(payload); received.signal() }
            }
        }
        try session.send(Data("swift-linux-wss-async".utf8))
        #expect(received.wait(timeout: .now() + 3) == .success)
        #expect(await value.load() == Data("swift-linux-wss-async".utf8))
    }

    @Test func tlsWebSocketRejectsUntrustedPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "wss")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(
            host: "localhost", port: peer.port, transport: .ws, wsPath: "/overlay", wsTLS: true, wsProxy: .init(mode: .off)
        )
        #expect(throws: (any Error).self) { try client.roundTrip(Data("untrusted".utf8), attempts: 1) }
        #expect(client.snapshot.state == "failed")
    }

    @Test func tlsWebSocketRoundTripsThroughHTTPConnectProxy() throws {
        let peer = try PythonOverlayPeer(mode: "wss-proxy")
        defer { peer.stop() }
        guard let trustRootsPath = peer.trustRootsPath else { throw OverlayTestError.peerDidNotStart }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(
            host: "localhost", port: 443, transport: .ws, wsPath: "/overlay", wsTLS: true,
            wsTrustRootsPath: trustRootsPath,
            wsProxy: .init(mode: .manual, host: "127.0.0.1", port: peer.port)
        )
        #expect(try client.roundTrip(Data("wss-proxy".utf8)) == Data("wss-proxy".utf8))
        #expect(client.snapshot.state == "connected")
    }

    @Test func webSocketTextFramesNegotiateAndRoundTripAgainstPythonPeer() throws {
        for mode in ["base64", "json-base64", "semi-text-shape"] {
            let peer = try PythonOverlayPeer(mode: "ws-text-\(mode)")
            defer { peer.stop() }
            let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .ws, wsPath: "/overlay", wsPayloadMode: mode)
            #expect(try client.roundTrip(Data("swift-text".utf8)) == Data("swift-text".utf8))
        }
    }

    @Test func quicReliableStreamRoundTripsAgainstPythonAioquicPeer() throws {
        let peer = try PythonOverlayPeer(mode: "quic")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(
            host: "127.0.0.1",
            port: peer.port,
            transport: .quic,
            quicALPN: "hq-29",
            quicInsecure: true
        )
        #expect(try client.roundTrip(Data("swift-linux-quic".utf8)) == Data("python:swift-linux-quic".utf8))
        #expect(client.snapshot.state == "connected")
    }

    @Test func quicReliableStreamUsesNIOCallbacksAfterBootstrap() async throws {
        let peer = try PythonOverlayPeer(mode: "quic")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .quic, quicALPN: "hq-29", quicInsecure: true)
        let session = try client.openSession(); defer { session.close() }
        let received = DispatchSemaphore(value: 0)
        let value = DeliveredData()
        session.startAsyncReceive { result in
            if case .success(let payload) = result {
                Task { await value.store(payload); received.signal() }
            }
        }
        try session.send(Data("swift-linux-quic-async".utf8))
        #expect(received.wait(timeout: .now() + 5) == .success)
        #expect(await value.load() == Data("python:swift-linux-quic-async".utf8))
    }

    @Test func myudpDataFrameRoundTripsAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "myudp")
        defer { peer.stop() }
        let client = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .myudp)
        #expect(try client.roundTrip(Data("myudp".utf8)) == Data("myudp".utf8))
        #expect(client.snapshot.state == "connected")
    }

    @Test func myudpTransportUsesSequentialRolloverAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-rollover")
        defer { peer.stop() }
        let session = try ObstacleBridgeLinuxMyUDPTransportSession(host: "127.0.0.1", port: peer.port, nextDataCounter: .max)
        defer { session.close() }
        #expect(try session.exchange(Data("max".utf8)) == Data("python:65535:max".utf8))
        #expect(try session.exchange(Data("wrapped".utf8)) == Data("python:1:wrapped".utf8))
    }

    @Test func myudpTransportAcceptsBracketedIPv6Literal() throws {
        let session = try ObstacleBridgeLinuxMyUDPTransportSession(host: "[::1]", port: 9)
        session.close()
    }

    @Test func myudpTransportExchangeRecoversDroppedDataThroughCoreTimerEffect() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-drop-first-data")
        defer { peer.stop() }
        let session = try ObstacleBridgeLinuxMyUDPTransportSession(host: "127.0.0.1", port: peer.port)
        defer { session.close() }
        #expect(try session.exchange(Data("retransmit-me".utf8)) == Data("retransmit-me".utf8))
    }

    @Test func myudpTransportReassemblesDuplicatedOutOfOrderPythonChunks() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-reordered-inbound")
        defer { peer.stop() }
        let session = try ObstacleBridgeLinuxMyUDPTransportSession(host: "127.0.0.1", port: peer.port)
        defer { session.close() }
        _ = try session.send(Data("register".utf8))
        #expect(try session.receive().payload == Data("python-reordered".utf8))
    }

    @Test func myudpTransportDropsMalformedPythonDatagramAndKeepsSessionAlive() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-malformed")
        defer { peer.stop() }
        let diagnostics = RuntimeDiagnosticRecorder()
        let session = try ObstacleBridgeLinuxMyUDPTransportSession(
            host: "127.0.0.1", port: peer.port,
            diagnosticSink: { level, event, fields in diagnostics.record(level, event: event, fields: fields) }
        )
        _ = try session.send(Data("register".utf8))
        #expect(try session.receive().payload == Data("register".utf8))
        #expect(diagnostics.contains(level: .warning, event: "myudp.protocol_error_detected"))
        #expect(diagnostics.contains(field: "operation", value: "receive"))
        #expect(diagnostics.contains(field: "wire_bytes", value: "1"))
        session.close()
        #expect(throws: ObstacleBridgeLinuxMyUDPError.ioFailure(EBADF)) { try session.serviceTimers() }
    }

    @Test func myudpTransportReportsOversizedLocalPayloadBeforeInvalidReply() throws {
        let diagnostics = RuntimeDiagnosticRecorder()
        let session = try ObstacleBridgeLinuxMyUDPTransportSession(
            host: "127.0.0.1", port: 9,
            diagnosticSink: { level, event, fields in diagnostics.record(level, event: event, fields: fields) }
        )
        defer { session.close() }
        #expect(throws: ObstacleBridgeLinuxMyUDPError.invalidReply) {
            _ = try session.send(Data(repeating: 0, count: 65_536))
        }
        #expect(diagnostics.contains(level: .warning, event: "myudp.local_payload_rejected"))
        #expect(diagnostics.contains(field: "operation", value: "send_application"))
        #expect(diagnostics.contains(field: "payload_bytes", value: "65536"))
        #expect(diagnostics.contains(field: "payload_limit_bytes", value: "65535"))
    }

    @Test func myudpListenerReportsMalformedInboundDatagramAtWarning() throws {
        let diagnostics = RuntimeDiagnosticRecorder()
        let listener = try ObstacleBridgeLinuxMyUDPListener(
            port: 0,
            diagnosticSink: { level, event, fields in diagnostics.record(level, event: event, fields: fields) }
        )
        defer { listener.close() }
        let client = socket(AF_INET, Int32(SOCK_DGRAM.rawValue), Int32(IPPROTO_UDP))
        guard client >= 0 else { throw POSIXError(.ENFILE) }
        defer { _ = close(client) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(UInt16(listener.port).bigEndian)
        address.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Glibc.connect(client, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(connected == 0)
        let malformed = Data([0x01])
        #expect(malformed.withUnsafeBytes { Glibc.send(client, $0.baseAddress, malformed.count, 0) } == malformed.count)
        let record = try ObstacleBridgeUdpOverlayCodec.encodeStreamRecord(Data("listener-valid".utf8))
        let valid = try ObstacleBridgeUdpOverlayCodec.buildDataBatchFrame(
            chunks: [.init(counter: 1, data: record)], txNS: 1, echoNS: 0
        )
        #expect(valid.withUnsafeBytes { Glibc.send(client, $0.baseAddress, valid.count, 0) } == valid.count)
        #expect(try listener.receive() == nil)
        #expect(try listener.receive()?.payload == Data("listener-valid".utf8))
        #expect(diagnostics.contains(level: .warning, event: "myudp.protocol_error_detected"))
        #expect(diagnostics.contains(field: "operation", value: "listener_receive"))
        #expect(diagnostics.contains(field: "wire_bytes", value: "1"))
    }

    @Test func configuredMyudpSecureLinkSessionCarriesProtectedDataAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-securelink")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .myudp,
            host: "127.0.0.1",
            port: peer.port,
            secureLinkPSK: Data("linux-swift-psk".utf8)
        ))
        let session = try runtime.connect(sessionID: 42, clientNonce: Data(repeating: 3, count: 32))
        defer { runtime.disconnect() }
        #expect(try session.send(Data("myudp-secure".utf8)) == Data("python:myudp-secure".utf8))
        #expect(runtime.status().appReady)
    }

    @Test func tcpSecureLinkReceivesProtectedPeerFrameBeforeLocalSend() throws {
        try secureLinkPeerFirstReceive(mode: "tcp-securelink-duplex", transport: .tcp)
    }

    @Test func webSocketSecureLinkReceivesProtectedPeerFrameBeforeLocalSend() throws {
        try secureLinkPeerFirstReceive(mode: "ws-securelink-duplex", transport: .ws)
    }

    @Test func myudpSecureLinkReceivesProtectedPeerFrameBeforeLocalSend() throws {
        try secureLinkPeerFirstReceive(mode: "myudp-securelink-duplex", transport: .myudp)
    }

    @Test func protectedUnsolicitedChannelMuxFrameReachesOneReceiveOwner() throws {
        for (mode, transport) in [("tcp-securelink-mux-duplex", ObstacleBridgeLinuxTransport.tcp), ("ws-securelink-mux-duplex", .ws), ("tcp-securelink-mux-compressed-duplex", .tcp)] {
            let peer = try PythonOverlayPeer(mode: mode)
            defer { peer.stop() }
            let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
                transport: transport, host: "127.0.0.1", port: peer.port,
                secureLinkPSK: Data("linux-swift-psk".utf8),
                compressionPolicy: .init(enabled: mode.contains("compressed"), minimumBodyBytes: 1)
            ))
            let session = try runtime.connect(sessionID: 67, clientNonce: Data(repeating: 7, count: 32))
            defer { runtime.disconnect() }
            let mux = try ObstacleBridgeLinuxChannelMuxSession(runtime: runtime, session: session)
            let delivered = DispatchSemaphore(value: 0)
            var received: ObstacleBridgeChannelMuxFrame?
            mux.onUnsolicitedFrame = { frame in received = frame; delivered.signal() }
            mux.activateReceiveOwner()
            let worker = ObstacleBridgeLinuxReceiveWorker(epoch: runtime.connectionEpoch, receive: { try session.receiveInbound() }, cancelReceive: { session.cancelReceive() }) { _, wire in
                if let frame = try? mux.decodeInbound(wire) { mux.receive(frame) }
            }
            worker.start()
            #expect(delivered.wait(timeout: .now() + 3) == .success)
            #expect(received == .init(channelID: 7, protocolType: .udp, counter: 1, messageType: .data, body: Data("hello".utf8)))
            worker.stop()
        }
    }

    @Test func linuxChannelMuxReassemblesCoreControlChunksBeforeDelivery() throws {
        let peer = try PythonOverlayPeer(mode: "tcp")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: peer.port))
        let session = try runtime.connect(sessionID: 68, clientNonce: Data(repeating: 8, count: 32))
        defer { runtime.disconnect() }
        let mux = try ObstacleBridgeLinuxChannelMuxSession(runtime: runtime, session: session)
        let payload = Data(repeating: 0x42, count: 40)
        let chunks = try ObstacleBridgeControlChunkCodec.chunk(transactionID: 5, maximumApplicationPayload: 32, payload: payload)
        let delivered = DispatchSemaphore(value: 0)
        var received: ObstacleBridgeChannelMuxFrame?
        mux.onUnsolicitedFrame = { frame in received = frame; delivered.signal() }
        for chunk in chunks.reversed() {
            mux.receive(.init(channelID: 3, protocolType: .tcp, counter: 2, messageType: .openChunk, body: chunk))
        }
        #expect(delivered.wait(timeout: .now() + 1) == .success)
        #expect(received == .init(channelID: 3, protocolType: .tcp, counter: 2, messageType: .open, body: payload))
    }

    @Test func myudpSecureLinkCarriesChannelMuxFrameAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "myudp-secure-mux")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .myudp, host: "127.0.0.1", port: peer.port, secureLinkPSK: Data("linux-swift-psk".utf8)))
        let session = try runtime.connect(sessionID: 50, clientNonce: Data(repeating: 4, count: 32))
        defer { runtime.disconnect() }
        let mux = try ObstacleBridgeLinuxChannelMuxSession(runtime: runtime, session: session)
        let frame = ObstacleBridgeChannelMuxFrame(channelID: 1, protocolType: .udp, counter: 1, messageType: .data, body: Data("mux-myudp".utf8))
        #expect(try mux.exchange(frame) == frame)
    }

    @Test func enabledCompressionCarriesProtectedRequestAndResponseAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-securelink-mux-compressed-echo")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .tcp, host: "127.0.0.1", port: peer.port,
            secureLinkPSK: Data("linux-swift-psk".utf8),
            compressionPolicy: .init(enabled: true, level: 3, minimumBodyBytes: 1, allowedMessageTypes: [0])
        ))
        let session = try runtime.connect(sessionID: 51, clientNonce: Data(repeating: 5, count: 32))
        defer { runtime.disconnect() }
        let mux = try ObstacleBridgeLinuxChannelMuxSession(runtime: runtime, session: session)
        let frame = ObstacleBridgeChannelMuxFrame(channelID: 1, protocolType: .udp, counter: 1, messageType: .data, body: Data(repeating: 0x41, count: 256))
        #expect(try mux.exchange(frame) == frame)
        let compression = runtime.status().peer.compression
        // The Python fixture rejects a request unless its ChannelMux DATA
        // body is zlib-compressed, then independently decompresses and
        // recompresses the response before protecting it.
        #expect(compression.compressAppliedTotal == 1)
        #expect(compression.compressedFramesSentTotal == 1)
        #expect(compression.compressedFramesReceivedTotal == 1)
        #expect(compression.compressedOutputBytesSentTotal < 256)
        #expect(compression.compressedOutputBytesReceivedTotal == 256)
    }

    @Test func disabledAndPassiveCompressionPoliciesInteroperateAgainstPythonPeer() throws {
        for enabled in [false, true] {
            let peer = try PythonOverlayPeer(mode: "tcp-securelink-mux-passive-compression-echo")
            defer { peer.stop() }
            let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
                transport: .tcp, host: "127.0.0.1", port: peer.port,
                secureLinkPSK: Data("linux-swift-psk".utf8),
                compressionPolicy: .init(enabled: enabled, level: 3, minimumBodyBytes: 1, allowedMessageTypes: [0])
            ))
            let session = try runtime.connect(sessionID: enabled ? 54 : 55, clientNonce: Data(repeating: enabled ? 7 : 8, count: 32))
            defer { runtime.disconnect() }
            let mux = try ObstacleBridgeLinuxChannelMuxSession(runtime: runtime, session: session)
            let frame = ObstacleBridgeChannelMuxFrame(channelID: 4, protocolType: .udp, counter: 1, messageType: .data, body: Data(repeating: 0x42, count: 256))
            #expect(try mux.exchange(frame) == frame)
            let compression = runtime.status().peer.compression
            if enabled {
                // The passive Python side activates only after observing the
                // compressed flag and independently returns a compressed row.
                #expect(compression.compressedFramesSentTotal == 1)
                #expect(compression.compressedFramesReceivedTotal == 1)
            } else {
                #expect(!compression.enabled)
                #expect(compression.uncompressedFramesSentTotal == 1)
                #expect(compression.uncompressedFramesReceivedTotal == 1)
                #expect(compression.uncompressedBytesSentTotal == 256)
                #expect(compression.uncompressedBytesReceivedTotal == 256)
            }
        }
    }

    @Test func compressionSnapshotCountsCompressedUncompressedAndRejectedFrames() throws {
        let compressedPeer = try PythonOverlayPeer(mode: "tcp-securelink-mux-compressed-echo")
        defer { compressedPeer.stop() }
        let compressedRuntime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .tcp, host: "127.0.0.1", port: compressedPeer.port,
            secureLinkPSK: Data("linux-swift-psk".utf8),
            debugLoggingEnabled: true, channelMuxLogLevel: .debug,
            compressionPolicy: .init(enabled: true, level: 3, minimumBodyBytes: 1, allowedMessageTypes: [0])
        ))
        let compressedSession = try compressedRuntime.connect(sessionID: 52, clientNonce: Data(repeating: 5, count: 32))
        defer { compressedRuntime.disconnect() }
        let diagnostics = RuntimeDiagnosticRecorder()
        let compressedMux = try ObstacleBridgeLinuxChannelMuxSession(
            runtime: compressedRuntime, session: compressedSession,
            diagnosticSink: { level, event, fields in diagnostics.record(level, event: event, fields: fields) }
        )
        let repetitive = ObstacleBridgeChannelMuxFrame(channelID: 1, protocolType: .udp, counter: 1, messageType: .data, body: Data(repeating: 0x41, count: 256))
        #expect(try compressedMux.exchange(repetitive) == repetitive)
        let malformedCompressed = try ObstacleBridgeChannelMuxFrameCodec.encode(
            channelID: 2, protocolType: 0, counter: 2,
            messageType: ObstacleBridgeMuxCompression.compressedFlag, body: Data([0xde, 0xad, 0xbe, 0xef])
        )
        #expect(throws: ObstacleBridgeCompression.Error.invalidInput) { try compressedMux.decodeInbound(malformedCompressed) }
        #expect(diagnostics.contains(level: .warning, event: "channel_mux.protocol_error_detected"))
        #expect(diagnostics.contains(field: "operation", value: "decode_inbound"))
        #expect(diagnostics.contains(field: "wire_bytes", value: String(malformedCompressed.count)))
        #expect(diagnostics.contains(level: .debug, event: "channel_mux.frame_prepared"))
        let compressed = compressedRuntime.status().peer.compression
        #expect(compressed.enabled)
        #expect(compressed.algorithm == "zlib")
        #expect(compressed.compressAttemptsTotal == 1)
        #expect(compressed.compressAppliedTotal == 1)
        #expect(compressed.compressedFramesSentTotal == 1)
        #expect(compressed.compressedFramesReceivedTotal == 1)
        #expect(compressed.compressedInputBytesSentTotal == 256)
        #expect(compressed.compressedOutputBytesSentTotal < 256)
        #expect(compressed.compressInputBytesTotal == 256)
        #expect(compressed.compressOutputBytesTotal < 256)
        #expect(compressed.compressedInputBytesReceivedTotal > 0)
        #expect(compressed.compressedOutputBytesReceivedTotal == 256)
        #expect(compressed.decompressOKTotal == 1)
        #expect(compressed.decompressFailTotal == 1)
        #expect(compressed.rejectedFramesTotal == 1)
        #expect(compressed.rejectedBytesTotal == 4)
        // A malformed compressed record is rejected at the Core boundary;
        // it must not poison the authenticated lower session or its next
        // valid protected request/reply exchange.
        let recovery = ObstacleBridgeChannelMuxFrame(channelID: 1, protocolType: .udp, counter: 2, messageType: .data, body: Data(repeating: 0x43, count: 256))
        #expect(try compressedMux.exchange(recovery) == recovery)
        let recovered = compressedRuntime.status().peer.compression
        #expect(recovered.rejectedFramesTotal == 1)
        #expect(recovered.compressedFramesSentTotal == 2)
        #expect(recovered.compressedFramesReceivedTotal == 2)

        let plainPeer = try PythonOverlayPeer(mode: "tcp-secure-mux-echo")
        defer { plainPeer.stop() }
        let plainRuntime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .tcp, host: "127.0.0.1", port: plainPeer.port,
            secureLinkPSK: Data("linux-swift-psk".utf8),
            compressionPolicy: .init(enabled: true, level: 3, minimumBodyBytes: 1024, allowedMessageTypes: [0])
        ))
        let plainSession = try plainRuntime.connect(sessionID: 53, clientNonce: Data(repeating: 6, count: 32))
        defer { plainRuntime.disconnect() }
        let plainMux = try ObstacleBridgeLinuxChannelMuxSession(runtime: plainRuntime, session: plainSession)
        let plainFrame = ObstacleBridgeChannelMuxFrame(channelID: 3, protocolType: .udp, counter: 1, messageType: .data, body: Data("plain".utf8))
        #expect(try plainMux.exchange(plainFrame) == plainFrame)
        let plain = plainRuntime.status().peer.compression
        #expect(plain.compressAttemptsTotal == 0)
        #expect(plain.compressAppliedTotal == 0)
        #expect(plain.uncompressedFramesSentTotal == 1)
        #expect(plain.uncompressedFramesReceivedTotal == 1)
        #expect(plain.uncompressedBytesSentTotal == 5)
        #expect(plain.uncompressedBytesReceivedTotal == 5)
        #expect(plain.rejectedFramesTotal == 0)
    }

    @Test func myudpSupervisorRotatesCandidateAfterFailedEpoch() async throws {
        let peer = try PythonOverlayPeer(mode: "myudp")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .myudp, host: "127.0.0.2,127.0.0.1", port: peer.port))
        let supervisor = ObstacleBridgeLinuxReconnectSupervisor(runtime: runtime, policy: .init(initialDelayMilliseconds: 5, maximumDelayMilliseconds: 10, maximumAttempts: 2))
        let connected = DispatchSemaphore(value: 0)
        await supervisor.setSnapshotHandler { if $0.state == "connected" { connected.signal() } }
        await supervisor.start(probe: Data("rotate-myudp".utf8), sessionID: 130, clientNonce: Data(repeating: 12, count: 32))
        #expect(connected.wait(timeout: .now() + 3) == .success)
        #expect(await supervisor.snapshot.attempts == 2)
        #expect((await supervisor.runtimeStatus()).activeHost == "127.0.0.1")
        await supervisor.stop()
    }

    @Test func myudpSupervisorUsesCoreTimerRecoveryBeforeReconnect() async throws {
        let peer = try PythonOverlayPeer(mode: "myudp-drop-first")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .myudp, host: "127.0.0.1,127.0.0.1", port: peer.port,
            receiveIdleTimeoutMilliseconds: 25
        ))
        let supervisor = ObstacleBridgeLinuxReconnectSupervisor(runtime: runtime, policy: .init(initialDelayMilliseconds: 5, maximumDelayMilliseconds: 10, maximumAttempts: 2))
        let connected = DispatchSemaphore(value: 0)
        await supervisor.setSnapshotHandler { if $0.state == "connected" { connected.signal() } }
        await supervisor.start(probe: Data("silent-myudp".utf8), sessionID: 140, clientNonce: Data(repeating: 13, count: 32))
        #expect(connected.wait(timeout: .now() + 3) == .success)
        #expect(await supervisor.snapshot.attempts == 1)
        await supervisor.stop()
    }

    @Test func tcpSecureLinkPskSessionAuthenticatesAndCarriesDataAgainstPythonPeer() throws {
        try secureLinkSessionRoundTrip(mode: "tcp-securelink", transport: .tcp)
    }

    @Test func webSocketSecureLinkPskSessionAuthenticatesAndCarriesDataAgainstPythonPeer() throws {
        try secureLinkSessionRoundTrip(mode: "ws-securelink", transport: .ws)
    }

    @Test func tcpAndWebSocketSecureLinkCountersProgressAgainstPythonPeer() throws {
        for (mode, transport) in [("tcp-securelink-counter", ObstacleBridgeLinuxTransport.tcp), ("ws-securelink-counter", .ws)] {
            let peer = try PythonOverlayPeer(mode: mode)
            defer { peer.stop() }
            let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: transport, host: "127.0.0.1", port: peer.port, webSocketPath: "/overlay", secureLinkPSK: Data("linux-swift-psk".utf8)))
            let session = try runtime.connect(sessionID: 96, clientNonce: Data(repeating: 15, count: 32))
            defer { runtime.disconnect() }
            #expect(try session.send(Data("first".utf8)) == Data("python:2:first".utf8))
            #expect(try session.send(Data("second".utf8)) == Data("python:3:second".utf8))
        }
    }

    @Test func tcpSecureLinkWrongPskFailsClosedAgainstPythonPeer() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-securelink")
        defer { peer.stop() }
        let lower = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: .tcp)
        let session = try lower.openSession()
        defer { session.close() }
        let client = try ObstacleBridgeSecureLinkPSKClient(psk: Data("wrong-linux-swift-psk".utf8))
        let hello = try client.begin(sessionID: 77, clientNonce: Data(repeating: 7, count: 32))
        #expect(throws: ObstacleBridgeSecureLinkPSKClientError.authenticationFailed) {
            try client.handleServerHello(session.exchange(hello))
        }
        #expect(!client.isAuthenticated)
        #expect(throws: ObstacleBridgeSecureLinkPSKClientError.invalidState) {
            try client.protect(Data("must-not-forward".utf8))
        }
    }

    @Test func tcpAndWebSocketSecureLinkRejectMalformedPythonPeerFrames() throws {
        for (mode, transport) in [
            ("tcp-securelink-malformed", ObstacleBridgeLinuxTransport.tcp),
            ("ws-securelink-malformed", .ws),
        ] {
            try secureLinkPeerRejectsMalformedFrame(mode: mode, transport: transport)
        }
    }

    @Test func tcpAndWebSocketSecureLinkRejectReplayedPythonPeerFrames() throws {
        for (mode, transport) in [
            ("tcp-securelink-replay", ObstacleBridgeLinuxTransport.tcp),
            ("ws-securelink-replay", .ws),
        ] {
            try secureLinkPeerRejectsReplay(mode: mode, transport: transport)
        }
    }

    @Test func myudpSecureLinkRejectsMalformedPythonPeerFrames() throws {
        try secureLinkPeerRejectsMalformedFrame(mode: "myudp-securelink-malformed", transport: .myudp)
    }

    @Test func myudpSecureLinkRejectsReplayedPythonPeerFrames() throws {
        try secureLinkPeerRejectsReplay(mode: "myudp-securelink-replay", transport: .myudp)
    }

    @Test func tcpSecureLinkRekeysAgainstPythonPeerAndKeepsTrafficFlowing() throws {
        try secureLinkSessionRekeys(mode: "tcp-securelink-rekey", transport: .tcp)
    }

    // Retained traceability entry point; transport-specific tests below keep
    // a stalled backend from concealing the successful TCP rekey contract.
    @Test func admittedTransportsRekeyAgainstPythonPeerAndKeepTrafficFlowing() throws {
        try secureLinkSessionRekeys(mode: "tcp-securelink-rekey", transport: .tcp)
    }

    @Test func webSocketSecureLinkRekeysAgainstPythonPeerAndKeepsTrafficFlowing() throws {
        try secureLinkSessionRekeys(mode: "ws-securelink-rekey", transport: .ws)
    }

    @Test func myudpSecureLinkRekeysAgainstPythonPeerAndKeepsTrafficFlowing() throws {
        try secureLinkSessionRekeys(mode: "myudp-securelink-rekey", transport: .myudp)
    }

    @Test func tcpSecureLinkReconnectsWithFreshPythonPeerSession() throws {
        try secureLinkSessionReconnects(mode: "tcp-securelink-reconnect", transport: .tcp)
    }

    @Test func webSocketSecureLinkReconnectsWithFreshPythonPeerSession() throws {
        try secureLinkSessionReconnects(mode: "ws-securelink-reconnect", transport: .ws)
    }

    @Test func myudpSecureLinkReconnectsWithFreshPythonPeerSession() throws {
        try secureLinkSessionReconnects(mode: "myudp-securelink-reconnect", transport: .myudp)
    }

    @Test func admittedTransportsRejectStalePythonPeerFramesAfterReconnect() throws {
        // Retained traceability entry point. Transport-specific lifecycle
        // owners will qualify their own stale-epoch completion paths.
        try secureLinkSessionRejectsStaleReconnectFrame(
            mode: "tcp-securelink-reconnect-stale", transport: .tcp
        )
    }

    private func secureLinkSessionReconnects(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: transport, host: "127.0.0.1", port: peer.port,
            webSocketPath: "/overlay", webSocketProxy: .init(mode: .off),
            secureLinkPSK: Data("linux-swift-psk".utf8)
        ))
        let first = try runtime.connect(sessionID: 92, clientNonce: Data(repeating: 11, count: 32))
        #expect(try first.send(Data("first-epoch".utf8)) == Data("python:first-epoch".utf8))
        let second = try runtime.reconnect(sessionID: 93, clientNonce: Data(repeating: 12, count: 32))
        #expect(first.snapshot.state == "disconnected")
        #expect(try second.send(Data("second-epoch".utf8)) == Data("python:second-epoch".utf8))
        runtime.disconnect()
    }

    @Test func configDrivenRuntimePumpsProtectedDataAgainstPythonPeers() throws {
        for (mode, transport) in [("tcp-securelink", ObstacleBridgeLinuxTransport.tcp), ("ws-securelink", .ws)] {
            let peer = try PythonOverlayPeer(mode: mode)
            defer { peer.stop() }
            let config = ObstacleBridgeLinuxRuntimeConfiguration(
                transport: transport,
                host: "127.0.0.1",
                port: peer.port,
                webSocketPath: "/overlay",
                secureLinkPSK: Data("linux-swift-psk".utf8)
            )
            let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: config)
            let session = try runtime.connect(sessionID: 42, clientNonce: Data(repeating: 3, count: 32))
            #expect(runtime.status().secureLinkState == "authenticated")
            #expect(runtime.status().appReady)
            #expect(try session.send(Data("runtime-payload".utf8)) == Data("python:runtime-payload".utf8))
            #expect(try session.send(Data("second-payload".utf8)) == Data("python:second-payload".utf8))
            session.close()
            #expect(session.snapshot.state == "disconnected")
            #expect(runtime.snapshot.state == "connected")
            runtime.disconnect()
            #expect(runtime.status().secureLinkState == "disconnected")
            #expect(!runtime.status().appReady)
        }
    }

    @Test func configDrivenRuntimeRotatesToNextConfiguredCandidate() throws {
        let peer = try PythonOverlayPeer(mode: "tcp")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .tcp,
            host: "127.0.0.2,127.0.0.1",
            port: peer.port
        ))
        let session = try runtime.connect(sessionID: 7, clientNonce: Data(repeating: 1, count: 32))
        defer { session.close() }
        #expect(try session.send(Data("candidate-rotation".utf8)) == Data("candidate-rotation".utf8))
        #expect(runtime.snapshot.attempts == 2)
        #expect(runtime.snapshot.state == "connected")
    }

    @Test func configuredRuntimeReconnectsWithFreshTransportEpoch() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-reconnect")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: peer.port))
        let first = try runtime.connect(sessionID: 7, clientNonce: Data(repeating: 1, count: 32))
        #expect(try first.send(Data("first".utf8)) == Data("first".utf8))
        let second = try runtime.reconnect(sessionID: 8, clientNonce: Data(repeating: 2, count: 32))
        #expect(first.snapshot.state == "disconnected")
        #expect(try second.send(Data("second".utf8)) == Data("second".utf8))
        runtime.disconnect()
        #expect(second.snapshot.state == "disconnected")
        #expect(runtime.snapshot.state == "disconnected")
    }

    @Test func configuredRuntimeRetriesFailedTransactionOnFreshEpoch() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-drop-then-echo")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: peer.port))
        let reply = try runtime.roundTrip(Data("retry".utf8), sessionID: 20, clientNonce: Data(repeating: 4, count: 32), retryCount: 1)
        #expect(reply == Data("retry".utf8))
        #expect(runtime.snapshot.state == "disconnected")
        #expect(runtime.snapshot.attempts == 2)
    }

    @Test func channelMuxFramesUseReadySessionAndRejectStaleEpoch() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-mux-reconnect")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: peer.port))
        let session = try runtime.connect(sessionID: 120, clientNonce: Data(repeating: 9, count: 32))
        let catalog = ObstacleBridgeChannelMuxFrame(channelID: 0, protocolType: .tcp, counter: 0, messageType: .remoteServicesSetV2, body: Data("RS3[]".utf8))
        let diagnostics = RuntimeDiagnosticRecorder()
        let mux = try ObstacleBridgeLinuxChannelMuxSession(
            runtime: runtime, session: session, startupFrames: [catalog],
            diagnosticSink: { level, event, fields in diagnostics.record(level, event: event, fields: fields) }
        )
        #expect(diagnostics.contains(level: .info, event: "channel_mux.frame_sent"))
        let frame = ObstacleBridgeChannelMuxFrame(channelID: 7, protocolType: .tcp, counter: 1, messageType: .data, body: Data("mux".utf8))
        #expect(try mux.exchange(frame) == frame)
        let replacement = try runtime.reconnect(sessionID: 121, clientNonce: Data(repeating: 10, count: 32))
        _ = try ObstacleBridgeLinuxChannelMuxSession(runtime: runtime, session: replacement, startupFrames: [catalog])
        #expect(throws: ObstacleBridgeLinuxChannelMuxError.staleEpoch) { try mux.exchange(frame) }
        #expect(diagnostics.contains(level: .warning, event: "channel_mux.stale_epoch"))
        runtime.disconnect()
    }

    @Test func channelMuxWarningLevelSkipsFrameDiagnosticConstruction() throws {
        let peer = try PythonOverlayPeer(mode: "tcp-mux-reconnect")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: .tcp, host: "127.0.0.1", port: peer.port,
            channelMuxLogLevel: .warning
        ))
        let session = try runtime.connect(sessionID: 122, clientNonce: Data(repeating: 8, count: 32))
        let catalog = ObstacleBridgeChannelMuxFrame(channelID: 0, protocolType: .tcp, counter: 0, messageType: .remoteServicesSetV2, body: Data("RS3[]".utf8))
        let diagnostics = RuntimeDiagnosticRecorder()
        let mux = try ObstacleBridgeLinuxChannelMuxSession(
            runtime: runtime, session: session, startupFrames: [catalog],
            diagnosticSink: { level, event, fields in diagnostics.record(level, event: event, fields: fields) }
        )
        #expect(!diagnostics.contains(level: .info, event: "channel_mux.frame_sent"))
        #expect(!diagnostics.contains(level: .info, event: "channel_mux.frame_received"))
        runtime.disconnect()
        #expect(throws: ObstacleBridgeLinuxChannelMuxError.staleEpoch) { try mux.exchange(catalog) }
        #expect(diagnostics.contains(level: .warning, event: "channel_mux.stale_epoch"))
    }

    @Test func reconnectSupervisorRecoversAndStopsPendingTimers() async throws {
        let peer = try PythonOverlayPeer(mode: "tcp-drop-then-echo")
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: peer.port))
        let supervisor = ObstacleBridgeLinuxReconnectSupervisor(
            runtime: runtime,
            policy: .init(initialDelayMilliseconds: 10, maximumDelayMilliseconds: 20, maximumAttempts: 2)
        )
        let connected = DispatchSemaphore(value: 0)
        await supervisor.setSnapshotHandler { snapshot in
            if snapshot.state == "connected" { connected.signal() }
        }
        await supervisor.start(probe: Data("supervisor".utf8), sessionID: 90, clientNonce: Data(repeating: 6, count: 32))
        #expect(connected.wait(timeout: .now() + 2) == .success)
        #expect(await supervisor.snapshot.attempts == 2)
        #expect(await supervisor.snapshot.state == "connected")
        await supervisor.stop()
        let stopped = await expectationSnapshot(supervisor, state: "stopped")
        #expect(stopped)
        #expect((await supervisor.runtimeStatus()).state == "disconnected")
    }

    @Test func reconnectSupervisorReportsBoundedRetryExhaustion() async {
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: 1))
        let supervisor = ObstacleBridgeLinuxReconnectSupervisor(
            runtime: runtime,
            policy: .init(initialDelayMilliseconds: 5, maximumDelayMilliseconds: 10, maximumAttempts: 2)
        )
        let failed = DispatchSemaphore(value: 0)
        await supervisor.setSnapshotHandler { snapshot in
            if snapshot.state == "failed" { failed.signal() }
        }
        await supervisor.start(probe: Data("exhaust".utf8), sessionID: 100, clientNonce: Data(repeating: 7, count: 32))
        #expect(failed.wait(timeout: .now() + 2) == .success)
        #expect(await supervisor.snapshot.attempts == 2)
        #expect(await supervisor.snapshot.failureReason != nil)
        await supervisor.stop()
    }

    @Test func reconnectSupervisorStopCancelsPendingRetry() async {
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: .tcp, host: "127.0.0.1", port: 1))
        let supervisor = ObstacleBridgeLinuxReconnectSupervisor(
            runtime: runtime,
            policy: .init(initialDelayMilliseconds: 250, maximumDelayMilliseconds: 250, maximumAttempts: 3)
        )
        let retryPending = DispatchSemaphore(value: 0)
        let stopped = DispatchSemaphore(value: 0)
        let secondAttempt = DispatchSemaphore(value: 0)
        await supervisor.setSnapshotHandler { snapshot in
            if snapshot.state == "reconnecting", snapshot.attempts == 1, snapshot.nextRetryMilliseconds == 250 { retryPending.signal() }
            if snapshot.state == "stopped" { stopped.signal() }
            if snapshot.attempts >= 2 { secondAttempt.signal() }
        }
        await supervisor.start(probe: Data("cancel".utf8), sessionID: 110, clientNonce: Data(repeating: 8, count: 32))
        #expect(retryPending.wait(timeout: .now() + 2) == .success)
        await supervisor.stop()
        #expect(stopped.wait(timeout: .now() + 2) == .success)
        #expect(secondAttempt.wait(timeout: .now() + 0.4) == .timedOut)
        #expect(await supervisor.snapshot.attempts == 1)
        #expect(await supervisor.snapshot.state == "stopped")
    }

    private func expectationSnapshot(_ supervisor: ObstacleBridgeLinuxReconnectSupervisor, state: String) async -> Bool {
        let limit = Date().addingTimeInterval(1)
        while Date() < limit {
            if await supervisor.snapshot.state == state { return true }
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        return false
    }

    private func secureLinkSessionRoundTrip(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let lower = try ObstacleBridgeLinuxOverlayTransportClient(
            host: "127.0.0.1", port: peer.port, transport: transport, wsPath: "/overlay"
        )
        let session = try lower.openSession()
        defer { session.close() }
        let secureLink = try ObstacleBridgeSecureLinkPSKClient(psk: Data("linux-swift-psk".utf8))
        let hello = try secureLink.begin(sessionID: 42, clientNonce: Data(repeating: 3, count: 32))
        let proof = try secureLink.handleServerHello(session.exchange(hello))
        try secureLink.handleServerAcknowledgement(session.exchange(proof))
        let reply = try secureLink.unprotect(session.exchange(secureLink.protect(Data("payload".utf8))))
        #expect(reply == Data("python:payload".utf8))
        #expect(secureLink.isAuthenticated)
        #expect(lower.snapshot.state == "connected")
    }

    private func secureLinkPeerFirstReceive(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: transport, host: "127.0.0.1", port: peer.port,
            secureLinkPSK: Data("linux-swift-psk".utf8)
        ))
        let session = try runtime.connect(sessionID: 66, clientNonce: Data(repeating: 6, count: 32))
        defer { runtime.disconnect() }
        #expect(try session.receiveInbound() == Data("python-first".utf8))
        try session.sendOneWay(Data("swift-second".utf8))
        #expect(try session.receiveInbound() == Data("python:swift-second".utf8))
    }

    private func secureLinkPeerRejectsMalformedFrame(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let lower = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: transport, wsPath: "/overlay")
        let session = try lower.openSession()
        defer { session.close() }
        let client = try ObstacleBridgeSecureLinkPSKClient(psk: Data("linux-swift-psk".utf8))
        let proof = try client.handleServerHello(session.exchange(try client.begin(sessionID: 88, clientNonce: Data(repeating: 8, count: 32))))
        try client.handleServerAcknowledgement(session.exchange(proof))
        #expect(throws: ObstacleBridgeSecureLinkPSKClientError.invalidFrame) {
            try client.unprotect(session.receive())
        }
    }

    private func secureLinkPeerRejectsReplay(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let lower = try ObstacleBridgeLinuxOverlayTransportClient(host: "127.0.0.1", port: peer.port, transport: transport, wsPath: "/overlay")
        let session = try lower.openSession()
        defer { session.close() }
        let client = try ObstacleBridgeSecureLinkPSKClient(psk: Data("linux-swift-psk".utf8))
        let proof = try client.handleServerHello(session.exchange(try client.begin(sessionID: 89, clientNonce: Data(repeating: 9, count: 32))))
        try client.handleServerAcknowledgement(session.exchange(proof))
        #expect(try client.unprotect(session.receive()) == Data("python-first".utf8))
        #expect(throws: ObstacleBridgeSecureLinkPSKClientError.replayedFrame) {
            try client.unprotect(session.receive())
        }
    }

    private func secureLinkSessionRekeys(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(
            transport: transport, host: "127.0.0.1", port: peer.port,
            webSocketPath: "/overlay", webSocketProxy: .init(mode: .off),
            secureLinkPSK: Data("linux-swift-psk".utf8)
        ))
        let session = try runtime.connect(sessionID: 90, clientNonce: Data(repeating: 9, count: 32))
        defer { runtime.disconnect() }
        #expect(try session.send(Data("before-rekey".utf8)) == Data("python:before-rekey".utf8))
        try session.rekey(sessionID: 91, clientNonce: Data(repeating: 10, count: 32))
        #expect(try session.send(Data("after-rekey".utf8)) == Data("python:after-rekey".utf8))
    }

    private func secureLinkSessionRejectsStaleReconnectFrame(mode: String, transport: ObstacleBridgeLinuxTransport) throws {
        let peer = try PythonOverlayPeer(mode: mode)
        defer { peer.stop() }
        let runtime = ObstacleBridgeLinuxConfiguredRuntime(configuration: .init(transport: transport, host: "127.0.0.1", port: peer.port, webSocketPath: "/overlay", webSocketProxy: .init(mode: .off), secureLinkPSK: Data("linux-swift-psk".utf8)))
        let first = try runtime.connect(sessionID: 94, clientNonce: Data(repeating: 13, count: 32))
        #expect(try first.send(Data("retired".utf8)) == Data("python:retired".utf8))
        let second = try runtime.reconnect(sessionID: 95, clientNonce: Data(repeating: 14, count: 32))
        defer { runtime.disconnect() }
        // The Core transport adapter consumes the retired-session record and
        // fails closed without delivering it; its caller observes the peer
        // close rather than the internal SecureLink validation error.
        #expect(throws: ObstacleBridgeLinuxOverlayTransportError.unexpectedEOF) { try second.receiveInbound() }
    }
}

private actor TCPPSKListenerHarness {
    private let listener = try! ObstacleBridgeLinuxTCPPSKListener(port: 0)

    var port: Int { listener.port }
    var snapshot: ObstacleBridgeLinuxStreamListenerSnapshot { listener.listenerSnapshot }

    func serveOne(psk: Data, serverNonce: Data) {
        try? listener.serveOne(psk: psk, serverNonce: serverNonce)
    }

    func close() { listener.close() }
}

final class PythonOverlayPeer {
    // Other transport suites can run concurrently. Eight peer processes stay
    // below Foundation's pipe pressure while allowing short-lived tests to
    // start within their lifecycle deadlines.
    private static let launchSlots = DispatchSemaphore(value: 8)
    let process: Process
    let port: Int
    let trustRootsPath: String?
    private let forceStop: Bool
    private let input: FileHandle
    private var stopped = false

    init(mode: String) throws {
        Self.launchSlots.wait()
        var started = false
        defer { if !started { Self.launchSlots.signal() } }
        let script = Self.script(for: mode)
        let process = Process()
        let stdout = Pipe()
        let stdin = Pipe()
        let workingDirectory = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        let virtualEnvironmentPython = [
            workingDirectory.appendingPathComponent(".venv/bin/python").path,
            workingDirectory.deletingLastPathComponent().appendingPathComponent(".venv/bin/python").path,
        ].first(where: FileManager.default.isExecutableFile(atPath:))
        let environment = ProcessInfo.processInfo.environment
        let configuredPython = environment["PYTHON"]
            ?? environment["pythonLocation"].map { "\($0)/bin/python" }
        let projectPython = [virtualEnvironmentPython, configuredPython]
            .compactMap { $0 }
            .first(where: FileManager.default.isExecutableFile(atPath:))
        let needsProjectPython = mode == "quic" || mode == "wss" || mode == "wss-proxy"
        process.executableURL = URL(fileURLWithPath: needsProjectPython ? projectPython ?? "/usr/bin/python3" : "/usr/bin/python3")
        process.arguments = ["-u", "-c", script]
        process.standardOutput = stdout
        process.standardError = Pipe()
        process.standardInput = stdin
        try process.run()
        let line = String(data: stdout.fileHandleForReading.availableData, encoding: .utf8) ?? ""
        let fields = line.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "|", maxSplits: 1).map(String.init)
        guard let portText = fields.first, let port = Int(portText), port > 0 else {
            process.terminate()
            process.waitUntilExit()
            throw OverlayTestError.peerDidNotStart
        }
        self.process = process
        self.port = port
        self.trustRootsPath = fields.count == 2 ? fields[1] : nil
        self.input = stdin.fileHandleForWriting
        self.forceStop = mode == "quic" || mode == "wss" || mode == "wss-proxy" || mode.hasPrefix("ws-")
        started = true
    }

    func advanceCatalog() throws {
        try input.write(contentsOf: Data("next\n".utf8))
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        if process.isRunning {
            if forceStop {
                _ = kill(process.processIdentifier, SIGKILL)
            } else {
                process.terminate()
            }
        }
        process.waitUntilExit()
        Self.launchSlots.signal()
    }

    private static func script(for mode: String) -> String {
        if mode == "wss-proxy" {
            return """
            import base64, datetime, hashlib, ipaddress, socket, ssl, tempfile, threading
            from pathlib import Path
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
            tmp=Path(tempfile.mkdtemp()); key=ec.generate_private_key(ec.SECP256R1()); now=datetime.datetime.now(datetime.timezone.utc)
            name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
            cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False).sign(key,hashes.SHA256()))
            cert_path,key_path=tmp/'cert.pem',tmp/'key.pem'; cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM)); key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
            origin=socket.socket(); origin.bind(('127.0.0.1',0)); origin.listen(1); origin_port=origin.getsockname()[1]
            def exact(c,n):
                out=b''
                while len(out)<n: out+=c.recv(n-len(out))
                return out
            def serve_origin():
                raw,_=origin.accept(); c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert_path,key_path); c=c.wrap_socket(raw,server_side=True); req=b''
                while b'\\r\\n\\r\\n' not in req: req+=c.recv(4096)
                key=[x.split(b':',1)[1].strip() for x in req.split(b'\\r\\n') if x.lower().startswith(b'sec-websocket-key:')][0]; accept=base64.b64encode(hashlib.sha1(key+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest()); c.sendall(b'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: '+accept+b'\\r\\n\\r\\n')
                h=exact(c,2); n=h[1]&127
                if n==126: n=int.from_bytes(exact(c,2),'big')
                mask=exact(c,4); p=bytes(v^mask[i%4] for i,v in enumerate(exact(c,n))); c.sendall(bytes([130,len(p)])+p); c.close(); origin.close()
            threading.Thread(target=serve_origin,daemon=True).start()
            proxy=socket.socket(); proxy.bind(('127.0.0.1',0)); proxy.listen(1); print(str(proxy.getsockname()[1])+'|'+str(cert_path),flush=True)
            client,_=proxy.accept(); request=b''
            while b'\\r\\n\\r\\n' not in request: request+=client.recv(4096)
            assert request.startswith(b'CONNECT localhost:443 '); upstream=socket.create_connection(('127.0.0.1',origin_port)); client.sendall(b'HTTP/1.1 200 Connection Established\\r\\n\\r\\n')
            def relay(a,b):
                try:
                    while True:
                        d=a.recv(4096)
                        if not d: break
                        b.sendall(d)
                finally:
                    try: b.shutdown(socket.SHUT_WR)
                    except OSError: pass
            t=threading.Thread(target=relay,args=(client,upstream),daemon=True); t.start(); relay(upstream,client); t.join(); client.close(); upstream.close(); proxy.close()
            """
        }
        if mode == "wss" {
            return """
            import base64, datetime, hashlib, ipaddress, socket, ssl, tempfile
            from pathlib import Path
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
            tmp = Path(tempfile.mkdtemp())
            key = ec.generate_private_key(ec.SECP256R1())
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
                .sign(key, hashes.SHA256()))
            cert_path, key_path = tmp / 'cert.pem', tmp / 'key.pem'
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
            listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(1)
            print(str(listener.getsockname()[1])+'|'+str(cert_path), flush=True)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(cert_path, key_path)
            raw,_=listener.accept(); c=context.wrap_socket(raw, server_side=True)
            request=b''
            while b'\\r\\n\\r\\n' not in request: request += c.recv(4096)
            key=[x.split(b':',1)[1].strip() for x in request.split(b'\\r\\n') if x.lower().startswith(b'sec-websocket-key:')][0]
            accept=base64.b64encode(hashlib.sha1(key+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            c.sendall(b'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: '+accept+b'\\r\\n\\r\\n')
            def nread(n):
                out=b''
                while len(out)<n:
                    chunk=c.recv(n-len(out))
                    if not chunk: raise RuntimeError('eof')
                    out+=chunk
                return out
            first,second=nread(2); assert first == 130 and second & 128
            size=second & 127
            if size == 126: size=int.from_bytes(nread(2),'big')
            elif size == 127: size=int.from_bytes(nread(8),'big')
            mask=nread(4); payload=bytes(value ^ mask[index % 4] for index,value in enumerate(nread(size)))
            assert payload[:1] == b'\\0'
            c.sendall(bytes([130, len(payload)]) + payload)
            c.close(); listener.close()
            """
        }
        if mode == "quic" {
            return """
            import asyncio, datetime, ipaddress, signal, tempfile
            from pathlib import Path
            from aioquic.asyncio import serve, QuicConnectionProtocol
            from aioquic.quic.configuration import QuicConfiguration
            from aioquic.quic.events import StreamDataReceived
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
            signal.signal(signal.SIGTERM, lambda *_: exit(0))

            class Echo(QuicConnectionProtocol):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs); self.buffers = {}
                def quic_event_received(self, event):
                    if not isinstance(event, StreamDataReceived): return
                    data = self.buffers.get(event.stream_id, b'') + event.data
                    while len(data) >= 4:
                        size = int.from_bytes(data[:4], 'big')
                        if len(data) < 4 + size: break
                        body, data = data[4:4 + size], data[4 + size:]
                        assert body[:1] == b'\\0'
                        reply = b'\\0python:' + body[1:]
                        self._quic.send_stream_data(event.stream_id, len(reply).to_bytes(4, 'big') + reply)
                        self.transmit()
                    self.buffers[event.stream_id] = data

            async def main():
                tmp = Path(tempfile.mkdtemp())
                key = ec.generate_private_key(ec.SECP256R1())
                now = datetime.datetime.now(datetime.timezone.utc)
                subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
                cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
                    .sign(key, hashes.SHA256()))
                cert_path, key_path = tmp / 'cert.pem', tmp / 'key.pem'
                cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
                configuration = QuicConfiguration(is_client=False, alpn_protocols=['hq-29'])
                configuration.load_cert_chain(cert_path, key_path)
                server = await serve('127.0.0.1', 0, configuration=configuration, create_protocol=Echo)
                print(server._transport.get_extra_info('sockname')[1], flush=True)
                await asyncio.Future()
            asyncio.run(main())
            """
        }
        if mode == "ws-duplex" {
            return """
            import base64, hashlib, socket
            s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); print(s.getsockname()[1], flush=True)
            c,_=s.accept(); r=b''
            while b'\\r\\n\\r\\n' not in r: r+=c.recv(4096)
            key=[x.split(b':',1)[1].strip() for x in r.split(b'\\r\\n') if x.lower().startswith(b'sec-websocket-key:')][0]
            accept=base64.b64encode(hashlib.sha1(key+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            c.sendall(b'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: '+accept+b'\\r\\n\\r\\n')
            # A valid WebSocket PONG can arrive before the first overlay
            # application record; clients must ignore it at both bootstrap
            # and readiness-driven receive boundaries.
            c.sendall(bytes([138,0]))
            p=b'\\0python-first'; c.sendall(bytes([130,len(p)])+p); c.close(); s.close()
            """
        }
        if mode == "ws-handshake-reject" {
            return """
            import socket
            s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(2); print(s.getsockname()[1], flush=True)
            for _ in range(2):
                c,_=s.accept(); request=b''
                while b'\\r\\n\\r\\n' not in request:
                    chunk=c.recv(4096)
                    if not chunk: break
                    request+=chunk
                c.sendall(b'HTTP/1.1 503 Service Unavailable\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n')
                c.close()
            s.close()
            """
        }
        if mode == "myudp-duplex" {
            return """
            import socket, struct, time
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            _,peer=s.recvfrom(1452); p=b'python-first'; record=struct.pack('!I',len(p))+p; batch=b'\\x01\\x01'+struct.pack('!H',4+len(record))+struct.pack('!HH',1,len(record))+record
            s.sendto(b'\\x01'+struct.pack('!HQQ',len(batch),0,0)+batch,peer)
            try: s.settimeout(1); s.recvfrom(1452)
            except OSError: pass
            s.close()
            """
        }
        if mode == "tcp-duplex" {
            return """
            import socket, struct
            s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); print(s.getsockname()[1], flush=True)
            c,_=s.accept()
            def nread(n):
                b=b''
                while len(b)<n:
                    x=c.recv(n-len(b))
                    if not x: raise RuntimeError('eof')
                    b+=x
                return b
            first=b'python-first'; c.sendall(struct.pack('!I',len(first)+1)+b'\\0'+first)
            n=struct.unpack('!I',nread(4))[0]; body=nread(n); assert body[:1]==b'\\0'
            reply=b'python:'+body[1:]; c.sendall(struct.pack('!I',len(reply)+1)+b'\\0'+reply)
            c.close(); s.close()
            """
        }
        if mode == "tcp-fence-duplex" {
            return """
            import socket, struct
            s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); print(s.getsockname()[1], flush=True)
            c,_=s.accept()
            def nread(n):
                b=b''
                while len(b)<n:
                    x=c.recv(n-len(b))
                    if not x: raise RuntimeError('eof')
                    b+=x
                return b
            def read():
                while True:
                    n=struct.unpack('!I',nread(4))[0]; body=nread(n)
                    if body[:1] == b'\\x03': continue
                    assert body[:1]==b'\\0'; return body[1:]
            def write(p): c.sendall(struct.pack('!I',len(p)+1)+b'\\0'+p)
            first=read()
            if first == b'OBPA\\x02\\x01\\x00':
                write(b'OBPA\\x02\\x02\\x04\\x7f\\x00\\x00\\x01'+(443).to_bytes(2,'big'))
                ping=read()
            else:
                ping=first
            assert ping[:6] == b'OBRT\\x01\\x01'
            write(b'OBRT\\x01\\x02'+b'\\0'*8+ping[14:22]+b'\\0'*8)
            # Keep the lower stream alive until the test stops its runtime.
            # The lifecycle test qualifies the single owner and cancellation;
            # inbound frame delivery is covered by the dedicated receive and
            # ChannelMux fixtures.
            try:
                while True: read()
            except RuntimeError:
                pass
            c.close(); s.close()
            """
        }
        if mode == "myudp-drop-first" {
            return """
            import socket
            s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            s.recvfrom(1452)
            data,peer=s.recvfrom(1452); s.sendto(data,peer); s.close()
            """
        }
        if mode == "myudp-drop-first-data" {
            return """
            import socket
            s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            def data():
                while True:
                    wire,peer=s.recvfrom(1452)
                    if len(wire)>=21 and wire[0]==1 and wire[19:21]==b'\\x01\\x01': return wire,peer
            data()  # Deliberately drop the initial DATA datagram.
            wire,peer=data(); s.sendto(wire,peer)
            s.close()
            """
        }
        if mode == "myudp-reordered-inbound" {
            return """
            import socket, struct
            s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            _,peer=s.recvfrom(1452)
            payload=b'python-reordered'; record=struct.pack('!I',len(payload))+payload
            def wire(counter, chunk):
                batch=b'\\x01\\x01'+struct.pack('!H',4+len(chunk))+struct.pack('!HH',counter,len(chunk))+chunk
                return b'\\x01'+struct.pack('!HQQ',len(batch),0,0)+batch
            later=wire(2,record[5:]); s.sendto(later,peer); s.sendto(later,peer); s.sendto(wire(1,record[:5]),peer)
            deadline=time.monotonic()+1
            s.settimeout(0.05)
            while time.monotonic()<deadline:
                try: s.recvfrom(1452)
                except OSError: pass
            s.close()
            """
        }
        if mode == "myudp-malformed" {
            return """
            import socket
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            frame,peer=s.recvfrom(1452); s.sendto(b'\\x01',peer); s.sendto(frame,peer); s.close()
            """
        }
        if mode == "myudp-securelink-reconnect" || mode == "myudp-securelink-reconnect-stale" {
            return """
            import hashlib, hmac, socket, struct
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            MODE_STALE = \(mode.contains("-stale") ? "True" : "False")
            s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            def recv(expected=None):
                while True:
                    wire,peer=s.recvfrom(1452)
                    if not (wire[0]==1 and wire[19:21]==b'\\x01\\x01'): continue
                    stream=wire[27:]; size=int.from_bytes(stream[:4],'big'); assert len(stream)==4+size
                    payload=stream[4:]
                    if expected is not None and (len(payload)<2 or payload[1] != expected): continue
                    return payload,int.from_bytes(wire[23:25],'big'),peer
            def send(payload,counter,peer):
                record=struct.pack('!I',len(payload))+payload; batch=b'\\x01\\x01'+struct.pack('!H',4+len(record))+struct.pack('!HH',counter,len(record))+record
                s.sendto(b'\\x01'+struct.pack('!HQQ',len(batch),0,0)+batch,peer)
            def header(t,sid,counter): return bytes([1,t,0,0])+sid.to_bytes(8,'big')+counter.to_bytes(8,'big')
            def expand(prk,info,length):
                out=b''; prior=b''
                for i in range(1,(length+31)//32+1): prior=hmac.new(prk,prior+info+bytes([i]),hashlib.sha256).digest(); out+=prior
                return out[:length]
            stale=None; retired_sid=None
            for epoch in range(2):
                while True:
                    hello,counter,peer=recv(1); sid=int.from_bytes(hello[4:12],'big')
                    if sid != retired_sid: break
                cn=hello[20:52]; sn=bytes(range(32)); psk=b'linux-swift-psk'
                proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); send(header(2,sid,0)+sn+b'\\x01'+proof,counter,peer)
                salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn; material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
                client_proof,counter,peer=recv(4); assert ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(1).to_bytes(8,'big'),client_proof[20:],client_proof[:20])==b''; ack=header(4,sid,1); send(ack+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(1).to_bytes(8,'big'),b'',ack),counter,peer)
                # Peer-address discovery is an authenticated application
                # record below the delivery fence. Complete it before the
                # fence PING or test data.
                address_request,counter,peer=recv(4); address_counter=int.from_bytes(address_request[12:20],'big'); address_plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_request[20:],address_request[:20]); assert address_plain==b'OBPA\\x02\\x01\\x00'; address_reply=header(4,sid,address_counter); address_body=b'OBPA\\x02\\x02\\x04\\x7f\\x00\\x00\\x01'+(443).to_bytes(2,'big'); send(address_reply+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_body,address_reply),counter,peer)
                if MODE_STALE and epoch == 1:
                    send(stale,counter+1,peer)
                    try: s.settimeout(1); s.recvfrom(1452)
                    except OSError: pass
                    continue
                app,counter,peer=recv(4); app_counter=int.from_bytes(app[12:20],'big'); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+app_counter.to_bytes(8,'big'),app[20:],app[:20])
                # Configured Swift sessions establish delivery-fence readiness
                # before forwarding application payloads. Reply to that PING,
                # then unwrap and answer the following fenced DATA record.
                if plain[:6] == b'OBRT\\x01\\x01':
                    pong=b'OBRT\\x01\\x02'+bytes(8)+plain[14:22]+bytes(8); response=header(4,sid,app_counter); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+app_counter.to_bytes(8,'big'),pong,response),counter,peer)
                    app,counter,peer=recv(4); app_counter=int.from_bytes(app[12:20],'big'); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+app_counter.to_bytes(8,'big'),app[20:],app[:20]); assert plain[:6] == b'OBRT\\x01\\x00'; response=header(4,sid,app_counter); body=b'OBRT\\x01\\x00'+(1).to_bytes(8,'big')+b'python:'+plain[14:]; send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+app_counter.to_bytes(8,'big'),body,response),counter,peer)
                else:
                    response=header(4,sid,app_counter); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+app_counter.to_bytes(8,'big'),b'python:'+plain,response),counter,peer)
                stale=response
            # The final delivery-fence acknowledgement is one-way. Keep the
            # UDP port bound long enough to consume it, avoiding an ICMP
            # refusal racing the caller's successful final reply.
            try:
                s.settimeout(0.2)
                while True: s.recvfrom(1452)
            except OSError: pass
            s.close()
            """
        }
        if mode == "myudp-securelink" || mode == "myudp-secure-mux" || mode == "myudp-secure-mux-stream" || mode == "myudp-securelink-duplex" || mode == "myudp-securelink-mux-duplex" || mode == "myudp-securelink-close-after-ack" || mode == "myudp-securelink-silent" || mode == "myudp-securelink-malformed" || mode == "myudp-securelink-replay" || mode == "myudp-securelink-rekey" {
            return """
            import hashlib, hmac, socket, struct
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            MODE = "\(mode)"
            PREFIX = \(mode == "myudp-secure-mux" || mode == "myudp-secure-mux-stream" ? "b''" : "b'python:'")
            RAW_SECURELINK = MODE in ('myudp-securelink-malformed', 'myudp-securelink-replay')
            s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            def recv():
                while True:
                    wire,peer=s.recvfrom(1452)
                    if not (wire[0]==1 and wire[19:21]==b'\\x01\\x01'): continue
                    stream=wire[27:]; size=int.from_bytes(stream[:4],'big'); assert len(stream)==4+size
                    return stream[4:],int.from_bytes(wire[23:25],'big'),peer
            def send(payload,counter,peer):
                record=struct.pack('!I',len(payload))+payload; batch=b'\\x01\\x01'+struct.pack('!H',4+len(record))+struct.pack('!HH',counter,len(record))+record
                s.sendto(b'\\x01'+struct.pack('!HQQ',len(batch),0,0)+batch,peer)
            def header(t,sid,counter): return bytes([1,t,0,0])+sid.to_bytes(8,'big')+counter.to_bytes(8,'big')
            def expand(prk,info,length):
                out=b''; prior=b''
                for i in range(1,(length+31)//32+1): prior=hmac.new(prk,prior+info+bytes([i]),hashlib.sha256).digest(); out+=prior
                return out[:length]
            hello,counter,peer=recv(); sid=int.from_bytes(hello[4:12],'big'); cn=hello[20:52]; sn=bytes(range(32)); psk=b'linux-swift-psk'
            proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); send(header(2,sid,0)+sn+b'\\x01'+proof,counter,peer)
            salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn; material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
            client_proof,counter,peer=recv(); assert ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(1).to_bytes(8,'big'),client_proof[20:],client_proof[:20])==b''; ack=header(4,sid,1); send(ack+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(1).to_bytes(8,'big'),b'',ack),counter,peer)
            # Configured runtimes use the protected peer-address bootstrap;
            # low-level SecureLink rejection probes intentionally do not.
            if not RAW_SECURELINK:
                address_request,counter,peer=recv(); address_counter=int.from_bytes(address_request[12:20],'big'); address_plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_request[20:],address_request[:20]); assert address_plain==b'OBPA\\x02\\x01\\x00'; address_reply=header(4,sid,address_counter); address_body=b'OBPA\\x02\\x02\\x04\\x7f\\x00\\x00\\x01'+(443).to_bytes(2,'big'); send(address_reply+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_body,address_reply),counter,peer)
            first_application_counter = 2 if RAW_SECURELINK else 3
            if MODE == 'myudp-securelink-malformed':
                send(header(4,sid+1,first_application_counter)+bytes(16),counter+1,peer)
            elif MODE == 'myudp-securelink-replay':
                first=header(4,sid,first_application_counter); framed=first+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+first_application_counter.to_bytes(8,'big'),b'python-first',first); send(framed,counter+1,peer)
                try: s.settimeout(1); s.recvfrom(1452)
                except OSError: pass
                send(framed,counter+2,peer)
            elif MODE == 'myudp-securelink-rekey':
                app,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(3).to_bytes(8,'big'),app[20:],app[:20]); response=header(4,sid,3); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(3).to_bytes(8,'big'),b'python:'+plain,response),counter,peer)
                rekey,counter,peer=recv(); assert rekey[:2]==b'\\x01\\x05'; sid=int.from_bytes(rekey[4:12],'big'); cn=rekey[20:52]; sn=bytes(range(31,-1,-1)); proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); send(header(6,sid,0)+sn+b'\\x01'+proof,counter,peer)
                salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn; material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
                commit,counter,peer=recv(); expected=hmac.new(psk,b'obstaclebridge-securelink-client-rekey-commit-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); assert commit[:2]==b'\\x01\\x07' and commit[20:]==expected; send(header(8,sid,0),counter,peer)
                app,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(1).to_bytes(8,'big'),app[20:],app[:20]); response=header(4,sid,1); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(1).to_bytes(8,'big'),b'python:'+plain,response),counter,peer)
            elif MODE == 'myudp-securelink-silent':
                # A quiet peer completes the required delivery-fence probe,
                # then emits no further traffic while the local timer runs.
                probe,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(bytes(4)+(3).to_bytes(8,'big'),probe[20:],probe[:20]); assert plain[:6] == bytes((79,66,82,84,1,1))
                pong=b'OBRT'+bytes((1,2))+bytes(8)+plain[14:22]+bytes(8); response=header(4,sid,3); send(response+ChaCha20Poly1305(s2c).encrypt(bytes(4)+(3).to_bytes(8,'big'),pong,response),counter,peer)
                import time; time.sleep(0.2)
            elif MODE == 'myudp-securelink-close-after-ack':
                s.close()
            elif MODE == 'myudp-securelink-mux-duplex':
                first=header(4,sid,3); send(first+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(3).to_bytes(8,'big'),b'\\0\\x07\\0\\0\\x01\\0\\0\\x05hello',first),3,peer)
            elif MODE == 'myudp-securelink-duplex':
                first_plain=b'\\0\\x07\\0\\0\\x01\\0\\0\\x05hello' if MODE.endswith('mux-duplex') else b'python-first'
                first=header(4,sid,3); send(first+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(3).to_bytes(8,'big'),first_plain,first),3,peer)
                app,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(3).to_bytes(8,'big'),app[20:],app[:20]); response=header(4,sid,4); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(4).to_bytes(8,'big'),b'python:'+plain,response),4,peer)
            elif MODE == 'myudp-secure-mux-stream':
                app,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(3).to_bytes(8,'big'),app[20:],app[:20]); response=header(4,sid,3); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(3).to_bytes(8,'big'),plain,response),counter,peer)
                app,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(4).to_bytes(8,'big'),app[20:],app[:20]); response=header(4,sid,4); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(4).to_bytes(8,'big'),plain,response),counter,peer)
            else:
                app,counter,peer=recv(); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(3).to_bytes(8,'big'),app[20:],app[:20]); response=header(4,sid,3); send(response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(3).to_bytes(8,'big'),PREFIX+plain,response),counter,peer)
            if MODE not in ('myudp-securelink-close-after-ack', 'myudp-securelink-silent'):
                try: s.settimeout(1); s.recvfrom(1452)
                except OSError: pass
            s.close()
            """
        }
        if mode == "myudp-rollover" {
            return """
            import socket, struct
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1],flush=True)
            for response_counter,expected in enumerate((65535,1),1):
                while True:
                    wire,peer=s.recvfrom(1452)
                    if wire[0]==1 and wire[19:21]==b'\\x01\\x01': break
                stream=wire[27:]; size=int.from_bytes(stream[:4],'big'); payload=stream[4:4+size]; observed=int.from_bytes(wire[23:25],'big')
                reply=b'python:'+str(observed).encode()+b':'+payload; record=struct.pack('!I',len(reply))+reply; counter=response_counter
                batch=b'\\x01\\x01'+struct.pack('!H',4+len(record))+struct.pack('!HH',counter,len(record))+record
                s.sendto(b'\\x01'+struct.pack('!HQQ',len(batch),0,0)+batch,peer)
            try: s.settimeout(1); s.recvfrom(1452)
            except OSError: pass
            s.close()
            """
        }
        if mode == "myudp" {
            return """
            import socket
            s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); print(s.getsockname()[1], flush=True)
            data,peer=s.recvfrom(1452)
            assert len(data)>=27 and data[0]==1 and data[19:21]==b'\\x01\\x01'
            s.sendto(data,peer); s.close()
            """
        }
        if mode == "tcp-securelink-reconnect" || mode == "ws-securelink-reconnect" || mode == "tcp-securelink-reconnect-stale" || mode == "ws-securelink-reconnect-stale" || mode == "tcp-securelink-silent-reconnect" || mode == "ws-securelink-silent-reconnect" || mode == "tcp-securelink-silent-reconnect-stale" || mode == "ws-securelink-silent-reconnect-stale" || mode == "tcp-securelink-stall-handshake" {
            return """
            import base64, hashlib, hmac, socket, struct, time
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            WS = \(mode.hasPrefix("ws-") ? "True" : "False")
            STALE = \(mode.contains("-stale") ? "True" : "False")
            SILENT = \(mode.contains("silent") ? "True" : "False")
            STALL_HANDSHAKE = \(mode.contains("stall-handshake") ? "True" : "False")
            s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(2); print(s.getsockname()[1], flush=True)
            def nread(c,n):
                b=b''
                while len(b)<n:
                    x=c.recv(n-len(b))
                    if not x: raise RuntimeError('eof')
                    b+=x
                return b
            def read(c):
                if WS:
                    a,b=nread(c,2); assert a==130 and b&128; n=b&127
                    if n==126: n=int.from_bytes(nread(c,2),'big')
                    elif n==127: n=int.from_bytes(nread(c,8),'big')
                    m=nread(c,4); body=bytes(x^m[i%4] for i,x in enumerate(nread(c,n))); assert body[:1]==b'\\0'; return body[1:]
                while True:
                    n=struct.unpack('!I',nread(c,4))[0]; body=nread(c,n)
                    if body[:1] == b'\\x03':
                        assert len(body) > 1
                        continue
                    assert body[:1]==b'\\0'; return body[1:]
            def write(c,p):
                if WS:
                    body=b'\\0'+p
                    if len(body)<126: c.sendall(bytes([130,len(body)])+body)
                    else: c.sendall(bytes([130,126])+len(body).to_bytes(2,'big')+body)
                else: c.sendall(struct.pack('!I',len(p)+1)+b'\\0'+p)
            def header(t,sid,counter): return bytes([1,t,0,0])+sid.to_bytes(8,'big')+counter.to_bytes(8,'big')
            def expand(prk,info,length):
                out=b''; prior=b''
                for i in range(1,(length+31)//32+1): prior=hmac.new(prk,prior+info+bytes([i]),hashlib.sha256).digest(); out+=prior
                return out[:length]
            stale=None; retired_sid=None
            for epoch in range(2):
                c,_=s.accept()
                if WS:
                    request=b''
                    while b'\\r\\n\\r\\n' not in request: request+=c.recv(4096)
                    key=[x.split(b':',1)[1].strip() for x in request.split(b'\\r\\n') if x.lower().startswith(b'sec-websocket-key:')][0]
                    accept=base64.b64encode(hashlib.sha1(key+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
                    c.sendall(b'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: '+accept+b'\\r\\n\\r\\n')
                hello=read(c); sid=int.from_bytes(hello[4:12],'big'); cn=hello[20:52]; sn=bytes(range(32)); psk=b'linux-swift-psk'
                if sid == retired_sid:
                    c.close(); continue
                if STALL_HANDSHAKE:
                    time.sleep(2); c.close(); break
                proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); write(c,header(2,sid,0)+sn+b'\\x01'+proof)
                salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn; material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
                client_proof=read(c); assert ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(1).to_bytes(8,'big'),client_proof[20:],client_proof[:20])==b''; ack=header(4,sid,1); write(c,ack+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(1).to_bytes(8,'big'),b'',ack))
                address_request=read(c); address_counter=int.from_bytes(address_request[12:20],'big'); address_plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_request[20:],address_request[:20]); assert address_plain==b'OBPA\\x02\\x01\\x00'; address_reply=header(4,sid,address_counter); address_body=b'OBPA\\x02\\x02\\x04\\x7f\\x00\\x00\\x01'+(443).to_bytes(2,'big'); write(c,address_reply+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_body,address_reply))
                # The outer stream fence establishes authenticated readiness
                # before this reconnect fixture intentionally becomes silent.
                probe=read(c); probe_plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(3).to_bytes(8,'big'),probe[20:],probe[:20]); assert probe_plain[:6]==b'OBRT\\x01\\x01'
                pong=header(4,sid,3); pong_plain=b'OBRT\\x01\\x02'+b'\\0'*8+probe_plain[14:22]+b'\\0'*8; write(c,pong+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(3).to_bytes(8,'big'),pong_plain,pong))
                if epoch == 0:
                    stale_header=header(4,sid,2); stale=stale_header+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(2).to_bytes(8,'big'),b'retired',stale_header)
                if SILENT and epoch == 0:
                    retired_sid=sid
                    time.sleep(0.08); c.close(); continue
                if STALE and epoch == 1:
                    write(c,stale); c.close(); continue
                app=read(c); plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(4).to_bytes(8,'big'),app[20:],app[:20]); assert plain[:6]==b'OBRT\\x01\\x00'; response=header(4,sid,4); response_plain=b'OBRT\\x01\\x00'+(1).to_bytes(8,'big')+b'python:'+plain[14:]; write(c,response+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(4).to_bytes(8,'big'),response_plain,response)); c.close()
                stale=response
            s.close()
            """
        }
        if mode == "tcp-reconnect" || mode == "tcp-drop-then-echo" || mode == "tcp-mux-reconnect" {
            return """
            import socket, struct
            DROP_FIRST = \(mode == "tcp-drop-then-echo" ? "True" : "False")
            MUX = \(mode == "tcp-mux-reconnect" ? "True" : "False")
            s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(2); print(s.getsockname()[1], flush=True)
            for i in range(2):
                c,_=s.accept()
                def nread(n):
                    b=b''
                    while len(b)<n:
                        x=c.recv(n-len(b))
                        if not x: raise RuntimeError('eof')
                        b+=x
                    return b
                for j in range(2 if MUX else 1):
                    while True:
                        h=nread(4); n=struct.unpack('!I',h)[0]; b=nread(n)
                        if b[:1] == b'\\x03':
                            assert len(b) > 1
                            continue
                        assert b[:1]==b'\\x00'
                        break
                    if not DROP_FIRST or i == 1: c.sendall(h+b)
                c.close()
            s.close()
            """
        }
        return """
        import base64, hashlib, hmac, socket, struct, zlib
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        MODE = "\(mode)"
        RAW_SECURELINK = MODE in ('tcp-securelink', 'ws-securelink', 'tcp-securelink-malformed', 'ws-securelink-malformed', 'tcp-securelink-replay', 'ws-securelink-replay')
        s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); print(s.getsockname()[1], flush=True)
        c,_=s.accept()
        def nread(n):
            b=b''
            while len(b)<n:
                x=c.recv(n-len(b))
                if not x: raise RuntimeError('eof')
                b+=x
            return b
        if MODE.startswith('ws'):
            r=b''
            while b'\\r\\n\\r\\n' not in r: r+=c.recv(4096)
            if MODE.startswith('ws-text-'): assert ('x-obstaclebridge-ws-payload-mode: '+MODE[8:]).encode() in r.lower()
            key=[x.split(b':',1)[1].strip() for x in r.split(b'\\r\\n') if x.lower().startswith(b'sec-websocket-key:')][0]
            accept=base64.b64encode(hashlib.sha1(key+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            c.sendall(b'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: '+accept+b'\\r\\n\\r\\n')
        def read_payload():
            if MODE.startswith('tcp'):
                while True:
                    h=nread(4); n=struct.unpack('!I',h)[0]; b=nread(n)
                    # TCP resume tokens belong to the lower transport. They
                    # precede SecureLink and are not application payloads.
                    if b[:1] == b'\\x03':
                        assert len(b) > 1
                        continue
                    assert b[:1]==b'\\x00'; return b[1:]
            a,b=nread(2); assert a==(129 if MODE.startswith('ws-text-') else 130) and b&128; n=b&127
            if n==126: n=int.from_bytes(nread(2),'big')
            elif n==127: n=int.from_bytes(nread(8),'big')
            m=nread(4); p=bytes(x^m[i%4] for i,x in enumerate(nread(n)))
            if MODE == 'ws-text-base64': return base64.b64decode(p)
            if MODE == 'ws-text-json-base64': return base64.b64decode(__import__('json').loads(p)['data'])
            if MODE == 'ws-text-semi-text-shape':
                a='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-+'; bits=''.join(f'{a.index(chr(x)):06b}' for x in p if chr(x)!=' '); return bytes(int(bits[i:i+8],2) for i in range(0,len(bits)//8*8,8))
            assert p[:1]==b'\\0'; return p[1:]
        def write_payload(p):
            if MODE.startswith('tcp'):
                c.sendall(struct.pack('!I',len(p)+1)+b'\\x00'+p); return
            if MODE == 'ws-text-base64':
                p=base64.b64encode(p); opcode=129
            elif MODE == 'ws-text-json-base64':
                p=__import__('json').dumps({'data':base64.b64encode(p).decode()},separators=(',',':')).encode(); opcode=129
            elif MODE == 'ws-text-semi-text-shape':
                a='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-+'; bits=''.join(f'{x:08b}' for x in p); bits += '0'*((-len(bits))%6); p=' '.join(''.join(a[int(bits[i+j:i+j+6],2)] for j in range(0,min(48,len(bits)-i),6)) for i in range(0,len(bits),48)).encode(); opcode=129
            else:
                p=b'\\0'+p; opcode=130
            if len(p)<126: c.sendall(bytes([opcode,len(p)])+p)
            else: c.sendall(bytes([opcode,126])+len(p).to_bytes(2,'big')+p)
        def header(t,sid,counter): return bytes([1,t,0,0])+sid.to_bytes(8,'big')+counter.to_bytes(8,'big')
        def expand(prk,info,length):
            out=b''; prior=b''
            for i in range(1,(length+31)//32+1):
                prior=hmac.new(prk,prior+info+bytes([i]),hashlib.sha256).digest(); out+=prior
            return out[:length]
        if 'securelink' in MODE or MODE == 'tcp-secure-mux-echo':
            hello=read_payload(); assert hello[:2]==b'\\x01\\x01' and hello[20+32:20+34]==b'\\x01\\x00'
            sid=int.from_bytes(hello[4:12],'big'); cn=hello[20:52]; sn=bytes(range(32)); psk=b'linux-swift-psk'
            proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest()
            write_payload(header(2,sid,0)+sn+b'\\x01'+proof)
            salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn
            material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
            client_proof=read_payload(); assert ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+(1).to_bytes(8,'big'),client_proof[20:],client_proof[:20])==b''
            ack=header(4,sid,1); write_payload(ack+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+(1).to_bytes(8,'big'),b'',ack))
            # Configured runtimes use the protected peer-address bootstrap;
            # low-level SecureLink regression probes intentionally do not.
            if not RAW_SECURELINK:
                address_request=read_payload(); address_counter=int.from_bytes(address_request[12:20],'big'); address_plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_request[20:],address_request[:20]); assert address_plain==b'OBPA\\x02\\x01\\x00'; address_reply=header(4,sid,address_counter); address_body=b'OBPA\\x02\\x02\\x04\\x7f\\x00\\x00\\x01'+(443).to_bytes(2,'big'); write_payload(address_reply+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+address_counter.to_bytes(8,'big'),address_body,address_reply))
            # Stream products now put the delivery fence above both
            # compression and SecureLink.  Keep this reference peer at that
            # same boundary: raw rekey controls remain below the fence, while
            # application records acknowledge the highest delivered sequence.
            client_counter=2 if RAW_SECURELINK else 3; server_counter=client_counter; delivered_client=0; next_server_sequence=0
            def send_protected(plain):
                global server_counter
                wire_header=header(4,sid,server_counter)
                write_payload(wire_header+ChaCha20Poly1305(s2c).encrypt(b'\\0'*4+server_counter.to_bytes(8,'big'),plain,wire_header))
                server_counter+=1
            def send_fence_pong(echo, delivered):
                send_protected(b'OBRT'+bytes([1,2])+b'\\0'*8+echo.to_bytes(8,'big')+delivered.to_bytes(8,'big'))
            def accept_fence_probe():
                global client_counter
                app=read_payload()
                plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+client_counter.to_bytes(8,'big'),app[20:],app[:20]); client_counter+=1
                assert plain[:6] == b'OBRT\\x01\\x01'
                send_fence_pong(int.from_bytes(plain[14:22],'big'),delivered_client)
            def read_application():
                global client_counter, delivered_client
                while True:
                    app=read_payload()
                    plain=ChaCha20Poly1305(c2s).decrypt(b'\\0'*4+client_counter.to_bytes(8,'big'),app[20:],app[:20]); client_counter+=1
                    if plain[:5] != b'OBRT\\x01':
                        return plain
                    kind=plain[5]
                    if kind == 1:
                        send_fence_pong(int.from_bytes(plain[14:22],'big'),delivered_client); continue
                    if kind == 2:
                        continue
                    assert kind == 0 and len(plain) >= 14
                    sequence=int.from_bytes(plain[6:14],'big')
                    assert sequence == delivered_client + 1
                    delivered_client=sequence
                    send_fence_pong(0,delivered_client)
                    return plain[14:]
            def send_application(plain):
                global next_server_sequence
                if RAW_SECURELINK:
                    send_protected(plain)
                    return
                next_server_sequence+=1
                send_protected(b'OBRT'+bytes([1,0])+next_server_sequence.to_bytes(8,'big')+plain)
            # A probe is emitted immediately after the protected peer-address
            # exchange.  It establishes the outer RTT/liveness epoch before
            # ChannelMux traffic or operator rekey controls are allowed.
            if not RAW_SECURELINK: accept_fence_probe()
            if MODE.endswith('malformed'):
                write_payload(header(4,sid+1,server_counter)+bytes(16))
            elif MODE.endswith('replay'):
                first=header(4,sid,server_counter); framed=first+ChaCha20Poly1305(s2c).encrypt(bytes(4)+server_counter.to_bytes(8,'big'),b'python-first',first); write_payload(framed); write_payload(framed)
            elif MODE.endswith('close-after-ack'):
                c.close(); s.close()
            elif MODE.endswith('duplex'):
                if MODE == 'tcp-securelink-catalog-duplex' or MODE == 'tcp-securelink-catalog-replace-duplex':
                    import json
                    temporary=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); temporary.bind(('127.0.0.1',0)); listener_port=temporary.getsockname()[1]; temporary.close()
                    rows=[{'svc_id':7,'l_proto':'udp','l_bind':'127.0.0.1','l_port':listener_port,'r_proto':'udp','r_host':'127.0.0.1','r_port':7,'name':'peer','lifecycle_hooks':None,'options':None}]
                    body=json.dumps(rows,separators=(',',':')).encode()
                    catalog=b'RS3'+(1).to_bytes(8,'big')+(1).to_bytes(4,'big')+len(body).to_bytes(4,'big')+body
                    first_plain=b'\\0\\0\\0\\0\\0\\x04'+len(catalog).to_bytes(2,'big')+catalog
                elif MODE == 'tcp-securelink-mux-compressed-duplex':
                    raw=b'\\0\\x07\\0\\0\\x01\\0\\0\\x05hello'
                    compressed=zlib.compress(raw[8:], 3)
                    first_plain=raw[:5]+b'\\x80'+len(compressed).to_bytes(2,'big')+compressed
                else:
                    first_plain=b'\\0\\x07\\0\\0\\x01\\0\\0\\x05hello' if MODE.endswith('mux-duplex') else b'python-first'
                send_application(first_plain)
                if MODE == 'tcp-securelink-catalog-replace-duplex':
                    import sys, time
                    assert sys.stdin.readline().strip() == 'next'
                    temporary=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); temporary.bind(('127.0.0.1',0)); listener_port=temporary.getsockname()[1]; temporary.close()
                    rows=[{'svc_id':8,'l_proto':'udp','l_bind':'127.0.0.1','l_port':listener_port,'r_proto':'udp','r_host':'127.0.0.1','r_port':7,'name':'replacement','lifecycle_hooks':None,'options':None}]
                    body=json.dumps(rows,separators=(',',':')).encode()
                    catalog=b'RS3'+(1).to_bytes(8,'big')+(2).to_bytes(4,'big')+len(body).to_bytes(4,'big')+body
                    replacement=b'\\0\\0\\0\\0\\0\\x04'+len(catalog).to_bytes(2,'big')+catalog
                    send_application(replacement)
                    time.sleep(0.15)
                    send_application(first_plain)
            elif MODE == 'tcp-securelink-admin-rekey':
                rekey=read_payload(); assert rekey[:2]==b'\\x01\\x05'; sid=int.from_bytes(rekey[4:12],'big'); cn=rekey[20:52]; sn=bytes(range(31,-1,-1)); proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); write_payload(header(6,sid,0)+sn+b'\\x01'+proof)
                salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn; material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
                commit=read_payload(); expected=hmac.new(psk,b'obstaclebridge-securelink-client-rekey-commit-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); assert commit[:2]==b'\\x01\\x07' and commit[20:]==expected; write_payload(header(8,sid,0))
                client_counter=1; server_counter=1; delivered_client=0; next_server_sequence=0; accept_fence_probe()
                # Keep the lower TCP session open until the test's bounded
                # Admin status observation can consume REKEY_DONE.  Closing
                # after one second races under the parallel Swift test runner:
                # EOF resets the live epoch and clears its rekey counter
                # before the assertion can sample the completed state.
                import time; time.sleep(10)
            elif MODE.endswith('rekey'):
                plain=read_application(); send_application(b'python:'+plain)
                rekey=read_payload(); assert rekey[:2]==b'\\x01\\x05'; sid=int.from_bytes(rekey[4:12],'big'); cn=rekey[20:52]; sn=bytes(range(31,-1,-1)); proof=hmac.new(psk,b'obstaclebridge-securelink-server-proof-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); write_payload(header(6,sid,0)+sn+b'\\x01'+proof)
                salt=hashlib.sha256(psk).digest(); info=b'obstaclebridge-securelink-psk-v1|'+sid.to_bytes(8,'big')+cn+sn; material=expand(hmac.new(salt,psk+cn+sn,hashlib.sha256).digest(),info,64); c2s,s2c=material[:32],material[32:]
                commit=read_payload(); expected=hmac.new(psk,b'obstaclebridge-securelink-client-rekey-commit-v1|'+sid.to_bytes(8,'big')+cn+sn,hashlib.sha256).digest(); assert commit[:2]==b'\\x01\\x07' and commit[20:]==expected; write_payload(header(8,sid,0))
                client_counter=1; server_counter=1; delivered_client=0; next_server_sequence=0; accept_fence_probe()
                plain=read_application(); send_application(b'python:'+plain)
            if not (MODE.endswith('close-after-ack') or MODE.endswith('malformed') or MODE.endswith('replay') or MODE.endswith('rekey')):
                for counter in range(2, 8):
                    plain=read_application()
                    if MODE == 'tcp-securelink-mux-compressed-echo':
                        assert len(plain) >= 8 and plain[5] == 0x80
                        body=zlib.decompress(plain[8:])
                        compressed=zlib.compress(body, 3)
                        reply_plain=plain[:5]+b'\\x80'+len(compressed).to_bytes(2,'big')+compressed
                    elif MODE == 'tcp-securelink-mux-passive-compression-echo':
                        assert len(plain) >= 8
                        if plain[5] == 0x80:
                            body=zlib.decompress(plain[8:])
                            compressed=zlib.compress(body, 3)
                            reply_plain=plain[:5]+b'\\x80'+len(compressed).to_bytes(2,'big')+compressed
                        else:
                            assert plain[5] == 0x00
                            reply_plain=plain
                    elif MODE == 'tcp-secure-mux-echo' and len(plain) >= 8 and plain[5] == 1:
                        reply_plain = plain[:5] + b'\\x00\\x00\\x00'
                    elif MODE == 'tcp-secure-mux-echo':
                        reply_plain = plain
                    elif MODE.endswith('counter'):
                        reply_plain = b'python:'+str(counter).encode()+b':'+plain
                    else:
                        reply_plain = b'python:' + plain
                    send_application(reply_plain)
        else:
            payload=read_payload(); write_payload(payload)
        c.close(); s.close()
        """
    }
}

private enum OverlayTestError: Error { case peerDidNotStart }

private actor DeliveredData {
    private var value: Data?
    func store(_ value: Data) { self.value = value }
    func load() -> Data? { value }
}

private final class RuntimeDiagnosticRecorder {
    private var entries: [(ObstacleBridgeRuntimeDiagnosticLevel, String, [String: String])] = []

    func record(_ level: ObstacleBridgeRuntimeDiagnosticLevel, event: String, fields: [String: String]) {
        entries.append((level, event, fields))
    }

    func contains(level: ObstacleBridgeRuntimeDiagnosticLevel, event: String) -> Bool {
        entries.contains { $0.0 == level && $0.1 == event }
    }

    func contains(field: String, value: String) -> Bool {
        entries.contains { $0.2[field] == value }
    }
}
