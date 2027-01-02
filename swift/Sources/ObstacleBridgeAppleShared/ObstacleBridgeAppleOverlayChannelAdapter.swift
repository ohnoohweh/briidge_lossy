import Foundation
import Network

extension ObstacleBridgeOverlayChannelCore {
    static func handleTCPTransportEvent(
        _ event: ObstacleBridgeChannelMuxTCPTransportOwner.TransportEvent,
        tcpConnectionStates: inout [Int: ObstacleBridgeOverlayConnectionState],
        serviceNameByID: [Int: String]
    ) {
        switch event {
        case .clientAccepted(let chanID, let spec, let connected):
            tcpConnectionStates[chanID] = ObstacleBridgeOverlayConnectionSupport.makeState(
                proto: "tcp", role: "client", chanID: chanID, spec: spec,
                serviceName: serviceName(spec, serviceNameByID: serviceNameByID),
                state: connected ? "connected" : "connecting", localHost: nil, localPort: nil
            )
        case .clientConnected(let chanID, let localHost, let localPort):
            ObstacleBridgeOverlayConnectionSupport.updateConnectedState(states: &tcpConnectionStates, proto: "tcp", chanID: chanID, localHost: localHost, localPort: localPort)
        case .clientInbound(let chanID, let bytes), .serverInbound(let chanID, let bytes):
            ObstacleBridgeOverlayConnectionSupport.recordTraffic(states: &tcpConnectionStates, proto: "tcp", chanID: chanID, direction: "inbound", bytes: bytes)
        case .clientOutbound(let chanID, let bytes), .serverOutbound(let chanID, let bytes):
            ObstacleBridgeOverlayConnectionSupport.recordTraffic(states: &tcpConnectionStates, proto: "tcp", chanID: chanID, direction: "outbound", bytes: bytes)
        case .clientClosed(let chanID), .serverClosed(let chanID):
            tcpConnectionStates.removeValue(forKey: chanID)
        case .serverConnected(let chanID):
            ObstacleBridgeOverlayConnectionSupport.updateConnectedState(states: &tcpConnectionStates, proto: "tcp", chanID: chanID, localHost: nil, localPort: nil)
        }
    }

    @discardableResult
    static func acceptLocalTCPConnection(
        _ connection: NWConnection,
        spec: ObstacleBridgeChannelMuxCodec.ServiceSpec,
        listenerHost: String,
        listenerPort: Int,
        tcpTransportOwner: ObstacleBridgeChannelMuxTCPTransportOwner,
        tcpConnectionStates: inout [Int: ObstacleBridgeOverlayConnectionState],
        serviceNameByID: [Int: String],
        cancelConnection: (NWConnection) -> Void
    ) -> Bool {
        if let chanID = tcpTransportOwner.acceptLocalConnection(connection, spec: spec) {
            tcpConnectionStates[chanID] = ObstacleBridgeOverlayConnectionSupport.makeState(
                proto: "tcp",
                role: "server",
                chanID: chanID,
                spec: spec,
                serviceName: serviceName(spec, serviceNameByID: serviceNameByID),
                state: "connecting",
                localHost: listenerHost,
                localPort: listenerPort
            )
            return true
        }
        cancelConnection(connection)
        return false
    }
}
#if OB_IPSERVER_SWIFT_PROBE
import Foundation

extension ObstacleBridgeOverlayChannelCore {
    // The test app constructs the adapter before starting its serial owner and
    // shuts that owner down on its queue after the last test connection.
    static func simulatorTestOverlayAdapter(psk: String?) -> ObstacleBridgeOverlayLayerTransportAdapter {
        let secure = psk.map {
            ObstacleBridgeSecureLinkPskTransportAdapter(
                runtime: ObstacleBridgeSecureLinkPskRuntime(clientMode: true, psk: $0)
            )
        }
        return ObstacleBridgeOverlayLayerTransportAdapter(
            secureLinkAdapter: secure,
            peerAddressRuntime: ObstacleBridgePeerAddressProtocolRuntime(clientMode: true),
            deliveryFenceEnabled: true
        )
    }
}

/// Bounded packet-preserving queue used only by the simulator test build.
final class ObstacleBridgeSimulatorPacketQueue {
    private let lock = NSLock()
    private let packets: ObstacleBridgeBoundedDataFIFO
    private var dropped = 0

    init(capacity: Int = 1024) {
        self.packets = ObstacleBridgeBoundedDataFIFO(
            limits: .init(maximumItems: capacity, maximumBytes: 8 * 1024 * 1024)
        )
    }

    func append(_ packet: Data) {
        lock.lock()
        defer { lock.unlock() }
        if !packets.append(packet) { dropped += 1 }
    }

    func take() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return packets.popFirst()
    }

    func dropCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return dropped
    }

    func clear() {
        lock.lock()
        defer { lock.unlock() }
        packets.removeAll()
        dropped = 0
    }
}
#endif
