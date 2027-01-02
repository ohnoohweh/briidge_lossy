#if OB_IPSERVER_SWIFT_PROBE && targetEnvironment(simulator)
import Foundation

/// Test-build-only owner of the same Swift overlay bridge used by IPServer.
/// The application must retain this object until it has stopped the bridge.
@objc(OBSimulatorOverlayTestRuntime)
final class ObstacleBridgeSimulatorOverlayTestRuntime: NSObject {
    private var bridge: PacketTunnelProviderSwiftUDPBridgeProbe?
    private var proxy: ObstacleBridgeProxyServer?
    private let packets = ObstacleBridgeSimulatorPacketQueue()

    private func result(_ payload: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
              let value = String(data: data, encoding: .utf8) else {
            return "{\"ok\":false,\"error\":\"invalid response\"}"
        }
        return value
    }

    @objc(startWithJSON:)
    func start(json: String) -> String {
        guard bridge == nil else { return result(["ok": false, "error": "already started"]) }
        do {
            guard let data = json.data(using: .utf8),
                  let config = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let peerHost = config["peer_host"] as? String, !peerHost.isEmpty,
                  let peerPort = config["peer_port"] as? Int, (1...65535).contains(peerPort),
                  let transport = config["transport"] as? String,
                  ["myudp", "ws", "tcp"].contains(transport) else {
                return result(["ok": false, "error": "invalid test configuration"])
            }
            let runtimeConfig = config["runtime_config"] as? [String: Any] ?? [:]
            let flattened = ObstacleBridgeRuntimeConfig.flatten(runtimeConfig)
            let psk = (config["secure_link_psk"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let adapter = ObstacleBridgeOverlayChannelCore.simulatorTestOverlayAdapter(psk: psk)
            let runtime = try PacketTunnelProviderSwiftUDPBridgeProbe(
                runtimeMode: "swift_udp",
                bindHost: "127.0.0.1",
                bindPort: 0,
                peerHost: peerHost,
                peerPort: peerPort,
                peerResolveFamily: "ipv4",
                mtu: 1400,
                tunIfname: "simulated-tun",
                tunnelAddress: (config["tunnel_address"] as? String) ?? "192.168.106.1",
                tcpServiceSpecs: ObstacleBridgeRuntimeConfig.localTCPServiceSpecs(from: flattened),
                udpServiceSpecs: ObstacleBridgeRuntimeConfig.localUDPServiceSpecs(from: flattened),
                overlayTransport: transport,
                runtimeConfigOverrides: runtimeConfig,
                overlayLayerTransportAdapter: adapter
            )
            runtime.setPacketSink { [weak self] packet in
                self?.packets.append(packet)
            }
            if let proxyPort = config["proxy_port"] as? Int {
                guard (1...65535).contains(proxyPort) else {
                    return result(["ok": false, "error": "invalid proxy port"])
                }
                let server = try ObstacleBridgeProxyServer.simulatorTestProxy(port: proxyPort)
                server.start()
                proxy = server
            }
            bridge = runtime
            runtime.start()
            return result(["ok": true])
        } catch {
            return result(["ok": false, "error": String(describing: error)])
        }
    }

    @objc func status() -> String {
        guard let bridge else { return result(["ok": false, "error": "not started"]) }
        let dropped = packets.dropCount()
        return result(["ok": true, "overlay_connected": bridge.overlayEstablished(),
                       "application_ready": bridge.applicationReady(), "dropped_packets": dropped,
                       "proxy": proxy?.snapshot() ?? [:], "secure_link": bridge.secureLinkStatus()])
    }

    @objc(sendPacketBase64:)
    func sendPacket(base64: String) -> Bool {
        guard let bridge, let packet = Data(base64Encoded: base64), !packet.isEmpty else { return false }
        bridge.sendTunPacket(packet)
        return true
    }

    @objc func takePacketBase64() -> String? {
        return packets.take()?.base64EncodedString()
    }

    @objc func stop() {
        NSLog("Simulator overlay test: stopping bridge")
        bridge?.stop()
        bridge = nil
        NSLog("Simulator overlay test: stopping proxy")
        proxy?.stop()
        proxy = nil
        packets.clear()
        NSLog("Simulator overlay test: stopped")
    }
}
#endif
