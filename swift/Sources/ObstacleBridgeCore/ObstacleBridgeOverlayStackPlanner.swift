import Foundation

public enum ObstacleBridgeOverlayStackPlannerError: Error, LocalizedError {
    case unsupportedOverlayTransports([String])
    case multiTransportClient
    case unsupportedSecureLinkMode(String)
    case unsupportedSecureLinkTransport(String, String)
    case missingSecureLinkPSK
    case unsupportedCompressAlgo(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedOverlayTransports(let transports):
            return "Unsupported overlay transport(s): \(transports.joined(separator: ", "))"
        case .multiTransportClient:
            return "Multiple --overlay-transport values are currently supported only for listening instances without configured transport peers."
        case .unsupportedSecureLinkMode(let mode):
            return "secure_link_mode=\(mode) is not implemented yet"
        case .unsupportedSecureLinkTransport(let mode, let transport):
            return "secure_link_mode=\(mode) is not supported for overlay_transport=\(transport)"
        case .missingSecureLinkPSK:
            return "secure_link_mode=psk requires --secure-link-psk"
        case .unsupportedCompressAlgo(let algo):
            return "compress_layer_algo=\(algo) is not implemented yet"
        }
    }
}

public final class ObstacleBridgeOverlayStackPlanner {
    public struct TransportPlan {
        public let transport: String
        public let peerHost: String?
        public let secureLinkMode: String?
        public let compressWrapped: Bool
        public let compressConfiguredEnabled: Bool
        public let layersTopDown: [String]
    }

    private static let allowedTransports: Set<String> = ["myudp", "tcp", "quic", "ws"]
    private static let secureLinkTransports: Set<String> = ["myudp", "tcp", "ws", "quic"]

    public static func parseOverlayTransports(raw: String, hasConfiguredPeerByTransport: [String: Bool]) throws -> [String] {
        let trimmed = raw.isEmpty ? "myudp" : raw
        var parts = trimmed.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        parts.removeAll { $0.isEmpty }
        if parts.isEmpty {
            parts = ["myudp"]
        }
        let bad = Array(Set(parts.filter { !allowedTransports.contains($0) })).sorted()
        if !bad.isEmpty {
            throw ObstacleBridgeOverlayStackPlannerError.unsupportedOverlayTransports(bad)
        }
        var seen: [String] = []
        for part in parts where !seen.contains(part) {
            seen.append(part)
        }
        if seen.count > 1 && seen.contains(where: { hasConfiguredPeerByTransport[$0] ?? false }) {
            throw ObstacleBridgeOverlayStackPlannerError.multiTransportClient
        }
        return seen
    }

    public static func planTransport(
        transport: String,
        peerHost: String?,
        secureLinkEnabled: Bool,
        secureLinkModeRaw: String,
        secureLinkPSK: String,
        compressLayerEnabled: Bool,
        compressLayerAlgoRaw: String
    ) throws -> TransportPlan {
        let normalizedTransport = transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedPeerHost = normalizeOptionalString(peerHost)
        let normalizedMode = secureLinkModeRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedAlgo = compressLayerAlgoRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        var layersBottomUp = [normalizedTransport]
        var secureLinkMode: String?
        if secureLinkEnabled && normalizedMode != "off" {
            guard ["psk", "cert"].contains(normalizedMode) else {
                throw ObstacleBridgeOverlayStackPlannerError.unsupportedSecureLinkMode(normalizedMode)
            }
            guard secureLinkTransports.contains(normalizedTransport) else {
                throw ObstacleBridgeOverlayStackPlannerError.unsupportedSecureLinkTransport(normalizedMode, normalizedTransport)
            }
            if normalizedMode == "psk" && normalizeOptionalString(secureLinkPSK) == nil {
                throw ObstacleBridgeOverlayStackPlannerError.missingSecureLinkPSK
            }
            secureLinkMode = normalizedMode
            layersBottomUp.append("secure_link_\(normalizedMode)")
        }

        let keepPassiveCompressDecoder = !compressLayerEnabled && normalizedPeerHost == nil
        let compressWrapped = compressLayerEnabled || keepPassiveCompressDecoder
        if compressWrapped {
            guard normalizedAlgo == "zlib" else {
                throw ObstacleBridgeOverlayStackPlannerError.unsupportedCompressAlgo(normalizedAlgo)
            }
            layersBottomUp.append("compress_layer")
        }

        // Peer-address discovery is an application-side control exchange. It
        // must be protected by any configured compression/SecureLink layers,
        // while the delivery fence remains above it.  Keep the declarative
        // plan aligned with the runtime adapter and Python wrapper order.
        layersBottomUp.append("peer_address_protocol")

        // Stream transports share the delivery acknowledgement/replay fence
        // above every optional transform.  myUDP keeps its native datagram
        // acknowledgement path, so it is deliberately not wrapped here.
        if ["tcp", "ws", "quic"].contains(normalizedTransport) {
            layersBottomUp.append("delivery_fence")
        }

        return TransportPlan(
            transport: normalizedTransport,
            peerHost: normalizedPeerHost,
            secureLinkMode: secureLinkMode,
            compressWrapped: compressWrapped,
            compressConfiguredEnabled: compressLayerEnabled,
            layersTopDown: Array(layersBottomUp.reversed())
        )
    }

    private static func normalizeOptionalString(_ raw: String?) -> String? {
        guard let raw else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
