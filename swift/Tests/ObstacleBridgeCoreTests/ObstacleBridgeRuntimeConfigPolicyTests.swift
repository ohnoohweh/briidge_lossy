import Foundation
import Testing
@testable import ObstacleBridgeCore

struct ObstacleBridgeRuntimeConfigPolicyTests {
    @Test func streamBudgetReservesWebSocketAndOuterLayerOverhead() {
        #expect(ObstacleBridgeRuntimeConfigPolicy.overlaySessionMaxAppPayload(from: ["overlay_transport": "myudp"]) == 65_521)
        #expect(ObstacleBridgeRuntimeConfigPolicy.overlaySessionMaxAppPayload(from: ["overlay_transport": "ws"]) == 65_520)
        #expect(ObstacleBridgeRuntimeConfigPolicy.overlaySessionMaxAppPayload(from: ["overlay_transport": "ws", "ws_max_size": 4096]) == 4_081)
        #expect(ObstacleBridgeRuntimeConfigPolicy.overlaySessionMaxAppPayload(from: ["overlay_transport": "ws", "ws_max_size": 4096, "secure_link": true, "secure_link_mode": "psk"]) == 4_045)
    }

    @Test func keepsWebSocketPeerAndNativeWorkerPathOptional() throws {
        let schema = ObstacleBridgeRuntimeConfigPort.schemaSnapshot()
        let ws = try #require(schema["ws_session"] as? [[String: Any]])
        let proxy = try #require(schema["proxy_provider"] as? [[String: Any]])
        let wsDefaults = Dictionary(uniqueKeysWithValues: ws.compactMap { row -> (String, Any)? in
            guard let key = row["key"] as? String else { return nil }
            return (key, row["default"] ?? NSNull())
        })
        let proxyDefaults = Dictionary(uniqueKeysWithValues: proxy.compactMap { row -> (String, Any)? in
            guard let key = row["key"] as? String else { return nil }
            return (key, row["default"] ?? NSNull())
        })

        #expect(wsDefaults["ws_peer"] is NSNull)
        #expect(proxyDefaults["proxy_provider_worker_native_executable"] is NSNull)
    }

    @Test func normalizesComponentLoggingLevelsToWarning() throws {
        let defaults = ObstacleBridgeRuntimeConfigPort.flatten([:])
        let invalid = ObstacleBridgeRuntimeConfigPort.flatten([
            "channel_mux": ["log_channel_mux": "verbose"],
            "proxy_provider": ["log_proxy_provider": NSNull()],
        ])

        #expect(defaults["log_admin_web"] as? String == "WARNING")
        #expect(defaults["log_compress_layer"] as? String == "WARNING")
        #expect(defaults["log_TUN_routing"] as? String == "WARNING")
        #expect(defaults["log_file"] is NSNull)
        #expect(invalid["log_channel_mux"] as? String == "WARNING")
        #expect(invalid["log_proxy_provider"] as? String == "WARNING")
    }

    @Test func disablesMuxTCPReadAndSendTimeoutsByDefault() throws {
        let schema = ObstacleBridgeRuntimeConfigPort.schemaSnapshot()
        let channelMux = try #require(schema["channel_mux"] as? [[String: Any]])
        let defaults = Dictionary(uniqueKeysWithValues: channelMux.compactMap { row -> (String, Any)? in
            guard let key = row["key"] as? String else { return nil }
            return (key, row["default"] ?? NSNull())
        })

        #expect(defaults["mux_tcp_read_timeout_s"] as? Int == 0)
        #expect(defaults["mux_tcp_send_timeout_s"] as? Int == 0)
    }
}
