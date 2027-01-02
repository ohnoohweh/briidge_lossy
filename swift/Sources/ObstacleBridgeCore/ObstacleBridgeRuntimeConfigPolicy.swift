import Foundation

/// Portable scalar and overlay-limit policy shared by platform configuration adapters.
enum ObstacleBridgeRuntimeConfigPolicy {
    static let knownGroupedSections = [
        "runner", "udp_session", "tcp_session", "quic_session", "ws_session",
        "secure_link", "compress_layer", "tun_execution", "TUN_routing",
        "admin_web", "debug_logging", "telemetry_client", "channel_mux",
        "iOS_TUN_connector", "proxy_provider",
    ]
    static let proxyProviderCompatibilityAliasKeys = ["enabled", "bind", "http_port", "socks5_port", "protocols", "auth", "egress", "policy", "worker", "worker_native_executable", "worker_python_executable"]
    static let tunExecutionCompatibilityAliasKeys = ["mode", "helper_backend", "helper_socket", "helper_apply_network", "helper_log_level"]
    static func schemaItem(key: String, description: String, defaultValue: Any, choices: [Any]? = nil, secret: Bool = false) -> [String: Any] {
        var row: [String: Any] = ["key": key, "description": description, "default": defaultValue]
        if let choices { row["choices"] = choices }
        if secret { row["secret"] = true }
        return row
    }
    static func applyCompatibilityAliases(to payload: inout [String: Any]) {
        if payload["udp_peer_resolve_family"] == nil, let value = payload["peer_resolve_family"] { payload["udp_peer_resolve_family"] = value }
        for (alias, canonical) in ["enabled": "proxy_provider_enabled", "bind": "proxy_provider_bind", "http_port": "proxy_provider_http_port", "socks5_port": "proxy_provider_socks5_port", "protocols": "proxy_provider_protocols", "auth": "proxy_provider_auth", "egress": "proxy_provider_egress", "policy": "proxy_provider_policy", "worker": "proxy_provider_worker", "worker_native_executable": "proxy_provider_worker_native_executable", "worker_python_executable": "proxy_provider_worker_python_executable"] where payload[canonical] == nil { if let value = payload[alias] { payload[canonical] = value } }
        for (alias, canonical) in ["mode": "tun_execution_mode", "helper_backend": "tun_helper_backend", "helper_socket": "tun_helper_socket", "helper_session_token": "tun_helper_session_token", "helper_apply_network": "tun_helper_apply_network", "helper_log_level": "tun_helper_log_level"] where payload[canonical] == nil { if let value = payload[alias] { payload[canonical] = value } }
    }

    static func defaultTelemetryConfig() -> [String: Any] {
        [
            "telemetry_enabled": false,
            "telemetry_endpoint": "https://127.0.0.1:18443/v1/telemetry/batches",
            "telemetry_spool_directory": "/var/lib/obstaclebridge/telemetry-client",
            "telemetry_client_certificate_directory": "/etc/obstaclebridge/telemetry-client",
        ]
    }

    static func configSchemaSnapshot() -> [String: Any] {
        var schema: [String: Any] = [
            "admin_web": [schemaItem(key: "admin_web", description: "Enable admin web interface", defaultValue: true), schemaItem(key: "admin_web_auth_disable", description: "Disable username/password challenge for admin web access", defaultValue: false), schemaItem(key: "admin_web_bind", description: "Bind address for admin web interface", defaultValue: "127.0.0.1"), schemaItem(key: "admin_web_port", description: "Port for admin web interface", defaultValue: 18080), schemaItem(key: "admin_web_path", description: "Base path for admin web interface", defaultValue: "/"), schemaItem(key: "admin_web_dir", description: "Directory containing admin web files", defaultValue: "./admin_web"), schemaItem(key: "admin_web_name", description: "Optional instance name shown in the admin web title and headline", defaultValue: ""), schemaItem(key: "admin_web_landing_page_disable", description: "Disable the Admin Web landing/quick-start panel for advanced users.", defaultValue: false), schemaItem(key: "admin_web_security_advisor_disable", description: "Disable the Admin Web startup security advisor panel for advanced users.", defaultValue: false), schemaItem(key: "admin_web_security_advisor_startup_disable", description: "Do not auto-open the security advisor on first page load.", defaultValue: false), schemaItem(key: "admin_web_first_tab", description: "Initial Admin Web tab. Use status for an advanced/operator-focused default.", defaultValue: "home", choices: ["home", "status", "secure-link", "configuration", "logs", "misc"]), schemaItem(key: "admin_web_token", description: "Optional bearer token for admin restart endpoint", defaultValue: ""), schemaItem(key: "admin_web_username", description: "Username for admin web access when challenge-based authentication is enabled", defaultValue: ""), schemaItem(key: "admin_web_password", description: "Password for admin web access when challenge-based authentication is enabled", defaultValue: "", secret: true), schemaItem(key: "log_admin_web", description: "Log level for the Admin Web component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "debug_logging": [schemaItem(key: "log", description: "Global log level", defaultValue: "DEBUG", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]), schemaItem(key: "file_level", description: "File log level", defaultValue: "DEBUG", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]), schemaItem(key: "console_level", description: "Console log level", defaultValue: "INFO", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]), schemaItem(key: "log_file", description: "Optional debug log file path; null disables file logging.", defaultValue: NSNull()), schemaItem(key: "log_file_max_bytes", description: "Maximum size of each log file before rotation", defaultValue: 1_048_576), schemaItem(key: "log_file_backup_count", description: "Number of rotated log files to keep", defaultValue: 5), schemaItem(key: "log_file_truncate_on_start", description: "Preserve the previous active file as .lastsession and start a fresh log", defaultValue: false), schemaItem(key: "log_debug_logging", description: "Log level for the debug logging component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "telemetry_client": [schemaItem(key: "telemetry_enabled", description: "Enable bounded HTTPS telemetry upload outside the bridge and packet paths.", defaultValue: false), schemaItem(key: "telemetry_endpoint", description: "HTTPS collector endpoint for telemetry batches.", defaultValue: "https://127.0.0.1:18443/v1/telemetry/batches"), schemaItem(key: "telemetry_spool_directory", description: "Telemetry spool directory. Packet Tunnel telemetry uses its app-group container.", defaultValue: "/var/lib/obstaclebridge/telemetry-client"), schemaItem(key: "telemetry_client_certificate_directory", description: "Directory containing client.cert.pem, client.key.pem, and collector-ca.cert.pem for mTLS upload.", defaultValue: "/etc/obstaclebridge/telemetry-client")],
            "runner": [schemaItem(key: "overlay_transport", description: "Overlay transport between peers: comma-separated list from myudp,tcp,quic,ws. Multiple transports are supported simultaneously for listening instances.", defaultValue: "myudp"), schemaItem(key: "client_restart_if_disconnected", description: "If configured as a peer client and the overlay stays disconnected for this many seconds, request runner restart. 0 disables.", defaultValue: 0.0), schemaItem(key: "overlay_reconnect_retry_delay_ms", description: "Delay in milliseconds between failed reconnect attempts for reconnect-capable client overlays.", defaultValue: 30000), schemaItem(key: "log_runner", description: "Log level for the runner component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "udp_session": [schemaItem(key: "udp_bind", description: "overlay bind address (IPv4 '0.0.0.0' or IPv6 '::')", defaultValue: "::"), schemaItem(key: "udp_own_port", description: "overlay own port", defaultValue: 4433), schemaItem(key: "udp_peer", description: "peer IP/FQDN, or comma-separated IPv4/IPv6 alternatives (IPv6 may be in [brackets])", defaultValue: NSNull()), schemaItem(key: "udp_peer_port", description: "peer overlay port", defaultValue: 4433), schemaItem(key: "udp_peer_resolve_family", description: "Peer name resolution policy: prefer IPv6 then IPv4, IPv4 only, or IPv6 only.", defaultValue: "prefer-ipv6", choices: ["prefer-ipv6", "ipv4", "ipv6"]), schemaItem(key: "udp_peer_idle_timeout_s", description: "Seconds without a received UDP datagram before a client recreates its socket and retries or advances to its next peer candidate.", defaultValue: 30.0), schemaItem(key: "max_inflight", description: "Maximum myUDP DATA frames allowed in flight before excess frames are queued.", defaultValue: 200), schemaItem(key: "log_udp_session", description: "UDP session log level override.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "tcp_session": [schemaItem(key: "tcp_bind", description: "TCP overlay bind address", defaultValue: "::"), schemaItem(key: "tcp_own_port", description: "TCP overlay own port", defaultValue: 8081), schemaItem(key: "tcp_peer", description: "TCP peer IP/FQDN", defaultValue: NSNull()), schemaItem(key: "tcp_peer_port", description: "TCP peer overlay port", defaultValue: 8081), schemaItem(key: "tcp_peer_resolve_family", description: "TCP peer name resolution policy: prefer IPv6 then IPv4, IPv4 only, or IPv6 only.", defaultValue: "prefer-ipv6", choices: ["prefer-ipv6", "ipv4", "ipv6"]), schemaItem(key: "tcp_bp_wbuf_threshold", description: "TCP backpressure write-buffer threshold", defaultValue: 128 * 1024), schemaItem(key: "log_tcp_session", description: "Log level for the TCP session component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "quic_session": [schemaItem(key: "quic_bind", description: "QUIC overlay bind address", defaultValue: "::"), schemaItem(key: "quic_own_port", description: "QUIC overlay own port", defaultValue: 443), schemaItem(key: "quic_peer", description: "QUIC peer IP/FQDN", defaultValue: NSNull()), schemaItem(key: "quic_peer_port", description: "QUIC peer overlay port", defaultValue: 443), schemaItem(key: "quic_peer_resolve_family", description: "QUIC peer name resolution policy: prefer IPv6 then IPv4, IPv4 only, or IPv6 only.", defaultValue: "prefer-ipv6", choices: ["prefer-ipv6", "ipv4", "ipv6"]), schemaItem(key: "quic_alpn", description: "QUIC ALPN identifier", defaultValue: "hq-29"), schemaItem(key: "quic_insecure", description: "Disable QUIC certificate verification for local/lab peers", defaultValue: false), schemaItem(key: "quic_max_size", description: "Maximum QUIC app payload size", defaultValue: 65535), schemaItem(key: "log_quic_session", description: "Log level for the QUIC session component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "ws_session": [schemaItem(key: "ws_bind", description: "WebSocket overlay bind address", defaultValue: "::"), schemaItem(key: "ws_own_port", description: "WebSocket overlay own port", defaultValue: 8080), schemaItem(key: "ws_peer", description: "Optional remote WebSocket peer host", defaultValue: NSNull()), schemaItem(key: "ws_peer_addresses", description: "Optional ordered IPv4/IPv6 literal connection addresses; ws_peer remains the HTTP and TLS server name.", defaultValue: []), schemaItem(key: "ws_peer_port", description: "Remote WebSocket peer port", defaultValue: 8080), schemaItem(key: "ws_path", description: "WebSocket HTTP path", defaultValue: "/"), schemaItem(key: "ws_payload_mode", description: "WebSocket payload framing mode", defaultValue: "binary", choices: ["binary", "base64", "json-base64", "semi-text-shape"]), schemaItem(key: "ws_peer_resolve_family", description: "WebSocket peer name resolution policy: prefer IPv6 then IPv4, IPv4 only, or IPv6 only.", defaultValue: "prefer-ipv6", choices: ["prefer-ipv6", "ipv4", "ipv6"]), schemaItem(key: "ws_proxy_auth", description: "WebSocket client proxy authentication mode.", defaultValue: "none", choices: ["none", "basic", "negotiate"]), schemaItem(key: "ws_proxy_host", description: "Manual WebSocket proxy host.", defaultValue: ""), schemaItem(key: "ws_proxy_mode", description: "WebSocket client proxy mode.", defaultValue: "env", choices: ["off", "env", "manual", "system"]), schemaItem(key: "ws_proxy_port", description: "Manual WebSocket proxy port.", defaultValue: 8080), schemaItem(key: "ws_reconnect_grace", description: "Seconds to wait before reporting DISCONNECTED after WebSocket transport loss.", defaultValue: 3.0), schemaItem(key: "ws_send_timeout", description: "Seconds to wait for a WebSocket frame send before forcing reconnect.", defaultValue: 3.0), schemaItem(key: "ws_static_dir", description: "Directory containing static web assets", defaultValue: "./web"), schemaItem(key: "ws_subprotocol", description: "Optional WebSocket subprotocol.", defaultValue: NSNull()), schemaItem(key: "ws_tcp_user_timeout_ms", description: "TCP_USER_TIMEOUT in milliseconds for WebSocket sockets.", defaultValue: 10000), schemaItem(key: "ws_tls", description: "Use TLS (wss://) for the WebSocket overlay.", defaultValue: false), schemaItem(key: "ws_max_size", description: "Maximum WebSocket message size accepted or sent.", defaultValue: 65535), schemaItem(key: "log_ws_session", description: "Log level for the WebSocket session component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "secure_link": [schemaItem(key: "secure_link", description: "Enable SecureLink", defaultValue: false), schemaItem(key: "secure_link_mode", description: "SecureLink mode", defaultValue: "off", choices: ["off", "psk", "cert"]), schemaItem(key: "secure_link_psk", description: "SecureLink PSK secret", defaultValue: "", secret: true), schemaItem(key: "secure_link_rekey_after_frames", description: "Automatically rekey PSK sessions after this many protected data frames. 0 disables frame-triggered rekey.", defaultValue: 0), schemaItem(key: "secure_link_rekey_after_seconds", description: "Automatically rekey PSK sessions after this many authenticated seconds. 0 disables time-triggered rekey.", defaultValue: 0.0), schemaItem(key: "secure_link_retry_backoff_initial_ms", description: "Initial SecureLink client retry backoff after authentication failure, in milliseconds.", defaultValue: 1000), schemaItem(key: "secure_link_retry_backoff_max_ms", description: "Maximum SecureLink client retry backoff after repeated authentication failures, in milliseconds.", defaultValue: 5000), schemaItem(key: "log_secure_link", description: "SecureLink log level override.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "compress_layer": [schemaItem(key: "compress_layer", description: "Enable transport compression", defaultValue: false), schemaItem(key: "compress_layer_algo", description: "Compression algorithm", defaultValue: "zlib"), schemaItem(key: "compress_layer_level", description: "Compression level", defaultValue: 3), schemaItem(key: "compress_layer_min_bytes", description: "Minimum payload size before compression", defaultValue: 64), schemaItem(key: "compress_layer_types", description: "Comma-separated message types eligible for compression", defaultValue: "data,data_frag"), schemaItem(key: "log_compress_layer", description: "Log level for the compression component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "iOS_TUN_connector": [schemaItem(key: "packetflow_connector", description: "Packet Tunnel connector implementation. swift_udp is the native iOS provider path; swift_host_runner is the macOS Swift host path.", defaultValue: "", choices: ["", "udp", "direct", "simple_udp_peer", "swift_udp", "swift_udp_peer", "swift_host_runner"]), schemaItem(key: "bind_host", description: "Local PacketFlow/helper connector bind address. This is not an overlay transport bind address.", defaultValue: "127.0.0.1"), schemaItem(key: "bind_port", description: "Local PacketFlow/helper connector port. This is not the MyUDP source port.", defaultValue: 5555), schemaItem(key: "peer_host", description: "Local PacketFlow/helper connector peer address. Native Swift overlay peers use the selected transport configuration.", defaultValue: ""), schemaItem(key: "peer_port", description: "Local PacketFlow/helper connector peer port. Native Swift overlay peers use the selected transport configuration.", defaultValue: 0), schemaItem(key: "ifname", description: "Logical packet-tunnel interface name used by the connector.", defaultValue: "ios-utun"), schemaItem(key: "mtu", description: "PacketFlow/helper connector MTU.", defaultValue: 1280), schemaItem(key: "packetflow_pcap_enabled", description: "Enable bounded PacketFlow PCAP capture for exceptional iOS diagnostics. Disabled by default; changing it takes effect after a tunnel restart.", defaultValue: false), schemaItem(key: "packetflow_pcap_max_bytes", description: "Maximum bytes written to each directional PacketFlow PCAP diagnostic file.", defaultValue: 16 * 1_024 * 1_024), schemaItem(key: "packetflow_pcap_retention_files", description: "Number of prior PacketFlow PCAP files retained per direction when a diagnostic capture starts.", defaultValue: 2), schemaItem(key: "log_iOS_TUN_connector", description: "Log level for the iOS TUN connector component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "tun_execution": [schemaItem(key: "tun_execution_mode", description: "Desktop local TUN execution topology: inline current-process ownership or helper-backed ownership.", defaultValue: "inline", choices: ["inline", "helper"]), schemaItem(key: "tun_helper_backend", description: "Helper backend identifier for helper mode. Values include linux-native, linux-python, and darwin-native.", defaultValue: "linux-native"), schemaItem(key: "tun_helper_socket", description: "Optional explicit local IPC socket path for helper mode.", defaultValue: ""), schemaItem(key: "tun_helper_session_token", description: "Secret session token required by the local helper protocol before privileged operations are accepted.", defaultValue: "", secret: true), schemaItem(key: "tun_helper_apply_network", description: "Whether the helper should own privileged address/route/DNS/firewall apply-remove work.", defaultValue: true), schemaItem(key: "tun_helper_log_level", description: "Log level for the TUN helper control path.", defaultValue: "INFO", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]), schemaItem(key: "log_tun_execution", description: "Log level for the TUN execution component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])],
            "TUN_routing": [schemaItem(key: "tunnel_address", description: "IPv4 tunnel address for the local iOS/macOS tunnel endpoint.", defaultValue: "192.168.106.1"), schemaItem(key: "tunnel_prefix", description: "IPv4 tunnel prefix length.", defaultValue: 30), schemaItem(key: "tunnel_gateway", description: "IPv4 peer gateway address used by TUN hook helpers.", defaultValue: "192.168.106.2"), schemaItem(key: "included_routes", description: "IPv4 routes that should be included in the packet tunnel.", defaultValue: ["0.0.0.0/0"]), schemaItem(key: "excluded_routes", description: "IPv4 routes that should bypass the packet tunnel.", defaultValue: ["127.0.0.0/8"]), schemaItem(key: "tunnel_address6", description: "IPv6 tunnel address for the local iOS/macOS tunnel endpoint.", defaultValue: "fd20:106::1"), schemaItem(key: "tunnel_prefix6", description: "IPv6 tunnel prefix length.", defaultValue: 126), schemaItem(key: "tunnel_gateway6", description: "IPv6 peer gateway address used by TUN hook helpers.", defaultValue: "fd20:106::2"), schemaItem(key: "included_routes6", description: "IPv6 routes that should be included in the packet tunnel.", defaultValue: ["::/0"]), schemaItem(key: "excluded_routes6", description: "IPv6 routes that should bypass the packet tunnel.", defaultValue: ["::1/128"]), schemaItem(key: "dns_servers", description: "DNS servers advertised to the packet tunnel network settings.", defaultValue: ["1.1.1.1"]), schemaItem(key: "mtu", description: "MTU applied to the packet tunnel network settings.", defaultValue: 1600), schemaItem(key: "log_TUN_routing", description: "Log level for TUN routing helpers.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]), schemaItem(key: "shared_tun_disable_outgoing_normalization", description: "Disable shared-TUN local packet source normalization as a diagnostic isolation switch.", defaultValue: false), schemaItem(key: "shared_tun_disable_inflow_filter", description: "Disable shared-TUN inbound ownership/source filtering as a diagnostic isolation switch.", defaultValue: false), schemaItem(key: "shared_tun_disable_outflow_filter", description: "Disable shared-TUN inbound ownership/source filtering as a diagnostic isolation switch.", defaultValue: false), schemaItem(key: "shared_tun_disable_scoped_throttle", description: "Disable shared-TUN scoped inflow throttling as a diagnostic isolation switch.", defaultValue: false)],
            "channel_mux": [schemaItem(key: "own_servers", description: "Service catalog for local listeners in client mode. Use structured service objects with listen/target fields.", defaultValue: []), schemaItem(key: "remote_servers", description: "Service catalog pushed to the connected peer in client mode. Use structured service objects with listen/target fields.", defaultValue: []), schemaItem(key: "channel_mux_listener_publish_remote_services", description: "Allow a shared listener to publish its remote service catalog separately to every authenticated peer.", defaultValue: false), schemaItem(key: "mux_tcp_bp_threshold", description: "Mux TCP write-buffer threshold in bytes before drain is triggered.", defaultValue: 1), schemaItem(key: "mux_tcp_bp_latency_ms", description: "Mux TCP latency threshold before pending writers are drained.", defaultValue: 300), schemaItem(key: "mux_tcp_bp_poll_interval_ms", description: "Mux TCP polling interval for time-based backpressure.", defaultValue: 50), schemaItem(key: "mux_tcp_connect_timeout_s", description: "Mux TCP local target connection timeout in seconds; zero disables it.", defaultValue: 60), schemaItem(key: "mux_tcp_read_timeout_s", description: "Mux TCP maximum idle time between local endpoint reads in seconds; zero disables it.", defaultValue: 0), schemaItem(key: "mux_tcp_send_timeout_s", description: "Mux TCP maximum time waiting for a local write to drain in seconds; zero disables it.", defaultValue: 0), schemaItem(key: "channelmux_transport_delay_threshold_ms", description: "Estimated transport-delay threshold before ChannelMux sheds local traffic and arms sustained-delay rotation.", defaultValue: 5000), schemaItem(key: "channelmux_transport_delay_rotation_delay_ms", description: "Continuous estimated-delay duration before ChannelMux requests a connection rotation.", defaultValue: 30000)],
            "proxy_provider": [schemaItem(key: "proxy_provider_enabled", description: "Enable the explicit HTTP CONNECT and SOCKS5 proxy provider.", defaultValue: false), schemaItem(key: "proxy_provider_bind", description: "Local bind address for the proxy listeners.", defaultValue: "127.0.0.1"), schemaItem(key: "proxy_provider_http_port", description: "Local HTTP/CONNECT proxy listener port.", defaultValue: 13881), schemaItem(key: "proxy_provider_socks5_port", description: "Local SOCKS5 CONNECT proxy listener port.", defaultValue: 13882), schemaItem(key: "proxy_provider_protocols", description: "Enabled proxy protocol families.", defaultValue: ["http-connect", "socks5-connect"]), schemaItem(key: "proxy_provider_auth", description: "Proxy authentication object. Use mode token/basic/password with username and token/password.", defaultValue: ["mode": "none", "username": "", "token": ""]), schemaItem(key: "proxy_provider_egress", description: "Proxy egress policy object for outbound connection behavior.", defaultValue: ["mode": "system", "address_families": ["ipv4", "ipv6"]]), schemaItem(key: "proxy_provider_policy", description: "Proxy destination policy object.", defaultValue: ["allow_private_destinations": false, "blocked_host_patterns": []]), schemaItem(key: "proxy_provider_worker", description: "Private proxy worker implementation.", defaultValue: "off", choices: ["off", "python", "native"]), schemaItem(key: "proxy_provider_worker_native_executable", description: "Optional private native proxy worker executable.", defaultValue: NSNull()), schemaItem(key: "proxy_provider_worker_python_executable", description: "Optional private Python proxy worker executable.", defaultValue: ""), schemaItem(key: "log_proxy_provider", description: "Log level for the proxy provider component.", defaultValue: "WARNING", choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"])]
        ]
        let channelMuxLogLevel = schemaItem(
            key: "log_channel_mux",
            description: "Log level for ChannelMux and native service data-path diagnostics. DEBUG enables high-rate per-frame traces.",
            defaultValue: "WARNING",
            choices: ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]
        )
        var channelMux = schema["channel_mux"] as? [[String: Any]] ?? []
        channelMux.insert(channelMuxLogLevel, at: 0)
        schema["channel_mux"] = channelMux
        return schema
    }

    /// Returns the complete, schema-owned flat configuration. This is the
    /// compatibility baseline for configuration files written by older
    /// releases: a newly added setting must never reach a runtime as `null`
    /// merely because that old file did not contain the key.
    ///
    /// Schema `NSNull` values describe an optional string in the UI. Runtime
    /// configuration uses an empty string for that typed "not configured"
    /// value, so serialized effective configurations remain null-free.
    static func defaultFlatConfig() -> [String: Any] {
        let schema = configSchemaSnapshot()
        var defaults: [String: Any] = [:]
        for section in knownGroupedSections {
            guard let rows = schema[section] as? [[String: Any]] else { continue }
            for row in rows {
                let key = String(describing: row["key"] ?? "")
                guard !key.isEmpty, let value = row["default"] else { continue }
                // `log_file: null` is the explicit, portable spelling for
                // disabled file logging. Other optional string settings keep
                // their long-standing empty-string effective representation.
                defaults[key] = key == "log_file" ? value : (value is NSNull ? "" : value)
            }
        }
        applyCompatibilityAliases(to: &defaults)
        return defaults
    }

    static func completingMissingDefaults(in payload: [String: Any]) -> [String: Any] {
        let defaults = defaultFlatConfig()
        var completed = defaults
        for (key, value) in payload {
            // A legacy JSON null for a known setting is equivalent to the
            // setting being absent. Keep unknown null-valued extension data
            // intact rather than silently changing its meaning.
            if value is NSNull, defaults[key] != nil { continue }
            completed[key] = value
        }
        applyCompatibilityAliases(to: &completed)
        return completed
    }

    static func intValue(from value: Any?) -> Int? {
        if let number = value as? NSNumber { return number.intValue }
        if let value = value as? Int { return value }
        if let value = value as? String { return Int(value) }
        return nil
    }

    static func doubleValue(from value: Any?) -> Double? {
        if let number = value as? NSNumber { return number.doubleValue }
        if let value = value as? Double { return value }
        if let value = value as? Int { return Double(value) }
        if let value = value as? String { return Double(value) }
        return nil
    }

    static func boolValue(from value: Any?) -> Bool? {
        if let value = value as? Bool { return value }
        if let number = value as? NSNumber { return number.boolValue }
        guard let value = value as? String else { return nil }
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "1", "true", "yes", "on": return true
        case "0", "false", "no", "off": return false
        default: return nil
        }
    }

    static func stringValue(from value: Any?) -> String? {
        guard let value else { return nil }
        if let string = value as? String {
            let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
        return (value as? NSNumber)?.stringValue
    }

    static func firstStringValue(from value: Any?) -> String? {
        if let string = stringValue(from: value) { return string }
        if let values = value as? [Any] {
            return values.compactMap { stringValue(from: $0) }.first
        }
        return nil
    }

    static func optionalStringValueAllowEmpty(from value: Any?) -> String? {
        guard let value else { return nil }
        if let string = value as? String { return string.trimmingCharacters(in: .whitespacesAndNewlines) }
        return (value as? NSNumber)?.stringValue
    }

    static func overlaySessionMaxAppPayload(from payload: [String: Any]) -> Int {
        let transport = (stringValue(from: payload["overlay_transport"]) ?? "myudp").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let wsLimit = max(1, intValue(from: payload["ws_max_size"]) ?? 65535)
        // The live overlay always wraps ChannelMux records in a delivery fence;
        // WebSocket also prepends one APP byte inside its message-size limit.
        var limit = transport == "ws" ? min(65535, wsLimit - 1) : 65535
        limit = max(0, limit - ObstacleBridgeDeliveryFenceCodec.headerSize)
        let secureLinkEnabled = boolValue(from: payload["secure_link"]) ?? false
        let secureLinkMode = (stringValue(from: payload["secure_link_mode"]) ?? "off").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if secureLinkEnabled, secureLinkMode != "off" { limit = max(0, limit - 20 - 16) }
        return max(0, limit)
    }

    static func overlayMaxInflight(from payload: [String: Any]) -> Int {
        min(32767, max(1, intValue(from: payload["max_inflight"]) ?? 200))
    }

    static func peerResolveFamilyValue(from value: Any?) -> String? {
        guard let raw = stringValue(from: value)?.lowercased() else { return nil }
        return ["prefer-ipv6", "ipv4", "ipv6"].contains(raw) ? raw : nil
    }

    static func looksGrouped(_ payload: [String: Any]) -> Bool {
        payload.values.contains { value in
            value is [String: Any] || Mirror(reflecting: value).displayStyle == .dictionary
        }
    }

    static func wsPeerAddresses(from value: Any?) -> [String] {
        let values = (value as? [Any]) ?? (value.map { [$0] } ?? [])
        var addresses: [String] = []
        for value in values {
            guard let rendered = stringValue(from: value) else { continue }
            for token in rendered.replacingOccurrences(of: ";", with: ",").split(separator: ",", omittingEmptySubsequences: false) {
                let trimmed = String(token).trimmingCharacters(in: .whitespacesAndNewlines)
                let address = trimmed.hasPrefix("[") && trimmed.hasSuffix("]") ? String(trimmed.dropFirst().dropLast()) : trimmed
                if !address.isEmpty, !addresses.contains(address) { addresses.append(address) }
            }
        }
        return addresses
    }

    static func peerHost(for transport: String, payload: [String: Any]) -> String? {
        let keys = ["myudp": "udp_peer", "tcp": "tcp_peer", "quic": "quic_peer", "ws": "ws_peer"]
        return keys[transport].flatMap { stringValue(from: payload[$0]) }
    }

    static func peerPort(for transport: String, payload: [String: Any]) -> Int? {
        let keys = ["myudp": "udp_peer_port", "tcp": "tcp_peer_port", "quic": "quic_peer_port", "ws": "ws_peer_port"]
        return keys[transport].flatMap { intValue(from: payload[$0]) }
    }

    static func overlayPeerExcludedRoutes(from flatPayload: [String: Any]) -> (ipv4: [String], ipv6: [String]) {
        let transport = (stringValue(from: flatPayload["overlay_transport"]) ?? "myudp")
            .split(separator: ",").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty }) ?? "myudp"
        guard let host = peerHost(for: transport, payload: flatPayload),
              let port = peerPort(for: transport, payload: flatPayload), port > 0 else { return ([], []) }
        let resolveFamily = resolveFamily(for: transport, payload: flatPayload)
        let bindHost = bindHost(for: transport, payload: flatPayload)
        let wsAddresses = transport == "ws" ? wsPeerAddresses(from: flatPayload["ws_peer_addresses"]) : []
        let candidates = wsAddresses.isEmpty ? splitConfiguredPeerHosts(host) : wsAddresses
        var ipv4: [String] = []; var ipv6: [String] = []
        for host in candidates {
            guard let route = ObstacleBridgePacketTunnelRoutePolicy.hostRouteCIDR(host) else { continue }
            if route.isIPv6 {
                if resolveFamily != "ipv4" { ipv6.append(route.route) }
            } else if resolveFamily != "ipv6" {
                ipv4.append(route.route)
                if resolveFamily != "ipv4", bindHost == "::", let mapped = ObstacleBridgePacketTunnelRoutePolicy.ipv4MappedIPv6RouteCIDR(host) { ipv6.append(mapped) }
            }
        }
        return (dedupeRoutes(ipv4), dedupeRoutes(ipv6))
    }

    static func effectiveExcludedRoutes(from flatPayload: [String: Any], baseIPv4: [String], baseIPv6: [String]) -> (ipv4: [String], ipv6: [String]) {
        let peerRoutes = overlayPeerExcludedRoutes(from: flatPayload)
        return (dedupeRoutes(baseIPv4 + peerRoutes.ipv4), dedupeRoutes(baseIPv6 + peerRoutes.ipv6))
    }

    static func enforceAdminAuthenticationUpdate(
        _ updates: inout [String: Any], currentAuthDisabled: Bool
    ) {
        if (updates["admin_web_auth_disable"] as? Bool) == true {
            updates["admin_web_username"] = ""
            updates["admin_web_password"] = ""
        } else if let password = updates["admin_web_password"] as? String,
                  password.isEmpty,
                  currentAuthDisabled,
                  updates["admin_web_auth_disable"] == nil {
            updates["admin_web_username"] = ""
            updates["admin_web_auth_disable"] = true
        }
    }

    private static func bindHost(for transport: String, payload: [String: Any]) -> String {
        let keys = ["myudp": "udp_bind", "tcp": "tcp_bind", "quic": "quic_bind", "ws": "ws_bind"]
        return keys[transport].flatMap { stringValue(from: payload[$0]) } ?? "::"
    }

    private static func resolveFamily(for transport: String, payload: [String: Any]) -> String {
        let keys = ["myudp": "udp_peer_resolve_family", "tcp": "tcp_peer_resolve_family", "quic": "quic_peer_resolve_family", "ws": "ws_peer_resolve_family"]
        return keys[transport].flatMap { peerResolveFamilyValue(from: payload[$0]) } ?? "prefer-ipv6"
    }

    private static func splitConfiguredPeerHosts(_ host: String) -> [String] {
        host.replacingOccurrences(of: ";", with: ",").split(separator: ",")
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    private static func dedupeRoutes(_ values: [String]) -> [String] {
        var seen: Set<String> = []
        return values.compactMap { value in
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            return !trimmed.isEmpty && seen.insert(trimmed).inserted ? trimmed : nil
        }
    }
}

/// Portable configuration-shape port. Platform adapters provide raw input, but
/// grouped/flat precedence, schema coercion, and compatibility spelling are
/// shared protocol policy rather than Apple or Linux behavior.
public enum ObstacleBridgeRuntimeConfigPort {
    public struct PacketTunnelRouteDiagnostics: Equatable, Sendable {
        public let includedRoutes: [String]
        public let baseExcludedRoutes: [String]
        public let peerExcludedRoutes: [String]
        public let effectiveExcludedRoutes: [String]
        public let includedRoutes6: [String]
        public let baseExcludedRoutes6: [String]
        public let peerExcludedRoutes6: [String]
        public let effectiveExcludedRoutes6: [String]
    }

    public struct PacketTunnelPlan: Equatable, Sendable {
        public let enabledOnStartup: Bool
        public let tunnelAddress: String
        public let tunnelPrefix: Int
        public let tunnelAddress6: String
        public let tunnelPrefix6: Int
        public let includedRoutes: [String]
        public let excludedRoutes: [String]
        public let includedRoutes6: [String]
        public let excludedRoutes6: [String]
        public let dnsServers: [String]
        public let mtu: Int
        public let routeDiagnostics: PacketTunnelRouteDiagnostics
    }
    public struct OverlayBootstrapRecord: Equatable, Sendable {
        public let transport: String
        public let transports: [String]
        public let layersTopDown: [String]
        public let compressWrapped: Bool
        public let secureLinkMode: String?
    }

    public struct TunnelRoutingRecord: Equatable, Sendable {
        public let enabledOnStartup: Bool
        public let tunnelAddress: String?
        public let tunnelAddress6: String?
        public let mtu: Int?
        public let includedRoutes: [String]
        public let excludedRoutes: [String]
        public let includedRoutes6: [String]
        public let excludedRoutes6: [String]
        public let peerExcludedRoutes: [String]
        public let peerExcludedRoutes6: [String]
        public let effectiveExcludedRoutes: [String]
        public let effectiveExcludedRoutes6: [String]
        public let invalidRoute: String?
    }
    public static func schemaSnapshot() -> [String: Any] {
        ObstacleBridgeRuntimeConfigPolicy.configSchemaSnapshot()
    }

    /// Product-wide effective defaults for configuration imported from older
    /// product versions or supplied by platform hosts.
    public static func defaultFlatConfig() -> [String: Any] {
        ObstacleBridgeRuntimeConfigPolicy.defaultFlatConfig()
    }

    /// Secret-bearing schema keys are Core-owned metadata. Adapters use this
    /// only for display and persistence projections, never to handle secrets.
    public static func secretKeys() -> Set<String> {
        Set(schemaSnapshot().values.flatMap { rows in
            (rows as? [[String: Any]] ?? []).compactMap { row in
                (row["secret"] as? Bool) == true ? row["key"] as? String : nil
            }
        })
    }

    /// Applies the shared redaction policy to a platform-provided config tree.
    public static func redactedConfiguration(_ payload: [String: Any]) -> [String: Any] {
        redactConfigurationValue(payload) as? [String: Any] ?? [:]
    }

    private static func redactConfigurationValue(_ value: Any) -> Any {
        if let object = value as? [String: Any] {
            var output: [String: Any] = [:]
            for (key, nested) in object {
                let normalized = key.lowercased()
                if secretKeys().contains(key) || normalized.contains("password") || normalized.contains("psk") || normalized.contains("private_key") || normalized.contains("cert_sig") {
                    output[key] = "***hidden***"
                    output["\(key)_present"] = (nested as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
                } else {
                    output[key] = redactConfigurationValue(nested)
                }
            }
            return output
        }
        if let values = value as? [Any] { return values.map(redactConfigurationValue) }
        return value
    }

    /// Selects the overlay transport and layer stack from the shared config
    /// spelling. Resource adapters retain only their connection implementation.
    public static func overlayBootstrap(from payload: [String: Any]) throws -> OverlayBootstrapRecord {
        let settings = try ObstacleBridgeOverlayBootstrapSettings(payload: flatten(payload))
        return .init(
            transport: settings.transport, transports: settings.transports,
            layersTopDown: settings.layersTopDown, compressWrapped: settings.compressWrapped,
            secureLinkMode: settings.secureLinkMode
        )
    }

    public static func groupedSectionPayload(_ section: String, from payload: [String: Any]) -> [String: Any] {
        if let nested = payload[section] as? [String: Any] {
            return normalizedSectionPayload(section, nested)
        }
        guard let rows = schemaSnapshot()[section] as? [[String: Any]] else { return [:] }
        var result: [String: Any] = [:]
        for row in rows {
            let key = String(describing: row["key"] ?? "")
            if !key.isEmpty, let value = payload[key] { result[key] = value }
        }
        return normalizedSectionPayload(section, result)
    }

    public static func flatten(_ payload: [String: Any]) -> [String: Any] {
        var merged: [String: Any] = [:]
        for section in ObstacleBridgeRuntimeConfigPolicy.knownGroupedSections {
            for (key, value) in groupedSectionPayload(section, from: payload) { merged[key] = value }
        }
        for (key, value) in payload where !(value is [String: Any]) && merged[key] == nil {
            merged[key] = value
        }
        return ObstacleBridgeRuntimeConfigPolicy.completingMissingDefaults(in: merged)
    }

    public static func normalizedUpdates(_ updates: [String: Any], current: [String: Any]) -> [String: Any] {
        var normalized = updates
        let currentFlat = flatten(current)
        for section in ObstacleBridgeRuntimeConfigPolicy.knownGroupedSections {
            guard let grouped = normalized.removeValue(forKey: section) as? [String: Any] else { continue }
            for (key, value) in normalizedSectionPayload(section, grouped) { normalized[key] = value }
        }
        ObstacleBridgeRuntimeConfigPolicy.applyCompatibilityAliases(to: &normalized)
        ObstacleBridgeRuntimeConfigPolicy.enforceAdminAuthenticationUpdate(
            &normalized,
            currentAuthDisabled: ObstacleBridgeRuntimeConfigPolicy.boolValue(from: currentFlat["admin_web_auth_disable"]) ?? false
        )
        return normalized
    }

    /// Decodes the shared service-catalog spelling without binding sockets or
    /// interpreting platform addresses. `nil` is an invalid row at `index`.
    public static func serviceCatalog(
        _ payload: [String: Any], key: String, defaultTunMTU: Int = 1600
    ) -> (records: [ObstacleBridgeNativeServiceSpec], invalidIndex: Int?) {
        let mux = groupedSectionPayload("channel_mux", from: payload)
        guard let rows = (mux[key] ?? payload[key]) as? [Any] else { return ([], nil) }
        var records: [ObstacleBridgeNativeServiceSpec] = []
        for (index, value) in rows.enumerated() {
            guard let row = value as? [String: Any],
                  let listen = row["listen"] as? [String: Any],
                  let target = row["target"] as? [String: Any],
                  let lproto = ObstacleBridgeRuntimeConfigPolicy.stringValue(from: listen["protocol"]),
                  let rproto = ObstacleBridgeRuntimeConfigPolicy.stringValue(from: target["protocol"]),
                  ["tcp", "udp", "tun"].contains(lproto), ["tcp", "udp", "tun"].contains(rproto),
                  lproto == rproto
            else { return (records, index) }
            let lhost = lproto == "tun" ? ObstacleBridgeRuntimeConfigPolicy.stringValue(from: listen["ifname"]) : ObstacleBridgeRuntimeConfigPolicy.stringValue(from: listen["bind"])
            let rhost = rproto == "tun" ? ObstacleBridgeRuntimeConfigPolicy.stringValue(from: target["ifname"]) : ObstacleBridgeRuntimeConfigPolicy.stringValue(from: target["host"])
            let lport = lproto == "tun" ? (ObstacleBridgeRuntimeConfigPolicy.intValue(from: listen["mtu"]) ?? defaultTunMTU) : ObstacleBridgeRuntimeConfigPolicy.intValue(from: listen["port"])
            let rport = rproto == "tun" ? (ObstacleBridgeRuntimeConfigPolicy.intValue(from: target["mtu"]) ?? defaultTunMTU) : ObstacleBridgeRuntimeConfigPolicy.intValue(from: target["port"])
            guard let lhost, let rhost, let lport, let rport, (1...65535).contains(lport), (1...65535).contains(rport) else { return (records, index) }
            records.append(.init(svcID: index + 1, name: ObstacleBridgeRuntimeConfigPolicy.stringValue(from: row["name"]), listenProtocol: lproto, listenBind: lhost, listenPort: lport, targetProtocol: rproto, targetHost: rhost, targetPort: rport))
        }
        return (records, nil)
    }

    /// Derives the deterministic ChannelMux control frames for the configured
    /// remote service catalog. Adapters deliver these frames on their selected
    /// transport; Core retains catalog encoding and control-frame chunking.
    public static func remoteServiceCatalogFrames(
        from payload: [String: Any], instanceID: UInt64 = 0, connectionSequence: UInt32 = 0
    ) -> [ObstacleBridgeChannelMuxFrame] {
        let catalog = serviceCatalog(payload, key: "remote_servers")
        guard catalog.invalidIndex == nil else { return [] }
        return remoteServiceCatalogFrames(
            catalog.records, instanceID: instanceID, connectionSequence: connectionSequence
        )
    }

    public static func remoteServiceCatalogFrames(
        _ records: [ObstacleBridgeNativeServiceSpec], instanceID: UInt64 = 0, connectionSequence: UInt32 = 0
    ) -> [ObstacleBridgeChannelMuxFrame] {
        guard !records.isEmpty else { return [] }
        let services: [ObstacleBridgeServiceSpec]
        do {
            services = try records.map { record in
                let protocolCode: (String) -> UInt8? = { value in
                    switch value {
                    case "udp": return ObstacleBridgeChannelMuxProtocol.udp.rawValue
                    case "tcp": return ObstacleBridgeChannelMuxProtocol.tcp.rawValue
                    case "tun": return ObstacleBridgeChannelMuxProtocol.tun.rawValue
                    default: return nil
                    }
                }
                guard let listenProtocol = protocolCode(record.listenProtocol),
                      let targetProtocol = protocolCode(record.targetProtocol),
                      listenProtocol == targetProtocol,
                      let serviceID = UInt16(exactly: record.svcID),
                      let listenPort = UInt16(exactly: record.listenPort),
                      let targetPort = UInt16(exactly: record.targetPort),
                      serviceID > 0, listenPort > 0, targetPort > 0
                else { throw ObstacleBridgeServiceCodecError.invalidPayload }
                return .init(
                    serviceID: serviceID, name: record.name,
                    listenProtocol: listenProtocol, listenHost: record.listenBind, listenPort: listenPort,
                    targetProtocol: targetProtocol, targetHost: record.targetHost, targetPort: targetPort
                )
            }
            let payload = try ObstacleBridgeServiceCodec.encodeRemoteServices(
                instanceID: instanceID, connectionSequence: connectionSequence, services: services
            )
            if payload.count <= Int(UInt16.max) {
                return [.init(
                    channelID: 0, protocolType: .udp, counter: 0,
                    messageType: .remoteServicesSetV2, body: payload
                )]
            }
            let chunks = try ObstacleBridgeControlChunkCodec.chunk(
                transactionID: 1, maximumApplicationPayload: Int(UInt16.max), payload: payload
            )
            return chunks.enumerated().map { index, chunk in
                .init(
                    channelID: 0, protocolType: .udp, counter: UInt16(truncatingIfNeeded: index),
                    messageType: .remoteServicesSetV2Chunk, body: chunk
                )
            }
        } catch {
            return []
        }
    }

    public static func tunnelRouting(from payload: [String: Any]) -> TunnelRoutingRecord {
        let routing = groupedSectionPayload("TUN_routing", from: payload)
        let flat = flatten(payload)
        func strings(_ key: String) -> [String] { (routing[key] as? [Any] ?? []).compactMap { ObstacleBridgeRuntimeConfigPolicy.stringValue(from: $0) } }
        let includedRoutes = strings("included_routes"), excludedRoutes = strings("excluded_routes")
        let includedRoutes6 = strings("included_routes6"), excludedRoutes6 = strings("excluded_routes6")
        let peerExcluded = ObstacleBridgeRuntimeConfigPolicy.overlayPeerExcludedRoutes(from: flat)
        let effectiveExcluded = ObstacleBridgeRuntimeConfigPolicy.effectiveExcludedRoutes(
            from: flat, baseIPv4: excludedRoutes, baseIPv6: excludedRoutes6
        )
        func invalid(_ routes: [String], ipv6: Bool) -> String? {
            routes.first { route in
                let parts = route.split(separator: "/", maxSplits: 1).map(String.init)
                guard parts.count == 2, let prefix = Int(parts[1]) else { return true }
                return ipv6
                    ? !ObstacleBridgePacketTunnelRoutePolicy.ipv6RouteContains(host: parts[0], network: parts[0], prefix: prefix)
                    : !ObstacleBridgePacketTunnelRoutePolicy.ipv4RouteContains(host: parts[0], network: parts[0], prefix: prefix)
            }
        }
        return .init(
            enabledOnStartup: ObstacleBridgeRuntimeConfigPolicy.boolValue(from: routing["enabled_on_startup"] ?? routing["enabled"]) ?? false,
            tunnelAddress: ObstacleBridgeRuntimeConfigPolicy.stringValue(from: routing["tunnel_address"]),
            tunnelAddress6: ObstacleBridgeRuntimeConfigPolicy.stringValue(from: routing["tunnel_address6"]),
            mtu: ObstacleBridgeRuntimeConfigPolicy.intValue(from: routing["mtu"]),
            includedRoutes: includedRoutes, excludedRoutes: excludedRoutes,
            includedRoutes6: includedRoutes6, excludedRoutes6: excludedRoutes6,
            peerExcludedRoutes: peerExcluded.ipv4, peerExcludedRoutes6: peerExcluded.ipv6,
            effectiveExcludedRoutes: effectiveExcluded.ipv4, effectiveExcludedRoutes6: effectiveExcluded.ipv6,
            invalidRoute: invalid(includedRoutes + excludedRoutes, ipv6: false)
                ?? invalid(includedRoutes6 + excludedRoutes6, ipv6: true)
        )
    }

    /// Platform-neutral packet-tunnel plan. Apple turns this into NetworkExtension
    /// settings; Linux retains the CIDR/DNS representation for its privileged owner.
    public static func packetTunnelPlan(from payload: [String: Any]) -> PacketTunnelPlan? {
        let routing = groupedSectionPayload("TUN_routing", from: payload)
        let record = tunnelRouting(from: payload)
        guard record.invalidRoute == nil else { return nil }
        let baseExcludedRoutes = record.excludedRoutes.isEmpty ? ["127.0.0.0/8"] : record.excludedRoutes
        let baseExcludedRoutes6 = record.excludedRoutes6.isEmpty ? ["::1/128"] : record.excludedRoutes6
        func dedupe(_ values: [String]) -> [String] {
            var seen: Set<String> = []
            return values.filter { seen.insert($0).inserted }
        }
        func int(_ key: String, _ fallback: Int) -> Int { ObstacleBridgeRuntimeConfigPolicy.intValue(from: routing[key]) ?? fallback }
        func strings(_ key: String, _ fallback: [String]) -> [String] { (routing[key] as? [Any] ?? []).compactMap { ObstacleBridgeRuntimeConfigPolicy.stringValue(from: $0) }.isEmpty ? fallback : (routing[key] as? [Any] ?? []).compactMap { ObstacleBridgeRuntimeConfigPolicy.stringValue(from: $0) } }
        let includedRoutes = record.includedRoutes.isEmpty ? ["0.0.0.0/0"] : record.includedRoutes
        let includedRoutes6 = record.includedRoutes6.isEmpty ? ["::/0"] : record.includedRoutes6
        let effectiveExcludedRoutes = dedupe(baseExcludedRoutes + record.peerExcludedRoutes)
        let effectiveExcludedRoutes6 = dedupe(baseExcludedRoutes6 + record.peerExcludedRoutes6)
        return .init(
            enabledOnStartup: ObstacleBridgeRuntimeConfigPolicy.boolValue(from: routing["enabled_on_startup"] ?? routing["enabled"]) ?? true,
            tunnelAddress: ObstacleBridgeRuntimeConfigPolicy.stringValue(from: routing["tunnel_address"]) ?? "192.168.106.1",
            tunnelPrefix: int("tunnel_prefix", 30),
            tunnelAddress6: ObstacleBridgeRuntimeConfigPolicy.stringValue(from: routing["tunnel_address6"]) ?? "fd20:106::1",
            tunnelPrefix6: int("tunnel_prefix6", 126),
            includedRoutes: includedRoutes, excludedRoutes: effectiveExcludedRoutes,
            includedRoutes6: includedRoutes6, excludedRoutes6: effectiveExcludedRoutes6,
            dnsServers: strings("dns_servers", ["1.1.1.1"]), mtu: int("mtu", 1600),
            routeDiagnostics: .init(
                includedRoutes: includedRoutes, baseExcludedRoutes: baseExcludedRoutes,
                peerExcludedRoutes: record.peerExcludedRoutes, effectiveExcludedRoutes: effectiveExcludedRoutes,
                includedRoutes6: includedRoutes6, baseExcludedRoutes6: baseExcludedRoutes6,
                peerExcludedRoutes6: record.peerExcludedRoutes6, effectiveExcludedRoutes6: effectiveExcludedRoutes6
            )
        )
    }

    private static func normalizedSectionPayload(_ section: String, _ payload: [String: Any]) -> [String: Any] {
        guard let rows = schemaSnapshot()[section] as? [[String: Any]] else { return payload }
        var result = payload
        ObstacleBridgeRuntimeConfigPolicy.applyCompatibilityAliases(to: &result)
        let aliases = section == "proxy_provider" ? ObstacleBridgeRuntimeConfigPolicy.proxyProviderCompatibilityAliasKeys : section == "tun_execution" ? ObstacleBridgeRuntimeConfigPolicy.tunExecutionCompatibilityAliasKeys : []
        for alias in aliases { result.removeValue(forKey: alias) }
        for row in rows {
            let key = String(describing: row["key"] ?? "")
            guard !key.isEmpty else { continue }
            if key.hasPrefix("log_") && key != "log_file" && !key.hasPrefix("log_file_") {
                result[key] = loggingLevelValue(from: result[key], defaultValue: row["default"])
            } else if let value = result[key] {
                result[key] = normalize(value, defaultValue: row["default"])
            }
        }
        return result
    }

    private static func normalize(_ value: Any, defaultValue: Any?) -> Any {
        switch defaultValue {
        case is String: return ObstacleBridgeRuntimeConfigPolicy.firstStringValue(from: value) ?? value
        case is Int: return ObstacleBridgeRuntimeConfigPolicy.intValue(from: value) ?? value
        case is Double: return ObstacleBridgeRuntimeConfigPolicy.doubleValue(from: value) ?? value
        case is Bool: return ObstacleBridgeRuntimeConfigPolicy.boolValue(from: value) ?? value
        default: return value
        }
    }

    private static func loggingLevelValue(from value: Any?, defaultValue: Any?) -> String {
        let fallback = (defaultValue as? String) ?? "WARNING"
        guard let candidate = ObstacleBridgeRuntimeConfigPolicy.stringValue(from: value)?.uppercased(),
              ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"].contains(candidate)
        else { return fallback }
        return candidate
    }
}
