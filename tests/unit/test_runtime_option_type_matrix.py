import json

from obstacle_bridge.bridge import ConfigAwareCLI, default_runtime_registrars
from scripts.report_runtime_option_type_matrix import rows, swift_schema_types


def test_runtime_option_type_matrix_covers_ws_address_override_as_list_of_strings() -> None:
    matrix = {key: values for key, values, _ in rows()}

    assert swift_schema_types()["ws_peer_addresses"] == "list[string]"
    assert matrix["ws_peer_addresses"] == ("list[string]",) * 6


def test_runtime_option_type_matrix_marks_absent_or_differing_options() -> None:
    for _key, values, status in rows():
        if status == "COMMON":
            assert len(set(values)) == 1
        else:
            assert "—" in values or len(set(values)) > 1


def test_runtime_option_type_matrix_uses_whole_units_for_channelmux_timeouts() -> None:
    matrix = {key: values for key, values, _ in rows()}

    for key in (
        "channelmux_transport_delay_threshold_ms",
        "channelmux_transport_delay_rotation_delay_ms",
        "mux_tcp_connect_timeout_s",
        "mux_tcp_read_timeout_s",
        "mux_tcp_send_timeout_s",
    ):
        assert matrix[key] == ("int",) * 6


def test_runtime_option_type_matrix_keeps_log_file_nullable_and_component_levels_concrete() -> None:
    matrix = {key: values for key, values, _ in rows()}

    assert matrix["log_file"] == ("string|null",) * 6
    for key in (
        "log_TUN_routing",
        "log_admin_web",
        "log_channel_mux",
        "log_compress_layer",
        "log_debug_logging",
        "log_iOS_TUN_connector",
        "log_proxy_provider",
        "log_quic_session",
        "log_runner",
        "log_secure_link",
        "log_tcp_session",
        "log_tun_execution",
        "log_udp_session",
        "log_ws_session",
    ):
        assert matrix[key] == ("string",) * 6


def test_runtime_option_type_matrix_keeps_optional_peer_and_native_worker_path_nullable() -> None:
    matrix = {key: values for key, values, _ in rows()}

    for key in ("ws_peer", "proxy_provider_worker_native_executable"):
        assert matrix[key] == ("string|null",) * 6


def test_python_config_normalizes_missing_and_invalid_component_log_levels(tmp_path) -> None:
    config_path = tmp_path / "runtime.json"
    config_path.write_text(json.dumps({
        "channel_mux": {"log_channel_mux": "verbose"},
        "proxy_provider": {"log_proxy_provider": None},
    }), encoding="utf-8")

    args = ConfigAwareCLI(description="runtime option type matrix").parse_args(
        ["--config", str(config_path)], default_runtime_registrars()
    )

    assert args.log_channel_mux == "WARNING"
    assert args.log_proxy_provider == "WARNING"
    assert args.log_admin_web == "WARNING"
    assert args.log_compress_layer == "WARNING"
    assert args.log_file is None
