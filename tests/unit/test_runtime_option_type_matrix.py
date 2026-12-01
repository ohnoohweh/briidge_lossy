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
