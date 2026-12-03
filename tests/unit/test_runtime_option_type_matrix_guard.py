import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location(
        "check_runtime_option_type_matrix", ROOT / "scripts" / "check_runtime_option_type_matrix.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_runtime_option_type_matrix_guard_accepts_the_current_common_matrix(capsys) -> None:
    guard = _load()

    assert guard.main() == 0
    assert "passed" in capsys.readouterr().out


def test_runtime_option_type_matrix_guard_rejects_type_mismatch_without_failing_existing_missing_options(monkeypatch, capsys) -> None:
    guard = _load()
    monkeypatch.setattr(guard, "rows", lambda: [
        ("common", ("string",) * 6, "COMMON"),
        ("missing", ("string", "—", "string", "string", "string", "string"), "**MISSING**"),
        ("mismatch", ("string", "int", "string", "string", "string", "string"), "**TYPE-MISMATCH**"),
    ])

    assert guard.main() == 1
    stderr = capsys.readouterr().err
    assert "missing: **MISSING**" not in stderr
    assert "mismatch: **TYPE-MISMATCH**" in stderr
