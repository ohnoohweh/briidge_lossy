import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
from collections import Counter

from scripts.build_synology_spk import build_spk, render_info, repo_root


def test_render_info_contains_required_synology_fields():
    info = render_info("0.1.0")
    assert 'package="obstaclebridge"' in info
    assert 'version="0.1.0-1000"' in info
    assert 'arch="noarch"' in info
    assert 'beta="yes"' in info
    assert 'startable="yes"' in info
    assert 'precheckstartstop="yes"' in info
    assert 'install_dep_packages="python314"' in info


def test_render_info_accepts_custom_build_number():
    info = render_info("0.1.0", build_number="1001")

    assert 'version="0.1.0-1001"' in info


def test_build_spk_emits_info_and_payload_archive(tmp_path: pathlib.Path):
    built = build_spk(root=repo_root(), output_dir=tmp_path)

    assert built.exists()
    assert built.name.endswith(".spk")

    with tarfile.open(built, "r:") as spk_archive:
        names = set(spk_archive.getnames())
        counts = Counter(spk_archive.getnames())
        assert "INFO" in names
        assert "PACKAGE_ICON.PNG" in names
        assert "PACKAGE_ICON_256.PNG" in names
        assert "scripts/start-stop-status" in names
        assert "conf/privilege" in names
        assert "package.tgz" in names
        assert not [name for name, count in counts.items() if count > 1]

        info_member = spk_archive.extractfile("INFO")
        assert info_member is not None
        info_text = info_member.read().decode("utf-8")
        assert 'displayname="ObstacleBridge"' in info_text

        privilege_member = spk_archive.extractfile("conf/privilege")
        assert privilege_member is not None
        privilege_text = privilege_member.read().decode("utf-8")
        assert '"run-as": "package"' in privilege_text
        assert '"ctrl-script"' not in privilege_text
        assert '"action": "prestart"' not in privilege_text

        payload_member = spk_archive.extractfile("package.tgz")
        assert payload_member is not None
        payload_bytes = io.BytesIO(payload_member.read())
        with tarfile.open(fileobj=payload_bytes, mode="r:gz") as payload_archive:
            payload_list = payload_archive.getnames()
            payload_names = set(payload_list)
            payload_counts = Counter(payload_list)
            assert "src/obstacle_bridge/bridge.py" in payload_names
            stamp_member = payload_archive.extractfile("src/obstacle_bridge/_generated/build_info_generated.py")
            assert stamp_member is not None
            stamp = stamp_member.read().decode("utf-8")
            expected_commit = subprocess.check_output(
                ["git", "-C", str(repo_root()), "rev-parse", "--short=8", "HEAD"], text=True
            ).strip()
            assert f'BUILD_COMMIT = "{expected_commit}"' in stamp
            assert 'BUILD_SOURCE = "embedded-build-info"' in stamp
            assert "admin_web/app.js" in payload_names
            assert "share/defaults/ObstacleBridge.cfg" in payload_names
            assert "bin/prepare_synology_helper_venv.sh" in payload_names
            assert "bin/run_synology_service.sh" in payload_names
            assert "bin/synology_elevated_probe.sh" in payload_names
            service_runner_member = payload_archive.getmember("bin/run_synology_service.sh")
            assert service_runner_member.mode & 0o111
            probe_member = payload_archive.getmember("bin/synology_elevated_probe.sh")
            assert probe_member.mode & 0o111
            assert "__pycache__/__init__.cpython-313.pyc" not in payload_names
            assert not [name for name, count in payload_counts.items() if count > 1]


def test_start_stop_status_handles_bridge_restart_exit_codes() -> None:
    script = (repo_root() / "synology" / "scripts" / "start-stop-status").read_text(encoding="utf-8")
    service_runner = (repo_root() / "synology" / "package" / "bin" / "run_synology_service.sh").read_text(encoding="utf-8")

    assert 'RESTART_EXIT_CODE_IMMEDIATE=75' in script
    assert 'RESTART_EXIT_CODE_DELAYED=77' in script
    assert 'ELEVATED_PROBE="${PKG_DIR}/bin/synology_elevated_probe.sh"' in script
    assert 'SERVICE_RUNNER="${PKG_DIR}/bin/run_synology_service.sh"' in script
    assert 'find_running_pid()' in script
    assert 'prestart)' in script
    assert "set +e" in service_runner
    assert "set -e" in service_runner
    assert 'bridge requested immediate restart' in service_runner
    assert 'bridge requested delayed restart' in service_runner
    assert 'sleep "${RESTART_DELAY_SECONDS}"' in service_runner


def test_synology_prestart_requires_a_local_tun_service_for_helper(tmp_path: pathlib.Path) -> None:
    script = (repo_root() / "synology" / "scripts" / "start-stop-status").read_text(encoding="utf-8")
    script = script.replace('case "${1:-}" in', 'if helper_mode_enabled; then echo needed; else echo skipped; fi\nexit\ncase "${1:-}" in')
    script_path = tmp_path / "probe.sh"
    script_path.write_text(script, encoding="utf-8")
    env = dict(os.environ, SYNOPKG_PKGDEST=str(repo_root()), SYNOPKG_PKGVAR=str(tmp_path), OBSTACLEBRIDGE_PYTHON=sys.executable)
    config = {"tun_execution": {"tun_execution_mode": "helper"}, "channel_mux": {"own_servers": []}}

    def probe() -> str:
        (tmp_path / "ObstacleBridge.cfg").write_text(json.dumps(config), encoding="utf-8")
        return subprocess.check_output(["sh", str(script_path)], env=env, text=True).strip()

    assert probe() == "skipped"
    config["channel_mux"]["own_servers"] = [{
        "listen": {"protocol": "tun", "ifname": "obtun0"},
        "target": {"protocol": "tun", "ifname": "obtun1"},
    }]
    config["TUN_routing"] = {"enabled_on_startup": False}
    assert probe() == "needed"
    config["tun_execution"]["tun_execution_mode"] = "inline"
    assert probe() == "skipped"


def test_privilege_file_keeps_package_default_only() -> None:
    privilege = (repo_root() / "synology" / "conf" / "privilege").read_text(encoding="utf-8")

    assert '"run-as": "package"' in privilege
    assert '"ctrl-script"' not in privilege
