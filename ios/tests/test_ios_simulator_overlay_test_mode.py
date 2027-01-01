from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'ios' / 'src'))
sys.path.insert(0, str(ROOT / 'ios' / 'scripts'))
sys.path.insert(0, str(ROOT / 'ios' / 'tests'))

from obstacle_bridge_ios import simulator_overlay_test
import enable_ios_simulator_overlay_test_mode as project
from test_ios_xcode_patch import BASELINE_PROJECT
from patch_ios_xcode_project import patch_pbxproj_text


class Backend:
    def __init__(self) -> None:
        self.stopped = False
        self.sent = []

    def startWithJSON_(self, value):
        self.config = json.loads(value)
        return json.dumps({'ok': True})

    def status(self):
        return json.dumps({'ok': True, 'overlay_connected': True})

    def sendPacketBase64_(self, packet):
        self.sent.append(packet)
        return True

    def takePacketBase64(self):
        return 'cmVwbHk='

    def stop(self):
        self.stopped = True


def wait_json(path: Path, predicate, timeout: float = 3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            value = json.loads(path.read_text(encoding='utf-8'))
            if predicate(value):
                return value
        time.sleep(0.01)
    raise AssertionError(f'no matching report at {path}')


def test_controller_exchanges_packets_and_stops(tmp_path: Path):
    (tmp_path / 'config.json').write_text(json.dumps({'transport': 'ws'}))
    backend = Backend()
    results = []
    thread = threading.Thread(target=lambda: results.append(simulator_overlay_test.run(tmp_path, backend, timeout=3, poll_interval=0.01)))
    thread.start()
    try:
        wait_json(tmp_path / 'status.json', lambda x: x.get('overlay_connected'))
        for number, action, packet in [(1, 'send_packet', 'cGFja2V0'), (2, 'take_packet', None), (3, 'stop', None)]:
            simulator_overlay_test._write_json(tmp_path / 'command.json', {'id': number, 'action': action, 'packet': packet})
            response = wait_json(tmp_path / 'response.json', lambda x: x.get('id') == number)
            assert response['ok'] is True
            if number == 2:
                assert response['packet'] == 'cmVwbHk='
        thread.join(timeout=3)
        assert not thread.is_alive()
        assert results == [0]
        assert backend.sent == ['cGFja2V0']
        assert backend.stopped
        assert backend.config == {'transport': 'ws'}
    finally:
        thread.join(timeout=3)


def test_controller_stops_runtime_after_timeout(tmp_path: Path):
    (tmp_path / 'config.json').write_text('{}')
    backend = Backend()
    assert simulator_overlay_test.run(tmp_path, backend, timeout=0) == 1
    assert backend.stopped
    assert 'timed out' in json.loads((tmp_path / 'status.json').read_text())['error']


def test_simulator_project_patch_is_idempotent_and_app_only():
    original = patch_pbxproj_text(BASELINE_PROJECT)
    patched = project.patch(original)
    assert project.patch(patched) == patched
    import re
    identifiers = re.findall(r'^\s*([0-9A-F]{24}) /\*.*?\*/ = \{', patched, re.MULTILINE)
    assert len(identifiers) == len(set(identifiers))
    app_phase = patched.split('60796EDE19190F4100A9926B /* Sources */ = {', 1)[1].split('};', 1)[0]
    for build_id, _, name, _ in project.SOURCES:
        assert f'{build_id} /* {name} in Sources */' in app_phase
    assert 'OB_IPSERVER_SWIFT_PROBE' not in patched
    assert 'OBSimulatorOverlayTestRuntime' not in original


def test_simulator_packet_queue_preserves_boundaries_and_reports_overflow(tmp_path: Path):
    import shutil
    import subprocess
    import pytest

    swiftc = shutil.which('swiftc')
    if swiftc is None:
        pytest.skip('Swift compiler required')
    source = tmp_path / 'main.swift'
    source.write_text('''
import Foundation
let queue = ObstacleBridgeSimulatorPacketQueue(capacity: 2)
queue.append(Data([1, 2]))
queue.append(Data([3]))
queue.append(Data([4]))
precondition(queue.dropCount() == 1)
precondition(queue.take() == Data([1, 2]))
precondition(queue.take() == Data([3]))
precondition(queue.take() == nil)
queue.clear()
precondition(queue.dropCount() == 0)
''')
    adapter = (ROOT / 'swift/Sources/ObstacleBridgeAppleShared/ObstacleBridgeAppleOverlayChannelAdapter.swift').read_text()
    queue_source = tmp_path / 'queue.swift'
    queue_source.write_text(adapter[adapter.index('#if OB_IPSERVER_SWIFT_PROBE\nimport Foundation\n'):])
    binary = tmp_path / 'packet-queue-test'
    subprocess.run([swiftc, '-DOB_IPSERVER_SWIFT_PROBE', str(ROOT / 'swift/Sources/ObstacleBridgeCore/ObstacleBridgeBoundedDataFIFO.swift'), str(queue_source), str(source), '-o', str(binary)], check=True, capture_output=True, text=True, timeout=60)
    subprocess.run([str(binary)], check=True, capture_output=True, text=True, timeout=10)
