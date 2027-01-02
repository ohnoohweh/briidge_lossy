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
    queue_source.write_text('import Foundation\n' + adapter[adapter.index('/// Bounded packet-preserving queue'):adapter.rindex('#endif')])
    binary = tmp_path / 'packet-queue-test'
    subprocess.run([swiftc, '-DOB_IPSERVER_SWIFT_PROBE', str(ROOT / 'swift/Sources/ObstacleBridgeCore/ObstacleBridgeBoundedDataFIFO.swift'), str(queue_source), str(source), '-o', str(binary)], check=True, capture_output=True, text=True, timeout=60)
    subprocess.run([str(binary)], check=True, capture_output=True, text=True, timeout=10)


def test_fake_host_tun_echoes_only_at_packet_boundary():
    import asyncio
    from tests.integration.test_ios_simulator_overlay_runtime import fake_host_tun, ipv4_packet, ipv6_packet
    from obstacle_bridge.bridge_channelmux import ChannelMux

    received = []
    returned = []
    loop = asyncio.new_event_loop()
    class Mux:
        def __init__(self):
            self.loop = loop
        def _on_local_tun_packet(self, dev, packet):
            returned.append(packet)
    mux = Mux()
    request = ipv4_packet('192.168.106.1', '192.168.106.2', b'packet-test')
    try:
        with fake_host_tun(received):
            dev = ChannelMux._open_tun_device(mux, 'fake', 1400)
            ChannelMux._write_tun_packet(mux, dev, request)
            loop.run_until_complete(asyncio.sleep(0))
        assert received == [request]
        assert returned == [ipv4_packet('192.168.106.2', '192.168.106.1', b'packet-test')]
        received.clear()
        returned.clear()
        request6 = ipv6_packet('fd20:106::1', 'fd20:106::2', b'packet-test-v6')
        with fake_host_tun(received):
            dev = ChannelMux._open_tun_device(mux, 'fake', 1400)
            ChannelMux._write_tun_packet(mux, dev, request6)
            loop.run_until_complete(asyncio.sleep(0))
        assert received == [request6]
        assert returned == [ipv6_packet('fd20:106::2', 'fd20:106::1', b'packet-test-v6')]
    finally:
        loop.close()


def test_simulator_host_peer_starts_requested_transports_and_echoes():
    import socket
    from tests.integration.test_ios_simulator_overlay_runtime import HostPeer, receive_exact

    for transport in ('myudp', 'ws'):
        with HostPeer(transport) as peer:
            args = peer.bridge.args
            assert args.overlay_transport == transport
            assert not args.admin_web
            assert (args.ws_own_port if transport == 'ws' else args.udp_own_port) == peer.overlay_port
            with socket.create_connection(('127.0.0.1', peer.echo_port), timeout=5) as conn:
                conn.sendall(b'host-peer-proof')
                assert receive_exact(conn, len(b'host-peer-proof')) == b'host-peer-proof'
    with HostPeer('ws', psk='test-only-psk') as peer:
        assert peer.bridge.args.secure_link is True
        assert peer.bridge.args.secure_link_mode == 'psk'


def test_native_controller_reports_unavailable_simulator(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(simulator_overlay_test.Path, 'home', lambda: tmp_path)
    monkeypatch.setattr(sys, 'platform', 'linux')
    assert simulator_overlay_test.run_native() == 1
    report = json.loads((tmp_path / 'Documents/.obstaclebridge-simulator-overlay-test/status.json').read_text())
    assert report['ok'] is False
    assert 'requires iOS Simulator' in report['error']


def test_simulator_mode_starts_controller_without_blocking_app_startup(monkeypatch):
    import types
    from obstacle_bridge_ios import app

    started = threading.Event()
    release = threading.Event()
    def run_native():
        started.set()
        release.wait(3)
        return 0
    class App:
        def __init__(self, *_args):
            pass
    class Window:
        def __init__(self, **_kwargs):
            self.shown = False
        def show(self):
            self.shown = True
    monkeypatch.setattr(app, 'toga', types.SimpleNamespace(App=App, MainWindow=Window, Label=lambda value: value))
    monkeypatch.setattr(app, '_configure_ios_safe_locale', lambda: None)
    monkeypatch.setattr(app, '_consume_log_cleanup_request', lambda *_: False)
    monkeypatch.setattr(app, 'log_event', lambda *_args, **_kwargs: None)
    monkeypatch.setattr(simulator_overlay_test, 'run_native', run_native)
    instance = app.main(['--simulator-overlay-test'])
    try:
        instance.startup()
        assert instance.main_window.shown
        assert started.wait(1)
    finally:
        release.set()


def test_controller_reports_stopping_while_native_shutdown_is_pending(tmp_path: Path):
    (tmp_path / 'config.json').write_text('{}')
    release = threading.Event()
    entered = threading.Event()
    class BlockingBackend(Backend):
        def stop(self):
            entered.set()
            release.wait(3)
            super().stop()
    backend = BlockingBackend()
    results = []
    thread = threading.Thread(target=lambda: results.append(simulator_overlay_test.run(tmp_path, backend, timeout=5, poll_interval=0.01)))
    thread.start()
    try:
        wait_json(tmp_path / 'status.json', lambda x: x.get('overlay_connected'))
        simulator_overlay_test._write_json(tmp_path / 'command.json', {'id': 'stop', 'action': 'stop'})
        assert entered.wait(1)
        assert wait_json(tmp_path / 'status.json', lambda x: x.get('stopping'))['ok']
    finally:
        release.set()
        thread.join(timeout=3)
    assert results == [0]
