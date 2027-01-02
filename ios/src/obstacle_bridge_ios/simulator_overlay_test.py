"""File-driven controller for the simulator-only native overlay test build."""
from __future__ import annotations

import json
import os
import socket
import threading
import time
import traceback
from pathlib import Path
from typing import Any


class _UDPEcho:
    def __init__(self, port: int) -> None:
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', port))
        self.socket.settimeout(0.1)
        self.received = 0
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                data, peer = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.received += 1
            self.socket.sendto(data, peer)

    def stop(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=1)
        self.socket.close()


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')
    os.replace(temporary, path)


def run(directory: Path, backend: Any, *, timeout: float = 180, poll_interval: float = 0.1) -> int:
    """Run one test session until an explicit stop or deadline.

    The control directory is private to the simulator app. The runner is only
    available when the native simulator test sources were explicitly compiled.
    """
    directory.mkdir(parents=True, exist_ok=True)
    status_path = directory / 'status.json'
    command_path = directory / 'command.json'
    response_path = directory / 'response.json'
    started = False
    echo = None
    try:
        config = json.loads((directory / 'config.json').read_text(encoding='utf-8'))
        if not isinstance(config, dict):
            raise ValueError('test configuration must be a JSON object')
        if config.get('udp_echo_port') is not None:
            echo = _UDPEcho(int(config['udp_echo_port']))
        result = json.loads(str(backend.startWithJSON_(json.dumps(config))))
        if not result.get('ok'):
            raise RuntimeError(f"native runtime start failed: {result.get('error', result)}")
        started = True
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = json.loads(str(backend.status()))
            if echo is not None:
                status['udp_echo_received'] = echo.received
            _write_json(status_path, status)
            if command_path.exists():
                command = json.loads(command_path.read_text(encoding='utf-8'))
                command_path.unlink()
                command_id = command.get('id')
                action = command.get('action')
                if action == 'stop':
                    _write_json(status_path, {'ok': True, 'stopping': True})
                    backend.stop()
                    started = False
                    _write_json(response_path, {'id': command_id, 'ok': True})
                    _write_json(status_path, {'ok': True, 'stopped': True})
                    return 0
                if action == 'send_packet':
                    accepted = bool(backend.sendPacketBase64_(str(command.get('packet', ''))))
                    response = {'id': command_id, 'ok': accepted}
                elif action == 'take_packet':
                    packet = backend.takePacketBase64()
                    response = {'id': command_id, 'ok': True, 'packet': str(packet) if packet is not None else None}
                else:
                    response = {'id': command_id, 'ok': False, 'error': 'unknown action'}
                _write_json(response_path, response)
            time.sleep(poll_interval)
        raise TimeoutError('simulator overlay test runtime timed out')
    except Exception as exc:
        _write_json(status_path, {'ok': False, 'error': f'{type(exc).__name__}: {exc}', 'traceback': traceback.format_exc()})
        return 1
    finally:
        if started:
            backend.stop()
        if echo is not None:
            echo.stop()


def run_native() -> int:
    import sys

    directory = Path.home() / 'Documents' / '.obstaclebridge-simulator-overlay-test'
    try:
        if sys.platform != 'ios' or not os.environ.get('SIMULATOR_DEVICE_NAME'):
            raise RuntimeError('simulator overlay test mode requires iOS Simulator')
        from rubicon.objc import ObjCClass

        backend = ObjCClass('OBSimulatorOverlayTestRuntime').alloc().init()
        return run(directory, backend)
    except Exception as exc:
        directory.mkdir(parents=True, exist_ok=True)
        _write_json(directory / 'status.json', {
            'ok': False, 'error': f'{type(exc).__name__}: {exc}', 'traceback': traceback.format_exc(),
        })
        return 1
