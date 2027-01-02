"""Real Swift iOS overlay runtime in the simulator, with a Python host peer."""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
from obstacle_bridge.core import ObstacleBridgeClient
from obstacle_bridge.bridge_proxy_server import ObstacleBridgeProxyServer, ObstacleBridgeProxyServerConfig

APP_ID = 'com.obstaclebridge.obstacle-bridge-ios'
pytestmark = [pytest.mark.integration, pytest.mark.ios, pytest.mark.ios_simulator, pytest.mark.slow]


def unused_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class HostPeer:
    def __init__(self, transport: str, psk: str | None = None) -> None:
        self.transport = transport
        self.psk = psk
        self.overlay_port = unused_port(socket.SOCK_DGRAM if transport == 'myudp' else socket.SOCK_STREAM)
        self.echo_port = unused_port(socket.SOCK_STREAM)
        self.proxy_port = unused_port(socket.SOCK_STREAM)
        self.received = bytearray()
        self.ready = threading.Event()
        self.error = None
        self.loop = None
        self.stop_event = None
        self.thread = threading.Thread(target=self._main, daemon=True)

    def __enter__(self):
        self.thread.start()
        if not self.ready.wait(20):
            raise TimeoutError('host peer startup timed out')
        if self.error:
            raise RuntimeError('host peer startup failed') from self.error
        return self

    def __exit__(self, *_):
        if self.loop and self.stop_event:
            self.loop.call_soon_threadsafe(self.stop_event.set)
        self.thread.join(20)
        if self.thread.is_alive():
            raise TimeoutError('host peer did not stop')
        if self.error:
            raise RuntimeError('host peer failed') from self.error

    def _main(self):
        try:
            asyncio.run(self._run())
        except BaseException as exc:
            self.error = exc
            self.ready.set()

    async def _run(self):
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        tasks: set[asyncio.Task] = set()

        async def echo(reader, writer):
            try:
                while data := await reader.read(16384):
                    self.received.extend(data)
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        def accept(reader, writer):
            task = asyncio.create_task(echo(reader, writer))
            tasks.add(task)
            task.add_done_callback(tasks.discard)

        server = await asyncio.start_server(accept, '127.0.0.1', self.echo_port)
        proxy = ObstacleBridgeProxyServer(ObstacleBridgeProxyServerConfig(
            bind_host='127.0.0.1', port=self.proxy_port, allow_http=True, allow_socks5=True,
            egress={'mode': 'direct'}))
        await proxy.start()
        config = {'runner': {'overlay_transport': self.transport},
                  'secure_link': {'secure_link': False},
                  'admin_web': {'admin_web': False}, 'stats_board': {'status': False}}
        if self.psk is not None:
            config['secure_link'] = {'secure_link': True, 'secure_link_mode': 'psk', 'secure_link_psk': self.psk}
        if self.transport == 'ws':
            config['ws_session'] = {'ws_bind': '127.0.0.1', 'ws_own_port': self.overlay_port}
        else:
            config['udp_session'] = {'udp_bind': '127.0.0.1', 'udp_own_port': self.overlay_port}
        bridge = ObstacleBridgeClient(config)
        self.bridge = bridge
        try:
            await bridge.start()
            self.ready.set()
            await self.stop_event.wait()
        finally:
            await bridge.stop()
            await proxy.stop()
            server.close()
            await server.wait_closed()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)


def simctl(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(['xcrun', 'simctl', *args], text=True, capture_output=True, check=check, timeout=60)


def await_status(path: Path, condition, timeout: float = 30):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        if path.exists():
            last = json.loads(path.read_text(encoding='utf-8'))
            if last.get('ok') is False:
                raise AssertionError(f'simulator runtime failed: {last}')
            if condition(last):
                return last
        time.sleep(0.1)
    raise AssertionError(f'simulator status timeout; last={last}')


@pytest.fixture(scope='module')
def simulator_app():
    if not shutil.which('xcrun'):
        pytest.skip('iOS Simulator requires macOS and Xcode')
    app = os.environ.get('OB_IOS_SIMULATOR_TEST_APP')
    if not app or not Path(app).is_dir():
        pytest.fail('OB_IOS_SIMULATOR_TEST_APP must name the simulator test app bundle')
    simctl('install', 'booted', app)
    container = Path(simctl('get_app_container', 'booted', APP_ID, 'data').stdout.strip())
    yield container / 'Documents' / '.obstaclebridge-simulator-overlay-test'
    simctl('terminate', 'booted', APP_ID, check=False)


@contextlib.contextmanager
def running_app(directory: Path, config: dict):
    simctl('terminate', 'booted', APP_ID, check=False)
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    (directory / 'config.json').write_text(json.dumps(config), encoding='utf-8')
    simctl('launch', 'booted', APP_ID, '--simulator-overlay-test')
    try:
        await_status(directory / 'status.json', lambda x: x.get('application_ready'), timeout=45)
        yield
    finally:
        if directory.exists():
            temp = directory / 'command.tmp'
            temp.write_text(json.dumps({'id': 'stop', 'action': 'stop'}), encoding='utf-8')
            temp.replace(directory / 'command.json')
            try:
                await_status(directory / 'status.json', lambda x: x.get('stopped'), timeout=15)
            finally:
                simctl('terminate', 'booted', APP_ID, check=False)


def service(name: str, protocol: str, listen_port: int, target_port: int) -> dict:
    return {'name': name,
            'listen': {'protocol': protocol, 'bind': '127.0.0.1', 'port': listen_port},
            'target': {'protocol': protocol, 'host': '127.0.0.1', 'port': target_port}}


def receive_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise AssertionError(f'short stream: {len(result)} of {size}')
        result.extend(part)
    return bytes(result)


@pytest.mark.parametrize('transport', ['myudp', 'ws'])
@pytest.mark.parametrize('kind', ['tcp', 'http-connect', 'socks5'])
def test_simulator_swift_tcp_and_proxy_overlay(simulator_app: Path, transport: str, kind: str):
    with HostPeer(transport) as host:
        local_port = unused_port(socket.SOCK_STREAM)
        target_port = host.echo_port if kind == 'tcp' else host.proxy_port
        config = {'transport': transport, 'peer_host': '127.0.0.1', 'peer_port': host.overlay_port,
                  'runtime_config': {'ws_tls': False, 'ws_path': '/',
                                     'own_servers': [service('sim-tcp', 'tcp', local_port, target_port)]}}
        with running_app(simulator_app, config):
            deadline = time.monotonic() + 15
            while True:
                try:
                    stream = socket.create_connection(('127.0.0.1', local_port), timeout=5)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            with stream:
                stream.settimeout(30)
                if kind == 'http-connect':
                    stream.sendall(f'CONNECT 127.0.0.1:{host.echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{host.echo_port}\r\n\r\n'.encode())
                    response = b''
                    while not response.endswith(b'\r\n\r\n'):
                        response += receive_exact(stream, 1)
                        assert len(response) < 8192
                    assert response.startswith(b'HTTP/1.1 200')
                elif kind == 'socks5':
                    stream.sendall(b'\x05\x01\x00')
                    assert receive_exact(stream, 2) == b'\x05\x00'
                    stream.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + host.echo_port.to_bytes(2, 'big'))
                    assert receive_exact(stream, 10)[:2] == b'\x05\x00'
                payload = bytes(range(256)) * 32 + b'end'
                stream.sendall(payload)
                assert receive_exact(stream, len(payload)) == payload
            assert bytes(host.received) == payload


@pytest.mark.parametrize('transport', ['myudp', 'ws'])
def test_simulator_swift_remote_udp_overlay(simulator_app: Path, transport: str):
    with HostPeer(transport) as host:
        listener_port = unused_port(socket.SOCK_DGRAM)
        echo_port = unused_port(socket.SOCK_DGRAM)
        while echo_port == listener_port:
            echo_port = unused_port(socket.SOCK_DGRAM)
        config = {'transport': transport, 'peer_host': '127.0.0.1', 'peer_port': host.overlay_port,
                  'udp_echo_port': echo_port,
                  'runtime_config': {'ws_tls': False, 'ws_path': '/',
                                     'remote_servers': [service('sim-udp', 'udp', listener_port, echo_port)]}}
        with running_app(simulator_app, config):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                payload = b'simulator-udp-overlay-' + bytes(range(128))
                deadline = time.monotonic() + 20
                while True:
                    sock.sendto(payload, ('127.0.0.1', listener_port))
                    try:
                        response, _ = sock.recvfrom(65535)
                        break
                    except socket.timeout:
                        if time.monotonic() >= deadline:
                            raise
                assert response == payload
            await_status(simulator_app / 'status.json', lambda x: x.get('udp_echo_received', 0) > 0)


@pytest.mark.parametrize('transport', ['myudp', 'ws'])
@pytest.mark.parametrize('kind', ['http-connect', 'socks5'])
def test_simulator_swift_proxy_provider_via_remote_service(simulator_app: Path, transport: str, kind: str):
    with HostPeer(transport) as host:
        listener_port = unused_port(socket.SOCK_STREAM)
        proxy_port = unused_port(socket.SOCK_STREAM)
        while proxy_port == listener_port:
            proxy_port = unused_port(socket.SOCK_STREAM)
        config = {'transport': transport, 'peer_host': '127.0.0.1', 'peer_port': host.overlay_port,
                  'proxy_port': proxy_port,
                  'runtime_config': {'ws_tls': False, 'ws_path': '/',
                                     'remote_servers': [service('sim-proxy', 'tcp', listener_port, proxy_port)]}}
        with running_app(simulator_app, config):
            deadline = time.monotonic() + 20
            while True:
                try:
                    stream = socket.create_connection(('127.0.0.1', listener_port), timeout=3)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            with stream:
                stream.settimeout(30)
                if kind == 'http-connect':
                    stream.sendall(f'CONNECT 127.0.0.1:{host.echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{host.echo_port}\r\n\r\n'.encode())
                    response = b''
                    while not response.endswith(b'\r\n\r\n'):
                        response += receive_exact(stream, 1)
                        assert len(response) < 8192
                    assert response.startswith(b'HTTP/1.1 200')
                else:
                    stream.sendall(b'\x05\x01\x00')
                    assert receive_exact(stream, 2) == b'\x05\x00'
                    stream.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + host.echo_port.to_bytes(2, 'big'))
                    assert receive_exact(stream, 10)[:2] == b'\x05\x00'
                payload = b'native-ios-proxy-' + bytes(range(256)) * 32
                stream.sendall(payload)
                assert receive_exact(stream, len(payload)) == payload
            assert bytes(host.received) == payload
            await_status(simulator_app / 'status.json', lambda x: x.get('proxy', {}).get('accepted_connections', 0) > 0)


def simulator_command(directory: Path, action: str, **fields):
    command_id = f'{time.monotonic_ns()}'
    temp = directory / 'command.tmp'
    temp.write_text(json.dumps({'id': command_id, 'action': action, **fields}), encoding='utf-8')
    temp.replace(directory / 'command.json')
    return await_status(directory / 'response.json', lambda x: x.get('id') == command_id, timeout=5)


def ipv4_packet(source: str, destination: str, payload: bytes) -> bytes:
    import struct
    header = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0, 64, 253, 0,
                                   socket.inet_aton(source), socket.inet_aton(destination)))
    checksum = sum(struct.unpack('!10H', header))
    while checksum >> 16:
        checksum = (checksum & 0xffff) + (checksum >> 16)
    struct.pack_into('!H', header, 10, (~checksum) & 0xffff)
    return bytes(header) + payload


def ipv6_packet(source: str, destination: str, payload: bytes) -> bytes:
    import struct
    return (struct.pack('!IHBB', 6 << 28, len(payload), 253, 64)
            + socket.inet_pton(socket.AF_INET6, source)
            + socket.inet_pton(socket.AF_INET6, destination) + payload)


@contextlib.contextmanager
def fake_host_tun(received: list[bytes]):
    """Replace only the Python peer's host TUN boundary with a packet echo."""
    from unittest.mock import patch
    from obstacle_bridge.bridge_channelmux import ChannelMux

    def open_device(_mux, ifname, mtu, svc_key=None):
        return ChannelMux.TunDevice(fd=-1, ifname=ifname, mtu=mtu, service_key=svc_key)

    def write_packet(mux, dev, packet):
        raw = bytes(packet)
        received.append(raw)
        if raw[0] >> 4 == 6:
            response = raw[:8] + raw[24:40] + raw[8:24] + raw[40:]
        else:
            response = ipv4_packet(socket.inet_ntoa(raw[16:20]), socket.inet_ntoa(raw[12:16]), raw[20:])
        mux.loop.call_soon(mux._on_local_tun_packet, dev, response)

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(ChannelMux, '_open_tun_device', open_device))
        stack.enter_context(patch.object(ChannelMux, '_register_tun_reader', lambda *_a, **_kw: None))
        stack.enter_context(patch.object(ChannelMux, '_close_tun_device', lambda *_a, **_kw: None))
        stack.enter_context(patch.object(ChannelMux, '_write_tun_packet', write_packet))
        yield


@pytest.mark.parametrize('transport', ['myudp', 'ws'])
@pytest.mark.parametrize('family', ['ipv4', 'ipv6'])
def test_simulator_swift_tun_packet_overlay(simulator_app: Path, transport: str, family: str):
    import base64

    received: list[bytes] = []
    with fake_host_tun(received), HostPeer(transport) as host:
        tun = {'name': 'sim-tun',
               'listen': {'protocol': 'tun', 'ifname': 'simtun', 'mtu': 1400},
               'target': {'protocol': 'tun', 'ifname': 'hosttun', 'mtu': 1400}}
        config = {'transport': transport, 'peer_host': '127.0.0.1', 'peer_port': host.overlay_port,
                  'tunnel_address': '192.168.106.1',
                  'runtime_config': {'ws_tls': False, 'ws_path': '/', 'own_servers': [tun]}}
        payload = b'simulated-tun-' + bytes(range(240)) * 5
        if family == 'ipv4':
            request = ipv4_packet('192.168.106.1', '192.168.106.2', payload)
            expected = ipv4_packet('192.168.106.2', '192.168.106.1', payload)
        else:
            request = ipv6_packet('fd20:106::1', 'fd20:106::2', payload)
            expected = ipv6_packet('fd20:106::2', 'fd20:106::1', payload)
        with running_app(simulator_app, config):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not received:
                assert simulator_command(simulator_app, 'send_packet', packet=base64.b64encode(request).decode())['ok']
                time.sleep(0.25)
            assert received, 'host did not receive a packet through the overlay'
            assert all(packet == request for packet in received)
            while time.monotonic() < deadline:
                result = simulator_command(simulator_app, 'take_packet')
                if result['packet'] is not None:
                    assert base64.b64decode(result['packet']) == expected
                    break
                time.sleep(0.1)
            else:
                pytest.fail('simulator did not receive the TUN packet reply')
            assert await_status(simulator_app / 'status.json', lambda x: x.get('dropped_packets') == 0)['dropped_packets'] == 0


@pytest.mark.parametrize('transport', ['myudp', 'ws'])
def test_simulator_swift_secure_tcp_overlay(simulator_app: Path, transport: str):
    psk = 'simulator-test-only-psk'
    with HostPeer(transport, psk=psk) as host:
        local_port = unused_port(socket.SOCK_STREAM)
        config = {'transport': transport, 'peer_host': '127.0.0.1', 'peer_port': host.overlay_port,
                  'secure_link_psk': psk,
                  'runtime_config': {'ws_tls': False, 'ws_path': '/',
                                     'own_servers': [service('sim-secure-tcp', 'tcp', local_port, host.echo_port)]}}
        with running_app(simulator_app, config):
            await_status(simulator_app / 'status.json', lambda x: x.get('secure_link', {}).get('authenticated'), timeout=30)
            deadline = time.monotonic() + 15
            while True:
                try:
                    stream = socket.create_connection(('127.0.0.1', local_port), timeout=3)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            with stream:
                stream.settimeout(30)
                payload = b'protected-ios-overlay-' + bytes(range(256)) * 32
                stream.sendall(payload)
                assert receive_exact(stream, len(payload)) == payload
            assert bytes(host.received) == payload
