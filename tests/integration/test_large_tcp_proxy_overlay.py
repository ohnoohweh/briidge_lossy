"""Byte-exact large TCP streams through both overlay transports and proxy tunnels."""
from __future__ import annotations

import asyncio
import hashlib
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from obstacle_bridge.bridge_proxy_server import ObstacleBridgeProxyServer, ObstacleBridgeProxyServerConfig
from obstacle_bridge.bridge_proxy_worker import ProxyWorker
from tests.integration import test_overlay_e2e as overlay


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.timeout(180)
@pytest.mark.parametrize('transport', ['myudp', 'ws'])
@pytest.mark.parametrize('mode', ['tcp', 'http-connect', 'socks5'])
def test_large_stream_over_overlay(tmp_path: Path, transport: str, mode: str) -> None:
    asyncio.run(_large_stream_over_overlay(tmp_path, transport, mode))


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.timeout(240)
@pytest.mark.parametrize('runtime_mode', [
    'python-server-linux-native-client',
    'python-server-swift-client',
    'swift-server-python-client',
])
@pytest.mark.parametrize('transport', ['myudp', 'ws'])
@pytest.mark.parametrize('mode', ['tcp', 'http-connect', 'socks5'])
def test_large_stream_over_swift_overlay(tmp_path: Path, transport: str, mode: str, runtime_mode: str, request) -> None:
    if transport == 'ws' and runtime_mode == 'swift-server-python-client':
        pytest.skip('Swift WebSocket overlay supports peer-client mode only')
    if runtime_mode == 'python-server-linux-native-client':
        if not sys.platform.startswith('linux') or not shutil.which('swift'):
            pytest.skip('Linux Swift runner requires Linux and Swift')
    else:
        overlay._require_macos_swift_host_runner()
    executable = request.getfixturevalue('native_proxy_worker_executable') if mode != 'tcp' else None
    asyncio.run(_large_stream_over_overlay(tmp_path, transport, mode, runtime_mode, executable))


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.timeout(240)
def test_large_stream_over_linux_swift_websocket_with_small_message_limit(tmp_path: Path) -> None:
    if not sys.platform.startswith('linux') or not shutil.which('swift'):
        pytest.skip('Linux Swift runner requires Linux and Swift')
    asyncio.run(_large_stream_over_overlay(
        tmp_path, 'ws', 'tcp', 'python-server-linux-native-client', ws_max_size=4096,
    ))


async def _large_stream_over_overlay(
    tmp_path: Path, transport: str, mode: str,
    runtime_mode: str = 'python-python', native_proxy_executable: str | None = None,
    ws_max_size: int | None = None,
) -> None:
    base = overlay.CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    def quiet_transport_logs(args: list[str]) -> list[str]:
        return [
            'INFO' if i and args[i - 1] in {'--log-channel-mux', '--log-udp-session'} else arg
            for i, arg in enumerate(args)
        ]

    base = replace(base,
        bridge_server_args=quiet_transport_logs(base.bridge_server_args),
        bridge_client_args=quiet_transport_logs(base.bridge_client_args))
    if ws_max_size is not None:
        base = replace(base,
            bridge_server_args=overlay._append_args(base.bridge_server_args, ['--ws-max-size', str(ws_max_size)]),
            bridge_client_args=overlay._append_args(base.bridge_client_args, ['--ws-max-size', str(ws_max_size)]))
    if transport == 'myudp':
        base = replace(base,
            bridge_server_args=overlay._append_args(base.bridge_server_args, [
                '--overlay-transport', 'myudp', '--udp-bind', '0.0.0.0', '--udp-own-port', '54341']),
            bridge_client_args=overlay._append_args(base.bridge_client_args, [
                '--overlay-transport', 'myudp', '--udp-bind', '0.0.0.0', '--udp-own-port', '0',
                '--udp-peer', '127.0.0.1', '--udp-peer-port', '54341']))
    # Each case consumes adjacent server/client Admin ports. Leave space
    # between cases so a previous socket in TIME_WAIT cannot block the next
    # Swift Admin listener on macOS, where all cases share 127.0.0.1.
    case_slot = (transport == 'ws') * 3 + ['tcp', 'http-connect', 'socks5'].index(mode) + {
        'python-python': 0, 'python-server-linux-native-client': 6,
        'python-server-swift-client': 12, 'swift-server-python-client': 18,
    }[runtime_mode]
    case_index = 1140 + 4 * case_slot + (128 if ws_max_size is not None else 0)
    case = overlay.materialize_case_ports(replace(base, name=f'large_{transport}_{mode}'), case_index)
    if native_proxy_executable:
        # The native worker deliberately accepts only the canonical loopback bind.
        case = replace(case, bridge_client_args=[
            arg.replace(f',tcp,{case.bounce_bind},{case.bounce_port}',
                        f',tcp,127.0.0.1,{case.bounce_port}')
            for arg in case.bridge_client_args
        ])
    tasks: set[asyncio.Task] = set()

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(16384):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(echo(reader, writer))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    target = await asyncio.start_server(accept, '0.0.0.0', case.bounce_port if mode == 'tcp' else 0)
    target_port = target.sockets[0].getsockname()[1]
    proxy = None
    procs = []
    try:
        if mode != 'tcp' and native_proxy_executable:
            proxy = ProxyWorker('native', native_proxy_executable)
            await proxy.start({
                'bind': '127.0.0.1',
                'http_port': case.bounce_port if mode == 'http-connect' else 0,
                'socks5_port': case.bounce_port if mode == 'socks5' else 0,
                'protocols': ['http-connect' if mode == 'http-connect' else 'socks5-connect'],
                'auth': {'mode': 'none'}, 'egress': {'mode': 'direct'},
                'policy': {'allow_private_destinations': True, 'blocked_host_patterns': []},
            })
        elif mode != 'tcp':
            proxy = ObstacleBridgeProxyServer(ObstacleBridgeProxyServerConfig(
                bind_host='0.0.0.0', port=case.bounce_port, allow_http=True, allow_socks5=True,
                egress={'mode': 'direct'}))
            await proxy.start()
        for name, cmd, env, admin in overlay.build_commands(case, tmp_path, case_index, enable_admin=True, runtime_mode=runtime_mode):
            proc = overlay.start_proc(name, cmd, tmp_path, env_extra=env, admin_port=admin)
            procs.append(proc)
        procs = list(await asyncio.to_thread(overlay.wait_both_connected, procs[0], procs[1], tmp_path, timeout=30.0))
        deadline = asyncio.get_running_loop().time() + 10
        while True:
            try:
                reader, writer = await asyncio.open_connection(case.probe_host, case.probe_port)
                break
            except OSError:
                if asyncio.get_running_loop().time() >= deadline:
                    raise
                await asyncio.sleep(0.1)
        try:
            if mode == 'http-connect':
                writer.write(f'CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n'.encode())
                await writer.drain()
                assert (await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 15)).startswith(b'HTTP/1.1 200')
            elif mode == 'socks5':
                writer.write(b'\x05\x01\x00')
                await writer.drain()
                assert await asyncio.wait_for(reader.readexactly(2), 15) == b'\x05\x00'
                writer.write(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + target_port.to_bytes(2, 'big'))
                await writer.drain()
                reply = await asyncio.wait_for(reader.readexactly(10), 15)
                assert reply[:4] == b'\x05\x00\x00\x01'
            payload = hashlib.shake_256(b'obstaclebridge-large-stream-' + mode.encode()).digest(2 * 1024 * 1024 + 37)
            async def send() -> None:
                writer.write(payload)  # One application write, larger than every overlay record.
                await writer.drain()
            async def receive() -> bytes:
                return await reader.readexactly(len(payload))
            _, received = await asyncio.wait_for(asyncio.gather(send(), receive()), 120)
            assert received == payload
        finally:
            writer.transport.abort()
            try:
                await asyncio.wait_for(writer.wait_closed(), 5)
            except (ConnectionError, asyncio.TimeoutError):
                pass
    finally:
        for proc in reversed(procs):
            await asyncio.to_thread(overlay.stop_proc, proc)
        if proxy is not None:
            await proxy.stop()
        target.close()
        await target.wait_closed()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
