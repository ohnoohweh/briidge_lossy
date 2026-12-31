"""Byte-exact large TCP streams through both overlay transports and proxy tunnels."""
from __future__ import annotations

import asyncio
import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from obstacle_bridge.bridge_proxy_server import ObstacleBridgeProxyServer, ObstacleBridgeProxyServerConfig
from tests.integration import test_overlay_e2e as overlay


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.timeout(180)
@pytest.mark.parametrize('transport', ['myudp', 'ws'])
@pytest.mark.parametrize('mode', ['tcp', 'http-connect', 'socks5'])
def test_large_stream_over_overlay(tmp_path: Path, transport: str, mode: str) -> None:
    asyncio.run(_large_stream_over_overlay(tmp_path, transport, mode))


async def _large_stream_over_overlay(tmp_path: Path, transport: str, mode: str) -> None:
    base = overlay.CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    if transport == 'myudp':
        base = replace(base,
            bridge_server_args=overlay._append_args(base.bridge_server_args, [
                '--overlay-transport', 'myudp', '--udp-bind', '0.0.0.0', '--udp-own-port', '54341']),
            bridge_client_args=overlay._append_args(base.bridge_client_args, [
                '--overlay-transport', 'myudp', '--udp-bind', '0.0.0.0', '--udp-own-port', '0',
                '--udp-peer', '127.0.0.1', '--udp-peer-port', '54341']))
    case_index = 1140 + (transport == 'ws') * 3 + ['tcp', 'http-connect', 'socks5'].index(mode)
    case = overlay.materialize_case_ports(replace(base, name=f'large_{transport}_{mode}'), case_index)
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
        if mode != 'tcp':
            proxy = ObstacleBridgeProxyServer(ObstacleBridgeProxyServerConfig(
                bind_host='0.0.0.0', port=case.bounce_port, allow_http=True, allow_socks5=True,
                egress={'mode': 'direct'}))
            await proxy.start()
        for name, cmd, env, admin in overlay.build_commands(case, tmp_path, case_index, enable_admin=True):
            proc = overlay.start_proc(name, cmd, tmp_path, env_extra=env, admin_port=admin)
            procs.append(proc)
        await asyncio.to_thread(overlay.wait_both_connected, procs[0], procs[1], tmp_path, timeout=30.0)
        await asyncio.to_thread(overlay.wait_tcp_listen, case.probe_host, case.probe_port, timeout=10.0)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(case.probe_host, case.probe_port), 10)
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
            writer.close()
            await writer.wait_closed()
    finally:
        for proc in reversed(procs):
            await asyncio.to_thread(overlay.stop_proc, proc)
        if proxy is not None:
            await proxy.stop()
        target.close()
        await target.wait_closed()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
