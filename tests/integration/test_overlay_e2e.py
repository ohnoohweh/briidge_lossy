#!/usr/bin/env python3
import atexit
import argparse
import asyncio
import base64
import contextlib
import errno
import heapq
import hashlib
import hmac
import inspect
import http.cookiejar
import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'src'
if str(ROOT) not in sys.path:
    # The harness is also a user-invocable script; Python otherwise starts
    # with tests/integration on sys.path and cannot import its test fixtures.
    sys.path.insert(0, str(ROOT))
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
BRIDGE = ROOT / 'ObstacleBridge.py'
SWIFT_SHARED_NATIVE_DIR = ROOT / 'swift' / 'Sources' / 'ObstacleBridgeAppleShared'
SWIFT_APP_NATIVE_DIR = ROOT / 'swift' / 'Sources' / 'ObstacleBridgeMacOS'
SWIFT_HOST_RUNNER_MAIN_SOURCE = SWIFT_APP_NATIVE_DIR / 'ObstacleBridgeHostRunnerMain.swift'
SWIFT_APP_MAC_RUNNER_SOURCE = SWIFT_APP_NATIVE_DIR / 'ObstacleBridgeHostRunner.swift'
_swift_host_runner_built_for_test_process = False
PAYLOAD_IN = b'\x01\x30'
PAYLOAD_OUT = b'\x02\x30'

from tests.fixtures.secure_link_cert import materialize_secure_link_cert_fixture_set
from tests.fixtures.localhost_tls import materialize_localhost_tls_fixture_set

_SECURE_LINK_CERT_FIXTURE_TMPDIR = tempfile.TemporaryDirectory()


def peer_endpoint_text(value: Any) -> str:
    if isinstance(value, dict):
        host = str(
            value.get('host') or value.get('active_host') or value.get('bind') or value.get('ifname') or ''
        ).strip()
        port = value.get('port')
        if host and port not in (None, ''):
            port_s = str(port).strip()
            return f'[{host}]:{port_s}' if ':' in host and not host.startswith('[') else f'{host}:{port_s}'
        if host:
            return host
        return ''
    return str(value or '').strip()
atexit.register(_SECURE_LINK_CERT_FIXTURE_TMPDIR.cleanup)
SECURE_LINK_CERT_FIXTURES = materialize_secure_link_cert_fixture_set(Path(_SECURE_LINK_CERT_FIXTURE_TMPDIR.name))

_LOCALHOST_TLS_FIXTURE_TMPDIR = tempfile.TemporaryDirectory()
atexit.register(_LOCALHOST_TLS_FIXTURE_TMPDIR.cleanup)
LOCALHOST_TLS_FIXTURES = materialize_localhost_tls_fixture_set(Path(_LOCALHOST_TLS_FIXTURE_TMPDIR.name))

from obstacle_bridge.bridge import (
    ChaCha20Poly1305,
    ChannelMux,
    CONTROL_MAX_MISSED,
    MyUDP2BatchCodec,
    StreamChunk,
    PROTO,
    PTYPE_CONTROL,
    PTYPE_DATA,
    SecureLinkPskSession,
)
from obstacle_bridge.core import ObstacleBridgeClient
from obstacle_bridge.bridge_transport_common import DeliveryFenceCodec
from obstacle_bridge.bridge_tun_helper_client import TunHelperClient

log = logging.getLogger()

BRIDGE_RUNTIME_MODE_CHOICES = (
    'python-python',
    'swift-server-python-client',
    'python-server-swift-client',
    'python-server-linux-native-client',
)

try:
    import fcntl
except Exception:  # pragma: no cover - non-POSIX fallback
    fcntl = None


@dataclass
class Proc:
    name: str
    popen: subprocess.Popen
    log_path: Path
    admin_port: Optional[int] = None
    cmd: Optional[List[str]] = None
    env_extra: Dict[str, str] = field(default_factory=dict)

@dataclass
class Case:
    name: str
    bounce_proto: str
    bounce_bind: str
    bounce_port: int
    probe_proto: str
    probe_host: str
    probe_port: int
    probe_bind: Optional[str]
    bridge_server_args: List[str]
    bridge_client_args: List[str]
    settle_seconds: float = 2.0
    server_env: Dict[str, str] = field(default_factory=dict)
    client_env: Dict[str, str] = field(default_factory=dict)
    expected: bytes = PAYLOAD_OUT


@dataclass(frozen=True)
class MyudpDelayLossCase:
    name: str
    direction: str = 'client_to_server'
    payload: bytes = PAYLOAD_IN
    delay_ms: int = 300
    drop_client_to_server_data: tuple[int, ...] = ()
    drop_client_to_server_control: tuple[int, ...] = ()
    drop_server_to_client_data: tuple[int, ...] = ()
    drop_server_to_client_control: tuple[int, ...] = ()
    minimum_observed_batch_chunks: int = 0
    require_dropped_multi_chunk_batch: bool = False
    tcp_application_stream: bool = False
    tcp_expected_request_bytes: int = 0
    duplicate_client_to_server_data: tuple[int, ...] = ()
    reorder_client_to_server_data: tuple[int, ...] = ()
    drop_client_to_server_min_chunks: int = 0
    bulk_tcp_records: int = 0
    native_receive_idle_timeout_ms: int = 0


class LinuxSwiftSecureLinkPeer:
    """Small Python reference endpoint for the Linux Swift process E2E lane."""

    def __init__(
        self,
        transport: str,
        psk: bytes,
        *,
        keep_open: bool = False,
        mux_echo: bool = False,
        drop_myudp_application_data_count: int = 0,
        reorder_myudp_application_reply: bool = False,
        duplicate_myudp_application_reply: bool = False,
        send_myudp_idle_before_application_reply: bool = False,
        delay_myudp_application_reply_seconds: float = 0.0,
    ) -> None:
        self.transport = transport
        self.psk = bytes(psk)
        self.keep_open = keep_open
        self.mux_echo = mux_echo
        self.drop_myudp_application_data_count = max(0, drop_myudp_application_data_count)
        self.reorder_myudp_application_reply = reorder_myudp_application_reply
        self.duplicate_myudp_application_reply = duplicate_myudp_application_reply
        self.send_myudp_idle_before_application_reply = send_myudp_idle_before_application_reply
        self.delay_myudp_application_reply_seconds = max(0.0, delay_myudp_application_reply_seconds)
        self.myudp_control_frames_received = 0
        self.myudp_idle_frames_received = 0
        self._closing = threading.Event()
        self.error: Optional[BaseException] = None
        self._ready = threading.Event()
        self._done = threading.Event()
        self._socket: Optional[socket.socket] = None
        self.port = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        if not self._ready.wait(5.0):
            raise RuntimeError('Linux Swift Python reference peer did not start')

    def close(self) -> None:
        self._closing.set()
        if self._socket is not None:
            with contextlib.suppress(OSError):
                self._socket.close()
        self._thread.join(timeout=5.0)
        if self.error is not None:
            raise self.error

    @staticmethod
    def _read_exact(connection: socket.socket, count: int) -> bytes:
        data = bytearray()
        while len(data) < count:
            chunk = connection.recv(count - len(data))
            if not chunk:
                raise RuntimeError('unexpected EOF from Linux Swift client')
            data.extend(chunk)
        return bytes(data)

    @staticmethod
    def _header(message_type: int, session_id: int, counter: int) -> bytes:
        return bytes([1, message_type, 0, 0]) + session_id.to_bytes(8, 'big') + counter.to_bytes(8, 'big')

    @staticmethod
    def _expand(prk: bytes, info: bytes, length: int) -> bytes:
        output = b''
        previous = b''
        for index in range(1, (length + 31) // 32 + 1):
            previous = hmac.new(prk, previous + info + bytes([index]), hashlib.sha256).digest()
            output += previous
        return output[:length]

    def _derive_keys(self, session_id: int, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
        salt = hashlib.sha256(self.psk).digest()
        info = b'obstaclebridge-securelink-psk-v1|' + session_id.to_bytes(8, 'big') + client_nonce + server_nonce
        material = self._expand(hmac.new(salt, self.psk + client_nonce + server_nonce, hashlib.sha256).digest(), info, 64)
        return material[:32], material[32:]

    def _serve(self) -> None:
        try:
            sock_type = socket.SOCK_DGRAM if self.transport == 'myudp' else socket.SOCK_STREAM
            with socket.socket(socket.AF_INET, sock_type) as listener:
                if sock_type == socket.SOCK_STREAM:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(('127.0.0.1', 0))
                if sock_type == socket.SOCK_STREAM:
                    listener.listen(1)
                # Repeated myUDP loss deliberately delays the first protected
                # application record beyond the ordinary reference-peer idle
                # window. Its test-owned subprocess still bounds this case.
                listener.settimeout(
                    0.25 if self.keep_open else 15.0 if self.drop_myudp_application_data_count else 5.0
                )
                self._socket = listener
                self.port = int(listener.getsockname()[1])
                self._ready.set()
                if self.transport == 'myudp':
                    self._serve_myudp(listener)
                else:
                    # Keep-open peers deliberately remain available while a
                    # foreground runtime starts its worker graph. A short
                    # accept timeout is a polling turn, not a failed peer;
                    # otherwise a slow CI startup records a teardown error
                    # even when the test never requires an overlay connect.
                    while True:
                        try:
                            connection, _ = listener.accept()
                            break
                        except socket.timeout:
                            if self.keep_open and not self._closing.is_set():
                                continue
                            if self._closing.is_set():
                                return
                            raise
                        except OSError:
                            if self._closing.is_set():
                                return
                            raise
                    with connection:
                        connection.settimeout(0.25 if self.keep_open else 5.0)
                        self._serve_stream(connection)
        except BaseException as exc:
            # keep_open intentionally lets accept poll while the owning test
            # waits for runtime state.  A final poll timeout after close() is
            # normal teardown, not a reference-peer failure.
            if not (self._closing.is_set() and isinstance(exc, (socket.timeout, OSError))):
                self.error = exc
            self._ready.set()
        finally:
            self._done.set()

    def _serve_stream(self, connection: socket.socket) -> None:
        if self.transport == 'ws':
            request = b''
            while b'\r\n\r\n' not in request:
                request += connection.recv(4096)
            key = next(line.split(b':', 1)[1].strip() for line in request.split(b'\r\n') if line.lower().startswith(b'sec-websocket-key:'))
            accept = base64.b64encode(hashlib.sha1(key + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            connection.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + b'\r\n\r\n')

        def receive() -> bytes:
            if self.transport == 'tcp':
                while True:
                    length = struct.unpack('!I', self._read_exact(connection, 4))[0]
                    payload = self._read_exact(connection, length)
                    if payload[:1] == b'\x03':
                        # TCP reconnects precede the SecureLink HELLO with a
                        # transport-level resume token. It has no SecureLink
                        # payload and is deliberately consumed by this
                        # reference peer before the application marker.
                        if len(payload) < 2:
                            raise RuntimeError('Linux Swift TCP resume token missing')
                        continue
                    if payload[:1] != b'\x00':
                        raise RuntimeError('Linux Swift TCP framing marker mismatch')
                    return payload[1:]
            first, second = self._read_exact(connection, 2)
            if first != 0x82 or not second & 0x80:
                raise RuntimeError('Linux Swift WebSocket frame mismatch')
            length = second & 0x7f
            if length == 126:
                length = int.from_bytes(self._read_exact(connection, 2), 'big')
            elif length == 127:
                length = int.from_bytes(self._read_exact(connection, 8), 'big')
            mask = self._read_exact(connection, 4)
            payload = bytes(value ^ mask[index % 4] for index, value in enumerate(self._read_exact(connection, length)))
            if payload[:1] != b'\x00':
                raise RuntimeError('Linux Swift WebSocket application marker mismatch')
            return payload[1:]

        def send(payload: bytes) -> None:
            if self.transport == 'tcp':
                connection.sendall(struct.pack('!I', len(payload) + 1) + b'\x00' + payload)
            else:
                payload = b'\x00' + payload
            if self.transport == 'ws' and len(payload) < 126:
                connection.sendall(bytes([0x82, len(payload)]) + payload)
            elif self.transport == 'ws':
                connection.sendall(bytes([0x82, 126]) + len(payload).to_bytes(2, 'big') + payload)

        self._secure_link_transaction(receive, send)

    def _serve_myudp(self, listener: socket.socket) -> None:
        peer: Optional[tuple[str, int]] = None
        next_receive_counter = 1
        next_send_counter = 1
        pending: dict[int, bytes] = {}
        stream = bytearray()
        completed: list[bytes] = []
        highest_received = 0
        drop_next_application_data = False

        def increment(counter: int) -> int:
            return 1 if counter == 0xffff else counter + 1

        def is_ahead(candidate: int, reference: int) -> bool:
            distance = (candidate - reference + 0xffff) % 0xffff
            return 0 < distance < 0x7fff

        def consume(chunk: bytes) -> None:
            stream.extend(chunk)
            while len(stream) >= 4:
                payload_length = int.from_bytes(stream[:4], 'big')
                if payload_length > 65_535:
                    raise RuntimeError('Linux Swift myudp stream record too large')
                if len(stream) < payload_length + 4:
                    return
                completed.append(bytes(stream[4:payload_length + 4]))
                del stream[:payload_length + 4]

        def send_control(last_in_order: int, missing: list[int]) -> None:
            assert peer is not None
            payload = struct.pack('!HHH', last_in_order, highest_received, len(missing))
            payload += b''.join(struct.pack('!H', counter) for counter in missing)
            listener.sendto(bytes([PTYPE_CONTROL]) + struct.pack('!HQQ', len(payload), 0, 0) + payload, peer)

        def receive() -> bytes:
            nonlocal peer, next_receive_counter, highest_received, drop_next_application_data
            while not completed:
                wire, peer = listener.recvfrom(65535)
                if len(wire) < 19 or len(wire) != 19 + int.from_bytes(wire[1:3], 'big'):
                    raise RuntimeError('Linux Swift myudp framing mismatch')
                if wire[0] == PTYPE_CONTROL:
                    self.myudp_control_frames_received += 1
                    continue
                if wire[0] == 0:
                    self.myudp_idle_frames_received += 1
                    continue
                if wire[0] != PTYPE_DATA or len(wire) < 27 or wire[19] != 1:
                    raise RuntimeError('Linux Swift myudp framing mismatch')
                if drop_next_application_data > 0:
                    drop_next_application_data -= 1
                    continue
                chunk_count = wire[20]
                offset = 21
                for _ in range(chunk_count):
                    if offset + 6 > len(wire):
                        raise RuntimeError('Linux Swift myudp record length mismatch')
                    record_length = int.from_bytes(wire[offset:offset + 2], 'big')
                    counter = int.from_bytes(wire[offset + 2:offset + 4], 'big')
                    payload_length = int.from_bytes(wire[offset + 4:offset + 6], 'big')
                    if record_length != payload_length + 4 or offset + 2 + record_length > len(wire):
                        raise RuntimeError('Linux Swift myudp record length mismatch')
                    chunk = bytes(wire[offset + 6:offset + 6 + payload_length])
                    if counter == next_receive_counter:
                        consume(chunk)
                        next_receive_counter = increment(next_receive_counter)
                        while next_receive_counter in pending:
                            consume(pending.pop(next_receive_counter))
                            next_receive_counter = increment(next_receive_counter)
                    elif is_ahead(counter, next_receive_counter):
                        pending.setdefault(counter, chunk)
                    if highest_received == 0 or is_ahead(counter, highest_received):
                        highest_received = counter
                    offset += 2 + record_length
                if offset != len(wire):
                    raise RuntimeError('Linux Swift myudp record length mismatch')
                last_in_order = 0 if next_receive_counter == 1 else next_receive_counter - 1
                missing: list[int] = []
                candidate = next_receive_counter
                while candidate != increment(highest_received) and len(missing) < 64:
                    if candidate not in pending:
                        missing.append(candidate)
                    candidate = increment(candidate)
                send_control(last_in_order, missing)
            return completed.pop(0)

        def send(payload: bytes) -> None:
            nonlocal next_send_counter, drop_next_application_data
            assert peer is not None
            record = struct.pack('!I', len(payload)) + payload
            if payload[1] == 4 and int.from_bytes(payload[12:20], 'big') == 2:
                time.sleep(self.delay_myudp_application_reply_seconds)
                if self.send_myudp_idle_before_application_reply:
                    listener.sendto(bytes([0]) + struct.pack('!HQQ', 0, 7, 0), peer)
            datagrams: list[bytes] = []
            for offset in range(0, len(record), 1425):
                chunk = record[offset:offset + 1425]
                batch = b'\x01\x01' + struct.pack('!H', len(chunk) + 4) + struct.pack('!HH', next_send_counter, len(chunk)) + chunk
                datagrams.append(bytes([PTYPE_DATA]) + struct.pack('!HQQ', len(batch), 0, 0) + batch)
                next_send_counter = increment(next_send_counter)
            if (
                self.reorder_myudp_application_reply
                and payload[1] == 4
                and int.from_bytes(payload[12:20], 'big') == 2
                and len(datagrams) > 1
            ):
                datagrams.reverse()
            if (
                self.duplicate_myudp_application_reply
                and payload[1] == 4
                and int.from_bytes(payload[12:20], 'big') == 2
                and datagrams
            ):
                datagrams.insert(1 if len(datagrams) > 1 else 0, datagrams[0])
            for datagram in datagrams:
                listener.sendto(datagram, peer)
            if (
                self.drop_myudp_application_data_count > 0
                and len(payload) == 36
                and payload[1] == 4
                and int.from_bytes(payload[12:20], 'big') == 1
            ):
                drop_next_application_data = self.drop_myudp_application_data_count

        self._secure_link_transaction(receive, send)
        if self._closing.is_set():
            return
        # Keep the UDP endpoint alive long enough for a loaded Linux runner to
        # drain every response and return its CONTROL/IDLE effects. Closing
        # immediately after an ordinary reply races the client's receive and
        # can surface as an ICMP port-unreachable instead of that reply.
        try:
            listener.settimeout(0.1)
        except OSError:
            if self._closing.is_set():
                return
            raise
        # A connected UDP sender receives ECONNREFUSED if the peer disappears
        # before it drains the reply and emits its Core CONTROL/IDLE effect.
        # A real client owns the test reference peer's lifetime through
        # close(). Once an acknowledgement is observed, do not apply a second
        # short shutdown deadline: the shared myUDP Core can still emit a
        # follow-up control/timer effect while it drains the same reply.
        # Under a parallel CI host, a fixed post-reply deadline can expire
        # while the Swift process still drains its datagrams and turn a valid
        # reply into an ICMP port-unreachable.  The no-peer unit test retains
        # its short completion deadline.
        deadline = time.monotonic() + 1.0 if peer is None else None
        while not self._closing.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                return
            try:
                wire, _peer = listener.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                if self._closing.is_set():
                    return
                raise
            if wire[:1] == bytes([PTYPE_CONTROL]):
                self.myudp_control_frames_received += 1
            elif wire[:1] == bytes([0]):
                self.myudp_idle_frames_received += 1

    def _secure_link_transaction(self, receive: Callable[[], bytes], send: Callable[[bytes], None]) -> None:
        hello = receive()
        if hello[:2] != b'\x01\x01' or hello[52:54] != b'\x01\x00':
            raise RuntimeError('Linux Swift SecureLink hello mismatch')
        session_id = int.from_bytes(hello[4:12], 'big')
        client_nonce = hello[20:52]
        server_nonce = bytes(range(32))
        proof = hmac.new(self.psk, b'obstaclebridge-securelink-server-proof-v1|' + session_id.to_bytes(8, 'big') + client_nonce + server_nonce, hashlib.sha256).digest()
        send(self._header(2, session_id, 0) + server_nonce + b'\x01' + proof)
        client_to_server, server_to_client = self._derive_keys(session_id, client_nonce, server_nonce)
        client_proof = receive()
        if ChaCha20Poly1305(client_to_server).decrypt(b'\0' * 4 + (1).to_bytes(8, 'big'), client_proof[20:], client_proof[:20]) != b'':
            raise RuntimeError('Linux Swift SecureLink client proof mismatch')
        acknowledgement = self._header(4, session_id, 1)
        send(acknowledgement + ChaCha20Poly1305(server_to_client).encrypt(b'\0' * 4 + (1).to_bytes(8, 'big'), b'', acknowledgement))
        # Peer-address discovery is below the delivery fence but remains a
        # protected SecureLink application record. It consumes the next
        # directional counter before normal fence or ChannelMux traffic.
        address_request = receive()
        if ChaCha20Poly1305(client_to_server).decrypt(
            b'\0' * 4 + (2).to_bytes(8, 'big'), address_request[20:], address_request[:20],
        ) != b'OBPA\x02\x01\x00':
            raise RuntimeError('Linux Swift peer-address request mismatch')
        address_response = b'OBPA\x02\x02\x04\x7f\x00\x00\x01' + (443).to_bytes(2, 'big')
        address_header = self._header(4, session_id, 2)
        send(address_header + ChaCha20Poly1305(server_to_client).encrypt(
            b'\0' * 4 + (2).to_bytes(8, 'big'), address_response, address_header,
        ))
        # Every transport uses the common delivery fence above SecureLink.
        # myUDP additionally keeps its native datagram acknowledgement path
        # below this envelope, so the reference peer must process both rather
        # than treating a fence PING as a legacy application record.
        client_counter = 3
        server_counter = 3
        delivered_client_sequence = 0
        server_sequence = 0

        def decrypt_application(application: bytes) -> bytes:
            nonlocal client_counter
            plaintext = ChaCha20Poly1305(client_to_server).decrypt(
                b'\0' * 4 + client_counter.to_bytes(8, 'big'), application[20:], application[:20],
            )
            client_counter += 1
            return plaintext

        def send_plaintext(plaintext: bytes) -> None:
            nonlocal server_counter
            response = self._header(4, session_id, server_counter)
            send(response + ChaCha20Poly1305(server_to_client).encrypt(
                b'\0' * 4 + server_counter.to_bytes(8, 'big'), plaintext, response,
            ))
            server_counter += 1

        while not self._closing.is_set():
            try:
                plaintext = decrypt_application(receive())
            except TimeoutError:
                continue
            except ConnectionResetError:
                return
            except OSError:
                if self._closing.is_set():
                    return
                raise
            except RuntimeError as exc:
                if str(exc) == 'unexpected EOF from Linux Swift client':
                    return
                raise
            decoded = DeliveryFenceCodec.decode(plaintext)
            if decoded is None:
                raise RuntimeError('Linux Swift application did not use delivery fence')
            kind, sequence, body = decoded
            if kind == DeliveryFenceCodec.KIND_PING:
                send_plaintext(DeliveryFenceCodec.encode_pong(
                    DeliveryFenceCodec.decode_ping(body)[0], delivered_client_sequence,
                ))
                continue
            if kind == DeliveryFenceCodec.KIND_PONG:
                # DATA delivery is acknowledged independently of application
                # traffic. The Swift client sends this after each peer DATA
                # record; it is not a request for a response.
                DeliveryFenceCodec.decode_pong(body)
                continue
            if kind != DeliveryFenceCodec.KIND_DATA:
                raise RuntimeError('Linux Swift delivery fence record kind mismatch')
            if sequence > delivered_client_sequence:
                delivered_client_sequence = sequence
            if self.keep_open and not self.mux_echo:
                raise RuntimeError('unexpected application payload from idle Linux Swift runtime')
            if self.mux_echo:
                reply_body = body[:5] + b'\0\0\0' if len(body) >= 8 and body[:2] == b'O5' and body[5] == 1 else body
            else:
                reply_body = b'python-e2e:' + body
            server_sequence += 1
            send_plaintext(DeliveryFenceCodec.encode_data(server_sequence, reply_body))
            # The application record must remain the request/reply result for
            # the synchronous compatibility path.  Its independent delivery
            # acknowledgement follows as control-plane progress; a one-shot
            # probe client is allowed to close after consuming the reply.
            try:
                send_plaintext(DeliveryFenceCodec.encode_pong(0, delivered_client_sequence))
            except (BrokenPipeError, ConnectionResetError):
                return
            if not self.mux_echo:
                return


def test_linux_swift_keep_open_peer_accept_poll_exits_cleanly() -> None:
    peer = LinuxSwiftSecureLinkPeer("tcp", b"keep-open-poll", keep_open=True)
    try:
        # Cross at least one short accept polling turn without connecting.
        time.sleep(0.35)
    finally:
        peer.close()


def test_linux_swift_myudp_reference_peer_uses_delivery_fence() -> None:
    """The Linux Python reference peer accepts fenced myUDP after SecureLink."""
    peer = object.__new__(LinuxSwiftSecureLinkPeer)
    peer.transport = "myudp"
    peer.psk = b"linux-swift-myudp-fence"
    peer.keep_open = False
    peer.mux_echo = False
    peer._closing = threading.Event()
    session_id = 7
    client_nonce = b"c" * 32
    server_nonce = bytes(range(32))
    client_to_server, server_to_client = peer._derive_keys(session_id, client_nonce, server_nonce)

    hello = bytearray(54)
    hello[:2] = b"\x01\x01"
    hello[4:12] = session_id.to_bytes(8, "big")
    hello[20:52] = client_nonce
    hello[52:54] = b"\x01\x00"

    def protected_client_record(counter: int, plaintext: bytes) -> bytes:
        header = peer._header(4, session_id, counter)
        return header + ChaCha20Poly1305(client_to_server).encrypt(
            b"\0" * 4 + counter.to_bytes(8, "big"), plaintext, header,
        )

    client_proof_header = peer._header(4, session_id, 1)
    client_proof = client_proof_header + ChaCha20Poly1305(client_to_server).encrypt(
        b"\0" * 4 + (1).to_bytes(8, "big"), b"", client_proof_header,
    )
    received = iter([
        bytes(hello),
        client_proof,
        protected_client_record(2, b"OBPA\x02\x01\x00"),
        protected_client_record(3, DeliveryFenceCodec.encode_ping(11, 0, 0)),
        protected_client_record(4, DeliveryFenceCodec.encode_data(1, b"payload")),
    ])
    sent: list[bytes] = []

    peer._secure_link_transaction(lambda: next(received), sent.append)

    assert len(sent) == 6
    decrypted = [
        ChaCha20Poly1305(server_to_client).decrypt(
            b"\0" * 4 + counter.to_bytes(8, "big"), wire[20:], wire[:20],
        )
        for counter, wire in ((3, sent[3]), (4, sent[4]), (5, sent[5]))
    ]
    pong = DeliveryFenceCodec.decode(decrypted[0])
    data = DeliveryFenceCodec.decode(decrypted[1])
    acknowledgement = DeliveryFenceCodec.decode(decrypted[2])
    assert pong is not None and pong[0] == DeliveryFenceCodec.KIND_PONG
    assert data == (DeliveryFenceCodec.KIND_DATA, 1, b"python-e2e:payload")
    assert acknowledgement is not None and acknowledgement[0] == DeliveryFenceCodec.KIND_PONG


def test_linux_swift_myudp_reference_peer_waits_for_response_drain(monkeypatch: pytest.MonkeyPatch) -> None:
    """The reference peer does not close its reply port before a client can drain it."""
    monkeypatch.setattr(LinuxSwiftSecureLinkPeer, '_secure_link_transaction', lambda self, receive, send: None)
    peer = LinuxSwiftSecureLinkPeer('myudp', b'linux-swift-reference-peer-drain-psk')
    try:
        assert not peer._done.wait(0.15)
        peer._thread.join(timeout=2.0)
        assert peer._done.is_set()
        assert peer.error is None
    finally:
        if not peer._done.is_set():
            peer.close()


@contextlib.contextmanager
def secure_link_test_lock():
    if fcntl is None:
        yield
        return
    lock_path = Path(tempfile.gettempdir()) / "quic_br_secure_link_integration.lock"
    with lock_path.open("w", encoding="utf-8") as fp:
        while True:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
                break
            except OSError as exc:
                if exc.errno != errno.EINTR:
                    raise
        try:
            yield
        finally:
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)


CASES: Dict[str, Case] = {
    'case01_udp_over_own_udp_ipv4': Case(
        name='case01_udp_over_own_udp_ipv4',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--udp-bind', '0.0.0.0', '--udp-own-port', '14443', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server_ipv4.txt'],
        bridge_client_args=['--udp-bind', '0.0.0.0', '--udp-peer', '127.0.0.1', '--udp-peer-port', '14443', '--udp-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv4.txt'],
    ),
    'case02_udp_over_own_udp_overlay_ipv6_clients_ipv4': Case(
        name='case02_udp_over_own_udp_overlay_ipv6_clients_ipv4',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--udp-bind', '::', '--udp-own-port', '14443', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server_ipv6.txt'],
        bridge_client_args=['--udp-bind', '::', '--udp-peer', '::1', '--udp-peer-port', '14443', '--udp-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
    ),
    'case03_udp_over_own_udp_overlay_ipv6_clients_ipv6': Case(
        name='case03_udp_over_own_udp_overlay_ipv6_clients_ipv6',
        bounce_proto='udp', bounce_bind='::', bounce_port=26666,
        probe_proto='udp', probe_host='::1', probe_port=26667, probe_bind='::',
        bridge_server_args=['--udp-bind', '::', '--udp-own-port', '14443', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server_ipv6.txt'],
        bridge_client_args=['--udp-bind', '::', '--udp-peer', '::1', '--udp-peer-port', '14443', '--udp-own-port', '0', '--own-servers', 'udp,26667,::,udp,::1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
    ),
    'case04_tcp_over_own_udp_clients_ipv4': Case(
        name='case04_tcp_over_own_udp_clients_ipv4',
        bounce_proto='tcp', bounce_bind='0.0.0.0', bounce_port=43128,
        probe_proto='tcp', probe_host='127.0.0.1', probe_port=43129, probe_bind='0.0.0.0',
        bridge_server_args=['--udp-bind', '0.0.0.0', '--udp-own-port', '14443', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--udp-bind', '0.0.0.0', '--udp-peer', '127.0.0.1', '--udp-peer-port', '14443', '--udp-own-port', '0', '--own-servers', 'tcp,43129,0.0.0.0,tcp,127.0.0.1,43128', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client.txt'],
    ),
    'case05_tcp_over_own_udp_clients_ipv6': Case(
        name='case05_tcp_over_own_udp_clients_ipv6',
        bounce_proto='tcp', bounce_bind='::', bounce_port=43128,
        probe_proto='tcp', probe_host='::1', probe_port=43129, probe_bind='::',
        bridge_server_args=['--udp-bind', '0.0.0.0', '--udp-own-port', '14443', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--udp-bind', '0.0.0.0', '--udp-peer', '127.0.0.1', '--udp-peer-port', '14443', '--udp-own-port', '0', '--own-servers', 'tcp,43129,::,tcp,::1,43128', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client.txt'],
    ),
    'case06_overlay_tcp_ipv4': Case(
        name='case06_overlay_tcp_ipv4',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'tcp', '--tcp-bind', '0.0.0.0', '--tcp-own-port', '12345', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--overlay-transport', 'tcp', '--tcp-peer', '127.0.0.1', '--tcp-peer-port', '12345', '--tcp-bind', '0.0.0.0', '--tcp-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
    ),
    'case07_overlay_tcp_ipv6': Case(
        name='case07_overlay_tcp_ipv6',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'tcp', '--tcp-bind', '::', '--tcp-own-port', '12345', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--overlay-transport', 'tcp', '--tcp-peer', '::1', '--tcp-peer-port', '12345', '--tcp-bind', '::', '--tcp-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
    ),
    'case08_overlay_ws_ipv4': Case(
        name='case08_overlay_ws_ipv4',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'ws', '--ws-bind', '0.0.0.0', '--ws-own-port', '54321', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--overlay-transport', 'ws', '--ws-peer', '127.0.0.1', '--ws-peer-port', '54321', '--ws-bind', '0.0.0.0', '--ws-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
        server_env={'NO_PROXY': '127.0.0.1'},
        client_env={'NO_PROXY': '127.0.0.1'},
    ),
    'case09_overlay_ws_ipv6': Case(
        name='case09_overlay_ws_ipv6',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'ws', '--ws-bind', '::', '--ws-own-port', '54321', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--overlay-transport', 'ws', '--ws-peer', '::1', '--ws-peer-port', '54321', '--ws-bind', '::', '--ws-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
        server_env={'NO_PROXY': '::1'},
        client_env={'NO_PROXY': '::1'},
    ),
    'case10_overlay_quic_ipv4': Case(
        name='case10_overlay_quic_ipv4',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'quic', '--quic-bind', '0.0.0.0', '--quic-own-port', '4443', '--quic-cert', str(LOCALHOST_TLS_FIXTURES / 'cert.pem'), '--quic-key', str(LOCALHOST_TLS_FIXTURES / 'key.pem'), '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--overlay-transport', 'quic', '--quic-peer', '127.0.0.1', '--quic-peer-port', '4443', '--quic-bind', '0.0.0.0', '--quic-own-port', '0', '--quic-insecure', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
    ),
    'case11_overlay_quic_ipv6': Case(
        name='case11_overlay_quic_ipv6',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'quic', '--quic-bind', '::', '--quic-own-port', '4443', '--quic-cert', str(LOCALHOST_TLS_FIXTURES / 'cert.pem'), '--quic-key', str(LOCALHOST_TLS_FIXTURES / 'key.pem'), '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server.txt'],
        bridge_client_args=['--overlay-transport', 'quic', '--quic-peer', '::1', '--quic-peer-port', '4443', '--quic-bind', '::', '--quic-own-port', '0', '--quic-insecure', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_ipv6.txt'],
    ),
    'case12_overlay_ws_ipv4_listener_two_clients': Case(
        name='case12_overlay_ws_ipv4_listener_two_clients',
        bounce_proto='udp', bounce_bind='0.0.0.0', bounce_port=26666,
        probe_proto='udp', probe_host='127.0.0.1', probe_port=26667, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'ws', '--ws-bind', '0.0.0.0', '--ws-own-port', '54331', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server_two_clients.txt'],
        bridge_client_args=['--overlay-transport', 'ws', '--ws-peer', '127.0.0.1', '--ws-peer-port', '54331', '--ws-bind', '0.0.0.0', '--ws-own-port', '0', '--own-servers', 'udp,26667,0.0.0.0,udp,127.0.0.1,26666', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_two_clients.txt'],
        server_env={'NO_PROXY': '127.0.0.1'},
        client_env={'NO_PROXY': '127.0.0.1'},
    ),
    'case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels': Case(
        name='case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels',
        bounce_proto='tcp', bounce_bind='0.0.0.0', bounce_port=3138,
        probe_proto='tcp', probe_host='127.0.0.1', probe_port=3139, probe_bind='0.0.0.0',
        bridge_server_args=['--overlay-transport', 'ws', '--ws-bind', '0.0.0.0', '--ws-own-port', '54341', '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_server_concurrent_tcp.txt'],
        bridge_client_args=[
            '--overlay-transport', 'ws', '--ws-peer', '127.0.0.1', '--ws-peer-port', '54341', '--ws-bind', '0.0.0.0', '--ws-own-port', '0',
            '--own-servers',
            'tcp,3139,0.0.0.0,tcp,127.0.0.1,3138',
            'udp,3140,0.0.0.0,udp,127.0.0.1,3141',
            'udp,3142,0.0.0.0,udp,127.0.0.1,3143',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG', '--log-file', 'br_client_concurrent_tcp.txt',
        ],
        server_env={'NO_PROXY': '127.0.0.1'},
        client_env={'NO_PROXY': '127.0.0.1'},
    ),
    'case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp': Case(
        name='case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp',
        bounce_proto='tcp', bounce_bind='0.0.0.0', bounce_port=3248,
        probe_proto='tcp', probe_host='127.0.0.1', probe_port=3249, probe_bind='0.0.0.0',
        bridge_server_args=[
            '--overlay-transport', 'ws,myudp',
            '--ws-bind', '0.0.0.0', '--ws-own-port', '54351',
            '--udp-bind', '0.0.0.0', '--udp-own-port', '14551',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', 'br_server_listener_ws_myudp.txt',
        ],
        bridge_client_args=['--overlay-transport', 'ws'],
        server_env={'NO_PROXY': '127.0.0.1'},
        client_env={'NO_PROXY': '127.0.0.1'},
    ),
    'case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp': Case(
        name='case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp',
        bounce_proto='tcp', bounce_bind='0.0.0.0', bounce_port=3348,
        probe_proto='tcp', probe_host='127.0.0.1', probe_port=3349, probe_bind='0.0.0.0',
        bridge_server_args=[
            '--overlay-transport', 'myudp',
            '--udp-bind', '0.0.0.0', '--udp-own-port', '14561',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', 'br_server_listener_myudp_two_clients.txt',
        ],
        bridge_client_args=['--overlay-transport', 'myudp'],
        server_env={},
        client_env={},
    ),
    'case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp': Case(
        name='case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp',
        bounce_proto='tcp', bounce_bind='0.0.0.0', bounce_port=3448,
        probe_proto='tcp', probe_host='127.0.0.1', probe_port=3449, probe_bind='0.0.0.0',
        bridge_server_args=[
            '--overlay-transport', 'tcp',
            '--tcp-bind', '0.0.0.0', '--tcp-own-port', '12355',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', 'br_server_listener_tcp_two_clients.txt',
        ],
        bridge_client_args=['--overlay-transport', 'tcp'],
        server_env={},
        client_env={},
    ),
    'case17_overlay_listener_quic_two_clients_concurrent_udp_tcp': Case(
        name='case17_overlay_listener_quic_two_clients_concurrent_udp_tcp',
        bounce_proto='tcp', bounce_bind='0.0.0.0', bounce_port=3548,
        probe_proto='tcp', probe_host='127.0.0.1', probe_port=3549, probe_bind='0.0.0.0',
        bridge_server_args=[
            '--overlay-transport', 'quic',
            '--quic-bind', '0.0.0.0', '--quic-own-port', '14543',
            '--quic-cert', str(LOCALHOST_TLS_FIXTURES / 'cert.pem'), '--quic-key', str(LOCALHOST_TLS_FIXTURES / 'key.pem'),
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', 'br_server_listener_quic_two_clients.txt',
        ],
        bridge_client_args=['--overlay-transport', 'quic'],
        server_env={},
        client_env={},
    ),
}


def _replace_arg(args: List[str], option: str, value: str) -> List[str]:
    out = list(args)
    idx = out.index(option)
    out[idx + 1] = value
    return out


def _replace_last_arg(args: List[str], option: str, value: str) -> List[str]:
    out = list(args)
    for idx in range(len(out) - 2, -1, -1):
        if out[idx] == option:
            out[idx + 1] = value
            return out
    raise ValueError(f'missing option {option!r}')


def _append_args(args: List[str], extra: List[str]) -> List[str]:
    return list(args) + list(extra)


LOOPBACK_IPV4_SECOND_OCTET = 123
LOOPBACK_IPV6_MAPPED_SECOND_OCTET = 124
SECURE_LINK_LOOPBACK_KEY_BASE = 10000
SECURE_LINK_LOOPBACK_KEYS_PER_WORKER = 512
ADMIN_PORT_LOOPBACKS: Dict[int, Tuple[str, str]] = {}
ALLOCATED_CASE_PORT_OFFSETS: Dict[int, int] = {}
ALLOCATED_MYUDP_DELAY_LOSS_BASE_PORTS: Dict[int, int] = {}
LOOPBACK_IPV4_BINDABILITY: Dict[str, bool] = {}


def _loopback_host_octets(case_key: int, *, second_octet: int) -> Tuple[int, int, int, int]:
    slot = max(0, int(case_key))
    third_octet = (slot // 254) % 256
    fourth_octet = (slot % 254) + 1
    return 127, int(second_octet), third_octet, fourth_octet


def _loopback_ipv4_bindable(host: str) -> bool:
    cached = LOOPBACK_IPV4_BINDABILITY.get(str(host))
    if cached is not None:
        return cached
    try:
        with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((str(host), 0))
        LOOPBACK_IPV4_BINDABILITY[str(host)] = True
    except OSError:
        LOOPBACK_IPV4_BINDABILITY[str(host)] = False
    return LOOPBACK_IPV4_BINDABILITY[str(host)]


def _loopback_ipv4_host(case_key: int, *, second_octet: int = LOOPBACK_IPV4_SECOND_OCTET) -> str:
    candidate = '.'.join(str(part) for part in _loopback_host_octets(case_key, second_octet=second_octet))
    if _loopback_ipv4_bindable(candidate):
        return candidate
    return '127.0.0.1'


def _loopback_ipv6_mapped_host(case_key: int) -> str:
    return f'::ffff:{_loopback_ipv4_host(case_key, second_octet=LOOPBACK_IPV6_MAPPED_SECOND_OCTET)}'


def _loopback_hosts_for_case(case_key: int) -> Tuple[str, str]:
    return _loopback_ipv4_host(case_key), _loopback_ipv6_mapped_host(case_key)


def _secure_link_loopback_key(secure_slot: int) -> int:
    return (
        SECURE_LINK_LOOPBACK_KEY_BASE
        + (_xdist_worker_index() * SECURE_LINK_LOOPBACK_KEYS_PER_WORKER)
        + int(secure_slot)
    )


def _rewrite_loopback_literal(value: Optional[str], *, ipv4_host: str, ipv6_host: str) -> Optional[str]:
    if value is None:
        return None
    rendered = str(value)
    stripped = rendered.strip()
    if stripped == '127.0.0.1':
        return ipv4_host
    return rendered


def _rewrite_bind_literal(value: Optional[str], *, ipv4_host: str, ipv6_host: str) -> Optional[str]:
    if value is None:
        return None
    rendered = str(value)
    stripped = rendered.strip()
    if stripped == '0.0.0.0':
        return ipv4_host
    if stripped in ('::', '::1'):
        return rendered
    return _rewrite_loopback_literal(rendered, ipv4_host=ipv4_host, ipv6_host=ipv6_host)


def _rewrite_loopback_service_specs(raw_specs: List[str], *, ipv4_host: str, ipv6_host: str) -> List[str]:
    rewritten: List[str] = []
    for raw in raw_specs:
        parts = [p.strip() for p in str(raw).split(',')]
        if len(parts) >= 6:
            parts[2] = str(_rewrite_bind_literal(parts[2], ipv4_host=ipv4_host, ipv6_host=ipv6_host))
            parts[4] = str(_rewrite_loopback_literal(parts[4], ipv4_host=ipv4_host, ipv6_host=ipv6_host))
            rewritten.append(','.join(parts))
            continue
        rewritten.append(str(raw))
    return rewritten


def _rewrite_loopback_args(args: List[str], *, ipv4_host: str, ipv6_host: str) -> List[str]:
    bind_options = {
        '--admin-web-bind',
        '--udp-bind',
        '--quic-bind',
        '--tcp-bind',
        '--ws-bind',
    }
    host_options = {
        '--peer',
        '--quic-peer',
        '--tcp-peer',
        '--udp-peer',
        '--ws-peer',
        '--ws-proxy-host',
    }
    service_options = {'--own-servers', '--remote-servers'}
    out: List[str] = []
    i = 0
    while i < len(args):
        arg = str(args[i])
        if arg in bind_options and i + 1 < len(args):
            out.extend([
                arg,
                str(_rewrite_bind_literal(args[i + 1], ipv4_host=ipv4_host, ipv6_host=ipv6_host)),
            ])
            i += 2
            continue
        if arg in host_options and i + 1 < len(args):
            out.extend([
                arg,
                str(_rewrite_loopback_literal(args[i + 1], ipv4_host=ipv4_host, ipv6_host=ipv6_host)),
            ])
            i += 2
            continue
        if arg in service_options:
            out.append(arg)
            i += 1
            raw_specs: List[str] = []
            while i < len(args) and not str(args[i]).startswith('--'):
                raw_specs.append(str(args[i]))
                i += 1
            out.extend(_rewrite_loopback_service_specs(raw_specs, ipv4_host=ipv4_host, ipv6_host=ipv6_host))
            continue
        out.append(str(args[i]))
        i += 1
    return out


def _rewrite_loopback_env(env: Dict[str, str], *, ipv4_host: str, ipv6_host: str) -> Dict[str, str]:
    rewritten: Dict[str, str] = {}
    for key, value in dict(env).items():
        rendered = str(value)
        rendered = rendered.replace('127.0.0.1', ipv4_host)
        rewritten[str(key)] = rendered
    return rewritten


def _case_uses_localhost(case: Case) -> bool:
    values = list(case.bridge_server_args) + list(case.bridge_client_args)
    return any(str(value).strip().lower() == 'localhost' for value in values)


def _localhost_alias_name(case_index: int) -> str:
    return f'obhostalias{int(case_index)}'


def _peer_resolve_option_name(transport: str) -> str:
    rendered = str(transport or 'myudp').strip().lower()
    prefix = 'udp' if rendered == 'myudp' else rendered
    return f'--{prefix}-peer-resolve-family'


def _case_prefers_ipv6_localhost(case: Case) -> bool:
    args = list(case.bridge_client_args)
    transport = 'myudp'
    if '--overlay-transport' in args:
        idx = args.index('--overlay-transport')
        if idx + 1 < len(args):
            transport = str(args[idx + 1]).strip().lower()
    resolve_opt = _peer_resolve_option_name(transport)
    if resolve_opt not in args:
        return False
    idx = args.index(resolve_opt)
    return idx + 1 < len(args) and str(args[idx + 1]).strip().lower() == 'ipv6'


def _rewrite_localhost_alias_args(args: List[str], alias_name: str) -> List[str]:
    return [alias_name if str(value).strip().lower() == 'localhost' else str(value) for value in args]


def _append_csv_token(value: str, token: str) -> str:
    entries = [item.strip() for item in str(value).split(',') if item.strip()]
    if token not in entries:
        entries.insert(0, token)
    return ','.join(entries)


def _with_hostaliases(
    case: Case,
    log_dir: Path,
    case_index: int,
    server_cmd: List[str],
    client_cmd: List[str],
    server_env: Dict[str, str],
    client_env: Dict[str, str],
) -> tuple[List[str], List[str], Dict[str, str], Dict[str, str]]:
    if not _case_uses_localhost(case) or _case_prefers_ipv6_localhost(case):
        return server_cmd, client_cmd, server_env, client_env

    alias_name = _localhost_alias_name(case_index)
    alias_target = _loopback_ipv4_host(case_index)
    alias_path = log_dir / f'{case.name}_hostaliases.txt'
    alias_path.write_text(f'{alias_name} {alias_target}\n', encoding='utf-8')

    server_cmd = _rewrite_localhost_alias_args(server_cmd, alias_name)
    client_cmd = _rewrite_localhost_alias_args(client_cmd, alias_name)

    server_env = dict(server_env)
    client_env = dict(client_env)
    server_env['HOSTALIASES'] = str(alias_path)
    client_env['HOSTALIASES'] = str(alias_path)
    if 'NO_PROXY' in server_env:
        server_env['NO_PROXY'] = _append_csv_token(server_env['NO_PROXY'], alias_name)
    if 'no_proxy' in server_env:
        server_env['no_proxy'] = _append_csv_token(server_env['no_proxy'], alias_name)
    if 'NO_PROXY' in client_env:
        client_env['NO_PROXY'] = _append_csv_token(client_env['NO_PROXY'], alias_name)
    if 'no_proxy' in client_env:
        client_env['no_proxy'] = _append_csv_token(client_env['no_proxy'], alias_name)
    return server_cmd, client_cmd, server_env, client_env


def _materialize_case_loopback_hosts(case: Case, case_key: int) -> Case:
    ipv4_host, ipv6_host = _loopback_hosts_for_case(case_key)
    return replace(
        case,
        bounce_bind=str(_rewrite_bind_literal(case.bounce_bind, ipv4_host=ipv4_host, ipv6_host=ipv6_host)),
        probe_host=str(_rewrite_loopback_literal(case.probe_host, ipv4_host=ipv4_host, ipv6_host=ipv6_host)),
        probe_bind=_rewrite_bind_literal(case.probe_bind, ipv4_host=ipv4_host, ipv6_host=ipv6_host),
        bridge_server_args=_rewrite_loopback_args(case.bridge_server_args, ipv4_host=ipv4_host, ipv6_host=ipv6_host),
        bridge_client_args=_rewrite_loopback_args(case.bridge_client_args, ipv4_host=ipv4_host, ipv6_host=ipv6_host),
        server_env=_rewrite_loopback_env(case.server_env, ipv4_host=ipv4_host, ipv6_host=ipv6_host),
        client_env=_rewrite_loopback_env(case.client_env, ipv4_host=ipv4_host, ipv6_host=ipv6_host),
    )


def _xdist_worker_index() -> int:
    worker = str(os.environ.get('PYTEST_XDIST_WORKER') or '').strip()
    if worker.startswith('gw'):
        suffix = worker[2:]
        if suffix.isdigit():
            return int(suffix)
    return 0


def _xdist_worker_count() -> int:
    raw = str(os.environ.get('PYTEST_XDIST_WORKER_COUNT') or '').strip()
    if raw.isdigit():
        return max(1, int(raw))
    return max(1, _xdist_worker_index() + 1)


def _shift_port(port: int, offset: int) -> int:
    if int(port) == 0:
        return 0
    shifted = int(port) + int(offset)
    if shifted >= 65535:
        raise ValueError(f'port overflow while shifting {port} by {offset}')
    return shifted


def _case_port_offset(case_index: int, stride: int = 64, highest_static_port: int = 55000) -> int:
    worker_index = _xdist_worker_index()
    worker_count = _xdist_worker_count()
    max_offset = SERVICE_PORT_CEILING - int(highest_static_port) - 1
    if max_offset < stride:
        raise ValueError(
            f'port allocation window too small: highest_static_port={highest_static_port} stride={stride}'
        )
    per_worker_budget = max(1, max_offset // worker_count)
    if per_worker_budget < stride:
        raise ValueError(
            f'too many xdist workers for safe port allocation: '
            f'workers={worker_count} highest_static_port={highest_static_port} stride={stride}'
        )
    case_slots = max(1, per_worker_budget // stride)
    case_slot = (int(case_index) % case_slots) * stride
    return worker_index * per_worker_budget + case_slot


def _case_port_offset_candidates(case_index: int, stride: int = 64, highest_static_port: int = 55000) -> List[int]:
    worker_index = _xdist_worker_index()
    worker_count = _xdist_worker_count()
    max_offset = SERVICE_PORT_CEILING - int(highest_static_port) - 1
    if max_offset < stride:
        raise ValueError(
            f'port allocation window too small: highest_static_port={highest_static_port} stride={stride}'
        )
    per_worker_budget = max(1, max_offset // worker_count)
    if per_worker_budget < stride:
        raise ValueError(
            f'too many xdist workers for safe port allocation: '
            f'workers={worker_count} highest_static_port={highest_static_port} stride={stride}'
        )
    case_slots = max(1, per_worker_budget // stride)
    requested_slot = int(case_index) % case_slots
    base_offset = worker_index * per_worker_budget
    candidates: List[int] = []
    for slot_index in range(requested_slot, case_slots):
        candidates.append(base_offset + (slot_index * stride))
    for slot_index in range(0, requested_slot):
        candidates.append(base_offset + (slot_index * stride))
    return candidates


def _shift_service_specs(raw_specs: List[str], offset: int) -> List[str]:
    shifted: List[str] = []
    for raw in raw_specs:
        parts = [p.strip() for p in raw.split(',')]
        if len(parts) < 6:
            shifted.append(raw)
            continue
        parts[1] = str(_shift_port(int(parts[1]), offset))
        parts[5] = str(_shift_port(int(parts[5]), offset))
        shifted.append(','.join(parts))
    return shifted


def _shift_port_options(args: List[str], offset: int) -> List[str]:
    port_options = {
        '--udp-own-port',
        '--udp-peer-port',
        '--tcp-own-port',
        '--tcp-peer-port',
        '--ws-own-port',
        '--ws-peer-port',
        '--quic-own-port',
        '--quic-peer-port',
        '--admin-web-port',
    }
    service_options = {'--own-servers', '--remote-servers'}
    out: List[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in port_options and i + 1 < len(args):
            out.extend([arg, str(_shift_port(int(args[i + 1]), offset))])
            i += 2
            continue
        if arg in service_options:
            out.append(arg)
            i += 1
            specs: List[str] = []
            while i < len(args) and not str(args[i]).startswith('--'):
                specs.append(str(args[i]))
                i += 1
            out.extend(_shift_service_specs(specs, offset))
            continue
        out.append(arg)
        i += 1
    return out


def _materialize_case_with_offset(case: Case, offset: int) -> Case:
    if offset == 0:
        return case
    return replace(
        case,
        bounce_port=_shift_port(case.bounce_port, offset),
        probe_port=_shift_port(case.probe_port, offset),
        bridge_server_args=_shift_port_options(case.bridge_server_args, offset),
        bridge_client_args=_shift_port_options(case.bridge_client_args, offset),
    )


def materialize_case_ports(case: Case, case_index: int) -> Case:
    case = _materialize_case_loopback_hosts(case, case_index)
    cached_offset = ALLOCATED_CASE_PORT_OFFSETS.get(int(case_index))
    if cached_offset is not None:
        try:
            return _materialize_case_with_offset(case, cached_offset)
        except ValueError:
            pass
        ALLOCATED_CASE_PORT_OFFSETS.pop(int(case_index), None)
    highest = _max_case_static_port(case)
    selected_offset: Optional[int] = None
    for candidate_offset in _case_port_offset_candidates(case_index, highest_static_port=highest):
        candidate = _materialize_case_with_offset(case, candidate_offset)
        if all(_can_bind_local_endpoint(proto, host, port) for proto, host, port in _iter_case_local_bind_endpoints(candidate)):
            selected_offset = candidate_offset
            break
    if selected_offset is None:
        raise RuntimeError(f'no generic integration port slot available: case={case.name} case_index={case_index}')
    offset = selected_offset
    ALLOCATED_CASE_PORT_OFFSETS[int(case_index)] = offset
    return _materialize_case_with_offset(case, offset)


def _max_port_in_shiftable_args(args: List[str]) -> int:
    port_options = {
        '--udp-own-port',
        '--udp-peer-port',
        '--tcp-own-port',
        '--tcp-peer-port',
        '--ws-own-port',
        '--ws-peer-port',
        '--quic-own-port',
        '--quic-peer-port',
        '--admin-web-port',
    }
    service_options = {'--own-servers', '--remote-servers'}
    highest = 0
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in port_options and i + 1 < len(args):
            with contextlib.suppress(Exception):
                highest = max(highest, int(args[i + 1]))
            i += 2
            continue
        if arg in service_options:
            i += 1
            while i < len(args) and not str(args[i]).startswith('--'):
                parts = [p.strip() for p in str(args[i]).split(',')]
                if len(parts) >= 6:
                    with contextlib.suppress(Exception):
                        highest = max(highest, int(parts[1]), int(parts[5]))
                i += 1
            continue
        i += 1
    return highest


def _max_case_static_port(case: Case) -> int:
    return max(
        int(case.bounce_port),
        int(case.probe_port),
        _max_port_in_shiftable_args(case.bridge_server_args),
        _max_port_in_shiftable_args(case.bridge_client_args),
    )


def _bind_proto_socket_kind(proto: str) -> int:
    rendered = str(proto).strip().lower()
    if rendered in ('udp', 'myudp', 'quic'):
        return socket.SOCK_DGRAM
    return socket.SOCK_STREAM


def _can_bind_local_endpoint(proto: str, host: str, port: int) -> bool:
    if int(port) <= 0:
        return True
    family = socket.AF_INET6 if ':' in str(host) else socket.AF_INET
    sock_type = _bind_proto_socket_kind(proto)
    try:
        with contextlib.closing(socket.socket(family, sock_type)) as s:
            if sock_type == socket.SOCK_STREAM:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((str(host), int(port)))
        return True
    except OSError:
        return False


def _iter_case_local_bind_endpoints(case: Case) -> List[Tuple[str, str, int]]:
    endpoints: List[Tuple[str, str, int]] = [
        (str(case.bounce_proto), str(case.bounce_bind), int(case.bounce_port)),
    ]

    def collect(args: List[str]) -> None:
        bind_map = {
            '--udp-own-port': ('udp', '--udp-bind'),
            '--tcp-own-port': ('tcp', '--tcp-bind'),
            '--ws-own-port': ('ws', '--ws-bind'),
            '--quic-own-port': ('quic', '--quic-bind'),
        }
        bind_hosts = {
            '--udp-bind': '0.0.0.0',
            '--tcp-bind': '0.0.0.0',
            '--ws-bind': '0.0.0.0',
            '--quic-bind': '0.0.0.0',
        }
        service_options = {'--own-servers', '--remote-servers'}
        i = 0
        while i < len(args):
            arg = str(args[i])
            if arg in bind_hosts and i + 1 < len(args):
                bind_hosts[arg] = str(args[i + 1])
                i += 2
                continue
            if arg in bind_map and i + 1 < len(args):
                proto, bind_opt = bind_map[arg]
                port = int(args[i + 1])
                if port > 0:
                    endpoints.append((proto, str(bind_hosts[bind_opt]), port))
                i += 2
                continue
            if arg in service_options:
                i += 1
                while i < len(args) and not str(args[i]).startswith('--'):
                    parts = [p.strip() for p in str(args[i]).split(',')]
                    if len(parts) >= 6:
                        with contextlib.suppress(Exception):
                            local_proto = str(parts[0])
                            local_port = int(parts[1])
                            local_bind = str(parts[2])
                            if local_port > 0:
                                endpoints.append((local_proto, local_bind, local_port))
                    i += 1
                continue
            i += 1

    collect(case.bridge_server_args)
    collect(case.bridge_client_args)
    return endpoints


def _secure_link_slot_is_available(case: Case, slot: int) -> bool:
    candidate = _materialize_case_loopback_hosts(case, _secure_link_loopback_key(slot))
    offset = SECURE_LINK_PORT_OFFSET_BASE + (int(slot) * SECURE_LINK_PORT_STRIDE)
    candidate = replace(
        candidate,
        bounce_port=_shift_port(candidate.bounce_port, offset),
        probe_port=_shift_port(candidate.probe_port, offset),
        bridge_server_args=_shift_port_options(candidate.bridge_server_args, offset),
        bridge_client_args=_shift_port_options(candidate.bridge_client_args, offset),
    )
    return all(_can_bind_local_endpoint(proto, host, port) for proto, host, port in _iter_case_local_bind_endpoints(candidate))


def materialize_secure_link_case_ports(case: Case, secure_slot: int) -> Case:
    highest = _max_case_static_port(case)
    max_slots = _secure_link_port_slots_per_worker(highest)
    slot = int(secure_slot)
    if slot < 0 or slot >= max_slots:
        raise ValueError(
            f'secure-link slot out of range: slot={slot} max_slots={max_slots} '
            f'highest={highest} base={SECURE_LINK_PORT_OFFSET_BASE}'
        )
    selected_slot: Optional[int] = None
    for candidate_slot in range(slot, max_slots):
        if _secure_link_slot_is_available(case, candidate_slot):
            selected_slot = candidate_slot
            break
    if selected_slot is None:
        raise RuntimeError(
            f'no secure-link slot available: requested_slot={slot} max_slots={max_slots} highest={highest}'
        )
    case = _materialize_case_loopback_hosts(case, _secure_link_loopback_key(selected_slot))
    offset = SECURE_LINK_PORT_OFFSET_BASE + (selected_slot * SECURE_LINK_PORT_STRIDE)
    if highest + offset >= SERVICE_PORT_CEILING:
        raise ValueError(
            f'secure-link test port offset out of range: highest={highest} offset={offset} ceiling={SERVICE_PORT_CEILING}'
        )
    return replace(
        case,
        bounce_port=_shift_port(case.bounce_port, offset),
        probe_port=_shift_port(case.probe_port, offset),
        bridge_server_args=_shift_port_options(case.bridge_server_args, offset),
        bridge_client_args=_shift_port_options(case.bridge_client_args, offset),
    )


def _replace_own_servers_local_port(args: List[str], local_port: int) -> List[str]:
    out = list(args)
    if '--own-servers' not in out:
        raise ValueError('missing --own-servers option')
    idx = out.index('--own-servers')
    if idx + 1 >= len(out):
        raise ValueError('missing --own-servers value')
    raw = out[idx + 1]
    parts = [p.strip() for p in raw.split(',')]
    if len(parts) < 6:
        raise ValueError(f'unsupported --own-servers format: {raw!r}')
    parts[1] = str(local_port)
    out[idx + 1] = ','.join(parts)
    return out


def _replace_option_values(args: List[str], option: str, values: List[str]) -> List[str]:
    out: List[str] = []
    i = 0
    while i < len(args):
        arg = str(args[i])
        if arg == option:
            i += 1
            while i < len(args) and not str(args[i]).startswith('--'):
                i += 1
            continue
        out.append(arg)
        i += 1
    if values:
        out.extend([str(option), *[str(v) for v in values]])
    return out


def _with_localhost_peer(case: Case, name: str, bind_host: str, resolve_family: str) -> Case:
    transport = 'myudp'
    if '--overlay-transport' in case.bridge_client_args:
        t_idx = case.bridge_client_args.index('--overlay-transport')
        if t_idx + 1 < len(case.bridge_client_args):
            transport = str(case.bridge_client_args[t_idx + 1]).strip().lower()

    bind_opt = '--udp-bind'
    peer_opt = '--udp-peer'
    if transport in ('tcp', 'quic', 'ws'):
        bind_opt = f'--{transport}-bind'
        peer_opt = f'--{transport}-peer'
    resolve_opt = _peer_resolve_option_name(transport)

    server_args = _replace_arg(case.bridge_server_args, bind_opt, bind_host)
    client_args = _replace_arg(case.bridge_client_args, peer_opt, 'localhost')
    client_args = _replace_arg(client_args, bind_opt, bind_host)
    client_args = _append_args(client_args, [resolve_opt, resolve_family])

    server_env = dict(case.server_env)
    client_env = dict(case.client_env)
    if '--overlay-transport' in case.bridge_client_args and case.bridge_client_args[case.bridge_client_args.index('--overlay-transport') + 1] == 'ws':
        server_env['NO_PROXY'] = 'localhost,127.0.0.1'
        client_env['NO_PROXY'] = 'localhost,127.0.0.1'

    return replace(
        case,
        name=name,
        bridge_server_args=server_args,
        bridge_client_args=client_args,
        server_env=server_env,
        client_env=client_env,
    )


BASE_CASES = [
    'case01_udp_over_own_udp_ipv4',
    'case02_udp_over_own_udp_overlay_ipv6_clients_ipv4',
    'case03_udp_over_own_udp_overlay_ipv6_clients_ipv6',
    'case04_tcp_over_own_udp_clients_ipv4',
    'case05_tcp_over_own_udp_clients_ipv6',
    'case06_overlay_tcp_ipv4',
    'case07_overlay_tcp_ipv6',
    'case08_overlay_ws_ipv4',
    'case09_overlay_ws_ipv6',
    'case10_overlay_quic_ipv4',
    'case11_overlay_quic_ipv6',
]

LOCALHOST_CASES = [
    'case01_udp_over_own_udp_localhost_ipv4',
    'case01_udp_over_own_udp_localhost_ipv6',
    'case06_overlay_tcp_localhost_ipv4',
    'case06_overlay_tcp_localhost_ipv6',
    'case08_overlay_ws_localhost_ipv4',
    'case08_overlay_ws_localhost_ipv6',
    'case10_overlay_quic_localhost_ipv4',
    'case10_overlay_quic_localhost_ipv6',
]

LISTENER_CASES = [
    'case12_overlay_ws_ipv4_listener_two_clients',
]

CONCURRENT_TCP_CHANNEL_CASES = [
    'case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels',
    'case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp',
    'case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp',
    'case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp',
    'case17_overlay_listener_quic_two_clients_concurrent_udp_tcp',
]

MYUDP_DELAY_LOSS_CASES: Dict[str, MyudpDelayLossCase] = {
    'tc0_idle_connectivity': MyudpDelayLossCase(name='tc0_idle_connectivity'),
    'tc1_small_client_to_server': MyudpDelayLossCase(name='tc1_small_client_to_server', direction='client_to_server', payload=b'Hello from A1 -> via A2 -> to B2 (expect at B1)'),
    'tc1a_drop_first_data_client_to_server': MyudpDelayLossCase(
        name='tc1a_drop_first_data_client_to_server',
        direction='client_to_server',
        payload=b'Hello from A1 -> via A2 -> to B2 (expect at B1)',
        drop_client_to_server_data=(1,),
    ),
    'tc1b_drop_first_control_server_to_client': MyudpDelayLossCase(
        name='tc1b_drop_first_control_server_to_client',
        direction='client_to_server',
        payload=b'Hello from A1 -> via A2 -> to B2 (expect at B1)',
        drop_server_to_client_control=(1,),
    ),
    'tc2_small_server_to_client': MyudpDelayLossCase(name='tc2_small_server_to_client', direction='server_to_client', payload=b'Hello from B2 -> to B1 (loop) -> over to A1'),
    'tc3_2000_client_to_server': MyudpDelayLossCase(name='tc3_2000_client_to_server', direction='client_to_server', payload=b'A' * 2000),
    'tc4_2000_server_to_client': MyudpDelayLossCase(name='tc4_2000_server_to_client', direction='server_to_client', payload=b'B' * 2000),
    'tc5_concurrent_bidir': MyudpDelayLossCase(name='tc5_concurrent_bidir'),
    'tc5a_small_records_batched_and_recovered': MyudpDelayLossCase(
        name='tc5a_small_records_batched_and_recovered',
        direction='client_to_server',
        drop_client_to_server_min_chunks=2,
        minimum_observed_batch_chunks=2,
        require_dropped_multi_chunk_batch=True,
    ),
    'tc5b_small_records_reordered_and_duplicated': MyudpDelayLossCase(
        name='tc5b_small_records_reordered_and_duplicated',
        direction='client_to_server',
        minimum_observed_batch_chunks=2,
        duplicate_client_to_server_data=(2,),
        reorder_client_to_server_data=(1,),
    ),
    'tc6_20k_drop_2_3': MyudpDelayLossCase(name='tc6_20k_drop_2_3', direction='client_to_server', payload=b'X' * (20 * 1024), drop_client_to_server_data=(2, 3), tcp_application_stream=True),
    'tc7_20k_drop_2_3_20': MyudpDelayLossCase(name='tc7_20k_drop_2_3_20', direction='client_to_server', payload=b'X' * (20 * 1024), drop_client_to_server_data=(2, 3, 20), tcp_application_stream=True),
    'tc8_20k_drop_2_3_21': MyudpDelayLossCase(name='tc8_20k_drop_2_3_21', direction='client_to_server', payload=b'X' * (20 * 1024), drop_client_to_server_data=(2, 3, 21), tcp_application_stream=True),
    'tc9_20k_drop_2_3_20_21': MyudpDelayLossCase(name='tc9_20k_drop_2_3_20_21', direction='client_to_server', payload=b'X' * (20 * 1024), drop_client_to_server_data=(2, 3, 20, 21), tcp_application_stream=True),
    'tc10_full_missed_list_pressure': MyudpDelayLossCase(
        name='tc10_full_missed_list_pressure',
        direction='client_to_server',
        drop_client_to_server_data=tuple(range(1, CONTROL_MAX_MISSED + 3)),
        tcp_application_stream=True,
        tcp_expected_request_bytes=32768,
        bulk_tcp_records=16,
    ),
    # One max-size stream record needs approximately 46 myUDP DATA chunks.
    # Five simultaneous records therefore exceed the default 200-frame send
    # window and must drain in order as CONTROL acknowledgements make room.
    'tc11_64k_records_exceed_default_send_window': MyudpDelayLossCase(
        name='tc11_64k_records_exceed_default_send_window',
        direction='client_to_server',
        payload=b'W' * 65535,
        # This case isolates send-window draining.  The general delay/loss
        # cases retain their 300 ms impairment; applying it here makes the
        # native receive-owner idle before the workload begins.
        delay_ms=0,
        tcp_application_stream=True,
        tcp_expected_request_bytes=65535,
        bulk_tcp_records=5,
        native_receive_idle_timeout_ms=60_000,
    ),
}

CASES.update({
    'case01_udp_over_own_udp_localhost_ipv4': _with_localhost_peer(
        CASES['case01_udp_over_own_udp_ipv4'],
        'case01_udp_over_own_udp_localhost_ipv4',
        '0.0.0.0',
        'ipv4',
    ),
    'case01_udp_over_own_udp_localhost_ipv6': _with_localhost_peer(
        CASES['case01_udp_over_own_udp_ipv4'],
        'case01_udp_over_own_udp_localhost_ipv6',
        '::',
        'ipv6',
    ),
    'case06_overlay_tcp_localhost_ipv4': _with_localhost_peer(
        CASES['case06_overlay_tcp_ipv4'],
        'case06_overlay_tcp_localhost_ipv4',
        '0.0.0.0',
        'ipv4',
    ),
    'case06_overlay_tcp_localhost_ipv6': _with_localhost_peer(
        CASES['case06_overlay_tcp_ipv4'],
        'case06_overlay_tcp_localhost_ipv6',
        '::',
        'ipv6',
    ),
    'case08_overlay_ws_localhost_ipv4': _with_localhost_peer(
        CASES['case08_overlay_ws_ipv4'],
        'case08_overlay_ws_localhost_ipv4',
        '0.0.0.0',
        'ipv4',
    ),
    'case08_overlay_ws_localhost_ipv6': _with_localhost_peer(
        CASES['case08_overlay_ws_ipv4'],
        'case08_overlay_ws_localhost_ipv6',
        '::',
        'ipv6',
    ),
    'case10_overlay_quic_localhost_ipv4': _with_localhost_peer(
        CASES['case10_overlay_quic_ipv4'],
        'case10_overlay_quic_localhost_ipv4',
        '0.0.0.0',
        'ipv4',
    ),
    'case10_overlay_quic_localhost_ipv6': _with_localhost_peer(
        CASES['case10_overlay_quic_ipv4'],
        'case10_overlay_quic_localhost_ipv6',
        '::',
        'ipv6',
    ),
})

BASIC_CASES = list(BASE_CASES)
# Native QUIC cannot yet negotiate a supported signature algorithm with the
# Python aioquic listener used by this harness. Keep explicit QUIC selection
# available for diagnosis, but do not present these known-failing cases as
# routine Python/Linux-native interoperability coverage.
LINUX_NATIVE_BASIC_CASES = [name for name in BASIC_CASES if not name.startswith('case10_') and not name.startswith('case11_')]
RECONNECT_CASES = list(BASE_CASES) + list(LOCALHOST_CASES)
ALL_CASES = list(CASES.keys())

DEFAULT_CASES = {
    'basic': BASIC_CASES,
    'reconnect': RECONNECT_CASES,
    'listener-two-clients': LISTENER_CASES,
    'concurrent-tcp-channels': CONCURRENT_TCP_CHANNEL_CASES,
}

CASE_INDEX_BASE_BASIC = 0
CASE_INDEX_BASE_RECONNECT = 100
CASE_INDEX_BASE_LISTENER = 200
CASE_INDEX_BASE_CONCURRENT = 300
CASE_INDEX_BASE_RESTART = 400
CASE_INDEX_BASE_MYUDP_DELAY_LOSS = 500
CASE_INDEX_BASE_MYUDP_STALE = 580
CASE_INDEX_OVERLAY_TCP_BANDWIDTH_FAIRNESS = 650

SERVICE_PORT_CEILING = 61000
ADMIN_PORT_BASE = 61000
ADMIN_PORTS_PER_WORKER = 256
ADMIN_PORTS_PER_CASE = 4
SECURE_LINK_ADMIN_BASE = 62000
SECURE_LINK_PORT_OFFSET_BASE = 6000
SECURE_LINK_PORT_STRIDE = 64


def _secure_link_port_slots_per_worker(highest_static_port: int) -> int:
    max_offset = SERVICE_PORT_CEILING - int(highest_static_port) - 1
    remaining = max_offset - SECURE_LINK_PORT_OFFSET_BASE
    if remaining < 0:
        raise ValueError(
            f'secure-link test port base out of range: highest={highest_static_port} '
            f'base={SECURE_LINK_PORT_OFFSET_BASE} ceiling={SERVICE_PORT_CEILING}'
        )
    return max(1, (remaining // SECURE_LINK_PORT_STRIDE) + 1)

EXACT_BYTES_CASES = {
    'case01_udp_over_own_udp_ipv4',
    'case04_tcp_over_own_udp_clients_ipv4',
}


def _validate_case_catalog() -> None:
    missing_from_cases = [name for name in ALL_CASES if name not in CASES]
    if missing_from_cases:
        raise RuntimeError(f'Case catalog mismatch; missing case specs: {missing_from_cases}')

    required_by_cases = set(BASE_CASES) | set(LOCALHOST_CASES) | set(LISTENER_CASES) | set(CONCURRENT_TCP_CHANNEL_CASES)
    missing_choice_names = sorted(name for name in required_by_cases if name not in ALL_CASES)
    if missing_choice_names:
        raise RuntimeError(f'--cases choices missing required names: {missing_choice_names}')


_validate_case_catalog()


def response_payload(data: bytes) -> bytes:
    if not data:
        return data
    return bytes([0x02]) + data[1:]


class BounceBackServer:
    def __init__(self, name: str, proto: str, bind_host: str, port: int, log_path: Path,
                 response_transform: Callable[[bytes], bytes] = response_payload):
        self.name = name
        self.proto = proto
        self.bind_host = bind_host
        self.port = port
        self.log_path = log_path
        self.family = socket.AF_INET6 if ':' in bind_host else socket.AF_INET
        self.thread: Optional[threading.Thread] = None
        self.ready_event = threading.Event()
        self.stop_event = threading.Event()
        self.sock: Optional[socket.socket] = None
        self._received_payloads: list[bytes] = []
        self._received_lock = threading.Lock()
        self.tcp_expected_request_bytes = 0
        self.response_transform = response_transform

    def _log(self, msg: str) -> None:
        with self.log_path.open('a', encoding='utf-8', errors='replace') as fp:
            fp.write(f'{time.strftime("%Y-%m-%d %H:%M:%S")} {msg}\n')
    

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready_event.wait(5.0):
            raise RuntimeError(f'BounceBackServer {self.name} failed to start')

    def stop(self) -> None:
        self.stop_event.set()
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        if self.thread:
            self.thread.join(timeout=2.0)

    def received_payloads(self) -> list[bytes]:
        with self._received_lock:
            return list(self._received_payloads)

    def _run(self) -> None:
        if self.proto == 'udp':
            self._run_udp()
        elif self.proto == 'tcp':
            self._run_tcp()
        else:
            raise RuntimeError(f'Unsupported bounce proto: {self.proto}')

    def _run_udp(self) -> None:
        self.sock = socket.socket(self.family, socket.SOCK_DGRAM)
        self.sock.bind((self.bind_host, self.port))
        self.sock.settimeout(0.5)
        self._log(f'UDP bounce-back listening on {self.bind_host}:{self.port}')
        self.ready_event.set()
        while not self.stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            with self._received_lock:
                self._received_payloads.append(bytes(data))
            reply = self.response_transform(data)
            self._log(f'RX {data.hex(" ")} from {addr!r} -> TX {reply.hex(" ")}')
            try:
                self.sock.sendto(reply, addr)
            except OSError as e:
                self._log(f'sendto failed: {e!r}')

    def _run_tcp(self) -> None:
        self.sock = socket.socket(self.family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind_host, self.port))
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self._log(f'TCP bounce-back listening on {self.bind_host}:{self.port}')
        self.ready_event.set()
        while not self.stop_event.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_tcp_conn, args=(conn, addr), daemon=True)
            t.start()

    def _handle_tcp_conn(self, conn: socket.socket, addr) -> None:
        with conn:
            conn.settimeout(0.5)
            self._log(f'TCP accepted {addr!r}')
            accumulated = bytearray()
            while not self.stop_event.is_set():
                try:
                    data = conn.recv(65535)
                except socket.timeout:
                    continue
                except OSError as e:
                    self._log(f'TCP recv failed from {addr!r}: {e!r}')
                    return
                if not data:
                    return
                if self.tcp_expected_request_bytes:
                    accumulated.extend(data)
                    if len(accumulated) < self.tcp_expected_request_bytes:
                        continue
                    if len(accumulated) != self.tcp_expected_request_bytes:
                        self._log(f'TCP request length mismatch got={len(accumulated)} expected={self.tcp_expected_request_bytes}')
                        return
                    data = bytes(accumulated)
                with self._received_lock:
                    self._received_payloads.append(bytes(data))
                reply = self.response_transform(data)
                self._log(f'RX {data.hex(" ")} from {addr!r} -> TX {reply.hex(" ")}')
                try:
                    conn.sendall(reply)
                except OSError as e:
                    self._log(f'TCP send failed to {addr!r}: {e!r}')
                    return
                if self.tcp_expected_request_bytes:
                    return


class BulkTransferBarrier:
    def __init__(self, expected_requests: int):
        self.expected_requests = int(expected_requests)
        self.ready_event = threading.Event()
        self.released_at: Optional[float] = None
        self._requests = 0
        self._lock = threading.Lock()

    def arrive_and_wait(self, timeout: float) -> None:
        with self._lock:
            self._requests += 1
            if self._requests == self.expected_requests:
                self.released_at = time.monotonic()
                self.ready_event.set()
        if not self.ready_event.wait(timeout):
            raise TimeoutError(f'timed out waiting for {self.expected_requests} bulk requests')


class BulkTCPResponseServer:
    """A TCP origin that releases one fixed-size response with its peers."""

    def __init__(self, *, name: str, bind_host: str, port: int, payload: bytes,
                 release_barrier: BulkTransferBarrier, log_path: Path):
        self.name = name
        self.bind_host = bind_host
        self.port = int(port)
        self.payload = payload
        self.release_barrier = release_barrier
        self.log_path = log_path
        self.ready_event = threading.Event()
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.sock: Optional[socket.socket] = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready_event.wait(5.0):
            raise RuntimeError(f'BulkTCPResponseServer {self.name} failed to start')

    def stop(self) -> None:
        self.stop_event.set()
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()
        if self.thread is not None:
            self.thread.join(timeout=2.0)

    def _run(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind_host, self.port))
        self.sock.listen(self.release_barrier.expected_requests)
        self.sock.settimeout(0.5)
        self.ready_event.set()
        while not self.stop_event.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            try:
                request = conn.recv(1024)
            except OSError:
                return
            if not request:
                return
            self.release_barrier.arrive_and_wait(timeout=20.0)
            try:
                conn.sendall(self.payload)
            except OSError:
                return


class RateLimitedTCPProxy:
    """Single-connection TCP relay with a deterministic aggregate downstream cap."""

    def __init__(self, *, name: str, listen_host: str, listen_port: int,
                 upstream_host: str, upstream_port: int, downstream_bytes_per_second: int,
                 log_path: Path):
        self.name = name
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.downstream_bytes_per_second = int(downstream_bytes_per_second)
        self.log_path = log_path
        self.ready_event = threading.Event()
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.sock: Optional[socket.socket] = None
        self._connections: list[socket.socket] = []
        self._connections_lock = threading.Lock()

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready_event.wait(5.0):
            raise RuntimeError(f'RateLimitedTCPProxy {self.name} failed to start')

    def stop(self) -> None:
        self.stop_event.set()
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()
        with self._connections_lock:
            connections = list(self._connections)
        for conn in connections:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                conn.close()
        if self.thread is not None:
            self.thread.join(timeout=3.0)

    def _run(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.listen_host, self.listen_port))
        self.sock.listen(1)
        self.sock.settimeout(0.5)
        self.ready_event.set()
        while not self.stop_event.is_set():
            try:
                downstream, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                upstream = socket.create_connection((self.upstream_host, self.upstream_port), timeout=5.0)
            except OSError:
                downstream.close()
                continue
            with self._connections_lock:
                self._connections.extend((downstream, upstream))
            threading.Thread(target=self._copy, args=(downstream, upstream, False), daemon=True).start()
            threading.Thread(target=self._copy, args=(upstream, downstream, True), daemon=True).start()

    def _copy(self, source: socket.socket, destination: socket.socket, limited: bool) -> None:
        next_send = time.monotonic()
        try:
            while not self.stop_event.is_set():
                data = source.recv(16_384)
                if not data:
                    with contextlib.suppress(OSError):
                        destination.shutdown(socket.SHUT_WR)
                    return
                if not limited:
                    destination.sendall(data)
                    continue
                for offset in range(0, len(data), 1_000):
                    chunk = data[offset:offset + 1_000]
                    next_send += len(chunk) / self.downstream_bytes_per_second
                    delay = next_send - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                    destination.sendall(chunk)
        except OSError:
            return


class UdpDelayLossProxy:
    def __init__(
        self,
        *,
        name: str,
        listen_host: str,
        listen_port: int,
        upstream_host: str,
        upstream_port: int,
        forward_bind_host: str,
        forward_bind_port: int,
        delay_ms: int,
        log_path: Path,
        drop_client_to_server_data: tuple[int, ...] = (),
        drop_client_to_server_control: tuple[int, ...] = (),
        drop_server_to_client_data: tuple[int, ...] = (),
        drop_server_to_client_control: tuple[int, ...] = (),
        duplicate_client_to_server_data: tuple[int, ...] = (),
        reorder_client_to_server_data: tuple[int, ...] = (),
        drop_client_to_server_min_chunks: int = 0,
        capture_path: Optional[Path] = None,
        delay_server_to_client_secure_link_types_ms: Optional[Dict[int, int]] = None,
    ):
        self.name = name
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.forward_bind_host = forward_bind_host
        self.forward_bind_port = int(forward_bind_port)
        self.delay_ms = max(0, int(delay_ms))
        self.log_path = log_path
        self.capture_path = capture_path
        self.listen_sock: Optional[socket.socket] = None
        self.upstream_sock: Optional[socket.socket] = None
        self.thread: Optional[threading.Thread] = None
        self.ready_event = threading.Event()
        self.stop_event = threading.Event()
        self.pause_event = threading.Event()
        self._paused_directions: set[str] = set()
        self.client_addr: Optional[tuple[str, int]] = None
        self._pending: list[tuple[float, int, socket.socket, tuple[str, int], bytes]] = []
        self._pending_seq = 0
        self._drop_rules = {
            'client_to_server': {
                'data': set(drop_client_to_server_data),
                'control': set(drop_client_to_server_control),
            },
            'server_to_client': {
                'data': set(drop_server_to_client_data),
                'control': set(drop_server_to_client_control),
            },
        }
        self._duplicate_rules = {'client_to_server': {'data': set(duplicate_client_to_server_data)}}
        self._reorder_rules = {'client_to_server': {'data': set(reorder_client_to_server_data)}}
        self._drop_min_chunks = {'client_to_server': max(0, int(drop_client_to_server_min_chunks))}
        self._counters = {
            'client_to_server': {'data': 0, 'control': 0},
            'server_to_client': {'data': 0, 'control': 0},
        }
        self._observed_batches: list[dict[str, object]] = []
        self._capture_packets: list[tuple[float, bytes]] = []
        self._observation_lock = threading.Lock()
        self._secure_link_delay_rules_ms = {
            'server_to_client': {
                int(sl_type): max(0, int(delay_override_ms))
                for sl_type, delay_override_ms in dict(delay_server_to_client_secure_link_types_ms or {}).items()
            },
        }

    def _log(self, msg: str) -> None:
        with self.log_path.open('a', encoding='utf-8', errors='replace') as fp:
            fp.write(f'{time.strftime("%Y-%m-%d %H:%M:%S")} {msg}\n')

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready_event.wait(5.0):
            raise RuntimeError(f'UDP proxy {self.name} failed to start')

    def stop(self) -> None:
        self.stop_event.set()
        for sock in (self.listen_sock, self.upstream_sock):
            try:
                if sock is not None:
                    sock.close()
            except Exception:
                pass
        if self.thread is not None:
            self.thread.join(timeout=2.0)
        self._write_sanitized_capture()

    def _write_sanitized_capture(self) -> None:
        if self.capture_path is None:
            return
        with self._observation_lock:
            packets = list(self._capture_packets)
            summary = list(self._observed_batches)
        # DLT_USER0 makes the artifact payload-free and lets the supplied Lua
        # dissector decode myUDP2 without pretending it is an IP packet capture.
        with self.capture_path.open('wb') as fp:
            fp.write(struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
            for timestamp, packet in packets:
                seconds = int(timestamp)
                micros = int((timestamp - seconds) * 1_000_000)
                fp.write(struct.pack('<IIII', seconds, micros, len(packet), len(packet)))
                fp.write(packet)
        self.capture_path.with_suffix('.summary.json').write_text(
            json.dumps({'format': 'myudp2-sanitized-pcap-v1', 'batches': summary}, indent=2) + '\n',
            encoding='utf-8',
        )

    def pause(self) -> None:
        self.pause_event.set()
        self._log('proxy paused')

    def resume(self) -> None:
        self.pause_event.clear()
        self._log('proxy resumed')

    def pause_direction(self, direction: str) -> None:
        self._paused_directions.add(str(direction))
        self._log(f'proxy paused direction={direction}')

    def resume_direction(self, direction: str) -> None:
        self._paused_directions.discard(str(direction))
        self._log(f'proxy resumed direction={direction}')

    def arm_drop_rules(
        self,
        *,
        client_to_server_data: tuple[int, ...] = (),
        client_to_server_control: tuple[int, ...] = (),
        server_to_client_data: tuple[int, ...] = (),
        server_to_client_control: tuple[int, ...] = (),
        client_to_server_min_chunks: int = 0,
    ) -> None:
        """Start a deterministic loss burst after a healthy connection exists.

        The delay/loss tests normally count from the first datagram, which is
        right for handshake recovery coverage. A service-path regression must
        instead preserve that handshake and begin counting at the first loaded
        ChannelMux traffic.
        """
        with self._observation_lock:
            self._drop_rules = {
                'client_to_server': {
                    'data': set(client_to_server_data),
                    'control': set(client_to_server_control),
                },
                'server_to_client': {
                    'data': set(server_to_client_data),
                    'control': set(server_to_client_control),
                },
            }
            self._drop_min_chunks = {
                'client_to_server': max(0, int(client_to_server_min_chunks)),
            }
            self._counters = {
                'client_to_server': {'data': 0, 'control': 0},
                'server_to_client': {'data': 0, 'control': 0},
            }
        self._log(
            'armed drop rules after connection: '
            f'c2s_data={len(client_to_server_data)} c2s_control={len(client_to_server_control)} '
            f's2c_data={len(server_to_client_data)} s2c_control={len(server_to_client_control)} '
            f'c2s_min_chunks={client_to_server_min_chunks}'
        )

    def _classify(self, data: bytes) -> Optional[str]:
        parsed = PROTO.parse_frame_with_times(data)
        if not parsed:
            return None
        ptype, payload, _tx_ns, _echo_ns = parsed
        if ptype == PTYPE_DATA:
            return 'data' if MyUDP2BatchCodec.decode_batch(bytes(payload)) else None
        if ptype == PTYPE_CONTROL:
            return 'control'
        return None

    def _should_drop(self, direction: str, data: bytes) -> tuple[bool, Optional[str], Optional[int]]:
        frame_kind = self._classify(data)
        if frame_kind is None:
            return False, None, None
        with self._observation_lock:
            self._counters[direction][frame_kind] += 1
            frame_idx = self._counters[direction][frame_kind]
            should_drop = frame_idx in self._drop_rules[direction][frame_kind]
            min_chunks = self._drop_min_chunks.get(direction, 0)
        if frame_kind == 'data' and min_chunks:
            try:
                should_drop = should_drop or len(MyUDP2BatchCodec.decode_batch(PROTO.parse_frame_with_times(data)[1])) >= min_chunks
            except (BatchDecodeError, TypeError):
                pass
        return should_drop, frame_kind, frame_idx

    def _observe_batch(self, direction: str, data: bytes, *, dropped: bool) -> None:
        parsed = PROTO.parse_frame_with_times(data)
        if not parsed or parsed[0] != PTYPE_DATA:
            return
        try:
            chunks = MyUDP2BatchCodec.decode_batch(bytes(parsed[1]))
        except BatchDecodeError:
            return
        # Keep only framing metadata: captures must never retain upper-layer bytes.
        observation = {
            'direction': direction,
            'chunks': len(chunks),
            'counters': tuple(chunk.counter for chunk in chunks),
            'stream_bytes': sum(len(chunk.data) for chunk in chunks),
            'dropped': bool(dropped),
        }
        sanitized_chunks = [StreamChunk(chunk.counter, b'\x00' * len(chunk.data)) for chunk in chunks]
        sanitized_packet = PROTO.build_frame(PTYPE_DATA, MyUDP2BatchCodec.encode_batch(sanitized_chunks))
        with self._observation_lock:
            self._observed_batches.append(observation)
            self._capture_packets.append((time.time(), sanitized_packet))

    def observed_batches(self) -> list[dict[str, object]]:
        with self._observation_lock:
            return list(self._observed_batches)

    def _secure_link_type(self, data: bytes) -> Optional[int]:
        parsed = PROTO.parse_frame_with_times(data)
        if not parsed or parsed[0] != PTYPE_DATA:
            return None
        chunks = MyUDP2BatchCodec.decode_batch(bytes(parsed[1]))
        if not chunks or len(chunks) != 1 or len(chunks[0].data) < 5:
            return None
        record = chunks[0].data
        record_len = struct.unpack('>I', record[:4])[0]
        if record_len != len(record) - 4:
            return None
        secure_link = SecureLinkPskSession._parse_frame(record[4:])
        if secure_link is None:
            return None
        sl_type, _session_id, _counter, _body = secure_link
        return int(sl_type)

    def _extra_delay_ms(self, direction: str, data: bytes) -> int:
        rules = self._secure_link_delay_rules_ms.get(direction) or {}
        if not rules:
            return 0
        sl_type = self._secure_link_type(data)
        if sl_type is None:
            return 0
        return int(rules.get(int(sl_type), 0) or 0)

    def _schedule(self, sock: socket.socket, dest: tuple[str, int], data: bytes, *, direction: str) -> None:
        total_delay_ms = max(0, int(self.delay_ms) + int(self._extra_delay_ms(direction, data) or 0))
        if total_delay_ms <= 0:
            sock.sendto(data, dest)
            return
        self._pending_seq += 1
        due = time.monotonic() + (total_delay_ms / 1000.0)
        heapq.heappush(self._pending, (due, self._pending_seq, sock, dest, data))

    def _schedule_reordered(self, sock: socket.socket, dest: tuple[str, int], data: bytes, *, direction: str, frame_kind: Optional[str], frame_idx: Optional[int]) -> None:
        if frame_kind == 'data' and frame_idx in self._reorder_rules.get(direction, {}).get('data', set()):
            self._pending_seq += 1
            heapq.heappush(self._pending, (time.monotonic() + 0.05, self._pending_seq, sock, dest, data))
            self._log(f'reorder delay direction={direction} kind={frame_kind} idx={frame_idx}')
            return
        self._schedule(sock, dest, data, direction=direction)

    def _duplicate_if_due(self, sock: socket.socket, dest: tuple[str, int], data: bytes, *, direction: str, frame_kind: Optional[str], frame_idx: Optional[int]) -> None:
        if frame_kind == 'data' and frame_idx in self._duplicate_rules.get(direction, {}).get('data', set()):
            self._schedule(sock, dest, data, direction=direction)
            self._log(f'duplicate direction={direction} kind={frame_kind} idx={frame_idx}')

    def _flush_pending(self) -> None:
        now = time.monotonic()
        while self._pending and self._pending[0][0] <= now:
            _due, _seq, sock, dest, data = heapq.heappop(self._pending)
            try:
                sock.sendto(data, dest)
            except OSError as e:
                self._log(f'sendto failed dest={dest!r}: {e!r}')

    def _run(self) -> None:
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.listen_sock.bind((self.listen_host, self.listen_port))
        self.listen_sock.setblocking(False)
        self.upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.upstream_sock.bind((self.forward_bind_host, self.forward_bind_port))
        self.upstream_sock.setblocking(False)
        self._log(
            f'proxy listening {self.listen_host}:{self.listen_port} '
            f'-> {self.upstream_host}:{self.upstream_port} via {self.forward_bind_host}:{self.forward_bind_port} '
            f'delay_ms={self.delay_ms}'
        )
        self.ready_event.set()
        while not self.stop_event.is_set():
            self._flush_pending()
            timeout = 0.05
            if self._pending:
                timeout = max(0.0, min(timeout, self._pending[0][0] - time.monotonic()))
            try:
                readable, _, _ = select.select([self.listen_sock, self.upstream_sock], [], [], timeout)
            except (OSError, ValueError):
                break
            for sock in readable:
                try:
                    data, addr = sock.recvfrom(65535)
                except BlockingIOError:
                    continue
                except OSError:
                    continue
                direction = 'client_to_server' if sock is self.listen_sock else 'server_to_client'
                if self.pause_event.is_set() or direction in self._paused_directions:
                    if sock is self.listen_sock:
                        self.client_addr = (str(addr[0]), int(addr[1]))
                        self._log(f'pause drop c2s from={addr!r} len={len(data)}')
                    else:
                        self._log(f'pause drop s2c from={addr!r} len={len(data)}')
                    continue
                if sock is self.listen_sock:
                    self.client_addr = (str(addr[0]), int(addr[1]))
                    should_drop, frame_kind, frame_idx = self._should_drop('client_to_server', data)
                    if frame_kind == 'data':
                        self._observe_batch('client_to_server', data, dropped=should_drop)
                    if should_drop:
                        self._log(f'drop c2s kind={frame_kind} idx={frame_idx} from={addr!r}')
                        continue
                    self._schedule_reordered(
                        self.upstream_sock,
                        (self.upstream_host, self.upstream_port),
                        data,
                        direction='client_to_server',
                        frame_kind=frame_kind,
                        frame_idx=frame_idx,
                    )
                    self._duplicate_if_due(self.upstream_sock, (self.upstream_host, self.upstream_port), data, direction='client_to_server', frame_kind=frame_kind, frame_idx=frame_idx)
                else:
                    if self.client_addr is None:
                        self._log(f'ignore s2c packet before client discovery from={addr!r}')
                        continue
                    should_drop, frame_kind, frame_idx = self._should_drop('server_to_client', data)
                    if frame_kind == 'data':
                        self._observe_batch('server_to_client', data, dropped=should_drop)
                    if should_drop:
                        self._log(f'drop s2c kind={frame_kind} idx={frame_idx} from={addr!r}')
                        continue
                    self._schedule(self.listen_sock, self.client_addr, data, direction='server_to_client')
        self._flush_pending()


class HttpConnectProxy:
    def __init__(
        self,
        *,
        name: str,
        listen_host: str,
        listen_port: int,
        log_path: Path,
        require_negotiate: bool = False,
    ):
        self.name = name
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.log_path = log_path
        self.require_negotiate = bool(require_negotiate)
        self.sock: Optional[socket.socket] = None
        self.thread: Optional[threading.Thread] = None
        self.ready_event = threading.Event()
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self.connect_requests: list[str] = []
        self.proxy_authorizations: list[str] = []
        self.first_tunnel_request_line: Optional[str] = None

    def _log(self, msg: str) -> None:
        with self.log_path.open('a', encoding='utf-8', errors='replace') as fp:
            fp.write(f'{time.strftime("%Y-%m-%d %H:%M:%S")} {msg}\n')

    @property
    def connect_count(self) -> int:
        with self._lock:
            return len(self.connect_requests)

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        if not self.ready_event.wait(5.0):
            raise RuntimeError(f'HTTP proxy {self.name} failed to start')

    def stop(self) -> None:
        self.stop_event.set()
        try:
            if self.sock is not None:
                self.sock.close()
        except Exception:
            pass
        if self.thread is not None:
            self.thread.join(timeout=2.0)

    def _recv_headers(self, conn: socket.socket) -> bytes:
        buf = b''
        while b'\r\n\r\n' not in buf and len(buf) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf

    def _record_connect(self, authority: str) -> None:
        with self._lock:
            self.connect_requests.append(authority)

    def _record_proxy_authorization(self, value: str) -> None:
        with self._lock:
            self.proxy_authorizations.append(value)

    def _record_first_tunnel_request_line(self, value: str) -> None:
        with self._lock:
            if self.first_tunnel_request_line is None:
                self.first_tunnel_request_line = value

    def _extract_proxy_authorization(self, head: bytes) -> Optional[str]:
        for raw_line in head.splitlines()[1:]:
            try:
                line = raw_line.decode('ascii', 'replace')
            except Exception:
                continue
            if ':' not in line:
                continue
            key, value = line.split(':', 1)
            if key.strip().lower() == 'proxy-authorization':
                return value.strip()
        return None

    def _relay(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while not self.stop_event.is_set():
                data = src.recv(65535)
                if not data:
                    return
                dst.sendall(data)
        except Exception:
            return
        finally:
            with contextlib.suppress(Exception):
                dst.shutdown(socket.SHUT_WR)

    def _handle_conn(self, conn: socket.socket, addr) -> None:
        upstream = None
        try:
            conn.settimeout(5.0)
            raw = self._recv_headers(conn)
            head, _, _rest = raw.partition(b'\r\n\r\n')
            line = head.splitlines()[0].decode('ascii', 'replace') if head else ''
            parts = line.split()
            if len(parts) < 3 or parts[0].upper() != 'CONNECT':
                self._log(f'reject non-CONNECT from {addr!r}: {line!r}')
                conn.sendall(b'HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n')
                return
            authority = parts[1].strip()
            host = authority
            port = 80
            if authority.startswith('['):
                end = authority.find(']')
                if end != -1:
                    host = authority[1:end]
                    rest = authority[end + 1:]
                    if rest.startswith(':') and rest[1:].isdigit():
                        port = int(rest[1:])
            elif ':' in authority:
                base, maybe_port = authority.rsplit(':', 1)
                if maybe_port.isdigit():
                    host = base
                    port = int(maybe_port)
            auth_header = self._extract_proxy_authorization(head)
            self._record_connect(authority)
            if auth_header:
                self._record_proxy_authorization(auth_header)
            self._log(f'CONNECT {authority} from={addr!r}')
            if self.require_negotiate and not (auth_header or '').lower().startswith('negotiate '):
                conn.sendall(
                    b'HTTP/1.1 407 Proxy Authentication Required\r\n'
                    b'Proxy-Authenticate: Negotiate\r\n'
                    b'Connection: close\r\n\r\n'
                )
                return
            upstream = socket.create_connection((str(host).strip('[]'), int(port)), timeout=5.0)
            conn.sendall(b'HTTP/1.1 200 Connection Established\r\nConnection: close\r\n\r\n')
            first_upstream = self._recv_headers(conn)
            if first_upstream:
                first_head, _, first_rest = first_upstream.partition(b'\r\n\r\n')
                first_line = first_head.splitlines()[0].decode('ascii', 'replace') if first_head else ''
                if first_line:
                    self._record_first_tunnel_request_line(first_line)
                upstream.sendall(first_upstream)
            conn.settimeout(None)
            upstream.settimeout(None)
            t1 = threading.Thread(target=self._relay, args=(conn, upstream), daemon=True)
            t2 = threading.Thread(target=self._relay, args=(upstream, conn), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception as e:
            self._log(f'handler error from={addr!r}: {e!r}')
        finally:
            with contextlib.suppress(Exception):
                conn.close()
            if upstream is not None:
                with contextlib.suppress(Exception):
                    upstream.close()

    def _run(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.listen_host, self.listen_port))
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self._log(f'HTTP CONNECT proxy listening on {self.listen_host}:{self.listen_port}')
        self.ready_event.set()
        while not self.stop_event.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(conn, addr), daemon=True)
            t.start()


def merge_env(extra: Dict[str, str]) -> Dict[str, str]:
    env = os.environ.copy()
    for k, v in extra.items():
        if k == 'NO_PROXY' and env.get('NO_PROXY'):
            if v not in env['NO_PROXY']:
                env['NO_PROXY'] = f'{v},{env["NO_PROXY"]}'
        else:
            env[k] = v
    return env


def _legacy_service_spec_to_structured(spec: str) -> Optional[Dict[str, Any]]:
    parts = [p.strip() for p in str(spec).split(',')]
    if len(parts) != 6:
        return None
    listen_proto = parts[0].lower()
    target_proto = parts[3].lower()
    listen_port: int
    target_port: int
    try:
        listen_port = int(parts[1])
        target_port = int(parts[5])
    except Exception:
        return None
    listen_obj: Dict[str, Any] = {
        'protocol': listen_proto,
    }
    target_obj: Dict[str, Any] = {
        'protocol': target_proto,
    }
    if listen_proto == 'tun':
        listen_obj['ifname'] = parts[2]
        listen_obj['mtu'] = listen_port
    else:
        listen_obj['bind'] = parts[2]
        listen_obj['port'] = listen_port
    if target_proto == 'tun':
        target_obj['ifname'] = parts[4]
        target_obj['mtu'] = target_port
    else:
        target_obj['host'] = parts[4]
        target_obj['port'] = target_port
    return {
        'listen': listen_obj,
        'target': target_obj,
    }


def _normalize_service_arg_item(item: str) -> str:
    raw = str(item).strip()
    if not raw:
        return raw
    with contextlib.suppress(Exception):
        decoded = json.loads(raw)
        if isinstance(decoded, dict):
            return json.dumps(decoded, separators=(',', ':'))
        if isinstance(decoded, list) and all(isinstance(entry, dict) for entry in decoded):
            return json.dumps(decoded, separators=(',', ':'))
    structured = _legacy_service_spec_to_structured(raw)
    if structured is None:
        return str(item)
    return json.dumps(structured, separators=(',', ':'))


def _normalize_service_specs_cli_args(args: List[str]) -> List[str]:
    service_options = {'--own-servers', '--remote-servers'}
    out: List[str] = []
    i = 0
    while i < len(args):
        arg = str(args[i])
        out.append(arg)
        i += 1
        if arg not in service_options:
            continue
        while i < len(args) and not str(args[i]).startswith('--'):
            out.append(_normalize_service_arg_item(str(args[i])))
            i += 1
    return out


def _compile_mac_host_runner(binary_path: Path) -> None:
    global _swift_host_runner_built_for_test_process
    if not shutil.which('swiftc'):
        pytest.skip('swiftc is required for mixed Swift/Python overlay tests')
    canonical_binary = ROOT / 'ios' / 'build' / 'macos' / 'ObstacleBridgeHostRunner'
    build_inputs = list((ROOT / 'swift' / 'Sources').rglob('*.swift'))
    build_inputs.append(ROOT / 'ios' / 'scripts' / 'build_macos_app.sh')
    is_current = canonical_binary.is_file() and all(
        canonical_binary.stat().st_mtime >= source.stat().st_mtime
        for source in build_inputs
    )
    if not _swift_host_runner_built_for_test_process and not is_current:
        command = [str(ROOT / 'ios' / 'scripts' / 'build_macos_app.sh')]
        build_env = dict(os.environ)
        build_env['OBSTACLEBRIDGE_MACOS_HOST_RUNNER_ONLY'] = '1'
        completed = subprocess.run(command, cwd=ROOT, env=build_env, capture_output=True, text=True, check=False)
        if completed.returncode != 0:
            raise AssertionError(
                f'macOS host-runner build failed with exit code {completed.returncode}:\n'
                f'STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}'
            )
        _swift_host_runner_built_for_test_process = True
    if not canonical_binary.is_file():
        raise AssertionError(f'canonical macOS host runner was not produced: {canonical_binary}')
    shutil.copy2(canonical_binary, binary_path)


def _write_mac_host_runner_build_info(binary_path: Path) -> None:
    payload = {
        'commit': 'overlaye2e',
        'source': 'embedded-build-info',
        'repo_root': '',
        'tainted': True,
        'tracked_changes': 0,
        'untracked_changes': 0,
        'available': True,
        'diff_sha': 'overlaye2e',
        'build_timestamp_utc': '2026-05-31T00:00:00Z',
    }
    binary_path.with_name(f'{binary_path.name}.build-info.json').write_text(
        json.dumps(payload, sort_keys=True),
        encoding='utf-8',
    )


def _swift_runner_binary(log_dir: Path) -> Path:
    binary_path = log_dir / 'ObstacleBridgeHostRunner'
    if not binary_path.exists():
        _compile_mac_host_runner(binary_path)
        _write_mac_host_runner_build_info(binary_path)
    return binary_path


def _linux_swift_runner_binary() -> Path:
    configured_binary = os.environ.get('OBSTACLEBRIDGE_LINUX_RUNNER_BINARY', '').strip()
    if configured_binary:
        binary_path = Path(configured_binary)
        if not binary_path.is_file() or not os.access(binary_path, os.X_OK):
            raise AssertionError(f'configured Linux Swift runner is unavailable or not executable: {binary_path}')
        return binary_path
    binary_path = ROOT / 'build' / 'linux' / 'ObstacleBridgeLinux'
    if binary_path.exists():
        return binary_path
    with secure_link_test_lock():
        if binary_path.exists():
            return binary_path
        completed = subprocess.run(
            [str(ROOT / 'scripts' / 'build_linux_app.sh')],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0 or not binary_path.exists():
            raise AssertionError(
                f'Linux Swift build failed with exit code {completed.returncode}:\n'
                f'STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}'
            )
    return binary_path


def _bridge_runtime_sides(runtime_mode: str) -> Tuple[str, str]:
    normalized = str(runtime_mode or 'python-python').strip().lower()
    if normalized == 'python-python':
        return 'python', 'python'
    if normalized == 'swift-server-python-client':
        return 'swift', 'python'
    if normalized == 'python-server-swift-client':
        return 'python', 'swift'
    if normalized == 'python-server-linux-native-client':
        return 'python', 'linux-native'
    raise ValueError(f'Unsupported bridge runtime mode: {runtime_mode!r}')


def _service_specs_from_args(args: List[str], option: str) -> List[Dict[str, Any]]:
    specs: List[Dict[str, Any]] = []
    i = 0
    while i < len(args):
        current = str(args[i])
        if current != option:
            i += 1
            continue
        i += 1
        while i < len(args) and not str(args[i]).startswith('--'):
            normalized = _normalize_service_arg_item(str(args[i]))
            loaded = json.loads(normalized)
            if isinstance(loaded, dict):
                specs.append(loaded)
            elif isinstance(loaded, list):
                specs.extend(entry for entry in loaded if isinstance(entry, dict))
            else:
                raise RuntimeError(f'Unsupported service spec for {option}: {args[i]!r}')
            i += 1
    return specs


def _runtime_config_from_bridge_args(
    args: List[str],
    *,
    log_dir: Path,
    case_name: str,
    side: str,
    admin_port: int,
) -> Dict[str, Any]:
    materialized_args = materialize_args(args, log_dir, case_name, side)
    runtime_config: Dict[str, Any] = {
        'admin_web': True,
        'admin_web_bind': _admin_host_for_port(admin_port),
        'admin_web_port': int(admin_port),
    }
    value_options: Dict[str, Tuple[str, Callable[[str], Any]]] = {
        '--overlay-transport': ('overlay_transport', str),
        '--udp-bind': ('udp_bind', str),
        '--udp-peer': ('udp_peer', str),
        '--udp-peer-port': ('udp_peer_port', int),
        '--udp-own-port': ('udp_own_port', int),
        '--tcp-bind': ('tcp_bind', str),
        '--tcp-peer': ('tcp_peer', str),
        '--tcp-peer-port': ('tcp_peer_port', int),
        '--tcp-own-port': ('tcp_own_port', int),
        '--ws-bind': ('ws_bind', str),
        '--ws-peer': ('ws_peer', str),
        '--ws-peer-port': ('ws_peer_port', int),
        '--ws-own-port': ('ws_own_port', int),
        '--ws-max-size': ('ws_max_size', int),
            '--ws-reconnect-grace': ('ws_reconnect_grace', float),
        '--quic-bind': ('quic_bind', str),
        '--quic-peer': ('quic_peer', str),
        '--quic-peer-port': ('quic_peer_port', int),
        '--quic-own-port': ('quic_own_port', int),
        '--quic-cert': ('quic_cert', str),
        '--quic-key': ('quic_key', str),
        '--peer-resolve-family': ('peer_resolve_family', str),
        '--client-restart-if-disconnected': ('client_restart_if_disconnected', float),
        '--secure-link-receive-idle-timeout-ms': ('secure_link_receive_idle_timeout_ms', int),
        '--overlay-reconnect-retry-delay-ms': ('overlay_reconnect_retry_delay_ms', int),
        '--secure-link-mode': ('secure_link_mode', str),
        '--secure-link-psk': ('secure_link_psk', str),
            '--secure-link-rekey-after-frames': ('secure_link_rekey_after_frames', int),
            '--secure-link-rekey-after-seconds': ('secure_link_rekey_after_seconds', float),
        '--compress-layer-algo': ('compress_layer_algo', str),
        '--compress-layer-level': ('compress_layer_level', int),
        '--compress-layer-min-bytes': ('compress_layer_min_bytes', int),
        '--compress-layer-types': ('compress_layer_types', str),
        '--log-file': ('log_file', str),
    }
    flag_options = {
        '--admin-web': ('admin_web', True),
        '--quic-insecure': ('quic_insecure', True),
        '--secure-link': ('secure_link', True),
        '--compress-layer': ('compress_layer', True),
        '--no-compress-layer': ('compress_layer', False),
    }
    ignored_options = {
        '--config',
        '--admin-web-bind',
        '--admin-web-port',
        '--log',
        '--log-channel-mux',
        '--log-udp-session',
        '--log-tcp-session',
        '--log-compress-layer',
        '--log-secure-link',
        '--log-overlay-layer',
        '--log-overlay-transport',
        '--log-websocket-overlay',
    }
    i = 0
    while i < len(materialized_args):
        option = str(materialized_args[i])
        if option in ('--own-servers', '--remote-servers'):
            i += 1
            while i < len(materialized_args) and not str(materialized_args[i]).startswith('--'):
                i += 1
            continue
        if option in flag_options:
            key, value = flag_options[option]
            runtime_config[key] = value
            i += 1
            continue
        if option in ignored_options:
            i += 2
            continue
        if option in value_options:
            if i + 1 >= len(materialized_args):
                raise RuntimeError(f'Missing value for runtime option {option}')
            key, caster = value_options[option]
            runtime_config[key] = caster(str(materialized_args[i + 1]))
            i += 2
            continue
        if option.startswith('--'):
            raise RuntimeError(f'Unsupported mixed-runtime bridge option: {option}')
        i += 1
    runtime_config['own_servers'] = _service_specs_from_args(materialized_args, '--own-servers')
    runtime_config['remote_servers'] = _service_specs_from_args(materialized_args, '--remote-servers')
    if 'overlay_transport' not in runtime_config:
        runtime_config['overlay_transport'] = 'myudp'
    return runtime_config


def _swift_bridge_command(
    args: List[str],
    *,
    log_dir: Path,
    case_name: str,
    side: str,
    admin_port: int,
) -> List[str]:
    binary_path = _swift_runner_binary(log_dir)
    runtime_config = _runtime_config_from_bridge_args(
        args,
        log_dir=log_dir,
        case_name=case_name,
        side=side,
        admin_port=admin_port,
    )
    runtime_config_path = log_dir / f'{case_name}_{side}_swift_runtime.json'
    runtime_config_path.write_text(json.dumps(runtime_config, sort_keys=True), encoding='utf-8')
    return [
        str(binary_path),
        '--runtime-config',
        str(runtime_config_path),
        '--status-port',
        str(admin_port),
        '--hold-sec',
        '180',
    ]


def _linux_native_runtime_config(
    args: List[str],
    *,
    log_dir: Path,
    case_name: str,
    side: str,
    admin_port: int,
) -> Dict[str, Any]:
    """Translate the overlay harness CLI subset into the Linux product config.

    The Linux executable deliberately consumes the persisted, grouped config
    shape used by its users.  Keep this adapter in the test harness so the
    Python CLI/runtime remains entirely untouched.
    """
    flat = _runtime_config_from_bridge_args(
        args,
        log_dir=log_dir,
        case_name=case_name,
        side=side,
        admin_port=admin_port,
    )
    transport = str(flat['overlay_transport']).strip().lower()
    session_name = {
        'myudp': 'udp_session',
        'tcp': 'tcp_session',
        'ws': 'ws_session',
        'quic': 'quic_session',
    }.get(transport)
    if session_name is None:
        raise RuntimeError(f'Unsupported Linux-native overlay transport: {transport!r}')
    session_prefix = 'udp' if transport == 'myudp' else transport
    session_keys = (
        f'{session_prefix}_bind',
        f'{session_prefix}_peer',
        f'{session_prefix}_peer_port',
        f'{session_prefix}_own_port',
    )
    session = {key: flat[key] for key in session_keys if key in flat}
    for key in ('ws_path', 'ws_payload_mode', 'ws_max_size', 'ws_tls', 'ws_proxy_mode', 'quic_alpn', 'quic_insecure'):
        if key in flat:
            session[key] = flat[key]
    secure = {
        key: flat[key]
        for key in ('secure_link_mode', 'secure_link_psk')
        if key in flat
    }
    if not secure:
        secure['secure_link_mode'] = 'off'
    runtime_config: Dict[str, Any] = {
        'admin_web': {
            'admin_web': True,
            'admin_web_bind': _admin_host_for_port(admin_port),
            'admin_web_port': int(admin_port),
        },
        'runner': {
            'overlay_transport': transport,
            # This CLI mode intentionally puts the native executable in the
            # client role. Linux myUDP listener admission requires PSK auth,
            # whereas the original cleartext smoke case is a Python listener.
            'listener_mode': False,
        },
        session_name: session,
        'secure_link': secure,
        'own_servers': flat['own_servers'],
        'remote_servers': flat['remote_servers'],
        'tun_execution': {'tun_execution_mode': 'inline'},
    }
    if os.environ.get('OBSTACLEBRIDGE_NATIVE_DEBUG_LOGGING') == '1':
        # Keep native debug diagnostics out of normal CI workloads.  When an
        # operator explicitly enables them, retain the redacted records beside
        # the other child-process logs so a failed mixed-runtime case is
        # diagnosable from its uploaded artifact.
        runtime_config['debug_logging'] = {
            'debug_enabled': True,
            'log_file': str(log_dir / f'{case_name}_{side}_linux_native_debug.log'),
        }
    if 'secure_link_receive_idle_timeout_ms' in flat:
        runtime_config['secure_link_receive_idle_timeout_ms'] = flat['secure_link_receive_idle_timeout_ms']
    for key in ('compress_layer', 'compress_layer_algo', 'compress_layer_level', 'compress_layer_min_bytes', 'compress_layer_types'):
        if key in flat:
            runtime_config[key] = flat[key]
    return runtime_config


def _linux_native_bridge_command(
    args: List[str],
    *,
    log_dir: Path,
    case_name: str,
    side: str,
    admin_port: int,
) -> List[str]:
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux-native overlay runtime mode requires Linux')
    binary_path = _linux_swift_runner_binary()
    runtime_config = _linux_native_runtime_config(
        args,
        log_dir=log_dir,
        case_name=case_name,
        side=side,
        admin_port=admin_port,
    )
    runtime_config_path = log_dir / f'{case_name}_{side}_linux_native_runtime.json'
    runtime_config_path.write_text(json.dumps(runtime_config, sort_keys=True), encoding='utf-8')
    return [
        str(binary_path),
        '--runtime-config', str(runtime_config_path),
        '--run',
        '--admin-port', str(admin_port),
        '--hold-sec', '180',
    ]


def build_bridge_command(
    runtime: str,
    *,
    case_name: str,
    side: str,
    bridge_args: List[str],
    log_dir: Path,
    admin_port: int,
) -> List[str]:
    normalized_runtime = str(runtime).strip().lower()
    if normalized_runtime == 'python':
        return [sys.executable, str(BRIDGE)] + materialize_args(bridge_args, log_dir, case_name, side)
    if normalized_runtime == 'swift':
        return _swift_bridge_command(
            bridge_args,
            log_dir=log_dir,
            case_name=case_name,
            side=side,
            admin_port=admin_port,
        )
    if normalized_runtime == 'linux-native':
        return _linux_native_bridge_command(
            bridge_args,
            log_dir=log_dir,
            case_name=case_name,
            side=side,
            admin_port=admin_port,
        )
    raise RuntimeError(f'Unsupported bridge runtime {runtime!r}')


def start_proc(name: str, cmd: List[str], log_dir: Path, env_extra: Optional[Dict[str, str]] = None, admin_port: Optional[int] = None) -> Proc:
    normalized_cmd = _normalize_service_specs_cli_args([str(part) for part in cmd])
    log_path = log_dir / f'{name}.log'
    fp = open(log_path, 'wb')
    kwargs = {
        'stdin': subprocess.PIPE,
        'stdout': fp,
        'stderr': subprocess.STDOUT,
        'cwd': str(ROOT),
        'env': merge_env(env_extra or {}),
    }
    if os.name != 'nt':
        kwargs['start_new_session'] = True
    p = subprocess.Popen(normalized_cmd, **kwargs)
    return Proc(
        name=name,
        popen=p,
        log_path=log_path,
        admin_port=admin_port,
        cmd=list(normalized_cmd),
        env_extra=dict(env_extra or {}),
    )


def bridge_entrypoint(*, with_failure_injection: bool = False) -> List[str]:
    py = sys.executable
    if with_failure_injection:
        return [py, '-m', 'obstacle_bridge.bridge_FI']
    return [py, str(BRIDGE)]

RESTART_EXIT_CODES = {75, 77}


def _is_restart_exit_code(rc: Optional[int]) -> bool:
    return rc is not None and int(rc) in RESTART_EXIT_CODES

def proc_exited_for_restart(proc: Proc) -> bool:
    rc = proc.popen.poll()
    return _is_restart_exit_code(rc)


def restart_proc(proc: Proc, log_dir: Path) -> Proc:
    
    if not proc.cmd:
        raise RuntimeError(f'{proc.name} cannot be restarted: missing cmd')
    rc = proc.popen.poll()
    log.info(f'[PROC] self-restart detected for {proc.name} rc={rc}; relaunching')
    cmd = list(proc.cmd)
    admin_port = proc.admin_port
    if admin_port:
        admin_port = alloc_admin_port({int(admin_port)}, host_pair=_admin_loopback_hosts(admin_port))
        cmd = _replace_last_arg(cmd, '--admin-web-port', str(admin_port))
    return start_proc(
        proc.name,
        cmd,
        log_dir,
        env_extra=proc.env_extra,
        admin_port=admin_port,
    )

def stop_proc(proc: Proc) -> None:
    
    log.info(f'[PROC] stopping {proc.name} pid={proc.popen.pid}')

    if proc.popen.poll() is not None:
        return

    # First choice: graceful admin shutdown
    if proc.admin_port:
        try:
            code, body = post_json(f'http://127.0.0.1:{proc.admin_port}/api/shutdown', timeout=2.0)
            log.info(f'[PROC] admin shutdown on {proc.admin_port}: code={code} body={body!r}')
        except Exception as e:
            log.info(f'[PROC] admin shutdown failed on {proc.admin_port}: {e!r}')

    deadline = time.time() + 8.0
    while time.time() < deadline:
        if proc.popen.poll() is not None:
            return
        time.sleep(0.1)

    # Fallback only if graceful shutdown failed
    try:
        if os.name == 'nt':
            proc.popen.terminate()
        else:
            os.killpg(proc.popen.pid, signal.SIGTERM)
    except Exception:
        try:
            proc.popen.terminate()
        except Exception:
            pass

    deadline = time.time() + 5.0
    while time.time() < deadline:
        if proc.popen.poll() is not None:
            return
        time.sleep(0.1)

    try:
        if os.name == 'nt':
            proc.popen.kill()
        else:
            os.killpg(proc.popen.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.popen.kill()
        except Exception:
            pass


def assert_running(proc: Proc) -> None:
    
    rc = proc.popen.poll()
    if rc is None:
        return
    
    log.info(f'[RUN]{proc.name} exited with rc={rc}\n')
    if _is_restart_exit_code(rc):
        raise RuntimeError(f'{proc.name} exited for self-restart rc={rc}')
    tail = proc.log_path.read_text(errors='replace')[-4000:] if proc.log_path.exists() else ''
    raise RuntimeError(f'{proc.name} exited early with rc={rc}\n--- {proc.log_path.name} ---\n{tail}')

def ensure_proc_up(proc: Proc, log_dir: Path, admin_timeout: float = 10.0) -> Proc:
    
    rc = proc.popen.poll()
    if rc is None:
        return proc

    log.info(f'[RUN]{proc.name} exited with rc={rc}\n')
    if not _is_restart_exit_code(rc):
        tail = proc.log_path.read_text(errors='replace')[-4000:] if proc.log_path.exists() else ''
        raise RuntimeError(f'{proc.name} exited early with rc={rc}\n--- {proc.log_path.name} ---\n{tail}')

    new_proc = restart_proc(proc, log_dir)
    time.sleep(0.5)
    rc2 = new_proc.popen.poll()
    if rc2 is not None:
        tail = new_proc.log_path.read_text(errors='replace')[-4000:] if new_proc.log_path.exists() else ''
        raise RuntimeError(f'{new_proc.name} exited immediately after self-restart with rc={rc2}\n--- {new_proc.log_path.name} ---\n{tail}')

    if new_proc.admin_port:
        wait_admin_up(new_proc.admin_port, timeout=admin_timeout)

    return new_proc

def wait_tcp_listen(host: str, port: int, timeout: float = 5.0) -> None:
    candidates = [host]
    if str(host).startswith('::ffff:127.124.'):
        candidates.append('::1')
    end = time.time() + timeout
    last_exc = None
    while time.time() < end:
        for candidate in candidates:
            family = socket.AF_INET6 if ':' in candidate else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                s.connect((candidate, port))
                s.close()
                return
            except Exception as e:
                last_exc = e
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        time.sleep(0.1)
    raise RuntimeError(f'TCP port {host}:{port} not ready: {last_exc}')


def probe_udp(host: str, port: int, bind_host: Optional[str], payload: bytes, timeout: float = 1.0) -> bytes:
    candidates = [host]
    if str(host).startswith('::ffff:127.124.'):
        candidates.append('::1')
    last_exc = None
    for candidate in candidates:
        family = socket.AF_INET6 if ':' in candidate else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            try:
                if bind_host is not None:
                    s.bind((bind_host, 0))
                s.settimeout(timeout)
                s.sendto(payload, (candidate, port))
                data, _ = s.recvfrom(65535)
                return data
            except Exception as e:
                last_exc = e
    raise last_exc or RuntimeError(f'UDP probe failed for {host}:{port}')


def probe_tcp(
    host: str,
    port: int,
    bind_host: Optional[str],
    payload: bytes,
    timeout: float = 1.0,
    before_close: Optional[Callable[[], None]] = None,
) -> bytes:
    candidates = [host]
    if str(host).startswith('::ffff:127.124.'):
        candidates.append('::1')
    last_exc = None
    for candidate in candidates:
        family = socket.AF_INET6 if ':' in candidate else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as s:
            try:
                if bind_host is not None:
                    s.bind((bind_host, 0))
                s.settimeout(timeout)
                s.connect((candidate, port))
                s.sendall(payload)
                data = s.recv(4096)
                if before_close is not None:
                    before_close()
                return data
            except Exception as e:
                last_exc = e
    raise last_exc or RuntimeError(f'TCP probe failed for {host}:{port}')


def _row_source_port(row: dict) -> Optional[int]:
    source = row.get('source')
    if isinstance(source, (list, tuple)) and len(source) >= 2:
        try:
            return int(source[1])
        except Exception:
            return None
    return None


def _matching_connection_rows(
    doc: dict,
    protocol: str,
    *,
    local_port: Optional[int] = None,
    state: Optional[str] = None,
    source_port: Optional[int] = None,
) -> list[dict]:
    rows = []
    for row in doc.get(protocol, []) or []:
        if local_port is not None and int(row.get('local_port') or -1) != int(local_port):
            continue
        if state is not None and str(row.get('state') or '').strip().lower() != str(state).strip().lower():
            continue
        if source_port is not None and _row_source_port(row) != int(source_port):
            continue
        rows.append(row)
    return rows


def wait_probe(
    case: Case,
    payload: bytes = PAYLOAD_IN,
    expected: Optional[bytes] = None,
    timeout: float = 8.0,
    before_tcp_close: Optional[Callable[[], None]] = None,
) -> None:
    if expected is None:
        expected = response_payload(payload)
    end = time.time() + timeout
    last_exc = None
    while time.time() < end:
        try:
            if case.probe_proto == 'udp':
                data = probe_udp(case.probe_host, case.probe_port, case.probe_bind, payload, timeout=1.0)
            else:
                data = probe_tcp(
                    case.probe_host,
                    case.probe_port,
                    case.probe_bind,
                    payload,
                    timeout=1.0,
                    before_close=before_tcp_close,
                )
            if data == expected:
                return
            last_exc = RuntimeError(f'unexpected response: {data!r}')
        except Exception as e:
            last_exc = e
            time.sleep(0.25)
    raise RuntimeError(f'Probe failed for {case.name}: {last_exc}')


def _wait_jsonl_events(path: Path, predicate: Callable[[List[Dict[str, str]]], bool], *, timeout: float = 12.0) -> List[Dict[str, str]]:
    end = time.time() + timeout
    last_rows: List[Dict[str, str]] = []
    while time.time() < end:
        if path.exists():
            rows: List[Dict[str, str]] = []
            for raw in path.read_text(encoding='utf-8', errors='replace').splitlines():
                line = str(raw).strip()
                if not line:
                    continue
                with contextlib.suppress(Exception):
                    parsed = json.loads(line)
                    if isinstance(parsed, dict):
                        rows.append({str(k): '' if v is None else str(v) for k, v in parsed.items()})
            last_rows = rows
            if predicate(rows):
                return rows
        time.sleep(0.1)
    raise RuntimeError(f'event predicate not satisfied for {path.name}; rows={last_rows!r}')


def expect_probe_failure(case: Case, payload: bytes, timeout: float = 5.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if case.probe_proto == 'udp':
                probe_udp(case.probe_host, case.probe_port, case.probe_bind, payload, timeout=0.75)
            else:
                probe_tcp(case.probe_host, case.probe_port, case.probe_bind, payload, timeout=0.75)
        except Exception:
            return
        time.sleep(0.25)
    raise RuntimeError(f'Probe unexpectedly still succeeds for {case.name}')


def materialize_args(args: List[str], log_dir: Path, case_name: str, side: str) -> List[str]:
    out: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == '--log-file' and i + 1 < len(args):
            filename = args[i + 1]
            out.extend([a, str(log_dir / f'{case_name}_{side}_{Path(filename).name}')])
            i += 2
            continue
        out.append(a)
        i += 1
    return out


def _arg_value(args: List[str], name: str, default: str) -> str:
    if name in args:
        idx = args.index(name)
        if idx + 1 < len(args):
            return str(args[idx + 1])
    return default


def _listener_overlay_port(case: Case, transport: str) -> int:
    listen_opt = {'myudp': '--udp-own-port', 'tcp': '--tcp-own-port', 'quic': '--quic-own-port', 'ws': '--ws-own-port'}[transport]
    base_default = {'myudp': 4433, 'tcp': 8081, 'quic': 443, 'ws': 8080}[transport]
    return int(_arg_value(case.bridge_server_args, listen_opt, str(base_default)))


def _listener_overlay_bind_host(case: Case, transport: str) -> str:
    bind_opt = {'myudp': '--udp-bind', 'tcp': '--tcp-bind', 'quic': '--quic-bind', 'ws': '--ws-bind'}[transport]
    default = '0.0.0.0'
    return _arg_value(case.bridge_server_args, bind_opt, default)


def _connect_host_for_bind(bind_host: str, case_key: int) -> str:
    ipv4_host, ipv6_host = _loopback_hosts_for_case(case_key)
    host = str(bind_host or '').strip()
    if host in ('', '0.0.0.0'):
        return ipv4_host
    if host == '::':
        return ipv6_host
    rewritten = _rewrite_loopback_literal(host, ipv4_host=ipv4_host, ipv6_host=ipv6_host)
    return str(rewritten or host)


def _admin_loopback_hosts(admin_port: int) -> Tuple[str, str]:
    return ADMIN_PORT_LOOPBACKS.get(int(admin_port), ('127.0.0.1', '::1'))


def _admin_host_for_port(admin_port: int) -> str:
    return _admin_loopback_hosts(admin_port)[0]


def _admin_http_url(admin_port: int, path: str) -> str:
    return f'http://{_admin_host_for_port(admin_port)}:{admin_port}{path}'


def _rewrite_registered_admin_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(str(url))
    except Exception:
        return str(url)
    host = parsed.hostname
    port = parsed.port
    if host not in ('127.0.0.1', '::1') or port is None:
        return str(url)
    if int(port) not in ADMIN_PORT_LOOPBACKS:
        return str(url)
    target_host = _admin_host_for_port(port) if host == '127.0.0.1' else _admin_loopback_hosts(port)[1]
    netloc = f'[{target_host}]:{port}' if ':' in target_host else f'{target_host}:{port}'
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def alloc_admin_ports(case_index: int, base: int = ADMIN_PORT_BASE) -> Tuple[int, int]:
    server = alloc_admin_port(case_index=case_index, base=base)
    client = alloc_admin_port(case_index=case_index + 1, exclude={server}, base=base)
    return server, client


def alloc_admin_port(
    exclude: Optional[Set[int]] = None,
    *,
    case_index: int = 0,
    base: int = ADMIN_PORT_BASE,
    host_pair: Optional[Tuple[str, str]] = None,
) -> int:
    blocked = set(exclude or ())
    worker_index = _xdist_worker_index()
    worker_count = _xdist_worker_count()
    base_i = max(int(base), SERVICE_PORT_CEILING)
    upper_bound = 65535
    if base_i < SECURE_LINK_ADMIN_BASE:
        upper_bound = min(upper_bound, SECURE_LINK_ADMIN_BASE)
    available = upper_bound - base_i
    if available <= worker_count:
        raise RuntimeError(f'admin port allocation window too small: base={base_i} workers={worker_count}')
    per_worker_budget = max(8, available // worker_count)
    start = base_i + (worker_index * per_worker_budget)
    stop = min(upper_bound, start + per_worker_budget)
    span = max(1, stop - start)
    first = start + (int(case_index) % span)
    candidates = list(range(first, stop)) + list(range(start, first))
    admin_host, admin_ipv6_host = host_pair or (_loopback_ipv4_host(case_index), _loopback_ipv6_mapped_host(case_index))
    for port in candidates:
        if port in blocked:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((admin_host, port))
            except OSError:
                continue
        ADMIN_PORT_LOOPBACKS[int(port)] = (admin_host, admin_ipv6_host)
        return port
    raise RuntimeError('failed to allocate a free admin web port')


def admin_args(port: int) -> List[str]:
    return ['--admin-web', '--admin-web-bind', _admin_host_for_port(port), '--admin-web-port', str(port)]


def build_commands(
    case: Case,
    log_dir: Path,
    case_index: int,
    enable_admin: bool = False,
    runtime_mode: str = 'python-python',
) -> List[tuple[str, List[str], Dict[str, str], Optional[int]]]:
    server_admin, client_admin = alloc_admin_ports(case_index)
    server_runtime, client_runtime = _bridge_runtime_sides(runtime_mode)
    missing_cfg = str(log_dir / f'{case.name}_missing.cfg')
    server_env = dict(case.server_env)
    client_env = dict(case.client_env)
    # The worker-isolated 127/8 endpoint is a local service target. Keep a
    # host HTTP proxy from being mistaken for it; proxy-specific tests replace
    # these variables explicitly after command construction.
    local_host = _loopback_ipv4_host(case_index)
    for env in (server_env, client_env):
        env['NO_PROXY'] = _append_csv_token(env.get('NO_PROXY', ''), local_host)
        env['no_proxy'] = _append_csv_token(env.get('no_proxy', ''), local_host)
    server_args = list(case.bridge_server_args)
    client_args = list(case.bridge_client_args)
    if server_runtime == 'python' and client_runtime == 'python':
        server_cmd = [sys.executable, str(BRIDGE)] + materialize_args(server_args, log_dir, case.name, 'bridge_server')
        client_cmd = [sys.executable, str(BRIDGE)] + materialize_args(client_args, log_dir, case.name, 'bridge_client')
        server_cmd, client_cmd, server_env, client_env = _with_hostaliases(
            case,
            log_dir,
            case_index,
            server_cmd,
            client_cmd,
            server_env,
            client_env,
        )
        server_args = server_cmd[2:]
        client_args = client_cmd[2:]
    # Force startup values from the test case and avoid loading a local ObstacleBridge.cfg.
    server_args += ['--config', missing_cfg, '--admin-web-port', '0']
    client_args += ['--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '10']
    if enable_admin:
        server_args += admin_args(server_admin)
        client_args += admin_args(client_admin)
    server_cmd = build_bridge_command(
        server_runtime,
        case_name=case.name,
        side='bridge_server',
        bridge_args=server_args,
        log_dir=log_dir,
        admin_port=server_admin,
    )
    client_cmd = build_bridge_command(
        client_runtime,
        case_name=case.name,
        side='bridge_client',
        bridge_args=client_args,
        log_dir=log_dir,
        admin_port=client_admin,
    )
    return [
        ('bridge_server', server_cmd, server_env, server_admin if enable_admin else None),
        ('bridge_client', client_cmd, client_env, client_admin if enable_admin else None),
    ]


def post_json(url: str, timeout: float = 2.0) -> tuple[int, dict]:
    url = _rewrite_registered_admin_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=b'{}',
        method='POST',
        headers={
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'Connection': 'close',
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        code = getattr(resp, 'status', 200)
        body = json.loads(resp.read().decode('utf-8', 'replace'))
        return code, body


def make_json_opener(with_cookies: bool = False) -> urllib.request.OpenerDirector:
    handlers: list = [urllib.request.ProxyHandler({})]
    if with_cookies:
        handlers.append(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    return urllib.request.build_opener(*handlers)


def request_json(
    url: str,
    *,
    method: str = 'GET',
    payload: Optional[dict] = None,
    timeout: float = 1.5,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> tuple[int, dict]:
    url = _rewrite_registered_admin_url(url)
    headers = {
        'Accept': 'application/json',
        'Connection': 'close',
    }
    req_data = None
    if payload is not None:
        req_data = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=req_data, method=method, headers=headers)
    op = opener or make_json_opener(with_cookies=False)
    try:
        with op.open(req, timeout=timeout) as resp:
            code = getattr(resp, 'status', 200)
            body = json.loads(resp.read().decode('utf-8', 'replace'))
            return code, body
    except urllib.error.HTTPError as e:
        raw = e.read().decode('utf-8', 'replace')
        body = json.loads(raw) if raw else {}
        return e.code, body


def fetch_json(url: str, timeout: float = 1.5) -> tuple[int, dict]:
    url = _rewrite_registered_admin_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        headers={
            'Accept': 'application/json',
            'Connection': 'close',
        },
    )
    with opener.open(req, timeout=timeout) as resp:
        code = getattr(resp, 'status', 200)
        body = json.loads(resp.read().decode('utf-8', 'replace'))
        return code, body


def fetch_json_auth(url: str, *, timeout: float = 1.5, opener: Optional[urllib.request.OpenerDirector] = None) -> tuple[int, dict]:
    return request_json(url, timeout=timeout, opener=opener)


def fetch_http_bytes(
    url: str,
    *,
    timeout: float = 1.5,
    headers: Optional[Dict[str, str]] = None,
) -> tuple[int, Dict[str, str], bytes]:
    url = _rewrite_registered_admin_url(url)
    req_headers = {
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Connection': 'keep-alive',
    }
    req_headers.update(headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=req_headers)
    with opener.open(req, timeout=timeout) as resp:
        code = getattr(resp, 'status', 200)
        body = resp.read()
        response_headers = {str(key).strip().lower(): str(value).strip() for key, value in resp.headers.items()}
        return code, response_headers, body


def fetch_http_text(
    url: str,
    *,
    timeout: float = 1.5,
    headers: Optional[Dict[str, str]] = None,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> tuple[int, Dict[str, str], str]:
    url = _rewrite_registered_admin_url(url)
    req_headers = {
        'Accept': 'text/html,application/javascript,text/javascript,text/css,*/*;q=0.8',
        'Connection': 'close',
    }
    req_headers.update(headers or {})
    req = urllib.request.Request(url, headers=req_headers)
    op = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with op.open(req, timeout=timeout) as resp:
        code = getattr(resp, 'status', 200)
        body = resp.read().decode('utf-8', 'replace')
        response_headers = {str(key).strip().lower(): str(value).strip() for key, value in resp.headers.items()}
        return code, response_headers, body


def _read_http_response_from_socket(sock: socket.socket, *, timeout: float = 1.5) -> tuple[int, Dict[str, str], bytes]:
    sock.settimeout(timeout)
    raw = bytearray()
    while b'\r\n\r\n' not in raw:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError(f'connection closed before HTTP headers completed: {bytes(raw)!r}')
        raw.extend(chunk)

    header_block, body = raw.split(b'\r\n\r\n', 1)
    lines = header_block.decode('iso-8859-1', 'replace').split('\r\n')
    if not lines:
        raise RuntimeError('missing HTTP status line')
    status_parts = lines[0].split()
    if len(status_parts) < 2:
        raise RuntimeError(f'invalid HTTP status line: {lines[0]!r}')
    status_code = int(status_parts[1])
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line or ':' not in line:
            continue
        key, value = line.split(':', 1)
        headers[key.strip().lower()] = value.strip()

    content_length = int(headers.get('content-length', '0') or '0')
    while len(body) < content_length:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError(
                f'connection closed before HTTP body completed: expected={content_length} got={len(body)}'
            )
        body += chunk
    return status_code, headers, bytes(body[:content_length])


def fetch_http_keepalive_sequence(
    host: str,
    port: int,
    *,
    path: str = '/',
    attempts: int = 2,
    timeout: float = 1.5,
) -> list[tuple[int, Dict[str, str], bytes]]:
    responses: list[tuple[int, Dict[str, str], bytes]] = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        for _ in range(max(1, int(attempts))):
            request = (
                f'GET {path} HTTP/1.1\r\n'
                f'Host: {host}:{port}\r\n'
                'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n'
                'Connection: keep-alive\r\n'
                '\r\n'
            ).encode('ascii')
            sock.sendall(request)
            responses.append(_read_http_response_from_socket(sock, timeout=timeout))
    return responses


def assert_static_http_root_serves_repeatedly(url: str, *, attempts: int = 6, timeout: float = 1.5) -> bytes:
    last_body = b''
    for _ in range(max(1, int(attempts))):
        code, headers, body = fetch_http_bytes(url, timeout=timeout)
        assert code == 200
        assert headers.get('content-type', '').startswith('text/html')
        assert b'Hello! Welcome!' in body
        last_body = body
    return last_body


def get_health(admin_port: int) -> dict:
    urls = [
        _admin_http_url(admin_port, '/api/health'),
        _admin_http_url(admin_port, '/healthz'),
        _admin_http_url(admin_port, '/api/status'),
    ]
    last_exc: Optional[Exception] = None
    for url in urls:
        try:
            _code, body = fetch_json(url, timeout=1.5)
            if isinstance(body, dict) and 'ok' not in body:
                body = {'ok': True, **body}
            return body
        except Exception as exc:
            last_exc = exc
    if last_exc is not None:
        raise last_exc
    raise RuntimeError(f'No admin health endpoint responded on port {admin_port}')


def try_get_status(admin_port: int) -> Optional[dict]:
    try:
        _code, body = fetch_json(_admin_http_url(admin_port, '/api/status'), timeout=1.5)
        return body
    except urllib.error.HTTPError as e:
        if e.code == 503:
            return None
        raise


def get_status(admin_port: int) -> dict:
    doc = try_get_status(admin_port)
    if doc is None:
        raise RuntimeError(f'/api/status on port {admin_port} returned 503')
    return doc

def wait_admin_up(admin_port: int, timeout: float = 10.0) -> dict:
    
    end = time.time() + timeout
    last_exc = None
    log.info(f'[HARNESS] wait_admin_up using port {admin_port}')
    while time.time() < end:
        try:
            body = get_health(admin_port)
            log.info(f'[HARNESS] health ok on {admin_port}: {body!r}')
            if body.get('ok') is True:
                return body
        except Exception as e:
            last_exc = e
            log.info(f'[HARNESS] health poll failed on {admin_port}: {e!r}')
        time.sleep(0.25)
    raise RuntimeError(f'Admin endpoint not ready on port {admin_port}: {last_exc}')


def wait_admin_auth_up(admin_port: int, timeout: float = 10.0) -> dict:
    end = time.time() + timeout
    last_exc = None
    url = _admin_http_url(admin_port, '/api/auth/state')
    log.info(f'[HARNESS] wait_admin_auth_up using {url}')
    while time.time() < end:
        try:
            code, body = request_json(url, timeout=1.5)
            if code == 200 and body.get('ok') is True:
                log.info(f'[HARNESS] auth state ok on {admin_port}: {body!r}')
                return body
            last_exc = RuntimeError(f'unexpected auth state response code={code} body={body!r}')
        except Exception as e:
            last_exc = e
            log.info(f'[HARNESS] auth state poll failed on {admin_port}: {e!r}')
        time.sleep(0.25)
    raise RuntimeError(f'Admin auth endpoint not ready on port {admin_port}: {last_exc}')


def wait_status_connected_auth(
    admin_port: int,
    *,
    opener: urllib.request.OpenerDirector,
    timeout: float = 20.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last = None
    while time.time() < end:
        code, body = fetch_json_auth(
            _admin_http_url(admin_port, '/api/status'),
            timeout=1.5,
            opener=opener,
        )
        if code == 200:
            last = body
            if status_state(body) == 'CONNECTED':
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} CONNECTED reached via authenticated admin session')
                return body
        time.sleep(0.25)
    raise RuntimeError(f'Authenticated /api/status did not reach CONNECTED on port {admin_port}; last={last!r}')


def admin_authenticate(
    admin_port: int,
    username: str,
    password: str,
    *,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> tuple[int, dict, urllib.request.OpenerDirector]:
    op = opener or make_json_opener(with_cookies=True)
    code, challenge = request_json(
        _admin_http_url(admin_port, '/api/auth/challenge'),
        timeout=1.5,
        opener=op,
    )
    if code != 200:
        raise RuntimeError(f'challenge failed code={code} body={challenge!r}')
    if not challenge.get('auth_required', False):
        return code, challenge, op
    seed = str(challenge.get('seed') or '')
    challenge_id = str(challenge.get('challenge_id') or '')
    proof = hashlib.sha256(f'{seed}:{username}:{password}'.encode('utf-8')).hexdigest()
    login_code, login_doc = request_json(
        _admin_http_url(admin_port, '/api/auth/login'),
        method='POST',
        payload={'challenge_id': challenge_id, 'proof': proof},
        timeout=1.5,
        opener=op,
    )
    return login_code, login_doc, op


def config_change_proof(seed: str, username: str, password: str, updates_digest: str) -> str:
    return hashlib.sha256(f'{seed}:{username}:{password}:{updates_digest}'.encode('utf-8')).hexdigest()


def proc_config_path(proc: Proc) -> Path:
    cmd = list(proc.cmd or [])
    for idx, item in enumerate(cmd):
        if item == '--config' and idx + 1 < len(cmd):
            return Path(cmd[idx + 1])
    raise RuntimeError(f'process command does not include --config: {cmd!r}')


async def _admin_ws_collect_messages(
    admin_port: int,
    *,
    opener: Optional[urllib.request.OpenerDirector] = None,
    subscribe: Optional[list[str]] = None,
    want_types: Optional[set[str]] = None,
    timeout: float = 5.0,
) -> list[dict]:
    import websockets

    headers = {}
    if opener is not None:
        cookiejar = None
        for handler in getattr(opener, "handlers", []):
            if isinstance(handler, urllib.request.HTTPCookieProcessor):
                cookiejar = getattr(handler, "cookiejar", None)
                break
        if cookiejar is not None:
            cookies = []
            for cookie in cookiejar:
                cookies.append(f"{cookie.name}={cookie.value}")
            if cookies:
                headers["Cookie"] = "; ".join(cookies)

    connect_sig = inspect.signature(websockets.connect)
    connect_kwargs = {}
    header_key = "additional_headers" if "additional_headers" in connect_sig.parameters else "extra_headers"
    if headers:
        connect_kwargs[header_key] = headers

    url = _rewrite_registered_admin_url(f'ws://127.0.0.1:{admin_port}/api/live')
    seen: list[dict] = []
    targets = set(want_types or set())
    async with websockets.connect(url, **connect_kwargs) as ws:
        if subscribe:
            await ws.send(json.dumps({"subscribe": subscribe, "request": subscribe}))
        end = time.time() + timeout
        while time.time() < end:
            raw = await asyncio.wait_for(ws.recv(), timeout=max(0.1, end - time.time()))
            msg = json.loads(raw)
            seen.append(msg)
            if targets and targets.issubset({str(item.get("type") or "") for item in seen}):
                return seen
    return seen


def _conn_rows_with_traffic(doc: dict) -> list[dict]:
    rows = []
    for key in ('udp', 'tcp'):
        for row in doc.get(key, []) or []:
            stats = row.get('stats') or {}
            if (
                int(stats.get('rx_msgs', 0)) > 0
                and int(stats.get('tx_msgs', 0)) > 0
                and int(stats.get('rx_bytes', 0)) > 0
                and int(stats.get('tx_bytes', 0)) > 0
            ):
                rows.append(row)
    return rows


def _connections_totals(doc: dict) -> tuple[int, int]:
    rx_total = 0
    tx_total = 0
    for key in ('udp', 'tcp', 'tun'):
        for row in doc.get(key, []) or []:
            stats = row.get('stats') or {}
            rx_total += int(stats.get('rx_bytes', 0) or 0)
            tx_total += int(stats.get('tx_bytes', 0) or 0)
    return rx_total, tx_total


def _peer_traffic_totals(doc: dict) -> tuple[int, int]:
    rx_total = 0
    tx_total = 0
    for row in doc.get('peers', []) or []:
        if str(row.get('state', '')).strip().lower() == 'listening':
            continue
        traffic = row.get('traffic') or {}
        rx_total += int(traffic.get('rx_bytes', 0) or 0)
        tx_total += int(traffic.get('tx_bytes', 0) or 0)
    return rx_total, tx_total


def _tcp_connections_totals(doc: dict) -> tuple[int, int]:
    rx_total = 0
    tx_total = 0
    for row in doc.get('tcp', []) or []:
        stats = row.get('stats') or {}
        rx_total += int(stats.get('rx_bytes', 0) or 0)
        tx_total += int(stats.get('tx_bytes', 0) or 0)
    return rx_total, tx_total


def _connected_tcp_rows(doc: dict) -> list[dict]:
    rows: list[dict] = []
    for row in doc.get('tcp', []) or []:
        if str(row.get('state', '')).strip().lower() == 'connected':
            rows.append(row)
    return rows


def wait_connected_tcp_rows_across_admins(
    admin_ports: dict[str, int],
    expected_count: int,
    *,
    timeout: float = 8.0,
    label: str = '',
) -> dict[str, dict]:
    end = time.time() + timeout
    last_docs: dict[str, dict] = {}
    last_count = 0
    while time.time() < end:
        total_count = 0
        docs: dict[str, dict] = {}
        for name, admin_port in admin_ports.items():
            _code, conn_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/connections', timeout=1.5)
            docs[str(name)] = conn_doc
            total_count += len(_connected_tcp_rows(conn_doc))
        last_docs = docs
        last_count = total_count
        if total_count >= int(expected_count):
            return docs
        time.sleep(0.1)
    who = f' {label}' if label else ''
    raise RuntimeError(
        f'/api/connections{who} did not expose {expected_count} active TCP rows across admins; '
        f'last_count={last_count}; last_docs={last_docs!r}'
    )


def wait_tcp_connections_exact_transferred_bytes(
    admin_port: int,
    expected_bytes: int,
    timeout: float = 3.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_conn = None
    while time.time() < end:
        _code, conn_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/connections', timeout=1.5)
        last_conn = conn_doc
        tcp_rx, tcp_tx = _tcp_connections_totals(conn_doc)
        if tcp_rx == expected_bytes and tcp_tx == expected_bytes:
            who = f' {label}' if label else ''
            log.info(
                '[METRICS]%s port=%s exact /api/connections TCP bytes rx=%s tx=%s',
                who,
                admin_port,
                tcp_rx,
                tcp_tx,
            )
            return conn_doc
        time.sleep(0.1)
    raise RuntimeError(
        f'Exact TCP /api/connections byte counters not reached on port {admin_port}; '
        f'expected={expected_bytes}; last_connections={last_conn!r}'
    )


def wait_exact_transferred_bytes(
    admin_port: int,
    expected_bytes: int,
    timeout: float = 8.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_conn = None
    last_peers = None
    while time.time() < end:
        _code, conn_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/connections', timeout=1.5)
        last_conn = conn_doc
        conn_rx, conn_tx = _connections_totals(conn_doc)
        if conn_rx >= expected_bytes and conn_tx >= expected_bytes:
            who = f' {label}' if label else ''
            log.info(
                '[METRICS]%s port=%s /api/connections bytes reached rx=%s tx=%s',
                who,
                admin_port,
                conn_rx,
                conn_tx,
            )
            return conn_doc

        # TCP probes can disconnect too quickly for /api/connections polling to
        # observe a live row. Validate byte totals via peer-scoped counters.
        _peers_code, peers_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_peers = peers_doc
        peer_rx, peer_tx = _peer_traffic_totals(peers_doc)
        if peer_rx >= expected_bytes and peer_tx >= expected_bytes:
            who = f' {label}' if label else ''
            log.info(
                '[METRICS]%s port=%s peer bytes reached rx=%s tx=%s',
                who,
                admin_port,
                peer_rx,
                peer_tx,
            )
            return conn_doc
        time.sleep(0.25)
    raise RuntimeError(
        f'Exact byte counters not reached on port {admin_port}; expected={expected_bytes}; '
        f'last_connections={last_conn!r}; last_peers={last_peers!r}'
    )


def wait_connections_metrics_updated(admin_port: int, timeout: float = 8.0, label: str = '') -> dict:
    end = time.time() + timeout
    last_doc = None
    last_peers = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/connections', timeout=1.5)
        last_doc = doc
        rows = _conn_rows_with_traffic(doc)
        if rows:
            who = f' {label}' if label else ''
            log.info(f'[METRICS]{who} port={admin_port} traffic rows={len(rows)}')
            return doc

        # TCP probes can be very short-lived, so a connection may complete and tear
        # down before /api/connections polling observes a live row. In that case,
        # accept peer-scoped counters from /api/peers as proof of traffic.
        _peers_code, peers_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_peers = peers_doc
        peer_rx, peer_tx = _peer_traffic_totals(peers_doc)
        if peer_rx > 0 and peer_tx > 0:
            who = f' {label}' if label else ''
            log.info(
                '[METRICS]%s port=%s peer traffic rx=%s tx=%s',
                who,
                admin_port,
                peer_rx,
                peer_tx,
            )
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/connections metrics not updated on port {admin_port}; '
        f'last_connections={last_doc!r}; last_peers={last_peers!r}'
    )


def wait_connection_rows(
    admin_port: int,
    protocol: str,
    *,
    local_port: Optional[int] = None,
    state: Optional[str] = None,
    source_port: Optional[int] = None,
    minimum_count: int = 1,
    timeout: float = 8.0,
    label: str = '',
) -> list[dict]:
    end = time.time() + timeout
    last_doc = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/connections', timeout=1.5)
        last_doc = doc
        rows = _matching_connection_rows(
            doc,
            protocol,
            local_port=local_port,
            state=state,
            source_port=source_port,
        )
        if len(rows) >= minimum_count:
            who = f' {label}' if label else ''
            log.info(f'[CONN]{who} port={admin_port} protocol={protocol} matched_rows={len(rows)}')
            return rows
        time.sleep(0.1)
    raise RuntimeError(
        f'/api/connections did not expose {minimum_count} matching {protocol} rows on port {admin_port}; '
        f'local_port={local_port} state={state} source_port={source_port} last={last_doc!r}'
    )


def wait_connection_rows_gone(
    admin_port: int,
    protocol: str,
    *,
    local_port: Optional[int] = None,
    state: Optional[str] = None,
    source_port: Optional[int] = None,
    timeout: float = 8.0,
    label: str = '',
) -> None:
    end = time.time() + timeout
    last_doc = None
    last_exc = None
    while time.time() < end:
        try:
            _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/connections', timeout=1.5)
        except Exception as e:
            last_exc = e
            who = f' {label}' if label else ''
            log.info(f'[CONN]{who} port={admin_port} protocol={protocol} query failed while waiting for rows gone: {e!r}')
            return
        last_doc = doc
        rows = _matching_connection_rows(
            doc,
            protocol,
            local_port=local_port,
            state=state,
            source_port=source_port,
        )
        if not rows:
            who = f' {label}' if label else ''
            log.info(f'[CONN]{who} port={admin_port} protocol={protocol} rows gone')
            return
        time.sleep(0.1)
    raise RuntimeError(
        f'/api/connections kept matching {protocol} rows on port {admin_port}; '
        f'local_port={local_port} state={state} source_port={source_port} last={last_doc!r} last_exc={last_exc!r}'
    )


def wait_peers_count(admin_port: int, minimum_count: int, timeout: float = 12.0, label: str = '') -> dict:
    end = time.time() + timeout
    last_doc = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        rows = list(doc.get('peers') or [])
        if len(rows) >= minimum_count:
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} count={len(rows)}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(f'/api/peers did not reach {minimum_count} rows on port {admin_port}; last={last_doc!r}')


def wait_listener_peer_rows_zeroed(admin_port: int, timeout: float = 12.0, label: str = '') -> dict:
    end = time.time() + timeout
    last_doc = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        rows = list(doc.get('peers') or [])
        listening_rows = [row for row in rows if str(row.get('state', '')).strip().lower() == 'listening']
        if not listening_rows:
            time.sleep(0.25)
            continue

        valid = True
        for row in listening_rows:
            if row.get('connected'):
                valid = False
                break
            rtt = row.get('rtt_est_ms')
            if rtt not in (None, '', 'n/a', 'N/A'):
                valid = False
                break
            open_connections = row.get('open_connections') or {}
            traffic = row.get('traffic') or {}
            myudp = row.get('myudp') or {}
            if int(open_connections.get('udp', -1) or 0) != 0:
                valid = False
                break
            if int(open_connections.get('tcp', -1) or 0) != 0:
                valid = False
                break
            if int(traffic.get('rx_bytes', -1) or 0) != 0:
                valid = False
                break
            if int(traffic.get('tx_bytes', -1) or 0) != 0:
                valid = False
                break
            if int(row.get('decode_errors', -1) or 0) != 0:
                valid = False
                break
            if int(row.get('inflight', -1) or 0) != 0:
                valid = False
                break
            if int(myudp.get('buffered_frames', -1) or 0) != 0:
                valid = False
                break
            if int(myudp.get('confirmed_total', -1) or 0) != 0:
                valid = False
                break
            if int(myudp.get('first_pass', -1) or 0) != 0:
                valid = False
                break
            if int(myudp.get('repeated_once', -1) or 0) != 0:
                valid = False
                break
            if int(myudp.get('repeated_multiple', -1) or 0) != 0:
                valid = False
                break
        if valid:
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} listening_rows_zeroed={len(listening_rows)}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers listening rows were not fully zeroed on port {admin_port}; last={last_doc!r}'
    )


def wait_http_proxy_connects(proxy: HttpConnectProxy, minimum_count: int = 1, timeout: float = 8.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if proxy.connect_count >= minimum_count:
            return
        time.sleep(0.1)
    raise RuntimeError(
        f'HTTP proxy did not observe {minimum_count} CONNECT request(s); '
        f'observed={proxy.connect_count} requests={proxy.connect_requests!r}'
    )


def wait_peer_endpoint_visible(admin_port: int, timeout: float = 12.0, label: str = '', transport: str = 'myudp') -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        rows = list(doc.get('peers') or [])
        for row in rows:
            if str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            peer = peer_endpoint_text(row.get('peer') or row)
            if peer and peer.lower() != 'n/a':
                who = f' {label}' if label else ''
                log.info(f'[PEERS]{who} port={admin_port} transport={normalized_transport} peer={peer}')
                return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose a non-empty peer endpoint for transport={normalized_transport} '
        f'on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_row_visible(
    admin_port: int,
    *,
    transport: str,
    peer: Optional[str] = None,
    state: Optional[str] = None,
    timeout: float = 12.0,
    label: str = '',
) -> tuple[dict, dict]:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    expected_peer = str(peer or '').strip()
    expected_state = str(state or '').strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if expected_peer and peer_endpoint_text(row.get('peer')) != expected_peer:
                continue
            if expected_state and str(row.get('state', '')).strip().lower() != expected_state:
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} matched_row={row!r}')
            return doc, row
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose a matching peer row for transport={normalized_transport} '
        f'peer={expected_peer or "*"} state={expected_state or "*"} on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_row_decode_errors_at_least(
    admin_port: int,
    *,
    transport: str,
    peer: Optional[str] = None,
    state: Optional[str] = None,
    minimum_decode_errors: int = 1,
    timeout: float = 12.0,
    label: str = '',
) -> tuple[dict, dict]:
    end = time.time() + timeout
    last_doc = None
    last_row = None
    normalized_transport = str(transport or '').strip().lower()
    expected_peer = str(peer or '').strip()
    expected_state = str(state or '').strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if expected_peer and peer_endpoint_text(row.get('peer')) != expected_peer:
                continue
            if expected_state and str(row.get('state', '')).strip().lower() != expected_state:
                continue
            last_row = row
            if int(row.get('decode_errors') or 0) < minimum_decode_errors:
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} matched_row_with_decode_errors={row!r}')
            return doc, row
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose a matching peer row with decode_errors>={minimum_decode_errors} '
        f'for transport={normalized_transport} peer={expected_peer or "*"} '
        f'state={expected_state or "*"} on port {admin_port}; '
        f'last_row={last_row!r} last={last_doc!r}'
    )


def wait_peer_row_absent(
    admin_port: int,
    *,
    transport: str,
    peer: Optional[str] = None,
    state: Optional[str] = None,
    timeout: float = 25.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_doc = None
    last_match = None
    normalized_transport = str(transport or '').strip().lower()
    expected_peer = str(peer or '').strip()
    expected_state = str(state or '').strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        matched = None
        for row in list(doc.get('peers') or []):
            if str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if expected_peer and peer_endpoint_text(row.get('peer')) != expected_peer:
                continue
            if expected_state and str(row.get('state', '')).strip().lower() != expected_state:
                continue
            matched = row
            break
        if matched is None:
            who = f' {label}' if label else ''
            log.info(
                f'[PEERS]{who} port={admin_port} matched_row_absent transport={normalized_transport} '
                f'peer={expected_peer or "*"} state={expected_state or "*"}'
            )
            return doc
        last_match = matched
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers kept a stale matching peer row for transport={normalized_transport} '
        f'peer={expected_peer or "*"} state={expected_state or "*"} on port {admin_port}; '
        f'last_match={last_match!r} last={last_doc!r}'
    )


def wait_distinct_peer_endpoints(
    admin_port: int,
    *,
    transport: str,
    minimum_count: int = 2,
    timeout: float = 12.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        peers = set()
        for row in list(doc.get('peers') or []):
            if str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            peer = peer_endpoint_text(row.get('peer'))
            if peer and peer.lower() != 'n/a':
                peers.add(peer)
        if len(peers) >= minimum_count:
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} transport={normalized_transport} distinct_peers={sorted(peers)!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose {minimum_count} distinct peer endpoints for transport={normalized_transport} '
        f'on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_secure_link_state(
    admin_port: int,
    *,
    expected_state: str,
    timeout: float = 12.0,
    label: str = '',
    transport: Optional[str] = None,
    failure_reason: Optional[str] = None,
    failure_code: Optional[int] = None,
    failure_detail_substr: Optional[str] = None,
    authenticated: Optional[bool] = None,
) -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    expected_state_norm = str(expected_state or '').strip().lower()
    expected_reason = None if failure_reason is None else str(failure_reason).strip().lower()
    while time.time() < end:
        try:
            _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        except (OSError, urllib.error.URLError) as exc:
            last_doc = {"error": str(exc)}
            time.sleep(0.25)
            continue
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            secure_link = row.get('secure_link') or {}
            if str(secure_link.get('state', '')).strip().lower() != expected_state_norm:
                continue
            if expected_reason is not None and str(secure_link.get('failure_reason', '')).strip().lower() != expected_reason:
                continue
            if failure_code is not None and int(secure_link.get('failure_code') or 0) != int(failure_code):
                continue
            if failure_detail_substr is not None and failure_detail_substr not in str(secure_link.get('failure_detail') or ''):
                continue
            if authenticated is not None and bool(secure_link.get('authenticated')) != bool(authenticated):
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} secure_link_state={secure_link!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose secure_link state={expected_state_norm} on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_secure_link_state_auth(
    admin_port: int,
    *,
    opener: urllib.request.OpenerDirector,
    expected_state: str,
    timeout: float = 12.0,
    label: str = '',
    transport: Optional[str] = None,
    failure_reason: Optional[str] = None,
    failure_code: Optional[int] = None,
    failure_detail_substr: Optional[str] = None,
    authenticated: Optional[bool] = None,
) -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    expected_state_norm = str(expected_state or '').strip().lower()
    expected_reason = None if failure_reason is None else str(failure_reason).strip().lower()
    while time.time() < end:
        try:
            code, doc = fetch_json_auth(
                f'http://127.0.0.1:{admin_port}/api/peers',
                timeout=1.5,
                opener=opener,
            )
        except (OSError, urllib.error.URLError) as exc:
            last_doc = {"error": str(exc)}
            time.sleep(0.25)
            continue
        if code != 200:
            time.sleep(0.25)
            continue
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            secure_link = row.get('secure_link') or {}
            if str(secure_link.get('state', '')).strip().lower() != expected_state_norm:
                continue
            if expected_reason is not None and str(secure_link.get('failure_reason', '')).strip().lower() != expected_reason:
                continue
            if failure_code is not None and int(secure_link.get('failure_code') or 0) != int(failure_code):
                continue
            if failure_detail_substr is not None and failure_detail_substr not in str(secure_link.get('failure_detail') or ''):
                continue
            if authenticated is not None and bool(secure_link.get('authenticated')) != bool(authenticated):
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} secure_link_state_auth={secure_link!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'Authenticated /api/peers did not expose secure_link state={expected_state_norm} '
        f'on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_myudp_transmit_stats(
    admin_port: int,
    *,
    minimum_count: int = 1,
    timeout: float = 12.0,
    label: str = '',
    transport: str = 'myudp',
    minimum_confirmed_total: int = 1,
) -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    minimum_confirmed = max(1, int(minimum_confirmed_total))
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        qualified_rows = 0
        for row in list(doc.get('peers') or []):
            if str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            myudp = row.get('myudp') or {}
            confirmed_total = int(myudp.get('confirmed_total') or 0)
            attempts_total = (
                int(myudp.get('first_pass') or 0)
                + int(myudp.get('repeated_once') or 0)
                + int(myudp.get('repeated_multiple') or 0)
            )
            if confirmed_total >= minimum_confirmed and attempts_total >= minimum_confirmed:
                qualified_rows += 1
        if qualified_rows >= int(minimum_count):
            who = f' {label}' if label else ''
            log.info(
                f'[PEERS]{who} port={admin_port} transport={normalized_transport} '
                f'myudp_transmit_stats_rows={qualified_rows}'
            )
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose myudp transmit stats for transport={normalized_transport} '
        f'on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_compress_layer_stats(
    admin_port: int,
    *,
    timeout: float = 12.0,
    label: str = '',
    transport: Optional[str] = None,
    enabled: Optional[bool] = None,
    minimum_applied_total: Optional[int] = None,
) -> dict:
    end = time.time() + timeout
    last_doc = None
    last_status_doc = None
    normalized_transport = str(transport or '').strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            comp = row.get('compress_layer') or {}
            if enabled is not None and bool(comp.get('enabled')) != bool(enabled):
                continue
            if minimum_applied_total is not None and int(comp.get('compress_applied_total') or 0) < int(minimum_applied_total):
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} compress_layer={comp!r}')
            return doc
        _status_code, status_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1.5)
        last_status_doc = status_doc
        comp = status_doc.get('compress_layer') or {}
        if normalized_transport and str(comp.get('transport', '')).strip().lower() not in ('', normalized_transport):
            time.sleep(0.25)
            continue
        if enabled is not None and bool(comp.get('enabled')) != bool(enabled):
            time.sleep(0.25)
            continue
        if minimum_applied_total is not None and int(comp.get('compress_applied_total') or 0) < int(minimum_applied_total):
            time.sleep(0.25)
            continue
        if comp:
            who = f' {label}' if label else ''
            log.info(f'[STATUS]{who} port={admin_port} compress_layer={comp!r}')
            return status_doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers or /api/status did not expose matching compress_layer stats on port {admin_port}; '
        f'last_peers={last_doc!r} last_status={last_status_doc!r}'
    )


def wait_peer_secure_link_session_change(
    admin_port: int,
    *,
    previous_session_id: int,
    timeout: float = 12.0,
    label: str = '',
    transport: Optional[str] = None,
    expected_state: Optional[str] = None,
    authenticated: Optional[bool] = None,
    failure_free: bool = False,
) -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    expected_state_norm = None if expected_state is None else str(expected_state).strip().lower()
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            secure_link = row.get('secure_link') or {}
            session_id = int(secure_link.get('session_id') or 0)
            if session_id <= 0 or session_id == int(previous_session_id):
                continue
            if expected_state_norm is not None and str(secure_link.get('state', '')).strip().lower() != expected_state_norm:
                continue
            if authenticated is not None and bool(secure_link.get('authenticated')) != bool(authenticated):
                continue
            if failure_free and (secure_link.get('failure_code') or secure_link.get('failure_reason')):
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} secure_link_session_changed={secure_link!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose the requested secure_link session change from {previous_session_id} on port {admin_port}; last={last_doc!r}'
    )


def wait_peer_secure_link_rekeys_completed(
    admin_port: int,
    *,
    minimum_count: int,
    timeout: float = 12.0,
    label: str = '',
    transport: Optional[str] = None,
    authenticated: Optional[bool] = None,
) -> dict:
    end = time.time() + timeout
    last_doc = None
    normalized_transport = str(transport or '').strip().lower()
    minimum_rekeys = max(1, int(minimum_count))
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        for row in list(doc.get('peers') or []):
            if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
                continue
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            secure_link = row.get('secure_link') or {}
            if authenticated is not None and bool(secure_link.get('authenticated')) != bool(authenticated):
                continue
            if int(secure_link.get('rekeys_completed_total') or 0) < minimum_rekeys:
                continue
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} secure_link_rekeys_completed={secure_link!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose secure_link rekeys_completed_total>={minimum_rekeys} '
        f'on port {admin_port}; last={last_doc!r}'
    )


def first_active_secure_link_row(doc: dict, *, transport: Optional[str] = None) -> dict:
    normalized_transport = str(transport or '').strip().lower()
    for row in list(doc.get('peers') or []):
        if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
            continue
        if str(row.get('state', '')).strip().lower() == 'listening':
            continue
        return row
    raise RuntimeError(f'Could not determine active secure-link peer row from peers doc: {doc!r}')


def first_active_peer_row(doc: dict, *, transport: Optional[str] = None) -> dict:
    normalized_transport = str(transport or '').strip().lower()
    for row in list(doc.get('peers') or []):
        if normalized_transport and str(row.get('transport', '')).strip().lower() != normalized_transport:
            continue
        if str(row.get('state', '')).strip().lower() == 'listening':
            continue
        if bool(row.get('connected')):
            return row
    raise RuntimeError(f'Could not determine active peer row from peers doc: {doc!r}')


def wait_status_secure_link_state(
    admin_port: int,
    *,
    expected_state: str,
    timeout: float = 12.0,
    label: str = '',
    failure_reason: Optional[str] = None,
    failure_code: Optional[int] = None,
    failure_detail_substr: Optional[str] = None,
    authenticated: Optional[bool] = None,
) -> dict:
    return wait_peer_secure_link_state(
        admin_port,
        expected_state=expected_state,
        timeout=timeout,
        label=label,
        failure_reason=failure_reason,
        failure_code=failure_code,
        failure_detail_substr=failure_detail_substr,
        authenticated=authenticated,
    )


def wait_status_secure_link_authenticated_peers(
    admin_port: int,
    *,
    minimum_count: int,
    timeout: float = 12.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_doc = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        authenticated_count = 0
        for row in list(doc.get('peers') or []):
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            secure_link = row.get('secure_link') or {}
            if bool(secure_link.get('authenticated')):
                authenticated_count += 1
        if authenticated_count >= int(minimum_count):
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} secure_link_authenticated_peers={authenticated_count!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose secure_link authenticated peers>={minimum_count} on port {admin_port}; last={last_doc!r}'
    )


def wait_status_secure_link_consecutive_failures(
    admin_port: int,
    *,
    minimum_count: int,
    timeout: float = 12.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_doc = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/peers', timeout=1.5)
        last_doc = doc
        max_failures = 0
        for row in list(doc.get('peers') or []):
            if str(row.get('state', '')).strip().lower() == 'listening':
                continue
            secure_link = row.get('secure_link') or {}
            max_failures = max(max_failures, int(secure_link.get('consecutive_failures') or 0))
        if max_failures >= int(minimum_count):
            who = f' {label}' if label else ''
            log.info(f'[PEERS]{who} port={admin_port} secure_link_consecutive_failures={max_failures!r}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/peers did not expose secure_link consecutive_failures>={minimum_count} on port {admin_port}; last={last_doc!r}'
    )


def _status_transport_runtime(doc: Optional[dict]) -> dict:
    if not isinstance(doc, dict):
        return {}
    runtime = doc.get('transport_runtime') or {}
    if not isinstance(runtime, dict):
        return {}
    kind = str(runtime.get('kind') or '').strip().lower()
    # The portable Admin schema uses ``websocket`` as the WebSocket runtime
    # object name while its transport discriminator remains ``ws``.  Resolve
    # that deliberate public alias before falling back to the raw envelope.
    key = 'websocket' if kind in {'ws', 'websocket'} else kind
    if key and isinstance(runtime.get(key), dict):
        return runtime.get(key) or {}
    return {}


def status_state(doc: dict) -> str:
    state = str(doc.get('peer_state', '')).strip().upper()
    if state:
        return state
    transport_runtime = _status_transport_runtime(doc)
    if bool(transport_runtime.get('overlay_connected')):
        return 'CONNECTED'
    # The foreground Linux-native status schema reports the active state at
    # the document root instead of under Python's transport_runtime object.
    # Accept that public product schema so a mixed-runtime E2E case waits for
    # both sides rather than timing out after they have connected.
    native_state = str(doc.get('transport_state') or '').strip().upper()
    if native_state:
        return native_state
    native_peer = doc.get('peer') or {}
    if isinstance(native_peer, dict):
        native_peer_state = str(native_peer.get('state') or '').strip().upper()
        if native_peer_state:
            return native_peer_state
    runtime_status = str((doc.get('bootstrap_state') or {}).get('status') or '').strip().upper()
    if runtime_status:
        return runtime_status
    return ''

def phase(msg: str) -> None:
    
    log.info(f'[PHASE] {msg}')

def fmt_state_doc(doc: Optional[dict]) -> str:
    if doc is None:
        return 'STATUS_503'
    state = status_state(doc) or 'UNKNOWN'
    overlay = doc.get('overlay') or {}
    transport_runtime = _status_transport_runtime(doc)
    peer = overlay.get('peer') or transport_runtime.get('overlay_peer_host')
    bind = overlay.get('bind')
    if bind is None and transport_runtime:
        bind_host = transport_runtime.get('overlay_bind_host')
        bind_port = transport_runtime.get('overlay_bind_port')
        if bind_host is not None and bind_port is not None:
            bind = f'{bind_host}:{bind_port}'
    transport = doc.get('transport') or transport_runtime
    rtt = transport.get('rtt_est_ms')
    txdly = transport.get('transmit_delay_est_ms')
    if isinstance(rtt, (int, float)) and isinstance(txdly, (int, float)):
        return f'{state} peer={peer} bind={bind} rtt_est_ms={rtt:.1f} tx_delay_est_ms={txdly:.1f}'
    if isinstance(rtt, (int, float)):
        return f'{state} peer={peer} bind={bind} rtt_est_ms={rtt:.1f}'
    return f'{state} peer={peer} bind={bind}'


def wait_status_transport_metric_at_least(
    admin_port: int,
    *,
    metric: str,
    minimum_value: float,
    timeout: float = 12.0,
    label: str = '',
) -> dict:
    end = time.time() + timeout
    last_doc = None
    while time.time() < end:
        _code, doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1.5)
        last_doc = doc
        transport = doc.get('transport') or _status_transport_runtime(doc)
        value = transport.get(metric)
        if isinstance(value, (int, float)) and float(value) >= float(minimum_value):
            who = f' {label}' if label else ''
            log.info(f'[STATUS]{who} port={admin_port} transport.{metric}={float(value):.3f}')
            return doc
        time.sleep(0.25)
    raise RuntimeError(
        f'/api/status did not expose transport.{metric}>={minimum_value} on port {admin_port}; last={last_doc!r}'
    )


def wait_status_connected(admin_port: int, timeout: float = 30.0, label: str = '') -> dict:
    
    end = time.time() + timeout
    last = None
    last_rendered = None

    while time.time() < end:
        try:
            last = try_get_status(admin_port)
            rendered = fmt_state_doc(last)
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} {rendered}')
                last_rendered = rendered
            if last is not None and status_state(last) == 'CONNECTED':
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} CONNECTED reached')
                return last
        except Exception as e:
            rendered = f'QUERY_FAILED {e!r}'
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} {rendered}')
                last_rendered = rendered
        time.sleep(0.5)

    raise RuntimeError(f'Port {admin_port} did not reach CONNECTED; last={last!r}')

def wait_status_connected_proc(proc: Proc, log_dir: Path, timeout: float = 30.0, label: str = '') -> Proc:
    
    end = time.time() + timeout
    last = None
    last_rendered = None

    while time.time() < end:
        proc = ensure_proc_up(proc, log_dir)

        try:
            last = try_get_status(proc.admin_port or 0)
            rendered = fmt_state_doc(last)
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={proc.admin_port} {rendered}')
                last_rendered = rendered
            if last is not None and status_state(last) == 'CONNECTED':
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={proc.admin_port} CONNECTED reached')
                return proc
        except Exception as e:
            rendered = f'QUERY_FAILED {e!r}'
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={proc.admin_port} {rendered}')
                last_rendered = rendered
        time.sleep(0.5)

    raise RuntimeError(f'Proc {proc.name} did not reach CONNECTED; last={last!r}')


def wait_status_not_connected(admin_port: int, timeout: float = 30.0, label: str = '') -> dict:
    
    end = time.time() + timeout
    last = None
    last_rendered = None

    while time.time() < end:
        try:
            last = try_get_status(admin_port)
            rendered = fmt_state_doc(last)
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} {rendered}')
                last_rendered = rendered
            if last is None:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} NOT_CONNECTED reached via STATUS_503')
                return {"peer_state": "STATUS_503"}
            if status_state(last) != 'CONNECTED':
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} NOT_CONNECTED reached')
                return last
        except Exception as e:
            rendered = f'QUERY_FAILED {e!r}'
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} {rendered}')
                last_rendered = rendered
        time.sleep(0.5)

    raise RuntimeError(f'Port {admin_port} stayed CONNECTED for {timeout}s; last={last!r}')


def wait_status_failed(
    admin_port: int,
    *,
    timeout: float = 30.0,
    label: str = '',
    reason: Optional[str] = None,
) -> dict:
    end = time.time() + timeout
    last = None
    last_rendered = None

    while time.time() < end:
        try:
            last = try_get_status(admin_port)
            rendered = fmt_state_doc(last)
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} {rendered}')
                last_rendered = rendered
            if last is not None and status_state(last) == 'FAILED':
                if reason is None or str(last.get('connection_failure_reason') or '') == reason:
                    who = f' {label}' if label else ''
                    log.info(f'[STATUS]{who} port={admin_port} FAILED reached')
                    return last
        except Exception as e:
            rendered = f'QUERY_FAILED {e!r}'
            if rendered != last_rendered:
                who = f' {label}' if label else ''
                log.info(f'[STATUS]{who} port={admin_port} {rendered}')
                last_rendered = rendered
        time.sleep(0.5)

    raise RuntimeError(f'Port {admin_port} did not reach FAILED; last={last!r}')


def wait_any_status_failed(
    admin_ports: list[int],
    *,
    timeout: float = 30.0,
    reason: Optional[str] = None,
) -> tuple[int, dict]:
    end = time.time() + timeout
    last_by_port: dict[int, Optional[dict]] = {port: None for port in admin_ports}

    while time.time() < end:
        for port in admin_ports:
            try:
                doc = try_get_status(port)
            except Exception:
                doc = None
            last_by_port[port] = doc
            if doc is None or status_state(doc) != 'FAILED':
                continue
            if reason is None or str(doc.get('connection_failure_reason') or '') == reason:
                log.info(f'[STATUS] port={port} FAILED reached via any-port wait')
                return port, doc
        time.sleep(0.5)

    raise RuntimeError(f'Ports {admin_ports!r} did not reach FAILED; last={last_by_port!r}')


def wait_log_contains(log_path: Path, needle: str, timeout: float = 10.0) -> str:
    end = time.time() + timeout
    last = ''
    while time.time() < end:
        text = log_path.read_text(errors='replace') if log_path.exists() else ''
        if needle in text:
            return text
        last = text[-4000:]
        time.sleep(0.2)
    raise RuntimeError(f'Log {log_path.name} did not contain {needle!r}\n--- tail ---\n{last}')

def run_case(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
    runtime_mode: str = 'python-python',
) -> None:
    case = materialize_case_ports(case, case_index)
    procs: List[Proc] = []
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    try:
        bounce.start()
        server_runtime, client_runtime = _bridge_runtime_sides(runtime_mode)
        check_exact_bytes = case.name in EXACT_BYTES_CASES
        overlay_transport = str(_arg_value(case.bridge_server_args, '--overlay-transport', 'myudp')).strip().lower()
        for name, cmd, env, admin_port in build_commands(
            case,
            log_dir,
            case_index,
            enable_admin=check_exact_bytes,
            runtime_mode=runtime_mode,
        ):
            proc = start_proc(f'{case.name}_{name}', cmd, log_dir, env_extra=env, admin_port=admin_port)
            procs.append(proc)
            time.sleep(0.5)
            assert_running(proc)
            if len(procs) == 1 and overlay_transport in ('tcp', 'ws'):
                wait_tcp_listen(
                    _connect_host_for_bind(_listener_overlay_bind_host(case, overlay_transport), case_index),
                    _listener_overlay_port(case, overlay_transport),
                    timeout=10.0,
                )
            if check_exact_bytes:
                wait_admin_up(proc.admin_port or 0, timeout=10.0)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        for proc in procs:
            assert_running(proc)

        # The Python myUDP listener does not publish an accepted-peer row
        # before the first application datagram from the Linux native client.
        # The following probe supplies that datagram and the shared byte
        # counters assert its bidirectional transfer afterwards.
        if case.name.startswith('case01_') and 'linux-native' not in (server_runtime, client_runtime):
            for proc in procs:
                wait_peer_endpoint_visible(proc.admin_port or 0, timeout=10.0, label=proc.name, transport='myudp')

        if case.probe_proto == 'tcp':
            wait_tcp_listen(case.probe_host, case.probe_port, timeout=5.0)
        before_tcp_close = None
        if check_exact_bytes and case.probe_proto == 'tcp':
            expected_bytes = len(PAYLOAD_IN)
            admin_ports_with_name = [(proc.admin_port or 0, proc.name) for proc in procs]

            def _request_connections_before_close() -> None:
                for admin_port, proc_name in admin_ports_with_name:
                    if 'linux-native' in (server_runtime, client_runtime) and proc_name.endswith('bridge_client'):
                        wait_exact_transferred_bytes(
                            admin_port,
                            expected_bytes=expected_bytes,
                            timeout=3.0,
                            label=f'{proc_name} before-close',
                        )
                    else:
                        wait_tcp_connections_exact_transferred_bytes(
                            admin_port,
                            expected_bytes=expected_bytes,
                            timeout=3.0,
                            label=f'{proc_name} before-close',
                        )

            before_tcp_close = _request_connections_before_close
        probe_timeout = 12.0 if case.name == 'case09_overlay_ws_ipv6' else 8.0
        wait_probe(case, timeout=probe_timeout, before_tcp_close=before_tcp_close)
        if check_exact_bytes:
            expected_bytes = len(PAYLOAD_IN)
            for proc in procs:
                wait_exact_transferred_bytes(
                    proc.admin_port or 0,
                    expected_bytes=expected_bytes,
                    timeout=8.0,
                    label=proc.name,
                )
    finally:
        for proc in reversed(procs):            
            stop_proc(proc)
        bounce.stop()


def _myudp_delay_loss_base_port(case_index: int) -> int:
    cached = ALLOCATED_MYUDP_DELAY_LOSS_BASE_PORTS.get(int(case_index))
    if cached is not None:
        return cached
    loopback_v4 = _loopback_ipv4_host(case_index)
    for offset in _case_port_offset_candidates(case_index, highest_static_port=40013):
        base_port = 36000 + offset
        ports = [
            base_port,
            base_port + 1,
            base_port + 2,
            base_port + 10,
            base_port + 11,
            base_port + 12,
            base_port + 13,
        ]
        if all(_can_bind_local_endpoint('udp', loopback_v4, port) for port in ports):
            ALLOCATED_MYUDP_DELAY_LOSS_BASE_PORTS[int(case_index)] = base_port
            return base_port
    raise RuntimeError(f'no myudp delay/loss port block available: case_index={case_index}')


def _wait_udp_probe_result(host: str, port: int, payload: bytes, *, bind_host: str = '127.0.0.1', timeout: float = 20.0) -> bytes:
    end = time.time() + timeout
    last_exc = None
    expected = response_payload(payload)
    while time.time() < end:
        try:
            got = probe_udp(host, port, bind_host, payload, timeout=min(2.5, max(0.5, end - time.time())))
            if got == expected:
                return got
            last_exc = RuntimeError(f'unexpected UDP reply: {got!r} != {expected!r}')
        except Exception as e:
            last_exc = e
        time.sleep(0.2)
    raise RuntimeError(f'UDP probe to {host}:{port} failed for payload len={len(payload)}: {last_exc!r}')


def _wait_tcp_probe_result(host: str, port: int, payload: bytes, *, bind_host: str = '127.0.0.1', timeout: float = 20.0) -> bytes:
    end = time.time() + timeout
    expected = response_payload(payload)
    last_exc = None
    while time.time() < end:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind((bind_host, 0))
                sock.settimeout(min(2.5, max(0.5, end - time.time())))
                sock.connect((host, port))
                sock.sendall(payload)
                received = bytearray()
                while len(received) < len(expected):
                    chunk = sock.recv(len(expected) - len(received))
                    if not chunk:
                        break
                    received.extend(chunk)
                if bytes(received) == expected:
                    return bytes(received)
                last_exc = RuntimeError(f'unexpected TCP reply length={len(received)} expected={len(expected)}')
        except Exception as exc:
            last_exc = exc
        time.sleep(0.2)
    raise RuntimeError(f'TCP probe to {host}:{port} failed for payload len={len(payload)}: {last_exc!r}')


def run_case_myudp_delay_loss(
    loss_case: MyudpDelayLossCase,
    log_dir: Path,
    case_index: int,
    runtime_mode: str = 'python-python',
    secure_link_args: Optional[Sequence[str]] = None,
    arm_loss_after_connected: bool = False,
) -> None:
    base_port = _myudp_delay_loss_base_port(case_index)
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
    server_overlay_port = base_port
    proxy_listen_port = base_port + 1
    proxy_forward_port = base_port + 2
    client_probe_port = base_port + 10
    server_probe_port = base_port + 11
    server_target_port = base_port + 12
    client_target_port = base_port + 13
    server_admin, client_admin = alloc_admin_ports(case_index)

    bounce_server = BounceBackServer(
        name=f'{loss_case.name}_server_bounce',
        proto='tcp' if loss_case.tcp_application_stream else 'udp',
        bind_host=loopback_v4,
        port=server_target_port,
        log_path=log_dir / f'{loss_case.name}_server_bounce.log',
    )
    bounce_server.tcp_expected_request_bytes = (
        int(loss_case.tcp_expected_request_bytes or len(loss_case.payload))
        if loss_case.tcp_application_stream
        else 0
    )
    bounce_client = BounceBackServer(
        name=f'{loss_case.name}_client_bounce',
        proto='udp',
        bind_host=loopback_v4,
        port=client_target_port,
        log_path=log_dir / f'{loss_case.name}_client_bounce.log',
    )
    proxy = UdpDelayLossProxy(
        name=loss_case.name,
        listen_host=loopback_v4,
        listen_port=proxy_listen_port,
        upstream_host=loopback_v4,
        upstream_port=server_overlay_port,
        forward_bind_host=loopback_v4,
        forward_bind_port=proxy_forward_port,
        delay_ms=loss_case.delay_ms,
        log_path=log_dir / f'{loss_case.name}_proxy.log',
        capture_path=log_dir / f'{loss_case.name}_sanitized.pcap',
        drop_client_to_server_data=() if arm_loss_after_connected else loss_case.drop_client_to_server_data,
        drop_client_to_server_control=() if arm_loss_after_connected else loss_case.drop_client_to_server_control,
        drop_server_to_client_data=() if arm_loss_after_connected else loss_case.drop_server_to_client_data,
        drop_server_to_client_control=() if arm_loss_after_connected else loss_case.drop_server_to_client_control,
        duplicate_client_to_server_data=loss_case.duplicate_client_to_server_data,
        reorder_client_to_server_data=loss_case.reorder_client_to_server_data,
        drop_client_to_server_min_chunks=0 if arm_loss_after_connected else loss_case.drop_client_to_server_min_chunks,
    )

    missing_cfg = str(log_dir / f'{loss_case.name}_missing.cfg')
    server_args = [
        '--overlay-transport', 'myudp',
        '--udp-bind', loopback_v4, '--udp-own-port', str(server_overlay_port),
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{loss_case.name}_bridge_server.txt'),
        '--config', missing_cfg, '--admin-web-port', '0',
    ] + list(secure_link_args or []) + admin_args(server_admin)
    client_args = [
        '--overlay-transport', 'myudp',
        '--udp-peer', loopback_v4, '--udp-peer-port', str(proxy_listen_port),
        '--udp-bind', loopback_v4, '--udp-own-port', '0',
        '--own-servers', (
            f'tcp,{client_probe_port},{loopback_v4},tcp,{loopback_v4},{server_target_port}'
            if loss_case.tcp_application_stream
            else f'udp,{client_probe_port},{loopback_v4},udp,{loopback_v4},{server_target_port}'
        ),
        '--remote-servers', f'udp,{server_probe_port},{loopback_v4},udp,{loopback_v4},{client_target_port}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{loss_case.name}_bridge_client.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ] + (
        ['--secure-link-receive-idle-timeout-ms', str(loss_case.native_receive_idle_timeout_ms)]
        if loss_case.native_receive_idle_timeout_ms else []
    ) + list(secure_link_args or []) + admin_args(client_admin)
    server_runtime, client_runtime = _bridge_runtime_sides(runtime_mode)
    server_cmd = build_bridge_command(
        server_runtime,
        case_name=loss_case.name,
        side='bridge_server',
        bridge_args=server_args,
        log_dir=log_dir,
        admin_port=server_admin,
    )
    client_cmd = build_bridge_command(
        client_runtime,
        case_name=loss_case.name,
        side='bridge_client',
        bridge_args=client_args,
        log_dir=log_dir,
        admin_port=client_admin,
    )

    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None

    def assert_batch_observation() -> None:
        observations = proxy.observed_batches()
        direction_observations = [
            observation for observation in observations
            if observation['direction'] == loss_case.direction
        ]
        if loss_case.minimum_observed_batch_chunks:
            if not any(int(observation['chunks']) >= loss_case.minimum_observed_batch_chunks for observation in direction_observations):
                raise RuntimeError(
                    f'{loss_case.name} did not observe a DATA_BATCH with at least '
                    f'{loss_case.minimum_observed_batch_chunks} chunks: {direction_observations!r}'
                )
        if loss_case.require_dropped_multi_chunk_batch:
            if not any(bool(observation['dropped']) and int(observation['chunks']) >= 2 for observation in direction_observations):
                raise RuntimeError(
                    f'{loss_case.name} did not drop a multi-chunk DATA_BATCH: {direction_observations!r}'
                )
    try:
        phase('1. Start bidirectional UDP bounce services and delay/loss proxy')
        bounce_server.start()
        bounce_client.start()
        proxy.start()

        phase('2. Start myudp bridge server and client through proxy')
        local_bypass_env = {'NO_PROXY': loopback_v4, 'no_proxy': loopback_v4}
        server_proc = start_proc(
            f'{loss_case.name}_bridge_server', server_cmd, log_dir,
            env_extra=local_bypass_env, admin_port=server_admin,
        )
        client_proc = start_proc(
            f'{loss_case.name}_bridge_client', client_cmd, log_dir,
            env_extra=local_bypass_env, admin_port=client_admin,
        )
        wait_admin_up(server_admin, timeout=10.0)
        wait_admin_up(client_admin, timeout=10.0)

        phase('3. Wait for both peers to become CONNECTED')
        server_proc, client_proc = wait_both_connected(server_proc, client_proc, log_dir, timeout=30.0)
        # The native foreground projection is validated by its dedicated
        # status-schema tests.  Start the window-pressure workload as soon as
        # both transport states are connected so its result is about bounded
        # queue draining, rather than an intentionally idle preamble.
        if runtime_mode != 'python-server-linux-native-client':
            wait_peer_endpoint_visible(server_admin, timeout=12.0, label='server', transport='myudp')
            wait_peer_endpoint_visible(client_admin, timeout=12.0, label='client', transport='myudp')

        if arm_loss_after_connected:
            proxy.arm_drop_rules(
                client_to_server_data=loss_case.drop_client_to_server_data,
                client_to_server_control=loss_case.drop_client_to_server_control,
                server_to_client_data=loss_case.drop_server_to_client_data,
                server_to_client_control=loss_case.drop_server_to_client_control,
                client_to_server_min_chunks=loss_case.drop_client_to_server_min_chunks,
            )

        if loss_case.name == 'tc0_idle_connectivity':
            time.sleep(1.5)
            return

        if loss_case.tcp_application_stream:
            # A TCP connect/close readiness probe creates a real ChannelMux
            # channel.  In the native myUDP window-pressure case that extra
            # channel races the workload's first five channels and makes the
            # test measure probe teardown rather than bounded data draining.
            # The native Admin snapshot exposes the owner-confirmed listener
            # row, so use it to prove the bind without introducing traffic.
            if runtime_mode == 'python-server-linux-native-client':
                wait_connection_rows(
                    client_admin,
                    'tcp',
                    local_port=client_probe_port,
                    state='listening',
                    timeout=12.0,
                    label='native myudp listener',
                )
            else:
                wait_tcp_listen(loopback_v4, client_probe_port, timeout=12.0)

        phase('4. Execute bidirectional app probes across the delayed/lossy myudp overlay')
        if loss_case.name == 'tc5_concurrent_bidir':
            results: dict[str, bytes] = {}
            errors: list[tuple[str, Exception]] = []

            def _worker(label: str, port: int, payload: bytes, timeout: float) -> None:
                try:
                    results[label] = _wait_udp_probe_result(loopback_v4, port, payload, timeout=timeout)
                except Exception as e:
                    errors.append((label, e))

            threads = [
                threading.Thread(target=_worker, args=('client_to_server', client_probe_port, b'A' * 2000, 20.0), daemon=True),
                threading.Thread(target=_worker, args=('server_to_client', server_probe_port, b'C' * 1900, 20.0), daemon=True),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=25.0)
            if errors:
                raise RuntimeError(f'Concurrent myudp delay/loss probes failed: {errors!r}')
            if results.get('client_to_server') != response_payload(b'A' * 2000):
                raise RuntimeError(f'Unexpected concurrent client_to_server reply: {results.get("client_to_server")!r}')
            if results.get('server_to_client') != response_payload(b'C' * 1900):
                raise RuntimeError(f'Unexpected concurrent server_to_client reply: {results.get("server_to_client")!r}')
            return

        if loss_case.name in ('tc5a_small_records_batched_and_recovered', 'tc5b_small_records_reordered_and_duplicated'):
            payloads = [f'BATCH-{index:02d}'.encode('ascii') for index in range(12)]
            results: list[Optional[bytes]] = [None] * len(payloads)
            errors: list[tuple[int, Exception]] = []
            start_event = threading.Event()

            def _small_record_worker(index: int, payload: bytes) -> None:
                try:
                    start_event.wait(timeout=5.0)
                    results[index] = probe_udp(loopback_v4, client_probe_port, loopback_v4, payload, timeout=45.0)
                except Exception as exc:
                    errors.append((index, exc))

            workers = [
                threading.Thread(target=_small_record_worker, args=(index, payload), daemon=True)
                for index, payload in enumerate(payloads)
            ]
            for worker in workers:
                worker.start()
            start_event.set()
            for worker in workers:
                worker.join(timeout=50.0)
            if errors:
                raise RuntimeError(f'Batched small-record probes failed: {errors!r}')
            for index, payload in enumerate(payloads):
                expected = response_payload(payload)
                if results[index] != expected:
                    raise RuntimeError(
                        f'Batched small-record reply mismatch index={index}: '
                        f'got={results[index]!r} expected={expected!r}'
                    )
            assert_batch_observation()
            received = bounce_server.received_payloads()
            for payload in payloads:
                if received.count(payload) != 1:
                    raise RuntimeError(
                        f'Batched small-record payload was not delivered exactly once: '
                        f'payload={payload!r} count={received.count(payload)}'
                    )
            return

        if loss_case.bulk_tcp_records:
            if loss_case.name == 'tc10_full_missed_list_pressure':
                payloads = [
                    (f'Z{i:03d}-'.encode('ascii') + b'Z' * (32768 - 5))
                    for i in range(loss_case.bulk_tcp_records)
                ]
            else:
                payloads = [
                    (f'W{i:03d}-'.encode('ascii') + loss_case.payload[5:])
                    for i in range(loss_case.bulk_tcp_records)
                ]
            results: list[Optional[bytes]] = [None] * len(payloads)
            errors: list[tuple[int, Exception]] = []

            def _bulk_worker(idx: int, payload: bytes) -> None:
                try:
                    probe = _wait_tcp_probe_result if loss_case.tcp_application_stream else _wait_udp_probe_result
                    results[idx] = probe(loopback_v4, client_probe_port, payload, timeout=45.0)
                except Exception as e:
                    errors.append((idx, e))

            threads = [threading.Thread(target=_bulk_worker, args=(idx, payload), daemon=True) for idx, payload in enumerate(payloads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=50.0)
            if errors:
                raise RuntimeError(f'Bulk myudp delay/loss probes failed: {errors!r}')
            for idx, payload in enumerate(payloads):
                expected = response_payload(payload)
                if results[idx] != expected:
                    raise RuntimeError(
                        f'Bulk myudp delay/loss reply mismatch idx={idx}: '
                        f'got={results[idx]!r} expected={expected!r}'
                    )
            return

        target_port = client_probe_port if loss_case.direction == 'client_to_server' else server_probe_port
        timeout = 30.0 if len(loss_case.payload) >= 20 * 1024 or loss_case.drop_client_to_server_data else 15.0
        probe = _wait_tcp_probe_result if loss_case.tcp_application_stream else _wait_udp_probe_result
        got = probe(loopback_v4, target_port, loss_case.payload, timeout=timeout)
        expected = response_payload(loss_case.payload)
        if got != expected:
            raise RuntimeError(f'myudp delay/loss probe mismatch: got={got!r} expected={expected!r}')
        sender_admin_port = client_admin if loss_case.direction == 'client_to_server' else server_admin
        sender_label = 'client sender' if loss_case.direction == 'client_to_server' else 'server sender'
        wait_status_transport_metric_at_least(
            sender_admin_port,
            metric='transmit_delay_est_ms',
            minimum_value=1.0,
            timeout=12.0,
            label=sender_label,
        )
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        proxy.stop()
        bounce_client.stop()
        bounce_server.stop()


def run_case_reconnect(case: Case, log_dir: Path, case_index: int, settle_s: Optional[float] = None, reconnect_timeout: float = 30.0) -> None:
    case = materialize_case_ports(case, case_index)
    reconnect_probe_timeout = 12.0
    
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None
    server_spec, client_spec = build_commands(case, log_dir, case_index, enable_admin=True)

    def start_server() -> Proc:
        nonlocal server_proc
        
        name, cmd, env, admin_port = server_spec
        server_proc = start_proc(f'{case.name}_{name}', cmd, log_dir, env_extra=env, admin_port=admin_port)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        log.info(f'[PROC] started server pid={server_proc.popen.pid} admin_port={server_proc.admin_port}')
        return server_proc

    def start_client() -> Proc:
        nonlocal client_proc
        
        name, cmd, env, admin_port = client_spec
        client_proc = start_proc(f'{case.name}_{name}', cmd, log_dir, env_extra=env, admin_port=admin_port)        
        time.sleep(0.5)
        assert_running(client_proc)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        log.info(f'[PROC] started client pid={client_proc.popen.pid} admin_port={client_proc.admin_port}')
        return client_proc

    try:
        phase('1. Start bounce-back server')
        bounce.start()
        phase('2. Start incoming bridge server')
        start_server()
        phase('3. Start outgoing bridge client')
        start_client()

        phase('Wait for both bridges to become CONNECTED')
        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert_running(server_proc)
        assert_running(client_proc)
        server_proc, client_proc = wait_both_connected(
                server_proc,
                client_proc,
                log_dir,
                timeout=reconnect_timeout,
            )

        phase('4. Send probe 01 30 and expect 02 30')
        log.info('[PROBE] send=0130 expect=0230')
        if case.probe_proto == 'tcp':
            wait_tcp_listen(case.probe_host, case.probe_port, timeout=5.0)
        wait_probe(case, payload=b'\x01\x30', timeout=8.0)

        phase('5. Kill outgoing bridge client')
        stop_proc(client_proc)

        phase('6. Wait for incoming bridge server to become NOT_CONNECTED')
        wait_status_not_connected(server_proc.admin_port or 0, timeout=reconnect_timeout, label='server')
        
        phase('Disconnected window: probe 01 31 should fail')
        log.info('[PROBE] send=0131 expect=FAIL')
        expect_probe_failure(case, payload=b'\x01\x31', timeout=4.0)

        phase('7. Restart outgoing bridge client')
        start_client()
        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert_running(client_proc)

        phase('Wait for both bridges to become CONNECTED again after client restart')
        assert server_proc is not None
        assert client_proc is not None
        server_proc, client_proc = wait_both_connected(
                server_proc,
                client_proc,
                log_dir,
                timeout=reconnect_timeout,
            )

        phase('8. Send probe 01 32 and expect 02 32')
        log.info('[PROBE] send=0132 expect=0232')
        wait_probe(case, payload=b'\x01\x32', timeout=reconnect_probe_timeout)

        phase('9. Kill incoming bridge server')
        stop_proc(server_proc)
        phase('10. Wait for outgoing bridge client to become NOT_CONNECTED')
        wait_status_not_connected(client_proc.admin_port or 0, timeout=reconnect_timeout, label='client')
        phase('Disconnected window: probe 01 33 should fail')
        log.info('[PROBE] send=0133 expect=FAIL')
        expect_probe_failure(case, payload=b'\x01\x33', timeout=4.0)

        phase('11. Restart incoming bridge server')
        start_server()
        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert_running(server_proc)
        
        phase('Wait for both bridges to become CONNECTED again after server restart')
        assert server_proc is not None
        assert client_proc is not None
        server_proc, client_proc = wait_both_connected(
                server_proc,
                client_proc,
                log_dir,
                timeout=reconnect_timeout,
            )

        phase('12. Send probe 01 34 and expect 02 34')
        log.info('[PROBE] send=0134 expect=0234')
        def assert_case12_tcp_bytes_before_close() -> None:
            if case.probe_proto != 'tcp':
                return
            wait_tcp_connections_exact_transferred_bytes(
                server_proc.admin_port or 0,
                expected_bytes=2,
                timeout=4.0,
                label='server',
            )
            wait_tcp_connections_exact_transferred_bytes(
                client_proc.admin_port or 0,
                expected_bytes=2,
                timeout=4.0,
                label='client',
            )

        wait_probe(
            case,
            payload=b'\x01\x34',
            timeout=reconnect_probe_timeout,
            before_tcp_close=assert_case12_tcp_bytes_before_close,
        )

        phase('13. Verify per-connection metrics updated after 01 34 / 02 34 exchange')
        wait_connections_metrics_updated(server_proc.admin_port or 0, timeout=8.0, label='server')
        wait_connections_metrics_updated(client_proc.admin_port or 0, timeout=8.0, label='client')
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()


def run_case_ws_tcp_stream_survives_reconnect(
    log_dir: Path,
    *,
    runtime_mode: str = 'python-python',
    case_index: int = 660,
    secure_link: bool = False,
    lower_transport_name: str = 'WebSocket',
    lower_server_args: Optional[Sequence[str]] = None,
    lower_client_args: Optional[Sequence[str]] = None,
) -> None:
    """Keep one TCP service stream alive while the lower transport reconnects.

    The request is deliberately made through the supported Admin reconnect
    endpoint, rather than by restarting either bridge process: restarting a
    process necessarily destroys its local TCP socket. The lower interruption
    therefore must not close the ChannelMux TCP channel or lose either
    direction's ordered bytes.
    """
    base_case = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    if lower_server_args is None:
        lower_server_args = ['--ws-reconnect-grace', '5']
    if lower_client_args is None:
        lower_client_args = [
            '--overlay-reconnect-retry-delay-ms', '50', '--ws-reconnect-grace', '5',
            '--ws-proxy-mode', 'off',
        ]
    case = materialize_case_ports(
        replace(
            base_case,
            name=(
                'overlay_ws_tcp_stream_survives_reconnect_with_secure_link'
                if secure_link else 'overlay_ws_tcp_stream_survives_reconnect_without_secure_link'
            ),
            bridge_server_args=_append_args(
                base_case.bridge_server_args,
                list(lower_server_args) + (
                    ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'stream-resume-e2e-psk']
                    if secure_link else ['--secure-link-mode', 'off']
                ),
            ),
            bridge_client_args=_append_args(
                base_case.bridge_client_args,
                list(lower_client_args) + (
                    ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'stream-resume-e2e-psk']
                    if secure_link else ['--secure-link-mode', 'off']
                ),
            ),
        ),
        case_index,
    )
    bounce = BounceBackServer(
        name=f'{case.name}_bounce', proto='tcp', bind_host=case.bounce_bind,
        port=case.bounce_port, log_path=log_dir / f'{case.name}_bounce.log',
        response_transform=(lambda payload: payload) if secure_link else response_payload,
    )
    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None

    def exchange(stream: socket.socket, payload: bytes) -> None:
        expected = payload if secure_link else response_payload(payload)
        stream.sendall(payload)
        received = bytearray()
        while len(received) < len(expected):
            chunk = stream.recv(len(expected) - len(received))
            if not chunk:
                raise RuntimeError(
                    f'persistent TCP service stream closed during {lower_transport_name} recovery '
                    f'after {len(received)} of {len(expected)} reply bytes'
                )
            received.extend(chunk)
        if bytes(received) != expected:
            raise RuntimeError(
                f'persistent TCP service stream lost/corrupted bytes: '
                f'got={bytes(received)!r} expected={expected!r}'
            )

    try:
        bounce.start()
        server_spec, client_spec = build_commands(
            case, log_dir, case_index, enable_admin=True, runtime_mode=runtime_mode,
        )
        server_name, server_cmd, server_env, server_admin = server_spec
        client_name, client_cmd, client_env, client_admin = client_spec
        # The generated test config is applied after CLI defaults.  Preserve
        # direct loopback WebSocket qualification even when the host process
        # inherits a corporate HTTP proxy environment.
        client_env = {
            **client_env,
            'NO_PROXY': '127.0.0.1,localhost',
            'no_proxy': '127.0.0.1,localhost',
            'HTTP_PROXY': '', 'http_proxy': '',
            'HTTPS_PROXY': '', 'https_proxy': '',
            'ALL_PROXY': '', 'all_proxy': '',
            'WS_PROXY': '', 'ws_proxy': '',
            'WSS_PROXY': '', 'wss_proxy': '',
        }
        server_proc = start_proc(server_name, server_cmd, log_dir, env_extra=server_env, admin_port=server_admin)
        client_proc = start_proc(client_name, client_cmd, log_dir, env_extra=client_env, admin_port=client_admin)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        server_proc, client_proc = wait_both_connected(server_proc, client_proc, log_dir, timeout=25.0)
        wait_tcp_listen(case.probe_host, case.probe_port, timeout=8.0)

        with socket.create_connection((case.probe_host, case.probe_port), timeout=8.0) as stream:
            stream.settimeout(15.0)
            # Both phases traverse the same client TCP socket and the same
            # server-origin socket; each echoed response asserts reverse as
            # well as forward delivery.
            exchange(stream, b'\x01before-lower-reconnect')
            if secure_link:
                # A deterministic pseudo-random sequence makes every byte
                # position observable. Start it immediately before lower
                # transport rotation, while records remain in flight.
                in_transit = hashlib.shake_256(b'secure-ws-resume-byte-proof-v1').digest(4 * 1024)
                stream.sendall(in_transit)
            code, result = post_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/reconnect', timeout=5.0,
            )
            accepted = bool(result.get('ok')) and (
                int(result.get('requested') or 0) >= 1 or bool(result.get('reconnect_requested'))
            )
            if code != 200 or not accepted:
                raise RuntimeError(f'{lower_transport_name} reconnect request was rejected: code={code} payload={result!r}')

            # RTT PONG is the transport's delivery fence. Do not resume the
            # ordered TCP source until both replacement lower endpoints
            # have reported a fresh connected RTT state.
            time.sleep(1.1)
            server_proc, client_proc = wait_both_connected(
                server_proc, client_proc, log_dir, timeout=12.0,
            )
            assert_running(server_proc)
            assert_running(client_proc)
            if secure_link:
                received = bytearray()
                while len(received) < len(in_transit):
                    chunk = stream.recv(len(in_transit) - len(received))
                    if not chunk:
                        raise RuntimeError(
                            f'persistent TCP service stream closed while secure {lower_transport_name} '
                            f'recovery still owed {len(in_transit) - len(received)} byte(s)'
                        )
                    received.extend(chunk)
                if bytes(received) != in_transit:
                    raise RuntimeError(f'secure {lower_transport_name} recovery lost or altered in-transit bytes')
            exchange(stream, b'\x01after-lower-reconnect')

            received = bounce.received_payloads()
            expected_requests = [b'\x01before-lower-reconnect']
            if secure_link:
                expected_requests.append(in_transit)
            expected_requests.append(b'\x01after-lower-reconnect')
            received_for_comparison = b''.join(received) if secure_link else received
            expected_for_comparison = b''.join(expected_requests) if secure_link else expected_requests
            if received_for_comparison != expected_for_comparison:
                raise RuntimeError(
                    f'TCP server did not receive persistent-stream records exactly once: '
                    f'got={received_for_comparison!r} expected={expected_for_comparison!r}'
                )
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()


def run_case_tcp_tcp_stream_survives_reconnect(log_dir: Path) -> None:
    """The TCP lower stream may reconnect without retiring a TCP service.

    This reuses the exact persistent-stream proof used for WebSocket.  TCP's
    resume record is sent before the first RTT PING, while the PONG remains
    the fence before the second application record is admitted.
    """
    base_case = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    tcp_args = [
        '--overlay-transport', 'tcp', '--tcp-bind', '0.0.0.0',
        '--tcp-own-port', '54341', '--tcp-reconnect-grace', '5',
    ]
    case = replace(
        base_case,
        name='overlay_tcp_tcp_stream_survives_reconnect',
        bridge_server_args=_append_args(base_case.bridge_server_args, tcp_args),
        bridge_client_args=_append_args(
            base_case.bridge_client_args,
            tcp_args + ['--tcp-peer', '127.0.0.1', '--tcp-peer-port', '54341', '--overlay-reconnect-retry-delay-ms', '50'],
        ),
    )
    # The WebSocket helper is deliberately transport-neutral after process
    # construction; keep its exact bidirectional/no-loss assertions here.
    original = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'] = case
    try:
        run_case_ws_tcp_stream_survives_reconnect(log_dir, runtime_mode='python-python')
    finally:
        CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'] = original


def run_case_myudp_tcp_stream_survives_reconnect(
    log_dir: Path,
    *,
    runtime_mode: str = 'python-python',
    case_index: int = 660,
) -> None:
    """A myUDP lower reconnect must preserve the established TCP service stream.

    This uses the protected byte-exact proof from the WebSocket qualification:
    a deterministic record is sent while the old lower epoch is being retired,
    then the same local TCP socket must receive it byte-for-byte before it can
    exchange a post-recovery record.
    """
    base_case = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    server_myudp_args = [
        '--overlay-transport', 'myudp', '--udp-bind', '0.0.0.0',
        '--udp-own-port', '54341',
    ]
    client_myudp_args = [
        '--overlay-transport', 'myudp', '--udp-bind', '0.0.0.0',
        '--udp-own-port', '0', '--udp-peer', '127.0.0.1',
        '--udp-peer-port', '54341', '--overlay-reconnect-retry-delay-ms', '50',
    ]
    case = replace(
        base_case,
        name='overlay_myudp_tcp_stream_survives_reconnect',
        bridge_server_args=_append_args(base_case.bridge_server_args, server_myudp_args),
        bridge_client_args=_append_args(base_case.bridge_client_args, client_myudp_args),
    )
    original = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'] = case
    try:
        run_case_ws_tcp_stream_survives_reconnect(
            log_dir,
            runtime_mode=runtime_mode,
            case_index=case_index,
            secure_link=True,
            lower_transport_name='myUDP',
            lower_server_args=server_myudp_args,
            lower_client_args=client_myudp_args,
        )
    finally:
        CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'] = original


def run_case_quic_tcp_stream_survives_reconnect(log_dir: Path) -> None:
    """The QUIC lower connection may reconnect without retiring a TCP service."""
    base_case = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    quic_args = [
        '--overlay-transport', 'quic', '--quic-bind', '0.0.0.0',
        '--quic-own-port', '54341', '--quic-reconnect-grace', '5',
    ]
    server_args = quic_args + [
        '--quic-cert', str(LOCALHOST_TLS_FIXTURES / 'cert.pem'),
        '--quic-key', str(LOCALHOST_TLS_FIXTURES / 'key.pem'),
    ]
    client_args = quic_args + [
        '--quic-peer', '127.0.0.1', '--quic-peer-port', '54341',
        '--quic-insecure', '--overlay-reconnect-retry-delay-ms', '50',
    ]
    case = replace(
        base_case,
        name='overlay_quic_tcp_stream_survives_reconnect',
        bridge_server_args=_append_args(base_case.bridge_server_args, server_args),
        bridge_client_args=_append_args(base_case.bridge_client_args, client_args),
    )
    original = CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'] = case
    try:
        run_case_ws_tcp_stream_survives_reconnect(log_dir, runtime_mode='python-python')
    finally:
        CASES['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'] = original


def run_case_two_peer_clients_listener(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
    secure_slot: Optional[int] = None,
    server_extra_args: Optional[List[str]] = None,
    client1_extra_args: Optional[List[str]] = None,
    client2_extra_args: Optional[List[str]] = None,
    verify_listener_peer_traffic_split: bool = False,
) -> None:
    case = materialize_secure_link_case_ports(case, secure_slot) if secure_slot is not None else materialize_case_ports(case, case_index)
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    server_proc: Optional[Proc] = None
    client1_proc: Optional[Proc] = None
    client2_proc: Optional[Proc] = None
    server_spec, client_spec = build_commands(case, log_dir, case_index, enable_admin=True)
    client2_admin_port = alloc_admin_port(
        {
            int(server_spec[3] or 0),
            int(client_spec[3] or 0),
        },
        case_index=case_index + 2,
        base=SECURE_LINK_ADMIN_BASE if secure_slot is not None else ADMIN_PORT_BASE,
    ) if secure_slot is not None else None

    try:
        phase('1. Start bounce-back server')
        bounce.start()

        phase('2. Start listener/server bridge')
        name, cmd, env, admin_port = server_spec
        if server_extra_args:
            cmd = list(cmd) + list(server_extra_args)
        server_proc = start_proc(f'{case.name}_{name}', cmd, log_dir, env_extra=env, admin_port=admin_port)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)

        phase('3. Start client #1 bridge')
        c_name, c_cmd, c_env, c_admin_port = client_spec
        client_base_cmd = list(c_cmd)
        if client1_extra_args:
            c_cmd = client_base_cmd + list(client1_extra_args)
        client1_proc = start_proc(f'{case.name}_{c_name}_1', c_cmd, log_dir, env_extra=c_env, admin_port=c_admin_port)
        time.sleep(0.5)
        assert_running(client1_proc)
        wait_admin_up(client1_proc.admin_port or 0, timeout=10.0)

        phase('4. Start client #2 bridge with a different local UDP service port')
        second_client_local_port = case.probe_port + 1
        client2_cmd = _replace_own_servers_local_port(client_base_cmd, second_client_local_port)
        if client2_extra_args:
            client2_cmd += list(client2_extra_args)
        client2_cmd += ['--admin-web-port', '0']
        if client2_admin_port is not None:
            client2_cmd += admin_args(client2_admin_port)
        client2_proc = start_proc(f'{case.name}_{c_name}_2', client2_cmd, log_dir, env_extra=c_env, admin_port=client2_admin_port)
        time.sleep(0.5)
        assert_running(client2_proc)
        if client2_admin_port is not None:
            wait_admin_up(client2_proc.admin_port or 0, timeout=10.0)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert_running(server_proc)
        assert_running(client1_proc)
        assert_running(client2_proc)

        phase('5. Verify both client-side UDP service ports are reachable through the listener')
        wait_probe(case, payload=b'\x01\x41', timeout=8.0)
        second_reply = probe_udp(case.probe_host, second_client_local_port, case.probe_bind, b'\x01\x42', timeout=2.0)
        if second_reply != b'\x02\x42':
            raise RuntimeError(f'Unexpected second client probe response: {second_reply!r}')

        phase('6. Verify listener admin status keeps Overlay Peer as n/a')
        status_doc = wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
        overlay_peer = str((status_doc.get('overlay') or {}).get('peer') or '').strip().lower()
        if overlay_peer != 'n/a':
            raise RuntimeError(f'Expected server overlay.peer to be n/a with two clients, got {overlay_peer!r}')

        phase('7. Verify listener admin peers API shows two peer sessions')
        peers_doc = wait_peers_count(server_proc.admin_port or 0, minimum_count=2, timeout=12.0, label='server')
        wait_listener_peer_rows_zeroed(server_proc.admin_port or 0, timeout=12.0, label='server')
        rows = list(peers_doc.get('peers') or [])
        with_ip = [row for row in rows if row.get('peer') not in (None, '', 'n/a')]
        if len(with_ip) < 2:
            raise RuntimeError(f'Expected >=2 peer rows with endpoint labels, got rows={rows!r}')

        if verify_listener_peer_traffic_split:
            phase('8. Verify listener peer traffic counters stay scoped per websocket peer')
            # Establish a fresh rate baseline after the first equal-length probes above, then
            # send deliberately different volumes through each peer-owned service.
            fetch_json(f'http://127.0.0.1:{server_proc.admin_port}/api/peers')
            first_payloads = [b'\x01' + (b'A' * 17), b'\x01' + (b'B' * 211)]
            second_payloads = [b'\x01' + (b'C' * 29), b'\x01' + (b'D' * 307)]
            for payloads in (first_payloads, second_payloads):
                reply1 = probe_udp(case.probe_host, case.probe_port, case.probe_bind, payloads[0], timeout=2.0)
                expected1 = response_payload(payloads[0])
                if reply1 != expected1:
                    raise RuntimeError(f'Unexpected first client split-traffic reply: got={reply1!r} expected={expected1!r}')
                reply2 = probe_udp(case.probe_host, second_client_local_port, case.probe_bind, payloads[1], timeout=2.0)
                expected2 = response_payload(payloads[1])
                if reply2 != expected2:
                    raise RuntimeError(f'Unexpected second client split-traffic reply: got={reply2!r} expected={expected2!r}')
                time.sleep(0.25)

            def _traffic_rows_differ() -> tuple[bool, str]:
                _code, doc = fetch_json(f'http://127.0.0.1:{server_proc.admin_port}/api/peers')
                peer_rows = [
                    row for row in (doc.get('peers') or [])
                    if row.get('peer') not in (None, '', 'n/a') and not bool(row.get('listening'))
                ]
                if len(peer_rows) < 2:
                    return False, f'expected two connected peer rows, got {peer_rows!r}'
                peer_rows = sorted(peer_rows, key=lambda row: str(row.get('id')))
                observed = []
                for row in peer_rows[:2]:
                    traffic = row.get('traffic') or {}
                    observed.append(
                        (
                            int(traffic.get('rx_bytes', 0) or 0),
                            int(traffic.get('tx_bytes', 0) or 0),
                            float(traffic.get('rx_bytes_per_sec', 0.0) or 0.0),
                            float(traffic.get('tx_bytes_per_sec', 0.0) or 0.0),
                        )
                    )
                counters_differ = (observed[0][0], observed[0][1]) != (observed[1][0], observed[1][1])
                rates_differ = (observed[0][2], observed[0][3]) != (observed[1][2], observed[1][3])
                if counters_differ and rates_differ:
                    return True, f'observed split peer traffic {observed!r}'
                return False, f'peer traffic still identical or unscoped: {observed!r} rows={peer_rows[:2]!r}'

            deadline = time.time() + 8.0
            last_detail = ''
            while time.time() < deadline:
                ok, detail = _traffic_rows_differ()
                last_detail = detail
                if ok:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError(f'listener peer traffic split did not become scoped: {last_detail}')

        if secure_slot is not None:
            transport = 'unknown'
            for argv in (case.bridge_client_args, case.bridge_server_args):
                try:
                    idx = argv.index('--overlay-transport')
                    transport = str(argv[idx + 1]).split(',')[0].strip().lower()
                    if transport:
                        break
                except Exception:
                    continue
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_status_secure_link_authenticated_peers(server_proc.admin_port or 0, minimum_count=2, timeout=12.0, label='server')
            wait_status_secure_link_state(client1_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client1', authenticated=True)
            wait_status_secure_link_state(client2_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client2', authenticated=True)
            wait_peer_secure_link_state(client1_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client1', transport=transport, authenticated=True)
            wait_peer_secure_link_state(client2_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client2', transport=transport, authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport=transport, authenticated=True)
    finally:
        if client2_proc is not None:
            stop_proc(client2_proc)
        if client1_proc is not None:
            stop_proc(client1_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()



def run_case_concurrent_tcp_channels(case: Case, log_dir: Path, case_index: int, settle_s: Optional[float] = None) -> None:
    case = materialize_case_ports(case, case_index)
    if case.name == 'case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp':
        run_case_mixed_overlay_two_clients_concurrent_udp_tcp(case, log_dir, case_index, settle_s=settle_s)
        return
    if case.name == 'case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp':
        run_case_myudp_two_clients_concurrent_udp_tcp(case, log_dir, case_index, settle_s=settle_s)
        return
    if case.name == 'case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp':
        run_case_tcp_two_clients_concurrent_udp_tcp(case, log_dir, case_index, settle_s=settle_s)
        return
    if case.name == 'case17_overlay_listener_quic_two_clients_concurrent_udp_tcp':
        run_case_quic_two_clients_concurrent_udp_tcp(case, log_dir, case_index, settle_s=settle_s)
        return

    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    udp_bounces = [
        BounceBackServer(
            name=f'{case.name}_udp_bounce_1',
            proto='udp',
            bind_host=case.bounce_bind,
            port=case.bounce_port + 3,
            log_path=log_dir / f'{case.name}_udp_bounce_1.log',
        ),
        BounceBackServer(
            name=f'{case.name}_udp_bounce_2',
            proto='udp',
            bind_host=case.bounce_bind,
            port=case.bounce_port + 5,
            log_path=log_dir / f'{case.name}_udp_bounce_2.log',
        ),
    ] if case.name == 'case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels' else []
    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None
    server_spec, client_spec = build_commands(case, log_dir, case_index, enable_admin=True)

    payloads = [
        b'\x01alpha',
        b'\x01bravo-bravo',
        b'\x01charlie' * 8,
        b'\x01delta' * 32,
        b'\x01echo' * 96,
    ]

    try:
        phase('1. Start bounce-back server')
        bounce.start()
        for udp_bounce in udp_bounces:
            udp_bounce.start()

        phase('2. Start incoming bridge server')
        s_name, s_cmd, s_env, s_admin_port = server_spec
        server_proc = start_proc(f'{case.name}_{s_name}', s_cmd, log_dir, env_extra=s_env, admin_port=s_admin_port)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)

        phase('3. Start outgoing bridge client')
        c_name, c_cmd, c_env, c_admin_port = client_spec
        client_proc = start_proc(f'{case.name}_{c_name}', c_cmd, log_dir, env_extra=c_env, admin_port=c_admin_port)
        time.sleep(0.5)
        assert_running(client_proc)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert_running(server_proc)
        assert_running(client_proc)
        server_proc, client_proc = wait_both_connected(server_proc, client_proc, log_dir, timeout=30.0)

        phase('4. Establish 5 concurrent TCP channels and transfer different payloads')
        wait_tcp_listen(case.probe_host, case.probe_port, timeout=5.0)

        start_evt = threading.Event()
        release_close_evt = threading.Event()
        ready_for_poll_evt = threading.Event()
        ready_lock = threading.Lock()
        ready_count = 0
        results: list[Optional[bytes]] = [None] * len(payloads)
        errors: list[tuple[int, Exception]] = []

        def _before_close() -> None:
            nonlocal ready_count
            with ready_lock:
                ready_count += 1
                if ready_count == len(payloads):
                    ready_for_poll_evt.set()
            if not release_close_evt.wait(timeout=8.0):
                raise TimeoutError('Timed out waiting to release TCP channel close')

        def _worker(i: int, payload: bytes) -> None:
            try:
                start_evt.wait(timeout=5.0)
                reply = probe_tcp(
                    case.probe_host,
                    case.probe_port,
                    case.probe_bind,
                    payload,
                    timeout=4.0,
                    before_close=_before_close,
                )
                results[i] = reply
            except Exception as e:
                errors.append((i, e))

        threads = [threading.Thread(target=_worker, args=(idx, payload), daemon=True) for idx, payload in enumerate(payloads)]
        for t in threads:
            t.start()
        start_evt.set()

        try:
            if not ready_for_poll_evt.wait(timeout=8.0):
                raise RuntimeError('Timed out waiting for concurrent TCP channels before /api/connections polling')

            expected_lens = sorted(len(p) for p in payloads)
            rows_observed = False
            poll_end = time.time() + 3.0
            last_conn_docs: dict[str, dict] = {}
            while time.time() < poll_end:
                for proc in (server_proc, client_proc):
                    _code, conn_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/connections', timeout=1.5)
                    last_conn_docs[proc.name] = conn_doc
                    connected_rows = _connected_tcp_rows(conn_doc)
                    if len(connected_rows) != len(payloads):
                        continue
                    rx_lens = sorted(int(((row.get('stats') or {}).get('rx_bytes', 0) or 0)) for row in connected_rows)
                    tx_lens = sorted(int(((row.get('stats') or {}).get('tx_bytes', 0) or 0)) for row in connected_rows)
                    if rx_lens != expected_lens or tx_lens != expected_lens:
                        raise RuntimeError(
                            f'/api/connections per-connection byte mismatch for {proc.name}: '
                            f'rx={rx_lens} tx={tx_lens} expected={expected_lens}; doc={conn_doc!r}'
                        )
                    rows_observed = True
                    break
                if rows_observed:
                    break
                time.sleep(0.1)
            if not rows_observed:
                raise RuntimeError(
                    f'/api/connections did not expose {len(payloads)} active TCP rows before teardown; '
                    f'last_docs={last_conn_docs!r}'
                )
        finally:
            release_close_evt.set()
        for t in threads:
            t.join(timeout=8.0)

        if errors:
            state_dump: dict[str, object] = {}
            for proc in (server_proc, client_proc):
                if proc is None or not proc.admin_port:
                    continue
                try:
                    _code, conn_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/connections', timeout=1.5)
                    _sc, status_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/status', timeout=1.5)
                    state_dump[proc.name] = {
                        'connections': conn_doc,
                        'status': status_doc,
                    }
                except Exception as e:
                    state_dump[proc.name] = {'error': repr(e)}
            raise RuntimeError(
                f'Concurrent TCP channel probe errors: {errors!r}; '
                f'partial_results={results!r}; per_channel_state={state_dump!r}'
            )

        for idx, payload in enumerate(payloads):
            expected = response_payload(payload)
            got = results[idx]
            if got != expected:
                state_dump: dict[str, object] = {}
                for proc in (server_proc, client_proc):
                    if proc is None or not proc.admin_port:
                        continue
                    try:
                        _code, conn_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/connections', timeout=1.5)
                        _sc, status_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/status', timeout=1.5)
                        state_dump[proc.name] = {
                            'connections': conn_doc,
                            'status': status_doc,
                        }
                    except Exception as e:
                        state_dump[proc.name] = {'error': repr(e)}
                raise RuntimeError(
                    f'Channel {idx} data mismatch: sent_len={len(payload)} expected_len={len(expected)} '
                    f'got_len={(len(got) if got is not None else None)} got={got!r} expected={expected!r}; '
                    f'per_channel_state={state_dump!r}'
                )

        if sum(1 for item in results if item is not None) != len(payloads):
            raise RuntimeError(f'Expected {len(payloads)} successful TCP replies, got results={results!r}')

        phase('5. Probe additional UDP channels routed through the same overlay peer')
        if udp_bounces:
            udp_probe_1_port = case.bounce_port + 2
            udp_probe_2_port = case.bounce_port + 4
            udp_probe_1 = probe_udp(case.probe_host, udp_probe_1_port, case.probe_bind, b'\x01udp-one', timeout=2.0)
            udp_probe_2 = probe_udp(case.probe_host, udp_probe_2_port, case.probe_bind, b'\x01udp-two', timeout=2.0)
            if udp_probe_1 != b'\x02udp-one':
                raise RuntimeError(f'Unexpected UDP probe response on {udp_probe_1_port}: {udp_probe_1!r}')
            if udp_probe_2 != b'\x02udp-two':
                raise RuntimeError(f'Unexpected UDP probe response on {udp_probe_2_port}: {udp_probe_2!r}')

        phase('6. Validate /api/connections and /api/peers traffic counters')
        expected_bytes = sum(len(p) for p in payloads)
        for proc in (server_proc, client_proc):
            end = time.time() + 8.0
            peer_rx = peer_tx = 0
            peers_doc = {}
            while time.time() < end:
                _peers_code, peers_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/peers', timeout=1.5)
                peer_rx, peer_tx = _peer_traffic_totals(peers_doc)
                if peer_rx >= expected_bytes and peer_tx >= expected_bytes:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError(
                    f'/api/peers traffic totals too small for {proc.name}: '
                    f'rx={peer_rx} tx={peer_tx} expected_at_least={expected_bytes}; peers={peers_doc!r}'
                )

            _code, conn_doc = fetch_json(f'http://127.0.0.1:{proc.admin_port}/api/connections', timeout=1.5)
            tcp_rx, tcp_tx = _tcp_connections_totals(conn_doc)
            if (tcp_rx != 0 or tcp_tx != 0) and (tcp_rx < expected_bytes or tcp_tx < expected_bytes):
                raise RuntimeError(
                    f'/api/connections tcp totals too small for {proc.name}: '
                    f'rx={tcp_rx} tx={tcp_tx} expected_at_least={expected_bytes}'
                )
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for udp_bounce in udp_bounces:
            udp_bounce.stop()
        bounce.stop()


def wait_tcp_socket_closed(sock: socket.socket, timeout: float = 8.0) -> None:
    end = time.time() + timeout
    last_error: Optional[Exception] = None
    while time.time() < end:
        try:
            sock.settimeout(0.5)
            data = sock.recv(1)
            if data == b'':
                return
        except socket.timeout as e:
            last_error = e
        except OSError:
            return
        try:
            sock.sendall(b'\x01close-check')
        except OSError:
            return
        time.sleep(0.2)
    raise RuntimeError(f'TCP socket stayed open after peer server restart; last_error={last_error!r}')


def run_case_server_restart_closes_tcp_preserves_udp(case: Case, log_dir: Path, case_index: int, settle_s: Optional[float] = None) -> None:
    case = materialize_case_ports(case, case_index)
    if case.name != 'case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels':
        raise RuntimeError(f'Unsupported restart-behavior case: {case.name}')

    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    udp_bounces = [
        BounceBackServer(
            name=f'{case.name}_udp_bounce_1',
            proto='udp',
            bind_host=case.bounce_bind,
            port=case.bounce_port + 3,
            log_path=log_dir / f'{case.name}_udp_bounce_1.log',
        ),
        BounceBackServer(
            name=f'{case.name}_udp_bounce_2',
            proto='udp',
            bind_host=case.bounce_bind,
            port=case.bounce_port + 5,
            log_path=log_dir / f'{case.name}_udp_bounce_2.log',
        ),
    ]
    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None
    tcp_sock: Optional[socket.socket] = None
    udp_sock: Optional[socket.socket] = None
    server_spec, client_spec = build_commands(case, log_dir, case_index, enable_admin=True)

    def start_server() -> Proc:
        nonlocal server_proc
        name, cmd, env, admin_port = server_spec
        server_proc = start_proc(f'{case.name}_{name}', cmd, log_dir, env_extra=env, admin_port=admin_port)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        return server_proc

    try:
        phase('1. Start TCP and UDP bounce-back services')
        bounce.start()
        for udp_bounce in udp_bounces:
            udp_bounce.start()

        phase('2. Start bridge server and peer client')
        start_server()
        c_name, c_cmd, c_env, c_admin_port = client_spec
        client_proc = start_proc(f'{case.name}_{c_name}', c_cmd, log_dir, env_extra=c_env, admin_port=c_admin_port)
        time.sleep(0.5)
        assert_running(client_proc)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert server_proc is not None
        assert client_proc is not None
        server_proc, client_proc = wait_both_connected(server_proc, client_proc, log_dir, timeout=30.0)

        phase('3. Open one TCP channel and one UDP mapping through the peer client')
        wait_tcp_listen(case.probe_host, case.probe_port, timeout=5.0)
        tcp_family = socket.AF_INET6 if ':' in case.probe_host else socket.AF_INET
        tcp_sock = socket.socket(tcp_family, socket.SOCK_STREAM)
        if case.probe_bind is not None:
            tcp_sock.bind((case.probe_bind, 0))
        tcp_sock.settimeout(2.0)
        tcp_sock.connect((case.probe_host, case.probe_port))
        tcp_sock.sendall(b'\x01tcp-before-restart')
        tcp_reply = tcp_sock.recv(4096)
        if tcp_reply != b'\x02tcp-before-restart':
            raise RuntimeError(f'Unexpected TCP reply before restart: {tcp_reply!r}')

        udp_family = socket.AF_INET6 if ':' in case.probe_host else socket.AF_INET
        udp_sock = socket.socket(udp_family, socket.SOCK_DGRAM)
        if case.probe_bind is not None:
            udp_sock.bind((case.probe_bind, 0))
        udp_sock.settimeout(2.0)
        udp_local_port = case.bounce_port + 2
        udp_sock.sendto(b'\x01udp-before-restart', (case.probe_host, udp_local_port))
        udp_reply, _addr = udp_sock.recvfrom(4096)
        if udp_reply != b'\x02udp-before-restart':
            raise RuntimeError(f'Unexpected UDP reply before restart: {udp_reply!r}')
        udp_source_port = int(udp_sock.getsockname()[1])

        wait_connection_rows(
            client_proc.admin_port or 0,
            'tcp',
            local_port=case.probe_port,
            state='connected',
            minimum_count=1,
            timeout=8.0,
            label='client',
        )
        initial_udp_rows = wait_connection_rows(
            client_proc.admin_port or 0,
            'udp',
            local_port=udp_local_port,
            state='connected',
            source_port=udp_source_port,
            minimum_count=1,
            timeout=8.0,
            label='client',
        )
        initial_udp_row = initial_udp_rows[0]

        phase('4. Restart the peer server and observe peer client connection state')
        stop_proc(server_proc)
        wait_status_not_connected(client_proc.admin_port or 0, timeout=30.0, label='client')
        wait_connection_rows_gone(
            client_proc.admin_port or 0,
            'tcp',
            local_port=case.probe_port,
            state='connected',
            timeout=20.0,
            label='client',
        )
        wait_tcp_socket_closed(tcp_sock, timeout=8.0)

        phase('5. Restart the peer server and wait for reconnect')
        start_server()
        time.sleep(case.settle_seconds if settle_s is None else settle_s)
        assert server_proc is not None
        assert client_proc is not None
        server_proc, client_proc = wait_both_connected(server_proc, client_proc, log_dir, timeout=30.0)

        phase('6. Verify UDP resumes on the peer client with the same local source port')
        udp_sock.sendto(b'\x01udp-after-restart', (case.probe_host, udp_local_port))
        udp_reply_after, _addr = udp_sock.recvfrom(4096)
        if udp_reply_after != b'\x02udp-after-restart':
            raise RuntimeError(f'Unexpected UDP reply after restart: {udp_reply_after!r}')
        resumed_udp_rows = wait_connection_rows(
            client_proc.admin_port or 0,
            'udp',
            local_port=udp_local_port,
            state='connected',
            source_port=udp_source_port,
            minimum_count=1,
            timeout=8.0,
            label='client',
        )
        resumed_udp_row = resumed_udp_rows[0]
        if int(resumed_udp_row.get('local_port') or -1) != int(initial_udp_row.get('local_port') or -1):
            raise RuntimeError(
                f'UDP local port changed across peer server restart: '
                f'before={initial_udp_row!r} after={resumed_udp_row!r}'
            )
        if _row_source_port(resumed_udp_row) != _row_source_port(initial_udp_row):
            raise RuntimeError(
                f'UDP source port changed across peer server restart: '
                f'before={initial_udp_row!r} after={resumed_udp_row!r}'
            )

        phase('7. Verify the test harness can open a new TCP client socket after reconnect')
        # This is a brand-new application-side TCP connect from the test harness.
        # The pre-restart TCP socket is expected to stay closed and is not resumed.
        wait_probe(case, payload=b'\x01tcp-after-restart', timeout=8.0)
    finally:
        if udp_sock is not None:
            try:
                udp_sock.close()
            except Exception:
                pass
        if tcp_sock is not None:
            try:
                tcp_sock.close()
            except Exception:
                pass
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for udp_bounce in udp_bounces:
            udp_bounce.stop()
        bounce.stop()


def run_case_myudp_listener_two_clients_server_restart_reoffers_remote_tcp(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
    outage_s: float = 8.0,
) -> None:
    case = materialize_case_ports(case, case_index)
    if case.name != 'case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp':
        raise RuntimeError(f'Unsupported multi-client myudp restart case: {case.name}')

    base_tcp_port = case.bounce_port
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
    udp_peer_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'myudp'), case_index)
    udp_peer_port = _listener_overlay_port(case, 'myudp')
    server_admin, client1_admin = alloc_admin_ports(case_index)
    client2_admin = alloc_admin_port({server_admin, client1_admin}, case_index=case_index + 2)
    server_proc: Optional[Proc] = None
    client1_proc: Optional[Proc] = None
    client2_proc: Optional[Proc] = None
    held_tcp_sock: Optional[socket.socket] = None
    missing_cfg = str(log_dir / f'{case.name}_restart_missing.cfg')
    server_runtime, client_runtime = _bridge_runtime_sides('python-python')

    own_udp_bounces = [
        BounceBackServer(name=f'{case.name}_restart_own_udp_1', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 20, log_path=log_dir / f'{case.name}_restart_own_udp_1.log'),
        BounceBackServer(name=f'{case.name}_restart_own_udp_2', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 21, log_path=log_dir / f'{case.name}_restart_own_udp_2.log'),
        BounceBackServer(name=f'{case.name}_restart_own_udp_3', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 22, log_path=log_dir / f'{case.name}_restart_own_udp_3.log'),
        BounceBackServer(name=f'{case.name}_restart_own_udp_4', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 23, log_path=log_dir / f'{case.name}_restart_own_udp_4.log'),
    ]
    tcp_bounces = [
        BounceBackServer(name=f'{case.name}_restart_tcp_{idx + 1}', proto='tcp', bind_host=case.bounce_bind, port=base_tcp_port + idx, log_path=log_dir / f'{case.name}_restart_tcp_{idx + 1}.log')
        for idx in range(8)
    ]

    server_args = list(case.bridge_server_args)
    server_args += ['--config', missing_cfg, '--admin-web-port', '0']
    server_args += admin_args(server_admin)
    server_cmd = build_bridge_command(
        server_runtime,
        case_name=case.name,
        side='bridge_server',
        bridge_args=server_args,
        log_dir=log_dir,
        admin_port=server_admin,
    )

    client1_args = [
        '--overlay-transport', 'myudp',
        '--udp-peer', udp_peer_host, '--udp-peer-port', str(udp_peer_port), '--udp-bind', loopback_v4, '--udp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 30},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 20}',
        f'udp,{base_tcp_port + 31},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 21}',
        f'tcp,{base_tcp_port + 32},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 0}',
        f'tcp,{base_tcp_port + 33},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 1}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 40},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 2}',
        f'tcp,{base_tcp_port + 41},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 3}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_1_{case.name}_restart_bridge_client_1.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client1_args += admin_args(client1_admin)
    client1_cmd = build_bridge_command(
        client_runtime,
        case_name=case.name,
        side='bridge_client_1',
        bridge_args=client1_args,
        log_dir=log_dir,
        admin_port=client1_admin,
    )

    client2_args = [
        '--overlay-transport', 'myudp',
        '--udp-peer', udp_peer_host, '--udp-peer-port', str(udp_peer_port), '--udp-bind', loopback_v4, '--udp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 34},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 22}',
        f'udp,{base_tcp_port + 35},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 23}',
        f'tcp,{base_tcp_port + 36},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 4}',
        f'tcp,{base_tcp_port + 37},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 5}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 44},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 6}',
        f'tcp,{base_tcp_port + 45},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 7}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_2_{case.name}_restart_bridge_client_2.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client2_args += admin_args(client2_admin)
    client2_cmd = build_bridge_command(
        client_runtime,
        case_name=case.name,
        side='bridge_client_2',
        bridge_args=client2_args,
        log_dir=log_dir,
        admin_port=client2_admin,
    )

    def start_server() -> Proc:
        nonlocal server_proc
        server_proc = start_proc(f'{case.name}_restart_bridge_server', server_cmd, log_dir, env_extra=case.server_env, admin_port=server_admin)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_admin, timeout=10.0)
        return server_proc

    try:
        phase('1. Start UDP/TCP bounce-back services')
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.start()

        phase('2. Start bridge listener and two myudp peer clients')
        start_server()
        client1_proc = start_proc(f'{case.name}_restart_bridge_client_1', client1_cmd, log_dir, env_extra=case.client_env, admin_port=client1_admin)
        client2_proc = start_proc(f'{case.name}_restart_bridge_client_2', client2_cmd, log_dir, env_extra=case.client_env, admin_port=client2_admin)
        time.sleep(0.8)
        assert_running(client1_proc)
        assert_running(client2_proc)
        wait_admin_up(client1_admin, timeout=10.0)
        wait_admin_up(client2_admin, timeout=10.0)
        client1_proc = ensure_proc_up(client1_proc, log_dir)
        client2_proc = ensure_proc_up(client2_proc, log_dir)
        server_proc = ensure_proc_up(server_proc, log_dir)
        time.sleep(case.settle_seconds if settle_s is None else settle_s)

        phase('3. Verify both myudp clients are attached and open one live remote TCP channel')
        wait_status_connected(client1_admin, timeout=20.0, label='client1')
        wait_status_connected(client2_admin, timeout=20.0, label='client2')
        wait_peers_count(server_admin, minimum_count=2, timeout=12.0, label='server')
        wait_listener_peer_rows_zeroed(server_admin, timeout=12.0, label='server')
        wait_distinct_peer_endpoints(server_admin, transport='myudp', minimum_count=2, timeout=12.0, label='server')
        wait_tcp_listen(case.probe_host, base_tcp_port + 40, timeout=8.0)
        wait_tcp_listen(case.probe_host, base_tcp_port + 44, timeout=8.0)

        tcp_family = socket.AF_INET6 if ':' in case.probe_host else socket.AF_INET
        held_tcp_sock = socket.socket(tcp_family, socket.SOCK_STREAM)
        if case.probe_bind is not None:
            held_tcp_sock.bind((case.probe_bind, 0))
        held_tcp_sock.settimeout(3.0)
        held_tcp_sock.connect((case.probe_host, base_tcp_port + 40))
        held_tcp_sock.sendall(b'\x01client1-remote-before-restart')
        held_reply = held_tcp_sock.recv(4096)
        if held_reply != b'\x02client1-remote-before-restart':
            raise RuntimeError(f'Unexpected held TCP reply before restart: {held_reply!r}')
        client2_probe_before = probe_tcp(case.probe_host, base_tcp_port + 44, case.probe_bind, b'\x01client2-remote-before-restart', timeout=4.0)
        if client2_probe_before != b'\x02client2-remote-before-restart':
            raise RuntimeError(f'Unexpected client2 remote TCP reply before restart: {client2_probe_before!r}')

        phase('4. Stop the listener, wait through an outage, then require both peers to reconnect')
        assert server_proc is not None
        stop_proc(server_proc)
        wait_status_not_connected(client1_admin, timeout=30.0, label='client1')
        wait_status_not_connected(client2_admin, timeout=30.0, label='client2')
        wait_tcp_socket_closed(held_tcp_sock, timeout=8.0)
        time.sleep(outage_s)

        start_server()
        client1_proc = ensure_proc_up(client1_proc, log_dir, admin_timeout=10.0)
        client2_proc = ensure_proc_up(client2_proc, log_dir, admin_timeout=10.0)
        server_proc = ensure_proc_up(server_proc, log_dir, admin_timeout=10.0)
        wait_peers_count(server_admin, minimum_count=2, timeout=35.0, label='server')
        wait_distinct_peer_endpoints(server_admin, transport='myudp', minimum_count=2, timeout=35.0, label='server')

        phase('5. Verify fresh TCP connects succeed again on the same reoffered server ports')
        wait_tcp_listen(case.probe_host, base_tcp_port + 40, timeout=12.0)
        wait_tcp_listen(case.probe_host, base_tcp_port + 44, timeout=12.0)
        client1_probe_after = probe_tcp(case.probe_host, base_tcp_port + 40, case.probe_bind, b'\x01client1-remote-after-restart', timeout=8.0)
        if client1_probe_after != b'\x02client1-remote-after-restart':
            raise RuntimeError(f'Unexpected client1 remote TCP reply after restart: {client1_probe_after!r}')
        client2_probe_after = probe_tcp(case.probe_host, base_tcp_port + 44, case.probe_bind, b'\x01client2-remote-after-restart', timeout=8.0)
        if client2_probe_after != b'\x02client2-remote-after-restart':
            raise RuntimeError(f'Unexpected client2 remote TCP reply after restart: {client2_probe_after!r}')
    finally:
        if held_tcp_sock is not None:
            try:
                held_tcp_sock.close()
            except Exception:
                pass
        if client2_proc is not None:
            stop_proc(client2_proc)
        if client1_proc is not None:
            stop_proc(client1_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.stop()


def run_case_mixed_overlay_two_clients_concurrent_udp_tcp(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
) -> None:
    base_tcp_port = case.bounce_port
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
    ws_peer_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), case_index)
    udp_peer_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'myudp'), case_index)
    own_udp_bounces = [
        BounceBackServer(name=f'{case.name}_own_udp_1', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 20, log_path=log_dir / f'{case.name}_own_udp_1.log'),
        BounceBackServer(name=f'{case.name}_own_udp_2', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 21, log_path=log_dir / f'{case.name}_own_udp_2.log'),
        BounceBackServer(name=f'{case.name}_own_udp_3', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 22, log_path=log_dir / f'{case.name}_own_udp_3.log'),
        BounceBackServer(name=f'{case.name}_own_udp_4', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 23, log_path=log_dir / f'{case.name}_own_udp_4.log'),
    ]
    tcp_bounces = [
        BounceBackServer(name=f'{case.name}_tcp_{idx + 1}', proto='tcp', bind_host=case.bounce_bind, port=base_tcp_port + idx, log_path=log_dir / f'{case.name}_tcp_{idx + 1}.log')
        for idx in range(8)
    ]

    server_proc: Optional[Proc] = None
    ws_client_proc: Optional[Proc] = None
    udp_client_proc: Optional[Proc] = None
    server_admin, ws_client_admin = alloc_admin_ports(case_index)
    udp_client_admin = alloc_admin_port({server_admin, ws_client_admin})
    ws_peer_port = _listener_overlay_port(case, 'ws')
    udp_peer_port = _listener_overlay_port(case, 'myudp')

    py = sys.executable
    missing_cfg = str(log_dir / f'{case.name}_missing.cfg')
    server_cmd = [py, str(BRIDGE)] + materialize_args(case.bridge_server_args, log_dir, case.name, 'bridge_server')
    server_cmd += ['--config', missing_cfg, '--admin-web-port', '0']
    server_cmd += admin_args(server_admin)

    ws_client_cmd = [py, str(BRIDGE),
        '--overlay-transport', 'ws',
        '--ws-peer', ws_peer_host, '--ws-peer-port', str(ws_peer_port), '--ws-bind', loopback_v4, '--ws-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 30},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 20}',
        f'udp,{base_tcp_port + 31},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 21}',
        f'tcp,{base_tcp_port + 32},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 0}',
        f'tcp,{base_tcp_port + 33},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 1}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 40},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 2}',
        f'tcp,{base_tcp_port + 41},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 3}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_ws.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    ws_client_cmd += admin_args(ws_client_admin)

    udp_client_cmd = [py, str(BRIDGE),
        '--overlay-transport', 'myudp',
        '--udp-peer', udp_peer_host, '--udp-peer-port', str(udp_peer_port), '--udp-bind', loopback_v4, '--udp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 34},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 22}',
        f'udp,{base_tcp_port + 35},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 23}',
        f'tcp,{base_tcp_port + 36},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 4}',
        f'tcp,{base_tcp_port + 37},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 5}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 44},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 6}',
        f'tcp,{base_tcp_port + 45},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 7}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_myudp.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    udp_client_cmd += admin_args(udp_client_admin)

    tcp_specs = [
        ('ws-own-tcp-1', base_tcp_port + 32, b'\x01ws-own-tcp-1'),
        ('ws-own-tcp-2', base_tcp_port + 33, b'\x01ws-own-tcp-2' * 2),
        ('ws-remote-tcp-1', base_tcp_port + 40, b'\x01ws-remote-tcp-1' * 3),
        ('ws-remote-tcp-2', base_tcp_port + 41, b'\x01ws-remote-tcp-2' * 4),
        ('udp-own-tcp-1', base_tcp_port + 36, b'\x01udp-own-tcp-1' * 5),
        ('udp-own-tcp-2', base_tcp_port + 37, b'\x01udp-own-tcp-2' * 6),
        ('udp-remote-tcp-1', base_tcp_port + 44, b'\x01udp-remote-tcp-1' * 7),
        ('udp-remote-tcp-2', base_tcp_port + 45, b'\x01udp-remote-tcp-2' * 8),
    ]
    udp_specs = [
        (base_tcp_port + 30, b'\x01ws-own-udp-1'),
        (base_tcp_port + 31, b'\x01ws-own-udp-2' * 2),
        (base_tcp_port + 34, b'\x01udp-own-udp-1' * 3),
        (base_tcp_port + 35, b'\x01udp-own-udp-2' * 4),
    ]

    try:
        phase('1. Start UDP/TCP bounce-back services')
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.start()

        phase('2. Start bridge listener with ws+myudp overlay transports')
        server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, log_dir, env_extra=case.server_env, admin_port=server_admin)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_admin, timeout=10.0)

        phase('3. Start websocket and myudp peer clients')
        ws_client_proc = start_proc(f'{case.name}_bridge_client_ws', ws_client_cmd, log_dir, env_extra=case.client_env, admin_port=ws_client_admin)
        udp_client_proc = start_proc(f'{case.name}_bridge_client_myudp', udp_client_cmd, log_dir, env_extra=case.client_env, admin_port=udp_client_admin)
        time.sleep(0.8)
        assert_running(ws_client_proc)
        assert_running(udp_client_proc)
        wait_admin_up(ws_client_admin, timeout=10.0)
        wait_admin_up(udp_client_admin, timeout=10.0)
        ws_client_proc = ensure_proc_up(ws_client_proc, log_dir)
        udp_client_proc = ensure_proc_up(udp_client_proc, log_dir)
        server_proc = ensure_proc_up(server_proc, log_dir)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)

        phase('4. Open 8 concurrent TCP channels and hold them during /api/connections polling')
        for name, port, _payload in tcp_specs:
            wait_tcp_listen(case.probe_host, port, timeout=8.0)
        start_evt = threading.Event()
        release_close_evt = threading.Event()
        ready_for_poll_evt = threading.Event()
        ready_lock = threading.Lock()
        ready_count = 0
        tcp_results: list[Optional[bytes]] = [None] * len(tcp_specs)
        tcp_errors: list[tuple[int, Exception]] = []

        def _before_close() -> None:
            nonlocal ready_count
            with ready_lock:
                ready_count += 1
                if ready_count == len(tcp_specs):
                    ready_for_poll_evt.set()
            if not release_close_evt.wait(timeout=8.0):
                raise TimeoutError('Timed out waiting to release TCP channel close')

        def _tcp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                start_evt.wait(timeout=5.0)
                tcp_results[idx] = probe_tcp(case.probe_host, target_port, case.probe_bind, payload, timeout=4.0, before_close=_before_close)
            except Exception as e:
                tcp_errors.append((idx, e))

        tcp_threads = [threading.Thread(target=_tcp_worker, args=(idx, port, payload), daemon=True) for idx, (_name, port, payload) in enumerate(tcp_specs)]
        for t in tcp_threads:
            t.start()
        start_evt.set()

        try:
            wait_connected_tcp_rows_across_admins(
                {
                    'server': server_admin,
                    'ws_client': ws_client_admin,
                    'myudp_client': udp_client_admin,
                },
                len(tcp_specs),
                timeout=8.0,
                label='mixed two-client TCP hold',
            )
        finally:
            release_close_evt.set()
        for t in tcp_threads:
            t.join(timeout=8.0)
        if tcp_errors:
            raise RuntimeError(f'Concurrent TCP probes failed: {tcp_errors!r}')

        phase('5. Verify all TCP replies and 4 concurrent UDP probes with unique payload lengths')
        for idx, (_name, _port, payload) in enumerate(tcp_specs):
            expected = response_payload(payload)
            if tcp_results[idx] != expected:
                raise RuntimeError(f'TCP channel {idx} mismatch: got={tcp_results[idx]!r} expected={expected!r}')

        udp_results: list[Optional[bytes]] = [None] * len(udp_specs)
        udp_errors: list[tuple[int, Exception]] = []

        def _udp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                udp_results[idx] = probe_udp(case.probe_host, target_port, case.probe_bind, payload, timeout=2.0)
            except Exception as e:
                udp_errors.append((idx, e))

        udp_threads = [threading.Thread(target=_udp_worker, args=(idx, port, payload), daemon=True) for idx, (port, payload) in enumerate(udp_specs)]
        for t in udp_threads:
            t.start()
        for t in udp_threads:
            t.join(timeout=4.0)
        if udp_errors:
            raise RuntimeError(f'Concurrent UDP probes failed: {udp_errors!r}')
        for idx, (_port, payload) in enumerate(udp_specs):
            expected = response_payload(payload)
            if udp_results[idx] != expected:
                raise RuntimeError(f'UDP channel {idx} mismatch: got={udp_results[idx]!r} expected={expected!r}')

    finally:
        if udp_client_proc is not None:
            stop_proc(udp_client_proc)
        if ws_client_proc is not None:
            stop_proc(ws_client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.stop()


def run_case_myudp_two_clients_concurrent_udp_tcp(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
    secure_slot: Optional[int] = None,
    server_extra_args: Optional[List[str]] = None,
    client1_extra_args: Optional[List[str]] = None,
    client2_extra_args: Optional[List[str]] = None,
    runtime_mode: str = 'python-python',
) -> None:
    base_tcp_port = case.bounce_port
    loopback_key = _secure_link_loopback_key(secure_slot) if secure_slot is not None else case_index
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(loopback_key)
    udp_peer_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'myudp'), loopback_key)
    own_udp_bounces = [
        BounceBackServer(name=f'{case.name}_own_udp_1', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 20, log_path=log_dir / f'{case.name}_own_udp_1.log'),
        BounceBackServer(name=f'{case.name}_own_udp_2', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 21, log_path=log_dir / f'{case.name}_own_udp_2.log'),
        BounceBackServer(name=f'{case.name}_own_udp_3', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 22, log_path=log_dir / f'{case.name}_own_udp_3.log'),
        BounceBackServer(name=f'{case.name}_own_udp_4', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 23, log_path=log_dir / f'{case.name}_own_udp_4.log'),
    ]
    tcp_bounces = [
        BounceBackServer(name=f'{case.name}_tcp_{idx + 1}', proto='tcp', bind_host=case.bounce_bind, port=base_tcp_port + idx, log_path=log_dir / f'{case.name}_tcp_{idx + 1}.log')
        for idx in range(8)
    ]

    server_proc: Optional[Proc] = None
    client1_proc: Optional[Proc] = None
    client2_proc: Optional[Proc] = None
    server_runtime, client_runtime = _bridge_runtime_sides(runtime_mode)
    admin_base = SECURE_LINK_ADMIN_BASE if secure_slot is not None else ADMIN_PORT_BASE
    server_admin, client1_admin = alloc_admin_ports(case_index, base=admin_base)
    client2_admin = alloc_admin_port({server_admin, client1_admin}, case_index=case_index + 2, base=admin_base)
    udp_peer_port = _listener_overlay_port(case, 'myudp')

    missing_cfg = str(log_dir / f'{case.name}_missing.cfg')
    server_args = list(case.bridge_server_args)
    server_args += ['--config', missing_cfg, '--admin-web-port', '0']
    server_args += list(server_extra_args or [])
    server_args += admin_args(server_admin)
    server_cmd = build_bridge_command(
        server_runtime,
        case_name=case.name,
        side='bridge_server',
        bridge_args=server_args,
        log_dir=log_dir,
        admin_port=server_admin,
    )

    client1_args = [
        '--overlay-transport', 'myudp',
        '--udp-peer', udp_peer_host, '--udp-peer-port', str(udp_peer_port), '--udp-bind', loopback_v4, '--udp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 30},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 20}',
        f'udp,{base_tcp_port + 31},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 21}',
        f'tcp,{base_tcp_port + 32},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 0}',
        f'tcp,{base_tcp_port + 33},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 1}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 40},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 2}',
        f'tcp,{base_tcp_port + 41},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 3}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_1.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client1_args += list(client1_extra_args or [])
    client1_args += admin_args(client1_admin)
    client1_cmd = build_bridge_command(
        client_runtime,
        case_name=case.name,
        side='bridge_client_1',
        bridge_args=client1_args,
        log_dir=log_dir,
        admin_port=client1_admin,
    )

    client2_args = [
        '--overlay-transport', 'myudp',
        '--udp-peer', udp_peer_host, '--udp-peer-port', str(udp_peer_port), '--udp-bind', loopback_v4, '--udp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 34},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 22}',
        f'udp,{base_tcp_port + 35},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 23}',
        f'tcp,{base_tcp_port + 36},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 4}',
        f'tcp,{base_tcp_port + 37},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 5}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 44},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 6}',
        f'tcp,{base_tcp_port + 45},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 7}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_2.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client2_args += list(client2_extra_args or [])
    client2_args += admin_args(client2_admin)
    client2_cmd = build_bridge_command(
        client_runtime,
        case_name=case.name,
        side='bridge_client_2',
        bridge_args=client2_args,
        log_dir=log_dir,
        admin_port=client2_admin,
    )

    tcp_specs = [
        ('client1-own-tcp-1', base_tcp_port + 32, b'\x01client1-own-tcp-1'),
        ('client1-own-tcp-2', base_tcp_port + 33, b'\x01client1-own-tcp-2' * 2),
        ('client1-remote-tcp-1', base_tcp_port + 40, b'\x01client1-remote-tcp-1' * 3),
        ('client1-remote-tcp-2', base_tcp_port + 41, b'\x01client1-remote-tcp-2' * 4),
        ('client2-own-tcp-1', base_tcp_port + 36, b'\x01client2-own-tcp-1' * 5),
        ('client2-own-tcp-2', base_tcp_port + 37, b'\x01client2-own-tcp-2' * 6),
        ('client2-remote-tcp-1', base_tcp_port + 44, b'\x01client2-remote-tcp-1' * 7),
        ('client2-remote-tcp-2', base_tcp_port + 45, b'\x01client2-remote-tcp-2' * 8),
    ]
    udp_specs = [
        (base_tcp_port + 30, b'\x01client1-own-udp-1'),
        (base_tcp_port + 31, b'\x01client1-own-udp-2' * 2),
        (base_tcp_port + 34, b'\x01client2-own-udp-1' * 3),
        (base_tcp_port + 35, b'\x01client2-own-udp-2' * 4),
    ]

    try:
        phase('1. Start UDP/TCP bounce-back services')
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.start()

        phase('2. Start bridge listener with myudp overlay transport')
        server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, log_dir, env_extra=case.server_env, admin_port=server_admin)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_admin, timeout=10.0)

        phase('3. Start two myudp peer clients')
        client1_proc = start_proc(f'{case.name}_bridge_client_1', client1_cmd, log_dir, env_extra=case.client_env, admin_port=client1_admin)
        client2_proc = start_proc(f'{case.name}_bridge_client_2', client2_cmd, log_dir, env_extra=case.client_env, admin_port=client2_admin)
        time.sleep(0.8)
        assert_running(client1_proc)
        assert_running(client2_proc)
        wait_admin_up(client1_admin, timeout=10.0)
        wait_admin_up(client2_admin, timeout=10.0)
        client1_proc = ensure_proc_up(client1_proc, log_dir)
        client2_proc = ensure_proc_up(client2_proc, log_dir)
        server_proc = ensure_proc_up(server_proc, log_dir)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)

        phase('4. Verify both myudp peer clients connect to the same listener')
        wait_peers_count(server_admin, minimum_count=2, timeout=12.0, label='server')
        wait_listener_peer_rows_zeroed(server_admin, timeout=12.0, label='server')
        wait_distinct_peer_endpoints(server_admin, transport='myudp', minimum_count=2, timeout=12.0, label='server')
        if secure_slot is not None:
            wait_status_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=2, timeout=12.0, label='server')
            wait_status_secure_link_state(client1_admin, expected_state='authenticated', timeout=12.0, label='client1', authenticated=True)
            wait_status_secure_link_state(client2_admin, expected_state='authenticated', timeout=12.0, label='client2', authenticated=True)
            wait_peer_secure_link_state(client1_admin, expected_state='authenticated', timeout=12.0, label='client1', transport='myudp', authenticated=True)
            wait_peer_secure_link_state(client2_admin, expected_state='authenticated', timeout=12.0, label='client2', transport='myudp', authenticated=True)
            wait_peer_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', transport='myudp', authenticated=True)

        phase('5. Open 8 concurrent TCP channels and hold them during /api/connections polling')
        for name, port, _payload in tcp_specs:
            wait_tcp_listen(case.probe_host, port, timeout=8.0)
        start_evt = threading.Event()
        release_close_evt = threading.Event()
        ready_for_poll_evt = threading.Event()
        ready_lock = threading.Lock()
        ready_count = 0
        tcp_results: list[Optional[bytes]] = [None] * len(tcp_specs)
        tcp_errors: list[tuple[int, Exception]] = []

        def _before_close() -> None:
            nonlocal ready_count
            with ready_lock:
                ready_count += 1
                if ready_count == len(tcp_specs):
                    ready_for_poll_evt.set()
            if not release_close_evt.wait(timeout=8.0):
                raise TimeoutError('Timed out waiting to release TCP channel close')

        def _tcp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                start_evt.wait(timeout=5.0)
                tcp_results[idx] = probe_tcp(case.probe_host, target_port, case.probe_bind, payload, timeout=4.0, before_close=_before_close)
            except Exception as e:
                tcp_errors.append((idx, e))

        tcp_threads = [threading.Thread(target=_tcp_worker, args=(idx, port, payload), daemon=True) for idx, (_name, port, payload) in enumerate(tcp_specs)]
        for t in tcp_threads:
            t.start()
        start_evt.set()

        try:
            wait_connected_tcp_rows_across_admins(
                {
                    'server': server_admin,
                    'client1': client1_admin,
                    'client2': client2_admin,
                },
                len(tcp_specs),
                timeout=8.0,
                label='myudp two-client TCP hold',
            )
        finally:
            release_close_evt.set()

        for t in tcp_threads:
            t.join(timeout=8.0)
        if tcp_errors:
            raise RuntimeError(f'Concurrent TCP probes failed: {tcp_errors!r}')

        phase('6. Verify all TCP replies and 4 concurrent UDP probes with unique payload lengths')
        for idx, (_name, _port, payload) in enumerate(tcp_specs):
            expected = response_payload(payload)
            if tcp_results[idx] != expected:
                raise RuntimeError(f'TCP channel {idx} mismatch: got={tcp_results[idx]!r} expected={expected!r}')

        udp_results: list[Optional[bytes]] = [None] * len(udp_specs)
        udp_errors: list[tuple[int, Exception]] = []

        def _udp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                udp_results[idx] = probe_udp(case.probe_host, target_port, case.probe_bind, payload, timeout=2.0)
            except Exception as e:
                udp_errors.append((idx, e))

        udp_threads = [threading.Thread(target=_udp_worker, args=(idx, port, payload), daemon=True) for idx, (port, payload) in enumerate(udp_specs)]
        for t in udp_threads:
            t.start()
        for t in udp_threads:
            t.join(timeout=4.0)
        if udp_errors:
            raise RuntimeError(f'Concurrent UDP probes failed: {udp_errors!r}')
        for idx, (_port, payload) in enumerate(udp_specs):
            expected = response_payload(payload)
            if udp_results[idx] != expected:
                raise RuntimeError(f'UDP channel {idx} mismatch: got={udp_results[idx]!r} expected={expected!r}')
        if secure_slot is not None:
            wait_peer_myudp_transmit_stats(server_admin, minimum_count=2, timeout=12.0, label='server', transport='myudp')
            wait_peer_myudp_transmit_stats(client1_admin, minimum_count=1, timeout=12.0, label='client1', transport='myudp')
            wait_peer_myudp_transmit_stats(client2_admin, minimum_count=1, timeout=12.0, label='client2', transport='myudp')
        if '--compress-layer' in list(server_extra_args or []) or '--compress-layer' in list(client1_extra_args or []) or '--compress-layer' in list(client2_extra_args or []):
            wait_peer_compress_layer_stats(client1_admin, timeout=12.0, label='client1', transport='myudp', enabled=True, minimum_applied_total=1)
            wait_peer_compress_layer_stats(client2_admin, timeout=12.0, label='client2', transport='myudp', enabled=True, minimum_applied_total=1)
            wait_peer_compress_layer_stats(server_admin, timeout=12.0, label='server', transport='myudp', enabled=True, minimum_applied_total=1)
    finally:
        if client2_proc is not None:
            stop_proc(client2_proc)
        if client1_proc is not None:
            stop_proc(client1_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.stop()


def run_case_tcp_two_clients_concurrent_udp_tcp(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
    secure_slot: Optional[int] = None,
    server_extra_args: Optional[List[str]] = None,
    client1_extra_args: Optional[List[str]] = None,
    client2_extra_args: Optional[List[str]] = None,
) -> None:
    base_tcp_port = case.bounce_port
    loopback_key = _secure_link_loopback_key(secure_slot) if secure_slot is not None else case_index
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(loopback_key)
    tcp_peer_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'tcp'), loopback_key)
    own_udp_bounces = [
        BounceBackServer(name=f'{case.name}_own_udp_1', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 20, log_path=log_dir / f'{case.name}_own_udp_1.log'),
        BounceBackServer(name=f'{case.name}_own_udp_2', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 21, log_path=log_dir / f'{case.name}_own_udp_2.log'),
        BounceBackServer(name=f'{case.name}_own_udp_3', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 22, log_path=log_dir / f'{case.name}_own_udp_3.log'),
        BounceBackServer(name=f'{case.name}_own_udp_4', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 23, log_path=log_dir / f'{case.name}_own_udp_4.log'),
    ]
    tcp_bounces = [
        BounceBackServer(name=f'{case.name}_tcp_{idx + 1}', proto='tcp', bind_host=case.bounce_bind, port=base_tcp_port + idx, log_path=log_dir / f'{case.name}_tcp_{idx + 1}.log')
        for idx in range(8)
    ]

    server_proc: Optional[Proc] = None
    client1_proc: Optional[Proc] = None
    client2_proc: Optional[Proc] = None
    admin_base = SECURE_LINK_ADMIN_BASE if secure_slot is not None else ADMIN_PORT_BASE
    server_admin, client1_admin = alloc_admin_ports(case_index, base=admin_base)
    client2_admin = alloc_admin_port({server_admin, client1_admin}, case_index=case_index + 2, base=admin_base)
    tcp_peer_port = _listener_overlay_port(case, 'tcp')

    py = sys.executable
    missing_cfg = str(log_dir / f'{case.name}_missing.cfg')
    server_cmd = [py, str(BRIDGE)] + materialize_args(case.bridge_server_args, log_dir, case.name, 'bridge_server')
    server_cmd += ['--config', missing_cfg, '--admin-web-port', '0']
    server_cmd += list(server_extra_args or [])
    server_cmd += admin_args(server_admin)

    client1_cmd = [py, str(BRIDGE),
        '--overlay-transport', 'tcp',
        '--tcp-peer', tcp_peer_host, '--tcp-peer-port', str(tcp_peer_port), '--tcp-bind', loopback_v4, '--tcp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 30},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 20}',
        f'udp,{base_tcp_port + 31},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 21}',
        f'tcp,{base_tcp_port + 32},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 0}',
        f'tcp,{base_tcp_port + 33},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 1}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 40},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 2}',
        f'tcp,{base_tcp_port + 41},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 3}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_1.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client1_cmd += list(client1_extra_args or [])
    client1_cmd += admin_args(client1_admin)

    client2_cmd = [py, str(BRIDGE),
        '--overlay-transport', 'tcp',
        '--tcp-peer', tcp_peer_host, '--tcp-peer-port', str(tcp_peer_port), '--tcp-bind', loopback_v4, '--tcp-own-port', '0',
        '--own-servers',
        f'udp,{base_tcp_port + 34},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 22}',
        f'udp,{base_tcp_port + 35},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 23}',
        f'tcp,{base_tcp_port + 36},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 4}',
        f'tcp,{base_tcp_port + 37},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 5}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 44},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 6}',
        f'tcp,{base_tcp_port + 45},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 7}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_2.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client2_cmd += list(client2_extra_args or [])
    client2_cmd += admin_args(client2_admin)

    tcp_specs = [
        ('client1-own-tcp-1', base_tcp_port + 32, b'\x01client1-own-tcp-1'),
        ('client1-own-tcp-2', base_tcp_port + 33, b'\x01client1-own-tcp-2' * 2),
        ('client1-remote-tcp-1', base_tcp_port + 40, b'\x01client1-remote-tcp-1' * 3),
        ('client1-remote-tcp-2', base_tcp_port + 41, b'\x01client1-remote-tcp-2' * 4),
        ('client2-own-tcp-1', base_tcp_port + 36, b'\x01client2-own-tcp-1' * 5),
        ('client2-own-tcp-2', base_tcp_port + 37, b'\x01client2-own-tcp-2' * 6),
        ('client2-remote-tcp-1', base_tcp_port + 44, b'\x01client2-remote-tcp-1' * 7),
        ('client2-remote-tcp-2', base_tcp_port + 45, b'\x01client2-remote-tcp-2' * 8),
    ]
    udp_specs = [
        (base_tcp_port + 30, b'\x01client1-own-udp-1'),
        (base_tcp_port + 31, b'\x01client1-own-udp-2' * 2),
        (base_tcp_port + 34, b'\x01client2-own-udp-1' * 3),
        (base_tcp_port + 35, b'\x01client2-own-udp-2' * 4),
    ]

    try:
        phase('1. Start UDP/TCP bounce-back services')
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.start()

        phase('2. Start bridge listener with tcp overlay transport')
        server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, log_dir, env_extra=case.server_env, admin_port=server_admin)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_admin, timeout=10.0)

        phase('3. Start two tcp peer clients')
        client1_proc = start_proc(f'{case.name}_bridge_client_1', client1_cmd, log_dir, env_extra=case.client_env, admin_port=client1_admin)
        client2_proc = start_proc(f'{case.name}_bridge_client_2', client2_cmd, log_dir, env_extra=case.client_env, admin_port=client2_admin)
        time.sleep(0.8)
        assert_running(client1_proc)
        assert_running(client2_proc)
        wait_admin_up(client1_admin, timeout=10.0)
        wait_admin_up(client2_admin, timeout=10.0)
        client1_proc = ensure_proc_up(client1_proc, log_dir)
        client2_proc = ensure_proc_up(client2_proc, log_dir)
        server_proc = ensure_proc_up(server_proc, log_dir)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)

        phase('4. Verify both tcp peer clients connect to the same listener')
        wait_peers_count(server_admin, minimum_count=2, timeout=12.0, label='server')
        wait_listener_peer_rows_zeroed(server_admin, timeout=12.0, label='server')
        wait_distinct_peer_endpoints(server_admin, transport='tcp', minimum_count=2, timeout=12.0, label='server')
        if secure_slot is not None:
            wait_status_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=2, timeout=12.0, label='server')
            wait_status_secure_link_state(client1_admin, expected_state='authenticated', timeout=12.0, label='client1', authenticated=True)
            wait_status_secure_link_state(client2_admin, expected_state='authenticated', timeout=12.0, label='client2', authenticated=True)
            wait_peer_secure_link_state(client1_admin, expected_state='authenticated', timeout=12.0, label='client1', transport='tcp', authenticated=True)
            wait_peer_secure_link_state(client2_admin, expected_state='authenticated', timeout=12.0, label='client2', transport='tcp', authenticated=True)
            wait_peer_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', transport='tcp', authenticated=True)

        phase('5. Open 8 concurrent TCP channels and hold them during /api/connections polling')
        for name, port, _payload in tcp_specs:
            wait_tcp_listen(case.probe_host, port, timeout=8.0)
        start_evt = threading.Event()
        release_close_evt = threading.Event()
        ready_lock = threading.Lock()
        ready_count = 0
        tcp_results: list[Optional[bytes]] = [None] * len(tcp_specs)
        tcp_errors: list[tuple[int, Exception]] = []

        def _before_close() -> None:
            nonlocal ready_count
            with ready_lock:
                ready_count += 1
            if not release_close_evt.wait(timeout=8.0):
                raise TimeoutError('Timed out waiting to release TCP channel close')

        def _tcp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                start_evt.wait(timeout=5.0)
                tcp_results[idx] = probe_tcp(case.probe_host, target_port, case.probe_bind, payload, timeout=4.0, before_close=_before_close)
            except Exception as e:
                tcp_errors.append((idx, e))

        tcp_threads = [threading.Thread(target=_tcp_worker, args=(idx, port, payload), daemon=True) for idx, (_name, port, payload) in enumerate(tcp_specs)]
        for t in tcp_threads:
            t.start()
        start_evt.set()

        try:
            wait_connected_tcp_rows_across_admins(
                {
                    'server': server_admin,
                    'client1': client1_admin,
                    'client2': client2_admin,
                },
                len(tcp_specs),
                timeout=8.0,
                label='tcp two-client TCP hold',
            )
        finally:
            release_close_evt.set()

        for t in tcp_threads:
            t.join(timeout=8.0)
        if tcp_errors:
            raise RuntimeError(f'Concurrent TCP probes failed: {tcp_errors!r}')

        phase('6. Verify all TCP replies and 4 concurrent UDP probes with unique payload lengths')
        for idx, (_name, _port, payload) in enumerate(tcp_specs):
            expected = response_payload(payload)
            if tcp_results[idx] != expected:
                raise RuntimeError(f'TCP channel {idx} mismatch: got={tcp_results[idx]!r} expected={expected!r}')

        udp_results: list[Optional[bytes]] = [None] * len(udp_specs)
        udp_errors: list[tuple[int, Exception]] = []

        def _udp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                udp_results[idx] = probe_udp(case.probe_host, target_port, case.probe_bind, payload, timeout=2.0)
            except Exception as e:
                udp_errors.append((idx, e))

        udp_threads = [threading.Thread(target=_udp_worker, args=(idx, port, payload), daemon=True) for idx, (port, payload) in enumerate(udp_specs)]
        for t in udp_threads:
            t.start()
        for t in udp_threads:
            t.join(timeout=4.0)
        if udp_errors:
            raise RuntimeError(f'Concurrent UDP probes failed: {udp_errors!r}')
        for idx, (_port, payload) in enumerate(udp_specs):
            expected = response_payload(payload)
            if udp_results[idx] != expected:
                raise RuntimeError(f'UDP channel {idx} mismatch: got={udp_results[idx]!r} expected={expected!r}')
    finally:
        if client2_proc is not None:
            stop_proc(client2_proc)
        if client1_proc is not None:
            stop_proc(client1_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.stop()


def run_case_quic_two_clients_concurrent_udp_tcp(
    case: Case,
    log_dir: Path,
    case_index: int,
    settle_s: Optional[float] = None,
    secure_slot: Optional[int] = None,
    server_extra_args: Optional[List[str]] = None,
    client1_extra_args: Optional[List[str]] = None,
    client2_extra_args: Optional[List[str]] = None,
) -> None:
    base_tcp_port = case.bounce_port
    loopback_key = _secure_link_loopback_key(secure_slot) if secure_slot is not None else case_index
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(loopback_key)
    quic_peer_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'quic'), loopback_key)
    own_udp_bounces = [
        BounceBackServer(name=f'{case.name}_own_udp_1', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 20, log_path=log_dir / f'{case.name}_own_udp_1.log'),
        BounceBackServer(name=f'{case.name}_own_udp_2', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 21, log_path=log_dir / f'{case.name}_own_udp_2.log'),
        BounceBackServer(name=f'{case.name}_own_udp_3', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 22, log_path=log_dir / f'{case.name}_own_udp_3.log'),
        BounceBackServer(name=f'{case.name}_own_udp_4', proto='udp', bind_host=case.bounce_bind, port=base_tcp_port + 23, log_path=log_dir / f'{case.name}_own_udp_4.log'),
    ]
    tcp_bounces = [
        BounceBackServer(name=f'{case.name}_tcp_{idx + 1}', proto='tcp', bind_host=case.bounce_bind, port=base_tcp_port + idx, log_path=log_dir / f'{case.name}_tcp_{idx + 1}.log')
        for idx in range(8)
    ]

    server_proc: Optional[Proc] = None
    client1_proc: Optional[Proc] = None
    client2_proc: Optional[Proc] = None
    admin_base = SECURE_LINK_ADMIN_BASE if secure_slot is not None else ADMIN_PORT_BASE
    server_admin, client1_admin = alloc_admin_ports(case_index, base=admin_base)
    client2_admin = alloc_admin_port({server_admin, client1_admin}, case_index=case_index + 2, base=admin_base)
    quic_peer_port = _listener_overlay_port(case, 'quic')

    py = sys.executable
    missing_cfg = str(log_dir / f'{case.name}_missing.cfg')
    server_cmd = [py, str(BRIDGE)] + materialize_args(case.bridge_server_args, log_dir, case.name, 'bridge_server')
    server_cmd += ['--config', missing_cfg, '--admin-web-port', '0']
    server_cmd += list(server_extra_args or [])
    server_cmd += admin_args(server_admin)

    client1_cmd = [py, str(BRIDGE),
        '--overlay-transport', 'quic',
        '--quic-peer', quic_peer_host, '--quic-peer-port', str(quic_peer_port), '--quic-bind', loopback_v4, '--quic-own-port', '0', '--quic-insecure',
        '--own-servers',
        f'udp,{base_tcp_port + 30},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 20}',
        f'udp,{base_tcp_port + 31},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 21}',
        f'tcp,{base_tcp_port + 32},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 0}',
        f'tcp,{base_tcp_port + 33},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 1}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 40},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 2}',
        f'tcp,{base_tcp_port + 41},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 3}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_1.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client1_cmd += list(client1_extra_args or [])
    client1_cmd += admin_args(client1_admin)

    client2_cmd = [py, str(BRIDGE),
        '--overlay-transport', 'quic',
        '--quic-peer', quic_peer_host, '--quic-peer-port', str(quic_peer_port), '--quic-bind', loopback_v4, '--quic-own-port', '0', '--quic-insecure',
        '--own-servers',
        f'udp,{base_tcp_port + 34},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 22}',
        f'udp,{base_tcp_port + 35},{loopback_v4},udp,{case.bounce_bind},{base_tcp_port + 23}',
        f'tcp,{base_tcp_port + 36},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 4}',
        f'tcp,{base_tcp_port + 37},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 5}',
        '--remote-servers',
        f'tcp,{base_tcp_port + 44},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 6}',
        f'tcp,{base_tcp_port + 45},{loopback_v4},tcp,{case.bounce_bind},{base_tcp_port + 7}',
        '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
        '--log-file', str(log_dir / f'{case.name}_bridge_client_2.txt'),
        '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
    ]
    client2_cmd += list(client2_extra_args or [])
    client2_cmd += admin_args(client2_admin)

    tcp_specs = [
        ('client1-own-tcp-1', base_tcp_port + 32, b'\x01client1-own-tcp-1'),
        ('client1-own-tcp-2', base_tcp_port + 33, b'\x01client1-own-tcp-2' * 2),
        ('client1-remote-tcp-1', base_tcp_port + 40, b'\x01client1-remote-tcp-1' * 3),
        ('client1-remote-tcp-2', base_tcp_port + 41, b'\x01client1-remote-tcp-2' * 4),
        ('client2-own-tcp-1', base_tcp_port + 36, b'\x01client2-own-tcp-1' * 5),
        ('client2-own-tcp-2', base_tcp_port + 37, b'\x01client2-own-tcp-2' * 6),
        ('client2-remote-tcp-1', base_tcp_port + 44, b'\x01client2-remote-tcp-1' * 7),
        ('client2-remote-tcp-2', base_tcp_port + 45, b'\x01client2-remote-tcp-2' * 8),
    ]
    udp_specs = [
        (base_tcp_port + 30, b'\x01client1-own-udp-1'),
        (base_tcp_port + 31, b'\x01client1-own-udp-2' * 2),
        (base_tcp_port + 34, b'\x01client2-own-udp-1' * 3),
        (base_tcp_port + 35, b'\x01client2-own-udp-2' * 4),
    ]

    try:
        phase('1. Start UDP/TCP bounce-back services')
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.start()

        phase('2. Start bridge listener with quic overlay transport')
        server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, log_dir, env_extra=case.server_env, admin_port=server_admin)
        time.sleep(0.5)
        assert_running(server_proc)
        wait_admin_up(server_admin, timeout=10.0)

        phase('3. Start two quic peer clients')
        client1_proc = start_proc(f'{case.name}_bridge_client_1', client1_cmd, log_dir, env_extra=case.client_env, admin_port=client1_admin)
        client2_proc = start_proc(f'{case.name}_bridge_client_2', client2_cmd, log_dir, env_extra=case.client_env, admin_port=client2_admin)
        time.sleep(0.8)
        assert_running(client1_proc)
        assert_running(client2_proc)
        wait_admin_up(client1_admin, timeout=10.0)
        wait_admin_up(client2_admin, timeout=10.0)
        client1_proc = ensure_proc_up(client1_proc, log_dir)
        client2_proc = ensure_proc_up(client2_proc, log_dir)
        server_proc = ensure_proc_up(server_proc, log_dir)

        time.sleep(case.settle_seconds if settle_s is None else settle_s)

        phase('4. Verify both quic peer clients connect to the same listener')
        wait_peers_count(server_admin, minimum_count=2, timeout=12.0, label='server')
        wait_listener_peer_rows_zeroed(server_admin, timeout=12.0, label='server')
        wait_distinct_peer_endpoints(server_admin, transport='quic', minimum_count=2, timeout=12.0, label='server')
        if secure_slot is not None:
            wait_status_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=2, timeout=12.0, label='server')
            wait_status_secure_link_state(client1_admin, expected_state='authenticated', timeout=12.0, label='client1', authenticated=True)
            wait_status_secure_link_state(client2_admin, expected_state='authenticated', timeout=12.0, label='client2', authenticated=True)
            wait_peer_secure_link_state(client1_admin, expected_state='authenticated', timeout=12.0, label='client1', transport='quic', authenticated=True)
            wait_peer_secure_link_state(client2_admin, expected_state='authenticated', timeout=12.0, label='client2', transport='quic', authenticated=True)
            wait_peer_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', transport='quic', authenticated=True)

        phase('5. Open 8 concurrent TCP channels and hold them during /api/connections polling')
        for name, port, _payload in tcp_specs:
            wait_tcp_listen(case.probe_host, port, timeout=8.0)
        start_evt = threading.Event()
        release_close_evt = threading.Event()
        ready_lock = threading.Lock()
        ready_count = 0
        tcp_results: list[Optional[bytes]] = [None] * len(tcp_specs)
        tcp_errors: list[tuple[int, Exception]] = []

        def _before_close() -> None:
            nonlocal ready_count
            with ready_lock:
                ready_count += 1
            if not release_close_evt.wait(timeout=8.0):
                raise TimeoutError('Timed out waiting to release TCP channel close')

        def _tcp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                start_evt.wait(timeout=5.0)
                tcp_results[idx] = probe_tcp(case.probe_host, target_port, case.probe_bind, payload, timeout=4.0, before_close=_before_close)
            except Exception as e:
                tcp_errors.append((idx, e))

        tcp_threads = [threading.Thread(target=_tcp_worker, args=(idx, port, payload), daemon=True) for idx, (_name, port, payload) in enumerate(tcp_specs)]
        for t in tcp_threads:
            t.start()
        start_evt.set()

        try:
            wait_connected_tcp_rows_across_admins(
                {
                    'server': server_admin,
                    'client1': client1_admin,
                    'client2': client2_admin,
                },
                len(tcp_specs),
                timeout=8.0,
                label='quic two-client TCP hold',
            )
        finally:
            release_close_evt.set()
            for t in tcp_threads:
                t.join(timeout=6.0)

        if tcp_errors:
            raise RuntimeError(f'Concurrent TCP probes failed: {tcp_errors!r}')
        for idx, (_name, _port, payload) in enumerate(tcp_specs):
            expected = response_payload(payload)
            if tcp_results[idx] != expected:
                raise RuntimeError(f'TCP channel {idx} mismatch: got={tcp_results[idx]!r} expected={expected!r}')

        phase('6. Probe all 4 UDP services')
        udp_results: list[Optional[bytes]] = [None] * len(udp_specs)
        udp_errors: list[tuple[int, Exception]] = []

        def _udp_worker(idx: int, target_port: int, payload: bytes) -> None:
            try:
                udp_results[idx] = probe_udp(case.probe_host, target_port, case.probe_bind, payload, timeout=3.0)
            except Exception as e:
                udp_errors.append((idx, e))

        udp_threads = [threading.Thread(target=_udp_worker, args=(idx, port, payload), daemon=True) for idx, (port, payload) in enumerate(udp_specs)]
        for t in udp_threads:
            t.start()
        for t in udp_threads:
            t.join(timeout=5.0)

        if udp_errors:
            raise RuntimeError(f'Concurrent UDP probes failed: {udp_errors!r}')
        for idx, (_port, payload) in enumerate(udp_specs):
            expected = response_payload(payload)
            if udp_results[idx] != expected:
                raise RuntimeError(f'UDP channel {idx} mismatch: got={udp_results[idx]!r} expected={expected!r}')
    finally:
        if client2_proc is not None:
            stop_proc(client2_proc)
        if client1_proc is not None:
            stop_proc(client1_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        for bounce in own_udp_bounces + tcp_bounces:
            bounce.stop()

def wait_both_connected(
    server_proc: Proc,
    client_proc: Proc,
    log_dir: Path,
    timeout: float = 30.0,
    restart_grace: float = 15.0,
    max_restart_extensions: int = 2,
) -> tuple[Proc, Proc]:
    end = time.time() + timeout
    restart_extensions_left = max(0, int(max_restart_extensions))

    last_server_rendered = None
    last_client_rendered = None
    last_server = None
    last_client = None

    while time.time() < end:
        previous_server_proc = server_proc
        previous_client_proc = client_proc
        server_proc = ensure_proc_up(server_proc, log_dir)
        client_proc = ensure_proc_up(client_proc, log_dir)

        if (
            restart_extensions_left > 0
            and (server_proc is not previous_server_proc or client_proc is not previous_client_proc)
        ):
            restart_extensions_left -= 1
            extended_until = time.time() + max(0.0, float(restart_grace))
            if extended_until > end:
                end = extended_until
                log.info(
                    '[STATUS] expected process self-restart observed; '
                    'extended CONNECTED wait by %.1fs',
                    float(restart_grace),
                )

        try:
            last_server = try_get_status(server_proc.admin_port or 0)
            rendered = fmt_state_doc(last_server)
            if rendered != last_server_rendered:
                log.info(f'[STATUS] server port={server_proc.admin_port} {rendered}')
                last_server_rendered = rendered
        except Exception as e:
            rendered = f'QUERY_FAILED {e!r}'
            if rendered != last_server_rendered:
                log.info(f'[STATUS] server port={server_proc.admin_port} {rendered}')
                last_server_rendered = rendered

        try:
            last_client = try_get_status(client_proc.admin_port or 0)
            rendered = fmt_state_doc(last_client)
            if rendered != last_client_rendered:
                log.info(f'[STATUS] client port={client_proc.admin_port} {rendered}')
                last_client_rendered = rendered
        except Exception as e:
            rendered = f'QUERY_FAILED {e!r}'
            if rendered != last_client_rendered:
                log.info(f'[STATUS] client port={client_proc.admin_port} {rendered}')
                last_client_rendered = rendered

        server_ok = last_server is not None and status_state(last_server) == 'CONNECTED'
        client_ok = last_client is not None and status_state(last_client) == 'CONNECTED'

        if server_ok and client_ok:
            log.info(f'[STATUS] server port={server_proc.admin_port} CONNECTED reached')
            log.info(f'[STATUS] client port={client_proc.admin_port} CONNECTED reached')
            return server_proc, client_proc

        time.sleep(0.5)

    raise RuntimeError(
        f'Both not CONNECTED before timeout; '
        f'server_last={last_server!r} client_last={last_client!r}'
    )

def _start_case_with_client_admin_auth(
    case: Case,
    log_dir: Path,
    *,
    case_index: int,
    client_auth_args: Optional[List[str]] = None,
    require_probe: bool = True,
) -> tuple[BounceBackServer, Proc, Proc]:
    case = materialize_case_ports(case, case_index)
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    bounce.start()
    specs = build_commands(case, log_dir, case_index, enable_admin=True)
    server_name, server_cmd, server_env, server_admin = specs[0]
    client_name, client_cmd, client_env, client_admin = specs[1]
    client_cmd = list(client_cmd) + list(client_auth_args or [])

    client_proc: Optional[Proc] = None
    server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, log_dir, env_extra=server_env, admin_port=server_admin)
    try:
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        overlay_transport = str(_arg_value(case.bridge_server_args, '--overlay-transport', '')).strip().lower()
        if overlay_transport in ('tcp', 'ws'):
            listen_host = _connect_host_for_bind(_listener_overlay_bind_host(case, overlay_transport), case_index)
            wait_tcp_listen(listen_host, _listener_overlay_port(case, overlay_transport), timeout=10.0)
        client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, log_dir, env_extra=client_env, admin_port=client_admin)
        if client_auth_args:
            wait_admin_auth_up(client_proc.admin_port or 0, timeout=10.0)
        else:
            wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        if require_probe:
            time.sleep(case.settle_seconds)
            wait_probe(case, timeout=20.0)
        return bounce, server_proc, client_proc
    except Exception:
        if client_proc is not None:
            stop_proc(client_proc)
        stop_proc(server_proc)
        bounce.stop()
        raise


def _stop_proc_without_admin(proc: Proc) -> None:
    saved = proc.admin_port
    proc.admin_port = None
    try:
        stop_proc(proc)
    finally:
        proc.admin_port = saved


def _proxy_env(proxy_port: int, *, no_proxy: Optional[str], include_system_override: bool = False) -> Dict[str, str]:
    env = {
        'HTTP_PROXY': f'http://127.0.0.1:{int(proxy_port)}',
        'http_proxy': f'http://127.0.0.1:{int(proxy_port)}',
        'HTTPS_PROXY': '',
        'https_proxy': '',
        'ALL_PROXY': '',
        'all_proxy': '',
    }
    if no_proxy is not None:
        env['NO_PROXY'] = no_proxy
        env['no_proxy'] = no_proxy
    if include_system_override:
        env['OBSTACLEBRIDGE_TEST_SYSTEM_PROXY'] = f'http=127.0.0.1:{int(proxy_port)};https=127.0.0.1:{int(proxy_port)}'
    return env


def _start_ws_case_with_client_env(
    case: Case,
    log_dir: Path,
    *,
    case_index: int,
    client_env_extra: Dict[str, str],
    client_extra_args: Optional[List[str]] = None,
    server_extra_args: Optional[List[str]] = None,
    server_env_extra: Optional[Dict[str, str]] = None,
    require_probe: bool = True,
) -> tuple[BounceBackServer, Proc, Proc]:
    case = materialize_case_ports(case, case_index)
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    bounce.start()
    specs = build_commands(case, log_dir, case_index, enable_admin=True)
    server_name, server_cmd, server_env, server_admin = specs[0]
    client_name, client_cmd, client_env, client_admin = specs[1]
    server_env = dict(server_env)
    server_env.update(server_env_extra or {})
    client_env = dict(client_env)
    client_env.update(client_env_extra)
    server_cmd = list(server_cmd) + list(server_extra_args or [])
    client_cmd = list(client_cmd) + list(client_extra_args or [])

    server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, log_dir, env_extra=server_env, admin_port=server_admin)
    listen_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), case_index)
    wait_tcp_listen(listen_host, _listener_overlay_port(case, 'ws'), timeout=10.0)
    client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, log_dir, env_extra=client_env, admin_port=client_admin)
    try:
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        client_proc = wait_status_connected_proc(client_proc, log_dir, timeout=20.0, label='client')
        if require_probe:
            time.sleep(case.settle_seconds)
            wait_probe(case, timeout=20.0)
        return bounce, server_proc, client_proc
    except Exception:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()
        raise


def _start_case_with_secure_link_args(
    case: Case,
    log_dir: Path,
    *,
    case_index: int,
    secure_slot: Optional[int] = None,
    server_extra_args: Optional[List[str]] = None,
    client_extra_args: Optional[List[str]] = None,
    client_restart_if_disconnected: float = 5.0,
    use_failure_injection_entrypoint: bool = False,
    wait_client_admin: bool = True,
    runtime_mode: str = 'python-python',
) -> tuple[Case, BounceBackServer, Proc, Proc]:
    case = materialize_secure_link_case_ports(case, secure_slot) if secure_slot is not None else materialize_case_ports(case, case_index)
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=log_dir / f'{case.name}_bounce.log',
    )
    bounce.start()
    server_admin, client_admin = alloc_admin_ports(case_index, base=SECURE_LINK_ADMIN_BASE if secure_slot is not None else ADMIN_PORT_BASE)
    missing_cfg = str(log_dir / f'{case.name}_missing.cfg')
    server_name = 'bridge_server'
    client_name = 'bridge_client'
    server_runtime, client_runtime = _bridge_runtime_sides(runtime_mode)
    if use_failure_injection_entrypoint and (server_runtime != 'python' or client_runtime != 'python'):
        raise RuntimeError('failure-injection entrypoint is only supported for python-python secure-link cases')
    server_args = list(case.bridge_server_args)
    client_args = list(case.bridge_client_args)
    server_env = dict(case.server_env)
    client_env = dict(case.client_env)
    server_args += ['--config', missing_cfg, '--admin-web-port', '0']
    client_args += ['--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', str(float(client_restart_if_disconnected))]
    server_args += admin_args(server_admin)
    client_args += admin_args(client_admin)
    server_args = list(server_args) + list(server_extra_args or [])
    client_args = list(client_args) + list(client_extra_args or [])
    if server_runtime == 'python' and use_failure_injection_entrypoint:
        server_cmd = bridge_entrypoint(with_failure_injection=True) + materialize_args(server_args, log_dir, case.name, 'bridge_server')
    else:
        server_cmd = build_bridge_command(
            server_runtime,
            case_name=case.name,
            side='bridge_server',
            bridge_args=server_args,
            log_dir=log_dir,
            admin_port=server_admin,
        )
    if client_runtime == 'python' and use_failure_injection_entrypoint:
        client_cmd = bridge_entrypoint(with_failure_injection=True) + materialize_args(client_args, log_dir, case.name, 'bridge_client')
    else:
        client_cmd = build_bridge_command(
            client_runtime,
            case_name=case.name,
            side='bridge_client',
            bridge_args=client_args,
            log_dir=log_dir,
            admin_port=client_admin,
        )

    server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, log_dir, env_extra=server_env, admin_port=server_admin)
    overlay_transport = str(_arg_value(server_args, '--overlay-transport', '')).strip().lower()
    if overlay_transport in ('tcp', 'ws') and server_runtime == 'python':
        listen_port = _listener_overlay_port(case, overlay_transport)
        connect_case_key = _secure_link_loopback_key(secure_slot) if secure_slot is not None else case_index
        listen_host = _connect_host_for_bind(_listener_overlay_bind_host(case, overlay_transport), connect_case_key)
        wait_tcp_listen(listen_host, listen_port, timeout=10.0)
    client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, log_dir, env_extra=client_env, admin_port=client_admin)
    try:
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        if wait_client_admin:
            wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        return case, bounce, server_proc, client_proc
    except Exception:
        stop_proc(client_proc)
        stop_proc(server_proc)
        bounce.stop()
        raise


def _cert_secure_args(
    *,
    root_pub: str,
    cert_body: str,
    cert_sig: str,
    private_key: str,
    revoked_serials: Optional[str] = None,
    extra: Optional[List[str]] = None,
) -> List[str]:
    return _cert_secure_args_paths(
        root_pub=str(SECURE_LINK_CERT_FIXTURES / root_pub),
        cert_body=str(SECURE_LINK_CERT_FIXTURES / cert_body),
        cert_sig=str(SECURE_LINK_CERT_FIXTURES / cert_sig),
        private_key=str(SECURE_LINK_CERT_FIXTURES / private_key),
        revoked_serials=str(SECURE_LINK_CERT_FIXTURES / revoked_serials) if revoked_serials else None,
        extra=extra,
    )


def _cert_secure_args_paths(
    *,
    root_pub: str,
    cert_body: str,
    cert_sig: str,
    private_key: str,
    revoked_serials: Optional[str] = None,
    extra: Optional[List[str]] = None,
) -> List[str]:
    args = [
        '--secure-link',
        '--secure-link-mode', 'cert',
        '--secure-link-root-pub', str(root_pub),
        '--secure-link-cert-body', str(cert_body),
        '--secure-link-cert-sig', str(cert_sig),
        '--secure-link-private-key', str(private_key),
    ]
    if revoked_serials:
        args += ['--secure-link-revoked-serials', str(revoked_serials)]
    args += list(extra or [])
    return args


def _copy_secure_link_cert_fixture_set(target_dir: Path) -> Path:
    return materialize_secure_link_cert_fixture_set(target_dir)


def _require_macos_swift_host_runner() -> None:
    if sys.platform != 'darwin':
        pytest.skip('mixed Swift/Python host-runner integration tests require macOS')


@pytest.mark.integration
@pytest.mark.parametrize('implementation', ['python', 'native'])
def test_linux_swift_supervises_logging_worker(tmp_path: Path, implementation: str) -> None:
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    binary_path = _linux_swift_runner_binary()
    peer = LinuxSwiftSecureLinkPeer('tcp', b'linux-swift-logging-psk', keep_open=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        admin_port = int(reservation.getsockname()[1])
    config_path = tmp_path / 'logging.json'
    config_path.write_text(json.dumps({
        'runner': {'overlay_transport': 'tcp'},
        'tcp_session': {'tcp_peer': '127.0.0.1', 'tcp_peer_port': peer.port},
        'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': 'linux-swift-logging-psk'},
        'debug_logging': {'log_worker': implementation, 'log_worker_python_executable': sys.executable},
    }), encoding='utf-8')
    proc = start_proc('linux_swift_logging', [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '45'], tmp_path, admin_port=admin_port)
    try:
        deadline = time.monotonic() + 20
        worker = None
        while time.monotonic() < deadline:
            try:
                _, status = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1)
                worker = status.get('logging_worker', {})
                if worker.get('state') == 'running':
                    break
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        assert worker and worker.get('state') == 'running', proc.log_path.read_text(errors='replace')
        assert worker['implementation'] == implementation and worker['pid'] > 1 and worker['pid'] != proc.popen.pid
        _, logs = fetch_json(f'http://127.0.0.1:{admin_port}/api/logs?limit=20')
        # The private collector receives the canonical lifecycle event; its
        # structured fields remain in the telemetry/file record paths.
        assert logs['available'] and any('runtime.lifecycle' in line for line in logs['lines'])
        os.kill(worker['pid'], signal.SIGKILL)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            _, status = fetch_json(f'http://127.0.0.1:{admin_port}/api/status')
            current = status['logging_worker']
            if current['state'] == 'running' and current['generation'] > worker['generation']:
                break
            time.sleep(0.1)
        assert current['state'] == 'running' and current['generation'] > worker['generation'] and current['restarts'] >= 1
    finally:
        if proc.popen.poll() is None:
            os.killpg(proc.popen.pid, signal.SIGTERM)
        proc.popen.wait(timeout=8)
        peer.close()


@pytest.mark.integration
@pytest.mark.parametrize('proxy_implementation', ['python', 'native'])
@pytest.mark.parametrize('log_implementation', ['python', 'native'])
def test_linux_swift_proxy_logs_follow_collector(tmp_path: Path, proxy_implementation: str, log_implementation: str) -> None:
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    binary_path = _linux_swift_runner_binary()
    peer = LinuxSwiftSecureLinkPeer('tcp', b'linux-swift-logging-psk', keep_open=True)
    implementation_index = (0 if proxy_implementation == 'python' else 1) * 2 + (0 if log_implementation == 'python' else 1)
    # Give each xdist worker and parameter combination an independent loopback
    # address. Reserving then releasing 127.0.0.1:0 is racy: another worker
    # can bind the selected port before this native Admin server starts.
    admin_port = alloc_admin_port(case_index=8_820 + implementation_index)
    admin_url = _admin_http_url(admin_port, '')
    config_path = tmp_path / 'proxy-logging.json'
    config_path.write_text(json.dumps({
        'runner': {'overlay_transport': 'tcp'},
        'tcp_session': {'tcp_peer': '127.0.0.1', 'tcp_peer_port': peer.port},
        'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': 'linux-swift-logging-psk'},
        'admin_web': {'admin_web_bind': _admin_host_for_port(admin_port)},
        'debug_logging': {'log_worker': log_implementation, 'log_worker_python_executable': sys.executable},
        'proxy_provider': {
            'enabled': True, 'bind': '127.0.0.1', 'http_port': 0, 'socks5_port': 0,
            'protocols': ['http-connect'], 'worker': proxy_implementation, 'worker_python_executable': sys.executable,
            'auth': {'mode': 'basic', 'username': 'user', 'token': 'private-proxy-token'},
            'egress': {'mode': 'direct'}, 'policy': {'allow_private_destinations': True, 'blocked_host_patterns': []},
        },
    }), encoding='utf-8')
    proc = start_proc('linux_swift_proxy_logging', [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '45'], tmp_path, admin_port=admin_port)
    try:
        def wait_for(path, predicate):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                try:
                    _, result = fetch_json(f'{admin_url}{path}', timeout=1)
                    if predicate(result):
                        return result
                except (OSError, ValueError):
                    pass
                time.sleep(0.1)
            raise AssertionError(f'timed out waiting for {path}: {proc.log_path.read_text(errors="replace")}')

        status = wait_for('/api/status', lambda item: item.get('logging_worker', {}).get('state') == 'running' and item.get('resource_health', {}).get('proxy_provider', {}).get('worker', {}).get('state') == 'running')
        logger = status['logging_worker']
        proxy = status['resource_health']['proxy_provider']['worker']
        assert logger['implementation'] == log_implementation and proxy['implementation'] == proxy_implementation
        logs = wait_for('/api/logs?limit=100', lambda item: any('[PROXY] listener started' in line for line in item.get('lines', [])))
        assert 'private-proxy-token' not in json.dumps(logs)
        assert logger['pid'] > 1 and logger['pid'] != proc.popen.pid
        os.kill(logger['pid'], signal.SIGKILL)
        status = wait_for('/api/status', lambda item: item.get('logging_worker', {}).get('state') == 'running' and item['logging_worker']['generation'] > logger['generation'])
        assert status['resource_health']['proxy_provider']['worker']['pid'] == proxy['pid']
        assert proxy['pid'] > 1 and proxy['pid'] != proc.popen.pid
        os.kill(proxy['pid'], signal.SIGKILL)
        wait_for('/api/status', lambda item: item.get('resource_health', {}).get('proxy_provider', {}).get('worker', {}).get('state') == 'running' and item['resource_health']['proxy_provider']['worker']['generation'] > proxy['generation'])
        logs = wait_for('/api/logs?limit=100', lambda item: any('[PROXY] listener started' in line for line in item.get('lines', [])))
        assert 'private-proxy-token' not in json.dumps(logs)
    finally:
        if proc.popen.poll() is None:
            os.killpg(proc.popen.pid, signal.SIGTERM)
        proc.popen.wait(timeout=8)
        peer.close()


def _linux_proxy_response_head(conn: socket.socket) -> bytes:
    response = b''
    while b'\r\n\r\n' not in response:
        chunk = conn.recv(4096)
        if not chunk:
            raise AssertionError(f'proxy closed before response head: {response!r}')
        response += chunk
    return response


def _linux_proxy_http_connect_echo(proxy_port: int, target_port: int) -> None:
    token = base64.b64encode(b'user:private-proxy-token').decode('ascii')
    with socket.create_connection(('127.0.0.1', proxy_port), timeout=3) as conn:
        conn.settimeout(3)
        conn.sendall(
            f'CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n'
            f'Host: 127.0.0.1:{target_port}\r\n'
            f'Proxy-Authorization: Basic {token}\r\n\r\n'.encode('ascii')
        )
        assert _linux_proxy_response_head(conn).startswith(b'HTTP/1.1 200')
        payload = b'\x01linux-host-http-connect'
        conn.sendall(payload)
        assert conn.recv(len(payload)) == response_payload(payload)


def _linux_proxy_socks5_echo(proxy_port: int, target_port: int) -> None:
    with socket.create_connection(('127.0.0.1', proxy_port), timeout=3) as conn:
        conn.settimeout(3)
        conn.sendall(b'\x05\x01\x02')
        assert conn.recv(2) == b'\x05\x02'
        conn.sendall(b'\x01\x04user\x13private-proxy-token')
        assert conn.recv(2) == b'\x01\x00'
        conn.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + target_port.to_bytes(2, 'big'))
        assert conn.recv(10)[:2] == b'\x05\x00'
        payload = b'\x01linux-host-socks5'
        conn.sendall(payload)
        assert conn.recv(len(payload)) == response_payload(payload)


@pytest.mark.integration
@pytest.mark.parametrize('proxy_implementation', [
    pytest.param('python', id='python-worker'),
    pytest.param('native', id='packaged-native-worker'),
])
def test_linux_swift_host_supervises_proxy_worker_full_matrix(tmp_path: Path, proxy_implementation: str) -> None:
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    binary_path = _linux_swift_runner_binary()
    peer = LinuxSwiftSecureLinkPeer('tcp', b'linux-swift-logging-psk', keep_open=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        admin_port = int(reservation.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        target_port = int(reservation.getsockname()[1])
    target = BounceBackServer('linux-proxy-target', 'tcp', '127.0.0.1', target_port, tmp_path / 'linux-proxy-target.log')
    target.start()
    config_path = tmp_path / 'proxy-full-matrix.json'
    config_path.write_text(json.dumps({
        'runner': {'overlay_transport': 'tcp'},
        'tcp_session': {'tcp_peer': '127.0.0.1', 'tcp_peer_port': peer.port},
        'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': 'linux-swift-logging-psk'},
        'debug_logging': {'log_worker': 'python', 'log_worker_python_executable': sys.executable},
        'proxy_provider': {
            'enabled': True, 'bind': '127.0.0.1', 'http_port': 0, 'socks5_port': 0,
            'protocols': ['http-connect', 'socks5-connect'], 'worker': proxy_implementation,
            'worker_python_executable': sys.executable,
            'auth': {'mode': 'basic', 'username': 'user', 'token': 'private-proxy-token'},
            'egress': {'mode': 'direct'}, 'policy': {'allow_private_destinations': True, 'blocked_host_patterns': []},
        },
    }), encoding='utf-8')
    proc = start_proc('linux_swift_proxy_full_matrix', [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '45'], tmp_path, admin_port=admin_port)
    try:
        def wait_for(path, predicate):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                try:
                    _, result = fetch_json(f'http://127.0.0.1:{admin_port}{path}', timeout=1)
                    if predicate(result):
                        return result
                except (OSError, ValueError):
                    pass
                time.sleep(0.1)
            raise AssertionError(f'timed out waiting for {path}: {proc.log_path.read_text(errors="replace")}')

        status = wait_for('/api/status', lambda item: item.get('logging_worker', {}).get('state') == 'running' and item.get('resource_health', {}).get('proxy_provider', {}).get('worker', {}).get('state') == 'running')
        proxy = status['resource_health']['proxy_provider']
        worker = proxy['worker']
        assert worker['implementation'] == proxy_implementation and worker['pid'] > 1 and worker['pid'] != proc.popen.pid
        assert status['logging_worker']['implementation'] == 'python'
        http_port = proxy['listeners']['http']['bound_port']
        socks5_port = proxy['listeners']['socks5']['bound_port']
        assert http_port > 0 and socks5_port > 0 and 'private-proxy-token' not in json.dumps(status)
        _linux_proxy_http_connect_echo(http_port, target_port)
        _linux_proxy_socks5_echo(socks5_port, target_port)
        logs = wait_for('/api/logs?limit=100', lambda item: any('[PROXY] listener started' in line for line in item.get('lines', [])))
        assert 'private-proxy-token' not in json.dumps(logs)
        os.kill(worker['pid'], signal.SIGKILL)
        status = wait_for('/api/status', lambda item: item.get('resource_health', {}).get('proxy_provider', {}).get('worker', {}).get('state') == 'running' and item['resource_health']['proxy_provider']['worker']['generation'] > worker['generation'])
        replacement = status['resource_health']['proxy_provider']
        assert replacement['worker']['restarts'] >= 1
        assert replacement['listeners']['http']['bound_port'] == http_port
        assert replacement['listeners']['socks5']['bound_port'] == socks5_port
        _linux_proxy_http_connect_echo(http_port, target_port)
        _linux_proxy_socks5_echo(socks5_port, target_port)
        os.killpg(proc.popen.pid, signal.SIGTERM)
        proc.popen.wait(timeout=8)
        with pytest.raises(OSError):
            socket.create_connection(('127.0.0.1', http_port), timeout=1)
        with pytest.raises(OSError):
            socket.create_connection(('127.0.0.1', socks5_port), timeout=1)
    finally:
        if proc.popen.poll() is None:
            os.killpg(proc.popen.pid, signal.SIGTERM)
        proc.popen.wait(timeout=8)
        target.stop()
        peer.close()


@pytest.mark.integration
@pytest.mark.parametrize('proxy_implementation', ['python', 'native'])
@pytest.mark.parametrize('log_implementation', ['python', 'native'])
def test_linux_swift_proxy_component_log_level(tmp_path: Path, proxy_implementation: str, log_implementation: str) -> None:
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    binary_path = _linux_swift_runner_binary()
    peer = LinuxSwiftSecureLinkPeer('tcp', b'linux-swift-logging-psk', keep_open=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        admin_port = int(reservation.getsockname()[1])
    config_path = tmp_path / 'proxy-level.json'
    config_path.write_text(json.dumps({
        'runner': {'overlay_transport': 'tcp'},
        'tcp_session': {'tcp_peer': '127.0.0.1', 'tcp_peer_port': peer.port},
        'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': 'linux-swift-logging-psk'},
        'debug_logging': {'log_worker': log_implementation, 'log_worker_python_executable': sys.executable},
        'proxy_provider': {'enabled': True, 'bind': '127.0.0.1', 'http_port': 0, 'socks5_port': 0,
            'protocols': ['http-connect'], 'worker': proxy_implementation, 'worker_python_executable': sys.executable,
            'log_proxy_provider': 'WARNING', 'auth': {'mode': 'basic', 'username': 'user', 'token': 'private-proxy-token'},
            'egress': {'mode': 'direct'}, 'policy': {'allow_private_destinations': True, 'blocked_host_patterns': []}},
    }), encoding='utf-8')
    proc = start_proc('linux_swift_proxy_level', [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '45'], tmp_path, admin_port=admin_port)
    try:
        def wait_for(path, predicate):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                try:
                    _, result = fetch_json(f'http://127.0.0.1:{admin_port}{path}', timeout=1)
                    if predicate(result):
                        return result
                except (OSError, ValueError):
                    pass
                time.sleep(0.1)
            raise AssertionError(f'timed out waiting for {path}: {proc.log_path.read_text(errors="replace")}')

        status = wait_for('/api/status', lambda item: item.get('logging_worker', {}).get('state') == 'running' and item.get('resource_health', {}).get('proxy_provider', {}).get('worker', {}).get('state') == 'running')
        port = status['resource_health']['proxy_provider']['listeners']['http']['bound_port']
        with socket.create_connection(('127.0.0.1', port), timeout=2) as client:
            client.sendall(b'invalid-request\r\n\r\n')
            client.shutdown(socket.SHUT_WR)
            client.recv(4096)
        logs = wait_for('/api/logs?limit=100', lambda item: any('[PROXY] client failed' in line for line in item.get('lines', [])))
        assert not any('[PROXY] listener started' in line for line in logs['lines'])
        assert 'private-proxy-token' not in json.dumps(logs)
    finally:
        if proc.popen.poll() is None:
            os.killpg(proc.popen.pid, signal.SIGTERM)
        proc.popen.wait(timeout=8)
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("case_name", BASIC_CASES)
def test_overlay_e2e_basic(case_name: str, tmp_path: Path) -> None:
    run_case(CASES[case_name], tmp_path, CASE_INDEX_BASE_BASIC + ALL_CASES.index(case_name))


MIXED_RUNTIME_BASIC_CASES = [
    'case01_udp_over_own_udp_ipv4',
    'case04_tcp_over_own_udp_clients_ipv4',
]


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('runtime_mode', ['swift-server-python-client', 'python-server-swift-client'])
@pytest.mark.parametrize('case_name', MIXED_RUNTIME_BASIC_CASES)
def test_overlay_e2e_basic_mixed_runtime_myudp(case_name: str, runtime_mode: str, tmp_path: Path) -> None:
    _require_macos_swift_host_runner()
    case = CASES[case_name]
    if case_name == 'case04_tcp_over_own_udp_clients_ipv4':
        case = replace(case, name='case04_tcp_over_own_udp_clients_ipv4_mixed')
    run_case(
        case,
        tmp_path,
        case_index=CASE_INDEX_BASE_BASIC + ALL_CASES.index(case_name),
        runtime_mode=runtime_mode,
    )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_python_server_linux_native_client_myudp_basic(tmp_path: Path) -> None:
    """The user-facing myUDP TCP-service smoke case with the built Linux CLI."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux-native overlay runtime mode requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux-native overlay runtime mode requires swift on PATH')
    run_case(
        CASES['case04_tcp_over_own_udp_clients_ipv4'],
        tmp_path,
        case_index=CASE_INDEX_BASE_BASIC + ALL_CASES.index('case04_tcp_over_own_udp_clients_ipv4'),
        runtime_mode='python-server-linux-native-client',
    )


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    'runtime_mode',
    [
        pytest.param('python-python', id='python-client'),
        pytest.param('python-server-linux-native-client', id='linux-swift-client'),
    ],
)
def test_overlay_e2e_myudp_receive_idle_client_parity(
    runtime_mode: str,
    tmp_path: Path,
) -> None:
    """A myUDP client must not terminally fail after receive-side idleness.

    This deliberately executes the same Python-server case with either the
    Python or foreground Linux Swift client, including the Linux-native
    receive-idle configuration surface.
    """
    if runtime_mode == 'python-server-linux-native-client':
        if not sys.platform.startswith('linux'):
            pytest.skip('Linux Swift process E2E coverage requires Linux')
        if not shutil.which('swift'):
            pytest.skip('Linux Swift process E2E coverage requires swift on PATH')

    case_index = 620
    base_case = CASES['case04_tcp_over_own_udp_clients_ipv4']
    client_args = list(base_case.bridge_client_args)
    if runtime_mode == 'python-server-linux-native-client':
        # This is presently a Linux-native-only test surface. Python has no
        # corresponding receive-idle disconnect knob and simply stays up.
        client_args += ['--secure-link-receive-idle-timeout-ms', '750']
    case = replace(
        base_case,
        name=f'{base_case.name}_quiet_connected_client_parity',
        bridge_client_args=client_args,
    )
    case = materialize_case_ports(case, case_index)
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=tmp_path / f'{case.name}_bounce.log',
    )
    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None
    try:
        bounce.start()
        server_spec, client_spec = build_commands(
            case,
            tmp_path,
            case_index,
            enable_admin=True,
            runtime_mode=runtime_mode,
        )
        server_name, server_cmd, server_env, server_admin = server_spec
        client_name, client_cmd, client_env, client_admin = client_spec
        server_proc = start_proc(
            f'{case.name}_{server_name}', server_cmd, tmp_path,
            env_extra=server_env, admin_port=server_admin,
        )
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        client_proc = start_proc(
            f'{case.name}_{client_name}', client_cmd, tmp_path,
            env_extra=client_env, admin_port=client_admin,
        )
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        server_proc, client_proc = wait_both_connected(
            server_proc, client_proc, tmp_path, timeout=20.0,
        )

        # Remove the peer after a successful connection. The parity contract
        # is that an enabled myUDP client remains non-terminal while its Core
        # timers handle an idle receive path.
        stop_proc(server_proc)
        server_proc = None
        time.sleep(5.0)
        status = try_get_status(client_proc.admin_port or 0)
        # A connected UDP socket can asynchronously report the listener's
        # ICMP port-unreachable after it is stopped.  Python leaves this in
        # its established epoch; Swift may immediately request a fresh epoch.
        # Both are valid only while the enabled client remains retryable.
        assert status_state(status) not in {'FAILED', 'STOPPED'}, (
            f'{runtime_mode} client entered a terminal state after myUDP receive idleness: {status!r}'
        )
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()


MIXED_RUNTIME_MYUDP_DELAY_LOSS_CASES = [
    'tc1a_drop_first_data_client_to_server',
    'tc5a_small_records_batched_and_recovered',
    'tc5b_small_records_reordered_and_duplicated',
    'tc10_full_missed_list_pressure',
]


LINUX_NATIVE_MYUDP_WINDOW_PRESSURE_CASES = [
    'tc11_64k_records_exceed_default_send_window',
]


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('runtime_mode', ['swift-server-python-client', 'python-server-swift-client'])
@pytest.mark.parametrize('case_name', MIXED_RUNTIME_MYUDP_DELAY_LOSS_CASES)
def test_overlay_e2e_mixed_runtime_myudp_delay_loss(case_name: str, runtime_mode: str, tmp_path: Path) -> None:
    _require_macos_swift_host_runner()
    run_case_myudp_delay_loss(
        MYUDP_DELAY_LOSS_CASES[case_name],
        tmp_path,
        CASE_INDEX_BASE_MYUDP_DELAY_LOSS + list(MYUDP_DELAY_LOSS_CASES.keys()).index(case_name),
        runtime_mode=runtime_mode,
    )


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('case_name', LINUX_NATIVE_MYUDP_WINDOW_PRESSURE_CASES)
def test_overlay_e2e_linux_native_python_myudp_window_pressure(case_name: str, tmp_path: Path) -> None:
    """Python listener and Linux client drain max-size records beyond one send window."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux-native overlay runtime mode requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux-native overlay runtime mode requires swift on PATH')
    run_case_myudp_delay_loss(
        MYUDP_DELAY_LOSS_CASES[case_name],
        tmp_path,
        CASE_INDEX_BASE_MYUDP_DELAY_LOSS + list(MYUDP_DELAY_LOSS_CASES.keys()).index(case_name),
        runtime_mode='python-server-linux-native-client',
    )


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('runtime_mode', ['swift-server-python-client', 'python-server-swift-client'])
def test_overlay_e2e_mixed_runtime_tcp_secure_link_psk_compress_happy_path(tmp_path: Path, runtime_mode: str) -> None:
    _require_macos_swift_host_runner()
    with secure_link_test_lock():
        case = replace(
            CASES['case04_tcp_over_own_udp_clients_ipv4'],
            name='case04_tcp_over_own_udp_clients_ipv4_secure_link_compress_mixed',
        )
        bounce = None
        server_proc = client_proc = None
        try:
            shared_secure_args = [
                '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                '--compress-layer',
                '--compress-layer-algo', 'zlib',
                '--compress-layer-level', '3',
                '--compress-layer-min-bytes', '64',
                '--compress-layer-types', 'data,data_frag',
            ]
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=988,
                secure_slot=34,
                server_extra_args=shared_secure_args,
                client_extra_args=shared_secure_args,
                runtime_mode=runtime_mode,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='myudp', authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='myudp', authenticated=True)
            compressible_payload = b'\x21' + (b'C' * 1400)
            wait_probe(case, payload=compressible_payload, expected=response_payload(compressible_payload), timeout=12.0)
            wait_peer_compress_layer_stats(
                client_proc.admin_port or 0,
                timeout=12.0,
                label='client',
                transport='myudp',
                enabled=True,
                minimum_applied_total=1,
            )
            wait_peer_compress_layer_stats(
                server_proc.admin_port or 0,
                timeout=12.0,
                label='server',
                transport='myudp',
                enabled=True,
            )
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ('transport', 'session_name', 'peer_key', 'port_key'),
    [
        ('tcp', 'tcp_session', 'tcp_peer', 'tcp_peer_port'),
        ('ws', 'ws_session', 'ws_peer', 'ws_peer_port'),
        ('myudp', 'udp_session', 'udp_peer', 'udp_peer_port'),
    ],
)
def test_overlay_e2e_python_peer_linux_swift_secure_link_psk_round_trip(
    tmp_path: Path,
    transport: str,
    session_name: str,
    peer_key: str,
    port_key: str,
) -> None:
    """Exercise the built Linux Swift client against an independent Python peer."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-e2e-psk'
    payload = b'overlay-e2e-python-to-linux-swift'
    peer = LinuxSwiftSecureLinkPeer(transport, psk)
    try:
        session = {peer_key: '127.0.0.1', port_key: peer.port}
        if transport == 'ws':
            session['ws_path'] = '/overlay'
            session['ws_tls'] = False
        runtime_config = {
            'runner': {'overlay_transport': transport},
            session_name: session,
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }
        config_path = tmp_path / f'linux_swift_{transport}_runtime.json'
        config_path.write_text(json.dumps(runtime_config), encoding='utf-8')
        completed = subprocess.run(
            [
                str(binary_path),
                '--runtime-config', str(config_path),
                '--runtime-probe', base64.b64encode(payload).decode('ascii'),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert base64.b64decode(completed.stdout.strip()) == b'python-e2e:' + payload
    finally:
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_linux_swift_address_sanitizer_reports_no_leaks(tmp_path: Path) -> None:
    """Run a real Python↔Swift overlay exchange and require a clean LSan exit.

    The dedicated CI lane supplies an AddressSanitizer-built native runner.
    LeakSanitizer runs when that process exits, so this must invoke the product
    directly instead of retaining it as a long-lived shared test fixture.
    """
    if not sys.platform.startswith('linux'):
        pytest.skip('LeakSanitizer qualification requires Linux')
    if os.environ.get('OBSTACLEBRIDGE_LSAN_REQUIRED') != '1':
        pytest.skip('set OBSTACLEBRIDGE_LSAN_REQUIRED=1 with an ASan-built runner')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-lsan-e2e-psk'
    payload = b'linux-swift-address-sanitizer-overlay-e2e'
    peer = LinuxSwiftSecureLinkPeer('myudp', psk)
    try:
        config_path = tmp_path / 'linux_swift_lsan_runtime.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': 'myudp'},
            'udp_session': {'udp_peer': '127.0.0.1', 'udp_peer_port': peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }), encoding='utf-8')
        environment = os.environ.copy()
        environment['ASAN_OPTIONS'] = 'detect_leaks=1:halt_on_error=1'
        environment['LSAN_OPTIONS'] = 'detect_leaks=1:exitcode=23'
        completed = subprocess.run(
            [
                str(binary_path), '--runtime-config', str(config_path),
                '--runtime-probe', base64.b64encode(payload).decode('ascii'),
            ],
            cwd=str(ROOT), env=environment, capture_output=True, text=True,
            timeout=30.0, check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert 'LeakSanitizer' not in completed.stderr
        assert base64.b64decode(completed.stdout.strip()) == b'python-e2e:' + payload
    finally:
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_linux_swift_address_sanitizer_webadmin_and_logging_report_no_leaks(tmp_path: Path) -> None:
    """Qualify foreground WebAdmin and local diagnostic logging under LSan."""
    if not sys.platform.startswith('linux'):
        pytest.skip('LeakSanitizer qualification requires Linux')
    if os.environ.get('OBSTACLEBRIDGE_LSAN_REQUIRED') != '1':
        pytest.skip('set OBSTACLEBRIDGE_LSAN_REQUIRED=1 with an ASan-built runner')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-lsan-webadmin-psk'
    peer = LinuxSwiftSecureLinkPeer('tcp', psk, keep_open=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        admin_port = int(reservation.getsockname()[1])
    config_path = tmp_path / 'linux_swift_lsan_webadmin_runtime.json'
    config_path.write_text(json.dumps({
        'runner': {'overlay_transport': 'tcp'},
        'tcp_session': {'tcp_peer': '127.0.0.1', 'tcp_peer_port': peer.port},
        'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        # Exercise the foreground process's bounded local diagnostic ring.
        # Native log-worker supervision has its own lifecycle qualification;
        # Foundation's Process implementation retains internal bookkeeping at
        # process exit, which would obscure ownership defects in this LSan
        # product-process probe.
        'channel_mux': {'log_channel_mux': 'DEBUG'},
    }), encoding='utf-8')
    proc = start_proc(
        'linux_swift_lsan_webadmin',
        [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '45'],
        tmp_path,
        env_extra={
            'ASAN_OPTIONS': 'detect_leaks=1:halt_on_error=1',
            'LSAN_OPTIONS': 'detect_leaks=1:exitcode=23',
        },
        admin_port=admin_port,
    )
    try:
        assert wait_admin_up(admin_port, timeout=20)['ok'] is True
        _, status = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=2)
        assert status['logging_worker']['state'] == 'off'
        _, metadata = fetch_json(f'http://127.0.0.1:{admin_port}/api/meta', timeout=2)
        assert metadata['app'] == 'ObstacleBridgeLinux'
        assert 'dashboard_enabled' not in metadata
        assert 'milestone' not in metadata
        _, logs = fetch_json(f'http://127.0.0.1:{admin_port}/api/logs?limit=20', timeout=2)
        assert logs['available'] is True
        assert logs['source'] == 'local'
        assert any('runtime.lifecycle' in line for line in logs['lines'])
        _, live = fetch_json(f'http://127.0.0.1:{admin_port}/api/live?topic=status', timeout=2)
        assert live['app'] == 'ObstacleBridgeLinux'
    finally:
        stop_proc(proc)
        peer.close()
    return_code = proc.popen.wait(timeout=15)
    process_log = proc.log_path.read_text(errors='replace')
    assert return_code == 0, process_log
    assert 'LeakSanitizer' not in process_log


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_linux_swift_address_sanitizer_tun_helper_reports_no_leaks(tmp_path: Path) -> None:
    """Qualify the Linux Swift helper's authenticated IPC lifecycle under LSan."""
    if not sys.platform.startswith('linux'):
        pytest.skip('LeakSanitizer qualification requires Linux')
    if os.environ.get('OBSTACLEBRIDGE_LSAN_REQUIRED') != '1':
        pytest.skip('set OBSTACLEBRIDGE_LSAN_REQUIRED=1 with an ASan-built runner')
    binary_path = _linux_swift_runner_binary()
    socket_path = tmp_path / 'linux_swift_lsan_tun_helper.sock'
    session_token = 'linux-swift-lsan-tun-helper-token'
    proc = start_proc(
        'linux_swift_lsan_tun_helper',
        [str(binary_path), '--tun-helper-server', str(socket_path), session_token, '--idle-sec', '5'],
        tmp_path,
        env_extra={
            'ASAN_OPTIONS': 'detect_leaks=1:halt_on_error=1',
            'LSAN_OPTIONS': 'detect_leaks=1:exitcode=23',
        },
    )
    try:
        deadline = time.monotonic() + 10.0
        while not socket_path.exists() and time.monotonic() < deadline:
            assert_running(proc)
            time.sleep(0.05)
        assert socket_path.exists(), proc.log_path.read_text(errors='replace')

        async def snapshot_then_stop() -> dict[str, Any]:
            client = TunHelperClient(socket_path=str(socket_path), session_token=session_token, response_timeout_s=3.0)
            await client.connect()
            try:
                snapshot = await client.snapshot()
                stopped = await client.request('STOP')
                assert stopped.op == 'STOP_OK'
                return snapshot
            finally:
                await client.close()

        snapshot = asyncio.run(snapshot_then_stop())
        assert snapshot['backend'] == 'linux-swift-native'
    finally:
        # STOP is protocol-owned above. Retain a safety net for a failed
        # handshake so this test cannot strand a process in developer runs.
        if proc.popen.poll() is None:
            stop_proc(proc)
    return_code = proc.popen.wait(timeout=15)
    process_log = proc.log_path.read_text(errors='replace')
    assert return_code == 0, process_log
    assert 'LeakSanitizer' not in process_log


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_python_peer_linux_swift_myudp_runtime_probe_recovers_repeated_dropped_application_data(tmp_path: Path) -> None:
    """The foreground Linux executable drives Core retransmission after repeated loss."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-myudp-loss-psk'
    payload = b'linux-swift-myudp-runtime-loss-recovery'
    peer = LinuxSwiftSecureLinkPeer('myudp', psk, drop_myudp_application_data_count=2)
    try:
        runtime_config = {
            'runner': {'overlay_transport': 'myudp'},
            'udp_session': {'udp_peer': '127.0.0.1', 'udp_peer_port': peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }
        config_path = tmp_path / 'linux_swift_myudp_loss_runtime.json'
        config_path.write_text(json.dumps(runtime_config), encoding='utf-8')
        completed = subprocess.run(
            [
                str(binary_path),
                '--runtime-config', str(config_path),
                '--runtime-probe', base64.b64encode(payload).decode('ascii'),
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert base64.b64decode(completed.stdout.strip()) == b'python-e2e:' + payload
    finally:
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_python_peer_linux_swift_myudp_runtime_probe_reassembles_reordered_reply(tmp_path: Path) -> None:
    """The foreground Linux executable reassembles a reordered Core DATA stream."""
    if not sys.platform.startswith('linux') or not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires Linux and swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-myudp-reorder-psk'
    payload = b'r' * 3_000
    peer = LinuxSwiftSecureLinkPeer('myudp', psk, reorder_myudp_application_reply=True)
    try:
        config_path = tmp_path / 'linux_swift_myudp_reorder_runtime.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': 'myudp'},
            'udp_session': {'udp_peer': '127.0.0.1', 'udp_peer_port': peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }), encoding='utf-8')
        completed = subprocess.run([str(binary_path), '--runtime-config', str(config_path), '--runtime-probe', base64.b64encode(payload).decode('ascii')], cwd=str(ROOT), capture_output=True, text=True, timeout=15.0, check=False)
        assert completed.returncode == 0, completed.stderr
        assert base64.b64decode(completed.stdout.strip()) == b'python-e2e:' + payload
    finally:
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_python_peer_linux_swift_myudp_runtime_probe_survives_delayed_reply(tmp_path: Path) -> None:
    """The foreground Linux executable accepts delayed Core myUDP delivery."""
    if not sys.platform.startswith('linux') or not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires Linux and swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-myudp-delay-psk'
    payload = b'linux-swift-myudp-delayed-reply'
    peer = LinuxSwiftSecureLinkPeer('myudp', psk, delay_myudp_application_reply_seconds=0.25)
    try:
        config_path = tmp_path / 'linux_swift_myudp_delay_runtime.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': 'myudp'},
            'udp_session': {'udp_peer': '127.0.0.1', 'udp_peer_port': peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }), encoding='utf-8')
        completed = subprocess.run([str(binary_path), '--runtime-config', str(config_path), '--runtime-probe', base64.b64encode(payload).decode('ascii')], cwd=str(ROOT), capture_output=True, text=True, timeout=15.0, check=False)
        assert completed.returncode == 0, completed.stderr
        assert base64.b64decode(completed.stdout.strip()) == b'python-e2e:' + payload
    finally:
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_python_peer_linux_swift_myudp_runtime_probe_recovers_composed_faults_and_control_idle(tmp_path: Path) -> None:
    """The foreground Linux client preserves a Core stream through composed faults."""
    if not sys.platform.startswith('linux') or not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires Linux and swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-myudp-composed-faults-psk'
    payload = b'c' * 3_000
    peer = LinuxSwiftSecureLinkPeer(
        'myudp',
        psk,
        drop_myudp_application_data_count=2,
        reorder_myudp_application_reply=True,
        duplicate_myudp_application_reply=True,
        send_myudp_idle_before_application_reply=True,
        delay_myudp_application_reply_seconds=0.25,
    )
    try:
        config_path = tmp_path / 'linux_swift_myudp_composed_faults_runtime.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': 'myudp'},
            'udp_session': {'udp_peer': '127.0.0.1', 'udp_peer_port': peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }), encoding='utf-8')
        completed = subprocess.run(
            [
                str(binary_path), '--runtime-config', str(config_path),
                '--runtime-probe', base64.b64encode(payload).decode('ascii'),
            ],
            cwd=str(ROOT), capture_output=True, text=True, timeout=20.0, check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert base64.b64decode(completed.stdout.strip()) == b'python-e2e:' + payload
        assert peer.myudp_control_frames_received >= 1
        assert peer.myudp_idle_frames_received >= 1
    finally:
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ('transport', 'session_name', 'peer_key', 'port_key'),
    [
        ('tcp', 'tcp_session', 'tcp_peer', 'tcp_peer_port'),
        ('ws', 'ws_session', 'ws_peer', 'ws_peer_port'),
        ('myudp', 'udp_session', 'udp_peer', 'udp_peer_port'),
    ],
)
def test_overlay_e2e_python_peer_linux_swift_foreground_runtime_lifecycle(
    tmp_path: Path,
    transport: str,
    session_name: str,
    peer_key: str,
    port_key: str,
) -> None:
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-live-runtime-psk'
    peer = LinuxSwiftSecureLinkPeer(transport, psk, keep_open=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as admin_socket:
        admin_socket.bind(('127.0.0.1', 0))
        admin_port = int(admin_socket.getsockname()[1])
    proc = None
    try:
        config_path = tmp_path / 'linux_swift_live_runtime.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': transport},
            session_name: {peer_key: '127.0.0.1', port_key: peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
        }), encoding='utf-8')
        proc = start_proc(
            'linux_swift_foreground_runtime',
            [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '20'],
            tmp_path,
            admin_port=admin_port,
        )
        end = time.time() + 10.0
        status = None
        while time.time() < end:
            try:
                _code, status = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1.0)
            except Exception:
                status = None
            if status and status.get('app_ready') is True and status.get('transport_state') == 'connected':
                break
            time.sleep(0.1)
        assert status and status.get('app_ready') is True, f'Linux Swift runtime did not become ready: {status!r}'
        assert status.get('connection_layers', [])[1].get('authenticated') is True
        assert_running(proc)
    finally:
        if proc is not None:
            if proc.popen.poll() is None:
                os.killpg(proc.popen.pid, signal.SIGTERM)
            assert proc.popen.wait(timeout=5.0) == 0
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ('transport', 'session_name', 'peer_key', 'port_key'),
    [
        ('tcp', 'tcp_session', 'tcp_peer', 'tcp_peer_port'),
        ('ws', 'ws_session', 'ws_peer', 'ws_peer_port'),
        ('myudp', 'udp_session', 'udp_peer', 'udp_peer_port'),
    ],
)
@pytest.mark.parametrize('service_protocol', ['tcp', 'udp'])
def test_overlay_e2e_python_peer_linux_swift_service_round_trip(
    tmp_path: Path,
    service_protocol: str,
    transport: str,
    session_name: str,
    peer_key: str,
    port_key: str,
) -> None:
    """The built foreground client owns a TCP/UDP listener and returns mux data."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-service-e2e-psk'
    peer = LinuxSwiftSecureLinkPeer(transport, psk, keep_open=True, mux_echo=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        service_port = int(reservation.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        admin_port = int(reservation.getsockname()[1])
    proc = None
    try:
        config_path = tmp_path / f'linux_swift_{service_protocol}_service_runtime.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': transport},
            session_name: {peer_key: '127.0.0.1', port_key: peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
            'own_servers': [{
                'name': f'python-reference-{service_protocol}-echo',
                'listen': {'protocol': service_protocol, 'bind': '127.0.0.1', 'port': service_port},
                'target': {'protocol': service_protocol, 'host': '127.0.0.1', 'port': 7},
            }],
        }), encoding='utf-8')
        if transport == 'ws':
            runtime_config = json.loads(config_path.read_text(encoding='utf-8'))
            runtime_config[session_name]['ws_path'] = '/overlay'
            runtime_config[session_name]['ws_tls'] = False
            config_path.write_text(json.dumps(runtime_config), encoding='utf-8')
        proc = start_proc(
            f'linux_swift_{service_protocol}_service',
            [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '20'],
            tmp_path,
            admin_port=admin_port,
        )
        end = time.time() + 10.0
        status = None
        while time.time() < end:
            try:
                _code, status = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1.0)
            except Exception:
                status = None
            if status and status.get('app_ready') is True:
                break
            time.sleep(0.1)
        assert status and status.get('app_ready') is True, status
        socket_type = socket.SOCK_STREAM if service_protocol == 'tcp' else socket.SOCK_DGRAM
        with socket.socket(socket.AF_INET, socket_type) as client:
            client.settimeout(3.0)
            client.connect(('127.0.0.1', service_port))
            client.settimeout(3.0)
            payload = f'linux-swift-{service_protocol}-service'.encode('ascii')
            if service_protocol == 'tcp':
                client.sendall(payload)
            else:
                client.send(payload)
            assert client.recv(len(payload)) == payload
        _code, status = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1.0)
        assert int(status['channel_mux'][f'{service_protocol}_opened_total']) >= 1
    finally:
        if proc is not None and proc.popen.poll() is None:
            os.killpg(proc.popen.pid, signal.SIGTERM)
            assert proc.popen.wait(timeout=5.0) == 0
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_python_peer_linux_swift_remote_catalog_listener_round_trip(tmp_path: Path) -> None:
    """RS3 replay from the peer installs the requested remote TCP listener."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = b'linux-swift-remote-catalog-e2e-psk'
    peer = LinuxSwiftSecureLinkPeer('tcp', psk, keep_open=True, mux_echo=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        service_port = int(reservation.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        admin_port = int(reservation.getsockname()[1])
    proc = None
    try:
        config_path = tmp_path / 'linux_swift_remote_catalog_runtime.json'
        remote_service = {
            'name': 'python-requested-tcp-echo',
            'listen': {'protocol': 'tcp', 'bind': '127.0.0.1', 'port': service_port},
            'target': {'protocol': 'tcp', 'host': '127.0.0.1', 'port': 7},
        }
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': 'tcp'},
            'tcp_session': {'tcp_peer': '127.0.0.1', 'tcp_peer_port': peer.port},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk.decode('ascii')},
            'remote_servers': [remote_service],
        }), encoding='utf-8')
        proc = start_proc(
            'linux_swift_remote_catalog_service',
            [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(admin_port), '--hold-sec', '20'],
            tmp_path,
            admin_port=admin_port,
        )
        end = time.time() + 10.0
        while time.time() < end:
            try:
                with socket.create_connection(('127.0.0.1', service_port), timeout=0.2) as client:
                    client.settimeout(3.0)
                    payload = b'linux-swift-remote-catalog'
                    client.sendall(payload)
                    assert client.recv(len(payload)) == payload
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError('remote catalog listener did not become available')
    finally:
        if proc is not None and proc.popen.poll() is None:
            os.killpg(proc.popen.pid, signal.SIGTERM)
            assert proc.popen.wait(timeout=5.0) == 0
        peer.close()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('service_protocol', ['tcp', 'udp'])
@pytest.mark.parametrize('overlay_transport', ['tcp', 'ws', 'myudp'])
def test_overlay_e2e_python_runtime_linux_swift_service_round_trip(tmp_path: Path, service_protocol: str, overlay_transport: str) -> None:
    """Swift TCP/UDP services interoperate with each admitted Python runtime."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = 'linux-swift-python-runtime-service-psk'
    allocated_ports: set[int] = set()

    def reserve_worker_port(slot: int) -> int:
        port = alloc_admin_port(
            allocated_ports,
            case_index=900 + slot,
            host_pair=('127.0.0.1', '::1'),
        )
        allocated_ports.add(port)
        return port

    overlay_port, service_port, remote_service_port, target_port, python_admin, swift_admin = [
        reserve_worker_port(slot) for slot in range(6)
    ]
    bounce = BounceBackServer('linux_swift_python_runtime_target', service_protocol, '127.0.0.1', target_port, tmp_path / 'linux_swift_python_runtime_target.log')
    server_proc = swift_proc = None
    try:
        bounce.start()
        if overlay_transport == 'tcp':
            python_transport_args = ['--tcp-bind', '127.0.0.1', '--tcp-own-port', str(overlay_port)]
            swift_session = {'tcp_peer': '127.0.0.1', 'tcp_peer_port': overlay_port}
            swift_session_name = 'tcp_session'
        elif overlay_transport == 'ws':
            python_transport_args = ['--ws-bind', '127.0.0.1', '--ws-own-port', str(overlay_port)]
            swift_session = {'ws_peer': '127.0.0.1', 'ws_peer_port': overlay_port, 'ws_tls': False, 'ws_path': '/'}
            swift_session_name = 'ws_session'
        else:
            python_transport_args = ['--udp-bind', '127.0.0.1', '--udp-own-port', str(overlay_port)]
            swift_session = {'udp_peer': '127.0.0.1', 'udp_peer_port': overlay_port}
            swift_session_name = 'udp_session'
        python_config = tmp_path / 'linux_swift_python_runtime_server.json'
        python_config.write_text('{}', encoding='utf-8')
        python_server_command = bridge_entrypoint() + [
                '--config', str(python_config),
                '--overlay-transport', overlay_transport, *python_transport_args,
                '--admin-web', '--admin-web-bind', '127.0.0.1', '--admin-web-port', str(python_admin),
                '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', psk,
                '--no-compress-layer',
                '--channel-mux-egress', '{"mode":"direct"}',
                '--channel-mux-listener-publish-remote-services',
                '--remote-servers', json.dumps({
                    'name': f'python-to-swift-{service_protocol}',
                    'listen': {'protocol': service_protocol, 'bind': '127.0.0.1', 'port': remote_service_port},
                    'target': {'protocol': service_protocol, 'host': '127.0.0.1', 'port': target_port},
                }),
                '--tun-execution-mode', 'inline', '--no-tun-enabled-on-startup',
            ]
        server_proc = start_proc(
            'linux_swift_python_runtime_server',
            python_server_command,
            tmp_path,
            admin_port=python_admin,
        )
        # The Python listener admits one overlay session; a readiness
        # socket would consume that session before the Swift client can start.
        time.sleep(0.3)
        config_path = tmp_path / 'linux_swift_python_runtime_client.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': overlay_transport},
            swift_session_name: swift_session,
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk},
            'own_servers': [{
                'name': f'swift-to-python-{service_protocol}',
                'listen': {'protocol': service_protocol, 'bind': '127.0.0.1', 'port': service_port},
                'target': {'protocol': service_protocol, 'host': '127.0.0.1', 'port': target_port},
            }],
        }), encoding='utf-8')
        swift_proc = start_proc(
            'linux_swift_python_runtime_client',
            [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(swift_admin), '--hold-sec', '20'],
            tmp_path,
            admin_port=swift_admin,
        )
        end = time.time() + 12.0
        last_status: dict[str, object] = {}
        while time.time() < end:
            try:
                _code, status = fetch_json(f'http://127.0.0.1:{swift_admin}/api/status', timeout=1.0)
                last_status = status
                if status.get('app_ready') is True:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            server_tail = server_proc.log_path.read_text(errors='replace')[-6000:] if server_proc.log_path.exists() else ''
            swift_tail = swift_proc.log_path.read_text(errors='replace')[-6000:] if swift_proc.log_path.exists() else ''
            raise AssertionError(
                f'Linux Swift client did not authenticate against Python runtime: {last_status}\n'
                f'--- Python runtime tail ---\n{server_tail}\n'
                f'--- Swift client tail ---\n{swift_tail}'
            )
        socket_type = socket.SOCK_STREAM if service_protocol == 'tcp' else socket.SOCK_DGRAM
        # App readiness confirms the protected overlay.  The accepted catalog
        # is applied asynchronously, so a TCP listener may bind shortly
        # afterwards.  Linux can also report ECONNABORTED while that listener
        # is transitioning.  A failed connect leaves its socket unusable, so
        # every readiness attempt needs a fresh client socket.
        listener_deadline = time.time() + 8.0
        while True:
            client = socket.socket(socket.AF_INET, socket_type)
            client.settimeout(4.0)
            try:
                client.connect(('127.0.0.1', service_port))
                break
            except (ConnectionRefusedError, ConnectionAbortedError):
                client.close()
                if time.time() >= listener_deadline:
                    raise
                time.sleep(0.1)
        try:
            payload = b'linux-swift-to-python-runtime'
            if service_protocol == 'tcp':
                client.sendall(payload)
            else:
                client.send(payload)
            assert client.recv(len(payload)) == response_payload(payload)
        finally:
            client.close()

        # The real Python listener publishes an opt-in remote catalog. Swift
        # installs its listener and drives the reverse-direction service OPEN
        # / DATA path back through the Python runtime.
        remote_ready = False
        end = time.time() + 8.0
        while time.time() < end and not remote_ready:
            try:
                with socket.socket(socket.AF_INET, socket_type) as client:
                    client.settimeout(0.5)
                    client.connect(('127.0.0.1', remote_service_port))
                    payload = b'python-catalog-to-swift-service'
                    if service_protocol == 'tcp':
                        client.sendall(payload)
                    else:
                        client.send(payload)
                    remote_ready = client.recv(len(payload)) == response_payload(payload)
            except OSError:
                time.sleep(0.1)
        if not remote_ready:
            connection_snapshot: object = {}
            with contextlib.suppress(Exception):
                _code, connection_snapshot = fetch_json(
                    f'http://127.0.0.1:{swift_admin}/api/connections', timeout=1.0,
                )
            server_tail = server_proc.log_path.read_text(errors='replace')[-6000:] if server_proc.log_path.exists() else ''
            swift_tail = swift_proc.log_path.read_text(errors='replace')[-6000:] if swift_proc.log_path.exists() else ''
            raise AssertionError(
                'Swift remote catalog round trip failed\n'
                f'connections={connection_snapshot!r}\n'
                f'--- python server tail ---\n{server_tail}\n'
                f'--- Swift client tail ---\n{swift_tail}'
            )

        # An explicit empty RS3 catalog withdraws the previously published
        # listener without waiting for a reconnect. The Python Admin action is
        # the supported live catalog owner; Swift must stop its matching local
        # listener for every admitted lower transport.
        code, response = request_json(
            f'http://127.0.0.1:{python_admin}/api/channelmux/remote-services',
            method='POST', payload={'remote_servers': []}, timeout=2.0,
        )
        assert code == 200 and response.get('ok') is True
        withdrawn = False
        end = time.time() + 6.0
        while time.time() < end and not withdrawn:
            try:
                with socket.socket(socket.AF_INET, socket_type) as client:
                    client.settimeout(0.35)
                    client.connect(('127.0.0.1', remote_service_port))
                    payload = b'withdrawn-catalog-must-not-answer'
                    if service_protocol == 'tcp':
                        client.sendall(payload)
                    else:
                        client.send(payload)
                    withdrawn = client.recv(len(payload)) == b''
            except OSError:
                withdrawn = True
            if not withdrawn:
                time.sleep(0.1)
        assert withdrawn, 'Swift did not withdraw the live Python remote service catalog'

        # A lower-peer process loss must cancel the old Swift receive epoch,
        # reconnect with a fresh SecureLink session, recreate local service
        # ownership, and forward a later probe through the replacement Python
        # runtime process.
        os.killpg(server_proc.popen.pid, signal.SIGTERM)
        assert server_proc.popen.wait(timeout=5.0) in (0, 143)
        server_proc = start_proc(
            'linux_swift_python_runtime_server_restarted',
            python_server_command,
            tmp_path,
            admin_port=python_admin,
        )
        recovered = False
        end = time.time() + 12.0
        while time.time() < end and not recovered:
            try:
                with socket.socket(socket.AF_INET, socket_type) as client:
                    client.settimeout(0.5)
                    client.connect(('127.0.0.1', service_port))
                    payload = b'linux-swift-recovered-runtime'
                    if service_protocol == 'tcp':
                        client.sendall(payload)
                    else:
                        client.send(payload)
                    recovered = client.recv(len(payload)) == response_payload(payload)
            except OSError:
                time.sleep(0.1)
        assert recovered, 'Linux Swift service did not recover after Python runtime restart'
    finally:
        if swift_proc is not None and swift_proc.popen.poll() is None:
            os.killpg(swift_proc.popen.pid, signal.SIGTERM)
            assert swift_proc.popen.wait(timeout=5.0) == 0
        if server_proc is not None and server_proc.popen.poll() is None:
            os.killpg(server_proc.popen.pid, signal.SIGTERM)
            assert server_proc.popen.wait(timeout=5.0) in (0, 143)
        bounce.stop()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('client_runtime', ['swift', 'python'])
def test_overlay_e2e_myudp_tcp_service_survives_ten_live_rekeys(tmp_path: Path, client_runtime: str) -> None:
    """A persistent TCP service stream survives ten MyUDP rekeys in each runtime lane."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if client_runtime == 'swift' and not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    lsan_enabled = (
        client_runtime == 'swift'
        and os.environ.get('OBSTACLEBRIDGE_LSAN_REQUIRED') == '1'
    )
    sanitizer_env = (
        {
            'ASAN_OPTIONS': 'detect_leaks=1:halt_on_error=1',
            'LSAN_OPTIONS': 'detect_leaks=1:exitcode=23',
        }
        if lsan_enabled
        else None
    )

    with secure_link_test_lock():
        binary_path = _linux_swift_runner_binary() if client_runtime == 'swift' else None
        psk = f'linux-{client_runtime}-myudp-ten-rekeys-psk'
        allocated_ports: set[int] = set()

        def reserve_worker_port(slot: int) -> int:
            port = alloc_admin_port(
                allocated_ports,
                case_index=950 + slot,
                host_pair=('127.0.0.1', '::1'),
            )
            allocated_ports.add(port)
            return port

        overlay_port, service_port, target_port, python_admin, swift_admin = [
            reserve_worker_port(slot) for slot in range(5)
        ]
        bounce = BounceBackServer(
            'linux_swift_myudp_ten_rekeys_target', 'tcp', '127.0.0.1', target_port,
            tmp_path / 'linux_swift_myudp_ten_rekeys_target.log',
        )
        server_proc = client_proc = None
        try:
            bounce.start()
            python_config = tmp_path / 'linux_swift_myudp_ten_rekeys_server.json'
            python_config.write_text('{}', encoding='utf-8')
            python_server_command = bridge_entrypoint() + [
                '--config', str(python_config),
                '--overlay-transport', 'myudp', '--udp-bind', '127.0.0.1', '--udp-own-port', str(overlay_port),
                '--admin-web', '--admin-web-bind', '127.0.0.1', '--admin-web-port', str(python_admin),
                '--log', 'DEBUG', '--console-level', 'DEBUG',
                '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', psk,
                '--no-compress-layer', '--channel-mux-egress', '{"mode":"direct"}',
                # Preserve the listener's MyUDP state/RTT transitions with the
                # test artefacts; this is essential when a cross-runtime lane
                # tears down a healthy-looking TCP stream.
                '--log-udp-session', 'DEBUG', '--log-channel-mux', 'DEBUG',
                '--tun-execution-mode', 'inline', '--no-tun-enabled-on-startup',
            ]
            server_proc = start_proc(
                'linux_swift_myudp_ten_rekeys_python', python_server_command, tmp_path, admin_port=python_admin,
            )
            time.sleep(0.3)

            client_service = {
                'name': f'{client_runtime}-myudp-ten-rekeys-tcp',
                'listen': {'protocol': 'tcp', 'bind': '127.0.0.1', 'port': service_port},
                'target': {'protocol': 'tcp', 'host': '127.0.0.1', 'port': target_port},
            }
            config_path = tmp_path / f'linux_{client_runtime}_myudp_ten_rekeys_client.json'
            config_path.write_text(json.dumps({
                'runner': {'overlay_transport': 'myudp'},
                'udp_session': {'udp_peer': '127.0.0.1', 'udp_peer_port': overlay_port},
                'secure_link': {
                    'secure_link_mode': 'psk',
                    'secure_link_psk': psk,
                    'secure_link_rekey_after_seconds': 20.0,
                },
                'channel_mux': {'log_channel_mux': 'DEBUG'},
                'debug_logging': {
                    'log_file': str(tmp_path / 'linux_swift_myudp_ten_rekeys_swift.debug.log'),
                    'file_level': 'DEBUG',
                },
                'own_servers': [client_service],
            }), encoding='utf-8')
            if client_runtime == 'swift':
                client_command = [
                    str(binary_path), '--runtime-config', str(config_path), '--run',
                    '--admin-port', str(swift_admin), '--hold-sec', '270',
                ]
            else:
                client_command = bridge_entrypoint() + [
                    '--config', str(config_path), '--overlay-transport', 'myudp',
                    '--udp-bind', '127.0.0.1', '--udp-peer', '127.0.0.1', '--udp-peer-port', str(overlay_port),
                    '--admin-web', '--admin-web-bind', '127.0.0.1', '--admin-web-port', str(swift_admin),
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', psk,
                    '--secure-link-rekey-after-seconds', '20.0', '--no-compress-layer',
                    '--channel-mux-egress', '{"mode":"direct"}', '--own-servers', json.dumps(client_service),
                    '--tun-execution-mode', 'inline', '--no-tun-enabled-on-startup',
                ]
            client_proc = start_proc(
                f'linux_{client_runtime}_myudp_ten_rekeys_client', client_command, tmp_path, admin_port=swift_admin,
                env_extra=sanitizer_env,
            )

            end = time.time() + 12.0
            while time.time() < end:
                try:
                    _code, status = fetch_json(f'http://127.0.0.1:{swift_admin}/api/status', timeout=1.0)
                    ready = status.get('app_ready') is True if client_runtime == 'swift' else status.get('peer_state') == 'CONNECTED'
                    if ready:
                        break
                except Exception:
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError(f'Linux {client_runtime} client did not authenticate against Python MyUDP runtime')

            listener_deadline = time.time() + 8.0
            while True:
                client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                client.settimeout(3.0)
                try:
                    client.connect(('127.0.0.1', service_port))
                    break
                except (ConnectionRefusedError, ConnectionAbortedError):
                    client.close()
                    if time.time() >= listener_deadline:
                        raise
                    time.sleep(0.1)

            def receive_exact(count: int) -> bytes:
                received = bytearray()
                while len(received) < count:
                    chunk = client.recv(count - len(received))
                    if not chunk:
                        raise AssertionError(f'TCP service closed after {sequence} successful exchanges')
                    received.extend(chunk)
                return bytes(received)

            sequence = 0
            rekeys_completed = 0
            deadline = time.time() + 240.0
            next_status_poll = 0.0
            secondary_stop = threading.Event()
            secondary_ready = threading.Event()
            secondary_done = threading.Event()
            secondary_errors: list[str] = []
            secondary_exchanges = [0]
            secondary_thread: Optional[threading.Thread] = None

            def run_second_tcp_client() -> None:
                """Keep an independent service channel active after rekey one."""
                secondary = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                secondary.settimeout(0.5)
                try:
                    secondary.connect(('127.0.0.1', service_port))
                    secondary_ready.set()
                    while not secondary_stop.is_set():
                        payload = b'\x03'
                        secondary.sendall(payload)
                        received = bytearray()
                        while len(received) < len(payload):
                            chunk = secondary.recv(len(payload) - len(received))
                            if not chunk:
                                raise AssertionError('second TCP service channel closed')
                            received.extend(chunk)
                        if bytes(received) != response_payload(payload):
                            raise AssertionError(f'second TCP service response mismatch: {bytes(received)!r}')
                        secondary_exchanges[0] += 1
                        secondary_stop.wait(0.025)
                except Exception as exc:
                    if not secondary_stop.is_set():
                        secondary_errors.append(repr(exc))
                    secondary_ready.set()
                finally:
                    secondary.close()
                    secondary_done.set()

            try:
                while time.time() < deadline and rekeys_completed < 10:
                    # The echo fixture transforms the first byte of every TCP
                    # read.  A one-byte request keeps each exchange
                    # deterministic even if TCP fragments the stream.
                    payload = b'\x01'
                    client.sendall(payload)
                    assert receive_exact(len(payload)) == response_payload(payload)
                    sequence += 1
                    time.sleep(0.025)

                    if time.monotonic() >= next_status_poll:
                        _code, peers = fetch_json(f'http://127.0.0.1:{swift_admin}/api/peers', timeout=1.0)
                        secure = dict((first_active_secure_link_row(peers, transport='myudp').get('secure_link') or {}))
                        rekeys_completed = int(secure.get('rekeys_completed_total') or 0)
                        next_status_poll = time.monotonic() + 0.25

                    if rekeys_completed >= 1 and secondary_thread is None:
                        secondary_thread = threading.Thread(target=run_second_tcp_client, daemon=True)
                        secondary_thread.start()
                        assert secondary_ready.wait(4.0), 'second TCP service channel did not connect after first rekey'
                    if secondary_errors:
                        raise AssertionError(f'second TCP client failed during rekey traffic: {secondary_errors[0]}')
            finally:
                secondary_stop.set()
                if secondary_thread is not None:
                    secondary_thread.join(timeout=3.0)
                client.close()

            assert sequence >= 10, 'test did not sustain enough bidirectional TCP traffic'
            assert secondary_thread is not None, 'test did not start the second TCP service channel after first rekey'
            assert secondary_done.is_set(), 'second TCP service channel did not stop cleanly'
            assert not secondary_errors, f'second TCP client failed during rekey traffic: {secondary_errors[0]}'
            assert secondary_exchanges[0] >= 10, 'second TCP client did not sustain enough bidirectional traffic'
            assert rekeys_completed >= 10, (
                f'{client_runtime} MyUDP runtime completed {rekeys_completed} rekeys during {sequence} '
                f'primary and {secondary_exchanges[0]} secondary bidirectional TCP exchanges; expected at least 10'
            )
            _code, peers = fetch_json(f'http://127.0.0.1:{swift_admin}/api/peers', timeout=1.0)
            secure = dict((first_active_secure_link_row(peers, transport='myudp').get('secure_link') or {}))
            # Fresh status can supersede event/trigger labels while this final
            # Admin snapshot is collected.  The completed counter is the
            # stable proof of every configured time-threshold rekey.
            assert int(secure.get('rekeys_completed_total') or 0) >= 10
        finally:
            if client_proc is not None and client_proc.popen.poll() is None:
                if lsan_enabled:
                    # LeakSanitizer only reports process-exit ownership after
                    # the runtime has drained its own shutdown path.  Do not
                    # terminate the ASan process before its Admin shutdown
                    # handler releases transports and service owners.
                    try:
                        code, body = post_json(
                            f'http://127.0.0.1:{swift_admin}/api/shutdown', timeout=2.0,
                        )
                        assert code == 200 and body.get('ok') is True
                        # Do not use stop_proc here: its eight-second fallback
                        # SIGTERM can interrupt the sanitizer's exit sweep.
                        assert client_proc.popen.wait(timeout=60.0) == 0
                    finally:
                        if client_proc.popen.poll() is None:
                            os.killpg(client_proc.popen.pid, signal.SIGTERM)
                            client_proc.popen.wait(timeout=15.0)
                else:
                    os.killpg(client_proc.popen.pid, signal.SIGTERM)
                    assert client_proc.popen.wait(timeout=5.0) in (0, 143)
            if server_proc is not None and server_proc.popen.poll() is None:
                os.killpg(server_proc.popen.pid, signal.SIGTERM)
                assert server_proc.popen.wait(timeout=5.0) in (0, 143)
            bounce.stop()
        if lsan_enabled:
            assert client_proc is not None
            process_log = client_proc.log_path.read_text(errors='replace')
            assert client_proc.popen.returncode == 0, process_log
            assert 'LeakSanitizer' not in process_log


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize('overlay_transport', ['tcp', 'ws'])
@pytest.mark.parametrize('service_protocol', ['tcp', 'udp'])
def test_overlay_e2e_linux_swift_listener_python_runtime_service_round_trip(tmp_path: Path, service_protocol: str, overlay_transport: str) -> None:
    """A Python client drives services owned by the Swift listener role."""
    if not sys.platform.startswith('linux'):
        pytest.skip('Linux Swift process E2E coverage requires Linux')
    if not shutil.which('swift'):
        pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    binary_path = _linux_swift_runner_binary()
    psk = 'linux-swift-listener-python-runtime-psk'
    allocated_ports: set[int] = set()
    def reserve_worker_port(slot: int) -> int:
        port = alloc_admin_port(
            allocated_ports,
            case_index=950 + slot,
            host_pair=('127.0.0.1', '::1'),
        )
        allocated_ports.add(port)
        return port
    overlay_port, service_port, target_port, swift_admin, python_admin = [reserve_worker_port(slot) for slot in range(5)]
    bounce = BounceBackServer('linux_swift_listener_python_target', service_protocol, '127.0.0.1', target_port, tmp_path / 'linux_swift_listener_python_target.log')
    swift_proc = python_proc = None
    try:
        bounce.start()
        session_name = 'tcp_session' if overlay_transport == 'tcp' else 'ws_session'
        own_port_key = 'tcp_own_port' if overlay_transport == 'tcp' else 'ws_own_port'
        config_path = tmp_path / f'linux_swift_{overlay_transport}_listener.json'
        config_path.write_text(json.dumps({
            'runner': {'overlay_transport': overlay_transport, 'listener_mode': True},
            session_name: {own_port_key: overlay_port, 'ws_path': '/overlay'},
            'secure_link': {'secure_link_mode': 'psk', 'secure_link_psk': psk},
            'own_servers': [{
                'name': f'swift-listener-{service_protocol}',
                'listen': {'protocol': service_protocol, 'bind': '127.0.0.1', 'port': service_port},
                'target': {'protocol': service_protocol, 'host': '127.0.0.1', 'port': target_port},
            }],
        }), encoding='utf-8')
        swift_proc = start_proc(f'linux_swift_{overlay_transport}_listener', [str(binary_path), '--runtime-config', str(config_path), '--run', '--admin-port', str(swift_admin), '--hold-sec', '30'], tmp_path, admin_port=swift_admin)
        time.sleep(0.25)
        python_config = tmp_path / 'linux_swift_tcp_listener_python_client.json'
        python_config.write_text('{}', encoding='utf-8')
        def start_python_client() -> Proc:
            transport_args = ([
                '--tcp-peer', '127.0.0.1', '--tcp-peer-port', str(overlay_port), '--tcp-bind', '127.0.0.1', '--tcp-own-port', '0',
            ] if overlay_transport == 'tcp' else [
                '--ws-peer', '127.0.0.1', '--ws-peer-port', str(overlay_port), '--ws-bind', '127.0.0.1', '--ws-own-port', '0', '--ws-path', '/overlay', '--ws-proxy-mode', 'off',
            ])
            return start_proc(f'linux_swift_{overlay_transport}_listener_python_client', bridge_entrypoint() + [
                '--config', str(python_config), '--overlay-transport', overlay_transport,
                *transport_args,
                '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', psk, '--no-compress-layer',
                '--channel-mux-egress', '{"mode":"direct"}', '--tun-execution-mode', 'inline', '--no-tun-enabled-on-startup',
                '--admin-web-port', str(python_admin),
            ], tmp_path)
        def wait_for_swift_ready() -> dict[str, object]:
            end = time.time() + 10.0
            status: dict[str, object] = {}
            while time.time() < end:
                try:
                    _code, status = fetch_json(f'http://127.0.0.1:{swift_admin}/api/status', timeout=0.5)
                    if status.get('app_ready') is True:
                        return status
                except OSError:
                    pass
                time.sleep(0.1)
            raise AssertionError(status)
        python_proc = start_python_client()
        status = wait_for_swift_ready()
        layers = status['connection_layers']
        assert isinstance(layers, list)
        assert next(layer for layer in layers if layer['name'] == 'secure_link')['authenticated'] is True
        _code, peers_doc = fetch_json(f'http://127.0.0.1:{swift_admin}/api/peers', timeout=0.5)
        peers = peers_doc.get('peers', peers_doc) if isinstance(peers_doc, dict) else peers_doc
        assert isinstance(peers, list)
        assert len(peers) == 1
        assert {key: peers[0][key] for key in ('peer_id', 'transport', 'state', 'app_ready', 'configured_candidates', 'active_host', 'port', 'failure_reason')} == {
            'peer_id': 'configured-peer', 'transport': overlay_transport,
            'state': 'connected', 'app_ready': True,
            'configured_candidates': ['listener'], 'active_host': 'listener',
            'port': overlay_port, 'failure_reason': None,
        }
        socket_type = socket.SOCK_STREAM if service_protocol == 'tcp' else socket.SOCK_DGRAM
        def assert_service_round_trip(payload: bytes) -> None:
            with socket.socket(socket.AF_INET, socket_type) as client:
                client.settimeout(4.0); client.connect(('127.0.0.1', service_port))
                if service_protocol == 'tcp': client.sendall(payload)
                else: client.send(payload)
                assert client.recv(len(payload)) == response_payload(payload)
        assert_service_round_trip(b'python-client-to-swift-listener')
        concurrent_errors: list[BaseException] = []
        def concurrent_probe(index: int) -> None:
            try:
                assert_service_round_trip(f'concurrent-swift-listener-{index}'.encode())
            except BaseException as exc:
                concurrent_errors.append(exc)
        probes = [threading.Thread(target=concurrent_probe, args=(index,)) for index in range(2)]
        for probe in probes: probe.start()
        for probe in probes: probe.join(timeout=6.0)
        assert not any(probe.is_alive() for probe in probes)
        assert not concurrent_errors
        _code, service_status = fetch_json(f'http://127.0.0.1:{swift_admin}/api/status', timeout=0.5)
        mux_status = service_status['channel_mux']
        assert mux_status[f'{service_protocol}_opened_total'] >= 3
        assert service_status['receive_loop']['received_frames'] > 0
        assert psk not in json.dumps(service_status)
        os.killpg(python_proc.popen.pid, signal.SIGTERM)
        assert python_proc.popen.wait(timeout=5.0) in (0, 143)
        python_proc = start_python_client()
        assert wait_for_swift_ready()['app_ready'] is True
        # SecureLink readiness precedes service-channel re-registration after a
        # peer replacement, particularly for a WebSocket overlay carrying UDP.
        # Wait for the listener to accept the recovered service rather than
        # turning that short convergence window into a flaky refusal.
        recovery_payload = b'python-client-after-replacement'
        recovery_deadline = time.monotonic() + 10.0
        recovery_error: OSError | AssertionError | None = None
        while time.monotonic() < recovery_deadline:
            try:
                assert_service_round_trip(recovery_payload)
                recovery_error = None
                break
            except (OSError, AssertionError) as exc:
                recovery_error = exc
                time.sleep(0.1)
        assert recovery_error is None, f'Linux Swift service did not recover after Python runtime replacement: {recovery_error}'
    finally:
        for proc in (python_proc, swift_proc):
            if proc is not None and proc.popen.poll() is None:
                os.killpg(proc.popen.pid, signal.SIGTERM)
                assert proc.popen.wait(timeout=5.0) in (0, 143)
        bounce.stop()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("case_name", RECONNECT_CASES)
def test_overlay_e2e_reconnect(case_name: str, tmp_path: Path) -> None:
    run_case_reconnect(CASES[case_name], tmp_path, CASE_INDEX_BASE_RECONNECT + ALL_CASES.index(case_name))


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    'runtime_mode',
    [
        pytest.param('python-python', id='python'),
        pytest.param('swift-server-python-client', id='swift-server-python-client'),
        pytest.param('python-server-swift-client', id='python-server-swift-client'),
        pytest.param('python-server-linux-native-client', id='linux-swift-client'),
    ],
)
def test_overlay_e2e_ws_tcp_stream_survives_reconnect_without_secure_link(runtime_mode: str, tmp_path: Path) -> None:
    """A cleartext restored WebSocket must retain an established TCP service stream."""
    if runtime_mode in {'swift-server-python-client', 'python-server-swift-client'}:
        _require_macos_swift_host_runner()
    if runtime_mode == 'python-server-linux-native-client':
        if not sys.platform.startswith('linux'):
            pytest.skip('Linux Swift process E2E coverage requires Linux')
        if not shutil.which('swift'):
            pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    run_case_ws_tcp_stream_survives_reconnect(tmp_path, runtime_mode=runtime_mode)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    'runtime_mode',
    [
        pytest.param('python-python', id='python-client'),
        pytest.param('python-server-swift-client', id='swift-client'),
        pytest.param('python-server-linux-native-client', id='linux-swift-client'),
    ],
)
def test_overlay_e2e_ws_secure_tcp_stream_resumes_unconfirmed_random_bytes(
    runtime_mode: str,
    tmp_path: Path,
) -> None:
    """Python and Swift clients retain exact TCP bytes through WS recovery."""
    if runtime_mode == 'python-server-swift-client':
        _require_macos_swift_host_runner()
    if runtime_mode == 'python-server-linux-native-client':
        if not sys.platform.startswith('linux'):
            pytest.skip('Linux Swift process E2E coverage requires Linux')
        if not shutil.which('swift'):
            pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    # Keep the macOS Network.framework listener away from the cleartext
    # reconnect case while its previous TCP endpoint remains in TIME_WAIT.
    case_index = {
        'python-python': 672,
        'python-server-swift-client': 676,
        'python-server-linux-native-client': 680,
    }[runtime_mode]
    run_case_ws_tcp_stream_survives_reconnect(
        tmp_path,
        runtime_mode=runtime_mode,
        case_index=case_index,
        secure_link=True,
    )


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    "runtime_mode",
    [
        pytest.param("python-python", id="python-client"),
        pytest.param("python-server-swift-client", id="swift-client"),
        pytest.param("python-server-linux-native-client", id="linux-swift-client"),
    ],
)
def test_overlay_e2e_myudp_secure_tcp_stream_resumes_unconfirmed_random_bytes(
    runtime_mode: str,
    tmp_path: Path,
) -> None:
    """Python listener and Python/Swift peers retain TCP bytes through myUDP recovery."""
    if runtime_mode == "python-server-swift-client":
        _require_macos_swift_host_runner()
    if runtime_mode == "python-server-linux-native-client":
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux Swift process E2E coverage requires Linux")
        if not shutil.which("swift"):
            pytest.skip("Linux Swift process E2E coverage requires swift on PATH")
    # Each parameter owns separate Admin ports: Network.framework does not
    # reuse a just-closed listener port while the preceding Python case is in
    # TIME_WAIT.
    run_case_myudp_tcp_stream_survives_reconnect(
        tmp_path,
        runtime_mode=runtime_mode,
        case_index={
            "python-python": 660,
            "python-server-swift-client": 664,
            "python-server-linux-native-client": 668,
        }[runtime_mode],
    )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_tcp_stream_survives_reconnect(tmp_path: Path) -> None:
    """A TCP lower reconnect must preserve the established TCP service stream."""
    run_case_tcp_tcp_stream_survives_reconnect(tmp_path)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_quic_tcp_stream_survives_reconnect(tmp_path: Path) -> None:
    """A QUIC lower reconnect must preserve the established TCP service stream."""
    run_case_quic_tcp_stream_survives_reconnect(tmp_path)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_udp_peer_multi_host_prefers_ipv6_and_falls_back_to_ipv4(tmp_path: Path) -> None:
    def _run_multi_peer_case(case: Case, *, case_index: int, expected_client_peer: str) -> None:
        procs: List[Proc] = []
        bounce = BounceBackServer(
            name=f'{case.name}_bounce',
            proto=case.bounce_proto,
            bind_host=case.bounce_bind,
            port=case.bounce_port,
            log_path=tmp_path / f'{case.name}_bounce.log',
        )
        try:
            bounce.start()
            for name, cmd, env, admin_port in build_commands(case, tmp_path, case_index, enable_admin=True):
                proc = start_proc(f'{case.name}_{name}', cmd, tmp_path, env_extra=env, admin_port=admin_port)
                procs.append(proc)
                assert_running(proc)
                wait_admin_up(proc.admin_port or 0, timeout=10.0)
            server_proc, client_proc = wait_both_connected(procs[0], procs[1], tmp_path, timeout=30.0)
            wait_peer_row_visible(
                client_proc.admin_port or 0,
                transport='myudp',
                peer=expected_client_peer,
                state='connected',
                timeout=12.0,
                label=f'{case.name} client',
            )
            wait_peer_endpoint_visible(server_proc.admin_port or 0, timeout=12.0, label=f'{case.name} server', transport='myudp')
            wait_probe(case, timeout=8.0)
        finally:
            for proc in reversed(procs):
                stop_proc(proc)
            bounce.stop()

    prefer_case_index = 232
    prefer_case = materialize_case_ports(CASES['case02_udp_over_own_udp_overlay_ipv6_clients_ipv4'], prefer_case_index)
    prefer_ipv4_host = _loopback_ipv4_host(prefer_case_index)
    prefer_overlay_port = _listener_overlay_port(prefer_case, 'myudp')
    prefer_client_args = _replace_arg(prefer_case.bridge_client_args, '--udp-peer', f'[::1],{prefer_ipv4_host}')
    prefer_client_args = _replace_option_values(prefer_client_args, '--udp-peer-resolve-family', ['prefer-ipv6'])
    prefer_case = replace(
        prefer_case,
        name='case02_udp_over_own_udp_multi_peer_prefer_ipv6',
        bridge_client_args=prefer_client_args,
    )

    fallback_case_index = 233
    fallback_case = materialize_case_ports(CASES['case01_udp_over_own_udp_ipv4'], fallback_case_index)
    fallback_ipv4_host = _loopback_ipv4_host(fallback_case_index)
    fallback_overlay_port = _listener_overlay_port(fallback_case, 'myudp')
    fallback_client_args = _replace_arg(fallback_case.bridge_client_args, '--udp-peer', f'[::1],{fallback_ipv4_host}')
    fallback_client_args = _replace_option_values(fallback_client_args, '--udp-peer-resolve-family', ['prefer-ipv6'])
    fallback_case = replace(
        fallback_case,
        name='case01_udp_over_own_udp_multi_peer_fallback_ipv4',
        bridge_client_args=fallback_client_args,
    )

    _run_multi_peer_case(
        prefer_case,
        case_index=prefer_case_index,
        expected_client_peer=f'[::1]:{prefer_overlay_port}',
    )
    _run_multi_peer_case(
        fallback_case,
        case_index=fallback_case_index,
        expected_client_peer=f'{fallback_ipv4_host}:{fallback_overlay_port}',
    )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_structured_own_servers_lifecycle_hooks_execute(tmp_path: Path) -> None:
    case_index = 206
    case = materialize_case_ports(CASES['case01_udp_over_own_udp_ipv4'], case_index)
    hook_log = tmp_path / 'own_server_hook_events.jsonl'
    hook_writer = (
        "import json,os,pathlib;"
        "p=pathlib.Path(os.environ['OB_HOOK_OUT']);"
        "p.parent.mkdir(parents=True, exist_ok=True);"
        "evt=dict("
        "event=os.environ.get('OB_EVENT',''),"
        "role=os.environ.get('OB_ROLE',''),"
        "catalog=os.environ.get('OB_CATALOG',''),"
        "protocol=os.environ.get('OB_PROTOCOL',''),"
        "service_name=os.environ.get('OB_SERVICE_NAME',''),"
        "service_id=os.environ.get('OB_SERVICE_ID',''),"
        "channel_id=os.environ.get('OB_CHANNEL_ID','')"
        ");"
        "fp=p.open('a', encoding='utf-8');"
        "fp.write(json.dumps(evt,separators=(',',':'))+'\\n');"
        "fp.close()"
    )
    hook_cmd = {
        'argv': [sys.executable, '-c', hook_writer],
        'timeout_ms': 2000,
        'env': {
            'OB_HOOK_OUT': str(hook_log),
            'OB_EVENT': '{event}',
            'OB_ROLE': '{role}',
            'OB_CATALOG': '{catalog}',
            'OB_PROTOCOL': '{protocol}',
            'OB_SERVICE_NAME': '{service_name}',
            'OB_SERVICE_ID': '{service_id}',
            'OB_CHANNEL_ID': '{channel_id}',
        },
    }
    structured_own = json.dumps(
        {
            'name': 'hooked-own-udp',
            'listen': {'protocol': 'udp', 'bind': str(case.probe_bind or '0.0.0.0'), 'port': int(case.probe_port)},
            'target': {'protocol': 'udp', 'host': str(case.bounce_bind), 'port': int(case.bounce_port)},
            'lifecycle_hooks': {
                'listener': {
                    'on_created': hook_cmd,
                    'on_channel_connected': hook_cmd,
                }
            },
        },
        separators=(',', ':'),
    )

    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=tmp_path / f'{case.name}_bounce.log',
    )
    bounce.start()
    specs = build_commands(case, tmp_path, case_index, enable_admin=True)
    server_name, server_cmd, server_env, server_admin = specs[0]
    client_name, client_cmd, client_env, client_admin = specs[1]
    client_cmd = _replace_option_values(client_cmd, '--own-servers', [structured_own])

    server_proc = client_proc = None
    try:
        server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, tmp_path, env_extra=server_env, admin_port=server_admin)
        client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, tmp_path, env_extra=client_env, admin_port=client_admin)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
        wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
        wait_probe(case, payload=b'\x01hook-own', timeout=12.0)

        rows = _wait_jsonl_events(
            hook_log,
            lambda entries: (
                {'on_created', 'on_channel_connected'}.issubset({str(e.get('event') or '') for e in entries})
            ),
            timeout=12.0,
        )
        created_rows = [row for row in rows if row.get('event') == 'on_created']
        connected_rows = [row for row in rows if row.get('event') == 'on_channel_connected']
        assert created_rows and connected_rows
        assert all(row.get('role') == 'listener' for row in created_rows + connected_rows)
        assert all(row.get('catalog') == 'own_servers' for row in created_rows + connected_rows)
        assert all(row.get('protocol') == 'udp' for row in created_rows + connected_rows)
        assert all(row.get('service_name') == 'hooked-own-udp' for row in created_rows + connected_rows)
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_structured_remote_servers_udp_forwarding(tmp_path: Path) -> None:
    case_index = 207
    case = materialize_case_ports(CASES['case01_udp_over_own_udp_ipv4'], case_index)
    structured_remote = json.dumps(
        {
            'name': 'remote-udp-json',
            'listen': {'protocol': 'udp', 'bind': str(case.probe_bind or '0.0.0.0'), 'port': int(case.probe_port)},
            'target': {'protocol': 'udp', 'host': str(case.bounce_bind), 'port': int(case.bounce_port)},
        },
        separators=(',', ':'),
    )

    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=tmp_path / f'{case.name}_bounce.log',
    )
    bounce.start()
    specs = build_commands(case, tmp_path, case_index, enable_admin=True)
    server_name, server_cmd, server_env, server_admin = specs[0]
    client_name, client_cmd, client_env, client_admin = specs[1]
    client_cmd = _replace_option_values(client_cmd, '--own-servers', [])
    client_cmd = _replace_option_values(client_cmd, '--remote-servers', [structured_remote])

    server_proc = client_proc = None
    try:
        server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, tmp_path, env_extra=server_env, admin_port=server_admin)
        client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, tmp_path, env_extra=client_env, admin_port=client_admin)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
        wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
        wait_probe(case, payload=b'\x01remote-json', timeout=12.0)
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        bounce.stop()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("case_name", LISTENER_CASES)
def test_overlay_e2e_listener_two_clients(case_name: str, tmp_path: Path) -> None:
    run_case_two_peer_clients_listener(CASES[case_name], tmp_path, CASE_INDEX_BASE_LISTENER + ALL_CASES.index(case_name))


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("case_name", CONCURRENT_TCP_CHANNEL_CASES)
def test_overlay_e2e_concurrent_tcp_channels(case_name: str, tmp_path: Path) -> None:
    run_case_concurrent_tcp_channels(CASES[case_name], tmp_path, CASE_INDEX_BASE_CONCURRENT + ALL_CASES.index(case_name))


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_overlay_shares_throttled_downstream_bandwidth(tmp_path: Path) -> None:
    """Detect a single TCP channel monopolising a 10 kB/s overlay bottleneck.

    Four independent TCP origins sit behind bridge A.  Bridge B exposes one
    local TCP service per origin and the only overlay TCP connection is relayed
    through a 10 kB/s downstream throttle.  The origins wait until every
    request arrived before releasing their 100 kB responses, so connection
    setup cannot make one transfer win the bottleneck before the others exist.
    """
    lane_count = 4
    response_bytes = 100_000
    downstream_bytes_per_second = int(os.environ.get("OBSTACLEBRIDGE_E2E_THROTTLE_BYTES_PER_SECOND", "10000"))
    if downstream_bytes_per_second <= 0:
        raise RuntimeError("OBSTACLEBRIDGE_E2E_THROTTLE_BYTES_PER_SECOND must be positive")
    base_target_port = 45_000
    base_service_port = 45_100
    overlay_server_port = 45_200
    throttle_port = 45_201
    case = materialize_case_ports(
        Case(
            name='overlay_tcp_throttled_bandwidth_fairness',
            bounce_proto='tcp', bounce_bind='127.0.0.1', bounce_port=45_300,
            probe_proto='tcp', probe_host='127.0.0.1', probe_port=base_service_port, probe_bind='127.0.0.1',
            bridge_server_args=[
                '--overlay-transport', 'tcp', '--tcp-bind', '127.0.0.1', '--tcp-own-port', str(overlay_server_port),
                '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-file', 'bandwidth_bridge_a.txt',
            ],
            bridge_client_args=[
                '--overlay-transport', 'tcp', '--tcp-peer', '127.0.0.1', '--tcp-peer-port', str(throttle_port),
                '--tcp-bind', '127.0.0.1', '--tcp-own-port', '0', '--own-servers',
                *[
                    f'tcp,{base_service_port + lane},127.0.0.1,tcp,127.0.0.1,{base_target_port + lane}'
                    for lane in range(lane_count)
                ],
                '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-file', 'bandwidth_bridge_b.txt',
            ],
        ),
        CASE_INDEX_OVERLAY_TCP_BANDWIDTH_FAIRNESS,
    )
    server_overlay_port = int(case.bridge_server_args[case.bridge_server_args.index('--tcp-own-port') + 1])
    client_throttle_port = int(case.bridge_client_args[case.bridge_client_args.index('--tcp-peer-port') + 1])
    own_servers_index = case.bridge_client_args.index('--own-servers') + 1
    own_specs: list[list[str]] = []
    for raw_spec in case.bridge_client_args[own_servers_index:]:
        if raw_spec.startswith('--'):
            break
        own_specs.append([part.strip() for part in raw_spec.split(',')])
    if len(own_specs) != lane_count:
        raise RuntimeError(f'expected {lane_count} own TCP services, got {own_specs!r}')

    release_barrier = BulkTransferBarrier(lane_count)
    origins = [
        BulkTCPResponseServer(
            name=f'bandwidth_origin_{lane}', bind_host=spec[4], port=int(spec[5]),
            payload=bytes([0x41 + lane]) * response_bytes,
            release_barrier=release_barrier, log_path=tmp_path / f'bandwidth_origin_{lane}.log',
        )
        for lane, spec in enumerate(own_specs)
    ]
    throttle = RateLimitedTCPProxy(
        name='overlay_tcp_10kbps_downstream', listen_host=case.probe_host,
        listen_port=client_throttle_port, upstream_host=case.probe_host,
        upstream_port=server_overlay_port, downstream_bytes_per_second=downstream_bytes_per_second,
        log_path=tmp_path / 'overlay_tcp_10kbps_downstream.log',
    )
    server_proc: Optional[Proc] = None
    client_proc: Optional[Proc] = None
    server_spec, client_spec = build_commands(
        case, tmp_path, CASE_INDEX_OVERLAY_TCP_BANDWIDTH_FAIRNESS, enable_admin=True,
    )
    results: list[Optional[bytes]] = [None] * lane_count
    completed_after_release: list[Optional[float]] = [None] * lane_count
    received_lengths = [0] * lane_count
    errors: list[tuple[int, Exception]] = []
    start_event = threading.Event()

    def _download(lane: int, spec: list[str]) -> None:
        try:
            start_event.wait(timeout=5.0)
            with socket.create_connection((spec[2], int(spec[1])), timeout=10.0) as conn:
                # A deliberately serial mux can leave its final lane without a
                # byte for about 30 seconds.  Leave this larger than the whole
                # 40-second aggregate transfer so the fairness assertion below
                # reports the starvation pattern instead of a socket timeout.
                conn.settimeout(75.0)
                conn.sendall(f'GET lane {lane}'.encode('ascii'))
                received = bytearray()
                while len(received) < response_bytes:
                    chunk = conn.recv(min(16_384, response_bytes - len(received)))
                    if not chunk:
                        raise RuntimeError(f'lane {lane} closed after {len(received)} of {response_bytes} bytes')
                    received.extend(chunk)
                    received_lengths[lane] = len(received)
                results[lane] = bytes(received)
                if release_barrier.released_at is None:
                    raise RuntimeError('bulk response completed before the release barrier timestamp')
                completed_after_release[lane] = time.monotonic() - release_barrier.released_at
        except Exception as exc:
            errors.append((lane, exc))

    try:
        phase('1. Start four TCP origins and the aggregate 10 kB/s overlay throttle')
        for origin in origins:
            origin.start()
        throttle.start()

        phase('2. Start ObstacleBridge A and B through the throttled overlay TCP link')
        s_name, s_cmd, s_env, s_admin_port = server_spec
        server_proc = start_proc(f'{case.name}_{s_name}', s_cmd, tmp_path, env_extra=s_env, admin_port=s_admin_port)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        c_name, c_cmd, c_env, c_admin_port = client_spec
        client_proc = start_proc(f'{case.name}_{c_name}', c_cmd, tmp_path, env_extra=c_env, admin_port=c_admin_port)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        server_proc, client_proc = wait_both_connected(server_proc, client_proc, tmp_path, timeout=30.0)
        for spec in own_specs:
            wait_tcp_listen(spec[2], int(spec[1]), timeout=10.0)

        phase('3. Request four simultaneous 100 kB TCP downloads')
        threads = [threading.Thread(target=_download, args=(lane, spec), daemon=True) for lane, spec in enumerate(own_specs)]
        for thread in threads:
            thread.start()
        start_event.set()
        download_deadline = time.monotonic() + 80.0
        for thread in threads:
            thread.join(timeout=max(0.0, download_deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            raise RuntimeError(
                'timed out waiting for throttled parallel TCP downloads: '
                f'received_lengths={received_lengths!r}'
            )
        if errors:
            raise RuntimeError(
                f'throttled parallel TCP downloads failed: {errors!r}; '
                f'received_lengths={received_lengths!r}'
            )
        for lane, payload in enumerate(results):
            expected = bytes([0x41 + lane]) * response_bytes
            if payload != expected:
                raise RuntimeError(f'lane {lane} response mismatch: got={len(payload or b"")} expected={response_bytes}')

        completion_times = [value for value in completed_after_release if value is not None]
        if len(completion_times) != lane_count:
            raise RuntimeError(f'missing completion times: {completed_after_release!r}')
        earliest = min(completion_times)
        latest = max(completion_times)
        one_lane_seconds = response_bytes / downstream_bytes_per_second
        shared_seconds = (response_bytes * lane_count) / downstream_bytes_per_second
        log.info(
            'throttled TCP overlay fairness: completions=%s earliest=%.2fs latest=%.2fs '
            'one_lane=%.2fs shared=%.2fs', completion_times, earliest, latest, one_lane_seconds, shared_seconds,
        )
        print(
            'throttled TCP overlay fairness: '
            f'completions={[round(value, 2) for value in completion_times]!r} '
            f'one_lane={one_lane_seconds:.2f}s shared={shared_seconds:.2f}s'
        )
        # A FIFO/priority failure finishes one lane at roughly 10 seconds and
        # leaves the other three queued.  A mux that shares this single capped
        # tunnel cannot complete a 100 kB lane before the aggregate link has
        # carried a substantial fraction of all four responses.
        if earliest < one_lane_seconds * 1.6:
            raise AssertionError(
                'TCP overlay bandwidth starvation reproduced: '
                f'first 100 kB lane completed in {earliest:.2f}s on a {downstream_bytes_per_second} B/s '
                f'aggregate bottleneck; completions={completion_times!r}'
            )
        if latest > shared_seconds * 1.5:
            raise AssertionError(
                f'throttled TCP overlay exceeded the bounded shared transfer time: '
                f'latest={latest:.2f}s expected_about={shared_seconds:.2f}s completions={completion_times!r}'
            )
    finally:
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)
        throttle.stop()
        for origin in origins:
            origin.stop()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("case_name", list(MYUDP_DELAY_LOSS_CASES.keys()))
def test_overlay_e2e_myudp_delay_loss(case_name: str, tmp_path: Path) -> None:
    run_case_myudp_delay_loss(
        MYUDP_DELAY_LOSS_CASES[case_name],
        tmp_path,
        CASE_INDEX_BASE_MYUDP_DELAY_LOSS + list(MYUDP_DELAY_LOSS_CASES.keys()).index(case_name),
    )


class _MuxWireRelaySession:
    """Minimal connected Python session used to relay exact ChannelMux bytes.

    The MyUDP reliability layer is deliberately outside this helper: the
    regression is at the mux/overlay boundary after MyUDP has delivered a
    record.  Keeping the relay byte-for-byte makes the failing sequence small
    enough to diagnose while still exercising two independent Python muxes.
    """

    def __init__(self) -> None:
        self.sent: list[tuple[bytes, Optional[int]]] = []

    def is_connected(self) -> bool:
        return True

    def send_app(self, payload: bytes, peer_id: Optional[int] = None) -> int:
        self.sent.append((bytes(payload), peer_id))
        return len(payload)

    def get_max_app_payload_size(self) -> int:
        return 65535

    def get_connection_layers_snapshot(self) -> list[dict[str, object]]:
        return [{"connected": True, "app_ready": True, "transport": "myudp"}]

    def set_on_app_payload(self, _callback: Callable[..., object]) -> None:
        pass

    def set_on_peer_disconnect(self, _callback: Callable[..., object]) -> None:
        pass


@pytest.mark.integration
def test_overlay_e2e_python_myudp_tun_reopen_keeps_peer_data_counter_contiguous() -> None:
    """Reproduce the deployed Python→myUDP→Python TUN/TCP starvation edge.

    A listener has already emitted TUN DATA to one authenticated peer.  It
    subsequently re-announces that peer's retained TUN OPEN after a one-way
    traffic interval.  The receiving Python peer sees the counter-zero OPEN,
    then must accept the next DATA; otherwise TCP clients behind the TUN time
    out even though the MyUDP transport remains connected.
    """
    loop = asyncio.new_event_loop()
    sender_session = _MuxWireRelaySession()
    receiver_session = _MuxWireRelaySession()
    sender = ChannelMux(sender_session, loop)
    receiver = ChannelMux(receiver_session, loop)
    peer_id = 30
    chan_id = 1
    delivered: list[bytes] = []
    receiver._rx_tun = lambda _chan, mtype, body, peer_id=None: (  # type: ignore[method-assign]
        delivered.append(bytes(body)) if mtype == ChannelMux.MType.DATA else None
    )
    try:
        spec = ChannelMux.ServiceSpec(
            svc_id=1,
            l_proto="tun",
            l_bind="obtun-server",
            l_port=1600,
            r_proto="tun",
            r_host="obtun-client",
            r_port=1600,
        )
        # The deployed failure is a shared listener: its configured channel
        # has owner 0, but its active child binding sends DATA to peer_id.
        svc_key = ("local", 0, spec.svc_id)
        dev = ChannelMux.TunDevice(
            fd=-1,
            ifname="obtun-server",
            mtu=1600,
            service_key=svc_key,
            chan_id=chan_id,
        )
        sender._local_services[svc_key] = spec
        sender._svc_tun_devices[svc_key] = dev
        sender._tun_by_chan[chan_id] = dev
        sender._chan_owner_peer_id[chan_id] = 0
        sender._shared_tun_ownership_by_service[svc_key] = {}
        sender._record_shared_tun_peer_binding(svc_key, peer_id, chan_id)

        sender._send_open_for_service(chan_id, ChannelMux.Proto.TUN, spec)
        sender._send_mux(chan_id, ChannelMux.Proto.TUN, ChannelMux.MType.DATA, b"before", peer_id=peer_id)
        sender._send_mux(chan_id, ChannelMux.Proto.TUN, ChannelMux.MType.DATA, b"before-2", peer_id=peer_id)
        initial_open, initial_data, initial_data_2 = sender_session.sent[-3:]
        assert receiver._handle_app_payload_from_peer(initial_open[0], peer_id=peer_id)
        assert receiver._handle_app_payload_from_peer(initial_data[0], peer_id=peer_id)
        assert receiver._handle_app_payload_from_peer(initial_data_2[0], peer_id=peer_id)
        assert delivered == [b"before", b"before-2"]

        # The actual retained-TUN maintenance path drives the re-OPEN.  DATA
        # sent to this shared listener peer must use the same counter scope.
        sender._tun_open_reannounce_state[id(dev)] = {
            "last_open": 1.0,
            "last_tx": 2.0,
            "last_rx": 0.0,
        }
        assert sender._reannounce_stalled_tun_opens(now_mono=10.0) == 1
        sender._send_mux(chan_id, ChannelMux.Proto.TUN, ChannelMux.MType.DATA, b"after-reopen", peer_id=peer_id)
        replay_open, replay_data = sender_session.sent[-2:]

        assert receiver._handle_app_payload_from_peer(replay_open[0], peer_id=peer_id)
        assert receiver._handle_app_payload_from_peer(replay_data[0], peer_id=peer_id)
        assert delivered == [b"before", b"before-2", b"after-reopen"]
    finally:
        loop.close()


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ('runtime_mode', 'case_index'),
    [
        pytest.param('python-python', 1015, id='linux-python-client'),
        pytest.param('python-server-linux-native-client', 1017, id='linux-swift-client'),
        pytest.param('python-server-swift-client', 1019, id='macos-swift-client'),
    ],
)
def test_overlay_e2e_myudp_secure_link_compress_tcp_recovers_from_postconnect_missed_list_pressure(
    tmp_path: Path,
    runtime_mode: str,
    case_index: int,
) -> None:
    """TCP preserves exact bytes after post-connect myUDP missed-list pressure.

    The proxy drops more consecutive data chunks than the myUDP missed-list
    can report in one CONTROL frame.  Sixteen concurrent 32 KiB TCP streams
    keep the delivery fence and ChannelMux busy while SecureLink repeatedly
    changes epochs. Run the same scenario for the Python, Linux Swift, and
    macOS Swift client products against a Python listener.
    """
    if runtime_mode == 'python-server-linux-native-client':
        if not sys.platform.startswith('linux'):
            pytest.skip('Linux Swift process E2E coverage requires Linux')
        if not shutil.which('swift'):
            pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    elif runtime_mode == 'python-server-swift-client':
        _require_macos_swift_host_runner()
    with secure_link_test_lock():
        run_case_myudp_delay_loss(
            MYUDP_DELAY_LOSS_CASES['tc10_full_missed_list_pressure'],
            tmp_path,
            case_index=case_index,
            runtime_mode=runtime_mode,
            secure_link_args=[
                '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                '--compress-layer', '--compress-layer-algo', 'zlib',
                '--compress-layer-level', '3', '--compress-layer-min-bytes', '64',
                '--compress-layer-types', 'data,data_frag',
                '--secure-link-rekey-after-frames', '12',
            ],
            arm_loss_after_connected=True,
        )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_listener_invalid_sender_expires_before_stale_window(tmp_path: Path) -> None:
    case_index = CASE_INDEX_BASE_MYUDP_STALE
    base_port = _myudp_delay_loss_base_port(case_index)
    overlay_port = base_port
    admin_port = alloc_admin_port(case_index=case_index)
    loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
    missing_cfg = str(tmp_path / 'myudp_listener_invalid_sender_missing.cfg')
    server_proc = None
    try:
        phase('1. Start myudp listener with admin API enabled')
        server_cmd = [
            *bridge_entrypoint(),
            '--overlay-transport', 'myudp',
            '--udp-bind', loopback_v4,
            '--udp-own-port', str(overlay_port),
            '--log', 'INFO',
            '--log-channel-mux', 'DEBUG',
            '--log-udp-session', 'DEBUG',
            '--log-file', str(tmp_path / 'myudp_listener_invalid_sender_server.txt'),
            '--admin-web-auth-disable',
            '--config', missing_cfg,
            '--admin-web-port', '0',
            *admin_args(admin_port),
        ]
        server_proc = start_proc(
            'myudp_listener_invalid_sender_server',
            server_cmd,
            tmp_path,
            admin_port=admin_port,
        )
        wait_admin_up(admin_port, timeout=10.0)
        wait_listener_peer_rows_zeroed(admin_port, timeout=10.0, label='listener')

        phase('2. Send one invalid UDP datagram from a fresh source port')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as attacker:
            attacker.bind((loopback_v4, 0))
            attacker.sendto(b'port-scan-junk', (loopback_v4, overlay_port))
            attacker_peer = f'{loopback_v4}:{attacker.getsockname()[1]}'

        phase('3. Verify /api/peers exposes the connecting junk sender with age and decode data')
        _doc, row = wait_peer_row_decode_errors_at_least(
            admin_port,
            transport='myudp',
            peer=attacker_peer,
            state='connecting',
            minimum_decode_errors=1,
            timeout=8.0,
            label='listener',
        )
        age = row.get('last_incoming_age_seconds')
        assert isinstance(age, (int, float))
        assert 0 <= float(age) < 5.0

        phase('4. Fail if the junk sender survives into the stale window; expect it to be reaped')
        wait_peer_row_absent(
            admin_port,
            transport='myudp',
            peer=attacker_peer,
            state='connecting',
            timeout=25.0,
            label='listener',
        )
        wait_listener_peer_rows_zeroed(admin_port, timeout=5.0, label='listener')
    finally:
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize("case_name", ['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'])
def test_overlay_e2e_server_restart_closes_tcp_preserves_udp(case_name: str, tmp_path: Path) -> None:
    run_case_server_restart_closes_tcp_preserves_udp(
        CASES[case_name],
        tmp_path,
        CASE_INDEX_BASE_RESTART + ALL_CASES.index(case_name),
    )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_api_available_when_auth_disabled(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    auth_args = [
        '--admin-web-auth-disable',
        '--admin-web-username', 'admin',
        '--admin-web-password', 'secret-pass',
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=200, client_auth_args=auth_args)
        code, body = fetch_json_auth(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5)
        assert code == 200
        assert isinstance(body, dict)
        assert 'peer_state' in body
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_api_unavailable_without_correct_auth(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    auth_args = [
        '--admin-web-username', 'admin',
        '--admin-web-password', 'secret-pass',
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=201, client_auth_args=auth_args)
        code, body = fetch_json_auth(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5)
        assert code == 401
        assert body.get('authenticated') is False
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_api_available_after_correct_auth(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    username = 'admin'
    password = 'secret-pass'
    auth_args = [
        '--admin-web-username', username,
        '--admin-web-password', password,
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=202, client_auth_args=auth_args)
        login_code, login_doc, opener = admin_authenticate(client_proc.admin_port or 0, username, password)
        assert login_code == 200
        assert login_doc.get('authenticated') is True
        code, body = fetch_json_auth(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5, opener=opener)
        assert code == 200
        assert 'peer_state' in body
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_api_auth_isolated_per_concurrent_http_client(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    username = 'admin'
    password = 'secret-pass'
    auth_args = [
        '--admin-web-username', username,
        '--admin-web-password', password,
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=203, client_auth_args=auth_args)
        opener1 = make_json_opener(with_cookies=True)
        opener2 = make_json_opener(with_cookies=True)

        login_code, login_doc, opener1 = admin_authenticate(client_proc.admin_port or 0, username, password, opener=opener1)
        assert login_code == 200
        assert login_doc.get('authenticated') is True

        code1, body1 = fetch_json_auth(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5, opener=opener1)
        code2, body2 = fetch_json_auth(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5, opener=opener2)

        assert code1 == 200
        assert 'peer_state' in body1
        assert code2 == 401
        assert body2.get('authenticated') is False
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_config_challenge_masks_and_saves_secrets_encrypted(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    username = 'admin'
    password = 'secret-pass'
    auth_args = [
        '--admin-web-username', username,
        '--admin-web-password', password,
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=204, client_auth_args=auth_args)
        login_code, login_doc, opener = admin_authenticate(client_proc.admin_port or 0, username, password)
        assert login_code == 200
        assert login_doc.get('authenticated') is True

        code, config_doc = request_json(f'http://127.0.0.1:{client_proc.admin_port}/api/config', opener=opener)
        assert code == 200
        assert config_doc.get('ok') is True
        config = dict(config_doc.get('config') or {})
        schema = dict(config_doc.get('schema') or {})
        schema_by_key = {
            str(item.get('key')): dict(item)
            for items in schema.values()
            for item in list(items or [])
            if isinstance(item, dict)
        }
        assert config.get('admin_web_password') == ''
        assert config.get('secure_link_psk') == ''
        assert (schema_by_key.get('admin_web_password') or {}).get('secret') is True
        assert (schema_by_key.get('secure_link_psk') or {}).get('secret') is True

        updates = {
            'console_level': 'DEBUG',
            'admin_web_password': 'rotated-pass',
            'secure_link_psk': 'runtime-psk-secret',
        }
        no_challenge_code, no_challenge_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/config',
            method='POST',
            payload={'updates': updates},
            opener=opener,
        )
        assert no_challenge_code == 428
        assert 'confirmation required' in str(no_challenge_doc.get('error') or '')

        challenge_code, challenge_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/config/challenge',
            method='POST',
            payload={'updates': updates},
            opener=opener,
        )
        assert challenge_code == 200
        proof = config_change_proof(
            str(challenge_doc.get('seed') or ''),
            username,
            password,
            str(challenge_doc.get('updates_digest') or ''),
        )
        save_code, save_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/config',
            method='POST',
            payload={'updates': updates, 'challenge_id': challenge_doc.get('challenge_id'), 'proof': proof},
            opener=opener,
        )
        assert save_code == 200
        assert save_doc.get('ok') is True
        saved_config = dict(save_doc.get('config') or {})
        assert saved_config.get('admin_web_password') == ''
        assert saved_config.get('secure_link_psk') == ''

        cfg_text = proc_config_path(client_proc).read_text(encoding='utf-8')
        assert 'rotated-pass' not in cfg_text
        assert 'runtime-psk-secret' not in cfg_text
        assert 'enc:v1:' in cfg_text
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_onboarding_invite_api_masks_psk_and_returns_apply_updates(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    auth_args = [
        '--admin-web-auth-disable',
        '--secure-link-mode', 'psk',
        '--secure-link-psk', 'invite-psk-secret',
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=205, client_auth_args=auth_args)
        code, profiles_doc = request_json(f'http://127.0.0.1:{client_proc.admin_port}/api/onboarding/connection-profiles')
        assert code == 200
        profiles = list(profiles_doc.get('profiles') or [])
        assert profiles
        connection_id = str(profiles[0].get('id') or '')

        generate_code, generate_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/onboarding/invite/generate',
            method='POST',
            payload={'connection_id': connection_id},
        )
        assert generate_code == 200
        assert generate_doc.get('ok') is True
        token = str(generate_doc.get('invite_token') or '')
        assert token

        preview_code, preview_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/onboarding/invite/preview',
            method='POST',
            payload={'invite_token': token},
        )
        assert preview_code == 200
        assert preview_doc.get('ok') is True
        preview = dict(preview_doc.get('preview') or {})
        updates = dict(preview_doc.get('suggested_updates') or {})
        assert preview.get('secure_link_psk') == '***hidden***'
        assert preview.get('secure_link_psk_present') is True
        assert updates.get('secure_link_psk') == 'invite-psk-secret'
        assert updates.get('overlay_transport')
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
def test_overlay_e2e_admin_web_empty_config_serves_onboarding_without_peer(tmp_path: Path) -> None:
    admin_port = alloc_admin_port(case_index=91, host_pair=('127.0.0.1', '::1'))
    config_path = tmp_path / "ObstacleBridge.cfg"
    proc = start_proc(
        'python_empty_onboarding',
        bridge_entrypoint() + [
            '--config',
            str(config_path),
            '--admin-web',
            '--admin-web-bind',
            '127.0.0.1',
            '--admin-web-port',
            str(admin_port),
            '--admin-web-auth-disable',
            '--log',
            'INFO',
        ],
        tmp_path,
        admin_port=admin_port,
    )
    try:
        wait_admin_up(admin_port, timeout=10.0)
        _status_code, status_doc = fetch_json(f'http://127.0.0.1:{admin_port}/api/status', timeout=1.5)
        _profiles_code, profiles_doc = request_json(
            f'http://127.0.0.1:{admin_port}/api/onboarding/connection-profiles',
            timeout=1.5,
        )
        _blueprints_code, blueprints_doc = request_json(
            f'http://127.0.0.1:{admin_port}/api/onboarding/blueprints',
            timeout=1.5,
        )
        code_root, headers_root, body_root = fetch_http_bytes(f'http://127.0.0.1:{admin_port}/', timeout=1.5)

        assert status_doc.get('peer_state') == 'DISCONNECTED'
        assert isinstance(status_doc.get('admin_ui'), dict)
        assert (status_doc.get('admin_ui') or {}).get('home_tab_enabled') is True
        assert (status_doc.get('admin_ui') or {}).get('first_start_detected') is True
        assert (status_doc.get('admin_ui') or {}).get('config_file_state') in {'missing', 'empty'}
        assert profiles_doc.get('ok') is True
        assert isinstance(profiles_doc.get('profiles'), list)
        assert blueprints_doc.get('ok') is True
        assert isinstance(blueprints_doc.get('blueprints'), list)
        assert code_root == 200
        assert headers_root.get('content-type', '').startswith('text/html')
        assert b'Open Setup Assistant' in body_root or b'Connection Profiles' in body_root
    finally:
        stop_proc(proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_reconnect_targets_selected_peer_id(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    auth_args = ['--admin-web-auth-disable']
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=206, client_auth_args=auth_args)
        client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
        code, peers_doc = request_json(f'http://127.0.0.1:{client_proc.admin_port}/api/peers')
        assert code == 200
        row = first_active_peer_row(peers_doc, transport='ws')
        peer_id = str(row.get('id'))
        missing_code, missing_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/reconnect',
            method='POST',
            payload={'peer_id': f'{peer_id}-missing'},
        )
        assert missing_code == 404
        assert missing_doc.get('reason') == 'unknown_peer_id'

        reconnect_code, reconnect_doc = request_json(
            f'http://127.0.0.1:{client_proc.admin_port}/api/reconnect',
            method='POST',
            payload={'peer_id': peer_id},
        )
        assert reconnect_code == 200
        assert reconnect_doc.get('ok') is True
        assert reconnect_doc.get('target_peer_id') == peer_id
        assert int(reconnect_doc.get('requested') or 0) == 1
        assert reconnect_doc.get('transports') == ['ws']
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_default_entrypoint_config_bootstrap_and_webadmin_notice(tmp_path: Path) -> None:
    case_index = 207
    admin_port = alloc_admin_port(case_index=case_index, host_pair=('127.0.0.1', '::1'))
    missing_cfg = tmp_path / 'missing-entrypoint.cfg'
    env = dict(os.environ)
    env['PYTHONPATH'] = f'{SRC}{os.pathsep}{env.get("PYTHONPATH", "")}'
    cmd = [
        sys.executable,
        '-m',
        'obstacle_bridge',
        '--no-redirect',
        '--config',
        str(missing_cfg),
        '--admin-web',
        '--admin-web-auth-disable',
        '--admin-web-bind',
        '127.0.0.1',
        '--admin-web-port',
        str(admin_port),
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    lines: list[str] = []
    try:
        deadline = time.time() + 12.0
        while time.time() < deadline:
            assert proc.stdout is not None
            ready, _, _ = select.select([proc.stdout], [], [], 0.25)
            if ready:
                line = proc.stdout.readline()
                if line:
                    lines.append(line.rstrip())
                    if f'http://127.0.0.1:{admin_port}/' in line:
                        break
            if proc.poll() is not None:
                break
        assert any(f'Open WebAdmin interface http://127.0.0.1:{admin_port}/' in line for line in lines), lines
        wait_admin_up(admin_port, timeout=10.0)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)

    invalid_cfg = tmp_path / 'invalid-entrypoint.cfg'
    invalid_cfg.write_text('{not-json', encoding='utf-8')
    bad = subprocess.run(
        [
            sys.executable,
            str(BRIDGE),
            '--config',
            str(invalid_cfg),
            '--admin-web-port',
            '0',
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=10.0,
    )
    assert bad.returncode != 0
    assert 'Invalid JSON config' in (bad.stdout or '')


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_live_ws_available_when_auth_disabled(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    auth_args = [
        '--admin-web-auth-disable',
        '--admin-web-username', 'admin',
        '--admin-web-password', 'secret-pass',
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=260, client_auth_args=auth_args)
        docs = asyncio.run(
            _admin_ws_collect_messages(
                client_proc.admin_port or 0,
                subscribe=['status', 'connections', 'peers', 'meta'],
                want_types={'status', 'connections', 'peers', 'meta'},
                timeout=5.0,
            )
        )
        by_type = {str(item.get('type') or ''): item.get('data') for item in docs if item.get('type') != 'hello'}
        assert 'peer_state' in (by_type.get('status') or {})
        assert 'udp' in (by_type.get('connections') or {})
        assert 'peers' in (by_type.get('peers') or {})
        assert 'admin_web_name' in (by_type.get('meta') or {})
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_live_ws_unavailable_without_correct_auth(tmp_path: Path) -> None:
    import websockets

    case = CASES['case01_udp_over_own_udp_ipv4']
    auth_args = [
        '--admin-web-username', 'admin',
        '--admin-web-password', 'secret-pass',
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(case, tmp_path, case_index=261, client_auth_args=auth_args)

        async def _attempt() -> None:
            await _admin_ws_collect_messages(
                client_proc.admin_port or 0,
                subscribe=['status'],
                want_types={'status'},
                timeout=2.0,
            )

        with pytest.raises(Exception, match='401|Unauthorized|server rejected WebSocket connection'):
            asyncio.run(_attempt())
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_admin_live_ws_available_after_correct_auth(tmp_path: Path) -> None:
    case = CASES['case01_udp_over_own_udp_ipv4']
    username = 'admin'
    password = 'secret-pass'
    auth_args = [
        '--admin-web-username', username,
        '--admin-web-password', password,
    ]
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_case_with_client_admin_auth(
            case,
            tmp_path,
            case_index=262,
            client_auth_args=auth_args,
            require_probe=False,
        )
        login_code, login_doc, opener = admin_authenticate(client_proc.admin_port or 0, username, password)
        assert login_code == 200
        assert login_doc.get('authenticated') is True
        docs = asyncio.run(
            _admin_ws_collect_messages(
                client_proc.admin_port or 0,
                opener=opener,
                subscribe=['status', 'connections', 'peers', 'meta'],
                want_types={'status', 'connections', 'peers', 'meta'},
                timeout=5.0,
            )
        )
        by_type = {str(item.get('type') or ''): item.get('data') for item in docs if item.get('type') != 'hello'}
        assert 'peer_state' in (by_type.get('status') or {})
        assert 'udp' in (by_type.get('connections') or {})
        assert 'peers' in (by_type.get('peers') or {})
        assert 'admin_web_name' in (by_type.get('meta') or {})
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            _stop_proc_without_admin(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_listener_adopts_client_payload_mode_from_upgrade_request(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    bounce = None
    server_proc = client_proc = None
    try:
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=293,
            client_env_extra={},
            server_extra_args=['--ws-payload-mode', 'binary', '--log-ws-session', 'DEBUG'],
            client_extra_args=['--ws-payload-mode', 'semi-text-shape', '--log-ws-session', 'DEBUG'],
        )
        wait_probe(materialize_case_ports(case, 293), timeout=8.0)
        assert status_state(get_status(client_proc.admin_port or 0)) == 'CONNECTED'
        assert status_state(get_status(server_proc.admin_port or 0)) == 'CONNECTED'
        server_log = wait_log_contains(server_proc.log_path, 'payload_mode=semi-text-shape', timeout=10.0)
        assert 'accept: peer_id=' in server_log
    finally:
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_secure_link_psk_udp_fragmentation_survives_text_mode(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case08_overlay_ws_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=294,
                secure_slot=9,
                server_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--ws-payload-mode', 'semi-text-shape',
                    '--ws-max-size', '160',
                    '--log-channel-mux', 'DEBUG',
                    '--log-ws-session', 'DEBUG',
                    '--log-secure-link', 'DEBUG',
                ],
                client_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--ws-payload-mode', 'semi-text-shape',
                    '--ws-max-size', '160',
                    '--log-channel-mux', 'DEBUG',
                    '--log-ws-session', 'DEBUG',
                    '--log-secure-link', 'DEBUG',
                ],
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)

            payload = b'\x01' + (b'F' * 1400)
            wait_probe(case, payload=payload, expected=response_payload(payload), timeout=15.0)
            # The 1,401-byte UDP payload exceeds the 160-byte WS session budget.
            # Exact counters on both peers prove fragmentation and reassembly without
            # depending on a process-log routing detail.
            wait_exact_transferred_bytes(client_proc.admin_port or 0, expected_bytes=len(payload), timeout=12.0, label='client')
            wait_exact_transferred_bytes(server_proc.admin_port or 0, expected_bytes=len(payload), timeout=12.0, label='server')
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_overlay_uses_http_proxy_env(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_http_proxy_env',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_http_proxy_env.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=263,
            client_env_extra=_proxy_env(proxy_port, no_proxy=''),
        )
        wait_http_proxy_connects(proxy, minimum_count=1, timeout=8.0)
        wait_probe(materialize_case_ports(case, 263), timeout=12.0)
        assert proxy.connect_count >= 1
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_overlay_honors_no_proxy_env(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    no_proxy_host = _loopback_ipv4_host(264)
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_no_proxy_env',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_no_proxy_env.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=264,
            client_env_extra=_proxy_env(proxy_port, no_proxy=f'127.0.0.1,{no_proxy_host}'),
        )
        time.sleep(1.0)
        wait_probe(materialize_case_ports(case, 264), timeout=8.0)
        assert proxy.connect_count == 0
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_proxy_is_scoped_to_peer_client_only(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    no_proxy_host = _loopback_ipv4_host(265)
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_listener_scope_proxy',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_listener_scope_proxy.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=265,
            client_env_extra={'NO_PROXY': f'127.0.0.1,{no_proxy_host}', 'no_proxy': f'127.0.0.1,{no_proxy_host}'},
            server_env_extra=_proxy_env(proxy_port, no_proxy=''),
        )
        wait_probe(materialize_case_ports(case, 265), timeout=8.0)
        time.sleep(1.0)
        assert proxy.connect_count == 0
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ("case_name", "case_index"),
    [
        ('case01_udp_over_own_udp_ipv4', 266),
        ('case06_overlay_tcp_ipv4', 267),
        ('case10_overlay_quic_ipv4', 268),
    ],
)
def test_overlay_e2e_http_proxy_env_does_not_apply_to_non_ws_transports(case_name: str, case_index: int, tmp_path: Path) -> None:
    case = CASES[case_name]
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name=f'{case_name}_non_ws_proxy',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / f'{case_name}_non_ws_proxy.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        case = materialize_case_ports(case, case_index)
        bounce = BounceBackServer(
            name=f'{case.name}_bounce',
            proto=case.bounce_proto,
            bind_host=case.bounce_bind,
            port=case.bounce_port,
            log_path=tmp_path / f'{case.name}_bounce.log',
        )
        bounce.start()
        specs = build_commands(case, tmp_path, case_index, enable_admin=True)
        server_name, server_cmd, server_env, server_admin = specs[0]
        client_name, client_cmd, client_env, client_admin = specs[1]
        client_env = dict(client_env)
        client_env.update(_proxy_env(proxy_port, no_proxy=''))
        server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, tmp_path, env_extra=server_env, admin_port=server_admin)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        overlay_transport = str(_arg_value(case.bridge_server_args, '--overlay-transport', '')).strip().lower()
        if overlay_transport in ('tcp', 'ws'):
            listen_host = _connect_host_for_bind(_listener_overlay_bind_host(case, overlay_transport), case_index)
            wait_tcp_listen(listen_host, _listener_overlay_port(case, overlay_transport), timeout=10.0)
        client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, tmp_path, env_extra=client_env, admin_port=client_admin)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
        time.sleep(case.settle_seconds)
        wait_probe(case, timeout=20.0)
        time.sleep(1.0)
        assert proxy.connect_count == 0
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_proxy_tunnel_precedes_websocket_handshake(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_proxy_handshake_order',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_proxy_handshake_order.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=269,
            client_env_extra=_proxy_env(proxy_port, no_proxy=''),
        )
        wait_http_proxy_connects(proxy, minimum_count=1, timeout=8.0)
        assert proxy.first_tunnel_request_line is not None
        assert proxy.first_tunnel_request_line.startswith('GET ')
        wait_probe(materialize_case_ports(case, 269), timeout=8.0)
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_proxy_failure_keeps_overlay_state_machine_healthy(tmp_path: Path) -> None:
    case = materialize_case_ports(CASES['case08_overlay_ws_ipv4'], 270)
    bad_proxy_port = alloc_admin_port()
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=tmp_path / f'{case.name}_bounce.log',
    )
    server_proc = client_proc = None
    try:
        bounce.start()
        specs = build_commands(case, tmp_path, 270, enable_admin=True)
        server_name, server_cmd, server_env, server_admin = specs[0]
        client_name, client_cmd, client_env, client_admin = specs[1]
        client_cmd = _replace_last_arg(client_cmd, '--client-restart-if-disconnected', '0')
        client_env = dict(client_env)
        client_env.update(_proxy_env(bad_proxy_port, no_proxy=''))
        server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, tmp_path, env_extra=server_env, admin_port=server_admin)
        client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, tmp_path, env_extra=client_env, admin_port=client_admin)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        assert_running(server_proc)
        assert_running(client_proc)
        time.sleep(2.0)
        client_status = get_status(client_proc.admin_port or 0)
        server_status = get_status(server_proc.admin_port or 0)
        assert status_state(client_status) != 'CONNECTED'
        assert status_state(server_status) != 'CONNECTED'
        expect_probe_failure(case, PAYLOAD_IN, timeout=3.0)
    finally:
        bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_direct_preflight_requires_http_200_before_upgrade(tmp_path: Path) -> None:
    case_index = 271
    case = materialize_case_ports(CASES['case08_overlay_ws_ipv4'], case_index)
    bounce = BounceBackServer(
        name=f'{case.name}_bounce',
        proto=case.bounce_proto,
        bind_host=case.bounce_bind,
        port=case.bounce_port,
        log_path=tmp_path / f'{case.name}_bounce.log',
    )
    server_proc = client_proc = None
    try:
        bounce.start()
        specs = build_commands(case, tmp_path, case_index, enable_admin=True)
        server_name, server_cmd, server_env, server_admin = specs[0]
        client_name, client_cmd, client_env, client_admin = specs[1]
        client_cmd = _replace_last_arg(client_cmd, '--client-restart-if-disconnected', '0')
        server_cmd = _replace_last_arg(server_cmd, '--log', 'DEBUG')
        client_cmd = _replace_last_arg(client_cmd, '--log', 'DEBUG')
        server_cmd = _append_args(
            server_cmd,
            [
                '--log-ws-session', 'DEBUG',
                '--ws-static-dir', str(tmp_path / 'missing_ws_static_root'),
            ],
        )
        client_cmd = _append_args(client_cmd, ['--log-ws-session', 'DEBUG'])
        server_runtime_log = Path(_arg_value(server_cmd, '--log-file', ''))
        client_runtime_log = Path(_arg_value(client_cmd, '--log-file', ''))

        server_proc = start_proc(f'{case.name}_{server_name}', server_cmd, tmp_path, env_extra=server_env, admin_port=server_admin)
        wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
        wait_log_contains(server_runtime_log, 'server listening on', timeout=10.0)
        client_proc = start_proc(f'{case.name}_{client_name}', client_cmd, tmp_path, env_extra=client_env, admin_port=client_admin)

        wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
        client_status = wait_status_failed(
            client_proc.admin_port or 0,
            timeout=15.0,
            label='client',
            reason='http_preflight_failed',
        )
        server_status = wait_status_not_connected(server_proc.admin_port or 0, timeout=10.0, label='server')
        assert status_state(client_status) == 'FAILED'
        assert client_status.get('connection_failure_reason') == 'http_preflight_failed'
        assert client_status.get('connection_failure_transport') == 'ws'
        assert client_status.get('connection_last_event') == 'connect_failed'
        assert 'HTTP status 426' in str(client_status.get('connection_failure_detail') or '')
        assert status_state(server_status) != 'CONNECTED'
        assert_running(server_proc)
        assert_running(client_proc)
        expect_probe_failure(case, PAYLOAD_IN, timeout=3.0)

        client_log = wait_log_contains(client_runtime_log, 'HTTP preflight GET / response status=426', timeout=10.0)
        assert 'refusing websocket upgrade because HTTP preflight returned status=426' in client_log
        assert 'body_bytes=' in client_log

        server_log = wait_log_contains(server_runtime_log, 'note=upgrade-required-static-disabled', timeout=10.0)
        assert 'status=426' in server_log
        assert 'websocket upgrade requested' not in server_log
    finally:
        bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_proxy_manual_override_uses_explicit_proxy(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_manual_proxy_override',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_manual_proxy_override.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=271,
            client_env_extra={'NO_PROXY': '127.0.0.1', 'no_proxy': '127.0.0.1'},
            client_extra_args=[
                '--ws-proxy-mode', 'manual',
                '--ws-proxy-host', '127.0.0.1',
                '--ws-proxy-port', str(proxy_port),
            ],
        )
        wait_http_proxy_connects(proxy, minimum_count=1, timeout=8.0)
        wait_probe(materialize_case_ports(case, 271), timeout=8.0)
        assert proxy.connect_count >= 1
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_proxy_off_override_disables_platform_default_proxy(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_proxy_off_override',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_proxy_off_override.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=272,
            client_env_extra=_proxy_env(proxy_port, no_proxy=''),
            client_extra_args=['--ws-proxy-mode', 'off'],
            require_probe=False,
        )
        wait_probe(materialize_case_ports(case, 272), timeout=20.0)
        time.sleep(1.0)
        assert proxy.connect_count == 0
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.windows_only
@pytest.mark.skipif(sys.platform != 'win32', reason='Windows-only system proxy default behavior')
def test_overlay_e2e_ws_proxy_system_default_on_windows_uses_system_proxy(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_system_default_windows',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_system_default_windows.log',
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=273,
            client_env_extra=_proxy_env(proxy_port, no_proxy='', include_system_override=True),
        )
        wait_http_proxy_connects(proxy, minimum_count=1, timeout=8.0)
        wait_probe(materialize_case_ports(case, 273), timeout=8.0)
        assert proxy.connect_count >= 1
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.windows_only
@pytest.mark.skipif(sys.platform != 'win32', reason='Windows-only Negotiate proxy behavior')
def test_overlay_e2e_ws_proxy_negotiate_auth_on_windows(tmp_path: Path) -> None:
    case = CASES['case08_overlay_ws_ipv4']
    proxy_port = alloc_admin_port()
    proxy = HttpConnectProxy(
        name='ws_negotiate_windows',
        listen_host='127.0.0.1',
        listen_port=proxy_port,
        log_path=tmp_path / 'ws_negotiate_windows.log',
        require_negotiate=True,
    )
    bounce = None
    server_proc = client_proc = None
    try:
        proxy.start()
        bounce, server_proc, client_proc = _start_ws_case_with_client_env(
            case,
            tmp_path,
            case_index=274,
            client_env_extra=_proxy_env(proxy_port, no_proxy='', include_system_override=True),
            client_extra_args=['--ws-proxy-auth', 'negotiate'],
        )
        wait_http_proxy_connects(proxy, minimum_count=2, timeout=8.0)
        wait_probe(materialize_case_ports(case, 274), timeout=8.0)
        assert any(value.lower().startswith('negotiate ') for value in proxy.proxy_authorizations)
    finally:
        proxy.stop()
        if bounce is not None:
            bounce.stop()
        if client_proc is not None:
            stop_proc(client_proc)
        if server_proc is not None:
            stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_happy_path(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=275,
                secure_slot=0,
                server_extra_args=['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret'],
                client_extra_args=['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret'],
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='tcp', authenticated=True)
            compressible_payload = b'\x21' + (b'C' * 1400)
            wait_probe(case, payload=compressible_payload, expected=response_payload(compressible_payload), timeout=12.0)
            wait_peer_compress_layer_stats(client_proc.admin_port or 0, timeout=12.0, label='client', transport='tcp', enabled=True)
            wait_peer_compress_layer_stats(server_proc.admin_port or 0, timeout=12.0, label='server', transport='tcp', enabled=True)
            req = urllib.request.Request(
                _rewrite_registered_admin_url(f'http://127.0.0.1:{server_proc.admin_port}/api/secure-link/debug'),
                data=b'{}',
                method='POST',
                headers={'Connection': 'close'},
            )
            with pytest.raises(urllib.error.HTTPError) as excinfo:
                urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=1.5)
            assert excinfo.value.code == 404
            _code, client_doc = fetch_json(f'http://127.0.0.1:{client_proc.admin_port}/api/peers', timeout=1.5)
            client_secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert client_secure.get('last_event') == 'authenticated'
            assert int(client_secure.get('handshake_attempts_total') or 0) >= 1
            assert int(client_secure.get('authenticated_sessions_total') or 0) >= 1
            assert client_secure.get('last_authenticated_unix_ts') is not None
            _status_code, client_status = fetch_json(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5)
            assert 'compress_layer' not in client_status
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_compress_layer_disabled(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=986,
                secure_slot=2,
                server_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--no-compress-layer',
                ],
                client_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--no-compress-layer',
                ],
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='tcp', authenticated=True)
            wait_peer_compress_layer_stats(client_proc.admin_port or 0, timeout=12.0, label='client', transport='tcp', enabled=False)
            wait_peer_compress_layer_stats(server_proc.admin_port or 0, timeout=12.0, label='server', transport='tcp', enabled=False)
            _status_code, client_status = fetch_json(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5)
            _status_code, server_status = fetch_json(f'http://127.0.0.1:{server_proc.admin_port}/api/status', timeout=1.5)
            assert 'compress_layer' not in client_status
            assert 'compress_layer' not in server_status
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_compress_layer_mismatched_peer_settings(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=987,
                secure_slot=33,
                server_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--no-compress-layer',
                    '--compress-layer-min-bytes', '4096',
                    '--compress-layer-level', '1',
                    '--compress-layer-types', 'data',
                ],
                client_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--compress-layer-min-bytes', '32',
                    '--compress-layer-level', '9',
                    '--compress-layer-types', 'data,data_frag',
                ],
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='tcp', authenticated=True)

            payload = b'\x21' + (b'C' * 1400)
            wait_probe(case, payload=payload, expected=response_payload(payload), timeout=15.0)

            wait_peer_compress_layer_stats(
                client_proc.admin_port or 0,
                timeout=12.0,
                label='client',
                transport='tcp',
                enabled=True,
                minimum_applied_total=1,
            )
            wait_peer_compress_layer_stats(
                server_proc.admin_port or 0,
                timeout=12.0,
                label='server',
                transport='tcp',
                enabled=True,
            )

            _status_code, client_peers = fetch_json(f'http://127.0.0.1:{client_proc.admin_port}/api/peers', timeout=1.5)
            _status_code, server_peers = fetch_json(f'http://127.0.0.1:{server_proc.admin_port}/api/peers', timeout=1.5)
            client_row = first_active_secure_link_row(client_peers, transport='tcp')
            server_row = first_active_secure_link_row(server_peers, transport='tcp')
            client_comp = dict(client_row.get('compress_layer') or {})
            server_comp = dict(server_row.get('compress_layer') or {})

            assert bool(client_comp.get('enabled'))
            assert bool(server_comp.get('enabled'))
            assert int(client_comp.get('compress_applied_total') or 0) >= 1
            assert int(server_comp.get('decompress_ok_total') or 0) >= 1
            # Server-side local compression config is passive for peer-client-driven compression:
            # once the client proves compression is active, the server compresses replies for that peer too.
            assert int(server_comp.get('compress_applied_total') or 0) >= 1
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_time_rekey_rearms_after_completion(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=276,
                secure_slot=1,
                server_extra_args=['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret'],
                client_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                    '--secure-link-rekey-after-seconds', '1.0',
                ],
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='tcp', authenticated=True)

            wait_probe(case, payload=b'\x01prime-time-threshold-rekey', timeout=12.0)
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            first_secure = dict((first_active_secure_link_row(first_doc, transport='tcp').get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            assert first_session_id > 0

            seen_session_ids = {first_session_id}

            first_rekey_doc = wait_peer_secure_link_rekeys_completed(
                client_proc.admin_port or 0,
                minimum_count=1,
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            first_rekey_secure = dict((first_active_secure_link_row(first_rekey_doc, transport='tcp').get('secure_link') or {}))
            first_rekey_session_id = int(first_rekey_secure.get('session_id') or 0)
            seen_session_ids.add(first_rekey_session_id)
            assert first_rekey_session_id > 0
            assert first_rekey_session_id != first_session_id
            assert first_rekey_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(first_rekey_secure.get('rekeys_completed_total') or 0) >= 1

            wait_probe(case, payload=b'\x01after-first-time-threshold-rekey', timeout=12.0)

            second_rekey_doc = wait_peer_secure_link_rekeys_completed(
                client_proc.admin_port or 0,
                minimum_count=2,
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            second_rekey_secure = dict((first_active_secure_link_row(second_rekey_doc, transport='tcp').get('secure_link') or {}))
            second_rekey_session_id = int(second_rekey_secure.get('session_id') or 0)
            seen_session_ids.add(second_rekey_session_id)
            assert second_rekey_session_id > 0
            assert second_rekey_session_id != first_rekey_session_id
            assert second_rekey_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(second_rekey_secure.get('rekeys_completed_total') or 0) >= 2
            assert len({sid for sid in seen_session_ids if sid > 0}) >= 3

            wait_probe(case, payload=b'\x01after-second-time-threshold-rekey', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ("case_name", "case_index", "secure_slot", "transport"),
    [
        ('case06_overlay_tcp_ipv4', 290, 21, 'tcp'),
        ('case01_udp_over_own_udp_ipv4', 291, 5, 'myudp'),
        ('case08_overlay_ws_ipv4', 292, 6, 'ws'),
        ('case10_overlay_quic_ipv4', 293, 7, 'quic'),
    ],
)
def test_overlay_e2e_secure_link_cert_happy_path_transports(
    case_name: str,
    case_index: int,
    secure_slot: int,
    transport: str,
    tmp_path: Path,
) -> None:
    with secure_link_test_lock():
        case = CASES[case_name]
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=case_index,
                secure_slot=secure_slot,
                server_extra_args=_cert_secure_args(
                    root_pub='root_a_pub.pem',
                    cert_body='server_valid_cert_body.json',
                    cert_sig='server_valid_cert.sig',
                    private_key='server_valid_key.pem',
                ),
                client_extra_args=_cert_secure_args(
                    root_pub='root_a_pub.pem',
                    cert_body='client_valid_cert_body.json',
                    cert_sig='client_valid_cert.sig',
                    private_key='client_valid_key.pem',
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport=transport, authenticated=True)
            server_doc = wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport=transport, authenticated=True)
            client_secure = dict((first_active_secure_link_row(client_doc, transport=transport).get('secure_link') or {}))
            server_secure = dict((first_active_secure_link_row(server_doc, transport=transport).get('secure_link') or {}))
            assert client_secure.get('mode') == 'cert'
            assert client_secure.get('peer_subject_id') == 'bridge-server-01'
            assert client_secure.get('peer_subject_name') == 'Bridge Server 01'
            assert client_secure.get('peer_roles') == ['server']
            assert client_secure.get('peer_deployment_id') == 'lab-a'
            assert client_secure.get('peer_serial') == 'server_valid'
            assert client_secure.get('issuer_id') == 'deployment-admin-a'
            assert client_secure.get('trust_validation_state') == 'trusted'
            assert client_secure.get('trust_anchor_id')
            assert server_secure.get('peer_subject_id') == 'bridge-client-01'
            assert server_secure.get('peer_roles') == ['client']
            assert server_secure.get('trust_validation_state') == 'trusted'
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ("expected_reason", "client_root", "client_body", "client_sig", "client_key", "server_revoked"),
    [
        ('unknown_root', 'root_b_pub.pem', 'client_root_b_cert_body.json', 'client_root_b_cert.sig', 'client_root_b_key.pem', None),
        ('wrong_role', 'root_a_pub.pem', 'client_wrong_role_cert_body.json', 'client_wrong_role_cert.sig', 'client_wrong_role_key.pem', None),
        ('expired', 'root_a_pub.pem', 'client_expired_cert_body.json', 'client_expired_cert.sig', 'client_expired_key.pem', None),
        ('not_yet_valid', 'root_a_pub.pem', 'client_future_cert_body.json', 'client_future_cert.sig', 'client_future_key.pem', None),
        ('deployment_mismatch', 'root_a_pub.pem', 'client_other_deploy_cert_body.json', 'client_other_deploy_cert.sig', 'client_other_deploy_key.pem', None),
        ('revoked_serial', 'root_a_pub.pem', 'client_valid_cert_body.json', 'client_valid_cert.sig', 'client_valid_key.pem', 'revoked_serials.json'),
    ],
)
def test_overlay_e2e_tcp_secure_link_cert_rejection_matrix(
    expected_reason: str,
    client_root: str,
    client_body: str,
    client_sig: str,
    client_key: str,
    server_revoked: Optional[str],
    tmp_path: Path,
    ) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            wait_client_admin = expected_reason not in ('expired', 'not_yet_valid')
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=294,
                secure_slot=25,
                server_extra_args=_cert_secure_args(
                    root_pub='root_a_pub.pem',
                    cert_body='server_valid_cert_body.json',
                    cert_sig='server_valid_cert.sig',
                    private_key='server_valid_key.pem',
                    revoked_serials=server_revoked,
                ),
                client_extra_args=_cert_secure_args(
                    root_pub=client_root,
                    cert_body=client_body,
                    cert_sig=client_sig,
                    private_key=client_key,
                ),
                client_restart_if_disconnected=30,
                wait_client_admin=wait_client_admin,
            )
            wait_status_not_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            if expected_reason in ('expired', 'not_yet_valid'):
                deadline = time.time() + 10.0
                while time.time() < deadline and client_proc.popen.poll() is None:
                    time.sleep(0.1)
                rc = client_proc.popen.poll()
                assert rc not in (None, 0)
                tail = client_proc.log_path.read_text(errors='replace')[-4000:] if client_proc.log_path.exists() else ''
                if expected_reason == 'expired':
                    assert 'local certificate has expired' in tail
                else:
                    assert 'local certificate is not valid yet' in tail
            else:
                wait_status_not_connected(client_proc.admin_port or 0, timeout=20.0, label='client')
                failed_doc = wait_peer_secure_link_state(
                    client_proc.admin_port or 0,
                    expected_state='failed',
                    timeout=12.0,
                    label='client',
                    transport='tcp',
                    authenticated=False,
                    failure_reason=expected_reason,
                )
                secure = dict((first_active_secure_link_row(failed_doc, transport='tcp').get('secure_link') or {}))
                assert secure.get('mode') == 'cert'
                assert secure.get('trust_validation_state') == 'failed'
                assert secure.get('trust_failure_reason') == expected_reason
                assert secure.get('trust_failure_detail')
            with pytest.raises(Exception):
                wait_probe(case, timeout=3.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_cert_operator_forced_rekey(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=295,
                secure_slot=26,
                server_extra_args=_cert_secure_args(
                    root_pub='root_a_pub.pem',
                    cert_body='server_valid_cert_body.json',
                    cert_sig='server_valid_cert.sig',
                    private_key='server_valid_key.pem',
                ),
                client_extra_args=_cert_secure_args(
                    root_pub='root_a_pub.pem',
                    cert_body='client_valid_cert_body.json',
                    cert_sig='client_valid_cert.sig',
                    private_key='client_valid_key.pem',
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            target_peer_id = ""
            first_session_id = 0
            for row in list(first_doc.get('peers') or []):
                if str(row.get('transport', '')).strip().lower() != 'tcp':
                    continue
                if str(row.get('state', '')).strip().lower() == 'listening':
                    continue
                target_peer_id = str(row.get('id') or "")
                first_session_id = int(((row.get('secure_link') or {}).get('session_id') or 0))
                if first_session_id:
                    break
            if first_session_id <= 0 or not target_peer_id:
                raise RuntimeError(f'Could not determine cert-mode peer/session from peers doc: {first_doc!r}')
            wait_probe(case, payload=b'\x01prime-cert-operator-rekey', timeout=12.0)
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/rekey',
                method='POST',
                payload={"peer_id": target_peer_id},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=12.0,
                label='client',
                transport='tcp',
            )
            wait_probe(case, payload=b'\x01after-cert-operator-rekey', timeout=12.0)
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            client_secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert client_secure.get('mode') == 'cert'
            assert client_secure.get('last_event') == 'rekey_completed'
            assert client_secure.get('last_rekey_trigger') == 'operator'
            assert int(client_secure.get('rekeys_completed_total') or 0) >= 1
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ("scope", "button_id", "button_label", "expect_drop"),
    [
        ('revocation', 'secureLinkReloadRevocationBtn', 'Reload Revocation', False),
        ('local_identity', 'secureLinkReloadIdentityBtn', 'Reload Local Identity', True),
        ('all', 'secureLinkReloadAllBtn', 'Reload All', True),
    ],
)
def test_overlay_e2e_webadmin_cert_reload_buttons_drive_authenticated_reload_flow(
    scope: str,
    button_id: str,
    button_label: str,
    expect_drop: bool,
    tmp_path: Path,
) -> None:
    with secure_link_test_lock():
        runtime_certs = _copy_secure_link_cert_fixture_set(tmp_path / f"runtime-certs-webadmin-{scope}")
        revoked_path = runtime_certs / "revoked_runtime.json"
        revoked_path.write_text("[]\n", encoding="utf-8")
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        username = 'admin'
        password = 'secret-pass'
        opener = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=301,
                secure_slot=32,
                server_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'server_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'server_valid_cert.sig'),
                    private_key=str(runtime_certs / 'server_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
                client_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'client_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'client_valid_cert.sig'),
                    private_key=str(runtime_certs / 'client_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                    extra=['--admin-web-username', username, '--admin-web-password', password],
                ),
                wait_client_admin=False,
            )
            prime_payload = f'\x01webadmin-reload-prime-{scope}'.encode('ascii')
            prime_deadline = time.time() + 45.0
            prime_last_exc = None
            while time.time() < prime_deadline:
                client_proc = ensure_proc_up(client_proc, tmp_path, admin_timeout=10.0)
                server_proc = ensure_proc_up(server_proc, tmp_path, admin_timeout=10.0)
                wait_peers_count(server_proc.admin_port or 0, 1, timeout=5.0, label='server')
                wait_admin_auth_up(client_proc.admin_port or 0, timeout=5.0)
                login_code, login_doc, opener = admin_authenticate(client_proc.admin_port or 0, username, password)
                assert login_code == 200
                assert login_doc.get('authenticated') is True
                wait_status_connected_auth(client_proc.admin_port or 0, timeout=5.0, label='client', opener=opener)
                wait_peer_secure_link_state_auth(
                    client_proc.admin_port or 0,
                    opener=opener,
                    expected_state='authenticated',
                    timeout=5.0,
                    label='client',
                    transport='tcp',
                    authenticated=True,
                )
                if case.probe_proto == 'tcp':
                    wait_tcp_listen(case.probe_host, case.probe_port, timeout=5.0)
                try:
                    wait_probe(case, payload=prime_payload, timeout=5.0)
                    break
                except Exception as exc:
                    prime_last_exc = exc
                    time.sleep(0.5)
            else:
                raise RuntimeError(f'Initial authenticated prime probe did not succeed for {scope}: {prime_last_exc}')

            index_code, index_headers, index_html = fetch_http_text(
                f'http://127.0.0.1:{client_proc.admin_port}/',
                timeout=2.0,
                opener=opener,
            )
            assert index_code == 200
            assert 'text/html' in str(index_headers.get('content-type') or '').lower()
            assert f'id="{button_id}"' in index_html
            assert button_label in index_html

            app_code, app_headers, app_js = fetch_http_text(
                f'http://127.0.0.1:{client_proc.admin_port}/app.js',
                timeout=2.0,
                opener=opener,
            )
            assert app_code == 200
            app_content_type = str(app_headers.get('content-type') or '').lower()
            assert 'javascript' in app_content_type or 'text/plain' in app_content_type
            assert f"document.getElementById('{button_id}')" in app_js
            assert f"requestSecureLinkReload('{scope}')" in app_js

            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/reload',
                method='POST',
                payload={"scope": scope},
                timeout=2.0,
                opener=opener,
            )
            assert code == 200
            assert body.get('ok') is True
            assert body.get('scope') == scope
            if expect_drop:
                assert int(body.get('dropped') or 0) >= 1
            else:
                assert int(body.get('dropped') or 0) == 0

            client_doc = wait_peer_secure_link_state_auth(
                client_proc.admin_port or 0,
                opener=opener,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert secure.get('mode') == 'cert'
            assert secure.get('last_material_reload_scope') == scope
            assert secure.get('last_material_reload_result') == 'applied'

            _status_code, status_doc = fetch_json_auth(
                f'http://127.0.0.1:{client_proc.admin_port}/api/status',
                timeout=1.5,
                opener=opener,
            )
            assert status_doc.get('secure_link_last_reload_scope') == scope
            assert status_doc.get('secure_link_last_reload_result') == 'applied'
            if expect_drop:
                assert int(status_doc.get('secure_link_peers_dropped_total') or 0) >= 1

            wait_probe(case, payload=f'\x01webadmin-reload-after-{scope}'.encode('ascii'), timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_cert_revocation_reload_happy_path(tmp_path: Path) -> None:
    with secure_link_test_lock():
        runtime_certs = _copy_secure_link_cert_fixture_set(tmp_path / "runtime-certs-revoke")
        revoked_path = runtime_certs / "revoked_runtime.json"
        revoked_path.write_text("[]\n", encoding="utf-8")
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=296,
                secure_slot=27,
                server_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'server_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'server_valid_cert.sig'),
                    private_key=str(runtime_certs / 'server_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
                client_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'client_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'client_valid_cert.sig'),
                    private_key=str(runtime_certs / 'client_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01prime-cert-revocation-reload', timeout=12.0)
            revoked_path.write_text(json.dumps(["server_valid"]), encoding="utf-8")
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/reload',
                method='POST',
                payload={"scope": "revocation"},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            assert body.get('scope') == 'revocation'
            assert int(body.get('dropped') or 0) >= 1

            status_doc = {}
            deadline = time.time() + 12.0
            while time.time() < deadline:
                _status_code, status_doc = fetch_json(
                    f'http://127.0.0.1:{client_proc.admin_port}/api/status',
                    timeout=1.5,
                )
                if (
                    status_doc.get('secure_link_last_reload_scope') == 'revocation'
                    and status_doc.get('secure_link_last_reload_result') == 'applied'
                    and int(status_doc.get('secure_link_peers_dropped_total') or 0) >= 1
                ):
                    break
                time.sleep(0.25)
            assert status_doc.get('secure_link_last_reload_scope') == 'revocation'
            assert status_doc.get('secure_link_last_reload_result') == 'applied'
            assert int(status_doc.get('secure_link_peers_dropped_total') or 0) >= 1
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_cert_revocation_reload_noop(tmp_path: Path) -> None:
    with secure_link_test_lock():
        runtime_certs = _copy_secure_link_cert_fixture_set(tmp_path / "runtime-certs-revoke-noop")
        revoked_path = runtime_certs / "revoked_runtime.json"
        revoked_path.write_text("[]\n", encoding="utf-8")
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=297,
                secure_slot=28,
                server_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'server_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'server_valid_cert.sig'),
                    private_key=str(runtime_certs / 'server_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
                client_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'client_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'client_valid_cert.sig'),
                    private_key=str(runtime_certs / 'client_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/reload',
                method='POST',
                payload={"scope": "revocation"},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            assert int(body.get('dropped') or 0) == 0
            wait_probe(case, payload=b'\x01cert-revocation-noop', timeout=12.0)
            doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            secure = dict((first_active_secure_link_row(doc, transport='tcp').get('secure_link') or {}))
            assert secure.get('last_material_reload_scope') == 'revocation'
            assert secure.get('last_material_reload_result') == 'applied'
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_cert_local_identity_reload_happy_path(tmp_path: Path) -> None:
    with secure_link_test_lock():
        runtime_certs = _copy_secure_link_cert_fixture_set(tmp_path / "runtime-certs-local-reload")
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=298,
                secure_slot=29,
                server_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'server_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'server_valid_cert.sig'),
                    private_key=str(runtime_certs / 'server_valid_key.pem'),
                ),
                client_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'client_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'client_valid_cert.sig'),
                    private_key=str(runtime_certs / 'client_valid_key.pem'),
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            first_secure = dict((first_active_secure_link_row(first_doc, transport='tcp').get('secure_link') or {}))
            first_generation = int(first_secure.get('active_material_generation') or 0)
            wait_probe(case, payload=b'\x01prime-cert-local-identity-reload', timeout=12.0)
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/reload',
                method='POST',
                payload={"scope": "local_identity"},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            assert body.get('scope') == 'local_identity'
            assert int(body.get('dropped') or 0) >= 1
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert secure.get('last_material_reload_scope') == 'local_identity'
            assert secure.get('last_material_reload_result') == 'applied'
            assert int(secure.get('active_material_generation') or 0) > first_generation
            assert int(secure.get('handshake_attempts_total') or 0) >= 2
            wait_probe(case, payload=b'\x01after-cert-local-identity-reload', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_cert_local_identity_reload_rejected(tmp_path: Path) -> None:
    with secure_link_test_lock():
        runtime_certs = _copy_secure_link_cert_fixture_set(tmp_path / "runtime-certs-local-reload-fail")
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=299,
                secure_slot=30,
                server_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'server_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'server_valid_cert.sig'),
                    private_key=str(runtime_certs / 'server_valid_key.pem'),
                ),
                client_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'client_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'client_valid_cert.sig'),
                    private_key=str(runtime_certs / 'client_valid_key.pem'),
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01prime-cert-local-identity-reload-fail', timeout=12.0)
            (runtime_certs / 'client_valid_cert_body.json').write_text('{bad json', encoding='utf-8')
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/reload',
                method='POST',
                payload={"scope": "local_identity"},
                timeout=2.0,
            )
            assert code == 409
            assert body.get('ok') is False
            doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            secure = dict((first_active_secure_link_row(doc, transport='tcp').get('secure_link') or {}))
            assert secure.get('last_material_reload_result') == 'failed'
            wait_probe(case, payload=b'\x01after-cert-local-identity-reload-fail', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_cert_full_reload_applies_atomically(tmp_path: Path) -> None:
    with secure_link_test_lock():
        runtime_certs = _copy_secure_link_cert_fixture_set(tmp_path / "runtime-certs-full-reload")
        revoked_path = runtime_certs / "revoked_runtime.txt"
        revoked_path.write_text("", encoding="utf-8")
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=300,
                secure_slot=31,
                server_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'server_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'server_valid_cert.sig'),
                    private_key=str(runtime_certs / 'server_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
                client_extra_args=_cert_secure_args_paths(
                    root_pub=str(runtime_certs / 'root_a_pub.pem'),
                    cert_body=str(runtime_certs / 'client_valid_cert_body.json'),
                    cert_sig=str(runtime_certs / 'client_valid_cert.sig'),
                    private_key=str(runtime_certs / 'client_valid_key.pem'),
                    revoked_serials=str(revoked_path),
                ),
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01prime-cert-full-reload', timeout=12.0)
            revoked_path.write_text("unused-serial\n", encoding="utf-8")
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/reload',
                method='POST',
                payload={"scope": "all"},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            assert body.get('scope') == 'all'
            assert int(body.get('dropped') or 0) >= 1
            wait_admin_up(client_proc.admin_port or 0, timeout=12.0)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert secure.get('last_material_reload_scope') == 'all'
            assert secure.get('last_material_reload_result') == 'applied'
            assert int(secure.get('active_material_generation') or 0) >= 2
            _status_code, status_doc = fetch_json(f'http://127.0.0.1:{client_proc.admin_port}/api/status', timeout=1.5)
            assert status_doc.get('secure_link_last_reload_scope') == 'all'
            assert status_doc.get('secure_link_last_reload_result') == 'applied'
            wait_probe(case, payload=b'\x01after-cert-full-reload', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_wrong_secret_rejected(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=276,
                secure_slot=1,
                server_extra_args=['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'server-secret'],
                client_extra_args=[
                    '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'client-secret',
                    '--secure-link-retry-backoff-initial-ms', '250',
                    '--secure-link-retry-backoff-max-ms', '500',
                ],
                client_restart_if_disconnected=30,
            )
            wait_status_not_connected(client_proc.admin_port or 0, timeout=20.0, label='client')
            wait_status_not_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='failed',
                timeout=12.0,
                label='client',
                authenticated=False,
                failure_code=1,
                failure_reason='bad_psk',
                failure_detail_substr='pre-shared secret mismatch',
            )
            failed_doc = wait_status_secure_link_consecutive_failures(
                client_proc.admin_port or 0,
                minimum_count=2,
                timeout=12.0,
                label='client',
            )
            secure_link = dict((first_active_secure_link_row(failed_doc, transport='tcp').get('secure_link') or {}))
            assert float(secure_link.get('retry_backoff_sec') or 0.0) >= 0.0
            assert secure_link.get('next_retry_unix_ts') is not None
            assert secure_link.get('last_event') == 'retry_scheduled'
            assert secure_link.get('failure_session_id') is not None
            assert int(secure_link.get('handshake_attempts_total') or 0) >= 2
            with pytest.raises(Exception):
                wait_probe(case, timeout=3.0)
            assert_running(server_proc)
            assert_running(client_proc)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_rekeys_under_live_traffic(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-frames', '1',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=284,
                secure_slot=9,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            first_session_id = 0
            for row in list(first_doc.get('peers') or []):
                if str(row.get('transport', '')).strip().lower() != 'tcp':
                    continue
                if str(row.get('state', '')).strip().lower() == 'listening':
                    continue
                first_session_id = int(((row.get('secure_link') or {}).get('session_id') or 0))
                if first_session_id:
                    break
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial secure-link session id from peers doc: {first_doc!r}')
            wait_probe(case, payload=b'\x01rekey-one', timeout=12.0)
            wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=12.0,
                label='client',
                transport='tcp',
            )
            wait_probe(case, payload=b'\x01rekey-two', timeout=12.0)
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            server_doc = wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='tcp', authenticated=True)
            client_secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            server_secure = dict((first_active_secure_link_row(server_doc, transport='tcp').get('secure_link') or {}))
            assert client_secure.get('last_event') == 'rekey_completed'
            assert int(client_secure.get('rekeys_completed_total') or 0) >= 1
            assert int(client_secure.get('authenticated_sessions_total') or 0) >= 2
            assert server_secure.get('last_authenticated_unix_ts') is not None
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_rekeys_after_time_threshold(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        server_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]
        client_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-seconds', '1.0',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=285,
                secure_slot=10,
                server_extra_args=server_args,
                client_extra_args=client_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            first_session_id = 0
            for row in list(first_doc.get('peers') or []):
                if str(row.get('transport', '')).strip().lower() != 'tcp':
                    continue
                if str(row.get('state', '')).strip().lower() == 'listening':
                    continue
                first_session_id = int(((row.get('secure_link') or {}).get('session_id') or 0))
                if first_session_id:
                    break
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial secure-link session id from peers doc: {first_doc!r}')
            wait_probe(case, payload=b'\x01prime-time-rekey', timeout=12.0)
            wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=12.0,
                label='client',
                transport='tcp',
            )
            wait_probe(case, payload=b'\x01time-rekey', timeout=12.0)
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            client_secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert client_secure.get('last_event') == 'rekey_completed'
            assert client_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(client_secure.get('rekeys_completed_total') or 0) >= 1
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_rekeys_after_time_threshold_while_idle(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        server_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]
        client_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-seconds', '10.0',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=386,
                secure_slot=21,
                server_extra_args=server_args,
                client_extra_args=client_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            client_secure_initial = dict((first_active_secure_link_row(first_doc, transport='tcp').get('secure_link') or {}))
            first_session_id = int(client_secure_initial.get('session_id') or 0)
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial secure-link session id from peers doc: {first_doc!r}')
            due_unix_ts = client_secure_initial.get('rekey_due_unix_ts')
            if due_unix_ts is None:
                raise RuntimeError(
                    f'Client secure-link row did not publish a time-based rekey deadline after authentication: '
                    f'{client_secure_initial!r}'
                )
            wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=16.0,
                label='client',
                transport='tcp',
            )
            wait_probe(case, payload=b'\x01idle-time-rekey', timeout=12.0)
            client_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            client_secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert client_secure.get('last_event') == 'rekey_completed'
            assert client_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(client_secure.get('rekeys_completed_total') or 0) >= 1
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_secure_link_psk_rekeys_after_time_threshold_under_live_traffic(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case01_udp_over_own_udp_ipv4']
        bounce = None
        server_proc = client_proc = None
        server_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        client_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-seconds', '3.0',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=391,
                secure_slot=23,
                server_extra_args=server_args,
                client_extra_args=client_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            first_secure = dict((first_active_secure_link_row(first_doc, transport='myudp').get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial myudp secure-link session id from peers doc: {first_doc!r}')
            if first_secure.get('rekey_due_unix_ts') is None:
                raise RuntimeError(
                    f'Client myudp secure-link row did not publish a time-based rekey deadline after authentication: '
                    f'{first_secure!r}'
                )

            rekey_doc = None
            last_secure = first_secure
            for attempt in range(8):
                wait_probe(case, payload=f'\x01myudp-live-time-{attempt}'.encode('ascii'), timeout=12.0)
                code, polled_doc = request_json(
                    f'http://127.0.0.1:{client_proc.admin_port}/api/peers',
                    timeout=2.0,
                )
                assert code == 200
                last_secure = dict((first_active_secure_link_row(polled_doc, transport='myudp').get('secure_link') or {}))
                if int(last_secure.get('session_id') or 0) != first_session_id:
                    rekey_doc = polled_doc
                    break
                time.sleep(0.5)

            if rekey_doc is None:
                raise RuntimeError(
                    'myudp secure-link session did not rotate while protected traffic was flowing across the '
                    f'time-threshold window; last secure-link row: {last_secure!r}'
                )

            client_secure = dict((first_active_secure_link_row(rekey_doc, transport='myudp').get('secure_link') or {}))
            assert client_secure.get('last_event') == 'rekey_completed'
            assert client_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(client_secure.get('rekeys_completed_total') or 0) >= 1
            wait_probe(case, payload=b'\x01myudp-live-time-after', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_secure_link_psk_rekey_done_delay_keeps_same_udp_channel_healthy(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case_index = 392
        base_port = _myudp_delay_loss_base_port(case_index)
        loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
        server_overlay_port = base_port
        proxy_listen_port = base_port + 1
        proxy_forward_port = base_port + 2
        client_probe_port = base_port + 10
        server_target_port = base_port + 12
        server_admin, client_admin = alloc_admin_ports(case_index, base=SECURE_LINK_ADMIN_BASE)
        missing_cfg = str(tmp_path / 'myudp_secure_link_rekey_done_delay_missing.cfg')
        py = sys.executable

        proxy = UdpDelayLossProxy(
            name='myudp_secure_link_rekey_done_delay',
            listen_host=loopback_v4,
            listen_port=proxy_listen_port,
            upstream_host=loopback_v4,
            upstream_port=server_overlay_port,
            forward_bind_host=loopback_v4,
            forward_bind_port=proxy_forward_port,
            delay_ms=0,
            log_path=tmp_path / 'myudp_secure_link_rekey_done_delay.log',
            delay_server_to_client_secure_link_types_ms={
                SecureLinkPskSession._SL_TYPE_REKEY_DONE: 2500,
            },
        )
        bounce = BounceBackServer(
            name='myudp_secure_link_rekey_done_delay_bounce',
            proto='udp',
            bind_host=loopback_v4,
            port=server_target_port,
            log_path=tmp_path / 'myudp_secure_link_rekey_done_delay_bounce.log',
        )

        server_cmd = [
            py, str(BRIDGE),
            '--overlay-transport', 'myudp',
            '--udp-bind', loopback_v4, '--udp-own-port', str(server_overlay_port),
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', str(tmp_path / 'myudp_secure_link_rekey_done_delay_server.txt'),
            '--config', missing_cfg, '--admin-web-port', '0',
        ] + admin_args(server_admin) + [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]
        client_cmd = [
            py, str(BRIDGE),
            '--overlay-transport', 'myudp',
            '--udp-peer', loopback_v4, '--udp-peer-port', str(proxy_listen_port),
            '--udp-bind', loopback_v4, '--udp-own-port', '0',
            '--own-servers', f'udp,{client_probe_port},{loopback_v4},udp,{loopback_v4},{server_target_port}',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', str(tmp_path / 'myudp_secure_link_rekey_done_delay_client.txt'),
            '--config', missing_cfg, '--admin-web-port', '0',
        ] + admin_args(client_admin) + [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]

        server_proc: Optional[Proc] = None
        client_proc: Optional[Proc] = None
        udp_sock: Optional[socket.socket] = None
        try:
            bounce.start()
            proxy.start()
            server_proc = start_proc('myudp_secure_link_rekey_done_delay_server', server_cmd, tmp_path, admin_port=server_admin)
            client_proc = start_proc('myudp_secure_link_rekey_done_delay_client', client_cmd, tmp_path, admin_port=client_admin)
            wait_admin_up(server_admin, timeout=10.0)
            wait_admin_up(client_admin, timeout=10.0)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=30.0, label='client')

            client_doc = wait_peer_secure_link_state(
                client_admin,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            first_row = first_active_secure_link_row(client_doc, transport='myudp')
            first_secure = dict((first_row.get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            target_peer_id = str(first_row.get('id') or '')
            if first_session_id <= 0 or not target_peer_id:
                raise RuntimeError(f'Could not determine initial myudp secure-link peer row: {client_doc!r}')

            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.bind((loopback_v4, 0))
            udp_sock.settimeout(1.5)
            udp_sock.sendto(b'\x01rekey-gap-prime', (loopback_v4, client_probe_port))
            prime_reply, _addr = udp_sock.recvfrom(4096)
            assert prime_reply == response_payload(b'\x01rekey-gap-prime')
            wait_peer_secure_link_state(
                server_admin,
                expected_state='authenticated',
                timeout=12.0,
                label='server',
                transport='myudp',
                authenticated=True,
            )

            code, body = request_json(
                f'http://127.0.0.1:{client_admin}/api/secure-link/rekey',
                method='POST',
                payload={'peer_id': target_peer_id},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True

            end = time.time() + 12.0
            gap_window_open = False
            while time.time() < end:
                _client_code, polled_client = fetch_json(f'http://127.0.0.1:{client_admin}/api/peers', timeout=1.5)
                _server_code, polled_server = fetch_json(f'http://127.0.0.1:{server_admin}/api/peers', timeout=1.5)
                client_secure = dict((first_active_secure_link_row(polled_client, transport='myudp').get('secure_link') or {}))
                server_secure = dict((first_active_secure_link_row(polled_server, transport='myudp').get('secure_link') or {}))
                if (
                    bool(client_secure.get('rekey_in_progress'))
                    and int(client_secure.get('session_id') or 0) == first_session_id
                    and int(server_secure.get('session_id') or 0) != first_session_id
                ):
                    gap_window_open = True
                    break
                time.sleep(0.05)
            if not gap_window_open:
                raise RuntimeError('Did not observe the rekey cutover gap where server switched before client received REKEY_DONE')

            udp_sock.settimeout(5.0)
            udp_sock.sendto(b'\x01rekey-gap-during', (loopback_v4, client_probe_port))
            during_reply, _addr = udp_sock.recvfrom(4096)
            assert during_reply == response_payload(b'\x01rekey-gap-during')

            wait_peer_secure_link_session_change(
                client_admin,
                previous_session_id=first_session_id,
                timeout=12.0,
                label='client',
                transport='myudp',
            )
            udp_sock.settimeout(2.0)
            udp_sock.sendto(b'\x01rekey-gap-after', (loopback_v4, client_probe_port))
            after_reply, _addr = udp_sock.recvfrom(4096)
            assert after_reply == response_payload(b'\x01rekey-gap-after')
        finally:
            if udp_sock is not None:
                udp_sock.close()
            proxy.stop()
            bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_operator_forced_rekey(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=286,
                secure_slot=10,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            first_session_id = 0
            target_peer_id = ""
            for row in list(first_doc.get('peers') or []):
                if str(row.get('transport', '')).strip().lower() != 'tcp':
                    continue
                if str(row.get('state', '')).strip().lower() == 'listening':
                    continue
                target_peer_id = str(row.get('id') or "")
                first_session_id = int(((row.get('secure_link') or {}).get('session_id') or 0))
                if first_session_id:
                    break
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial secure-link session id from peers doc: {first_doc!r}')
            if not target_peer_id:
                raise RuntimeError(f'Could not determine target peer id from peers doc: {first_doc!r}')
            wait_probe(case, payload=b'\x01prime-operator-rekey', timeout=12.0)
            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/rekey',
                method='POST',
                payload={"peer_id": target_peer_id},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            assert body.get('target_peer_id') == target_peer_id
            assert int(body.get('requested') or 0) >= 1
            wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=12.0,
                label='client',
                transport='tcp',
            )
            wait_probe(case, payload=b'\x01forced-rekey', timeout=12.0)
            client_doc = wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='tcp', authenticated=True)
            client_secure = dict((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}))
            assert client_secure.get('last_event') == 'rekey_completed'
            assert client_secure.get('last_rekey_trigger') == 'operator'
            assert int(client_secure.get('rekeys_completed_total') or 0) >= 1
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_reconnects_with_fresh_session(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=287,
                secure_slot=12,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
                client_restart_if_disconnected=30,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            client_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            old_session_id = int(((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}).get('session_id') or 0))
            if old_session_id <= 0:
                raise RuntimeError(f'Could not determine initial secure-link session id from client peers doc: {client_doc!r}')
            wait_probe(case, payload=b'\x01reconnect-prime', timeout=12.0)
            server_doc = wait_peer_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='server',
                transport='tcp',
                authenticated=True,
            )

            old_client = client_proc
            stop_proc(client_proc)
            client_proc = None
            wait_status_not_connected(server_proc.admin_port or 0, timeout=20.0, label='server')

            client_proc = start_proc(
                old_client.name,
                list(old_client.cmd or []),
                tmp_path,
                env_extra=old_client.env_extra,
                admin_port=old_client.admin_port,
            )
            wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01reconnect-after-prime', timeout=12.0)
            server_doc = wait_peer_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=20.0,
                label='server',
                transport='tcp',
                authenticated=True,
            )
            new_session_id = int(((first_active_secure_link_row(server_doc, transport='tcp').get('secure_link') or {}).get('session_id') or 0))
            if new_session_id <= 0:
                raise RuntimeError(f'Could not determine reconnected secure-link session id from peers doc: {server_doc!r}')
            assert new_session_id != old_session_id
            wait_probe(case, payload=b'\x01reconnect-after', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_secure_link_psk_reconnect_drops_stale_buffered_old_session_data(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case08_overlay_ws_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        client_secure_args = secure_args + [
            '--ws-reconnect-grace', '8.0',
            '--overlay-reconnect-retry-delay-ms', '100',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=420,
                secure_slot=6,
                server_extra_args=secure_args,
                client_extra_args=client_secure_args,
                client_restart_if_disconnected=30,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='ws',
                authenticated=True,
            )
            first_session_id = int(((first_active_secure_link_row(first_doc, transport='ws').get('secure_link') or {}).get('session_id') or 0))
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial WS secure-link session id: {first_doc!r}')
            wait_probe(case, payload=b'\x01ws-reconnect-prime', timeout=12.0)

            old_server = server_proc
            stop_proc(server_proc)
            server_proc = None
            time.sleep(0.5)

            with contextlib.suppress(Exception):
                probe_udp(
                    case.probe_host,
                    case.probe_port,
                    case.probe_bind,
                    b'\x01ws-stale-during-reconnect',
                    timeout=0.2,
                )

            server_proc = start_proc(
                old_server.name,
                list(old_server.cmd or []),
                tmp_path,
                env_extra=old_server.env_extra,
                admin_port=old_server.admin_port,
            )
            wait_admin_up(server_proc.admin_port or 0, timeout=10.0)
            wait_tcp_listen(
                _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), _secure_link_loopback_key(6)),
                _listener_overlay_port(case, 'ws'),
                timeout=10.0,
            )

            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=25.0, label='client')
            wait_probe(case, payload=b'\x01ws-reconnect-after-stale-buffer', timeout=20.0)
            client_doc = wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=20.0,
                label='client',
                transport='ws',
            )
            client_secure = dict((first_active_secure_link_row(client_doc, transport='ws').get('secure_link') or {}))
            assert str(client_secure.get('state') or '').strip().lower() == 'authenticated'
            assert bool(client_secure.get('authenticated')) is True
            assert not client_secure.get('failure_code'), client_secure
            server_doc = wait_peer_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=20.0,
                label='server',
                transport='ws',
                authenticated=True,
            )
            server_secure = dict((first_active_secure_link_row(server_doc, transport='ws').get('secure_link') or {}))
            assert not server_secure.get('failure_code'), server_secure
            wait_probe(case, payload=b'\x01ws-reconnect-after-verify', timeout=12.0)
            client_log_text = '\n'.join(
                path.read_text(encoding='utf-8', errors='replace')
                for path in tmp_path.glob(f'{case.name}_bridge_client*')
                if path.is_file()
            )
            assert 'dropping stale early-buf on transport epoch change' in client_log_text
            assert 'auth failure transport=ws side=client' not in client_log_text
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_secure_link_psk_transport_outage_with_live_tcp_backlog_reauthenticates_cleanly(
    tmp_path: Path,
) -> None:
    with secure_link_test_lock():
        case_index = 393
        base_port = _myudp_delay_loss_base_port(case_index)
        loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
        server_overlay_port = base_port
        proxy_listen_port = base_port + 1
        proxy_forward_port = base_port + 2
        client_probe_port = base_port + 10
        server_target_port = base_port + 12
        server_admin, client_admin = alloc_admin_ports(case_index, base=SECURE_LINK_ADMIN_BASE)
        missing_cfg = str(tmp_path / 'myudp_secure_link_transport_outage_missing.cfg')
        py = sys.executable
        server_app_log = tmp_path / 'myudp_secure_link_transport_outage_server.txt'
        client_app_log = tmp_path / 'myudp_secure_link_transport_outage_client.txt'

        bulk_stop = threading.Event()
        bulk_ready = threading.Event()
        bulk_stats: dict[str, int] = {'accepted': 0, 'sent_chunks': 0, 'sent_bytes': 0}
        bulk_errors: list[Exception] = []
        bulk_thread: Optional[threading.Thread] = None

        def _bulk_server_worker() -> None:
            family = socket.AF_INET6 if ':' in loopback_v4 else socket.AF_INET
            payload = b'B' * 256
            try:
                with socket.socket(family, socket.SOCK_STREAM) as srv:
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind((loopback_v4, server_target_port))
                    srv.listen(8)
                    srv.settimeout(0.5)
                    bulk_ready.set()
                    while not bulk_stop.is_set():
                        try:
                            conn, _addr = srv.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        bulk_stats['accepted'] += 1
                        with conn:
                            conn.settimeout(0.5)
                            with contextlib.suppress(Exception):
                                conn.recv(4096)
                            while not bulk_stop.is_set():
                                try:
                                    conn.sendall(payload)
                                    bulk_stats['sent_chunks'] += 1
                                    bulk_stats['sent_bytes'] += len(payload)
                                    time.sleep(0.05)
                                except (socket.timeout, TimeoutError):
                                    continue
                                except Exception as exc:
                                    if not bulk_stop.is_set():
                                        bulk_errors.append(exc)
                                    break
            except Exception as exc:
                if not bulk_stop.is_set():
                    bulk_errors.append(exc)
            finally:
                bulk_ready.set()

        def build_proxy(*, upstream_source_port: int = proxy_forward_port) -> UdpDelayLossProxy:
            return UdpDelayLossProxy(
                name='myudp_secure_link_transport_outage',
                listen_host=loopback_v4,
                listen_port=proxy_listen_port,
                upstream_host=loopback_v4,
                upstream_port=server_overlay_port,
                forward_bind_host=loopback_v4,
                forward_bind_port=upstream_source_port,
                delay_ms=0,
                log_path=tmp_path / 'myudp_secure_link_transport_outage_proxy.log',
            )

        server_cmd = [
            py, str(BRIDGE),
            '--overlay-transport', 'myudp',
            '--udp-bind', loopback_v4, '--udp-own-port', str(server_overlay_port),
            '--channel-mux-egress', '{"mode":"direct"}',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', str(server_app_log),
            '--config', missing_cfg, '--admin-web-port', '0',
        ] + admin_args(server_admin) + [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]
        client_cmd = [
            py, str(BRIDGE),
            '--overlay-transport', 'myudp',
            '--udp-peer', loopback_v4, '--udp-peer-port', str(proxy_listen_port),
            '--udp-bind', loopback_v4, '--udp-own-port', '0',
            '--own-servers', f'tcp,{client_probe_port},{loopback_v4},tcp,{loopback_v4},{server_target_port}',
            '--channel-mux-egress', '{"mode":"direct"}',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', str(client_app_log),
            '--config', missing_cfg, '--admin-web-port', '0',
        ] + admin_args(client_admin) + [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]

        server_proc: Optional[Proc] = None
        client_proc: Optional[Proc] = None
        proxy: Optional[UdpDelayLossProxy] = None
        flood_stop = threading.Event()
        flood_ready = threading.Event()
        flood_stats: dict[str, int] = {'recv_chunks': 0, 'recv_bytes': 0}
        flood_errors: list[Exception] = []
        flood_thread: Optional[threading.Thread] = None

        def _tcp_flood_worker() -> None:
            family = socket.AF_INET6 if ':' in loopback_v4 else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_STREAM) as sock:
                    sock.bind((loopback_v4, 0))
                    sock.settimeout(0.5)
                    sock.connect((loopback_v4, client_probe_port))
                    sock.sendall(b'GET /movie01.mkv HTTP/1.1\r\nHost: local\r\n\r\n')
                    flood_ready.set()
                    while not flood_stop.is_set():
                        try:
                            data = sock.recv(32768)
                        except (socket.timeout, TimeoutError):
                            continue
                        if not data:
                            break
                        flood_stats['recv_chunks'] += 1
                        flood_stats['recv_bytes'] += len(data)
            except Exception as exc:
                if not flood_stop.is_set():
                    flood_errors.append(exc)
            finally:
                flood_ready.set()

        try:
            bulk_thread = threading.Thread(target=_bulk_server_worker, daemon=True)
            bulk_thread.start()
            if not bulk_ready.wait(5.0):
                raise RuntimeError('Timed out waiting for bulk TCP server to start')
            proxy = build_proxy()
            proxy.start()

            server_proc = start_proc('myudp_secure_link_transport_outage_server', server_cmd, tmp_path, admin_port=server_admin)
            client_proc = start_proc('myudp_secure_link_transport_outage_client', client_cmd, tmp_path, admin_port=client_admin)
            wait_admin_up(server_admin, timeout=10.0)
            wait_admin_up(client_admin, timeout=10.0)

            server_proc, client_proc = wait_both_connected(server_proc, client_proc, tmp_path, timeout=30.0)
            wait_peer_endpoint_visible(server_admin, timeout=12.0, label='server', transport='myudp')
            wait_peer_endpoint_visible(client_admin, timeout=12.0, label='client', transport='myudp')

            first_doc = wait_peer_secure_link_state(
                client_admin,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            first_secure = dict((first_active_secure_link_row(first_doc, transport='myudp').get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial myudp secure-link session id from peers doc: {first_doc!r}')

            with socket.socket(socket.AF_INET6 if ':' in loopback_v4 else socket.AF_INET, socket.SOCK_STREAM) as prime_sock:
                prime_sock.bind((loopback_v4, 0))
                prime_sock.settimeout(4.0)
                prime_sock.connect((loopback_v4, client_probe_port))
                prime_sock.sendall(b'GET /prime HTTP/1.1\r\nHost: local\r\n\r\n')
                prime_reply = prime_sock.recv(4096)
            assert prime_reply, 'expected initial bulk TCP response before outage'

            flood_thread = threading.Thread(target=_tcp_flood_worker, daemon=True)
            flood_thread.start()
            if not flood_ready.wait(5.0):
                raise RuntimeError('Timed out waiting for TCP download worker to connect through the myudp overlay')

            flood_deadline = time.time() + 6.0
            while time.time() < flood_deadline and flood_stats['recv_chunks'] < 32 and not flood_errors:
                time.sleep(0.1)
            assert flood_stats['recv_chunks'] >= 1, (
                f'expected TCP download worker to receive traffic before outage; '
                f'client_stats={flood_stats!r} server_stats={bulk_stats!r} errors={flood_errors!r}/{bulk_errors!r}'
            )

            proxy.pause()

            wait_status_not_connected(client_admin, timeout=30.0, label='client')
            wait_status_not_connected(server_admin, timeout=30.0, label='server')

            assert bulk_stats['sent_chunks'] >= 8, (
                f'expected meaningful server-side TCP push before recovery; '
                f'client_stats={flood_stats!r} server_stats={bulk_stats!r} '
                f'errors={flood_errors!r}/{bulk_errors!r}'
            )

            # A new internet connection changes the NAT mapping observed by
            # the listener.  Recreate only the relay's upstream socket: the
            # client keeps its configured myUDP peer, while the server sees a
            # fresh UDP source tuple after the outage.
            proxy.stop()
            proxy = build_proxy(upstream_source_port=proxy_forward_port + 3)
            proxy.start()

            client_proc = ensure_proc_up(client_proc, tmp_path, admin_timeout=10.0)
            server_proc = ensure_proc_up(server_proc, tmp_path, admin_timeout=10.0)

            recovered_doc = None
            recovery_deadline = time.time() + 20.0
            last_recovery_exc: Optional[Exception] = None
            while time.time() < recovery_deadline:
                client_proc = ensure_proc_up(client_proc, tmp_path, admin_timeout=10.0)
                with contextlib.suppress(Exception):
                    wait_admin_up(client_proc.admin_port or 0, timeout=2.0)
                try:
                    recovered_doc = wait_peer_secure_link_session_change(
                        client_proc.admin_port or 0,
                        previous_session_id=first_session_id,
                        timeout=min(3.0, max(0.5, recovery_deadline - time.time())),
                        label='client',
                        transport='myudp',
                    )
                    break
                except Exception as exc:
                    last_recovery_exc = exc
                    time.sleep(0.25)
            if recovered_doc is None:
                raise RuntimeError(
                    'myudp secure-link did not publish a fresh authenticated session after transport recovery; '
                    f'last_error={last_recovery_exc!r}'
                )
            recovered_secure = dict((first_active_secure_link_row(recovered_doc, transport='myudp').get('secure_link') or {}))
            recovered_session_id = int(recovered_secure.get('session_id') or 0)
            if recovered_session_id <= 0:
                raise RuntimeError(f'Could not determine recovered myudp secure-link session id from peers doc: {recovered_doc!r}')
            assert recovered_session_id != first_session_id

            client_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=8.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            client_secure = dict((first_active_secure_link_row(client_doc, transport='myudp').get('secure_link') or {}))
            client_session_id = int(client_secure.get('session_id') or 0)
            assert client_session_id == recovered_session_id
            assert client_session_id != first_session_id
            assert client_secure.get('last_event') == 'authenticated'
            assert not client_secure.get('failure_code'), client_secure

            server_doc = wait_peer_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=8.0,
                label='server',
                transport='myudp',
                authenticated=True,
            )
            server_secure = dict((first_active_secure_link_row(server_doc, transport='myudp').get('secure_link') or {}))
            server_session_id = int(server_secure.get('session_id') or 0)
            assert server_session_id > 0
            assert server_session_id == recovered_session_id
            assert not server_secure.get('failure_code'), server_secure

            flood_stop.set()
            if flood_thread is not None:
                flood_thread.join(timeout=5.0)

            with socket.socket(socket.AF_INET6 if ':' in loopback_v4 else socket.AF_INET, socket.SOCK_STREAM) as after_sock:
                after_sock.bind((loopback_v4, 0))
                after_sock.settimeout(8.0)
                after_sock.connect((loopback_v4, client_probe_port))
                after_sock.sendall(b'GET /after HTTP/1.1\r\nHost: local\r\n\r\n')
                after_reply = after_sock.recv(4096)
                assert after_reply, 'expected post-recovery bulk TCP response'

                # SecureLink authentication alone is insufficient: this is
                # the failure observed in the field, where the client still
                # had local services but the replacement listener child had
                # zero TCP/UDP/TUN services.  Require the server-side child
                # to own the newly opened TCP channel while the socket lives.
                deadline = time.time() + 8.0
                last_server_peer = None
                while time.time() < deadline:
                    _code, server_peer_doc = fetch_json(
                        f'http://127.0.0.1:{server_proc.admin_port}/api/peers', timeout=1.5,
                    )
                    last_server_peer = first_active_peer_row(server_peer_doc, transport='myudp')
                    open_connections = last_server_peer.get('open_connections') or {}
                    if int(open_connections.get('tcp') or 0) > 0:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(
                        'server did not recreate a TCP service after myUDP outage and source migration; '
                        f'peer={last_server_peer!r}'
                    )
        finally:
            flood_stop.set()
            if flood_thread is not None:
                flood_thread.join(timeout=5.0)
            if proxy is not None:
                proxy.stop()
            bulk_stop.set()
            if bulk_thread is not None:
                bulk_thread.join(timeout=5.0)
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_secure_link_psk_recovery_after_prior_time_threshold_rekey_reports_fresh_authentication(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case_index = 389
        base_port = _myudp_delay_loss_base_port(case_index)
        loopback_v4, _loopback_v6 = _loopback_hosts_for_case(case_index)
        server_overlay_port = base_port
        proxy_listen_port = base_port + 1
        proxy_forward_port = base_port + 2
        client_probe_port = base_port + 10
        server_probe_port = base_port + 11
        server_target_port = base_port + 12
        client_target_port = base_port + 13
        server_admin, client_admin = alloc_admin_ports(case_index, base=SECURE_LINK_ADMIN_BASE)
        missing_cfg = str(tmp_path / 'myudp_secure_link_recovery_elapsed_timer_missing.cfg')
        py = sys.executable

        bounce_server = BounceBackServer(
            name='myudp_secure_link_recovery_server_bounce',
            proto='udp',
            bind_host=loopback_v4,
            port=server_target_port,
            log_path=tmp_path / 'myudp_secure_link_recovery_server_bounce.log',
        )
        bounce_client = BounceBackServer(
            name='myudp_secure_link_recovery_client_bounce',
            proto='udp',
            bind_host=loopback_v4,
            port=client_target_port,
            log_path=tmp_path / 'myudp_secure_link_recovery_client_bounce.log',
        )

        def build_proxy() -> UdpDelayLossProxy:
            return UdpDelayLossProxy(
                name='myudp_secure_link_recovery_elapsed_timer',
                listen_host=loopback_v4,
                listen_port=proxy_listen_port,
                upstream_host=loopback_v4,
                upstream_port=server_overlay_port,
                forward_bind_host=loopback_v4,
                forward_bind_port=proxy_forward_port,
                delay_ms=300,
                log_path=tmp_path / 'myudp_secure_link_recovery_proxy.log',
            )

        server_cmd = [
            py, str(BRIDGE),
            '--overlay-transport', 'myudp',
            '--udp-bind', loopback_v4, '--udp-own-port', str(server_overlay_port),
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', str(tmp_path / 'myudp_secure_link_recovery_server.txt'),
            '--config', missing_cfg, '--admin-web-port', '0',
        ] + admin_args(server_admin) + [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
        ]
        client_cmd = [
            py, str(BRIDGE),
            '--overlay-transport', 'myudp',
            '--udp-peer', loopback_v4, '--udp-peer-port', str(proxy_listen_port),
            '--udp-bind', loopback_v4, '--udp-own-port', '0',
            '--own-servers', f'udp,{client_probe_port},{loopback_v4},udp,{loopback_v4},{server_target_port}',
            '--remote-servers', f'udp,{server_probe_port},{loopback_v4},udp,{loopback_v4},{client_target_port}',
            '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
            '--log-file', str(tmp_path / 'myudp_secure_link_recovery_client.txt'),
            '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
        ] + admin_args(client_admin) + [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-seconds', '10.0',
        ]

        server_proc: Optional[Proc] = None
        client_proc: Optional[Proc] = None
        proxy: Optional[UdpDelayLossProxy] = None
        try:
            bounce_server.start()
            bounce_client.start()
            proxy = build_proxy()
            proxy.start()

            server_proc = start_proc('myudp_secure_link_recovery_server', server_cmd, tmp_path, admin_port=server_admin)
            client_proc = start_proc('myudp_secure_link_recovery_client', client_cmd, tmp_path, admin_port=client_admin)
            wait_admin_up(server_admin, timeout=10.0)
            wait_admin_up(client_admin, timeout=10.0)

            server_proc, client_proc = wait_both_connected(server_proc, client_proc, tmp_path, timeout=30.0)
            wait_peer_endpoint_visible(server_admin, timeout=12.0, label='server', transport='myudp')
            wait_peer_endpoint_visible(client_proc.admin_port or 0, timeout=12.0, label='client', transport='myudp')

            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            first_secure = dict((first_active_secure_link_row(first_doc, transport='myudp').get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial myudp secure-link session id from peers doc: {first_doc!r}')
            if first_secure.get('rekey_due_unix_ts') is None:
                raise RuntimeError(
                    f'Client myudp secure-link row did not publish a time-based rekey deadline after authentication: '
                    f'{first_secure!r}'
                )
            got = _wait_udp_probe_result(loopback_v4, client_probe_port, b'\x01myudp-recovery-prime', timeout=12.0)
            if got != response_payload(b'\x01myudp-recovery-prime'):
                raise RuntimeError(f'Unexpected pre-outage myudp probe reply: {got!r}')

            rekey_doc = wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=18.0,
                label='client',
                transport='myudp',
            )
            rekey_secure = dict((first_active_secure_link_row(rekey_doc, transport='myudp').get('secure_link') or {}))
            pre_recovery_session_id = int(rekey_secure.get('session_id') or 0)
            if pre_recovery_session_id <= 0:
                raise RuntimeError(f'Could not determine post-rekey myudp secure-link session id from peers doc: {rekey_doc!r}')
            assert pre_recovery_session_id != first_session_id
            assert rekey_secure.get('last_event') == 'rekey_completed'
            assert rekey_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(rekey_secure.get('rekeys_completed_total') or 0) >= 1

            proxy.stop()
            proxy = None
            wait_status_not_connected(client_proc.admin_port or 0, timeout=30.0, label='client')
            wait_status_not_connected(server_admin, timeout=30.0, label='server')

            rebuilt_proxy = build_proxy()
            rebuilt_proxy.start()
            proxy = rebuilt_proxy

            server_proc, client_proc = wait_both_connected(server_proc, client_proc, tmp_path, timeout=30.0)
            recovered_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=20.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            recovered_secure = dict((first_active_secure_link_row(recovered_doc, transport='myudp').get('secure_link') or {}))
            recovered_session_id = int(recovered_secure.get('session_id') or 0)
            if recovered_session_id <= 0:
                raise RuntimeError(f'Could not determine recovered myudp secure-link session id from peers doc: {recovered_doc!r}')
            assert recovered_session_id != pre_recovery_session_id
            assert recovered_secure.get('last_event') == 'authenticated'
            assert not str(recovered_secure.get('last_rekey_trigger') or '')
            assert int(recovered_secure.get('rekeys_completed_total') or 0) == 0

            got = _wait_udp_probe_result(loopback_v4, client_probe_port, b'\x01myudp-recovery-after', timeout=12.0)
            if got != response_payload(b'\x01myudp-recovery-after'):
                raise RuntimeError(f'Unexpected recovered myudp probe reply: {got!r}')
        finally:
            if proxy is not None:
                proxy.stop()
            bounce_client.stop()
            bounce_server.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_secure_link_psk_client_restart_after_prior_time_threshold_rekey_drops_stale_pre_restart_row(
    tmp_path: Path,
) -> None:
    with secure_link_test_lock():
        case = CASES['case01_udp_over_own_udp_ipv4']
        bounce = None
        server_proc = client_proc = None
        server_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        client_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-seconds', '3.0',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=390,
                secure_slot=22,
                server_extra_args=server_args,
                client_extra_args=client_args,
                client_restart_if_disconnected=30,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='myudp',
                authenticated=True,
            )
            first_secure = dict((first_active_secure_link_row(first_doc, transport='myudp').get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial myudp secure-link session id from peers doc: {first_doc!r}')
            wait_probe(case, payload=b'\x01myudp-restart-prime', timeout=12.0)
            rekey_doc = wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=18.0,
                label='client',
                transport='myudp',
            )
            rekey_secure = dict((first_active_secure_link_row(rekey_doc, transport='myudp').get('secure_link') or {}))
            pre_restart_session_id = int(rekey_secure.get('session_id') or 0)
            if pre_restart_session_id <= 0:
                raise RuntimeError(f'Could not determine pre-restart myudp secure-link session id from peers doc: {rekey_doc!r}')
            assert pre_restart_session_id != first_session_id
            assert rekey_secure.get('last_event') == 'rekey_completed'
            assert rekey_secure.get('last_rekey_trigger') == 'time_threshold'
            assert int(rekey_secure.get('rekeys_completed_total') or 0) >= 1

            survivor_proc = server_proc
            restarted_proc = client_proc
            survivor_admin = survivor_proc.admin_port or 0

            stop_proc(restarted_proc)
            client_proc = None
            time.sleep(1.0)

            restarted_proc = start_proc(
                restarted_proc.name,
                list(restarted_proc.cmd or []),
                tmp_path,
                env_extra=restarted_proc.env_extra,
                admin_port=restarted_proc.admin_port,
            )
            wait_admin_up(restarted_proc.admin_port or 0, timeout=10.0)
            client_proc = wait_status_connected_proc(restarted_proc, tmp_path, timeout=20.0, label='client')

            wait_probe(case, payload=b'\x01myudp-restart-recover', timeout=20.0)

            recovered_doc = wait_peer_secure_link_session_change(
                survivor_admin,
                previous_session_id=pre_restart_session_id,
                timeout=20.0,
                label='server',
                transport='myudp',
            )
            active_rows = [
                row
                for row in list(recovered_doc.get('peers') or [])
                if str(row.get('transport', '')).strip().lower() == 'myudp'
                and str(row.get('state', '')).strip().lower() != 'listening'
            ]
            stale_rows = [
                row
                for row in active_rows
                if int(((row.get('secure_link') or {}).get('session_id') or 0)) == pre_restart_session_id
            ]
            assert not stale_rows, recovered_doc
            recovered_rows = [
                row
                for row in active_rows
                if int(((row.get('secure_link') or {}).get('session_id') or 0)) > 0
            ]
            if not recovered_rows:
                raise RuntimeError(f'Could not determine recovered myudp secure-link row from peers doc: {recovered_doc!r}')
            recovered_secure = dict((recovered_rows[0].get('secure_link') or {}))
            assert recovered_secure.get('last_event') == 'authenticated'
            assert not str(recovered_secure.get('last_rekey_trigger') or '')
            assert int(recovered_secure.get('authenticated_sessions_total') or 0) == 1
            assert int(recovered_secure.get('rekeys_completed_total') or 0) == 0

            wait_probe(case, payload=b'\x01myudp-restart-after', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_replay_after_reconnect_is_rejected(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=288,
                secure_slot=13,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
                client_restart_if_disconnected=30,
                use_failure_injection_entrypoint=True,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            client_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            old_session_id = int(((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}).get('session_id') or 0))
            wait_probe(case, payload=b'\x01replay-reconnect-prime', timeout=12.0)

            old_client = client_proc
            stop_proc(client_proc)
            client_proc = None
            wait_status_not_connected(server_proc.admin_port or 0, timeout=20.0, label='server')

            client_proc = start_proc(
                old_client.name,
                list(old_client.cmd or []),
                tmp_path,
                env_extra=old_client.env_extra,
                admin_port=old_client.admin_port,
            )
            wait_admin_up(client_proc.admin_port or 0, timeout=10.0)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01replay-reconnect-new-prime', timeout=12.0)
            server_doc = wait_peer_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=20.0,
                label='server',
                transport='tcp',
                authenticated=True,
            )
            new_session_id = int(((first_active_secure_link_row(server_doc, transport='tcp').get('secure_link') or {}).get('session_id') or 0))
            assert new_session_id != old_session_id

            code, body = request_json(
                f'http://127.0.0.1:{server_proc.admin_port}/api/secure-link/debug',
                method='POST',
                payload={'action': 'replay_recent', 'session_id': old_session_id},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            wait_status_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='failed',
                timeout=12.0,
                label='server',
                authenticated=False,
                failure_code=4,
                failure_reason='decode',
            )
            expect_probe_failure(case, payload=b'\x01replay-reconnect-after', timeout=4.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_replay_after_rekey_is_rejected(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--secure-link-rekey-after-frames', '1',
        ]
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=289,
                secure_slot=14,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
                use_failure_injection_entrypoint=True,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            client_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            old_session_id = int(((first_active_secure_link_row(client_doc, transport='tcp').get('secure_link') or {}).get('session_id') or 0))
            wait_probe(case, payload=b'\x01replay-rekey-prime', timeout=12.0)
            wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=old_session_id,
                timeout=12.0,
                label='client',
                transport='tcp',
            )
            wait_probe(case, payload=b'\x01replay-rekey-after', timeout=12.0)

            code, body = request_json(
                f'http://127.0.0.1:{server_proc.admin_port}/api/secure-link/debug',
                method='POST',
                payload={'action': 'replay_recent', 'session_id': old_session_id},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            wait_status_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='failed',
                timeout=12.0,
                label='server',
                authenticated=False,
                failure_code=4,
                failure_reason='decode',
            )
            expect_probe_failure(case, payload=b'\x01replay-rekey-final', timeout=4.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_malformed_frame_fails_closed_subprocess(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=290,
                secure_slot=15,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
                use_failure_injection_entrypoint=True,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01malformed-prime', timeout=12.0)
            code, body = request_json(
                f'http://127.0.0.1:{server_proc.admin_port}/api/secure-link/debug',
                method='POST',
                payload={'action': 'inject_raw', 'payload_b64': base64.b64encode(b'\x01\x02\x03').decode('ascii')},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True
            wait_status_secure_link_state(
                server_proc.admin_port or 0,
                expected_state='failed',
                timeout=12.0,
                label='server',
                authenticated=False,
                failure_code=4,
                failure_reason='decode',
            )
            expect_probe_failure(case, payload=b'\x01malformed-after', timeout=4.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_authenticated_failure_recovers_with_reconnect(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case06_overlay_tcp_ipv4']
        bounce = None
        server_proc = client_proc = None
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        client_secure_args = secure_args + ['--overlay-reconnect-retry-delay-ms', '100']
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=291,
                secure_slot=16,
                server_extra_args=secure_args,
                client_extra_args=client_secure_args,
                client_restart_if_disconnected=30,
                use_failure_injection_entrypoint=True,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            first_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='authenticated',
                timeout=12.0,
                label='client',
                transport='tcp',
                authenticated=True,
            )
            first_secure = dict((first_active_secure_link_row(first_doc, transport='tcp').get('secure_link') or {}))
            first_session_id = int(first_secure.get('session_id') or 0)
            if first_session_id <= 0:
                raise RuntimeError(f'Could not determine initial secure-link session id from peers doc: {first_doc!r}')
            wait_probe(case, payload=b'\x01recovery-e2e-prime', timeout=12.0)

            code, body = request_json(
                f'http://127.0.0.1:{client_proc.admin_port}/api/secure-link/debug',
                method='POST',
                payload={'action': 'inject_raw', 'payload_b64': base64.b64encode(b'\x01\x02\x03').decode('ascii')},
                timeout=2.0,
            )
            assert code == 200
            assert body.get('ok') is True

            failed_doc = wait_peer_secure_link_state(
                client_proc.admin_port or 0,
                expected_state='failed',
                timeout=8.0,
                label='client',
                transport='tcp',
                authenticated=False,
                failure_code=4,
                failure_reason='decode',
            )
            failed_secure = dict((first_active_secure_link_row(failed_doc, transport='tcp').get('secure_link') or {}))
            last_event = str(failed_secure.get('last_event') or '')
            assert last_event == 'security_failed'
            assert bool(failed_secure.get('recovery_enabled')) is False

            recovered_doc = wait_peer_secure_link_session_change(
                client_proc.admin_port or 0,
                previous_session_id=first_session_id,
                timeout=45.0,
                label='client',
                transport='tcp',
                expected_state='authenticated',
                authenticated=True,
                failure_free=True,
            )
            recovered_secure = dict((first_active_secure_link_row(recovered_doc, transport='tcp').get('secure_link') or {}))
            assert str(recovered_secure.get('state') or '').strip().lower() == 'authenticated'
            assert bool(recovered_secure.get('authenticated')) is True
            assert not recovered_secure.get('failure_code'), recovered_secure
            assert int(recovered_secure.get('session_id') or 0) != first_session_id
            wait_probe(case, payload=b'\x01recovery-e2e-after', timeout=12.0)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ("case_name", "case_index", "secure_slot"),
    [
        ('case01_udp_over_own_udp_ipv4', 278, 3),
        ('case08_overlay_ws_ipv4', 279, 4),
        ('case10_overlay_quic_ipv4', 280, 5),
    ],
)
def test_overlay_e2e_secure_link_psk_happy_path_other_transports(
    case_name: str,
    case_index: int,
    secure_slot: int,
    tmp_path: Path,
) -> None:
    with secure_link_test_lock():
        case = CASES[case_name]
        bounce = None
        server_proc = client_proc = None
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=case_index,
                secure_slot=secure_slot,
                server_extra_args=['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret'],
                client_extra_args=['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret'],
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_static_http_root_repeated_requests_with_secure_link_ws_peer(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case08_overlay_ws_ipv4']
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        bounce = None
        server_proc = client_proc = None
        ws_listener_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), _secure_link_loopback_key(9))
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=284,
                secure_slot=9,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01ws-static-http-before', timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='ws', authenticated=True)

            ws_http_url = f'http://{ws_listener_host}:{_listener_overlay_port(case, "ws")}/'
            body = assert_static_http_root_serves_repeatedly(ws_http_url, attempts=8, timeout=2.0)
            assert b'Hello! Welcome!' in body

            wait_probe(case, payload=b'\x01ws-static-http-after', timeout=12.0)
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_static_http_root_keepalive_same_connection_with_secure_link_ws_peer(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case08_overlay_ws_ipv4']
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        bounce = None
        server_proc = client_proc = None
        ws_listener_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), _secure_link_loopback_key(10))
        try:
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=286,
                secure_slot=10,
                server_extra_args=secure_args,
                client_extra_args=secure_args,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01ws-static-http-keepalive-before', timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)

            responses = fetch_http_keepalive_sequence(
                ws_listener_host,
                _listener_overlay_port(case, 'ws'),
                attempts=2,
                timeout=2.0,
            )
            assert len(responses) == 2
            for code, headers, body in responses:
                assert code == 200
                assert headers.get('content-type', '').startswith('text/html')
                assert b'Hello! Welcome!' in body

            wait_probe(case, payload=b'\x01ws-static-http-keepalive-after', timeout=12.0)
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_static_http_root_repeated_requests_with_secure_link_ws_peer_on_mixed_listener(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = materialize_secure_link_case_ports(CASES['case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp'], 10)
        loopback_v4, _loopback_v6 = _loopback_hosts_for_case(_secure_link_loopback_key(10))
        ws_listener_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), _secure_link_loopback_key(10))
        secure_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--log-secure-link', 'DEBUG',
        ]
        bounce = None
        server_proc = client_proc = None
        server_admin = client_admin = None
        try:
            bounce = BounceBackServer(
                name=f'{case.name}_ws_http_probe_bounce',
                proto=case.bounce_proto,
                bind_host=case.bounce_bind,
                port=case.bounce_port,
                log_path=tmp_path / f'{case.name}_ws_http_probe_bounce.log',
            )
            bounce.start()
            server_admin, client_admin = alloc_admin_ports(288, base=SECURE_LINK_ADMIN_BASE)
            missing_cfg = str(tmp_path / f'{case.name}_missing.cfg')

            server_cmd = bridge_entrypoint() + materialize_args(case.bridge_server_args, tmp_path, case.name, 'bridge_server')
            server_cmd += ['--config', missing_cfg, '--admin-web-port', '0']
            server_cmd += secure_args
            server_cmd += admin_args(server_admin)

            ws_client_cmd = bridge_entrypoint() + [
                '--overlay-transport', 'ws',
                '--ws-peer', ws_listener_host, '--ws-peer-port', str(_listener_overlay_port(case, 'ws')),
                '--ws-bind', loopback_v4, '--ws-own-port', '0',
                '--own-servers', f'tcp,{case.probe_port},{loopback_v4},tcp,{case.bounce_bind},{case.bounce_port}',
                '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
                '--log-file', str(tmp_path / f'{case.name}_bridge_client_ws_http_probe.txt'),
                '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
            ]
            ws_client_cmd += secure_args
            ws_client_cmd += admin_args(client_admin)

            server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, tmp_path, env_extra=case.server_env, admin_port=server_admin)
            time.sleep(0.5)
            assert_running(server_proc)
            wait_admin_up(server_admin, timeout=10.0)
            wait_tcp_listen(ws_listener_host, _listener_overlay_port(case, 'ws'), timeout=10.0)

            client_proc = start_proc(f'{case.name}_bridge_client_ws_http_probe', ws_client_cmd, tmp_path, env_extra=case.client_env, admin_port=client_admin)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_probe(case, payload=b'\x01ws-mixed-static-http-before', timeout=12.0)
            wait_status_connected(server_admin, timeout=20.0, label='server')
            wait_status_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_peer_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', transport='ws', authenticated=True)
            wait_peer_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', transport='ws', authenticated=True)

            ws_http_url = f'http://{ws_listener_host}:{_listener_overlay_port(case, "ws")}/'
            body = assert_static_http_root_serves_repeatedly(ws_http_url, attempts=8, timeout=2.0)
            assert b'Hello! Welcome!' in body

            wait_probe(case, payload=b'\x01ws-mixed-static-http-after', timeout=12.0)
            wait_status_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_static_http_root_repeated_requests_with_secure_link_myudp_peer_on_mixed_listener(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = materialize_secure_link_case_ports(CASES['case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp'], 10)
        loopback_v4, _loopback_v6 = _loopback_hosts_for_case(_secure_link_loopback_key(10))
        ws_listener_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), _secure_link_loopback_key(10))
        secure_args = [
            '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
            '--log-secure-link', 'DEBUG',
        ]
        bounce = BounceBackServer(
            name=f'{case.name}_myudp_http_probe_bounce',
            proto='udp',
            bind_host=loopback_v4,
            port=case.bounce_port + 20,
            log_path=tmp_path / f'{case.name}_myudp_http_probe_bounce.log',
        )
        server_proc = client_proc = None
        server_admin = client_admin = None
        try:
            bounce.start()
            server_admin, client_admin = alloc_admin_ports(285, base=SECURE_LINK_ADMIN_BASE)
            missing_cfg = str(tmp_path / f'{case.name}_missing.cfg')
            server_cmd = bridge_entrypoint() + materialize_args(case.bridge_server_args, tmp_path, case.name, 'bridge_server')
            server_cmd += ['--config', missing_cfg, '--admin-web-port', '0']
            server_cmd += secure_args
            server_cmd += admin_args(server_admin)

            myudp_service_port = case.bounce_port + 30
            myudp_client_cmd = bridge_entrypoint() + [
                '--overlay-transport', 'myudp',
                '--udp-peer', loopback_v4, '--udp-peer-port', str(_listener_overlay_port(case, 'myudp')),
                '--udp-bind', loopback_v4, '--udp-own-port', '0',
                '--own-servers', f'udp,{myudp_service_port},{loopback_v4},udp,{loopback_v4},{case.bounce_port + 20}',
                '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
                '--log-file', str(tmp_path / f'{case.name}_bridge_client_myudp_http_probe.txt'),
                '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
            ]
            myudp_client_cmd += secure_args
            myudp_client_cmd += admin_args(client_admin)

            server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, tmp_path, env_extra=case.server_env, admin_port=server_admin)
            time.sleep(0.5)
            assert_running(server_proc)
            wait_admin_up(server_admin, timeout=10.0)
            wait_tcp_listen(ws_listener_host, _listener_overlay_port(case, 'ws'), timeout=10.0)

            client_proc = start_proc(f'{case.name}_bridge_client_myudp_http_probe', myudp_client_cmd, tmp_path, env_extra=case.client_env, admin_port=client_admin)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_status_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_peers_count(server_admin, minimum_count=1, timeout=12.0, label='server')

            myudp_probe_case = replace(
                case,
                probe_proto='udp',
                probe_host=loopback_v4,
                probe_port=myudp_service_port,
                probe_bind=loopback_v4,
                expected=response_payload(b'\x01myudp-static-http-before'),
            )
            wait_probe(myudp_probe_case, payload=b'\x01myudp-static-http-before', timeout=12.0)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=1, timeout=12.0, label='server')
            wait_peer_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', transport='myudp', authenticated=True)
            wait_peer_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', transport='myudp', authenticated=True)

            ws_http_url = f'http://{ws_listener_host}:{_listener_overlay_port(case, "ws")}/'
            body = assert_static_http_root_serves_repeatedly(ws_http_url, attempts=8, timeout=2.0)
            assert b'Hello! Welcome!' in body

            myudp_probe_case = replace(myudp_probe_case, expected=response_payload(b'\x01myudp-static-http-after'))
            wait_probe(myudp_probe_case, payload=b'\x01myudp-static-http-after', timeout=12.0)
            wait_status_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=1, timeout=12.0, label='server')
        finally:
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)
            bounce.stop()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_static_http_root_keepalive_same_connection_with_secure_link_myudp_peer_on_mixed_listener(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = materialize_secure_link_case_ports(CASES['case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp'], 10)
        loopback_v4, _loopback_v6 = _loopback_hosts_for_case(_secure_link_loopback_key(10))
        ws_listener_host = _connect_host_for_bind(_listener_overlay_bind_host(case, 'ws'), _secure_link_loopback_key(10))
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        bounce = BounceBackServer(
            name=f'{case.name}_myudp_http_keepalive_probe_bounce',
            proto='udp',
            bind_host=loopback_v4,
            port=case.bounce_port + 20,
            log_path=tmp_path / f'{case.name}_myudp_http_keepalive_probe_bounce.log',
        )
        server_proc = client_proc = None
        server_admin = client_admin = None
        try:
            bounce.start()
            server_admin, client_admin = alloc_admin_ports(287, base=SECURE_LINK_ADMIN_BASE)
            missing_cfg = str(tmp_path / f'{case.name}_missing.cfg')
            server_cmd = bridge_entrypoint() + materialize_args(case.bridge_server_args, tmp_path, case.name, 'bridge_server')
            server_cmd += ['--config', missing_cfg, '--admin-web-port', '0']
            server_cmd += secure_args
            server_cmd += admin_args(server_admin)

            myudp_service_port = case.bounce_port + 30
            myudp_client_cmd = bridge_entrypoint() + [
                '--overlay-transport', 'myudp',
                '--udp-peer', loopback_v4, '--udp-peer-port', str(_listener_overlay_port(case, 'myudp')),
                '--udp-bind', loopback_v4, '--udp-own-port', '0',
                '--own-servers', f'udp,{myudp_service_port},{loopback_v4},udp,{loopback_v4},{case.bounce_port + 20}',
                '--log', 'INFO', '--log-channel-mux', 'DEBUG', '--log-udp-session', 'DEBUG',
                '--log-file', str(tmp_path / f'{case.name}_bridge_client_myudp_http_keepalive_probe.txt'),
                '--config', missing_cfg, '--admin-web-port', '0', '--client-restart-if-disconnected', '5',
            ]
            myudp_client_cmd += secure_args
            myudp_client_cmd += admin_args(client_admin)

            server_proc = start_proc(f'{case.name}_bridge_server', server_cmd, tmp_path, env_extra=case.server_env, admin_port=server_admin)
            time.sleep(0.5)
            assert_running(server_proc)
            wait_admin_up(server_admin, timeout=10.0)
            wait_tcp_listen(ws_listener_host, _listener_overlay_port(case, 'ws'), timeout=10.0)

            client_proc = start_proc(f'{case.name}_bridge_client_myudp_http_keepalive_probe', myudp_client_cmd, tmp_path, env_extra=case.client_env, admin_port=client_admin)
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            wait_status_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_peers_count(server_admin, minimum_count=1, timeout=12.0, label='server')

            myudp_probe_case = replace(
                case,
                probe_proto='udp',
                probe_host=loopback_v4,
                probe_port=myudp_service_port,
                probe_bind=loopback_v4,
                expected=response_payload(b'\x01myudp-static-http-keepalive-before'),
            )
            wait_probe(myudp_probe_case, payload=b'\x01myudp-static-http-keepalive-before', timeout=12.0)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=1, timeout=12.0, label='server')
            wait_peer_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', transport='myudp', authenticated=True)
            wait_peer_secure_link_state(server_admin, expected_state='authenticated', timeout=12.0, label='server', transport='myudp', authenticated=True)

            responses = fetch_http_keepalive_sequence(
                ws_listener_host,
                _listener_overlay_port(case, 'ws'),
                attempts=2,
                timeout=2.0,
            )
            assert len(responses) == 2
            for code, headers, body in responses:
                assert code == 200
                assert headers.get('content-type', '').startswith('text/html')
                assert b'Hello! Welcome!' in body

            myudp_probe_case = replace(myudp_probe_case, expected=response_payload(b'\x01myudp-static-http-keepalive-after'))
            wait_probe(myudp_probe_case, payload=b'\x01myudp-static-http-keepalive-after', timeout=12.0)
            wait_status_secure_link_state(client_admin, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_authenticated_peers(server_admin, minimum_count=1, timeout=12.0, label='server')
        finally:
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)
            bounce.stop()


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_tcp_secure_link_psk_listener_two_clients_concurrent_udp_tcp(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = materialize_secure_link_case_ports(CASES['case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp'], 2)
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        run_case_tcp_two_clients_concurrent_udp_tcp(
            case,
            tmp_path,
            case_index=277,
            secure_slot=2,
            server_extra_args=secure_args,
            client1_extra_args=secure_args,
            client2_extra_args=secure_args,
        )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_secure_link_psk_listener_two_clients(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case12_overlay_ws_ipv4_listener_two_clients']
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        run_case_two_peer_clients_listener(
            case,
            tmp_path,
            case_index=281,
            secure_slot=6,
            server_extra_args=secure_args,
            client1_extra_args=secure_args,
            client2_extra_args=secure_args,
        )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_ws_secure_link_psk_listener_two_clients_peer_traffic_stats_are_scoped(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = CASES['case12_overlay_ws_ipv4_listener_two_clients']
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        run_case_two_peer_clients_listener(
            case,
            tmp_path,
            case_index=282,
            secure_slot=7,
            server_extra_args=secure_args,
            client1_extra_args=secure_args,
            client2_extra_args=secure_args,
            verify_listener_peer_traffic_split=True,
        )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_myudp_secure_link_psk_listener_two_clients_concurrent_udp_tcp(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = materialize_secure_link_case_ports(CASES['case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp'], 20)
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        run_case_myudp_two_clients_concurrent_udp_tcp(
            case,
            tmp_path,
            case_index=282,
            secure_slot=20,
            server_extra_args=secure_args,
            client1_extra_args=secure_args,
            client2_extra_args=secure_args,
        )


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_listener_myudp_two_clients_server_restart_reoffers_remote_tcp(tmp_path: Path) -> None:
    run_case_myudp_listener_two_clients_server_restart_reoffers_remote_tcp(
        CASES['case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp'],
        tmp_path,
        case_index=283,
    )


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    'runtime_mode',
    [
        pytest.param('python-python', id='python-python'),
        pytest.param('python-server-linux-native-client', id='linux-swift-client'),
        pytest.param('swift-server-python-client', id='swift-server-python-client'),
        pytest.param('python-server-swift-client', id='python-server-swift-client'),
    ],
)
def test_overlay_e2e_myudp_secure_link_psk_compress_concurrent_tcp(tmp_path: Path, runtime_mode: str) -> None:
    """TCP channels survive compressed myUDP rekeys under concurrency.

    The field regression presents as ``DATA`` arriving at a peer before the
    channel ``OPEN`` (and consequently a ``SERVICE_REJECT NOT_OPEN``).  This
    covers Python, Linux Swift, and macOS Swift clients against a Python
    listener while retaining the compression and multi-channel pressure of
    the deployed overlay.
    """
    if runtime_mode == 'python-server-linux-native-client':
        if not sys.platform.startswith('linux'):
            pytest.skip('Linux Swift process E2E coverage requires Linux')
        if not shutil.which('swift'):
            pytest.skip('Linux Swift process E2E coverage requires swift on PATH')
    elif runtime_mode != 'python-python':
        _require_macos_swift_host_runner()
    with secure_link_test_lock():
        case = replace(
            CASES['case04_tcp_over_own_udp_clients_ipv4'],
            name='case04_tcp_over_own_udp_clients_ipv4_secure_link_compress_concurrent_mixed',
        )
        bounce = None
        server_proc = client_proc = None
        try:
            shared_secure_args = [
                '--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret',
                '--compress-layer',
                '--compress-layer-algo', 'zlib',
                '--compress-layer-level', '3',
                '--compress-layer-min-bytes', '64',
                '--compress-layer-types', 'data,data_frag',
            ]
            if runtime_mode in {'python-python', 'python-server-linux-native-client'}:
                # Keep every TCP-open/data exchange close to an authenticated
                # epoch transition.  The deployed pair rekeys continuously
                # while TUN traffic is active; a small frame threshold makes
                # the ordering condition reproducible in a bounded E2E run.
                shared_secure_args += ['--secure-link-rekey-after-frames', '12']
            case, bounce, server_proc, client_proc = _start_case_with_secure_link_args(
                case,
                tmp_path,
                case_index=989,
                secure_slot=21,
                server_extra_args=shared_secure_args,
                client_extra_args=shared_secure_args,
                runtime_mode=runtime_mode,
            )
            client_proc = wait_status_connected_proc(client_proc, tmp_path, timeout=20.0, label='client')
            warmup_payload = b'\x21warmup' * 64
            wait_probe(case, payload=warmup_payload, expected=response_payload(warmup_payload), timeout=12.0)
            wait_status_connected(server_proc.admin_port or 0, timeout=20.0, label='server')
            wait_status_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', authenticated=True)
            wait_status_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', authenticated=True)
            wait_peer_secure_link_state(client_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='client', transport='myudp', authenticated=True)
            wait_peer_secure_link_state(server_proc.admin_port or 0, expected_state='authenticated', timeout=12.0, label='server', transport='myudp', authenticated=True)

            payloads = [
                b'\x21alpha' * 16,
                b'\x21bravo' * 32,
                b'\x21charlie' * 64,
                b'\x21delta' * 96,
                b'\x21echo' * 128,
            ]
            wait_tcp_listen(case.probe_host, case.probe_port, timeout=8.0)

            start_evt = threading.Event()
            release_close_evt = threading.Event()
            ready_for_poll_evt = threading.Event()
            ready_lock = threading.Lock()
            ready_count = 0
            results: list[Optional[bytes]] = [None] * len(payloads)
            errors: list[tuple[int, Exception]] = []

            def _before_close() -> None:
                nonlocal ready_count
                with ready_lock:
                    ready_count += 1
                    if ready_count == len(payloads):
                        ready_for_poll_evt.set()
                if not release_close_evt.wait(timeout=8.0):
                    raise TimeoutError('Timed out waiting to release TCP channel close')

            def _worker(i: int, payload: bytes) -> None:
                try:
                    start_evt.wait(timeout=5.0)
                    results[i] = probe_tcp(
                        case.probe_host,
                        case.probe_port,
                        case.probe_bind,
                        payload,
                        timeout=4.0,
                        before_close=_before_close,
                    )
                except Exception as e:
                    errors.append((i, e))

            threads = [threading.Thread(target=_worker, args=(idx, payload), daemon=True) for idx, payload in enumerate(payloads)]
            for thread in threads:
                thread.start()
            start_evt.set()

            try:
                if not ready_for_poll_evt.wait(timeout=8.0):
                    raise RuntimeError('Timed out waiting for concurrent TCP channels before /api/connections polling')
                wait_connected_tcp_rows_across_admins(
                    {
                        'server': server_proc.admin_port or 0,
                        'client': client_proc.admin_port or 0,
                    },
                    len(payloads),
                    timeout=8.0,
                    label='mixed myudp concurrent TCP hold',
                )
            finally:
                release_close_evt.set()

            for thread in threads:
                thread.join(timeout=8.0)
            if errors:
                raise RuntimeError(f'Concurrent TCP probes failed: {errors!r}')

            for idx, payload in enumerate(payloads):
                expected = response_payload(payload)
                if results[idx] != expected:
                    raise RuntimeError(f'Concurrent TCP channel {idx} mismatch: got={results[idx]!r} expected={expected!r}')

            if runtime_mode == 'python-python':
                # The field report is a loaded peer eventually recovering at
                # the lower transport but leaving service traffic stranded.
                # Prove both sides observed a fresh authenticated epoch, then
                # open a new TCP channel after that recovery point.  Keep the
                # peer snapshot in an assertion so a future failure retains
                # the myUDP retransmit/buffer and delivery-fence backlog
                # diagnostics that distinguish a lower-level collapse from a
                # ChannelMux OPEN/DATA ordering fault.
                recovered_peers = wait_peer_secure_link_rekeys_completed(
                    client_proc.admin_port or 0,
                    minimum_count=1,
                    timeout=12.0,
                    label='python client under concurrent TCP pressure',
                    transport='myudp',
                    authenticated=True,
                )
                recovered_row = first_active_secure_link_row(recovered_peers, transport='myudp')
                recovered_secure = dict(recovered_row.get('secure_link') or {})
                recovered_myudp = dict(recovered_row.get('myudp') or {})
                assert int(recovered_secure.get('rekeys_completed_total') or 0) >= 1, recovered_row
                assert int(recovered_myudp.get('first_pass') or 0) > 0, recovered_row
                recovery_payload = b'\x21post-rekey-tcp-recovery' * 32
                wait_probe(
                    case,
                    payload=recovery_payload,
                    expected=response_payload(recovery_payload),
                    timeout=12.0,
                )

            wait_peer_compress_layer_stats(
                client_proc.admin_port or 0,
                timeout=12.0,
                label='client',
                transport='myudp',
                enabled=True,
                minimum_applied_total=1,
            )
            wait_peer_compress_layer_stats(
                server_proc.admin_port or 0,
                timeout=12.0,
                label='server',
                transport='myudp',
                enabled=True,
                minimum_applied_total=1,
            )
        finally:
            if bounce is not None:
                bounce.stop()
            if client_proc is not None:
                stop_proc(client_proc)
            if server_proc is not None:
                stop_proc(server_proc)


@pytest.mark.integration
@pytest.mark.slow
def test_overlay_e2e_quic_secure_link_psk_listener_two_clients_concurrent_udp_tcp(tmp_path: Path) -> None:
    with secure_link_test_lock():
        case = materialize_secure_link_case_ports(CASES['case17_overlay_listener_quic_two_clients_concurrent_udp_tcp'], 8)
        secure_args = ['--secure-link', '--secure-link-mode', 'psk', '--secure-link-psk', 'lab-secret']
        run_case_quic_two_clients_concurrent_udp_tcp(
            case,
            tmp_path,
            case_index=283,
            secure_slot=8,
            server_extra_args=secure_args,
            client1_extra_args=secure_args,
            client2_extra_args=secure_args,
        )


def test_overlay_e2e_cli_routing_infers_concurrent_mode_from_case13() -> None:
    args = parse_args(['--cases', 'case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels'])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_cases == ['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    assert selected_mode == 'concurrent-tcp-channels'


def test_overlay_e2e_cli_routing_infers_concurrent_mode_from_case14() -> None:
    args = parse_args(['--cases', 'case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp'])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_cases == ['case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp']
    assert selected_mode == 'concurrent-tcp-channels'


def test_overlay_e2e_cli_routing_infers_concurrent_mode_from_case15() -> None:
    args = parse_args(['--cases', 'case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp'])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_cases == ['case15_overlay_listener_myudp_two_clients_concurrent_udp_tcp']
    assert selected_mode == 'concurrent-tcp-channels'


def test_overlay_e2e_cli_routing_infers_concurrent_mode_from_case16() -> None:
    args = parse_args(['--cases', 'case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp'])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_cases == ['case16_overlay_listener_tcp_two_clients_concurrent_udp_tcp']
    assert selected_mode == 'concurrent-tcp-channels'


def test_overlay_e2e_cli_routing_infers_concurrent_mode_from_case17() -> None:
    args = parse_args(['--cases', 'case17_overlay_listener_quic_two_clients_concurrent_udp_tcp'])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_cases == ['case17_overlay_listener_quic_two_clients_concurrent_udp_tcp']
    assert selected_mode == 'concurrent-tcp-channels'


def test_overlay_e2e_cli_routing_keeps_explicit_mode_override() -> None:
    args = parse_args([
        '--mode',
        'reconnect',
        '--cases',
        'case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels',
    ])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_cases == ['case13_overlay_ws_ipv4_single_peer_concurrent_tcp_channels']
    assert selected_mode == 'reconnect'


def test_overlay_e2e_linux_native_basic_mode_excludes_known_quic_incompatibility() -> None:
    args = parse_args(['--mode', 'basic', '--runtime-mode', 'python-server-linux-native-client'])
    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    assert selected_mode == 'basic'
    assert selected_cases == LINUX_NATIVE_BASIC_CASES
    assert 'case10_overlay_quic_ipv4' not in selected_cases
    assert 'case11_overlay_quic_ipv6' not in selected_cases
    assert 'case10_overlay_quic_ipv4' in BASIC_CASES


def test_overlay_e2e_materialize_case_ports_shifts_overlay_and_service_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('PYTEST_XDIST_WORKER', raising=False)
    monkeypatch.delenv('PYTEST_XDIST_WORKER_COUNT', raising=False)
    ALLOCATED_CASE_PORT_OFFSETS.clear()
    baseline_offset = _case_port_offset(2)
    case = materialize_case_ports(CASES['case01_udp_over_own_udp_ipv4'], case_index=2)
    case_again = materialize_case_ports(CASES['case01_udp_over_own_udp_ipv4'], case_index=2)
    expected_ipv4_host = _loopback_ipv4_host(2)
    offset = case.bounce_port - 26666

    assert offset >= baseline_offset
    assert case_again.bounce_port == case.bounce_port
    assert case_again.probe_port == case.probe_port
    assert ALLOCATED_CASE_PORT_OFFSETS[2] == offset
    assert case.bounce_port == 26666 + offset
    assert case.probe_port == 26667 + offset
    assert case.probe_host == expected_ipv4_host
    assert case.bounce_bind == expected_ipv4_host
    assert _arg_value(case.bridge_server_args, '--udp-own-port', '0') == str(14443 + offset)
    assert _arg_value(case.bridge_client_args, '--udp-peer-port', '0') == str(14443 + offset)
    assert _arg_value(case.bridge_client_args, '--udp-peer', '') == expected_ipv4_host
    own_spec = case.bridge_client_args[case.bridge_client_args.index('--own-servers') + 1]
    assert own_spec == f'udp,{26667 + offset},{expected_ipv4_host},udp,{expected_ipv4_host},{26666 + offset}'


def test_overlay_e2e_normalize_service_specs_cli_args_migrates_legacy_tuples() -> None:
    args = [
        'python',
        str(BRIDGE),
        '--own-servers',
        'udp,26667,127.0.0.1,udp,127.0.0.1,26666',
        '--remote-servers',
        'tcp,43129,0.0.0.0,tcp,127.0.0.1,43128',
        '--log',
        'INFO',
    ]
    normalized = _normalize_service_specs_cli_args(args)

    own_spec = normalized[normalized.index('--own-servers') + 1]
    remote_spec = normalized[normalized.index('--remote-servers') + 1]
    assert own_spec.startswith('{"listen":')
    assert remote_spec.startswith('{"listen":')
    own_obj = json.loads(own_spec)
    remote_obj = json.loads(remote_spec)
    assert own_obj['listen']['protocol'] == 'udp'
    assert own_obj['listen']['port'] == 26667
    assert own_obj['target']['host'] == '127.0.0.1'
    assert remote_obj['listen']['protocol'] == 'tcp'
    assert remote_obj['target']['port'] == 43128


def test_overlay_e2e_normalize_service_specs_cli_args_preserves_structured_json() -> None:
    structured = '{"listen":{"protocol":"udp","bind":"0.0.0.0","port":16667},"target":{"protocol":"udp","host":"127.0.0.1","port":16666}}'
    normalized = _normalize_service_specs_cli_args(['python', str(BRIDGE), '--own-servers', structured])

    own_spec = normalized[normalized.index('--own-servers') + 1]
    own_obj = json.loads(own_spec)
    assert own_obj['listen']['protocol'] == 'udp'
    assert own_obj['listen']['port'] == 16667
    assert own_obj['target']['port'] == 16666


def test_overlay_e2e_normalize_service_specs_cli_args_migrates_legacy_tun_tuples() -> None:
    args = [
        'python',
        str(BRIDGE),
        '--remote-servers',
        'tun,1400,oblt301s,tun,oblt301c,1400',
    ]
    normalized = _normalize_service_specs_cli_args(args)

    remote_spec = normalized[normalized.index('--remote-servers') + 1]
    remote_obj = json.loads(remote_spec)
    assert remote_obj['listen']['protocol'] == 'tun'
    assert remote_obj['listen']['ifname'] == 'oblt301s'
    assert remote_obj['listen']['mtu'] == 1400
    assert remote_obj['target']['protocol'] == 'tun'
    assert remote_obj['target']['ifname'] == 'oblt301c'
    assert remote_obj['target']['mtu'] == 1400


def test_overlay_e2e_alloc_admin_ports_isolates_xdist_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('PYTEST_XDIST_WORKER', 'gw3')
    monkeypatch.setenv('PYTEST_XDIST_WORKER_COUNT', '16')
    server_port, client_port = alloc_admin_ports(4)
    expected_admin_host = _loopback_ipv4_host(4)

    assert server_port != client_port
    assert server_port >= ADMIN_PORT_BASE
    assert client_port >= ADMIN_PORT_BASE
    assert server_port < 65535
    assert client_port < 65535
    assert admin_args(server_port) == ['--admin-web', '--admin-web-bind', expected_admin_host, '--admin-web-port', str(server_port)]


def test_overlay_e2e_get_health_uses_registered_admin_loopback_host(monkeypatch: pytest.MonkeyPatch) -> None:
    port = 61234
    ADMIN_PORT_LOOPBACKS[port] = ("127.88.77.66", "::1")
    seen_urls: list[str] = []

    def _fake_fetch_json(url: str, timeout: float = 1.5):
        seen_urls.append(url)
        return 200, {"ok": True}

    monkeypatch.setattr(sys.modules[__name__], "fetch_json", _fake_fetch_json)

    body = get_health(port)

    assert body == {"ok": True}
    assert seen_urls == [f"http://127.88.77.66:{port}/api/health"]


def test_overlay_e2e_try_get_status_uses_registered_admin_loopback_host(monkeypatch: pytest.MonkeyPatch) -> None:
    port = 61235
    ADMIN_PORT_LOOPBACKS[port] = ("127.88.77.67", "::1")
    seen_urls: list[str] = []

    def _fake_fetch_json(url: str, timeout: float = 1.5):
        seen_urls.append(url)
        return 200, {"ok": True, "state": "CONNECTED"}

    monkeypatch.setattr(sys.modules[__name__], "fetch_json", _fake_fetch_json)

    body = try_get_status(port)

    assert body == {"ok": True, "state": "CONNECTED"}
    assert seen_urls == [f"http://127.88.77.67:{port}/api/status"]


def test_overlay_e2e_status_state_accepts_linux_native_schema() -> None:
    assert status_state({'transport_state': 'connected', 'peer': {'state': 'connected'}}) == 'CONNECTED'


def test_overlay_e2e_status_state_accepts_swift_websocket_runtime_schema() -> None:
    assert status_state({
        'transport_runtime': {
            'kind': 'ws',
            'websocket': {'overlay_connected': True},
        },
    }) == 'CONNECTED'


def test_overlay_e2e_peer_endpoint_text_accepts_linux_native_schema() -> None:
    assert peer_endpoint_text({'active_host': '127.0.0.1', 'port': 14443}) == '127.0.0.1:14443'


def test_overlay_e2e_case_port_offset_stays_in_range_for_many_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('PYTEST_XDIST_WORKER', 'gw15')
    monkeypatch.setenv('PYTEST_XDIST_WORKER_COUNT', '16')

    case = materialize_case_ports(CASES['case14_overlay_listener_ws_and_myudp_two_clients_concurrent_udp_tcp'], case_index=33)

    assert case.bounce_port < 65535
    assert case.probe_port < 65535
    assert int(_arg_value(case.bridge_server_args, '--ws-own-port', '0')) < 65535
    assert int(_arg_value(case.bridge_server_args, '--udp-own-port', '0')) < 65535
    assert case.bounce_port < SERVICE_PORT_CEILING
    assert case.probe_port < SERVICE_PORT_CEILING


def test_overlay_e2e_secure_link_port_slots_stay_above_regular_band() -> None:
    highest = _max_case_static_port(CASES['case08_overlay_ws_ipv4'])
    slots = _secure_link_port_slots_per_worker(highest)

    assert slots >= 7
    case = materialize_secure_link_case_ports(CASES['case08_overlay_ws_ipv4'], 6)
    assert case.bounce_port < 65535
    assert case.probe_port < 65535
    assert case.bounce_port >= CASES['case08_overlay_ws_ipv4'].bounce_port + SECURE_LINK_PORT_OFFSET_BASE


def test_overlay_e2e_linux_native_client_runtime_mode_uses_grouped_user_config(tmp_path: Path) -> None:
    assert _bridge_runtime_sides('python-server-linux-native-client') == ('python', 'linux-native')
    config = _linux_native_runtime_config(
        CASES['case04_tcp_over_own_udp_clients_ipv4'].bridge_client_args + [
            '--config', str(tmp_path / 'missing.cfg'), '--admin-web-port', '0',
        ],
        log_dir=tmp_path,
        case_name='linux_native_config',
        side='bridge_client',
        admin_port=18080,
    )

    assert config['runner'] == {'overlay_transport': 'myudp', 'listener_mode': False}
    assert config['admin_web'] == {
        'admin_web': True,
        'admin_web_bind': '127.0.0.1',
        'admin_web_port': 18080,
    }
    assert config['udp_session'] == {
        'udp_bind': '0.0.0.0',
        'udp_peer': '127.0.0.1',
        'udp_peer_port': 14443,
        'udp_own_port': 0,
    }
    assert config['secure_link'] == {'secure_link_mode': 'off'}
    assert config['tun_execution'] == {'tun_execution_mode': 'inline'}
    assert config['own_servers'] == [{
        'listen': {'protocol': 'tcp', 'bind': '0.0.0.0', 'port': 43129},
        'target': {'protocol': 'tcp', 'host': '127.0.0.1', 'port': 43128},
    }]


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description='Automated end-to-end overlay tests with built-in bounce-back server')
    p.add_argument('--cases', nargs='*', default=None, choices=ALL_CASES)
    p.add_argument(
        '--mode',
        choices=['basic', 'reconnect', 'listener-two-clients', 'concurrent-tcp-channels'],
        default=None,
        help='Execution path: basic smoke, reconnect workflow, two-peer listener workflow, or concurrent TCP channels over one peer',
    )
    p.add_argument('--list-cases', action='store_true')
    p.add_argument('--log-dir', default=None, help='Directory for child-process logs (default: temp dir)')
    p.add_argument('--settle-seconds', type=float, default=None, help='Override per-case settle time')
    p.add_argument('--require-aioquic', action='store_true', help='Fail fast if aioquic is not importable')
    p.add_argument('--reconnect-timeout', type=float, default=30.0, help='Timeout for connected/disconnected state transitions')
    p.add_argument('--runtime-mode', choices=BRIDGE_RUNTIME_MODE_CHOICES, default='python-python')
    return p.parse_args(argv)


def infer_mode_from_cases(selected_cases: List[str]) -> str:
    selected = set(selected_cases)
    if selected and selected.issubset(set(CONCURRENT_TCP_CHANNEL_CASES)):
        return 'concurrent-tcp-channels'
    if selected and selected.issubset(set(LOCALHOST_CASES)):
        return 'reconnect'
    return 'basic'


def resolve_selected_cases_and_mode(args: argparse.Namespace) -> Tuple[List[str], str]:
    if args.mode is not None:
        if args.cases is not None:
            selected_cases = list(args.cases)
        elif args.mode == 'basic' and args.runtime_mode == 'python-server-linux-native-client':
            selected_cases = list(LINUX_NATIVE_BASIC_CASES)
        else:
            selected_cases = list(DEFAULT_CASES[args.mode])
        return selected_cases, args.mode

    if args.cases is None:
        return list(DEFAULT_CASES['basic']), 'basic'

    selected_cases = list(args.cases)
    return selected_cases, infer_mode_from_cases(selected_cases)


def main() -> int:
    logging.basicConfig(
        level=logging.DEBUG,
        format='%(asctime)s %(levelname)s %(name)s: %(message)s'
    )
    args = parse_args()

    if args.list_cases:
        for name in ALL_CASES:
            print(name)
        return 0

    selected_cases, selected_mode = resolve_selected_cases_and_mode(args)

    log_dir = Path(args.log_dir) if args.log_dir else Path(tempfile.mkdtemp(prefix='overlay_e2e_'))
    log_dir.mkdir(parents=True, exist_ok=True)

    log.info(f'Using log dir: {log_dir}')
    log.info(f'ObstacleBridge.py: {BRIDGE}')
    log.info('Bounce-back server: built into this harness')
    log.info(f'Mode: {selected_mode}')
    log.info(f'Runtime mode: {args.runtime_mode}')

    if args.require_aioquic:
        try:
            __import__('aioquic')
        except Exception as e:
            log.info(f'aioquic import check failed: {e}')
            return 2

    failures = []
    for idx, name in enumerate(selected_cases):
        case = CASES[name]
        log.info(f'=== RUN {case.name} ===')
        try:
            if selected_mode == 'basic':
                run_case(case, log_dir, idx, settle_s=args.settle_seconds, runtime_mode=args.runtime_mode)
            elif selected_mode == 'listener-two-clients':
                if args.runtime_mode != 'python-python':
                    raise RuntimeError('Mixed runtime mode is currently supported only for basic workflow cases')
                run_case_two_peer_clients_listener(case, log_dir, idx, settle_s=args.settle_seconds)
            elif selected_mode == 'concurrent-tcp-channels':
                if args.runtime_mode != 'python-python':
                    raise RuntimeError('Mixed runtime mode is currently supported only for basic workflow cases')
                run_case_concurrent_tcp_channels(case, log_dir, idx, settle_s=args.settle_seconds)
            else:
                if args.runtime_mode != 'python-python':
                    raise RuntimeError('Mixed runtime mode is currently supported only for basic workflow cases')
                run_case_reconnect(case, log_dir, idx, settle_s=args.settle_seconds, reconnect_timeout=args.reconnect_timeout)
            log.info(f'PASS {case.name}')
        except Exception as e:
            log.info(f'FAIL {case.name}: {e}')
            failures.append(case.name)
        log.info('')

    if failures:
        log.info('Failed cases: ' + ', '.join(failures))
        log.info(f'Logs kept in: {log_dir}')
        return 1

    log.info('All selected cases passed.')
    log.info(f'Logs kept in: {log_dir}')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
