from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import hashlib
import importlib.util
import inspect
import ipaddress
import json
import logging
import mimetypes
import os
import socket
import ssl
import struct
import sys
import time
from collections import deque
from contextlib import contextmanager
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from ._bridge_import import resolve_bridge_module
from .bridge_proxy_common import (
    build_proxy_connect_request,
    build_windows_negotiate_spn,
    env_get_proxy_for_target,
    env_proxy_basic_auth_for_target,
    open_http_connect_tunnel,
    parse_proxy_authority,
    proxy_basic_auth_from_spec,
    parse_proxy_spec,
    read_http_proxy_response,
    resolve_proxy_endpoint,
    test_system_proxy_override,
    win_build_negotiate_token,
    win_get_proxy_for_url,
)
from .bridge_transport_common import (
    EgressThroughputTracker,
    StreamResumeRegistry,
    StreamRTT,
    StreamRTTRuntime,
    _listener_family_for_host,
    _resolve_cli_peer_candidates,
    _resolve_cli_peer,
    _split_configured_peer_hosts,
    _strip_brackets,
)
from .bridge_connection_lifecycle import ConnectionLifecycleEmitter, ConnectionRotationResult, ConnectionState

_bridge = resolve_bridge_module()

format_stream_endpoints = _bridge.format_stream_endpoints
ISession = _bridge.ISession
SessionMetrics = _bridge.SessionMetrics
_monotonic_age_seconds_from_ns = _bridge._monotonic_age_seconds_from_ns

class WebSocketPayloadCodec:
    mode = "binary"

    def encode(self, wire: bytes):
        raise NotImplementedError

    def decode(self, msg) -> Optional[bytes]:
        raise NotImplementedError

    def max_encoded_size(self, wire_size: int) -> int:
        return max(0, int(wire_size or 0))


class WebSocketBinaryPayloadCodec(WebSocketPayloadCodec):
    mode = "binary"

    def encode(self, wire: bytes):
        return wire

    def decode(self, msg) -> Optional[bytes]:
        if isinstance(msg, (bytes, bytearray)):
            return bytes(msg)
        return None


class WebSocketBase64PayloadCodec(WebSocketPayloadCodec):
    mode = "base64"

    def encode(self, wire: bytes):
        return base64.b64encode(wire).decode("ascii")

    def decode(self, msg) -> Optional[bytes]:
        if isinstance(msg, (bytes, bytearray)):
            return bytes(msg)
        if isinstance(msg, str):
            return base64.b64decode(msg.encode("ascii"), validate=True)
        return None

    def max_encoded_size(self, wire_size: int) -> int:
        size = max(0, int(wire_size or 0))
        if size <= 0:
            return 0
        return 4 * ((size + 2) // 3)


class WebSocketJsonBase64PayloadCodec(WebSocketPayloadCodec):
    mode = "json-base64"
    _JSON_WRAPPER_SIZE = len('{"data":""}')

    def encode(self, wire: bytes):
        return json.dumps({"data": base64.b64encode(wire).decode("ascii")}, separators=(",", ":"))

    def decode(self, msg) -> Optional[bytes]:
        if isinstance(msg, (bytes, bytearray)):
            return bytes(msg)
        if not isinstance(msg, str):
            return None
        payload = json.loads(msg)
        if not isinstance(payload, dict):
            raise ValueError("JSON payload must be an object")
        data = payload.get("data")
        if not isinstance(data, str):
            raise ValueError("JSON payload must contain string field 'data'")
        return base64.b64decode(data.encode("ascii"), validate=True)

    def max_encoded_size(self, wire_size: int) -> int:
        size = max(0, int(wire_size or 0))
        if size <= 0:
            return self._JSON_WRAPPER_SIZE
        return self._JSON_WRAPPER_SIZE + (4 * ((size + 2) // 3))


class WebSocketSemiTextShapePayloadCodec(WebSocketPayloadCodec):
    mode = "semi-text-shape"
    _ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-+"
    _DECODE_MAP = {ch: idx for idx, ch in enumerate(_ALPHABET)}
    _GROUP_SIZE = 8

    def encode(self, wire: bytes):
        bits = "".join(f"{byte:08b}" for byte in wire)
        if not bits:
            return ""
        symbols = []
        for start in range(0, len(bits), 6):
            chunk = bits[start:start + 6]
            if len(chunk) < 6:
                chunk = chunk.ljust(6, "0")
            symbols.append(self._ALPHABET[int(chunk, 2)])
        return " ".join(
            "".join(symbols[start:start + self._GROUP_SIZE])
            for start in range(0, len(symbols), self._GROUP_SIZE)
        )

    def decode(self, msg) -> Optional[bytes]:
        if isinstance(msg, (bytes, bytearray)):
            return bytes(msg)
        if not isinstance(msg, str):
            return None
        normalized = "".join(str(msg).split())
        if not normalized:
            return b""
        bits = []
        for ch in normalized:
            value = self._DECODE_MAP.get(ch)
            if value is None:
                raise ValueError(f"invalid semi-text-shape symbol: {ch!r}")
            bits.append(f"{value:06b}")
        bit_stream = "".join(bits)
        full_bytes = (len(bit_stream) // 8) * 8
        trailing = bit_stream[full_bytes:]
        if trailing and any(bit != "0" for bit in trailing):
            raise ValueError("invalid semi-text-shape trailing padding")
        return bytes(int(bit_stream[start:start + 8], 2) for start in range(0, full_bytes, 8))

    def max_encoded_size(self, wire_size: int) -> int:
        size = max(0, int(wire_size or 0))
        if size <= 0:
            return 0
        symbols = (size * 8 + 5) // 6
        spaces = (symbols - 1) // self._GROUP_SIZE if symbols > 0 else 0
        return symbols + spaces


class _WsConnectionBootstrapError(RuntimeError):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = str(reason)
        self.detail = str(detail)


class WebSocketSession(ISession):
    _WS_MAX_SIZE_HEADER = "X-ObstacleBridge-WS-Max-Size"
    """
    Overlay over one WebSocket (binary messages by default, optional base64, grouped semi-text, or JSON+base64 text frames):
      wire := KIND(1) + BYTES...
      KIND=0x00 -> APP (to upper layer)
      KIND=0x01 -> PING (payload: Q tx_ns, Q echo_ns)
      KIND=0x02 -> PONG (payload: Q echo_tx_ns)

    Features:
      - Client mode (proactive connect) and Server mode (accept multiple overlay peers)
      - Auto-reconnect (client) with backoff
      - socket lifecycle only; the outer delivery fence owns RTT and delivery
      - Per-connection counters + running CRC32 over wire bytes (KIND+payload)
      - Early-buffer for APP frames sent before WS is up
      - Loud/structured DEBUG logging mirroring TcpStreamSession style
    """
    # An accepted server peer must demonstrate RTT liveness promptly.  Without
    # this per-peer guard a TCP/WebSocket socket can remain open indefinitely
    # while its remote application has stopped processing overlay frames.
    WS_SERVER_INITIAL_LIVENESS_TIMEOUT_S = 60.0
    _K_APP  = 0x00
    _K_PING = 0x01
    _K_PONG = 0x02
    _MUX_HDR = struct.Struct(">HBHBH")
    _PAYLOAD_CODECS = {
        WebSocketBinaryPayloadCodec.mode: WebSocketBinaryPayloadCodec,
        WebSocketBase64PayloadCodec.mode: WebSocketBase64PayloadCodec,
        WebSocketSemiTextShapePayloadCodec.mode: WebSocketSemiTextShapePayloadCodec,
        WebSocketJsonBase64PayloadCodec.mode: WebSocketJsonBase64PayloadCodec,
    }
    _WS_PAYLOAD_MODE_HEADER = "X-ObstacleBridge-WS-Payload-Mode"
    _WS_RESUME_TOKEN_HEADER = "X-ObstacleBridge-WS-Resume-Token"

    @staticmethod
    def _default_ws_proxy_mode() -> str:
        return "system" if sys.platform == "win32" else "env"

    @staticmethod
    def register_cli(p: argparse.ArgumentParser) -> None:
        # WS-specific knobs:
        def _has(opt: str) -> bool:
            try: return any(opt in a.option_strings for a in p._actions)
            except Exception: return False

        if not _has('--ws-bind'):
            p.add_argument('--ws-bind', default='::', help='WebSocket overlay bind address')
        if not _has('--ws-own-port'):
            p.add_argument('--ws-own-port', dest='ws_own_port', type=int, default=8080, help='WebSocket overlay own port')
        if not _has('--ws-peer'):
            p.add_argument('--ws-peer', default=None, help='WebSocket peer IP/FQDN')
        if not _has('--ws-peer-port'):
            p.add_argument('--ws-peer-port', type=int, default=8080, help='WebSocket peer overlay port')
        if not _has('--ws-peer-addresses'):
            p.add_argument(
                '--ws-peer-addresses',
                nargs='*',
                default=[],
                help=(
                    'Optional ordered IPv4/IPv6 connection addresses for the WebSocket peer. '
                    '--ws-peer remains the HTTP Host and TLS server name; DNS is not used for that host.'
                ),
            )
        if not _has('--ws-peer-resolve-family'):
            p.add_argument(
                '--ws-peer-resolve-family',
                dest='ws_peer_resolve_family',
                choices=['prefer-ipv6', 'ipv4', 'ipv6'],
                default='prefer-ipv6',
                help='WebSocket peer name resolution policy: prefer IPv6 then IPv4, IPv4 only, or IPv6 only.'
            )

        if not _has('--ws-path'):
            p.add_argument('--ws-path', default='/', help='WebSocket HTTP path (default /)')
        if not _has('--ws-subprotocol'):
            p.add_argument('--ws-subprotocol', default=None,
                           help='Optional WebSocket subprotocol (e.g. mux2)')
        if not _has('--ws-tls'):
            p.add_argument('--ws-tls', action='store_true', default=False,
                           help='Use TLS (wss://). Provide cert/key via your deployment.')
        if not _has('--ws-max-size'):
            p.add_argument('--ws-max-size', type=int, default=65535,
                           help='Maximum binary message size to accept/send (default 65535).')
        if not _has('--ws-payload-mode'):
            p.add_argument(
                '--ws-payload-mode',
                choices=sorted(WebSocketSession._PAYLOAD_CODECS.keys()),
                default='binary',
                help='WebSocket payload transfer mode: raw binary frames (default), grouped semi-text frames, base64 text frames, or JSON text frames with the base64 payload in the data field.'
            )
        if not _has('--ws-static-dir'):
            p.add_argument(
                '--ws-static-dir',
                default='./web',
                help="Directory to serve as a static web root on the WS port (default ./web). "
                    "Set to '' to disable."
        )
        if not _has('--ws-send-timeout'):
            p.add_argument(
                '--ws-send-timeout',
                type=float,
                default=3.0,
                help='Seconds to wait for a WebSocket frame send before forcing reconnect (default 3.0).',
            )
        if not _has('--ws-tcp-user-timeout-ms'):
            p.add_argument(
                '--ws-tcp-user-timeout-ms',
                type=int,
                default=10000,
                help='TCP_USER_TIMEOUT in milliseconds for WebSocket sockets (default 10000, 0 disables).',
            )
        if not _has('--ws-reconnect-grace'):
            p.add_argument(
                '--ws-reconnect-grace',
                type=float,
                default=3.0,
                help='Seconds to wait before reporting DISCONNECTED after WS transport loss (default 3.0).',
            )
        if not _has('--ws-proxy-mode'):
            p.add_argument(
                '--ws-proxy-mode',
                choices=('off', 'env', 'manual', 'system'),
                default=WebSocketSession._default_ws_proxy_mode(),
                help='WebSocket client proxy mode: platform-default (`system` on Windows, `env` on Linux/POSIX), off, manual, or system (Windows only).',
            )
        if not _has('--ws-proxy-host'):
            p.add_argument('--ws-proxy-host', default='', help='Manual WebSocket proxy host.')
        if not _has('--ws-proxy-port'):
            p.add_argument('--ws-proxy-port', type=int, default=8080, help='Manual WebSocket proxy port (default 8080).')
        if not _has('--ws-proxy-auth'):
            p.add_argument(
                '--ws-proxy-auth',
                choices=('none', 'negotiate'),
                default='none',
                help='WebSocket proxy authentication mode: none or Negotiate (Negotiate is Windows-only).',
            )


    @staticmethod
    def from_args(args: argparse.Namespace) -> "WebSocketSession":
        return WebSocketSession(args)

    @staticmethod
    def _parse_ws_peer_addresses(value: Any) -> List[str]:
        if value is None:
            return []
        raw_values = value if isinstance(value, (list, tuple)) else str(value).replace(";", ",").split(",")
        addresses: List[str] = []
        for raw_value in raw_values:
            address = _strip_brackets(str(raw_value or "").strip())
            if not address:
                continue
            try:
                ipaddress.ip_address(address)
            except ValueError as exc:
                raise RuntimeError(
                    f"WebSocket peer address {address!r} is not an IPv4 or IPv6 literal"
                ) from exc
            if address not in addresses:
                addresses.append(address)
        return addresses

    def __init__(self, args: argparse.Namespace):
        self._args = args
        self._log  = logging.getLogger("ws_session")

        # Callbacks
        self._on_app: Optional[Callable[[bytes], None]] = None
        self._on_state: Optional[Callable[[bool], None]] = None
        self._on_peer_rx: Optional[Callable[[int], None]] = None
        self._on_peer_tx: Optional[Callable[[int], None]] = None
        self._on_peer_set_cb: Optional[Callable[[str, int], None]] = None
        self._on_peer_disconnect_cb: Optional[Callable[[int], None]] = None
        self._on_app_from_peer_bytes: Optional[Callable[[int], None]] = None
        self._on_transport_epoch_change: Optional[Callable[[int], None]] = None

        # Mode / addressing (parity with TCP)
        self._listen_host, self._listen_port = _strip_brackets(self._args.ws_bind), int(self._args.ws_own_port)
        self._peer_name_host = _strip_brackets(getattr(self._args, "ws_peer", None) or "")
        self._peer_name_port = int(getattr(self._args, "ws_peer_port", 0) or 0)
        self._ws_peer_addresses = self._parse_ws_peer_addresses(
            getattr(self._args, "ws_peer_addresses", "")
        )
        if self._ws_peer_addresses and len(_split_configured_peer_hosts(self._peer_name_host)) != 1:
            raise RuntimeError("--ws-peer-addresses requires --ws-peer to contain exactly one host name")
        candidate_args = self._args
        candidate_attr = "ws_peer"
        if self._ws_peer_addresses:
            candidate_args = argparse.Namespace(**vars(self._args))
            candidate_args.ws_peer_addresses = list(self._ws_peer_addresses)
            candidate_attr = "ws_peer_addresses"
        self._peer_candidates: List[Tuple[str, int, int]] = _resolve_cli_peer_candidates(
            candidate_args,
            peer_attr=candidate_attr,
            peer_port_attr="ws_peer_port",
            resolve_attr="ws_peer_resolve_family",
            bind_host=self._listen_host,
            socktype=socket.SOCK_STREAM,
        )
        self._peer_candidate_index: int = 0
        self._peer_candidate_cycle: int = 0
        peer_info = self._peer_candidates[0] if self._peer_candidates else None
        self._peer_tuple: Optional[Tuple[str, int]] = (
            (peer_info[0], peer_info[1]) if peer_info is not None else None
        )
        self._peer_host, self._peer_port = "", 0
        self._ws_path: str = getattr(self._args, "ws_path", "/") or "/"
        self._ws_subprotocol: Optional[str] = getattr(self._args, "ws_subprotocol", None)
        self._use_tls: bool = bool(getattr(self._args, "ws_tls", False))
        self._ws_max_size: int = int(getattr(self._args, "ws_max_size", 65535))
        self._ws_payload_mode: str = str(getattr(self._args, "ws_payload_mode", "binary") or "binary").lower()
        self._ws_payload_codec: WebSocketPayloadCodec = self._build_ws_payload_codec(self._ws_payload_mode)
        self._ws_frame_max_size: int = max(0, self._ws_payload_codec.max_encoded_size(self._ws_max_size))
        self._ws_send_timeout_s: float = max(0.0, float(getattr(self._args, "ws_send_timeout", 3.0) or 0.0))
        self._ws_tcp_user_timeout_ms: int = max(0, int(getattr(self._args, "ws_tcp_user_timeout_ms", 10000) or 0))
        self._ws_reconnect_grace_s: float = max(0.0, float(getattr(self._args, "ws_reconnect_grace", 3.0) or 0.0))
        # A process-local opaque token lets a listener reattach a replacement
        # WebSocket to the same logical ChannelMux peer during this grace
        # interval. It is not authentication material.
        self._ws_resume_token = os.urandom(16).hex() if self._peer_tuple else ""
        self._ws_proxy_mode: str = str(
            getattr(self._args, "ws_proxy_mode", self._default_ws_proxy_mode()) or self._default_ws_proxy_mode()
        ).lower()
        self._ws_proxy_host: str = _strip_brackets(str(getattr(self._args, "ws_proxy_host", "") or ""))
        self._ws_proxy_port: int = max(0, int(getattr(self._args, "ws_proxy_port", 8080) or 0))
        self._ws_proxy_auth: str = str(getattr(self._args, "ws_proxy_auth", "none") or "none").lower()
        # Reverse proxies can negotiate permessage-deflate but then stall or drop
        # tiny control messages. Keep overlay framing simple and deterministic.
        self._ws_compression = None

        # Runtime
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._run_flag: bool = False

        # WS connection & tasks
        self._ws = None                           # type: ignore
        self._server = None                       # websockets.server.Serve or similar
        self._rx_task: Optional[asyncio.Task] = None
        self._tx_task: Optional[asyncio.Task] = None
        self._connecting_task: Optional[asyncio.Task] = None
        self._reconnect_task: Optional[asyncio.Task] = None
        self._next_reconnect_attempt_monotonic: Optional[float] = None
        self._client_connect_lock: asyncio.Lock = asyncio.Lock()
        self._reconnect_retry_delay_s: float = max(
            0.0,
            float(int(getattr(self._args, "overlay_reconnect_retry_delay_ms", 30000) or 0)) / 1000.0,
        )
        self._disconnect_task: Optional[asyncio.Task] = None
        self._tx_queue: "asyncio.Queue[tuple[bytes, Optional[Callable[[], None]]]]" = asyncio.Queue()
        self._tx_inflight: bool = False
        self._last_rx_ns: int = 0
        self._server_connected_evt = asyncio.Event()
        self._server_peers: Dict[int, dict] = {}
        self._server_resume_registry = StreamResumeRegistry()
        self._server_peer_by_ws_id: Dict[int, int] = {}
        self._server_next_peer_id: int = 1
        self._server_chan_to_peer: Dict[int, Tuple[int, int]] = {}
        self._server_peer_chan_to_mux: Dict[Tuple[int, int], int] = {}
        self._server_next_mux_chan: int = 1

        # Early buffer (APP/CTRL frames preserved as individual WS messages)
        self._early_buf: Deque[tuple[bytes, Optional[Callable[[], None]]]] = deque()
        self._early_buf_bytes = 0
        self._early_max = 1 * 1024 * 1024
        self._early_ttl = 3.0
        self._early_deadline = 0.0

        # Counters
        import zlib as _z
        self._z = _z
        self._rx_bytes = 0
        self._tx_bytes = 0
        self._rx_crc32 = 0
        self._tx_crc32 = 0
        self._ctr_log_level = logging.DEBUG
        self._probe_id = f"{id(self)&0xFFFF:04x}"

        # RTT
        self._rtt = StreamRTT(log=self._log.getChild("rtt"))
        self._rtt_rt = StreamRTTRuntime(self._rtt)
        self._overlay_connected = False
        self.connection_epoch: int = 0
        self._connection_lifecycle = ConnectionLifecycleEmitter()
        self._app_payload_passthrough: bool = False
        self._egress_tracker = EgressThroughputTracker()
        self._ws_connect_timeout_s: float = 5.0
        self._connection_failure_reason: Optional[str] = None
        self._connection_failure_detail: Optional[str] = None
        self._connection_failure_unix_ts: Optional[float] = None
        self._connection_last_event: str = ""
        self._connection_last_event_unix_ts: Optional[float] = None

        # Static HTTP root
        self._ws_static_dir: Optional[str] = getattr(self._args, "ws_static_dir", "./web") or None
        self._static_http_probe_delays_s: tuple[float, ...] = (0.0, 0.05, 0.25, 1.0)

    # ---- ISession wiring ------------------------------------------------------
    def set_on_app_payload(self, cb): self._on_app = cb
    def set_on_state_change(self, cb): self._on_state = cb
    def set_on_connection_lifecycle(self, cb): self._connection_lifecycle.set_callback(cb)
    def set_on_peer_rx(self, cb): self._on_peer_rx = cb
    def set_on_peer_tx(self, cb): self._on_peer_tx = cb
    def set_on_peer_set(self, cb): self._on_peer_set_cb = cb
    def set_on_peer_disconnect(self, cb): self._on_peer_disconnect_cb = cb
    def set_on_app_from_peer_bytes(self, cb): self._on_app_from_peer_bytes = cb
    def set_on_transport_epoch_change(self, cb): self._on_transport_epoch_change = cb
    def set_app_payload_passthrough(self, enabled: bool) -> None: self._app_payload_passthrough = bool(enabled)

    def get_connecting_timer_snapshot(self) -> dict:
        remaining = None
        deadline = self._next_reconnect_attempt_monotonic
        if deadline is not None:
            remaining = max(0.0, float(deadline) - time.monotonic())
        return {
            "next_address_attempt_in_seconds": remaining,
        }

    @classmethod
    def _build_ws_payload_codec(cls, payload_mode: str) -> WebSocketPayloadCodec:
        codec_cls = cls._PAYLOAD_CODECS.get(str(payload_mode or "").strip().lower())
        if codec_cls is None:
            raise ValueError(f"Unsupported --ws-payload-mode: {payload_mode}")
        return codec_cls()

    def _resolve_inbound_ws_payload_mode(self, requested_mode: Optional[str]) -> str:
        payload_mode = str(requested_mode or "").strip().lower()
        if not payload_mode:
            return self._ws_payload_mode
        if payload_mode in self._PAYLOAD_CODECS:
            return payload_mode
        self._log.warning(
            "[WS-SESSION] (%s) unsupported advertised payload mode %r; falling back to %s",
            self._probe_id,
            requested_mode,
            self._ws_payload_mode,
        )
        return self._ws_payload_mode

    @staticmethod
    def _websockets_header_kwarg(connect_callable: Any) -> Optional[str]:
        with contextlib.suppress(Exception):
            params = inspect.signature(connect_callable).parameters
            if "additional_headers" in params:
                return "additional_headers"
            if "extra_headers" in params:
                return "extra_headers"
        return None

    def _build_ws_upgrade_headers(self, connect_callable: Any, *, include_resume_token: bool = False) -> dict:
        header_key = self._websockets_header_kwarg(connect_callable)
        if not header_key:
            return {}
        headers = {
            self._WS_PAYLOAD_MODE_HEADER: self._ws_payload_mode,
            self._WS_MAX_SIZE_HEADER: str(self._ws_max_size),
        }
        # The token identifies this concrete lower transport to the listener;
        # it is intentionally absent from the portable connect-plan surface.
        # Swift owners inject the same transport-local value at their upgrade
        # boundary, so plan parity remains deterministic across products.
        if include_resume_token and self._ws_resume_token:
            headers[self._WS_RESUME_TOKEN_HEADER] = self._ws_resume_token
        return {header_key: headers}

    def _resolve_inbound_ws_max_size(self, requested_size: Optional[str], payload_mode: str) -> int:
        """Return the encoded frame limit negotiated for one server peer.

        Older clients omit the private header and retain the listener's own
        configured limit. Invalid advertisements deliberately have the same
        backward-compatible fallback rather than broadening a server limit.
        """
        requested = self._ws_max_size
        if requested_size:
            try:
                candidate = int(str(requested_size).strip())
                if candidate <= 0:
                    raise ValueError("must be positive")
                requested = candidate
            except (TypeError, ValueError):
                self._log.warning("[WS-SESSION] (%s) invalid advertised WebSocket maximum %r; using configured %d", self._probe_id, requested_size, self._ws_max_size)
        return max(0, self._build_ws_payload_codec(payload_mode).max_encoded_size(requested))

    def _resolve_ws_codec_context(self, ctx: Optional[dict] = None) -> Tuple[str, WebSocketPayloadCodec]:
        if isinstance(ctx, dict):
            payload_mode = str(ctx.get("payload_mode") or "").strip().lower()
            payload_codec = ctx.get("payload_codec")
            if payload_mode and isinstance(payload_codec, WebSocketPayloadCodec):
                return payload_mode, payload_codec
        return self._ws_payload_mode, self._ws_payload_codec

    def get_connection_failure_snapshot(self) -> dict:
        failed = bool(self._peer_tuple and self._connection_failure_reason and not self.is_connected())
        return {
            "failed": failed,
            "reason": self._connection_failure_reason,
            "detail": self._connection_failure_detail,
            "unix_ts": self._connection_failure_unix_ts,
            "last_event": self._connection_last_event,
            "last_event_unix_ts": self._connection_last_event_unix_ts,
            "transport": "ws",
        }

    def _format_connection_failure_detail(self, exc: BaseException) -> str:
        detail = str(exc).strip()
        return detail or repr(exc)

    def _record_connection_failure(self, reason: str, detail: str, *, event: str = "connect_failed") -> None:
        now = time.time()
        self._connection_failure_reason = str(reason)
        self._connection_failure_detail = str(detail or "")
        self._connection_failure_unix_ts = now
        self._connection_last_event = str(event or "connect_failed")
        self._connection_last_event_unix_ts = now

    def _clear_connection_failure(self) -> None:
        self._connection_failure_reason = None
        self._connection_failure_detail = None
        self._connection_failure_unix_ts = None
        self._connection_last_event = ""
        self._connection_last_event_unix_ts = None

    def _classify_connect_failure(self, exc: BaseException, *, proxy_active: bool) -> tuple[str, str]:
        if isinstance(exc, _WsConnectionBootstrapError):
            return exc.reason, exc.detail
        if isinstance(exc, socket.gaierror):
            return "dns_resolution_failed", self._format_connection_failure_detail(exc)
        if proxy_active:
            return "proxy_negotiation_failed", self._format_connection_failure_detail(exc)
        return "websocket_open_failed", self._format_connection_failure_detail(exc)

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._run_flag = True

        if self._peer_tuple:
            # CLIENT
            self._peer_host = self._peer_tuple[0]
            self._peer_port = self._peer_tuple[1]
            self._log.info(
                f"[WS-SESSION] ({self._probe_id}) start; CLIENT -> "
                f"{self._peer_host}:{self._peer_port}{self._ws_path} "
                f"resolved={self._peer_tuple} tls={self._use_tls}"
            )
            self._ensure_connect_once()
        else:
            # SERVER
            self._log.info(f"[WS-SESSION] ({self._probe_id}) start; SERVER bind={self._listen_host}:{self._listen_port}{self._ws_path} tls={self._use_tls}")
            await self._start_server()

    async def stop(self) -> None:
        self._log.info(f"[WS-SESSION] ({self._probe_id}) stopping")
        self._run_flag = False

        for t in (self._connecting_task, self._reconnect_task):
            if t: t.cancel()
        self._connecting_task = None
        self._reconnect_task = None
        if self._disconnect_task:
            self._disconnect_task.cancel()
            self._disconnect_task = None

        for attr in ("_rx_task", "_tx_task"):
            try:
                task = getattr(self, attr)
                if task:
                    task.cancel()
            except Exception:
                pass
            setattr(self, attr, None)

        try:
            if self._ws:
                await self._ws.close()           # type: ignore
        except Exception:
            pass
        self._ws = None

        for peer_id in list(self._server_peers.keys()):
            await self._close_server_peer(peer_id, immediate=True)
        self._server_connected_evt.clear()

        try:
            if self._server:
                self._server.close()             # type: ignore
                await self._server.wait_closed() # type: ignore
        except Exception:
            pass
        self._server = None

        self._set_overlay_connected(False)

    async def wait_connected(self, timeout: Optional[float] = None) -> bool:
        if not self._peer_tuple:
            if self._server_peers:
                return True
            try:
                await asyncio.wait_for(self._server_connected_evt.wait(), timeout)
                return True
            except asyncio.TimeoutError:
                return False
        deadline = time.monotonic() + float(timeout or 0.0)
        while timeout is None or time.monotonic() < deadline:
            if self._ws is not None:
                return True
            await asyncio.sleep(0.02)
        return self._ws is not None

    def is_connected(self) -> bool:
        if not self._peer_tuple:
            return bool(self._server_peers)
        return self._ws is not None

    def get_connection_layers_snapshot(self) -> list[dict[str, object]]:
        connected = bool(self.is_connected())
        state = "connected" if connected else ("connecting" if self._peer_tuple else "listening")
        return [{
            "layer": "transport",
            "transport": "ws",
            "state": state,
            "epoch": int(getattr(self, "connection_epoch", 0) or 0),
            "connected": connected,
            "app_ready": connected,
        }]

    def get_connection_lifecycle_snapshot(self) -> dict[str, object]:
        return self._connection_lifecycle.snapshot()

    def get_metrics(self) -> SessionMetrics:
        try:
            r = self._rtt
            rtt_est_ms = getattr(r, "rtt_est_ms", None)
            tracker = getattr(self, "_egress_tracker", None)
            prev_bytes, curr_bytes = tracker.snapshot() if tracker is not None else (0, 0)
            return SessionMetrics(
                rtt_sample_ms=getattr(r, "rtt_sample_ms", None),
                rtt_est_ms=rtt_est_ms,
                transmit_delay_est_ms=(0.5 * float(rtt_est_ms)) if rtt_est_ms is not None else None,
                last_rtt_ok_ns=getattr(r, "last_rtt_ok_ns", None),
                last_rx_ns=getattr(self, "_last_rx_ns", 0) or None,
                waiting_count=self.waiting_count() if hasattr(self, "_tx_queue") else 0,
                egress_prev_window_bytes=prev_bytes,
                egress_curr_window_bytes=curr_bytes,
            )
        except Exception:
            return SessionMetrics()

    def waiting_count(self) -> int:
        def _transport_pending(ws_obj: Any) -> int:
            try:
                transport = getattr(ws_obj, "transport", None)
                size_getter = getattr(transport, "get_write_buffer_size", None)
                if callable(size_getter):
                    return 1 if int(size_getter() or 0) > 0 else 0
            except Exception:
                pass
            return 0

        pending = 0
        try:
            pending += int(self._tx_queue.qsize())
        except Exception:
            pass
        try:
            pending += len(self._early_buf)
        except Exception:
            pass
        try:
            pending += 1 if bool(self._tx_inflight) else 0
        except Exception:
            pass
        try:
            pending += _transport_pending(self._ws)
        except Exception:
            pass
        try:
            for ctx in list(self._server_peers.values()):
                q = ctx.get("tx_queue")
                pending += int(q.qsize()) if q is not None else 0
                pending += 1 if bool(ctx.get("tx_inflight")) else 0
                pending += _transport_pending(ctx.get("ws"))
        except Exception:
            pass
        return max(0, int(pending))

    def _client_transport_diag(self) -> str:
        now_ns = time.monotonic_ns()
        try:
            last_rx_ns = int(self._last_rx_ns or 0)
            last_rx_age_ms = ((now_ns - last_rx_ns) / 1e6) if last_rx_ns > 0 else -1.0
        except Exception:
            last_rx_age_ms = -1.0
        try:
            last_rtt_ok_ns = int(getattr(self._rtt, "last_rtt_ok_ns", 0) or 0)
            last_rtt_ok_age_ms = ((now_ns - last_rtt_ok_ns) / 1e6) if last_rtt_ok_ns > 0 else -1.0
        except Exception:
            last_rtt_ok_age_ms = -1.0
        try:
            tx_q = int(self._tx_queue.qsize())
        except Exception:
            tx_q = -1
        return (
            f"waiting_count={self.waiting_count()} tx_queue={tx_q} tx_inflight={int(bool(self._tx_inflight))} "
            f"early_buf_frames={len(self._early_buf)} early_buf_bytes={self._early_buf_bytes} "
            f"last_rx_age_ms={last_rx_age_ms:.1f} last_rtt_ok_age_ms={last_rtt_ok_age_ms:.1f}"
        )

    def _server_peer_transport_diag(self, ctx: Optional[dict]) -> str:
        if not isinstance(ctx, dict):
            return "ctx=none"
        now_ns = time.monotonic_ns()
        try:
            last_rx_ns = int(ctx.get("last_rx_ns", 0) or 0)
            last_rx_age_ms = ((now_ns - last_rx_ns) / 1e6) if last_rx_ns > 0 else -1.0
        except Exception:
            last_rx_age_ms = -1.0
        try:
            rtt = ctx.get("rtt")
            last_rtt_ok_ns = int(getattr(rtt, "last_rtt_ok_ns", 0) or 0)
            last_rtt_ok_age_ms = ((now_ns - last_rtt_ok_ns) / 1e6) if last_rtt_ok_ns > 0 else -1.0
        except Exception:
            last_rtt_ok_age_ms = -1.0
        try:
            tx_queue = ctx.get("tx_queue")
            tx_q = int(tx_queue.qsize()) if tx_queue is not None else 0
        except Exception:
            tx_q = -1
        return (
            f"peer_id={ctx.get('peer_id')} waiting_count={self.waiting_count()} tx_queue={tx_q} "
            f"tx_inflight={int(bool(ctx.get('tx_inflight')))} last_rx_age_ms={last_rx_age_ms:.1f} "
            f"last_rtt_ok_age_ms={last_rtt_ok_age_ms:.1f}"
        )

    def get_max_app_payload_size(self) -> int:
        # send_app() prepends the 1-byte WS kind marker before payload encoding.
        return max(0, int(self._ws_max_size or 0) - 1)

    def get_stream_record_limit(self) -> int:
        """Expose the negotiated WebSocket message budget to ChannelMux wrappers."""
        return self.get_max_app_payload_size()

    # ---- Data path (APP) ------------------------------------------------------
    def send_app(self, payload: bytes, peer_id: Optional[int] = None) -> int:
        if not payload:
            return 0
        wire = bytes([self._K_APP]) + payload

        if not self._peer_tuple:
            if self._app_payload_passthrough and peer_id is not None:
                ctx = self._server_peers.get(int(peer_id))
                if not ctx:
                    self._log.debug(f"[WS/TX] ({self._probe_id}) drop APP for missing peer_id={peer_id}")
                    return 0
                self._schedule_server_send(ctx, wire, on_sent=lambda: self._notify_peer_tx(len(wire)))
                self._egress_tracker.record(len(payload))
                return len(payload)
            if self._app_payload_passthrough and peer_id is None and len(self._server_peers) == 1:
                # Outer delivery-fence control can be emitted during the
                # listener's connected callback before it has associated a
                # sequence with this peer.  With one peer, raw routing is
                # unambiguous; never feed OBRT bytes into mux rewriting.
                ctx = next(iter(self._server_peers.values()))
                self._schedule_server_send(ctx, wire, on_sent=lambda: self._notify_peer_tx(len(wire)))
                self._egress_tracker.record(len(payload))
                return len(payload)
            if not self._server_peers and self._ws is not None:
                self._schedule_send(wire, on_sent=lambda: self._notify_peer_tx(len(wire)))
                self._egress_tracker.record(len(payload))
                return len(payload)
            routed = self._server_rewrite_outbound_app(payload)
            if routed is None:
                self._log.debug(f"[WS/TX] ({self._probe_id}) drop unroutable server APP len={len(payload)}")
                return 0
            peer_id, payload = routed
            ctx = self._server_peers.get(peer_id)
            if not ctx:
                self._log.debug(f"[WS/TX] ({self._probe_id}) drop APP for missing peer_id={peer_id}")
                return 0
            self._schedule_server_send(ctx, bytes([self._K_APP]) + payload, on_sent=lambda: self._notify_peer_tx(len(payload) + 1))
            self._egress_tracker.record(len(payload))
            return len(payload)

        if self._ws is None:
            self._buffer_early(wire, on_sent=lambda: self._notify_peer_tx(len(wire)))
            self._log.debug(f"[WS/TX] ({self._probe_id}) early-buffer APP bytes={len(wire)} buf={len(self._early_buf)}")
            if self._peer_tuple:
                self._ensure_connect_once()
            return len(payload)

        self._schedule_send(wire, on_sent=lambda: self._notify_peer_tx(len(wire)))
        self._egress_tracker.record(len(payload))
        return len(payload)

    def _alloc_server_peer_id(self) -> int:
        peer_id = self._server_next_peer_id
        while peer_id in self._server_peers:
            peer_id += 1
            if peer_id > 0xFFFF:
                peer_id = 1
        self._server_next_peer_id = 1 if peer_id >= 0xFFFF else (peer_id + 1)
        return peer_id

    def _alloc_server_mux_chan(self) -> int:
        chan = self._server_next_mux_chan
        while chan in self._server_chan_to_peer:
            chan += 2
            if chan > 0xFFFF:
                chan = 1
        self._server_next_mux_chan = 1 if chan >= 0xFFFF else (chan + 2)
        return chan

    def _rewrite_mux_chan_id(self, payload: bytes, new_chan: int) -> bytes:
        if len(payload) < self._MUX_HDR.size:
            return payload
        _, proto, counter, mtype, dlen = self._MUX_HDR.unpack(payload[:self._MUX_HDR.size])
        if len(payload) < self._MUX_HDR.size + dlen:
            return payload
        return self._MUX_HDR.pack(new_chan, proto, counter, mtype, dlen) + payload[self._MUX_HDR.size:self._MUX_HDR.size + dlen]

    def _server_rewrite_inbound_app(self, peer_id: int, payload: bytes) -> bytes:
        if len(payload) < self._MUX_HDR.size:
            return payload
        try:
            peer_chan, _proto, _counter, _mtype, dlen = self._MUX_HDR.unpack(payload[:self._MUX_HDR.size])
        except Exception:
            return payload
        if len(payload) < self._MUX_HDR.size + dlen:
            return payload
        key = (peer_id, peer_chan)
        mux_chan = self._server_peer_chan_to_mux.get(key)
        if mux_chan is None:
            mux_chan = self._alloc_server_mux_chan()
            self._server_peer_chan_to_mux[key] = mux_chan
            self._server_chan_to_peer[mux_chan] = key
        return self._rewrite_mux_chan_id(payload, mux_chan)

    def _server_rewrite_outbound_app(self, payload: bytes) -> Optional[Tuple[int, bytes]]:
        if len(payload) < self._MUX_HDR.size:
            return None
        try:
            mux_chan, _proto, _counter, _mtype, dlen = self._MUX_HDR.unpack(payload[:self._MUX_HDR.size])
        except Exception:
            return None
        if len(payload) < self._MUX_HDR.size + dlen:
            return None
        mapped = self._server_chan_to_peer.get(mux_chan)
        if mapped is None:
            # Server-initiated channels (for peer-installed services) may not have an
            # inbound mapping yet. If exactly one peer is connected, route directly.
            if len(self._server_peers) == 1:
                only_peer_id = next(iter(self._server_peers.keys()))
                mapped = (int(only_peer_id), int(mux_chan))
                self._server_peer_chan_to_mux[mapped] = int(mux_chan)
                self._server_chan_to_peer[int(mux_chan)] = mapped
            else:
                return None
        peer_id, peer_chan = mapped
        return peer_id, self._rewrite_mux_chan_id(payload, peer_chan)

    def _server_unregister_peer_channels(self, peer_id: int) -> None:
        for key, mux_chan in list(self._server_peer_chan_to_mux.items()):
            if key[0] != peer_id:
                continue
            self._server_peer_chan_to_mux.pop(key, None)
            self._server_chan_to_peer.pop(mux_chan, None)

    def _update_server_overlay_connected(self) -> None:
        connected = bool(self._server_peers)
        if connected:
            self._server_connected_evt.set()
        else:
            self._server_connected_evt.clear()
        self._set_overlay_connected(connected)

    @staticmethod
    def _format_peer_label(host: Optional[object], port: Optional[object]) -> Optional[str]:
        try:
            if host is None or port is None:
                return None
            host_s = str(host)
            port_i = int(port)
            if not host_s:
                return None
            return f"[{host_s}]:{port_i}" if ":" in host_s and not host_s.startswith("[") else f"{host_s}:{port_i}"
        except Exception:
            return None

    @staticmethod
    def _format_peer_endpoint(host: Optional[object], port: Optional[object]) -> Optional[dict]:
        try:
            if host is None or port is None:
                return None
            host_s = str(host)
            port_i = int(port)
            if not host_s:
                return None
            return {"host": host_s, "port": port_i}
        except Exception:
            return None

    def get_overlay_peers_snapshot(self) -> list[dict]:
        """
        Return per-overlay-peer rows for admin diagnostics.

        For WS server mode this returns one row per connected websocket peer and
        includes the mux channels owned by that peer, allowing higher layers to
        split UDP/TCP counters by peer.
        """
        rows: list[dict] = []
        if self._peer_tuple:
            peer_endpoint = self._format_peer_endpoint(self._peer_host, self._peer_port)
            rows.append(
                {
                    "peer_id": 0,
                    "connected": bool(self.is_connected()),
                    "state": "connected" if self.is_connected() else "connecting",
                    "peer": peer_endpoint,
                    "mux_chans": [],
                    "rtt_est_ms": getattr(self._rtt, "rtt_est_ms", None),
                    "last_incoming_age_seconds": _monotonic_age_seconds_from_ns(
                        int(getattr(self._rtt, "_last_rx_wall_ns", 0) or 0)
                    ),
                    **self.get_connecting_timer_snapshot(),
                }
            )
            return rows

        rows.append(
            {
                "peer_id": -1,
                "connected": False,
                "state": "listening",
                "peer": None,
                "mux_chans": [],
                "rtt_est_ms": None,
                "last_incoming_age_seconds": None,
                "listening": True,
            }
        )

        mux_by_peer: Dict[int, list[int]] = {}
        for mux_chan, mapped in self._server_chan_to_peer.items():
            try:
                peer_id, _peer_chan = mapped
                mux_by_peer.setdefault(int(peer_id), []).append(int(mux_chan))
            except Exception:
                continue

        peer_ids: set[int] = set(int(p) for p in self._server_peers.keys())
        peer_ids.update(int(p) for p in mux_by_peer.keys())

        for peer_id in sorted(peer_ids):
            ctx = self._server_peers.get(peer_id, {})
            ws = ctx.get("ws") if isinstance(ctx, dict) else None
            remote = getattr(ws, "remote_address", None) if ws is not None else None
            host = remote[0] if isinstance(remote, tuple) and len(remote) >= 2 else None
            port = remote[1] if isinstance(remote, tuple) and len(remote) >= 2 else None
            peer_endpoint = self._format_peer_endpoint(host, port)
            rtt = ctx.get("rtt") if isinstance(ctx, dict) else None
            last_incoming_age_seconds = None
            if isinstance(ctx, dict):
                last_incoming_age_seconds = _monotonic_age_seconds_from_ns(
                    int(ctx.get("last_incoming_wall_ns") or 0)
                )
            if last_incoming_age_seconds is None:
                last_incoming_age_seconds = _monotonic_age_seconds_from_ns(
                    int(getattr(rtt, "_last_rx_wall_ns", 0) or 0)
                )
            rows.append(
                {
                    "peer_id": peer_id,
                    "connected": bool(peer_id in self._server_peers),
                    "state": "connected" if peer_id in self._server_peers else "connecting",
                    "peer": peer_endpoint,
                    "mux_chans": sorted(mux_by_peer.get(peer_id, [])),
                    "rtt_est_ms": getattr(rtt, "rtt_est_ms", None),
                    "last_incoming_age_seconds": last_incoming_age_seconds,
                }
            )

        return rows

    # ---- Internals ------------------------------------------------------------

    @staticmethod
    def _format_connect_authority(host: str, port: int) -> str:
        host_s = _strip_brackets(str(host or ""))
        if ":" in host_s and not host_s.startswith("["):
            host_s = f"[{host_s}]"
        return f"{host_s}:{int(port)}"

    @staticmethod
    def _parse_proxy_authority(value: str, default_port: int = 8080) -> Optional[Tuple[str, int]]:
        return parse_proxy_authority(value, default_port=default_port)

    @classmethod
    def _parse_proxy_spec(cls, spec: str, secure: bool = False) -> Optional[Tuple[str, int]]:
        return parse_proxy_spec(spec, secure=secure)

    def _build_windows_negotiate_spn(self, host: str) -> str:
        return build_windows_negotiate_spn(host)

    def _build_proxy_connect_request(self, target_host: str, target_port: int, auth_header: Optional[str] = None) -> bytes:
        return build_proxy_connect_request(
            target_host,
            target_port,
            auth_header=auth_header,
            user_agent="ObstacleBridge-ws-proxy/1.0",
        )

    def _proxy_feature_enabled(self) -> bool:
        return bool(self._peer_tuple) and self._ws_proxy_mode != "off"

    @contextmanager
    def _suspend_library_proxy_env(self):
        keys = (
            "HTTP_PROXY", "http_proxy",
            "HTTPS_PROXY", "https_proxy",
            "ALL_PROXY", "all_proxy",
            "NO_PROXY", "no_proxy",
        )
        saved = {key: os.environ.get(key) for key in keys}
        try:
            for key in keys:
                os.environ.pop(key, None)
            yield
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def _env_get_proxy_for_target(self, target_host: str, secure: bool = False) -> Optional[Tuple[str, int]]:
        return env_get_proxy_for_target(
            target_host,
            secure=secure,
            log=self._log,
            log_prefix=f"[WS-PROXY] ({self._probe_id})",
        )

    def _test_system_proxy_override(self, secure: bool = False) -> Optional[Tuple[str, int]]:
        return test_system_proxy_override(
            secure=secure,
            log=self._log,
            log_prefix=f"[WS-PROXY] ({self._probe_id})",
        )

    def _get_ws_proxy_endpoint(self, target_host: str, target_port: int) -> Optional[Tuple[str, int]]:
        try:
            return resolve_proxy_endpoint(
                mode=self._ws_proxy_mode,
                target_host=target_host,
                target_port=target_port,
                secure=self._use_tls,
                manual_host=self._ws_proxy_host,
                manual_port=self._ws_proxy_port,
                feature_enabled=self._proxy_feature_enabled(),
                platform=sys.platform,
                log=self._log,
                log_prefix=f"[WS-PROXY] ({self._probe_id})",
            )
        except RuntimeError as exc:
            if str(exc) == "manual proxy mode requires proxy host and port":
                raise RuntimeError("manual WebSocket proxy mode requires --ws-proxy-host and --ws-proxy-port") from exc
            if str(exc) == "system proxy support is currently available on Windows only":
                raise RuntimeError("WebSocket proxy support is currently available on Windows only") from exc
            if str(exc).startswith("unsupported proxy mode:"):
                raise RuntimeError(f"unsupported --ws-proxy-mode: {self._ws_proxy_mode}") from exc
            raise

    def _win_get_proxy_for_url(self, url: str, secure: bool = False) -> Optional[Tuple[str, int]]:
        return win_get_proxy_for_url(
            url,
            secure=secure,
            log=self._log,
            log_prefix=f"[WS-PROXY] ({self._probe_id})",
        )

    def _win_build_negotiate_token(self, target_name: str, challenge: Optional[bytes] = None) -> str:
        return win_build_negotiate_token(target_name, challenge=challenge)

    def _read_http_proxy_response(self, sock: socket.socket) -> Tuple[int, Dict[str, List[str]]]:
        return read_http_proxy_response(sock)

    def _open_ws_proxy_socket_blocking(self, target_host: str, target_port: int) -> socket.socket:
        proxy = self._get_ws_proxy_endpoint(target_host, target_port)
        if proxy is None:
            raise RuntimeError("no proxy endpoint available")
        return open_http_connect_tunnel(
            target_host=target_host,
            target_port=int(target_port),
            proxy=proxy,
            auth_mode=self._ws_proxy_auth,
            basic_auth=(
                proxy_basic_auth_from_spec(self._ws_proxy_host)
                if self._ws_proxy_mode == "manual"
                else env_proxy_basic_auth_for_target(target_host, secure=self._use_tls)
            ),
            timeout=self._ws_connect_timeout_s,
            log=self._log,
            log_prefix=f"[WS-PROXY] ({self._probe_id})",
            user_agent="ObstacleBridge-ws-proxy/1.0",
        )

    async def _open_ws_proxy_socket(self, target_host: str, target_port: int) -> socket.socket:
        return await asyncio.to_thread(self._open_ws_proxy_socket_blocking, target_host, int(target_port))

    def _describe_transport_state(self, connection) -> str:
        transport = getattr(connection, "transport", None)
        if transport is None:
            return "transport=missing"

        parts: list[str] = []
        try:
            parts.append(f"wbuf={transport.get_write_buffer_size()}")
        except Exception as e:
            parts.append(f"wbuf=?({e!r})")
        try:
            parts.append(f"closing={bool(transport.is_closing())}")
        except Exception as e:
            parts.append(f"closing=?({e!r})")

        try:
            sockname = transport.get_extra_info("sockname")
            if sockname is not None:
                parts.append(f"sockname={sockname}")
        except Exception:
            pass
        try:
            peername = transport.get_extra_info("peername")
            if peername is not None:
                parts.append(f"peer={peername}")
        except Exception:
            pass
        return " ".join(parts)

    def _log_static_http_decision(
        self,
        *,
        method: str,
        req_path: str,
        status: int,
        target,
        ctype: str,
        content_length: int,
        body_length: int,
        note: str = "",
    ) -> None:
        target_txt = "-" if target is None else str(target)
        suffix = f" note={note}" if note else ""
        self._log.debug(
            f"[WS/HTTP] ({self._probe_id}) method={method} path={req_path} status={status} "
            f"target={target_txt} ctype={ctype} content_length={content_length} body_length={body_length}{suffix}"
        )

    def _schedule_static_http_debug_probes(
        self,
        connection,
        *,
        method: str,
        req_path: str,
        status: int,
        target,
        body_length: int,
    ) -> None:
        loop = self._loop
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
        if loop is None:
            return

        target_txt = "-" if target is None else str(target)

        def _emit_probe(delay_s: float) -> None:
            self._log.debug(
                f"[WS/HTTP] ({self._probe_id}) probe dt={delay_s:.3f}s method={method} "
                f"path={req_path} status={status} body_length={body_length} target={target_txt} "
                f"{self._describe_transport_state(connection)}"
            )

        for delay_s in self._static_http_probe_delays_s:
            try:
                if delay_s <= 0:
                    loop.call_soon(_emit_probe, delay_s)
                else:
                    loop.call_later(delay_s, _emit_probe, delay_s)
            except Exception as e:
                self._log.debug(
                    f"[WS/HTTP] ({self._probe_id}) failed to schedule probe delay={delay_s:.3f}s "
                    f"path={req_path}: {e!r}"
                )

    async def _start_server(self) -> None:
        """
        Start a combined HTTP/WebSocket listener on the configured WS port.

        Plain HTTP requests are served directly from the front listener so the
        same TCP connection may remain open for additional requests. Upgrade
        requests on that same socket are then promoted into the overlay WS path.
        """
        # Optional TLS
        ssl_ctx = None
        if self._use_tls:
            import ssl
            ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)

        from pathlib import Path
        from urllib.parse import unquote
        import mimetypes
        mimetypes.add_type("text/javascript", ".js")   # or "application/javascript"
        mimetypes.add_type("image/svg+xml", ".svg")
        import datetime

        ws_subprotocol = self._ws_subprotocol
        ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

        # Resolve static root if present
        static_root = None
        if self._ws_static_dir:
            try:
                p = Path(self._ws_static_dir).resolve(strict=False)
                if p.exists() and p.is_dir():
                    static_root = p
                    self._log.info(f"[WS-SESSION] ({self._probe_id}) static HTTP root: {static_root}")
                else:
                    self._log.info(f"[WS-SESSION] ({self._probe_id}) --ws-static-dir set but not present; static HTTP disabled")
            except Exception as e:
                self._log.info(f"[WS-SESSION] ({self._probe_id}) failed to resolve --ws-static-dir: {e!r}")

        def _http_headers(
            status: int,
            length: int,
            ctype: str = "application/octet-stream",
            *,
            connection: str = "keep-alive",
        ):
            now = datetime.datetime.now(datetime.timezone.utc)
            return [
                ("Date", now.strftime("%a, %d %b %Y %H:%M:%S GMT")),
                ("Server", "ws-mini/1.0"),
                ("Content-Type", ctype),
                ("Content-Length", str(max(0, length))),
                ("Connection", connection),
                ("Cache-Control", "public, max-age=60"),
            ]

        def _safe_join(root: Path, url_path: str):
            path = (url_path or "/").split("?", 1)[0].split("#", 1)[0]
            path = unquote(path)
            while path.startswith("/"):
                path = path[1:]
            try:
                candidate = (root / path).resolve(strict=False)
                if str(candidate).startswith(str(root)):
                    return candidate
            except Exception:
                pass
            return None

        def _static_http_response(method: str, req_path: str) -> tuple[int, list[tuple[str, str]], bytes, Optional[Path], int]:
            if method not in ("GET", "HEAD"):
                body = b"Method Not Allowed\n"
                return 405, [("Allow", "GET, HEAD")] + _http_headers(405, len(body), "text/plain"), body, None, len(body)

            target = _safe_join(static_root, req_path)
            if target is None:
                body = b"Forbidden\n"
                return 403, _http_headers(403, len(body), "text/plain"), body, None, len(body)

            if target.is_dir():
                index = target / "index.html"
                if not (index.exists() and index.is_file()):
                    body = b"Not Found\n"
                    return 404, _http_headers(404, len(body), "text/plain"), body, target, len(body)
                target = index

            if not target.exists() or not target.is_file():
                body = b"Not Found\n"
                return 404, _http_headers(404, len(body), "text/plain"), body, target, len(body)

            ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            try:
                data = target.read_bytes()
            except Exception as e:
                self._log.debug(f"[WS-SESSION] ({self._probe_id}) static read error: {e!r}")
                body = b"Internal Server Error\n"
                return 500, _http_headers(500, len(body), "text/plain"), body, target, len(body)

            if method == "HEAD":
                return 200, _http_headers(200, len(data), ctype), b"", target, 0
            return 200, _http_headers(200, len(data), ctype), data, target, len(data)

        def _status_reason(status: int) -> str:
            return {
                200: "OK",
                400: "Bad Request",
                403: "Forbidden",
                404: "Not Found",
                405: "Method Not Allowed",
                426: "Upgrade Required",
                500: "Internal Server Error",
            }.get(int(status), "OK")

        async def _send_http_response(
            writer: asyncio.StreamWriter,
            *,
            status: int,
            headers: list[tuple[str, str]],
            body: bytes,
        ) -> None:
            head = [f"HTTP/1.1 {int(status)} {_status_reason(status)}"]
            head.extend(f"{key}: {value}" for key, value in headers)
            writer.write(("\r\n".join(head) + "\r\n\r\n").encode("iso-8859-1") + body)
            await writer.drain()

        def _headers_get(headers: Dict[str, str], name: str) -> str:
            return str(headers.get(str(name).lower(), "") or "")

        def _should_keep_alive(http_version: str, headers: Dict[str, str]) -> bool:
            conn = _headers_get(headers, "connection").lower()
            if http_version.upper() == "HTTP/1.0":
                return "keep-alive" in conn
            return "close" not in conn

        def _is_ws_upgrade_request(method: str, headers: Dict[str, str]) -> bool:
            if str(method or "").upper() != "GET":
                return False
            conn = _headers_get(headers, "connection").lower()
            upgrade = _headers_get(headers, "upgrade").lower()
            return "upgrade" in conn and upgrade == "websocket"

        async def _read_http_request(reader: asyncio.StreamReader) -> Optional[tuple[str, str, str, Dict[str, str]]]:
            try:
                reqline = await asyncio.wait_for(reader.readline(), timeout=30.0)
            except asyncio.TimeoutError:
                return None
            if not reqline:
                return None
            parts = reqline.decode("iso-8859-1", "replace").strip().split()
            if len(parts) != 3:
                raise RuntimeError(f"invalid HTTP request line: {reqline!r}")
            method, req_path, http_version = parts
            headers: Dict[str, str] = {}
            content_length = 0
            while True:
                line = await reader.readline()
                if not line or line in (b"\r\n", b"\n"):
                    break
                text = line.decode("iso-8859-1", "replace")
                if ":" not in text:
                    continue
                key, value = text.split(":", 1)
                hk = key.strip().lower()
                hv = value.strip()
                headers[hk] = hv
                if hk == "content-length":
                    with contextlib.suppress(Exception):
                        content_length = max(0, int(hv))
            if content_length > 0:
                await reader.readexactly(content_length)
            return method, req_path, http_version, headers

        class _ServerSideWsConnection:
            def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, req_path: str, subprotocol: Optional[str], payload_mode: str, frame_max_size: int) -> None:
                self._reader = reader
                self._writer = writer
                self.path = req_path
                self.subprotocol = subprotocol
                self.payload_mode = payload_mode
                self.frame_max_size = frame_max_size
                self.transport = writer.transport
                self.remote_address = writer.get_extra_info("peername")
                self.local_address = writer.get_extra_info("sockname")
                self._closed_evt = asyncio.Event()
                self._close_sent = False

            async def recv(self):
                while True:
                    opcode, payload = await self._read_frame()
                    if opcode == 0x8:
                        if not self._close_sent:
                            with contextlib.suppress(Exception):
                                await self._send_frame(0x8, payload[:125])
                        await self._shutdown()
                        raise EOFError("websocket close frame received")
                    if opcode == 0x9:
                        await self._send_frame(0xA, payload)
                        continue
                    if opcode == 0xA:
                        continue
                    if opcode == 0x1:
                        return payload.decode("utf-8", "replace")
                    if opcode == 0x2:
                        return payload
                    raise RuntimeError(f"unsupported websocket opcode: {opcode}")

            async def send(self, message) -> None:
                if isinstance(message, str):
                    await self._send_frame(0x1, message.encode("utf-8"))
                else:
                    await self._send_frame(0x2, bytes(message))

            async def close(self) -> None:
                if self._closed_evt.is_set():
                    return
                if not self._close_sent:
                    with contextlib.suppress(Exception):
                        await self._send_frame(0x8, b"")
                await self._shutdown()

            async def wait_closed(self) -> None:
                await self._closed_evt.wait()

            async def _read_frame(self) -> tuple[int, bytes]:
                hdr = await self._reader.readexactly(2)
                b1, b2 = hdr[0], hdr[1]
                fin = bool(b1 & 0x80)
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F
                if length == 126:
                    length = struct.unpack("!H", await self._reader.readexactly(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", await self._reader.readexactly(8))[0]
                if length > self.frame_max_size:
                    raise RuntimeError(f"websocket frame too large: {length}")
                mask_key = await self._reader.readexactly(4) if masked else b""
                payload = await self._reader.readexactly(length) if length else b""
                if masked and mask_key:
                    payload = bytes(byte ^ mask_key[idx % 4] for idx, byte in enumerate(payload))
                if not fin and opcode in (0x0, 0x1, 0x2):
                    raise RuntimeError("fragmented websocket frames are not supported")
                return opcode, payload

            async def _send_frame(self, opcode: int, payload: bytes = b"") -> None:
                if self._closed_evt.is_set():
                    return
                if opcode == 0x8:
                    self._close_sent = True
                length = len(payload)
                header = bytearray([0x80 | (opcode & 0x0F)])
                if length < 126:
                    header.append(length)
                elif length < (1 << 16):
                    header.append(126)
                    header.extend(struct.pack("!H", length))
                else:
                    header.append(127)
                    header.extend(struct.pack("!Q", length))
                self._writer.write(bytes(header) + payload)
                await self._writer.drain()

            async def _shutdown(self) -> None:
                if self._closed_evt.is_set():
                    return
                self._writer.close()
                with contextlib.suppress(Exception):
                    await self._writer.wait_closed()
                self._closed_evt.set()

        self_ref = self

        async def _accept_websocket(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
            req_path: str,
            headers: Dict[str, str],
        ) -> _ServerSideWsConnection:
            key = _headers_get(headers, "sec-websocket-key")
            version = _headers_get(headers, "sec-websocket-version")
            if not key or version != "13":
                raise RuntimeError("bad websocket handshake")
            try:
                raw_key = base64.b64decode(key.encode("ascii"), validate=True)
            except Exception as exc:
                raise RuntimeError("invalid Sec-WebSocket-Key") from exc
            if len(raw_key) != 16:
                raise RuntimeError("invalid Sec-WebSocket-Key length")

            chosen_subprotocol = None
            if ws_subprotocol:
                requested = []
                for item in _headers_get(headers, "sec-websocket-protocol").split(","):
                    token = item.strip()
                    if token:
                        requested.append(token)
                if ws_subprotocol not in requested:
                    raise RuntimeError("missing required websocket subprotocol")
                chosen_subprotocol = ws_subprotocol

            accept = base64.b64encode(hashlib.sha1((key + ws_guid).encode("ascii")).digest()).decode("ascii")
            response_headers = [
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Accept", accept),
            ]
            if chosen_subprotocol:
                response_headers.append(("Sec-WebSocket-Protocol", chosen_subprotocol))
            payload_mode = self_ref._resolve_inbound_ws_payload_mode(
                _headers_get(headers, self_ref._WS_PAYLOAD_MODE_HEADER.lower()),
            )
            frame_max_size = self_ref._resolve_inbound_ws_max_size(
                _headers_get(headers, self_ref._WS_MAX_SIZE_HEADER.lower()), payload_mode,
            )
            await _send_http_response(writer, status=101, headers=response_headers, body=b"")
            connection = _ServerSideWsConnection(reader, writer, req_path, chosen_subprotocol, payload_mode, frame_max_size)
            connection.resume_token = _headers_get(headers, self_ref._WS_RESUME_TOKEN_HEADER.lower())
            return connection

        async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            upgraded = False
            try:
                self._log.info(
                    f"[WS-SESSION] ({self._probe_id}) incoming connection {format_stream_endpoints(writer)}"
                )
                while True:
                    request = await _read_http_request(reader)
                    if request is None:
                        return
                    method, req_path, http_version, headers = request

                    if _is_ws_upgrade_request(method, headers):
                        self._log.debug(
                            f"[WS-SESSION] ({self._probe_id}) websocket upgrade requested "
                            f"path={req_path} {format_stream_endpoints(writer)}"
                        )
                        try:
                            ws = await _accept_websocket(reader, writer, req_path, headers)
                        except Exception as exc:
                            body = (f"Failed to open a WebSocket connection: {exc}.\n").encode("utf-8", "replace")
                            await _send_http_response(
                                writer,
                                status=400,
                                headers=_http_headers(400, len(body), "text/plain; charset=utf-8", connection="close"),
                                body=body,
                            )
                            return
                        upgraded = True
                        self._log.debug(f"[WS-SESSION] ({self._probe_id}) HTTP path={req_path}")
                        await self._on_accept(ws)
                        try:
                            await ws.wait_closed()
                        except Exception:
                            pass
                        return

                    keep_alive = _should_keep_alive(http_version, headers)

                    if static_root is None:
                        body = (
                            b"Failed to open a WebSocket connection: missing or invalid Upgrade header.\n\n"
                            b"You cannot access a WebSocket server directly with a browser. You need a WebSocket client.\n"
                        )
                        self._log_static_http_decision(
                            method=method,
                            req_path=req_path,
                            status=426,
                            target=None,
                            ctype="text/plain; charset=utf-8",
                            content_length=len(body),
                            body_length=len(body),
                            note="upgrade-required-static-disabled",
                        )
                        await _send_http_response(
                            writer,
                            status=426,
                            headers=[("Upgrade", "websocket")] + _http_headers(426, len(body), "text/plain; charset=utf-8", connection="close"),
                            body=body,
                        )
                        return

                    status, response_headers, body, target, body_length = _static_http_response(method, req_path)
                    connection_header = "keep-alive" if keep_alive else "close"
                    response_headers = [
                        (key, connection_header if key.lower() == "connection" else value)
                        for key, value in response_headers
                    ]

                    ctype = next((value for key, value in response_headers if key.lower() == "content-type"), "application/octet-stream")
                    note = {
                        200: "head-response" if method == "HEAD" else "static-hit",
                        403: "safe-join-rejected",
                        404: "missing-file",
                        405: "method-not-allowed",
                        500: "read-error",
                    }.get(status, "response")
                    self._log_static_http_decision(
                        method=method,
                        req_path=req_path,
                        status=status,
                        target=target,
                        ctype=ctype,
                        content_length=int(next((value for key, value in response_headers if key.lower() == "content-length"), "0") or "0"),
                        body_length=body_length,
                        note=note,
                    )
                    await _send_http_response(writer, status=status, headers=response_headers, body=body)
                    self._schedule_static_http_debug_probes(
                        writer,
                        method=method,
                        req_path=req_path,
                        status=status,
                        target=target,
                        body_length=body_length,
                    )
                    if not keep_alive:
                        return
            except Exception as e:
                self._log.debug(f"[WS-SESSION] ({self._probe_id}) front-listener client error: {e!r}")
                with contextlib.suppress(Exception):
                    body = b"Internal Server Error\n"
                    await _send_http_response(
                        writer,
                        status=500,
                        headers=_http_headers(500, len(body), "text/plain; charset=utf-8", connection="close"),
                        body=body,
                    )
            finally:
                if not upgraded:
                    with contextlib.suppress(Exception):
                        writer.close()
                        await writer.wait_closed()

        listen_sock = None
        try:
            if _strip_brackets(self._listen_host) == "::":
                listen_sock = self._create_dual_stack_listen_socket(self._listen_host, self._listen_port)
                self._server = await asyncio.start_server(
                    _handle_client,
                    sock=listen_sock,
                    ssl=ssl_ctx,
                )
                listen_sock = None
            else:
                family = _listener_family_for_host(self._listen_host)
                self._server = await asyncio.start_server(
                    _handle_client,
                    host=self._listen_host,
                    port=self._listen_port,
                    ssl=ssl_ctx,
                    family=family,
                )
        except TypeError:
            if listen_sock is not None:
                with contextlib.suppress(Exception):
                    listen_sock.close()
                listen_sock = None
            self._server = await asyncio.start_server(
                _handle_client,
                host=self._listen_host,
                port=self._listen_port,
                ssl=ssl_ctx,
            )
        except Exception:
            if listen_sock is not None:
                with contextlib.suppress(Exception):
                    listen_sock.close()
            raise

        sockets = ", ".join(str(s.getsockname()) for s in (self._server.sockets or []))
        self._log.info(
            f"[WS-SESSION] ({self._probe_id}) server listening on {sockets} path={self._ws_path}"
            + ("" if not static_root else f" (static={static_root})")
        )

    def _create_dual_stack_listen_socket(self, host: str, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            with contextlib.suppress(Exception):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "IPV6_V6ONLY"):
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            # Intentional overlay behavior: ws_bind="::" is an operator-selected
            # all-interface dual-stack listener. Bind a specific address to restrict exposure.
            sock.bind((_strip_brackets(host) or "::", int(port)))
            sock.setblocking(False)
            self._log.debug(
                "[WS-SESSION] (%s) prepared dual-stack IPv6 listen socket host=%s port=%s",
                self._probe_id,
                host,
                int(port),
            )
            return sock
        except Exception:
            with contextlib.suppress(Exception):
                sock.close()
            raise
                
    def _ensure_connect_once(self) -> None:
        if self._connecting_task is not None or not self._peer_tuple or not self._run_flag:
            return
        self._next_reconnect_attempt_monotonic = None
        host, port = self._current_peer_endpoint()
        async def _connect():
            # Keep the first bootstrap attempt on the same candidate lifecycle
            # as later reconnects.  In particular, do not let a failed first
            # IPv6 attempt leave the candidate selector at index zero while a
            # supervisor observes the disconnected state and restarts us.
            await self._connect_to(host, port)
            if self._run_flag and self._ws is None:
                self._advance_peer_candidate()
                self._start_reconnect_loop()
        self._connecting_task = self._loop.create_task(_connect())  # type: ignore

    def _start_reconnect_loop(self) -> None:
        if not self._peer_tuple or not self._run_flag:
            return
        if self._reconnect_task is not None and not self._reconnect_task.done():
            return
        self._reconnect_task = None
        async def _reconnect():
            current_reconnect_task = asyncio.current_task()
            delay = self._reconnect_retry_delay_s
            try:
                while self._run_flag:
                    self._next_reconnect_attempt_monotonic = None
                    # If TCP writer exists, exit (RTT runtime will flip overlay state)
                    if self._ws is not None:
                        return
                    host, port = self._current_peer_endpoint()
                    await self._connect_to(host, port)
                    if self._ws is not None:
                        return
                    self._advance_peer_candidate()
                    try:
                        self._next_reconnect_attempt_monotonic = time.monotonic() + delay
                        await asyncio.sleep(delay)
                    except asyncio.CancelledError:
                        return
            finally:
                self._next_reconnect_attempt_monotonic = None
                if self._reconnect_task is current_reconnect_task:
                    self._reconnect_task = None
        self._reconnect_task = self._loop.create_task(_reconnect())  # type: ignore

    def request_reconnect(self) -> bool:
        if not self._peer_tuple or not self._run_flag:
            return False
        ws = self._ws
        self._ws = None
        if self._disconnect_task:
            self._disconnect_task.cancel()
            self._disconnect_task = None
        if ws is not None:
            try:
                self._loop.create_task(ws.close())  # type: ignore[arg-type]
            except Exception:
                pass
        self._schedule_overlay_disconnect()
        self._start_reconnect_loop()
        return True

    def request_connection_rotation(self, reason: str = "") -> ConnectionRotationResult:
        if not self._peer_tuple or not self._run_flag:
            return ConnectionRotationResult(accepted=False, reason="transport_not_running")
        self._advance_peer_candidate(count_cycle=True)
        accepted = self.request_reconnect()
        return ConnectionRotationResult(
            accepted=accepted,
            reason=str(reason or "next_candidate"),
            next_epoch=int(self.connection_epoch or 0) + 1 if accepted else None,
            candidate_index=self._peer_candidate_index if accepted else None,
            candidate_cycle=self._peer_candidate_cycle if accepted else None,
            restart_required=accepted and self._peer_candidate_cycle >= 3,
        )

    def retire_server_peer_epoch(self, peer_id: int, *, reason: str = "") -> bool:
        """Close one listener peer while leaving the WebSocket listener ready."""
        if self._peer_tuple or int(peer_id) not in self._server_peers:
            return False
        self._log.warning("[WS-SESSION] (%s) retiring server peer_id=%s reason=%s", self._probe_id, peer_id, reason or "unspecified")
        try:
            self._loop.create_task(self._close_server_peer(int(peer_id)))  # type: ignore[union-attr]
            return True
        except Exception:
            return False

    def _current_peer_endpoint(self) -> Tuple[str, int]:
        if self._peer_candidates:
            host, port, _family = self._peer_candidates[self._peer_candidate_index]
            self._peer_tuple = (host, port)
            return host, port
        if self._peer_tuple is None:
            raise RuntimeError("overlay peer requires a non-empty host name")
        return self._peer_tuple

    def _advance_peer_candidate(self, *, count_cycle: bool = False) -> None:
        if len(self._peer_candidates) <= 1:
            if count_cycle:
                self._peer_candidate_cycle += 1
            return
        next_index = (self._peer_candidate_index + 1) % len(self._peer_candidates)
        if count_cycle and next_index == 0:
            self._peer_candidate_cycle += 1
        self._peer_candidate_index = next_index
        host, port, _family = self._peer_candidates[self._peer_candidate_index]
        self._peer_tuple = (host, port)

    async def _on_accept(self, ws) -> None:
        if not self._peer_tuple:
            resume_token = str(getattr(ws, "resume_token", "") or "")
            suspended = self._server_resume_registry.claim(resume_token) if resume_token else None
            if suspended is not None:
                peer_id = int(suspended["peer_id"])
                suspended["ws"] = ws
                suspended["payload_mode"] = self._resolve_inbound_ws_payload_mode(getattr(ws, "payload_mode", None))
                suspended["payload_codec"] = self._build_ws_payload_codec(suspended["payload_mode"])
                suspended["ws_frame_max_size"] = int(getattr(ws, "frame_max_size", self._ws_frame_max_size))
                suspended["rtt"] = StreamRTT(log=self._log)
                suspended["rtt_rt"] = StreamRTTRuntime(suspended["rtt"])
                suspended["rtt_seen_connected"] = False
                self._server_peers[peer_id] = suspended
                self._server_peer_by_ws_id[id(ws)] = peer_id
                self._configure_ws_socket(ws)
                suspended["rx_task"] = self._loop.create_task(self._rx_pump(ws=ws, peer_id=peer_id))  # type: ignore
                self._ws = ws
                self._rx_task = suspended["rx_task"]
                self._tx_task = suspended.get("tx_task")
                self._log.info("[WS-SESSION] (%s) resumed peer_id=%s across websocket reconnect", self._probe_id, peer_id)
                # The logical peer and its ChannelMux streams survive the
                # grace window, but its byte transport did not.  Security and
                # the outer delivery fence must see a new lower epoch so they
                # discard stale protection state and replay only records the
                # peer has not confirmed.
                self.connection_epoch += 1
                if callable(self._on_transport_epoch_change):
                    try:
                        self._on_transport_epoch_change(self.connection_epoch)
                    except Exception:
                        self._log.debug("[WS-SESSION] (%s) resume epoch callback failed", self._probe_id, exc_info=True)
                self._update_server_overlay_connected()
                return
            payload_mode = self._resolve_inbound_ws_payload_mode(getattr(ws, "payload_mode", None))
            rtt = StreamRTT(log=self._log)
            rtt_rt = StreamRTTRuntime(rtt)
            peer_id = self._alloc_server_peer_id()
            previous_peer_count = len(self._server_peers)
            self.connection_epoch += 1
            ctx = {
                "peer_id": peer_id,
                "ws": ws,
                "payload_mode": payload_mode,
                "payload_codec": self._build_ws_payload_codec(payload_mode),
                "ws_frame_max_size": int(getattr(ws, "frame_max_size", self._ws_frame_max_size)),
                "tx_queue": asyncio.Queue(),
                "tx_task": None,
                "rx_task": None,
                "rtt": rtt,
                "rtt_rt": rtt_rt,
                "rtt_seen_connected": False,
                "liveness_task": None,
                "resume_token": resume_token,
            }
            self._server_peers[peer_id] = ctx
            self._server_peer_by_ws_id[id(ws)] = peer_id
            self._configure_ws_socket(ws)
            peer = getattr(ws, "remote_address", None)
            sockname = getattr(ws, "local_address", None)
            self._log.info(
                f"[WS-SESSION] ({self._probe_id}) accept: peer_id={peer_id} local={sockname} "
                f"peer={peer} payload_mode={payload_mode} ws_frame_max_size={ctx['ws_frame_max_size']}"
            )
            self._log.info(
                "[WS-SESSION] (%s) server transport epoch=%d peer_id=%d previous_peer_count=%d",
                self._probe_id,
                self.connection_epoch,
                peer_id,
                previous_peer_count,
            )
            try:
                if isinstance(peer, tuple) and len(peer) >= 2:
                    self._peer_host, self._peer_port = peer[0], int(peer[1])
            except Exception:
                pass
            self._reset_counters()
            self._ensure_server_tx_task(ctx)
            ctx["liveness_task"] = self._loop.create_task(
                self._server_peer_initial_liveness_watchdog(peer_id)
            )
            ctx["rx_task"] = self._loop.create_task(self._rx_pump(ws=ws, peer_id=peer_id))  # type: ignore
            self._ws = ws
            self._rx_task = ctx["rx_task"]
            self._tx_task = ctx.get("tx_task")
            self._update_server_overlay_connected()
            if callable(self._on_peer_set_cb):
                try: self._on_peer_set_cb(self._peer_host, self._peer_port)
                except Exception: pass
            return

        if self._ws is not None and self._ws is not ws:
            self._log.warning(
                f"[WS-SESSION] ({self._probe_id}) rejecting overlapping client accept; "
                f"current={getattr(self._ws, 'local_address', None)} new={getattr(ws, 'local_address', None)}"
            )
            with contextlib.suppress(Exception):
                await ws.close()
            return

        had_previous_connection = self.connection_epoch > 0
        self._ws = ws
        if self._disconnect_task:
            self._disconnect_task.cancel()
            self._disconnect_task = None
        # A reconnect starts a fresh lower transport epoch.  The outer delivery
        # fence, not this socket layer, establishes application readiness.
        if had_previous_connection:
            self._overlay_connected = False
        self._rtt.reset()
        self._rtt_rt.reset()
        self._configure_ws_socket(ws)
        peer = getattr(ws, "remote_address", None)
        sockname = getattr(ws, "local_address", None)
        self._log.info(f"[WS-SESSION] ({self._probe_id}) accept: local={sockname} peer={peer}")

        try:
            if isinstance(peer, tuple) and len(peer) >= 2:
                self._peer_host, self._peer_port = peer[0], int(peer[1])
        except Exception:
            pass

        self._reset_counters()
        self._ensure_tx_task()
        # SecureLink may emit CLIENT_HELLO synchronously from the state edge;
        # make the sender available before publishing that lower socket edge.
        self._set_overlay_connected(True)
        self._log.debug(f"[WS/GUARD] ({self._probe_id}) on_accept ready; starting RX pump")
        self._rx_task = self._loop.create_task(self._rx_pump())      # type: ignore
        self._flush_early()

        if callable(self._on_peer_set_cb):
            try: self._on_peer_set_cb(self._peer_host, self._peer_port)
            except Exception: pass

    async def _close_server_peer(self, peer_id: int, *, expected_ws=None, immediate: bool = False) -> None:
        ctx = self._server_peers.get(peer_id)
        if not ctx:
            return
        if expected_ws is not None and ctx.get("ws") is not expected_ws:
            return
        resume_token = str(ctx.get("resume_token", "") or "")
        if not immediate and resume_token and self._ws_reconnect_grace_s > 0:
            self._server_peer_by_ws_id.pop(id(ctx.get("ws")), None)
            ctx["ws"] = None
            self._server_resume_registry.suspend(
                resume_token,
                ctx,
                grace_seconds=self._ws_reconnect_grace_s,
                on_expire=lambda _ctx: self._close_server_peer(peer_id, immediate=True),
            )
            if self._ws is expected_ws or self._ws is None:
                self._ws = None
            self._update_server_overlay_connected()
            return
        self._server_peers.pop(peer_id, None)
        self._server_resume_registry.discard(resume_token, ctx)
        self._server_peer_by_ws_id.pop(id(ctx.get("ws")), None)
        self._server_unregister_peer_channels(peer_id)
        rtt_rt = ctx.get("rtt_rt")
        if rtt_rt is not None:
            with contextlib.suppress(Exception):
                rtt_rt.detach()
        liveness_task = ctx.get("liveness_task")
        if liveness_task and liveness_task is not asyncio.current_task():
            liveness_task.cancel()
        if callable(self._on_peer_disconnect_cb):
            try:
                self._on_peer_disconnect_cb(peer_id)
            except Exception as e:
                self._log.debug(f"[WS-SESSION] ({self._probe_id}) peer_disconnect callback err: {e!r}")
        tx_task = ctx.get("tx_task")
        if tx_task:
            tx_task.cancel()
        rx_task = ctx.get("rx_task")
        if rx_task and rx_task is not asyncio.current_task():
            rx_task.cancel()
        ws = ctx.get("ws")
        if self._ws is ws:
            self._ws = None
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass
        self._update_server_overlay_connected()

    async def _server_peer_initial_liveness_watchdog(self, peer_id: int) -> None:
        """Discard an accepted WS peer which never becomes RTT-live."""
        await asyncio.sleep(float(self.WS_SERVER_INITIAL_LIVENESS_TIMEOUT_S))
        ctx = self._server_peers.get(int(peer_id))
        if ctx is None or bool(ctx.get("rtt_seen_connected")):
            return
        self._log.warning(
            "[WS-SESSION] (%s) server peer_id=%s did not establish RTT liveness in %.1fs; closing stale peer %s",
            self._probe_id,
            peer_id,
            self.WS_SERVER_INITIAL_LIVENESS_TIMEOUT_S,
            self._server_peer_transport_diag(ctx),
        )
        await self._close_server_peer(int(peer_id))

    def _on_server_peer_rtt_state(self, peer_id: int, connected: bool) -> None:
        """Close a server peer that was live but stopped answering RTT probes."""
        ctx = self._server_peers.get(int(peer_id))
        if ctx is None:
            return
        if connected:
            ctx["rtt_seen_connected"] = True
            self._update_server_overlay_connected()
            return
        if not bool(ctx.get("rtt_seen_connected")):
            # The initial false state is expected while the first PING/PONG
            # establishes the transport. The SecureLink handshake watchdog
            # remains responsible for a peer that never authenticates.
            return
        self._log.warning(
            "[WS-SESSION] (%s) server peer_id=%s lost RTT liveness; closing stale peer %s",
            self._probe_id,
            peer_id,
            self._server_peer_transport_diag(ctx),
        )
        try:
            self._loop.create_task(self._close_server_peer(int(peer_id)))  # type: ignore[union-attr]
        except Exception:
            pass

    async def _connect_to(self, host: str, port: int) -> None:
        if not self._run_flag:
            return
        async with self._client_connect_lock:
            if self._ws is not None:
                self._log.info(
                    f"[WS-SESSION] ({self._probe_id}) skipping connect because client websocket is already active"
                )
                return
            try:
                import websockets
            except Exception:
                self._log.error("websockets package is required for WebSocketSession")
                self._connecting_task = None
                return

            ssl_ctx = None
            scheme = "wss" if self._use_tls else "ws"
            if self._use_tls:
                import ssl
                ssl_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)

            selected_target_host = _strip_brackets(str(host or ""))
            configured_peer_hosts = _split_configured_peer_hosts(self._peer_name_host)
            configured_peer_is_multi = not self._ws_peer_addresses and len(configured_peer_hosts) > 1
            configured_uri_host = _strip_brackets(self._peer_name_host or "")
            logical_target_host = (
                configured_uri_host
                if self._ws_peer_addresses
                else (selected_target_host if configured_peer_is_multi else (configured_uri_host or selected_target_host))
            )

            uri_host = logical_target_host
            if ":" in uri_host:
                uri_host = f"[{uri_host}]"
            uri_port = int(self._peer_name_port or port)
            uri = f"{scheme}://{uri_host}:{uri_port}{self._ws_path}"
            subprotocols = [self._ws_subprotocol] if self._ws_subprotocol else None
            connect_kwargs = {}
            proxy_sock = None
            proxy_target_host = selected_target_host if (self._ws_peer_addresses or configured_peer_is_multi) else logical_target_host
            proxy_target_port = uri_port
            proxy_endpoint = None
            if self._proxy_feature_enabled():
                try:
                    proxy_endpoint = self._get_ws_proxy_endpoint(proxy_target_host, proxy_target_port)
                except Exception as exc:
                    raise _WsConnectionBootstrapError(
                        "proxy_negotiation_failed",
                        self._format_connection_failure_detail(exc),
                    ) from exc
            try:
                if proxy_endpoint is not None:
                    proxy_open_task: Optional[asyncio.Task[socket.socket]] = None
                    try:
                        proxy_open_task = self._loop.create_task(  # type: ignore[arg-type]
                            self._open_ws_proxy_socket(proxy_target_host, proxy_target_port)
                        )
                        done, _pending = await asyncio.wait({proxy_open_task}, timeout=self._ws_connect_timeout_s)
                        if proxy_open_task not in done:
                            proxy_open_task.cancel()

                            def _cleanup_late_proxy_socket(task: asyncio.Task[socket.socket]) -> None:
                                if task.cancelled():
                                    return
                                with contextlib.suppress(Exception):
                                    late_sock = task.result()
                                    late_sock.close()

                            proxy_open_task.add_done_callback(_cleanup_late_proxy_socket)
                            raise _WsConnectionBootstrapError(
                                "proxy_negotiation_failed",
                                f"timed out opening proxy tunnel after {self._ws_connect_timeout_s:.1f}s",
                            )
                        connect_kwargs["sock"] = proxy_sock = proxy_open_task.result()
                    except _WsConnectionBootstrapError:
                        raise
                    except asyncio.TimeoutError as exc:
                        raise _WsConnectionBootstrapError(
                            "proxy_negotiation_failed",
                            f"timed out opening proxy tunnel after {self._ws_connect_timeout_s:.1f}s",
                        ) from exc
                    except Exception as exc:
                        raise _WsConnectionBootstrapError(
                            "proxy_negotiation_failed",
                            self._format_connection_failure_detail(exc),
                        ) from exc
                    if ssl_ctx is not None:
                        connect_kwargs["server_hostname"] = logical_target_host
                elif self._peer_name_host and (configured_peer_is_multi or self._peer_name_host != host or uri_port != int(port)):
                    connect_kwargs["host"] = selected_target_host
                    connect_kwargs["port"] = int(port)
                    if ssl_ctx is not None:
                        connect_kwargs["server_hostname"] = logical_target_host

                had_previous_connection = self.connection_epoch > 0
                if connect_kwargs.get("sock") is not None:
                    self._log.info(
                        f"[WS-SESSION] ({self._probe_id}) connecting to {uri} through proxy "
                        f"{proxy_endpoint[0]}:{proxy_endpoint[1]} auth={self._ws_proxy_auth}"
                    )
                elif connect_kwargs:
                    self._log.info(f"[WS-SESSION] ({self._probe_id}) connecting to {uri} via {host}:{int(port)}")
                else:
                    self._log.info(f"[WS-SESSION] ({self._probe_id}) connecting to {uri}")
                if connect_kwargs.get("sock") is None:
                    self._log.debug(
                        f"[WS-SESSION] ({self._probe_id}) using direct HTTP preflight before websocket upgrade"
                    )
                    try:
                        await self._load_default_http_page(
                            host=host,
                            port=int(port),
                            ssl_ctx=ssl_ctx,
                            server_hostname=connect_kwargs.get("server_hostname", self._peer_name_host or None),
                            host_header=uri_host.strip("[]"),
                        )
                    except Exception as exc:
                        if isinstance(exc, _WsConnectionBootstrapError):
                            raise
                        if isinstance(exc, socket.gaierror):
                            raise _WsConnectionBootstrapError(
                                "dns_resolution_failed",
                                self._format_connection_failure_detail(exc),
                            ) from exc
                        raise _WsConnectionBootstrapError(
                            "http_preflight_failed",
                            self._format_connection_failure_detail(exc),
                        ) from exc
                else:
                    self._log.debug(f"[WS-SESSION] ({self._probe_id}) skipping HTTP preflight because proxy tunneling is active")
                # websockets performs its own environment proxy discovery
                # unless it is explicitly disabled. ``ws_proxy_mode=off``
                # must remain direct even when the process inherited a proxy.
                if self._ws_proxy_mode == "off":
                    connect_kwargs["proxy"] = None
                t0 = time.perf_counter()
                with self._suspend_library_proxy_env():
                    connect_kwargs.update(self._build_ws_upgrade_headers(websockets.connect, include_resume_token=True))
                    ws = await websockets.connect(
                        uri,
                        ssl=ssl_ctx,
                        subprotocols=subprotocols,
                        # A peer advertising an oversized frame must not be
                        # able to turn a compatibility mismatch into an
                        # availability failure.  Receive it, emit a warning
                        # below, and let the overlay codec decide whether it
                        # is valid.  The advertised/configured size remains
                        # the sender-side target and a server-peer limit.
                        max_size=None,
                        compression=self._ws_compression,
                        ping_interval=None,    # we run our own RTT ping
                        ping_timeout=None,
                        **connect_kwargs,
                    )
                if self._ws is not None:
                    self._log.warning(
                        f"[WS-SESSION] ({self._probe_id}) connected stale websocket after another client websocket became active; closing replacement"
                    )
                    with contextlib.suppress(Exception):
                        await ws.close()
                    return
                dt = (time.perf_counter() - t0) * 1000.0
                local = getattr(ws, "local_address", None)
                remote = getattr(ws, "remote_address", None)
                self._clear_connection_failure()
                self._log.info(f"[WS-SESSION] ({self._probe_id}) connected in {dt:.1f} ms local={local} peer={remote}")
                if had_previous_connection:
                    stale_frames = len(self._early_buf)
                    stale_bytes = int(self._early_buf_bytes or 0)
                    while True:
                        try:
                            wire, _on_sent = self._tx_queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                        stale_frames += 1
                        stale_bytes += len(wire)
                        with contextlib.suppress(Exception):
                            self._tx_queue.task_done()
                    if stale_frames > 0 or stale_bytes > 0:
                        self._log.info(
                            f"[WS/TX] ({self._probe_id}) dropping stale early-buf on transport epoch change "
                            f"frames={stale_frames} bytes={stale_bytes}"
                        )
                    self._early_buf.clear()
                    self._early_buf_bytes = 0
                    self._early_deadline = 0.0
                await self._on_accept(ws)
                if self._ws is ws:
                    self.connection_epoch += 1
                    self._log.debug("[WS-SESSION] (%s) transport epoch=%d", self._probe_id, self.connection_epoch)
                    # A grace-window replacement retains the same logical WS
                    # peer (identified by the upgrade resume token), so the
                    # mux must retain its live TCP channels. Longer/disabled
                    # grace keeps the established hard-resync behavior.
                    if had_previous_connection and self._ws_reconnect_grace_s <= 0 and callable(self._on_transport_epoch_change):
                        try:
                            self._on_transport_epoch_change(self.connection_epoch)
                        except Exception:
                            pass
                if self._peer_name_host:
                    self._peer_host = str(host)
                    self._peer_port = int(port)
                    if callable(self._on_peer_set_cb):
                        try: self._on_peer_set_cb(self._peer_host, self._peer_port)
                        except Exception: pass
            except Exception as e:
                if proxy_sock is not None:
                    with contextlib.suppress(Exception):
                        proxy_sock.close()
                failure_reason, failure_detail = self._classify_connect_failure(
                    e,
                    proxy_active=proxy_endpoint is not None,
                )
                self._record_connection_failure(failure_reason, failure_detail)
                self._log.warning(f"[WS-SESSION] ({self._probe_id}) connect failed to {uri}: {e!r}")
            finally:
                self._connecting_task = None

    # --- counters / logging ----------------------------------------------------
    def _reset_counters(self) -> None:
        self._rx_bytes = self._tx_bytes = 0
        self._rx_crc32 = self._tx_crc32 = 0
        self._last_rx_ns = 0
        self._log.debug(f"[WS/CTR] ({self._probe_id}) reset (RX=0 CRC=0x00000000, TX=0 CRC=0x00000000)")

    def _log_counters(self, direction: str) -> None:
        self._log.log(
            self._ctr_log_level,
            f"[WS/CTR] ({self._probe_id}) {direction} "
            f"TX={self._tx_bytes} CRC32_TX=0x{self._tx_crc32:08x} "
            f"RX={self._rx_bytes} CRC32_RX=0x{self._rx_crc32:08x}"
        )

    def _bump_tx(self, data: bytes) -> None:
        self._tx_bytes += len(data)
        self._tx_crc32 = self._z.crc32(data, self._tx_crc32) & 0xFFFFFFFF
        self._log_counters("UPDATE")

    def _bump_rx(self, data: bytes) -> None:
        self._rx_bytes += len(data)
        self._rx_crc32 = self._z.crc32(data, self._rx_crc32) & 0xFFFFFFFF
        self._last_rx_ns = time.monotonic_ns()
        self._log_counters("UPDATE")

    # --- early buffer ----------------------------------------------------------
    def _buffer_early(self, wire: bytes, on_sent: Optional[Callable[[], None]] = None) -> None:
        now = time.time()
        if self._early_deadline and now > self._early_deadline:
            self._log.info(f"[WS/TX] ({self._probe_id}) early-buf TTL expired; discarding {self._early_buf_bytes}B")
            self._early_buf.clear()
            self._early_buf_bytes = 0
        self._early_deadline = now + self._early_ttl

        self._early_buf.append((bytes(wire), on_sent))
        self._early_buf_bytes += len(wire)
        while self._early_buf_bytes > self._early_max and self._early_buf:
            dropped, _ = self._early_buf.popleft()
            self._early_buf_bytes -= len(dropped)
            self._log.info(
                f"[WS/TX] ({self._probe_id}) early-buf capped: dropped={len(dropped)} keep={self._early_buf_bytes} cap={self._early_max}"
            )

    def _flush_early(self) -> None:
        if not self._early_buf or not self._ws:
            return
        try:
            pending = list(self._early_buf)
            self._log.info(
                f"[WS/TX] ({self._probe_id}) flushing early-buf frames={len(pending)} bytes={self._early_buf_bytes}"
            )
            for wire, on_sent in pending:
                self._schedule_send(wire, on_sent=on_sent)
        except Exception as e:
            self._log.info(f"[WS/TX] ({self._probe_id}) flush error: {e!r}")
        finally:
            self._early_buf.clear()
            self._early_buf_bytes = 0
            self._early_deadline = 0.0

    # --- sending helpers -------------------------------------------------------
    def _ensure_tx_task(self) -> None:
        if self._tx_task is not None or not self._ws:
            return

        async def _tx_loop():
            try:
                while True:
                    wire, on_sent = await self._tx_queue.get()
                    try:
                        if not self._ws:
                            continue
                        self._tx_inflight = True
                        send_coro = self._ws.send(self._ws_payload_codec.encode(wire))
                        if self._ws_send_timeout_s > 0:
                            await asyncio.wait_for(send_coro, timeout=self._ws_send_timeout_s)
                        else:
                            await send_coro
                        self._bump_tx(wire)
                        if callable(on_sent):
                            try:
                                on_sent()
                            except Exception:
                                pass
                    except asyncio.TimeoutError:
                        self._log.warning(
                            f"[WS/TX] ({self._probe_id}) send timeout after {self._ws_send_timeout_s:.3f}s; "
                            f"forcing reconnect {self._client_transport_diag()}"
                        )
                        try:
                            await asyncio.wait_for(self._ws.close(), timeout=1.0)
                        except Exception:
                            pass
                    except Exception as e:
                        self._log.info(f"[WS/TX] ({self._probe_id}) send error: {e!r}")
                    finally:
                        self._tx_inflight = False
                        self._tx_queue.task_done()
            except asyncio.CancelledError:
                return

        self._tx_task = self._loop.create_task(_tx_loop())  # type: ignore

    def _ensure_server_tx_task(self, ctx: dict) -> None:
        if ctx.get("tx_task") is not None or not ctx.get("ws"):
            return

        async def _tx_loop():
            q = ctx["tx_queue"]
            try:
                while True:
                    wire, on_sent = await q.get()
                    ws = ctx.get("ws")
                    try:
                        if ws is None:
                            continue
                        ctx["tx_inflight"] = True
                        _payload_mode, payload_codec = self._resolve_ws_codec_context(ctx)
                        send_coro = ws.send(payload_codec.encode(wire))
                        if self._ws_send_timeout_s > 0:
                            await asyncio.wait_for(send_coro, timeout=self._ws_send_timeout_s)
                        else:
                            await send_coro
                        self._bump_tx(wire)
                        if callable(on_sent):
                            try:
                                on_sent()
                            except Exception:
                                pass
                    except asyncio.TimeoutError:
                        self._log.warning(
                            f"[WS/TX] ({self._probe_id}) server peer_id={ctx['peer_id']} send timeout after "
                            f"{self._ws_send_timeout_s:.3f}s; closing peer {self._server_peer_transport_diag(ctx)}"
                        )
                        await self._close_server_peer(ctx["peer_id"])
                        return
                    except Exception as e:
                        self._log.info(f"[WS/TX] ({self._probe_id}) server peer_id={ctx['peer_id']} send error: {e!r}")
                    finally:
                        ctx["tx_inflight"] = False
                        q.task_done()
            except asyncio.CancelledError:
                return

        ctx["tx_task"] = self._loop.create_task(_tx_loop())  # type: ignore

    def _schedule_send(self, wire: bytes, on_sent: Optional[Callable[[], None]] = None) -> None:
        if not self._ws:
            return
        self._ensure_tx_task()
        self._tx_queue.put_nowait((bytes(wire), on_sent))

    def _schedule_server_send(self, ctx: dict, wire: bytes, on_sent: Optional[Callable[[], None]] = None) -> None:
        if not ctx.get("ws"):
            return
        self._ensure_server_tx_task(ctx)
        ctx["tx_queue"].put_nowait((bytes(wire), on_sent))

    def _configure_ws_socket(self, ws) -> None:
        try:
            transport = getattr(ws, "transport", None)
            sock = transport.get_extra_info("socket") if transport else None
            if not sock:
                return
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self._log.info(f"[WS-SESSION] ({self._probe_id}) SO_KEEPALIVE=1 set")
            user_timeout = self._ws_tcp_user_timeout_ms
            tcp_user_timeout = getattr(socket, "TCP_USER_TIMEOUT", None)
            if user_timeout > 0 and tcp_user_timeout is not None:
                sock.setsockopt(socket.IPPROTO_TCP, tcp_user_timeout, user_timeout)
                self._log.info(
                    f"[WS-SESSION] ({self._probe_id}) TCP_USER_TIMEOUT={user_timeout}ms set"
                )
        except Exception as e:
            self._log.debug(f"[WS-SESSION] ({self._probe_id}) socket sockopt failed: {e!r}")


    def _notify_peer_tx(self, nbytes: int) -> None:
        if self._on_peer_tx:
            try:
                self._on_peer_tx(nbytes)
            except Exception:
                pass

    def _schedule_overlay_disconnect(self) -> None:
        if self._disconnect_task or not self._run_flag:
            return
        if self._ws_reconnect_grace_s <= 0:
            self._set_overlay_connected(False)
            return

        async def _delayed_disconnect():
            try:
                await asyncio.sleep(self._ws_reconnect_grace_s)
                if self._ws is None:
                    self._set_overlay_connected(False)
            except asyncio.CancelledError:
                return
            finally:
                self._disconnect_task = None

        self._disconnect_task = self._loop.create_task(_delayed_disconnect())  # type: ignore

    def _decode_ws_message(self, msg, *, ctx: Optional[dict] = None) -> Optional[bytes]:
        payload_mode, payload_codec = self._resolve_ws_codec_context(ctx)
        if isinstance(msg, str):
            try:
                return payload_codec.decode(msg)
            except Exception as e:
                self._log.debug(f"[WS/RX] ({self._probe_id}) invalid {payload_mode} text frame: {e!r}")
                return None
        try:
            return payload_codec.decode(msg)
        except Exception as e:
            self._log.debug(f"[WS/RX] ({self._probe_id}) invalid {payload_mode} frame: {e!r}")
            return None

    async def _load_default_http_page(
        self,
        *,
        host: str,
        port: int,
        ssl_ctx=None,
        server_hostname: Optional[str] = None,
        host_header: Optional[str] = None,
    ) -> None:
        request_host = host_header or server_hostname or host
        reader = None
        writer = None
        try:
            self._log.debug(
                f"[WS-SESSION] ({self._probe_id}) HTTP preflight GET / start "
                f"host={host} port={int(port)} request_host={request_host} tls={bool(ssl_ctx)}"
            )
            open_kwargs = {}
            if ssl_ctx is not None:
                open_kwargs["ssl"] = ssl_ctx
                open_kwargs["server_hostname"] = server_hostname or request_host
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host=host, port=port, **open_kwargs),
                    timeout=self._ws_connect_timeout_s,
                )
            except asyncio.TimeoutError as exc:
                raise _WsConnectionBootstrapError(
                    "http_channel_open_failed",
                    f"timed out opening HTTP preflight channel after {self._ws_connect_timeout_s:.1f}s",
                ) from exc
            except Exception as exc:
                if isinstance(exc, socket.gaierror):
                    raise _WsConnectionBootstrapError(
                        "dns_resolution_failed",
                        self._format_connection_failure_detail(exc),
                    ) from exc
                raise _WsConnectionBootstrapError(
                    "http_channel_open_failed",
                    self._format_connection_failure_detail(exc),
                ) from exc
            request = (
                "GET / HTTP/1.1\r\n"
                f"Host: {request_host}\r\n"
                "Connection: close\r\n"
                "Accept: text/html,application/xhtml+xml\r\n"
                "User-Agent: ObstacleBridge-ws-preflight/1.0\r\n"
                "\r\n"
            ).encode("ascii")
            writer.write(request)
            await writer.drain()
            try:
                status_line = await asyncio.wait_for(reader.readline(), timeout=self._ws_connect_timeout_s)
            except asyncio.TimeoutError as exc:
                raise _WsConnectionBootstrapError(
                    "http_preflight_failed",
                    f"timed out waiting for HTTP preflight response after {self._ws_connect_timeout_s:.1f}s",
                ) from exc
            if not status_line:
                raise _WsConnectionBootstrapError("http_preflight_failed", "empty HTTP response")
            parts = status_line.decode("iso-8859-1", "replace").strip().split(" ", 2)
            status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            response_headers: Dict[str, str] = {}
            while True:
                try:
                    line = await asyncio.wait_for(reader.readline(), timeout=self._ws_connect_timeout_s)
                except asyncio.TimeoutError as exc:
                    raise _WsConnectionBootstrapError(
                        "http_preflight_failed",
                        f"timed out reading HTTP preflight headers after {self._ws_connect_timeout_s:.1f}s",
                    ) from exc
                if not line or line in (b"\r\n", b"\n"):
                    break
                header_text = line.decode("iso-8859-1", "replace")
                if ":" not in header_text:
                    continue
                key, value = header_text.split(":", 1)
                response_headers[key.strip().lower()] = value.strip()
            try:
                body = await asyncio.wait_for(reader.read(), timeout=self._ws_connect_timeout_s)
            except asyncio.TimeoutError as exc:
                raise _WsConnectionBootstrapError(
                    "http_preflight_failed",
                    f"timed out downloading HTTP preflight body after {self._ws_connect_timeout_s:.1f}s",
                ) from exc
            content_length_header = response_headers.get("content-length", "")
            content_length = int(content_length_header) if content_length_header.isdigit() else None
            if content_length is not None and len(body) != content_length:
                raise _WsConnectionBootstrapError(
                    "http_preflight_failed",
                    f"incomplete HTTP body {len(body)}/{content_length} for status {status_code}",
                )
            self._log.debug(
                f"[WS-SESSION] ({self._probe_id}) HTTP preflight GET / response "
                f"status={status_code} content_length={content_length if content_length is not None else '-'} "
                f"body_bytes={len(body)}"
            )
            if status_code != 200:
                self._log.debug(
                    f"[WS-SESSION] ({self._probe_id}) refusing websocket upgrade because "
                    f"HTTP preflight returned status={status_code}"
                )
                raise _WsConnectionBootstrapError(
                    "http_preflight_failed",
                    f"unexpected HTTP status {status_code}",
                )
            self._log.debug(
                f"[WS-SESSION] ({self._probe_id}) HTTP preflight GET / ok "
                f"status={status_code} downloaded_body_bytes={len(body)}"
            )
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()

    def _send_ping_frame(self, ping_payload: bytes) -> None:
        """
        Called by StreamRTTRuntime. Sends a PING control frame if WS exists.
        """
        if not self._peer_tuple:
            return
        if not self._ws:
            return

        body = bytes([self._K_PING]) + ping_payload

        # Guard log (tx_ns, echo_ns) for quick visibility
        try:
            if len(ping_payload) >= 16:
                tx_ns, echo_ns = struct.unpack(">QQ", ping_payload[:16])
                self._log.debug(f"[WS/GUARD] ({self._probe_id}) PING tx: tx_ns={tx_ns} echo_ns={echo_ns}")
        except Exception:
            pass

        self._schedule_send(body, on_sent=lambda: self._notify_peer_tx(len(body)))
        self._log.debug(f"[WS/TX] ({self._probe_id}) PING queued")
            
    def _send_pong_frame(self, echo_tx_ns: int) -> None:
        if not self._ws:
            return

        body = bytes([self._K_PONG]) + self._rtt.build_pong_bytes(echo_tx_ns)

        # Guard log
        self._log.debug(f"[WS/GUARD] ({self._probe_id}) PONG tx: echo_tx_ns={echo_tx_ns}")

        self._schedule_send(body, on_sent=lambda: self._notify_peer_tx(len(body)))
        self._log.debug(f"[WS/TX] ({self._probe_id}) PONG queued")

    def _send_ping_frame_for_peer(self, peer_id: int, ping_payload: bytes) -> None:
        ctx = self._server_peers.get(peer_id)
        if not isinstance(ctx, dict) or not ctx.get("ws"):
            return
        body = bytes([self._K_PING]) + ping_payload
        self._log.debug(f"[WS/TX] ({self._probe_id}) peer_id={peer_id} PING queued")
        self._schedule_server_send(ctx, body, on_sent=lambda: self._notify_peer_tx(len(body)))

    def _send_pong_frame_server(self, ctx: dict, echo_tx_ns: int) -> None:
        rtt = ctx.get("rtt") if isinstance(ctx, dict) else None
        if rtt is None:
            return
        body = bytes([self._K_PONG]) + rtt.build_pong_bytes(echo_tx_ns)
        self._log.debug(f"[WS/GUARD] ({self._probe_id}) PONG tx peer_id={ctx['peer_id']}: echo_tx_ns={echo_tx_ns}")
        self._schedule_server_send(ctx, body, on_sent=lambda: self._notify_peer_tx(len(body)))

    # --- RX pump ---------------------------------------------------------------
    async def _rx_pump(self, ws=None, peer_id: Optional[int] = None) -> None:
        client_mode = self._peer_tuple is not None
        active_ws = self._ws if ws is None else ws
        ctx = self._server_peers.get(peer_id) if (not client_mode and peer_id is not None) else None
        suffix = "" if peer_id is None else f" peer_id={peer_id}"
        self._log.debug(f"[WS/RX] ({self._probe_id}) pump start{suffix}")
        try:
            while True:
                if active_ws is None:
                    return
                msg = await active_ws.recv()  # type: ignore
                if client_mode and self._ws_frame_max_size > 0:
                    encoded_size = len(msg.encode("utf-8")) if isinstance(msg, str) else len(msg)
                    if encoded_size > self._ws_frame_max_size:
                        self._log.warning(
                            "[WS/RX] (%s) accepting oversized peer WebSocket message "
                            "encoded_bytes=%d advertised_limit=%d; peer should honor "
                            "X-ObstacleBridge-WS-Max-Size",
                            self._probe_id,
                            encoded_size,
                            self._ws_frame_max_size,
                        )
                b = self._decode_ws_message(msg, ctx=ctx)
                if b is None:
                    continue
                if not b:
                    continue

                self._bump_rx(b)
                if ctx is not None:
                    try:
                        ctx["last_incoming_wall_ns"] = time.monotonic_ns()
                    except Exception:
                        pass
                if self._on_peer_rx:
                    try: self._on_peer_rx(len(b))
                    except Exception: pass

                kind = b[0]
                payload = b[1:]

                if kind == self._K_APP:
                    try:
                        if len(payload) >= self._MUX_HDR.size:
                            mux_chan, proto_i, _counter, mtype_i, dlen = self._MUX_HDR.unpack(payload[:self._MUX_HDR.size])
                            if int(proto_i) == 2:
                                self._log.info(
                                    "[WS/APP] (%s) dispatch peer_id=%s chan=%s proto=tcp mtype=%s payload_len=%s total_len=%s",
                                    self._probe_id,
                                    peer_id,
                                    mux_chan,
                                    mtype_i,
                                    dlen,
                                    len(payload),
                                )
                    except Exception:
                        pass
                    if not client_mode and peer_id is not None and not self._app_payload_passthrough:
                        payload = self._server_rewrite_inbound_app(peer_id, payload)
                    if self._on_app_from_peer_bytes:
                        try: self._on_app_from_peer_bytes(len(payload))
                        except Exception: pass
                    if callable(self._on_app):
                        try:
                            self._on_app(payload, peer_id=peer_id)
                        except TypeError:
                            try:
                                self._on_app(payload)
                            except Exception as e:
                                self._log.debug(f"[WS/RX] ({self._probe_id}) app callback err: {e!r}")
                        except Exception as e:
                            self._log.debug(f"[WS/RX] ({self._probe_id}) app callback err: {e!r}")

                elif kind == self._K_PING:
                    if len(payload) >= 16:
                        tx_ns, echo_ns = struct.unpack(">QQ", payload[:16])

                        # Guard log: we received PING (both original tx_ns and echo_ns)
                        self._log.debug(f"[WS/GUARD] ({self._probe_id}) PING rx: tx_ns={tx_ns} echo_ns={echo_ns}")

                        if client_mode:
                            self._rtt.on_ping_received(tx_ns)
                            if echo_ns:
                                # Courtesy update
                                self._rtt.on_pong_received(echo_ns)
                            self._send_pong_frame(tx_ns)
                        elif ctx is not None:
                            ctx_rtt = ctx.get("rtt")
                            if ctx_rtt is not None:
                                ctx_rtt.on_ping_received(tx_ns)
                                if echo_ns:
                                    ctx_rtt.on_pong_received(echo_ns)
                            self._send_pong_frame_server(ctx, tx_ns)
                    else:
                        self._log.debug(f"[WS/RX] ({self._probe_id}) malformed PING len={len(payload)}")

                elif kind == self._K_PONG:
                    if len(payload) >= 8:
                        (echo_tx_ns,) = struct.unpack(">Q", payload[:8])

                        # Take the sample before state flip for better logging
                        sample_ms = (time.monotonic_ns() - int(echo_tx_ns)) / 1e6

                        if client_mode:
                            self._rtt.on_pong_received(echo_tx_ns)

                            # Guard log: PONG received with the measured RTT sample
                            self._log.debug(f"[WS/GUARD] ({self._probe_id}) PONG rx: echo_tx_ns={echo_tx_ns} sample_ms={sample_ms:.3f}")

                            # Fast nudge (state transition)
                            was = self._overlay_connected
                            now = self._rtt.is_connected()
                            if now != was:
                                self._set_overlay_connected(now)
                        elif ctx is not None:
                            ctx_rtt = ctx.get("rtt")
                            if ctx_rtt is not None:
                                ctx_rtt.on_pong_received(echo_tx_ns)
                            self._log.debug(
                                f"[WS/GUARD] ({self._probe_id}) PONG rx peer_id={ctx['peer_id']}: "
                                f"echo_tx_ns={echo_tx_ns} sample_ms={sample_ms:.3f}"
                            )
                    elif client_mode:
                        self._log.debug(f"[WS/RX] ({self._probe_id}) malformed PONG len={len(payload)}")
                    elif ctx is not None:
                        self._log.debug(f"[WS/RX] ({self._probe_id}) malformed PONG peer_id={ctx['peer_id']} len={len(payload)}")

                else:
                    self._log.debug(f"[WS/RX] ({self._probe_id}) unknown KIND=0x{kind:02x} n={len(b)}")

        except asyncio.CancelledError:
            self._log.debug(f"[WS/RX] ({self._probe_id}) cancelled")
            return
        except Exception as e:
            diag = self._client_transport_diag() if client_mode else self._server_peer_transport_diag(ctx)
            self._log.info(f"[WS/RX] ({self._probe_id}) pump error/close{suffix}: {e!r} {diag}")
        finally:
            if client_mode:
                try:
                    if self._ws is active_ws and active_ws:
                        await active_ws.close()   # type: ignore
                except Exception:
                    pass
                if self._ws is active_ws:
                    self._ws = None
                    self._schedule_overlay_disconnect()
                    if self._peer_tuple:
                        self._start_reconnect_loop()
                else:
                    self._log.debug(
                        f"[WS/RX] ({self._probe_id}) stale client pump ignored during newer transport handover"
                    )
            elif peer_id is not None:
                await self._close_server_peer(peer_id, expected_ws=active_ws)
            self._log.debug(f"[WS/RX] ({self._probe_id}) pump stop{suffix}")

    # --- overlay state (RTT-driven) -------------------------------------------
    def _on_rtt_state_change(self, connected: bool) -> None:
        self._set_overlay_connected(connected)

    def _set_overlay_connected(self, v: bool) -> None:
        if self._overlay_connected == v:
            return
        self._overlay_connected = v
        epoch = int(self.connection_epoch or 0)
        if v and epoch <= 0:
            self.connection_epoch = 1
            epoch = 1
        self._connection_lifecycle.transition(
            ConnectionState.CONNECTED if v else ConnectionState.DISCONNECTED,
            epoch,
            "transport_connected" if v else "transport_disconnected",
        )
        mode = "RTT" if self._peer_tuple else "peer-count"
        self._log.info(f"[WS-SESSION] ({self._probe_id}) overlay -> {'CONNECTED' if v else 'DISCONNECTED'} ({mode})")
        if v and callable(self._on_peer_set_cb):
            try: self._on_peer_set_cb(self._peer_host, self._peer_port)
            except Exception: pass
        if callable(self._on_state):
            try: self._on_state(v)
            except Exception: pass

    def reset_connection_rotation_cycles(self) -> None:
        self._peer_candidate_cycle = 0

# -----------------------------------------------------------------------------


def now_ns() -> int:
    return time.monotonic_ns()
