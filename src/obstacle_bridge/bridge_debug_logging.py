from __future__ import annotations

import argparse
import contextlib
import logging
import logging.handlers
import os
import pathlib
import sys
import time
from collections import deque
from typing import Deque, Optional

from .runtime_metrics import bounded_runtime_scope

DEFAULT_ADMIN_WEB_LOG_MAX_LINES = 1200
DEFAULT_FILE_LOG_MAX_BYTES = 1_048_576
DEFAULT_FILE_LOG_TAIL_MAX_BYTES = 256 * 1024
DEFAULT_FILE_LOG_TAIL_BLOCK_BYTES = 16 * 1024
DEBUG_LOG_RING: Deque[str] = deque(maxlen=DEFAULT_ADMIN_WEB_LOG_MAX_LINES)
_RUNTIME_TIMING_CALLBACK = None
_LOG_LEVEL_PLACEHOLDERS = frozenset({"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"})


def set_runtime_timing_callback(callback) -> None:
    """Install the aggregate logging timing sink owned by the active runner."""
    global _RUNTIME_TIMING_CALLBACK
    _RUNTIME_TIMING_CALLBACK = callback


def instrument_logging_handler(handler: logging.Handler) -> logging.Handler:
    """Time one configured standard sink without changing logging semantics."""
    original_emit = handler.emit

    def emit(record: logging.LogRecord) -> None:
        with bounded_runtime_scope(_RUNTIME_TIMING_CALLBACK, "logging"):
            original_emit(record)

    handler.emit = emit  # type: ignore[assignment]
    return handler


def configure_debug_log_ring(max_lines: int) -> None:
    global DEBUG_LOG_RING
    limit = max(1, int(max_lines))
    DEBUG_LOG_RING = deque(DEBUG_LOG_RING, maxlen=limit)


def read_log_tail(path: str, limit: int, *, maximum_bytes: int = DEFAULT_FILE_LOG_TAIL_MAX_BYTES) -> list[str]:
    """Return recent file-log lines without allocating the complete file."""
    wanted = max(1, min(int(limit), 1000))
    budget = max(1, int(maximum_bytes))
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            offset = handle.tell()
            chunks: list[bytes] = []
            size = 0
            while offset > 0 and size < budget:
                count = min(DEFAULT_FILE_LOG_TAIL_BLOCK_BYTES, offset, budget - size)
                offset -= count
                handle.seek(offset)
                chunk = handle.read(count)
                chunks.append(chunk)
                size += len(chunk)
                if sum(chunk.count(b"\n") for chunk in chunks) > wanted:
                    break
        data = b"".join(reversed(chunks))
        if offset > 0:
            marker = data.find(b"\n")
            data = data[marker + 1:] if marker >= 0 else b""
        return data.decode("utf-8", errors="replace").splitlines()[-wanted:]
    except Exception:
        return []


def debug_print(msg: str):
    """Write a timestamped debug line to stderr, never crashing."""
    try:
        now = time.time()
        t = time.localtime(now)
        ms = int((now - int(now)) * 1000)
        ts = f"{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}.{ms:03d}"
        sys.stderr.write(f"[{ts}] {msg}\n")
        sys.stderr.flush()
    except Exception:
        pass


class DebugToStderrHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        with bounded_runtime_scope(_RUNTIME_TIMING_CALLBACK, "logging"):
            try:
                if record.levelno <= logging.DEBUG:
                    debug_print(self.format(record))
            except Exception:
                pass


class InMemoryDebugLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        with bounded_runtime_scope(_RUNTIME_TIMING_CALLBACK, "logging"):
            try:
                DEBUG_LOG_RING.append(self.format(record))
            except Exception:
                pass


class DebugLoggingConfigurator:
    """
    Self-contained logging configurator (Option A):
    - Console handler to STDOUT at --console-level (default INFO)
    - Optional file handler (--log-file) at --file-level (default: --log)
    - Optional "route DEBUG to stderr" mirror (DebugToStderrHandler), default OFF
    """

    @staticmethod
    def register_cli(p: argparse.ArgumentParser) -> None:
        def _has(opt: str) -> bool:
            try:
                return any(opt in a.option_strings for a in p._actions)
            except Exception:
                return False

        if not _has("--log"):
            p.add_argument(
                "--log",
                default="WARNING",
                help="logging level (default WARNING; try INFO or DEBUG) be aware of --console-level and --file-level",
            )
        if not _has("--log-file"):
            p.add_argument(
                "--log-file",
                default=None,
                help="file path to also write logs enabled by --log",
            )
        if not _has("--log-file-max-bytes"):
            p.add_argument(
                "--log-file-max-bytes",
                type=int,
                default=DEFAULT_FILE_LOG_MAX_BYTES,
                help="maximum on-disk log file size in bytes before rotation (default 1 MiB; 0 disables rotation)",
            )
        if not _has("--log-file-backup-count"):
            p.add_argument(
                "--log-file-backup-count",
                type=int,
                default=5,
                help="number of rotated log files to keep when --log-file-max-bytes is enabled",
            )
        if not _has("--log-file-truncate-on-start"):
            p.add_argument(
                "--log-file-truncate-on-start",
                action="store_true",
                default=False,
                help="move the existing --log-file to a sibling *.lastsession file on startup, overwriting any previous lastsession copy",
            )
        if not _has("--console-level"):
            p.add_argument(
                "--console-level",
                default="INFO",
                help="console (stdout) logging level (default INFO)",
            )
        if not _has("--file-level"):
            p.add_argument(
                "--file-level",
                default="DEBUG",
                help="file logging level (default: same as --log)",
            )
        if not _has("--debug-stderr"):
            p.add_argument(
                "--debug-stderr",
                action="store_true",
                default=False,
                help="mirror DEBUG lines to stderr (default: off)",
            )
        if not _has("--admin-web-log-max-lines"):
            p.add_argument(
                "--admin-web-log-max-lines",
                type=int,
                default=DEFAULT_ADMIN_WEB_LOG_MAX_LINES,
                help="maximum number of debug log lines kept in memory for the admin web log view",
            )
        if not _has("--log-udp-target"):
            p.add_argument(
                "--log-udp-target",
                default=None,
                help="best-effort UDP log receiver host:port; send failures drop records",
            )
        if not _has("--log-udp-only"):
            p.add_argument(
                "--log-udp-only",
                action="store_true",
                default=False,
                help="send logs only to --log-udp-target, keeping logging off the runtime I/O path",
            )
        if not _has("--log-admin-udp-target"):
            p.add_argument(
                "--log-admin-udp-target",
                default=None,
                help="UDP log receiver queried by Admin Web in --log-udp-only mode (default: --log-udp-target)",
            )
        if not _has("--log-worker"):
            p.add_argument(
                "--log-worker", choices=("off", "python", "native"), default="off",
                help="use a supervised private desktop log worker (default off)",
            )
        if not _has("--log-worker-native-executable"):
            p.add_argument(
                "--log-worker-native-executable", default=None,
                help="path to ObstacleBridgeLogCollector for --log-worker native",
            )

    @staticmethod
    def normalize_udp_log_target(value: Optional[str]) -> Optional[str]:
        """Treat historic logger-level placeholders as an inactive UDP sink."""
        target = str(value or "").strip()
        if not target or target.upper() in _LOG_LEVEL_PLACEHOLDERS:
            return None
        return target

    @staticmethod
    def from_args(args: argparse.Namespace) -> "DebugLoggingConfigurator":
        obj = DebugLoggingConfigurator(
            level_name=getattr(args, "log", "WARNING"),
            console_level_name=getattr(args, "console_level", "INFO"),
            file_level_name=getattr(args, "file_level", None),
            file_path=getattr(args, "log_file", None),
            file_max_bytes=getattr(args, "log_file_max_bytes", 0),
            file_backup_count=getattr(args, "log_file_backup_count", 5),
            truncate_on_start=bool(getattr(args, "log_file_truncate_on_start", False)),
            debug_to_stderr=bool(getattr(args, "debug_stderr", False)),
            admin_web_log_max_lines=getattr(
                args,
                "admin_web_log_max_lines",
                DEFAULT_ADMIN_WEB_LOG_MAX_LINES,
            ),
            udp_target=DebugLoggingConfigurator.normalize_udp_log_target(
                getattr(args, "log_udp_target", None)
            ),
            udp_only=bool(getattr(args, "log_udp_only", False)),
            admin_udp_target=DebugLoggingConfigurator.normalize_udp_log_target(
                getattr(args, "log_admin_udp_target", None)
            ),
        )
        for key, value in vars(args).items():
            if key.startswith("log_"):
                setattr(obj, key, value)
        return obj

    @staticmethod
    def add_per_section_log_options(p: argparse.ArgumentParser, sections: list[str]):
        for sec in sections:
            opt = f"--log-{sec.replace('_', '-')}"
            p.add_argument(
                opt,
                default="WARNING",
                help=f"Log level for component '{sec}' (e.g. DEBUG, INFO, WARNING)",
            )

    @staticmethod
    def debug_logger_status(lg: logging.Logger):
        root = logging.getLogger()
        root.info(f"[LOGCFG]   Logger '{lg.name}' ")
        root.info(f"[LOGCFG]   Effective level: {logging.getLevelName(lg.getEffectiveLevel())}")
        root.info(f"[LOGCFG]   Explicit level:  {logging.getLevelName(lg.level)}")
        root.info(f"[LOGCFG]   Handlers:        {len(lg.handlers)} (root={len(root.handlers)})")
        root.info(f"[LOGCFG]   Propagate:       {lg.propagate}")

    def __init__(
        self,
        level_name: str = "WARNING",
        console_level_name: str = "INFO",
        file_level_name: Optional[str] = None,
        file_path: Optional[str] = None,
        file_max_bytes: int = 0,
        file_backup_count: int = 5,
        truncate_on_start: bool = False,
        debug_to_stderr: bool = False,
        admin_web_log_max_lines: int = DEFAULT_ADMIN_WEB_LOG_MAX_LINES,
        udp_target: Optional[str] = None,
        udp_only: bool = False,
        admin_udp_target: Optional[str] = None,
    ):
        self.level_name = (level_name or "WARNING").upper()
        self.console_level_name = (console_level_name or "INFO").upper()
        self.file_level_name = file_level_name.upper() if file_level_name else None
        self.file_path = file_path
        self.file_max_bytes = max(0, int(file_max_bytes))
        self.file_backup_count = max(0, int(file_backup_count))
        self.truncate_on_start = bool(truncate_on_start)
        self.debug_to_stderr = debug_to_stderr
        self.admin_web_log_max_lines = max(1, int(admin_web_log_max_lines))
        self.udp_target = self.normalize_udp_log_target(udp_target)
        self.udp_only = bool(udp_only)
        self.admin_udp_target = self.normalize_udp_log_target(admin_udp_target)

    def apply(self) -> logging.Logger:
        root = logging.getLogger()
        while root.handlers:
            try:
                root.handlers.pop().close()
            except Exception:
                break

        root_level = logging.DEBUG
        console_level = getattr(logging, self.console_level_name, logging.INFO)
        file_level = getattr(logging, (self.file_level_name or self.level_name), logging.WARNING)
        root.setLevel(root_level)
        fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        configure_debug_log_ring(self.admin_web_log_max_lines)

        try:
            from .bridge_logging_ipc import configure_admin_log_query

            configure_admin_log_query(self.admin_udp_target or self.udp_target)
        except Exception:
            pass

        udp_handler_installed = False
        if self.udp_target:
            try:
                from .bridge_logging_ipc import NonBlockingUdpLogHandler

                udp_handler = NonBlockingUdpLogHandler(self.udp_target)
                udp_handler.setLevel(logging.DEBUG)
                root.addHandler(udp_handler)
                udp_handler_installed = True
            except Exception as exc:
                # Configuration failure must not prevent the runtime from starting.
                sys.stderr.write(f"Failed to configure UDP log target {self.udp_target}: {exc}\n")
                sys.stderr.flush()

        if self.udp_only and udp_handler_installed:
            return root

        if self.file_path:
            try:
                if self.truncate_on_start:
                    current_path = pathlib.Path(self.file_path)
                    if current_path.exists():
                        lastsession_path = current_path.with_name(f"{current_path.name}.lastsession")
                        with contextlib.suppress(FileNotFoundError):
                            lastsession_path.unlink()
                        os.replace(current_path, lastsession_path)
                if self.file_max_bytes > 0:
                    fh = logging.handlers.RotatingFileHandler(
                        self.file_path,
                        maxBytes=self.file_max_bytes,
                        backupCount=max(1, self.file_backup_count),
                        encoding="utf-8",
                    )
                else:
                    fh = logging.FileHandler(self.file_path, encoding="utf-8")
                fh.setLevel(file_level)
                fh.setFormatter(fmt)
                root.addHandler(instrument_logging_handler(fh))
            except Exception as exc:
                sys.stderr.write(f"Failed to open log file {self.file_path}: {exc}\n")
                sys.stderr.flush()

        ch = logging.StreamHandler(stream=sys.stdout)
        ch.setLevel(console_level)
        ch.setFormatter(fmt)
        root.addHandler(instrument_logging_handler(ch))

        mem = InMemoryDebugLogHandler()
        mem.setLevel(logging.DEBUG)
        mem.setFormatter(fmt)
        root.addHandler(mem)

        if self.debug_to_stderr:
            try:
                dbg_handler = DebugToStderrHandler()
                dbg_handler.setLevel(logging.DEBUG)
                dbg_handler.setFormatter(logging.Formatter("%(message)s"))
                root.addHandler(dbg_handler)
            except Exception:
                pass

        logging.basicConfig(level=root_level, format="%(asctime)s %(levelname)s %(message)s")
        return root
