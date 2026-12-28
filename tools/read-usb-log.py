#!/usr/bin/env python3
"""Host-side live USB console & framebuffer frame reader for Rusnux ("LKDB").

Zero external dependencies required on Windows: uses ``pyserial`` if installed,
and automatically falls back to pure-stdlib Win32 serial I/O via ``ctypes``
(``CreateFileW``, ``SetCommState``, ``SetCommTimeouts``, ``ReadFile``,
``CloseHandle``).

Usage:
    python tools/read-usb-log.py --port COM5
    python tools/read-usb-log.py --port COM5 --baud 115200 --out-log out/ginkgo-usb-boot.log --timeout-secs 25
    python tools/read-usb-log.py --self-test
"""
from __future__ import annotations

import argparse
import codecs
import ctypes
import ctypes.wintypes as wintypes
import datetime
import io
import os
import struct
import sys
import time
from typing import Callable, Optional, Protocol

MAGIC = b"LKDB"
HEADER_SIZE = 12
HEADER_FMT = "<4sHHI"

FRAME_LOG = 1
FRAME_FBINFO = 2
FRAME_FBBAND = 3
FRAME_RESET = 4
VALID_FRAME_TYPES = (FRAME_LOG, FRAME_FBINFO, FRAME_FBBAND, FRAME_RESET)

# Guard against false MAGIC matches in arbitrary text/binary streams.
MAX_FRAME_PAYLOAD = 16 * 1024 * 1024

# Win32 constants for ctypes serial fallback.
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
MAXDWORD = 0xFFFFFFFF

NOPARITY = 0
ONESTOPBIT = 0
DTR_CONTROL_ENABLE = 0x01
RTS_CONTROL_ENABLE = 0x01

SETDTR = 5
SETRTS = 3

# Win32 DCB Flags bit masks.
DCB_FLAG_BINARY = 1 << 0
DCB_FLAG_DTR_MASK = 0x3 << 4
DCB_FLAG_DTR_ENABLE = DTR_CONTROL_ENABLE << 4
DCB_FLAG_RTS_MASK = 0x3 << 12
DCB_FLAG_RTS_ENABLE = RTS_CONTROL_ENABLE << 12
DCB_FLAG_OUTX_CTS_FLOW = 1 << 2
DCB_FLAG_OUTX_DSR_FLOW = 1 << 3
DCB_FLAG_DSR_SENSITIVITY = 1 << 6
DCB_FLAG_OUTX = 1 << 8
DCB_FLAG_INX = 1 << 9
DCB_FLAG_ABORT_ON_ERROR = 1 << 14

# Fatal Win32 error codes indicating USB/COM disconnect (e.g., auto-reboot).
WIN32_DISCONNECT_ERRORS = frozenset(
    {
        2,     # ERROR_FILE_NOT_FOUND
        5,     # ERROR_ACCESS_DENIED (device removed while open)
        6,     # ERROR_INVALID_HANDLE
        22,    # ERROR_BAD_COMMAND
        31,    # ERROR_GEN_FAILURE
        433,   # ERROR_NO_SUCH_DEVICE
        995,   # ERROR_OPERATION_ABORTED
        1167,  # ERROR_DEVICE_NOT_CONNECTED
    }
)


class SerialDisconnectError(OSError):
    """Raised when the serial port disappears (e.g. target rebooted)."""


class SerialReader(Protocol):
    backend_name: str

    def read(self, size: int = 4096) -> bytes: ...
    def close(self) -> None: ...
    def __enter__(self) -> "SerialReader": ...
    def __exit__(self, exc_type, exc, tb) -> None: ...


class DCB(ctypes.Structure):
    """Win32 DCB structure (28 bytes)."""

    _fields_ = [
        ("DCBlength", wintypes.DWORD),
        ("BaudRate", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("wReserved", wintypes.WORD),
        ("XonLim", wintypes.WORD),
        ("XoffLim", wintypes.WORD),
        ("ByteSize", wintypes.BYTE),
        ("Parity", wintypes.BYTE),
        ("StopBits", wintypes.BYTE),
        ("XonChar", ctypes.c_char),
        ("XoffChar", ctypes.c_char),
        ("ErrorChar", ctypes.c_char),
        ("EofChar", ctypes.c_char),
        ("EvtChar", ctypes.c_char),
        ("wReserved1", wintypes.WORD),
    ]


class COMMTIMEOUTS(ctypes.Structure):
    """Win32 COMMTIMEOUTS structure (20 bytes)."""

    _fields_ = [
        ("ReadIntervalTimeout", wintypes.DWORD),
        ("ReadTotalTimeoutMultiplier", wintypes.DWORD),
        ("ReadTotalTimeoutConstant", wintypes.DWORD),
        ("WriteTotalTimeoutMultiplier", wintypes.DWORD),
        ("WriteTotalTimeoutConstant", wintypes.DWORD),
    ]


def normalize_win32_port(port: str) -> str:
    """Convert 'COM5' / 'COM12' to Win32 device namespace '\\\\.\\COMx'."""
    p = port.strip()
    if p.startswith("\\\\.\\"):
        return p
    if p.upper().startswith("COM"):
        return f"\\\\.\\{p}"
    return p


def _invalid_handle_value() -> int:
    return ctypes.c_void_p(-1).value or 0xFFFFFFFFFFFFFFFF


class Win32Serial:
    """Pure-stdlib Windows serial reader using kernel32 via ctypes."""

    backend_name = "win32-ctypes"

    def __init__(self, port: str, baud: int = 115200, read_timeout_ms: int = 200) -> None:
        if os.name != "nt":
            raise RuntimeError("win32-ctypes serial backend is only available on Windows")

        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_prototypes()
        self._handle: Optional[int] = None
        self.port = port
        self.device_path = normalize_win32_port(port)

        handle = self._k32.CreateFileW(
            self.device_path,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if not handle or handle == _invalid_handle_value():
            err = ctypes.get_last_error()
            raise OSError(err, f"CreateFileW({self.device_path}) failed: {ctypes.FormatError(err)}")

        self._handle = handle
        try:
            # Hint larger RX queue to absorb kernel's 16 KiB TX log burst cleanly.
            self._k32.SetupComm(self._handle, 16384, 4096)

            dcb = DCB()
            dcb.DCBlength = ctypes.sizeof(DCB)
            if not self._k32.GetCommState(self._handle, ctypes.byref(dcb)):
                err = ctypes.get_last_error()
                raise OSError(err, f"GetCommState failed: {ctypes.FormatError(err)}")

            dcb.BaudRate = int(baud)
            dcb.ByteSize = 8
            dcb.Parity = NOPARITY
            dcb.StopBits = ONESTOPBIT
            flags = int(dcb.Flags)
            flags &= ~(
                DCB_FLAG_OUTX_CTS_FLOW
                | DCB_FLAG_OUTX_DSR_FLOW
                | DCB_FLAG_DSR_SENSITIVITY
                | DCB_FLAG_OUTX
                | DCB_FLAG_INX
                | DCB_FLAG_ABORT_ON_ERROR
                | DCB_FLAG_DTR_MASK
                | DCB_FLAG_RTS_MASK
            )
            flags |= DCB_FLAG_BINARY | DCB_FLAG_DTR_ENABLE | DCB_FLAG_RTS_ENABLE
            dcb.Flags = flags

            if not self._k32.SetCommState(self._handle, ctypes.byref(dcb)):
                err = ctypes.get_last_error()
                raise OSError(err, f"SetCommState failed: {ctypes.FormatError(err)}")

            timeouts = COMMTIMEOUTS(
                ReadIntervalTimeout=MAXDWORD,
                ReadTotalTimeoutMultiplier=MAXDWORD,
                ReadTotalTimeoutConstant=max(1, min(int(read_timeout_ms), MAXDWORD - 1)),
                WriteTotalTimeoutMultiplier=0,
                WriteTotalTimeoutConstant=500,
            )
            if not self._k32.SetCommTimeouts(self._handle, ctypes.byref(timeouts)):
                err = ctypes.get_last_error()
                raise OSError(err, f"SetCommTimeouts failed: {ctypes.FormatError(err)}")

            # Explicitly assert DTR/RTS so CDC-ACM gadgets know host terminal is active.
            self._k32.EscapeCommFunction(self._handle, SETDTR)
            self._k32.EscapeCommFunction(self._handle, SETRTS)
        except Exception:
            self.close()
            raise

    def _configure_prototypes(self) -> None:
        k32 = self._k32
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE

        k32.SetupComm.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
        k32.SetupComm.restype = wintypes.BOOL

        k32.GetCommState.argtypes = [wintypes.HANDLE, ctypes.POINTER(DCB)]
        k32.GetCommState.restype = wintypes.BOOL

        k32.SetCommState.argtypes = [wintypes.HANDLE, ctypes.POINTER(DCB)]
        k32.SetCommState.restype = wintypes.BOOL

        k32.SetCommTimeouts.argtypes = [wintypes.HANDLE, ctypes.POINTER(COMMTIMEOUTS)]
        k32.SetCommTimeouts.restype = wintypes.BOOL

        k32.EscapeCommFunction.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.EscapeCommFunction.restype = wintypes.BOOL

        k32.ReadFile.argtypes = [
            wintypes.HANDLE,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID,
        ]
        k32.ReadFile.restype = wintypes.BOOL

        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

    def read(self, size: int = 4096) -> bytes:
        if self._handle is None:
            raise SerialDisconnectError("Serial handle already closed")
        buf = ctypes.create_string_buffer(size)
        nread = wintypes.DWORD(0)
        ok = self._k32.ReadFile(self._handle, buf, size, ctypes.byref(nread), None)
        if not ok:
            err = ctypes.get_last_error()
            if err in WIN32_DISCONNECT_ERRORS:
                raise SerialDisconnectError(err, f"COM port disconnected: {ctypes.FormatError(err)}")
            raise OSError(err, f"ReadFile failed: {ctypes.FormatError(err)}")
        return buf.raw[: nread.value]

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._k32.CloseHandle(self._handle)
            finally:
                self._handle = None

    def __enter__(self) -> "Win32Serial":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class PySerialAdapter:
    """Thin wrapper around optional pyserial.Serial."""

    backend_name = "pyserial"

    def __init__(self, port: str, baud: int = 115200, read_timeout_ms: int = 200) -> None:
        import serial  # type: ignore

        self._serial_exc = serial.SerialException
        self._ser = serial.Serial(port, baud, timeout=max(0.05, read_timeout_ms / 1000.0))
        try:
            self._ser.dtr = True
            self._ser.rts = True
        except Exception:
            pass

    def read(self, size: int = 4096) -> bytes:
        try:
            return bytes(self._ser.read(size))
        except (self._serial_exc, OSError) as exc:
            raise SerialDisconnectError(str(exc)) from exc

    def close(self) -> None:
        try:
            self._ser.close()
        except Exception:
            pass

    def __enter__(self) -> "PySerialAdapter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def open_serial(port: str, baud: int, backend: str = "auto", read_timeout_ms: int = 200) -> SerialReader:
    """Open serial port using pyserial when available, else Win32 ctypes fallback."""
    if backend == "pyserial":
        return PySerialAdapter(port, baud=baud, read_timeout_ms=read_timeout_ms)
    if backend == "win32":
        return Win32Serial(port, baud=baud, read_timeout_ms=read_timeout_ms)

    try:
        import serial  # type: ignore  # noqa: F401

        return PySerialAdapter(port, baud=baud, read_timeout_ms=read_timeout_ms)
    except ImportError:
        if os.name == "nt":
            return Win32Serial(port, baud=baud, read_timeout_ms=read_timeout_ms)
        raise RuntimeError(
            "pyserial is not installed and pure-stdlib Win32 fallback is only available on Windows. "
            "Install pyserial (pip install pyserial) on non-Windows hosts."
        )


OPEN_RETRY_ATTEMPTS = 24
OPEN_RETRY_DELAY_S = 0.25


def open_serial_with_retry(
    port: str,
    baud: int,
    backend: str = "auto",
    read_timeout_ms: int = 200,
    attempts: int = OPEN_RETRY_ATTEMPTS,
    delay_s: float = OPEN_RETRY_DELAY_S,
) -> tuple[SerialReader, int]:
    """Open serial port with bounded retry for Windows usbser.sys symlink races.

    Retries on FileNotFoundError (Win32 ERROR_FILE_NOT_FOUND / errno 2) and
    PermissionError (Win32 ERROR_ACCESS_DENIED / errno 5/13) while the COM
    device symlink finishes publishing.
    """
    max_attempts = max(1, attempts)
    last_exc: Optional[BaseException] = None
    for attempt in range(1, max_attempts + 1):
        try:
            ser = open_serial(port, baud=baud, backend=backend, read_timeout_ms=read_timeout_ms)
            return ser, attempt
        except (FileNotFoundError, PermissionError) as exc:
            last_exc = exc
            if attempt >= max_attempts:
                break
            time.sleep(delay_s)
        except OSError as exc:
            # Handle Win32 error codes 2/5 even if errno wasn't mapped to subclass.
            if getattr(exc, "winerror", None) in (2, 5) or exc.errno in (2, 5, 13):
                last_exc = exc
                if attempt >= max_attempts:
                    break
                time.sleep(delay_s)
            else:
                raise
    assert last_exc is not None
    raise last_exc


def default_timestamp() -> str:
    now = datetime.datetime.now()
    return f"{now:%H:%M:%S}.{now.microsecond // 1000:03d}"


def _magic_prefix_tail_len(data: bytes) -> int:
    """Return length of trailing suffix of `data` that matches a proper prefix of MAGIC."""
    max_k = min(len(MAGIC) - 1, len(data))
    for k in range(max_k, 0, -1):
        if data.endswith(MAGIC[:k]):
            return k
    return 0


class LkdbDecoder:
    """Incremental decoder for mixed plain UTF-8 text and framed 'LKDB' packets."""

    def __init__(
        self,
        emit: Callable[[str], None],
        timestamp_fn: Callable[[], str] = default_timestamp,
    ) -> None:
        self._emit = emit
        self._ts = timestamp_fn
        self._buf = bytearray()
        self._utf8 = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._line = ""
        self.frames_decoded = 0
        self.saw_reset = False
        self.last_reset_msg: Optional[str] = None

    def _emit_line(self, line: str) -> None:
        self._emit(f"[{self._ts()}] {line}\n")

    def _feed_plain_bytes(self, raw: bytes) -> None:
        if not raw:
            return
        text = self._utf8.decode(raw, final=False)
        self._append_text(text)

    def _append_text(self, text: str) -> None:
        if not text:
            return
        # Normalize CRLF / stray CR into clean LF line boundaries.
        self._line += text.replace("\r\n", "\n").replace("\r", "\n")
        while "\n" in self._line:
            line, self._line = self._line.split("\n", 1)
            self._emit_line(line)

    def _flush_plain_line(self) -> None:
        tail = self._utf8.decode(b"", final=True)
        if tail:
            self._append_text(tail)
        if self._line:
            self._emit_line(self._line)
            self._line = ""

    def _handle_frame(self, ftype: int, payload: bytes) -> None:
        self.frames_decoded += 1
        if ftype == FRAME_LOG:
            self._append_text(payload.decode("utf-8", errors="replace"))
        elif ftype == FRAME_FBINFO:
            self._flush_plain_line()
            if len(payload) >= 16:
                w, h, stride, fmt = struct.unpack_from("<IIII", payload, 0)
                self._emit_line(f"[usb-fb] FB {w}x{h} stride={stride} fmt={fmt}")
            else:
                self._emit_line(f"[usb-fb] FBINFO short payload ({len(payload)} B)")
        elif ftype == FRAME_FBBAND:
            self._flush_plain_line()
            if len(payload) >= 8:
                y_start, rows = struct.unpack_from("<II", payload, 0)
                self._emit_line(f"[usb-fb] BAND y={y_start} rows={rows} bytes={len(payload) - 8}")
            else:
                self._emit_line(f"[usb-fb] FBBAND short payload ({len(payload)} B)")
        elif ftype == FRAME_RESET:
            self._flush_plain_line()
            msg = payload.decode("utf-8", errors="replace").strip()
            self.saw_reset = True
            self.last_reset_msg = msg
            self._emit_line(f"[usb-log] AUTO-RESET: {msg}")

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._buf.extend(chunk)

        while self._buf:
            idx = self._buf.find(MAGIC)
            if idx < 0:
                # Hold back up to 3 trailing bytes if they could start a split "LKDB" magic.
                hold = _magic_prefix_tail_len(bytes(self._buf[-3:]))
                if hold > 0:
                    emit_len = len(self._buf) - hold
                    if emit_len > 0:
                        self._feed_plain_bytes(bytes(self._buf[:emit_len]))
                        del self._buf[:emit_len]
                    break
                self._feed_plain_bytes(bytes(self._buf))
                self._buf.clear()
                break

            if idx > 0:
                self._feed_plain_bytes(bytes(self._buf[:idx]))
                del self._buf[:idx]

            if len(self._buf) < HEADER_SIZE:
                break

            _, ftype, reserved, plen = struct.unpack_from(HEADER_FMT, self._buf, 0)
            if ftype not in VALID_FRAME_TYPES or reserved != 0 or plen > MAX_FRAME_PAYLOAD:
                # False magic hit in text/corrupt stream: emit magic as plain text and resync.
                self._feed_plain_bytes(bytes(self._buf[: len(MAGIC)]))
                del self._buf[: len(MAGIC)]
                continue

            total = HEADER_SIZE + plen
            if len(self._buf) < total:
                break

            payload = bytes(self._buf[HEADER_SIZE:total])
            del self._buf[:total]
            self._handle_frame(ftype, payload)

    def flush(self) -> None:
        if self._buf:
            self._feed_plain_bytes(bytes(self._buf))
            self._buf.clear()
        self._flush_plain_line()


def encode_lkdb_frame(ftype: int, payload: bytes, reserved: int = 0) -> bytes:
    return struct.pack(HEADER_FMT, MAGIC, ftype, reserved, len(payload)) + payload


def run_self_test() -> int:
    """Verify LKDB framing/plain-text decoding and Win32 struct layouts offline."""
    out = io.StringIO()
    tick = 0

    def fake_ts() -> str:
        nonlocal tick
        tick += 1
        return f"12:00:00.{tick:03d}"

    decoder = LkdbDecoder(emit=out.write, timestamp_fn=fake_ts)

    # 1. Mixed plain text (CRLF/LF), split magic across chunks, and all frame types.
    f_log = encode_lkdb_frame(FRAME_LOG, b"[INF] kernel boot ok\n")
    f_fbinfo = encode_lkdb_frame(FRAME_FBINFO, struct.pack("<IIII", 1080, 2340, 4320, 1))
    f_fbband = encode_lkdb_frame(FRAME_FBBAND, struct.pack("<II", 120, 16) + (b"\xAA" * 64))
    f_reset = encode_lkdb_frame(FRAME_RESET, b"watchdog 20s elapsed\n")
    false_magic = struct.pack(HEADER_FMT, MAGIC, 99, 0, 50000000)
    bad_reserved = struct.pack(HEADER_FMT, MAGIC, FRAME_LOG, 7, 5)

    stream = (
        b"early banner\r\n"
        + f_log
        + f_fbinfo
        + b"mid plain "
        + f_fbband
        + b"prefix "
        + false_magic
        + b" recovered\n"
        + bad_reserved
        + b"ok\n"
        + f_reset
        + b"final partial"
    )

    # Feed in awkward odd sizes (1, 2, 3, 5, 7, 13 bytes) to stress split magic/headers/payloads.
    steps = [1, 2, 3, 5, 7, 13]
    pos = 0
    si = 0
    while pos < len(stream):
        n = steps[si % len(steps)]
        si += 1
        decoder.feed(stream[pos : pos + n])
        pos += n
    decoder.flush()

    text = out.getvalue()
    checks = [
        ("frames_decoded == 4", decoder.frames_decoded == 4),
        ("saw_reset == True", decoder.saw_reset is True),
        ("last_reset_msg", decoder.last_reset_msg == "watchdog 20s elapsed"),
        ("early plain line", "] early banner\n" in text),
        ("FRAME_LOG decoded", "] [INF] kernel boot ok\n" in text),
        ("FRAME_FBINFO decoded", "[usb-fb] FB 1080x2340 stride=4320 fmt=1" in text),
        ("FRAME_FBBAND decoded", "[usb-fb] BAND y=120 rows=16 bytes=64" in text),
        ("false magic recovered", "LKDB" in text and "recovered" in text),
        ("FRAME_RESET decoded", "[usb-log] AUTO-RESET: watchdog 20s elapsed" in text),
        ("partial tail flushed", "] final partial\n" in text),
        ("timestamp on every line", all(line.startswith("[12:00:00.") for line in text.splitlines())),
        ("no CR left", "\r" not in text),
    ]

    # 2. Verify Win32 struct sizes and path normalization.
    if os.name == "nt":
        checks.append(("sizeof(DCB) == 28", ctypes.sizeof(DCB) == 28))
        checks.append(("sizeof(COMMTIMEOUTS) == 20", ctypes.sizeof(COMMTIMEOUTS) == 20))
    checks.append(("normalize COM5", normalize_win32_port("COM5") == "\\\\.\\COM5"))
    checks.append(("normalize COM12", normalize_win32_port("COM12") == "\\\\.\\COM12"))
    checks.append(("normalize \\\\.\\COM7", normalize_win32_port("\\\\.\\COM7") == "\\\\.\\COM7"))

    # 3. Verify bounded retry logic on transient FileNotFoundError / PermissionError.
    retry_calls = 0
    real_open = open_serial

    def fake_open_flaky(port: str, baud: int, backend: str = "auto", read_timeout_ms: int = 200):
        nonlocal retry_calls
        retry_calls += 1
        if retry_calls == 1:
            raise FileNotFoundError(2, "symlink not ready")
        if retry_calls == 2:
            raise PermissionError(5, "busy")
        class _Dummy:
            backend_name = "dummy"
            def read(self, size: int = 4096) -> bytes: return b""
            def close(self) -> None: pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
        return _Dummy()

    globals()["open_serial"] = fake_open_flaky
    try:
        dummy_ser, used_attempts = open_serial_with_retry("COM3", 115200, attempts=4, delay_s=0.0)
        dummy_ser.close()
    finally:
        globals()["open_serial"] = real_open

    checks.append(("retry succeeds on 3rd attempt", used_attempts == 3 and retry_calls == 3))

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        status = "PASS" if ok else "FAIL"
        print(f"[self-test] {status}: {name}")

    if failed:
        print(f"[self-test] FAILED ({len(failed)}/{len(checks)})", file=sys.stderr)
        print("--- decoded output ---\n" + text, file=sys.stderr)
        return 1

    print(f"[self-test] ALL PASSED ({len(checks)}/{len(checks)})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Read Rusnux LKDB frames & UTF-8 text over USB serial (pyserial or stdlib Win32 ctypes)."
    )
    ap.add_argument("--port", help="COM port (e.g. COM5) or /dev/ttyACM0")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out-log", default="out/ginkgo-usb-boot.log")
    ap.add_argument(
        "--timeout-secs",
        type=float,
        default=25.0,
        help="Exit cleanly after N seconds (0 = wait until disconnect/Ctrl+C).",
    )
    ap.add_argument(
        "--backend",
        choices=("auto", "pyserial", "win32"),
        default="auto",
        help="Serial I/O backend (default: auto = pyserial if installed, else Win32 ctypes).",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline LKDB decoder & Win32 struct self-test without opening a COM port.",
    )
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.port:
        ap.error("--port is required unless --self-test is specified")

    out_dir = os.path.dirname(args.out_log)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    try:
        ser, open_attempts = open_serial_with_retry(
            args.port,
            baud=args.baud,
            backend=args.backend,
            read_timeout_ms=200,
        )
    except Exception as exc:
        print(f"[usb-log] ERROR: failed to open {args.port}: {exc}", file=sys.stderr)
        return 1

    retry_note = f", open_attempts={open_attempts}" if open_attempts > 1 else ""
    print(
        f"[{default_timestamp()}] [usb-log] Opened {args.port} @ {args.baud} baud "
        f"(backend={ser.backend_name}, timeout={args.timeout_secs}s, log={args.out_log}{retry_note})"
    )
    sys.stdout.flush()

    deadline = (time.monotonic() + args.timeout_secs) if args.timeout_secs > 0 else None
    bytes_total = 0
    exit_reason = "done"

    with ser, open(args.out_log, "a", encoding="utf-8") as logf:
        def emit(line: str) -> None:
            sys.stdout.write(line)
            sys.stdout.flush()
            logf.write(line)
            logf.flush()

        decoder = LkdbDecoder(emit=emit)
        try:
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    exit_reason = f"timeout ({args.timeout_secs}s)"
                    break
                try:
                    chunk = ser.read(4096)
                except SerialDisconnectError as exc:
                    exit_reason = f"port disconnected ({exc})"
                    break
                if chunk:
                    bytes_total += len(chunk)
                    decoder.feed(chunk)
                else:
                    # Avoid tight spin if a backend returns empty immediately.
                    time.sleep(0.01)
        except KeyboardInterrupt:
            exit_reason = "interrupted"
        finally:
            decoder.flush()

        summary = (
            f"[{default_timestamp()}] [usb-log] Closed {args.port}: reason={exit_reason}, "
            f"bytes={bytes_total}, frames={decoder.frames_decoded}\n"
        )
        emit(summary)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
