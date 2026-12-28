"""Kill a child process that runs too long or uses too much memory.

RLIMIT_AS stops the worker on Linux, but macOS accepts that limit without enforcing it. The
resident size is therefore also polled from here. Windows has only the time limit.
"""

from __future__ import annotations

import ctypes
import os
import subprocess  # noqa: S404 - only for the Popen type
import sys
import threading
import time
from collections.abc import Callable
from types import TracebackType

_POLL_SECONDS = 0.02


class Watchdog:
    def __init__(self, process: subprocess.Popen[bytes], timeout: float, memory: int) -> None:
        self._process = process
        self._timeout = timeout
        self._memory = memory
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)

    def __enter__(self) -> None:
        self._thread.start()

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._done.set()
        self._thread.join()

    def _watch(self) -> None:
        deadline = time.monotonic() + self._timeout
        while not self._done.wait(_POLL_SECONDS):
            if time.monotonic() > deadline or resident_bytes(self._process.pid) > self._memory:
                self._process.kill()
                return


def _linux(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/statm", encoding="ascii") as handle:
            return int(handle.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, IndexError, ValueError):
        return 0


class _RusageInfoV0(ctypes.Structure):
    # struct rusage_info_v0 from <sys/resource.h>
    _fields_ = [
        ("uuid", ctypes.c_uint8 * 16),
        *(
            (name, ctypes.c_uint64)
            for name in (
                "user_time",
                "system_time",
                "pkg_idle_wkups",
                "interrupt_wkups",
                "pageins",
                "wired_size",
                "resident_size",
                "phys_footprint",
                "proc_start_abstime",
                "proc_exit_abstime",
            )
        ),
    ]


def _macos() -> Callable[[int], int]:
    try:
        library = ctypes.CDLL("/usr/lib/libproc.dylib")
        proc_pid_rusage = library.proc_pid_rusage
    except (OSError, AttributeError):
        return lambda pid: 0

    def measure(pid: int) -> int:
        info = _RusageInfoV0()
        if proc_pid_rusage(ctypes.c_int(pid), ctypes.c_int(0), ctypes.byref(info)) != 0:
            return 0
        # The footprint also counts pages macOS has compressed, which resident_size does not.
        return max(int(info.resident_size), int(info.phys_footprint))

    return measure


def _unsupported(pid: int) -> int:
    return 0


resident_bytes: Callable[[int], int]
if sys.platform.startswith("linux"):
    resident_bytes = _linux
elif sys.platform == "darwin":
    resident_bytes = _macos()
else:
    resident_bytes = _unsupported
