"""Native Control-Plane QoS self-protection for F3-Firewall v1.0.0 (100% stdlib).

Protects the lightweight F3-Firewall security control plane from equal-priority
OS scheduler quantum preemption (e.g., Windows NT 15.625 ms quantum under 9-on-8
SMT oversubscription) when co-located with unmodified external batch or SLM
inference processes running at default NORMAL_PRIORITY_CLASS.

Requires zero Administrator/root privileges on Windows: any standard user process
may transition between NORMAL_PRIORITY_CLASS (0x00000020) and
ABOVE_NORMAL_PRIORITY_CLASS (0x00008000). Uses 64-bit safe ctypes signatures
(c_void_p handle, c_uint32 priority class, c_int return status).
"""

from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import dataclass
from typing import Any

NORMAL_PRIORITY_CLASS: int = 0x00000020
ABOVE_NORMAL_PRIORITY_CLASS: int = 0x00008000


@dataclass(frozen=True, slots=True)
class QoSStatus:
    """Immutable telemetry record of a Control-Plane QoS priority transition."""

    applied: bool
    platform: str
    priority_class: int | None
    previous_priority_class: int | None
    detail: str


def _get_win32_kernel32() -> Any:
    """Load an isolated kernel32 handle with explicit 64-bit safe ctypes signatures."""
    win_dll_cls: Any = getattr(ctypes, "WinDLL")
    kernel32: Any = win_dll_cls("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.GetPriorityClass.argtypes = [ctypes.c_void_p]
    kernel32.GetPriorityClass.restype = ctypes.c_uint32
    kernel32.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.SetPriorityClass.restype = ctypes.c_int
    return kernel32


def _set_win32_priority_class(target_class: int, label: str) -> QoSStatus:
    """Transition the current Windows process to target_class using 64-bit safe Win32 APIs."""
    kernel32 = _get_win32_kernel32()
    handle: int = int(kernel32.GetCurrentProcess())
    previous_class: int = int(kernel32.GetPriorityClass(ctypes.c_void_p(handle)))
    ok: bool = bool(kernel32.SetPriorityClass(ctypes.c_void_p(handle), ctypes.c_uint32(target_class)))
    current_class: int = int(kernel32.GetPriorityClass(ctypes.c_void_p(handle)))
    applied: bool = ok and (current_class == target_class)
    if applied:
        detail = f"Windows process priority set to {label} (0x{target_class:08X})."
    else:
        err_code: int = int(ctypes.get_last_error())
        detail = (
            f"Windows SetPriorityClass({label}) failed "
            f"(winerror={err_code}, observed=0x{current_class:08X})."
        )
    return QoSStatus(
        applied=applied,
        platform=sys.platform,
        priority_class=current_class,
        previous_priority_class=previous_class,
        detail=detail,
    )


def apply_control_plane_qos() -> QoSStatus:
    """Elevate the F3-Firewall control-plane process priority without requiring Admin rights.

    - Windows (win32): sets ABOVE_NORMAL_PRIORITY_CLASS (0x00008000) via Win32 SetPriorityClass.
    - POSIX: attempts os.nice(-5) when permitted, degrading gracefully if unprivileged.
    """
    if sys.platform == "win32":
        return _set_win32_priority_class(
            ABOVE_NORMAL_PRIORITY_CLASS,
            "ABOVE_NORMAL_PRIORITY_CLASS",
        )

    nice_fn: Any = getattr(os, "nice", None)
    if callable(nice_fn):
        prev_nice: int = int(nice_fn(0))
        if prev_nice <= -5:
            return QoSStatus(
                applied=True,
                platform=sys.platform,
                priority_class=prev_nice,
                previous_priority_class=prev_nice,
                detail=f"POSIX process already at elevated nice={prev_nice}.",
            )
        try:
            new_nice: int = int(nice_fn(-5 - prev_nice))
            return QoSStatus(
                applied=True,
                platform=sys.platform,
                priority_class=new_nice,
                previous_priority_class=prev_nice,
                detail=f"POSIX process nice adjusted from {prev_nice} to {new_nice}.",
            )
        except OSError as exc:
            return QoSStatus(
                applied=False,
                platform=sys.platform,
                priority_class=prev_nice,
                previous_priority_class=prev_nice,
                detail=f"POSIX os.nice elevation unavailable without CAP_SYS_NICE: {exc}",
            )

    return QoSStatus(
        applied=False,
        platform=sys.platform,
        priority_class=None,
        previous_priority_class=None,
        detail="Platform does not expose Win32 SetPriorityClass or POSIX os.nice.",
    )


def reset_normal_qos() -> QoSStatus:
    """Restore the F3-Firewall process to the default OS scheduling priority.

    - Windows (win32): restores NORMAL_PRIORITY_CLASS (0x00000020).
    - POSIX: restores nice value toward 0 if currently negative.
    """
    if sys.platform == "win32":
        return _set_win32_priority_class(
            NORMAL_PRIORITY_CLASS,
            "NORMAL_PRIORITY_CLASS",
        )

    nice_fn: Any = getattr(os, "nice", None)
    if callable(nice_fn):
        prev_nice: int = int(nice_fn(0))
        if prev_nice == 0:
            return QoSStatus(
                applied=True,
                platform=sys.platform,
                priority_class=0,
                previous_priority_class=0,
                detail="POSIX process already at normal nice=0.",
            )
        try:
            new_nice: int = int(nice_fn(-prev_nice))
            return QoSStatus(
                applied=new_nice == 0,
                platform=sys.platform,
                priority_class=new_nice,
                previous_priority_class=prev_nice,
                detail=f"POSIX process nice restored from {prev_nice} to {new_nice}.",
            )
        except OSError as exc:
            return QoSStatus(
                applied=False,
                platform=sys.platform,
                priority_class=prev_nice,
                previous_priority_class=prev_nice,
                detail=f"POSIX os.nice reset failed: {exc}",
            )

    return QoSStatus(
        applied=False,
        platform=sys.platform,
        priority_class=None,
        previous_priority_class=None,
        detail="Platform does not expose Win32 SetPriorityClass or POSIX os.nice.",
    )
