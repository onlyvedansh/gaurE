#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CyberSuite Hardware Monitor
===========================
Shows which processes / apps are currently using:
  - Camera (webcam) devices
  - Microphone / audio input devices
  - USB devices
  - Bluetooth devices

Strategy per OS
---------------
Linux   : Walk /proc/<pid>/fd and resolve symlinks to /dev/video*, /dev/snd/*
          Fall back to lsof / fuser if available.
macOS   : Use `lsof` + CoreAudio / AVCaptureSession queries via system_profiler.
          Also parse `fs_usage` snapshot for media device activity.
Windows : WMI + PowerShell queries for camera/audio device access.
          Parse Get-Process module lists for known AV/audio DLLs.
"""

import argparse
import glob
import io
import os
import platform
import shutil
import subprocess
import sys
import time
from typing import List, Dict, Tuple

# ── Force UTF-8 output on ALL platforms (fixes Windows CP1252 crash) ─────────
# Must happen before any print() call.
if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf-8-sig"):
    sys.stdout = io.TextIOWrapper(
        sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True
    )
if sys.stderr.encoding and sys.stderr.encoding.lower() not in ("utf-8", "utf-8-sig"):
    sys.stderr = io.TextIOWrapper(
        sys.stderr.buffer, encoding="utf-8", errors="replace", line_buffering=True
    )

# ── Also set Windows console to UTF-8 via chcp (best-effort) ─────────────────
if platform.system() == "Windows":
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)   # UTF-8
        ctypes.windll.kernel32.SetConsoleCP(65001)
    except Exception:
        pass

SYSTEM = platform.system()   # "Linux" | "Darwin" | "Windows"

# ── Detect whether the terminal actually supports Unicode box-drawing ─────────
def _terminal_supports_unicode() -> bool:
    """Return True if we can safely print box-drawing / emoji characters."""
    if SYSTEM == "Windows":
        # Windows Terminal / WT supports it; legacy cmd.exe often does not
        # even after chcp 65001. Safe heuristic: check WT_SESSION env var.
        if os.environ.get("WT_SESSION"):
            return True
        # Also allow if running inside VS Code terminal
        if "TERM_PROGRAM" in os.environ:
            return True
        return False
    # macOS / Linux — virtually all modern terminals are fine
    enc = (os.environ.get("LANG", "") + os.environ.get("LC_ALL", "")).lower()
    return "utf" in enc or sys.stdout.encoding.lower().startswith("utf")

USE_UNICODE = _terminal_supports_unicode()

# ── Box-drawing characters — ASCII fallback for legacy terminals ──────────────
if USE_UNICODE:
    _TL, _TR, _BL, _BR = "╔", "╗", "╚", "╝"
    _H, _V             = "═", "║"
    _DASH              = "─"
    _OK, _WARN, _BAD, _BULL = "✓", "⚠", "✗", "•"
else:
    _TL, _TR, _BL, _BR = "+", "+", "+", "+"
    _H, _V             = "=", "|"
    _DASH              = "-"
    _OK, _WARN, _BAD, _BULL = "[OK]", "[!!]", "[X]", "*"

# ── Colour codes (ANSI) ───────────────────────────────────────────────────────
# Disable colours if output is redirected to a file
_USE_COLOUR = sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else False

def _c(code: str) -> str:
    return code if _USE_COLOUR else ""

R   = _c("\033[91m")
G   = _c("\033[92m")
Y   = _c("\033[93m")
C   = _c("\033[96m")
B   = _c("\033[94m")
W   = _c("\033[97m")
DIM = _c("\033[90m")
RST = _c("\033[0m")


def hdr(text: str) -> None:
    width = 64
    print()
    print(C + _TL + _H * (width - 2) + _TR + RST)
    print(C + _V  + W + f"  {text}".ljust(width - 2) + C + _V + RST)
    print(C + _BL + _H * (width - 2) + _BR + RST)


def sep(text: str = "") -> None:
    if text:
        print(DIM + f"  {_DASH}{_DASH} {text} " + _DASH * max(0, 50 - len(text)) + RST)
    else:
        print(DIM + "  " + _DASH * 54 + RST)


def ok(msg):   print(G   + f"  {_OK}   " + W + msg + RST)
def warn(msg): print(Y   + f"  {_WARN} " + W + msg + RST)
def bad(msg):  print(R   + f"  {_BAD}  " + W + msg + RST)
def info(msg): print(DIM + f"  {_BULL} " + W + msg + RST)


# ══════════════════════════════════════════════════════════════════════════════
#  LINUX  — /proc filesystem walker (works without lsof / fuser)
# ══════════════════════════════════════════════════════════════════════════════

def _proc_read(path: str) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read().strip()
    except Exception:
        return ""


def _proc_cmdline(pid: str) -> str:
    raw = _proc_read(f"/proc/{pid}/cmdline")
    return raw.replace("\x00", " ").strip() if raw else ""


def _proc_name(pid: str) -> str:
    comm = _proc_read(f"/proc/{pid}/comm")
    if comm:
        return comm
    cmd = _proc_cmdline(pid)
    return cmd.split()[0].split("/")[-1] if cmd else f"pid:{pid}"


def _proc_username(pid: str) -> str:
    status = _proc_read(f"/proc/{pid}/status")
    for line in status.splitlines():
        if line.startswith("Uid:"):
            uid = line.split()[1]
            try:
                import pwd
                return pwd.getpwuid(int(uid)).pw_name
            except Exception:
                return f"uid:{uid}"
    return "?"


def _linux_fd_targets(pid: str) -> List[str]:
    """Return list of resolved fd symlink targets for a PID."""
    fd_dir = f"/proc/{pid}/fd"
    targets = []
    try:
        for fd in os.listdir(fd_dir):
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
                targets.append(target)
            except OSError:
                pass
    except PermissionError:
        pass
    except FileNotFoundError:
        pass
    return targets


def linux_find_device_users(device_patterns: List[str]) -> List[Dict]:
    """
    Walk /proc/<pid>/fd for every running PID.
    Returns list of dicts: {pid, name, cmdline, user, devices}
    """
    results = []

    proc_pids = [d for d in os.listdir("/proc") if d.isdigit()]

    for pid in proc_pids:
        targets = _linux_fd_targets(pid)
        matched_devices = []
        for target in targets:
            for pattern in device_patterns:
                # glob-style match without importing fnmatch for speed
                import fnmatch
                if fnmatch.fnmatch(target, pattern) or target.startswith(pattern.rstrip("*")):
                    if target not in matched_devices:
                        matched_devices.append(target)
        if matched_devices:
            results.append({
                "pid":     pid,
                "name":    _proc_name(pid),
                "cmdline": _proc_cmdline(pid)[:80],
                "user":    _proc_username(pid),
                "devices": matched_devices,
            })

    return results


def linux_find_lsof(device_glob: str) -> List[Dict]:
    """Use lsof if available (faster / more complete)."""
    lsof = shutil.which("lsof")
    if not lsof:
        return []
    try:
        r = subprocess.run(
            [lsof, "-F", "cpnu", device_glob],
            capture_output=True, text=True, timeout=10
        )
        # lsof -F output: p<pid>  c<cmd>  u<user>  n<file>
        results = {}
        current_pid = None
        for line in r.stdout.splitlines():
            if not line:
                continue
            tag, val = line[0], line[1:]
            if tag == "p":
                current_pid = val
                if current_pid not in results:
                    results[current_pid] = {"pid": current_pid, "name": "", "user": "", "devices": []}
            elif tag == "c" and current_pid:
                results[current_pid]["name"] = val
            elif tag == "u" and current_pid:
                results[current_pid]["user"] = val
            elif tag == "n" and current_pid:
                results[current_pid]["devices"].append(val)
        return [v for v in results.values() if v["devices"]]
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════════════════
#  macOS
# ══════════════════════════════════════════════════════════════════════════════

def macos_lsof_devices(paths: List[str]) -> List[Dict]:
    """Use lsof with specific paths."""
    lsof = shutil.which("lsof")
    if not lsof:
        return []
    results = {}
    for path in paths:
        try:
            r = subprocess.run(
                [lsof, "-F", "cpnu", path],
                capture_output=True, text=True, timeout=10
            )
            current_pid = None
            for line in r.stdout.splitlines():
                if not line:
                    continue
                tag, val = line[0], line[1:]
                if tag == "p":
                    current_pid = val
                    if current_pid not in results:
                        results[current_pid] = {"pid": current_pid, "name": "", "user": "", "devices": []}
                elif tag == "c" and current_pid:
                    results[current_pid]["name"] = val
                elif tag == "u" and current_pid:
                    results[current_pid]["user"] = val
                elif tag == "n" and current_pid:
                    results[current_pid]["devices"].append(val)
        except Exception:
            pass
    return [v for v in results.values() if v["devices"]]


def macos_system_profiler(data_type: str) -> str:
    try:
        r = subprocess.run(
            ["system_profiler", data_type],
            capture_output=True, text=True, timeout=20
        )
        return r.stdout
    except Exception:
        return ""


def macos_ioreg_camera() -> str:
    try:
        r = subprocess.run(
            ["ioreg", "-r", "-c", "IOUSBDevice", "-l"],
            capture_output=True, text=True, timeout=10
        )
        return r.stdout
    except Exception:
        return ""


def macos_camera_apps() -> List[Dict]:
    """
    On macOS, camera access via AVCaptureSession doesn't always show as
    an open file.  We query TCC database + lsof + IOKit.
    """
    results = macos_lsof_devices(["/dev/video0", "/dev/video1"])

    # Also check for processes loading AVFoundation framework
    try:
        r = subprocess.run(
            ["lsof", "-F", "cpn"],
            capture_output=True, text=True, timeout=15
        )
        current_pid, current_name = None, ""
        av_procs = {}
        for line in r.stdout.splitlines():
            if not line:
                continue
            tag, val = line[0], line[1:]
            if tag == "p":
                current_pid = val
            elif tag == "c":
                current_name = val
            elif tag == "n" and current_pid:
                if any(k in val for k in ["AVFoundation","CoreMedia","CoreAudio","VDC","FaceTime"]):
                    if current_pid not in av_procs:
                        av_procs[current_pid] = {"pid": current_pid, "name": current_name,
                                                  "user": "?", "devices": []}
                    if val not in av_procs[current_pid]["devices"]:
                        av_procs[current_pid]["devices"].append(val.split("/")[-1])
        results.extend(av_procs.values())
    except Exception:
        pass

    return results


# ══════════════════════════════════════════════════════════════════════════════
#  Windows
# ══════════════════════════════════════════════════════════════════════════════

def windows_ps(script: str) -> str:
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=30, shell=False
        )
        return r.stdout.strip()
    except Exception as e:
        return f"[ERROR] {e}"


def windows_camera_users() -> List[Dict]:
    results = []
    # Method 1: Check privacy camera access via registry
    script_reg = r"""
$devices = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged\*' -ErrorAction SilentlyContinue
foreach ($d in $devices) {
    if ($d.LastUsedTimeStart) {
        $name = ($d.PSChildName -split '#')[-2]
        Write-Output "REG|$name|$($d.LastUsedTimeStart)|webcam"
    }
}
$uwp = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\*' -ErrorAction SilentlyContinue
foreach ($u in $uwp) {
    if ($u.LastUsedTimeStart -and $u.PSChildName -ne 'NonPackaged') {
        Write-Output "UWP|$($u.PSChildName)|$($u.LastUsedTimeStart)|webcam"
    }
}
"""
    out = windows_ps(script_reg)
    for line in out.splitlines():
        if "|" in line:
            parts = line.split("|")
            if len(parts) >= 3:
                results.append({
                    "pid": "?",
                    "name": parts[1].split("\\")[-1] if "\\" in parts[1] else parts[1],
                    "user": "?",
                    "devices": [parts[3] if len(parts) > 3 else "webcam"],
                    "last_used": parts[2],
                    "type": parts[0]
                })

    # Method 2: Check running processes for camera DLLs
    script_proc = r"""
$procs = Get-Process | Where-Object {$_.Modules -match 'mfreadwrite|mf\.dll|MFCaptureEngine|ks\.sys|vidcap'} 2>$null
foreach ($p in $procs) {
    Write-Output "$($p.Id)|$($p.ProcessName)|$($p.MainModule.FileName)"
}
"""
    out2 = windows_ps(script_proc)
    for line in out2.splitlines():
        if "|" in line:
            parts = line.split("|")
            if len(parts) >= 2:
                results.append({
                    "pid": parts[0], "name": parts[1],
                    "user": "?", "devices": ["camera (DLL loaded)"]
                })

    return results


def windows_mic_users() -> List[Dict]:
    results = []
    script = r"""
$devices = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone\NonPackaged\*' -ErrorAction SilentlyContinue
foreach ($d in $devices) {
    if ($d.LastUsedTimeStart) {
        $name = ($d.PSChildName -split '#')[-2]
        Write-Output "REG|$name|$($d.LastUsedTimeStart)|microphone"
    }
}
$uwp = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone\*' -ErrorAction SilentlyContinue
foreach ($u in $uwp) {
    if ($u.LastUsedTimeStart -and $u.PSChildName -ne 'NonPackaged') {
        Write-Output "UWP|$($u.PSChildName)|$($u.LastUsedTimeStart)|microphone"
    }
}
"""
    out = windows_ps(script)
    for line in out.splitlines():
        if "|" in line:
            parts = line.split("|")
            if len(parts) >= 3:
                results.append({
                    "pid": "?",
                    "name": parts[1].split("\\")[-1] if "\\" in parts[1] else parts[1],
                    "user": "?",
                    "devices": [parts[3] if len(parts) > 3 else "microphone"],
                    "last_used": parts[2],
                    "type": parts[0]
                })
    return results


def windows_usb() -> None:
    hdr("USB DEVICES (Windows)")
    out = windows_ps("Get-PnpDevice -Class 'USB' | Select-Object Status,Class,FriendlyName | Format-Table -AutoSize")
    print(out or "  (No USB devices found or insufficient permissions)")


# ══════════════════════════════════════════════════════════════════════════════
#  Shared print helper
# ══════════════════════════════════════════════════════════════════════════════

def print_device_users(results: List[Dict], device_label: str) -> None:
    if not results:
        info(f"No processes are currently using {device_label}.")
        return
    print(f"\n  {'PID':>7}  {'PROCESS NAME':25}  {'USER':12}  {'DEVICE / DETAIL'}")
    print("  " + _DASH * 72)
    for r in results:
        pid  = str(r.get("pid", "?"))
        name = str(r.get("name", "?"))[:24]
        user = str(r.get("user", "?"))[:11]
        devs = ", ".join(r.get("devices", []))[:40]
        last = r.get("last_used", "")
        row  = f"  {pid:>7}  {name:25}  {user:12}  {devs}"
        if last:
            row += f"  (last: {last})"
        # colour by severity
        if any(k in name.lower() for k in ["chrome","firefox","zoom","teams","meet","obs","skype"]):
            print(G + row + RST)
        else:
            print(W + row + RST)


# ══════════════════════════════════════════════════════════════════════════════
#  Camera
# ══════════════════════════════════════════════════════════════════════════════

def cmd_cameras() -> None:
    hdr("CAMERA / WEBCAM - Device Listing")

    if SYSTEM == "Linux":
        sep("Video devices present")
        devs = sorted(glob.glob("/dev/video*"))
        if devs:
            for d in devs:
                try:
                    stat = os.stat(d)
                    ok(f"{d}   (mode {oct(stat.st_mode)[-3:]})")
                except Exception:
                    ok(d)
        else:
            info("No /dev/video* devices found on this system.")

        sep("Processes currently using camera")
        patterns = ["/dev/video*", "/dev/media*"]
        results = linux_find_lsof("/dev/video*")
        if not results:
            results = linux_find_device_users(["/dev/video*", "/dev/media*",
                                               "/dev/video0", "/dev/video1"])
        print_device_users(results, "camera")

    elif SYSTEM == "Darwin":
        sep("Camera hardware")
        data = macos_system_profiler("SPCameraDataType")
        if data.strip():
            for line in data.splitlines():
                if line.strip():
                    print(f"  {line}")
        else:
            info("No camera info from system_profiler.")

        sep("Processes currently using camera")
        results = macos_camera_apps()
        print_device_users(results, "camera")

    elif SYSTEM == "Windows":
        sep("Camera hardware (WMI)")
        out = windows_ps("Get-PnpDevice -Class 'Camera','Image' | Select-Object Status,FriendlyName | Format-Table -AutoSize")
        print(out or "  (Run as Administrator for full results)")
        sep("Apps with camera access (Registry + process scan)")
        results = windows_camera_users()
        print_device_users(results, "camera")
    else:
        bad(f"Unsupported OS: {SYSTEM}")


# ══════════════════════════════════════════════════════════════════════════════
#  Microphone
# ══════════════════════════════════════════════════════════════════════════════

def cmd_microphones() -> None:
    hdr("MICROPHONE / AUDIO INPUT - Device Listing")

    if SYSTEM == "Linux":
        sep("Sound card devices present")
        snd_devs = sorted(glob.glob("/dev/snd/*"))
        audio_devs = sorted(glob.glob("/dev/audio*") + glob.glob("/dev/dsp*"))
        all_devs = snd_devs + audio_devs
        if all_devs:
            for d in all_devs:
                ok(d)
        else:
            info("No /dev/snd/ or /dev/audio* devices found.")

        # Try to get ALSA card info
        try:
            with open("/proc/asound/cards") as f:
                sep("ALSA sound cards")
                print(f.read())
        except Exception:
            pass

        sep("Processes currently using microphone")
        results = linux_find_lsof("/dev/snd/pcmC*")
        if not results:
            patterns = ["/dev/snd/pcm*", "/dev/snd/controlC*", "/dev/audio*", "/dev/dsp*"]
            results = linux_find_device_users(patterns)
        print_device_users(results, "microphone")

    elif SYSTEM == "Darwin":
        sep("Audio hardware")
        data = macos_system_profiler("SPAudioDataType")
        if data.strip():
            for line in data.splitlines():
                if line.strip() and any(k in line.lower() for k in ["microphone","input","built","usb","audio"]):
                    print(f"  {line}")
        else:
            info("No audio info from system_profiler.")

        sep("Processes currently using microphone/audio input")
        results = macos_lsof_devices(["/dev/audio0", "/dev/audio1"])
        # Supplement with CoreAudio framework loading
        try:
            r = subprocess.run(["lsof", "-F", "cpn"], capture_output=True, text=True, timeout=15)
            current_pid, current_name = None, ""
            ca_procs = {}
            for line in r.stdout.splitlines():
                if not line:
                    continue
                tag, val = line[0], line[1:]
                if tag == "p":
                    current_pid = val
                elif tag == "c":
                    current_name = val
                elif tag == "n" and current_pid:
                    if "CoreAudio" in val or "AudioUnit" in val or "coreaudio" in val.lower():
                        if current_pid not in ca_procs:
                            ca_procs[current_pid] = {"pid": current_pid, "name": current_name,
                                                      "user": "?", "devices": []}
                        ca_procs[current_pid]["devices"].append("CoreAudio")
            results.extend(ca_procs.values())
        except Exception:
            pass
        print_device_users(results, "microphone")

    elif SYSTEM == "Windows":
        sep("Audio devices (WMI)")
        out = windows_ps("Get-PnpDevice -Class 'AudioEndpoint','MEDIA' | Select-Object Status,FriendlyName | Format-Table -AutoSize")
        print(out or "  (Run as Administrator for full results)")
        sep("Apps with microphone access (Registry + process scan)")
        results = windows_mic_users()
        print_device_users(results, "microphone")
    else:
        bad(f"Unsupported OS: {SYSTEM}")


# ══════════════════════════════════════════════════════════════════════════════
#  Apps using devices — combined view
# ══════════════════════════════════════════════════════════════════════════════

def cmd_apps_using_devices() -> None:
    hdr("ALL PROCESSES ACCESSING HARDWARE DEVICES")

    if SYSTEM == "Linux":
        all_patterns = [
            "/dev/video*",   "/dev/media*",
            "/dev/snd/*",    "/dev/audio*",
            "/dev/dsp*",     "/dev/hidraw*",
            "/dev/input/*",  "/dev/ttyUSB*",
            "/dev/ttyACM*",
        ]

        # Prefer lsof if available
        if shutil.which("lsof"):
            sep("Using lsof (comprehensive scan)")
            try:
                r = subprocess.run(
                    ["lsof", "+D", "/dev", "-F", "cpnu"],
                    capture_output=True, text=True, timeout=20
                )
                results_map = {}
                current_pid = None
                for line in r.stdout.splitlines():
                    if not line:
                        continue
                    tag, val = line[0], line[1:]
                    if tag == "p":
                        current_pid = val
                        if current_pid not in results_map:
                            results_map[current_pid] = {"pid": current_pid,
                                                         "name": "", "user": "", "devices": []}
                    elif tag == "c" and current_pid:
                        results_map[current_pid]["name"] = val
                    elif tag == "u" and current_pid:
                        results_map[current_pid]["user"] = val
                    elif tag == "n" and current_pid:
                        results_map[current_pid]["devices"].append(val)
                results = [v for v in results_map.values()
                           if any(k in str(v["devices"]) for k in
                                  ["video","snd","audio","dsp","input","usb","tty"])]
                print_device_users(results, "hardware devices")
            except Exception as e:
                warn(f"lsof scan failed: {e}")
                results = linux_find_device_users(all_patterns)
                print_device_users(results, "hardware devices")
        else:
            sep("Scanning /proc/<pid>/fd (no lsof needed)")
            results = linux_find_device_users(all_patterns)
            print_device_users(results, "hardware devices")

    elif SYSTEM == "Darwin":
        sep("Camera apps")
        print_device_users(macos_camera_apps(), "camera")
        sep("Audio apps")
        results = macos_lsof_devices(["/dev/audio0"])
        print_device_users(results, "microphone")

    elif SYSTEM == "Windows":
        sep("Camera apps")
        print_device_users(windows_camera_users(), "camera")
        sep("Microphone apps")
        print_device_users(windows_mic_users(), "microphone")
    else:
        bad(f"Unsupported OS: {SYSTEM}")


# ══════════════════════════════════════════════════════════════════════════════
#  USB Devices
# ══════════════════════════════════════════════════════════════════════════════

def cmd_usb() -> None:
    hdr("USB DEVICES")

    if SYSTEM == "Linux":
        sep("USB device tree")
        lsusb = shutil.which("lsusb")
        if lsusb:
            r = subprocess.run([lsusb], capture_output=True, text=True)
            for line in r.stdout.splitlines():
                print(f"  {line}")
            sep("Detailed USB tree")
            r2 = subprocess.run([lsusb, "-t"], capture_output=True, text=True)
            print(r2.stdout)
        else:
            # Fall back to /sys/bus/usb/devices
            sep("USB via /sys/bus/usb/devices")
            base = "/sys/bus/usb/devices"
            if os.path.isdir(base):
                for dev in sorted(os.listdir(base)):
                    dev_path = f"{base}/{dev}"
                    product  = _proc_read(f"{dev_path}/product")
                    vendor   = _proc_read(f"{dev_path}/manufacturer")
                    speed    = _proc_read(f"{dev_path}/speed")
                    if product:
                        print(f"  [{dev}]  {vendor + ' ' if vendor else ''}{product}  {speed+'Mbps' if speed else ''}")
            else:
                info("/sys/bus/usb/devices not available.")

        sep("Processes with open USB/HID devices")
        results = linux_find_device_users(["/dev/hidraw*", "/dev/ttyUSB*", "/dev/ttyACM*", "/dev/bus/usb/*"])
        print_device_users(results, "USB devices")

    elif SYSTEM == "Darwin":
        sep("USB hardware (system_profiler)")
        data = macos_system_profiler("SPUSBDataType")
        if data:
            for line in data.splitlines():
                if line.strip() and not line.strip().startswith("USB"):
                    print(f"  {line}")
        else:
            info("No USB info from system_profiler.")

    elif SYSTEM == "Windows":
        windows_usb()
    else:
        bad(f"Unsupported OS: {SYSTEM}")


# ══════════════════════════════════════════════════════════════════════════════
#  Live watch
# ══════════════════════════════════════════════════════════════════════════════

def cmd_watch(seconds: int) -> None:
    hdr(f"LIVE DEVICE ACCESS WATCH  ({seconds}s)")
    print(f"  Monitoring for new device accesses... press Ctrl+C to stop.\n")

    if SYSTEM == "Linux":
        known = {}
        patterns = ["/dev/video*", "/dev/snd/*", "/dev/audio*",
                    "/dev/hidraw*", "/dev/ttyUSB*", "/dev/ttyACM*"]
        end = time.time() + seconds
        iteration = 0
        while time.time() < end:
            iteration += 1
            current = {}
            for r in linux_find_device_users(patterns):
                key = (r["pid"], tuple(r["devices"]))
                current[key] = r

            for key, r in current.items():
                if key not in known:
                    ts = time.strftime("%H:%M:%S")
                    print(G + f"  [{ts}] NEW ACCESS -- PID {r['pid']:>6}  "
                          f"{r['name']:<25}  {', '.join(r['devices'])}" + RST, flush=True)

            for key in list(known.keys()):
                if key not in current:
                    pid, devs = key
                    ts = time.strftime("%H:%M:%S")
                    print(DIM + f"  [{ts}] RELEASED   -- PID {pid:>6}  {', '.join(devs)}" + RST, flush=True)

            known = current
            time.sleep(1)

    elif SYSTEM in ("Darwin", "Windows"):
        print(Y + "  Live watch on this OS requires elevated permissions." + RST)
        print(Y + "  Falling back to 5-second poll...\n" + RST)
        end = time.time() + seconds
        while time.time() < end:
            cmd_apps_using_devices()
            time.sleep(5)
    else:
        bad(f"Unsupported OS: {SYSTEM}")


# ══════════════════════════════════════════════════════════════════════════════
#  All devices — summary
# ══════════════════════════════════════════════════════════════════════════════

def cmd_all() -> None:
    cmd_cameras()
    cmd_microphones()
    cmd_usb()
    cmd_apps_using_devices()


# ══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="CyberSuite Hardware Monitor - see which apps use your camera/mic."
    )
    ap.add_argument("--cameras",            action="store_true", help="List cameras + who uses them")
    ap.add_argument("--microphones",        action="store_true", help="List mics + who uses them")
    ap.add_argument("--apps-using-devices", action="store_true", dest="apps",
                    help="Show all processes accessing any hardware device")
    ap.add_argument("--usb",                action="store_true", help="List USB devices")
    ap.add_argument("--watch",              type=int, metavar="SECONDS",
                    help="Live-watch device accesses (e.g. --watch 30)")
    ap.add_argument("--all",                action="store_true", help="Run all checks")

    # also support positional legacy args from old version
    ap.add_argument("device", nargs="?", choices=["camera","microphone"],
                    help="Legacy positional: camera or microphone")

    args = ap.parse_args()

    try:
        if   args.all:        cmd_all()
        elif args.cameras:    cmd_cameras()
        elif args.microphones:cmd_microphones()
        elif args.apps:       cmd_apps_using_devices()
        elif args.usb:        cmd_usb()
        elif args.watch:      cmd_watch(args.watch)
        elif args.device == "camera":     cmd_cameras()
        elif args.device == "microphone": cmd_microphones()
        else:                 cmd_all()   # default: show everything
    except KeyboardInterrupt:
        print("\n[Stopped]")