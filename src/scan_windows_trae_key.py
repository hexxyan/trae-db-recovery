#!/usr/bin/env python3
"""Scan a running Trae process on Windows for the SQLCipher raw key.

Requires:
  - Windows
  - Administrator shell recommended
  - Trae CN / TRAE SOLO CN already running with ai-agent loaded
  - Python 3.10+

Uses SQLCipher 4 page-1 HMAC-SHA512 verification.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}

PAGE_SIZE = 4096
CHUNK_SIZE = 4 * 1024 * 1024
OVERLAP = 128
KEY_HEX_LEN = 64

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def load_page_one(database: Path) -> bytes:
    data = database.read_bytes()[:PAGE_SIZE]
    if len(data) != PAGE_SIZE:
        die(f"could not read first page from {database}")
    return data


def verify_key_hex(key_hex: str, page_one: bytes) -> bool:
    if len(key_hex) != KEY_HEX_LEN:
        return False
    if any(c not in "0123456789abcdefABCDEF" for c in key_hex):
        return False
    key = bytes.fromhex(key_hex)
    mac_salt = bytes(b ^ 0x3A for b in page_one[:16])
    mac_key = hashlib.pbkdf2_hmac("sha512", key, mac_salt, 2, dklen=32)
    payload = page_one[16:4032] + struct.pack("<I", 1)
    digest = hmac.new(mac_key, payload, hashlib.sha512).digest()
    return hmac.compare_digest(digest, page_one[4032:4096])


def find_trae_pids():
    try:
        out = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            text=True,
            errors="replace",
            timeout=15,
        )
    except Exception as exc:
        die(f"tasklist failed: {exc}")

    candidates = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) < 5:
            continue
        name = parts[0]
        lower = name.lower()
        if "trae" not in lower and "solo" not in lower:
            continue
        try:
            pid = int(parts[1])
            mem_text = parts[4].replace(",", "").replace(" K", "").replace("K", "").strip()
            mem_kb = int(mem_text or "0")
        except ValueError:
            continue
        candidates.append((mem_kb, name, pid))

    candidates.sort(reverse=True)
    ranked = []
    for mem_kb, name, pid in candidates:
        has_ai = False
        try:
            mods = subprocess.check_output(
                ["tasklist", "/FI", f"PID eq {pid}", "/M", "/FO", "CSV", "/NH"],
                text=True,
                errors="replace",
                timeout=15,
            ).lower()
            has_ai = "ai_agent" in mods or "ai-agent" in mods
        except Exception:
            pass
        ranked.append((pid, f"{name} mem={mem_kb}KB ai_agent={has_ai}", has_ai))

    ranked.sort(key=lambda item: (0 if item[2] else 1))
    return [(pid, label) for pid, label, _ in ranked]


def open_process(pid: int):
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        die(f"OpenProcess({pid}) failed, winerror={err}. Run as Administrator?")
    return handle


def iter_regions(handle):
    mbi = MEMORY_BASIC_INFORMATION()
    address = 0
    while True:
        result = kernel32.VirtualQueryEx(
            handle,
            ctypes.c_void_p(address),
            ctypes.byref(mbi),
            ctypes.sizeof(mbi),
        )
        if not result:
            break
        base = mbi.BaseAddress or 0
        size = int(mbi.RegionSize)
        protect = int(mbi.Protect)
        state = int(mbi.State)
        if (
            state == MEM_COMMIT
            and size > 0
            and (protect & PAGE_GUARD) == 0
            and (protect & 0xFF) in PAGE_READABLE
        ):
            yield base, size
        next_addr = base + size
        if next_addr <= address:
            break
        address = next_addr


def read_memory(handle, address: int, size: int):
    buffer = (ctypes.c_char * size)()
    read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(address),
        buffer,
        size,
        ctypes.byref(read),
    )
    if not ok or read.value == 0:
        return None
    return bytes(buffer[: read.value])


HEX_RE = re.compile(rb"(?:x')?([0-9a-fA-F]{64})(?:')?")


def scan_process(pid: int, page_one: bytes):
    handle = open_process(pid)
    try:
        scanned = 0
        for base, size in iter_regions(handle):
            offset = 0
            carry = b""
            while offset < size:
                want = min(CHUNK_SIZE, size - offset)
                chunk = read_memory(handle, base + offset, want)
                if chunk is None:
                    offset += want
                    carry = b""
                    continue
                data = carry + chunk
                for match in HEX_RE.finditer(data):
                    key_hex = match.group(1).decode("ascii")
                    abs_addr = base + offset - len(carry) + match.start(1)
                    if verify_key_hex(key_hex, page_one):
                        return key_hex, abs_addr
                scanned += len(chunk)
                carry = data[-OVERLAP:] if len(data) >= OVERLAP else data
                offset += want
        print(f"[pid {pid}] scanned ~{scanned} bytes, no verified key", file=sys.stderr)
        return None
    finally:
        kernel32.CloseHandle(handle)


def save_key(path: Path, key_hex: str, address: int, pid: int) -> None:
    if path.exists():
        die(f"refusing to overwrite existing file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "enc_key": key_hex,
        "address": f"0x{address:x}",
        "pid": pid,
        "source": "Windows Trae process memory; HMAC-SHA512 verified",
    }
    content = json.dumps(payload, indent=2) + chr(10)
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def main() -> int:
    if os.name != "nt":
        die("this script is for Windows only")

    parser = argparse.ArgumentParser(description="Scan Trae process memory for SQLCipher key (Windows)")
    parser.add_argument("database", type=Path, help="path to encrypted database.db (backup copy preferred)")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("work") / "trae-sqlcipher-key.json",
        help="output key json path",
    )
    parser.add_argument("--pid", type=int, default=0, help="optional Trae process pid")
    args = parser.parse_args()

    if not args.database.is_file():
        die(f"database not found: {args.database}")

    page_one = load_page_one(args.database)
    if args.pid:
        targets = [(args.pid, f"user-supplied pid={args.pid}")]
    else:
        targets = find_trae_pids()
        if not targets:
            die("no Trae process found; start Trae CN first")

    print("candidate processes:")
    for pid, label in targets:
        print(f"  pid={pid} {label}")

    for pid, label in targets:
        print(f"scanning {label} ...")
        try:
            found = scan_process(pid, page_one)
        except SystemExit:
            raise
        except Exception as exc:
            print(f"scan failed for pid={pid}: {exc}", file=sys.stderr)
            continue
        if found:
            key_hex, address = found
            save_key(args.output, key_hex, address, pid)
            print(f"verified key saved to {args.output}")
            return 0

    die("no HMAC-verified SQLCipher key found", code=3)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
