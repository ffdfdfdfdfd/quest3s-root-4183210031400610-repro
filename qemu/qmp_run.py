#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run qemu-system-aarch64 with the Quest 3S kernel and dump guest RAM.

Runs inside the quest-qemu container (python3 + qemu-system-arm installed).
QEMU is started with -no-shutdown.  When the guest powers off (SHUTDOWN
event) or after a timeout, guest RAM is written with QMP pmemsave and QEMU
quits.  The caller then searches the dump for QEMU_LOG records.
"""
import json
import os
import pathlib
import select
import socket
import subprocess
import sys
import time

WORK = pathlib.Path("/work")
BUILD = WORK / "build"
SOCK = BUILD / "qmp.sock"
RAM = BUILD / "ram.bin"
MEM_MB = int(os.environ.get("QEMU_MEM_MB", "1024"))
TIMEOUT = int(os.environ.get("QEMU_TIMEOUT", "300"))


def qmp_send(f, obj):
    f.write(json.dumps(obj).encode() + b"\n")
    f.write(b"\n")
    f.flush()
    return json.loads(f.readline().decode())


def qmp_read_until(sock, f, deadline):
    while time.time() < deadline:
        rem = deadline - time.time()
        if rem <= 0:
            break
        r, _, _ = select.select([sock], [], [], rem)
        if not r:
            return "timeout"
        line = f.readline()
        if not line:
            return "eof"
        line = line.strip()
        if not line or not line.startswith(b"{"):
            continue
        msg = json.loads(line.decode())
        if "event" in msg:
            if msg["event"] == "SHUTDOWN":
                return "shutdown"
            continue
        return msg
    return "timeout"


def main():
    if SOCK.exists():
        SOCK.unlink()
    if RAM.exists():
        RAM.unlink()
    cmd = [
        "qemu-system-aarch64",
        "-M", "virt",
        "-cpu", "max",
        "-smp", "6",
        "-m", str(MEM_MB),
        "-display", "none",
        "-serial", "null",
        "-kernel", str(WORK / "fw" / "parts" / "kernel.img"),
        "-initrd", str(BUILD / "initramfs.cpio.gz"),
        "-append", "rdinit=/init panic=-1 oops=panic",
        "-qmp", f"unix:{SOCK},server=on,wait=off",
        "-no-shutdown",
    ]
    log = open(BUILD / "qemu.out", "wb")
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 30
    while not SOCK.exists() and time.time() < deadline:
        if proc.poll() is not None:
            print(f"qemu exited early rc={proc.returncode}", file=sys.stderr)
            return 2
        time.sleep(0.1)
    if not SOCK.exists():
        proc.kill()
        print("qmp socket did not appear", file=sys.stderr)
        return 3

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(str(SOCK))
    f = sock.makefile("rwb")
    greeting = json.loads(f.readline().decode())
    print("qmp:", greeting.get("QMP", {}).get("version", {}).get("qemu", "?"))
    print("cap:", qmp_send(f, {"execute": "qmp_capabilities"}))

    deadline = time.time() + TIMEOUT
    state = qmp_read_until(sock, f, deadline)
    print("guest state:", state)
    time.sleep(1)

    print(f"dumping guest memory to {RAM} ...")
    r = qmp_send(f, {
        "execute": "dump-guest-memory",
        "arguments": {
            "paging": False,
            "protocol": f"file:{RAM}",
            "detach": False,
        },
    })
    print("dump-guest-memory:", r)
    try:
        qmp_send(f, {"execute": "quit"})
    except Exception:
        pass
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
    f.close()
    log.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
