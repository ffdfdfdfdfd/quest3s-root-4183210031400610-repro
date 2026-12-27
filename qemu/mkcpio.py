#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the QEMU test initramfs (newc cpio + gzip).

Layout:
  /init            qemu/init (static aarch64, built with NDK)
  /system/bin/sh   same binary; used as the root-shell stub
  /exploit         test build of the exploit (-DKN_QEMU_TEST)
  /test.env        optional KEY=VALUE test configuration
"""
import gzip
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"


def pad4(b: bytes) -> bytes:
    return b"\0" * ((4 - len(b) % 4) % 4)


def entry(name: str, mode: int, data: bytes = b"", ino: int = 1,
          nlink: int = 1, rdev: tuple[int, int] = (0, 0)) -> bytes:
    names = name.encode() + b"\0"
    hdr = (
        b"070701"
        + f"{ino:08x}".encode()
        + f"{mode:08x}".encode()
        + b"00000000"  # uid
        + b"00000000"  # gid
        + f"{nlink:08x}".encode()
        + b"00000000"  # mtime
        + f"{len(data):08x}".encode()
        + b"00000000"  # devmajor
        + b"00000000"  # devminor
        + f"{rdev[0]:08x}".encode()
        + f"{rdev[1]:08x}".encode()
        + f"{len(names):08x}".encode()
        + b"00000000"  # check
    )
    assert len(hdr) == 110, len(hdr)
    # Kernel N_ALIGN (init/initramfs.c): name field length that makes
    # 110 + N_ALIGN(namesize) a multiple of 4.
    nalign = (((len(names) + 1) & ~3) + 2)
    assert nalign >= len(names)
    return hdr + names + b"\0" * (nalign - len(names)) + data + pad4(data)


def main() -> int:
    init = (BUILD / "init").read_bytes()
    exploit = (BUILD / "exploit-test").read_bytes()
    env_path = ROOT / "qemu" / "test.env"
    env = env_path.read_bytes() if env_path.exists() else b""

    out = bytearray()
    ino = 1
    for name, mode, data, nlink in [
        (".", 0o040755, b"", 2),
        ("dev", 0o040755, b"", 2),
        ("proc", 0o040755, b"", 2),
        ("sys", 0o040755, b"", 2),
        ("tmp", 0o040755, b"", 2),
        ("system", 0o040755, b"", 2),
        ("system/bin", 0o040755, b"", 2),
        ("init", 0o100755, init, 1),
        ("system/bin/sh", 0o100755, init, 1),
        ("exploit", 0o100755, exploit, 1),
        ("test.env", 0o100644, env, 1),
    ]:
        out += entry(name, mode, data, ino=ino, nlink=nlink)
        ino += 1
    # TRAILER
    out += entry("TRAILER!!!", 0, b"", ino=0, nlink=1)
    out += b"\0" * ((512 - len(out) % 512) % 512)

    dst = BUILD / "initramfs.cpio.gz"
    dst.write_bytes(gzip.compress(bytes(out), compresslevel=6))
    print(f"wrote {dst} ({dst.stat().st_size} bytes, cpio {len(out)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
