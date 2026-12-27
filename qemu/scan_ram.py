#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Extract QEMU_LOG records from a QEMU guest-memory dump (ELF or raw)."""
import re
import sys
import pathlib

path = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/work/build/ram.bin")
out_path = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "/work/build/ram_log.txt")

data = path.read_bytes()
print(f"dump {len(data)} bytes, {data.count(b'QEMU_LOG')} markers")
seen = []
have = set()
for m in re.finditer(rb"QEMU_LOG [ -~\t]{0,600}", data):
    line = m.group(0).decode("latin1").rstrip()
    if line not in have:
        have.add(line)
        seen.append(line)
out_path.write_text("\n".join(seen) + "\n")
print(f"unique records: {len(seen)}")
