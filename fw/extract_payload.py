#!/usr/bin/env python3
"""Extract partition images from an Android A/B OTA payload.bin (v2).

Usage: python extract_payload.py payload.bin out_dir [partition ...]
Handles REPLACE (0), REPLACE_BZ (1), REPLACE_XZ (8), ZERO (6), DISCARD (7).
"""
import bz2
import hashlib
import lzma
import os
import struct
import sys


def rv(b, i):
    shift = 0
    val = 0
    while True:
        c = b[i]
        i += 1
        val |= (c & 0x7F) << shift
        if not (c & 0x80):
            return val, i
        shift += 7
        if shift > 70:
            raise ValueError("bad varint")


def fields(b):
    i = 0
    out = []
    while i < len(b):
        key, i = rv(b, i)
        fn = key >> 3
        wt = key & 7
        if wt == 0:
            v, i = rv(b, i)
            out.append((fn, wt, v))
        elif wt == 1:
            out.append((fn, wt, b[i:i + 8]))
            i += 8
        elif wt == 2:
            l, i = rv(b, i)
            out.append((fn, wt, b[i:i + l]))
            i += l
        elif wt == 5:
            out.append((fn, wt, b[i:i + 4]))
            i += 4
        else:
            raise ValueError(f"unexpected wire type {wt}")
    return out


def get(fs, fn, default=None):
    for n, w, v in fs:
        if n == fn:
            return v
    return default


def getall(fs, fn):
    return [v for n, w, v in fs if n == fn]


def parse_manifest(man):
    mf = fields(man)
    block_size = get(mf, 3)
    parts = []
    for _, _, pv in [(n, w, v) for n, w, v in mf if n == 13]:
        pf = fields(pv)
        name = get(pf, 1).decode()
        npi = get(pf, 7)
        size, phash = 0, None
        if npi is not None:
            nf = fields(npi)
            size = get(nf, 1, 0)
            phash = get(nf, 2)
        ops = []
        for ov in getall(pf, 8):
            of = fields(ov)
            op = {
                "type": get(of, 1, 0),
                "data_offset": get(of, 2, 0),
                "data_length": get(of, 3, 0),
                "dst": [],
            }
            for ev in getall(of, 6):
                ef = fields(ev)
                op["dst"].append((get(ef, 1, 0), get(ef, 2, 0)))
            ops.append(op)
        parts.append({"name": name, "size": size, "hash": phash, "ops": ops})
    return block_size, parts


def extract_one(f, base, part, block_size, out_path):
    size = part["size"]
    with open(out_path, "wb") as out:
        out.truncate(size)
        for op in part["ops"]:
            t = op["type"]
            total = sum(n for _, n in op["dst"]) * block_size
            f.seek(base + op["data_offset"])
            data = f.read(op["data_length"])
            if t == 0:
                raw = data
            elif t == 1:
                raw = bz2.decompress(data)
            elif t == 8:
                raw = lzma.decompress(data)
            elif t in (6, 7):
                raw = b"\x00" * total
            else:
                raise ValueError(f"{part['name']}: unsupported op type {t}")
            if len(raw) != total:
                raise ValueError(
                    f"{part['name']}: op produced {len(raw)} bytes, expected {total}"
                )
            off = 0
            for start_block, num_blocks in op["dst"]:
                n = num_blocks * block_size
                out.seek(start_block * block_size)
                out.write(raw[off:off + n])
                off += n
    h = hashlib.sha256()
    with open(out_path, "rb") as chk:
        while True:
            b = chk.read(1 << 20)
            if not b:
                break
            h.update(b)
    ok = part["hash"] is None or h.digest() == part["hash"]
    return ok, h.hexdigest()


def main():
    payload, out_dir = sys.argv[1], sys.argv[2]
    wanted = set(sys.argv[3:])
    os.makedirs(out_dir, exist_ok=True)
    with open(payload, "rb") as f:
        head = f.read(24)
        magic, ver, msize, ssize = struct.unpack(">4sQQI", head)
        if magic != b"CrAU" or ver != 2:
            raise SystemExit(f"bad payload header: {magic} v{ver}")
        man = f.read(msize)
        f.read(ssize)  # metadata signature
        base = 24 + msize + ssize
        block_size, parts = parse_manifest(man)
        print(f"payload v{ver}: {len(parts)} partitions, block={block_size}, data_base={base}")
        for p in parts:
            if wanted and p["name"] not in wanted:
                continue
            out_path = os.path.join(out_dir, p["name"] + ".img")
            if os.path.exists(out_path) and os.path.getsize(out_path) == p["size"]:
                print(f"[skip] {p['name']} exists")
                continue
            ok, digest = extract_one(f, base, p, block_size, out_path)
            print(f"[{'ok' if ok else 'HASH MISMATCH'}] {p['name']:16} {p['size']:>11} {digest[:16]}")
            if not ok:
                raise SystemExit(f"hash mismatch for {p['name']}")


if __name__ == "__main__":
    main()
