#!/usr/bin/env python3
"""Resolve call targets and disassemble kernel functions by name."""
import bisect
import re
import sys
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

VMLINUX = "vmlinux.elf"


class Kernel:
    def __init__(self, path=VMLINUX):
        self.f = open(path, "rb")
        self.elf = ELFFile(self.f)
        self.symtab = self.elf.get_section_by_name(".symtab")
        self.syms = {}
        self.funcs = []
        for s in self.symtab.iter_symbols():
            name = s.name
            addr = s["st_value"]
            if not name or not addr:
                continue
            self.syms.setdefault(name, addr)
            if s["st_info"]["type"] in ("STT_FUNC", "STT_NOTYPE") and not name.startswith("$"):
                self.funcs.append((addr, name))
        self.funcs.sort()
        self.addrs = [a for a, _ in self.funcs]
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True
        self.sections = []
        for sec in self.elf.iter_sections():
            if sec["sh_addr"] and sec["sh_size"] and sec["sh_type"] == "SHT_PROGBITS":
                self.sections.append((sec["sh_addr"], sec["sh_addr"] + sec["sh_size"], sec.name, sec.data()))

    def addr(self, name):
        return self.syms.get(name)

    def name_at(self, addr):
        i = bisect.bisect_right(self.addrs, addr) - 1
        if i >= 0:
            a, n = self.funcs[i]
            if addr == a:
                return n
            if addr - a < 0x3000:
                return f"{n}+0x{addr - a:x}"
        return None

    def read(self, addr, n):
        for s, e, name, data in self.sections:
            if s <= addr < e and addr + n <= e:
                return data[addr - s:addr - s + n]
        return None

    def calls(self, fn, maxins=4000):
        a = self.addr(fn)
        if not a:
            return []
        code = self.read(a, maxins * 4)
        out = []
        n = 0
        for ins in self.md.disasm(code, a):
            n += 1
            if n > maxins:
                break
            if ins.mnemonic == "bl":
                m = re.search(r"#(-?0x[0-9a-f]+)", ins.op_str)
                if m:
                    tgt = int(m.group(1), 16)
                    if tgt < 0:
                        tgt = ins.address + tgt
                    out.append((ins.address, tgt, self.name_at(tgt) or hex(tgt)))
            elif ins.mnemonic == "ret":
                break
        return out

    def dis(self, fn, maxins=400):
        a = self.addr(fn) if not isinstance(fn, int) else fn
        code = self.read(a, maxins * 4)
        n = 0
        for ins in self.md.disasm(code, a):
            n += 1
            if n > maxins:
                break
            note = ""
            if ins.mnemonic == "bl":
                m = re.search(r"#(-?0x[0-9a-f]+)", ins.op_str)
                if m:
                    tgt = int(m.group(1), 16)
                    if tgt < 0:
                        tgt = ins.address + tgt
                    note = f"  ; -> {self.name_at(tgt) or hex(tgt)}"
            print(f"{ins.address:#x}: {ins.mnemonic:8} {ins.op_str}{note}")
            if ins.mnemonic == "ret":
                break


if __name__ == "__main__":
    k = Kernel()
    mode = sys.argv[1]
    if mode == "calls":
        for fn in sys.argv[2:]:
            print(f"=== {fn} @ {k.addr(fn) and hex(k.addr(fn))} ===")
            for a, t, nm in k.calls(fn):
                print(f"  {a:#x}: bl {nm} ({t:#x})")
    elif mode == "dis":
        k.dis(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 400)
    elif mode == "sym":
        pat = sys.argv[2]
        for s in sorted(k.syms.items()):
            if pat in s[0]:
                print(f"{s[1]:#x} {s[0]}")
