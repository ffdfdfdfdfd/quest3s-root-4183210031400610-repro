#!/usr/bin/env python3
"""Symbol lookup + ARM64 disassembly helper for the reconstructed vmlinux."""
import sys
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

VMLINUX = sys.argv[1] if len(sys.argv) > 1 else "vmlinux.elf"


class Kernel:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.elf = ELFFile(self.f)
        self.symtab = self.elf.get_section_by_name(".symtab")
        self.syms = {}
        self.by_addr = []
        for s in self.symtab.iter_symbols():
            name = s.name
            addr = s["st_value"]
            if not name or not addr:
                continue
            self.syms.setdefault(name, addr)
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                self.by_addr.append((addr, addr + s["st_size"], name))
        self.by_addr.sort()
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True
        self.sections = []
        for sec in self.elf.iter_sections():
            if sec["sh_addr"] and sec["sh_size"] and sec["sh_type"] == "SHT_PROGBITS":
                self.sections.append((sec["sh_addr"], sec["sh_addr"] + sec["sh_size"], sec.name, sec.data()))

    def addr(self, name):
        return self.syms.get(name)

    def name_at(self, addr):
        import bisect
        i = bisect.bisect_right(self.by_addr, (addr, 1 << 64, "")) - 1
        if i >= 0 and self.by_addr[i][0] <= addr < self.by_addr[i][1]:
            s, e, n = self.by_addr[i]
            return f"{n}+0x{addr - s:x}" if addr != s else n
        return None

    def read(self, addr, n):
        for s, e, name, data in self.sections:
            if s <= addr < e and addr + n <= e:
                return data[addr - s:addr - s + n]
        return None

    def disasm(self, addr, nbytes):
        code = self.read(addr, nbytes)
        if code is None:
            raise SystemExit(f"no data at {addr:#x}")
        for ins in self.md.disasm(code, addr):
            note = ""
            if ins.mnemonic in ("bl", "b") and ins.operands and ins.operands[0].type == 2:
                tgt = ins.operands[0].imm
                nm = self.name_at(tgt)
                note = f"  ; -> {nm}" if nm else ""
            print(f"{ins.address:#x}: {ins.mnemonic:8} {ins.op_str}{note}")


if __name__ == "__main__":
    k = Kernel(VMLINUX)
    cmd = sys.argv[2]
    if cmd == "sym":
        for n in sys.argv[3:]:
            for cand in k.syms:
                if n in cand:
                    print(f"{k.syms[cand]:#x} {cand}")
    elif cmd == "at":
        print(k.name_at(int(sys.argv[3], 16)))
    elif cmd == "dis":
        start = int(sys.argv[3], 16) if sys.argv[3].startswith("0x") else k.syms[sys.argv[3]]
        n = int(sys.argv[4])
        print(f"; {k.name_at(start)} @ {start:#x}")
        k.disasm(start, n)
