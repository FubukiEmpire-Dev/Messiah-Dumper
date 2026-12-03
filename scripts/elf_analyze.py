#!/usr/bin/env python3
"""Offline ELF64/AArch64 analysis, adapted from the original offset analyzer."""

import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path


class Image:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        d = self.data
        if len(d) < 64 or d[:6] != b'\x7fELF\x02\x01':
            raise ValueError('Expected little-endian ELF64')
        eh = struct.unpack_from('<16sHHIQQQIHHHHHH', d)
        if eh[2] != 183:
            raise ValueError(f'Expected AArch64 (e_machine=183), got {eh[2]}')
        if eh[10] == 0xFFFF or (eh[6] and not eh[12]) or eh[13] == 0xFFFF:
            raise ValueError('Extended ELF table numbering is unsupported')
        self.loads = []
        self.notes = []
        self.warnings = []
        if eh[10] and eh[9] < 56:
            raise ValueError('Invalid program-header entry size')
        for i in range(eh[10]):
            p = self.unpack('<IIQQQQQQ', eh[5] + i * eh[9])
            if p[0] in (1, 4):
                self.check_file_range(p[2], p[5])
            if p[0] == 1:
                if p[5] > p[6]:
                    raise ValueError('PT_LOAD file size exceeds memory size')
                self.loads.append((p[3], p[3] + p[5], p[2], p[6], p[1]))
            elif p[0] == 4:
                self.notes.append((p[2], p[5]))
        self.sections = {}
        if eh[12]:
            if eh[11] < 64 or not 0 <= eh[13] < eh[12]:
                raise ValueError('Invalid section table')
            sh = [self.unpack('<IIQQQQIIQQ', eh[6] + i * eh[11])
                  for i in range(eh[12])]
            names = sh[eh[13]]
            for s in sh:
                if s[1] != 8:  # SHT_NOBITS has no file contents.
                    self.check_file_range(s[4], s[5])
                name = self.string_at_file(names[4] + s[0]) if eh[13] else ''
                if name:
                    self.sections[name] = s
                if s[1] == 7:
                    self.notes.append((s[4], s[5]))
        if not self.sections:
            self.warnings.append('No named sections: symbol, RTTI and unwind discovery unavailable')
        self.symbols = []
        self.symnames = {}
        ds, st = self.sections.get('.dynsym'), self.sections.get('.dynstr')
        if ds and st:
            if ds[9] < 24 or ds[5] % ds[9]:
                raise ValueError('Invalid dynamic symbol table')
            for i in range(ds[5] // ds[9]):
                s = self.unpack('<IBBHQQ', ds[4] + i * ds[9])
                name = self.string_at_file(st[4] + s[0])
                self.symbols.append((s[4], name, s[3]))
                if s[4] and s[3]:
                    self.symnames[s[4]] = name
        self.relocs = {}
        self.reloc_info = {}
        self.relocation_formats = set()
        self.unsupported_relocations = {}
        for name, s in self.sections.items():
            if s[1] == 4 or s[1] == 0x60000002:  # RELA / ANDROID_RELA
                self.read_relocations(s)
            elif s[1] in (9, 19, 0x60000001, 0x6FFFFF00):
                self.warnings.append(f'{name}: REL/RELR relocation format is not decoded')
        self.functions = []
        s = self.sections.get('.eh_frame_hdr')
        if s and s[5] >= 12 and d[s[4]:s[4] + 4] == bytes.fromhex('011b033b'):
            count = self.unpack('<I', s[4] + 8)[0]
            if 12 + count * 8 > s[5]:
                raise ValueError('Truncated .eh_frame_hdr table')
            self.functions = [s[3] + self.unpack('<i', s[4] + 12 + i * 8)[0]
                              for i in range(count)]
            if self.functions != sorted(self.functions):
                raise ValueError('Unsorted .eh_frame_hdr table')
        if not self.functions:
            self.warnings.append('Supported unwind function-start table unavailable')
        self.md = None

    def check_file_range(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise ValueError(f'File range out of bounds: {offset:#x}+{size:#x}')

    def unpack(self, fmt, offset):
        self.check_file_range(offset, struct.calcsize(fmt))
        return struct.unpack_from(fmt, self.data, offset)

    def read_relocations(self, section):
        start, size = section[4], section[5]
        end = start + size
        if self.data[start:start + 4] == b'APS2':
            self.relocation_formats.add('APS2 RELA')
            pos = start + 4

            def sleb():
                nonlocal pos
                value = shift = 0
                while pos < end and shift < 70:
                    byte = self.data[pos]
                    pos += 1
                    value |= (byte & 127) << shift
                    shift += 7
                    if not byte & 128:
                        return value - (1 << shift) if byte & 64 else value
                raise ValueError('Invalid/truncated APS2 SLEB128')

            count, address = sleb(), sleb()
            if count < 0:
                raise ValueError('Negative APS2 relocation count')
            addend = 0
            left = count
            while left:
                group_size, flags = sleb(), sleb()
                if not 0 < group_size <= left or flags & ~15 or (flags & 4 and not flags & 8):
                    raise ValueError('Invalid APS2 group')
                delta = sleb() if flags & 2 else 0
                group_info = sleb() if flags & 1 else 0
                group_addend = sleb() if flags & 4 else 0
                for _ in range(group_size):
                    address += delta if flags & 2 else sleb()
                    info = group_info if flags & 1 else sleb()
                    if flags & 8:
                        addend += group_addend if flags & 4 else sleb()
                    else:
                        addend = 0
                    self.add_relocation(address, info, addend)
                left -= group_size
            if pos != end:
                raise ValueError('Trailing bytes in APS2 relocation section')
        else:
            if section[1] == 0x60000002:
                raise ValueError('ANDROID_RELA section lacks APS2 header')
            self.relocation_formats.add('ELF64 RELA')
            stride = section[9] or 24
            if stride < 24 or size % stride:
                raise ValueError('Invalid RELA entry size')
            for pos in range(start, end, stride):
                self.add_relocation(*self.unpack('<QQq', pos))

    def add_relocation(self, address, info, addend):
        typ, symbol_index = info & 0xFFFFFFFF, info >> 32
        self.reloc_info[address] = (typ, symbol_index, addend)
        if typ == 1027:  # R_AARCH64_RELATIVE, represented with load bias zero.
            self.relocs[address] = addend
        elif typ in (257, 1025, 1026):
            if symbol_index < len(self.symbols):
                value, _, defined = self.symbols[symbol_index]
                if defined:
                    self.relocs[address] = value + addend
        elif typ != 0:
            self.unsupported_relocations[typ] = self.unsupported_relocations.get(typ, 0) + 1

    def file_offset(self, va, size=1):
        for start, end, off, _, _ in self.loads:
            if start <= va and va + size <= end:
                return off + va - start
        return None

    def read(self, va, size):
        if size <= 0:
            raise ValueError('Read size must be positive')
        off = self.file_offset(va, size)
        if off is None:
            raise ValueError(f'Address range is not file-backed: {va:#x}+{size:#x}')
        return self.data[off:off + size]

    def string_at_file(self, off, limit=2048):
        if not 0 <= off < len(self.data):
            return ''
        end = self.data.find(b'\0', off, off + limit)
        return self.data[off:end if end >= 0 else off + limit].decode('utf-8', 'replace')

    def string(self, va):
        off = self.file_offset(va)
        return self.string_at_file(off) if off is not None else ''

    def ptr(self, va):
        if va in self.relocs:
            return self.relocs[va]
        if va in self.reloc_info:
            raise ValueError(f'Unresolved/unsupported relocation at {va:#x}')
        return struct.unpack('<Q', self.read(va, 8))[0]

    def code_ranges(self):
        s = self.sections.get('.text')
        if s:
            return [(s[3], s[4], s[5])]
        return [(start, off, end - start) for start, end, off, _, flags in self.loads if flags & 1]

    def executable(self, va):
        return va % 4 == 0 and any(start <= va < start + size for start, _, size in self.code_ranges())

    def function(self, va):
        i = bisect.bisect_right(self.functions, va) - 1
        return self.functions[i] if i >= 0 and self.executable(va) else None

    def decoder(self):
        if self.md is None:
            try:
                from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
            except ImportError as exc:
                raise ValueError('Capstone missing: install this skill\'s requirements.txt with the same Python') from exc
            self.md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
            self.md.detail = True
        return self.md

    def disasm(self, va, size=128):
        if va % 4:
            raise ValueError('ARM64 instruction addresses must be 4-byte aligned')
        return [f'{i.address:#010x}: {i.bytes.hex():8s}  {i.mnemonic:7s} {i.op_str}'
                for i in self.decoder().disasm(self.read(va, size), va)]

    def rtti(self, regex):
        pat = re.compile(regex)
        out = {}
        for address, (_, symbol_index, _) in self.reloc_info.items():
            if address & 7 or symbol_index >= len(self.symbols):
                continue
            symbol = self.symbols[symbol_index][1]
            if not (symbol.startswith('_ZTV') and '__cxxabiv1' in symbol and 'class_type_info' in symbol):
                continue
            try:
                name = self.string(self.ptr(address + 8))
            except ValueError:
                continue
            if name and re.fullmatch(r'\*?[A-Za-z0-9_$.]+', name) and pat.search(name):
                out[address] = name
        return out

    def words(self):
        for start, off, size in self.code_ranges():
            for i, (word,) in enumerate(struct.iter_unpack('<I', self.data[off:off + size - size % 4])):
                yield start + i * 4, word

    def callers(self, targets):
        targets = set(targets)
        for pc, word in self.words():
            if word & 0x7C000000 == 0x14000000:
                delta = word & 0x3FFFFFF
                if delta & 0x2000000:
                    delta -= 0x4000000
                target = pc + delta * 4
                if target in targets:
                    yield pc, target, 'BL' if word & 0x80000000 else 'B'

    def xrefs(self, targets):
        from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET

        targets = set(targets)
        pages = {target & ~4095 for target in targets}
        for pc, word in self.words():
            if word & 0x9F000000 not in (0x90000000, 0x10000000):
                continue
            imm = ((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            if word & 0x9F000000 == 0x10000000:
                if pc + imm in targets:
                    yield pc, pc, pc + imm, 'address'
                continue
            page = (pc & ~4095) + (imm << 12)
            if page not in pages:
                continue
            rd = word & 31
            if rd == 31:
                continue
            for step in range(1, 17):
                at = pc + step * 4
                if not self.executable(at):
                    break
                raw = self.read(at, 4)
                q = struct.unpack('<I', raw)[0]
                rn = (q >> 5) & 31
                if q & 0xFF800000 == 0x91000000 and rn == rd:
                    shift = 12 if q & (1 << 22) else 0
                    dest = page + (((q >> 10) & 4095) << shift)
                    if dest in targets:
                        yield pc, at, dest, 'address'
                elif q & 0x3F000000 == 0x39000000 and rn == rd:
                    dest = page + (((q >> 10) & 4095) << ((q >> 30) & 3))
                    if dest in targets:
                        yield pc, at, dest, 'memory'
                ins = next(self.decoder().disasm(raw, at), None)
                if ins is None or any(ins.group(g) for g in (CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET)):
                    break
                _, written = ins.regs_access()
                if any(ins.reg_name(reg) in (f'x{rd}', f'w{rd}') for reg in written):
                    break

    def build_id(self):
        for start, size in self.notes:
            pos, end = start, start + size
            while pos + 12 <= end:
                namesz, descsz, typ = self.unpack('<III', pos)
                name_start = pos + 12
                desc_start = name_start + ((namesz + 3) & ~3)
                next_pos = desc_start + ((descsz + 3) & ~3)
                if next_pos > end:
                    break
                if typ == 3 and self.data[name_start:name_start + namesz].rstrip(b'\0') == b'GNU':
                    return self.data[desc_start:desc_start + descsz].hex()
                pos = next_pos
        return None

    def fingerprint(self):
        return {'sha256': hashlib.sha256(self.data).hexdigest(),
                'size': len(self.data), 'build_id': self.build_id(), 'architecture': 'aarch64'}

    def info(self):
        return dict(self.fingerprint(), sections=len(self.sections), symbols=len(self.symbols),
                    relocations=len(self.reloc_info), resolved_relocations=len(self.relocs),
                    relocation_formats=sorted(self.relocation_formats),
                    unsupported_relocation_types=self.unsupported_relocations,
                    function_starts=len(self.functions), warnings=self.warnings,
                    load_segments=[{'va': hex(a), 'file_size': b - a, 'offset': off,
                                    'memory_size': mem, 'flags': flags}
                                   for a, b, off, mem, flags in self.loads])


def positive_int(value):
    number = int(value, 0)
    if number <= 0:
        raise argparse.ArgumentTypeError('Expected a positive number')
    return number


def function_label(image, address):
    start = image.function(address)
    return hex(start) if start is not None else 'unknown'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['info', 'types', 'vtables', 'disasm', 'function',
                                           'xrefs', 'callers', 'refs', 'ptrs'])
    parser.add_argument('values', nargs='*', help='ELF virtual addresses or RTTI regexes')
    parser.add_argument('--so', required=True, type=Path, help='Input ELF64 AArch64 library')
    parser.add_argument('--size', type=positive_int, default=128, help='Byte count, default 128')
    args = parser.parse_args()
    if args.command != 'info' and not args.values:
        parser.error('This command requires at least one address or regex')
    if args.command == 'info' and args.values:
        parser.error('info does not take addresses')
    try:
        im = Image(args.so)
        if args.command == 'info':
            print(json.dumps(im.info(), indent=2))
            return
        for warning in im.warnings:
            print(f'Note: {warning}', file=sys.stderr)
        if args.command == 'types':
            for addr, name in sorted(im.rtti('|'.join(args.values)).items()):
                print(hex(addr), name)
        elif args.command == 'vtables':
            types = im.rtti('|'.join(args.values))
            for addr, typ in sorted(im.relocs.items()):
                if typ not in types:
                    continue
                va = addr + 8
                entries = []
                for slot in range(400):
                    try:
                        fn = im.ptr(va + slot * 8)
                    except ValueError:
                        break
                    if not im.executable(fn):
                        break
                    entries.append((slot * 8, fn))
                if entries:
                    print(f'\n{types[typ]} typeinfo={typ:#x} vtable={va:#x} top={im.ptr(addr - 8):#x}')
                    for slot, fn in entries:
                        print(f' slot={slot:#05x} fn={fn:#010x} {im.symnames.get(fn, "")}')
                        for line in im.disasm(fn, min(args.size, 32)):
                            print('   ' + line)
        elif args.command in ('disasm', 'function'):
            for value in args.values:
                addr, size = int(value, 0), args.size
                if args.command == 'function':
                    start = im.function(addr)
                    if start is None:
                        raise ValueError(f'No supported function-start metadata for {addr:#x}; use disasm')
                    addr = start
                    i = bisect.bisect_right(im.functions, addr)
                    if i < len(im.functions):
                        size = im.functions[i] - addr
                print(f'\naddress={addr:#x} function={function_label(im, addr)}')
                print('\n'.join(im.disasm(addr, size)))
        elif args.command == 'xrefs':
            im.decoder()
            for pc, at, dest, kind in im.xrefs(int(v, 0) for v in args.values):
                print(f'pc={pc:#x} at={at:#x} target={dest:#x} function={function_label(im, pc)} {kind}')
        elif args.command == 'callers':
            for pc, target, kind in im.callers(int(v, 0) for v in args.values):
                print(f'pc={pc:#x} target={target:#x} function={function_label(im, pc)} {kind}')
        elif args.command == 'refs':
            targets = {int(v, 0) for v in args.values}
            for addr, target in sorted(im.relocs.items()):
                if target in targets:
                    print(f'address={addr:#x} target={target:#x}')
        elif args.command == 'ptrs':
            for value in args.values:
                addr = int(value, 0)
                for i in range(args.size // 8):
                    at = addr + i * 8
                    try:
                        target = im.ptr(at)
                        print(f'{at:#x}: {target:#x} {im.symnames.get(target, "")}')
                    except ValueError as exc:
                        print(f'{at:#x}: unavailable ({exc})')
    except (OSError, ValueError, struct.error, re.error) as exc:
        parser.exit(1, f'Error: {exc}\n')


if __name__ == '__main__':
    main()
