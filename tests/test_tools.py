"""Small generated ELF/APK fixtures; no vendor binaries are required."""

import copy
import importlib.util
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from elf_analyze import Image
from extract_apk_lib import extract
from verify_evidence import capture, verify


def sleb(value):
    result = bytearray()
    while True:
        byte = value & 127
        value >>= 7
        done = (value == 0 and not byte & 64) or (value == -1 and byte & 64)
        result.append(byte if done else byte | 128)
        if done:
            return bytes(result)


def fixture(packed=False, sectionless=False):
    """Valid ELF with code, typeinfo, a vtable and a pointer relocation."""
    base = 0x400000
    data = bytearray(0x1000)
    shnames = b'\0.shstrtab\0.dynstr\0.dynsym\0.rela.dyn\0.text\0.rodata\0.data.rel.ro\0.eh_frame_hdr\0.note.gnu.build-id\0'
    dynstr = b'\0_ZTVN10__cxxabiv117__class_type_infoE\0'
    data[0x100:0x100 + len(shnames)] = shnames
    data[0x200:0x200 + len(dynstr)] = dynstr
    struct.pack_into('<IBBHQQ', data, 0x258, 1, 0x11, 0, 7, base + 0x680, 0)
    code = bytes.fromhex('1f2003d5c0035fd6020000941f2003d5c0035fd6')
    data[0x400:0x400 + len(code)] = code
    name = b'N4Demo5ActorE\0'
    data[0x500:0x500 + len(name)] = name
    relocs = [(base + 0x600, (1 << 32) | 257, 16),
              (base + 0x608, 1027, base + 0x500),
              (base + 0x628, 1027, base + 0x600),
              (base + 0x630, 1027, base + 0x400),
              (base + 0x638, 1027, base + 0x404)]
    if packed:
        blob = b'APS2' + sleb(len(relocs)) + sleb(0)
        blob += sleb(len(relocs)) + sleb(8)
        last_address = last_addend = 0
        for address, info, addend in relocs:
            blob += sleb(address - last_address) + sleb(info) + sleb(addend - last_addend)
            last_address, last_addend = address, addend
    else:
        blob = b''.join(struct.pack('<QQq', *reloc) for reloc in relocs)
    data[0x300:0x300 + len(blob)] = blob
    struct.pack_into('<4sIIiiii', data, 0x700, bytes.fromhex('011b033b'), 0, 2,
                     0x400 - 0x700, 0, 0x410 - 0x700, 0)
    note = struct.pack('<III', 4, 4, 3) + b'GNU\0' + b'\x01\x02\x03\x04'
    data[0x780:0x780 + len(note)] = note
    definitions = [('.shstrtab', 3, 0x100, len(shnames), 0),
                   ('.dynstr', 3, 0x200, len(dynstr), 0),
                   ('.dynsym', 11, 0x240, 48, 24),
                   ('.rela.dyn', 0x60000002 if packed else 4, 0x300, len(blob), 0 if packed else 24),
                   ('.text', 1, 0x400, len(code), 0),
                   ('.rodata', 1, 0x500, len(name), 0),
                   ('.data.rel.ro', 1, 0x600, 0x100, 0),
                   ('.eh_frame_hdr', 1, 0x700, 28, 0),
                   ('.note.gnu.build-id', 7, 0x780, len(note), 0)]
    for index, (name, typ, offset, size, stride) in enumerate(definitions, 1):
        struct.pack_into('<IIQQQQIIQQ', data, 0x800 + index * 64,
                         shnames.index(name.encode() + b'\0'), typ, 0, base + offset,
                         offset, size, 0, 0, 8, stride)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0, ident, 3, 183, 1, base + 0x400,
                     64, 0 if sectionless else 0x800, 0, 64, 56, 2, 64,
                     0 if sectionless else len(definitions) + 1, 0 if sectionless else 1)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, base, base, len(data), len(data) + 0x100, 0x1000)
    struct.pack_into('<IIQQQQQQ', data, 120, 4, 4, 0x780, base + 0x780, base + 0x780, len(note), len(note), 4)
    return bytes(data)


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def image(self, packed=False, sectionless=False):
        path = self.root / 'test.so'
        path.write_bytes(fixture(packed, sectionless))
        return Image(path)

    def test_rela_and_aps2_give_same_pointers_and_types(self):
        conventional = self.image()
        packed = self.image(packed=True)
        self.assertEqual(conventional.relocs, packed.relocs)
        self.assertEqual(packed.ptr(0x400600), 0x400690)
        self.assertEqual(packed.rtti('Demo'), {0x400600: 'N4Demo5ActorE'})
        self.assertEqual(packed.ptr(0x400630), 0x400400)
        self.assertEqual(packed.function(0x40040C), 0x400400)
        self.assertEqual(packed.build_id(), '01020304')

    def test_file_offset_and_bss_are_distinct(self):
        image = self.image()
        self.assertEqual(image.file_offset(0x400404), 0x404)
        self.assertEqual(image.read(0x400404, 4), bytes.fromhex('c0035fd6'))
        with self.assertRaisesRegex(ValueError, 'not file-backed'):
            image.ptr(0x401000)
        with self.assertRaises(ValueError):
            image.read(0x400FFF, 8)

    def test_sectionless_elf_reports_coverage(self):
        image = self.image(sectionless=True)
        self.assertEqual(image.build_id(), '01020304')
        self.assertIsNone(image.function(0x400400))
        self.assertEqual(image.rtti('Demo'), {})
        self.assertTrue(image.warnings)

    def test_wrong_architecture_and_truncation(self):
        data = bytearray(fixture())
        struct.pack_into('<H', data, 18, 62)
        path = self.root / 'wrong.so'
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, 'AArch64'):
            Image(path)
        path.write_bytes(fixture()[:100])
        with self.assertRaises(ValueError):
            Image(path)

    def test_direct_branch_and_tail_call(self):
        image = self.image()
        self.assertIn((0x400408, 0x400410, 'BL'), list(image.callers([0x400410])))
        data = bytearray(image.data)
        struct.pack_into('<I', data, 0x408, 0x14000002)
        image.path.write_bytes(data)
        self.assertIn((0x400408, 0x400410, 'B'), list(Image(image.path).callers([0x400410])))

    def test_evidence_roundtrip_and_mismatch(self):
        image = self.image()
        manifest = capture(image, ['0x400404:4:Return instruction'])
        self.assertEqual(len(verify(image, manifest)), 1)
        wrong = copy.deepcopy(manifest)
        wrong['binary']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'Build mismatch'):
            verify(image, wrong)
        wrong = copy.deepcopy(manifest)
        wrong['proofs'][0]['bytes'] = '00000000'
        with self.assertRaisesRegex(ValueError, 'Instruction mismatch'):
            verify(image, wrong)
        with self.assertRaises(ValueError):
            capture(image, ['0x401000:4:Outside file'])

    def test_apk_member_extraction_and_existing_file(self):
        apk, output = self.root / 'game.apk', self.root / 'work' / 'libGame.so'
        with zipfile.ZipFile(apk, 'w') as archive:
            archive.writestr('lib/arm64-v8a/libGame.so', fixture())
        result = extract(apk, 'lib/arm64-v8a/libGame.so', output)
        self.assertEqual(output.read_bytes(), fixture())
        self.assertEqual(result['sha256'], Image(output).fingerprint()['sha256'])
        with self.assertRaises(FileExistsError):
            extract(apk, 'lib/arm64-v8a/libGame.so', output)
        self.assertEqual(output.read_bytes(), fixture())
        with self.assertRaises(ValueError):
            extract(apk, 'lib/missing.so', self.root / 'missing.so')

    @unittest.skipUnless(importlib.util.find_spec('capstone'), 'Capstone is optional for parser tests')
    def test_disassembly_and_register_clobber_xrefs(self):
        image = self.image()
        self.assertIn('ret', image.disasm(0x400404, 4)[0])
        data = bytearray(image.data)
        # ADRP x8, page; ADD x0,x8,#0x600; MOV x8,x0; ADD x1,x8,#0x608
        struct.pack_into('<IIIII', data, 0x400, 0x90000008, 0x91180100,
                         0xAA0003E8, 0x91182101, 0xD65F03C0)
        image.path.write_bytes(data)
        refs = list(Image(image.path).xrefs([0x400600, 0x400608]))
        self.assertIn((0x400400, 0x400404, 0x400600, 'address'), refs)
        self.assertFalse(any(target == 0x400608 for _, _, target, _ in refs))


if __name__ == '__main__':
    unittest.main()
