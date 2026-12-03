#!/usr/bin/env python3
"""Capture or verify exact ELF instruction bytes pinned to a binary fingerprint."""

import argparse
import json
import re
import struct
from pathlib import Path

from elf_analyze import Image


def capture(image, sites):
    proofs = []
    for site in sites:
        parts = site.split(':', 2)
        if len(parts) != 3 or not parts[2].strip():
            raise ValueError('Each --site must be ADDRESS:BYTE_COUNT:LABEL')
        address, size = int(parts[0], 0), int(parts[1], 0)
        proofs.append({'label': parts[2], 'address': hex(address),
                       'bytes': image.read(address, size).hex()})
    if not proofs:
        raise ValueError('At least one evidence site is required')
    return {'schema_version': 1, 'binary': image.fingerprint(), 'proofs': proofs}


def verify(image, manifest):
    if not isinstance(manifest, dict) or manifest.get('schema_version') != 1:
        raise ValueError('Expected evidence schema_version 1')
    binary = manifest.get('binary')
    if not isinstance(binary, dict) or not isinstance(binary.get('sha256'), str):
        raise ValueError('Manifest requires binary.sha256')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', binary['sha256']):
        raise ValueError('Invalid SHA-256 in manifest')
    actual = image.fingerprint()
    for field in ('sha256', 'size', 'build_id', 'architecture'):
        if field in binary and binary[field] != actual[field]:
            raise ValueError(f'Build mismatch for {field}: expected {binary[field]}, got {actual[field]}')
    proofs = manifest.get('proofs')
    if not isinstance(proofs, list) or not proofs:
        raise ValueError('Manifest requires a nonempty proofs list')
    checked = []
    for proof in proofs:
        if not isinstance(proof, dict) or not isinstance(proof.get('label'), str):
            raise ValueError('Every proof requires a text label')
        address = proof.get('address')
        if isinstance(address, str):
            address = int(address, 0)
        if type(address) is not int or address < 0:
            raise ValueError('Every proof requires a nonnegative ELF virtual address')
        text = proof.get('bytes')
        if not isinstance(text, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2})+', text):
            raise ValueError('Every proof requires nonempty hexadecimal bytes')
        expected = bytes.fromhex(text)
        found = image.read(address, len(expected))
        if found != expected:
            raise ValueError(f'Instruction mismatch at {address:#x}: {proof["label"]}; '
                             f'expected {expected.hex()}, got {found.hex()}')
        checked.append((address, found, proof['label']))
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    record = sub.add_parser('capture', help='Create a fingerprint-pinned manifest')
    record.add_argument('--so', required=True, type=Path)
    record.add_argument('--site', action='append', required=True, help='ADDRESS:BYTE_COUNT:LABEL')
    record.add_argument('--out', required=True, type=Path)
    record.add_argument('--force', action='store_true', help='Replace an existing manifest')
    check = sub.add_parser('verify', help='Check fingerprint and exact bytes')
    check.add_argument('--so', required=True, type=Path)
    check.add_argument('--manifest', required=True, type=Path)
    check.add_argument('--disasm', action='store_true', help='Display Capstone disassembly')
    args = parser.parse_args()
    try:
        image = Image(args.so)
        if args.command == 'capture':
            if args.out.resolve() == args.so.resolve():
                raise ValueError('Output must differ from input ELF')
            manifest = capture(image, args.site)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            with args.out.open('w' if args.force else 'x', encoding='utf-8') as out:
                json.dump(manifest, out, indent=2)
                out.write('\n')
            print(f'Saved {len(manifest["proofs"])} proof sites to {args.out}')
        else:
            manifest = json.loads(args.manifest.read_text(encoding='utf-8'))
            checked = verify(image, manifest)
            for address, data, label in checked:
                print(f'{address:#010x} {data.hex()}  {label}')
                if args.disasm:
                    print('\n'.join('  ' + line for line in image.disasm(address, len(data))))
            print(f'PASS: {len(checked)} instruction records; SHA-256 {manifest["binary"]["sha256"]}')
    except (OSError, ValueError, struct.error) as exc:
        parser.exit(1, f'Error: {exc}\n')


if __name__ == '__main__':
    main()
