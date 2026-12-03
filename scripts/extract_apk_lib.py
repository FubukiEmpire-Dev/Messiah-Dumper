#!/usr/bin/env python3
"""List native APK libraries or extract one explicitly selected member."""

import argparse
import hashlib
import json
import shutil
import zipfile
from pathlib import Path


def extract(apk, member, output):
    if output.resolve() == apk.resolve():
        raise ValueError('Output must differ from input APK')
    with zipfile.ZipFile(apk) as archive:
        matches = [entry for entry in archive.infolist() if entry.filename == member and not entry.is_dir()]
        if len(matches) != 1:
            raise ValueError(f'Expected exactly one APK member {member!r}, found {len(matches)}')
        output.parent.mkdir(parents=True, exist_ok=True)
        created = False
        try:
            with archive.open(matches[0]) as source, output.open('xb') as destination:
                created = True
                shutil.copyfileobj(source, destination, length=1024 * 1024)
        except Exception:
            if created:
                output.unlink(missing_ok=True)
            raise
    digest = hashlib.sha256()
    with output.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return {'member': member, 'size': output.stat().st_size, 'sha256': digest.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', type=Path)
    parser.add_argument('--list', action='store_true', help='List lib/*/*.so members')
    parser.add_argument('--member', help='Exact member, e.g. lib/arm64-v8a/libGame.so')
    parser.add_argument('--out', type=Path, help='Destination file; existing files are preserved')
    args = parser.parse_args()
    if args.list and (args.member or args.out):
        parser.error('Use --list separately from --member/--out')
    if not args.list and not (args.member and args.out):
        parser.error('Use --list or provide both --member and --out')
    try:
        if args.list:
            with zipfile.ZipFile(args.apk) as archive:
                for entry in archive.infolist():
                    if entry.filename.startswith('lib/') and entry.filename.endswith('.so'):
                        print(f'{entry.file_size:12d}  {entry.filename}')
        else:
            print(json.dumps(extract(args.apk, args.member, args.out), indent=2))
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        parser.exit(1, f'Error: {exc}\n')


if __name__ == '__main__':
    main()
