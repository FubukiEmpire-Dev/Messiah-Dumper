---
name: messiah-offset-dumper
description: Analyze Android ARM64 ELF libraries, including Messiah libGame.so, to recover RTTI/vtables, inspect component and bone layouts, trace code references, and verify offset evidence against a specific binary build. Use for offline native-library dumps and evidence-based offset updates.
compatibility: Python 3.10+; Capstone 5 for disassembly; Linux, macOS, Windows, or Termux.
---

# Messiah offset dumper

**Credit: @Only_yukiDev**

Use the scripts beside this file. Resolve their paths relative to this skill's
directory, even when the working directory is another project. Prefer a Python
interpreter that can import `capstone`; install `requirements.txt` if needed.
Read [the workflow](references/workflow.md) before interpreting field layouts.

## 1. Identify the artifact

Accept an ELF path or an APK containing an ARM64 library. For an APK:

```sh
python scripts/extract_apk_lib.py game.apk --list
python scripts/extract_apk_lib.py game.apk --member lib/arm64-v8a/libGame.so --out work/libGame.so
```

Fingerprint the actual analysis file:

```sh
python scripts/elf_analyze.py info --so work/libGame.so
```

Record SHA-256, GNU build ID, architecture, and size. If another copy or installed
APK is supplied, compare fingerprints before reusing previous findings. Addresses
accepted by these scripts are ELF virtual addresses, not file offsets or live
process addresses. `runtime_address = load_bias + elf_virtual_address`.

## 2. Recover types and code

```sh
python scripts/elf_analyze.py types 'ActorComponent|CharCtrlComponent|Skeleton|Pose' --so work/libGame.so
python scripts/elf_analyze.py vtables 'ActorComponent' --so work/libGame.so --size 16
python scripts/elf_analyze.py disasm 0x325699c --so work/libGame.so --size 128
python scripts/elf_analyze.py function 0x3256b78 --so work/libGame.so
python scripts/elf_analyze.py xrefs 0x744c0b0 --so work/libGame.so
python scripts/elf_analyze.py callers 0x48f5054 --so work/libGame.so
python scripts/elf_analyze.py refs 0x5ed3090 --so work/libGame.so
python scripts/elf_analyze.py ptrs 0x5ed2f40 --so work/libGame.so --size 64
```

Those addresses illustrate the recorded example build only. Derive fresh
addresses for other builds. Typeinfo and vtable addresses do **not** prove member
offsets. Inspect constructor stores, getter loads, call arguments, and readers
in more than one function. Check the owner object at each step; a wrapper,
component, entity, skeleton, and metadata object have different layouts.

`xrefs` finds local ADR/ADRP patterns; `callers` finds direct B/BL targets.
They do not enumerate every reference. Function boundaries use a supported
`.eh_frame_hdr` encoding and otherwise remain unknown. Read the tool's reported
coverage and [limitations](references/workflow.md#limitations).

## 3. Record and verify evidence

Capture actual instruction bytes after interpreting them:

```sh
python scripts/verify_evidence.py capture --so work/libGame.so --site '0x329c7c4:4:Entity actor component index' --site '0x329c7d4:4:Indexed component pointer' --out work/evidence.json
python scripts/verify_evidence.py verify --so work/libGame.so --manifest work/evidence.json --disasm
```

The manifest pins the ELF fingerprint and exact bytes. Passing verification
confirms the recorded build and instructions; field meaning still depends on
the analysis. Keep owner, field type, dereference chain, instruction address,
and validation status in the written report.

The historical [build manifest](references/example-build-evidence.json) has
28 instruction records from the source analysis. Its corresponding
[layout notes](references/example-layout.md) distinguish confirmed static
layout from unverified runtime and model-specific bone indices.

## 4. Update consumers when requested

Back up source files before editing. Change only fields justified by evidence.
If a value changes meaning, update its readers along with the constant. For
example, an encoded index byte requires presence-bit and index-mask handling;
substituting it into a fixed pointer-slot reader is incorrect.

Compile the affected source with the project's headers and flags. For changed
lookup logic, exercise absent components, different indices, and null pointers.
Report static verification, compilation, and live testing separately. Preserve
unsupported values as explicitly unverified rather than claiming a full SDK dump.

## MessiahDumper distinction

This package is an offline ELF analyzer. The separate MessiahDumper Python
project uses a live process and engine Python introspection. Its package name
and hook address must match that exact build; an old hook is not portable.
Use [the live-dumper notes](references/messiah-dumper.md) when that tool is
specifically requested. No third-party dumper source is bundled here.
