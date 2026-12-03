# Evidence-based ARM64 layout recovery

## Establish the build

Extract only the required APK member. Use the same binary for disassembly,
evidence capture, and verification. Save size, SHA-256, GNU build ID, and ELF
architecture. A library copied from a different installation can differ even
when the app version string matches.

ELF virtual addresses differ from file offsets. PT_LOAD segments map them as
`file_offset = p_offset + virtual_address - p_vaddr` inside file-backed data.
Runtime addresses add the module's load bias. A BSS pointer has no bytes in
the file; the analyzer does not invent runtime values for it.

## Recover ownership before assigning constants

1. Locate typeinfo and its vtables using relocated pointers and C++ ABI symbols.
2. Inspect constructors, destructors, field accessors, and their callers.
3. Track argument registers and base-object adjustments across each call.
4. Record the field width: byte, signed index, pointer, float vector, or matrix.
5. Follow each dereference to its actual owner object.
6. Check another independent reader or writer for important fields.

An RTTI address establishes a type location. It does not provide that type's
member layout. Nearby strings, a virtual slot `+0x18`, and a member load
`[object+0x18]` are different kinds of evidence. Regenerated historical SDK
addresses alone do not validate old member offsets.

## Component and bone pitfalls

Some entities select a component through an encoded byte. Decode presence and
index bits, then multiply the index by the pointer size. Verify the actual byte
field on the entity instead of assuming a fixed array slot.

For a skeleton chain, independently establish the pose pointer, array pointer,
stride, transform field, metadata pointer, name-handle representation, and parent
index width. Entity world transforms and bone transforms can live at different
offsets. A metadata name handle can require two dereferences before yielding
character data. Model-specific bone indices require model-specific evidence.

## Evidence manifest

`scripts/verify_evidence.py capture` produces JSON with `schema_version: 1`,
`binary` fingerprint data, and `proofs` containing labels, ELF addresses,
and exact hexadecimal bytes. It refuses to overwrite an existing manifest
unless `--force` is supplied. The verifier checks the fingerprint before bytes.

Attach analysis notes to explain how those bytes support a field and who owns
it. A successful byte comparison is not automatic semantic or runtime validation.

## Limitations

- ELF64 little-endian AArch64 only; no x86 signatures, PE, Mach-O, or decompilation.
- Symbols and RTTI depend on retained section metadata and ABI information.
  Typeinfo discovery uses Itanium ABI class-typeinfo vtable symbol relocations.
  Libraries with all such metadata removed need another analysis method.
- Supports conventional ELF64 RELA and Android APS2 RELA relocations.
  REL, RELR, TLS, and IFUNC relocation resolution are not implemented; the
  summary reports coverage and unsupported relocation counts. Undefined imported
  symbols remain unresolved. Only common ABS64/GLOB_DAT/JUMP_SLOT/RELATIVE
  pointer relocations are applied.
- Section-table extended numbering is not supported.
- Function-start lookup supports `.eh_frame_hdr` prefix `01 1b 03 3b` only.
  The next recorded start is an estimated end, not a decoded function extent.
  No function start is claimed when this encoding is absent.
- Code scans use `.text` if present, otherwise executable PT_LOAD regions.
  `callers` sees only direct B/BL, including tail branches. `xrefs` searches
  ADR and a short ADRP window, stops at branches/register writes, and handles
  ADD-immediate plus integer unsigned-immediate loads/stores. It cannot follow
  arbitrary dataflow, GOT indirection chains, indirect calls, or all addressing modes.
- Static files do not supply live actor lists, runtime pointer contents, or
  model-specific bone mappings. The supplied scripts do not inject into a process.

## Deliverables

Save an owner/field/value/type/evidence/status table and a fingerprint-pinned
manifest. If code edits are requested, back up the old sources, update affected
readers, and compile with the actual project include paths. State separately
which static checks, logic checks, compilation checks, and runtime checks ran.
