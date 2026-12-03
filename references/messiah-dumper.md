# MessiahDumper live versus offline analysis

The source workflow also inspected an external archive named
`Messiah-Dumper-Python-main.zip`. Its scripts required live injection and
engine Python introspection. The inspected configuration used package
`com.netease.ko` and hook offset `0x881B3C0`. Those values did not match the
analyzed ARM64 build and must not be copied as working defaults.

That archive is not included in this skill. No untested injector or hook is
presented as a working dumper. If the user supplies the live tool, inspect its
entry point, architecture, package, hook signature, and supported engine API
before following its own instructions. Pin any discovered hook to the actual
loaded library's build fingerprint and verify the instruction sequence.

Use this package's scripts for ELF extraction, static type/vtable recovery,
disassembly, and offset evidence. A Python introspection SDK dump and a native
member-layout proof answer different questions. If there is no live process,
finish the static work and mark runtime-dependent findings as unverified.
