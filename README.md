# pe-triage

Static triage for PE executables: layout, section entropy, and import analysis.

Parses a PE/COFF image without executing it, then runs a set of heuristics that
flag the shapes packers and injectors tend to leave behind. It answers "is this
worth opening in a disassembler" — it does not answer "is this malware".

No third-party dependencies. The parser is written against the PE specification
rather than wrapping an existing library, because the point was to understand the
format, and because a triage tool should be auditable end to end.

## Install

```sh
git clone https://github.com/codeAi55/pe-triage
cd pe-triage
pip install -e ".[dev]"
```

Requires Python 3.10 or newer.

## Use

```sh
pe-triage C:\Windows\System32\notepad.exe
pe-triage --json sample.exe
pe-triage a.exe b.dll c.sys
```

Output on a real system binary:

```
C:\Windows\System32\notepad.exe
  PE32+ amd64 (windows_gui)
  entry 0x000019C0  base 0x140000000
  8 sections, 315 imports from 50 DLLs

  .text      X-  raw    159744  virt    157666  entropy 6.24
  fothk      X-  raw      4096  virt      4096  entropy 0.02
  .rdata     --  raw     45056  virt     42696  entropy 5.58
  .data      -W  raw      4096  virt     10080  entropy 1.62
  .pdata     --  raw      8192  virt      4632  entropy 3.32
  .didat     -W  raw      4096  virt       248  entropy 0.25
  .rsrc      --  raw    126976  virt    123344  entropy 6.97
  .reloc     --  raw      4096  virt       860  entropy 1.62

  [low   ] anti_debug_imports: imports anti-debugging APIs: IsDebuggerPresent, OutputDebugStringW
  [low   ] nonstandard_section_name: section name 'fothk' is not one a common toolchain emits
```

Exit codes: `0` nothing flagged, `1` findings present, `2` a file could not be read
or parsed.

## Checks

| Check | Severity | What it means |
|---|---|---|
| `entry_point_outside_sections` | high | Entry point RVA maps into no section |
| `entry_point_not_executable` | high | Entry point sits in a non-executable section |
| `empty_executable_section` | high | Executable section with runtime size but no file bytes |
| `process_injection_imports` | high | Two or more injection APIs imported together |
| `high_entropy_section` | medium | Section at or above 7.0 bits/byte |
| `writable_executable_section` | medium | Code that can rewrite itself in place |
| `entry_point_writable` | medium | Entry point sits in a writable section |
| `sparse_imports_with_dynamic_resolution` | medium | Few imports, plus `GetProcAddress`-style resolution |
| `no_imports` | medium | No import directory could be parsed |
| `virtual_size_inflation` | low | Virtual extent 4x or more the raw size |
| `nonstandard_section_name` | low | Section name outside the common toolchain set |
| `anti_debug_imports` | low | Anti-debugging APIs imported |

None of these is conclusive alone. Legitimate binaries trip several of them:
installers are compressed, `.rsrc` is often dense, and Microsoft ships a `fothk`
hotpatch section that no linker documents. Read findings as a reason to look, not
a verdict.

## Design notes

The parser assumes its input is hostile. Every field read is bounds-checked
against the buffer, every loop has a hard cap, and strings must terminate within
512 bytes. A malformed file raises `PeParseError` rather than reading out of
bounds or hanging. A damaged import table degrades to whatever parsed cleanly, so
triage still gets the section layout.

Parsing and heuristics are pure functions over bytes, so the test suite
synthesises PE images in memory (`tests/builder.py`) instead of committing
binaries to the repository.

## Verified against

Tests: 68 passing. Additionally run against real PE32+ images — `notepad.exe`,
`cmd.exe`, `taskmgr.exe`, `explorer.exe`, `wininit.exe`, `kernel32.dll`,
`ntdll.dll` — parsing all of them, including `ntdll.dll`, which correctly reports
zero imports because it genuinely has no import table.

Not yet tested against: 32-bit PE32 binaries beyond synthesised ones, .NET
assemblies, driver images, or deliberately corrupted samples from a corpus.

## Development

```sh
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
```

## License

MIT — see [LICENSE](LICENSE).
<!-- docs-refresh-note -->
