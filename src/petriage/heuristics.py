"""Static triage heuristics over a parsed PE.

Every check is a pure function of the parsed image plus the original
bytes, so each one is testable without a sample on disk. None of these
is proof of anything on its own; they are reasons to look closer.
"""

from __future__ import annotations

from dataclasses import dataclass

from .entropy import shannon_entropy
from .pe import PeFile, Section, section_bytes

PACKER_ENTROPY_THRESHOLD = 7.0
SPARSE_IMPORT_THRESHOLD = 10
VIRTUAL_INFLATION_RATIO = 4

STANDARD_SECTION_NAMES = frozenset(
    {
        ".text",
        ".data",
        ".rdata",
        ".bss",
        ".idata",
        ".edata",
        ".pdata",
        ".rsrc",
        ".reloc",
        ".tls",
        ".debug",
        ".CRT",
        ".didat",
        ".xdata",
        ".gfids",
        ".sxdata",
    }
)

INJECTION_APIS = frozenset(
    {
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "NtWriteVirtualMemory",
        "NtCreateThreadEx",
        "QueueUserAPC",
        "SetThreadContext",
        "RtlCreateUserThread",
    }
)

ANTI_DEBUG_APIS = frozenset(
    {
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "OutputDebugStringA",
        "OutputDebugStringW",
    }
)

DYNAMIC_RESOLUTION_APIS = frozenset(
    {
        "GetProcAddress",
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "LdrLoadDll",
        "LdrGetProcedureAddress",
    }
)


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str


def check_section_entropy(pe: PeFile, data: bytes) -> list[Finding]:
    """Flag sections dense enough to look compressed or encrypted."""
    findings: list[Finding] = []
    for section in pe.sections:
        body = section_bytes(data, section)
        if not body:
            continue
        value = shannon_entropy(body)
        if value >= PACKER_ENTROPY_THRESHOLD:
            findings.append(
                Finding(
                    check="high_entropy_section",
                    severity="medium",
                    message=(
                        f"section {section.name!r} has entropy {value:.2f} bits/byte, "
                        f"at or above {PACKER_ENTROPY_THRESHOLD}; typical of packed "
                        f"or encrypted content"
                    ),
                )
            )
    return findings


def check_entry_point(pe: PeFile, data: bytes) -> list[Finding]:
    """Flag an entry point that is missing, non-code, or writable."""
    findings: list[Finding] = []
    host = _section_containing(pe.sections, pe.entry_point_rva)

    if host is None:
        findings.append(
            Finding(
                check="entry_point_outside_sections",
                severity="high",
                message=(
                    f"entry point RVA 0x{pe.entry_point_rva:08X} falls outside every "
                    f"section; the loader would fault or the header is lying"
                ),
            )
        )
        return findings

    if not host.is_executable:
        findings.append(
            Finding(
                check="entry_point_not_executable",
                severity="high",
                message=(
                    f"entry point lies in section {host.name!r}, which is not marked executable"
                ),
            )
        )
    if host.is_writable:
        findings.append(
            Finding(
                check="entry_point_writable",
                severity="medium",
                message=(
                    f"entry point lies in section {host.name!r}, which is writable; "
                    f"self-modifying stubs land here"
                ),
            )
        )
    return findings


def check_section_permissions(pe: PeFile, data: bytes) -> list[Finding]:
    """Flag sections that are both writable and executable."""
    return [
        Finding(
            check="writable_executable_section",
            severity="medium",
            message=(
                f"section {section.name!r} is both writable and executable, so code "
                f"can be rewritten in place at runtime"
            ),
        )
        for section in pe.sections
        if section.is_writable and section.is_executable
    ]


def check_virtual_inflation(pe: PeFile, data: bytes) -> list[Finding]:
    """Flag sections whose virtual extent dwarfs their file bytes."""
    findings: list[Finding] = []
    for section in pe.sections:
        if section.raw_size == 0:
            if section.virtual_size > 0 and section.is_executable:
                findings.append(
                    Finding(
                        check="empty_executable_section",
                        severity="high",
                        message=(
                            f"section {section.name!r} is executable and "
                            f"{section.virtual_size} bytes at runtime but holds no "
                            f"file data; an unpacker fills this in"
                        ),
                    )
                )
            continue
        if section.virtual_size >= section.raw_size * VIRTUAL_INFLATION_RATIO:
            findings.append(
                Finding(
                    check="virtual_size_inflation",
                    severity="low",
                    message=(
                        f"section {section.name!r} expands from {section.raw_size} "
                        f"file bytes to {section.virtual_size} in memory "
                        f"({section.virtual_size / section.raw_size:.1f}x)"
                    ),
                )
            )
    return findings


def check_section_names(pe: PeFile, data: bytes) -> list[Finding]:
    """Flag section names outside the common toolchain set."""
    return [
        Finding(
            check="nonstandard_section_name",
            severity="low",
            message=(f"section name {section.name!r} is not one a common toolchain emits"),
        )
        for section in pe.sections
        if section.name not in STANDARD_SECTION_NAMES
    ]


def check_imports(pe: PeFile, data: bytes) -> list[Finding]:
    """Flag import-table patterns worth a closer read."""
    findings: list[Finding] = []
    symbols = {name for names in pe.imports.values() for name in names}
    total = len(symbols)

    injection = sorted(symbols & INJECTION_APIS)
    if len(injection) >= 2:
        findings.append(
            Finding(
                check="process_injection_imports",
                severity="high",
                message=(
                    f"imports {len(injection)} process-injection APIs: {', '.join(injection)}"
                ),
            )
        )

    anti_debug = sorted(symbols & ANTI_DEBUG_APIS)
    if anti_debug:
        findings.append(
            Finding(
                check="anti_debug_imports",
                severity="low",
                message=f"imports anti-debugging APIs: {', '.join(anti_debug)}",
            )
        )

    dynamic = sorted(symbols & DYNAMIC_RESOLUTION_APIS)
    if total and total < SPARSE_IMPORT_THRESHOLD and dynamic:
        findings.append(
            Finding(
                check="sparse_imports_with_dynamic_resolution",
                severity="medium",
                message=(
                    f"only {total} imported symbols, including {', '.join(dynamic)}; "
                    f"the real import set is probably resolved at runtime"
                ),
            )
        )

    if not pe.imports:
        findings.append(
            Finding(
                check="no_imports",
                severity="medium",
                message=(
                    "no import directory could be parsed; the file resolves its "
                    "dependencies another way or the table is damaged"
                ),
            )
        )
    return findings


ALL_CHECKS = (
    check_section_entropy,
    check_entry_point,
    check_section_permissions,
    check_virtual_inflation,
    check_section_names,
    check_imports,
)

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def run_all(pe: PeFile, data: bytes) -> list[Finding]:
    """Run every check and return findings, most severe first."""
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(pe, data))
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.check))


def _section_containing(sections: list[Section], rva: int) -> Section | None:
    for section in sections:
        span = max(section.virtual_size, section.raw_size)
        if span and section.virtual_address <= rva < section.virtual_address + span:
            return section
    return None
