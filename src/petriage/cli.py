"""Command line entry point for pe-triage."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .entropy import shannon_entropy
from .heuristics import Finding, run_all
from .pe import PeFile, PeParseError, parse, section_bytes

MACHINE_NAMES = {
    0x014C: "i386",
    0x8664: "amd64",
    0x01C0: "arm",
    0xAA64: "arm64",
    0x0200: "ia64",
}

SUBSYSTEM_NAMES = {
    1: "native",
    2: "windows_gui",
    3: "windows_cui",
    9: "windows_ce_gui",
    10: "efi_application",
}


def describe(pe: PeFile, data: bytes) -> dict:
    """Build a JSON-serialisable summary of the image."""
    return {
        "format": "PE32+" if pe.is_pe32_plus else "PE32",
        "machine": MACHINE_NAMES.get(pe.machine, f"0x{pe.machine:04X}"),
        "subsystem": SUBSYSTEM_NAMES.get(pe.subsystem, str(pe.subsystem)),
        "timestamp": pe.timestamp,
        "image_base": pe.image_base,
        "entry_point_rva": pe.entry_point_rva,
        "size_of_image": pe.size_of_image,
        "sections": [
            {
                "name": section.name,
                "virtual_address": section.virtual_address,
                "virtual_size": section.virtual_size,
                "raw_size": section.raw_size,
                "entropy": round(shannon_entropy(section_bytes(data, section)), 3),
                "executable": section.is_executable,
                "writable": section.is_writable,
            }
            for section in pe.sections
        ],
        "import_count": sum(len(names) for names in pe.imports.values()),
        "imported_dlls": sorted(pe.imports),
    }


def _format_text(path: Path, summary: dict, findings: list[Finding]) -> str:
    lines = [
        f"{path}",
        f"  {summary['format']} {summary['machine']} ({summary['subsystem']})",
        f"  entry 0x{summary['entry_point_rva']:08X}  base 0x{summary['image_base']:X}",
        f"  {len(summary['sections'])} sections, "
        f"{summary['import_count']} imports from "
        f"{len(summary['imported_dlls'])} DLLs",
        "",
    ]
    for section in summary["sections"]:
        flags = "".join(
            [
                "X" if section["executable"] else "-",
                "W" if section["writable"] else "-",
            ]
        )
        lines.append(
            f"  {section['name']:<10} {flags}  raw {section['raw_size']:>9}  "
            f"virt {section['virtual_size']:>9}  entropy {section['entropy']:.2f}"
        )
    lines.append("")

    if not findings:
        lines.append("  no findings")
    else:
        for finding in findings:
            lines.append(f"  [{finding.severity:<6}] {finding.check}: {finding.message}")
    return "\n".join(lines)


def analyse_path(path: Path) -> tuple[dict, list[Finding]]:
    """Parse and triage one file. Raises PeParseError or OSError."""
    data = path.read_bytes()
    pe = parse(data)
    return describe(pe, data), run_all(pe, data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pe-triage",
        description="Static triage for PE executables: layout, entropy and imports.",
    )
    parser.add_argument("paths", nargs="+", type=Path, help="PE files to analyse")
    parser.add_argument(
        "--json", action="store_true", dest="as_json", help="emit JSON instead of text"
    )
    args = parser.parse_args(argv)

    results = []
    any_findings = False
    had_error = False

    for path in args.paths:
        try:
            summary, findings = analyse_path(path)
        except (PeParseError, OSError) as error:
            had_error = True
            if args.as_json:
                results.append({"path": str(path), "error": str(error)})
            else:
                print(f"{path}: {error}", file=sys.stderr)
            continue

        any_findings = any_findings or bool(findings)
        if args.as_json:
            results.append(
                {
                    "path": str(path),
                    "summary": summary,
                    "findings": [
                        {
                            "check": f.check,
                            "severity": f.severity,
                            "message": f.message,
                        }
                        for f in findings
                    ],
                }
            )
        else:
            print(_format_text(path, summary, findings))

    if args.as_json:
        print(json.dumps(results, indent=2))

    if had_error:
        return 2
    return 1 if any_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
