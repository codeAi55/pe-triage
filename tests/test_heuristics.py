from petriage.heuristics import (
    check_entry_point,
    check_imports,
    check_section_entropy,
    check_section_names,
    check_section_permissions,
    check_virtual_inflation,
    run_all,
)
from petriage.pe import parse

from .builder import (
    DATA_CHARACTERISTICS,
    SCN_EXECUTE,
    SCN_INITIALIZED,
    SCN_READ,
    SCN_WRITE,
    TEXT_CHARACTERISTICS,
    PeSpec,
    SectionSpec,
    build_pe,
    simple_exe,
)

HIGH_ENTROPY = bytes(range(256)) * 8
LOW_ENTROPY = b"the quick brown fox jumps over the lazy dog " * 32


def checks_for(findings):
    return {finding.check for finding in findings}


def analyse(image):
    return parse(image), image


def test_clean_file_has_no_entropy_finding():
    pe, data = analyse(simple_exe())
    assert check_section_entropy(pe, data) == []


def test_high_entropy_section_is_flagged():
    image = build_pe(PeSpec(sections=[SectionSpec(".text", HIGH_ENTROPY, TEXT_CHARACTERISTICS)]))
    pe, data = analyse(image)
    findings = check_section_entropy(pe, data)
    assert checks_for(findings) == {"high_entropy_section"}
    assert findings[0].severity == "medium"
    assert ".text" in findings[0].message


def test_low_entropy_section_is_not_flagged():
    image = build_pe(PeSpec(sections=[SectionSpec(".text", LOW_ENTROPY, TEXT_CHARACTERISTICS)]))
    pe, data = analyse(image)
    assert check_section_entropy(pe, data) == []


def test_entry_point_outside_sections_is_high_severity():
    pe, data = analyse(simple_exe(entry_point_rva=0x7FFF0000))
    findings = check_entry_point(pe, data)
    assert checks_for(findings) == {"entry_point_outside_sections"}
    assert findings[0].severity == "high"


def test_entry_point_in_non_executable_section_is_flagged():
    image = build_pe(
        PeSpec(
            sections=[
                SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS),
                SectionSpec(".data", b"\x00" * 64, DATA_CHARACTERISTICS),
            ]
        )
    )
    pe, data = analyse(image)
    data_section = pe.sections[1]
    pe.entry_point_rva = data_section.virtual_address
    findings = check_entry_point(pe, data)
    assert "entry_point_not_executable" in checks_for(findings)
    assert "entry_point_writable" in checks_for(findings)


def test_entry_point_in_clean_code_section_yields_nothing():
    pe, data = analyse(simple_exe())
    assert check_entry_point(pe, data) == []


def test_writable_executable_section_is_flagged():
    image = build_pe(
        PeSpec(sections=[SectionSpec(".text", b"\x90" * 64, SCN_EXECUTE | SCN_READ | SCN_WRITE)])
    )
    pe, data = analyse(image)
    findings = check_section_permissions(pe, data)
    assert checks_for(findings) == {"writable_executable_section"}


def test_normal_permissions_yield_nothing():
    pe, data = analyse(simple_exe())
    assert check_section_permissions(pe, data) == []


def test_empty_executable_section_is_high_severity():
    image = build_pe(
        PeSpec(
            sections=[
                SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS),
                SectionSpec(
                    ".packed",
                    b"",
                    TEXT_CHARACTERISTICS,
                    virtual_size=0x8000,
                    raw_size=0,
                ),
            ]
        )
    )
    pe, data = analyse(image)
    findings = check_virtual_inflation(pe, data)
    assert checks_for(findings) == {"empty_executable_section"}
    assert findings[0].severity == "high"


def test_virtual_size_inflation_is_flagged():
    image = build_pe(
        PeSpec(
            sections=[
                SectionSpec(
                    ".text",
                    b"\x90" * 64,
                    TEXT_CHARACTERISTICS,
                    virtual_size=0x4000,
                    raw_size=512,
                )
            ]
        )
    )
    pe, data = analyse(image)
    assert "virtual_size_inflation" in checks_for(check_virtual_inflation(pe, data))


def test_matched_sizes_yield_no_inflation_finding():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 512, TEXT_CHARACTERISTICS, virtual_size=512)]
        )
    )
    pe, data = analyse(image)
    assert check_virtual_inflation(pe, data) == []


def test_standard_section_names_are_not_flagged():
    pe, data = analyse(simple_exe())
    assert check_section_names(pe, data) == []


def test_nonstandard_section_name_is_flagged():
    image = build_pe(PeSpec(sections=[SectionSpec("UPX0", b"\x90" * 64, TEXT_CHARACTERISTICS)]))
    pe, data = analyse(image)
    findings = check_section_names(pe, data)
    assert checks_for(findings) == {"nonstandard_section_name"}
    assert "UPX0" in findings[0].message


def test_injection_imports_need_two_to_fire():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={"KERNEL32.dll": ["VirtualAllocEx"]},
        )
    )
    pe, data = analyse(image)
    assert "process_injection_imports" not in checks_for(check_imports(pe, data))


def test_injection_imports_are_flagged_high():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={
                "KERNEL32.dll": [
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ]
            },
        )
    )
    pe, data = analyse(image)
    findings = [f for f in check_imports(pe, data) if f.check == "process_injection_imports"]
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "WriteProcessMemory" in findings[0].message


def test_anti_debug_imports_are_flagged_low():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={"KERNEL32.dll": ["IsDebuggerPresent"]},
        )
    )
    pe, data = analyse(image)
    findings = [f for f in check_imports(pe, data) if f.check == "anti_debug_imports"]
    assert len(findings) == 1
    assert findings[0].severity == "low"


def test_sparse_imports_with_dynamic_resolution_is_flagged():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]},
        )
    )
    pe, data = analyse(image)
    assert "sparse_imports_with_dynamic_resolution" in checks_for(check_imports(pe, data))


def test_many_imports_suppress_the_sparse_finding():
    symbols = [f"Function{i:03d}" for i in range(24)] + ["GetProcAddress"]
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={"KERNEL32.dll": symbols},
        )
    )
    pe, data = analyse(image)
    assert "sparse_imports_with_dynamic_resolution" not in checks_for(check_imports(pe, data))


def test_absent_import_table_is_reported():
    pe, data = analyse(simple_exe())
    assert "no_imports" in checks_for(check_imports(pe, data))


def test_run_all_orders_high_severity_first():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec("UPX0", HIGH_ENTROPY, SCN_EXECUTE | SCN_READ | SCN_WRITE)],
            entry_point_rva=0x7FFF0000,
            imports={
                "KERNEL32.dll": ["VirtualAllocEx", "CreateRemoteThread"],
            },
        )
    )
    pe, data = analyse(image)
    findings = run_all(pe, data)
    severities = [f.severity for f in findings]
    assert severities == sorted(
        severities, key=lambda s: {"high": 0, "medium": 1, "low": 2, "info": 3}[s]
    )
    assert "entry_point_outside_sections" in checks_for(findings)
    assert "process_injection_imports" in checks_for(findings)


def test_run_all_on_clean_file_reports_only_missing_imports():
    pe, data = analyse(simple_exe())
    assert checks_for(run_all(pe, data)) == {"no_imports"}


def test_idata_section_name_is_standard():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={"KERNEL32.dll": ["MessageBoxA"]},
        )
    )
    pe, data = analyse(image)
    assert check_section_names(pe, data) == []
    assert pe.sections[-1].characteristics == SCN_INITIALIZED | SCN_READ
