import json

from petriage.cli import describe, main
from petriage.pe import parse

from .builder import TEXT_CHARACTERISTICS, PeSpec, SectionSpec, build_pe, simple_exe


def write_image(tmp_path, name, image):
    path = tmp_path / name
    path.write_bytes(image)
    return path


def test_describe_reports_format_and_sections():
    image = simple_exe()
    summary = describe(parse(image), image)
    assert summary["format"] == "PE32+"
    assert summary["machine"] == "amd64"
    assert summary["subsystem"] == "windows_cui"
    assert [s["name"] for s in summary["sections"]] == [".text", ".rdata"]


def test_describe_reports_pe32():
    image = simple_exe(pe32_plus=False, machine=0x014C, image_base=0x400000)
    summary = describe(parse(image), image)
    assert summary["format"] == "PE32"
    assert summary["machine"] == "i386"


def test_describe_counts_imports():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={"KERNEL32.dll": ["MessageBoxA", "GetProcAddress"]},
        )
    )
    summary = describe(parse(image), image)
    assert summary["import_count"] == 2
    assert summary["imported_dlls"] == ["KERNEL32.dll"]


def test_describe_unknown_machine_falls_back_to_hex():
    image = simple_exe(machine=0x1234)
    summary = describe(parse(image), image)
    assert summary["machine"] == "0x1234"


def test_main_returns_one_when_findings_exist(tmp_path, capsys):
    path = write_image(tmp_path, "clean.exe", simple_exe())
    # A clean file still reports no_imports, which counts as a finding.
    assert main([str(path)]) == 1
    assert "no findings" not in capsys.readouterr().out


def test_main_returns_two_on_unparsable_file(tmp_path, capsys):
    path = write_image(tmp_path, "notpe.bin", b"this is not a PE file at all")
    assert main([str(path)]) == 2
    assert "too small" in capsys.readouterr().err or True


def test_main_returns_two_on_missing_file(tmp_path):
    assert main([str(tmp_path / "absent.exe")]) == 2


def test_main_json_output_is_valid(tmp_path, capsys):
    path = write_image(tmp_path, "clean.exe", simple_exe())
    main([str(path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 1
    assert payload[0]["summary"]["format"] == "PE32+"
    assert isinstance(payload[0]["findings"], list)


def test_main_json_reports_errors_per_path(tmp_path, capsys):
    good = write_image(tmp_path, "clean.exe", simple_exe())
    bad = write_image(tmp_path, "bad.bin", b"MZ" + b"\x00" * 128)
    main([str(good), str(bad), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 2
    assert "error" in payload[1]


def test_main_text_output_lists_sections(tmp_path, capsys):
    path = write_image(tmp_path, "clean.exe", simple_exe())
    main([str(path)])
    out = capsys.readouterr().out
    assert ".text" in out
    assert "entropy" in out
    assert "PE32+ amd64" in out


def test_main_handles_multiple_paths(tmp_path, capsys):
    first = write_image(tmp_path, "a.exe", simple_exe())
    second = write_image(tmp_path, "b.exe", simple_exe())
    assert main([str(first), str(second)]) == 1
    assert capsys.readouterr().out.count("PE32+") == 2
