import struct

import pytest

from petriage.pe import (
    MAX_SECTIONS,
    PeParseError,
    Section,
    parse,
    rva_to_offset,
    section_bytes,
)

from .builder import (
    DATA_CHARACTERISTICS,
    TEXT_CHARACTERISTICS,
    PeSpec,
    SectionSpec,
    build_pe,
    simple_exe,
)


def test_parses_well_formed_pe32_plus():
    pe = parse(simple_exe())
    assert pe.is_pe32_plus is True
    assert pe.pointer_size == 8
    assert pe.machine == 0x8664
    assert [s.name for s in pe.sections] == [".text", ".rdata"]


def test_parses_well_formed_pe32():
    pe = parse(simple_exe(pe32_plus=False, machine=0x014C, image_base=0x400000))
    assert pe.is_pe32_plus is False
    assert pe.pointer_size == 4
    assert pe.image_base == 0x400000


def test_entry_point_and_image_base_round_trip():
    image = simple_exe(image_base=0x140000000)
    pe = parse(image)
    assert pe.image_base == 0x140000000
    assert pe.entry_point_rva == pe.sections[0].virtual_address


def test_section_characteristics_decode():
    pe = parse(simple_exe())
    text, rdata = pe.sections
    assert text.is_executable and text.is_code and not text.is_writable
    assert not rdata.is_executable


def test_rejects_file_too_small():
    with pytest.raises(PeParseError, match="too small"):
        parse(b"MZ")


def test_rejects_missing_mz():
    image = bytearray(simple_exe())
    image[0:2] = b"XX"
    with pytest.raises(PeParseError, match="MZ"):
        parse(bytes(image))


def test_rejects_e_lfanew_past_end():
    image = bytearray(simple_exe())
    struct.pack_into("<I", image, 0x3C, len(image) + 0x1000)
    with pytest.raises(PeParseError, match="past end"):
        parse(bytes(image))


def test_rejects_missing_pe_signature():
    image = bytearray(simple_exe())
    offset = struct.unpack_from("<I", image, 0x3C)[0]
    image[offset : offset + 4] = b"NOPE"
    with pytest.raises(PeParseError, match="PE signature"):
        parse(bytes(image))


def test_rejects_zero_sections():
    with pytest.raises(PeParseError, match="zero sections"):
        parse(simple_exe(declared_section_count=0))


def test_rejects_absurd_section_count():
    with pytest.raises(PeParseError, match="above the cap"):
        parse(simple_exe(declared_section_count=MAX_SECTIONS + 1))


def test_rejects_unknown_optional_magic():
    image = bytearray(simple_exe())
    offset = struct.unpack_from("<I", image, 0x3C)[0] + 4 + 20
    struct.pack_into("<H", image, offset, 0x1234)
    with pytest.raises(PeParseError, match="unknown optional header magic"):
        parse(bytes(image))


def test_truncated_section_table_raises_rather_than_reading_past_end():
    image = simple_exe()
    # Cut inside the section table: headers survive, the table does not.
    truncated = image[: struct.unpack_from("<I", image, 0x3C)[0] + 4 + 20 + 240 + 20]
    with pytest.raises(PeParseError, match="truncated"):
        parse(truncated)


def test_declared_section_count_beyond_file_raises():
    with pytest.raises(PeParseError, match="truncated"):
        parse(simple_exe(declared_section_count=MAX_SECTIONS))


def test_rva_to_offset_maps_inside_section():
    sections = [Section(".text", 0x1000, 0x1000, 0x400, 0x400, TEXT_CHARACTERISTICS)]
    assert rva_to_offset(sections, 0x1000) == 0x400
    assert rva_to_offset(sections, 0x1010) == 0x410


def test_rva_to_offset_returns_none_outside_every_section():
    sections = [Section(".text", 0x1000, 0x1000, 0x400, 0x400, TEXT_CHARACTERISTICS)]
    assert rva_to_offset(sections, 0x500) is None
    assert rva_to_offset(sections, 0x9000) is None


def test_rva_to_offset_returns_none_in_virtual_tail():
    # Virtual extent exceeds raw: past the raw bytes there is nothing to read.
    sections = [Section(".bss", 0x2000, 0x1000, 0x200, 0x400, DATA_CHARACTERISTICS)]
    assert rva_to_offset(sections, 0x11FF) == 0x400 + 0x1FF  # last byte in the file
    assert rva_to_offset(sections, 0x1200) is None  # first byte of the tail
    assert rva_to_offset(sections, 0x1300) is None


def test_rva_to_offset_skips_zero_span_sections():
    sections = [
        Section(".pad", 0, 0x1000, 0, 0, DATA_CHARACTERISTICS),
        Section(".text", 0x1000, 0x1000, 0x400, 0x400, TEXT_CHARACTERISTICS),
    ]
    assert rva_to_offset(sections, 0x1000) == 0x400


def test_section_bytes_returns_payload():
    image = simple_exe()
    pe = parse(image)
    body = section_bytes(image, pe.sections[0])
    assert body.startswith(b"\x90" * 256)


def test_section_bytes_empty_for_sizeless_section():
    section = Section(".bss", 0x1000, 0x1000, 0, 0, DATA_CHARACTERISTICS)
    assert section_bytes(b"\x00" * 4096, section) == b""


def test_section_bytes_clamps_past_end_of_file():
    section = Section(".text", 0x1000, 0x1000, 0x5000, 0x10, TEXT_CHARACTERISTICS)
    assert len(section_bytes(b"\xcc" * 256, section)) == 256 - 0x10


def test_imports_are_parsed():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            imports={
                "KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory"],
                "USER32.dll": ["MessageBoxA"],
            },
        )
    )
    pe = parse(image)
    assert set(pe.imports) == {"KERNEL32.dll", "USER32.dll"}
    assert pe.imports["KERNEL32.dll"] == ["VirtualAllocEx", "WriteProcessMemory"]
    assert pe.imports["USER32.dll"] == ["MessageBoxA"]


def test_imports_parsed_for_pe32():
    image = build_pe(
        PeSpec(
            sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
            pe32_plus=False,
            machine=0x014C,
            imports={"KERNEL32.dll": ["GetProcAddress"]},
        )
    )
    pe = parse(image)
    assert pe.imports["KERNEL32.dll"] == ["GetProcAddress"]


def test_no_import_directory_yields_empty_imports():
    pe = parse(simple_exe())
    assert pe.imports == {}


def test_import_directory_pointing_outside_sections_degrades_quietly():
    image = bytearray(
        build_pe(
            PeSpec(
                sections=[SectionSpec(".text", b"\x90" * 64, TEXT_CHARACTERISTICS)],
                imports={"KERNEL32.dll": ["GetProcAddress"]},
            )
        )
    )
    offset = struct.unpack_from("<I", image, 0x3C)[0] + 4 + 20 + 112 + 8
    struct.pack_into("<II", image, offset, 0x7FFF0000, 0x100)
    pe = parse(bytes(image))
    assert pe.imports == {}
