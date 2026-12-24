"""Build minimal valid PE images in memory for tests.

Synthesising images beats checking in binaries: the suite stays readable,
carries no samples, and can produce malformed cases on demand.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

FILE_ALIGNMENT = 512
SECTION_ALIGNMENT = 0x1000
DOS_HEADER_SIZE = 64
COFF_HEADER_SIZE = 20
SECTION_HEADER_SIZE = 40
PE32_OPTIONAL_SIZE = 224
PE32_PLUS_OPTIONAL_SIZE = 240

SCN_CODE = 0x00000020
SCN_INITIALIZED = 0x00000040
SCN_EXECUTE = 0x20000000
SCN_READ = 0x40000000
SCN_WRITE = 0x80000000

TEXT_CHARACTERISTICS = SCN_CODE | SCN_EXECUTE | SCN_READ
DATA_CHARACTERISTICS = SCN_INITIALIZED | SCN_READ | SCN_WRITE


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass
class SectionSpec:
    name: str
    data: bytes = b""
    characteristics: int = TEXT_CHARACTERISTICS
    virtual_size: int | None = None
    virtual_address: int | None = None
    raw_size: int | None = None
    raw_offset: int | None = None


@dataclass
class PeSpec:
    sections: list[SectionSpec] = field(default_factory=list)
    pe32_plus: bool = True
    entry_point_rva: int | None = None
    machine: int = 0x8664
    subsystem: int = 3
    image_base: int = 0x140000000
    timestamp: int = 0x60000000
    declared_section_count: int | None = None
    directory_count: int = 16
    imports: dict[str, list[str]] | None = None


def build_import_blob(imports: dict[str, list[str]], base_rva: int, pe32_plus: bool) -> bytes:
    """Lay out an import directory at `base_rva`."""
    pointer_size = 8 if pe32_plus else 4
    names = list(imports)

    descriptors_size = (len(names) + 1) * 20
    thunk_offsets: dict[str, int] = {}
    cursor = descriptors_size
    for dll in names:
        thunk_offsets[dll] = cursor
        cursor += (len(imports[dll]) + 1) * pointer_size

    strings = bytearray()
    string_offsets: dict[str, int] = {}

    def intern(key: str, payload: bytes) -> int:
        if key not in string_offsets:
            string_offsets[key] = cursor + len(strings)
            strings.extend(payload)
        return string_offsets[key]

    for dll in names:
        intern(f"dll:{dll}", dll.encode("ascii") + b"\x00")
        for symbol in imports[dll]:
            intern(f"fn:{symbol}", b"\x00\x00" + symbol.encode("ascii") + b"\x00")

    descriptors = bytearray()
    for dll in names:
        thunk_rva = base_rva + thunk_offsets[dll]
        descriptors.extend(
            struct.pack(
                "<IIIII",
                thunk_rva,
                0,
                0,
                base_rva + string_offsets[f"dll:{dll}"],
                thunk_rva,
            )
        )
    descriptors.extend(b"\x00" * 20)

    thunks = bytearray()
    for dll in names:
        for symbol in imports[dll]:
            entry = base_rva + string_offsets[f"fn:{symbol}"]
            thunks.extend(struct.pack("<Q", entry) if pe32_plus else struct.pack("<I", entry))
        thunks.extend(b"\x00" * pointer_size)

    return bytes(descriptors + thunks + strings)


def build_pe(spec: PeSpec) -> bytes:
    """Serialise `spec` into PE bytes."""
    sections = list(spec.sections)
    optional_size = PE32_PLUS_OPTIONAL_SIZE if spec.pe32_plus else PE32_OPTIONAL_SIZE

    import_directory = (0, 0)
    if spec.imports is not None:
        placeholder_count = len(sections) + 1
        headers_end = (
            DOS_HEADER_SIZE
            + 4
            + COFF_HEADER_SIZE
            + optional_size
            + placeholder_count * SECTION_HEADER_SIZE
        )
        next_rva = align(align(headers_end, FILE_ALIGNMENT), SECTION_ALIGNMENT)
        for section in sections:
            size = section.virtual_size or len(section.data)
            next_rva = align(next_rva + max(size, 1), SECTION_ALIGNMENT)
        blob = build_import_blob(spec.imports, next_rva, spec.pe32_plus)
        sections.append(
            SectionSpec(
                name=".idata",
                data=blob,
                characteristics=SCN_INITIALIZED | SCN_READ,
                virtual_address=next_rva,
            )
        )
        import_directory = (next_rva, len(blob))

    headers_size = (
        DOS_HEADER_SIZE + 4 + COFF_HEADER_SIZE + optional_size + len(sections) * SECTION_HEADER_SIZE
    )
    raw_cursor = align(headers_size, FILE_ALIGNMENT)
    rva_cursor = align(raw_cursor, SECTION_ALIGNMENT)

    resolved: list[tuple[SectionSpec, int, int, int, int]] = []
    for section in sections:
        raw_size = (
            section.raw_size
            if section.raw_size is not None
            else align(len(section.data), FILE_ALIGNMENT)
        )
        virtual_size = (
            section.virtual_size if section.virtual_size is not None else len(section.data)
        )
        virtual_address = (
            section.virtual_address if section.virtual_address is not None else rva_cursor
        )
        raw_offset = (
            section.raw_offset
            if section.raw_offset is not None
            else (raw_cursor if section.data or raw_size else 0)
        )
        resolved.append((section, virtual_address, virtual_size, raw_offset, raw_size))
        if section.data or raw_size:
            raw_cursor += raw_size
        rva_cursor = align(virtual_address + max(virtual_size, 1), SECTION_ALIGNMENT)

    size_of_image = rva_cursor
    entry_point = (
        spec.entry_point_rva
        if spec.entry_point_rva is not None
        else (resolved[0][1] if resolved else 0)
    )

    dos = bytearray(b"\x00" * DOS_HEADER_SIZE)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, DOS_HEADER_SIZE)

    coff = struct.pack(
        "<HHIIIHH",
        spec.machine,
        (spec.declared_section_count if spec.declared_section_count is not None else len(sections)),
        spec.timestamp,
        0,
        0,
        optional_size,
        0x0022,
    )

    code_size = sum(r[4] for r in resolved if r[0].characteristics & SCN_CODE)
    base_of_code = next((r[1] for r in resolved if r[0].characteristics & SCN_CODE), 0)

    if spec.pe32_plus:
        optional = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x020B,
            14,
            0,
            code_size,
            0,
            0,
            entry_point,
            base_of_code,
            spec.image_base,
            SECTION_ALIGNMENT,
            FILE_ALIGNMENT,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            align(headers_size, FILE_ALIGNMENT),
            0,
            spec.subsystem,
            0x8160,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            spec.directory_count,
        )
    else:
        optional = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B,
            14,
            0,
            code_size,
            0,
            0,
            entry_point,
            base_of_code,
            0,
            spec.image_base & 0xFFFFFFFF,
            SECTION_ALIGNMENT,
            FILE_ALIGNMENT,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            align(headers_size, FILE_ALIGNMENT),
            0,
            spec.subsystem,
            0x8160,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            spec.directory_count,
        )

    directories = bytearray()
    for index in range(spec.directory_count):
        if index == 1:
            directories.extend(struct.pack("<II", *import_directory))
        else:
            directories.extend(struct.pack("<II", 0, 0))

    section_table = bytearray()
    for section, virtual_address, virtual_size, raw_offset, raw_size in resolved:
        section_table.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                section.name.encode("ascii")[:8],
                virtual_size,
                virtual_address,
                raw_size,
                raw_offset,
                0,
                0,
                0,
                0,
                section.characteristics,
            )
        )

    image = bytearray(dos + b"PE\x00\x00" + coff + optional + directories + section_table)
    image.extend(b"\x00" * (align(len(image), FILE_ALIGNMENT) - len(image)))

    for section, _virtual_address, _virtual_size, raw_offset, raw_size in resolved:
        if not section.data and not raw_size:
            continue
        if raw_offset > len(image):
            image.extend(b"\x00" * (raw_offset - len(image)))
        payload = section.data[:raw_size] if raw_size else section.data
        end = raw_offset + len(payload)
        if end > len(image):
            image.extend(b"\x00" * (end - len(image)))
        image[raw_offset:end] = payload
        tail = raw_offset + raw_size
        if tail > len(image):
            image.extend(b"\x00" * (tail - len(image)))

    return bytes(image)


def simple_exe(**kwargs) -> bytes:
    """A well-formed two-section PE32+ with nothing suspicious in it."""
    spec = PeSpec(
        sections=[
            SectionSpec(".text", b"\x90" * 256, TEXT_CHARACTERISTICS),
            SectionSpec(".rdata", b"hello world\x00" * 16, SCN_INITIALIZED | SCN_READ),
        ],
        **kwargs,
    )
    return build_pe(spec)
