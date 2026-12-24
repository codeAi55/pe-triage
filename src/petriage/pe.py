"""Minimal PE/COFF parser built for untrusted input.

Every read is bounds-checked and every loop is capped, because the files
this parses are the ones you least want to trust. A malformed file raises
PeParseError; it never reads outside the buffer and never loops forever.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

DOS_MAGIC = 0x5A4D
PE_SIGNATURE = 0x00004550
PE32_MAGIC = 0x010B
PE32_PLUS_MAGIC = 0x020B

COFF_HEADER_SIZE = 20
SECTION_HEADER_SIZE = 40
IMPORT_DESCRIPTOR_SIZE = 20
DIRECTORY_ENTRY_IMPORT = 1

# Caps that keep a hostile file from exhausting time or memory.
MAX_SECTIONS = 96
MAX_IMPORT_DLLS = 1024
MAX_IMPORTS_PER_DLL = 8192
MAX_STRING_LENGTH = 512

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


class PeParseError(Exception):
    """The buffer is not a PE file, or is malformed beyond use."""


@dataclass(frozen=True)
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_WRITE)

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_CNT_CODE)


@dataclass(frozen=True)
class DataDirectory:
    virtual_address: int
    size: int


@dataclass
class PeFile:
    is_pe32_plus: bool
    machine: int
    timestamp: int
    entry_point_rva: int
    image_base: int
    size_of_image: int
    subsystem: int
    dll_characteristics: int
    sections: list[Section]
    data_directories: list[DataDirectory]
    imports: dict[str, list[str]] = field(default_factory=dict)

    @property
    def pointer_size(self) -> int:
        return 8 if self.is_pe32_plus else 4


def _read(data: bytes, offset: int, size: int, what: str) -> bytes:
    """Slice `size` bytes at `offset`, or raise rather than truncate."""
    if offset < 0 or size < 0:
        raise PeParseError(f"negative offset or size reading {what}")
    end = offset + size
    if end > len(data):
        raise PeParseError(
            f"truncated while reading {what}: wanted bytes {offset}:{end} of {len(data)}"
        )
    return data[offset:end]


def _u16(data: bytes, offset: int, what: str) -> int:
    return struct.unpack_from("<H", _read(data, offset, 2, what))[0]


def _u32(data: bytes, offset: int, what: str) -> int:
    return struct.unpack_from("<I", _read(data, offset, 4, what))[0]


def _u64(data: bytes, offset: int, what: str) -> int:
    return struct.unpack_from("<Q", _read(data, offset, 8, what))[0]


def _read_c_string(data: bytes, offset: int, what: str) -> str:
    """Read a NUL-terminated ASCII string, capped at MAX_STRING_LENGTH.

    An unterminated string is malformed, not merely long, so it raises.
    """
    if offset < 0 or offset >= len(data):
        raise PeParseError(f"{what} starts outside the file")
    end = data.find(b"\x00", offset, offset + MAX_STRING_LENGTH + 1)
    if end == -1:
        raise PeParseError(f"{what} is unterminated within {MAX_STRING_LENGTH} bytes")
    return data[offset:end].decode("ascii", errors="replace")


def rva_to_offset(sections: list[Section], rva: int) -> int | None:
    """Map a relative virtual address to a file offset.

    Returns None when no section covers the RVA, which is itself a
    finding rather than an error.
    """
    for section in sections:
        start = section.virtual_address
        # A section occupies the larger of its virtual and raw extents.
        span = max(section.virtual_size, section.raw_size)
        if span == 0:
            continue
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section.raw_size:
                return None  # Inside the virtual tail, absent from the file.
            return section.raw_offset + delta
    return None


def _parse_sections(data: bytes, offset: int, count: int) -> list[Section]:
    sections: list[Section] = []
    for index in range(count):
        base = offset + index * SECTION_HEADER_SIZE
        raw_name = _read(data, base, 8, f"section {index} name")
        name = raw_name.rstrip(b"\x00").decode("ascii", errors="replace")
        sections.append(
            Section(
                name=name,
                virtual_size=_u32(data, base + 8, f"section {index} VirtualSize"),
                virtual_address=_u32(data, base + 12, f"section {index} VirtualAddress"),
                raw_size=_u32(data, base + 16, f"section {index} SizeOfRawData"),
                raw_offset=_u32(data, base + 20, f"section {index} PointerToRawData"),
                characteristics=_u32(data, base + 36, f"section {index} Characteristics"),
            )
        )
    return sections


def _parse_import_names(
    data: bytes,
    sections: list[Section],
    thunk_rva: int,
    is_pe32_plus: bool,
) -> list[str]:
    """Walk one DLL's thunk array and collect imported symbol names."""
    names: list[str] = []
    entry_size = 8 if is_pe32_plus else 4
    ordinal_flag = 1 << 63 if is_pe32_plus else 1 << 31

    thunk_offset = rva_to_offset(sections, thunk_rva)
    if thunk_offset is None:
        return names

    for index in range(MAX_IMPORTS_PER_DLL):
        position = thunk_offset + index * entry_size
        if position + entry_size > len(data):
            break
        entry = _u64(data, position, "thunk") if is_pe32_plus else _u32(data, position, "thunk")
        if entry == 0:
            break
        if entry & ordinal_flag:
            names.append(f"#{entry & 0xFFFF}")
            continue
        name_offset = rva_to_offset(sections, entry & 0x7FFFFFFF)
        if name_offset is None:
            continue
        try:
            # IMAGE_IMPORT_BY_NAME is a 2-byte hint then the name.
            names.append(_read_c_string(data, name_offset + 2, "import name"))
        except PeParseError:
            continue
    return names


def _parse_imports(
    data: bytes,
    sections: list[Section],
    directory: DataDirectory,
    is_pe32_plus: bool,
) -> dict[str, list[str]]:
    """Parse the import directory into {dll_name: [symbol, ...]}.

    A broken import table degrades to whatever parsed cleanly rather than
    failing the whole file, since triage still wants the sections.
    """
    imports: dict[str, list[str]] = {}
    if directory.virtual_address == 0 or directory.size == 0:
        return imports

    table_offset = rva_to_offset(sections, directory.virtual_address)
    if table_offset is None:
        return imports

    for index in range(MAX_IMPORT_DLLS):
        base = table_offset + index * IMPORT_DESCRIPTOR_SIZE
        if base + IMPORT_DESCRIPTOR_SIZE > len(data):
            break
        descriptor = _read(data, base, IMPORT_DESCRIPTOR_SIZE, "import descriptor")
        if descriptor == b"\x00" * IMPORT_DESCRIPTOR_SIZE:
            break

        original_first_thunk = struct.unpack_from("<I", descriptor, 0)[0]
        name_rva = struct.unpack_from("<I", descriptor, 12)[0]
        first_thunk = struct.unpack_from("<I", descriptor, 16)[0]

        name_offset = rva_to_offset(sections, name_rva)
        if name_offset is None:
            continue
        try:
            dll_name = _read_c_string(data, name_offset, "DLL name")
        except PeParseError:
            continue

        # OriginalFirstThunk survives binding; FirstThunk is the fallback.
        thunk_rva = original_first_thunk or first_thunk
        if thunk_rva == 0:
            imports.setdefault(dll_name, [])
            continue
        symbols = _parse_import_names(data, sections, thunk_rva, is_pe32_plus)
        imports.setdefault(dll_name, []).extend(symbols)

    return imports


def parse(data: bytes) -> PeFile:
    """Parse a PE image from bytes.

    Raises PeParseError for anything that is not a usable PE.
    """
    if len(data) < 64:
        raise PeParseError(f"file is {len(data)} bytes, too small for a DOS header")

    if _u16(data, 0, "DOS magic") != DOS_MAGIC:
        raise PeParseError("missing MZ signature")

    e_lfanew = _u32(data, 0x3C, "e_lfanew")
    if e_lfanew >= len(data):
        raise PeParseError(f"e_lfanew {e_lfanew} points past end of file {len(data)}")

    if _u32(data, e_lfanew, "PE signature") != PE_SIGNATURE:
        raise PeParseError("missing PE signature")

    coff = e_lfanew + 4
    machine = _u16(data, coff, "Machine")
    number_of_sections = _u16(data, coff + 2, "NumberOfSections")
    timestamp = _u32(data, coff + 4, "TimeDateStamp")
    size_of_optional_header = _u16(data, coff + 16, "SizeOfOptionalHeader")

    if number_of_sections == 0:
        raise PeParseError("image declares zero sections")
    if number_of_sections > MAX_SECTIONS:
        raise PeParseError(
            f"image declares {number_of_sections} sections, above the cap of {MAX_SECTIONS}"
        )
    if size_of_optional_header == 0:
        raise PeParseError("object file has no optional header")

    optional = coff + COFF_HEADER_SIZE
    magic = _u16(data, optional, "optional header magic")
    if magic == PE32_MAGIC:
        is_pe32_plus = False
        image_base = _u32(data, optional + 28, "ImageBase")
        directory_count_offset = optional + 92
        directories_offset = optional + 96
    elif magic == PE32_PLUS_MAGIC:
        is_pe32_plus = True
        image_base = _u64(data, optional + 24, "ImageBase")
        directory_count_offset = optional + 108
        directories_offset = optional + 112
    else:
        raise PeParseError(f"unknown optional header magic 0x{magic:04X}")

    entry_point_rva = _u32(data, optional + 16, "AddressOfEntryPoint")
    size_of_image = _u32(data, optional + 56, "SizeOfImage")
    subsystem = _u16(data, optional + 68, "Subsystem")
    dll_characteristics = _u16(data, optional + 70, "DllCharacteristics")

    directory_count = _u32(data, directory_count_offset, "NumberOfRvaAndSizes")
    directory_count = min(directory_count, 16)
    data_directories = [
        DataDirectory(
            virtual_address=_u32(data, directories_offset + i * 8, f"directory {i} RVA"),
            size=_u32(data, directories_offset + i * 8 + 4, f"directory {i} size"),
        )
        for i in range(directory_count)
    ]

    section_table = optional + size_of_optional_header
    sections = _parse_sections(data, section_table, number_of_sections)

    pe = PeFile(
        is_pe32_plus=is_pe32_plus,
        machine=machine,
        timestamp=timestamp,
        entry_point_rva=entry_point_rva,
        image_base=image_base,
        size_of_image=size_of_image,
        subsystem=subsystem,
        dll_characteristics=dll_characteristics,
        sections=sections,
        data_directories=data_directories,
    )

    if len(data_directories) > DIRECTORY_ENTRY_IMPORT:
        pe.imports = _parse_imports(
            data, sections, data_directories[DIRECTORY_ENTRY_IMPORT], is_pe32_plus
        )

    return pe


def section_bytes(data: bytes, section: Section) -> bytes:
    """Return a section's raw bytes, clamped to what the file holds."""
    if section.raw_size == 0 or section.raw_offset >= len(data):
        return b""
    end = min(section.raw_offset + section.raw_size, len(data))
    return data[section.raw_offset : end]
