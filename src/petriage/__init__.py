"""Static triage for PE executables."""

from .entropy import is_high_entropy, shannon_entropy
from .heuristics import Finding, run_all
from .pe import PeFile, PeParseError, Section, parse, rva_to_offset, section_bytes

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "PeFile",
    "PeParseError",
    "Section",
    "__version__",
    "is_high_entropy",
    "parse",
    "run_all",
    "rva_to_offset",
    "section_bytes",
    "shannon_entropy",
]
