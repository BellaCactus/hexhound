from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


# tiny signature table (extend as you like)
SIGS: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image (87a)"),
    (b"GIF89a", "GIF image (89a)"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / OOXML / jar"),
    (b"Rar!\x1a\x07\x00", "RAR archive (v1.5)"),
    (b"Rar!\x1a\x07\x01\x00", "RAR archive (v5)"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"OggS", "Ogg container"),
    (b"fLaC", "FLAC audio"),
]


def guess_signature(data: bytes) -> str | None:
    for sig, label in SIGS:
        if data.startswith(sig):
            return label

    # MP4/QuickTime: 'ftyp' at offset 4
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("ascii", errors="replace")
        return f"MP4/QuickTime (ftyp {brand})"

    # ELF
    if data.startswith(b"\x7fELF"):
        return "ELF executable"

    # PE (MZ)
    if data.startswith(b"MZ"):
        return "PE/COFF executable (MZ)"

    return None


def hexdump(data: bytes, base_offset: int = 0, width: int = 16) -> str:
    lines: list[str] = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        hexpart = hexpart.ljust(width * 3 - 1)
        asciipart = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{base_offset + i:08x}  {hexpart}  |{asciipart}|")
    return "\n".join(lines)


def extract_strings(data: bytes, min_len: int = 4) -> list[str]:
    out: list[str] = []
    buf: list[int] = []

    def flush() -> None:
        nonlocal buf
        if len(buf) >= min_len:
            out.append(bytes(buf).decode("utf-8", errors="replace"))
        buf = []

    for b in data:
        if 32 <= b <= 126:  # printable ascii
            buf.append(b)
        else:
            flush()
    flush()
    return out


def shannon_entropy(block: bytes) -> float:
    if not block:
        return 0.0
    counts = [0] * 256
    for b in block:
        counts[b] += 1
    inv = 1.0 / len(block)
    ent = 0.0
    for c in counts:
        if c:
            p = c * inv
            ent -= p * math.log2(p)
    return ent


def entropy_scan(data: bytes, window: int, step: int) -> list[float]:
    if window <= 0 or step <= 0:
        raise ValueError("window and step must be > 0")
    if len(data) < window:
        return [shannon_entropy(data)]

    out: list[float] = []
    for i in range(0, len(data) - window + 1, step):
        out.append(shannon_entropy(data[i : i + window]))
    return out


SPARK = "▁▂▃▄▅▆▇█"


def sparkline(values: Iterable[float], vmin: float = 0.0, vmax: float = 8.0) -> str:
    vals = list(values)
    if not vals:
        return ""
    lo = vmin
    hi = vmax
    if hi <= lo:
        hi = lo + 1e-9

    chars: list[str] = []
    for v in vals:
        t = (v - lo) / (hi - lo)
        t = 0.0 if t < 0 else 1.0 if t > 1 else t
        idx = int(round(t * (len(SPARK) - 1)))
        chars.append(SPARK[idx])
    return "".join(chars)


@dataclass
class HexhoundReport:
    path: str
    size: int
    signature: str | None
    preview_hex: str
    strings: list[str]
    entropies: list[float]


def analyze_file(
    path: str | os.PathLike[str],
    *,
    preview_bytes: int = 1024,
    max_read: int | None = None,
    strings_min: int = 4,
    strings_cap: int = 200,
    entropy_window: int = 4096,
    entropy_step: int = 1024,
) -> HexhoundReport:
    p = Path(path)
    data = p.read_bytes() if max_read is None else p.read_bytes()[:max_read]
    size = p.stat().st_size

    head = data[: max(64, min(len(data), 4096))]
    sig = guess_signature(head)

    preview = data[: min(preview_bytes, len(data))]
    preview_hex = hexdump(preview)

    strs = extract_strings(data, min_len=strings_min)
    if len(strs) > strings_cap:
        strs = strs[:strings_cap] + [f"… ({len(strs)-strings_cap} more)"]

    ents = entropy_scan(data, entropy_window, entropy_step)

    return HexhoundReport(
        path=str(p),
        size=size,
        signature=sig,
        preview_hex=preview_hex,
        strings=strs,
        entropies=ents,
    )
