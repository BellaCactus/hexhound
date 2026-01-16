from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import analyze_file, sparkline
from .html_report import render_report


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hexhound", description="binary file inspector")
    p.add_argument("path", help="file path")
    p.add_argument("--bytes", type=int, default=1024, help="bytes for hex preview (default: 1024)")
    p.add_argument("--max-read", type=int, default=None, help="max bytes to read from file")
    p.add_argument("--strings", type=int, default=4, help="minimum string length (default: 4)")
    p.add_argument("--strings-cap", type=int, default=200, help="max strings to show")
    p.add_argument("--window", type=int, default=4096, help="entropy window size")
    p.add_argument("--step", type=int, default=1024, help="entropy scan step")
    p.add_argument("--html", type=str, default=None, help="write self-contained HTML report")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    try:
        rep = analyze_file(
            args.path,
            preview_bytes=args.bytes,
            max_read=args.max_read,
            strings_min=args.strings,
            strings_cap=args.strings_cap,
            entropy_window=args.window,
            entropy_step=args.step,
        )
    except FileNotFoundError:
        print(f"hexhound: file not found: {args.path}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"hexhound: error: {e}", file=sys.stderr)
        return 1

    sig = rep.signature or "(unknown)"
    ent_avg = sum(rep.entropies) / max(1, len(rep.entropies))

    print(f"path: {rep.path}")
    print(f"size: {rep.size} bytes")
    print(f"signature: {sig}")
    print(f"entropy avg: {ent_avg:.3f} / 8.000")
    print(f"entropy scan: {sparkline(rep.entropies)}")
    print()
    print("hex preview:")
    print(rep.preview_hex)
    print()
    print("strings:")
    for s in rep.strings:
        print(f"- {s}")

    if args.html:
        out = Path(args.html)
        out.write_text(render_report(rep), encoding="utf-8")
        print()
        print(f"wrote html: {out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
