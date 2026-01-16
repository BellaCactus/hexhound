# hexhound

binary file inspector (terminal-first) 🖤

hexhound reads any file and produces:
- hex preview (first N bytes)
- printable strings (like the classic `strings` tool)
- basic file signature guesses (magic bytes)
- entropy scan + little sparkline
- optional self-contained HTML report (`--html out.html`)

## install

```bash
python -m pip install -e .
```

## usage

```bash
hexhound path/to/file.bin
hexhound path/to/file.bin --bytes 2048 --strings 6
hexhound path/to/file.bin --window 4096 --step 1024 --html report.html
```

## notes
- this is v1: it’s meant to be fast + readable + hackable.
- HTML output is dependency-free.
