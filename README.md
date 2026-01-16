<div align="center">

# bella cactus / hexhound

binary file inspector for quick triage: hex preview, strings, signatures, and entropy scans.

![python](https://img.shields.io/badge/python-3.11%2B-0b0b0b?style=for-the-badge)
![cli](https://img.shields.io/badge/interface-cli-ff78c8?style=for-the-badge)
![license](https://img.shields.io/badge/license-mit-0b0b0b?style=for-the-badge)

</div>

---

## what is this?

**hexhound** is a small CLI tool for inspecting unknown files without opening heavyweight apps.

it is meant for:
- quick "what is this file?" checks
- verifying magic bytes vs extension
- extracting readable strings
- spotting high-entropy blobs (packed/encrypted/compressed vibes)
- generating a self-contained html report for sharing

---

## features

- hex preview (head bytes)
- strings extraction (basic ascii/utf-8 safe scan)
- signature / magic byte hints
- entropy scan (lightweight, windowed)
- optional html report output

---

## install

requires **python 3.11+**.

```bash
python -m venv .venv
# windows
.venv\Scripts\activate
# mac/linux
source .venv/bin/activate

python -m pip install -U pip
python -m pip install -e .
