from hexhound import analyze_file

rep = analyze_file(__file__, preview_bytes=256, strings_min=6)
print(rep.signature)
print(rep.preview_hex)
print(rep.entropies[:5])
