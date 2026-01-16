from __future__ import annotations

import html
from datetime import datetime

from .core import HexhoundReport, sparkline


def render_report(rep: HexhoundReport) -> str:
    sig = rep.signature or "(unknown)"
    ent_line = sparkline(rep.entropies)
    ent_avg = sum(rep.entropies) / max(1, len(rep.entropies))

    def esc(s: str) -> str:
        return html.escape(s, quote=True)

    strings_html = "\n".join(f"<li><code>{esc(s)}</code></li>" for s in rep.strings)

    return f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />
  <title>hexhound • {esc(rep.path)}</title>
  <style>
    :root{{ --bg:#070707; --panel:rgba(255,255,255,.06); --border:rgba(255,255,255,.12);
      --text:#f6f6f6; --muted:#b9b9c2; --pink:#ff78c8; --pink2:#ffb3e6; }}
    body{{ margin:0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background:var(--bg); color:var(--text); }}
    .wrap{{ max-width:980px; margin:0 auto; padding:24px; }}
    .card{{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:16px; margin:14px 0; }}
    h1,h2{{ margin:0 0 10px; }}
    .muted{{ color:var(--muted); }}
    .kv{{ display:grid; grid-template-columns: 140px 1fr; gap:8px 14px; }}
    pre{{ margin:0; padding:12px; background:rgba(0,0,0,.35); border:1px solid var(--border); border-radius:12px; overflow:auto; }}
    code{{ color:var(--pink2); }}
    .spark{{ font-size:18px; letter-spacing:1px; color:var(--pink); }}
    a{{ color:var(--pink2); }}
  </style>
</head>
<body>
  <div class=\"wrap\">
    <div class=\"card\">
      <h1>hexhound</h1>
      <div class=\"muted\">generated {datetime.now().isoformat(timespec='seconds')}</div>
    </div>

    <div class=\"card\">
      <h2>file</h2>
      <div class=\"kv\">
        <div class=\"muted\">path</div><div><code>{esc(rep.path)}</code></div>
        <div class=\"muted\">size</div><div>{rep.size} bytes</div>
        <div class=\"muted\">signature</div><div>{esc(sig)}</div>
        <div class=\"muted\">entropy avg</div><div>{ent_avg:.3f} / 8.000</div>
        <div class=\"muted\">entropy scan</div><div class=\"spark\">{esc(ent_line)}</div>
      </div>
    </div>

    <div class=\"card\">
      <h2>hex preview</h2>
      <pre>{esc(rep.preview_hex)}</pre>
    </div>

    <div class=\"card\">
      <h2>strings</h2>
      <ol>
        {strings_html}
      </ol>
    </div>

    <div class=\"card\" style=\"opacity:.8\">
      <div class=\"muted\">tip: entropy ~0 looks like repeating/empty data, entropy ~8 looks like compression/encryption.</div>
    </div>
  </div>
</body>
</html>"""
