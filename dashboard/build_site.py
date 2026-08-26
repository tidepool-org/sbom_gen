#!/usr/bin/env python3
"""Build the static SBOM dashboard site from a directory of records.

Input data layout (as published to the ``sbom-data`` branch by the reusable
workflow):

    data/<target>/latest.json          # most recent record for the target
    data/<target>/history/<stamp>.json # one record per historical run

Output:

    site/index.html   # self-contained dashboard (embedded CSS/JS/data, no CDN)
    site/data.json    # aggregated data for programmatic consumers

The dashboard is intentionally analyzer-agnostic: it renders whatever
targets it finds. Adding a new Tidepool repo (blip, Tidepool Mobile, ...)
means publishing records under a new ``data/<target>/`` folder -- no code
change here. Pure stdlib.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
from typing import Any, Dict, List, Optional

SITE_TITLE = "Tidepool SBOM Dashboard"


def _load_json(path: str) -> Optional[Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError, OSError) as exc:
        print(f"warning: could not read {path}: {exc}", file=sys.stderr)
        return None


def _history_for(target_dir: str) -> List[Dict[str, Any]]:
    hist_dir = os.path.join(target_dir, "history")
    records: List[Dict[str, Any]] = []
    if os.path.isdir(hist_dir):
        for name in sorted(os.listdir(hist_dir)):
            if not name.endswith(".json"):
                continue
            rec = _load_json(os.path.join(hist_dir, name))
            if isinstance(rec, dict):
                records.append(rec)
    # Sort oldest -> newest by generated_at (fallback to filename order already applied).
    records.sort(key=lambda r: r.get("generated_at") or "")
    return records


def collect(data_dir: str) -> Dict[str, Any]:
    targets: List[Dict[str, Any]] = []
    if not os.path.isdir(data_dir):
        print(f"warning: data dir {data_dir} does not exist; emitting empty dashboard", file=sys.stderr)
    else:
        for slug in sorted(os.listdir(data_dir)):
            tdir = os.path.join(data_dir, slug)
            if not os.path.isdir(tdir):
                continue
            latest = _load_json(os.path.join(tdir, "latest.json"))
            if not isinstance(latest, dict):
                # Fall back to newest history entry if latest.json is missing.
                hist = _history_for(tdir)
                latest = hist[-1] if hist else None
            if not isinstance(latest, dict):
                continue
            history = _history_for(tdir)
            trend = [
                {
                    "generated_at": r.get("generated_at", ""),
                    "components": (r.get("components") or {}).get("total", 0),
                    "unresolved": (r.get("coverage") or {}).get("unresolved", 0),
                    "matched": (r.get("coverage") or {}).get("matched_advisories", 0),
                }
                for r in history
            ]
            targets.append({"latest": latest, "trend": trend})
    targets.sort(key=lambda t: t["latest"].get("display_name", "").lower())
    return {"schema": 1, "title": SITE_TITLE, "targets": targets}


# --- HTML rendering ---------------------------------------------------------

_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --bg: #0d1117; --panel: #161b22; --panel-2: #1c2330; --border: #30363d;
  --text: #e6edf3; --muted: #9198a1; --accent: #4493f8;
  --ok: #3fb950; --warn: #d29922; --bad: #f85149; --unknown: #8b949e;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.45;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header {
  padding: 28px 24px 20px; border-bottom: 1px solid var(--border);
  background: linear-gradient(180deg, #10151d, var(--bg));
}
header h1 { margin: 0; font-size: 22px; letter-spacing: .2px; }
header p { margin: 6px 0 0; color: var(--muted); font-size: 13px; }
main { max-width: 1100px; margin: 0 auto; padding: 24px; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 16px; }
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
  padding: 18px; cursor: pointer; transition: border-color .15s, transform .1s;
}
.card:hover { border-color: var(--accent); transform: translateY(-2px); }
.card h2 { margin: 0 0 2px; font-size: 16px; }
.card .sub { color: var(--muted); font-size: 12px; margin-bottom: 14px; word-break: break-all; }
.metrics { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
.metric { background: var(--panel-2); border-radius: 8px; padding: 10px 12px; }
.metric .n { font-size: 22px; font-weight: 650; }
.metric .l { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .4px; }
.bar { display: flex; height: 8px; border-radius: 5px; overflow: hidden; margin-top: 14px; background: var(--panel-2); }
.bar > span { display: block; height: 100%; }
.legend { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; font-size: 11px; color: var(--muted); }
.legend .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 4px; vertical-align: middle; }
.badge { display: inline-block; font-size: 11px; padding: 2px 8px; border-radius: 20px; border: 1px solid var(--border); color: var(--muted); }
.foot { margin-top: 10px; font-size: 11px; color: var(--muted); }
.empty { text-align: center; color: var(--muted); padding: 60px 20px; }

/* overlay detail */
.overlay {
  position: fixed; inset: 0; background: rgba(1,4,9,.72); display: none;
  align-items: flex-start; justify-content: center; padding: 40px 16px; overflow-y: auto; z-index: 50;
}
.overlay.open { display: flex; }
.detail {
  background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
  width: 100%; max-width: 820px; padding: 24px;
}
.detail h2 { margin: 0 0 4px; }
.detail .close { float: right; cursor: pointer; color: var(--muted); font-size: 22px; line-height: 1; }
.detail table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }
.detail th, .detail td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
.detail th { color: var(--muted); font-weight: 500; }
.section { margin-top: 22px; }
.section h3 { font-size: 13px; text-transform: uppercase; letter-spacing: .5px; color: var(--muted); margin: 0 0 8px; }
.spark { display: flex; align-items: flex-end; gap: 3px; height: 46px; }
.spark > div { flex: 1; background: var(--accent); border-radius: 2px 2px 0 0; min-height: 2px; opacity: .8; }
.kv { display: grid; grid-template-columns: 160px 1fr; gap: 4px 12px; font-size: 13px; }
.kv .k { color: var(--muted); }
.pill-ok { color: var(--ok); } .pill-warn { color: var(--warn); } .pill-bad { color: var(--bad); }
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <p>SBOM &amp; vulnerability-coverage snapshots per Tidepool repository, generated in CI. Click a card for detail.</p>
</header>
<main>
  <div id="cards" class="grid"></div>
  <div id="empty" class="empty" style="display:none">
    No SBOM records yet. Run the <code>SBOM</code> workflow against a repository to populate this dashboard.
  </div>
</main>
<div id="overlay" class="overlay"><div class="detail" id="detail"></div></div>
<script>
const DATA = __DATA__;
const COVER_COLORS = { matched: "var(--bad)", unresolved: "var(--warn)", resolved: "var(--ok)" };
const LIFE_COLORS = {
  "actively maintained": "var(--ok)", "no longer maintained": "var(--warn)",
  "abandoned": "var(--bad)", "unknown": "var(--unknown)"
};
function esc(s){ return String(s==null?"":s).replace(/[&<>"]/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])); }
function fmtDate(s){ return s ? esc(s.replace("T"," ").replace("Z"," UTC")) : "—"; }

function coverageBar(cov){
  const total = cov.total_analyzed || 0;
  if(!total) return "";
  const matched = cov.matched_advisories || 0;
  // matched records are a subset of resolved; subtract so segments sum to total.
  const vals = {
    matched,
    unresolved: cov.unresolved || 0,
    resolved: Math.max((cov.resolved || 0) - matched, 0),
  };
  const seg = k => `<span style="width:${(100*(vals[k]||0)/total).toFixed(1)}%;background:${COVER_COLORS[k]}"></span>`;
  return `<div class="bar">${seg("matched")}${seg("unresolved")}${seg("resolved")}</div>
   <div class="legend">
     <span><span class="dot" style="background:${COVER_COLORS.matched}"></span>${cov.matched_advisories||0} matched advisories</span>
     <span><span class="dot" style="background:${COVER_COLORS.unresolved}"></span>${cov.unresolved||0} unresolved</span>
     <span><span class="dot" style="background:${COVER_COLORS.resolved}"></span>${cov.resolved||0} resolved</span>
   </div>`;
}

function card(t){
  const r = t.latest, c = r.components||{}, cov = r.coverage||{};
  const el = document.createElement("div");
  el.className = "card";
  el.innerHTML = `
    <span class="badge">${esc(r.analyzer||"")}</span>
    <h2>${esc(r.display_name||r.target)}</h2>
    <div class="sub">${esc(r.repo_url||"")} @ ${esc(r.ref||r.repo_revision||"")}</div>
    <div class="metrics">
      <div class="metric"><div class="n">${c.total||0}</div><div class="l">Components</div></div>
      <div class="metric"><div class="n">${cov.unresolved||0}</div><div class="l">Unresolved</div></div>
      <div class="metric"><div class="n">${cov.matched_advisories||0}</div><div class="l">Advisories</div></div>
    </div>
    ${coverageBar(cov)}
    <div class="foot">Generated ${fmtDate(r.generated_at)}</div>`;
  el.onclick = () => openDetail(t);
  return el;
}

function spark(trend, key){
  if(!trend || !trend.length) return "<div class='foot'>No history yet.</div>";
  const vals = trend.map(p=>p[key]||0), max = Math.max(1, ...vals);
  return `<div class="spark">${vals.map(v=>`<div style="height:${(100*v/max).toFixed(0)}%" title="${v}"></div>`).join("")}</div>`;
}

function distTable(obj){
  const rows = Object.entries(obj||{}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join("");
  return rows ? `<table>${rows}</table>` : "<div class='foot'>—</div>";
}

function lifecycleRows(life){
  return Object.entries(life||{}).filter(([k])=>k!=="total").map(([k,v])=>
    `<tr><td><span class="dot" style="background:${LIFE_COLORS[k]||"var(--unknown)"}"></span> ${esc(k)}</td><td>${v}</td></tr>`
  ).join("") || "<tr><td colspan=2 class='foot'>No lifecycle data.</td></tr>";
}

function openDetail(t){
  const r = t.latest, c = r.components||{}, cov = r.coverage||{}, life = r.lifecycle||{};
  const d = document.getElementById("detail");
  d.innerHTML = `
    <span class="close" onclick="closeDetail()">&times;</span>
    <span class="badge">${esc(r.analyzer||"")}</span>
    <h2>${esc(r.display_name||r.target)}</h2>
    <div class="kv" style="margin-top:12px">
      <div class="k">Repository</div><div>${r.run_url?`<a href="${esc(r.run_url)}">${esc(r.repo_url)}</a>`:esc(r.repo_url)}</div>
      <div class="k">Ref</div><div>${esc(r.ref||"—")}</div>
      <div class="k">Revision</div><div>${esc(r.repo_revision||"—")}</div>
      <div class="k">SBOM format</div><div>${esc(r.sbom_format||"—")}</div>
      <div class="k">Binary SBOM</div><div>${r.has_binary_sbom?"yes":"no"}</div>
      <div class="k">Generated</div><div>${fmtDate(r.generated_at)}</div>
      <div class="k">Generator</div><div>${esc(r.generator||"—")}</div>
    </div>
    <div class="section"><h3>Vulnerability coverage</h3>${coverageBar(cov)||"<div class='foot'>Coverage analysis was disabled.</div>"}</div>
    <div class="section"><h3>Components trend</h3>${spark(t.trend,"components")}</div>
    <div class="section"><h3>Unresolved-coverage trend</h3>${spark(t.trend,"unresolved")}</div>
    <div class="section" style="display:grid;grid-template-columns:1fr 1fr;gap:24px">
      <div><h3>By type</h3>${distTable(c.by_type)}</div>
      <div><h3>By classification</h3>${distTable(c.by_classification)}</div>
      <div><h3>By support group</h3>${distTable(c.by_support_group)}</div>
    </div>
    <div class="section"><h3>Lifecycle</h3><table>${lifecycleRows(life)}</table></div>`;
  document.getElementById("overlay").classList.add("open");
}
function closeDetail(){ document.getElementById("overlay").classList.remove("open"); }
document.getElementById("overlay").onclick = e => { if(e.target.id==="overlay") closeDetail(); };
document.addEventListener("keydown", e => { if(e.key==="Escape") closeDetail(); });

(function render(){
  const cards = document.getElementById("cards");
  if(!DATA.targets || !DATA.targets.length){ document.getElementById("empty").style.display="block"; return; }
  DATA.targets.forEach(t => cards.appendChild(card(t)));
})();
</script>
</body>
</html>
"""


def render_html(data: Dict[str, Any]) -> str:
    payload = json.dumps(data, separators=(",", ":"))
    # Guard against a literal </script> inside data closing the tag early.
    payload = payload.replace("</", "<\\/")
    out = _TEMPLATE.replace("__TITLE__", html.escape(data.get("title", SITE_TITLE)))
    out = out.replace("__DATA__", payload)
    return out


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Build the static SBOM dashboard from a data directory.")
    ap.add_argument("--data-dir", default="data", help="Directory of per-target records")
    ap.add_argument("--out-dir", default="site", help="Output directory for the built site")
    args = ap.parse_args(argv)

    data = collect(args.data_dir)
    os.makedirs(args.out_dir, exist_ok=True)
    with open(os.path.join(args.out_dir, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(data))
    with open(os.path.join(args.out_dir, "data.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    print(f"built {args.out_dir}/index.html with {len(data['targets'])} target(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
