#!/usr/bin/env python3
"""Build the static OSINT Deck site into dist/.

- Concatenates src/js/*.js with the JSON data embedded as window.OSINT_DATA
- Content-hashes the CSS and JS bundles
- Renders tools.html and apis.html from data/tools.json and data/apis.json
- Fails on broken data references or unfilled template placeholders
"""
import hashlib
import html
import json
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
DATA = ROOT / "data"
DIST = ROOT / "dist"
BUILD = time.strftime("%Y-%m-%d")


def esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def sha(text, n=10):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


def module_ids_from_source():
    js = (SRC / "js" / "20-modules.js").read_text(encoding="utf-8")
    return set(re.findall(r"^\s*id:\s*'([a-z0-9-]+)'", js, flags=re.M))


def validate(tools, apis, module_ids):
    errors = []
    api_ids = set()
    for a in apis["entries"]:
        if a["id"] in api_ids:
            errors.append(f"duplicate api id: {a['id']}")
        api_ids.add(a["id"])
        for mid in a.get("used_in", []):
            if mid not in module_ids:
                errors.append(f"{a['id']}: used_in references unknown module {mid}")
        if a["status"] in ("used", "used-key"):
            if a.get("cors") is not True:
                errors.append(f"{a['id']}: marked {a['status']} but cors is not true")
            if not a.get("used_in"):
                errors.append(f"{a['id']}: marked {a['status']} but lists no modules")
        elif a["status"] == "not-used":
            if a.get("used_in"):
                errors.append(f"{a['id']}: marked not-used but lists modules")
        else:
            errors.append(f"{a['id']}: unknown status {a['status']!r}")
    for t in tools["entries"]:
        if not t.get("id") or not t.get("name"):
            errors.append(f"tool missing id/name: {t}")
    # every api id referenced by a module should exist in the catalogue
    js = (SRC / "js" / "20-modules.js").read_text(encoding="utf-8")
    for block in re.findall(r"apis:\s*\[([^\]]*)\]", js):
        for aid in re.findall(r"'([^']+)'", block):
            if aid and aid not in api_ids and aid not in ("",):
                errors.append(f"module references uncatalogued api id: {aid}")
    if errors:
        raise SystemExit("data validation failed:\n  - " + "\n  - ".join(errors))


def stat_tiles(pairs):
    out = ['<div class="stats">']
    for value, label in pairs:
        out.append(f'<div class="stat"><b>{esc(value)}</b><span>{esc(label)}</span></div>')
    out.append("</div>")
    return "".join(out)


def ul(items):
    return "<ul>" + "".join(f"<li>{esc(i)}</li>" for i in items) + "</ul>"


def render_tools(tools):
    cards, anchors = [], []
    for t in tools["entries"]:
        star = f"★ {t['stars']:,}" if t.get("stars") else "no repo"
        link = ""
        if str(t.get("repo", "")).startswith("https://github.com/"):
            slug = t["repo"].rstrip("/").split("/")[-1]
            link = f' · <a href="{esc(t["repo"])}" rel="noopener noreferrer">{esc(slug)} on GitHub</a>'
        else:
            link = f' · <a href="{esc(t["repo"])}" rel="noopener noreferrer">project site</a>'
        anchors.append(f'<a href="#tool-{esc(t["id"])}">{esc(t["name"])}</a>')
        card = [
            f'<article class="card tool-card" id="tool-{esc(t["id"])}">',
            f'<h2>{esc(t["name"])}</h2>',
            f'<div class="tool-meta">{esc(t["language"])} · {esc(t["license"])} · {esc(star)}{link}</div>',
            f'<p>{esc(t["summary"])}</p>',
            '<h3>Strengths</h3>', ul(t.get("strengths", [])),
            '<h3>Data sources and APIs it uses</h3>', ul(t.get("data_sources", [])),
            '<h3>Adapted in OSINT Deck</h3>', ul(t.get("adapted", [])),
            '<h3>Left out</h3>', ul(t.get("left_out", [])),
            "</article>",
        ]
        cards.append("".join(card))

    with_repos = [t for t in tools["entries"] if t.get("stars")]
    stars = sum(t["stars"] for t in with_repos)
    licences = sorted(set(t["license"].split(" (")[0] for t in tools["entries"]))
    stats = stat_tiles([
        (len(tools["entries"]), "tools surveyed"),
        (f"{stars:,}", f"combined stars on {len(with_repos)} repos"),
        (len(licences), "licence families"),
        (sum(1 for t in tools["entries"] if str(t.get("repo", "")).startswith("https://github.com/")), "open-source repositories"),
    ])
    return stats, "".join(anchors), "".join(cards)


def render_apis(apis):
    used = [a for a in apis["entries"] if a["status"] in ("used", "used-key")]
    probed_unused = [a for a in apis["entries"] if a["status"] == "not-used" and a.get("source") == "probed"]
    upstream = [a for a in apis["entries"] if a["status"] == "not-used" and a.get("source") == "upstream"]

    def table(entries, show_modules):
        head = "<tr><th>API</th><th>Category</th><th>Auth / access</th><th>CORS</th><th>Status</th>"
        if show_modules:
            head += "<th>Used in</th>"
        head += "<th>Notes and evidence</th></tr>"
        rows = []
        for a in entries:
            cors = a.get("cors")
            cors_html = ('<span class="cors-yes">yes</span>' if cors is True
                         else '<span class="cors-no">no</span>' if cors is False
                         else '<span class="cors-unknown">not probed</span>')
            status_cls = "status-used" if a["status"] == "used" else ("status-used-key" if a["status"] == "used-key" else "status-not-used")
            status_txt = {"used": "used", "used-key": "used (key)", "not-used": "not used"}[a["status"]]
            mods = ", ".join(f"<code>{esc(m)}</code>" for m in a.get("used_in", [])) or "—"
            notes = []
            if a.get("cors_evidence"):
                notes.append(f"<b>CORS probe:</b> {esc(a['cors_evidence'])}")
            notes.append(esc(a.get("notes", "")))
            if a.get("free_tier"):
                notes.append(f"<b>Access:</b> {esc(a['free_tier'])}")
            cells = [
                f"<td><b>{esc(a['name'])}</b><div class=\"tiny mono\">{esc(a.get('provider', ''))}</div><div class=\"tiny mono\">{esc(a.get('endpoint', ''))}</div></td>",
                f"<td>{esc(a.get('category', ''))}</td>",
                f"<td>{esc(a.get('auth', 'none'))}</td>",
                f"<td>{cors_html}</td>",
                f"<td class=\"{status_cls}\">{status_txt}</td>",
            ]
            if show_modules:
                cells.append(f"<td>{mods}</td>")
            cells.append('<td class="notes">' + "<br>".join(notes) + "</td>")
            rows.append("<tr>" + "".join(cells) + "</tr>")
        return '<div class="tablewrap"><table class="api-table"><thead>' + head + "</thead><tbody>" + "".join(rows) + "</tbody></table></div>"

    stats = stat_tiles([
        (len(apis["entries"]), "APIs catalogued"),
        (len(used), "used by shipped modules"),
        (sum(1 for a in apis["entries"] if a.get("cors") is True), "answered with CORS allow"),
        (len(probed_unused), "probed and rejected"),
    ])
    used_html = table(used, True)
    probed_html = table(probed_unused, False)
    upstream_html = table(upstream, False)
    counts = (len(used), len(probed_unused), len(upstream))
    return stats, used_html, probed_html, upstream_html, counts


def fill(template, replacements):
    out = template
    for key, value in replacements.items():
        out = out.replace("{{" + key + "}}", value)
    leftovers = re.findall(r"\{\{[A-Z_]+\}\}", out)
    if leftovers:
        raise SystemExit(f"unfilled placeholders: {sorted(set(leftovers))}")
    return out


def main():
    tools = json.loads((DATA / "tools.json").read_text(encoding="utf-8"))
    apis = json.loads((DATA / "apis.json").read_text(encoding="utf-8"))
    module_ids = module_ids_from_source()
    validate(tools, apis, module_ids)

    if DIST.exists():
        shutil.rmtree(DIST)
    (DIST / "css").mkdir(parents=True)
    (DIST / "js").mkdir(parents=True)

    css = (SRC / "css" / "style.css").read_text(encoding="utf-8")
    css_name = f"app.{sha(css)}.css"
    (DIST / "css" / css_name).write_text(css, encoding="utf-8")

    js_files = sorted((SRC / "js").glob("*.js"))
    data_js = "window.OSINT_DATA = " + json.dumps({"tools": tools, "apis": apis}, ensure_ascii=False) + ";\n"
    js = data_js + "\n".join(f"/* ---- {p.name} ---- */\n" + p.read_text(encoding="utf-8") for p in js_files)
    js_name = f"app.{sha(js)}.js"
    (DIST / "js" / js_name).write_text(js, encoding="utf-8")

    tool_stats, tool_anchors, tool_cards = render_tools(tools)
    api_stats, api_used, api_probed, api_upstream, counts = render_apis(apis)

    index = fill((SRC / "index.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "JS": f"js/{js_name}", "BUILD": BUILD,
    })
    tools_page = fill((SRC / "tools.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "BUILD": BUILD, "TOOL_STATS": tool_stats,
        "TOOL_ANCHORS": tool_anchors, "TOOL_CARDS": tool_cards,
    })
    apis_page = fill((SRC / "apis.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "BUILD": BUILD, "API_STATS": api_stats,
        "API_USED": api_used, "API_PROBED": api_probed, "API_UPSTREAM": api_upstream,
        "USED_COUNT": str(counts[0]), "PROBED_UNUSED_COUNT": str(counts[1]), "UPSTREAM_COUNT": str(counts[2]),
    })

    (DIST / "index.html").write_text(index, encoding="utf-8")
    (DIST / "tools.html").write_text(tools_page, encoding="utf-8")
    (DIST / "apis.html").write_text(apis_page, encoding="utf-8")
    (DIST / ".nojekyll").write_text("", encoding="utf-8")

    print(f"built dist/: {len(tools['entries'])} tools, {len(apis['entries'])} APIs, {len(module_ids)} module ids")
    print(f"  css/{css_name} ({len(css):,} bytes)")
    print(f"  js/{js_name} ({len(js):,} bytes)")
    print("  index.html, tools.html, apis.html, .nojekyll")


if __name__ == "__main__":
    main()
