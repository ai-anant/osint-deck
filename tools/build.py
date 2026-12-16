#!/usr/bin/env python3
"""Build the static OSINT Deck site into dist/.

- Concatenates src/js/*.js with the JSON data embedded as window.OSINT_DATA
- Content-hashes the CSS and JS bundles
- Renders tools.html, apis.html and sources.html from data/*.json
- Fails on broken data references or unfilled template placeholders
"""
import hashlib
import html
import json
import re
import shutil
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
DATA = ROOT / "data"
DIST = ROOT / "dist"
BUILD = time.strftime("%Y-%m-%d")

AUTH_LABEL = {"none": "none", "key": "key", "optional": "optional", "unknown": "not stated", "oauth": "oauth"}


def esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def sha(text, n=10):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


def module_ids_from_source():
    js = (SRC / "js" / "20-modules.js").read_text(encoding="utf-8")
    return set(re.findall(r"^\s*id:\s*'([a-z0-9-]+)'", js, flags=re.M))


def validate(tools, apis, module_ids, sources):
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
            if aid and aid not in api_ids:
                errors.append(f"module references uncatalogued api id: {aid}")
    # source matrix integrity
    tool_ids = {t["id"] for t in tools["entries"]}
    for t in sources.get("tools", []):
        if t["id"] not in tool_ids:
            errors.append(f"sources.json: unknown tool id {t['id']}")
    for r in sources.get("rows", []):
        aid = r.get("api_id")
        if aid and aid not in api_ids:
            errors.append(f"sources.json: {r['tool']}/{r['source']} references unknown api {aid}")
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


def render_tools(tools, sources):
    source_counts = {t["id"]: t.get("source_rows", 0) for t in sources.get("tools", [])}
    cards, anchors = [], []
    for t in tools["entries"]:
        star = f"★ {t['stars']:,}" if t.get("stars") else "no repo"
        if str(t.get("repo", "")).startswith("https://github.com/"):
            slug = t["repo"].rstrip("/").split("/")[-1]
            link = f' · <a href="{esc(t["repo"])}" rel="noopener noreferrer">{esc(slug)} on GitHub</a>'
        else:
            link = f' · <a href="{esc(t["repo"])}" rel="noopener noreferrer">project site</a>'
        n_src = source_counts.get(t["id"], 0)
        if n_src:
            link += f' · <a href="sources.html#tool-{esc(t["id"])}">{n_src} source row(s)</a>'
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
        (sum(len(t.get("data_sources", [])) for t in tools["entries"]), "documented source areas"),
    ])
    return stats, "".join(anchors), "".join(cards)


def render_apis(apis):
    entries = apis["entries"]
    used = [a for a in entries if a["status"] in ("used", "used-key")]
    probed_unused = [a for a in entries if a["status"] == "not-used" and a.get("source") == "probed"]
    upstream = [a for a in entries if a["status"] == "not-used" and a.get("source") == "upstream"]
    upstream_hub = [a for a in upstream if a.get("upstream_kind") == "maltego_hub"]
    upstream_src = [a for a in upstream if a.get("upstream_kind") != "maltego_hub"]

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
            if a.get("cors_evidence") and a["status"] != "not-used":
                notes.append(f"<b>CORS probe:</b> {esc(a['cors_evidence'])}")
            elif a.get("cors_evidence") and a.get("source") == "probed":
                notes.append(f"<b>CORS probe:</b> {esc(a['cors_evidence'])}")
            if a.get("listed_by"):
                notes.append("<b>Listed by:</b> " + esc(", ".join(a["listed_by"])))
            if a.get("notes"):
                notes.append(esc(a["notes"]))
            if a.get("free_tier"):
                notes.append(f"<b>Access:</b> {esc(a['free_tier'])}")
            auth = AUTH_LABEL.get(a.get("auth", "none"), a.get("auth", "none"))
            cells = [
                f"<td><b id=\"api-{esc(a['id'])}\">{esc(a['name'])}</b><div class=\"tiny mono\">{esc(a.get('provider', ''))}</div><div class=\"tiny mono\">{esc(a.get('endpoint', ''))}</div></td>",
                f"<td>{esc(a.get('category', ''))}</td>",
                f"<td>{esc(auth)}</td>",
                f"<td>{cors_html}</td>",
                f"<td class=\"{status_cls}\">{status_txt}</td>",
            ]
            if show_modules:
                cells.append(f"<td>{mods}</td>")
            cells.append('<td class="notes">' + "<br>".join(notes) + "</td>")
            rows.append("<tr>" + "".join(cells) + "</tr>")
        return '<div class="tablewrap"><table class="api-table"><thead>' + head + "</thead><tbody>" + "".join(rows) + "</tbody></table></div>"

    stats = stat_tiles([
        (len(entries), "APIs catalogued"),
        (len(used), "used by shipped modules"),
        (sum(1 for a in entries if a.get("cors") is True), "passed the CORS probe"),
        (len(probed_unused), "probed and rejected"),
        (len(upstream), "upstream sources and Hub apps"),
    ])
    counts = {
        "used": len(used), "probed_unused": len(probed_unused), "upstream": len(upstream),
        "upstream_src": len(upstream_src), "upstream_hub": len(upstream_hub),
    }
    return stats, table(used, True), table(probed_unused, False), table(upstream_src, False), table(upstream_hub, False), counts


def render_sources(sources, apis):
    rows = sources.get("rows", [])
    tools = sources.get("tools", [])
    apis_by_id = {a["id"]: a for a in apis["entries"]}
    anchors, sections = [], []
    for t in tools:
        tro = [r for r in rows if r["tool"] == t["id"]]
        anchors.append(f'<a href="#tool-{esc(t["id"])}">{esc(t["name"])} ({len(tro)})</a>')
        body = []
        for r in tro:
            src_cell = f'<b>{esc(r["source"])}</b>'
            if r.get("url"):
                u = r["url"]
                src_cell += f'<div class="tiny mono"><a href="{esc(u)}" rel="noopener noreferrer">{esc(u if len(u) <= 70 else u[:67] + "…")}</a></div>'
            kind = esc(r.get("kind") or "—")
            auth_bits = []
            if r.get("auth"):
                auth_bits.append(AUTH_LABEL.get(r["auth"], r["auth"]))
            if r.get("key") and r["key"] != "unknown":
                auth_bits.append(r["key"] + " key")
            if r.get("provider"):
                auth_bits.append("provider: " + r["provider"])
            auth_cell = esc(", ".join(auth_bits)) if auth_bits else "—"
            type_bits = []
            if r.get("activity"):
                type_bits.append(r["activity"])
            tn = r.get("type_note")
            if tn and str(tn).lower() != (r.get("kind") or "").lower():
                type_bits.append(str(tn))
            type_cell = esc(", ".join(type_bits)) if type_bits else "—"
            if r.get("api_id") and r["api_id"] in apis_by_id:
                a = apis_by_id[r["api_id"]]
                st = ""
                if a["status"] == "used":
                    st = ' <span class="badge">used</span>'
                elif a["status"] == "used-key":
                    st = ' <span class="badge key">used (key)</span>'
                cat_cell = f'<a href="apis.html#api-{esc(a["id"])}">{esc(a["name"])}</a>{st}'
            else:
                cat_cell = "—"
            notes = esc(r.get("description") or "")
            body.append(
                "<tr>" +
                f"<td>{src_cell}</td><td>{kind}</td><td>{auth_cell}</td><td>{type_cell}</td><td>{cat_cell}</td><td class=\"notes\">{notes}</td></tr>"
            )
        head = "<tr><th>Source</th><th>Kind</th><th>Auth / key / provider</th><th>Activity / type</th><th>Catalogue entry</th><th>Notes</th></tr>"
        sections.append(
            f'<section class="api-section" id="tool-{esc(t["id"])}">' +
            f'<h2>{esc(t["name"])} <span class="small">· {len(tro)} source row(s) · <a href="{esc(t["url"])}" rel="noopener noreferrer">source list</a></span></h2>' +
            '<div class="tablewrap"><table class="api-table"><thead>' + head + "</thead><tbody>" + "".join(body) + "</tbody></table></div></section>"
        )
    mapped = sum(1 for r in rows if r.get("api_id"))
    unique_mapped = len({r["api_id"] for r in rows if r.get("api_id")})
    stats = stat_tiles([
        (len(rows), f"source rows across {len(tools)} tools"),
        (mapped, "rows mapped to a catalogue entry"),
        (unique_mapped, "catalogue entries referenced"),
        (len(apis["entries"]), "API catalogue entries in total"),
    ])
    return stats, "".join(anchors), "".join(sections)


def render_catalogues(cat):
    cats = cat.get("catalogues", [])
    dirs = cat.get("directories", [])
    head = "<tr><th>Catalogue / list</th><th>Kind</th><th>Rows parsed</th><th>Entries added</th><th>What was taken from it</th></tr>"
    rows = []
    for c in cats:
        rows_disp = f"{c['rows']:,}" if c.get("rows") else "-"
        rows.append(
            "<tr>" +
            '<td><b><a href="' + esc(c["url"]) + '" rel="noopener noreferrer">' + esc(c["name"]) + "</a></b></td>" +
            "<td>" + esc(c["kind"]) + "</td><td>" + esc(rows_disp) + "</td>" +
            "<td>" + esc(c["entries_added"]) + '</td><td class="notes">' + esc(c["what"]) + "</td></tr>"
        )
    table = '<div class="tablewrap"><table class="api-table"><thead>' + head + "</thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    direct = "".join(f'<a href="{esc(d["url"])}" rel="noopener noreferrer">{esc(d["name"])}</a>' for d in dirs)
    return table, f'<nav class="anchor-nav" aria-label="API directories">{direct}</nav>'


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
    sources = json.loads((DATA / "sources.json").read_text(encoding="utf-8"))
    catalogues = json.loads((DATA / "catalogues.json").read_text(encoding="utf-8"))
    module_ids = module_ids_from_source()
    validate(tools, apis, module_ids, sources)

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

    tool_stats, tool_anchors, tool_cards = render_tools(tools, sources)
    api_stats, api_used, api_probed, api_upstream_src, api_upstream_hub, counts = render_apis(apis)
    src_stats, src_anchors, src_sections = render_sources(sources, apis)
    cat_table, dir_links = render_catalogues(catalogues)

    index = fill((SRC / "index.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "JS": f"js/{js_name}", "BUILD": BUILD,
    })
    tools_page = fill((SRC / "tools.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "BUILD": BUILD, "TOOL_STATS": tool_stats,
        "TOOL_ANCHORS": tool_anchors, "TOOL_CARDS": tool_cards,
    })
    apis_page = fill((SRC / "apis.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "BUILD": BUILD, "API_STATS": api_stats,
        "API_USED": api_used, "API_PROBED": api_probed,
        "API_UPSTREAM_SOURCE": api_upstream_src, "API_UPSTREAM_MALTEGO": api_upstream_hub,
        "CATALOGUE_TABLE": cat_table, "DIRECTORY_LINKS": dir_links,
        "USED_COUNT": str(counts["used"]), "PROBED_UNUSED_COUNT": str(counts["probed_unused"]),
        "UPSTREAM_COUNT": str(counts["upstream"]), "UPSTREAM_SOURCE_COUNT": str(counts["upstream_src"]),
        "UPSTREAM_MALTEGO_COUNT": str(counts["upstream_hub"]),
    })
    sources_page = fill((SRC / "sources.html").read_text(encoding="utf-8"), {
        "CSS": f"css/{css_name}", "BUILD": BUILD, "SRC_STATS": src_stats,
        "SRC_ANCHORS": src_anchors, "SRC_SECTIONS": src_sections,
    })

    (DIST / "index.html").write_text(index, encoding="utf-8")
    (DIST / "tools.html").write_text(tools_page, encoding="utf-8")
    (DIST / "apis.html").write_text(apis_page, encoding="utf-8")
    (DIST / "sources.html").write_text(sources_page, encoding="utf-8")
    (DIST / ".nojekyll").write_text("", encoding="utf-8")

    print(f"built dist/: {len(tools['entries'])} tools, {len(apis['entries'])} APIs, {len(sources['rows'])} source rows, {len(catalogues.get('catalogues', []))} catalogues, {len(module_ids)} module ids")
    print(f"  css/{css_name} ({len(css):,} bytes)")
    print(f"  js/{js_name} ({len(js):,} bytes)")
    print("  index.html, tools.html, apis.html, sources.html, .nojekyll")


if __name__ == "__main__":
    main()
