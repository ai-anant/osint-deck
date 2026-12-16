# Verification log

Run against the live GitHub Pages site on 2026-12-16 after the final deploy. Verified build: JS bundle `app.c015008108.js`, stylesheet `app.d249ee3af8.css`.

## Static gates

- `python3 tools/build.py`: 14 tools, 69 APIs, 14 module ids; data validation passed.
- `check_site.py dist --base /osint-deck`: 3 pages crawled, 0 broken internal links, 0 orphans, 0 duplicate titles, 0 h1 count errors; heading check ok.
- Served HTML has no unfilled `{{PLACEHOLDER}}` markers.

## Live browser checks (Chromium via browser-use, cache cleared before run)

Index (`https://ai-anant.github.io/osint-deck/`):

- stylesheet and bundle loaded (`app.*.css`, `app.*.js`), body background `rgb(11, 15, 20)`, font `system-ui`; Plausible script present; no horizontal overflow at 1280px and at 390px; print media hides topbar and footer.
- fresh localStorage: one workspace auto-created, 5 domain modules listed for a domain, hint reads "Entity type: Domain (detected)".
- full recon on `example.com`: 65 findings, 15 nodes, 21 edges, 27 s; modules ok with one RDAP HTTP 400 on an IPv6 address (fixed afterwards).
- full recon on `iana.org` after the fix: 138 findings (79 meta, 43 hostname, 9 ip, 6 asn, 1 url), 48 nodes, 58 edges, 27 s, 0 failed modules, 0 page errors; the private `10.47.10.22` finding is no longer chained; no duplicate `hostname:iana.org` node.
- username `torvalds`: 42 findings (GitHub, Keybase, npm, Mastodon profiles found; Hacker News absent; 33 manual links).
- org `Anthropic`: 19 findings (Wikipedia, Wikidata, HN, Nominatim, GitHub).
- ip `8.8.8.8`: 22 findings (RDAP, ipinfo, RIPEstat, InternetDB).
- email `torvalds@linux-foundation.org`: 89 findings in 48 s (MX, SPF, DMARC, GitHub commit search, domain pivot, CT, RDAP, Wayback, IP chain).
- findings view: 128 rows / 128 findings on the iana.org run, filter "asn" -> 17 rows, 54 pivot buttons, pivot to `192.0.43.8` switched to Scanner with type `ip`.
- selected run with only `dns` ticked on `example.org`: one module ran (9 findings), new workspace auto-created for the new target.
- workspaces view: 2 items listed, current card shows target, counts and timestamps.
- settings dialog: opens with two fields, closes cleanly; no uncaught errors (`window.__errs` empty).
- graph view: 48 circles and 58 lines drawn, viewBox set; Fit and Re-layout work; node click fills detail panel with 51 neighbours and a Pivot button; `Graph.exportSvg()` returns a standalone SVG string.

Catalogue pages:

- `tools.html`: 14 tool cards, 14 anchor links all resolve, stats render (14 tools, 300,925 combined stars on 12 repos, 6 licence families, 12 GitHub repos), styles loaded, no overflow at 390px.
- `apis.html`: 69 table rows, sections (19 used, 26 probed and rejected, 24 upstream), anchor links resolve, 26 "yes" and 18 "no" CORS cells, stat labels updated ("passed the CORS probe"), no overflow at 390px.

## Repository state

- `main`: source, catalogues, notes, README, GPL-3.0 licence.
- `gh-pages`: orphan branch with built `dist/` and `.nojekyll`; Pages source is this branch (`build_type: legacy`).
- Repo settings: homepage set to the Pages URL, wiki off, topics set, GPL-3.0 detected from the licence file.
- Collaborator invitation sent to `anantshri` with push permission; invitation pending at the time of writing.

## Second pass verification (exhaustive source reconciliation)

Build: JS bundle `app.31a382b6f8.js`, stylesheet `app.8e98a5cca2.css`. `check_site.py` crawled 4 pages: 0 broken internal links, 0 orphans, 0 duplicate titles, 0 h1 errors.

Data gates: 370 unique API ids and names, no duplicate ids, no collision; 702 source rows across 14 tools; 602 rows mapped to a catalogue entry (353 distinct entries referenced); every `api_id` in `data/sources.json` resolves in `data/apis.json`; every module `apis` id resolves in the catalogue.

Live checks:

- `sources.html`: 702 table rows, 14 tool sections, 14 anchor links all resolve, 602 links into `apis.html#api-*` all resolve, stats read "702 source rows across 14 tools", "602 rows mapped to a catalogue entry", "353 catalogue entries referenced", "370 API catalogue entries in total"; no horizontal overflow at 1280px or 390px.
- `apis.html`: 370 rows, sections 21 used / 26 probed and rejected / 323 upstream (258 technical + 65 Maltego Hub apps), anchors resolve, 370 `id="api-*"` anchors present, no overflow at 1280px or 390px.
- `tools.html`: 14 cards, 14 source-count links pointing at existing `sources.html#tool-*` anchors.
- Nav includes Sources on all pages; mobile check at 390px shows no overflow on index, sources, apis or tools.
- Username `sytses` (after clearing localStorage): 39 findings; GitLab profile `https://gitlab.com/sytses` and "GitLab user: sytses" (Sid Sijbrandij) present, alongside GitHub; summary reads "2 of 6 API-checked services reported a profile (GitHub, GitLab)". 0 page errors.
- Domain `iana.org`: 165 findings, 73 nodes, 49 s, 0 failed modules. Subdomain module reported "37 unique hostname(s) across CT logs and AnubisDB", 33 findings tagged AnubisDB; crt.sh returned a network/CORS error on this run and the module fell back to Cert Spotter plus AnubisDB as designed. 0 page errors.
- Module picker shows the updated description "Hostnames from CT logs via crt.sh and Cert Spotter plus passive DNS from AnubisDB. All key-free and CORS-enabled."
