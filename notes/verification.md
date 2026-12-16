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
