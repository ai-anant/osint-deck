# Research notes

Date: 2026-12-16. All probes ran from the build container with `Origin: https://ai-anant.github.io`.

## Tool survey

READMEs were fetched from the default branch of each repository (raw.githubusercontent.com, with the GitHub API as fallback for sherlock) and kept for reference while writing `data/tools.json`:

- DataSploit/datasploit (Python, GPL-3.0, 3,344 stars)
- smicallef/spiderfoot (Python, MIT, 25,599 stars; README lists 200+ modules and the integration table)
- Maltego (commercial desktop; project site)
- lanmaster53/recon-ng (Python, GPL-3.0, 6,116 stars)
- laramies/theHarvester (Python, GPL-2.0, 18,661 stars; README table has 69 discovery sources with activity tier and key requirement)
- owasp-amass/amass (Go, 15,644 stars; README source table grouped by API / certificates / DNS / routing / scraping / web archives / WHOIS)
- aboul3la/Sublist3r (Python, GPL-2.0, 11,102 stars)
- projectdiscovery/subfinder (Go, MIT, 15,001 stars)
- projectdiscovery/httpx (Go, MIT, 10,753 stars)
- s0md3v/Photon (Python, GPL-3.0, 13,484 stars)
- sherlock-project/sherlock (Python, MIT, 123,162 stars; 400+ sites)
- soxoj/maigret (Python, MIT, 42,015 stars; 10,000+ sites, default 500)
- megadose/holehe (Python, GPL-3.0, 16,044 stars; 120+ sites via password reset)
- Shodan (commercial platform; InternetDB endpoint is free and key-free)

Names that show up across the source tables and were folded into the API catalogue: crt.sh, Cert Spotter, Censys, SecurityTrails, VirusTotal, Hunter, Shodan, HackerTarget, URLScan, OTX, Common Crawl, Wayback, SubdomainCenter, RapidDNS, Robtex, WhoisXML, DNSDB, BinaryEdge, BuiltWith, FOFA, ZoomEye, LeakIX, IntelX, DeHashed, GreyNoise, AbuseIPDB, Chaos, plus search-engine scraping sources.

## CORS probe

Two batches of `curl -s -D - -o /dev/null -H "Origin: https://ai-anant.github.io"` against candidate endpoints. Recorded per API in `data/apis.json` (`cors`, `cors_evidence`).

Passed (header present):

- Google DoH, Cloudflare DoH
- crt.sh (`?q=%25.<domain>&output=json`), Cert Spotter
- RDAP.org (302 with ACAO), ipinfo, RIPEstat, InternetDB, Shodan API (401 but ACAO present)
- Wayback Availability, GitHub (incl. commit search), Wikipedia, Wikidata, Nominatim
- HN Algolia (echoes origin), HN Firebase, Keybase, npm search, Mastodon (mastodon.social), Bluesky
- Spares: Pwned Passwords range, ipapi (429 but ACAO), ipwho.is, geojs, Shodan DNS (401 but ACAO)

Failed (no ACAO header, or dead):

- URLScan, OTX, HackerTarget, SubdomainCenter, Wayback CDX / sparkline / timemap, Common Crawl (504), CAIDA ASRank
- VirusTotal (401), SecurityTrails (401), Censys (403), Hunter (401), URLhaus (401), HIBP breached account (401), OpenCorporates (401)
- EmailRep (429), Reddit (403 from datacenter IP even with browser UA), webscan.cc (530), BGPView (connection timeout)
- Clearbit (401; product retired), Gravatar JSON path returned an image for the zero hash

Quirks worth remembering:

- crt.sh `?q=...` intermittently answers 502; `?Identity=example.com` worked, `?Identity=%25.example.com` returned an "Unsupported use of '%'" body. The app retries `q=%25.<domain>` once and falls back to Cert Spotter.
- Cert Spotter anonymous responses cap at 100 issuances; that is enough for a pivot.
- npm `/-/user/org.couchdb.user:<name>` now answers 401; `/-/v1/search?text=maintainer:<name>` works.
- Keybase returns `status.code: 0` with `them` for a hit, `205` for not found; the `fields` parameter is rejected by the current API.
- RIPEstat `asn-neighbours` answers 404 for an unknown endpoint name; the working call is `data/asn-neighbours/data.json?resource=AS<number>` with neighbour counts and a list.
- ipinfo returns an ASN embedded in `org` (`AS15169 Google LLC`); the module splits it into an ASN node.

## Browser checks after deploy

Recorded in the final verification pass against the live GitHub Pages URL (see `notes/decisions.md` for the deploy mode).

## Second pass: every source named by the listed tools

Date: 2026-12-16 (evening). The first pass catalogued 69 APIs, mostly the ones that looked browser-usable. That was not every source the listed tools rely on, so the second pass harvested the tools' own source lists and reconciled them row by row.

Harvested inputs (script: `harvest.py` in the research workspace, output `inventory.json`):

| Tool | Input parsed | Rows |
| --- | --- | --- |
| SpiderFoot | README "MODULES / INTEGRATIONS" table (Name, URL, description, type: Free / Tiered / Commercial API / Internal); 234 module files also counted in the repo | 216 |
| theHarvester | README "all 69 discovery sources" table (name, URL, returns, P0/P1/P2, key required/optional/no) | 69 |
| OWASP Amass | README data-source table across APIs, Certificates, DNS, Routing, Scraping, Web Archives, WHOIS | 100 |
| subfinder | `pkg/subscraping/sources/*` provider directories in the dev tree | 53 |
| recon-ng | marketplace repository module tree (109 modules) mapped by filename to their provider | 109 |
| DataSploit | repository module tree across domain/, emails/, ip/, username/ (39 modules) mapped by filename | 39 |
| Sublist3r | README source list (Google, Yahoo, Bing, Baidu, Ask, Netcraft, VirusTotal, ThreatCrowd, DNSDumpster, ReverseDNS) | 10 |
| Maltego | JSON listing embedded in the Transform Hub page, 2026-12-16 (99 apps) | 99 |

Total 695 tool/source rows before synthetic module-only provider rows, 702 rows in `data/sources.json` after adding the five non-API tools (Photon, Sherlock, Maigret, holehe, httpx) and Shodan.

Reconciliation rules:

- Upstream names were matched to existing catalogue entries by alias table, then cross-tool variants were merged onto one canonical source (for example CertSpotter, Certificate Transparency -> crtsh; Farsight DNSDB -> dnsdb; `abuse.ch URLhaus`, `abuse.ch` -> urlhaus; GreyNoise Community/Enterprise -> greynoise; VirusTotal Public/Premium -> virustotal; Active pulls and DNS techniques kept as techniques, not APIs).
- Maltego Hub apps that were only listed there became their own entries with `upstream_kind: maltego_hub`, separate from technical sources.
- recon-ng and DataSploit modules were mapped by filename to a provider (for example `censys_*` -> Censys, `domain_emailhunter` -> Hunter.io, `username_gitlabdetails` -> GitLab, `geocode` -> Google Maps Geocoding), with modules that do not call an external service (reporting, migrations, masscan, nmap, local cracking) left unmapped on purpose.

Result: 370 catalogue entries (69 curated + 301 new), 21 used by shipped modules, 349 not used. 602 of 702 source rows map to a catalogue entry; the remaining 100 are 41 SpiderFoot internal modules, 8 DNS/certificate techniques, 46 recon-ng/DataSploit modules with no named external provider, and the 5 non-API tool summaries.

Newly probed in this pass (CORS header checked with Origin https://ai-anant.github.io):

- GitLab API `GET /api/v4/users?username=<name>`: HTTP 200, `access-control-allow-origin: *` -> integrated into `username-profiles`.
- AnubisDB `GET https://anubisdb.com/anubis/subdomains/<domain>`: HTTP 200, `access-control-allow-origin: *`, JSON array -> integrated into `subdomains-ct`. The older `jldc.me` host answers 301 to `anubisdb.com`.
- Candidate endpoints that gave no response from the build container (timeout/refused, so left unprobed and not integrated): crt.name, ThreatMiner (522), ThreatCrowd, Arquivo.pt, ip.thc.org, subdomain.app, Hudson Rock, Sourcegraph, APIs.guru, Shodan CTL, Mojeek, DuckDuckGo HTML, Ahmia, AdGuard/CleanBrowsing/Cloudflare-security/Quad9 DoH block checks, Netcraft, Spyse, Robtex free API, Hackertarget reverseds, Whoxy, IPInfoDB, ipstack, Twitter API, Telegram page, FullHunt, Quake, Netlas, Validin, PugRecon, HackerTarget hostsearch (already known no CORS).

AnubisDB note for live testing: for `example.com` it returned a very large synthetic-looking subdomain list (0.example.com, 001.example.com ...), so the 250-hostname cap and summary count matter. For ordinary domains the list is smaller.
