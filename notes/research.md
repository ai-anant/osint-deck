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
