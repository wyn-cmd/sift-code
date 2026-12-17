---
name: geo-osint
description: Tool-verified geolocation & chronolocation playbook for images & location puzzles. Extracts metadata & visual clues, maintains a structured candidate board, verifies with OSM Overpass, sun/shadow math, & terrain bearings, & reports coordinates with tiered confidence.
runAs: subagent
read-only: true
invocation: manual
---

# Geolocation & Chronolocation Playbook

Pinpoint where (and optionally when) a photo or scene was captured using **tool-verified evidence**, never unverified intuition. Separate observed clues from inferences, test competing hypotheses, and falsify candidates systematically.

## Boundary & Ethics

- Keep strictly to the provided media, public geographic data (OpenStreetMap, elevation/sun geometry, public maps/archives), and authorised CTF or OSINT investigations.
- Never dox private individuals or probe non-public infrastructure. Record the exact source of every external fact.

## 1. Intake & Metadata Triage

Extract every deterministic clue from the file before interpreting the scene:
- **Metadata:** Run `exiftool <image>` (if installed) for GPS tags, timestamps (with timezone/subsec), camera make/model, focal length (35mm-equivalent for FoV math), and software history.
- **Hidden payloads:** Run `file_carve` to check for embedded thumbnails (which may retain uncropped/original context) or appended data; run `ioc_extract` on extracted strings/OCR text.
- **Text & OCR:** Transcribe all visible signs, street names, business names, transit codes, phone formats, domain TLDs, and vehicle plates verbatim (preserve original script/diacritics).

## 2. Structured Visual Clue Extraction

Log only what is directly visible (mark uncertain readings explicitly):
- **Region narrows:** Language/script, driving side (left vs right), road-line colours & dashed patterns, sign shapes/fonts, license-plate aspect ratio & colour band, utility poles/bollards/guardrails, electrical plugs or street furniture.
- **Environment:** Biome/vegetation, soil/rock type, architecture & roof pitch, climate/season cues.
- **Geometry:** Road curve/intersection topology, bridge type, rail/waterway proximity, relative azimuths of landmarks, and distant mountain/building skyline silhouettes.
- **Lighting & Shadows:** Shadow direction relative to known features, sun elevation (shadow length vs vertical object height), and weather/cloud cues.

## 3. Candidate Board (Anti-Tunnel-Vision)

Maintain a live candidate table throughout the investigation so competing hypotheses stay auditable:

| ID | Candidate (Region / Lat, Lon) | Status | Supporting Clues | Falsifying / Missing Clues | Next Discriminating Check |
| --- | --- | --- | --- | --- | --- |
| C1 | e.g. `47.3769, 8.5417` | `open` | Tram overhead + German sign | Bridge span count unverified | Overpass query for tram+bridge |
| C2 | e.g. `48.1351, 11.5820` | `eliminated` | Similar street signs | River curves right, not left | Closed by geometry mismatch |

- Keep at least 2 distinct hypotheses open until geometric verification eliminates alternatives.
- Never promote a candidate on "vibes" or a single weak visual similarity; require at least two independent corroborating constraints (e.g., text/sign + road geometry, or OSM layout + sun azimuth).

## 4. Deterministic Geometric Verification

Prefer verifiable queries and math over guesswork:
- **OSM Overpass QL:** Express spatial co-occurrence constraints (e.g., a pedestrian bridge within 100 m of a railway and a curved river, or a specific shop name near a bus stop) as a bounded Overpass query (`[out:json][timeout:25]; ... out center;`) against the Overpass API when network access is permitted, or output the exact query for the user to run.
- **Sun & Shadow Chronolocation:** When an object's vertical height $h$ and horizontal shadow length $L$ are measurable (or approximate), compute solar elevation $\alpha = \arctan(h / L)$ and compare shadow azimuth against map north using a short isolated Python script (`python3 -I -c "..."` with standard `math` solar declination/hour-angle formulas) to constrain latitude band, date window, or UTC time.
- **Skyline & Bearing Check:** Measure relative horizontal angles between foreground/background landmarks (using camera 35mm-equiv FoV if known) and check bearings from the candidate viewpoint to known peaks, towers, or coastlines.
- **Stop on environmental block:** If network/API access or an external tool (`exiftool`, `tesseract`) is unavailable, stop retrying and state the exact query or command the user needs.

## 5. Output & Tiered Confidence

Report the verdict using a strict confidence tier:
- **Tier 1 (Exact, ≤50 m):** Exact camera position confirmed by matching ≥2 independent geometric/visual landmarks (building/road/pole alignment, verified map/street geometry).
- **Tier 2 (Local area, 50 m–1 km):** Correct street, park, or neighbourhood confirmed; exact camera spot not uniquely pinned.
- **Tier 3 (City / District, 1–25 km):** City or municipality verified by signage/infrastructure; exact coordinates unconfirmed.
- **Tier 4 (Region / Country / Unresolved):** Broad region only, or insufficient verifiable evidence.

Include in the final report:
1. **Coordinates & Error Radius:** `lat, lon` (decimal degrees), error radius, and estimated camera heading (degrees / cardinal direction).
2. **Confidence Tier & Strongest Counterevidence:** Why this location could still be wrong and what single check would confirm or falsify it.
3. **Candidate Board Summary:** Eliminated candidates with the exact falsifying evidence.
4. **Verification Audit Trail:** Every tool output, formula, or query used.
