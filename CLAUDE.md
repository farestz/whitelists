# Whitelists

Builds `whitedomains.dat` / `whiteips.dat` (xray) and Shadowrocket rule-sets, published to the `latest` release on every push to `main` and daily. Friends download them by stable URL, so artifact names never change.

- Build: `go run .` (or `docker build --output=. .`). Check: `go run . check <domain|ip>...` (exit 1 on any MISS).
- Generated artifacts are not committed: CI builds its own. Commit only `lists/` and code.
- Adding or removing domains from the parent repo: `scripts/whitelist.sh` (skill `whitelist`).

## Lists

- `lists/domains-custom.txt` is sorted. A bare domain means `domain:` (host + subdomains). Use `full:`/`regex:`/IDN only when explicitly asked.
- `lists/domains-exclude.txt` subtracts from the merged set. A bare domain also removes upstream subdomains. Use it for sites that must go through the VPN even though upstream lists them.
- `lists/ips-exclude.txt` subtracts CIDRs, e.g. for RKN-SNI-blocked sites that must go through the VPN.

## Block tags inside whitedomains.dat

Besides `geosite:direct`, the .dat embeds small Loyalsoldier tags from `geositeBlockTags` (now `category-ip-geo-detect`). This lets Happ block them on-device against the one `Geositeurl`. Happ `BlockSites` in `../routing/whitelists.json` must only reference tags listed here; the parent's `scripts/check.sh` enforces it.

Keep these tags small. `category-ads-all` (~165k domains) was tried and broke Happ: xray runs in an iOS Network Extension capped at ~50 MB, and the matcher exceeded it, so the tunnel would not start even though the file was valid. Ads stay blocked server-side.

`check` decodes only the DIRECT tag, so a blocked ad domain reports `MISS` by design.

## Rule-sets

`whitedomains.list` is the Shadowrocket twin of `geosite:direct`. `category-ru.list` and `youtube.list` are decoded from Loyalsoldier's geosite, not from our list. They stay as a fallback for Shadowrocket profiles even though those now use surge.bojin.co, so do not remove them.
