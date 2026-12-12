# `netscaler-scanner`

Detection-only triage for the `Citrix NetScaler` December `2026` bulletins: `CTX697390` (`ADC` / `Gateway` / `SVM`, `CVE-2026-141110` to `CVE-2026-141121`) and `CTX697402` (`Console` / `Console Agent`, `CVE-2026-141122` and `CVE-2026-141123`), both published `10 Dec 2026`. Six criticals at `CVSS 4.0 9.3` to `9.4`.

## `the flaws`

- `CVE-2026-141110` (`9.4`, `CWE-287`): unauthenticated auth bypass on the `SVM` management `IP` (the `SDX` management `VM`). Patching the `VPX` instances does not close it, the `SVM` upgrades separately.
- `CVE-2026-141111` (`9.3`): memory overflows in `Gateway` / `AAA` virtual-server handling, potential `RCE`. Needs a `vpn` or `authentication` vserver.
- `CVE-2026-141112` (`9.3`): memory overflows in `LB` / `CS` / `ADNS` / `LSN` `SIP`/`RTSP` `ALG` handling, potential `RCE`.
- `CVE-2026-141113` (`9.3`): out-of-bounds write across feature datapaths (`LSN`/`CGNAT`, `NAT64`, tunnels, `DHCP` client, `LLDP`, `SASP`/`WLM`, `HA`, cluster netprofile), potential `RCE`. An `HA` pair alone meets the precondition.
- `CVE-2026-141122` (`9.4`): memory overflows in `Console` and `Console Agent`, potential `RCE`, adjacent network, no login.
- `CVE-2026-141123` (`9.4`): injection in `Console` / `Agent`, low-privileged user to `root`.
- Eight more at `7.7` to `8.8`: dynamic routing, `SSL`/`DTLS`, `GSLB`, `HTTP` smuggling, advanced policy / `WASM`, `AppFW`, core `IPv6`/`ICMP`/`L3` (`CVE-2026-141120`, no feature needed, every deployment), and management-plane privilege escalation.

`Citrix` said on `10 Dec 2026` it was not aware of unmitigated exploits for these, and none were in `CISA KEV` as of writing. No workaround in either bulletin, the fix is the upgrade. NetScaler gateways are historically exploited fast after disclosure, so the window is the point.

Same day, separate problem: `GTIG`/`Mandiant` published `PLUME CASTLE` and the `FLASHHILL` NetScaler bootkit, which survives firmware upgrades and `clear ns config full`, plus rogue `ns.conf` policies keyed on `Sec-Fetch-VpnAuth` / `Sec-Fetch-Vpnmfa` headers that skip login and `MFA`. Patching does not remove it. This scanner flags those headers in a config you feed it; `Citrix` IoC scanner `v7` (`10 Dec 2026`) is the authoritative check, and a hit means rebuild, not clean.

## `what it does`

Grades the signal that decides the verdict: the exact release-build, per product and variant, against the fixed-build table. Optionally reads `ns.conf` and checks `Citrix`'s own per-`CVE` precondition patterns, so a vulnerable build tells you which of the `14` actually apply to your config. No payloads, no login attempts.

- `--version` grades one build string, including raw `show ns version` output (`NetScaler NS14.1: Build 73.57.nc`).
- `--ns-conf` adds per-`CVE` exposure (`EXPOSED` / `NOT-EXPOSED` / `POSSIBLE`) and the `FLASHHILL` header hunt.
- `--url` fingerprints a live appliance with plain `GET`s of `/` and `/vpn/index.html`. The build is not disclosed unauthenticated, so this proves presence only and grades `UNKNOWN`.
- `--inventory-json` grades a fleet (`ADC`, `SVM` and `Console` as separate rows, because they patch separately).
- `--list` prints the fix table and all `14` CVEs. `--json` for machine output. Exit `1` vulnerable or compromise indicator, `2` unknown, `0` patched.

## `the traps`

- November's fixed builds are already stale: `14.1-73.57` and `13.1-64.39` fixed the November batch and are vulnerable to this one. December needs `14.1-73.64` / `13.1-64.43`.
- `Console` patches higher than `ADC`: `14.1-73.64` is fixed for `ADC` and still vulnerable for `Console`, which needs `14.1-74.36`.
- `13.1 FIPS`/`NDcPP` has its own floor, `13.1-37.296`. Graded as standard `13.1` it looks hopelessly old; graded as `FIPS` it is the fix. The variant decides, so pass `--variant fips` or `ndcpp`.
- Bare `14.1` proves nothing. The same release string is both vulnerable and fixed; only the build decides. The scanner grades it `UNKNOWN` and refuses to guess.
- `13.0` and earlier are end-of-life with no fix on the line. They grade `VULNERABLE`, migrate.
- `SVM` is a separate upgrade from the instances it manages, and `Console Agent` is named in both Console flaws even though the fixed-version line names `Console` only. Grade all three.
- A clean `ns.conf` does not clear `CVE-2026-141120` (no feature required) and does not prove management access is restricted for `CVE-2026-141121`, so that one grades `POSSIBLE`, never `NOT-EXPOSED`, on config silence.
- A patched build with a `Sec-Fetch-VpnAuth` policy is not clean. That grades `COMPROMISE-INDICATOR` regardless of version.

## `usage`

```bash
# grade one appliance (paste show ns version output as-is)
python3 netscaler_scanner.py --version "NetScaler NS14.1: Build 73.57.nc"

# with config preconditions + FLASHHILL header hunt
python3 netscaler_scanner.py --version 14.1-73.57 --ns-conf /path/to/ns.conf

# Console and FIPS variants
python3 netscaler_scanner.py --version 14.1-73.64 --product console
python3 netscaler_scanner.py --version 13.1-37.296 --variant fips

# fingerprint a live appliance (plain GETs, build stays unknown)
python3 netscaler_scanner.py --url https://192.0.2.10

# fleet
python3 netscaler_scanner.py --inventory-json fleet.example.json --json

# fix table
python3 netscaler_scanner.py --list
```

## `caveats`

- Precondition patterns follow the `Citrix CTX697390` text. One secondary advisory (`CERT-EU 2026-027`) swaps the `CVE-2026-141111`/`141112`/`141113` preconditions in its summary; the scanner follows `Citrix`, the primary source.
- `CVE-2026-141114` also depends on `/nsconfig/ZebOS.conf` auth settings, which this tool does not read; it flags dynamic routing being enabled and leaves the auth detail to you.
- `Console` releases other than `14.1` and `ADC` releases newer than `14.1` are not in the bulletins and grade `UNKNOWN`, not safe.
- The `FLASHHILL` header hunt is a config grep, not a bootkit detector. It cannot see `/flash/boot/loader`. Run `Citrix` IoC scanner `v7`.
- Scores are `CVSS 4.0` as published by `Citrix`; the scanner grades the patch, not the score.

## `tests`

```bash
python3 -m unittest discover -s tests -v
```

`24` tests: the full fix table per product and variant (including the November-build trap, the Console-higher-than-ADC trap, and the `FIPS`/`NDcPP` floor), `show ns version` parsing, bare-release and end-of-life handling, per-`CVE` config preconditions, the `FLASHHILL` header hunt, a mock-server `--url` fingerprint, inventory mode and exit codes.

## `thanks to`

- `Citrix` / `Cloud Software Group` product security for both bulletins and the per-`CVE` precondition patterns.
- `GTIG` and `Mandiant` for the `PLUME CASTLE` / `FLASHHILL` report and the rogue-policy indicators.
- `CERT-EU` and `MS-ISAC` for the parallel advisories used to cross-check the fixed builds.

## `disclaimer`

Detection only, for defensive use. This tool grades versions, reads configs you give it and fingerprints exposure with plain `GET`s. It never sends payloads, never attempts a login and never writes to the target. Do not point it at systems you do not own or have permission to test. Educational and authorised defensive use only.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
