# Vulnerability Triage Report — Run `2026-12-11T15-41-31Z`

## Executive Summary
- **Scope Reviewed:** First 40 Trivy vulnerability records (`gcc-14-base`, `libc6`, `libgcc-s1`, `libgomp1`, `libssl3t64`).
- **Severity Breakdown (in this slice):** 1 `HIGH`, 14 `MEDIUM`, 12 `LOW`, and 3 `UNKNOWN` (across duplicate and distinct package entries).
- **Primary Action Item:** Upgrading `libc6` from `2.41-12+deb13u5` to `2.41-12+deb13u6` resolves the sole `HIGH` finding (`CVE-2026-136270`) plus multiple `MEDIUM` and `LOW` `libc6` advisories with listed fix versions.

## Prioritized Remediation (Actionable `FixedVersion` Present)
| Package | Installed Version | Fixed Version | Severity | CVE ID | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `HIGH` | `CVE-2026-136270` | Privilege escalation in `AT_SECURE` programs via `OUTPUT_CHARSET` |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `MEDIUM` | `CVE-2026-84243` | Arbitrary code execution via directory traversal in `LANGUAGE` |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `MEDIUM` | `CVE-2026-115819` | Memory corruption via out-of-bounds write in wide `scanf` |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `MEDIUM` | `CVE-2026-121757` | DoS via out-of-bounds read in CP949 character conversion |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `MEDIUM` | `CVE-2026-121758` | DoS via out-of-bounds read in ISO-2022-CN-EXT decoder |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `MEDIUM` | `CVE-2026-124024` | UCS-4 to IBM1390/IBM1399 conversion issue |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `LOW` | `CVE-2026-100290` | DoS via memory allocation failure in regex processing |
| `libc6` | `2.41-12+deb13u5` | `2.41-12+deb13u6` | `LOW` | `CVE-2026-126765` | DoS via double free in `glob` functions |

## Unpatched / Monitoring Items (`FixedVersion: null`)
- **GCC / `libstdc++` runtime packages (`gcc-14-base`, `libgcc-s1`, `libgomp1` at `14.2.0-19`):** Repeated CVEs (`CVE-2026-102010`, `CVE-2026-114690`, `CVE-2026-114691`, `CVE-2026-115455`, `CVE-2026-125709`, `CVE-2026-95619`, `CVE-2026-115456`) show `FixedVersion: null` in this scan snapshot. Deduplicate across packages and monitor upstream advisories.
- **OpenSSL (`libssl3t64` at `3.5.10-1~deb13u1`):** `CVE-2026-95690` (`MEDIUM`, DTLS handshake DoS) lists `FixedVersion: null` here; assess whether DTLS endpoints are exposed.
- **`UNKNOWN` severity `libc6` entries:** `CVE-2026-145112`, `CVE-2026-146837`, and `CVE-2026-146838` have `FixedVersion: null` and `UNKNOWN` severity in this output and require manual advisory verification.
