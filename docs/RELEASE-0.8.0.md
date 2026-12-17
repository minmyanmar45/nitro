# Nitro 0.8.0

## Changes

- Shared asynchronous overview snapshots with explicit pending/stale/error state. A slow native-rule collector does not hold the overview HTTP request open.
- Three-second visible-page polling; obsolete GET requests are cancelled on navigation. Short memory caches are invalidated by mutations. Static assets support gzip and ETag revalidation; authenticated responses remain no-store.
- Live activity chart, severity distribution, attack frequency bars with a color index, defense-layer counts, source countries, collection health and recent evidence. Historical action logs remain distinct from active IP rules. Web access logs load only when expanded.
- New original SVG mark, distinct navigation glyphs, dark sidebar, restrained color palette, aligned controls and responsive card grids. Login brand remains on one line; sign-out stays below Settings. The brand status dot shows response mode.
- NitroBan bounded work cycles and ingestion wakeups; observation-only CRS requires repetition. ACK/FIN probe rules exclude established flows. No automatic bans from spoofable ACK observations.
- Managed CRS early-blocking policy; evidence explains inline drops separately from firewall bans and the limits of encrypted network inspection.
- Versioned HTTPS source bootstrap with optional digest pin, OS/dependency discovery, protected generated first-login credentials, preserved existing state, application backup and core rollback.

## Validation record

The local Python suite, JavaScript syntax and shell syntax checks cover the changed behavior and existing regression suite. Browser checks cover overview/chart/evidence, navigation, login and responsive widths from 320 to 1440 pixels. Installer dry-run fixtures cover 17 supported/rejected OS-release cases. These fixtures validate branching and plans, not package availability or a booted VM for every OS.

Suricata 7.0.3 loaded the complete native observation rules with `-T`. Offline PCAP runs produced zero ACK-probe alerts for established ACK traffic and an ACK-probe alert for repeated unestablished probes. These packets were not sent to a production network.

The release deployment record should be read alongside service health and native rule results. A successful console page load alone does not prove every integration is enforcing. No guarantee of error-free deployment on all distributions, complete attack coverage or immunity to DDoS is made.

## 0.8.1 verification follow-up

- Treat a client closing an HTTPS read during navigation as a normal disconnect, without attempting another error response on the closed TLS socket.
- Keep the desktop account footer visible while the navigation list scrolls independently.
- Pin CI OS images; Python 3.9 uses Ubuntu 22.04 because setup-python had no matching runtime on the initial runner image. Python 3.12 and 3.14 checks passed on the first release.
- 481 local regression tests passed. Live browser checks had no JavaScript errors and no horizontal overflow at 320, 390, 768 and 1024 pixels. An SSH-relayed sample measured overview snapshot requests at 483–2007 ms (6.5 KB decoded), control at 193–247 ms and agent status at 291–538 ms. Cached overview navigation painted in 22 ms. These are samples on one production host, not universal performance guarantees.
- Upgrade verification preserved accounts and policy. nginx configuration validation and Suricata hot reload succeeded; the public site's normal request still returned HTTP 200. Package and configuration backups were retained.
