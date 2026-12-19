# Nitro Defense In Depth

Nitro combines a Python security console, native timed IP bans, web application firewall policy and Suricata network inspection. It collects evidence, explains what was observed, and can apply administrator-controlled responses through UFW, iptables or firewalld. The interface is English and works on desktop, tablet and phone screens.

## One-click install

Supported hosts: Ubuntu 22.04+, Debian 12+, RHEL/Rocky/AlmaLinux 8+, CentOS Stream 9+, Fedora and Amazon Linux 2023. The host must be booted with systemd. Start with `curl`; the root bootstrap installs missing download tools when `--yes` is supplied:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/minmyanmar45/nitro/main/nitro-install.sh | sudo bash -s -- --yes
```

The script downloads the source over verified HTTPS. It auto-detects the OS, version, package manager and existing firewall/web server/sensor. It then installs the needed packages (Python, PyYAML, audit, routing, firewall tools), backs up an existing installation, and verifies the login page and API after starting Nitro. Missing optional packages are skipped without stopping the install. It does not automatically enable another firewall or overwrite existing users, policy, TLS drop-ins or sensor mode.

Preview the plan without changes by replacing `--yes` with `--dry-run` (sudo is unnecessary for a preview). The standalone bootstrap pins **v0.8.6** by default. Set `NITRO_VERSION=main` to explicitly follow the development branch, or select another release tag/full commit.

Check existing dependencies without changes using `bash nitro-install.sh --yes --dependencies-only --no-packages --no-firewall`. Container CI installs dependencies on the supported distro families; it does not replace booted-host service/firewall testing.

New installations listen on **127.0.0.1:9090**, with response dry run enabled. Connect through an SSH forward, or use an HTTPS reverse proxy:

```bash
ssh -L 9090:127.0.0.1:9090 root@YOUR_SERVER
# Open http://127.0.0.1:9090 on your own computer.
sudo cat /var/lib/nitro/bootstrap-credentials.txt
```

The generated first-install password is unique, saved in a root-only file and must be changed at first sign-in. Existing accounts keep their passwords. Read [installation and recovery](docs/INSTALL.md) for remote TLS, sensor modes, prerequisites, distro support, upgrade and rollback.

## What each part does

| Part | Purpose | Enforcement |
| --- | --- | --- |
| Overview | Live activity chart, severity distribution, attack volumes, source countries and collection health | Historical action logs and verified active IP rules are shown separately |
| NitroBan | Native login/web abuse jails with time windows, repetition checks and allowlist guards | Timed bans through the selected native firewall; default 90 days, configurable |
| NitroWAF | Nitro policy and extra application rules combined with OWASP CRS | Requires the upstream ModSecurity engine and nginx/Apache connector; deny matching requests at the web server |
| Nitro IPS | Suricata signatures, flow inspection and application indicators | Passive observation or explicitly enabled inline NFQUEUE drop rules |
| Live defense / Attacks | Searchable, paginated evidence and action results | Evidence distinguishes observations, recorded drops, successful bans and failed responses |
| Custom / Allowlist / Firewall | Manual IP control, permanent trusted addresses and native firewall management | Authenticated admin actions with validation; network edits have a confirmation/rollback workflow |
| Cloudflare | Import available zone security telemetry and manage configured edge controls | Requires your zone/token permissions; sampling and API availability can limit evidence |
| User activity | Audit login/logout and executable events with time filters | Requires Linux audit facilities; no claim that local root can never erase local evidence |
| AI adviser | Optional explanation through a configured model endpoint | The model is not the firewall; deterministic guards and policy control enforcement |

NitroWAF is **not an independent replacement for the ModSecurity runtime**. Nitro IPS uses Suricata. An inline request drop is not the same as a 90-day IP ban. Normal ACK packets and spoofable scan indicators alone do not authorize automatic bans. HTTPS payload inspection belongs at a terminating proxy/WAF; a network sensor cannot read encrypted payloads by itself. Volumetric DDoS larger than your uplink needs upstream/edge mitigation.

## Recommended first run

1. Add management addresses and trusted proxies to **Allowlist**. Verify real-client-IP handling before enabling bans behind a reverse proxy.
2. Check **Host**, **Control** and **Overview → Collection health** for available integrations and fresh logs.
3. Configure the intended nginx/Apache site for NitroWAF. Existing installations preserve site-specific exclusions.
4. Review evidence in dry run, then choose **Settings → Auto** and turn dry run off when the policy is appropriate.
5. Confirm both the action result and the native rule. Review false positives before increasing sensitivity.

The default timed ban is **129600 minutes (90 days)**. Administrators can change it. Global dry run, response mode, permanent allowlist and native firewall results govern automatic action; changing a label does not establish that protection is active.

## QUIC / HTTP/3

**Settings → QUIC / HTTP/3** contains independent origin and Cloudflare controls. The origin control changes nginx HTTP/3 negotiation through a validated managed include and graceful reload. It does not create UDP/443 packet-drop rules. On requires a compatible HTTP/3 module and preconfigured TLS/QUIC listeners; unsupported builds accurately report HTTP/3 unavailable/off. Site-owned HTTP/3 overrides and Alt-Svc advertisements require explicit review rather than automatic rewriting. The control does not upgrade nginx, install a new connector or select a virtual host for you.

The Cloudflare control reads and edits the connected zone's real `http3` setting, then reads it back to verify the result. It requires Zone Settings Read/Edit token permissions and enabled edge control. This affects visitor-to-Cloudflare connections for the proxied zone; it does not control direct origin connections. A change in one control does not change the other. Dry run previews both operations. Existing HTTP/3 connections may drain rather than close immediately.

The older UDP/443 blanket-block API is retired (HTTP 410 for authenticated writes). Applying an origin protocol setting removes only Nitro's exact legacy UDP/443 rule after the protocol configuration is verified. Independent firewall policies are preserved. Legacy rules are not silently removed until the protocol migration succeeds.

## Development

```bash
python3 -m pip install 'PyYAML>=6.0,<7'
python3 -m unittest discover -s tests
node --check nitro/webui/static/app.js
bash -n nitro-install.sh deploy/install-console.sh
python3 -m nitro web --host 127.0.0.1 --port 9090 --demo
```

Use an isolated development database and host for testing. Demo events are synthetic. The production server uses `/var/lib/nitro/nitro.db`; credentials and runtime databases must not be committed.

The frontend is HTML/CSS/SVG and plain JavaScript, with no Node.js runtime needed on the server. SQLite stores events, accounts and policy. Shared dashboard snapshots, compressed static responses, short client caches and cancelled obsolete reads reduce navigation work. Live charts poll every three seconds while visible and display collection freshness.

See [0.8.0 changes and validation](docs/RELEASE-0.8.0.md), [upstream research](docs/RESEARCH-0.8.0.md), and [installation](docs/INSTALL.md). The older architecture document is a design proposal, not a shipped-feature checklist. Legacy host-agent scripts require a compatible enrollment server; this standalone console release does not claim a working Wazuh-style fleet service.

## License

The repository retains its GPL-3.0 license. Existing third-party or component notices remain in their files. ModSecurity, OWASP CRS, Suricata and downloaded community rules retain their respective upstream licenses; those engines are not rebranded as original Nitro implementations.

Firewall policy editing, objects, NAT examples and draft lookup are explained in [the firewall guide](docs/FIREWALL_GUIDE.md).
