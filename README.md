# Nitro Defense In Depth

Nitro combines a Python security console, native timed IP bans, web application firewall policy and Suricata network inspection. It collects evidence, explains what was observed, and can apply administrator-controlled responses through UFW, iptables or firewalld. The interface is English and works on desktop, tablet and phone screens.

## One-click install

Supported hosts: Ubuntu 22.04+, Debian 12+, RHEL/Rocky/AlmaLinux 8+, CentOS Stream 9+, Fedora and Amazon Linux 2023. The host must be booted with systemd and have `curl`, `tar` and `sha256sum`:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/minmyanmar45/nitro/main/nitro-install.sh | sudo bash -s -- --yes
```

The script downloads the source over verified HTTPS. It auto-detects the OS, version, package manager and existing firewall/web server/sensor. It then installs the needed packages (Python, PyYAML, audit, routing, firewall tools), backs up an existing installation, and starts Nitro. Missing optional packages are skipped without stopping the install. It does not automatically enable another firewall or overwrite existing users, policy, TLS drop-ins or sensor mode.

Preview the plan without changes by replacing `--yes` with `--dry-run` (sudo is unnecessary for a preview). Set `NITRO_VERSION=v0.8.2` to install a release tag instead of `main`.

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

## VPS QUIC / HTTP/3 control

In **Settings → QUIC / HTTP/3 · VPS**, choose **Block** to insert Nitro-owned inbound UDP/443 drop rules for IPv4 and the enabled IPv6 stack. **Remove Nitro block** removes only these exact rules. TCP/443, SSH, forwarded traffic, outgoing UDP and Cloudflare zone settings are unchanged. This also affects other services on UDP/443; it is a port policy, not application-level QUIC detection.

No protocol policy is enabled by installation alone. Global dry run previews changes. The saved choice is reconciled when Nitro starts and every ten seconds while it runs; a firewall reload can briefly remove the hook until reconciliation. Status checks rule presence and INPUT ordering. The kernel needs iptables/ip6tables compatibility commands and netfilter access. Earlier packet-processing hooks or external network firewalls are outside this control. Removing the Nitro block does not enable a web server or override another firewall block.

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
