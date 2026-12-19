# Install, upgrade and recover

## Platform matrix

| OS | Installer target | Runtime |
| --- | --- | --- |
| Ubuntu | 22.04 and newer | Distro Python 3.9+ |
| Debian | 12 and newer | Distro Python 3.9+ |
| Red Hat Enterprise Linux | 8 and newer | Python 3.11 on EL8; registered repositories required |
| Rocky / AlmaLinux | 8 and newer | Python 3.11 on EL8 |
| CentOS | Stream 9 and newer | CentOS Linux 7/8 are rejected |
| Fedora | Current supported release | Distro Python 3.9+ |
| Amazon Linux | 2023 | System Python is preserved; Amazon Linux 2 is rejected |

The installer requires root for application/service installation and a booted systemd environment. Package plans are tested with OS-release fixtures. This is not equivalent to full installation testing on every distribution and architecture. See the release validation record for what was actually run. SELinux is never disabled; local policy may need adjustment for nonstandard listeners or connectors.

Core packages include Python, YAML, CA certificates, timezone data, audit tools, IP routing tools, iptables and ipset. No system Python symlink is replaced. On runtimes missing YAML, the installer creates a separate `/opt/nitro-runtimes/runtime.*` environment with a bounded PyYAML dependency. Packages are obtained through the configured OS repositories. A failed dependency installation stops with an error.

## One-click installation

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/minmyanmar45/nitro/main/nitro-install.sh | sudo bash -s -- --yes
```

For an auditable local download:

```bash
curl --proto '=https' --tlsv1.2 -fSLo nitro-install.sh https://raw.githubusercontent.com/minmyanmar45/nitro/main/nitro-install.sh
less nitro-install.sh
sudo bash nitro-install.sh --yes
```

`NITRO_VERSION` selects the tested `v0.8.6` release by default; `main` is an explicit opt-in. Set it to a release tag or full 40-character commit to pin the source. `NITRO_SHA256` can pin the source archive digest against a digest you obtained independently. Printing a digest alone is not an independent signature. An invalid digest or unsafe archive paths/types prevents extraction. A cloned checkout uses its own source files.

The installer reads `/etc/os-release` and supports Ubuntu 22.04+, Debian 12+, RHEL/Rocky/AlmaLinux 8+, CentOS Stream 9+, Fedora and Amazon Linux 2023, including derivatives through `ID_LIKE`. It selects `apt-get`, `dnf` or `yum`, detects existing package providers (including curl-minimal), installs missing required packages, installs optional packages one by one without failing the run, and verifies Python 3.9+, SQLite, TLS and timezone support. If PyYAML is missing, it builds an isolated runtime under `/opt/nitro-runtimes/runtime.*`.

The initial HTTPS download needs `curl` and working CA trust. With root and `--yes`, the standalone bootstrap installs missing tar/gzip/checksum/download tools before fetching the pinned source. `--dry-run` and `--no-packages` never install bootstrap tools.

`--dry-run` prints the plan without installing. `--no-packages` requires dependencies to be present. `--no-firewall` disallows sensor-mode changes as well as access-rule changes.

`--dependencies-only --yes` installs/checks dependencies without installing Nitro, creating users, touching the service or changing network/firewall settings; a booted systemd host is not required for this mode. Add `--no-packages` to make it a read-only check, which can run without root. An isolated YAML runtime may be created when package installation is allowed.

```bash
bash nitro-install.sh --yes --dependencies-only --no-packages --no-firewall
```

Core runtime requirements are mandatory. Audit/network/firewall utilities are discovered and installed individually where their OS repositories provide them. Missing optional utilities are reported; their related integrations are unavailable until installed. An explicitly requested Suricata mode stops before application replacement if Suricata cannot be installed. Repositories, subscriptions and outbound package/download access must work; the installer does not disable SELinux or add third-party repositories silently.

## Console access

Default new install: loopback port 9090, unique temporary credentials in `/var/lib/nitro/bootstrap-credentials.txt`, password change required. Existing accounts, settings, service configuration and TLS drop-ins are preserved during upgrades. Old Python environments remain available to preserved units; the installer does not delete a live runtime.

An HTTPS reverse proxy is recommended for a public hostname. To create a direct TLS listener instead:

```bash
sudo env NITRO_TLS_CERT=/etc/ssl/nitro/fullchain.pem NITRO_TLS_KEY=/etc/ssl/nitro/privkey.pem \
  bash nitro-install.sh --yes --host 0.0.0.0 --port 9090 --lan-source 192.0.2.0/24
```

Replace the documentation network and certificate paths. A remote listener without readable, matching TLS files is rejected for a new installation. The management rule is scoped to the explicit network and only added to an already active UFW/firewalld manager; no LAN is guessed. Existing service bind/TLS settings take precedence on upgrade.

## Optional packet sensor

```bash
sudo bash nitro-install.sh --yes --sensor passive
sudo bash nitro-install.sh --yes --sensor inline --inline-ports 80,443,8080,8443
```

The default `--sensor unchanged` preserves the host's sensor state. Explicit sensor installation adds the Suricata dependency. On RPM distributions Suricata may require an administrator-approved repository; the installer does not silently add EPEL or another repository. An active vendor Suricata service is preserved unless `--replace-vendor` is provided. Inline mode uses narrow inbound TCP NFQUEUE hooks with queue bypass when the sensor is unavailable. SSH and the Nitro console are excluded from installer inline port selection. It is not a complete fail-closed network appliance.

## Web application firewall

NitroWAF requires a compatible web-server connector and OWASP CRS. For a typical Ubuntu/Debian nginx installation:

```bash
sudo apt-get install libnginx-mod-http-modsecurity modsecurity-crs
sudo nitro engine --mode on --server nginx --site /etc/nginx/sites-enabled/YOUR_SITE --index 0 --apply
```

For Apache, use its ModSecurity package/connector and the appropriate site. On RPM systems connector package availability depends on the OS and approved repositories. Review the **Host** view and site configuration before attaching a WAF: the installer cannot safely infer which virtual host, proxy trust chain or application exclusions you intend. `nitroengine = on/off` belongs in `/etc/nitro/nitrowaf.conf`; it is not a native nginx directive.

CRS early blocking can stop requests after phase 1 when the configured anomaly threshold is already met. `/etc/nitro/waf/performance.conf` controls it. The threshold is not lowered; blocked requests may have no body-phase evidence. Existing custom exclusions are retained. A successful syntax test is required before reload.

## Upgrades and rollback

Run the same versioned installer on the existing host. It creates a private `/var/lib/nitro/install-backup.*` containing the application, service/wrapper and a consistent SQLite backup. It stages/compiles the source, serializes app replacement with a lock, stops Nitro, moves the old app into its backup and installs the exact new tree. It then restarts Nitro and waits up to 45 seconds for the actual service listener to return the login page and unauthenticated API response. The listener is discovered from MainPID arguments, so preserved bind/TLS drop-ins are respected. The local TLS health probe sends no credentials and permits self-signed origin certificates; public browser trust remains your certificate configuration. Failures during the core application stage restore the previous application and service; the failed tree remains for diagnosis. The live evidence database is not automatically replaced, to avoid discarding events collected during the attempt. Restore a database only after stopping Nitro and deciding how to retain newer evidence.

Optional firewall-access or sensor operations happen after core installation. Failure there reports an error and can leave the successfully installed console in place; inspect the result before rerunning. Package-manager changes are not automatically uninstalled.

The Debian build path remains available with `bash deploy/build-deb.sh`. The upgrade helper backs up `/opt/nitro` and the database under `/root/nitro-backup-*`, then verifies accounts and policy. Inspect its install log if a check fails. Keep the original systemd unit/drop-ins and validated sensor/WAF configuration for recovery.

Use the root `nitro-install.sh` for new installs. Older `deploy/install-ubuntu.sh`, web installation helpers and host-agent scripts remain for compatibility with earlier workflows and are not the recommended cross-distro setup path.

## Validation and upstream platform references

The CI dependency matrix uses Ubuntu 22.04/24.04/26.04, Debian 12/13, Rocky 8/9, CentOS Stream 9/10, Fedora latest, Amazon Linux 2023 and Red Hat UBI 8/9 images. It performs real package installation followed by a no-package dependency recheck. UBI validates the RHEL-compatible dependency path, not a registered RHEL host installation. File-transaction tests run new-install, upgrade and rollback against disposable filesystem trees with simulated systemd and a real local HTTP readiness server.

Booted-host firewall enforcement, sensor NFQUEUE/kernel support, provider networking, SELinux policy and registered RHEL repository access still require host-specific validation. The installer reports failed prerequisites instead of promising every environment is error-free.

- [Red Hat Python installation guidance](https://developers.redhat.com/blog/install-python3-rhel): EL8 requires updated AppStream repositories for the Python 3.11 packages.
- [Amazon Linux 2023 Python](https://docs.aws.amazon.com/linux/al2023/ug/python.html): do not replace the OS Python symlink.
- [CentOS Linux end of life](https://www.centos.org/centos-linux/): use CentOS Stream rather than unsupported CentOS Linux 7/8.
