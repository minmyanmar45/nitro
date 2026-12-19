# Nitro 0.8.6 — reproducible one-command installation

The standalone HTTPS bootstrap defaults to the versioned v0.8.6 source. It can install missing download tools, validates an optional archive SHA256, rejects traversal/links/special files, and forwards installer options. Main or a full commit remains an explicit source choice.

The source installer detects OS/package providers, installs missing dependencies, provides a container-friendly dependency-only mode, retains existing Python runtimes, replaces the exact app tree under a lock, preserves accounts/service/TLS settings, and verifies the actual HTTP(S) listener. Core failures restore the previous app/service; current evidence is retained. It reports the actual local listener and uses its actual port for scoped management access.

New regression tests cover bootstrap checksums/archive rejection, real HTTP readiness and filesystem transactions for fresh install, upgrade, failed readiness and failed stop. CI additionally installs dependencies inside 13 distro/container images. These checks do not claim full booted-host firewall/SELinux testing on every OS. See [Install and recovery](INSTALL.md).
