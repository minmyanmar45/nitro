#!/usr/bin/env bash
# Apply defense-in-depth hardening for Nitro host.
# Run as root: sudo bash deploy/apply-defense-in-depth.sh
set -euo pipefail

echo "[*] SSH hardening"
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-nitro-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 3
PermitEmptyPasswords no
X11Forwarding no
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
sshd -t && systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true

echo "[*] Kernel hardening (sysctl)"
cat > /etc/sysctl.d/99-nitro-hardening.conf <<'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.log_martians = 1
kernel.randomize_va_space = 2
fs.suid_dumpable = 0
EOF
sysctl --system >/dev/null 2>&1 || true

echo "[*] Unattended security updates"
if command -v apt-get >/dev/null 2>&1; then
  apt-get install -y unattended-upgrades apt-listchanges 2>/dev/null || true
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  cat > /etc/apt/apt.conf.d/50unattended-upgrades <<'EOF'
Unattended-Upgrade::Allowed-Origins {
  "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::Automatic-Reboot "false";
EOF
fi

echo "[*] Fail2ban tuning"
if command -v fail2ban-client >/dev/null 2>&1; then
  mkdir -p /etc/fail2ban/jail.d
  cat > /etc/fail2ban/jail.d/99-nitro.conf <<'EOF'
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 3
backend = systemd

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
bantime = 7200
EOF
  systemctl restart fail2ban 2>/dev/null || true
fi

echo "[*] Nginx security headers"
NGINX_CONF="/etc/nginx/conf.d/99-nitro-security-headers.conf"
if [ -d /etc/nginx/conf.d ]; then
  cat > "$NGINX_CONF" <<'EOF'
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';" always;
EOF
  nginx -t 2>/dev/null && systemctl reload nginx 2>/dev/null || true
fi

echo "[*] AppArmor status"
if command -v aa-status >/dev/null 2>&1; then
  aa-status 2>/dev/null | head -5 || true
fi

echo "[*] Defense-in-depth hardening applied"