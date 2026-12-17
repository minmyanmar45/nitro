#!/usr/bin/env bash
# Nitro baseline firewall for a single Ubuntu web/app host.
# Review every line before you run it. Tested commands only; nothing runs by default.
# Usage: sudo bash iptables-baseline.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root." >&2
  exit 1
fi

# Keep established traffic, loopback and SSH (rate limited).
iptables -F INPUT
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p icmp -m limit --limit 5/second -j ACCEPT

# SSH: max 4 new connections per minute per source.
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
  -m recent --set --name SSH
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
  -m recent --update --seconds 60 --hitcount 4 --name SSH -j DROP
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Web traffic.
iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT

# Database and cache ports stay private, even if a service binds to all interfaces.
for port in 3306 27017 6379 9200 5432 11211 2375; do
  iptables -A INPUT -p tcp --dport "$port" -s 127.0.0.1 -j ACCEPT
  iptables -A INPUT -p tcp --dport "$port" -j DROP
done

iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
iptables -A INPUT -j LOG --log-prefix "nitro-drop: " --log-level 4 -m limit --limit 10/minute
iptables -A INPUT -j DROP

# Persist across reboot.
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save
else
  echo "Install iptables-persistent to keep these rules after reboot." >&2
fi

echo "Baseline applied. Verify with: iptables -S INPUT"
