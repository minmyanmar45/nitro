# Firewall policies and objects

Nitro 0.8.5 provides a FortiGate-inspired Policy & Objects workflow over its existing Linux IPv4 policy compiler. It does not implement FortiOS, VPN, SD-WAN, application identification or TLS inspection.

## Safe workflow

1. Open Firewall. Select an example or fill the network/NAT form. **Use example only fills fields**, using documentation addresses; replace these and select real interfaces.
2. Save a draft. Edit policies in place, clone an OFF copy, or move rules up/down within their direction. NAT has a separate ordered sequence.
3. Review draft checks and Preview commands. Apply explicitly only after checking management access and native firewall compatibility. Use Save rule snapshot to capture the current kernel rules. The result states whether the netfilter-persistent IPv4 boot plugin and enabled service were verified; a snapshot alone is not proof of reboot restoration.

The Preview / Apply shortcut beside each draft form jumps to the activation controls. In Dry run mode, live Apply remains disabled and the page explains why. Refresh reads configuration. Save/update, enable/disable, delete and reorder affect saved drafts until Apply. The last-applied marker is historical, not proof of current enforcement. Existing sessions can remain accepted by connection tracking.

## Objects

Save an IPv4 address/CIDR (for example `Office admin = 192.0.2.20/32`) or TCP/UDP service (`HTTPS app = TCP/443`). Use source/destination/service copies its value into the form. Saving an object alone creates no rule. Editing or deleting an object does **not** change existing copied policy values. Maximum 200 objects; groups, FQDN and IPv6 objects are not supported by this workspace.

## Policy examples

The UI includes editable examples for office SSH, public HTTPS, private PostgreSQL access, weekday diagnostic ping, port forwarding, translated-destination forwarding permission, fixed SNAT, dynamic masquerade and local redirect. Each example includes its JSON form values and a plain-language explanation. Each original field has **How to use** help and an example; the full guide is also available inside Draft checks.

- Office SSH: Incoming / Allow / TCP / source `192.0.2.20/32` / destination port `22`.
- Restricted database: Incoming / Allow / TCP / source `10.20.0.0/24` / port `5432`. Review broader preceding rules.
- VIP/port forwarding: TCP `203.0.113.10:8443` → `10.20.0.10:443`. Add a **Forward** policy for translated destination `10.20.0.10:443`, enable IPv4 forwarding and verify return routes. NAT alone grants no access.
- Fixed SNAT: `10.20.0.0/24` → a real assigned/routed public address. Masquerade instead uses the selected outgoing NIC address. Neither creates routes.
- Local redirect: TCP `8081` → local `8080`; the service and remaining host filter permissions must exist.

Rules run in saved order within incoming, forward or outgoing chains. Allow returns to remaining host rules: another native policy or ban can still deny traffic. The native UFW/firewalld policy is not replaced by an unconditional accept. The compiler uses iptables-owned chains; its drafts are IPv4 only.

## Advanced match details

Schedule times use UTC (Myanmar time minus 06:30). Connection limits and MAC/ICMP filters need packet context. The rate matcher counts **packets**, not HTTP requests; the current compiler matches **under** the configured rate for both allow and deny actions. Logging and enforcement use separate per-policy rate buckets. It is not an HTTP request-rate WAF or an automatic over-limit ban. Review preview commands and following/default rules. SYN-cookie protection is host-wide and clearing a checkbox does not automatically reverse a previously enabled sysctl.

## Draft lookup and checks

Supply one exact source/destination IPv4, direction, protocol and ports. For DNAT, use the translated destination. Lookup examines saved enabled drafts in sequence; it sends no traffic. Schedule, rate, connection, MAC/ICMP-type or missing-interface context produces a conditional result. At most 1,000 candidates are traced; a truncated lookup remains uncertain.

Lookup excludes established connections, routing, NAT, allowlists, native firewall rules, country/feed controls and runtime IP bans. It is not a live reachability verdict. Checks identify broad earlier drafts, IPv6 compiler limitations, rate semantics, NAT prerequisites and outgoing-access risks; they do not certify a safe ruleset.

Network interface editing retains the existing supported-backend checks and timed rollback. Use provider-assigned addresses/gateway/DNS and keep console access available when changing management connectivity.

## Primary design references

- [Fortinet firewall policy](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/656084/firewall-policy)
- [Fortinet address objects](https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/214805/address-objects)
- [Fortinet central SNAT](https://docs.fortinet.com/document/fortigate/7.6.1/administration-guide/421028/central-snat)
- [Fortinet destination NAT](https://docs.fortinet.com/document/fortigate/7.4.6/administration-guide/728694/destination-nat)
- [iptables match semantics](https://manpages.debian.org/trixie/iptables/iptables-extensions.8.en.html)
