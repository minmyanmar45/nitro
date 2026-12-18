# Nitro 0.8.2: VPS UDP/443 control

Settings includes an administrator-only QUIC / HTTP/3 card. The action manages exact comment-marked INPUT drop rules for UDP destination port 443 using iptables and, where the kernel enables IPv6, ip6tables. It verifies that the rule is first in INPUT, restores saved policy on startup and every ten seconds, supports global dry run and records admin actions. A failed second-family write attempts rollback of the first-family change. Existing unrelated rules are retained. No policy is enabled by an upgrade.

This origin policy does not change Cloudflare HTTP/3 settings, outgoing UDP, forwarded traffic, TCP/443 or SSH. It blocks every inbound UDP/443 service, not just recognized QUIC packets. Independent rules may still deny traffic after the Nitro rule is removed. Nitro must be running to restore hooks after a firewall reload; there can be a short reconciliation gap. A root administrator or another firewall manager can change local enforcement.

Validation includes unit tests for both families, dry run, idempotent reconciliation, partial-failure rollback, rule ordering, missing IPv6 tools, disabled IPv6 and authenticated/CSRF-protected API access. An isolated network namespace on the Ubuntu VPS confirmed actual IPv4 and IPv6 UDP/443 delivery is denied while TCP/443 stays reachable; removing the policy restored UDP delivery. Production networking was not used for that packet test.

The UI uses a responsive settings card with aligned controls and family status indicators. Existing Telegram/Wazuh integrations and current response policy are preserved.

Protocol background: [Cloudflare HTTP/3 documentation](https://developers.cloudflare.com/speed/optimization/protocol/http3/). Cloudflare's switch controls visitor-to-edge HTTP/3; Nitro's new VPS control has a different scope.

The final local regression suite passed 492 tests. Browser checks verified aligned controls at 320, 390, 768, 1024 and 1440 pixels, apply/remove/preview behavior, and absence of Cloudflare requests from the new card. Production deployment preserves saved policies and leaves the new UDP/443 policy unconfigured until an admin applies it.
