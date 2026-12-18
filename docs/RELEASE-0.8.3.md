# Nitro 0.8.3: independent HTTP/3 protocol controls

Origin HTTP/3 manages negotiation at nginx rather than dropping every UDP/443 packet. A separate Cloudflare HTTP/3 control uses the actual zone setting API. Both controls honor administrator/CSRF checks, dry run, factual current state and error handling. The Cloudflare mutation reads back provider state before confirming success. nginx writes only a marked http-context include, checks syntax, reloads gracefully and verifies configuration; failures restore its previous include. Site-owned overrides/Alt-Svc headers are preserved and block automatic global editing until reviewed.

An unsupported nginx build is shown as unavailable for enabling. No server upgrade is performed. Existing TLS/QUIC listeners are required before On is allowed. Existing connections can drain during reload; the control is not an immediate packet-drop kill switch. Configured HTTP/3 support and working end-to-end client negotiation are different checks.

The legacy packet-block endpoint rejects writes with HTTP 410. Successful origin migration removes only the exact Nitro UDP/443 rule and saves the old policy as disabled. Existing firewall rules, TLS sites, WAF configuration, proxy trust and Cloudflare settings remain separate. Deployment preserves the Cloudflare zone's current state.

Tests cover origin syntax/reload failure rollback, incompatible runtime guards, site-owned file preservation, preview, legacy rule migration, Cloudflare scoped mutation/readback, permissions and independent frontend controls. Production has nginx 1.24 without the HTTP/3 module, so native On cannot be exercised there. Mock tests exercise supported nginx configuration logic; no claim of a live HTTP/3-enabled nginx test is made.

Sources: [Cloudflare HTTP/3](https://developers.cloudflare.com/speed/optimization/protocol/http3/), [nginx HTTP/3 module and negotiation directive](https://nginx.org/en/docs/http/ngx_http_v3_module.html).

503 local regression tests passed. Browser tests covered independent controls, dry run, CSRF headers, unsupported-origin guards and responsive widths from 320 to 1440 pixels. Live migration verified origin Off, the legacy Nitro UDP/443 rule absent for both IP families after reconciliation, unchanged Cloudflare On state, and a direct-origin HTTPS 200 response.
