> Design proposal / historical notes. This document describes possible architecture, not a list of shipped or verified capabilities. See README.md and RELEASE-0.8.0.md for the current implementation.

# Nitro — Unified Enterprise Defense-in-Depth Architecture

Nitro is one system, not a split between an admin console and an agent. It combines
IPS, WAF, fail2ban-style SSH protection, and a custom CRS into a single defense-in-depth
platform. The name "Nitro" refers to the whole platform.

## Three planes (CrowdSec pattern)

1. **Sensor / detect** — normalize logs and packets, match patterns, emit alerts.
2. **Decide / store** — turn alerts into timed decisions (leases) and distribute them.
3. **Enforce** — apply decisions at a choke point (firewall, proxy, WAF, inline IPS).

Detection and enforcement are independently deployable, versioned, and scaled.

## Decision bus

Every alert becomes a decision: `{value, scope, type, origin, scenario, duration, expires_at}`.
Enforcers subscribe to the bus. Origin tagging lets each enforcer accept or reject a feed
(local bans, community blocklists, manual entries).

## Ban leases

- Leases always expire and are always revocable.
- Escalate on repeat: multiplier table or formula, with a max cap and random jitter.
- Stream API carries both `new` and `deleted` lists so enforcers revoke as well as add.
- Default lease: 90 days (Nitro policy).

## Behavioral detection

Use declarative state machines (leaky / trigger / counter / conditional / bayesian) with
`groupby` and blackhole windows, instead of hard-coded counters. This covers slow brute
force, time-based, and user-enumeration variants with one engine.

## Two-speed WAF

- Fast in-band rules return 403 / captcha immediately.
- Slow out-of-band workers run CRS-style anomaly scoring and feed detection and bans.
- Anomaly scoring with paranoia levels (PL1..PL4) and per-level score accounting.

## Shadow-first rollout

DetectionOnly / learning mode everywhere before blocking: ModSecurity `DetectionOnly`,
CrowdSec non-blocking CRS, NAXSI `LearningMode`, Suricata IDS before inline, fail2ban
logging-only actions.

## Fail-open inline path

`--queue-bypass`, narrow NFQUEUE rules, keep stream.inline consistent, never let a
stopped sensor be the only path.

## Allowlists

First-class allowlists at every layer: CrowdSec whitelists, fail2ban `ignoreip`, CRS
exclusion rules, NAXSI matchzone whitelists, Wazuh active-response conditions.

## Layered enforcement order

edge firewall bouncer (pre-filter) -> Suricata inline (drop) -> reverse-proxy WAF
(Coraza/ModSecurity + CRS) -> host SSH (CrowdSec scenarios + fail2ban jails) ->
Wazuh as correlation / audit / backstop.

## References

- CrowdSec: concepts, scenarios, decisions, bouncers, AppSec (in-band/out-of-band CRS).
- fail2ban: jails, filters, actions, incremental bantime.
- Suricata: rules, EVE JSON, IPS/NFQ, thresholding.
- ModSecurity / OWASP CRS: anomaly scoring, paranoia levels, SecRuleEngine.
- Coraza: SecLang, connectors, SPOA.
- NAXSI: deny-by-default scoring WAF, learning mode.
- Wazuh: decoders, rules, active response, SSH brute-force use case.
