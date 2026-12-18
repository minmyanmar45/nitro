# Nitro 0.8.5 — correctness and UI fixes

- Preserve Incoming/Forward/Outgoing and NAT type columns when enhancing draft tables.
- Refresh draft state after toggles, undo a checkbox on a failed request, and clear stale last-applied markers. Editing an enabled clone retains its current enabled state.
- Add a Preview / Apply shortcut beside both draft forms, with an explicit Dry run explanation. Shortcuts jump immediately with sticky-header clearance.
- Reject incompatible ICMP/port/interface matches, zero packet rates and malformed weekday lists before saving a draft. Rate-limited policies and their logging matches now have independent hashlimit tables.
- Reject non-object JSON requests before dispatch without breaking the next HTTP/1.1 request. Invalid hour filters on summary, countries and export return HTTP 400 instead of 500.
- Collect one complete kernel snapshot before opening destinations, then atomically replace snapshot files. A failed/empty iptables-save or failed replacement preserves previous files. The UI reports verified boot-restore status instead of assuming every host restores a saved snapshot.
- Handle logout failures without an unhandled promise rejection or misleading reload. Restore the normal sign-in form after leaving password-change mode.
- Guard delayed firewall/network responses against navigation and cancel obsolete network polling.

Validation covers Python regression tests, browser navigation across all 18 workspaces, delayed-response handling, draft state changes, sign-out success/failure and responsive activation controls. Live verification is read-only; no new firewall/NAT policy is applied during this upgrade. This is a targeted code and runtime review, not an exhaustive penetration test or proof that no other defects exist.
