# Upstream research applied to Nitro 0.8.0

Research informs narrow, testable changes; Nitro does not claim equivalence to every capability of these projects.

## Suricata: distinguish probes from established traffic

[Suricata 7.0.3 flow keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/flow-keywords.html) distinguish established, non-established and stateless matching. Nitro SID 9901005 previously matched pure ACK flags without flow-state constraints. Revision 2 requires non-established, client-to-server traffic with no payload, and labels it a possible probe. FIN observation was similarly narrowed.

[Threshold semantics](https://docs.suricata.io/en/suricata-7.0.3/rules/thresholding.html) matter: suppressing alerts does not make a drop action wait for the same threshold. Spoofable packet probes therefore remain `alert` rules and do not authorize NitroBan. Offline PCAP validation on Suricata 7.0.3 confirmed no ACK alert for an established handshake/ACK stream and an alert for repeated unestablished ACK probes. This is a focused regression check, not exhaustive detection assurance.

## OWASP CRS: early blocking

[CRS early blocking](https://coreruleset.org/20240227/new-feature-spotlight-early-blocking/) checks the existing anomaly threshold after the header phase. Nitro's managed policy enables this for compatible CRS through `tx.early_blocking=1`, after the CRS setup include. It does not lower the threshold or raise paranoia. Requests denied at that point can omit body-phase evidence; the configuration and documentation say so. Benign requests still traverse normal processing, so no universal latency improvement is claimed.

[OWASP CRS source](https://github.com/coreruleset/coreruleset) remains the upstream ruleset. Nitro-specific rules and explanatory mappings supplement it. Runtime provenance remains visible in documentation.

## CrowdSec: bounded detection and separate enforcement

[CrowdSec's bucket implementation](https://github.com/crowdsecurity/crowdsec/blob/master/pkg/leakybucket/bucket.go) provides a useful reference for time-window aggregation and controlled work scheduling. Nitro retains its own existing jail logic, adds a per-cycle time budget and wakes the response worker after new evidence. Backlogs yield between cycles. An observation-only native CRS alert needs repetition before a jail ban; a verified upstream request block is handled separately. No upstream source code was copied for these changes.

## Amazon Linux: preserve system Python

[Amazon Linux 2023 Python guidance](https://docs.aws.amazon.com/linux/al2023/ug/python.html) describes the system Python and separately installable versions. Nitro selects a suitable interpreter without replacing the system symlink and uses an isolated dependency environment where needed. [AL2023 package management](https://docs.aws.amazon.com/linux/al2023/ug/package-management.html) uses DNF. These are installer design inputs, not a claim of completed production installation on AL2023.
