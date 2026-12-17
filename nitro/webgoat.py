"""Reviewable WebGoat coverage map; never installs the vulnerable training app."""
from dataclasses import dataclass
from typing import Tuple

@dataclass(frozen=True)
class Module:
    key: str
    name: str
    detection: Tuple[str, ...]
    control: str
    mode: str
    visibility: str

WEBGOAT_MODULES = [
    Module('sqlinjection','SQL injection (basic, advanced and blind)',('WEB-SQLI-001',),'Parameterized queries, least-privileged DB accounts and bounded query time.','evidence-scored','Visible URI or decrypted WAF body; timing alone cannot establish injection.'),
    Module('commandinjection','Command injection',('WEB-CMDI-001',),'Pass validated argument arrays; never concatenate shell commands.','evidence-scored','URI/body execution indicators; successful execution is not inferred.'),
    Module('xss','Reflected, stored and DOM XSS',('WEB-XSS-001',),'Context-aware encoding, safe DOM APIs and CSP.','partial','Visible payloads may score; stored execution and browser fragments require application/browser evidence.'),
    Module('xxe','XML external entity processing',('WEB-XXE-001',),'Disable DTDs/external entity resolution; use hardened XML parsers.','evidence-scored','Decrypted WAF/request-body evidence; network sensor can inspect plaintext HTTP.'),
    Module('ssrf','SSRF and cloud metadata request indicators',('WEB-SSRF-001','WEB-SSRF-METADATA-001'),'Validate outbound destinations after DNS resolution and block metadata access.','evidence-scored','Qualified metadata-target URL is strong evidence; benign documentation is not execution proof.'),
    Module('deserialization','Insecure Java deserialization',('WEB-DESERIAL-001','WEB-JAVA-EXEC-001'),'Use validated data-only formats; never deserialize untrusted Java objects.','partial','Explicit execution markers may score; arbitrary Java serialized data is not automatically hostile.'),
    Module('pathtraversal','Path traversal and file handling',('WEB-TRAVERSAL-001','WEB-LFI-001'),'Resolve canonical paths under an allowed root and validate file ownership.','evidence-scored','Visible URI/body paths; application authorization is still required.'),
    Module('jwt','JWT tampering / unsigned algorithm indicator',('API-JWT-NONE-001',),'Pin algorithms and verify signature, issuer, audience and expiry.','partial','Visible unsigned-token indicators may score; token acceptance needs application validation.'),
    Module('audienceconfusion','Token audience confusion',(),'Validate token audience and intended service.','application-context','No generic network signature can determine valid token audience.'),
    Module('authbypass','Authentication bypass',('WEB-BRUTE-001',),'Enforce authentication server-side and rate-limit failures.','application-context','Existing brute-force detection covers repetition, not every bypass.'),
    Module('missingac','Missing function-level access control',('API-FUNC-PROBE-001',),'Authorize each privileged action server-side.','observation-only','A privileged URL alone does not prove unauthorized use.'),
    Module('idor','Insecure direct object references',('API-BOLA-PROBE-001',),'Check object ownership on every request.','application-context','Object identifiers require authenticated-user and ownership context.'),
    Module('csrf','Cross-site request forgery',('WEB-CSRF-001',),'Validate per-session CSRF tokens, origin and SameSite cookies.','observation-only','Token absence alone is not proof of a cross-site attack.'),
    Module('httpparameterpollution','HTTP parameter pollution',('WEB-HTTP-POLLUTION-001',),'Reject duplicate security-sensitive parameters consistently across proxy and app.','observation-only','Duplicate values can be legitimate; parser disagreement requires application context.'),
    Module('htmltampering','HTML / hidden-field tampering',('API-MASS-ASSIGNMENT-001',),'Validate price, role and workflow state on the server.','observation-only','Client values require trusted business-state comparison.'),
    Module('bypassrestrictions','Bypassing client-side restrictions',(),'Enforce all restrictions on the server.','application-context','Browser constraints are not an authorization boundary.'),
    Module('clientsidefiltering','Client-side data filtering',(),'Do not send unauthorized records to the browser.','application-context','Response data and user entitlements are needed.'),
    Module('hijacksession','Session hijacking',('WEB-WEAK-SESSION-001',),'Use secure random sessions, rotate identifiers and invalidate stolen sessions.','observation-only','Cookie appearance alone does not establish hijacking.'),
    Module('spoofcookie','Cookie spoofing',('WEB-WEAK-SESSION-001',),'Sign state cookies and verify identity server-side.','observation-only','Requires server-side identity verification.'),
    Module('passwordreset','Password-reset weaknesses',('WEB-BRUTE-001',),'Use short-lived single-use tokens and verify account ownership.','application-context','Brute-force is partial coverage; reset workflow flaws need app evidence.'),
    Module('passwordstorage','Password hashing and storage',(),'Use Argon2id, unique salts and protected pepper storage.','application-context','Requires configuration/code review; no inbound signature proves storage weakness.'),
    Module('securepasswords','Password strength and timing side channels',(),'Use safe password policies and constant-time secret comparisons.','application-context','Timing requires controlled statistical measurements; latency alone must not ban an IP.'),
    Module('cryptography','Cryptography weaknesses',(),'Use vetted algorithms, safe modes and sound key management.','application-context','Requires code/configuration evidence.'),
    Module('insecurelogin','Insecure login transport',(),'Use HTTPS and secure cookie attributes.','application-context','Assess deployment/transport configuration; do not ban ordinary login requests.'),
    Module('openredirect','Open redirect',('WEB-REDIRECT-001',),'Use relative or allowlisted redirect destinations.','observation-only','External URL alone does not prove redirect abuse.'),
    Module('securitymisconfiguration','Security misconfiguration and sensitive files',('WEB-SENSITIVE-PATH-001','API-DEBUG-001'),'Disable debug output and protect secret/configuration files.','partial','Known secret-file probes may score; exposure requires response/configuration verification.'),
    Module('vulnerablecomponents','Vulnerable components',('WEB-SCANNER-001',),'Patch dependencies and remove unused components.','application-context','Scanner indicators do not establish installed component vulnerabilities.'),
    Module('logging','Logging and secret exposure',('API-KEY-IN-URL-001',),'Avoid credentials in URLs; redact logs and restrict access.','partial','Credential-like parameters are exposure indicators, not proof of compromise.'),
    Module('webauthn','WebAuthn and origin binding',(),'Validate challenge, relying-party ID, origin and user presence.','application-context','Server-side challenge/session context is required.'),
    Module('promptinjection','Prompt injection / untrusted instructions',('WEB-PROMPT-INJECTION-001',),'Treat user/tool content as data; enforce tool permissions outside the model.','observation-only','Instruction-looking content can be legitimate; never execute log text or model output.'),
]
REFERENCES = ('https://owasp.org/projects/webgoat','https://github.com/WebGoat/WebGoat/tree/main/src/main/java/org/owasp/webgoat/lessons','https://github.com/WebGoat/WebGoat/blob/main/RELEASE_NOTES.md')
