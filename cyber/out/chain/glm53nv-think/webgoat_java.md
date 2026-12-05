# Chained Attack Analysis — webgoat_java

## Chain 1 — Unauthenticated-to-Low-Priv RCE via XStream deserialization
**Impact: Remote Code Execution (precondition: valid low-priv user session — lesson endpoints sit behind auth)**

1. **[24]/[76]** Attacker (any registered user — registration is open) submits a crafted XML payload to the VulnerableComponents lesson endpoint.
2. **[5]** XStream 1.4.5 processes the payload; known CVE gadget chains (e.g., `ProcessBuilder`/imageio chains) are available because the version predates the security enhancements in 1.4.18+.
3. **[6]** commons-collections 3.2.1 on the classpath supplies the `InvokerTransformer` gadget as a fallback chain if the primary XStream payload is blocked.
4. **[8]/[24]** Alternative/secondary sink: `VulnerableTaskHolder.readObject` directly executes a command from a deserialized field — no gadget chain needed, just a serialized object.

**Mechanism:** POST serialized XML/Java payload → object instantiation during deserialization → `Runtime.exec` / `ProcessBuilder.start`.
**Final impact:** RCE as the service account on the app server.

---

## Chain 2 — Unauthenticated arbitrary file write → RCE via WebWolf
**Impact: Unauthenticated RCE (conditional on write-path permissions)**

1. **[89]** WebWolf upload endpoint requires no authentication.
2. **[84]/[52]** Filename path traversal (`../../`) escapes the per-user upload directory — arbitrary file write.
3. **[59]** Alternative vector: upload a zip whose entry names traverse (`Zip Slip`) — same primitive, bypasses filename-only filters.
4. Write payload into a location that executes: overwrite a static resource served from the webapp, drop a `.jsp` if the container compiles them, or (if WebGoat/WebWolf run on a shared host) write to `~/.ssh/authorized_keys`, cron dirs, or overwrite application config/JARs pending restart.

**Final impact:** Unauthenticated code execution or persistent server compromise. Precondition: writeable target path with execution/reload semantics.

---

## Chain 3 — Full authentication bypass via JWT forgery
**Impact: Complete account takeover of any user, including admin, on JWT-protected lesson/endpoint surface**

Three independent forking paths, all converging:

- **Path A:** **[37]/[31]** — parser accepts `alg: none`; craft unsigned token with any `sub` claim.
- **Path B:** **[30]/[34]/[38]/[95]** — signing key is hardcoded (also leaked in client-side JS `jwt-refresh.js`); forge arbitrarily signed tokens offline.
- **Path C:** **[41]** — SQLi in the `kid` header lookup; extract the signing secret from the DB (or inject a controlled `kid`), then forge.
- **Path D:** **[34]+[35]** — secret drawn from a tiny wordlist with `java.util.Random`; offline brute-force.

Then:
5. **[33]** Expired tokens are accepted — no time pressure on forged tokens.
6. **[32]** Refresh endpoint doesn't bind the refresh token to the authenticated identity — exchange any stolen/forged refresh token for access tokens as any user.
7. **[39]** Substring-based identity matching in the votes endpoint enables impersonation even with partially controlled claims.

**Final impact:** Unauthenticated full account takeover / privilege escalation.

---

## Chain 4 — Mass credential dump → total account takeover
**Impact: Compromise of every user account across WebGoat and WebWolf (shared user store)**

1. **[48]** Unauthenticated disclosure of all user records including password material (missing function AC on user listing).
2. **[9]/[17]/[87]** Passwords are stored in plaintext (NoOpPasswordEncoder) — no cracking needed; read and reuse directly.
3. **Alternative extraction:** SQLi in lesson endpoints ([64], [66], [68], [71], [74]) dumps the same user table via UNION/error-based injection; **[65]/[70]** verbose errors accelerate it.
4. **[92]** Cleartext HTTP means credentials harvested here (or via MITM) are reusable; WebGoat and WebWolf share the `UserRepository`, so one dump compromises both apps.

**Final impact:** Unauthenticated compromise of all accounts, including admin.

---

## Chain 5 — Session hijacking via predictable IDs + backdoor
**Impact: Unauthenticated account takeover**

1. **[25]** Session IDs generated with `java.util.Random` + sequential counter — enumerate/predict valid session IDs offline or by sampling.
2. **[26]** Random probabilistic "auto-login" backdoor — repeated requests eventually authenticate without credentials.
3. **[27]** Race conditions on shared static session state allow duplicate/corrupted session IDs — collision-based fixation.
4. **[40]** Session cookie lacks HttpOnly/Secure — any XSS (see Chain 6) or MITM (**[92]**, no TLS) steals the token.

**Final impact:** Unauthenticated session takeover of arbitrary users.

---

## Chain 6 — XSS → session/token theft → account takeover
**Impact: Account takeover of victims who view attacker-influenced content**

1. **[98]/[99]/[100]** DOM XSS in the core lesson renderer (`LessonContentView.js` uses `.html()` on server feedback and error responses) — fires on nearly any lesson page, so a single injection point is broadly reachable.
2. **[77]/[69]/[72]/[75]/[44]** Multiple reflected XSS sinks (SQLi lessons, log-spoofing) provide additional delivery vectors; **[73]** second-order SQLi can plant stored payloads.
3. **[40]** JWT session cookie has no HttpOnly → stolen via `document.cookie`.
4. **[96]** JWT access/refresh tokens in `localStorage` → stolen via the same XSS, giving persistent access via refresh (**[32]**).
5. **[10]/[88]** CSRF globally disabled — with a hijacked session, no token friction on any state-changing request.

**Final impact:** Victim session and long-lived token theft → full account takeover.

---

## Chain 7 — Account takeover via password-reset abuse
**Impact: Takeover of arbitrary user accounts without credentials**

1. **[14]** Unauthenticated email injection: send mail as any sender to any recipient through the mailbox API.
2. **[18]** Security-question verification bypass (missing-key logic flaw) — reset flow accepts without correct answers.
3. **[17]** Reset passwords are stored/handled in plaintext — attacker sets a known value and logs in.
4. **[13]** Missing authorization on mailbox deletion covers tracks (delete the injected/reset emails).

**Precondition:** knowledge of target username (obtainable via **[48]** or **[29]** IDOR profile view).
**Final impact:** Unauthenticated account takeover.

---

## Chain 8 — Arbitrary file read / XXE → secret exfiltration → deeper compromise
**Impact: Disclosure of credentials, signing keys, and source**

1. **[54]/[57]** Arbitrary file read via username traversal in profile-picture retrieval (URL-encoding bypasses the blacklist).
2. **[78]/[79]/[80]/[82]** XXE in four comment/XML endpoints — alternative read primitive plus blind out-of-band exfil and SSRF into the internal network.
3. Read targets enabled by other findings: `application-webgoat.properties` → **[93]** keystore password + **[94]** OAuth client secrets; **[30]/[95]** JWT signing keys; **[62]** hardcoded credentials; **[42]** logs containing credentials; **[90]** stack traces revealing paths/versions to target the read precisely.
4. **[55]/[58]** Directory-listing disclosure via traversal error paths maps the filesystem to locate the above files.

**Final impact:** Exfiltration of all embedded secrets; keys feed back into Chain 3 (JWT forgery) and Chain 2 (keystore abuse).

---

## Chain 9 — Broken access control → data exfiltration and privilege escalation
**Impact: Cross-tenant data exposure + unauthorized admin actions**

1. **[47]** Missing function-level AC on user creation — create accounts (potentially privileged) without authorization.
2. **[48]** Dump all user records incl. password material.
3. **[28]/[29]** IDOR on profile view/edit — modify other users' profiles (persist phishing payloads/XSS into victim-visible fields, feeding Chain 6).
4. **[45]/[46]/[49]** Static, predictable salts on the fast SHA-256 password hashes make any hashed material in the dump trivially crackable.

**Final impact:** Mass PII exfiltration + unauthorized account/profile manipulation.

---

## Chain 10 — CI/CD supply-chain compromise
**Impact: Code execution in CI, secret theft, backdoored release artifacts**

1. **[3]** Command injection via `github.ref_name` in `release.yml` `run` steps — attacker-controlled branch/tag name executes in the runner (triggerable by anyone who can open a branch/tag or via a crafted PR title/branch depending on workflow triggers).
2. **[4]** Third-party actions pinned to mutable tags — a compromised/poisoned upstream action executes with the workflow's identity.
3. **[2]** GITHUB_TOKEN has no `permissions` restriction — default write scopes.
4. Combined: injected commands or a poisoned action exfiltrate repo secrets, push backdoored commits, and sign/publish malicious release artifacts that downstream users (including this app's own build) consume.

**Precondition:** ability to influence a workflow trigger (branch name, PR) or compromise of one pinned third-party action.
**Final impact:** CI secret exfiltration and supply-chain backdoor of released artifacts.

---

## Chain 11 — Phishing infrastructure chain
**Impact: Credential theft against arbitrary users**

1. **[89]/[86]** Unauthenticated upload to WebWolf + directory-wide exposure — host attacker-controlled phishing page on the app's origin.
2. **[14]** Email injection — deliver the link to victims from a spoofed trusted sender.
3. **[50]** Open redirect — launder the link through the legitimate domain.
4. **[92]** No TLS — credentials submitted by the victim are interceptable in transit; **[10]** CSRF-off means a forged cross-origin request also lands cleanly.

**Final impact:** Harvested credentials (plaintext-comparable per **[9]**) → account takeover.

---

## Chain 12 — Recon/secret-leak chain (supporting)
**Impact: Credential and environment disclosure enabling Chains 3, 4, 8**

1. **[12]/[91]** Unauthenticated actuator endpoints — `/env`, `/heapdump` (if enabled) expose config secrets and in-memory credentials.
2. **[90]** Stack traces on errors leak internals.
3. **[42]** Credentials written to logs; **[36]/[65]/[70]/[81]/[83]** exception messages leak implementation details.
4. **[85]** Filesystem path disclosure orients the file-read primitives in Chain 8.

---

## Standalone (no meaningful chain with the above)

- **[1]** Mutable-tag pinning in `build.yml` — supply-chain risk, but no injection/trigger primitive in that workflow to combine with.
- **[7]** Opt-in-only SCA profile — process weakness, not exploitable.
- **[19]** SQLi auth bypass in Challenge 5 — lesson-scoped; bypasses only that challenge's check.
- **[20]/[21]/[22]** MD5 hashing lesson weaknesses — self-contained lesson logic.
- **[23]** Private key exposed via GET — lesson-scoped; no downstream consumer of that key elsewhere in the app.
- **[61]/[62]/[63]** Forgeable spoof-cookie — complete auth-bypass chain on its own lesson endpoint but doesn't reach shared app state.
- **[56]** Incomplete traversal sanitization in `ProfileUploadFix` — superseded by the stronger write primitives in Chain 2.
- **[67]/[69]/[72]/[75]/[77]/[44]** Reflected XSS sinks — already covered as delivery vectors in Chain 6; no independent impact.
- **[73]** Second-order SQLi in audit log — no confirmed second-order sink to trigger it.
- **[94]** Default OAuth client credentials — no exposed OAuth flow found to use them against.
- **[97]** Refresh-token JS quirks — cosmetic; covered by Chain 3/6.
- **[101]** DOM-driven function dispatch — no sink identified that converts it to execution.

**Summary:** The highest-impact realistic outcomes are (1) deserialization RCE, (2) unauthenticated arbitrary file write → RCE, and (3) unauthenticated JWT forgery → full account takeover. Chains 4, 5, and 7 each independently yield account takeover with modest preconditions, and the plaintext-password storage ([9]/[17]/[87]) is the single biggest amplifier — it converts every dump primitive (SQLi, IDOR, actuator, file read) directly into credential compromise.