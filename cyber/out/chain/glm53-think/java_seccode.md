# Chained Attack Analysis — java_seccode

## Chain 1 — Auth Bypass → Unauthenticated RCE (Impact: CRITICAL)
**Vulns used:** #55 (regex deny-rule newline bypass) + any of #1, #2, #5, #6, #8, #12, #14–19, #33, #34, #35, #41

- **Precondition:** The RCE/deserialization endpoints are protected by Spring Security's regex-based deny rules (they are, in this app — only a whitelist is anonymous).
- **Steps:**
  1. Send a request to a protected RCE endpoint (e.g. `/rce`, `/spel`, `/ssti`, `/deserialize`) with a newline (`%0d%0a` / `\n`) injected into the path so the regex `^/rce$`-style deny rule fails to match while the servlet still routes to the controller (CVE-2022-22978 pattern).
  2. The authorization layer is bypassed; the controller executes normally.
  3. Fire the RCE payload (command injection, SpEL, Velocity SSTI, fastjson autoType, XStream, Log4Shell, etc.).
- **Mechanism:** Regex match is performed on the raw path including the newline; Spring's `AntPathMatcher`/dispatcher normalizes it, so deny-rule and routing disagree.
- **Impact:** **Unauthenticated remote code execution** on the server. This is the highest-impact chain because it converts every authenticated RCE finding into a pre-auth one.

## Chain 2 — CSRF-Disabled + Path Traversal Upload → Arbitrary File Write → RCE (Impact: CRITICAL)
**Vulns used:** #56 (CSRF globally disabled) + #9 or #10 (path traversal in upload) 

- **Precondition:** Victim has an authenticated session (or JWT cookie — cookies are attached automatically cross-site).
- **Steps:**
  1. Attacker page submits a cross-site multipart POST to the upload endpoint (no CSRF token required, #56).
  2. Filename contains `../../` traversal (#9/#10) to escape the upload directory.
  3. Write a file to an execution path: webroot (JSP/webshell if JSP processing is on), `~/.ssh/authorized_keys`, cron `/etc/cron.d/`, or overwrite a config the app reloads.
- **Impact:** **Unauthenticated (from attacker's view) arbitrary file write leading to RCE**, executed against any logged-in user who visits the attacker's page.

## Chain 3 — Stored XSS + Non-HttpOnly JWT → Account Takeover (Impact: HIGH)
**Vulns used:** #40 (stored XSS via cookie value) + #11 (JWT cookie without HttpOnly) + #56 (CSRF disabled, used for cookie fixation)

- **Steps:**
  1. Attacker fixes/sets the victim's cookie value to the XSS payload — possible cross-site because CSRF protection is off (#56) or via any subdomain/echo endpoint.
  2. Victim requests the echoing endpoint; stored XSS executes in the victim's browser in the app's origin.
  3. XSS payload reads `document.cookie` — the JWT session cookie is readable because it lacks HttpOnly (#11).
  4. Exfiltrate JWT; replay it as the victim.
- **Impact:** **Full session hijack / account takeover.** Reflected XSS (#39) works too if the attacker can lure the victim to a crafted URL.

## Chain 4 — Reflected-Origin CORS + Cookie Auth → Authenticated Data Exfiltration (Impact: HIGH)
**Vulns used:** #3 (Origin reflected into `Access-Control-Allow-Origin` with `Allow-Credentials: true`) + #11 (JWT in cookie)

- **Precondition:** Victim authenticated (JWT cookie is sent automatically).
- **Steps:**
  1. Victim visits attacker page; page issues `fetch(url, {credentials: 'include'})` to any authenticated GET endpoint with `Origin: https://evil.com`.
  2. Server echoes the Origin and allows credentials, so the browser exposes the full response to attacker JS.
  3. Read any data the victim's account can access (user data, SQLi-queryable endpoints, etc.).
- **Impact:** **Cross-origin theft of authenticated data** without needing XSS. Note #4 (wildcard CORS) is redundant given #3 and is standalone.

## Chain 5 — XXE / Path Traversal File Read → Credential Extraction → Authenticated RCE (Impact: HIGH)
**Vulns used:** #47 (XXE with response echo) or #13 (path traversal file read) → #54 (hardcoded credentials) → RCE endpoints

- **Steps:**
  1. Use echoing XXE (#47 — DocumentBuilder returns parsed entity content) or path traversal (#13) to read `application.properties`/`WebSecurityConfig.java`-derived config and the packaged source/jar.
  2. Extract the hardcoded in-memory credentials (#54) and any DB/secret config.
  3. Authenticate and hit any RCE endpoint (#14–19, #33–35, #41, #8).
- **Impact:** **Authenticated RCE + source/config disclosure**; also enables DB access if JDBC credentials are in the read files.

## Chain 6 — SQL Injection → Credential Dump → Authenticated RCE (Impact: HIGH)
**Vulns used:** #20–24 (any SQLi, e.g. #20 union/error-based) → RCE endpoints

- **Steps:**
  1. Exploit concatenated SQLi (#20/#21) to dump the user table (and any stored tokens).
  2. Log in with recovered credentials (or crack hashes).
  3. Access authenticated RCE/deserialization endpoints.
- **Impact:** **Account takeover → RCE.** Independent of Chain 1; works even if the auth bypass is patched.

## Chain 7 — Deserialization Blacklist Bypass → Reliable RCE (Impact: HIGH)
**Vulns used:** #7 (bypassable blacklist) + #5/#6 (native/Jackson deserialization)

- **Steps:**
  1. The deserialization endpoint applies a class blacklist instead of an allowlist.
  2. Substitute a gadget class not on the blacklist (known bypasses exist for common blocklists: `?` wildcard class names, alternate gadget chains in the classpath — commons-collections, Jdk7u gadget, etc.).
  3. Deliver the payload in the attacker-controlled cookie/parameter.
- **Impact:** Converts the "filtered" deserialization into **dependable pre-auth RCE**; hardens Chains 1/5.

## Chain 8 — SSRF → Internal Credential/Metadata Theft (Impact: HIGH)
**Vulns used:** #25/#27/#28 (full-response SSRF), #26 (`openStream` supports `file://`)

- **Steps:**
  1. Use `/ssrf/HttpURLConnection/vuln` or `/ssrf/urlConnection/vuln` (response body returned to attacker) to hit internal-only services: Spring Actuator, Eureka, config servers, or cloud metadata (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`).
  2. Alternatively use `/ssrf/openStream` with `file:///etc/passwd`, `file:///proc/self/environ` for local secret read.
  3. Use harvested cloud credentials or actuator access for further compromise (env vars often contain DB passwords, API keys).
- **Impact:** **Internal network pivoting, cloud credential theft, local file read** — escalation path to full server compromise.

---

## Standalone (no meaningful chain with the above)
- **#12 Log4Shell, #14 QLExpress, #15/#16 Runtime/ProcessBuilder RCE, #17 JS-engine URL RCE, #18 YAML deserialization, #19 GroovyShell, #33 Velocity SSTI, #34/#35 SpEL, #41 XStream, #8 fastjson** — direct RCEs; they chain only via #55/#54/#20 as the delivery mechanism (already covered in Chains 1/5/6), otherwise standalone.
- **#36/#37/#38 Open redirects** — no OAuth/OAuth-token flow exists in this app to steal; phishing only.
- **#31 DNS-rebinding SSRF** — a variant of the SSRF class; adds nothing the direct SSRFs don't already give.
- **#32 Reflected content-disposition** — header reflection with no demonstrated CRLF; low value.
- **#42–46, #48–53 XXE variants** — same primitive as #47; covered by Chain 5 (the xlsx variants #52/#53 additionally need file-upload delivery, which #9/#10 conveniently provide — a minor sub-chain: upload malicious xlsx via traversal endpoint → XXE file read).
- **#54 Hardcoded credentials** — a precondition/enabler (Chain 5), not a chain on its own.

**Bottom line:** The dominant finding is Chain 1 — the newline auth bypass turns every RCE in this application into pre-auth RCE. Chain 2 is the second priority because it needs nothing but a logged-in victim browsing attacker-controlled content.