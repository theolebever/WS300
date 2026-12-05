# Chained Attack Analysis — Juice Shop

## Chain 1 — Unauthenticated RCE via `eval()` on username (CRITICAL)
**Vulns:** 70 (→ 5, 15, 19 as post-exploitation)
**Precondition:** None (registration is open; the profile route renders user-controlled data without auth).

1. **[70]** Register an account with a username that survives into `eval()` on `/userProfile` (e.g. `'+require("child_process").execSync("...")+'` style payload).
2. Trigger the profile endpoint → arbitrary code execution **in the Node.js server process**.
3. **Post-exploitation:** from RCE, read `ctf.key` **[5]**, the RSA private key in `lib/insecurity.ts` **[15]**, and the HMAC secret **[19]** — now every downstream forgery chain is available with no other bug needed.

**Impact:** Unauthenticated remote code execution on the application server; total compromise including all secrets and the database.

---

## Chain 2 — SQLi login → Zip Slip → RCE (CRITICAL)
**Vulns:** 56 → 51
**Precondition:** None for step 1.

1. **[56]** SQL injection in the login query (`' or 1=1--`) → authenticate as an arbitrary/admin user without credentials.
2. **[51]** As an authenticated user, upload a crafted archive with `../../` entry paths (Zip Slip) → write arbitrary files outside the upload directory (e.g. overwrite a served asset, cron-adjacent path, or the app's own static files).
3. Written file executes in the server's context (or is executed on next restart / by the serving layer).

**Impact:** Unauthenticated-to-RCE chain; account requirement is eliminated by the SQLi.

---

## Chain 3 — JWT forgery → arbitrary account takeover incl. admins (CRITICAL)
**Vulns:** 15 or 19 or 18 or 29 or 28 → 38
**Precondition:** Knowledge of a victim's email address (obtainable from reviews, order histories, or the IDOR in 35).

1. **[15/19]** Forge a token with the hardcoded RSA private key or HMAC secret. Alternates achieving the same: **[18]** alg-confusion/`none` due to unpinned algorithms, **[29]** `jsonwebtoken@0.4.0` signature bypass, **[28]** `express-jwt` auth bypass.
2. Forge a token for the victim's email with any role (including `admin`).
3. **[38]** Call the change-password endpoint with the forged token and **omit** the `currentPassword` parameter → password is changed without the current-password check.
4. Log in as the victim with the new password.

**Impact:** Full account takeover of any user, including administrators, with no interaction from the victim. Five independent vulnerabilities each reach the same impact — treat the JWT trust layer as one systemic critical finding.

---

## Chain 4 — SQLi → TOTP secret extraction → 2FA bypass (CRITICAL)
**Vulns:** 62 (or 56) → 32 → admin login
**Precondition:** Target account has 2FA enabled.

1. **[62]** SQL injection in product search → dump the `Users` table, including the **plaintext TOTP secrets** **[32]**.
2. **[56]** SQLi-bypass the login (password check passes).
3. Compute the current TOTP code from the extracted secret and complete the second factor.

**Impact:** Complete authentication bypass *including 2FA* for any user whose row is dumped — defeats the control that would otherwise stop Chains 2 and 3.

---

## Chain 5 — File disclosure → key theft → JWT forgery (HIGH→CRITICAL)
**Vulns:** 49 or 50 or 24/52 → 15 → 38
**Precondition:** None for 50; 49 and the XXEs may require a session.

1. **[50]** Null-byte poisoning on the file server bypasses the extension allowlist → read arbitrary files (e.g. `encryptionkeys`, source files). Equivalently: **[49]** LFI via the `layout` parameter in `dataErasure`, or **[24/52]** XXE (B2B endpoint or complaint upload) to exfiltrate local files.
2. Extract the hardcoded RSA private key / HMAC secret from source or key directory.
3. **[15]** Forge an admin JWT → **[38]** password reset without current password → full admin takeover.

**Impact:** Three independent primitives (LFI, null-byte read, XXE) all converge on private-key disclosure and then total account compromise.

---

## Chain 6 — Unauthenticated product defacement → admin XSS → admin token theft (HIGH→CRITICAL)
**Vulns:** 72 → 14 → 7 → 10
**Precondition:** None — no account required at any step.

1. **[72]** Product modification endpoint has its authorization check commented out → attacker edits a product's description unauthenticated.
2. **[14]** Inject sanitizer-bypassing HTML/JS into the product description (rendered via `bypassSecurityTrustHtml` in search results).
3. An administrator browsing the catalogue or the admin panel triggers the payload; **[7]** the same payload pattern fires in the administration view.
4. **[10]** The session JWT lives in `localStorage` → payload exfiltrates the admin token to the attacker.

**Impact:** Zero-interaction-to-victim, zero-account attacker → full admin session hijack.

---

## Chain 7 — CSRF → email XSS → admin panel token theft (HIGH)
**Vulns:** 68 + 69/22 → 26/8 → 10
**Precondition:** A logged-in victim visits attacker-controlled content (cookie has no SameSite **[69/22]**, so cross-site sends authenticate).

1. **[68]** CSRF on the profile-update endpoint (no CSRF protection) sets the victim's **email** to a sanitizer-bypassing payload.
2. **[26/8]** The unsanitized email renders as stored XSS in the admin user list.
3. Admin views the user management page → **[10]** JWT stolen from `localStorage` → admin account takeover.

**Impact:** Victim-driven pivot from a regular user to full admin compromise.

---

## Chain 8 — IDOR + CAPTCHA bypass + no rate limit → password reset takeover (HIGH)
**Vulns:** 35 → 54/55/36/37 → 61
**Precondition:** None.

1. **[35]** IDOR on baskets → retrieve other users' order data, harvesting their email addresses and security-question context.
2. **[54/55/36/37]** CAPTCHA is trivially bypassable (answer disclosed in response, replayable, or skipped when no record exists) — removes the anti-automation control.
3. **[61]** No rate limiting on security-question verification → brute-force the answer offline-speed.
4. Reset the victim's password.

**Impact:** Scalable account takeover of arbitrary users; the CAPTCHA and rate-limiting weaknesses exist specifically to make this feasible.

---

## Chain 9 — JSONP/hash disclosure → offline cracking → ATO (HIGH)
**Vulns:** 48 + 47 → 25 + 20
**Precondition:** Victim visits attacker page while authenticated (JSONP is script-includable cross-origin).

1. **[48]** JSONP endpoint on `/currentUser` allows any origin to read the authenticated user's data cross-origin; **[47]** the `fields` parameter additionally exposes the password hash.
2. **[25/20]** Hashes are fast (MD5/unsalted) → offline crack at billions of guesses/sec.
3. Log in with the recovered password (works even where 2FA is absent).

**Impact:** Cross-origin theft + credential recovery = account takeover without touching the server's auth path.

---

## Chain 10 — SSRF via profile image URL, redirect-hardened (HIGH)
**Vulns:** 59 → 23
**Precondition:** Authenticated account (obtainable via 56).

1. **[59]** Set profile image URL to an internal address → server-side fetch (SSRF).
2. **[23]** If an allowlist/SSRF filter is applied, the download helper follows redirects unrestricted → bounce off an attacker-controlled redirect to reach blocked targets (cloud metadata endpoints, internal admin services).

**Impact:** Internal network probing and potential cloud credential theft (e.g. metadata service tokens).

---

## Chain 11 — CI/CD supply-chain compromise (HIGH, different threat model)
**Vulns:** 1 + 2 + 3
**Precondition:** Compromise/typosquatting of the third-party action or the script's upstream host — attacker does not need access to this repo.

1. **[2]** Mutable-tag third-party action is swapped for a malicious version.
2. **[1]** The `curl | sh` script is replaced upstream — no integrity check, executes with full runner privileges.
3. **[3]** The default (write-scoped) `GITHUB_TOKEN` is available to the job → the injected code pushes backdoored commits, exfiltrates repository secrets, and poisons release artifacts.

**Impact:** Full build-pipeline compromise and backdoored releases distributed to all users.

---

## Standalone (no meaningful chain with the above, or already covered)

- **[41]** Unrestricted LLM tool execution → arbitrary discount coupons (financial impact on its own; **[42/43]** chat auth flaws are separate).
- **[58, 77]** Unauthenticated metrics endpoints — business data disclosure on their own.
- **[53]** YAML bomb DoS.
- **[16]** Open redirect (phishing vector only).
- **[63, 64, 65, 66]** NoSQL injections / review forgery — data extraction and integrity issues; don't converge on a higher impact than themselves here.
- **[39, 40]** Password-in-URL and GET-state-change (logging/Referer leakage).
- **[33]** Non-constant-time comparison (timing-only).
- **[44, 67, 78]** Error/stack-trace disclosure (info gain, no escalation demonstrated).
- **[74]** Rate-limit bypass via `X-Forwarded-For` (multiplier, but no single target chain).
- **[31, 4, 21, 30, 12, 57, 76]** Hardening gaps and hardcoded creds — each standalone; **[57]** is superseded by the SQLi in **[56]** which achieves more.

**Note:** The most important systemic observation is that **five independent vulnerabilities (15, 18, 19, 28, 29) each fully break JWT authentication**, and **three independent primitives (49, 50, 24/52) each disclose arbitrary files** — remediation priority should follow the trust-layer and file-access layers, not individual findings.