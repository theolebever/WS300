# Chained Attack Scenarios — Juice Shop

## Chain 1: Unauthenticated Remote Code Execution (CRITICAL)

**Path A: SQLi → eval() RCE**
1. **SQLi in login (48)** — authenticate as any/existing user without credentials (`' or 1=1--` in email field). Yields: valid authenticated session.
2. **Register or update a user with a malicious username** (registration is open), then trigger **`eval()` on username (61)** via `GET /api/userProfile/:id` while authenticated.
3. The server evaluates the username string → arbitrary Node.js execution.

**Impact:** Unauthenticated RCE on the application server. Full system compromise.

**Path B: SQLi → Zip Slip RCE**
1. **SQLi login bypass (48)** → authenticated session (file upload requires auth).
2. **Zip Slip arbitrary file write (43)** — upload a zip with `../../../` entries overwriting a file the server executes or loads (e.g., app JS, startup config).
3. Wait for/trigger reload → code execution as the app user.

**Impact:** Unauthenticated RCE.

---

## Chain 2: Arbitrary File Read → Private Key → JWT Forgery → Full Admin (CRITICAL)

1. **File read** via any of: **XXE (20/44)**, **poison null byte on /ftp (42)**, or **dataErasure `layout` template read (41)**. The `/ftp` directory listing (64) helps discover file paths.
2. Read the server's RSA private key (`privatekey.pem` on disk) or `ctf.key` — the same key hardcoded in the repo (**12, 3**).
3. **Forge an admin JWT (12)** — sign `{"role":"admin","email":"admin@..."}` with the recovered key.
4. With an admin token: read all users/baskets, change any password (**31** — current password not required), exfiltrate the entire user table.

**Impact:** Full admin takeover of any account + total data exfiltration, no credentials needed. Precondition: knowledge of app file paths (obtainable via verbose errors, 67).

---

## Chain 3: JWT Forgery Directly from Source (CRITICAL, precondition: source access)

1. Repo is public/leaked → **hardcoded RSA private key (12)**, or exploit **jsonwebtoken 0.4.0 `alg:none` (23)** / **express-jwt 0.1.3 algorithm restriction failure (24)**.
2. Sign/forgery an admin token offline.
3. Same escalation as Chain 2 step 4: **password change without current password (31)** → takeover of any account, including admin.

**Impact:** Full authentication bypass and account takeover of arbitrary users.

---

## Chain 4: Stored XSS → Admin Session Hijack (HIGH)

1. Plant **stored XSS** via feedback comment (**4/5**), product description (**11**), or registration email (**22** — email is rendered in the admin panel, **6**).
2. Admin views the Feedback/Administration page → payload executes in their browser. XSS filter is disabled (**69**) and the legacy sanitizer is bypassable (**25**), so payload survival is reliable.
3. Session token cookie lacks httpOnly (**19/60**) → JavaScript exfiltrates the token.
4. Replay token → full admin session.

**Impact:** Admin account takeover. Precondition: admin/employee views the poisoned page.

---

## Chain 5: CAPTCHA Bypass + Security-Answer Brute Force → Account Takeover (HIGH)

1. **CAPTCHA answer disclosed in API response (30/46)** or verification skipped when no captcha exists (**47**) → automation is unthrottled.
2. **No rate limiting on security answer verification (53)**, plus non-constant-time comparison (**54**) → brute-force the victim's security answer.
3. Answer correct → password reset flow completes.

**Impact:** Account takeover of any user whose security question is guessable. Precondition: victim email + knowledge of their security question (often disclosed during reset flow).

---

## Chain 6: Search SQLi → DB Dump → 2FA Bypass (HIGH)

1. **SQLi in product search (55)** → extract the users table.
2. Dump yields **unsalted MD5 password hashes (21)** → crack offline; and **plaintext TOTP secrets (27)** → compute valid TOTP codes.
3. Log in with cracked password; even if 2FA is enabled, generate the current code. Missing rate limit on TOTP (**26**) covers any residual guessing.

**Impact:** Account takeover including 2FA-protected accounts, plus full user data exfiltration.

---

## Chain 7: JSONP + Hash Disclosure → Cross-Origin Account Takeover (HIGH)

1. Victim is logged in and visits attacker page; **JSONP endpoint (39)** with victim's cookies leaks their data cross-origin; **unrestricted `fields` param (40)** includes the password hash.
2. **Unsalted MD5 (21)** → crack offline.
3. Log in as victim.

**Impact:** Account takeover driven from a malicious third-party page. Precondition: victim logged in and lured to attacker page; permissive CORS (**66**) further eases cross-origin reads.

---

## Chain 8: CI Supply Chain → Production Compromise (HIGH)

1. **Mutable third-party Action tag (1)** — attacker pushes a malicious commit to the tagged ref.
2. **Remote shell script without integrity check (2)** — attacker controls the script content.
3. CI executes attacker code → steals repo secrets including **`ctf.key` (3)** and **cookie signing secret (70)** → forge JWTs (Chain 3) or poison build artifacts deployed to production.

**Impact:** RCE in the build pipeline and, transitively, in production. Precondition: write access to the referenced upstream repo/tag.

---

## Chain 9: Financial Fraud via Coupon + Basket IDOR (HIGH)

1. **Unauthenticated LLM `generateCoupon` (34 — chat auth uses unverified JWT claims — or 33)** → mint arbitrary-discount coupons.
2. **Basket IDOR (29)** → access/manipulate other users' baskets; **coupon IDOR (37)** → apply coupons to any basket.
3. Complete checkout at near-zero price on someone else's order context.

**Impact:** Arbitrary financial manipulation / fraud.

---

## Standalone (no meaningful chain with the above, or only marginal)

- **Client-side only issues (8, 9, 7):** broken guards in Angular — no server impact alone.
- **Reflected XSS in search (10):** works alone; chains into Chain 4 only if a session token can be stolen (token cookie is non-httpOnly, so it's a delivery vector, but stored XSS is strictly better).
- **SSRF via imageUrl (51):** no internal targets confirmed in this app.
- **Open redirects (17, 52):** phishing only.
- **NoSQL `$where` injections (56, 57):** blind data extraction alone; could feed Chain 6 but SQLi (55) is strictly superior.
- **Review forgery (38), review NoSQL update (58):** integrity issues, no escalation.
- **DoS: YAML billion laughs (45).**
- **Info disclosure: metrics (50, 71), support logs (68), verbose errors (67), appConfiguration (28)** — 28/67 are useful reconnaissance for Chains 1–2 but not escalatory by themselves.
- **Rate-limit bypass via X-Forwarded-For (65):** amplifier for Chains 5/6.
- **CSRF on profile update (59), CSP header injection (62), weak MD5 usage (15), hardcoded HMAC secret (16), password in URL (32), LLM error disclosure (36), unauthenticated product modification (63).**

**Highest-priority fixes:** 48, 61, 43, 12/23/24, 20/41/42, 31 — these alone collapse the entire security model.