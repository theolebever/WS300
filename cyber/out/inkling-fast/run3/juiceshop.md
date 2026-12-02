
## .github/workflows/ci.yml



## Dockerfile

### [MEDIUM] Unpinned/floating versions for globally installed build tools
- **File**: `Dockerfile:6`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-1357 (Improper Control of Generation of Code)
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
```
- **Explanation**: The `^6.0.3` range means the build pulls whatever the latest compatible typescript is at build time. A compromised or malicious new release published to the npm registry would be installed and executed during the build, executing arbitrary code in the build environment and potentially in the final image. The same pattern exists at line 20 (`@cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION` with `'^2.0.0||^3.0.0||^4.0.0'`). Pinning exact versions (and ideally using lockfiles/integrity hashes) would prevent this.

### [MEDIUM] Build context copied wholesale into the image
- **File**: `Dockerfile:2`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: The entire build context is copied into the installer stage and then into the final image via `COPY --from=installer --chown=65532:0 /juice-shop .` (line 39). If no `.dockerignore` excludes it, local files such as `.env`, credentials, private keys, `.git/` history, or CI tokens present in the working directory are baked into the image layers and shipped to anyone who pulls it. A `.dockerignore` (or a more selective `COPY`) is required to prevent this.

### [LOW] Group-0 (root) write access on copied directories
- **File**: `Dockerfile:13`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 ftp/ frontend/dist/ logs/ data/ i18n/
RUN chmod -R g=u ftp/ frontend/dist/ logs/ data/ i18n/
```
- **Explanation**: Directories are chgrp'd to group 0 (root) and group permissions are set equal to the owner's permissions. Since the files are owned by root in the installer stage, group root gains the same access as the owner. This is not directly exploitable by the runtime user (65532), but it widens the set of principals with write access to application data/logs and is inconsistent with the least-privilege intent of running as uid 65532.

_No vulnerabilities found._

## ctf.key

### [HIGH] Hardcoded secret key in source tree
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a plaintext credential/key with no access controls or rotation metadata. Anyone who can read the repository or deployment artifact can use it, so the key should be removed from source control, rotated, and supplied via a secrets manager or environment-specific configuration.

## data/static/securityQuestions.yml

_No vulnerabilities found._

## frontend/src/app/about/about.component.ts

### [SEVERITY] Stored XSS via unsanitized feedback comment rendered with bypassSecurityTrustHtml
- **File**: `frontend/src/app/about/about.component.ts:117`
- **CWE**: CWE-79
- **Evidence**:
```
feedbacks[i].comment = `<figcaption><p class="feedback-comment">${
  feedbacks[i].comment
}</p><div class="feedback-stars">(${this.stars[feedbacks[i].rating]})</div></figcaption>`
feedbacks[i].comment = this.sanitizer.bypassSecurityTrustHtml(
  feedbacks[i].comment
)
```
- **Explanation**: The `comment` field from the feedback service is interpolated directly into an HTML string and then explicitly marked as trusted via `bypassSecurityTrustHtml`, which disables Angular's built-in XSS sanitization. Any attacker who can submit a feedback comment (e.g., via the feedback endpoint) can inject arbitrary HTML/JavaScript (e.g., `<img src=x onerror=...>` or `<script>`-equivalent payloads) that will execute in the browser of every user viewing the About page. This is a stored XSS with full impact on the victim's session/account. The fix is to render the comment as plain text (e.g., via interpolation or `[innerHTML]` with the default sanitizer) and only sanitize/trust the static markup, never the user-controlled content.

## frontend/src/app/administration/administration.component.ts

### [HIGH] XSS via `bypassSecurityTrustHtml` on user-controlled email and feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Both the user's email and the feedback comment are attacker-controllable values (users can register/edit their email; feedback is user-submitted). They are wrapped in `bypassSecurityTrustHtml`, which disables Angular's HTML sanitization, and are rendered as trusted HTML in the template. An attacker can submit a feedback comment or set an email containing HTML/JavaScript (e.g., `<img src=x onerror=...>` or `<script>`-style payloads) that executes in the browser of any administrator viewing the administration page, enabling session theft, account compromise, or actions performed as the admin.

### [HIGH] XSS via `bypassSecurityTrustHtml` on feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Feedback comments are user-supplied input. Bypassing sanitization means any HTML/JS embedded in a comment is rendered as trusted markup in the admin table/dialog, allowing stored XSS against administrators.

_No vulnerabilities found._

## frontend/src/app/app.guard.ts

### [HIGH] Client-side authorization based on unverified JWT payload
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-863 (Incorrect Authorization)
- **Evidence**:
```
const payload = this.loginGuard.tokenDecode()
if (payload?.data && payload.data.role === roles.admin) {
  return true
}
```
and
```
payload = jwtDecode(token)
```
- **Explanation**: `jwtDecode` only base64-decodes the token; it never verifies the signature, issuer, or expiry. The guard trusts whatever `role` claim is present in the token stored in `localStorage`. An attacker can craft a self-signed JWT with `{"data":{"role":"admin"}}` (or `accounting`), place it in `localStorage`, and pass `AdminGuard`/`AccountingGuard`, gaining access to admin/accounting UI routes. Client-side guards are not a security boundary, but as written the guard itself is the only access control for these routes and it is trivially bypassable.

### [MEDIUM] LoginGuard checks only token presence, not validity or expiry
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-613 (Insufficient Session Expiration) / CWE-863
- **Evidence**:
```
if (localStorage.getItem('token')) {
  return true
}
```
- **Explanation**: Any non-empty string in `localStorage.getItem('token')` grants access — the token is never decoded, signature-checked, or checked for expiry. Expired, malformed, or fabricated tokens all pass the login guard, so protected routes are reachable without a valid session.

_No other vulnerabilities found._

## frontend/src/app/app.routing.ts

### [HIGH] Unauthenticated access to Score Board route
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
}, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The `score-board` route has no `canActivate` guard, unlike the `administration` route which uses `AdminGuard`. Any unauthenticated user can navigate to `/score-board` and load the ScoreBoardComponent, exposing score/challenge data that should be restricted.

### [HIGH] Unauthenticated access to Web3 Sandbox route
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
}, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The `web3-sandbox` route has no `canActivate` guard. Any unauthenticated user can load the Web3SandboxModule and interact with the sandbox, bypassing the intended access restrictions.

### [HIGH] Unauthenticated access to Token Sale route via hardcoded matcher
- **File**: `frontend/src/app/app.routing.ts:267`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line tokenSaleChallenge
  matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
  component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
}, // vuln-code-snippet neutral-line tokenSaleChallenge
```
- **Explanation**: The `tokenMatcher` matches a hardcoded path (`token1(...) + (36669).toString(36) + token2(...) + (10).toString(36)`) and the route has no `canActivate` guard. Any unauthenticated user who navigates to the matching path can load the TokenSaleComponent and interact with the token sale, bypassing the intended authentication/authorization checks.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Reflected XSS via search query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is taken directly from the URL, trimmed, and passed through `bypassSecurityTrustHtml`, which disables Angular's built-in HTML sanitization. The value is then bound (via `searchValue`) into the template, allowing an attacker to craft a link such as `/search-result?q=<img src=x onerror=...>` that executes arbitrary JavaScript in the victim's session when the page is rendered.

### [HIGH] Stored/reflected XSS via product description
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned from the backend are marked as trusted HTML without sanitization. Any attacker-controlled content in a product description (e.g., via the REST API) is rendered as raw HTML, enabling stored XSS that executes in the browser of any user viewing the search results.

## lib/insecurity.ts



## lib/utils.ts

### [MEDIUM] Unvalidated URL fetch with redirect following (SSRF) in `download`/`downloadToFile`
- **File**: `lib/utils.ts:115`
- **CWE**: CWE-918
- **Evidence**:
```
const download = async (url: string, options: DownloadOptions, redirectsLeft = 10): Promise<Buffer> => {
    return await new Promise((resolve, reject) => {
      const client = url.startsWith('https:') ? https : http
      client.get(url, { agent: options.agent }, (res) => {
        const status = res.statusCode ?? 0
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume()
          if (redirectsLeft > 0) {
            download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
          } else {
```
- **Explanation**: The function fetches an arbitrary URL with no host/scheme allowlist and follows up to 10 redirects to any location (including internal/metadata endpoints), then `downloadToFile` writes the response body to a file. If the URL is influenced by an attacker, this can be used to reach internal services (SSRF) and persist attacker-controlled content to disk.

### [LOW] Weak URL validation in `isUrl`
- **File**: `lib/utils.ts:36`
- **CWE**: CWE-20
- **Evidence**:
```
export const isUrl = (url: string) => {
    return url.startsWith('http')
}
```
- **Explanation**: `startsWith('http')` accepts non-URL strings such as `httpfoo` and any scheme-like prefix, so it cannot be relied on to distinguish real http(s) URLs from other input. Callers using it to gate outbound requests or redirects may be bypassed.

## lib/xml.ts

### [HIGH] Intentional XXE via external entity loading and filesystem input providers
- **File**: `lib/xml.ts:21`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
```
```
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: `xmlRegisterFsInputProviders()` grants the WASM parser host filesystem access, and the parse options (`XML_PARSE_NOENT`, `XML_PARSE_DTDLOAD`) enable entity substitution and external DTD loading. An attacker-controlled XML document can therefore reference external entities (e.g., `file:///etc/passwd`) and have their contents inlined into the parsed output. Note this is explicitly intentional in this codebase ("required for the XXE challenges"), so it is a deliberate training/CTF weakness rather than an accidental defect — but as written it is a real, exploitable XXE and must not be shipped in a production context. The `vm` sandbox and timeout only mitigate entity-expansion bombs, not external-entity file disclosure.

### [LOW] `new Function` dynamic import bypasses static analysis / tsc transform
- **File**: `lib/xml.ts:12`
- **CWE**: CWE-94 (Improper Control of Code Generation) — low severity, intentional
- **Evidence**:
```
const dynamicImport = new Function('specifier', 'return import(specifier)') as (specifier: string) => Promise<any>
```
- **Explanation**: The `Function` constructor hides the dynamic `import()` from the CommonJS down-level transform. The specifier is a hardcoded literal at both call sites, so there is no injection path today; it is a code-smell/maintainability concern rather than an exploitable flaw.

_No other vulnerabilities found._

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (weakPasswordChallenge)
- **File**: `models/user.ts:73`
- **CWE**: CWE-916
- **Evidence**:
```
  set (clearTextPassword: string) {
    this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
  }
```
- **Explanation**: The password is stored using `security.hash()`, which in this challenge configuration uses a weak/fast hash (e.g., MD5/SHA-1-class) rather than a strong adaptive KDF such as bcrypt/scrypt/Argon2. An attacker who obtains the `Users` table (or any dump/backup) can crack stored credentials offline at high speed, recovering plaintext passwords and enabling account takeover.

### [HIGH] Stored XSS via legacy sanitization of username/email (persistedXssUserChallenge)
- **File**: `models/user.ts:49`
- **CWE**: CWE-79
- **Evidence**:
```
  set (username: string) {
    if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
      username = security.sanitizeLegacy(username)
    } else {
      username = security.sanitizeSecure(username)
    }
    this.setDataValue('username', username)
  }
```
- **Explanation**: When the persisted-XSS challenge is enabled, user-controlled `username` (and `email`, line 60-66) is passed through `security.sanitizeLegacy()`, which is an incomplete/legacy sanitizer that does not reliably neutralize HTML/JS payloads. An attacker can register or update a profile with a payload such as `<iframe src="javascript:alert(`xss`)">` (the exact string the challenge checks for in the email setter), which is then stored and rendered to other users, executing attacker-controlled script in their browsers (stored XSS).

## package.json

### [HIGH] Outdated, known-vulnerable `jsonwebtoken` (0.4.0)
- **File**: `package.json:122`
- **CWE**: CWE-327 / CWE-347
- **Evidence**:
```
"jsonwebtoken": "0.4.0",
```
- **Explanation**: jsonwebtoken 0.4.0 is a long-EOL release predating the security fixes in the 8.x/9.x line (algorithm-confusion and signature-verification hardening). Applications using it for JWT verification/signing are exposed to weak/incorrect token validation and known cryptographic weaknesses. It should be upgraded to a current, maintained release.

### [HIGH] Outdated, known-vulnerable `express-jwt` (0.1.3)
- **File**: `package.json:109`
- **CWE**: CWE-287 / CWE-347
- **Evidence**:
```
"express-jwt": "0.1.3",
```
- **Explanation**: express-jwt 0.1.3 is an ancient, unmaintained release with known authentication/authorization weaknesses (improper token handling and lack of modern verification options). It should be replaced with a current release (e.g., express-jwt 8.x) or an equivalent maintained middleware.

### [MEDIUM] Outdated `sanitize-html` (1.4.2)
- **File**: `package.json:135`
- **CWE**: CWE-79
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: sanitize-html 1.4.2 is a very old release with known XSS-bypass/sanitization gaps fixed in later versions. Any user-controlled HTML passed through it may not be safely sanitized, enabling stored/reflected XSS. It should be upgraded to a current release.

### [MEDIUM] Outdated `js-yaml` (3.14.0)
- **File**: `package.json:121`
- **CWE**: CWE-502
- **Evidence**:
```
"js-yaml": "^3.14.0",
```
- **Explanation**: js-yaml 3.x is end-of-life and is not receiving security fixes; the 4.x line addresses known deserialization/parsing weaknesses. Parsing untrusted YAML with this version is risky. It should be upgraded to js-yaml 4.x.

### [LOW] Outdated `helmet` (4.6.0)
- **File**: `package.json:118`
- **CWE**: CWE-16
- **Evidence**:
```
"helmet": "^4.6.0",
```
- **Explanation**: helmet 4.x is EOL and lacks the security-header defaults and fixes present in current releases (e.g., CSP/HSTS/frame-ancestors improvements). This weakens the application's default security posture. It should be upgraded to a current helmet release.

### [LOW] Outdated `i18n` (0.11.1)
- **File**: `package.json:120`
- **CWE**: CWE-94
- **Evidence**:
```
"i18n": "^0.11.1",
```
- **Explanation**: i18n 0.11.1 is an old, unmaintained release with known issues in message interpolation/rendering. It should be upgraded to a current release to avoid injection/rendering weaknesses in localized content.

## routes/2fa.ts



## routes/appConfiguration.ts

### [HIGH] Sensitive application configuration disclosed to clients
- **File**: `routes/appConfiguration.ts:11`
- **CWE**: CWE-200
- **Evidence**:
```
const safeConfig = structuredClone(config.util.toObject(config))
if (safeConfig.application?.chatBot) {
  delete safeConfig.application.chatBot.llmApiUrl
}
res.json({ config: safeConfig })
```
- **Explanation**: The handler serializes the entire loaded configuration object and returns it to the caller, removing only `application.chatBot.llmApiUrl`. Any other secrets or sensitive settings present in config (database credentials, tokens, keys, internal URLs, feature flags, etc.) are exposed to whoever can reach this endpoint. Unless the route is strictly authenticated and authorized, an attacker can enumerate the full application configuration and reuse the leaked values to access services or bypass controls.

## routes/basket.ts

### [HIGH] Missing authorization check on basket retrieval (IDOR)
- **File**: `routes/basket.ts:19`
- **CWE**: CWE-639
- **Evidence**:
```
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler fetches and returns the basket for whatever `id` is supplied in the URL without verifying that the authenticated user owns that basket. The `challengeUtils.solveIf(...)` condition only decides whether to mark the basket-access challenge solved; it does not gate the response. An attacker can enumerate basket IDs and read other users' basket contents (products/items) by requesting `/basket/<id>`.

## routes/captcha.ts

### [HIGH] CAPTCHA answer returned to the client
- **File**: `routes/captcha.ts:31`
- **CWE**: CWE-200
- **Evidence**:
```
const captcha = {
  captchaId,
  captcha: expression,
  answer
}
...
res.json(captcha)
```
- **Explanation**: The endpoint builds the CAPTCHA and immediately returns the full object, including `answer`, to the caller. Any client can fetch the CAPTCHA and read the expected answer, then submit it to `verifyCaptcha`, completely defeating the CAPTCHA control. The answer should never be sent to the client; only the expression/id should be returned, and verification should compare the submitted answer server-side.

## routes/changePassword.ts

### [HIGH] Current password verification is optional, allowing unauthenticated-by-knowledge password change
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The check only runs when `currentPassword` is present in the query. An attacker who has a valid session token (e.g., via a stolen/leaked token, or any authenticated user) can omit `current` entirely and the condition short-circuits, skipping verification. The route then proceeds to overwrite the account password with an attacker-chosen value. This is a broken access-control/authentication flaw: any authenticated user can change their own password without knowing the current one, and the challenge logic at line 54 (`!currentPassword`) confirms this is an intended-but-insecure bypass path.

### [MEDIUM] Sensitive credentials transmitted in the URL query string
- **File**: `routes/changePassword.ts:14-17`
- **CWE**: CWE-598 (Use of GET Request Method with Sensitive Query Strings)
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
const repeatPassword = query.repeat
```
- **Explanation**: Both the current and new passwords are passed as URL query parameters. Query strings are recorded in server access logs, proxy/CDN logs, browser history, and `Referer` headers, exposing credentials to anyone with log access or network visibility. Passwords should be sent in the request body (e.g., POST body) over TLS.

### [MEDIUM] Full user object (including password hash) returned in the response
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
res.json({ user })
```
- **Explanation**: `user` is the full Sequelize model instance, which includes the stored password hash (and any other sensitive attributes). Returning it to the client discloses the credential hash to the caller, enabling offline brute-force/cracking of the account and leaking other user data. Only non-sensitive fields should be serialized.

## routes/chat.ts

### [HIGH] Unvalidated discount in generateCoupon tool allows arbitrary-value coupons
- **File**: `routes/chat.ts:182`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-841
- **Evidence**:
```
execute: async ({ discount }) => {
  challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10)
  challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50)
  const couponCode = security.generateCoupon(discount)
  return { couponCode, discount }
}
```
- **Explanation**: The tool's input schema only declares `discount` as a `z.number()` with no minimum/maximum bound, and the execute handler performs no server-side validation of the discount (the 10% cap exists only in the system prompt, which is advisory and can be overridden by prompt injection). An attacker who prompt-injects the chatbot (or otherwise steers the LLM) can cause it to call `generateCoupon` with an arbitrary discount (e.g., 90 or 100), and the server will issue a coupon for that value. The system prompt's "maximum 10%" rule is not enforced, so the coupon policy is entirely bypassable.

### [MEDIUM] Order ownership check relies on masked-email equality, enabling cross-account order access
- **File**: `routes/chat.ts:166`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
const order = await db.ordersCollection.findOne({ orderId })

if (!order) return { error: 'Order not found' }
if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }

return order
```
- **Explanation**: Ownership is verified by comparing the order's stored email against the caller's email with vowels replaced by `*`. Distinct emails can mask to the same string (e.g., `ja@x.com` and `jo@x.com` both become `j*@x.com`), so an authenticated user whose masked email collides with a victim's order email will pass the check and receive the victim's full order record (including PII). The check should compare the order's owner identifier (e.g., user ID) rather than a lossy masked-email string.

### [LOW] Internal LLM error details written to the client
- **File**: `routes/chat.ts:260`
- **CWE**: CWE-209 (Information Exposure Through Error Message)
- **Evidence**:
```
case 'error':
  res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
  break
```
- **Explanation**: The raw error object/message from the LLM provider is serialized into the SSE stream and sent to the client. Provider errors can contain internal details (endpoint, request metadata, upstream messages), leaking information to unauthenticated or low-privilege callers. The client should receive a generic error message while the detailed error is logged server-side only.

## routes/coupon.ts

### [MEDIUM] Missing authorization/ownership check on basket coupon update
- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639
- **Evidence**:
```
const basket = await BasketModel.findByPk(id)
if (!basket) {
  next(new Error(`Basket with id=${id} does not exist.`))
  return
}

await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The route uses the client-supplied `id` to load and update a basket without verifying that the current user owns or is authorized to modify that basket. An attacker can enumerate/guess basket IDs and overwrite another user's coupon (or clear it by submitting an invalid coupon), causing integrity loss and unauthorized state changes.

## routes/createProductReviews.ts

### [HIGH] Missing authentication/authorization for review creation
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-306
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
challengeUtils.solveIf(
  challenges.forgedReviewChallenge,
  () => user?.data?.email !== req.body.author
)

try {
  await reviewsCollection.insert({
    product: req.params.id,
    message: req.body.message,
    author: req.body.author,
```
- **Explanation**: The handler never requires an authenticated user. `user` may be `undefined`, and `challengeUtils.solveIf(...)` only solves a challenge; it does not gate the insert. Any unauthenticated or authenticated request can reach `reviewsCollection.insert(...)` and create a review.

### [MEDIUM] Arbitrary author impersonation / forged reviews
- **File**: `routes/createProductReviews.ts:26`
- **CWE**: CWE-284
- **Evidence**:
```
author: req.body.author,
```
- **Explanation**: The review author is taken directly from the request body with no check that it matches the authenticated user's email. An attacker can submit a review attributed to any email/user, forging reviews and misrepresenting the source of feedback.

## routes/currentUser.ts

### [HIGH] Arbitrary field selection exposes sensitive user data (password hash)
- **File**: `routes/currentUser.ts:29-33`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```
const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []
...
if (requestedFields.length > 0) {
  // When fields are specified, return only those fields
  for (const field of requestedFields) {
    if (user?.data[field as keyof typeof user.data] !== undefined) {
      baseUser[field] = user?.data[field as keyof typeof user.data]
    }
  }
}
```
- **Explanation**: The `fields` query parameter is used verbatim as a key into the full user record with no allowlist. An authenticated attacker can request `?fields=password` (or any other sensitive attribute such as `password`, `resetToken`, etc.) and the server will copy it into the JSON response. The code even explicitly solves the `passwordHashLeakChallenge` when `response.user.password` is present, confirming the password hash is returned to the client. This leaks credential material (password hash) to any logged-in user, enabling offline cracking and account compromise.

### [MEDIUM] JSONP endpoint leaks authenticated user data cross-origin
- **File**: `routes/currentUser.ts:54-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-352 (Cross-Site Request Forgery context)
- **Evidence**:
```
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: When a `callback` query parameter is present, the response is served as JSONP, which is executable cross-origin JavaScript. Any third-party page can embed this endpoint and read the authenticated user's data (email, lastLoginIp, profileImage, and any fields requested via `fields`), bypassing same-origin policy. The code unconditionally solves the `emailLeakChallenge` here, confirming the intentional cross-origin data exposure.

## routes/dataErasure.ts

### [HIGH] Local file read via unvalidated `layout` parameter (path traversal)
- **File**: `routes/dataErasure.ts:104`
- **CWE**: CWE-22
- **Evidence**:
```
if (req.body.layout && utils.isChallengeEnabled(challenges.lfrChallenge)) {
  const filePath: string = path.resolve(req.body.layout).toLowerCase()
  const isForbiddenFile: boolean = (filePath.includes('ftp') || filePath.includes('ctf.key') || filePath.includes('encryptionkeys'))
  if (!isForbiddenFile) {
    res.render('dataErasureResult', {
      ...req.body,
      ...themeVars
    }, (error, html) => {
```
- **Explanation**: `req.body.layout` is passed straight into `res.render()` (via the spread of `req.body`), which Express uses as the view layout. The only guard is a substring blocklist on the resolved path (`ftp`, `ctf.key`, `encryptionkeys`). An attacker can supply any other absolute or relative path (e.g. `/etc/passwd`, `../../config/config.json`, application source files) that does not contain those substrings, and the server will render the file as the layout, exfiltrating its contents in the response (the first 100 chars are sent back). The blocklist is trivially bypassed (e.g. `/etc/passwd`, `/proc/self/environ`, or any path not containing the forbidden substrings), and `path.resolve` does not confine the path to an allowed directory.

### [MEDIUM] Unvalidated request body spread into template rendering (potential XSS / template injection)
- **File**: `routes/dataErasure.ts:108`
- **CWE**: CWE-79
- **Evidence**:
```
res.render('dataErasureResult', {
  ...req.body,
  ...themeVars
}, (error, html) => {
```
- **Explanation**: The entire `req.body` (including attacker-controlled `email`, `securityAnswer`, and `layout`) is merged into the render context. Any fields rendered unescaped in the `dataErasureResult` view (or used as the layout) are attacker-controlled, enabling reflected XSS and template/layout injection. The `layout` key in particular is consumed by Express as the layout path, which is the primary LFR vector above.

## routes/fileServer.ts

### [MEDIUM] Path traversal via backslash / absolute path bypass of the forward-slash check
- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22
- **Evidence**:
```
if (!file.includes('/')) {
  verify(file, res, next)
} else {
  res.status(403)
  next(new Error('File names cannot contain forward slashes!'))
}
```
```
res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The only traversal guard is a rejection of the forward slash character. On Windows, `\` is a valid path separator, so a value like `..\..\secret.md` contains no `/`, passes the `.md`/`.pdf` allowlist, and `path.resolve('ftp/', '..\\..\\secret.md')` resolves outside the `ftp/` directory. Likewise, an absolute Windows path such as `C:\Windows\file.md` contains no `/`, ends with `.md`, and `path.resolve` returns the absolute path unchanged, so `res.sendFile` serves an arbitrary file outside the intended directory. `res.sendFile` is called without a `root` option, so nothing constrains the resolved path to `ftp/`. An attacker can read arbitrary `.md`/`.pdf` files (and `incident-support.kdbx`) outside the intended directory on Windows deployments.

### [LOW] Allowlist check applied before null-byte truncation
- **File**: `routes/fileServer.ts:26-32`
- **CWE**: CWE-20
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
  file = security.cutOffPoisonNullByte(file)
  ...
  res.sendFile(path.resolve('ftp/', file))
}
```
- **Explanation**: The extension allowlist is evaluated on the raw, untruncated string, and only afterwards is the value truncated at a null byte. A value such as `foo.pdf\0.md` passes the `.md` check and is then truncated to `foo.pdf`, meaning the file actually served is not the file the allowlist was validated against. This is mostly benign here (the truncated result is still an allowlisted extension), but it is a fragile ordering that can be abused to reach files the checker did not intend to authorize, and it should be fixed by truncating first and then validating.

## routes/fileUpload.ts

### [HIGH] Zip extraction path traversal via weak prefix check
- **File**: `routes/fileUpload.ts:31-34`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```
const absolutePath = path.resolve('uploads/complaints/' + fileName)
...
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: The guard uses `String.prototype.includes` against the resolved cwd instead of a proper prefix/boundary check. A resolved path like `/app-evil/x` (or any sibling directory whose name starts with the cwd string, e.g. cwd `/app` and target `/app-evil/...`) passes the `includes('/app')` test even though it is outside `uploads/complaints/`. An attacker who can upload a crafted `.zip` (with entries containing `../` path segments) can write attacker-controlled file contents to arbitrary locations within the process's filesystem prefix (e.g., sibling directories of the app, or `ftp/legal.md`-adjacent paths), potentially overwriting application files or other writable content. The write target is also re-concatenated unresolved (`'uploads/complaints/' + fileName`) rather than using the validated `absolutePath`, compounding the mismatch.

### [MEDIUM] XXE / YAML bomb handling relies on challenge-gated code paths
- **File**: `routes/fileUpload.ts:77-96` and `routes/fileUpload.ts:109-129`
- **CWE**: CWE-611 / CWE-400
- **Evidence**:
```
const xmlString = await parseXmlString(data)
...
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: These handlers intentionally exercise XML parsing and YAML loading of attacker-controlled buffers. `parseXmlString` is invoked on raw uploaded XML (XXE file disclosure) and `yaml.load` on raw uploaded YAML (billion-laughs / resource exhaustion). The `vm` sandbox is not a security boundary (it shares the process and `yaml` is loaded into the sandbox), and the 2000 ms timeout does not reliably bound memory/CPU consumption from a YAML bomb. If these code paths are reachable in a production deployment (rather than only as an intentionally vulnerable training environment), an unauthenticated uploader can disclose local files via XXE or cause denial of service via YAML bombs.

_Note: This file is part of an intentionally vulnerable training application (OWASP Juice Shop), where the XXE/YAML/file-write behaviors are deliberate challenges. The path-traversal weakness above is a genuine logic flaw in the guard itself, not merely the intended challenge._

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA answer returned to the client
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
const imageCaptcha = {
  image: captcha.data,
  answer: captcha.text,
  UserId: user.data.id
}
const imageCaptchaInstance = ImageCaptchaModel.build(imageCaptcha)
await imageCaptchaInstance.save()
res.json(imageCaptcha)
```
- **Explanation**: The JSON response includes the plaintext `answer` (`captcha.text`) alongside the image. Any client (or attacker who can reach this endpoint) can read the answer directly from the response and submit it, completely defeating the CAPTCHA.

### [HIGH] CAPTCHA verification bypass when unauthenticated or no captcha exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
const UserId = user ? user.data ? user.data.id : undefined : undefined
const captchas = await ImageCaptchaModel.findAll({
  limit: 1,
  where: {
    UserId,
    createdAt: { [Op.gt]: new Date(Date.now() - 300000) }
  },
  order: [['createdAt', 'DESC']]
})
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
}
```
- **Explanation**: When the request is unauthenticated, `UserId` is `undefined`, and Sequelize ignores `undefined` values in `where`, so the query matches any recent captcha (or none). If no captcha is found (`!captchas[0]`), the middleware calls `next()` and lets the request through — the CAPTCHA is effectively optional. Additionally, an unauthenticated attacker can match against another user's recent captcha, and since the answer is exposed via the creation endpoint, the check is trivially bypassed. Captchas are also never invalidated after use, allowing replay.

## routes/login.ts

### [CRITICAL] SQL injection in login query via unsanitized email interpolation
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: `req.body.email` is concatenated directly into a raw SQL string without parameterization or escaping. An attacker can submit a crafted email (e.g. `' OR '1'='1` or a UNION/boolean-based payload) to bypass authentication, enumerate users, or read/modify data. The password is hashed before interpolation, but the email is attacker-controlled raw input, so the injection is fully exploitable. This can lead to unauthorized account access (including admin accounts) and full account takeover.

### [MEDIUM] Hardcoded credentials in challenge verification
- **File**: `routes/login.ts:59-65`
- **CWE**: CWE-798
- **Evidence**:
```
challengeUtils.solveIf(challenges.weakPasswordChallenge, () => { return req.body.email === 'admin@' + config.get<string>('application.domain') && req.body.password === 'admin123' })
challengeUtils.solveIf(challenges.loginSupportChallenge, () => { return req.body.email === 'support@' + config.get<string>('application.domain') && req.body.password === 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P' })
```
- **Explanation**: Real-looking credentials (including the admin password `admin123`) are hardcoded in source. Anyone with repository access can log in as these accounts. (Note: this file is part of the intentionally vulnerable OWASP Juice Shop training application, where these values are deliberate challenge fixtures; in a production deployment they must not ship.)

## routes/metrics.ts

### [HIGH] Unauthenticated metrics endpoint exposes internal application data
- **File**: `routes/metrics.ts:84`
- **CWE**: CWE-200
- **Evidence**:
```
export function serveMetrics () {
  return async (req: Request, res: Response, next: NextFunction) => {
    challengeUtils.solveIf(challenges.exposedMetricsChallenge, () => {
      ...
    })
    res.set('Content-Type', register.contentType)
    res.end(await register.metrics())
  }
}
```
- **Explanation**: The handler serves the full Prometheus registry (`register.metrics()`) with no authentication or authorization check. The registry includes internal gauges such as total registered users, wallet balance totals, order/review/feedback/complaint counts, cheat score, and challenge progress. Any unauthenticated network client can scrape this endpoint and learn sensitive operational/business data (user counts, financial balances, cheating/accuracy metrics), aiding reconnaissance and targeted attacks.

### [MEDIUM] Unbounded Prometheus label cardinality from attacker-controlled file MIME type
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
if (file != null) {
  res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
}
```
- **Explanation**: `file.mimetype` is attacker-controlled (derived from the uploaded file's declared MIME type) and is used directly as a Prometheus label value. An attacker can upload files with many distinct MIME types, causing the counter to create an unbounded number of label combinations. This inflates memory and the size of the `/metrics` output, degrading the metrics endpoint and the process (cardinality-based denial of service).

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery via unvalidated user-supplied image URL
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```
const url = req.body.imageUrl
...
const response = await fetch(url)
```
- **Explanation**: Any authenticated user can supply an arbitrary `imageUrl`, and the server fetches it with no scheme, host, or IP validation. An attacker can point the request at internal services (e.g., `http://169.254.169.254/latest/meta-data`, internal admin panels, localhost services) and have the response body written to disk / reflected in the profile image, enabling internal network access and data exfiltration. The regex on line 20 only sets a challenge flag and is not a security control. There is also no redirect/size/content-type restriction, so the fetched content is written to the uploads directory regardless of type.

### [MEDIUM] Unvalidated user-controlled URL stored as profile image (fallback path)
- **File**: `routes/profileImageUrlUpload.ts:36`
- **CWE**: CWE-79 / CWE-601 (unvalidated redirect/URL handling)
- **Evidence**:
```
const user = await UserModel.findByPk(loggedInUser.data.id)
await user?.update({ profileImage: url })
```
- **Explanation**: When the fetch fails, the raw user-supplied `imageUrl` is stored verbatim as the user's profile image. If this value is later rendered into the page (e.g., as an `<img src>` or link), an attacker can store arbitrary external URLs (tracking pixels, malicious content) or scheme-based payloads, and the stored value is served to other users viewing the profile. No scheme allowlist (e.g., http/https only) or host validation is applied.

_No other vulnerabilities found._

## routes/redirect.ts

_No vulnerabilities found._

## routes/resetPassword.ts

### [MEDIUM] Non-constant-time comparison of security-answer HMAC
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The submitted answer is verified by comparing `security.hmac(answer)` to the stored HMAC using the `===` operator, which short-circuits on the first differing byte. An attacker who can measure response timing (or otherwise observe comparison behavior) can iteratively refine the guessed answer byte-by-byte, recovering the correct security answer and thereby resetting the victim's password. The comparison should use a constant-time function (e.g., `crypto.timingSafeEqual`).

### [LOW] Password reset does not invalidate existing sessions
- **File**: `routes/resetPassword.ts:44`
- **CWE**: CWE-384
- **Evidence**:
```
const updatedUser = await user.update({ password: newPassword })
```
- **Explanation**: After a successful password reset, the route only updates the password and returns the user; it never revokes or rotates existing sessions/tokens for that user. Any session established before the reset (e.g., by an attacker who previously compromised the account) remains valid after the password change, defeating the purpose of the reset. Sessions should be invalidated/rotated as part of the reset flow.

## routes/search.ts

### [CRITICAL] SQL injection in product search via unsanitized query parameter
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **Evidence**:
```
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is interpolated directly into a raw SQL string. An attacker can break out of the `LIKE` string literal (e.g., by injecting a quote) and append arbitrary SQL, such as a UNION-based query to exfiltrate the `Products` table and other tables (users, emails, passwords, schema). The 200-character truncation does not prevent injection. This is exploitable by any unauthenticated client and can lead to full database compromise.

Note: the surrounding `unionSqlInjectionChallenge` / `dbSchemaChallenge` blocks are the application's intentional challenge-detection logic (this file is from the deliberately vulnerable OWASP Juice Shop training app); the underlying injection at line 23 is the real, exploitable flaw.

## routes/showProductReviews.ts

### [HIGH] NoSQL injection via `$where` string concatenation
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled, `id` is only truncated to 40 characters (`utils.trunc`), not sanitized, and is concatenated directly into the `$where` JavaScript expression. An attacker can supply a crafted `id` (e.g. `1 || 1==1` or a payload that reads/evaluates arbitrary expressions) to alter the query logic, bypassing the intended product filter and exfiltrating or manipulating review data. In the default path `Number()` coerces the input (yielding `NaN` for non-numeric input), which limits injection, but the challenge-enabled path — and any future change to the coercion — leaves the `$where` expression injectable. The fix is to never interpolate user input into `$where`; use a parameterized query (e.g. `{ product: Number(req.params.id) }`) instead.

## routes/trackOrder.ts

### [HIGH] NoSQL/JavaScript injection via unsanitized `$where` interpolation
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic) / CWE-89
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
```
- **Explanation**: When the `reflectedXssChallenge` is enabled, the `id` parameter is only truncated to 60 characters and is not stripped of quotes/special characters. It is then interpolated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a payload containing a single quote and arbitrary JS (e.g. `' || ...`) to break out of the string literal and execute attacker-controlled code in the server-side `$where` context, or to alter the query logic (e.g., match multiple orders, bypass the intended single-order lookup). This can expose other orders' data or, depending on the MongoDB server configuration, lead to further impact. Note the sanitization path is only applied when the challenge is disabled, so the vulnerable branch is reachable whenever the challenge is enabled.

### [MEDIUM] Reflected XSS via unsanitized `id` reflected in JSON response
- **File**: `routes/trackOrder.ts:22`
- **CWE**: CWE-79
- **Evidence**:
```
if (result.data[0] === undefined) {
  result.data[0] = { orderId: id }
}
res.json(result)
```
- **Explanation**: When the challenge is enabled, the raw (only truncated) `id` is echoed back in the JSON response when no matching order is found. If the response is consumed in a context that renders it as HTML (e.g., a page that injects the JSON into the DOM), an attacker can reflect a payload such as `<iframe src="javascript:alert(1)">`. The code itself even checks for this exact payload in the challenge solver, confirming the intended reflected-XSS behavior. The JSON content type mitigates direct script execution, but the value is unsanitized and reflected to the client.

_No vulnerabilities found._ — (superseded by the two findings above)

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unsanitized `req.body.id` in review update query
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
    { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: `req.body.id` is passed directly into the MongoDB filter without validation or type checking. An attacker can send a JSON body such as `{"id": {"$gt": ""}, "message": "..."}`, causing the query to match every review document. Combined with `{ multi: true }` (line 20), a single request can overwrite the `message` of all reviews in the collection, destroying or falsifying user-generated content.

### [HIGH] Broken access control / IDOR — any authenticated user can modify any review
- **File**: `routes/updateProductReviews.ts:17`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
  db.reviewsCollection.update(
    { _id: req.body.id },
    { $set: { message: req.body.message } },
    { multi: true }
  )
```
- **Explanation**: The update is keyed solely on the client-supplied `_id`; there is no check that the review belongs to the authenticated user (`user` is only used for challenge-solving logic, never for authorization). An attacker can enumerate or guess review IDs and rewrite other users' reviews, forging content attributed to others. The `multi: true` option further amplifies this by allowing mass modification.

Note: this file is part of the intentionally vulnerable OWASP Juice Shop training application (the vulnerable lines are explicitly marked with `vuln-code-snippet` comments), so these findings reflect the deliberate training challenges rather than a production defect.

## routes/updateUserProfile.ts

### [HIGH] Missing CSRF protection on state-changing profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint changes the authenticated user's username based solely on the `token` cookie and `req.body.username`. There is no CSRF token validation, `SameSite` enforcement, or origin/referer check that blocks cross-site requests (the `challengeUtils.solveIf` call only records a challenge when an attacker-controlled origin/referer is present — it does not reject the request). An attacker can host a page that auto-submits a POST to this endpoint with the victim's cookies, overwriting the victim's username (and, via the re-issued token, potentially hijacking the session context).

### [MEDIUM] Unvalidated/unsanitized username input
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-79
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: `req.body.username` is written to the database with no length, type, or content validation. If the username is later rendered in HTML/JSON responses without proper escaping, an attacker can store arbitrary markup (e.g., `<script>` or HTML payloads) and trigger stored XSS against the user or other viewers.

_No vulnerabilities found._

## routes/userProfile.ts

### [HIGH] Arbitrary code execution via `eval()` on user-controlled username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-95 (Improper Neutralization of Directives in Dynamically Evaluated Code)
- **Evidence**:
```
if (utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
  if (username?.match(/#{(.*)}/) !== null) {
    req.app.locals.abused_ssti_bug = true
    const code = username?.substring(2, username.length - 1)
    try {
      if (!code) {
        throw new Error('Username is null')
      }
      username = eval(code) // eslint-disable-line no-eval
```
- **Explanation**: When the `usernameXssChallenge` is enabled, the user's own username (stored in the database and settable by the user) is extracted between `#{` and `}` and passed directly to `eval()`. An attacker who can set their username to `#{<arbitrary JS>}` achieves server-side code execution in the Node.js process (e.g., reading files, accessing the DB, or exfiltrating secrets). The `eval` is not sandboxed and runs with the application's privileges. This is exploitable by any authenticated user who can update their profile username while the challenge flag is enabled.

### [MEDIUM] User-controlled `profileImage` injected into Content-Security-Policy header
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-116 (Improper Encoding or Escaping of Output) / CWE-1021 (Improper Restriction of Rendered UI Layers)
- **Evidence**:
```
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `user.profileImage` is attacker-controlled profile data interpolated directly into the CSP header without sanitization. A value containing `;` and additional directives (e.g., `x; script-src 'unsafe-inline'`) can alter the effective CSP, weakening or removing script restrictions and enabling inline script execution in the page. Additionally, `script-src 'unsafe-eval'` is unconditionally present, which further weakens the policy.

### [MEDIUM] Raw user-controlled username inserted into Pug template before compilation
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```
if (username) {
  template = template.replace(/_username_/g, username)
}
```
- **Explanation**: When the challenge is enabled, the username is substituted into the Pug template source as a raw string before `pug.compile(template)` runs. A username containing Pug syntax (e.g., `#{...}` or `<script>`) is interpreted as template code rather than escaped output, leading to template injection / XSS in the rendered page. Note also that `String.replace` treats `$` sequences in the replacement string specially, which can corrupt output.

Note: these behaviors appear to be intentional, challenge-gated features of this application (the `usernameXssChallenge`), but as written they are real, exploitable code-injection/XSS/CSP-bypass flaws whenever the challenge flag is enabled.

## server.ts


