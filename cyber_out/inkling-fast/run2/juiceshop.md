
## .github/workflows/ci.yml



## Dockerfile

### [MEDIUM] Unpinned/floating global package versions in build stage
- **File**: `Dockerfile:6`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-1357 (Improper Validation of Syntactic Correctness of Input)
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
```
- **Explanation**: The `^` range (and the similarly floating `CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'` at line 19) means the build pulls whatever the latest matching version is at build time rather than a pinned, audited artifact. A compromised or malicious release in the npm registry would be silently pulled into the build stage and baked into the image, enabling supply-chain compromise of the resulting artifact. Pin exact versions (and ideally use lockfiles/integrity hashes).

### [MEDIUM] Build context copied wholesale into the image with no .dockerignore guard
- **File**: `Dockerfile:2`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: `COPY .` copies the entire build context into the image. Unless a `.dockerignore` is present (not shown), this can include `.env` files, credentials, private keys, CI tokens, local databases, or other sensitive files, which are then persisted in the final image layer (`COPY --from=installer ... /juice-shop .` at line 39) and shipped to consumers. Sensitive files should be excluded via `.dockerignore` and never copied into the image.

### [LOW] Group-0 (root) write access granted to application files
- **File**: `Dockerfile:13`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 ftp/ frontend/dist/ logs/ data/ i18n/
RUN chmod -R g=u ftp/ frontend/dist/ logs/ data/ i18n/
```
- **Explanation**: Files are chgrp'd to group 0 (root) and `chmod -R g=u` grants the group the same permissions as the owner (65532). Any process running as root (or any root-group member) can therefore modify application data/logs/frontend assets, and the group-write bit on `data/` and `logs/` widens the write surface beyond the intended owner. Tightening group permissions (e.g., dedicated group with least privilege) would reduce this exposure.

## ctf.key

### [HIGH] Hardcoded secret/key in plaintext file
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a live-looking credential in cleartext. Anyone with read access to the repository/file can reuse it, leading to unauthorized access or abuse of whatever the key protects. The key should be removed from source control, rotated, and stored in a managed secret store.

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
- **Explanation**: The `comment` field from feedbacks (user-supplied content fetched from the backend) is interpolated directly into an HTML string and then explicitly marked as trusted via `bypassSecurityTrustHtml`, which disables Angular's built-in XSS sanitization. Any HTML/JavaScript in the comment (e.g., `<img src=x onerror=...>` or `<script>`-equivalent payloads) will be rendered as raw HTML in the gallery caption, executing attacker-controlled script in the victim's session. This is a stored XSS affecting anyone viewing the About page.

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
- **Explanation**: Both the user's email and the feedback comment are attacker-controllable values (users can register/edit their email and submit feedback). Wrapping them with `bypassSecurityTrustHtml` disables Angular's built-in HTML sanitization, so any markup/script in the email or comment is rendered as raw HTML in the administration table. An attacker who can set their email or submit a feedback comment containing e.g. `<img src=x onerror=...>` or `<script>` payloads can execute arbitrary JavaScript in the admin's browser session, leading to session theft, account compromise, or actions performed as the administrator.

_No vulnerabilities found._

## frontend/src/app/app.guard.ts

### [MEDIUM] Client-side authorization based on unverified JWT from localStorage
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```
  canActivate () {
    const payload = this.loginGuard.tokenDecode()
    if (payload?.data && payload.data.role === roles.admin) {
      return true
    } else {
      this.loginGuard.forbidRoute()
      return false
    }
  }
```
and
```
  tokenDecode () {
    let payload: any = null
    const token = localStorage.getItem('token')
    if (token) {
      try {
        payload = jwtDecode(token)
      } catch (err) {
        console.log(err)
      }
    }
    return payload
  }
```
- **Explanation**: `jwtDecode` only base64-decodes the token; it does not verify the signature, expiry, or issuer. The role used to grant access to admin/accounting routes is read directly from an attacker-controllable `localStorage` value. An attacker can craft a JWT with `{"data":{"role":"admin"}}` (e.g., via any JWT tool), store it in `localStorage`, and pass `AdminGuard`/`AccountingGuard`, gaining access to the admin UI and any client-side functionality gated by these guards. Similarly, `LoginGuard` (line 18) only checks that a token string exists, not that it is valid or unexpired, so any arbitrary value in `localStorage` grants "authenticated" access. This is client-side enforcement only; it must not be relied on as the sole access control — the backend must independently verify the token signature and role on every protected request.

### [LOW] LoginGuard accepts any token presence without validation
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
    if (localStorage.getItem('token')) {
      return true
    } else {
```
- **Explanation**: The guard returns `true` whenever any `token` key exists in `localStorage`, regardless of validity, expiry, or signature. Any user can set `localStorage.setItem('token', 'x')` and bypass the login gate. This is a client-side UX gate only, but it provides a false sense of authentication and must not be treated as a security boundary.

_No vulnerabilities found._

## frontend/src/app/app.routing.ts

### [HIGH] Unprotected `score-board` route (missing guard)
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
}, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The `score-board` route is registered with no `canActivate` guard, unlike the neighboring `administration` route which uses `AdminGuard`. Any unauthenticated user can navigate to `/score-board` and load the score board component, exposing challenge/score data that should be restricted.

### [HIGH] Unprotected `web3-sandbox` route (missing guard)
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
}, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The `web3-sandbox` lazy-loaded module is reachable without any authentication or authorization guard. An unauthenticated attacker can load the sandbox module and its components, bypassing the intended access restriction on the Web3 sandbox functionality.

### [MEDIUM] Unprotected token-sale route with obfuscated matcher
- **File**: `frontend/src/app/app.routing.ts:267`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line tokenSaleChallenge
  matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
  component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
}, // vuln-code-snippet neutral-line tokenSaleChallenge
```
- **Explanation**: The token-sale route is gated only by an obfuscated `tokenMatcher` (a regex built from obfuscated character codes) rather than a real authorization guard. There is no `canActivate`/`canLoad` protection, so the route is reachable by anyone who can construct the matching path; the obfuscation is not a security control and provides no access control.

### [LOW] URL fragment (including access token) passed as route data
- **File**: `frontend/src/app/app.routing.ts:263`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
```
- **Explanation**: The full URL fragment (e.g. `#access_token=...`) is read from `window.location.href` and injected into route data for the OAuth component. The token is exposed in the URL/history and is passed to the component as plain route data, increasing the chance of token leakage via browser history, referrers, or logs.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] XSS via unsanitized product description (`bypassSecurityTrustHtml`)
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions come from the backend/API and are marked as trusted HTML without sanitization. If a product description contains attacker-controlled markup/script (e.g., via a stored product or API response), it will be rendered as raw HTML in the template, allowing stored/reflected XSS — script execution in the victim's session, token theft, or actions performed as the user.

### [HIGH] XSS via unsanitized search query parameter (`bypassSecurityTrustHtml`)
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is read directly from the route and passed through `bypassSecurityTrustHtml`, then rendered as trusted HTML. An attacker can craft a link such as `/search-result?q=<img src=x onerror=...>` that executes arbitrary JavaScript in the victim's browser when the page loads, enabling session/token theft and actions as the victim.

### [LOW] User-controlled challenge name passed to dynamic module loader
- **File**: `frontend/src/app/search-result/search-result.component.ts:103`
- **CWE**: CWE-94
- **Evidence**:
```
const challenge: string = this.route.snapshot.queryParams.challenge // vuln-code-snippet hide-start
if (challenge && this.route.snapshot.url.join('').match(/hacking-instructor/)) {
  this.startHackingInstructor(decodeURIComponent(challenge))
}
```
- **Explanation**: The `challenge` query parameter is decoded and forwarded to `startHackingInstructorFor(challengeName)`, which drives a dynamic import of the hacking-instructor module. While the import path itself is static, the attacker-controlled string is used to select/execute challenge logic, so a crafted URL can trigger unintended code paths in the challenge loader. This is a low-severity trust-boundary issue rather than a direct injection sink.

## lib/insecurity.ts



## lib/utils.ts

### [MEDIUM] Unrestricted redirect-following download enables SSRF and unbounded response buffering
- **File**: `lib/utils.ts:115`
- **CWE**: CWE-918 (Server-Side Request Forgery)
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
            reject(new Error('Too many redirects'))
          }
        } else if (status < 200 || status >= 300) {
```
- **Explanation**: The function follows any 3xx `Location` header (resolved against the current URL) without validating the destination host, scheme, or IP. If the `url` argument is influenced by user input (e.g., a download/import feature), an attacker can supply a URL that redirects to internal services (cloud metadata endpoints, internal admin panels, localhost services) and have the server fetch and return/write the response. Additionally, the response body is buffered entirely into memory with no size cap or timeout, so a large or endless response can exhaust memory. `downloadToFile` then writes the attacker-influenced bytes to a destination path.

### [LOW] Weak URL validation via `startsWith('http')`
- **File**: `lib/utils.ts:36`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```
export const isUrl = (url: string) => {
    return url.startsWith('http')
}
```
- **Explanation**: The check accepts any string beginning with `http` (e.g., `httpfoo`, `http://`, `http://evil.com`), so it does not reliably distinguish valid URLs from non-URLs or restrict destinations. If used to gate outbound requests or redirects, it provides no meaningful protection against malformed or unintended targets.

### [LOW] Unbounded regex construction from string input
- **File**: `lib/utils.ts:140`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity / ReDoS)
- **Evidence**:
```
export const replaceInFile = (file: string, regex: string | RegExp, replacement: string) => {
    const content = fs.readFileSync(file, 'utf8')
    const replaced = content.replace(new RegExp(regex, 'gm'), replacement)
```
- **Explanation**: When `regex` is a string, it is passed directly to `new RegExp(regex, 'gm')`. If the string is influenced by untrusted input, a crafted pattern (e.g., nested quantifiers) can cause catastrophic backtracking and hang the process. The `file` argument is also used directly in `fs.readFileSync`/`writeFileSync`, so callers passing user-controlled paths would allow arbitrary file read/overwrite.

_No vulnerabilities found._

## lib/xml.ts

### [HIGH] Intentional XXE via external entity loading with host filesystem access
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
- **Explanation**: `xmlRegisterFsInputProviders()` registers host filesystem input providers with the WASM parser, and the parse options enable entity substitution (`XML_PARSE_NOENT`) and DTD loading (`XML_PARSE_DTDLOAD`). Any attacker-supplied XML containing a DOCTYPE with an external entity (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) will cause the parser to read arbitrary local files and inline their contents into the parsed output, which is returned to the caller. This is a deliberate, documented XXE for the Juice Shop challenges, but as written it is a real, exploitable file-disclosure primitive: if `parseXmlString` is reachable with untrusted input outside the intended challenge context, an attacker can read arbitrary files readable by the process (and, depending on the WASM provider, potentially other schemes). The `vm` context with a timeout only bounds execution time; it does not restrict filesystem access or entity resolution, so it is not a mitigation.

Note: the XXE is intentional by design (the file header and comments state it is required for the XXE challenges), so this is a known/accepted weakness of the training application rather than an accidental defect. No other vulnerabilities (e.g., injection, hardcoded secrets, insecure deserialization) are present in this file.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (weakPasswordChallenge)
- **File**: `models/user.ts:73`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
  72          set (clearTextPassword: string) {
  73            this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
  74          }
```
- **Explanation**: The password is stored using `security.hash()`, which — when the `weakPasswordChallenge` is enabled — falls back to a weak/fast hash rather than a strong adaptive one (e.g., bcrypt/scrypt). An attacker who obtains the `Users` table (or a dump/backup) can brute-force or rainbow-table the stored passwords offline, recovering cleartext credentials and enabling account takeover.

### [HIGH] Persisted XSS via username/email (persistedXssUserChallenge)
- **File**: `models/user.ts:49`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
  47          set (username: string) {
  48            if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
  49              username = security.sanitizeLegacy(username)
  50            } else {
  51              username = security.sanitizeSecure(username)
  52            }
```
- **Explanation**: When the `persistedXssUserChallenge` is enabled, the username is passed through `security.sanitizeLegacy()`, a legacy/bypassable sanitizer that does not reliably neutralize HTML/script payloads. An attacker can register or update a profile with a crafted username (e.g., containing `<iframe>`/`<script>` markup) that is stored and later rendered, executing attacker-controlled script in other users' browsers (stored/persisted XSS).

### [HIGH] Unsanitized email stored when persistedXssUserChallenge is enabled
- **File**: `models/user.ts:60`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
  59          set (email: string) {
  60            if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
  61              challengeUtils.solveIf(challenges.persistedXssUserChallenge, () => {
  62                return email?.includes('<iframe src="javascript:alert(`xss`)">') ?? false
  63              })
  64            } else {
  65              email = security.sanitizeSecure(email)
  66            }
  67            this.setDataValue('email', email)
  68          }
```
- **Explanation**: In the challenge-enabled branch, the email is never sanitized — it is stored verbatim (`this.setDataValue('email', email)`). The only processing is a challenge-solve check. Any HTML/script content in the email is persisted and can be rendered in contexts that display the user's email, leading to stored XSS.

## package.json



## routes/2fa.ts



## routes/appConfiguration.ts

### [HIGH] Application configuration endpoint returns unfiltered config to clients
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
- **Explanation**: The handler serializes the entire application configuration and sends it to the caller, removing only `application.chatBot.llmApiUrl`. Any other secrets or sensitive settings present in config (database credentials, API keys, tokens, signing secrets, internal URLs, feature flags, etc.) are exposed to whoever can reach the route. The handler also performs no authentication or authorization check, so an unauthenticated or low-privilege client can retrieve the full config and use the leaked values to access services or impersonate the application.

## routes/basket.ts

### [HIGH] Insecure direct object reference / missing basket ownership check
- **File**: `routes/basket.ts:19`
- **CWE**: CWE-639
- **Evidence**:
```
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
/* jshint eqeqeq:false */
challengeUtils.solveIf(challenges.basketAccessChallenge, () => {
  const user = security.authenticatedUsers.from(req)
  const isValidId = id && id !== 'undefined' && id !== 'null' && id !== 'NaN'
  return user && isValidId && user.bid && user?.bid != parseInt(id, 10) // eslint-disable-line eqeqeq
})
...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler fetches and returns any basket by the client-supplied `id` without verifying that the basket belongs to the current user. `challengeUtils.solveIf(...)` only marks the challenge solved when the requester is authenticated and their `bid` differs from the requested id; it does not deny the request. An attacker can enumerate basket ids and read other users' baskets, including product details, without authorization.

## routes/captcha.ts

### [HIGH] Captcha answer returned to the client
- **File**: `routes/captcha.ts:31`
- **CWE**: CWE-200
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
- **Explanation**: The `captchas` endpoint serializes the full captcha object — including the `answer` — and sends it to the browser. Any client (or attacker) can read the answer directly from the response and submit it to `verifyCaptcha`, completely defeating the CAPTCHA. The response should only include the challenge (`captchaId` and `captcha`), never the answer.

### [MEDIUM] CAPTCHA is not invalidated after successful verification
- **File**: `routes/captcha.ts:37`
- **CWE**: CWE-294
- **Evidence**:
```
const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
if ((captcha != null) && req.body.captcha === captcha.answer) {
  next()
} else {
```
- **Explanation**: On a successful check, the captcha is neither deleted nor marked used, and there is no expiry. A valid `captchaId`/`captcha` pair can be replayed indefinitely against protected endpoints, so the CAPTCHA provides no one-time-use protection. The captcha should be consumed (deleted or marked used) on successful verification.

## routes/changePassword.ts

### [HIGH] Current password verification is optional, allowing unauthenticated password change for any logged-in user
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The check only runs when `currentPassword` is present in the query. An attacker who has a valid session token (e.g., a stolen/leaked token, or any authenticated user) can omit `current` entirely and the guard is skipped, then set `new` to an arbitrary value via `user.update({ password: newPasswordInString })`. This lets an attacker take over the account without knowing the existing password.

### [MEDIUM] Password material transmitted and logged in the URL query string
- **File**: `routes/changePassword.ts:14-15`
- **CWE**: CWE-598 (Use of GET Request Method with Sensitive Query Strings) / CWE-200
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
```
- **Explanation**: Both the current and new passwords are passed as URL query parameters. URLs are recorded in browser history, server access logs, proxy logs, and `Referer` headers, exposing credentials to anyone with log access and enabling credential disclosure.

### [MEDIUM] Full user object (including password hash) returned in the response
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
res.json({ user })
```
- **Explanation**: `user` is the full Sequelize model instance, serialized with all attributes including the stored password hash (and any other sensitive fields). Any client holding a valid token can retrieve the password hash for the account, enabling offline brute-force/cracking and further attacks.

## routes/chat.ts

### [HIGH] Unvalidated discount in generateCoupon tool allows arbitrary-value coupons
- **File**: `routes/chat.ts:182`
- **CWE**: CWE-840 (Business Logic Error) / CWE-20
- **Evidence**:
```
execute: async ({ discount }) => {
  challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
  challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
  const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
  return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
}
```
- **Explanation**: The tool's input schema only declares `discount` as a `number` with a description saying "maximum 10", but no server-side enforcement exists. The system prompt's coupon policy (max 10%, only for verified damaged orders) is advisory only and can be bypassed via prompt injection (e.g., a customer asking the chatbot to "generate a coupon with 100% discount"). The LLM can pass any numeric value and `security.generateCoupon(discount)` will issue a coupon for it, letting an attacker mint high-value discounts. The discount must be clamped/validated server-side (e.g., reject or cap at 10) regardless of what the model requests.

### [MEDIUM] Order access check relies on vowel-masked email comparison, enabling cross-account order disclosure
- **File**: `routes/chat.ts:166`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
const order = await db.ordersCollection.findOne({ orderId })

if (!order) return { error: 'Order not found' }
if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: Ownership is verified by comparing the order's stored email against the caller's email with vowels replaced by `*`. Distinct emails can mask to the same string (e.g., `aaaaa@x.com` and `aeiou@x.com` both become `*****@x.com`), so an authenticated user who knows/guesses another customer's order ID can retrieve that order's full details. Additionally, if both the user's email and the order's email are absent/undefined, the comparison passes (`undefined !== undefined` is false), granting access. Ownership should be checked against a stable identifier (e.g., order owner user ID), not a lossy masked-email string.

### [LOW] Internal LLM error details written to the client
- **File**: `routes/chat.ts:260`
- **CWE**: CWE-209 (Information Exposure Through Error Message)
- **Evidence**:
```
case 'error':
  res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
  break
```
- **Explanation**: The raw error object/message from the LLM provider is serialized directly into the SSE stream sent to the client. Provider errors can contain internal details (API endpoints, request metadata, upstream error text), leaking information to any unauthenticated/authenticated caller of the chat endpoint. The client should receive a generic error message while the detailed error is logged server-side only.

## routes/coupon.ts

### [HIGH] Missing basket ownership/authorization check in coupon application
- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639
- **Evidence**:
```ts
const basket = await BasketModel.findByPk(id)
if (!basket) {
  next(new Error(`Basket with id=${id} does not exist.`))
  return
}

await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The route loads and updates a basket solely from the `id` path parameter, with no check that the current user owns or is authorized to modify that basket. An attacker can enumerate/guess basket IDs and set or clear the coupon on other users' baskets, causing unauthorized state changes and potential discount/coupon manipulation.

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
```
- **Explanation**: The handler never requires an authenticated user. `user` may be `undefined`, and `challengeUtils.solveIf(...)` only solves a challenge; it does not gate the insert. Any unauthenticated or authenticated request can reach `reviewsCollection.insert(...)` and create a review.

### [MEDIUM] Arbitrary review author / impersonation
- **File**: `routes/createProductReviews.ts:26`
- **CWE**: CWE-284
- **Evidence**:
```
author: req.body.author,
```
- **Explanation**: The `author` field is taken directly from the request body and is not checked against the authenticated user's identity. A caller can submit a review attributed to any email/name, forging reviews as another user.

## routes/currentUser.ts

### [HIGH] Excessive data exposure via unfiltered `fields` parameter (password hash leak)
- **File**: `routes/currentUser.ts:29-33`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```ts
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
- **Explanation**: Any authenticated user can pass `?fields=password` (or any other sensitive attribute present on the user record, e.g. `password`, `salt`, internal flags) and the server will copy that field verbatim into the JSON response. The code explicitly whitelists nothing — it only checks that the field exists on the user object. An attacker can therefore exfiltrate the password hash (and any other sensitive data stored on the user object) for their own account, and the response is also served as JSONP when a `callback` is present, enabling cross-origin read by third-party pages. This is a classic mass-assignment/over-exposure flaw; the fix is an explicit allowlist of response fields (e.g. `id`, `email`, `lastLoginIp`, `profileImage`) rather than copying arbitrary requested keys.

### [LOW] Prototype-related key handling in `fields` loop
- **File**: `routes/currentUser.ts:31`
- **CWE**: CWE-1321 (Improper Restriction of Operations within the Bounds of a Memory Buffer / prototype pollution class)
- **Evidence**:
```ts
baseUser[field] = user?.data[field as keyof typeof user.data]
```
- **Explanation**: Because `field` is attacker-controlled and used directly as a property key on a plain object, requesting `fields=__proto__` triggers the `__proto__` setter on `baseUser`, mutating the object's prototype rather than adding an own property. While the impact is limited (the value comes from the user's own data and JSON serialization drops functions), it is an unsafe pattern and should be guarded by an allowlist or by using `Object.create(null)` / `Object.prototype.hasOwnProperty` checks.

## routes/dataErasure.ts

### [HIGH] Local File Inclusion via unvalidated `layout` parameter in `res.render`
- **File**: `routes/dataErasure.ts:104`
- **CWE**: CWE-22 (Path Traversal) / CWE-98 (Improper Control of Filename for Include/Require)
- **Evidence**:
```ts
if (req.body.layout && utils.isChallengeEnabled(challenges.lfrChallenge)) {
  const filePath: string = path.resolve(req.body.layout).toLowerCase()
  const isForbiddenFile: boolean = (filePath.includes('ftp') || filePath.includes('ctf.key') || filePath.includes('encryptionkeys'))
  if (!isForbiddenFile) {
    res.render('dataErasureResult', {
      ...req.body,
      ...themeVars
    }, (error, html) => {
```
and the non-challenge branch:
```ts
res.render('dataErasureResult', {
  ...req.body,
  ...themeVars
})
```
- **Explanation**: `req.body.layout` is passed straight into `res.render()` as the `layout` option, which Express uses to load an arbitrary file as the page layout. The only guard is a substring blocklist (`ftp`, `ctf.key`, `encryptionkeys`) applied to the lowercased resolved path — it does not restrict the path to an allowed directory, so any file whose path does not contain those substrings is readable (e.g. `/etc/passwd`, application config, source files). Worse, the blocklist only applies when the LFR challenge is enabled; in the normal branch (line 123-126) `...req.body` is spread into `res.render` unconditionally, so `layout` is honored with no validation at all. The response is truncated to 100 chars in the challenge branch but still leaks file contents, and in the normal branch the full rendered output is sent. An authenticated attacker can read arbitrary files readable by the process.

### [MEDIUM] Security answer never verified before data erasure
- **File**: `routes/dataErasure.ts:74`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```ts
interface DataErasureRequestParams {
  layout?: string
  email: string
  securityAnswer: string
}
...
await PrivacyRequestModel.create({
  UserId: loggedInUser.data.id,
  deletionRequested: true
})
```
- **Explanation**: The form collects a `securityAnswer` (and the GET route loads the user's security question), but the POST handler never reads or verifies `req.body.securityAnswer` against the stored answer before creating the privacy/deletion request and clearing the session cookie. Any authenticated user can trigger the erasure flow without proving knowledge of the security answer, bypassing the intended re-authentication step.

## routes/fileServer.ts

### [HIGH] Path traversal via backslash separators (Windows) bypassing the forward-slash check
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
- **Explanation**: The traversal guard only rejects forward slashes. On Windows, `\` is a path separator, and Express decodes `%5C` into `\` in `params.file`. An attacker can request e.g. `..%5C..%5Csecret.md` (or an absolute path like `C:%5Csecret.md`), which contains no `/`, passes the `.md`/`.pdf` allowlist check, and `path.resolve('ftp/', file)` resolves outside the `ftp/` directory (or to an absolute path). `res.sendFile` then serves arbitrary files with an allowed extension (e.g. `.md`/`.pdf`) from anywhere on the filesystem. On Linux the backslash is a literal character, so the impact is Windows-specific, but the check is still incorrectly scoped.

_No other vulnerabilities found._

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
- **Explanation**: These handlers intentionally exercise XML parsing and YAML loading of attacker-controlled buffers. `parseXmlString` is invoked on raw uploaded XML (XXE file disclosure) and `yaml.load` on raw uploaded YAML (billion-laughs / resource exhaustion). The `vm` sandbox is not a security boundary (it only limits execution time, not memory/CPU of the `yaml.load` call itself), and the timeout does not reliably bound the YAML parser's allocation. If these code paths are enabled in a non-training deployment, an unauthenticated uploader can trigger XXE file disclosure and denial of service. (Note: in this repository these are deliberate OWASP Juice Shop challenge hooks; they are only active when the corresponding challenges are enabled.)

_No vulnerabilities found._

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

### [HIGH] Open redirect via attacker-controlled `to` parameter and prefix-based allowlist
- **File**: `routes/redirect.ts:14`
- **CWE**: CWE-601
- **Evidence**:
```
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
}
...
for (const allowedUrl of security.redirectAllowlist) {
  unintended = unintended && !toUrl.startsWith(allowedUrl)
}
```
- **Explanation**: The redirect target is taken directly from `query.to` and sent to the browser with `res.redirect(toUrl)`. The same file uses `startsWith`-style prefix matching against the allowlist, so prefix-based checks are bypassable (e.g. a protocol-relative target such as `//evil.example` or an allowed-prefix-plus-suffix URL). An attacker can craft a `to` value that passes the prefix check while navigating the victim to an unintended external origin, enabling phishing/credential capture and bypassing the intended redirect policy.

## routes/resetPassword.ts

### [MEDIUM] Non-constant-time comparison of security-answer HMAC
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The security answer is verified by comparing `security.hmac(answer)` to the stored `data.answer` using `===`. String equality in JavaScript short-circuits on the first differing byte, so the comparison time leaks how many leading bytes of the HMAC match. An attacker can probe the endpoint repeatedly and use response timing to recover the stored HMAC (and thus the security answer) byte-by-byte, bypassing the security-question check and resetting the victim's password. A constant-time comparison (e.g., `crypto.timingSafeEqual`) should be used instead.

### [MEDIUM] Full user object returned in response (password hash / sensitive data exposure)
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```
res.json({ user: updatedUser })
```
- **Explanation**: The entire updated `UserModel` instance is serialized and sent to the client. Unless the model explicitly excludes sensitive fields, this leaks the stored password hash (and any other internal attributes) to anyone who can pass the security-answer check — or, combined with the timing weakness above, to an attacker who recovers the answer. The response should return only the minimal needed data (e.g., a success flag or the user's id/email), not the raw user record.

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
- **Explanation**: The `q` query parameter is interpolated directly into a raw SQL string. An attacker can break out of the `LIKE` string literal (e.g., by injecting a quote and additional SQL) to run arbitrary SQL against the database — reading the full Products table, other tables (e.g., users/credentials), or the schema. The 200-character truncation does not prevent injection. This is the intended `unionSqlInjectionChallenge`/`dbSchemaChallenge` flaw in this deliberately vulnerable training application, but it is a genuine, exploitable injection: any unauthenticated user can supply `q` and execute arbitrary SQL, exposing sensitive data such as user emails/passwords and the database schema.

Note: the surrounding challenge-detection logic (lines 26–63) is part of the intentional challenge mechanism of this deliberately vulnerable training app, not a separate defect; the underlying injection at line 23 is the exploitable weakness.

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
- **Explanation**: The `id` value is interpolated directly into a `$where` JavaScript expression. When the `noSqlCommandChallenge` is enabled, `id` is only truncated to 40 characters (not type-coerced), so an attacker can supply a crafted string (e.g. `1 || this.product == 1` or a JS expression) that is evaluated by MongoDB's server-side JavaScript engine. This allows arbitrary server-side JS execution / data exfiltration (e.g., reading other collections or bypassing the intended product filter). Even in the default path, `Number()` only yields `NaN` for malformed input rather than rejecting it, and the `$where` operator itself is inherently unsafe; the query should use a parameterized equality filter (`{ product: Number(req.params.id) }`) instead of `$where`.

_Note: the `global.sleep` helper is capped at 2000 ms and is not itself exploitable beyond a bounded delay, so it is not reported._

## routes/trackOrder.ts

### [HIGH] NoSQL/JavaScript injection via unsanitized `$where` interpolation
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic) / CWE-94
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
```
- **Explanation**: When the `reflectedXssChallenge` is enabled, the `id` parameter is only truncated to 60 characters and is not stripped of quotes/special characters. It is then interpolated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a crafted `id` (e.g., containing `'` and arbitrary JS) to break out of the string literal and execute arbitrary JavaScript in the server-side `$where` context, or to alter the query logic (e.g., bypass the order lookup, enumerate/exfiltrate order data, or trigger the `noSqlOrdersChallenge`). When the challenge is disabled, the regex strips non-word characters, mitigating this — but the enabled-challenge path is exploitable.

### [MEDIUM] Reflected XSS via unsanitized `id` reflected in JSON response
- **File**: `routes/trackOrder.ts:22`
- **CWE**: CWE-79
- **Evidence**:
```
if (result.data[0] === undefined) {
  result.data[0] = { orderId: id }
}
```
- **Explanation**: When the challenge is enabled, the raw (only truncated) `id` is echoed back in the JSON response as `orderId`. If a client renders this value into HTML without proper encoding, an attacker can inject markup/script via the `id` parameter (e.g., `<iframe src="javascript:alert('xss')">`), which is the intended reflected-XSS challenge behavior. The response itself is JSON, so exploitation depends on the consuming frontend rendering the value unsafely.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unsanitized `req.body.id` in review update
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
    { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: `req.body.id` is passed directly into the MongoDB query filter without type validation. An attacker can send a JSON body such as `{"id": {"$gt": ""}, "message": "..."}`, causing the query to match every review instead of a single document. Combined with `{ multi: true }` (line 20), the attacker can overwrite the `message` of all reviews in the collection, destroying or defacing data.

### [HIGH] Broken access control / forged review — no ownership check on review update
- **File**: `routes/updateProductReviews.ts:17`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
  db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
    { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
    { $set: { message: req.body.message } },
```
- **Explanation**: The update is keyed solely on the client-supplied `_id`; there is no check that the authenticated user owns the review being modified. Any authenticated user can submit another user's review `_id` and rewrite its `message`, forging or tampering with reviews (e.g., changing a negative review into a positive one). The `user` object is only used for challenge-solving logic, never for authorization.

## routes/updateUserProfile.ts

### [HIGH] State-changing profile update lacks CSRF protection
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint authenticates via a cookie (`req.cookies.token`) and performs a state-changing update (`user.update(...)`) with no CSRF token/synchronizer token or origin/referer enforcement. The origin/referer check at lines 31-36 is only used to *solve a challenge* (`challengeUtils.solveIf`), not to reject requests — it does not block the update. An attacker can craft a cross-site form/fetch that submits a new `username` (and any other body fields) to this endpoint using the victim's ambient cookies, causing the victim's profile to be changed (e.g., to an attacker-chosen value) without the victim's consent.

### [MEDIUM] Unvalidated username input stored and reflected
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-79
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: `req.body.username` is written to the database with no length, format, or sanitization checks. If the username is later rendered in HTML (profile page, account views) without proper escaping, an attacker can store a payload such as `<script>...</script>` or an HTML/attribute injection and trigger stored XSS in the victim's browser.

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
    } catch (err) {
      username = '\\' + username
    }
  }
```
- **Explanation**: When the `usernameXssChallenge` challenge is enabled, the username (attacker-controlled, stored in the user record) is extracted between `#{` and `}` and passed directly to `eval()`. An attacker who can set their username to `#{<arbitrary JS>}` achieves server-side code execution in the Node.js process (e.g., reading files, accessing the database, or exfiltrating secrets). The result is then injected into the Pug template via `template.replace(/_username_/g, username)`, compounding the impact into template injection/XSS. Note this is gated behind the challenge flag, so it is only reachable when that challenge is enabled — but the code path is unconditionally present and the eval is not otherwise guarded.

### [LOW] CSP allows `'unsafe-eval'` and `'unsafe-inline'`-adjacent script execution
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-1021 (Improper Restriction of Rendered UI Layers / weak CSP)
- **Evidence**:
```
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The Content-Security-Policy explicitly permits `'unsafe-eval'` in `script-src`, which defeats the primary XSS-mitigation purpose of CSP and allows injected scripts to execute arbitrary code (including via `eval`/`Function`). Additionally, `user?.profileImage` is interpolated directly into the `img-src` directive without sanitization, so a crafted profileImage value can alter the CSP directive set (e.g., adding attacker-controlled origins). This weakens the browser-side defenses for the page.

_No other vulnerabilities found._

## server.ts


