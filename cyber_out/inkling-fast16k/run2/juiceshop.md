
## .github/workflows/ci.yml



## Dockerfile

### [MEDIUM] Unpinned base images (no digest pinning)
- **File**: `Dockerfile:1` and `Dockerfile:23`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM node:24 AS installer
...
FROM gcr.io/distroless/nodejs24-debian13
```
- **Explanation**: Both base images are referenced by mutable tag only. A compromised or re-tagged upstream image (or a registry mirror serving a different build) would silently change the build contents, enabling supply-chain tampering of the final image. Pinning by digest (e.g., `node:24@sha256:...`) would make the build reproducible and tamper-evident.

### [MEDIUM] Floating/unpinned npm package versions in build
- **File**: `Dockerfile:6` and `Dockerfile:20`
- **CWE**: CWE-1104
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
...
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
with `ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'` (line 19)
- **Explanation**: `^` ranges and a multi-major range mean the build pulls whatever the latest matching version is at build time. A malicious or compromised release within the range (or a new major with breaking/malicious behavior) is silently installed globally in the build stage, expanding the supply-chain attack surface. Exact versions should be pinned.

### [HIGH] `COPY . /juice-shop` copies the entire build context (including secrets and VCS metadata) into the final image
- **File**: `Dockerfile:2` and `Dockerfile:39`
- **CWE**: CWE-538
- **Evidence**:
```
COPY . /juice-shop
...
COPY --from=installer --chown=65532:0 /juice-shop .
```
- **Explanation**: The installer stage copies the whole repository into `/juice-shop`, and the final stage copies that entire directory into the shipped image. Anything present in the build context — `.env` files, credentials, private keys, `.git/` history (which may contain secrets), CI configs, or local data — is baked into the final image and shipped to every consumer. A `.dockerignore` is not shown and the copy is unscoped, so secrets in the repo are exposed in the image layers. The copy should be limited to the required runtime artifacts (e.g., `build/`, `node_modules/`, `frontend/dist/`).

## ctf.key

### [HIGH] Hardcoded secret key in repository
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a plaintext key-like credential committed to the repository. Anyone with read access to the repository or its history can extract and reuse it, potentially gaining whatever access the key authorizes. The key should be removed from source control, rotated, and supplied via a secrets manager or environment variable instead.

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

### [HIGH] Client-side authorization based on unverified JWT payload
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-347 (Improper Verification of Cryptographic Signature)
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
- **Explanation**: The guard trusts the decoded contents of a token stored in `localStorage` without verifying its signature, expiry, or issuer. `jwtDecode` only base64-decodes the payload; it performs no cryptographic validation. An attacker can craft a self-signed JWT with `{"data":{"role":"admin"}}` (or `accounting`), place it in `localStorage`, and pass `AdminGuard`/`AccountingGuard`, gaining access to admin/accounting routes and any client-side functionality gated by these guards. Client-side guards are not a security boundary — authorization must be enforced server-side; as written, the guard provides a false sense of access control and any server-side enforcement that is missing or weak is directly bypassed.

### [MEDIUM] LoginGuard only checks token presence, not validity or expiry
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
  canActivate () {
    if (localStorage.getItem('token')) {
      return true
    } else {
```
- **Explanation**: Any non-empty string in `localStorage.getItem('token')` grants access — the token is never decoded, checked for expiry, or validated. A stale, expired, or malformed token (e.g., `"x"`) passes the guard, so unauthenticated or expired users are treated as authenticated at the routing layer. This is a client-side weakness rather than a server-side bypass, but it undermines the intended authentication gate and can expose client-side views/flows that assume a valid session.

## frontend/src/app/app.routing.ts

### [HIGH] Unauthenticated access to score-board route
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
}, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The `score-board` route is registered with no `canActivate` guard, unlike sibling routes (e.g. `administration`, `address/select`). Any unauthenticated user can navigate to `/score-board` and load the ScoreBoardComponent, exposing whatever data the component renders (e.g. challenge/score data) without any access control.

### [HIGH] Unauthenticated access to web3-sandbox route
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
}, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The `web3-sandbox` lazy-loaded module is reachable with no `canActivate` guard. Any visitor can load the Web3 sandbox module and its components, bypassing the intended access restriction.

### [MEDIUM] Client-side-only authorization on administration route
- **File**: `frontend/src/app/app.routing.ts:82`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line adminSectionChallenge
  path: 'administration', // vuln-code-snippet vuln-line adminSectionChallenge
  component: AdministrationComponent, // vuln-code-snippet neutral-line adminSectionChallenge
  canActivate: [AdminGuard] // vuln-code-snippet neutral-line adminSectionChallenge
}, // vuln-code-snippet neutral-line adminSectionChallenge
```
- **Explanation**: The only protection for the administration area is a client-side `AdminGuard`. Client-side guards are enforced in the browser and can be bypassed (e.g. by disabling/bypassing the guard, or by calling the underlying APIs directly), so the administration UI and its data are not reliably protected. Authorization must be enforced server-side.

### [MEDIUM] Hardcoded/obfuscated token embedded in client-side source
- **File**: `frontend/src/app/app.routing.ts:306`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
if (path.match((token1(25, 184, 174, 179, 182, 186) + (36669).toString(36).toLowerCase() + token2(13, 144, 87, 152, 139, 144, 83, 138) + (10).toString(36).toLowerCase()))) { // vuln-code-snippet vuln-line tokenSaleChallenge
```
- **Explanation**: The token-sale matcher embeds the secret token in obfuscated form directly in the shipped client bundle. Anyone who reads the source (or the compiled JS) can decode the obfuscation (the `token1`/`token2` helpers are plain arithmetic) and recover the token, defeating the intended protection of the token-sale route. Secrets must not be embedded in client-side code.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] XSS via unsanitized product description (bypassSecurityTrustHtml)
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description)
```
- **Explanation**: Product descriptions from the backend are marked as trusted HTML without sanitization. If a product description contains attacker-controlled markup/script (e.g., via a product created or modified by an attacker, or via a compromised/malicious data source), it will be rendered as raw HTML in the search-result view, executing arbitrary JavaScript in the victim's session (e.g., stealing tokens, performing actions as the user).

### [HIGH] XSS via unsanitized search query parameter (bypassSecurityTrustHtml)
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
- **Explanation**: The `q` query parameter from the URL is passed directly to `bypassSecurityTrustHtml` and bound to the template as trusted HTML. An attacker can craft a link such as `/search-result?q=<img src=x onerror=alert(1)>` (or similar payload) that, when opened by a victim, executes arbitrary JavaScript in the victim's browser — session theft, account actions, or further attacks.

_No vulnerabilities found._

## lib/insecurity.ts



## lib/utils.ts

### [MEDIUM] Unvalidated redirect following in `download` enables SSRF and unbounded response buffering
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
          res.resume()
          reject(new Error(`Response code ${status}`))
        } else {
          const chunks: Buffer[] = []
          res.on('data', (chunk: Buffer) => chunks.push(chunk))
          res.on('end', () => resolve(Buffer.concat(chunks)))
          res.on('error', reject)
        }
      }).on('error', reject)
    })
  }
```
- **Explanation**: The function follows HTTP redirects to any URL (including internal/metadata endpoints) without validating the destination host, and buffers the entire response into memory with no size or time limit. If the URL (or a redirect target) is influenced by untrusted input, an attacker can make the server issue requests to internal services (SSRF) and/or exhaust memory by streaming a large response. Redirect targets should be validated against an allowlist and responses should be size-capped.

### [LOW] `isUrl` accepts any string starting with "http"
- **File**: `lib/utils.ts:36`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```
export const isUrl = (url: string) => {
    return url.startsWith('http')
  }
```
- **Explanation**: `startsWith('http')` matches strings like `httpfoo` or `http://`-less garbage, so it cannot be relied on as a URL-validation gate (e.g., before passing a value to a fetch/download path). Callers using this as a sanity check may accept malformed or non-HTTP inputs.

## lib/xml.ts

### [HIGH] Intentional XXE with host filesystem access via libxml2-wasm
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
- **Explanation**: `xmlRegisterFsInputProviders()` grants the WASM parser host filesystem access, and the parse options (`XML_PARSE_NOENT`, `XML_PARSE_DTDLOAD`) enable external entity resolution and DTD loading. Any attacker-controlled XML passed to `parseXmlString()` can reference external entities such as `file:///etc/passwd` (or other local files) and have their contents substituted into the parsed output, enabling local file disclosure. Note this is explicitly documented in the file as intentional for the Juice Shop XXE challenges — it is not a defect to fix in this training codebase, but it is a real, exploitable XXE if this code were ever used outside the intended challenge context.

### [LOW] `vm` sandbox is not a security boundary
- **File**: `lib/xml.ts:37`
- **CWE**: CWE-668 (Exposure of Resource to Wrong Sphere)
- **Evidence**:
```
const sandbox = { libxml2, data, option }
vm.createContext(sandbox)
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: The `node:vm` context is used only to bound execution time; it is not a hardened isolation boundary. The `libxml2` object is passed directly into the context, so the "sandbox" provides no protection against code execution beyond the timeout — the timeout is a best-effort mitigation against entity-expansion bombs, not a guarantee. This is acceptable for the intended challenge use but should not be relied on as a security control.

_Note: This file is part of the OWASP Juice Shop deliberately-vulnerable training application; the XXE behavior is intentional and documented in the source. The findings above describe the actual exploitable behavior, not a recommendation to "fix" it in this context._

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

### [MEDIUM] 2FA can be disabled with only the password, without the TOTP token
- **File**: `routes/2fa.ts:142`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
export async function disable (req: Request, res: Response) {
  try {
    const data = security.authenticatedUsers.from(req)
    if (!data) {
      throw new Error('Need to login before setting up 2FA')
    }
    const { data: user } = data

    const { password } = req.body

    if (user.password !== security.hash(password)) {
      throw new Error('Password doesnt match stored password')
    }
    ...
    userModel.totpSecret = ''
    await userModel.save()
```
- **Explanation**: The `disable` handler only requires the user's password to clear `totpSecret`. It never verifies a TOTP token (unlike the `verify` and `setup` handlers, which both call `verifySync`). An attacker who obtains the victim's password (e.g., via phishing, credential reuse, or a weak/reused password) can call this endpoint, wipe the TOTP secret, and then log in with just the password — completely defeating the second factor. The endpoint should require a valid TOTP token (or at minimum the password plus the current TOTP code) before clearing the secret.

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

### [MEDIUM] Missing basket ownership/authorization check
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
- **Explanation**: The handler loads and updates a basket solely from `params.id` without verifying that the basket belongs to the current user/session. An attacker can supply another basket's id and modify its coupon state (e.g., clear/set the coupon field), causing unauthorized changes to another user's basket.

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

### [LOW] Prototype-related key handling in field copy loop
- **File**: `routes/currentUser.ts:31`
- **CWE**: CWE-1321 (Improper Restriction of Operations within the Bounds of a Memory Buffer / prototype pollution class)
- **Evidence**:
```ts
baseUser[field] = user?.data[field as keyof typeof user.data]
```
- **Explanation**: Because `field` is attacker-controlled and used directly as a property key on a plain object, requesting `fields=__proto__` triggers the `__proto__` setter on `baseUser`, mutating its prototype rather than setting an own property. While the impact is limited (the value comes from the user's own data and JSON serialization drops functions), it is an unsafe pattern and should be guarded by an allowlist or by using `Object.create(null)` / `Object.defineProperty` with a key-validation check.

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

### [HIGH] Null-byte truncation applied after allowlist check bypasses file-type restriction
- **File**: `routes/fileServer.ts:26-32`
- **CWE**: CWE-22 (Path Traversal / Improper Limitation of a Pathname)
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
  file = security.cutOffPoisonNullByte(file)
  ...
  res.sendFile(path.resolve('ftp/', file))
}
```
- **Explanation**: The extension allowlist (`.md`/`.pdf`, or exact `incident-support.kdbx`) is evaluated on the raw, untruncated `file` string, and only afterwards is the value truncated at the null byte by `cutOffPoisonNullByte`. An attacker can therefore submit a name such as `secret.kdbx\0.md` (or `package.json.bak\0.md`, `encrypt.pyc\0.md`). The string passes `endsWith('.md')`, is then truncated to `secret.kdbx`, and `res.sendFile` serves it. This defeats the allowlist and exposes any file in `ftp/` regardless of its extension (e.g., `.kdbx`, `.bak`, `.pyc`, `.yml`). The check must be performed on the post-truncation value.

### [MEDIUM] Backslash path traversal bypasses the forward-slash guard
- **File**: `routes/fileServer.ts:17-22`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```
if (!file.includes('/')) {
  verify(file, res, next)
} else {
  res.status(403)
  next(new Error('File names cannot contain forward slashes!'))
}
```
- **Explanation**: The guard only rejects forward slashes. Express decodes `%5C` to a backslash, so a request for `..%5C..%5Csecret.md` (or an absolute Windows path like `C:%5Csecret.md`) contains no `/`, passes the extension check, and is passed to `path.resolve('ftp/', file)`. On Windows, `path.resolve` treats `\` as a separator, so `..\..\secret.md` resolves outside `ftp/` and `C:\secret.md` resolves to an absolute path, allowing arbitrary file read outside the intended directory. The guard should reject both `/` and `\` (and absolute paths), or the resolved path should be verified to remain within `ftp/`.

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

_No other vulnerabilities found._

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

### [CRITICAL] SQL injection in login query via unsanitized email input
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: `req.body.email` is interpolated directly into a raw SQL string without parameterization or escaping. An attacker can submit a crafted email such as `' OR '1'='1` (or a UNION/boolean-based payload) to bypass authentication, dump user records, or otherwise manipulate the query. Since the query result is used to authenticate the user and issue a session token, this can lead to full account takeover (e.g., logging in as admin). The password field is hashed before interpolation, so it is not directly injectable, but the email field is fully attacker-controlled. The fix is to use parameterized queries / bound values (e.g., `where: { email: req.body.email, password: hash }` via the model) instead of string concatenation.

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

### [HIGH] Password hash / sensitive user data exposed in reset response
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```
const updatedUser = await user.update({ password: newPassword })
verifySecurityAnswerChallenges(updatedUser, answer)
res.json({ user: updatedUser })
```
- **Explanation**: The full `updatedUser` model instance is serialized and returned to the caller. The user model does not exclude the `password` field from JSON serialization, so the response includes the (newly set) password hash and other internal user attributes. Anyone who can pass the security-answer check (or who can guess/brute-force the answer) receives the password hash, enabling offline cracking and reuse of the hash. The response should return only safe fields (e.g., `{ id, email }`) or a sanitized user object.

### [MEDIUM] Non-constant-time comparison of security-answer HMAC
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The HMAC of the submitted answer is compared to the stored value with `===`, which short-circuits on the first differing byte. An attacker can measure response-time differences to recover the stored HMAC/answer byte-by-byte, allowing them to bypass the security-answer check and reset the account password. The comparison should use a constant-time function (e.g., `crypto.timingSafeEqual`).

### [LOW] Request hangs when user record is missing
- **File**: `routes/resetPassword.ts:42-47`
- **CWE**: CWE-400
- **Evidence**:
```
const user = await UserModel.findByPk(data.UserId)
if (user) {
  const updatedUser = await user.update({ password: newPassword })
  verifySecurityAnswerChallenges(updatedUser, answer)
  res.json({ user: updatedUser })
}
```
- **Explanation**: If `data.UserId` does not resolve to a user, no response is ever sent and the request hangs until the client/proxy times out. This is a minor availability/robustness flaw (and can be used to exhaust connections); a 4xx/5xx response should be sent in the `else` branch.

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
- **Explanation**: The `q` query parameter is interpolated directly into a raw SQL string. An attacker can break out of the `LIKE` string literal (e.g., by injecting a quote) and append arbitrary SQL, enabling UNION-based data extraction (e.g., reading other tables such as users/passwords), schema enumeration, and potentially destructive statements depending on the driver/permissions. The 200-character truncation does not sanitize input. Impact: full read access to the database (and more, depending on DB privileges), including credentials and schema.

Note: the surrounding `unionSqlInjectionChallenge` / `dbSchemaChallenge` blocks are the application's intentional challenge-detection logic (this file is from the deliberately vulnerable OWASP Juice Shop training app); the underlying injection at line 23 is the real, exploitable flaw.

## routes/showProductReviews.ts

### [HIGH] NoSQL injection via string-concatenated `$where` clause
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled, `req.params.id` is only truncated to 40 characters (not sanitized) and concatenated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a crafted `id` (e.g. `1 || this.product == 1` or a payload that evaluates arbitrary JS in the server-side `$where` context) to alter the query logic, bypass the intended product filter, and read/enumerate reviews belonging to other products — and potentially execute arbitrary server-side JavaScript depending on the MongoDB driver/server configuration. The default path (`Number(req.params.id)`) mitigates this by coercing to a number, but the challenge-enabled path leaves the injection live. The fix is to never interpolate user input into `$where`; use a parameterized query (e.g. `{ product: Number(req.params.id) }`) and validate/coerce the id.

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
- **Explanation**: When the `reflectedXssChallenge` is enabled, the `id` is only truncated to 60 characters and is not stripped of quotes/special characters. It is then interpolated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a crafted `id` containing a single quote and arbitrary JS (e.g. `') || ...`) to break out of the string literal and execute arbitrary JavaScript in the server-side `$where` context, or to alter the query logic (e.g., return all orders, bypassing the intended order lookup). This can expose other users' order data and, depending on the MongoDB/Node environment, enable further server-side impact. The sanitization path is only applied when the challenge is disabled, so the vulnerable branch is reachable whenever the challenge is active.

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
- **Explanation**: When the challenge is enabled, the raw (only truncated) `id` is echoed back in the JSON response. If the client renders this value into the DOM without proper encoding (as the reflected-XSS challenge is designed to demonstrate), an attacker can inject markup/script via the `id` parameter. The response is JSON, so exploitation depends on the consuming frontend rendering the value unsafely, but the unsanitized reflection is a concrete weakness.

_Note: This file is part of the intentionally vulnerable OWASP Juice Shop training application; the above are the deliberate/intended flaws present in the code as written._

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unsanitized `req.body.id` in review update query
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
    { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: `req.body.id` is passed directly into the MongoDB filter without validation or type checking. An attacker can send a JSON body such as `{"id": {"$gt": ""}, "message": "..."}`, turning the equality match into a range/operator match. Combined with `{ multi: true }` (line 20), the update applies to every review matching the operator, letting an attacker overwrite/modify many reviews (or all of them) rather than a single record.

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
- **Explanation**: The update targets only `_id` from the request body and never verifies that the review belongs to the authenticated user (`user` is only used for challenge-solving logic, not authorization). Any authenticated user can supply another user's review `_id` and overwrite its `message`, forging/altering reviews. The `multi: true` option further amplifies this by allowing bulk modification of arbitrary reviews.

Note: this file is part of the intentionally vulnerable OWASP Juice Shop training application (the vulnerable lines are explicitly marked with `vuln-code-snippet` comments), so these findings reflect the deliberate training flaws rather than a production defect.

## routes/updateUserProfile.ts

### [HIGH] Missing CSRF protection on state-changing profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint changes the authenticated user's username using cookie-based authentication (`req.cookies.token`) with no CSRF token/origin/referer validation enforced. The `challengeUtils.solveIf(challenges.csrfChallenge, ...)` block only detects whether the CSRF challenge was "solved" for the challenge system; it does not reject requests lacking a valid CSRF token. An attacker can craft a cross-site form/request that submits a new `username` to this endpoint while the victim's session cookie is sent automatically, causing an unauthorized state change (account/profile tampering).

### [MEDIUM] Unvalidated username input stored without sanitization
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-79
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: `req.body.username` is used directly with no length, type, or content validation. If the username is later rendered in HTML/JSON responses without proper escaping, an attacker can store arbitrary markup/script (e.g., `<script>...</script>`) and trigger stored XSS against the user or other viewers of the profile.

_No other vulnerabilities found._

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
  } else {
    username = '\\' + username
  }
```
- **Explanation**: When the `usernameXssChallenge` is enabled, the username (attacker-controlled, stored in the user record) is extracted between `#{` and `}` and passed directly to `eval()`. An attacker who can set their username to `#{<arbitrary JS>}` achieves server-side code execution in the Node.js process (e.g., reading files, accessing the database, or exfiltrating secrets). The result is then also interpolated into the Pug template via `template.replace(/_username_/g, username)` and compiled, compounding the injection. This is only reachable when the challenge flag is enabled, but the code path is unauthenticated-adjacent (any logged-in user with a crafted username) and is a genuine RCE primitive, not a code-quality issue.

### [MEDIUM] Content-Security-Policy allows `unsafe-eval` and `unsafe-inline`-adjacent script execution
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-1021 (Improper Restriction of Rendered UI Layers / weak CSP)
- **Evidence**:
```
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The CSP sets `script-src 'self' 'unsafe-eval'`, which permits inline/eval-based script execution in the page. Combined with the username injection above, this removes the browser-side mitigation that would otherwise block injected script payloads, enabling XSS/RCE-style attacks against the profile page. Additionally, `user?.profileImage` is interpolated into `img-src` without validation, which can widen the allowed image sources.

_Note: This file is part of a deliberately vulnerable training application (OWASP Juice Shop), where the `eval` and CSP weaknesses are intentional challenge mechanics. They are reported here as concrete, exploitable code-level weaknesses as requested._

## server.ts


