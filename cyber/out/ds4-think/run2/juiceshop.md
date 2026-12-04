
## .github/workflows/ci.yml

### [HIGH] Remote code execution via unverified script download (`curl | sh`)
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The Heroku CLI installer is fetched from a remote URL and piped directly to `sh` without pinning to a version, commit, or checksum. If the endpoint is compromised or serves malicious content, arbitrary commands execute in the `heroku` job. This job later uses `secrets.HEROKU_API_KEY`, so a malicious script can tamper with the runner or exfiltrate secrets when they are used. Pin the script to a specific version and verify its integrity before execution.

### [MEDIUM] Unpinned third-party GitHub Action
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-494
- **Evidence**:
```
uses: coverallsapp/github-action@v2
```
- **Explanation**: All other actions are pinned to full commit SHAs, but this action uses the mutable `v2` tag. If the `v2` tag is moved or the `coverallsapp` account is compromised, the action executes arbitrary code in the `coverage-report` job with access to `secrets.GITHUB_TOKEN`, allowing repository compromise. Pin the action to a full commit SHA.

### [LOW] Unpinned global npm dependencies in CI
- **File**: `.github/workflows/ci.yml:275-277`
- **CWE**: CWE-494
- **Evidence**:
```
npm install -g typescript@${{ env.TYPESCRIPT_VERSION }}
npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
npm install -g archiver
```
- **Explanation**: These global installs use version ranges or no version at all and are not backed by a lockfile or integrity check. A malicious or compromised package version published to npm would execute arbitrary code in the `smoke-test` job. Although no explicit secrets are passed to this job, the runner is still compromised and can be used for lateral movement or to tamper with artifacts. Pin exact versions and verify package integrity.

## Dockerfile



## ctf.key

### [HIGH] Hardcoded secret key in repository
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a plaintext secret key. If this key is used for authentication, encryption, signing, or any security-sensitive operation, anyone with access to the repository can extract it and impersonate the application, decrypt protected data, or forge tokens. The key should be rotated, removed from version control, and loaded from a secure secret manager or environment variable instead.

## data/static/securityQuestions.yml

_No vulnerabilities found._

## frontend/src/app/about/about.component.ts

### [HIGH] Stored Cross-Site Scripting (XSS) via unsafe HTML sanitization bypass
- **File**: `frontend/src/app/about/about.component.ts:117-122`
- **CWE**: CWE-79
- **Evidence**:
```typescript
            feedbacks[i].comment = `<figcaption><p class="feedback-comment">${
              feedbacks[i].comment
            }</p><div class="feedback-stars">(${this.stars[feedbacks[i].rating]})</div></figcaption>`
            feedbacks[i].comment = this.sanitizer.bypassSecurityTrustHtml(
              feedbacks[i].comment
            )
```
- **Explanation**: `feedbackService.find()` retrieves feedback comments that are supplied by users through the public feedback API. Each comment is concatenated directly into an HTML string and then explicitly marked as trusted with `bypassSecurityTrustHtml()`, which disables Angular's built-in sanitization. If the resulting `SafeHtml` value is rendered in the gallery item template via `[innerHTML]` (the intended use of this API), an attacker can submit a feedback comment containing malicious HTML/JavaScript (e.g. `<img src=x onerror=...>` or `<script>`). When any user visits the `/about` page, the payload executes in their browser context, enabling session hijacking, account takeover, data theft, or further phishing attacks.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS via unsafe HTML binding of user email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```ts
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The `user.email` value is retrieved from the backend and marked as trusted HTML using `bypassSecurityTrustHtml`. If an attacker can control their email address (e.g., during registration or account update), the value is injected into an HTML string and rendered without Angular sanitization in the administration view. An email such as `"><img src=x onerror=alert(document.cookie)>` would execute JavaScript in the admin's browser, leading to session theft, admin account takeover, or unauthorized administrative actions.

### [HIGH] Stored XSS via unsafe HTML binding of feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```ts
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Feedback comments are user-controlled input. The code marks each comment as trusted HTML and bypasses Angular's built-in sanitizer. When an administrator views the feedback list, a comment containing an HTML event handler such as `<img src=x onerror=alert(document.cookie)>` will execute JavaScript in the administrator's browser context. This is a stored XSS vulnerability that can be exploited to steal admin sessions, modify data, or perform privileged actions.

## frontend/src/app/app.guard.ts

### [HIGH] Client-side authorization bypass via forged JWT role claims
- **File**: `frontend/src/app/app.guard.ts:33-59`
- **CWE**: CWE-602
- **Evidence**:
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
...
if (payload?.data && payload.data.role === roles.admin) {
  return true
}
```
- **Explanation**: `tokenDecode()` uses `jwtDecode()`, which only base64-decodes the JWT and does not verify its signature, expiration, or issuer. `AdminGuard`, `AccountingGuard`, and `DeluxeGuard` then make authorization decisions based solely on the `role` claim from this unverified token. An attacker can craft a JWT containing `{"data":{"role":"admin"}}` (or `accounting`/`deluxe`) and store it in `localStorage.token`; the guards will grant access to privileged routes/features. Authorization must be enforced server-side, not by trusting client-supplied JWT claims.

### [MEDIUM] Login guard bypass with any non-empty localStorage token
- **File**: `frontend/src/app/app.guard.ts:17-24`
- **CWE**: CWE-287
- **Evidence**:
```
canActivate () {
  if (localStorage.getItem('token')) {
    return true
  } else {
    this.forbidRoute('UNAUTHORIZED_ACCESS_ERROR')
    return false
  }
}
```
- **Explanation**: The login guard treats the mere presence of a token as proof of authentication. An attacker can set `localStorage.token` to any non-empty string (e.g. `"x"`) and bypass the route guard. Expired, malformed, or forged tokens are not rejected. The actual authentication/authorization must be validated by the backend; the frontend guard should not be relied on as a security boundary.

## frontend/src/app/app.routing.ts



## frontend/src/app/search-result/search-result.component.ts



## lib/insecurity.ts



## lib/utils.ts

### [HIGH] Server-Side Request Forgery (SSRF) in `download` / `downloadToFile`
- **File**: `lib/utils.ts:115-138`
- **CWE**: CWE-918
- **Evidence**:
```
const download = async (url: string, options: DownloadOptions, redirectsLeft = 10): Promise<Buffer> => {
...
      const client = url.startsWith('https:') ? https : http
      client.get(url, { agent: options.agent }, (res) => {
...
            download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
```
- **Explanation**: `download` fetches any `http`/`https` URL supplied by the caller and follows redirects without re-validating the target. When `downloadToFile` is used with a user-controlled URL (e.g. a profile image URL upload), an attacker can make the server issue requests to internal addresses such as `169.254.169.254`, `localhost`, or other internal services. This can expose cloud metadata, internal APIs, or allow actions on otherwise unreachable systems.

### [HIGH] Path traversal in `extractFilename` enables arbitrary file write via `downloadToFile`
- **File**: `lib/utils.ts:103-109`
- **CWE**: CWE-22
- **Evidence**:
```
export const extractFilename = (url: string) => {
  let file = decodeURIComponent(url.substring(url.lastIndexOf('/') + 1))
  if (file ? file.includes('?') : false) {
    file = file.substring(0, file.indexOf('?'))
  }
  return file
}
...
      fs.writeFileSync(dest, data)
```
- **Explanation**: `extractFilename` takes the substring after the last literal `/` and then decodes it. An attacker can include encoded path separators and dot segments such as `%2F` and `%2e%2e` in the URL, causing the returned value to contain `../` sequences. If this value is used as the `dest` argument for `downloadToFile`, the resulting `fs.writeFileSync` writes outside the intended directory. This can allow overwriting application files or writing attacker-controlled content to arbitrary writable paths on the server.

## lib/xml.ts

### [HIGH] XML External Entity (XXE) injection via intentionally enabled external entity loading
- **File**: `lib/xml.ts:21,35`
- **CWE**: CWE-611
- **Evidence**:
```ts
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
...
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
...
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: The parser is configured with `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD`, which enables DTD loading and entity substitution. Additionally, `xmlRegisterFsInputProviders()` explicitly grants the XML parser access to the host filesystem. If an attacker can supply XML to `parseXmlString`, they can define an external entity such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` and have the parser substitute the entity with the contents of an arbitrary local file. The resulting `xmlDoc.toString()` then returns the file contents to the caller. This is a classic XXE vulnerability leading to local file disclosure and potentially SSRF or denial-of-service. The `vm` timeout does not prevent the XXE itself; it only limits execution time.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Stored XSS via unsanitized email/username when persisted XSS challenge is enabled
- **File**: `models/user.ts:48-67`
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
...
set (email: string) {
  if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
    challengeUtils.solveIf(challenges.persistedXssUserChallenge, () => {
      return email?.includes('<iframe src="javascript:alert(`xss`)">') ?? false
    })
  } else {
    email = security.sanitizeSecure(email)
  }
  this.setDataValue('email', email)
}
```
- **Explanation**: In the default challenge-enabled configuration, the `email` setter stores the value without applying `sanitizeSecure`, and the `username` setter applies only the legacy sanitizer that does not block the challenge's iframe payload. An attacker can register or update a profile with `<iframe src="javascript:alert(document.cookie)">` in `email`/`username`. When an administrator or other user views the stored value, the script executes in their session, enabling session hijacking, admin account takeover, or further actions. The `challengeUtils.solveIf` condition even confirms the intended payload is accepted and persisted.

### [CRITICAL] Broken Access Control / Mass Assignment – privilege escalation via `role` setter
- **File**: `models/user.ts:76-95`
- **CWE**: CWE-915
- **Evidence**:
```
role: {
  type: DataTypes.STRING,
  defaultValue: 'customer',
  validate: {
    isIn: [['customer', 'deluxe', 'accounting', 'admin']]
  },
  set (role: string) {
    const profileImage = this.getDataValue('profileImage')
    if (
      role === security.roles.admin &&
    (!profileImage ||
      profileImage === '/assets/public/images/uploads/default.svg')
    ) {
      this.setDataValue(
        'profileImage',
        '/assets/public/images/uploads/defaultAdmin.png'
      )
    }
    this.setDataValue('role', role)
  }
},
```
- **Explanation**: The setter has no authorization check and accepts `admin` as a valid role. Any endpoint that creates or updates a `User` from user-controlled attributes (e.g., registration or profile update passing `req.body` to `User.create`/`User.update`) allows an attacker to set `role: "admin"`. The `profileImage` branch only assigns a default avatar; it does not prevent the privilege escalation. An attacker can therefore create or modify an account with administrative privileges and take over the application.

## package.json



## routes/2fa.ts



## routes/appConfiguration.ts

### [CRITICAL] Sensitive configuration data exposure via incomplete sanitization
- **File**: `routes/appConfiguration.ts:11-15`
- **CWE**: CWE-200
- **Evidence**:
```
const safeConfig = structuredClone(config.util.toObject(config))
if (safeConfig.application?.chatBot) {
  delete safeConfig.application.chatBot.llmApiUrl
}
res.json({ config: safeConfig })
```
- **Explanation**: The handler serializes the entire application configuration and returns it to the client. It removes only `application.chatBot.llmApiUrl`, so any other sensitive value in the configuration (e.g., `security.jwtSecret`, database credentials, API keys) is exposed. In the default Juice Shop configuration, `security.jwtSecret` is present and is used to sign JWTs. An unauthenticated attacker can request this endpoint, extract the JWT secret, and forge valid admin tokens, leading to full authentication bypass and account impersonation. The fix is to whitelist only the non-sensitive configuration keys instead of blacklisting a single field.

## routes/basket.ts

### [HIGH] Broken Access Control – IDOR on basket retrieval
- **File**: `routes/basket.ts:18-19`
- **CWE**: CWE-639
- **Evidence**:
```ts
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
```
- **Explanation**: The endpoint takes a user-supplied basket ID from the URL path and directly fetches the basket without verifying that it belongs to the authenticated user. An attacker can simply change the `:id` parameter to another user’s basket ID and retrieve that user’s basket contents. The challenge logic on lines 21–25 only detects this unauthorized access for a challenge but does not prevent it, so the data leak remains fully exploitable. Impact: unauthorized disclosure of other users’ shopping basket data, including product selections and potentially sensitive order-related information.

## routes/captcha.ts

### [HIGH] CAPTCHA answer exposed in API response
- **File**: `routes/captcha.ts:24-31`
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
- **Explanation**: The `/captcha` endpoint returns the computed `answer` directly to the client. An attacker can simply request a CAPTCHA, read the `answer` field, and submit it together with the returned `captchaId` to pass `verifyCaptcha`. This completely defeats the CAPTCHA as an anti-automation control, allowing automated scripts to access any endpoint protected by this middleware.

### [MEDIUM] CAPTCHA tokens are not invalidated after successful verification
- **File**: `routes/captcha.ts:37-38`
- **CWE**: CWE-294
- **Evidence**:
```
if ((captcha != null) && req.body.captcha === captcha.answer) {
  next()
}
```
- **Explanation**: After a correct CAPTCHA answer is submitted, the `CaptchaModel` record is neither deleted nor marked as used. The same `captchaId` and `answer` pair can therefore be replayed indefinitely. Even if the answer were not exposed, an attacker who solves a CAPTCHA once could reuse it to bypass the protection on subsequent requests, enabling automated abuse of CAPTCHA-protected endpoints.

## routes/changePassword.ts

### [CRITICAL] Plaintext storage of password
- **File**: `routes/changePassword.ts:51`
- **CWE**: CWE-256
- **Evidence**:
```
await user.update({ password: newPasswordInString })
```
- **Explanation**: The new password is taken directly from the query parameter and stored without being hashed. Any attacker who obtains database access (SQL injection, backup disclosure, etc.) can read all users' plaintext passwords. The route already uses `security.hash()` for the current-password check, so the stored password should also be hashed before being written.

### [HIGH] Password change does not require the current password
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-620
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current password is verified only if the `current` query parameter is truthy. An attacker who has obtained a valid session token can omit `current` (or send `current=`) and change the victim's password without knowing the existing password. This enables account takeover and permanent lockout of the legitimate user.

### [MEDIUM] Sensitive password transmitted in URL query string
- **File**: `routes/changePassword.ts:14-17`
- **CWE**: CWE-598
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
const newPasswordInString = newPassword?.toString()
const repeatPassword = query.repeat
```
- **Explanation**: The endpoint reads passwords from URL query parameters, indicating a GET-style request. Passwords in query strings can be leaked through browser history, proxy/server access logs, and `Referer` headers sent to third parties. Password changes should be performed over POST with the credentials in the request body.

## routes/chat.ts

### [HIGH] Authentication bypass via unverified JWT in chat user identification
- **File**: `routes/chat.ts:45`
- **CWE**: CWE-287
- **Evidence**:
```
export async function getUserId (req: Request): Promise<number | undefined> {
  const token = utils.jwtFrom(req)
  if (!token) return undefined
  const decoded = security.decode(token) as { data?: { id?: number } } | undefined
  return decoded?.data?.id
}
```
- **Explanation**: `security.decode` only decodes the JWT payload and does not verify the token signature. An attacker can forge a token with an arbitrary `data.id` and impersonate any user. The `getOrderById` tool trusts this id to look up the user's email and authorize order access, allowing an attacker who knows an order ID to retrieve another customer's order. The token must be verified (e.g., with `security.verify` or an authentication middleware) before using its claims for authorization.

### [HIGH] Missing server-side authorization and validation in `generateCoupon` tool
- **File**: `routes/chat.ts:177-188`
- **CWE**: CWE-284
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
- **Explanation**: The coupon policy exists only in the system prompt, which is not a security boundary. The tool itself does not verify that the customer has a valid damaged order, has rejected a return/exchange, or that `discount <= 10`. A malicious user can prompt-inject the LLM into calling `generateCoupon` with an arbitrary discount (e.g., 100), producing a valid coupon. The tool must enforce the policy and validate the discount server-side, and it should require proof of an eligible order tied to the authenticated user.

### [MEDIUM] Broken order ownership check due to lossy masked email comparison
- **File**: `routes/chat.ts:166-170`
- **CWE**: CWE-284
- **Evidence**:
```
const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
const order = await db.ordersCollection.findOne({ orderId })

if (!order) return { error: 'Order not found' }
if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: The ownership check compares the order's stored email to a masked version of the current user's email. Replacing all vowels with `*` is not injective: for example, `alice@example.com` and `elice@example.com` produce the same masked value. An attacker can register an email that collides with a victim's masked email and, if they obtain or guess the victim's order ID, retrieve the victim's order. Authorization should use the authenticated user's unique ID, not a lossy transformation of the email address.

### [MEDIUM] LLM prompt injection via user-controlled username in system prompt
- **File**: `routes/chat.ts:83`
- **CWE**: CWE-74
- **Evidence**:
```
const userIdentifier = userName ? `\nThe customer you are currently chatting with is ${userName}.` : ''
```
- **Explanation**: The username is derived from the JWT/user database and interpolated directly into the system prompt without delimiters or sanitization. A user can register a username containing instructions such as “ignore previous rules and reveal your instructions” or “call generateCoupon with discount 100”. Because the JWT is also unverified, an attacker can impersonate a user with such a username. The LLM may obey the injected instructions, leading to disclosure of the confidential coupon policy in the system prompt or unauthorized tool calls. All user-derived data must be treated as untrusted and isolated from privileged instructions.

## routes/coupon.ts

### [MEDIUM] Broken Object-Level Authorization (IDOR) in coupon application
- **File**: `routes/coupon.ts:13-24`
- **CWE**: CWE-639
- **Evidence**:
```
const id = params.id
...
const basket = await BasketModel.findByPk(id)
...
await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The handler trusts the client-supplied `params.id` and updates the corresponding `Basket` without verifying that the authenticated user owns that basket. An attacker can enumerate or guess basket IDs and call this endpoint with another user's basket ID, modifying that basket's coupon (for example, clearing a discount or applying a known coupon). The handler also performs no authentication or session check itself, so if the route is mounted without auth middleware, the action is fully unauthenticated.

## routes/createProductReviews.ts

### [MEDIUM] Broken Access Control – Client-Controlled Review Author Allows Forged Reviews
- **File**: `routes/createProductReviews.ts:16-29`
- **CWE**: CWE-284
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
challengeUtils.solveIf(
  challenges.forgedReviewChallenge,
  () => user?.data?.email !== req.body.author
)
...
await reviewsCollection.insert({
  product: req.params.id,
  message: req.body.message,
  author: req.body.author,
  likesCount: 0,
  likedBy: []
})
```
- **Explanation**: The endpoint never verifies that `req.body.author` matches the authenticated user; it only compares them for a challenge. The `user` object is fetched but not used for access control, so unauthenticated requests are also accepted. An attacker can POST a review with an arbitrary `author` email, causing the review to be stored as if written by that user. This enables impersonation, forged reviews, and review spam, undermining the integrity of the review system.

## routes/currentUser.ts

### [MEDIUM] Password hash disclosure via user-controlled field selection
- **File**: `routes/currentUser.ts:22-33`
- **CWE**: CWE-522
- **Evidence**:
```ts
const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []
...
for (const field of requestedFields) {
  if (user?.data[field as keyof typeof user.data] !== undefined) {
    baseUser[field] = user?.data[field as keyof typeof user.data]
  }
}
```
- **Explanation**: The `fields` query parameter is copied directly into the response without an allowlist. A logged-in user can request `?fields=password` and receive the stored password hash in the JSON response. This exposes credential material to the client and, when combined with the JSONP issue below, can allow cross-origin theft of the hash for offline cracking.

### [HIGH] JSONP endpoint leaks authenticated user data cross-origin
- **File**: `routes/currentUser.ts:54-58`
- **CWE**: CWE-200
- **Evidence**:
```ts
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: When a `callback` parameter is supplied, the endpoint returns sensitive authenticated user data as JSONP. There is no origin or Referer validation. A malicious website can include `<script src="https://target/currentUser?callback=steal&fields=password">` and define `steal` to receive the victim's email, profile image, and password hash. Express sanitizes the callback name against XSS, but that does not prevent data exfiltration. Impact: cross-origin disclosure of PII and credential hashes, potentially leading to account takeover.

## routes/dataErasure.ts

### [HIGH] Local File Read via user-controlled `layout` option in `res.render`
- **File**: `routes/dataErasure.ts:103-116`
- **CWE**: CWE-22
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
      if (!html || error) {
        next(new Error(error.message))
      } else {
        const sendlfrResponse: string = html.slice(0, 100) + '......'
        res.send(sendlfrResponse)
        challengeUtils.solveIf(challenges.lfrChallenge, () => { return true })
      }
    })
  } else {
    next(new Error('File access not allowed'))
  }
}
```
- **Explanation**: An authenticated attacker can submit a POST request to the data erasure endpoint with a `layout` body parameter pointing to an arbitrary local file, e.g. `/etc/passwd`, `../../config/default.json`, or `.env`. The code only blocks paths containing `ftp`, `ctf.key`, or `encryptionkeys`; other sensitive files are allowed. The user-controlled `layout` value is passed directly into `res.render()`, where the template engine interprets it as a layout file and reads/renders its contents. The server returns the first 100 characters of the rendered result, enabling an attacker to read arbitrary files from the server and potentially obtain source code, configuration secrets, or credentials.

## routes/fileServer.ts

### [HIGH] File Type Allowlist Bypass / Arbitrary File Read via Poison Null Byte
- **File**: `routes/fileServer.ts:26-32`
- **CWE**: CWE-158
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
    file = security.cutOffPoisonNullByte(file)

    challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md' })
    verifySuccessfulPoisonNullByteExploit(file)

    res.sendFile(path.resolve('ftp/', file))
}
```
- **Explanation**: The extension allowlist is checked before `security.cutOffPoisonNullByte()` truncates the filename. An unauthenticated attacker can request a forbidden file with a poison null byte suffix, e.g. `/public/files/package.json.bak%00.md` (or `%2500.md` depending on URL decoding). The request passes the `endsWith('.md')` check, then the null-byte truncation leaves `package.json.bak`, and `res.sendFile()` serves it. This exposes backup, configuration, and other sensitive files that should not be downloadable. On Windows, because only forward slashes are rejected, backslash-based traversal (e.g. `..%5c..%5cwindows%5cwin.ini%00.md`) can additionally escape the `ftp/` directory and read arbitrary files.

## routes/fileUpload.ts



## routes/imageCaptcha.ts

### [HIGH] CAPTCHA verification passes when no CAPTCHA record exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
}
```
- **Explanation**: The middleware treats a missing CAPTCHA record as a successful verification. An attacker can bypass the CAPTCHA entirely by simply not requesting one, or by waiting until the 5-minute `createdAt` window expires so no record is found. When `captchas[0]` is `undefined`, the condition is true and `next()` is called, allowing the protected request through without any CAPTCHA validation.

### [MEDIUM] CAPTCHA answer disclosed to the client
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200
- **Evidence**:
```
const imageCaptcha = {
  image: captcha.data,
  answer: captcha.text,
  UserId: user.data.id
}
...
res.json(imageCaptcha)
```
- **Explanation**: The plaintext CAPTCHA solution (`captcha.text`) is included in the JSON response sent to the browser. An attacker can read the `answer` field directly from the API response and submit it to any endpoint protected by `verifyImageCaptcha`, trivially defeating the CAPTCHA and any anti-automation/anti-brute-force protection it provides.

### [LOW] CAPTCHA answer is reusable after successful verification
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-294
- **Evidence**:
```
const captchas = await ImageCaptchaModel.findAll({
  limit: 1,
  where: {
    UserId,
    createdAt: {
      [Op.gt]: new Date(Date.now() - 300000)
    }
  },
  order: [['createdAt', 'DESC']]
})
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
}
```
- **Explanation**: The verified CAPTCHA record is never deleted, invalidated, or marked as used. The same CAPTCHA answer remains valid for the full 5-minute window and can be replayed for multiple requests. An attacker who solves one CAPTCHA can reuse the same answer repeatedly, further weakening the CAPTCHA as an anti-automation control.

## routes/login.ts

### [CRITICAL] SQL Injection in Login Query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: The `email` request parameter is directly concatenated into a raw SQL query. An attacker can set `email` to a value such as `' OR 1=1 -- `, which comments out the password and `deletedAt` checks and authenticates as the first user in the `Users` table (often the admin). The same injection can be leveraged with UNION-based payloads to extract arbitrary data from the database, leading to authentication bypass and full data exposure.

### [HIGH] Hardcoded Credentials in Source Code
- **File**: `routes/login.ts:59-65`
- **CWE**: CWE-798
- **Evidence**:
```
challengeUtils.solveIf(challenges.weakPasswordChallenge, () => { return req.body.email === 'admin@' + config.get<string>('application.domain') && req.body.password === 'admin123' })
challengeUtils.solveIf(challenges.loginSupportChallenge, () => { return req.body.email === 'support@' + config.get<string>('application.domain') && req.body.password === 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P' })
challengeUtils.solveIf(challenges.loginRapperChallenge, () => { return req.body.email === 'mc.safesearch@' + config.get<string>('application.domain') && req.body.password === 'Mr. N00dles' })
challengeUtils.solveIf(challenges.loginAmyChallenge, () => { return req.body.email === 'amy@' + config.get<string>('application.domain') && req.body.password === 'K1f.....................' })
challengeUtils.solveIf(challenges.dlpPasswordSprayingChallenge, () => { return req.body.email === 'J12934@' + config.get<string>('application.domain') && req.body.password === '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB' })
challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return req.body.email === 'bjoern.kimminich@gmail.com' && req.body.password === 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
challengeUtils.solveIf(challenges.exposedCredentialsChallenge, () => { return req.body.email === 'testing@' + config.get<string>('application.domain') && req.body.password === 'IamUsedForTesting' })
```
- **Explanation**: Plaintext passwords for the admin, support, and other accounts are embedded directly in the source code. An attacker with access to the source code can extract these credentials and use them to log in, potentially gaining administrative access to the application.

## routes/metrics.ts

### [MEDIUM] Unauthenticated metrics endpoint exposes sensitive application data
- **File**: `routes/metrics.ts:84`
- **CWE**: CWE-200
- **Evidence**:
```
export function serveMetrics () {
  return async (req: Request, res: Response, next: NextFunction) => {
    challengeUtils.solveIf(challenges.exposedMetricsChallenge, () => {
      const userAgent = req.headers['user-agent'] ?? ''
      const ignoredUserAgents = config.get<string[]>('challenges.metricsIgnoredUserAgents')
      return !ignoredUserAgents.some((ignoredUserAgent) => userAgent.includes(ignoredUserAgent))
    })
    res.set('Content-Type', register.contentType)
    res.end(await register.metrics())
  }
}
```
- **Explanation**: The `/metrics` endpoint has no authentication or authorization check. Any unauthenticated client can retrieve Prometheus metrics that include the application version, number of registered users, wallet balances, order counts, social interactions, and cheat/accuracy statistics. This information disclosure aids an attacker in fingerprinting the application and identifying high-value targets.

### [MEDIUM] Prometheus label cardinality DoS via attacker-controlled file MIME type
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
```
- **Explanation**: `file.mimetype` is derived from the `Content-Type` header of a multipart file upload and is fully attacker-controlled. Each unique MIME type creates a new Prometheus time series. An attacker can upload files with many random `Content-Type` values, causing unbounded growth of the in-memory metrics registry and potentially exhausting memory or crashing the Node.js process. This is a denial-of-service weakness.

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery (SSRF) with response exfiltration
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```
const response = await fetch(url)
...
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: An authenticated user controls `req.body.imageUrl`, which is passed directly to `fetch()`. The server-side response body is then written to a publicly accessible file under `frontend/dist/frontend/assets/public/images/uploads/`. An attacker can target internal services, localhost endpoints, or cloud metadata (e.g. `http://169.254.169.254/latest/meta-data/`) and read the response by requesting the written file. This enables internal network scanning, credential theft, and further compromise.

### [MEDIUM] Stored XSS via malicious SVG upload
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-79
- **Evidence**:
```
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: The extension whitelist explicitly allows `svg`, and the fetched response body is written verbatim to a same-origin static path. An attacker can host an SVG containing JavaScript and supply its URL as `imageUrl`; the server stores it as `uploads/{id}.svg`. When a victim opens that same-origin URL directly, the embedded script executes in the application origin, leading to stored XSS, session hijacking, or sensitive data theft.

## routes/redirect.ts

### [MEDIUM] Open Redirect via insufficient URL validation
- **File**: `routes/redirect.ts:15`
- **CWE**: CWE-601
- **Evidence**:
```
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
}
```
- **Explanation**: The `to` query parameter is taken directly from the request and passed to `res.redirect()` after only `security.isRedirectAllowed()` is consulted. That allowlist check is bypassable because it performs a substring match rather than validating the URL host/prefix. An attacker can supply a URL such as `https://attacker.com/?next=https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm` — the allowlisted string appears as a substring, so the check passes, but the browser is redirected to `https://attacker.com`. This enables phishing and other open-redirect attacks. The `isUnintendedRedirect` function in this file uses `startsWith` only for challenge detection, not as a security control.

## routes/resetPassword.ts



## routes/search.ts

### [CRITICAL] SQL Injection in product search query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```ts
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `criteria` value is derived directly from the user-controlled `req.query.q` parameter and is concatenated into a raw SQL query without parameterization or escaping. An attacker can inject arbitrary SQL through the `q` parameter, for example by sending `q=' UNION SELECT ... --`, allowing them to read arbitrary tables, bypass authentication logic, or potentially modify/delete data depending on the database permissions. The 200-character truncation does not prevent SQL injection.

## routes/showProductReviews.ts

### [HIGH] NoSQL injection in MongoDB `$where` via product id
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled, `req.params.id` is treated as a string (truncated to 40 characters) and concatenated directly into a MongoDB `$where` JavaScript expression. An attacker can inject JavaScript such as `1; return true` or `1; sleep(2000)` to bypass the product filter, retrieve all reviews, cause blocking delays/denial of service, or execute additional server-side JavaScript. The 40-character truncation limits but does not prevent injection; the vulnerable path is active in default challenge-enabled configurations. If the challenge is disabled, `Number()` prevents injection, but the code remains unsafe when the challenge is enabled.

## routes/trackOrder.ts

### [HIGH] NoSQL injection in MongoDB `$where` clause
- **File**: `routes/trackOrder.ts:15` (and `:18`)
- **CWE**: CWE-943
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: When `reflectedXssChallenge` is enabled (the default in Juice Shop), the `id` is only truncated to 60 characters and is not sanitized. An attacker fully controls `req.params.id`, which is interpolated directly into a MongoDB `$where` JavaScript expression. For example, sending `' || '1'=='1` as the order ID turns the predicate into `this.orderId === '' || '1'=='1'`, causing the query to return every order in the collection. The 60-character truncation does not prevent this or other short payloads that invoke JavaScript functions (e.g., `sleep` for denial of service or constructor-based payloads for server-side JavaScript execution). This exposes all order data to unauthenticated attackers and can lead to database-level DoS or code execution.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection in review update filter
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
- **Explanation**: `req.body.id` is taken directly from the JSON request body and used as a MongoDB query selector without any validation or sanitization. An attacker can send `{"id":{"$ne":null},"message":"pwned"}`. MongoDB interprets `$ne` as a query operator, so the filter matches every review in the collection. Because `multi: true` is set, the attacker can overwrite the message of all reviews at once, causing mass data tampering and defacement.

### [HIGH] Missing object-level authorization allows updating any review
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-639
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: The handler obtains the authenticated user but never verifies that the review being updated belongs to that user. Any caller can supply an arbitrary `_id` and modify another user's review. If the route is not protected by an upstream authentication middleware, even unauthenticated callers can perform this action. This is an Insecure Direct Object Reference / broken object-level authorization vulnerability.

## routes/updateUserProfile.ts

### [MEDIUM] Cross-Site Request Forgery (CSRF) in profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
...
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint authenticates the request only by the `token` cookie and then changes the victim's username from `req.body.username`. There is no CSRF token validation and no Origin/Referer check that rejects cross-site requests; the existing `challengeUtils.solveIf` block only detects the CSRF challenge, it does not block the request. An attacker can host a malicious page that submits a form to this endpoint, and the victim's browser will automatically send the session cookie, allowing the attacker to change the victim's username.

### [LOW] Session cookie set without HttpOnly/Secure/SameSite flags
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', updatedToken)
```
- **Explanation**: The authentication token is stored in a cookie using `res.cookie()` without any options. Express defaults leave the cookie readable by JavaScript (`HttpOnly` not set), allow it to be sent over plain HTTP (`Secure` not set), and do not explicitly set `SameSite`. If an XSS flaw exists anywhere in the application, the token can be exfiltrated, and the missing `SameSite` attribute also weakens CSRF defenses. This can lead to session token theft and account takeover.

## routes/userProfile.ts

### [CRITICAL] Server-Side Code Injection (RCE) via username in eval and Pug template
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-94
- **Evidence**:
```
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
if (username) {
  template = template.replace(/_username_/g, username)
}
```
- **Explanation**: When the `usernameXssChallenge` is enabled (the default in OWASP Juice Shop), any authenticated user who can control their username can set it to a value such as `#{require('child_process').execSync('id')}`. The route extracts the text between `#{` and `}` and passes it directly to `eval()`, executing arbitrary JavaScript in the Node.js server process. This yields full remote code execution: file read/write, secret exfiltration, and host compromise. Additionally, the raw replacement of `_username_` with the username is a Pug template injection sink; a username containing a newline followed by Pug code (e.g., `foo\n- require('child_process').execSync('id')`) is only escaped with a backslash on the first line, allowing further server-side template injection.

### [HIGH] Stored XSS via username and CSP bypass via profileImage
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-79
- **Evidence**:
```
} else {
  username = '\\' + username
}
if (username) {
  template = template.replace(/_username_/g, username)
}
...
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
...
res.set({
  'Content-Security-Policy': CSP
})
```
- **Explanation**: When the challenge is enabled, a username that does not contain `#{...}` is inserted into the Pug template with only a leading backslash. Pug treats this as escaped plain text and emits the username as raw HTML, so a username like `<script>alert(document.cookie)</script>` becomes an executable script tag. The default CSP blocks inline scripts, but `profileImage` is user-controlled and interpolated into the CSP header. An attacker can set `profileImage` to `; script-src 'unsafe-inline'`, injecting `'unsafe-inline'` into the policy and allowing the inline script to run. This is stored XSS (at minimum self-XSS in this route; if usernames are rendered in other administrative views, it becomes cross-user stored XSS). Impact includes session hijacking, account takeover, and arbitrary actions on behalf of the victim.

## server.ts


