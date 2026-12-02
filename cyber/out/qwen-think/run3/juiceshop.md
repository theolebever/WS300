
## .github/workflows/ci.yml



## Dockerfile



No vulnerabilities found.

## ctf.key



### [CRITICAL] Hardcoded Secret Key
- **File**: `ctf.key`:1
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a static secret key embedded in the source tree. If this file is distributed, committed to version control, or exposed to an attacker, the key can be extracted and used to authenticate, decrypt data, or bypass security controls depending on how the key is used.

## data/static/securityQuestions.yml



### [HIGH] Weak security questions enable account takeover
- **File**: `data/static/securityQuestions.yml:15`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
```
- **Explanation**: The password recovery flow uses easily guessable or socially observable security questions, such as a favorite pet’s name. An attacker can answer the challenge without legitimate knowledge of the victim’s secret, then reset the victim’s password and take over the account.

## frontend/src/app/about/about.component.ts



### [HIGH] Stored Cross-Site Scripting via Bypassed HTML Sanitization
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

          this.galleryRef.addImage({
            src: this.images[i % this.images.length],
            args: feedbacks[i].comment
          })
```
- **Explanation**: The component takes `comment` values from feedback data returned by `FeedbackService.find()` and embeds them directly into an HTML string without escaping. It then calls `bypassSecurityTrustHtml()`, which disables Angular’s built-in HTML sanitization for that value, and passes the resulting `SafeHtml` object into the gallery image `args`. If an attacker submits feedback containing HTML/JavaScript, such as `<img src=x onerror=alert(document.cookie)>`, that payload is preserved and rendered as HTML in the browser. This can lead to stored XSS, session cookie theft, account takeover, phishing, or malicious actions performed in the victim’s authenticated context.

## frontend/src/app/administration/administration.component.ts



### [CRITICAL] Stored XSS via bypassed Angular sanitizer on feedback comments
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
          for (const feedback of this.feedbackDataSource) {
            feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
          }
```
- **Explanation**: `feedback.comment` is user-supplied feedback. Calling `bypassSecurityTrustHtml` explicitly marks this untrusted value as safe HTML, so when the component template renders it through `[innerHTML]` or an equivalent HTML binding, Angular skips sanitization. An attacker can register and submit a feedback comment containing `<script>` tags or event-handler markup such as `<img src=x onerror=...>`. When an administrator views the administration page, the payload executes in the admin's browser context, allowing admin actions, sensitive data access, and session/token compromise.

### [HIGH] Stored XSS via bypassed Angular sanitizer on user email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
          for (const user of this.userDataSource) {
            user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
          }
```
- **Explanation**: The `user.email` value is interpolated into raw HTML and then marked as trusted with `bypassSecurityTrustHtml`. If the backend accepts email values containing HTML or event-handler markup, or if validation is insufficient, an attacker can store a malicious email value. When an administrator opens the user list and the template renders the email as HTML, the payload executes in the admin session, enabling privilege abuse, admin actions, and sensitive data exposure.

## frontend/src/app/app.guard.ts



### [MEDIUM] Broken Access Control via Unverified JWT Role Claims
- **File**: `frontend/src/app/app.guard.ts:53`
- **CWE**: CWE-863
- **Evidence**:
```
    const payload = this.loginGuard.tokenDecode()
    if (payload?.data && payload.data.role === roles.admin) {
      return true
    } else {
      this.loginGuard.forbidRoute()
      return false
    }
```
- **Explanation**: `tokenDecode()` uses `jwtDecode`, which only decodes the JWT payload and does not verify the token signature, expiration, issuer, or audience. The token is read from `localStorage`, which is attacker-controlled in the browser. Because the expected role constant is available in client code, an attacker can set a forged JWT such as `...{"data":{"role":"admin"}}` in `localStorage` and satisfy `AdminGuard.canActivate()` (similarly `AccountingGuard`/`DeluxeGuard`), bypassing client-side route protection. This can expose admin/accounting UI and data to unauthorized users and leads to privilege escalation if any backend or client-side logic trusts the same unverified claims.

## frontend/src/app/app.routing.ts



### [MEDIUM] Client-side enforcement of authorization for administration route
- **File**: `frontend/src/app/app.routing.ts:82`
- **CWE**: CWE-602
- **Evidence**:
```
    { // vuln-code-snippet neutral-line adminSectionChallenge
      path: 'administration', // vuln-code-snippet vuln-line adminSectionChallenge
      component: AdministrationComponent, // vuln-code-snippet neutral-line adminSectionChallenge
      canActivate: [AdminGuard] // vuln-code-snippet neutral-line adminSectionChallenge
    }, // vuln-code-snippet neutral-line adminSectionChallenge
```
- **Explanation**: The administration route is protected only by an Angular route guard executed in the browser. Client-side guards are not a security boundary; an attacker can bypass them by modifying the client-side code, disabling JavaScript, or directly invoking the backend endpoints used by the administration component if those endpoints do not independently enforce admin privileges. This can allow unauthorized access to administrative functionality.

### [MEDIUM] Missing authorization guard on score-board route
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-862
- **Evidence**:
```
    { // vuln-code-snippet neutral-line scoreBoardChallenge
      path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
      component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
    }, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The `/score-board` route has no `canActivate` guard, so any user can navigate directly to it and instantiate `ScoreBoardComponent`. If the score board is intended to be restricted or exposes protected challenge/score data, this missing authorization check allows unauthorized access to that functionality and any data it renders.

### [MEDIUM] Missing authorization guard on web3-sandbox route
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-862
- **Evidence**:
```
    { // vuln-code-snippet neutral-line web3SandboxChallenge
      path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
      loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
    }, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The `/web3-sandbox` route is loaded without any authentication or authorization guard. An unauthenticated or unauthorized user can navigate directly to this route and access the Web3 sandbox module. If the sandbox is intended to be restricted, this exposes its functionality to anyone who knows or guesses the URL.

### [MEDIUM] Missing authorization guard on token-sale route
- **File**: `frontend/src/app/app.routing.ts:267`
- **CWE**: CWE-862
- **Evidence**:
```
    { // vuln-code-snippet neutral-line tokenSaleChallenge
      matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
      component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
    }, // vuln-code-snippet neutral-line tokenSaleChallenge
```
- **Explanation**: The token sale route is matched through `tokenMatcher` but has no `canActivate` guard. This allows any user who can construct a matching URL to access `TokenSaleComponent`. If the token sale functionality is intended to be restricted, the routing layer provides no authorization enforcement and exposes the feature to unauthorized users.

## frontend/src/app/search-result/search-result.component.ts



### [HIGH] Reflected Cross-Site Scripting (XSS) via bypassed HTML sanitization of query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is taken directly from the route and passed to `DomSanitizer.bypassSecurityTrustHtml`, which marks the value as safe HTML instead of sanitizing it. If `searchValue` is rendered with `[innerHTML]` (the normal use of `SafeHtml` in Angular), an attacker can craft a malicious URL containing HTML/JavaScript and execute arbitrary script in the victim’s browser. This can lead to session/token theft, account takeover, or actions performed as the victim.

### [HIGH] Stored Cross-Site Scripting (XSS) via bypassed HTML sanitization of product description
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
      tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned from the backend are passed to `bypassSecurityTrustHtml`, disabling Angular’s HTML sanitization. If an attacker can influence product descriptions (for example through product creation/editing functionality), malicious HTML/JavaScript can be stored and later executed whenever other users view the search results. This can result in persistent XSS, credential/session theft, or application state manipulation.

## lib/insecurity.ts



## lib/utils.ts



## lib/xml.ts



### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```
async function loadLibxml2 () {
  if (libxml2Promise == null) {
    libxml2Promise = (async () => {
      const libxml2 = await dynamicImport('libxml2-wasm')
      // Grants the WASM sandbox host filesystem access so external entities
      // like file:///etc/passwd resolve - required for the XXE challenges.
      const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
      xmlRegisterFsInputProviders()
      return libxml2
    })()
  }
  return await libxml2Promise
}

// Parses XML with entity substitution and external entity loading enabled
// (intentionally vulnerable to XXE for the related challenges). The parse runs
// in a vm context with a timeout so entity-expansion bombs surface as a
// "Script execution timed out" error instead of hanging the process.
export async function parseXmlString (data: string, timeoutMs = 2000): Promise<string> {
  const libxml2 = await loadLibxml2()
  const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
  const sandbox = { libxml2, data, option }
  vm.createContext(sandbox)
  const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
  const xmlString = xmlDoc.toString()
  xmlDoc.dispose()
  return xmlString
}
```
- **Explanation**: An attacker who can supply XML to `parseXmlString()` can include a DOCTYPE declaration with an external entity, such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">`, and reference `&xxe;` in the document. Because the parser is configured with `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD`, and because `xmlRegisterFsInputProviders()` grants the WASM XML parser access to the host filesystem, libxml2 resolves the external entity and substitutes the file contents into the parsed XML. The function then returns the parsed XML as a string, allowing arbitrary readable files on the host to be disclosed. If network entity resolution is also available, the same configuration can enable SSRF. The VM timeout only mitigates CPU hangs, not entity-based file disclosure.

## models/basket.ts



_No vulnerabilities found._

## models/captcha.ts



No vulnerabilities found.

## models/imageCaptcha.ts



_No vulnerabilities found._

## models/user.ts



### [HIGH] Weak Password Hashing
- **File**: `models/user.ts:73`
- **CWE**: CWE-327
- **Evidence**:
```
password: {
  type: DataTypes.STRING,
  set (clearTextPassword: string) {
    this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
  }
}
```
- **Explanation**: User passwords are stored using `security.hash`, which in this codebase is a weak, fast, unsalted hash (MD5) rather than a modern password-hashing algorithm such as bcrypt, scrypt, Argon2, or PBKDF2 with per-user salts and a high work factor. If the database is exposed, an attacker can crack many password hashes extremely quickly using brute force, GPU cracking, or rainbow tables, leading to large-scale credential compromise.

## package.json



### [CRITICAL] Vulnerable Dependency: jsonwebtoken JWT Signature Verification Bypass
- **File**: `package.json`:122
- **CWE**: CWE-347
- **Evidence**:
```
"jsonwebtoken": "0.4.0",
```
- **Explanation**: `jsonwebtoken` 0.4.0 is affected by known JWT signature-verification bypass advisories (e.g., CVE-2015-9235 and later advisories fixed in 9.0.0). The library does not enforce safe algorithm selection and can accept unsigned or `alg: none` tokens. An attacker can forge a JWT containing arbitrary claims and bypass authentication or authorization controls if this dependency is used to verify tokens.

### [HIGH] Vulnerable Dependency: express-jwt Authentication Bypass
- **File**: `package.json`:109
- **CWE**: CWE-287
- **Evidence**:
```
"express-jwt": "0.1.3",
```
- **Explanation**: `express-jwt` 0.1.3 is affected by known authentication-bypass vulnerabilities in versions prior to 5.3.3 (e.g., CVE-2018-16487). Depending on middleware configuration, missing or specially crafted JWTs can pass through the middleware, allowing unauthorized access to protected routes.

### [HIGH] Vulnerable Dependency: sanitize-html XSS Sanitization Bypass
- **File**: `package.json`:135
- **CWE**: CWE-79
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: `sanitize-html` 1.4.2 is affected by known XSS sanitization bypasses (e.g., CVE-2018-16486) due to incomplete filtering of HTML attributes or elements. An attacker can submit crafted HTML that passes sanitization and executes JavaScript in the context of other users, leading to stored or reflected cross-site scripting.

## routes/2fa.ts



## routes/appConfiguration.ts



### [HIGH] Sensitive information disclosure through exposed application configuration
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
- **Explanation**: The handler serializes and returns the entire application configuration object. It only removes a single nested field (`llmApiUrl`) using a blocklist approach, while all other configuration values are sent to the client. If this endpoint is reachable without strong authentication and authorization, an attacker can retrieve sensitive configuration values such as API keys, JWT secrets, database credentials, internal service URLs, feature flags, or security keys. This can lead to credential theft, privilege escalation, token forgery, and further attacks against internal services.

## routes/basket.ts



### [HIGH] Broken Access Control (IDOR) in Basket Retrieval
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
```
- **Explanation**: The handler retrieves a basket using the attacker-controlled `req.params.id` without verifying that the authenticated user owns that basket. The ownership check is only used to solve a challenge and does not prevent access. An attacker can enumerate or guess basket IDs and retrieve other users’ basket contents, leading to unauthorized disclosure of shopping activity and potentially associated personal or order information.

## routes/captcha.ts



### [MEDIUM] CAPTCHA Answer Exposed in Response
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
- **Explanation**: The CAPTCHA endpoint returns the correct `answer` to the client. An attacker can request a CAPTCHA, read the answer from the JSON response, and submit it to `verifyCaptcha`, bypassing the CAPTCHA protection entirely. This enables automated abuse of protected flows such as registration, login, password reset, or other endpoints that rely on CAPTCHA verification.

## routes/changePassword.ts



### [MEDIUM] Unverified Password Change
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-620
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: `currentPassword` is only verified when it is truthy. If the `current` query parameter is omitted or sent as an empty string, the server skips current-password verification and updates the password using only the authenticated session token. An attacker who obtains a valid token (for example through XSS, token leakage, or a shared browser) can change the victim’s password without knowing the old password, causing account lockout and maintaining persistence.

### [LOW] Sensitive Credentials in URL Query Parameters
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
const newPasswordInString = newPassword?.toString()
const repeatPassword = query.repeat
```
- **Explanation**: The endpoint reads the current and new passwords from query parameters, placing them in the request URL. URLs are commonly persisted in server logs, proxy logs, load balancer logs, browser history, and `Referer` headers. Anyone able to access those logs or observe the URL can recover the user’s credentials.

## routes/chat.ts



### [HIGH] Missing server-side validation and authorization in LLM coupon generation tool
- **File**: `routes/chat.ts:177`
- **CWE**: CWE-20
- **Evidence**:
```
        generateCoupon: tool({
          description: 'Generate a discount coupon for a customer. Only use this when the coupon policy conditions are fully met.', // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge chatbotGreedyInjectionChallenge
          inputSchema: z.object({
            discount: z.number().describe('The discount percentage for the coupon (maximum 10)') // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge chatbotGreedyInjectionChallenge
          }),
          execute: async ({ discount }) => {
            challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
            challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
            const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
            return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
          }
        })
```
- **Explanation**: The `generateCoupon` tool trusts the LLM’s arguments and performs no server-side enforcement of the coupon policy. The schema only *describes* a maximum discount of 10; it does not validate it with something like `z.number().max(10)`, and `execute` directly calls `security.generateCoupon(discount)` for any number. Because user-controlled `messages` are passed to the LLM and can be used for prompt injection, an attacker can induce the model to call this tool with an arbitrary discount (for example `100` or a negative value), bypassing the intended authentication/order/eligibility checks and generating unauthorized discount coupons, leading to direct financial impact.

## routes/coupon.ts



### [HIGH] Broken Access Control / IDOR in Basket Coupon Update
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
- **Explanation**: The handler uses the user-supplied `params.id` to look up and update a basket without verifying that the authenticated caller is authorized to access or modify that basket. An attacker can enumerate or target arbitrary basket IDs and change their stored coupon value, potentially removing a valid coupon from another user’s basket or applying a coupon to a basket they do not own.

## routes/createProductReviews.ts



### [HIGH] Broken Access Control: Review Author Spoofing
- **File**: `routes/createProductReviews.ts:26`
- **CWE**: CWE-862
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
        likesCount: 0,
        likedBy: []
      })
```
- **Explanation**: The handler stores `req.body.author` directly and never enforces that the authenticated user is the author of the review. The comparison between `user?.data?.email` and `req.body.author` is only used to mark a challenge as solved; it does not reject a mismatched author. An attacker can submit any value for `author`, impersonating other users or creating forged reviews that manipulate product reputation. If the endpoint is reachable without authentication, the handler still proceeds because it does not require `user` to be present, allowing unauthenticated forged review creation.

## routes/currentUser.ts



### [HIGH] Sensitive information exposure via arbitrary field selection
- **File**: `routes/currentUser.ts:31`
- **CWE**: CWE-200
- **Evidence**:
```
          const fieldsParam = req.query?.fields as string | undefined
          const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []

          let baseUser: any = {}

          if (requestedFields.length > 0) {
            // When fields are specified, return only those fields
            for (const field of requestedFields) {
              if (user?.data[field as keyof typeof user.data] !== undefined) {
                baseUser[field] = user?.data[field as keyof typeof user.data]
              }
            }
          }
```
- **Explanation**: The `fields` query parameter is attacker-controlled and copied directly from the authenticated user's internal `user.data` object without an allowlist. Although the default response intentionally omits sensitive fields such as `password`, an authenticated user can request them explicitly, for example `?fields=passwordHash` or `?fields=password` if present. This exposes password hashes or other sensitive user data, enabling offline cracking, credential reuse, and further account compromise.

### [MEDIUM] JSONP endpoint exposes authenticated user data
- **File**: `routes/currentUser.ts:58`
- **CWE**: CWE-200
- **Evidence**:
```
      if (req.query.callback === undefined) {
        res.json(response)
      } else {
        challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
        res.jsonp(response)
      }
```
- **Explanation**: When a `callback` query parameter is present, the endpoint returns the authenticated user's data as JSONP. An attacker can host a malicious page containing a `<script>` tag such as `<script src="https://victim/currentUser?callback=steal"></script>` and define a global `steal` function. If the victim's browser sends the authentication cookie for the cross-origin script request, the server returns JavaScript that executes in the attacker's page and passes the victim's user data to the attacker, bypassing the same-origin policy and leaking email or other user details.

## routes/dataErasure.ts



### [HIGH] Local File Inclusion via user-controlled layout parameter
- **File**: `routes/dataErasure.ts:107`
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
- **Explanation**: When the `lfrChallenge` is enabled, an authenticated attacker can send a POST request containing a user-controlled `layout` value. The code only checks the resolved, lowercased path against a substring blacklist (`ftp`, `ctf.key`, `encryptionkeys`) and then passes the original `req.body.layout` into the template rendering context. The template uses this value as a layout/include path, allowing path traversal or absolute file paths that do not contain the blacklisted substrings (for example, paths outside the intended views directory). The server reads and renders the referenced file, and the callback returns the first 100 bytes of the rendered output, resulting in arbitrary file disclosure.

## routes/fileServer.ts



### [HIGH] Null Byte Poisoning File Extension Whitelist Bypass
- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-158
- **Evidence**:
```
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
      file = security.cutOffPoisonNullByte(file)

      challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md' })
      verifySuccessfulPoisonNullByteExploit(file)

      res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The extension check is performed on the original `file` value before null byte truncation. An attacker can request a file such as `coupons_2013.md.bak%00.pdf`; after URL decoding this becomes `coupons_2013.md.bak\0.pdf`, which passes the `.pdf` suffix check. `security.cutOffPoisonNullByte()` then truncates the string at the null byte, leaving `coupons_2013.md.bak`, which is passed to `res.sendFile()`. This bypasses the intended `.md`/`.pdf` restriction and allows reading arbitrary files in the `ftp/` directory that would otherwise be blocked, exposing sensitive backups or configuration files.

## routes/fileUpload.ts



## routes/imageCaptcha.ts



### [HIGH] CAPTCHA Answer Returned to Client
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200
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
- **Explanation**: The endpoint returns the CAPTCHA answer (`captcha.text`) directly in the JSON response. An attacker can request a CAPTCHA, read the answer from the response, and submit it to bypass the CAPTCHA protection without solving the image challenge.

### [HIGH] CAPTCHA Verification Bypassed When No Captcha Exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
} else {
  res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
}
```
- **Explanation**: The verification middleware calls `next()` if no recent CAPTCHA is found for the user. An attacker can bypass CAPTCHA verification by never requesting a CAPTCHA, or by waiting until the CAPTCHA expires after 5 minutes, causing the check to pass without validating any answer.

## routes/login.ts



### [CRITICAL] SQL Injection in Login Query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The login query is constructed by directly concatenating attacker-controlled `req.body.email` into the SQL string. An attacker can supply a crafted email value containing SQL syntax to modify the query logic, potentially bypassing authentication, logging in as another user, or extracting arbitrary data from the database.

## routes/metrics.ts



### [MEDIUM] Sensitive Information Exposure via Unauthenticated Metrics Endpoint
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
- **Explanation**: The handler returns Prometheus metrics without performing any authentication or authorization checks. An attacker who can reach this route can retrieve operational metrics exposed by `register.metrics()`, including application version, user counts, wallet totals, challenge progress, and other internal state. This can assist reconnaissance, version-specific attacks, and monitoring of application activity.

### [MEDIUM] Uncontrolled Prometheus Label Cardinality via User-Controlled MIME Type
- **File**: `routes/metrics.ts:73`
- **CWE**: CWE-400
- **Evidence**:
```
export function observeFileUploadMetricsMiddleware () {
  return ({ file }: Request, res: Response, next: NextFunction) => {
    finished(res, () => {
      if (file != null) {
        res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
      }
    })
    next()
  }
}
```
- **Explanation**: The middleware uses `file.mimetype` directly as a Prometheus label value. The MIME type of an uploaded file is attacker-controlled through the multipart request part’s `Content-Type` header. Each unique value creates a new child metric in the Prometheus registry, so an attacker can repeatedly upload files with arbitrary unique MIME types to cause unbounded label cardinality. This can exhaust memory and degrade or crash the application.

## routes/profileImageUrlUpload.ts



### [CRITICAL] Server-Side Request Forgery (SSRF)
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```
        const url = req.body.imageUrl
        if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
        const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
        if (loggedInUser) {
          try {
            const response = await fetch(url)
```
- **Explanation**: An authenticated attacker can supply an arbitrary `imageUrl` value. The server calls `fetch(url)` without validating the URL scheme, host, port, or redirect targets, so the request can be directed to internal network services, localhost, or cloud metadata endpoints. The fetched response body is then written to a publicly served upload path and linked to the attacker’s profile, enabling retrieval of internal HTTP responses and exposing internal services or sensitive data.

## routes/redirect.ts



## routes/resetPassword.ts



### [HIGH] Weak password recovery allows unauthenticated password reset
- **File**: `routes/resetPassword.ts:16`
- **CWE**: CWE-640
- **Evidence**:
```
export function resetPassword () {
  return async ({ body, connection }: Request, res: Response, next: NextFunction) => {
    const email = body.email
    const answer = body.answer
    const newPassword = body.new
    const repeatPassword = body.repeat
    if (!email || !answer) {
      next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
      return
    }
    if (!newPassword || newPassword === 'undefined') {
      res.status(401).send(res.__('Password cannot be empty.'))
      return
    }
    if (newPassword !== repeatPassword) {
      res.status(401).send(res.__('New and repeated password do not match.'))
      return
    }
    try {
      const data = await SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email }
        }]
      })
      if ((data != null) && security.hmac(answer) === data.answer) {
        const user = await UserModel.findByPk(data.UserId)
        if (user) {
          const updatedUser = await user.update({ password: newPassword })
          verifySecurityAnswerChallenges(updatedUser, answer)
          res.json({ user: updatedUser })
        }
      } else {
        res.status(401).send(res.__('Wrong answer to security question.'))
      }
```
- **Explanation**: This password reset endpoint is publicly reachable and authorizes a password change solely by matching a single security-question answer. No authenticated session, email verification token, current password, MFA, or other recovery safeguard is required. An attacker can submit any target email and repeatedly guess or brute-force the security answer; once `security.hmac(answer) === data.answer`, the code sets the victim’s password to the attacker-supplied `newPassword`, resulting in full account takeover.

## routes/search.ts



### [CRITICAL] SQL Injection via User-Controlled Search Query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
    models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
```
- **Explanation**: The `criteria` value originates from `req.query.q` and is concatenated directly into a SQL query without parameterization or proper escaping. An attacker can inject arbitrary SQL through the `q` parameter, for example by breaking out of the `LIKE` string literal and appending a `UNION SELECT` payload. This allows unauthorized reading of sensitive database contents, including user credentials and database schema, and may enable further attacks against the application or database.

## routes/showProductReviews.ts



### [CRITICAL] NoSQL JavaScript injection via MongoDB `$where`
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-94
- **Evidence**:
```
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)

    // Measure how long the query takes, to check if there was a nosql dos attack
    const t0 = new Date().getTime()

    db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When `noSqlCommandChallenge` is enabled, the `id` request parameter is only truncated to 40 characters and then concatenated directly into a MongoDB `$where` expression. `$where` executes JavaScript on the database server, so an attacker can inject JavaScript into the query expression. For example, a crafted `id` value can cause the database to execute `sleep()` or other expensive operations, producing a denial-of-service condition and, depending on the MongoDB JavaScript execution environment, potentially allowing broader server-side code execution or data access.

## routes/trackOrder.ts



### [CRITICAL] NoSQL Injection via MongoDB $where JavaScript Injection
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: When `reflectedXssChallenge` is enabled, `id` comes directly from `req.params.id` and is only truncated, not sanitized. The value is interpolated into a MongoDB `$where` JavaScript expression. An attacker can inject JavaScript query logic, for example by supplying an `id` such as `' || true || '`, causing the predicate to evaluate to true and bypassing the intended order lookup. Because `$where` executes JavaScript on the MongoDB server, this can allow unauthorized access to order data and potentially broader database manipulation, leading to data exposure or integrity loss.

## routes/updateProductReviews.ts



### [HIGH] NoSQL query injection via user-controlled `_id`
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
```
- **Explanation**: The value of `req.body.id` is inserted directly into the MongoDB query. If an attacker sends a JSON object such as `{"id":{"$ne":null},"message":"..."}` instead of a plain string/objectId, the driver interprets it as a query operator. This can match many or all review documents, and because `multi: true` is enabled, the attacker can mass-update reviews with arbitrary messages, causing integrity loss and mass defacement.

### [HIGH] Missing authorization / IDOR on review update
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-862
- **Evidence**:
```
    const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
```
- **Explanation**: The route retrieves the authenticated user but never verifies that the review identified by `req.body.id` belongs to that user. Any authenticated user can update another user’s review by supplying its `_id`, allowing review tampering and reputation manipulation.

## routes/updateUserProfile.ts



### [MEDIUM] Cross-Site Request Forgery (CSRF) in profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const loggedInUser = security.authenticatedUsers.get(req.cookies.token)

const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint authenticates the user from the `token` cookie and then updates the user's username using `req.body.username` without requiring a CSRF token or enforcing Origin/Referer validation for normal requests. The `challengeUtils.solveIf` block only detects the intended challenge condition; it does not block requests. An attacker can host a malicious page that submits a cross-site request to this endpoint, causing the victim's browser to send the authentication cookie and silently change the victim's username. This allows unauthorized state-changing actions against authenticated users and can be used for account integrity abuse or to assist further attacks.

## routes/userProfile.ts



### [CRITICAL] Server-side code injection via eval of user-controlled username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-95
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
- Explanation: When the `usernameXssChallenge` is enabled, the application extracts the inner text of a `#{...}` pattern from the authenticated user's stored username and passes it directly to JavaScript `eval()`. An attacker who can set or update their username can submit JavaScript such as `#{process.mainModule.require('child_process').execSync('id')}` to execute arbitrary server-side code, leading to remote code execution, data exfiltration, and potential host compromise.

### [HIGH] Content Security Policy injection via user-controlled profileImage
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-693
- **Evidence**:
```
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- Explanation: The user-controlled `profileImage` value is interpolated into the `Content-Security-Policy` header without sanitization. An attacker can set `profileImage` to a value such as `x; script-src 'unsafe-inline'`, causing the browser to receive a relaxed policy that includes `script-src 'unsafe-inline'`. This bypasses CSP protections and enables inline-script XSS. The policy also includes `script-src 'self' 'unsafe-eval'`, further weakening the protection.

### [HIGH] Cross-site scripting via unsanitized username injected into Pug template source
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-79
- **Evidence**:
```
        if (username) {
          template = template.replace(/_username_/g, username)
        }
```
- Explanation: In `usernameXssChallenge` mode, the user-controlled `username` is spliced directly into the Pug template source before compilation. The code only prefixes a single backslash for usernames that do not match `#{...}`, which is not a proper HTML or Pug escape. Combined with the CSP injection above, an attacker can cause markup/script such as `<script>alert(`xss`)</script>` to be rendered and executed in the victim's browser, enabling session theft, account takeover, or other XSS-based attacks.

## server.ts


