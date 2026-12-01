
## .github/workflows/ci.yml



## Dockerfile



## ctf.key



### [HIGH] Hardcoded Secret Key
- **File**: `ctf.key`:1
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a static secret key stored in cleartext. If this key is used for authentication, signing, encryption, or API access, an attacker who obtains the repository or filesystem can use it directly to impersonate the application, bypass authentication, forge tokens, or decrypt protected data.

## data/static/securityQuestions.yml



### [HIGH] Weak Security Questions for Password Recovery
- **File**: `data/static/securityQuestions.yml:3`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Your eldest siblings middle name?' # vuln-code-snippet vuln-line resetPasswordJimChallenge
```
- **Explanation**: An attacker can target a victim account through the password recovery flow and answer this security question using information that is often publicly available via social media, family records, or social engineering. If the answer is guessed or researched successfully, the attacker can bypass the recovery control and reset the victim's password, resulting in full account takeover.

### [HIGH] Weak Security Questions for Password Recovery
- **File**: `data/static/securityQuestions.yml:15`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
```
- **Explanation**: An attacker can initiate password recovery for a victim and guess the answer from public social media posts, photos, or common pet names. Because the answer space is small and often publicly exposed, the attacker can bypass the security question check and reset the victim's password, leading to account takeover.

### [HIGH] Weak Security Questions for Password Recovery
- **File**: `data/static/securityQuestions.yml:19`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Your ZIP/postal code when you were a teenager?' # vuln-code-snippet vuln-line resetPasswordBjoernChallenge
```
- **Explanation**: An attacker can use public records, social media history, or brute-force approaches to guess a victim's former ZIP/postal code. This low-entropy answer can be used to bypass password recovery controls and reset the victim's password, resulting in full account takeover.

### [HIGH] Weak Security Questions for Password Recovery
- **File**: `data/static/securityQuestions.yml:21`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Company you first work for as an adult?' # vuln-code-snippet vuln-line resetPasswordBenderChallenge
```
- **Explanation**: An attacker can discover a victim's first employer through public profiles, social media, or employment records. Using this answer to satisfy the password recovery challenge allows the attacker to reset the victim's password and gain unauthorized access to the account.

### [HIGH] Weak Security Questions for Password Recovery
- **File**: `data/static/securityQuestions.yml:25`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Your favorite movie?' # vuln-code-snippet vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: An attacker can guess or research a victim's favorite movie from social media, public profiles, or common preferences. Because the answer is easily guessable, it can be used to bypass password recovery controls and reset the victim's password, leading to account takeover.

## frontend/src/app/about/about.component.ts



### [CRITICAL] Stored Cross-Site Scripting via Bypassed HTML Sanitization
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
- **Explanation**: The component concatenates user-controlled feedback comments directly into an HTML string and then marks the result as safe using `DomSanitizer.bypassSecurityTrustHtml()`. If the gallery renders this `SafeHtml` value as HTML, an attacker can submit a feedback comment containing malicious markup such as `<img src=x onerror=alert(1)>` or `<script>...</script>`, causing arbitrary JavaScript execution in the browsers of other users viewing the About page. This is a stored XSS vulnerability and can lead to session hijacking, credential theft, or actions performed on behalf of victims.

## frontend/src/app/administration/administration.component.ts



### [HIGH] Stored Cross-Site Scripting via Unsanitized Feedback Comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: The component explicitly disables Angular’s HTML sanitization for `feedback.comment`, which is user-supplied data. When the administration page renders feedback comments as HTML (the intended use of `bypassSecurityTrustHtml`), an attacker can submit a feedback entry containing malicious HTML/JavaScript. When an administrator views the feedback list, the payload executes in the administrator’s browser, enabling session hijacking, privilege escalation, and actions performed with the admin’s session.

## frontend/src/app/app.guard.ts



### [HIGH] Client-side authorization bypass via unverified JWT role check
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-863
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
- **Explanation**: The guard authorizes access based on `payload.data.role` obtained from `tokenDecode()`, which uses `jwtDecode()` and therefore only decodes the JWT without verifying its signature or expiration. An attacker can place an attacker-controlled JWT in `localStorage` with `data.role` set to `admin` (or `accounting` for `AccountingGuard`) and pass the client-side guard. If these guards are used to protect privileged routes or UI functionality, this allows unauthorized access and privilege escalation at the application boundary.

## frontend/src/app/app.routing.ts



### [HIGH] Client-side authorization bypass on administration route
- **File**: `frontend/src/app/app.routing.ts:80`
- **CWE**: CWE-863
- **Evidence**:
```
    path: 'administration', // vuln-code-snippet vuln-line adminSectionChallenge
    component: AdministrationComponent, // vuln-code-snippet neutral-line adminSectionChallenge
    canActivate: [AdminGuard] // vuln-code-snippet neutral-line adminSectionChallenge
```
- **Explanation**: The admin route is protected only by an Angular route guard that executes in the browser. If the backend does not independently enforce admin authorization, an attacker can bypass this control by manipulating client-side state or directly invoking the underlying functionality, gaining access to administrative features.

### [MEDIUM] Missing authorization on score-board route
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-862
- **Evidence**:
```
    path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
    component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The score-board route has no `canActivate` guard or other authorization check. Any user, including unauthenticated users, can navigate directly to this route and access the component, exposing restricted functionality or sensitive data.

### [MEDIUM] Missing authorization on web3-sandbox route
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-862
- **Evidence**:
```
    path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
    loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The web3 sandbox route is exposed without any authorization guard. An attacker can navigate directly to the route and access sandbox functionality that is intended to be restricted, potentially interacting with sensitive or privileged application behavior.

### [MEDIUM] Missing authorization on hidden token-sale route
- **File**: `frontend/src/app/app.routing.ts:267`
- **CWE**: CWE-862
- **Evidence**:
```
    matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
    component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
```
- **Explanation**: The token-sale route is activated by a custom URL matcher but has no authorization guard. The obfuscated matcher only hides the route path; it does not enforce access control. Any attacker who discovers the matching path can directly access the token-sale component and its functionality.

## frontend/src/app/search-result/search-result.component.ts



### [HIGH] Stored Cross-Site Scripting via Unsanitized Product Description
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: The component explicitly bypasses Angular’s HTML sanitization for product descriptions received from the backend. If an attacker can influence a product description through the backend or REST API, the malicious HTML/JavaScript payload is marked as safe and can be rendered in the victim’s browser, resulting in stored XSS. This can lead to session token theft, account takeover, or actions performed in the victim’s context.

### [HIGH] Reflected Cross-Site Scripting via Unsanitized Search Query
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is taken directly from the URL and passed to `bypassSecurityTrustHtml()`, which disables Angular’s built-in XSS protection. If the rendered template binds `searchValue` as HTML, an attacker can craft a URL containing a malicious payload and have it execute when a victim visits it, resulting in reflected XSS.

## lib/insecurity.ts



## lib/utils.ts



### [HIGH] Server-Side Request Forgery in URL download utility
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

export const downloadToFile = async (
  url: string,
  dest: string,
  downloadData: (url: string, options: DownloadOptions) => Promise<Buffer> = download
) => {
  try {
    const data = await downloadData(url, { agent: proxyAgent })
    fs.writeFileSync(dest, data)
    return true
  } catch (err) {
    logger.warn('Failed to download ' + url + ' (' + getErrorMessage(err) + ')')
    return false
  }
}
```
- **Explanation**: The exported `downloadToFile` function passes its `url` argument directly to `download`, which performs an HTTP/HTTPS request and follows redirects. The code does not validate the target URL, does not block loopback/private/link-local/cloud-metadata addresses, and does not enforce an allowlist. If an attacker can influence the `url` value, they can force the server to make arbitrary requests to internal services, read sensitive responses, interact with internal APIs, access cloud metadata, or pivot into internal networks. Redirect following can also bypass naive checks on the initial URL, and the unbounded response buffering can amplify availability impact.

## lib/xml.ts



### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `lib/xml.ts:33`
- **CWE**: CWE-611
- **Evidence**:
```
export async function parseXmlString (data: string, timeoutMs = 2000): Promise<string> {
  const libxml2 = await loadLibxml2()
  const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
  const sandbox = { libxml2, data, option }
  vm.createContext(sandbox)
  const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: `parseXmlString` parses attacker-controlled XML with entity substitution (`XML_PARSE_NOENT`) and external DTD loading (`XML_PARSE_DTDLOAD`). `loadLibxml2()` also registers host filesystem input providers, so `file://` external entities resolve against the server filesystem. An attacker can submit a malicious XML document containing an external entity reference such as `file:///etc/passwd`, causing the server to read arbitrary local files and return their contents through the parsed XML string. If network-backed entities are supported, this can also enable SSRF; entity expansion can additionally cause denial of service despite the timeout.

## models/basket.ts



_No vulnerabilities found._

## models/captcha.ts



_No vulnerabilities found._

## models/imageCaptcha.ts



_No vulnerabilities found._

## models/user.ts



### [HIGH] Weak password hashing
- **File**: `models/user.ts:73`
- **CWE**: CWE-916
- **Evidence**:
```
        password: {
          type: DataTypes.STRING,
          set (clearTextPassword: string) {
            this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
          }
        }, // vuln-code-snippet end weakPasswordChallenge
```
- Explanation: The password setter stores passwords using `security.hash`, which in this codebase is a fast, unsalted hash (MD5-style). If the database is leaked, attackers can perform high-speed offline cracking or use precomputed rainbow tables to recover user passwords, leading to account takeover. Password storage should use a salted, work-factor-controlled algorithm such as bcrypt, scrypt, or Argon2.

### [HIGH] Stored XSS via unsanitized email when challenge is enabled
- **File**: `models/user.ts:59`
- **CWE**: CWE-79
- **Evidence**:
```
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
- Explanation: When `persistedXssUserChallenge` is enabled, the email setter bypasses sanitization and stores the raw value. An attacker can submit an email containing malicious HTML/JavaScript, such as `<img src=x onerror=...>`, and if the stored email is later rendered in a user profile, admin panel, or any HTML context without escaping, the payload executes in the victim's browser. This can enable session hijacking, credential theft, or actions performed as the victim.

## package.json



### [CRITICAL] JWT signature verification bypass via vulnerable dependency
- **File**: `package.json:122`
- **CWE**: CWE-347
- **Evidence**:
```
      "jsonwebtoken": "0.4.0",
```
- **Explanation**: `jsonwebtoken` 0.4.0 is affected by known JWT signature verification bypass / algorithm confusion vulnerabilities. An attacker can craft a token with a mismatched or improperly handled algorithm and have it accepted as valid, bypassing authentication/authorization and impersonating users.

### [HIGH] XSS via vulnerable sanitize-html dependency
- **File**: `package.json:135`
- **CWE**: CWE-79
- **Evidence**:
```
      "sanitize-html": "1.4.2",
```
- **Explanation**: `sanitize-html` 1.4.2 contains known sanitizer bypasses that allow malicious HTML/script payloads to survive sanitization. If the application uses it to clean user-supplied HTML, an attacker can inject executable JavaScript, leading to XSS, session theft, or account takeover.

### [MEDIUM] Denial of service via vulnerable js-yaml dependency
- **File**: `package.json:121`
- **CWE**: CWE-400
- **Evidence**:
```
      "js-yaml": "^3.14.0",
```
- **Explanation**: The range allows `js-yaml` 3.x releases before 4.1.0, which are vulnerable to crafted YAML documents that trigger unhandled exceptions or resource exhaustion. If the application parses attacker-controlled YAML, this can crash or degrade the Node.js process, causing denial of service.

## routes/2fa.ts



## routes/appConfiguration.ts



### [HIGH] Sensitive application configuration exposure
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
- Explanation: The handler serializes and returns the entire application configuration object, with no visible access control and only a single field (`chatBot.llmApiUrl`) removed. If the configuration contains credentials, API keys, JWT secrets, database connection strings, or internal service URLs, an attacker can retrieve them by calling this endpoint, potentially enabling authentication bypass, lateral movement, or further exploitation.

## routes/basket.ts



### [HIGH] Insecure Direct Object Reference in Basket Retrieval
- **File**: `routes/basket.ts:19`
- **CWE**: CWE-639
- **Evidence**:
```
        const id = req.params.id
        const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
```
- **Explanation**: The endpoint uses the user-supplied `id` parameter to fetch a basket directly from the database without verifying that the basket belongs to the currently authenticated user. An attacker can enumerate or guess basket IDs and retrieve other users’ baskets, exposing their product selections and potentially associated personal or order-related information.

## routes/captcha.ts



### [MEDIUM] CAPTCHA answer disclosed in API response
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
- **Explanation**: An attacker can request the CAPTCHA endpoint and receive the correct `answer` directly in the JSON response. They can then submit that answer to any endpoint protected by `verifyCaptcha`, completely bypassing the CAPTCHA/anti-automation control. This enables automated abuse such as credential stuffing, brute-force attacks, password-reset enumeration, or spam against the protected routes.

## routes/changePassword.ts



### [MEDIUM] Missing current password verification on password change
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}

try {
  const user = await UserModel.findByPk(loggedInUser.data.id)
  if (!user) {
    res.status(404).send(res.__('User not found.'))
    return
  }

  await user.update({ password: newPasswordInString })
```
- **Explanation**: The current password is only validated when `currentPassword` is truthy. If the `current` query parameter is omitted or empty, the check is skipped entirely and the password is updated. An attacker who obtains a valid bearer token can change the victim's password without knowing the existing password, allowing account lockout or persistence.

### [LOW] Passwords accepted in URL query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
const newPasswordInString = newPassword?.toString()
const repeatPassword = query.repeat
```
- **Explanation**: Passwords are read from query parameters, so they can appear in URLs and be exposed through server logs, proxy logs, browser history, analytics, and `Referer` headers. This leaks sensitive credentials even if the endpoint requires authentication.

## routes/chat.ts



### [CRITICAL] Missing server-side validation and authorization in coupon generation tool
- **File**: `routes/chat.ts:180`
- **CWE**: CWE-20
- **Evidence**:
```
          inputSchema: z.object({
            discount: z.number().describe('The discount percentage for the coupon (maximum 10)') // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge chatbotGreedyInjectionChallenge
          }),
          execute: async ({ discount }) => {
            challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
            challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
            const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
            return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
          }
```
- **Explanation**: The `discount` field is only described as having a maximum of 10; the schema does not enforce it (no `.max(10)`, bounds check, authentication, order ownership, or policy validation). The tool executes `security.generateCoupon(discount)` with whatever numeric value the LLM supplies. An attacker can manipulate the L

## routes/coupon.ts



### [HIGH] Broken Object Level Authorization
- **File**: `routes/coupon.ts:13`
- **CWE**: CWE-639
- **Evidence**:
```
      const id = params.id
      let coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined
      const discount = security.discountFromCoupon(coupon)
      coupon = discount ? coupon : null

      const basket = await BasketModel.findByPk(id)
      if (!basket) {
        next(new Error(`Basket with id=${id} does not exist.`))
        return
      }

      await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The handler uses a user-controlled `id` path parameter to look up and update a basket, but never verifies that the basket belongs to the authenticated caller or that the caller is authorized to modify it. An attacker can send a request with another user's basket ID. If a valid coupon is supplied, the attacker can apply the coupon to a victim's basket and receive the discount in the response. If an invalid coupon is supplied, the code still updates the victim's basket and overwrites its coupon with `null`, clearing any previously applied coupon. This allows unauthorized modification of other users' basket state and potential abuse of coupon-based discounts.

## routes/createProductReviews.ts



### [HIGH] Broken Access Control: Review Author Spoofing
- **File**: `routes/createProductReviews.ts`:16
- **CWE**: CWE-639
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
- Explanation: The handler obtains the authenticated user but never enforces that the submitted `author` matches that user. It only records a challenge when the values differ, then still inserts the review with the attacker-controlled `req.body.author`. An attacker can forge product reviews attributed to any user, impersonate others, manipulate product reputation, and bypass trust controls that depend on review authorship.

## routes/currentUser.ts



### [HIGH] Sensitive information exposure via unrestricted field selection
- **File**: `routes/currentUser.ts:22`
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
        } else {
```
- **Explanation**: The `fields` query parameter is attacker-controlled and used to copy arbitrary properties from `user.data` into the response. There is no whitelist of allowed fields. An authenticated user, or an attacker with a stolen authentication token, can request sensitive internal fields such as `password`/`passwordHash` via `?fields=password` and receive them in the JSON response. Because the resulting object is serialized by `res.json`, assigning serialization hooks such as `toJSON` can also alter the serialized output if such a property exists on `user.data`. This exposes password hashes or other sensitive user attributes, enabling offline cracking and potential account takeover.

### [MEDIUM] Authenticated user data exposed through JSONP without origin validation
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
- **Explanation**: When the `callback` query parameter is present, the endpoint returns the authenticated user's data as JSONP. Authentication is cookie-based (`req.cookies.token`), and the route does not validate `Origin`, `Referer`, or otherwise restrict the callback. If the authentication cookie is sent with cross-site GET requests, an attacker can place a malicious page containing `<script src="https://target/rest/user/logged-in?callback=steal">` and receive the victim's user data, including email and profile information, in the attacker-controlled callback. This bypasses the same-origin policy for reads and enables cross-origin information disclosure.

## routes/dataErasure.ts



### [HIGH] Local File Inclusion via user-controlled layout parameter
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
- **Explanation**: The POST handler accepts `layout` from the request body and only performs a blacklist check on a lowercased, resolved copy of it. The original attacker-controlled `layout` value is then spread into the render locals for `dataErasureResult`, where it is used to include/read a file (the LFR challenge path). Because there is no allowlist or confinement to the views directory, an attacker can supply absolute paths or traversal sequences to read arbitrary files outside the application root, such as `/etc/passwd`, source code, or configuration files. The blacklist can also be bypassed for files whose paths do not contain the blocked substrings or via symlinks/alternate path forms. The handler returns rendered output and can expose sensitive file contents, leading to disclosure of secrets or source code.

## routes/fileServer.ts



### [HIGH] Null Byte Poisoning Bypass of File Type Restriction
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
- **Explanation**: The file extension allowlist is checked before the null byte is removed. An attacker can request a URL-encoded null byte followed by an allowed extension, for example `/ftp/eastere.gg%00.md`. The original value ends with `.md`, so `endsWithAllowlistedFileType()` passes. `security.cutOffPoisonNullByte()` then truncates the string at the null byte, producing `eastere.gg`, which is subsequently served by `res.sendFile()`. This bypasses the intended `.md`/`.pdf` restriction and allows disclosure of otherwise disallowed files within the `ftp` directory, such as `.bak`, `.pyc`, or `.yml` files.

## routes/fileUpload.ts



## routes/imageCaptcha.ts



### [HIGH] CAPTCHA answer exposed to client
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
- **Explanation**: The CAPTCHA answer is included in the JSON response returned to the client. An attacker can request a CAPTCHA, read the correct answer from the response body, and submit it to bypass the CAPTCHA protection entirely.

### [HIGH] CAPTCHA verification bypass when no captcha is found
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287
- **Evidence**:
```
    const user = security.authenticatedUsers.from(req)
    const UserId = user ? user.data ? user.data.id : undefined : undefined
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
    } else {
```
- **Explanation**: The verification middleware treats the absence of a recent CAPTCHA as a successful verification because of `if (!captchas[0] || ...)`. An attacker who reaches a CAPTCHA-protected endpoint without having requested a CAPTCHA, or after the CAPTCHA has expired, is passed through to the protected handler. If the endpoint is not independently protected by authentication, an unauthenticated request can also bypass the CAPTCHA gate when no matching captcha is found.

## routes/login.ts



### [CRITICAL] SQL Injection in Login Query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: The `req.body.email` value is taken directly from user input and concatenated into a raw SQL query without parameterization or escaping. An attacker can inject SQL into the `email` field to modify the query logic, bypass authentication, and retrieve arbitrary user records or password hashes. For example, a crafted email value can cause the query to return an existing user without a valid password, allowing the attacker to receive a valid authentication token and log in as that user, including administrative accounts.

## routes/metrics.ts



### [MEDIUM] Unauthenticated Prometheus metrics endpoint exposes sensitive application metrics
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
- **Explanation**: The `serveMetrics` handler returns the full Prometheus metrics payload without any authentication, authorization, IP allowlisting, or other access control. The `ignoredUserAgents` check only affects whether an internal challenge is solved; it does not restrict who can fetch the metrics. An unauthenticated attacker can request this endpoint and retrieve sensitive operational data such as application version, registered user counts, total wallet balance, order counts, and challenge progress. This exposes business and reconnaissance information that can be used to profile the application and plan further attacks.

## routes/profileImageUrlUpload.ts



### [CRITICAL] Server-Side Request Forgery via user-controlled image URL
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
- **Explanation**: The application passes the attacker-supplied `imageUrl` directly to `fetch()` without validating the URL scheme, host, IP address, or redirects. An authenticated attacker can make the server issue requests to internal services, private network endpoints, or cloud metadata services. This can lead to internal service interaction, port scanning, and potential data exfiltration or further compromise.

### [HIGH] Stored XSS via SVG upload
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-79
- **Evidence**:
```
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
```
- **Explanation**: The code allows the `.svg` extension and writes the fetched response body to a publicly served uploads directory without sanitizing or validating the content. An attacker can supply a URL ending in `.svg` that returns malicious SVG containing JavaScript. When the stored SVG is served from the same origin and loaded in a browser context that executes SVG scripts, it results in stored XSS.

## routes/redirect.ts



### [MEDIUM] Open redirect via insufficient URL allowlisting
- **File**: `routes/redirect.ts:18`
- **CWE**: CWE-601
- **Evidence**:
```
export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = query.to as string
    if (security.isRedirectAllowed(toUrl)) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      res.redirect(toUrl)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
}

function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !toUrl.startsWith(allowedUrl)
  }
  return unintended
}
```
- **Explanation**: The redirect target is taken directly from the user-controlled `to` query parameter and passed to `res.redirect()`. The allowlist check is based on textual prefix matching (`startsWith`), which is unsafe for URL allowlisting because an attacker can craft a URL that begins with an allowed entry but resolves to an attacker-controlled host, for example `https://www.google.com.evil.com` or `https://www.google.com@evil.com`. This bypasses the redirect restriction and enables phishing, credential theft, or token leakage by redirecting users to malicious sites.

## routes/resetPassword.ts



### [HIGH] Insecure Password Reset Mechanism
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-640
- **Evidence**:
```
        if ((data != null) && security.hmac(answer) === data.answer) {
          const user = await UserModel.findByPk(data.UserId)
          if (user) {
            const updatedUser = await user.update({ password: newPassword })
            verifySecurityAnswerChallenges(updatedUser, answer)
            res.json({ user: updatedUser })
          }
        } else {
```
- **Explanation**: The password reset endpoint changes a user's password based only on the submitted email and a security question answer. It does not require authentication, a one-time reset token, verification of email ownership, or the current password. An attacker can target any account and attempt to guess or brute-force the security answer; if the answer is weak, guessable, or exposed, the attacker can set a new password and take over the account.

## routes/search.ts



### [CRITICAL] SQL Injection via Unparameterized Query
- **File**: `routes/search.ts`:23
- **CWE**: CWE-89
- **Evidence**:
```
      let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
      criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
      models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
```
- **Explanation**: The `q` query parameter is taken from the HTTP request and concatenated directly into a SQL statement. An attacker can supply crafted input in `req.query.q` to break out of the intended `LIKE` string and inject arbitrary SQL. This can allow unauthorized disclosure of database contents, such as user credentials or schema information, and may enable further database manipulation depending on the database permissions.

## routes/showProductReviews.ts



### [CRITICAL] NoSQL JavaScript injection via MongoDB $where
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-94
- **Evidence**:
```
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)

    // Measure how long the query takes, to check if there was a nosql dos attack
    const t0 = new Date().getTime()

    db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When `noSqlCommandChallenge` is enabled, `req.params.id` is taken directly from user input and only truncated to 40 characters. The value is concatenated into a MongoDB `$where` query string. `$where` evaluates JavaScript on the MongoDB server, so an attacker can inject JavaScript expressions such as `1 && sleep(2000)` or `1 && sleep(2000) && sleep(2000)` into the `id` parameter. This allows arbitrary server-side JavaScript execution in the database context, at minimum causing request delays and denial of service, and potentially more depending on the MongoDB version and JavaScript execution configuration.

## routes/trackOrder.ts



### [CRITICAL] MongoDB $where JavaScript Injection via Unsanitized User Input
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-94
- **Evidence**:
```
      const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)

      challengeUtils.solveIf(challenges.reflectedXssChallenge, () => { return id.includes('<iframe src="javascript:alert(`xss`)">') })
      db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: When the reflected XSS challenge is enabled, `id` is only truncated to 60 characters and is not sanitized. The value is then interpolated directly into a MongoDB `$where` JavaScript expression. An attacker can close the string literal and inject arbitrary JavaScript into the query expression, e.g. by supplying an `id` such as `' || 1==1 || '`. This can bypass the intended order lookup and return all orders, leading to unauthorized disclosure of order data. More complex payloads can also cause excessive server-side JavaScript execution and denial of service.

## routes/updateProductReviews.ts



### [HIGH] NoSQL injection via user-controlled MongoDB query object
- **File**: `routes/updateProductReviews.ts:17`
- **CWE**: CWE-943
- **Evidence**:
```
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
```
- **Explanation**: The value of `req.body.id` is passed directly into the MongoDB query filter as `_id`. If an attacker sends a JSON object instead of a plain string, MongoDB query operators can be injected, for example `{"id": {"$ne": ""}}` or `{"id": {"$exists": true}}`. Because the update is executed with `multi: true`, an injected filter can match and modify multiple review documents instead of a single intended review, enabling mass review tampering and bypass of object-level update restrictions.

### [HIGH] Missing authorization allows updating arbitrary reviews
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
- **Explanation**: The handler retrieves the authenticated user but never verifies that the user is the author of the review being updated. The update target is controlled entirely by `req.body.id`. An attacker can submit another user's review ID and change its `message` field, allowing review forgery or defacement. The `user` value is only used after the update for challenge-solving logic, not for access control.

## routes/updateUserProfile.ts



### [HIGH] Cross-Site Request Forgery on Profile Update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)

    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    try {
      const user = await UserModel.findByPk(loggedInUser.data.id)
      if (!user) {
        next(new Error('User not found'))
        return
      }

      challengeUtils.solveIf(challenges.csrfChallenge, () => {
        const url = config.get<string>('challenges.overwriteUrlForCsrfChallenge')
        return ((req.headers.origin?.includes('://' + url.replace(/^https?:\/\//, ''))) ??
          (req.headers.referer?.includes('://' + url.replace(/^https?:\/\//, '')))) &&
          req.body.username !== user.username
      })

      const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint authenticates the request solely by the ambient `token` cookie and then updates the user's username from `req.body.username` without validating any anti-CSRF token, enforcing Origin/Referer as a security control, or requiring re-authentication. The `challengeUtils.solveIf` call only detects a cross-site request for challenge purposes; it does not block the request. An attacker can host a malicious page that submits a cross-site POST to this endpoint, causing the victim's browser to send the authentication cookie and silently change the victim's username. This allows account integrity compromise and, if the username is used in authentication, display, or downstream business logic, can enable lockout or further abuse.

## routes/userProfile.ts



### [CRITICAL] Server-Side Code Injection via eval of User-Controlled Username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-95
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
```
- **Explanation**: When the `usernameXssChallenge` is enabled, an authenticated user who can set their username to a value containing `#{...}` causes the text inside the braces to be extracted and passed directly to JavaScript `eval()` on the server. The code is not sanitized, sandboxed, or restricted. An attacker can register or update their username with a payload such as `#{require('child_process').execSync('id').toString()}` or other JavaScript capable of reading sensitive data, executing system commands, or pivoting within the server. This results in server-side code execution with the privileges of the application process.

### [HIGH] CSP Injection Leading to Stored XSS via Unsanitized profileImage
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-79
- **Evidence**:
```
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The `profileImage` value from the user profile is concatenated directly into the `Content-Security-Policy` header without validation or encoding. Because CSP directives are separated by semicolons, an attacker who can control `profileImage` can inject additional CSP directives, for example a value containing `; script-src 'self' 'unsafe-inline'`. This weakens or bypasses the intended CSP protections. Combined with a stored XSS payload in the username, such as `<script>alert('xss')</script>`, the injected CSP directive can allow the inline script to execute in victims’ browsers, enabling session theft, account takeover, or other client-side attacks.

## server.ts


