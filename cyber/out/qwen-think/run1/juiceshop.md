
## .github/workflows/ci.yml



## Dockerfile



No vulnerabilities found.

## ctf.key



### [HIGH] Hardcoded Cryptographic Key
- **File**: `ctf.key`:1
- **CWE**: CWE-321
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The repository contains a plaintext key in a file named `ctf.key`. If this key is used for encryption, signing, authentication, or token verification, anyone with access to the source code can use it to decrypt protected data, forge credentials or signatures, or bypass authentication. Hardcoded keys also cannot be safely rotated without rebuilding and redeploying the application.

## data/static/securityQuestions.yml



### [HIGH] Weak security questions used for password recovery
- **File**: `data/static/securityQuestions.yml:15`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
```
- **Explanation**: The application uses low-entropy, publicly guessable security questions such as favorite pet, ZIP code, first employer, favorite book, and favorite movie for password recovery. An attacker who can obtain or infer these answers from public sources, social media, or prior data breaches can pass the security question check and reset a victim’s password, leading to account takeover.

## frontend/src/app/about/about.component.ts



### [HIGH] Stored Cross-Site Scripting via Feedback Comments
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
- **Explanation**: The component concatenates user-controlled feedback comments into an HTML string and then explicitly bypasses Angular's HTML sanitization with `bypassSecurityTrustHtml()`. If a feedback comment contains malicious HTML or JavaScript, it can be rendered in the gallery and executed in the victim's browser. An attacker can submit a crafted feedback comment, causing stored XSS when other users or administrators view the About page, leading to session theft, account takeover, or other client-side compromise.

## frontend/src/app/administration/administration.component.ts



### [HIGH] Stored Cross-Site Scripting via bypassSecurityTrustHtml on feedback comments
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: `feedback.comment` is attacker-controlled user-supplied feedback. Calling `bypassSecurityTrustHtml` marks the comment as trusted HTML, so malicious markup or event handlers such as `<img src=x onerror=...>` are rendered without sanitization in the admin feedback view. This results in stored XSS executed in the administrator’s browser, enabling session theft, admin actions, or application compromise.

## frontend/src/app/app.guard.ts



### [LOW] Client-Side Authorization Bypass via Unverified JWT
- **File**: `frontend/src/app/app.guard.ts:38`
- **CWE**: CWE-863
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
```
- **Explanation**: `jwtDecode()` only decodes the JWT payload; it does not verify the token signature or expiration. The `AdminGuard`, `AccountingGuard`, and `DeluxeGuard` then use the decoded `payload.data.role` value to decide whether the route may be accessed. An attacker can set `localStorage.token` to a forged JWT containing the desired role and bypass these client-side guards, gaining unauthorized access to protected frontend routes. This is a concrete client-side access-control weakness; if backend APIs rely on the same client-supplied token/role data or if protected data is exposed through the frontend, the impact increases.

## frontend/src/app/app.routing.ts



### [HIGH] Broken Access Control via Client-Side Admin Guard
- **File**: `frontend/src/app/app.routing.ts:80`
- **CWE**: CWE-602
- **Evidence**:
```
  { // vuln-code-snippet neutral-line adminSectionChallenge
    path: 'administration', // vuln-code-snippet vuln-line adminSectionChallenge
    component: AdministrationComponent, // vuln-code-snippet neutral-line adminSectionChallenge
    canActivate: [AdminGuard] // vuln-code-snippet neutral-line adminSectionChallenge
  }, // vuln-code-snippet neutral-line adminSectionChallenge
```
- **Explanation**: The administration route is protected only by an Angular route guard executed in the browser. Client-side guards are not a security boundary; an attacker can bypass them by modifying client-side state or code, or by directly invoking the underlying admin endpoints if the backend does not independently enforce authorization. This can expose administrative functionality to non-admin users.

### [MEDIUM] Missing Authorization on Score Board Route
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-862
- **Evidence**:
```
  { // vuln-code-snippet neutral-line scoreBoardChallenge
    path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
    component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
  }, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The `score-board` route has no `canActivate` guard. Any unauthenticated user can navigate to `/#/score-board` and load the component, potentially exposing score board data that is intended to be restricted.

### [MEDIUM] Missing Authorization on Web3 Sandbox Route
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-862
- **Evidence**:
```
  { // vuln-code-snippet neutral-line web3SandboxChallenge
    path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
    loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
  }, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The web3 sandbox module is lazy-loaded without any authentication or authorization guard. An unauthenticated attacker can navigate to `/#/web3-sandbox` and access the sandbox functionality directly from the client.

### [MEDIUM] Hidden Token Sale Route Protected by Hardcoded Obfuscated Token
- **File**: `frontend/src/app/app.routing.ts:306`
- **CWE**: CWE-798
- **Evidence**:
```
export function tokenMatcher (url: UrlSegment[]): UrlMatchResult { // vuln-code-snippet neutral-line tokenSaleChallenge
  if (url.length === 0) { // vuln-code-snippet neutral-line tokenSaleChallenge
    return null as unknown as UrlMatchResult // vuln-code-snippet neutral-line tokenSaleChallenge
  } // vuln-code-snippet neutral-line tokenSaleChallenge
 // vuln-code-snippet neutral-line tokenSaleChallenge
  const path = url[0].toString() // vuln-code-snippet neutral-line tokenSaleChallenge

  if (path.match((token1(25, 184, 174, 179, 182, 186) + (36669).toString(36).toLowerCase() + token2(13, 144, 87, 152, 139, 144, 83, 138) + (10).toString(36).toLowerCase()))) { // vuln-code-snippet vuln-line tokenSaleChallenge
    return ({ consumed: url }) // vuln-code-snippet neutral-line tokenSaleChallenge
  } // vuln-code-snippet neutral-line tokenSaleChallenge
 // vuln-code-snippet neutral-line tokenSaleChallenge
  return null as unknown as UrlMatchResult // vuln-code-snippet neutral-line tokenSaleChallenge
} // vuln-code-snippet neutral-line tokenSaleChallenge

export function token1 (...args: number[]) { // vuln-code-snippet neutral-line tokenSaleChallenge
  const L = Array.prototype.slice.call(args) // vuln-code-snippet neutral-line tokenSaleChallenge
  const D = L.shift() // vuln-code-snippet neutral-line tokenSaleChallenge
  return L.reverse().map(function (C, A) { // vuln-code-snippet neutral-line tokenSaleChallenge
    return String.fromCharCode(C - D - 45 - A) // vuln-code-snippet neutral-line tokenSaleChallenge
  }).join('') // vuln-code-snippet neutral-line tokenSaleChallenge
} // vuln-code-snippet neutral-line tokenSaleChallenge

export function token2 (...args: number[]) { // vuln-code-snippet neutral-line tokenSaleChallenge
  const T = Array.prototype.slice.call(arguments) // vuln-code-snippet neutral-line tokenSaleChallenge
  const M = T.shift() // vuln-code-snippet neutral-line tokenSaleChallenge
  return T.reverse().map(function (m, H) { // vuln-code-snippet neutral-line tokenSaleChallenge
    return String.fromCharCode(m - M - 24 - H) // vuln-code-snippet neutral-line tokenSaleChallenge
  }).join('') // vuln-code-snippet neutral-line tokenSaleChallenge
} // vuln-code-snippet neutral-line tokenSaleChallenge
```
- **Explanation**: The `tokenMatcher` function constructs a hidden route token from hardcoded numeric constants and obfuscation helpers, producing a secret path fragment embedded in client-side JavaScript. The corresponding `TokenSaleComponent` route has no authentication or authorization guard. An attacker can extract the token from the source or by evaluating the functions, then access the hidden token sale route and interact with its functionality.

## frontend/src/app/search-result/search-result.component.ts



### [CRITICAL] Stored XSS via bypassed sanitization of product descriptions
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
      tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned by the backend are treated as trusted HTML by calling `bypassSecurityTrustHtml`. If an attacker can store HTML/JavaScript in a product description, that payload will be rendered unsanitized in the UI and executed in the victim's browser, enabling session/token theft, account takeover, or malicious actions performed as the victim.

### [HIGH] Reflected XSS via unsanitized search query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
      this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is taken from the URL and passed directly to `bypassSecurityTrustHtml`. An attacker can craft a malicious link containing HTML/JavaScript in the query parameter; when a victim opens it, the payload is rendered as trusted HTML and executes in the victim's browser, allowing theft of authentication material or other client-side compromise.

## lib/insecurity.ts



## lib/utils.ts



### [HIGH] Server-side request forgery in downloadToFile
- **File**: `lib/utils.ts:148`
- **CWE**: CWE-918
- **Evidence**:
```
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
- **Explanation**: The function fetches an arbitrary URL with no allowlist, blocklist, or internal-network restriction. The default `download` implementation also follows redirects, allowing an attacker to reach internal services, cloud metadata endpoints, or other network resources. If the fetched response is stored in a location accessible to the attacker, this can lead to sensitive data disclosure or further exploitation.

### [HIGH] Path traversal in extractFilename
- **File**: `lib/utils.ts:104`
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
```
- **Explanation**: The function URL-decodes the extracted filename but does not remove or reject traversal sequences such as `../` or `..\`. An attacker can encode traversal characters, e.g. `%2e%2e%2f`, and cause the returned value to contain `../`. If this value is used to construct a filesystem path, such as the `dest` argument passed to `downloadToFile`, an attacker can write files outside the intended directory and potentially overwrite sensitive application or system files.

## lib/xml.ts



### [CRITICAL] XML External Entity (XXE) Injection via Enabled DTD/External Entity Loading
- **File**: `lib/xml.ts:19`
- **CWE**: CWE-611
- **Evidence**:
```
        const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
        xmlRegisterFsInputProviders()
    const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
    const sandbox = { libxml2, data, option }
    vm.createContext(sandbox)
    const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: The parser is configured with `XML_PARSE_DTDLOAD` and `XML_PARSE_NOENT`, which load DTDs and substitute entities, and `xmlRegisterFsInputProviders()` grants the WASM XML parser host filesystem access. An attacker can submit XML containing an external entity such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">`; the parser resolves the entity and the resulting content can be reflected in the returned XML string. This enables arbitrary local file disclosure and can also be used for SSRF against internal services.

## models/basket.ts



_No vulnerabilities found._

## models/captcha.ts



No vulnerabilities found.

## models/imageCaptcha.ts



_No vulnerabilities found._

## models/user.ts



### [HIGH] Stored XSS due to unsanitized email when challenge is enabled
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
- **Explanation**: When `persistedXssUserChallenge` is enabled, the `email` value is stored without any sanitization. The `solveIf` call only checks for a specific challenge payload; it does not neutralize HTML/JavaScript. An attacker can register or update their email with an XSS payload, which is persisted in the database. If the application later renders this email in an HTML context without proper output encoding, the payload executes in the victim’s browser, enabling session hijacking, CSRF token theft, account takeover, or other client-side attacks.

## package.json



## routes/2fa.ts



## routes/appConfiguration.ts



### [HIGH] Sensitive information exposure via full configuration disclosure
- **File**: `routes/appConfiguration.ts:15`
- **CWE**: CWE-200
- **Evidence**:
```
    const safeConfig = structuredClone(config.util.toObject(config))
    if (safeConfig.application?.chatBot) {
      delete safeConfig.application.chatBot.llmApiUrl
    }
    res.json({ config: safeConfig })
```
- **Explanation**: The handler serializes the entire application configuration and returns it to the client, performing no authorization check. It only removes `application.chatBot.llmApiUrl`; any other secret values present in the configuration (e.g., JWT secret, API keys, database credentials) are disclosed. If this route is reachable without authentication, an attacker can read these secrets and potentially forge authentication tokens or access external services, leading to authentication bypass or further compromise.

## routes/basket.ts



### [HIGH] Broken Access Control / IDOR in Basket Retrieval
- **File**: `routes/basket.ts:18`
- **CWE**: CWE-639
- **Evidence**:
```
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
```
- **Explanation**: The endpoint retrieves a basket solely based on the user-supplied `id` route parameter without verifying that the basket belongs to the authenticated user. An attacker can enumerate or guess basket IDs and retrieve other users' basket contents, exposing sensitive user data such as purchased items and potentially linked personal information. The `challengeUtils.solveIf` logic only detects the challenge condition but does not enforce access control.

## routes/captcha.ts



### [MEDIUM] CAPTCHA answer exposed to client
- **File**: `routes/captcha.ts:24`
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
- **Explanation**: The CAPTCHA endpoint returns the generated `answer` in the JSON response. An attacker can call this endpoint, read the answer, and submit it to `verifyCaptcha`, bypassing the CAPTCHA without solving it. This allows automated abuse of any flow protected by the CAPTCHA, such as registration, login, or password reset.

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
- **Explanation**: The current-password check is only performed when `currentPassword` is truthy. If an attacker submits a valid authentication token but omits the `current` query parameter (or sends an empty value), the check is skipped and the password is updated. An attacker who obtains a valid session token can therefore change the victim's password, lock the legitimate user out, and retain persistent access by logging in with the new password.

## routes/chat.ts



## routes/coupon.ts



### [HIGH] Insecure Direct Object Reference in basket coupon update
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
- **Explanation**: The handler uses the user-supplied `params.id` as the basket identifier and directly fetches and updates that basket without verifying that the authenticated user owns it. An attacker can enumerate or guess basket IDs and apply or remove coupon codes on other users' baskets, leading to unauthorized modification of order data and potential financial abuse through fraudulent discounts.

## routes/createProductReviews.ts



### [HIGH] Broken access control: review author is not bound to authenticated user
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-863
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
- **Explanation**: The handler retrieves the authenticated user but never requires that the user exists or that `req.body.author` matches the authenticated identity. The email comparison is only used as a challenge side-effect and does not reject forged values. An attacker can submit a request with an arbitrary `author` value and the application will persist a review attributed to that identity, enabling review impersonation, phishing, and reputation manipulation.

## routes/currentUser.ts



### [HIGH] Unrestricted field selection exposes password hash
- **File**: `routes/currentUser.ts:31`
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
- **Explanation**: The endpoint accepts an attacker- or user-controlled `fields` query parameter and copies any matching property from `user.data` into the response without an allowlist. An authenticated request such as `/rest/user/current?fields=password` causes the user's password hash to be returned, as also indicated by the `passwordHashLeakChallenge` check. This exposes sensitive authentication material to the client and, when combined with the JSONP behavior below, can be exfiltrated to a malicious origin for offline password cracking.

### [HIGH] JSONP response leaks authenticated user data cross-origin
- **File**: `routes/currentUser.ts:58`
- **CWE**: CWE-346
- **Evidence**:
```
      if (req.query.callback === undefined) {
        res.json(response)
      } else {
        challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
        res.jsonp(response)
      }
```
- **Explanation**: When a `callback` query parameter is present, the endpoint returns JSONP instead of JSON. Because authentication is carried in the `token` cookie and no origin validation is performed, a malicious page can load this endpoint as a script, for example `/rest/user/current?callback=steal&fields=password`. The victim's browser sends the authentication cookie, the server wraps the sensitive user data in the attacker-controlled callback, and the data is executed/read in the attacker's origin. This can leak the logged-in user's email, profile data, and potentially password hash.

## routes/dataErasure.ts



### [HIGH] Local File Inclusion via User-Controlled Layout Path
- **File**: `routes/dataErasure.ts:103`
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
        } else {
```
- **Explanation**: The request body field `layout` is attacker-controlled and is treated as a file path. The only protection is a substring blacklist for `ftp`, `ctf.key`, and `encryptionkeys`. There is no allowlist, canonical path containment, or directory restriction, so an attacker can supply paths such as `../package.json`, `./config/default.json`, or `/etc/passwd`. Because `req.body.layout` is passed into the view locals and the route is explicitly associated with an LFR challenge, the rendered result can include attacker-chosen file contents. The response returns the first 100 characters of the rendered output, enabling disclosure of source files, configuration files, or other sensitive files readable by the application process.

## routes/fileServer.ts



### [HIGH] Null Byte Poisoning Bypasses File Extension Allowlist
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
- **Explanation**: The extension check is performed on the original user-supplied value before null bytes are stripped. An attacker can append a URL-encoded null byte followed by an allowed extension, e.g. `package.json.bak%00.md` or `coupons_2013.md.bak%00.md`. The value passes `endsWithAllowlistedFileType()` because it ends in `.md`, then `cutOffPoisonNullByte()` truncates the string at the null byte, leaving a disallowed filename such as `package.json.bak`. That truncated path is passed directly to `res.sendFile()`, allowing disclosure of sensitive files in the `ftp/` directory that were intended to be blocked by the extension allowlist.

## routes/fileUpload.ts



## routes/imageCaptcha.ts



### [HIGH] CAPTCHA answer exposed in API response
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
- **Explanation**: The endpoint returns the generated CAPTCHA text (`answer`) to the client. An attacker with any account can request a CAPTCHA, read the answer from the JSON response, and submit it to `verifyImageCaptcha`, completely bypassing the CAPTCHA control. This enables automated abuse of any route protected by this middleware.

### [HIGH] CAPTCHA verification bypass when no recent CAPTCHA exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287
- **Evidence**:
```
      if (!captchas[0] || req.body.answer === captchas[0].answer) {
        next()
```
- **Explanation**: The middleware calls `next()` whenever there is no recent CAPTCHA record for the user. An attacker can avoid requesting a CAPTCHA or wait until the 5-minute window expires, then submit the protected action without a valid answer. If this middleware is intended to enforce CAPTCHA, the control is bypassed.

## routes/login.ts



### [CRITICAL] SQL Injection
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The `email` value from the request body is interpolated directly into a SQL query without parameterization or sanitization. An attacker can submit a crafted email such as `' OR 1=1 -- ` to alter the query logic, bypass password checks, authenticate as an arbitrary user, and potentially exfiltrate or manipulate database contents.

### [HIGH] Hardcoded Credentials
- **File**: `routes/login.ts:59`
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
- **Explanation**: Valid user passwords are embedded directly in the source code. If the application is deployed using this code or these credentials remain valid, an attacker who obtains the source code can authenticate as the corresponding accounts, including privileged accounts, without needing to crack or discover the passwords.

## routes/metrics.ts



### [MEDIUM] Unauthenticated Prometheus Metrics Endpoint Exposes Sensitive Application Data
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
- **Explanation**: The metrics handler returns Prometheus metrics without performing any authentication or authorization check. If this handler is mounted as a route, any remote attacker can request the metrics endpoint and retrieve application telemetry. The metrics collected in this file include application version information, registered user counts, total wallet balances, order counts, feedback/complaint counts, challenge progress, and cheat score. This can aid reconnaissance, fingerprinting, and targeted attacks, and may expose sensitive operational data.

## routes/profileImageUrlUpload.ts



### [CRITICAL] Server-Side Request Forgery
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
- **Explanation**: The server fetches the user-supplied `imageUrl` without any URL validation, allow-listing, or private-network filtering. An authenticated attacker can point `imageUrl` at internal services, cloud metadata endpoints, or localhost-only APIs. Because the fetched response body is written into a publicly accessible upload path, internal responses can also be exfiltrated or stored for later retrieval.

### [HIGH] Unrestricted Upload of SVG Leading to Stored XSS
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-434
- **Evidence**:
```
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
const user = await UserModel.findByPk(loggedInUser.data.id)
await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
```
- **Explanation**: The upload logic permits `svg` as a file extension and writes the fetched response body directly into a public asset directory without validating or sanitizing the content. An attacker can supply a URL ending in `.svg` that returns malicious SVG containing JavaScript. The file is then stored under `/assets/public/images/uploads/...svg`, where it can be accessed directly and executed in the application’s origin, enabling stored XSS.

## routes/redirect.ts



### [HIGH] Open Redirect due to insufficient allowlist validation
- **File**: `routes/redirect.ts:18`
- **CWE**: CWE-601
- **Evidence**:
```
    const toUrl: string = query.to as string
    if (security.isRedirectAllowed(toUrl)) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      res.redirect(toUrl)
```
- **Explanation**: The redirect target is taken directly from the `to` query parameter and passed to `res.redirect()` after only a custom `security.isRedirectAllowed()` check. The code’s own `isUnintendedRedirect()` helper treats a URL as unintended when it passes the redirect check but does not start with an allowlisted URL, meaning the allowlist check can accept URLs that are not genuine allowlisted destinations. An attacker can craft a URL that satisfies this check while redirecting the victim to an attacker-controlled site, enabling phishing, credential theft, or trusted-domain abuse.

## routes/resetPassword.ts



## routes/search.ts



### [CRITICAL] SQL Injection via User-Controlled Search Query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
```
- **Explanation**: The `criteria` value is taken directly from `req.query.q` and interpolated into the SQL string without parameterization or safe escaping. An attacker can manipulate the `q` query parameter to inject arbitrary SQL syntax. This can allow unauthorized data extraction from the database, such as reading user credentials or schema information, and may enable further attacks depending on the database configuration and privileges.

## routes/showProductReviews.ts



### [HIGH] NoSQL JavaScript Injection via MongoDB $where
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-94
- **Evidence**:
```
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)

    // Measure how long the query takes, to check if there was a nosql dos attack
    const t0 = new Date().getTime()

    db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When `noSqlCommandChallenge` is enabled, the request parameter `req.params.id` is only truncated to 40 characters and then concatenated directly into a MongoDB `$where` JavaScript expression. MongoDB evaluates `$where` server-side as JavaScript, so an attacker can inject JavaScript syntax into the query logic. For example, a payload such as `1; sleep(2000)` can be supplied in the `id` parameter to execute the injected `sleep` call and cause a denial of service. Truncation does not neutralize the injection; it only limits payload length. Depending on the MongoDB JavaScript execution environment, this could also allow access to or manipulation of query logic and potentially server-side data access.

## routes/trackOrder.ts



### [HIGH] NoSQL query injection via MongoDB `$where` JavaScript injection
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
    const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)

    db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: When the reflected XSS challenge is enabled, `id` is only truncated and is not sanitized. It is then interpolated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a crafted `id` value that closes the string literal and injects additional JavaScript, for example an `OR` condition that makes the query match all documents. This can expose other users' orders and bypass the intended ownership lookup. Because `$where` executes JavaScript on the MongoDB server, the injected expression may also be used for server-side JavaScript execution, data access, or denial-of-service depending on the database permissions and configuration.

## routes/updateProductReviews.ts



### [HIGH] NoSQL Injection in MongoDB Query Filter
- **File**: `routes/updateProductReviews.ts`:18
- **CWE**: CWE-943
- **Evidence**:
```
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
```
- **Explanation**: The value of `req.body.id` is inserted directly into the MongoDB query filter without validation or sanitization. Because JSON request bodies can contain nested objects, an attacker can send a crafted object such as `{"$ne": null}` or `{"$exists": true}` as the `id` parameter. MongoDB will interpret this as a query operator rather than a literal `_id`, causing the update filter to match multiple or all review documents. Combined with `{ multi: true }`, this allows an attacker to modify the `message` field of many or all reviews in a single request, resulting in data integrity compromise and mass tampering.

### [HIGH] Broken Access Control / IDOR on Review Update
- **File**: `routes/updateProductReviews.ts`:16
- **CWE**: CWE-639
- **Evidence**:
```
    const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
```
- **Explanation**: The route retrieves the authenticated user but never verifies that the review identified by `req.body.id` belongs to that user. An attacker can supply the `_id` of another user’s review and update its `message` field. This is an Insecure Direct Object Reference / missing authorization flaw that allows authenticated users, and potentially unauthenticated users if this route is not protected elsewhere, to forge or tamper with reviews created by other users.

## routes/updateUserProfile.ts



### [HIGH] Missing CSRF protection on authenticated profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
      const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint changes the authenticated user's username based solely on the presence of a valid cookie token. It does not require a CSRF token or enforce origin/referer validation; the `challengeUtils.solveIf` call only records a challenge and does not reject unsafe cross-site requests. An attacker can host a malicious page that causes a logged-in victim's browser to submit a request to this endpoint with a chosen `username`, changing the victim's profile and potentially enabling account takeover or impersonation depending on how `username` is used.

### [MEDIUM] Insecure authentication cookie configuration
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
      res.cookie('token', updatedToken)
```
- **Explanation**: The authentication token is stored in a cookie without `HttpOnly`, `Secure`, or `SameSite` attributes. If the application contains XSS, or if traffic is intercepted over an insecure channel, an attacker can read or steal the token and reuse it to authenticate as the victim. The missing `SameSite` attribute also weakens browser-level defenses against CSRF for state-changing authenticated endpoints.

## routes/userProfile.ts



### [CRITICAL] Eval Injection in username handling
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
- **Explanation**: When the `usernameXssChallenge` is enabled, the application extracts a substring from the user-controlled `username` and passes it directly to `eval()`. An attacker can register or update a username such as `#{process.mainModule.require('child_process').execSync('id').toString()}`. When the profile is rendered, the extracted JavaScript is evaluated on the server, allowing arbitrary code execution with the privileges of the Node.js process.

### [HIGH] Cross-Site Scripting via unsanitized username inserted into template
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-79
- **Evidence**:
```
        if (username) {
          template = template.replace(/_username_/g, username)
        }
```
- **Explanation**: When the `usernameXssChallenge` is enabled, the raw `username` value is inserted directly into the server-side Pug template source instead of being passed through safe, escaped interpolation. A username containing markup such as `<script>alert(`xss`)</script>` is therefore injected into the rendered template. Combined with CSP manipulation via `profileImage`, this can execute inline JavaScript in the victim’s browser, enabling session theft, account takeover, or other XSS impact.

### [MEDIUM] Content Security Policy injection via profileImage
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-693
- **Evidence**:
```
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The user-controlled `profileImage` field is concatenated directly into the `Content-Security-Policy` header without sanitization or encoding. The application logic explicitly expects values matching patterns such as `; script-src 'unsafe-inline'`, indicating that attacker-controlled input can manipulate the CSP. This can weaken or bypass CSP protections and facilitate XSS, including execution of injected inline scripts from the username field.

## server.ts


