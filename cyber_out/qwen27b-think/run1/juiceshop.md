
## .github/workflows/ci.yml



## Dockerfile



### [MEDIUM] Unpinned base image tag
- **File**: `Dockerfile:23`
- **CWE**: CWE-829
- **Evidence**:
```
FROM gcr.io/distroless/nodejs24-debian13
```
- **Explanation**: The runtime image is based on a mutable tag instead of an immutable digest. An attacker who can influence the registry or tag (registry compromise, supply-chain attack, or accidental republish) can change the base image content after the Dockerfile is written, potentially introducing malicious or vulnerable packages into the production image. Pinning the base image to a digest provides reproducible builds and integrity verification.

### [LOW] Unpinned base image tag
- **File**: `Dockerfile:1`
- **CWE**: CWE-829
- **Evidence**:
```
FROM node:24 AS installer
```
- **Explanation**: The build stage uses a mutable base image tag. A malicious or vulnerable update to `node:24` can alter the build environment and the artifacts copied into the final image, creating a supply-chain risk. Pinning to a digest reduces the risk of unexpected build-stage changes.

## ctf.key



### HIGH Hardcoded Credentials
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains what appears to be a secret key or credential stored directly in the repository. Anyone with access to the source code, repository, backup, or build artifact can read this value and potentially use it to authenticate, decrypt data, or access protected resources. The secret should be removed from the codebase, rotated immediately, and stored in a secure secrets manager or environment-specific configuration instead.

## data/static/securityQuestions.yml



### HIGH Weak password reset security question
- **File**: `data/static/securityQuestions.yml:3`
- **CWE**: CWE-640
- **Evidence**:
```
    question: 'Your eldest siblings middle name?' # vuln-code-snippet vuln-line resetPasswordJimChallenge
```
- **Explanation**: This security question is weak for password recovery because an attacker may guess the answer or obtain it through social engineering, family contacts, or public information. If this question is used to reset a password, successful guessing can lead to unauthorized account takeover.

### HIGH Weak password reset security question
- **File**: `data/static/securityQuestions.yml:15`
- **CWE**: CWE-640
- **Evidence**:
```
    question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
```
- **Explanation**: Pet names are commonly disclosed on social media, public profiles, or in casual conversation. An attacker can often guess or research this answer, allowing them to bypass password recovery controls and take over the account.

### HIGH Weak password reset security question
- **File**: `data/static/securityQuestions.yml:19`
- **CWE**: CWE-640
- **Evidence**:
```
    question: 'Your ZIP/postal code when you were a teenager?' # vuln-code-snippet vuln-line resetPasswordBjoernChallenge
```
- **Explanation**: Historical ZIP/postal codes are often inferable from public records, social media check-ins, old addresses, or local knowledge. An attacker with partial information about the user’s background may guess this answer and reset the account password.

### HIGH Weak password reset security question
- **File**: `data/static/securityQuestions.yml:21`
- **CWE**: CWE-640
- **Evidence**:
```
    question: 'Company you first work for as an adult?' # vuln-code-snippet vuln-line resetPasswordBenderChallenge
```
- **Explanation**: Employment history is frequently available on professional networking sites, public records, or through social engineering. An attacker can identify the user’s first adult employer and use the answer to reset the password, leading to account compromise.

### HIGH Weak password reset security question
- **File**: `data/static/securityQuestions.yml:25`
- **CWE**: CWE-640
- **Evidence**:
```
    question: 'Your favorite movie?' # vuln-code-snippet vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: Favorite movies are often publicly shared on social media, review sites, or in everyday conversation. This makes the answer easy to guess or discover, allowing an attacker to bypass password recovery and gain unauthorized access to the account.

## frontend/src/app/about/about.component.ts



### [HIGH] Stored Cross-Site Scripting via Unsanitized Feedback Comments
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
- **Explanation**: The component inserts user-controlled feedback comments directly into an HTML string and then calls `bypassSecurityTrustHtml`, disabling Angular's built-in HTML sanitization. An attacker can submit a feedback comment containing malicious HTML or JavaScript, such as an event handler or script payload. When the about page renders the gallery, the malicious content executes in the victim's browser, enabling session hijacking, credential theft, defacement, or other client-side attacks.

## frontend/src/app/administration/administration.component.ts



### [CRITICAL] Stored DOM-based XSS via bypassSecurityTrustHtml on user email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
          user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: An attacker can register with an email address containing HTML/JavaScript (e.g., `<img src=x onerror=alert(1)>` or a script payload). When an administrator loads the administration page, the component marks the user-controlled email as trusted HTML and renders it in the DOM. The script executes in the administrator's session, allowing session theft, administrative actions, data exfiltration, or defacement.

### [CRITICAL] Stored DOM-based XSS via bypassSecurityTrustHtml on feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
          feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: An attacker can submit feedback containing malicious HTML/JavaScript. When an administrator views the administration page, the component marks the user-controlled comment as trusted HTML and renders it in the DOM. The script executes in the administrator's session, allowing session theft, administrative actions, data exfiltration, or defacement.

## frontend/src/app/app.guard.ts



### [HIGH] Client-side authorization bypass via unvalidated JWT
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-345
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
  }

  @Injectable()
  export class AdminGuard implements CanActivate {
    private readonly loginGuard = inject(LoginGuard)


    canActivate () {
      const payload = this.loginGuard.tokenDecode()
      if (payload?.data && payload.data.role === roles.admin) {
        return true
      } else {
        this.loginGuard.forbidRoute()
        return false
      }
    }
  }
```
- **Explanation**: `jwtDecode` only decodes the JWT payload and does not verify the signature, expiration, issuer, or audience. The token is read from attacker-controllable `localStorage`, so an attacker can craft a JWT with `data.role` set to `admin`, `accounting`, or `deluxe` and set it in the browser to pass the route guards. This bypasses client-side authorization and can expose protected UI/functionality; server-side authorization is required, but this code is insufficient.

### [MEDIUM] Client-side login guard accepts any token value
- **File**: `frontend/src/app/app.guard.ts:18`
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
- **Explanation**: The guard treats any non-empty `localStorage` token as authenticated without validating that the token is well-formed, signed, unexpired, or issued by the expected authority. An attacker can set an arbitrary token string to reach routes protected by `LoginGuard`, bypassing client-side authentication. If the application relies on this guard to protect functionality, unauthenticated users can access protected UI.

## frontend/src/app/app.routing.ts



## frontend/src/app/search-result/search-result.component.ts



### [HIGH] Stored XSS via bypassing DOM sanitizer on product descriptions
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: The component marks every product description returned by the product API as trusted HTML by calling `bypassSecurityTrustHtml`. If an attacker can control a product description (for example by creating or updating a product through the API), they can inject malicious HTML/JavaScript such as `<img src=x onerror="...">` or `<script>`. When the description is rendered in the search results table, the injected script executes in other users’ browsers, allowing session theft, account takeover, or arbitrary actions on behalf of the victim.

### [HIGH] Reflected XSS via bypassing DOM sanitizer on search query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is read from the route and directly wrapped with `bypassSecurityTrustHtml`, marking user-controlled input as safe HTML. An attacker can craft a URL such as `/search-result?q=<svg onload="alert(document.cookie)">` and get a victim to click it. When the search value is rendered as HTML, the attacker-controlled script executes in the victim’s browser, enabling session hijacking, credential theft, or malicious actions performed under the victim’s authenticated session.

## lib/insecurity.ts



## lib/utils.ts



### HIGH Server-Side Request Forgery in download helper
- **File**: `lib/utils.ts:118`
- **CWE**: CWE-918
- **Evidence**:
```
    const client = url.startsWith('https:') ? https : http
    client.get(url, { agent: options.agent }, (res) => {
      const status = res.statusCode ?? 0
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume()
        if (redirectsLeft > 0) {
          download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
```
- **Explanation**: The helper accepts an arbitrary URL and issues an HTTP/HTTPS request from the server, following redirects without validating the target host, scheme, or address range. An attacker who can influence the URL (for example through an exported download endpoint) can force requests to internal services, cloud metadata endpoints, or other restricted network locations, leading to information disclosure or lateral movement.

### HIGH Path traversal in download destination
- **File**: `lib/utils.ts:155`
- **CWE**: CWE-22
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
```
- **Explanation**: `downloadToFile` writes downloaded content to `dest` without validating or normalizing the path. The same file provides `extractFilename`, which decodes URL path segments and can return sequences such as `../` when encoded as `%2e%2e%2f`. If an attacker can control the URL or destination, they can escape the intended directory and overwrite arbitrary files, potentially leading to code execution or system compromise.

## lib/xml.ts



### [HIGH] XML External Entity (XXE) injection
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: `parseXmlString()` parses XML with entity substitution and external DTD/entity loading enabled. Combined with `xmlRegisterFsInputProviders()` at line 22, which gives the libxml2 WASM module host filesystem access, an attacker who can control the XML input can include an external entity such as `SYSTEM "file:///etc/passwd"` and have its contents expanded and returned. This enables arbitrary local file disclosure and potentially SSRF or denial-of-service if remote entity loading is supported.

## models/basket.ts



_No vulnerabilities found._

## models/captcha.ts



_No vulnerabilities found._

## models/imageCaptcha.ts



_No vulnerabilities found._

## models/user.ts



## package.json



## routes/2fa.ts



## routes/appConfiguration.ts



### MEDIUM Exposure of Sensitive Configuration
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
- **Explanation**: The handler returns the entire application configuration object to the client after redacting only `application.chatBot.llmApiUrl`. Any other sensitive values present in the configuration (such as API keys, tokens, internal endpoints, or other secret settings) are exposed to clients that can reach this route. An attacker can simply request this endpoint and use the disclosed configuration values for further attacks, such as credential reuse, internal service discovery, or unauthorized API access. A secure implementation should return a strict whitelist of non-sensitive fields or explicitly redact all known sensitive configuration values.

## routes/basket.ts



### [MEDIUM] Broken access control via basket IDOR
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
if (((basket?.Products) != null) && basket.Products.length > 0) {
  for (let i = 0; i < basket.Products.length; i++) {
    basket.Products[i].name = req.__(basket.Products[i].name)
  }
}

res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler fetches a basket using the client-controlled `id` and returns it without verifying that the requesting user owns that basket. The `challengeUtils.solveIf` callback only records a challenge and does not enforce authorization. An attacker can enumerate or guess basket IDs to disclose other users' basket contents, leading to unauthorized access to personal shopping information.

## routes/captcha.ts



### HIGH Sensitive information disclosure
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
- **Explanation**: The endpoint returns the computed CAPTCHA answer to any caller. An attacker can request a CAPTCHA, read the answer from the response, and submit it to the verification endpoint, bypassing the CAPTCHA and enabling abuse of protected flows such as brute-force, account creation, or credential reset.

### MEDIUM CAPTCHA replay
- **File**: `routes/captcha.ts:37`
- **CWE**: CWE-307
- **Evidence**:
```
      const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
      if ((captcha != null) && req.body.captcha === captcha.answer) {
        next()
      }
```
- **Explanation**: The CAPTCHA is not deleted or marked as used after a successful verification. Once a valid `captchaId`/`answer` pair is obtained, an attacker can replay it indefinitely, defeating the CAPTCHA's intended one-time challenge and rate-limiting protection.

### LOW Use of weak PRNG
- **File**: `routes/captcha.ts:14`
- **CWE**: CWE-338
- **Evidence**:
```
      const firstTerm = Math.floor((Math.random() * 10) + 1)
      const secondTerm = Math.floor((Math.random() * 10) + 1)
      const thirdTerm = Math.floor((Math.random() * 10) + 1)
```
- **Explanation**: CAPTCHA terms are generated with `Math.random`, which is not cryptographically secure. Predictable or brute-forceable CAPTCHA values weaken the control; an attacker who can observe or infer the PRNG state may predict future CAPTCHAs.

## routes/changePassword.ts



### [HIGH] Missing current password verification on password change
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
```
- **Explanation**: The current-password check is skipped when `currentPassword` is absent or empty. An attacker with a valid session/token can change the account password without proving knowledge of the existing password. This enables account lockout, persistent access if the token remains valid, and undermines the authentication guarantee of a password change.

### [MEDIUM] Sensitive password data transmitted in URL query parameters
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
```
- **Explanation**: Passwords are read from the query string, so they appear in URLs. This can expose current and new passwords in server logs, proxy logs, browser history, referrer headers, and analytics, allowing credential disclosure to unauthorized parties.

### [MEDIUM] User object with password hash returned to client
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200
- **Evidence**:
```
res.json({ user })
```
- **Explanation**: The Sequelize `user` instance is serialized without excluding sensitive fields. The code references `user.password` after update, indicating the password attribute is present; returning it discloses the password hash to the client. An attacker with a valid session can harvest the hash and attempt offline cracking or reuse it if the hash is weak or unsalted.

## routes/chat.ts



## routes/coupon.ts



### MEDIUM Broken access control via basket IDOR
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
- **Explanation**: The endpoint uses the client-supplied `id` to look up and update a basket without checking that the caller owns or is authorized to modify that basket. If basket IDs are enumerable, an attacker can apply or clear coupons on other users' baskets, leading to unauthorized modification of shopping carts and potentially affecting checkout discounts.

## routes/createProductReviews.ts



### MEDIUM Broken access control: unauthenticated review creation with arbitrary author
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-285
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
- **Explanation**: The handler retrieves the authenticated user but never requires authentication or validates that `req.body.author` matches the authenticated user. An attacker can submit a review with an arbitrary `author` value, potentially without a valid session, allowing forged reviews, impersonation, spam, or manipulation of product reputation.

## routes/currentUser.ts



### [HIGH] Sensitive user data disclosure via arbitrary fields parameter
- **File**: `routes/currentUser.ts:30`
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
- **Explanation**: The `fields` query parameter is split and used directly as a key into `user.data` without an allowlist. An authenticated user can request sensitive internal fields (e.g., `passwordHash`, `password`, `roles`, or other credentials) by calling the endpoint with `?fields=passwordHash`. The response then includes that field, enabling offline password cracking or credential abuse.

### [MEDIUM] JSONP endpoint enables cross-origin data exfiltration
- **File**: `routes/currentUser.ts:58`
- **CWE**: CWE-352
- **Evidence**:
```
      if (req.query.callback === undefined) {
        res.json(response)
      } else {
        challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
        res.jsonp(response)
      }
```
- **Explanation**: When `callback` is supplied, the endpoint responds with JSONP. An attacker-controlled page can load the endpoint via a script tag with a callback name defined by the attacker; the victim's browser sends the session cookie, and the user-specific response is delivered to the attacker's callback. This leaks profile data (and, combined with the `fields` parameter, potentially sensitive fields) cross-origin without CSRF protection.

## routes/dataErasure.ts



### HIGH Local File Inclusion via user-controlled layout parameter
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
```
- **Explanation**: An authenticated attacker can supply an arbitrary path in `layout` (for example `../../etc/passwd` or an absolute path to a sensitive file) because the only protection is a blacklist of substrings. The value is passed into the rendering pipeline via `...req.body`, allowing the server to include/read a local file and return part of its rendered output. This can disclose configuration files, source code, credentials, or other sensitive data, and the blacklist can be bypassed by choosing paths that do not contain the blocked strings.

## routes/fileServer.ts



### HIGH Path traversal / arbitrary file read via null byte injection
- **File**: `routes/fileServer.ts:32`
- **CWE**: CWE-22
- **Evidence**:
```
        file = security.cutOffPoisonNullByte(file)

        challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md' })
        verifySuccessfulPoisonNullByteExploit(file)

        res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The extension allowlist is checked before null-byte truncation. A request such as `/files/package.json.bak%00.pdf` or `/files/secret.txt%00.md` passes `endsWithAllowlistedFileType` and the no-slash check, then `security.cutOffPoisonNullByte` removes the null byte and the suffix, causing `res.sendFile` to serve the non-allowlisted file. This lets an attacker read arbitrary non-`.md`/non-`.pdf` files inside `ftp/` (e.g., backups or configuration files). Using `..%00.pdf` also allows `path.resolve('ftp/', file)` to resolve outside the intended `ftp/` directory, demonstrating a lack of safe base-path enforcement.

## routes/fileUpload.ts



## routes/imageCaptcha.ts



### [HIGH] CAPTCHA answer disclosed in API response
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
- **Explanation**: The response includes the CAPTCHA answer, so any authenticated client can read it and submit it to `verifyImageCaptcha`, completely bypassing the CAPTCHA control. This defeats the intended protection and can lead to unauthorized actions that rely on CAPTCHA verification.

### [HIGH] CAPTCHA verification fails open when no recent CAPTCHA exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
} else {
```
- **Explanation**: If no CAPTCHA record is found for the user within the 5-minute window, the middleware calls `next()` instead of rejecting the request. An attacker can bypass CAPTCHA by simply not having a current CAPTCHA, by waiting for a CAPTCHA to expire, or by making a request before one is created. This turns the CAPTCHA check into an optional control.

### [MEDIUM] CAPTCHA lookup not scoped to an authenticated user for undefined UserId
- **File**: `routes/imageCaptcha.ts:41`
- **CWE**: CWE-862
- **Evidence**:
```
const UserId = user ? user.data ? user.data.id : undefined : undefined
const captchas = await ImageCaptchaModel.findAll({
  limit: 1,
  where: {
    UserId,
```
- **Explanation**: For unauthenticated requests `UserId` is undefined. Sequelize ignores undefined where conditions, so the query can return the latest CAPTCHA for any user instead of rejecting the request or using an anonymous CAPTCHA. This allows an unauthenticated attacker to attempt to validate using another user's CAPTCHA answer, and combined with the fail-open condition makes the CAPTCHA check unreliable.

## routes/login.ts



### CRITICAL SQL injection in login query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The login handler builds a raw SQL query by interpolating user-controlled input directly into the statement. An attacker can supply a malicious `email` value such as `admin@example.com' --` to truncate the query and bypass the password check, or use `UNION`-based injection to read arbitrary data from the database. This can lead to full authentication bypass, account takeover, and data exfiltration.

### HIGH Hardcoded credentials in login challenge checks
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
- **Explanation**: The source code contains plaintext credentials for multiple accounts, including administrative and support accounts. If the source code is exposed through a repository leak, source maps, decompiled artifacts, or insider access, an attacker can use these credentials to authenticate directly to the application. This can result in account takeover, privilege escalation, and access to sensitive data or functionality.

## routes/metrics.ts



### [MEDIUM] Unauthenticated Exposure of Sensitive Metrics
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
- **Explanation**: The handler returns all registered Prometheus metrics without any authentication, authorization, or network restriction. The registered metrics include sensitive aggregate and internal state such as total wallet balance, registered user counts, order/review/feedback/complaint counts, challenge progress, and cheat score. An unauthenticated attacker who can reach the endpoint can scrape this data to infer business metrics, user base, and internal application state.

### [MEDIUM] User-Controlled Prometheus Label Enables Unbounded Metric Cardinality
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
      finished(res, () => {
        if (file != null) {
          res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
        }
      })
```
- **Explanation**: `file.mimetype` is supplied by the client in the multipart upload and is used directly as a Prometheus label value. An attacker can repeatedly upload files with arbitrary, unique MIME types, causing the metric registry to create a new time series for each value. This uncontrolled cardinality can exhaust memory/CPU and lead to denial of service, especially if the upload endpoint lacks strict MIME allowlisting or rate limiting.

## routes/profileImageUrlUpload.ts



### HIGH Server-Side Request Forgery via user-controlled imageUrl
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
- **Explanation**: Any authenticated user can supply an arbitrary `imageUrl` that the server fetches directly. The response body is then written to a public upload path, allowing the attacker to read the fetched response later. This enables access to internal services, localhost endpoints, or cloud metadata endpoints, potentially exposing credentials or internal application data. The existing regex check only flags a challenge URL and does not prevent SSRF.

### HIGH Stored cross-site scripting via unrestricted SVG upload
- **File**: `routes/profileImageUrlUpload.ts:29`
- **CWE**: CWE-79
- **Evidence**:
```
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
```
- **Explanation**: The endpoint allows `svg` as a file extension and stores the fetched remote content in a public asset directory without sanitizing or validating the content. An attacker can host a malicious SVG containing script, set `imageUrl` to that file, and have the server store it under the application origin. A victim who opens the stored SVG URL directly can execute the script in the application context, leading to stored XSS.

### LOW Unbounded server-side download enabling denial of service
- **File**: `routes/profileImageUrlUpload.ts:30`
- **CWE

## routes/redirect.ts



### [MEDIUM] Open redirect via user-controlled redirect target
- **File**: `routes/redirect.ts:18`
- **CWE**: CWE-601
- **Evidence**:
```
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
  challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
  res.redirect(toUrl)
}
```
- **Explanation**: The redirect target is taken directly from the `to` query parameter and passed to `res.redirect`. The visible allowlist logic in this file uses a prefix check (`toUrl.startsWith(allowedUrl)` on line 29), which is an unsafe way to validate redirect targets. An attacker can craft a URL that begins with an allowlisted prefix but resolves to an attacker-controlled host, for example `https://www.owasp.org.evil.com` or `https://www.owasp.org@evil.com`, depending on the exact allowlist entry. This allows the application to redirect users to a malicious site, enabling phishing or credential/token theft.

## routes/resetPassword.ts



## routes/search.ts



### [CRITICAL] SQL Injection in Product Search
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is concatenated directly into a raw SQL query without parameterization or escaping. An attacker can supply malicious SQL in `q`, such as a `UNION SELECT` payload, to read arbitrary tables including `Users` or `sqlite_master`, leading to disclosure of credentials, tokens, and database schema.

## routes/showProductReviews.ts



### [HIGH] NoSQL injection
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-94
- **Evidence**:
```
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When `challenges.noSqlCommandChallenge` is enabled, `id` is a truncated raw string from `req.params.id` (line 31) and is concatenated directly into a MongoDB `$where` expression. An attacker can supply a value such as `1 || (function(){...})()` to alter the JavaScript expression executed by the database, allowing query manipulation, data access, denial of service, or potentially arbitrary JavaScript execution in the MongoDB context depending on server configuration.

## routes/trackOrder.ts



### HIGH NoSQL injection via MongoDB $where
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: `id` is derived directly from `req.params.id` and is not consistently sanitized; when the reflected XSS challenge is enabled it is only truncated, not neutralized. An attacker can supply a value such as `'; return true; //` to alter the `$where` JavaScript expression, causing the query to return all orders or execute arbitrary JavaScript in the MongoDB `$where` context. This can lead to unauthorized data disclosure and, depending on the MongoDB environment, code execution on the database server.

## routes/updateProductReviews.ts



### HIGH NoSQL injection in review update query
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
        { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: The user-controlled `req.body.id` is passed directly as the MongoDB query filter for `_id` without type validation or sanitization. An attacker can supply query operators such as `{"$ne": null}`, `{"$in": ["id1","id2"]}`, or `{"$gt": ""}`. Because the update is executed with `{ multi: true }`, a single request can modify many review documents, allowing mass defacement or tampering of review messages.

### MEDIUM Missing authorization / IDOR on review update
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-639
- **Evidence**:
```
      const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
      db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: The handler retrieves the current user but never verifies that the caller is authorized to update the review identified by `req.body.id`. Any client that can reach the endpoint can update arbitrary reviews by supplying their IDs, leading to forged or altered reviews.

## routes/updateUserProfile.ts



### MEDIUM Missing CSRF protection on profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The handler authenticates using the `token` cookie and performs a state-changing profile update without validating an anti-CSRF token. The `challengeUtils.solveIf` call only awards a challenge and does not reject cross-site requests. An attacker can host a page that submits a form or fetch request to this endpoint; a logged-in victim's browser will include the session cookie, allowing the attacker to change the victim's username or otherwise compromise account integrity.

### LOW Session cookie set without HttpOnly/Secure/SameSite
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', updatedToken)
```
- **Explanation**: The session token cookie is set without `httpOnly`, `secure`, or `sameSite` flags. This makes the session token readable by JavaScript, enabling session theft if an XSS vulnerability exists. Missing `Secure` allows the cookie to be transmitted over unencrypted HTTP if the application is served that way, and missing `SameSite` increases cross-site request risk.

## routes/userProfile.ts



## server.ts


