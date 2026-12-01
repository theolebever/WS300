
## .github/workflows/ci.yml



### [HIGH] Remote code execution via unverified curl piped to shell
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The workflow downloads and executes a remote script without checksum or signature verification. An attacker who can MITM the connection, compromise the Heroku CLI asset host, or poison DNS/CDN can inject arbitrary code into the CI runner. Because the job runs with the default GITHUB_TOKEN and precedes deployment steps that use secrets, this can lead to secret theft, repository compromise, or malicious deployment.

### [MEDIUM] Unpinned GitHub Action allows supply chain compromise
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
          uses: coverallsapp/github-action@v2
```
- **Explanation**: The action is referenced by a mutable tag instead of an immutable commit SHA. If the action repository or tag is compromised or force-pushed, malicious code can execute in the coverage-report job with access to GITHUB_TOKEN and potentially repository contents. Pin the action to a verified SHA with a comment.

## Dockerfile



## ctf.key



### [HIGH] Hardcoded secret in key file
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a plaintext credential or key. If this repository or file is exposed, an attacker can use the value to authenticate, access protected resources, or impersonate the intended service/user. Secrets should not be stored in source-controlled files; they should be injected from a secure secret store or environment and rotated if exposed.

## data/static/securityQuestions.yml



### [MEDIUM] Weak password recovery security question
- **File**: `data/static/securityQuestions.yml:3`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Your eldest siblings middle name?' # vuln-code-snippet vuln-line resetPasswordJimChallenge
```
- **Explanation**: This security question is low-entropy and likely guessable or discoverable through social engineering, family connections, or public information. If used for password reset or account recovery, an attacker can bypass the recovery control and take over the account.

### [MEDIUM] Weak password recovery security question
- **File**: `data/static/securityQuestions.yml:15`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
```
- **Explanation**: Favorite pet names are commonly disclosed in social media, photos, biographies, or casual conversation. An attacker can enumerate or guess the answer to reset the password and gain unauthorized access.

### [MEDIUM] Weak password recovery security question
- **File**: `data/static/securityQuestions.yml:19`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Your ZIP/postal code when you were a teenager?' # vuln-code-snippet vuln-line resetPasswordBjoernChallenge
```
- **Explanation**: ZIP/postal codes have low entropy and may be inferable from public records, old addresses, social media, or targeted social engineering. This makes the password recovery mechanism easy to bypass.

### [MEDIUM] Weak password recovery security question
- **File**: `data/static/securityQuestions.yml:21`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Company you first work for as an adult?' # vuln-code-snippet vuln-line resetPasswordBenderChallenge
```
- **Explanation**: Employment history, especially early career employers, is often publicly available through professional profiles, resumes, LinkedIn, or news articles. An attacker can use this information to answer the recovery question and compromise the account.

### [MEDIUM] Weak password recovery security question
- **File**: `data/static/securityQuestions.yml:25`
- **CWE**: CWE-640
- **Evidence**:
```
  question: 'Your favorite movie?' # vuln-code-snippet vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: Favorite movies are frequently shared on social media, in reviews, or in casual conversation and are easy to guess or enumerate. This weakens password recovery and can allow account takeover.

## frontend/src/app/about/about.component.ts



### [HIGH] Stored Cross-Site Scripting via unsanitized user feedback
- **File**: `frontend/src/app/about/about.component.ts:120`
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
- **Explanation**: The component embeds user-controlled feedback comments directly into an HTML string and then calls `bypassSecurityTrustHtml`, which disables Angular’s built-in HTML sanitization. An attacker can submit a malicious feedback comment such as `<img src=x onerror="alert(document.cookie)">`. When other users view the About page, the malicious markup is rendered as trusted HTML, allowing script execution in the victim’s browser. This can lead to session hijacking, credential theft, defacement, or further client-side attacks.

## frontend/src/app/administration/administration.component.ts



### [HIGH] Stored XSS via feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: The component marks user-supplied feedback comments as trusted HTML before rendering them in the administration view. An attacker can submit a feedback comment containing malicious markup or script (e.g., event handlers or injected HTML) and, when an administrator views the feedback table, the payload executes in the administrator’s browser. This enables session theft, privilege escalation, or arbitrary actions within the admin interface.

### [HIGH] Stored XSS via user email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The user email value is inserted directly into an HTML string and then explicitly bypasses Angular’s sanitizer. If an attacker can control or influence a user’s email field, they can inject HTML or script that executes when an administrator views the user list. This results in stored XSS in the administrative context, allowing compromise of the administrator’s session or data.

## frontend/src/app/app.guard.ts



### HIGH Broken access control via client-side unverified JWT authorization
- **File**: `frontend/src/app/app.guard.ts:52`
- **CWE**: CWE-285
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
- **Explanation**: `tokenDecode()` uses `jwtDecode(token)` only to decode the JWT payload; it does not verify the token signature, expiration, issuer, or audience. The decoded `payload.data.role` is then used as the authorization decision for admin (and similarly accounting) routes. An attacker who can set the browser `localStorage` token (e.g., via XSS, local access, or an authenticated user modifying their own token) can supply a self-crafted JWT with `data.role: "admin"` and bypass the client-side guard. `LoginGuard` additionally allows any non-empty token, so expired or malformed tokens are not rejected. This can expose protected UI or enable privilege escalation if any protected functionality is not independently enforced by the server.

## frontend/src/app/app.routing.ts



## frontend/src/app/search-result/search-result.component.ts



### [HIGH] Stored Cross-Site Scripting (XSS)
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
        tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions retrieved from the API are marked as trusted HTML without sanitization. If an attacker can inject malicious HTML or JavaScript into a product description, it will be rendered and executed in the browser of any user viewing the search results, enabling stored XSS, session theft, or account takeover.

### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
        this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The URL query parameter `q` is taken directly from the route and marked as trusted HTML. An attacker can craft a malicious URL such as `?q=<script>...` or use event-handler payloads. When a victim opens the link, Angular will not sanitize the value, resulting in reflected XSS and potential execution of arbitrary JavaScript in the victim’s session.

## lib/insecurity.ts



## lib/utils.ts



## lib/xml.ts



### [CRITICAL] XML External Entity (XXE) injection
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: `parseXmlString` parses XML with entity substitution and DTD loading enabled, while `loadLibxml2` registers filesystem input providers for the libxml2 WASM sandbox (line 22). This allows an attacker who can control the XML input to embed external entities such as `file:///etc/passwd` or remote URLs, leading to local file disclosure, SSRF, or denial of service via entity expansion. The `vm` timeout only limits execution time and does not prevent external entity resolution.

## models/basket.ts



_No vulnerabilities found._

## models/captcha.ts



_No vulnerabilities found._

## models/imageCaptcha.ts



_No vulnerabilities found._

## models/user.ts



### HIGH Insecure password hashing
- **File**: `models/user.ts:73`
- **CWE**: CWE-327
- **Evidence**:
```
            this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
```
- **Explanation**: The password setter stores the result of `security.hash`, which in this application’s vulnerable configuration uses an unsalted MD5 hash. If the database is compromised, an attacker can crack or rainbow-table the hashes offline and recover plaintext passwords, enabling account takeover.

### HIGH Stored XSS via unsanitized email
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
- **Explanation**: When the persisted-XSS challenge is enabled, the email value is stored without sanitization. An attacker can set a malicious email containing HTML/JavaScript; when the value is rendered in a user profile or admin interface, the script executes in the victim’s browser, allowing session hijacking, defacement, or further client-side attacks.

## package.json



## routes/2fa.ts



## routes/appConfiguration.ts



_No vulnerabilities found._

## routes/basket.ts



### [HIGH] Broken access control (IDOR) in basket retrieval
- **File**: `routes/basket.ts:18`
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
- **Explanation**: The handler fetches and returns a basket using a client-supplied `id` without enforcing that the requesting user owns that basket. The `user.bid` comparison is only used to record a challenge and does not prevent access. An authenticated user can supply another user's basket ID and retrieve its contents, and if the route is not separately protected, an unauthenticated client may do the same. This allows disclosure of other users' shopping baskets.

## routes/captcha.ts



### [HIGH] CAPTCHA answer disclosed to client
- **File**: `routes/captcha.ts:31`
- **CWE**: CWE-200
- **Evidence**:
```
res.json(captcha)
```
- **Explanation**: The `captcha` object contains the correct `answer`, and it is returned to the client. An attacker can read the answer from the CAPTCHA response and bypass the CAPTCHA control, allowing automated abuse of any endpoint protected by `verifyCaptcha`.

### [MEDIUM] CAPTCHA is not invalidated after use and can be brute-forced
- **File**: `routes/captcha.ts:37`
- **CWE**: CWE-613
- **Evidence**:
```
const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
if ((captcha != null) && req.body.captcha === captcha.answer) {
  next()
}
```
- **Explanation**: A valid CAPTCHA is never deleted, marked used, or expired, and incorrect attempts do not invalidate it. Because the generated answers have a small enumerable range, an attacker can repeatedly submit guesses for the same `captchaId` until the correct answer is accepted, or replay a previously obtained valid CAPTCHA.

### [LOW] Use of eval to compute CAPTCHA answer
- **File**: `routes/captcha.ts:22`
- **CWE**: CWE-95
- **Evidence**:
```
const answer = eval(expression).toString() // eslint-disable-line no-eval
```
- **Explanation**: The code evaluates a dynamically constructed string as JavaScript. Although the expression is currently built from internally generated numbers and operators, `eval` is an unsafe code-injection sink; if the expression or global object state is ever influenced by an attacker, it can lead to arbitrary JavaScript execution on the server.

## routes/changePassword.ts



### [HIGH] Missing current password verification for password change
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current password is only validated when `currentPassword` is truthy. An attacker with a valid session token (stolen session, XSS, or other session compromise) can omit `current` and set `new`/`repeat` to an arbitrary password, changing the account password without knowing the existing password. This enables account lockout or persistent access after the original session expires.

### [MEDIUM] Sensitive password data transmitted in URL query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
```
- **Explanation**: Passwords are supplied via query parameters, so they can appear in URLs. URLs are commonly logged by web servers, proxies, CDNs, browsers, and analytics tools, and may be sent in Referer headers. An attacker with access to logs or network traffic can recover current and new passwords, leading to credential disclosure and account takeover.

## routes/chat.ts



## routes/coupon.ts



### HIGH Insecure Direct Object Reference in basket coupon update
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
- **Explanation**: The handler fetches and updates a basket solely based on the client-supplied `id` without verifying that the requesting user owns that basket. An attacker can enumerate or guess basket IDs and apply or remove coupons on other users' baskets, leading to unauthorized modification of user-specific data and potential financial impact at checkout.

## routes/createProductReviews.ts



### MEDIUM Broken Access Control
- **File**: `routes/createProductReviews.ts:26`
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
- **Explanation**: The endpoint accepts `req.body.author` from the client and stores it without verifying that it matches the authenticated user’s identity. An attacker can submit a review with an arbitrary author value, impersonating another user or a trusted entity. This enables social engineering, phishing, defacement, or reputational harm through forged product reviews.

## routes/currentUser.ts



### [HIGH] Reflected XSS via unvalidated JSONP callback
- **File**: `routes/currentUser.ts:58`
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
- **Explanation**: `res.jsonp()` uses the attacker-controlled `callback` query parameter without validation and emits it as JavaScript. An attacker can craft a URL such as `/me?callback=alert(document.domain)//` and get a victim to load it; the response is served as `application/javascript` and executes in the application origin, allowing session theft, data exfiltration, or authenticated actions.

### [MEDIUM] Sensitive user field disclosure via arbitrary fields parameter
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
          } else {
```
- **Explanation**: The handler accepts an arbitrary comma-separated `fields` list and copies any non-undefined property from `user.data` into the response. Without an allowlist, an authenticated user can request sensitive properties (e.g., `password`/`passwordHash` or other internal fields) and obtain them via `/me?fields=...`. The adjacent challenge check for `response?.user?.password` confirms that password-related fields are part of the exposed response surface.

## routes/dataErasure.ts



## routes/fileServer.ts



## routes/fileUpload.ts



## routes/imageCaptcha.ts



### [HIGH] CAPTCHA verification bypass due to fail-open authorization
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-285
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
}
```
- **Explanation**: The verification middleware treats the absence of a recent CAPTCHA as success. An attacker can invoke the protected endpoint without first requesting a CAPTCHA, or after the 5-minute window has expired, and bypass the CAPTCHA check entirely. This allows unauthorized access to any functionality relying on this middleware for authorization.

### [MEDIUM] CAPTCHA answer disclosed in API response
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
- **Explanation**: The CAPTCHA answer is returned to the client in the JSON response. Any authenticated user or automated client can retrieve the correct answer and submit it, defeating the purpose of the CAPTCHA and enabling bypass of any protection that relies on it.

## routes/login.ts



### [CRITICAL] SQL injection in login query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: The `email` parameter is concatenated directly into a raw SQL statement. An attacker can submit a crafted value such as `' OR 1=1 --` to alter the query logic, causing the database to return a user record without validating the password. The application then treats the returned user as authenticated and issues a token, enabling account takeover (including privileged accounts) and unauthorized access to protected data and functionality.

## routes/metrics.ts



### [MEDIUM] Unauthenticated exposure of Prometheus metrics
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
- **Explanation**: The handler serves the full Prometheus registry without authentication or authorization. An attacker can request the endpoint and obtain internal information such as application version, registered user counts, total wallet balance, order counts, challenge progress, and process metrics, aiding reconnaissance or exposing confidential business data.

### [MEDIUM] Unbounded Prometheus label cardinality from attacker-controlled MIME type
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
```
- **Explanation**: `file.mimetype` is taken from the uploaded file part and is attacker-controllable. Each unique MIME type creates a new Prometheus label series. An attacker can repeatedly upload files with unique or very long `Content-Type` values to grow the metric registry without bound, causing memory exhaustion or degraded performance (DoS).

## routes/profileImageUrlUpload.ts



### HIGH Server-Side Request Forgery (SSRF)
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```
      if (req.body.imageUrl !== undefined) {
        const url = req.body.imageUrl
        if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
        const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
        if (loggedInUser) {
          try {
            const response = await fetch(url)
```
- **Explanation**: An authenticated attacker can supply an arbitrary `imageUrl` value that is passed directly to `fetch()` without validation. This allows the server to make requests to internal or otherwise restricted network resources, such as cloud metadata endpoints, internal APIs, or local services. The fetched response is also written to disk and stored as the user's profile image, which can enable data exfiltration or interaction with internal systems. No allowlist, scheme restriction, or private/loopback address blocking is applied.

## routes/redirect.ts



### MEDIUM Open redirect via user-controlled `to` query parameter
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
- **Explanation**: The endpoint redirects the user to the untrusted `query.to` value whenever `security.isRedirectAllowed` accepts it. The visible allowlist logic in this file uses `startsWith` on URL strings, which is bypassable (e.g., `https://owasp.org.evil.com` or `https://owasp.org@evil.com` when the allowlist contains `https://owasp.org`). An attacker can craft a link that appears to go to a trusted domain but actually redirects to an arbitrary external site, enabling phishing, credential theft, or OAuth/CSRF token leakage.

## routes/resetPassword.ts



## routes/search.ts



### CRITICAL SQL Injection in Product Search
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
```
- **Explanation**: The `criteria` value is taken directly from the `q` query parameter and concatenated into a raw SQL query without parameterization or escaping. An attacker can supply a crafted `q` value containing SQL syntax, such as a UNION-based injection, to execute arbitrary SQL against the SQLite database. This can allow disclosure of sensitive data such as user credentials, database schema, and other application data, and may enable further attacks such as authentication bypass or data manipulation.

## routes/showProductReviews.ts



### HIGH NoSQL injection in MongoDB $where query
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943
- **Evidence**:
```
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When `noSqlCommandChallenge` is enabled, `id` is a raw, truncated value from `req.params.id` and is concatenated directly into a MongoDB `$where` expression. An attacker can supply malicious JavaScript such as `1, sleep(2000)` or `1 || true` (within the 40-character limit) to cause a blocking DoS via the defined `global.sleep`, bypass the product filter and read all reviews, or—depending on the database sandbox—execute arbitrary code. This leads to availability loss, data exposure, and potential code execution.

## routes/trackOrder.ts



### HIGH NoSQL injection via MongoDB $where
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: `id` is derived from `req.params.id`. When `reflectedXssChallenge` is enabled, line 15 only truncates it and does not sanitize special characters. An attacker can supply a value containing a single quote to break out of the embedded string and inject arbitrary JavaScript into the MongoDB `$where` expression, e.g. `' || 1===1 || '`, causing the query to return all orders or disclose/manipulate data. This is a NoSQL/code injection flaw.

## routes/updateProductReviews.ts



### HIGH NoSQL injection in review update filter
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
      db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
        { $set: { message: req.body.message } },
        { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
```
- **Explanation**: `req.body.id` is passed directly into a MongoDB update filter without validation or type enforcement. An attacker can supply NoSQL operator objects such as `{"_id": {"$ne": null}}` or `{"_id": {"$gt": ""}}` to match multiple review documents. Because the update uses `{ multi: true }`, this can cause mass modification of review messages, leading to data integrity loss.

### HIGH Broken access control / missing ownership check on review update
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-639
- **Evidence**:
```
      const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
      db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
        { $set: { message: req.body.message } },
        { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
```
- **Explanation**: The handler retrieves the current user but does not use it to restrict the update to reviews owned by that user. The update is performed solely based on the client-supplied `id`, allowing an attacker to modify arbitrary review messages, including reviews authored by other users, if the endpoint is reachable. This is an authorization bypass / IDOR-style broken access control issue.

## routes/updateUserProfile.ts



### [MEDIUM] Cross-Site Request Forgery
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint authenticates the caller using the session cookie and updates the user's username from `req.body.username` without validating an anti-CSRF token or enforcing an origin check. An attacker can host a malicious page that automatically submits a form or request to this endpoint while the victim is logged in, causing the victim's browser to send the session cookie and change the username. This allows unauthorized modification of account profile data and can be used for phishing or account-related abuse.

## routes/userProfile.ts



## server.ts



### [HIGH] Rate Limiting Bypass via Spoofed X-Forwarded-For Header
- **File**: `server.ts:376`
- **CWE**: CWE-290
- **Evidence**:
```
keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip }
```
- **Explanation**: An attacker can bypass the rate limit on `/rest/user/reset-password` by sending a unique `X-Forwarded-For` header value with each request. This enables unlimited password reset attempts, facilitating brute-force attacks on reset tokens or denial-of-service via excessive email sending.

### [HIGH] Directory Listing and Sensitive File Disclosure on /ftp
- **File**: `server.ts:292`
- **CWE**: CWE-548
- **Evidence**:
```
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
```
- **Explanation**: The `/ftp` endpoint exposes directory listing without authentication. Attackers can enumerate and download files (e.g., backups, configs, or sensitive data) from the `ftp` directory, leading to information disclosure and potential further exploitation.

### [HIGH] Directory Listing and Sensitive Log Disclosure on /support/logs
- **File**: `server.ts:304`
- **CWE**: CWE-532
- **Evidence**:
```
app.use('/support/logs', serveIndexMiddleware, serveIndex('logs', { icons: true, view: 'details' }))
```
- **Explanation**: The `/support/logs` endpoint exposes directory listing and allows unauthenticated access to log files. Logs may contain sensitive data (e.g., user PII, tokens, or internal system details), enabling attackers to harvest information for lateral movement or account compromise.

### [MEDIUM] Hardcoded Secret for Cookie Parser
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: The secret key for cookie signing is hardcoded in source code. If the code is exposed (e.g., via repository leak), attackers can forge signed cookies, potentially leading to session hijacking or privilege escalation if cookies protect sensitive functionality.
