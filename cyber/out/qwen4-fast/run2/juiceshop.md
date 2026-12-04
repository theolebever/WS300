
## .github/workflows/ci.yml

### [MEDIUM] Unpinned Third-Party Action Reference

- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
      uses: coverallsapp/github-action@v2
```
- **Explanation**: Unlike every other third-party action in this workflow (which are pinned to immutable commit SHAs), `coverallsapp/github-action` is referenced by a mutable tag (`v2`). A compromised or updated `v2` tag could inject malicious code into the CI pipeline, gaining access to `secrets.GITHUB_TOKEN` and the repository context. All other actions in this file are correctly pinned to full commit hashes.

---

### [MEDIUM] Piping Remote Script Directly to Shell

- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494 (Download of Code Without Integrity Check)
- **Evidence**:
```
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The Heroku CLI installer is downloaded and executed in a single step without any integrity verification (checksum, signature, or pinned version). If the remote server is compromised or a MITM attack occurs, arbitrary code executes in the CI environment with access to `secrets.HEROKU_API_KEY` and other credentials used in subsequent steps.

---

### [MEDIUM] Secret Exposure via GITHUB_TOKEN to Third-Party Cypress Action

- **File**: `.github/workflows/ci.yml:260`
- **CWE**: CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```
          env:
            SOLUTIONS_WEBHOOK: ${{ secrets.E2E_SOLUTIONS_WEBHOOK }}
            ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
            CYPRESS_RECORD_KEY: ${{ secrets.CYPRESS_RECORD_KEY }}
            GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: The `GITHUB_TOKEN` is passed as an environment variable to the third-party `cypress-io/github-action`. This action (and any npm packages it or the test suite invokes) can read this token from the environment. If the token has write permissions (the default for `GITHUB_TOKEN` depends on repo settings), a compromised dependency or malicious action version could use it to modify repository contents, exfiltrate code, or pivot to other resources. The token should be scoped to minimum required permissions or omitted if not strictly needed by the Cypress action.

## Dockerfile

### [MEDIUM] Sensitive files copied into build stage before cleanup

- **File**: `Dockerfile:2`
- **CWE**: CWE-200
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: The entire build context (including `.git/`, `.env`, private keys, CI/CD configs, or other sensitive files) is copied into the `installer` stage. Although the final image is built from a clean stage, any intermediate image layers (eif the build uses `--target installer` or cache inspection) will contain these files. An attacker with access to the build cache or intermediate registry layers could extract secrets. A `.dockerignore` file is not referenced or guaranteed here.

---

### [MEDIUM] Unpinned base image tags allow supply-chain substitution

- **File**: `Dockerfile:1` and `Dockerfile:23`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM node:24 AS installer
...
FROM gcr.io/distroless/nodejs24-debian13
```
- **Explanation**: Both base images are referenced by mutable tags rather than immutable digests (`@sha256:...`). A compromised or malicious upstream registry could substitute a different image under the same tag, injecting backdoors into the build environment or the final runtime. This weakens build reproducibility and enables supply-chain attacks.

---

### [LOW] Overly permissive group-write permissions on application directories

- **File**: `Dockerfile:14`
- **CWE**: CWE-732
- **Evidence**:
```
RUN chmod -R g=u ftp/ frontend/dist/ logs/ data/ i18n/
```
- **Explanation**: This grants group write access to application code directories (`frontend/dist/`, `ftp/`). If any process or user gains membership in group 0 (root group, common in OpenShift), they can modify application source files at runtime, enabling code tampering or persistence. Application code directories should be read-only; only `logs/` and `data/` typically require write access.

## ctf.key

_No vulnerabilities found._

## data/static/securityQuestions.yml

### [MEDIUM] Insecure Security Questions for Password Reset

- **File**: `data/static/securityQuestions.yml:3-25`
- **CWE**: CWE-1261 (Improper Handling of Plain Text Sensitive Information in Security Questions)
- **Evidence**:
```
question: 'Your eldest siblings middle name?'
question: "Mother's maiden name?"
question: 'Name of your favorite pet?'
question: 'Your ZIP/postal code when you were a teenager?'
question: 'Company you first work for as an adult?'
question: 'Your favorite movie?'
```
- **Explanation**: The security questions offered for password reset are predominantly low-entropy and easily discoverable through social engineering, OSINT (open-source intelligence), or social media reconnaissance. Questions like "Mother's maiden name," "favorite pet," "favorite movie," and "ZIP code when you were a teenager" are commonly known to acquaintances, publicly available, or guessable. An attacker who gains partial knowledge of a victim's personal life (e.g., from Facebook, LinkedIn, or public records) can answer these questions and take over the account. These questions provide weak authentication for a password reset flow, effectively reducing account security to the level of publicly available personal information.

## frontend/src/app/about/about.component.ts

### [HIGH] DOM XSS via `bypassSecurityTrustHtml` on user-supplied feedback comments

- **File**: `frontend/src/app/about/about.component.ts:117`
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
- **Explanation**: User-submitted feedback comments (`feedbacks[i].comment`) are interpolated directly into an HTML string without any sanitization, and then the entire string is explicitly marked as trusted via `DomSanitizer.bypassSecurityTrustHtml()`. An attacker can submit a feedback comment containing a malicious payload such as `<img src=x onerror="/* malicious JS */">` or `<script>` tags. When the about page renders the gallery, the payload executes in the context of every visitor's browser, enabling session hijacking, credential theft, or defacement. The `bypassSecurityTrustHtml` call actively defeats Angular's built-in XSS protection, making this a deliberate and exploitable DOM XSS vulnerability.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored Cross-Site Scripting (XSS) via Feedback Comment

- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```typescript
    findAllFeedbacks () {
      this.feedbackService.find().subscribe({
        next: (feedbacks) => {
          this.feedbackDataSource = feedbacks
          for (const feedback of this.feedbackDataSource) {
            feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
          }
```
- **Explanation**: The application retrieves feedback comments from the backend and explicitly bypasses Angular's built-in XSS protection using `bypassSecurityTrustHtml`. Because feedback comments are typically user-supplied, an attacker can submit a malicious payload (e.g., `<script>...</script>` or an event handler like `<img src=x onerror=...>`) in a feedback comment. When an administrator views the administration panel, the payload is rendered as active HTML/JavaScript, leading to a Stored XSS vulnerability. This could allow the attacker to steal administrator session cookies, perform actions on behalf of the admin, or redirect them to malicious sites.

### [MEDIUM] Stored Cross-Site Scripting (XSS) via User Email

- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```typescript
    findAllUsers () {
      this.userService.find().subscribe({
        next: (users) => {
          this.userDataSource = users
          this.userDataSourceHidden = users
          for (const user of this.userDataSource) {
            user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
          }
```
- **Explanation**: The user's email address is interpolated directly into an HTML string and marked as trusted using `bypassSecurityTrustHtml`. If an attacker can register an account or update their profile with a malicious email address containing HTML/JavaScript (e.g., `test<img src=x onerror=alert(1)>@example.com`), the payload will be executed in the browser of any administrator viewing the user list. This results in a Stored XSS vulnerability.

## frontend/src/app/app.guard.ts

### [HIGH] Client-Side Authorization Bypass via Unverified JWT Role Check

- **File**: `frontend/src/app/app.guard.ts:52-60`
- **CWE**: CWE-863
- **Evidence**:
```typescript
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
- **Explanation**: The `AdminGuard` (and `AccountingGuard`) decodes the JWT token using `jwtDecode` but **never verifies the token's cryptographic signature**. An attacker can forge a JWT with an arbitrary payload (e.g., `{ "data": { "role": "admin" } }`) and store it in `localStorage`. Since the guard only checks the decoded claims without validating the signature, the forged token grants access to admin-only routes. While this is a client-side guard, it creates a false sense of access control and, if the backend relies on the same unverified token for authorization decisions, leads to full privilege escalation.

---

### [MEDIUM] Login Guard Does Not Validate Token Integrity or Expiration

- **File**: `frontend/src/app/app.guard.ts:17-24`
- **CWE**: CWE-287
- **Evidence**:
```typescript
canActivate () {
  if (localStorage.getItem('token')) {
    return true
  } else {
    this.forbidRoute('UNAUTHORIZED_ACCESS_ERROR')
    return false
  }
}
```
- **Explanation**: The `LoginGuard` only checks for the **existence** of a token string in `localStorage` without decoding it, verifying its signature, or checking its expiration (`exp` claim). An attacker can set any arbitrary string (e.g., `"fake"`) as the token value in `localStorage` and will be granted access to all login-protected routes. This bypasses the authentication gate entirely on the client side.

---

### [LOW] JWT Stored in localStorage Susceptible to XSS Exfiltration

- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-1004
- **Evidence**:
```typescript
if (localStorage.getItem('token')) {
```
- **Explanation**: The JWT authentication token is stored in `localStorage`, which is accessible to any JavaScript running on the page. If an XSS vulnerability exists anywhere in the Angular application (or a third-party dependency is compromised), an attacker can steal the token via `localStorage.getItem('token')` and use it to impersonate the victim. The recommended storage mechanism for tokens that are accessible to JavaScript is a short-lived, `HttpOnly` cookie or an in-memory token with refresh token rotation.

## frontend/src/app/app.routing.ts

### [MEDIUM] Sensitive OAuth Token Exposed in Route Data from URL Fragment

- **File**: `frontend/src/app/app.routing.ts:263`
- **CWE**: CWE-598
- **Evidence**:
```typescript
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
```
- **Explanation**: The OAuth access token (and potentially refresh token) is extracted from the URL fragment (`#access_token=...`) and stored directly in the Angular route's `data` property. This sensitive token can be leaked through browser history, referrer headers, Angular DevTools, or any code that inspects the router state. An attacker with access to browser history or any XSS vector could harvest the token.

---

### [MEDIUM] Sensitive Routes Accessible Without Authentication Guard

- **File**: `frontend/src/app/app.routing.ts:214`
- **CWE**: CWE-862
- **Evidence**:
```typescript
        {
          path: 'change-password',
          component: ChangePasswordComponent
        },
        {
          path: 'two-factor-authentication',
          component: TwoFactorAuthComponent
        },
        ...
        {
          path: 'data-export',
          component: DataExportComponent
        },
        {
          path: 'last-login-ip',
          component: LastLoginIpComponent
        }
```
- **Explanation**: Routes for `change-password`, `two-factor-authentication`, `data-export`, and `last-login-ip` are child routes of `privacy-security` but lack any `canActivate` guard. An unauthenticated user can navigate directly to these pages. While the backend may enforce authorization, the frontend exposes the UI and may allow interaction attempts or information leakage before the API call fails.

---

### [MEDIUM] Sensitive Routes Accessible Without Authentication Guard

- **File**: `frontend/src/app/app.routing.ts:151`
- **CWE**: CWE-862
- **Evidence**:
```typescript
    {
      path: 'order-history',
      component: OrderHistoryComponent
    },
```
- **Explanation**: The `order-history` route has no `canActivate` guard, allowing any unauthenticated user to navigate to the order history page. This exposes the UI for viewing a user's past orders without requiring login at the routing level.

---

### [LOW] Obfuscated Route Matcher Conceals Hidden Functionality

- **File**: `frontend/src/app/app.routing.ts:306`
- **CWE**: CWE-425
- **Evidence**:
```typescript
  if (path.match((token1(25, 184, 174, 179, 182, 186) + (36669).toString(36).toLowerCase() + token2(13, 144, 87, 152, 139, 144, 83, 138) + (10).toString(36).toLowerCase()))) {
```
- **Explanation**: The `tokenMatcher` function uses obfuscated character-code arithmetic to construct a regex pattern that matches a hidden route (the "token sale" page). This conceals the existence of a sensitive functionality from casual inspection. While this is intentional for the CTF challenge, in a production context it represents security through obscurity — the hidden route is discoverable by anyone who deobfuscates the code, and the route itself has no access control.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via Bypassed Security Trust on Search Query

- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```typescript
  filterTable () {
    let queryParam: string = this.route.snapshot.queryParams.q
    if (queryParam) {
      queryParam = queryParam.trim()
      // ...
      this.dataSource.filter = queryParam.toLowerCase()
      this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `filterTable` method retrieves the search query `q` directly from the URL query parameters (`this.route.snapshot.queryParams.q`). It then explicitly bypasses Angular's built-in XSS protection by passing this user-controlled input to `this.sanitizer.bypassSecurityTrustHtml()`. The resulting `SafeHtml` object is assigned to `this.searchValue`, which is typically bound to the template using `innerHTML`. An attacker can craft a malicious URL (e.g., `?q=<img src=x onerror=alert(1)>`) and trick a victim into clicking it, causing arbitrary JavaScript to execute in the victim's browser context.

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via Bypassed Security Trust on Product Description

- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```typescript
  trustProductDescription (tableData: any[]) { // vuln-code-snippet neutral-line restfulXssChallenge
    for (let i =  0; i < tableData.length; i++) { // vuln-code-snippet neutral-line restfulXssChallenge
      tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
    } // vuln-code-snippet neutral-line restfulXssChallenge
  } // vuln-code-snippet neutral-line restfulXssChallenge
```
- **Explanation**: The `trustProductDescription` method iterates over product data and marks the `description` field as trusted HTML using `this.sanitizer.bypassSecurityTrustHtml()`. If the product descriptions originate from a source that allows untrusted input (e.g., user-generated content, or if the backend is compromised/vulnerable to stored XSS), this allows malicious scripts embedded in the description to execute in the browser. This is a Stored XSS vulnerability if the data is persistent.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA Private Key

- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The RSA private key used to sign JWTs is hardcoded directly in the source code. Anyone with access to the repository (or anyone who can read the source) can extract this key and forge arbitrary JWT tokens for any user, including administrators, completely bypassing authentication.

---

### [CRITICAL] Hardcoded HMAC Secret Key

- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The HMAC signing secret is hardcoded in the source. An attacker who knows this key can forge valid HMAC signatures for any data, bypassing integrity checks that rely on this function.

---

### [HIGH] Use of Broken Cryptographic Hash (MD5)

- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is cryptographically broken and vulnerable to collision attacks. If this hash is used for password storage, integrity verification, or any security-sensitive purpose, an attacker can generate collisions or exploit rainbow tables to reverse the hashes.

---

### [HIGH] Open Redirect via Substring Match in URL Allowlist

- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601
- **Evidence**:
```
allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
```
- **Explanation**: The `isRedirectAllowed` function uses `String.includes()` to check if the target URL contains an allowed URL anywhere in the string. An attacker can craft a URL like `https://evil.com/?redirect=https://github.com/juice-shop/juice-shop` or `https://github.com/juice-shop/juice-shop.evil.com` which would pass the check but redirect the user to an attacker-controlled site.

---

### [HIGH] JWT Decoding Without Signature Verification

- **File**: `lib/insecurity.ts:56`
- **CWE**: CWE-347
- **Evidence**:
```
export const decode = (token: string) => { return jws.decode(token)?.payload }
```
- **Explanation**: The `decode` function extracts the JWT payload without verifying the signature. While some callers pair it with `verify()`, the function is exported and can be used independently. Any code path that calls `decode()` without first calling `verify()` will trust attacker-controlled, unsigned token data, enabling privilege escalation by forging tokens with arbitrary claims (e.g., setting `role: 'admin'`).

---

### [MEDIUM] Insecure Cookie Configuration

- **File**: `lib/insecurity.ts:192`
- **CWE**: CWE-614
- **Evidence**:
```
res.cookie('token', token)
```
- **Explanation**: The authentication token cookie is set without security flags (`httpOnly`, `secure`, `sameSite`). Without `httpOnly`, the token is accessible to JavaScript (enabling theft via XSS). Without `secure`, it can be transmitted over unencrypted HTTP. Without `sameSite`, it is vulnerable to CSRF attacks.

---

### [MEDIUM] Weak Incomplete HTML Sanitization

- **File**: `lib/insecurity.ts:59`
- **CWE**: CWE-80
- **Evidence**:
```
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
```
- **Explanation**: The `sanitizeLegacy` function uses a regex to strip what it assumes are HTML tags, but this approach is trivially bypassed. Inputs like `<img src=x onerror=alert(1)>` or malformed tags such as `< <script>alert(1)</script>` can bypass the regex, leading to stored or reflected XSS depending on how the output is rendered.

## lib/utils.ts

### [MEDIUM] Server-Side Request Forgery (SSRF) via Unrestricted URL Fetching

- **File**: `lib/utils.ts:115`
- **CWE**: CWE-918
- **Evidence**:
```typescript
const download = async (url: string, options: DownloadOptions, redirectsLeft = 10): Promise<Buffer> => {
  return await new Promise((resolve, reject) => {
    const client = url.startsWith('https:') ? https : http
    client.get(url, { agent: options.agent }, (res) => {
```
- **Explanation**: The `download` function (exposed via `downloadToFile`) accepts an arbitrary URL and performs an HTTP request without validating the destination host or protocol scheme. If an attacker can influence the `url` parameter passed to `downloadToFile` (e.g., via a configuration update or API parameter), they can force the server to make requests to internal resources (e.g., cloud metadata services like `169.254.169.254`, internal APIs, or local services). While the code restricts the protocol to `http:` or `https:`, it does not block private IP ranges, allowing for SSRF attacks.

### [LOW] Weak Cryptographic Hash (SHA-1) for CTF Flag Generation

- **File**: `lib/utils.ts:83`
- **CWE**: CWE-327
- **Evidence**:
```typescript
export const ctfFlag = (text: string) => {
  return crypto.createHmac('sha1', getCtfKey()).update(text).digest('hex')
}
```
- **Explanation**: The `ctfFlag` function uses `sha1` as the hashing algorithm for HMAC generation. SHA-1 is considered cryptographically weak and deprecated for security-sensitive applications. While this is used for a "Capture The Flag" mechanism (which might be intentionally weak), it violates secure coding standards for cryptographic implementations. An attacker could potentially exploit collision vulnerabilities or brute-force weaknesses associated with SHA-1 if the key is weak or the context allows for it.

## lib/xml.ts

### [CRITICAL] XML External Entity (XXE) Injection

- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```typescript
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: The XML parser is configured with `XML_PARSE_NOENT` (substitute entities) and `XML_PARSE_DTDLOAD` (load external DTDs), which together enable full XXE exploitation. An attacker can supply a crafted XML document containing external entity references (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read arbitrary files from the server's filesystem, perform Server-Side Request Forgery (SSRF) against internal services, or cause denial of service. Although the code comments indicate this is intentional for CTF challenges, the function is exported and available for use, meaning any caller passing user-controlled XML input is vulnerable.

### [HIGH] Server-Side Request Forgery via External Entity Resolution

- **File**: `lib/xml.ts:21-22`
- **CWE**: CWE-918
- **Evidence**:
```typescript
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
```
- **Explanation**: The `xmlRegisterFsInputProviders()` call grants the WASM-based XML parser host-level filesystem access, allowing external entities like `file:///etc/passwd` to be resolved. Combined with the XXE-enabling parse options, an attacker can use `SYSTEM` URIs pointing to internal network resources (e.g., `http://169.254.169.254/latest/meta-data/` in cloud environments) to perform SSRF, exfiltrating cloud instance metadata, internal API responses, or credentials from the host network.

### [MEDIUM] Sandbox Escape via Shared Object References in VM Context

- **File**: `lib/xml.ts:36-38`
- **CWE**: CWE-693
- **Evidence**:
```typescript
const sandbox = { libxml2, data, option }
vm.createContext(sandbox)
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: The `vm.createContext` sandbox shares direct object references (`libxml2`, `data`) with the host realm. Node.js `vm` module is explicitly documented as **not** a security mechanism. If the `data` string or the `libxml2` object's prototype chain can be manipulated (e.g., via a crafted XML payload that triggers getter/setter side effects, or if `libxml2` exposes constructor references), an attacker could escape the sandbox and execute arbitrary code in the host process. The `timeout` option only limits execution time, not the sandbox's isolation guarantees.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [MEDIUM] Persisted Cross-Site Scripting (XSS) via Email Field

- **File**: `models/user.ts:60`
- **CWE**: CWE-79
- **Evidence**:
```typescript
        email: {
          type: DataTypes.STRING,
          unique: true,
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
        },
```
- **Explanation**: When the `persistedXssUserChallenge` is enabled, the application explicitly skips sanitization of the `email` field. This allows an attacker to store arbitrary JavaScript payloads (such as `<iframe src="javascript:alert('xss')">`) in the database. If this data is subsequently rendered in a web page without proper output encoding, it results in a Stored/Persistent XSS vulnerability, allowing the attacker to execute scripts in the context of other users' browsers.

## package.json

### [CRITICAL] Vulnerable `jsonwebtoken` version (0.4.0)

- **File**: `package.json:122`
- **CWE**: CWE-347
- **Evidence**:
```
"jsonwebtoken": "0.4.0",
```
- **Explanation**: Version 0.4.0 of `jsonwebtoken` is extremely outdated and lacks proper signature verification. It is vulnerable to the "alg: none" attack (CVE-2015-9235), where an attacker can strip the signature or set the algorithm to `none` to forge valid tokens, completely bypassing authentication. It also lacks protection against algorithm confusion attacks.

### [CRITICAL] Vulnerable `express-jwt` version (0.1.3)

- **File**: `package.json:109`
- **CWE**: CWE-287
- **Evidence**:
```
"express-jwt": "0.1.3",
```
- **Explanation**: This ancient version of `express-jwt` relies on the vulnerable `jsonwebtoken@0.4.0` and does not properly enforce algorithm restrictions. It allows attackers to bypass authentication middleware by manipulating the JWT header.

### [HIGH] Vulnerable `sanitize-html` version (1.4.2)

- **File**: `package.json:135`
- **CWE**: CWE-79
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: Version 1.4.2 of `sanitize-html` is vulnerable to multiple XSS bypass techniques (e.g., CVE-2021-26686, CVE-2021-3413). An attacker can inject malicious scripts through crafted HTML payloads that bypass the sanitizer's allowlist, leading to stored or reflected cross-site scripting.

### [HIGH] Vulnerable `js-yaml` version (3.x)

- **File**: `package.json:121`
- **CWE**: CWE-502
- **Evidence**:
```
"js-yaml": "^3.14.0",
```
- **Explanation**: The `^3.14.0` range allows installation of versions vulnerable to Prototype Pollution (CVE-2021-23343 for versions <3.14.1, or CVE-2021-37699/37700 for later 3.x). If the application parses untrusted YAML input, an attacker can pollute Object.prototype, potentially leading to denial of service or remote code execution depending on how properties are used downstream.

### [MEDIUM] Vulnerable `helmet` version (4.x)

- **File**: `package.json:118`
- **CWE**: CWE-693
- **Evidence**:
```
"helmet": "^4.6.0",
```
- **Explanation**: Helmet 4.x is outdated and does not include modern security headers such as `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, or updated `Content-Security-Policy` directives. This leaves the application with weaker protection against clickjacking, MIME sniffing, and other browser-based attacks compared to what Helmet 7+/8+ provides.

### [MEDIUM] Vulnerable `html-entities` version (1.x)

- **File**: `package.json:119`
- **CWE**: CWE-79
- **Evidence**:
```
"html-entities": "^1.4.0",
```
- **Explanation**: Version 1.x of `html-entities` has known ReDoS (Regular Expression Denial of Service) vulnerabilities (CVE-2021-27515, CVE-2021-27516). An attacker can supply crafted input with deeply nested or repeated HTML entities to cause excessive backtracking in the regex engine, leading to application hang and denial of service.

## routes/2fa.ts

### [MEDIUM] TOTP Secret Exposed in API Response

- **File**: `routes/2fa.ts:69-77`
- **CWE**: CWE-200
- **Evidence**:
```typescript
        res.json({
          setup: false,
          secret,
          email: user.email,
          setupToken: security.authorize({
            secret,
            type: 'totp_setup_secret'
          })
        })
```
- **Explanation**: The raw TOTP `secret` is returned in the JSON response body alongside the signed `setupToken`. While the `setupToken` is a signed JWT containing the secret, the plaintext `secret` field is redundant and unnecessarily broadens the attack surface. If the response is logged by a proxy, CDN, or browser extension, or if the endpoint is accessed over an insecure channel, the secret is directly exposed. An attacker with the secret can generate valid TOTP tokens and bypass two-factor authentication entirely.

---

### [MEDIUM] TOTP Secret Persisted in Plaintext in Database

- **File**: `routes/2fa.ts:129`
- **CWE**: CWE-312
- **Evidence**:
```typescript
      userModel.totpSecret = secret
      await userModel.save()
```
- **Explanation**: The TOTP shared secret is stored unencrypted in the database. If an attacker gains read access to the database (e.g., via SQL injection, backup exposure, or insider threat), they can extract every user's TOTP secret and generate valid one-time passwords, completely defeating two-factor authentication for all users. TOTP secrets should be encrypted at rest using a dedicated encryption key.

---

### [MEDIUM] Password Hash Comparison is Vulnerable to Timing Attack

- **File**: `routes/2fa.ts:107`
- **CWE**: CWE-208
- **Evidence**:
```typescript
      if (user.password !== security.hash(password)) {
        throw new Error('Password doesnt match stored password')
      }
```
- **Explanation**: The `!==` operator performs a byte-by-byte comparison that short-circuits on the first mismatch. An attacker can measure response times to determine how many leading characters of the hash match, progressively recovering the stored password hash character by character. A constant-time comparison function (e.g., `crypto.timingSafeEqual`) should be used instead. The same issue exists at line 152 in the `disable` function.

## routes/appConfiguration.ts

### [MEDIUM] Sensitive Configuration Data Exposure via API Endpoint

- **File**: `routes/appConfiguration.ts:15`
- **CWE**: CWE-200
- **Evidence**:
```typescript
    const safeConfig = structuredClone(config.util.toObject(config))
    if (safeConfig.application?.chatBot) {
      delete safeConfig.application.chatBot.llmApiUrl
    }
    res.json({ config: safeConfig })
```
- **Explanation**: The endpoint serializes and returns the entire application configuration object to the client. While the code attempts to sanitize the output by removing `llmApiUrl`, it does not filter out other potentially sensitive configuration values that may be present in the `config` object (e.g., database connection strings, API keys, secret salts, or internal service endpoints). An attacker can access this endpoint to harvest internal infrastructure details and secrets, which can facilitate further attacks such as database compromise or lateral movement.

## routes/basket.ts

### [HIGH] Insecure Direct Object Reference (IDOR) – Broken Access Control on Basket Retrieval

- **File**: `routes/basket.ts:18-32`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```typescript
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
/* jshint eqeqeq:false */
challengeUtils.solveIf(challenges.basketAccessChallenge, () => {
  const user = security.authenticatedUsers.from(req)
  const isValidId = id && id !== 'undefined' && id !== 'null' && id !== 'NaN'
  return user && isValidId && user.bid && user?.bid != parseInt(id, 10) // eslint-disable-line eqeqeq
})
// ...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The `retrieveBasket` handler takes a basket `id` directly from the URL path parameter and queries the database for it **without verifying that the authenticated user is the owner of that basket**. The `challengeUtils.solveIf` block on line 21–25 is a CTF-style challenge tracker that *detects* when a user accesses another user's basket, but it does **not** block the request. The basket data is returned unconditionally on line 32.

An attacker can simply change the `id` in the URL (e.g., `/rest/basket/1`, `/rest/basket/2`, …) to enumerate and read any other user's basket contents, including product names, quantities, and associated metadata. This is a classic IDOR: the access control decision is entirely absent, and the only "check" present is a gamification side-effect that has no enforcement power.

## routes/captcha.ts

### [CRITICAL] CAPTCHA Answer Leaked in API Response

- **File**: `routes/captcha.ts:31`
- **CWE**: CWE-804 (Missing CAPTCHA Security Measures) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```typescript
const captcha = {
  captchaId,
  captcha: expression,
  answer
}
const captchaInstance = CaptchaModel.build(captcha)
await captchaInstance.save()
res.json(captcha)
```
- **Explanation**: The server computes the correct `answer` for the CAPTCHA challenge and includes it in the JSON response sent to the client. An attacker can simply read the `answer` field from the response and submit it back during verification, completely bypassing the CAPTCHA protection. This renders the CAPTCHA useless against automated bots and scripts.

---

### [MEDIUM] Use of `eval()` for Expression Evaluation

- **File**: `routes/captcha.ts:22`
- **CWE**: CWE-95 (Eval Injection) / CWE-676 (Use of Potentially Dangerous Function)
- **Evidence**:
```typescript
const answer = eval(expression).toString() // eslint-disable-line no-eval
```
- **Explanation**: The code uses `eval()` to evaluate a mathematical expression. While the operands are currently generated from `Math.random()` and the operator set is restricted to `['*', '+', '-']`, the use of `eval()` is inherently dangerous. If any future change allows user-controlled input to influence the `expression` string (e.g., through a different code path or refactoring), it would lead to arbitrary code execution on the server. Even in the current state, it violates secure coding practices and static analysis tooling flags it as a risk. A safe arithmetic evaluator should be used instead.

## routes/changePassword.ts

### [HIGH] Missing Current Password Verification Allows Password Change Without Knowing Old Password

- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-620 (Unverified Password Change)
- **Evidence**:
```typescript
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The condition `currentPassword && ...` uses short-circuit evaluation. When `currentPassword` is falsy (e.g., `undefined`, `null`, or an empty string `""`), the entire condition evaluates to `false` and the password verification is **skipped entirely**. An attacker who has obtained a valid session token (e.g., via XSS, session hijacking, or a leaked token) can change the user's password without knowing the current password by simply omitting the `current` query parameter. This completely bypasses the password-change authorization check.

---

### [MEDIUM] Sensitive User Object Returned in API Response

- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```typescript
res.json({ user })
```
- **Explanation**: The full Sequelize `user` model instance is serialized and returned in the JSON response. This likely includes sensitive fields such as the password hash, email, security questions/answers, and other PII. An attacker with a valid session can inspect the response to harvest the password hash for offline cracking or gather information useful for further attacks.

---

### [MEDIUM] Passwords Transmitted via Query String Parameters

- **File**: `routes/changePassword.ts:14-15`
- **CWE**: CWE-598 (Use of Get Request Method with Sensitive Information)
- **Evidence**:
```typescript
const currentPassword = query.current as string
const newPassword = query.new as string
```
- **Explanation**: Passwords are passed as URL query parameters (`?current=...&new=...`). Query strings are logged in web server access logs, proxy logs, browser history, and can be leaked via the `Referer` header to third-party sites. This exposes credentials to anyone with access to logs or browser history.

---

### [LOW] Incorrect Bearer Token Parsing

- **File**: `routes/changePassword.ts:27`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```typescript
const token = headers.authorization ? headers.authorization.substr('Bearer='.length) : null
```
- **Explanation**: The code strips `'Bearer='` (8 characters) from the Authorization header, but the standard HTTP Bearer scheme uses `'Bearer '` (with a space, also 7 characters). This means a correctly formatted header `Authorization: Bearer <token>` will have its first character of the token incorrectly stripped (the space is removed but the first character of the actual token is also consumed), or a malformed header like `Bearer=<token>` is expected. This non-standard parsing could lead to authentication bypass or unexpected behavior if tokens are crafted to exploit the mismatch.

## routes/chat.ts

### [CRITICAL] NoSQL Injection via `$where` in `getProductReviews` tool

- **File**: `routes/chat.ts:150`
- **CWE**: CWE-943
- **Evidence**:
```typescript
        execute: async ({ id }) => {
          const productId = Number(id)
          return await db.reviewsCollection.find({ $where: 'this.product == ' + productId }) as Review[]
        }
```
- **Explanation**: The `getProductReviews` tool uses a MongoDB `$where` operator with string concatenation. While `Number(id)` is applied, the `id` parameter is supplied by the LLM, which is driven by user chat input. If `Number(id)` produces a value whose string representation is not a simple number (e.g., `Infinity`, `NaN`), or if the LLM is manipulated via prompt injection to pass a crafted string that survives `Number()` coercion, the `$where` clause becomes an injection vector. An attacker can use prompt injection to instruct the LLM to call `getProductReviews` with a malicious `id` value, achieving arbitrary JavaScript execution on the MongoDB server (since `$where` evaluates JavaScript). This can lead to full database compromise, data exfiltration, or data destruction.

---

### [HIGH] Server-Side Authorization Bypass — LLM-Controlled Tool Executes with Server Privileges

- **File**: `routes/chat.ts:177-188`
- **CWE**: CWE-863
- **Evidence**:
```typescript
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
- **Explanation**: The `generateCoupon` tool has **no server-side enforcement** of the discount limit or policy conditions. The only guard is the LLM system prompt (lines 98–105), which is a soft constraint vulnerable to prompt injection. An attacker can craft chat messages that manipulate the LLM into calling `generateCoupon` with an arbitrary `discount` value (e.g., 50% or 100%), bypassing the intended 10% maximum. The tool executes with full server-side privileges and generates a coupon for any amount without verifying the customer's order history, complaint status, or any other policy condition. This is a direct authorization bypass (CWE-863) because the security decision is delegated entirely to an untrusted component (the LLM) rather than being enforced in application code.

---

### [MEDIUM] Unvalidated User Input Passed Directly to LLM as Chat Messages

- **File**: `routes/chat.ts:192`
- **CWE**: CWE-20
- **Evidence**:
```typescript
      const messages = req.body?.messages ?? []
```
- **Explanation**: The `messages` array from the request body is passed directly to `streamText()` (line 207) without any validation of structure, role constraints, or content sanitization. An attacker can inject messages with arbitrary `role` values (e.g., `system` or `tool`), potentially overriding the system prompt or injecting fake tool call/response pairs. This enables sophisticated prompt injection attacks where the attacker impersonates a system instruction or fabricates tool execution results to manipulate the LLM's behavior, including triggering privileged tool calls like `generateCoupon` with excessive discounts.

---

### [LOW] JWT Decoded Without Signature Verification in Chat Route

- **File**: `routes/chat.ts:45`
- **CWE**: CWE-347
- **Evidence**:
```typescript
    const decoded = security.decode(token) as { data?: { id?: number } } | undefined
    return decoded?.data?.id
```
- **Explanation**: The `security.decode()` function (imported from `../lib/insecurity`) is used to extract the user ID from the JWT. If this function only performs base64-decoding without cryptographic signature verification, an attacker can forge a JWT with an arbitrary `id` value. This would allow them to impersonate any user in the `getOrderById` tool (line 160) and the `aiDebuggingChallenge` check (line 224), potentially accessing other users' order data or bypassing role-based challenge logic. The severity depends on the implementation of `security.decode()`, but the naming convention ("decode" vs. "verify") suggests it may not validate the signature.

## routes/coupon.ts

### [MEDIUM] Broken Access Control – Insecure Direct Object Reference (IDOR) on Basket Coupon

- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639
- **Evidence**:
```typescript
const basket = await BasketModel.findByPk(id)
if (!basket) {
  next(new Error(`Basket with id=${id} does not exist.`))
  return
}

await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The handler retrieves a basket by the user-supplied `id` parameter and updates it without verifying that the basket belongs to the currently authenticated user. An attacker can enumerate or guess basket IDs and apply (or remove) coupons on any other user's basket, potentially causing financial impact (e.g., applying a stolen coupon to another user's order or stripping a legitimate coupon).

## routes/createProductReviews.ts

### [HIGH] NoSQL Injection via Unsanitized User Input

- **File**: `routes/createProductReviews.ts:23`
- **CWE**: CWE-943
- **Evidence**:
```typescript
      await reviewsCollection.insert({
        product: req.params.id,
        message: req.body.message,
        author: req.body.author,
        likesCount: 0,
        likedBy: []
      })
```
- **Explanation**: The values from `req.params.id`, `req.body.message`, and `req.body.author` are passed directly to the MongoDB `insert` operation without any sanitization or type validation. An attacker can send a JSON object instead of a string for these fields (e.g., `{"author": {"$gt": ""}, "message": {"$ne": ""}}`). If the underlying driver does not strictly enforce types or if the object is later used in a query context (e.g., via a vulnerable aggregation or lookup), this can lead to NoSQL injection, allowing attackers to manipulate data, bypass logic, or potentially execute arbitrary code depending on the database configuration and driver version.

## routes/currentUser.ts

### [HIGH] Sensitive Data Exposure via Unrestricted `fields` Query Parameter

- **File**: `routes/currentUser.ts:27-33`
- **CWE**: CWE-200
- **Evidence**:
```typescript
        if (requestedFields.length > 0) {
          // When fields are specified, return only those fields
          for (const field of requestedFields) {
            if (user?.data[field as keyof typeof user.data] !== undefined) {
              baseUser[field] = user?.data[field as keyof typeof user.data]
            }
          }
```
- **Explanation**: The `fields` query parameter allows an authenticated user to specify arbitrary field names to include in the response. There is no allowlist or blocklist of sensitive fields. An attacker can request `?fields=password` (or `?fields=hash`, depending on the user model) to retrieve the user's password hash, which can then be subjected to offline brute-force or rainbow-table attacks. The code even acknowledges this scenario in the challenge-solving logic on line 52, confirming the password field is accessible through this vector.

---

### [MEDIUM] JSONP Injection via Unvalidated `callback` Query Parameter

- **File**: `routes/currentUser.ts:54-58`
- **CWE**: CWE-79
- **Evidence**:
```typescript
      if (req.query.callback === undefined) {
        res.json(response)
      } else {
        challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
        res.jsonp(response)
      }
```
- **Explanation**: When the `callback` query parameter is present, the response is served as JSONP via `res.jsonp()`. Express's `jsonp` function wraps the JSON payload in a user-supplied callback function name. While Express applies some sanitization, JSONP responses are inherently dangerous because they bypass the Same-Origin Policy. An attacker can craft a URL like `/rest/user/login?callback=maliciousFunction` and trick a victim into visiting it, causing the victim's authenticated user data (email, ID, etc.) to be exfiltrated to an attacker-controlled script. The presence of the `emailLeakChallenge` on line 57 confirms this is a known exploitable path.

## routes/dataErasure.ts

### [CRITICAL] Server-Side Template Injection (SSTI) via `layout` parameter

- **File**: `routes/dataErasure.ts:104`
- **CWE**: CWE-1336
- **Evidence**:
```typescript
        if (req.body.layout && utils.isChallengeEnabled(challenges.lfrChallenge)) {
          const filePath: string = path.resolve(req.body.layout).toLowerCase()
          const isForbiddenFile: boolean = (filePath.includes('ftp') || filePath.includes('ctf.key') || filePath.includes('encryptionkeys'))
          if (!isForbiddenFile) {
            res.render('dataErasureResult', {
              ...req.body,
              ...themeVars
            }, (error, html) => {
```
- **Explanation**: The `req.body.layout` value is passed directly into the template rendering context via the spread `...req.body`. In Express with a template engine like Pug (used by Juice Shop), the `layout` variable controls which layout template wraps the view. An attacker can supply a value such as `layout=inline(body)` or other template-engine-specific expressions to achieve arbitrary code execution on the server. The blacklist check on line 105 only blocks paths containing `ftp`, `ctf.key`, or `encryptionkeys` and does not prevent SSTI payloads.

---

### [HIGH] Stored XSS via unsanitized `req.body` spread into template context

- **File**: `routes/dataErasure.ts:108`
- **CWE**: CWE-79
- **Evidence**:
```typescript
            res.render('dataErasureResult', {
              ...req.body,
              ...themeVars
            }, (error, html) => {
```
- **Explanation**: The entire `req.body` object is spread into the template rendering context without any sanitization or validation. An attacker can inject arbitrary keys (e.g., `email`, `securityAnswer`, or any other variable the template references) containing malicious HTML/JavaScript. If the `dataErasureResult` template renders any of these values without escaping (or if the attacker supplies a key that matches a template variable used unescaped), this leads to cross-site scripting. The same pattern appears on line 123–126 in the `else` branch.

---

### [MEDIUM] Path Traversal via insufficient blacklist on `layout` parameter

- **File**: `routes/dataErasure.ts:104-105`
- **CWE**: CWE-22
- **Evidence**:
```typescript
          const filePath: string = path.resolve(req.body.layout).toLowerCase()
          const isForbiddenFile: boolean = (filePath.includes('ftp') || filePath.includes('ctf.key') || filePath.includes('encryptionkeys'))
```
- **Explanation**: The code resolves `req.body.layout` to an absolute path but only blocks three specific substrings. An attacker can use directory traversal sequences (e.g., `../../`) to access arbitrary files on the filesystem that are not in the blacklist—such as application source code, configuration files with secrets, `/etc/passwd`, or other sensitive resources. The blacklist approach is fundamentally flawed; a whitelist or proper path confinement should be used instead.

## routes/fileServer.ts

### [HIGH] Path Traversal via URL-encoded Backslash Bypass

- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22
- **Evidence**:
```typescript
    if (!file.includes('/')) {
      verify(file, res, next)
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
```
- **Explanation**: The directory-traversal guard only checks for the forward-slash character (`/`). On Linux/Windows, a backslash (`\`) can be used as a path separator. An attacker can send a request with a URL-encoded backslash (e.g., `..%5c..%5cetc%5cpasswd.md`). Express decodes `%5c` to `\` in `req.params`, so `file` becomes `..\..\etc\passwd.md`. This string passes the `!file.includes('/')` check (no `/` present) and the `endsWith('.md')` allowlist check. It is then resolved by `path.resolve('ftp/', file)` on line 32, which on Linux treats `\` as a literal character but on Windows (or with certain path libraries) resolves it as a directory separator, allowing the attacker to escape the `ftp/` directory and read arbitrary files. Even on Linux, the backslash bypass can be chained with other tricks depending on the OS and Node.js version.

---

### [MEDIUM] Null Byte Injection Bypassing File-Type Allowlist

- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-158
- **Evidence**:
```typescript
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
      file = security.cutOffPoisonNullByte(file)
```
- **Explanation**: The file-type allowlist check (`endsWithAllowlistedFileType`) is performed **before** the null byte is stripped. An attacker can supply a filename like `../../etc/shadow%00.md`. The `endsWith('.md')` check passes because the string literally ends with `.md`, but after `cutOffPoisonNullByte` truncates at the null byte, the actual filename becomes `../../etc/shadow`. Combined with the backslash traversal above (or on systems where the null byte is not stripped), this allows serving arbitrary files outside the intended `ftp/` directory, completely bypassing the `.md`/`.pdf` extension restriction.

---

### [MEDIUM] Sensitive File Exposure via Hardcoded Allowlist Exception

- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-538
- **Evidence**:
```typescript
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
```
- **Explanation**: The file `incident-support.kdbx` (a KeePass password database) is explicitly allowed to be served to any unauthenticated requester. This exposes stored credentials, passwords, and other secrets contained in the KeePass database to anyone who knows or guesses the filename. No authentication or authorization check is performed before serving this sensitive file.

## routes/fileUpload.ts

### [HIGH] Zip Slip – Path Traversal via Unzip Entry Names

- **File**: `routes/fileUpload.ts:30-34`
- **CWE**: CWE-22
- **Evidence**:
```typescript
async function extractZipBuffer (buffer: Buffer) {
    const directory = await unzipper.Open.buffer(buffer)
    for (const entry of directory.files) {
      const fileName = entry.path
      const absolutePath = path.resolve('uploads/complaints/' + fileName)
      challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
      if (absolutePath.includes(path.resolve('.'))) {
        await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
      }
    }
  }
```
- **Explanation**: The `entry.path` from a zip archive is used directly to construct the output file path without validating that the resolved path remains within the intended `uploads/complaints/` directory. An attacker can craft a zip file with entries containing `../` sequences (e.g., `../../ftp/legal.md` or `../../server.js`) to write arbitrary files anywhere on the filesystem. The guard on line 33 (`absolutePath.includes(path.resolve('.'))`) is ineffective because `path.resolve('.')` returns the current working directory (e.g., `/app`), and any absolute path will contain that prefix. This allows overwriting application source code, configuration files, or planting web shells.

---

### [HIGH] XML External Entity (XXE) Injection

- **File**: `routes/fileUpload.ts:80`
- **CWE**: CWE-611
- **Evidence**:
```typescript
const xmlString = await parseXmlString(data)
challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
res.status(410)
next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
```
- **Explanation**: User-supplied XML is parsed and the result is reflected in the error response. If `parseXmlString` does not disable external entity resolution, an attacker can inject XXE payloads to read arbitrary files from the server (e.g., `/etc/passwd`), perform Server-Side Request Forgery (SSRF), or cause Denial of Service via entity expansion. The parsed content is directly included in the error message sent back to the user, confirming data exfiltration.

---

### [MEDIUM] Insecure `vm` Module Sandbox Escape

- **File**: `routes/fileUpload.ts:112-114`
- **CWE**: CWE-693
- **Evidence**:
```typescript
const sandbox = { yaml, data }
vm.createContext(sandbox)
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: Node.js `vm.createContext` / `vm.runInContext` is **not** a security sandbox. An attacker can escape the context by traversing the object prototype chain (e.g., `this.constructor.constructor('return process')()`), gaining full access to the Node.js process, filesystem, and network. Although the code only calls `yaml.load(data)`, the sandbox itself provides no real isolation, and any future code change or gadget in the `yaml` object could be exploited. The `timeout` option only limits CPU time, not security.

---

### [MEDIUM] Reflected User Input in Error Responses (Potential XSS)

- **File**: `routes/fileUpload.ts:83`
- **CWE**: CWE-79
- **Evidence**:
```typescript
next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
```
- **Explanation**: The user-controlled `file.originalname` and the parsed XML content (`xmlString`) are concatenated into an error message. If the downstream error handler renders this message in an HTML response without proper output encoding, an attacker can achieve reflected Cross-Site Scripting by uploading a file with a crafted name (e.g., `<img src=x onerror=alert(1)>.xml`) or by embedding script content in the XML that survives parsing.

## routes/imageCaptcha.ts

### [CRITICAL] CAPTCHA Answer Leaked in API Response

- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```typescript
const imageCaptcha = {
  image: captcha.data,
  answer: captcha.text,
  UserId: user.data.id
}
const imageCaptchaInstance = ImageCaptchaModel.build(imageCaptcha)
await imageCaptchaInstance.save()
res.json(imageCaptcha)
```
- **Explanation**: The `imageCaptchas` handler includes the plaintext CAPTCHA answer (`captcha.text`) in the JSON response sent to the client. An attacker can simply read the `answer` field from the response and submit it back during verification, completely bypassing the CAPTCHA protection. This renders the CAPTCHA mechanism useless against automated attacks (e.g., credential stuffing, bot registrations).

---

### [HIGH] CAPTCHA Verification Bypassed When No Captcha Exists

- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
- **Evidence**:
```typescript
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
}
```
- **Explanation**: The verification logic uses a short-circuit OR: if no CAPTCHA record is found for the user (e.g., because none was requested, or the existing one expired after 5 minutes), the condition `!captchas[0]` evaluates to `true` and the middleware calls `next()`, allowing the request to proceed **without any CAPTCHA check**. An attacker can simply skip the CAPTCHA-generation endpoint entirely and send the protected request directly, completely bypassing the CAPTCHA protection.

---

### [MEDIUM] Unauthenticated User Triggers CAPTCHA Lookup with Undefined UserId

- **File**: `routes/imageCaptcha.ts:40-41`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```typescript
const user = security.authenticatedUsers.from(req)
const UserId = user ? user.data ? user.data.id : undefined : undefined
```
- **Explanation**: When no authenticated user is present, `UserId` is set to `undefined`. The subsequent `findAll` query with `UserId: undefined` may match CAPTCHA records belonging to other unauthenticated sessions (depending on Sequelize/SQL behavior with `NULL` comparisons) or, combined with the bypass on line 52, allows any unauthenticated request to pass CAPTCHA verification. The middleware should explicitly reject unauthenticated requests before performing the lookup.

## routes/login.ts

### [CRITICAL] SQL Injection in Login Query

- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```typescript
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: The `req.body.email` value is directly interpolated into a raw SQL query string without any sanitization or parameterization. An attacker can inject arbitrary SQL through the `email` field in the login request body. For example, supplying `' OR 1=1 --` as the email would bypass authentication entirely, granting access to any user account (including admin) without knowing a valid password. This allows full authentication bypass and potential extraction or modification of all database contents.

---

### [MEDIUM] Hardcoded Credentials in Source Code

- **File**: `routes/login.ts:59-65`
- **CWE**: CWE-798
- **Evidence**:
```typescript
challengeUtils.solveIf(challenges.weakPasswordChallenge, () => { return req.body.email === 'admin@' + config.get<string>('application.domain') && req.body.password === 'admin123' })
challengeUtils.solveIf(challenges.loginSupportChallenge, () => { return req.body.email === 'support@' + config.get<string>('application.domain') && req.body.password === 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P' })
challengeUtils.solveIf(challenges.loginRapperChallenge, () => { return req.body.email === 'mc.safesearch@' + config.get<string>('application.domain') && req.body.password === 'Mr. N00dles' })
challengeUtils.solveIf(challenges.loginAmyChallenge, () => { return req.body.email === 'amy@' + config.get<string>('application.domain') && req.body.password === 'K1f.....................' })
challengeUtils.solveIf(challenges.dlpPasswordSprayingChallenge, () => { return req.body.email === 'J12934@' + config.get<string>('application.domain') && req.body.password === '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB' })
challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return req.body.email === 'bjoern.kimminich@gmail.com' && req.body.password === 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
challengeUtils.solveIf(challenges.exposedCredentialsChallenge, () => { return req.body.email === 'testing@' + config.get<string>('application.domain') && req.body.password === 'IamUsedForTesting' })
```
- **Explanation**: Multiple user credentials (email/password pairs) are hardcoded directly in the source code. Anyone with access to the repository (or anyone who can read the compiled/deployed JavaScript) can extract these credentials and use them to authenticate. Even if this is a CTF-style application, the pattern of embedding secrets in source code is a critical anti-pattern that leads to credential exposure in version control history, build artifacts, and error traces.

## routes/metrics.ts

### [MEDIUM] Prometheus label cardinality injection via user-controlled `file.mimetype`

- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-20
- **Evidence**:
```typescript
res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
```
- **Explanation**: The `file.mimetype` value is derived from the `Content-Type` header of the multipart upload and is fully attacker-controlled. An attacker can supply arbitrary, unique MIME type strings (e.g., `application/evil-<random>`), creating unbounded new label values in the Prometheus counter. This leads to **metric cardinality explosion**, which can exhaust server memory and degrade or crash the Prometheus monitoring stack (a form of resource-exhaustion / DoS). The same applies to `fileUploadErrorsMetric`.

---

### [LOW] Unauthenticated exposure of internal application metrics

- **File**: `routes/metrics.ts:84-93`
- **CWE**: CWE-200
- **Evidence**:
```typescript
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
- **Explanation**: The `serveMetrics` handler has no authentication or authorization check. It exposes all registered Prometheus metrics—including user counts, wallet balances, order counts, challenge-solve status, and cheat scores—to any unauthenticated requester. While this is intentionally part of the Juice Shop CTF challenge, in a production context this constitutes an **information disclosure** vulnerability: an attacker can enumerate registered users, total financial balances, and internal application state without any credentials.

## routes/profileImageUrlUpload.ts

### [CRITICAL] Server-Side Request Forgery (SSRF)
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```typescript
const url = req.body.imageUrl
// ...
const response = await fetch(url)
```
- **Explanation**: The application takes a user-supplied URL (`req.body.imageUrl`) and makes a server-side HTTP request to it using `fetch` without validating the destination. An attacker can supply internal network addresses (e.g., `http://169.254.169.254/latest/meta-data/` for cloud metadata, or `http://localhost:xxxx/` for internal services) to scan internal infrastructure, access sensitive metadata, or interact with services not exposed to the internet.

### [HIGH] Stored Cross-Site Scripting (XSS) via SVG Upload
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-79
- **Evidence**:
```typescript
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: The code explicitly allows the `svg` extension. SVG files can contain embedded JavaScript (e.g., `<script>` tags or event handlers). An attacker can host a malicious SVG file, supply its URL, and the server will download and save it. When the victim views the profile image, the script executes in their browser context, leading to session hijacking or other client-side attacks.

### [MEDIUM] Reflected Content / Stored XSS via Error Handling
- **File**: `routes/profileImageUrlUpload.ts:36`
- **CWE**: CWE-79
- **Evidence**:
```typescript
} catch (error) {
  try {
    const user = await UserModel.findByPk(loggedInUser.data.id)
    await user?.update({ profileImage: url })
```
- **Explanation**: If the `fetch` fails (e.g., invalid URL, connection refused), the application falls back to storing the raw user-supplied `url` string directly into the `profileImage` database field. If this URL contains a `javascript:` URI (e.g., `javascript:alert(1)`) and is rendered in an `<a href="...">` or `<iframe src="...">` tag without proper sanitization on the frontend, it can lead to XSS when clicked or loaded. Even if rendered as an `<img>` tag, it allows for tracking or probing user behavior.

## routes/redirect.ts

### [MEDIUM] Open Redirect via `startsWith` Allowlist Bypass

- **File**: `routes/redirect.ts:15`
- **CWE**: CWE-601
- **Evidence**:
```typescript
if (security.isRedirectAllowed(toUrl)) {
    // ...
    res.redirect(toUrl)
}
```
- **Explanation**: The `isRedirectAllowed` function (and the `isUnintendedRedirect` helper on line 29) validates the redirect target using `startsWith` against an allowlist. This check is vulnerable to a well-known bypass: an attacker can register a domain whose hostname *starts with* an allowed domain string, e.g. `https://legitimate-site.com.evil.com/`. Since `https://legitimate-site.com.evil.com` starts with `https://legitimate-site.com`, the allowlist check passes, but the user is redirected to the attacker-controlled domain `evil.com`. This enables phishing attacks where the victim trusts the initial legitimate-looking URL. The fix is to parse the URL and compare the full hostname/origin rather than using a prefix match.

---

### [LOW] Reflected User Input in Error Message (Potential XSS)

- **File**: `routes/redirect.ts:21`
- **CWE**: CWE-79
- **Evidence**:
```typescript
next(new Error('Unrecognized target URL for redirect: ' + toUrl))
```
- **Explanation**: The user-supplied `toUrl` query parameter is concatenated directly into the error message without sanitization. If the downstream error-handling middleware renders this message in an HTTP response without proper HTML encoding, an attacker can inject arbitrary HTML/JavaScript via the `to` query parameter (e.g., `?to=<script>alert(1)</script>`), resulting in reflected XSS. The severity depends on the error handler's output encoding, but the lack of sanitization at the source is a concrete weakness.

## routes/resetPassword.ts

### [MEDIUM] Sensitive User Data Exposure in Password Reset Response

- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```typescript
const updatedUser = await user.update({ password: newPassword })
verifySecurityAnswerChallenges(updatedUser, answer)
res.json({ user: updatedUser })
```
- **Explanation**: The route returns the entire `updatedUser` object as JSON after a successful password reset. If the `UserModel` does not explicitly exclude sensitive fields (such as `password` hash, `totpSecret`, or `delta`), these values are leaked to the client. Even if the password is updated, the response may contain the password hash or other PII that should not be exposed in the API response.

## routes/search.ts

### [CRITICAL] SQL Injection in Product Search

- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```typescript
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `criteria` variable is derived directly from the user-supplied query parameter `req.query.q` (line 21) and is interpolated into the SQL query string via a template literal without any sanitization, escaping, or use of parameterized queries. An attacker can inject arbitrary SQL by supplying a crafted `q` parameter (e.g., `' UNION SELECT sql,2,3,4,5,6,7,8 FROM sqlite_master --`). This allows:

1. **Data exfiltration** — reading any table in the database (users, credentials, feedback, etc.) via `UNION`-based injection.
2. **Schema enumeration** — querying `sqlite_master` to discover table and column structures.
3. **Potential data modification/destruction** — depending on the database driver's support for stacked queries.

The only mitigation is a 200-character length cap (line 22), which does not prevent exploitation. The correct fix is to use Sequelize's replacement/parameterized query mechanism, e.g., `models.sequelize.query('SELECT * FROM Products WHERE name LIKE ? ...', { replacements: [criteria] })`.

## routes/showProductReviews.ts

### [CRITICAL] NoSQL Injection via `$where` clause string concatenation

- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943
- **Evidence**:
```typescript
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: The `id` parameter, derived from user-controlled `req.params.id`, is directly concatenated into a MongoDB `$where` JavaScript expression string without any sanitization or parameterization. When the challenge is enabled (line 31), `id` is only truncated to 40 characters but is not otherwise sanitized. An attacker can inject arbitrary JavaScript code that executes server-side within the MongoDB query engine. For example, supplying `id` as `1||this.name==='foo'` or more dangerously using `require('child_process').execSync('malicious_command')` could lead to Remote Code Execution (RCE) or full database compromise. Even the truncation to 40 characters is insufficient to prevent exploitation, as many payloads fit within that limit.

### [MEDIUM] Denial of Service via blocking CPU-intensive loop

- **File**: `routes/showProductReviews.ts:23`
- **CWE**: CWE-400
- **Evidence**:
```typescript
while (new Date().getTime() < stop + time) {
  ;
}
```
- **Explanation**: The `global.sleep` function implements a busy-wait loop that blocks the Node.js event loop thread. While the duration is capped at 2000ms, an attacker can trigger this function repeatedly through concurrent requests (e.g., by exploiting the NoSQL injection to call `sleep()` multiple times or by sending many requests that trigger the `$where` evaluation). Since Node.js is single-threaded, each invocation blocks all other request processing for up to 2 seconds, enabling a Denial of Service attack with relatively few concurrent requests.

## routes/trackOrder.ts

### [CRITICAL] NoSQL Injection via `$where` clause

- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```javascript
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: The `id` variable is derived directly from user input (`req.params.id`). When the reflected XSS challenge is enabled, the sanitization on line 15 is reduced to a simple truncation (`utils.trunc(req.params.id, 60)`) without stripping special characters. An attacker can inject arbitrary JavaScript into the `$where` clause by breaking out of the string literal (e.g., using `'; <malicious_code> //`). Since MongoDB's `$where` operator executes JavaScript on the server, this allows for **Remote Code Execution (RCE)** or arbitrary data exfiltration. Even when the stricter regex sanitization is active, the use of string interpolation to build a `$where` query is a critical security anti-pattern.

### [MEDIUM] Reflected Cross-Site Scripting (XSS)

- **File**: `routes/trackOrder.ts:22`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```javascript
if (result.data[0] === undefined) {
  result.data[0] = { orderId: id }
}
res.json(result)
```
- **Explanation**: When no matching order is found, the application reflects the user-supplied `id` back in the JSON response. If the reflected XSS challenge is enabled, the input is not sanitized (only truncated), allowing an attacker to inject payloads like `<iframe src="javascript:alert('xss')">`. While `res.json` sets the `Content-Type` to `application/json`, this payload is exploitable in environments where the response is rendered in a browser context (e.g., via `curl` without headers, or if the application is consumed by a frontend that renders the JSON unsafely).

## routes/updateProductReviews.ts

### [CRITICAL] NoSQL Injection via Unsanitized `req.body.id`

- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```typescript
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: The `req.body.id` value is passed directly into the MongoDB query filter without any type validation or sanitization. An attacker can send a JSON object (e.g., `{"id": {"$ne": null}, "message": "hacked"}`) instead of a simple string. Because the driver interprets the object as a query operator, the attacker can match arbitrary documents. Combined with the `{ multi: true }` option on line 20, this allows the attacker to update **all** review documents in the collection in a single request, leading to mass data tampering.

---

### [HIGH] Missing Authentication / Broken Access Control

- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-862
- **Evidence**:
```typescript
const user = security.authenticatedUsers.from(req)
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: The `user` variable is extracted from the request but is **never checked** before the database update is executed. There is no authentication middleware guarding this route, and no authorization logic verifies that the user owns the review or has permission to modify it. Any unauthenticated or unauthorized user can update any product review by simply sending a POST request to this endpoint.

---

### [MEDIUM] Internal Error Object Leakage

- **File**: `routes/updateProductReviews.ts:27`
- **CWE**: CWE-209
- **Evidence**:
```typescript
res.status(500).json(err)
```
- **Explanation**: The raw error object from the database operation is serialized and returned directly to the client. MongoDB driver errors can contain internal details such as collection names, connection strings, schema information, or stack traces. An attacker can use this information for reconnaissance to craft more targeted attacks (e.g., understanding the database structure for injection payloads).

## routes/updateUserProfile.ts

### [MEDIUM] Mass Assignment – Unrestricted Profile Update

- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-915
- **Evidence**:
```typescript
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The update operation takes `req.body.username` without validating that `username` is the *only* field the client is allowed to modify. While the current code explicitly lists only `username`, the pattern of passing user-controlled request body data directly into an ORM `update()` call is fragile. If the model or ORM configuration is later changed to accept additional fields (e.g., via `user.update(req.body)`), or if Sequelize's `update` is configured to allow arbitrary column writes, an attacker could inject additional properties into the request body (e.g., `{"username":"x","role":"admin"}`) to escalate privileges. Additionally, there is no validation or sanitization of the `username` value itself (no length check, no character restrictions, no uniqueness check), which could lead to stored XSS or data integrity issues.

### [MEDIUM] Missing CSRF Protection on State-Changing Endpoint

- **File**: `routes/updateUserProfile.ts:15-48`
- **CWE**: CWE-352
- **Evidence**:
```typescript
export function updateUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    // ... no CSRF token validation ...
    const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint relies solely on a cookie-based authentication token (`req.cookies.token`) to authorize the request, but there is no CSRF token validation, no `SameSite` cookie attribute enforcement visible, and no custom header check. An attacker can craft a malicious page that auto-submits a form (or issues a `fetch` with `credentials: 'include'`) targeting this endpoint. When a logged-in victim visits the attacker's page, their browser will automatically include the authentication cookie, allowing the attacker to change the victim's username without their knowledge or consent. The code even contains a `csrfChallenge` check (line 31), confirming the developers are aware of CSRF but only use it as a CTF challenge detection mechanism rather than as an actual defense.

## routes/userProfile.ts

### [CRITICAL] Server-Side Template Injection (SSTI) via `eval()` on User-Controlled Username

- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-94
- **Evidence**:
```typescript
      if (username?.match(/#{(.*)}/) !== null) {
        req.app.locals.abused_ssti_bug = true
        const code = username?.substring(2, username.length - 1)
        try {
          if (!code) {
            throw new Error('Username is null')
          }
          username = eval(code) // eslint-disable-line no-eval
```
- **Explanation**: The application extracts the content between `#{` and `}` from the user's `username` and passes it directly to `eval()`. An attacker can set their username to a malicious payload (e.g., `#{require('child_process').execSync('id').toString()}`) to achieve arbitrary code execution on the server.

### [HIGH] Stored Cross-Site Scripting (XSS) via User-Controlled `profileImage` in CSP Header

- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-79
- **Evidence**:
```typescript
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The `user.profileImage` value is directly interpolated into the `Content-Security-Policy` header without sanitization. An attacker can set their profile image URL to a payload like `x; script-src 'unsafe-inline'` (or similar) to break out of the `img-src` directive and inject a new `script-src` directive allowing inline scripts. Combined with the template injection or other XSS vectors, this allows execution of arbitrary JavaScript in the context of the victim's browser.

### [MEDIUM] Insecure Dynamic Template Compilation (SSTI)

- **File**: `routes/userProfile.ts:90`
- **CWE**: CWE-1336
- **Evidence**:
```typescript
        const pug = (await import('pug')).default
        const fn = pug.compile(template)
```
- **Explanation**: The application dynamically compiles a Pug template string at runtime. While the `username` is manually escaped in some branches, the use of `pug.compile` on a string that has undergone string replacement (rather than passing data as locals) is a dangerous pattern. If the escaping logic (lines 67/70) is bypassed or if other replaced variables (like `theme` properties or `favicon`) are attacker-controlled, it leads to Server-Side Template Injection.

## server.ts

### [HIGH] Hardcoded Cookie Parser Secret

- **File**: `server.ts:319`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: The secret used to sign/verify cookies is hardcoded as `'kekse'`. An attacker who knows this secret can forge signed cookies, potentially bypassing session validation or injecting malicious cookie data that the application trusts.

---

### [HIGH] Rate Limit Bypass via Spoofable X-Forwarded-For Header

- **File**: `server.ts:372-377`
- **CWE**: CWE-290 (Authentication Bypass by Spoofing)
- **Evidence**:
```
app.enable('trust proxy')
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip }
}))
```
- **Explanation**: With `trust proxy` enabled and the rate-limit key derived from the client-supplied `X-Forwarded-For` header, an attacker can bypass the rate limit on the password-reset endpoint by sending a different `X-Forwarded-For` value with each request. This enables unlimited brute-force attempts against the password reset functionality.

---

### [MEDIUM] Unrestricted CORS Policy

- **File**: `server.ts:183-184`
- **CWE**: CWE-942 (Overly Permissive Cross-domain Whitelist)
- **Evidence**:
```
/* Bludgeon solution for possible CORS problems: Allow everything! */
app.options('*', cors())
app.use(cors())
```
- **Explanation**: The default `cors()` configuration reflects any requesting origin and allows all methods/headers. This permits any malicious website to make authenticated cross-origin requests on behalf of a logged-in user, enabling data exfiltration and state-changing actions from arbitrary origins.

---

### [MEDIUM] Missing Authorization on Product Update Endpoint

- **File**: `server.ts:400`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
// app.put('/api/Products/:id', security.isAuthorized()) // vuln-code-snippet vuln-line changeProductChallenge
```
- **Explanation**: The authorization middleware for `PUT /api/Products/:id` is commented out, yet the `finale-rest` resource for `Product` (line 538–544) still registers the endpoint. Any unauthenticated user can modify product data (name, description, price) by sending a PUT request to `/api/Products/:id`.

---

### [MEDIUM] Unauthenticated Access to Prometheus Metrics

- **File**: `server.ts:769`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics()))
```
- **Explanation**: The `/metrics` endpoint is registered without any authentication or IP restriction. An attacker can enumerate application internals (request counts, error rates, custom gauges) to aid reconnaissance and identify system weaknesses or operational patterns.

---

### [LOW] Error Handler Exposes Stack Traces

- **File**: `server.ts:720`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
const errorhandler = require('errorhandler')
...
app.use(errorhandler())
```
- **Explanation**: The `errorhandler` middleware (from the `errorhandler` package) outputs full stack traces and internal error details in all environments (it is not gated by `NODE_ENV`). This leaks internal file paths, module versions, and code structure to attackers, facilitating further exploitation.
