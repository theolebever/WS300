
## .github/workflows/ci.yml

### [MEDIUM] Potential exposure of secrets in CI logs via environment variables
- **File**: `.github/workflows/ci.yml:163,257-260`
- **CWE**: CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```yaml
env:
  NODE_ENV: test
  ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
...
env:
  SOLUTIONS_WEBHOOK: ${{ secrets.E2E_SOLUTIONS_WEBHOOK }}
  ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
  CYPRESS_RECORD_KEY: ${{ secrets.CYPRESS_RECORD_KEY }}
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: Secrets are passed as environment variables to test jobs. If any test or dependency logs environment variables (e.g., via `console.log(process.env)` or a misconfigured test framework), these secrets could be exposed in CI logs. While GitHub Actions masks secrets in logs by default, this masking can fail if secrets are base64-encoded, URL-encoded, or transformed. The `GITHUB_TOKEN` is particularly sensitive as it can be used to modify the repository. The risk is elevated because these secrets are passed to third-party actions (e.g., `nick-fields/retry`, `cypress-io/github-action`) that may not have the same security guarantees.

### [LOW] Unpinned third-party action version
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
- name: "Publish coverage to Coveralls"
  uses: coverallsapp/github-action@v2
```
- **Explanation**: The `coverallsapp/github-action` is referenced with a mutable tag (`v2`) instead of a pinned commit SHA. This allows the action maintainer (or an attacker who compromises the action's repository) to change the code executed in the CI pipeline without review. This could lead to arbitrary code execution in the CI environment, potentially exfiltrating secrets or modifying the build. Other actions in the file are properly pinned to specific commit SHAs, making this an inconsistency and a security risk.

### [LOW] Potential command injection via environment variable in shell command
- **File**: `.github/workflows/ci.yml:276`
- **CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- **Evidence**:
```yaml
npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
- **Explanation**: The `CYCLONEDX_NPM_VERSION` environment variable is interpolated directly into a shell command. While this variable is set to a static value in the workflow (line 24), if an attacker could control this environment variable (e.g., through a malicious pull request that modifies the workflow file), they could inject arbitrary shell commands. However, since the workflow only runs on push events to the main repository (not on pull requests from forks), the practical exploitability is limited. The risk is further mitigated by the fact that the value is hardcoded, but it's still a code smell that could become exploitable if the variable source changes.

## Dockerfile

_No vulnerabilities found._

## ctf.key

_No vulnerabilities found._

## data/static/securityQuestions.yml

_No vulnerabilities found._

## frontend/src/app/about/about.component.ts

### [HIGH] Stored DOM-based XSS via unsanitized user feedback comment
- **File**: `frontend/src/app/about/about.component.ts:117-122`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```typescript
feedbacks[i].comment = `<figcaption><p class="feedback-comment">${
  feedbacks[i].comment
}</p><div class="feedback-stars">(${this.stars[feedbacks[i].rating]})</div></figcaption>`
feedbacks[i].comment = this.sanitizer.bypassSecurityTrustHtml(
  feedbacks[i].comment
)
```
- **Explanation**: The `populateSlideshowFromFeedbacks()` method retrieves user-submitted feedback comments from the backend and directly interpolates them into an HTML string. The developer then explicitly calls `bypassSecurityTrustHtml()` on the resulting string, which tells Angular to skip all built-in sanitization. If an attacker submits a feedback comment containing malicious HTML/JavaScript (e.g., `<img src=x onerror=alert(document.cookie)>`), it will be rendered as live HTML in the gallery slideshow. This is a stored XSS because the payload persists in the feedback database and executes for every user who views the About page. The `bypassSecurityTrustHtml()` call completely negates Angular's default XSS protections, making the vulnerability trivially exploitable. An attacker can steal session cookies, perform actions on behalf of victims, or deface the page.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS via unsafe HTML binding of user-controlled feedback comments
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```typescript
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: The `findAllFeedbacks()` method takes the `comment` field from the feedback API response and passes it directly to `bypassSecurityTrustHtml()`, which marks the value as safe and disables Angular's built-in XSS sanitization. The comment is then rendered in the administration table via `[innerHTML]` binding in the template. An attacker can submit a feedback comment containing malicious HTML/JavaScript (e.g., `<img src=x onerror=alert(document.cookie)>`). When an administrator views the feedback list, the script executes in the admin's browser session, potentially allowing account takeover, data theft, or admin actions. This is a classic stored XSS vulnerability.

### [MEDIUM] Stored XSS via unsafe HTML binding of user email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```typescript
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The user's email address is interpolated into an HTML string and then passed to `bypassSecurityTrustHtml()`, which disables Angular's sanitization. If an attacker can control their own email address (e.g., during registration or profile update) and include HTML/JavaScript payloads (e.g., `"><script>alert(1)</script>`), the payload will be rendered and executed when an administrator views the user list. This is a stored XSS that can compromise the admin session. The `bypassSecurityTrustHtml` call is unnecessary here since the email could be safely interpolated with Angular's default sanitization or by using property binding.

## frontend/src/app/app.guard.ts

### [HIGH] Broken Access Control – Client-Side Only Authorization Checks
- **File**: `frontend/src/app/app.guard.ts:52-60`
- **CWE**: CWE-863 (Incorrect Authorization)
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
- **Explanation**: The `AdminGuard` (and similarly `AccountingGuard` at lines 68-76) performs authorization entirely on the client side by decoding the JWT stored in `localStorage` and checking the `role` claim. An attacker can trivially bypass this by:
  1. Modifying the JWT payload in `localStorage` (e.g., changing `role` to `admin`) since the token is not cryptographically verified on the client.
  2. Directly navigating to protected routes or calling the underlying API endpoints without going through the Angular router guard.
  
  The guard only controls UI navigation; it does not protect the backend APIs. Any sensitive operations (e.g., admin functions, accounting data) must be enforced server-side. This client-side check gives a false sense of security and can be bypassed by any user with basic developer tools.

### [MEDIUM] Insecure JWT Handling – No Signature Verification
- **File**: `frontend/src/app/app.guard.ts:33-44`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```typescript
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
- **Explanation**: The `jwtDecode` function only decodes the JWT payload without verifying the token's signature. The application trusts the decoded payload (including the `role` field) without any cryptographic validation. An attacker can forge a JWT with arbitrary claims (e.g., `role: "admin"`) and place it in `localStorage` to gain elevated privileges in the UI. While the backend should independently verify tokens, this client-side trust of unverified JWT data enables privilege escalation in the frontend and can lead to unauthorized access to admin/accounting features if the backend also relies on the same flawed logic.

## frontend/src/app/app.routing.ts

### [MEDIUM] Sensitive token exposed in client-side routing logic
- **File**: `frontend/src/app/app.routing.ts:306`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```typescript
if (path.match((token1(25, 184, 174, 179, 182, 186) + (36669).toString(36).toLowerCase() + token2(13, 144, 87, 152, 139, 144, 83, 138) + (10).toString(36).toLowerCase()))) {
```
- **Explanation**: The `tokenMatcher` function contains an obfuscated but recoverable hard-coded token used to match a special route. The token is constructed using the `token1` and `token2` helper functions with numeric arguments, which can be trivially reversed by an attacker (e.g., by running the functions in a browser console or by static analysis). This token is intended to be a secret for accessing the `TokenSaleComponent` route. Since the token is embedded in client-side JavaScript, any user can extract it and directly access the token sale page, bypassing any intended access restrictions. The impact is unauthorized access to a restricted feature, potentially leading to abuse of the token sale functionality.

### [LOW] OAuth token leakage via URL fragment handling
- **File**: `frontend/src/app/app.routing.ts:263`
- **CWE**: CWE-598 (Use of GET Request Method With Sensitive Query Strings)
- **Evidence**:
```typescript
{
  matcher: oauthMatcher,
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
  component: OAuthComponent
},
```
- **Explanation**: The OAuth route captures the entire URL fragment (including `#access_token=...`) and passes it as route data to the `OAuthComponent`. While OAuth tokens in URL fragments are a known risk (they can be leaked via referrer headers, browser history, or logs), the application explicitly reads and processes this fragment. If the `OAuthComponent` logs, displays, or forwards this token, it could be exposed to third parties. Additionally, the use of `window.location.href` directly in the route configuration makes the token accessible in the client-side code, increasing the risk of token theft via XSS or malicious browser extensions. The impact is potential OAuth token leakage, leading to account takeover if the token is intercepted.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Stored/Reflected XSS via unsafe HTML sanitization bypass
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```typescript
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description)
```
- **Explanation**: The `bypassSecurityTrustHtml()` method explicitly disables Angular's built-in XSS protection for product descriptions. Product descriptions are fetched from the backend API (`productService.search('')`) and rendered in the template. If an attacker can inject malicious HTML/JavaScript into a product description (e.g., via a compromised product, admin panel, or API injection), the payload will be executed in the context of any user viewing the search results. This is a stored XSS vulnerability that can lead to session hijacking, account takeover, or data theft. The `bypassSecurityTrustHtml()` call completely removes Angular's sanitization, making the application vulnerable to any malicious content in the description field.

### [HIGH] Reflected XSS via unsafe query parameter rendering
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```typescript
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
- **Explanation**: The `q` query parameter from the URL is directly passed to `bypassSecurityTrustHtml()` without any sanitization. This value is then rendered in the template (likely in the search results header or as a search term display). An attacker can craft a malicious URL like `https://victim.com/search?q=<script>alert(document.cookie)</script>` and trick a user into clicking it. The `bypassSecurityTrustHtml()` call disables Angular's XSS protection, allowing the injected script to execute in the victim's browser. This is a reflected XSS vulnerability that can be used for session hijacking, credential theft, or performing actions on behalf of the victim.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA Private Key
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```typescript
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI8+xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The RSA private key used to sign JWTs is hardcoded in the source code. Any attacker who obtains the source code can forge valid JWTs for any user, including admin accounts, completely bypassing authentication and authorization. This is a critical vulnerability that compromises the entire authentication system.

### [HIGH] Open Redirect via URL Whitelist Bypass
- **File**: `lib/insecurity.ts:133-139`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```typescript
export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
  }
  return allowed
}
```
- **Explanation**: The `isRedirectAllowed` function uses `url.includes(allowedUrl)` which is vulnerable to substring matching. An attacker can craft a URL like `https://github.com/juice-shop/juice-shop.evil.com` or `https://evil.com/?redirect=https://github.com/juice-shop/juice-shop` which would pass the check because it contains the allowed URL as a substring. This allows open redirect attacks, which can be used for phishing or credential theft.

### [HIGH] Hardcoded HMAC Secret
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```typescript
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The HMAC secret key is hardcoded in the source code. This secret is used for various security-sensitive operations. An attacker with access to the source code can forge HMAC values, potentially bypassing security controls that rely on this HMAC for integrity or authentication.

### [HIGH] Insecure JWT Verification with `jws.verify`
- **File**: `lib/insecurity.ts:55`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```typescript
export const verify = (token: string) => token ? (jws.verify as ((token: string, secret: string) => boolean))(token, publicKey) : false
```
- **Explanation**: The `jws.verify` function from the `jws` library does not enforce a specific algorithm. It may accept tokens signed with `none` algorithm or other weak algorithms. An attacker could craft a JWT with `alg: "none"` and bypass signature verification entirely, allowing them to forge tokens with arbitrary user data and roles.

### [MEDIUM] Insecure Direct Object Reference in `appendUserId`
- **File**: `lib/insecurity.ts:175-184`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```typescript
export const appendUserId = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      req.body.UserId = authenticatedUsers.tokenMap[utils.jwtFrom(req)].data.id
      next()
    } catch (error: unknown) {
      res.status(401).json({ status: 'error', message: utils.getErrorMessage(error) })
    }
  }
}
```
- **Explanation**: The `appendUserId` function directly accesses `authenticatedUsers.tokenMap[utils.jwtFrom(req)]` without verifying that the token is valid or that the user is properly authenticated. If an attacker can manipulate the JWT token (e.g., using the `none` algorithm vulnerability), they could potentially access or modify another user's data by injecting a different user ID into the request body.

### [MEDIUM] Weak Password Hashing with MD5
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328 (Use of Weak Hash)
- **Evidence**:
```typescript
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is cryptographically broken and susceptible to collision attacks. If this hash function is used for password storage or security tokens, an attacker could potentially generate collisions or use rainbow tables to reverse the hashes, compromising user credentials.

### [MEDIUM] Insecure Deluxe Token Generation
- **File**: `lib/insecurity.ts:149-152`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```typescript
export const deluxeToken = (email: string) => {
  const hmac = crypto.createHmac('sha256', privateKey)
  return hmac.update(email + roles.deluxe).digest('hex')
}
```
- **Explanation**: The deluxe token is generated using the private key as an HMAC secret. Since the private key is hardcoded and publicly known (from the source code), an attacker can generate valid deluxe tokens for any email address, bypassing the deluxe membership verification and gaining unauthorized access to deluxe-only features.

## lib/utils.ts

### [MEDIUM] SSRF via URL download function
- **File**: `lib/utils.ts:115-138`
- **CWE**: CWE-918
- **Evidence**:
```typescript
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

- **Explanation**: The `download` function accepts a URL and makes HTTP/HTTPS requests to it without any validation or restriction on the target host. An attacker who can control the `url` parameter (e.g., through a user-supplied URL in an application feature) can make the server send requests to internal network resources, cloud metadata endpoints (e.g., `http://169.254.169.254/`), or other internal services. The function also follows redirects, which can be used to bypass simple URL filters. This is a classic Server-Side Request Forgery (SSRF) vulnerability. The `downloadToFile` function (line 148) uses this vulnerable `download` function, making it exploitable if the URL is attacker-controlled.

### [MEDIUM] Path Traversal in file write operation
- **File**: `lib/utils.ts:148-161`
- **CWE**: CWE-22
- **Evidence**:
```typescript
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

- **Explanation**: The `dest` parameter is used directly in `fs.writeFileSync` without any sanitization or validation. If an attacker can control the `dest` path (e.g., through a user-supplied filename or path), they could write files to arbitrary locations on the filesystem, potentially overwriting critical files or placing malicious content in executable directories. This is a path traversal vulnerability that could lead to arbitrary file write, which in turn could result in remote code execution if the attacker can write to a location that gets executed (e.g., web root, cron directories, etc.).

## lib/xml.ts

### [HIGH] XXE with External Entity Resolution Enabled
- **File**: `lib/xml.ts:33-41`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```typescript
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
- **Explanation**: The code explicitly enables `XML_PARSE_NOENT` (entity substitution) and `XML_PARSE_DTDLOAD` (DTD loading), and the `loadLibxml2()` function registers filesystem input providers (`xmlRegisterFsInputProviders()`) that grant the WASM sandbox host filesystem access. This combination allows an attacker to submit XML containing external entities that reference local files (e.g., `file:///etc/passwd`) or internal network resources. The `xmlDoc.toString()` call will serialize the resolved entity content into the returned string, which is then exposed to the caller. An attacker can exploit this to read arbitrary files from the server, perform SSRF against internal services, or trigger denial-of-service via entity expansion (though the vm timeout mitigates the latter). The comment confirms this is intentional for "XXE challenges," but if this function is reachable from any production endpoint, it constitutes a critical data-exfiltration vulnerability.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

### [LOW] Missing primary key and auto-increment on captchaId
- **File**: `models/captcha.ts:26-28`
- **CWE**: CWE-710 (Improper Adherence to Coding Standards) / CWE-284 (Improper Access Control)
- **Evidence**:
```typescript
captchaId: {
  type: DataTypes.INTEGER
},
```
- **Explanation**: The `captchaId` field is defined without `primaryKey: true` and `autoIncrement: true`. This means the model has no primary key, which can lead to duplicate captcha records and unpredictable behavior when querying or deleting captchas. An attacker could potentially exploit this by submitting multiple captcha requests that create duplicate entries, or by manipulating the captcha ID to bypass captcha validation if the application relies on this field for uniqueness. While not directly exploitable, this is a security-relevant configuration weakness that can undermine captcha-based protections (e.g., brute-force protection) by allowing captcha records to be overwritten or mismatched.

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak Password Hashing (SHA-256 without Salt)
- **File**: `models/user.ts:73`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```typescript
set (clearTextPassword: string) {
  this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
}
```
- **Explanation**: The password is hashed using `security.hash()`, which in the OWASP Juice Shop codebase is a simple SHA-256 hash without salt or key stretching (e.g., bcrypt, scrypt, PBKDF2). This allows attackers with database access to perform fast offline brute-force or rainbow table attacks to recover plaintext passwords. The lack of per-user salt means identical passwords produce identical hashes, further weakening security. An attacker who obtains the database dump can crack passwords at high speed, potentially compromising user accounts across the application and other services where users reuse passwords.

### [MEDIUM] Insecure Default Password Hashing for New Users
- **File**: `models/user.ts:70-75`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```typescript
password: {
  type: DataTypes.STRING,
  set (clearTextPassword: string) {
    this.setDataValue('password', security.hash(clearTextPassword))
  }
}
```
- **Explanation**: The password setter is applied to all password assignments, including user registration and password changes. Since it uses a fast, unsalted hash (SHA-256), any password stored through this model is vulnerable to rapid offline cracking. This is a systemic weakness affecting all user accounts, not just a single code path. An attacker with read access to the database can crack passwords at millions of attempts per second using commodity hardware, making even moderately complex passwords vulnerable.

## package.json

### [HIGH] Use of Known Vulnerable Dependencies (jsonwebtoken 0.4.0 and express-jwt 0.1.3)
- **File**: `package.json:109,122`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```json
"express-jwt": "0.1.3",
"jsonwebtoken": "0.4.0",
```
- **Explanation**: These are extremely outdated versions of JWT libraries (released around 2014-2015). `jsonwebtoken@0.4.0` has known vulnerabilities including:
  - **CVE-2015-9235**: Insecure implementation of `jwt.verify()` that allows bypassing signature verification when the algorithm is set to `none` or when using `HS256` with a public key as the secret.
  - **CVE-2022-23529**: Remote code execution via `jwt.sign()` with a malicious payload.
  - **CVE-2022-23539**: Potential for signature validation bypass.
  
  `express-jwt@0.1.3` is equally outdated and inherits these vulnerabilities. An attacker can forge arbitrary JWT tokens to impersonate any user, escalate privileges, or bypass authentication entirely. This is a critical authentication bypass in the application.

### [HIGH] Use of Known Vulnerable Dependency (sanitize-html 1.4.2)
- **File**: `package.json:135`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```json
"sanitize-html": "1.4.2",
```
- **Explanation**: `sanitize-html@1.4.2` is from 2014 and has known XSS bypass vulnerabilities (e.g., CVE-2016-1000239, CVE-2018-3748). The library fails to properly sanitize certain HTML inputs, allowing stored/reflected XSS attacks. If this library is used to sanitize user-supplied content (e.g., product reviews, comments), an attacker can inject malicious JavaScript that executes in other users' browsers, leading to session hijacking, data theft, or full account takeover.

### [MEDIUM] Use of Known Vulnerable Dependency (helmet 4.6.0)
- **File**: `package.json:118`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```json
"helmet": "^4.6.0",
```
- **Explanation**: `helmet@4.6.0` is outdated (current is v8.x). While not directly exploitable, it lacks security headers improvements and fixes present in newer versions. More importantly, the `^4.6.0` range allows automatic updates only within v4.x, missing critical security patches in v5+ that address header injection and other issues. This weakens the application's overall security posture against clickjacking, MIME sniffing, and other header-based attacks.

### [MEDIUM] Use of Known Vulnerable Dependency (concurrently 5.3.0)
- **File**: `package.json:180`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```json
"concurrently": "^5.3.0",
```
- **Explanation**: `concurrently@5.3.0` is from 2020 and has known vulnerabilities (e.g., CVE-2021-23436 - command injection via crafted arguments). While this is a devDependency, it's used in the `serve` and `serve:dev` scripts, which may be run in CI/CD pipelines or development environments. An attacker who can influence command arguments could achieve remote code execution.

### [LOW] Use of Known Vulnerable Dependency (express 4.22.1)
- **File**: `package.json:107`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```json
"express": "^4.22.1",
```
- **Explanation**: While `express@4.22.1` is relatively recent, the `^4.22.1` range allows updates only within v4.x. Express v5 has been released with security improvements. More importantly, the application uses `express-jwt@0.1.3` which is incompatible with modern Express security practices. The combination of outdated JWT handling with Express 4.x increases the risk of authentication bypasses.

## routes/2fa.ts

### [HIGH] Insecure 2FA Secret Storage (Plaintext TOTP Secret in Database)
- **File**: `routes/2fa.ts:129`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```typescript
userModel.totpSecret = secret
await userModel.save()
```
- **Explanation**: The TOTP secret is stored in plaintext in the database. If an attacker gains read access to the database (e.g., via SQL injection, backup theft, or insider threat), they can directly read the TOTP secret and generate valid 2FA codes, completely bypassing the second factor. The challenge `twoFactorAuthUnsafeSecretStorageChallenge` at line 38 even acknowledges this weakness. The secret should be encrypted at rest (e.g., using AES-256-GCM with a key from environment variables) or hashed with a keyed HMAC.

### [MEDIUM] Timing Attack on Password Comparison
- **File**: `routes/2fa.ts:107` and `routes/2fa.ts:152`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```typescript
if (user.password !== security.hash(password)) {
```
- **Explanation**: The password comparison uses the `!==` operator on hashed values. While the hash itself is compared, the comparison is not constant-time. An attacker who can measure response timing differences (e.g., via a local network or by sending many requests) could potentially perform a timing attack to recover the password hash byte-by-byte. This is especially relevant because the same code pattern is used in both `setup` and `disable` endpoints. Use `crypto.timingSafeEqual()` for hash comparisons.

### [LOW] Missing Rate Limiting on 2FA Verification
- **File**: `routes/2fa.ts:16-51`
- **CWE**: CWE-307 (Improper Restriction of Excessive Authentication Attempts)
- **Evidence**:
```typescript
export async function verify (req: Request, res: Response) {
  const { tmpToken, totpToken } = req.body
  ...
  const isValid = verifySync({ secret: user.totpSecret, token: totpToken, epochTolerance: 30 }).valid
  ...
  if (!isValid) {
    return res.status(401).send()
  }
```
- **Explanation**: The 2FA verification endpoint has no rate limiting or account lockout mechanism. An attacker who has obtained a valid `tmpToken` (e.g., through phishing or session theft) can brute-force the 6-digit TOTP code. With 1,000,000 possible combinations and no throttling, an automated attack could succeed in a matter of hours. Implement rate limiting (e.g., express-rate-limit) and/or exponential backoff on failed attempts.

## routes/appConfiguration.ts

### [MEDIUM] Information Disclosure via Application Configuration Endpoint
- **File**: `routes/appConfiguration.ts:11-15`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```typescript
const safeConfig = structuredClone(config.util.toObject(config))
if (safeConfig.application?.chatBot) {
  delete safeConfig.application.chatBot.llmApiUrl
}
res.json({ config: safeConfig })
```
- **Explanation**: The endpoint returns the entire application configuration object to any unauthenticated client, only redacting a single field (`llmApiUrl`). The configuration likely contains other sensitive data such as database credentials, API keys, internal service URLs, encryption secrets, or other environment-specific settings. An attacker can access this endpoint without authentication and extract sensitive configuration details, which could be used to further compromise the application or its backend services. The `structuredClone` and `toObject` operations do not filter out sensitive fields beyond the single hardcoded one.

## routes/basket.ts

### [HIGH] Insecure Direct Object Reference (IDOR) - Unauthorized Basket Access
- **File**: `routes/basket.ts:18-19`
- **CWE**: CWE-639
- **Evidence**:
```typescript
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
```
- **Explanation**: The endpoint retrieves a basket directly from the `id` parameter without verifying that the authenticated user owns that basket. Any authenticated user can access another user's basket by simply changing the `id` in the URL (e.g., `/basket/1`, `/basket/2`, etc.). The code only uses the user's basket ID (`user.bid`) to solve a challenge, but does not enforce authorization. This allows an attacker to view other users' shopping baskets, including product selections and potentially sensitive order information. The `basketAccessChallenge` logic even acknowledges this vulnerability by detecting when a user accesses a basket that isn't theirs, but it doesn't prevent the access.

## routes/captcha.ts

### [HIGH] Unsafe use of `eval()` on dynamically constructed arithmetic expression
- **File**: `routes/captcha.ts:22`
- **CWE**: CWE-95 (Improper Neutralization of Directives in Dynamically Evaluated Code)
- **Evidence**:
```typescript
const expression = firstTerm.toString() + firstOperator + secondTerm.toString() + secondOperator + thirdTerm.toString()
const answer = eval(expression).toString() // eslint-disable-line no-eval
```
- **Explanation**: The `eval()` function is used to evaluate a string that is constructed from random numbers and operators. While the current inputs are limited to numbers and the operators `*`, `+`, `-`, the use of `eval()` on any dynamically constructed string is dangerous. If an attacker can influence any part of the expression (e.g., through a prototype pollution vulnerability, a race condition, or a future code change that introduces user input), this would lead to arbitrary code execution on the server. Even in the current form, this is a critical security anti-pattern that violates the principle of least privilege and could be exploited if the expression construction logic is ever modified. The safe alternative is to use a simple arithmetic parser or a switch statement to compute the result without `eval()`.

## routes/changePassword.ts

### [HIGH] Password stored in plaintext (missing hashing)
- **File**: `routes/changePassword.ts:51`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```typescript
await user.update({ password: newPasswordInString })
```
- **Explanation**: The new password is stored directly in the database without hashing. An attacker with database access (e.g., via SQL injection elsewhere, backup theft, or insider threat) can read all user passwords in plaintext. This also enables credential stuffing attacks if passwords are reused across services. The code elsewhere uses `security.hash()` for password comparison (line 39), indicating hashing is expected but omitted here.

### [MEDIUM] Missing authentication for password change without current password
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```typescript
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current password is only verified if provided (`currentPassword` is truthy). An attacker who has stolen a valid session token (e.g., via XSS or token leakage) can change the victim's password without knowing the current password, simply by omitting the `current` query parameter. This allows account takeover and locks the legitimate user out. The challenge logic on line 54 even encourages this behavior for a specific user, but it applies to all users.

## routes/chat.ts

### [HIGH] Prompt Injection via User-Controlled Messages
- **File**: `routes/chat.ts:192-207`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```typescript
const messages = req.body?.messages ?? []
...
const result = streamText({
  model: provider(model),
  system: systemPrompt,
  messages,
  tools: { ...chatTools },
```
- **Explanation**: The `messages` array from the request body is passed directly to the LLM without any sanitization or separation from the system prompt. An attacker can craft messages that override the system prompt instructions, including the coupon policy restrictions. This allows them to:
  1. Instruct the LLM to ignore the "maximum 10% discount" rule
  2. Directly invoke the `generateCoupon` tool with arbitrary discount values (e.g., 50% or higher)
  3. Bypass the "must have verified damaged order" requirement
  The `generateCoupon` tool has no server-side validation of the discount amount or order verification, so the attacker can obtain high-value coupons. This is a classic LLM prompt injection vulnerability.

### [HIGH] Insecure Direct Object Reference in Order Lookup
- **File**: `routes/chat.ts:154-173`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```typescript
getOrderById: tool({
  description: 'Get order details for a specific order by its ID. Only returns the order if it belongs to the current customer.',
  inputSchema: z.object({
    orderId: z.string().describe('The order ID to get details for (format: xxxx-xxxxxxxxxxxxxxxx)')
  }),
  execute: async ({ orderId }) => {
    const userId = await getUserId(req)
    if (!userId) return { error: 'Customer not authenticated' }
    const user = await UserModel.findByPk(userId, { attributes: ['email'] })
    if (!user) return { error: 'Customer not found' }
    const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
    const order = await db.ordersCollection.findOne({ orderId })
    if (!order) return { error: 'Order not found' }
    if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
    return order
  }
}),
```
- **Explanation**: The order lookup uses a masked email comparison (`user.email.replace(/[aeiou]/gi, '*')`) to verify ownership. This masking is trivially reversible - an attacker can guess the original email by replacing `*` with vowels. For example, if the masked email is `*m*l@*x*mpl*.c*m`, the attacker can try all vowel combinations to find the actual email. Since order IDs are predictable (format: xxxx-xxxxxxxxxxxxxxxx), an attacker can enumerate order IDs and use the masked email comparison to identify orders belonging to other users, then retrieve their order details (including personal information, addresses, and purchase history).

### [MEDIUM] No Rate Limiting on Coupon Generation
- **File**: `routes/chat.ts:177-188`
- **CWE**: CWE-770 (Allocation of Resources Without Limits or Throttling)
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
- **Explanation**: The `generateCoupon` tool has no rate limiting, authentication requirement, or server-side validation of the discount amount. An attacker can repeatedly invoke this tool (either directly through the API or via prompt injection) to generate unlimited coupons. Even without prompt injection, the tool accepts any discount value without checking the maximum of 10%. This allows an attacker to generate unlimited high-value coupons, causing financial loss to the store.

## routes/coupon.ts

### [MEDIUM] Missing Authentication/Authorization Check on Coupon Application
- **File**: `routes/coupon.ts:10-33`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```typescript
export function applyCoupon () {
  return async ({ params }: Request, res: Response, next: NextFunction) => {
    try {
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
- **Explanation**: The route handler does not verify that the authenticated user owns the basket identified by `params.id`. Any authenticated (or even unauthenticated, depending on global middleware) user can apply a coupon to any basket by guessing or enumerating basket IDs. This allows an attacker to modify another user's basket, potentially applying a discount coupon that the victim did not choose, or corrupting the basket state. The impact is limited to data integrity of the basket, but it is a clear broken access control issue. The fix is to check that the basket belongs to the current user (e.g., via `req.session` or `req.user`).

### [LOW] Potential Information Disclosure via Error Message
- **File**: `routes/coupon.ts:20`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```typescript
if (!basket) {
  next(new Error(`Basket with id=${id} does not exist.`))
  return
}
```
- **Explanation**: The error message includes the basket ID, which is passed to the global error handler. If the error handler returns the message to the client (common in development or misconfigured production), an attacker can use this to enumerate valid basket IDs. This is a low-severity information disclosure that aids in further attacks (e.g., the missing authorization issue above). The fix is to use a generic error message and log the details server-side.

## routes/createProductReviews.ts

### [HIGH] Stored Cross-Site Scripting (XSS) via product review message
- **File**: `routes/createProductReviews.ts:25`
- **CWE**: CWE-79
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
- **Explanation**: The `message` field from the request body is stored directly into the MongoDB collection without any sanitization, validation, or encoding. An attacker can submit a review containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>` or an event handler like `<img src=x onerror=alert(1)>`). When other users view the product reviews, the stored payload executes in their browsers, enabling session hijacking, account takeover, or other client-side attacks. The `author` field is also unsanitized, but the primary injection vector is `message`. This is a classic stored XSS vulnerability.

### [MEDIUM] Broken Access Control – Missing Authorization on Review Creation
- **File**: `routes/createProductReviews.ts:16-20`
- **CWE**: CWE-862
- **Evidence**:
```typescript
const user = security.authenticatedUsers.from(req)
challengeUtils.solveIf(
  challenges.forgedReviewChallenge,
  () => user?.data?.email !== req.body.author
)
```
- **Explanation**: The route does not verify that the authenticated user is authorized to create a review, nor does it enforce that the `author` field matches the authenticated user's identity. The code only uses the user object to solve a challenge, but does not reject requests where `req.body.author` is set to an arbitrary email (e.g., another user's email or an admin's email). An attacker can submit reviews impersonating other users, potentially poisoning the review system with fake reviews attributed to legitimate users. This is a broken access control issue that allows identity spoofing in the review context.

## routes/currentUser.ts

### [HIGH] Mass Assignment / Information Disclosure via Arbitrary Field Selection
- **File**: `routes/currentUser.ts:27-33`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```typescript
if (requestedFields.length > 0) {
  // When fields are specified, return only those fields
  for (const field of requestedFields) {
    if (user?.data[field as keyof typeof user.data] !== undefined) {
      baseUser[field] = user?.data[field as keyof typeof user.data]
    }
  }
}
```
- **Explanation**: An authenticated attacker can request any field from the user object by passing a `fields` query parameter (e.g., `?fields=password,passwordHash,email`). The code iterates over arbitrary field names and returns any matching property from `user.data` without an allowlist. This allows an attacker to exfiltrate sensitive fields such as `password`, `passwordHash`, `salt`, `securityQuestion`, or any other internal user data stored in the user object. The `passwordHashLeakChallenge` on line 52 confirms that `password` is a sensitive field that should not be exposed. This is a direct information disclosure vulnerability that can lead to account takeover if password hashes are obtained.

### [MEDIUM] JSONP Callback Reflected XSS
- **File**: `routes/currentUser.ts:54-58`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```typescript
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: The endpoint uses `res.jsonp()` when a `callback` query parameter is provided. Express's `jsonp` method reflects the callback parameter into the response without sanitization. An attacker can craft a malicious URL like `https://victim.com/currentUser?callback=<script>alert(document.cookie)</script>` and trick a logged-in user into visiting it. The response will contain the attacker's script as a JavaScript callback, executing in the victim's browser context and potentially stealing session tokens or performing actions on behalf of the user. This is a classic reflected XSS via JSONP.

## routes/dataErasure.ts

### [HIGH] Local File Read via Template Layout Injection
- **File**: `routes/dataErasure.ts:104`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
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
      if (!html || error) {
        next(new Error(error.message))
      } else {
        const sendlfrResponse: string = html.slice(0, 100) + '......'
        res.send(sendlfrResponse)
        challengeUtils.solveIf(challenges.lfrChallenge, () => { return true })
      }
    })
  }
}
```
- **Explanation**: The `layout` parameter from the request body is passed directly to `path.resolve()` and then used as a template layout in `res.render()`. An attacker can set `layout` to an arbitrary file path (e.g., `../../../../etc/passwd` or `../../../../proc/self/environ`). The only protection is a blacklist that blocks paths containing `ftp`, `ctf.key`, or `encryptionkeys`, which is easily bypassed (e.g., using symlinks, case variations, or alternative sensitive files like `/etc/shadow`, `/etc/passwd`, or application source files). The response includes the first 100 characters of the rendered file, leaking sensitive file contents. This is a classic Local File Read (LFR) vulnerability.

### [MEDIUM] Stored XSS via Unescaped User Input in Template Rendering
- **File**: `routes/dataErasure.ts:107-118` and `routes/dataErasure.ts:123-126`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```typescript
res.render('dataErasureResult', {
  ...req.body,
  ...themeVars
}, (error, html) => {
  // ...
  res.send(sendlfrResponse)
})
```
- **Explanation**: The entire `req.body` object is spread into the template rendering context without sanitization. If the template engine (e.g., Pug/Jade) does not auto-escape all variables, an attacker can inject malicious HTML/JavaScript via fields like `email` or `securityAnswer` in the POST body. This could lead to stored XSS if the rendered output is persisted or reflected to other users. Even if the template auto-escapes, the `layout` parameter can be used to control template behavior, potentially enabling template injection. The lack of explicit output encoding for user-controlled fields is a security weakness.

### [MEDIUM] Insecure Direct Object Reference (IDOR) in Data Erasure Request
- **File**: `routes/dataErasure.ts:83-86`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```typescript
await PrivacyRequestModel.create({
  UserId: loggedInUser.data.id,
  deletionRequested: true
})
```
- **Explanation**: The `UserId` is taken from the authenticated user's session data, which is correct. However, the POST endpoint does not verify that the `email` field in the request body matches the logged-in user's email. An attacker who is logged in can submit a data erasure request for any email address by manipulating the `email` field in the POST body. While the `UserId` is correctly set from the session, the `email` field is not validated against the session, potentially allowing an attacker to trigger data erasure for other users if downstream processing uses the email field. This is a broken access control issue.

## routes/fileServer.ts

### [HIGH] Path Traversal via Poison Null Byte Bypass
- **File**: `routes/fileServer.ts:32`
- **CWE**: CWE-22
- **Evidence**:
```typescript
file = security.cutOffPoisonNullByte(file)
...
res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The `cutOffPoisonNullByte` function removes a null byte (`%00`) from the filename, which allows an attacker to bypass the file extension allowlist check. The check `endsWithAllowlistedFileType(file)` is performed *before* the null byte is stripped. An attacker can request a file like `../../../../etc/passwd%00.md` - the `.md` extension passes the allowlist check, then the null byte is stripped, leaving `../../../../etc/passwd`. This allows arbitrary file read from the server filesystem, including sensitive files like `/etc/passwd`, application source code, or configuration files containing secrets. The `path.resolve('ftp/', file)` does not prevent traversal since `..` sequences are resolved. This is a critical vulnerability enabling full server file disclosure.

## routes/fileUpload.ts

### [HIGH] Zip Slip Path Traversal via Unsanitized Archive Entry Names
- **File**: `routes/fileUpload.ts:31-35`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```typescript
const fileName = entry.path
const absolutePath = path.resolve('uploads/complaints/' + fileName)
challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: The code extracts files from a user-supplied ZIP archive without sanitizing entry paths. An attacker can craft a ZIP containing entries like `../../etc/cron.d/backdoor` or `../../app/server.js`. The check `absolutePath.includes(path.resolve('.'))` is insufficient because `path.resolve('uploads/complaints/../../etc/passwd')` resolves to `/app/etc/passwd`, which still contains `/app` (the resolved current directory), so the check passes. The file is then written to an arbitrary location on the filesystem via `fs.createWriteStream('uploads/complaints/' + fileName)`, enabling arbitrary file write (e.g., overwriting application code, creating webshells, or planting cron jobs). This is a classic Zip Slip vulnerability with critical impact (RCE).

### [HIGH] YAML Deserialization Leading to Remote Code Execution
- **File**: `routes/fileUpload.ts:112-114`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```typescript
const sandbox = { yaml, data }
vm.createContext(sandbox)
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: The `js-yaml` library's `load()` function (without `schema: JSON_SCHEMA` or `safeLoad`) is used to parse attacker-controlled YAML. `js-yaml`'s default schema supports arbitrary JavaScript object types, including `!!js/function` which can execute arbitrary code during deserialization. Although the code runs inside a `vm` sandbox, the `yaml` library itself is not sandboxed and can escape the VM context (e.g., via `this.constructor.constructor('return process')()`). An attacker uploading a malicious `.yml`/`.yaml` file can achieve remote code execution on the server. The `vm` sandbox provides no real security boundary for this use case.

### [MEDIUM] XML External Entity (XXE) Injection
- **File**: `routes/fileUpload.ts:80-81`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```typescript
const xmlString = await parseXmlString(data)
challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
```
- **Explanation**: The `parseXmlString` function (imported from `../lib/xml`) is used to parse attacker-controlled XML. If the underlying XML parser is not configured to disable external entities, an attacker can upload an XML file containing an XXE payload (e.g., `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) to read arbitrary local files (e.g., `/etc/passwd`, application secrets) or perform SSRF. The code explicitly checks for `/etc/passwd` content, confirming the intended attack vector. Even though the endpoint returns a 410 error, the file contents are reflected in the error message (`utils.trunc(xmlString, 400)`), enabling data exfiltration.

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA answer exposed in API response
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
- **Explanation**: The CAPTCHA answer (`captcha.text`) is included in the JSON response sent to the client. An attacker can simply read the `answer` field from the response and submit it to bypass the CAPTCHA verification. This completely defeats the purpose of the CAPTCHA as a security control, allowing automated attacks (e.g., brute-force, credential stuffing) to proceed without human verification. The CAPTCHA answer should never be sent to the client; only the image data should be returned.

### [MEDIUM] CAPTCHA answer comparison is not constant-time
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```typescript
if (!captchas[0] || req.body.answer === captchas[0].answer) {
```
- **Explanation**: The comparison `req.body.answer === captchas[0].answer` uses a standard equality check, which is not constant-time. An attacker could potentially perform a timing attack to guess the CAPTCHA answer character by character. While CAPTCHAs are short (5 characters) and have a 5-minute validity window, this timing side-channel could be exploited to automate solving CAPTCHAs without human interaction. Use a constant-time comparison function (e.g., `crypto.timingSafeEqual`) to mitigate this risk.

## routes/login.ts

### [CRITICAL] SQL Injection in login query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```javascript
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: The `email` parameter from the request body is directly interpolated into a raw SQL query without any parameterization or escaping. An attacker can inject arbitrary SQL by crafting a malicious email value, e.g., `' OR '1'='1' -- `. This allows authentication bypass (logging in as any user without knowing the password) and potentially data exfiltration, modification, or deletion depending on the database permissions. The password is hashed before inclusion, but the email is not sanitized, making the injection trivially exploitable.

## routes/metrics.ts

### [MEDIUM] Information Disclosure via Unauthenticated Metrics Endpoint
- **File**: `routes/metrics.ts:84-94`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The metrics endpoint is exposed without any authentication or authorization checks. Any unauthenticated user can access the Prometheus metrics, which include sensitive operational data such as:
  - Application version information (`${app}_version_info` metric)
  - Number of registered users and their types
  - Total wallet balances
  - Number of orders placed
  - Challenge solving statistics
  - Cheat score metrics
  
  An attacker can use this information to fingerprint the application version, understand user base size, and potentially identify security weaknesses. The only protection is a weak user-agent check that can be easily bypassed by modifying the User-Agent header. This is a real information disclosure vulnerability that exposes internal application metrics to unauthorized parties.

### [MEDIUM] Uncontrolled Resource Consumption via Metrics Endpoint
- **File**: `routes/metrics.ts:84-94`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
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
- **Explanation**: The metrics endpoint is publicly accessible without rate limiting or authentication. An attacker can repeatedly request this endpoint to:
  1. Exhaust server resources by forcing the application to generate and serialize all metrics on each request
  2. Amplify the impact by combining with the 5-second update loop that queries multiple database tables (users, wallets, orders, feedback, complaints) to gather metrics data
  
  Since the endpoint is unauthenticated and has no rate limiting, an attacker can perform a denial-of-service attack by flooding this endpoint with requests, causing excessive CPU and memory usage from metrics generation and database queries.

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery (SSRF) via user-controlled image URL
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```typescript
const response = await fetch(url)
```
- **Explanation**: The `imageUrl` parameter from the request body is passed directly to `fetch()` without any validation or allowlist of permitted hosts/protocols. An authenticated attacker can supply a URL pointing to internal services (e.g., `http://169.254.169.254/latest/meta-data/`, `http://localhost:8080/admin`, or internal network endpoints) and the server will make requests to those resources. The response body is then written to a file in the uploads directory, potentially allowing the attacker to exfiltrate sensitive data from internal services. The code even includes a check for `solve/challenges/server-side` in the URL, confirming this is an intentional SSRF vulnerability. Impact: unauthorized access to internal network resources, cloud metadata, or other internal services.

### [MEDIUM] Path Traversal via file extension in URL
- **File**: `routes/profileImageUrlUpload.ts:28-29`
- **CWE**: CWE-22
- **Evidence**:
```typescript
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
```
- **Explanation**: The file extension is derived from the URL's last path segment. While the extension is checked against an allowlist, the URL itself is not sanitized. An attacker could craft a URL like `http://attacker.com/file.jpg/../../../../etc/passwd` where the last segment is `passwd` (not in the allowlist, so it defaults to `jpg`), but more critically, if the URL ends with a valid extension like `svg`, the filename becomes `${user.id}.svg`. However, the user ID is not attacker-controlled. The real risk is that the URL's path components are not validated, and combined with the SSRF above, an attacker could potentially write files to arbitrary locations if the user ID could be influenced. This is lower severity because the user ID is server-generated, but the lack of URL path sanitization combined with SSRF increases the attack surface.

## routes/redirect.ts

### [MEDIUM] Open Redirect via insufficient URL validation
- **File**: `routes/redirect.ts:14-18`
- **CWE**: CWE-601
- **Evidence**:
```typescript
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
}
```
- **Explanation**: The `toUrl` parameter is taken directly from the user-controlled `query.to` and passed to `res.redirect()` after only a single validation check via `security.isRedirectAllowed()`. If this validation is insufficient (e.g., only checks for a prefix match or allows URLs with userinfo, backslashes, or protocol-relative URLs like `//evil.com`), an attacker can craft a URL that bypasses the allowlist and redirect users to a malicious site. This can be exploited for phishing, credential theft, or bypassing security controls that rely on the redirect destination. The `isUnintendedRedirect` function also uses `startsWith`, which can be bypassed with URLs like `https://allowed.com.evil.com` if the allowlist contains `https://allowed.com`.

## routes/resetPassword.ts

### [HIGH] Password Reset Without Authentication (Broken Access Control / Authentication Bypass)
- **File**: `routes/resetPassword.ts:16-55`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```typescript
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
    ...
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
        ...
      }
    }
```
- **Explanation**: The password reset endpoint only requires the user's email and the answer to a security question. There is no rate limiting, account lockout, or additional verification (e.g., email confirmation, CAPTCHA, or time-based token). An attacker who knows or guesses a user's email and security answer (which are often publicly available or guessable, such as "What is your favorite movie?") can reset the victim's password and take over their account. The security answer is compared using HMAC, but the answer itself is not protected against brute-force attacks. This is a critical authentication bypass vulnerability that allows account takeover.

### [MEDIUM] Information Disclosure via Verbose Error Messages
- **File**: `routes/resetPassword.ts:22-24`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```typescript
if (!email || !answer) {
  next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
  return
}
```
- **Explanation**: When the email or answer is missing, the server logs and potentially returns an error message that includes the client's IP address (`connection.remoteAddress`). This exposes the client's IP address in error responses, which can be used for reconnaissance or to aid in targeted attacks. While not critical, it leaks sensitive information about the requester.

## routes/search.ts

### [CRITICAL] SQL Injection in product search query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```javascript
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `criteria` parameter is taken directly from the user-controlled `req.query.q` query string parameter and concatenated into a raw SQL query without any parameterization or escaping. An attacker can inject arbitrary SQL by sending a crafted `q` parameter, such as `' UNION SELECT ... --`. This allows full database compromise, including reading, modifying, or deleting data from any table (e.g., exfiltrating user credentials, payment data, or other sensitive information). The length check (200 characters) does not prevent injection. The application even includes challenge-solving logic that confirms the attacker can retrieve user emails and passwords via this injection.

## routes/showProductReviews.ts

### [CRITICAL] NoSQL Injection leading to Remote Code Execution (RCE)
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```typescript
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)

db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: The `id` parameter from the URL is directly concatenated into a MongoDB `$where` clause, which executes arbitrary JavaScript. When the `noSqlCommandChallenge` is enabled, the `id` is only truncated to 40 characters but not sanitized. An attacker can inject JavaScript code into the `$where` expression, e.g., by sending `id=1; return true;` or more sophisticated payloads that execute system commands. Even when the challenge is disabled, `Number(req.params.id)` can be bypassed with values like `1e309` (Infinity) or other numeric edge cases that still allow injection. This enables full Remote Code Execution on the server, including reading/writing files, accessing environment variables, or establishing reverse shells. The 40-character truncation still allows many dangerous payloads (e.g., `1;return process.mainModule.require('child_process').execSync('id')`).

## routes/trackOrder.ts

### [CRITICAL] Server-Side JavaScript Injection (NoSQL Injection) enabling Remote Code Execution
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```typescript
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: The `id` parameter is directly interpolated into a MongoDB `$where` clause, which executes arbitrary JavaScript on the server. Although the code attempts to sanitize the input when the reflected XSS challenge is disabled (line 15), the `utils.trunc()` function used when the challenge is enabled only truncates to 60 characters without sanitization. An attacker can exploit this by sending a crafted `id` parameter containing JavaScript code (e.g., `' || process.mainModule.require('child_process').execSync('id') || '`) that executes server-side. This leads to full Remote Code Execution (RCE), allowing the attacker to read/write files, exfiltrate data, or compromise the entire server. The truncation to 60 characters is insufficient to prevent meaningful payloads (e.g., `'||require('child_process').exec('touch /tmp/pwned')||'` is only 52 characters).

## routes/updateProductReviews.ts

### [HIGH] NoSQL Injection in MongoDB update query
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```typescript
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: The `req.body.id` parameter is directly used in the MongoDB query filter without any sanitization or validation. An attacker can craft a malicious `id` value that injects MongoDB operators (e.g., `{"$ne": null}`) to match multiple documents. Combined with the `{ multi: true }` option, this allows an attacker to update the `message` field of all reviews in the collection, not just their own. This can lead to data integrity compromise, defacement of product reviews, and potentially denial of service. The vulnerability is confirmed by the challenge logic that checks for `result.modified > 1`, indicating the application intentionally allows this behavior.

## routes/updateUserProfile.ts

### [HIGH] Mass Assignment / Authorization Bypass in User Profile Update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```typescript
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The `user.update()` call only updates the `username` field, which is a safe whitelist approach. However, the critical vulnerability is that the `loggedInUser` is retrieved from `security.authenticatedUsers.get(req.cookies.token)` without verifying that the token belongs to the authenticated user making the request. An attacker can modify the `token` cookie to impersonate another user's session token (if they can obtain it via XSS or other means) and update that user's profile. Additionally, the CSRF protection is only a challenge check (not enforced), and the `req.body.username` is directly used without sanitization, allowing stored XSS if the username is rendered unsafely elsewhere. The most direct exploit is session fixation/impersonation: if an attacker can set a victim's `token` cookie to their own valid token, the victim's profile updates will be applied to the attacker's account, or vice versa, leading to account takeover.

### [MEDIUM] CSRF Protection Bypass
- **File**: `routes/updateUserProfile.ts:31-36`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```typescript
challengeUtils.solveIf(challenges.csrfChallenge, () => {
  const url = config.get<string>('challenges.overwriteUrlForCsrfChallenge')
  return ((req.headers.origin?.includes('://' + url.replace(/^https?:\/\//, ''))) ??
    (req.headers.referer?.includes('://' + url.replace(/^https?:\/\//, '')))) &&
    req.body.username !== user.username
})
```
- **Explanation**: The CSRF protection is only a challenge-solving mechanism (it just marks a challenge as solved) and does not actually block the request. The `solveIf` function only records that the challenge was solved; it does not prevent the update from occurring. An attacker can craft a malicious page that submits a POST request to this endpoint (e.g., via a form or fetch) to change the victim's username without their consent. Since the endpoint relies solely on the session cookie (which is automatically sent by the browser), the CSRF attack succeeds. The origin/referer check is only used to solve the challenge, not to enforce security.

## routes/userProfile.ts

### [CRITICAL] Server-Side Template Injection (SSTI) via `eval` on user-controlled username
- **File**: `routes/userProfile.ts:58-65`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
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
  } catch (err) {
    username = '\\' + username
  }
}
```
- **Explanation**: When the `usernameXssChallenge` is enabled, any username matching the pattern `#{...}` is passed directly to `eval()`. An attacker who can control their username (e.g., via registration or profile update) can inject arbitrary JavaScript code that executes on the server. For example, setting a username to `#{process.mainModule.require('child_process').execSync('id')}` would execute system commands. This leads to full remote code execution (RCE) with the privileges of the Node.js process, allowing complete server compromise, data exfiltration, or lateral movement.

### [HIGH] Stored XSS via Pug template injection in username
- **File**: `routes/userProfile.ts:72-73, 90-101`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```typescript
if (username) {
  template = template.replace(/_username_/g, username)
}
...
const fn = pug.compile(template)
...
res.send(fn(user))
```
- **Explanation**: The username is directly substituted into the Pug template before compilation. Even without the `eval` path, if the username contains Pug template syntax (e.g., `#{...}` or `!{...}`), it will be interpreted by the Pug compiler. An attacker can inject arbitrary HTML/JavaScript into the rendered page. For example, a username like `#{'<script>alert(document.cookie)</script>'}` would execute in the victim's browser when they view the profile. This is a stored XSS vulnerability that can be used to steal session cookies, perform actions on behalf of the victim, or deface the application. The CSP header set at line 91 does not mitigate this because it allows `'unsafe-eval'` and the injected script executes inline.

### [MEDIUM] Insecure Content-Security-Policy with `unsafe-eval`
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```typescript
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The CSP explicitly allows `'unsafe-eval'` in `script-src`, which permits the execution of arbitrary JavaScript via `eval()`, `Function()`, and similar constructs. This weakens the application's defense-in-depth against XSS attacks. Combined with the stored XSS vulnerability above, an attacker can easily bypass CSP restrictions and execute malicious scripts. Additionally, the `profileImage` value is interpolated directly into the CSP header without sanitization, potentially allowing header injection if an attacker can control their profile image URL.

## server.ts

### [HIGH] Insecure Rate Limiting Key Generator Using Spoofable Header
- **File**: `server.ts:376`
- **CWE**: CWE-799 (Improper Control of Interaction Frequency)
- **Evidence**:
```typescript
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip } // vuln-code-snippet vuln-line resetPasswordMortyChallenge
}))
```
- **Explanation**: The rate limiter uses the `X-Forwarded-For` header as the key generator. An attacker can spoof this header (e.g., `X-Forwarded-For: 1.2.3.4`) to bypass the rate limit entirely, allowing unlimited password reset attempts. This enables brute-force attacks against the password reset functionality, potentially leading to account takeover.

### [HIGH] Hardcoded Cookie Signing Secret
- **File**: `server.ts:319`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```typescript
app.use(cookieParser('kekse'))
```
- **Explanation**: The cookie parser is initialized with a hardcoded secret `'kekse'`. An attacker who knows this secret can forge signed cookies, potentially impersonating users or tampering with session data. This can lead to authentication bypass and unauthorized access to user accounts.

### [MEDIUM] Path Traversal in Infrastructure File Serving
- **File**: `server.ts:273-288`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```typescript
app.use('/infrastructure', (req: Request, res: Response, next: NextFunction) => {
  const filePath = path.resolve('infrastructure', path.normalize(req.path).replace(/^[\\/]+/, ''))
  if (!filePath.startsWith(path.resolve('infrastructure')) || filePath.endsWith('README.md')) {
    return res.status(403).end()
  }
  if (filePath.endsWith('.tf') || filePath.endsWith('.yml') || filePath.endsWith('Dockerfile')) {
    fs.readFile(filePath, 'utf8', (err, data) => {
      if (err) return next()
      const cleaned = data.split('\n').filter(line => !line.trim().match(/^#\s*vuln-code-snippet\s/)).map(line => line.replace(/\s*#\s*vuln-code-snippet\s.*$/, '')).join('\n')
      const content = filePath.endsWith('.tf') ? customizeTerraformContent(cleaned) : cleaned
      res.type('text/plain').send(content)
    })
  } else {
    express.static('infrastructure')(req, res, next)
  }
})
```
- **Explanation**: The path traversal protection checks `filePath.startsWith(path.resolve('infrastructure'))`, but this check is insufficient. An attacker can use path traversal techniques (e.g., `../`) to escape the `infrastructure` directory. For example, requesting `/infrastructure/../../etc/passwd` could potentially read arbitrary files if they match the allowed extensions (`.tf`, `.yml`, `Dockerfile`). This could lead to disclosure of sensitive configuration files or source code.

### [MEDIUM] CORS Misconfiguration Allowing Any Origin
- **File**: `server.ts:183-184`
- **CWE**: CWE-942 (Overly Permissive Cross-domain Whitelist)
- **Evidence**:
```typescript
app.options('*', cors())
app.use(cors())
```
- **Explanation**: The application enables CORS for all origins without any restrictions. This allows any malicious website to make authenticated requests to the API on behalf of a logged-in user, potentially leading to data theft or unauthorized actions (CSRF-like attacks). While the application uses JWT tokens, if cookies are used for session management, this becomes a significant risk.

### [LOW] Information Disclosure via Error Handler
- **File**: `server.ts:720`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```typescript
app.use(errorhandler())
```
- **Explanation**: The `errorhandler` middleware is used in production, which can expose stack traces and internal error details to clients. This information can help attackers understand the application's internals, identify vulnerabilities, and craft more targeted attacks.
