
## .github/workflows/ci.yml

### [MEDIUM] Unpinned remote install script executed via `curl | sh`
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The Heroku CLI installer is fetched from a third-party host and piped directly into a shell with no pinning, checksum verification, or signature check. If the host, its TLS chain, or the publish pipeline is compromised, arbitrary commands execute inside the CI runner — with access to the `HEROKU_API_KEY`, `GITHUB_TOKEN`, and any other secrets in later steps of the privileged `heroku` deploy job. Pin an exact version/artifact with a hash, or vendor the installer.

### [MEDIUM] Mutable-tag third-party action while all other actions are SHA-pinned
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
          with:
            github-token: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: Every other third-party action in this workflow is pinned to an immutable commit SHA (e.g. `actions/checkout@3d3c42e...`), but the Coveralls action is referenced by the mutable `@v2` tag. A compromise or re-tag of the `v2` branch would swap in arbitrary action code that runs with `secrets.GITHUB_TOKEN` (the default token) in the `coverage-report` job. Pin it to the full commit SHA used by the maintainer.

### [LOW] No explicit `permissions:` block — GITHUB_TOKEN inherits default (possibly write) scope
- **File**: `.github/workflows/ci.yml:1`
- **CWE**: CWE-862
- **Evidence**:
```
name: "CI/CD Pipeline"
on:
  push:
    ...
  pull_request:
    ...
env:
  NODE_DEFAULT_VERSION: 24
```
- **Explanation**: The workflow never sets a top-level (or per-job) `permissions:` value, so every job — including `pull_request` jobs that execute untrusted PR-controlled code (`npm ci`, tests, Cypress) — runs with the repository default token, which is write-permissive unless the org tightens it. A fork PR or a same-repo PR with malicious test/build code would inherit that token, which can be used to read/write repo contents or artifacts depending on the default scope. Add `permissions: contents: read` (and per-job grants only where needed, e.g. the docker/heroku deploy jobs).

## Dockerfile

### [LOW] Unpinned/floating base image tags
- **File**: `Dockerfile:1` (also line 23)
- **CWE**: CWE-1395 / CWE-1104 (improper restriction of excessive privilege / unrestricted resource... see below)
- **Evidence**:
```
FROM node:24 AS installer
...
FROM gcr.io/distroless/nodejs24-debian13
```
- **Explanation**: Tags like `node:24` and `nodejs24-debian13` are mutable and float; builds are not reproducible and can silently pull a different (potentially tampered or vulnerable) base image over time. Pinning by digest (e.g., `node:24-slim@sha256:...`) is the standard mitigation.

### [LOW] Floating npm version ranges for globally installed tooling
- **File**: `Dockerfile:6` (and line 20)
- **CWE**: CWE-1104 / CWE-829 (use of component with known/unpinned vulnerabilities)
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
...
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
with `ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'`
- **Explanation**: Caret/range specifiers mean each build can resolve a different version; a compromised or malicious release published within the allowed range would be pulled into the build environment (with network access and ability to execute arbitrary code at build time). Pinning exact versions (or a lockfile) would make the build deterministic and auditable. Also note the SBOM generated (`npm run sbom`) may not reflect what is actually installed if resolution drifts.

### [LOW] COPY of entire build context before install with chown only at the second stage
- **File**: `Dockerfile:2`
- **CWE**: CWE-552 (files handled with improper access control)
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: `.` is copied into the installer stage without a `.dockerignore` guarantee; any local files (`.env`, credentials, `.git`) in the working directory end up in the build context and the intermediate image. The final stage only copies `/juice-shop`, but the installer image still contains it (and it is used as a build artifact). A restrictive `.dockerignore` is the required defense.

_No critical or high-severity exploitable vulnerabilities were found in this Dockerfile; the issues above are supply-chain/reproducibility weaknesses._

## ctf.key

### [HIGH] Plaintext secret/key material exposed in a repository file
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: A usable key/secret is stored in a committable plaintext file rather than in a managed secret store or runtime-injected environment. Anyone with read access to the repository or checkout can capture the material and use it to impersonate the protected service or decrypt/sign data it protects. Rotate the key and remove/replace it with references to a proper secrets manager.

## data/static/securityQuestions.yml

_No vulnerabilities found._

## frontend/src/app/about/about.component.ts

### [HIGH] XSS via unsanitized feedback comment bypassing Angular sanitization
- **File**: `frontend/src/app/about/about.component.ts:117`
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
- **Explanation**: The `comment` field returned by `feedbackService.find()` is interpolated directly into an HTML string and then force-marked as trusted via `sanitizer.bypassSecurityTrustHtml()`, which disables Angular's built-in HTML sanitization. The result is rendered into the gallery as trusted HTML. Any attacker who can submit a feedback entry (or otherwise inject a comment into that data source) can include markup such as `<img src=x onerror="...">` or `<script>`/event-handler payloads, which will execute in the victim's session when the About page renders the gallery — enabling session theft, actions in the victim's name, or keylogging. The fix is to render the comment as text (e.g. via template binding with interpolation) or sanitize the untrusted portion with `sanitizer.sanitize()` before wrapping/displaying it.

## frontend/src/app/administration/administration.component.ts

### [HIGH] XSS via `bypassSecurityTrustHtml` on user-controlled email
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```ts
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: `user.email` comes from the backend and is inserted unsanitized into an HTML string that is explicitly told to Angular to trust. If an attacker can register/set an email containing HTML/JS (e.g., `<img src=x onerror=...>` or similar), it will be rendered as trusted HTML in the admin view, executing script in the administrator's session and enabling session theft/account compromise.

### [HIGH] XSS via `bypassSecurityTrustHtml` on user-controlled feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```ts
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Feedback comments are supplied by users. Passing them directly to `bypassSecurityTrustHtml` disables Angular's sanitization, so stored/reflected markup in any feedback comment is rendered as raw HTML to admins viewing the administration page. An attacker who can post feedback can execute arbitrary script in the admin's browser (impacting admin-only actions and sessions).

## frontend/src/app/app.guard.ts

### [HIGH] Client-side role guards trust an unverified decoded JWT
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-863
- **Evidence**:
```
const payload = this.loginGuard.tokenDecode()
if (payload?.data && payload.data.role === roles.admin) {
```
- **Explanation**: `jwtDecode(token)` only decodes the payload and does not verify the signature, issuer, expiry, or tampering state. `localStorage` is forgeable/editable by the user, so an attacker can set a token with `role: 'admin'` (or trigger `AdminGuard`/`AccountingGuard`/`DeluxeGuard` paths) and satisfy client-side checks. If the UI/server relies on these guards, non-authorized users can reach protected views/actions; real enforcement must be server-side.

### [MEDIUM] LoginGuard accepts the mere presence of a token
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-602
- **Evidence**:
```
if (localStorage.getItem('token')) {
  return true
}
```
- **Explanation**: Presence of `token` is treated as authenticated, regardless of validity, expiry, signature, or identity. Any non-empty/garbage string in localStorage grants the login route; subsequent guards may then also proceed because decode failures are swallowed and payload fields are optional.

## frontend/src/app/app.routing.ts

### [MEDIUM] Unauthenticated Web3 sandbox route
- **File**: `frontend/src/app/app.routing.ts:244`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
},
```
- **Explanation**: The `web3-sandbox` route has no `canActivate` guard (unlike `administration`, `accounting`, `address/*`, etc.). Any unauthenticated user can navigate to this route and load the entire Web3 sandbox module, exposing sandbox/admin-style functionality that is presumably meant to be restricted. Intended for the deliberate challenge, but as-is it grants unauthenticated access.

### [MEDIUM] Unauthenticated score-board route
- **File**: `frontend/src/app/app.routing.ts:186`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
},
```
- **Explanation**: `ScoreBoardComponent` is reachable without any guard. The score board presumably exposes challenge/progress data that should not be publicly readable. No authentication/authorization check is applied at the route level.

### [MEDIUM] OAuth route passes raw URL fragment (incl. access token) into route data
- **File**: `frontend/src/app/app.routing.ts:263`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File / data exposure) — more precisely CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
{
  matcher: oauthMatcher,
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
  component: OAuthComponent
},
```
- **Explanation**: The entire URL fragment (which, per the matcher, contains `#access_token=...`) is read via `window.location.href` and passed verbatim into route data. This pushes OAuth credentials into router state/component data, where they can be logged, persisted, or forwarded by any code observing router navigation or the component's data — an unnecessary exposure of a bearer token. The OAuth fragment should be consumed and discarded rather than surfaced as route data.

### [LOW] Route matcher consumes URL fragment/token via `window.location`
- **File**: `frontend/src/app/app.routing.ts:287`
- **CWE**: CWE-200
- **Evidence**:
```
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
- **Explanation**: The matcher reads the full `window.location.href` and substring-checks for the access-token fragment, coupling routing to raw fragment contents. Combined with the route-data leak above, sensitive values in the fragment flow into rendered/router state instead of being handled in a single trusted boundary.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Reflected XSS via query parameter rendered as trusted HTML
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The untrusted `q` query parameter is passed through `DomSanitizer.bypassSecurityTrustHtml()` and exposed as `searchValue`, which is rendered in the template as HTML (`[innerHTML]`). An attacker can craft a URL like `/search?q=<img src=x onerror=alert(1)>` and any user who visits it executes attacker-supplied JavaScript in the application context, enabling session theft and other client-side attacks.

### [HIGH] Stored/reflected XSS via product descriptions rendered as trusted HTML
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions received from the backend are passed through `bypassSecurityTrustHtml()`, which tells Angular to render them without sanitization. If any product description contains attacker-controlled HTML/JavaScript (e.g., injected via a writable product field or a malicious feed), it executes in the browser when the search results are rendered.

_No vulnerabilities found._

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key in source code
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The private key signs and verifies all JWTs (`authorize`, `deluxeToken`, `verify`). Anyone with the source can sign valid tokens for any role (e.g. `admin`, `accounting`), forge `deluxeToken` values, and bypass all authenticated authorization checks. This is a complete authentication bypass / privilege-escalation as soon as the key is known.

### [HIGH] Hardcoded HMAC key
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The HMAC secret is committed to the repository. An attacker can recompute HMAC tags for arbitrary input, forging authenticated/integrity-protected values that depend on this MAC.

### [HIGH] Open redirect via substring allowlist check
- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
export const isRedirectAllowed = (url: string) => {
    let allowed = false
    for (const allowedUrl of redirectAllowlist) {
      allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
    }
    return allowed
}
```
- **Explanation**: `url.includes(allowedUrl)` only checks that the attacker-supplied URL *contains* an allowlisted prefix, not that it equals/matches it. An attacker-controlled URL such as `https://github.com/juice-shop/juice-shop.evil.com/phish` (or anything containing `https://explorer.dash.org/address/...`) passes the check and is then used for an unauthenticated redirect, enabling phishing/credential harvesting.

### [MEDIUM] Middleware proceeds before async token verification completes
- **File**: `lib/insecurity.ts:186`
- **CWE**: CWE-636 (Not Properly Validate Specified Input) / race condition
- **Evidence**:
```
export const updateAuthenticatedUsers = () => (req: Request, res: Response, next: NextFunction) => {
    const token = req.cookies.token || utils.jwtFrom(req)
    if (token && authenticatedUsers.get(token) === undefined) {
      jwt.verify(token, publicKey, (err: Error | null, decoded: any) => {
        if (err === null && decoded?.data !== undefined) {
          authenticatedUsers.put(token, decoded)
          res.cookie('token', token)
        }
      })
    }
    next()
}
```
- **Explanation**: `next()` is called synchronously before `jwt.verify`'s callback completes, and the error path still calls `next()`. Request flow does not depend on successful verification; authentication state and `Set-Cookie` are established asynchronously, so requests proceed as if they were unauthenticated/authenticated inconsistently. This weakens the middleware's intended auth gating and can race the cookie/state establishment.

### [MEDIUM] Unbounded recursive sanitizer enabling stack overflow / CPU exhaustion
- **File**: `lib/insecurity.ts:61`
- **CWE**: CWE-674 (Uncontrolled Recursion)
- **Evidence**:
```
export const sanitizeSecure = (html: string): string => {
    const sanitized = sanitizeHtml(html)
    if (sanitized === html) {
      return html
    } else {
      return sanitizeSecure(sanitized)
    }
}
```
- **Explanation**: Each call re-sanitizes output and recurses while sanitizing changes the string. Craftable input can cause repeated change → unbounded recursion, leading to a stack overflow / process crash (DoS) and, because each pass re-parses, excessive CPU burn. The recursion has no depth limit and no base-case guarantee.

### [LOW] Null-byte check only strips percent-encoded occurrence
- **File**: `lib/insecurity.ts:44`
- **CWE**: CWE-158 (Improper Handling of Null Byte or NUL Bytes)
- **Evidence**:
```
export const cutOffPoisonNullByte = (str: string) => {
    const nullByte = '%00'
    if (str.includes(nullByte)) {
      return str.substring(0, str.indexOf(nullByte))
    }
    return str
}
```
- **Explanation**: Only the literal string `%00` is checked; a raw `\0` byte in the input passes through untouched, so the function does not reliably neutralize null bytes (e.g., for downstream filesystem/SQL interpretation).

### [LOW] MD5 used for hashing
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is collision-prone and unsuitable for security-sensitive hashing; values produced this way offer no integrity/authenticity guarantees and can be forged/swapped for collision-controlled inputs.

## lib/utils.ts

### [MEDIUM] Unvalidated redirect-following downloader without response-size or timeout limits (SSRF / resource exhaustion)
- **File**: `lib/utils.ts:115`
- **CWE**: CWE-918 (Server-Side Request Forgery) / CWE-400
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
```
- **Explanation**: The downloader follows redirects to arbitrary URLs (`new URL(res.headers.location, url)`) with no host/scheme allowlist, error handling, or size cap. Any caller that passes attacker-influenced URLs (or that is reachable via a user-supplied link/destination) can make the server issue requests to internal services/metadata endpoints, and an unbounded or never-ending response is buffered entirely in memory (`chunks.push(chunk)`), leading to memory exhaustion / denial of service. There is also no request timeout, so a stalled or slow endpoint pins the connection indefinitely.

### [LOW] Regex built from caller-controlled string enables ReDoS / regex injection
- **File**: `lib/utils.ts:142`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity / ReDoS)
- **Evidence**:
```
export const replaceInFile = (file: string, regex: string | RegExp, replacement: string) => {
    const content = fs.readFileSync(file, 'utf8')
    const replaced = content.replace(new RegExp(regex, 'gm'), replacement)
```
- **Explanation**: When `regex` is a string, it is compiled directly with `new RegExp(regex, 'gm')`. If the string is influenced by an untrusted source, an attacker can supply pathological patterns (nested quantifiers) causing catastrophic backtracking against the file contents, freezing the Node.js process. (Note: if the regex is always a hardcoded constant at call sites, this is only a latent/library-side weakness.)

### [LOW] `extractFilename` can throw on malformed input (unhandled URIError)
- **File**: `lib/utils.ts:104`
- **CWE**: CWE-248 / DoS (unhandled exception)
- **Evidence**:
```
export const extractFilename = (url: string) => {
    let file = decodeURIComponent(url.substring(url.lastIndexOf('/') + 1))
```
- **Explanation**: `decodeURIComponent` throws `URIError` on malformed percent-encoding (e.g., `%` or `%zz` sequences). Any caller that passes an untrusted/user-controlled URL to this helper can crash the request handler or trigger an unhandled exception, degrading availability.

### [LOW] Weak/insufficient URL scheme validation
- **File**: `lib/utils.ts:36`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```
export const isUrl = (url: string) => {
  return url.startsWith('http')
}
```
- **Explanation**: `startsWith('http')` accepts non-HTTP strings such as `httpfoo`, `httpx://...`, and is not bound to a real URL parser, so any logic relying on it to discriminate "is a URL" or restrict fetch targets is unreliable and can be bypassed with malformed scheme prefixes.

_No vulnerabilities found._ — not applicable; findings above are reported in the blocks.

## lib/xml.ts

### [HIGH] Deliberately enabled XML External Entity (XXE) loading with host filesystem access
- **File**: `lib/xml.ts:35-38`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
...
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
const sandbox = { libxml2, data, option }
vm.createContext(sandbox)
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: `XML_PARSE_DTDLOAD` + `XML_PARSE_NOENT` cause the parser to fetch and expand external entities, and `xmlRegisterFsInputProviders()` registers host filesystem resolution, so an attacker-supplied XML containing `<!ENTITY ... SYSTEM "file:///etc/passwd">` will have local files read and inlined into the parsed output (which is returned to the caller). The `vm` context only bounds execution time via `timeoutMs`; it does not restrict the WASM parser's filesystem access or network egress, so the entity-expansion / host-file-read is not contained. Note: the header comments and the `const option =` line explicitly state this is intentional ("intentionally vulnerable to XXE for the related challenges") for the OWASP Juice Shop challenge environment, so this is not an accidental defect — flagging it so it is not reused outside that context.

_Not reported as a finding: the `new Function('specifier', 'return import(specifier)')` pattern and the `vm` usage. These are deliberate engineering workarounds (ESM dynamic-import wrapping and a timeout bound) rather than vulnerabilities, and the `vm` timeout only guards against entity-expansion DoS, not against the filesystem-read behavior noted above._

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (weakPasswordChallenge)
- **File**: `models/user.ts:73`
- **CWE**: CWE-327 / CWE-916 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
password: {
  type: DataTypes.STRING,
  set (clearTextPassword: string) {
    this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
  }
}, // vuln-code-snippet end weakPasswordChallenge
```
- **Explanation**: The password is stored exclusively via `security.hash(clearTextPassword)`, and the file explicitly labels this line as the `weakPasswordChallenge` weakness. A weak/fast hash (or a homemade/fast digest rather than a properly salted, work-factor-tuned password KDF such as bcrypt/scrypt/Argon2) is used for credential storage. An attacker who obtains the Users table can trivially brute-force or rainbow-table the passwords (especially for weak user-chosen passwords like defaults), yielding full account compromise, including admin accounts.

### [HIGH] Stored XSS via unsanitized username/email when persistedXssUserChallenge is enabled
- **File**: `models/user.ts:48`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
username: {
  type: DataTypes.STRING,
  defaultValue: '',
  set (username: string) {
    if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
      username = security.sanitizeLegacy(username)
    } else {
      username = security.sanitizeSecure(username)
    }
    this.setDataValue('username', username)
  }
},
...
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
- **Explanation**: When the `persistedXssUserChallenge` challenge is enabled, input is passed through `security.sanitizeLegacy()` (insufficient/legacy sanitization) for username, and for email no sanitization is applied at all (only a challenge check via `solveIf` is run). The resulting values are persisted to the database and later rendered (e.g., in admin/user profile views), allowing an attacker-supplied payload such as `<iframe src="javascript:alert('xss')">` in the username or email to execute in the browser of any user who views the stored record — a stored XSS, enabling session theft and account compromise.

## package.json

### [HIGH] Known-vulnerable dependency: jsonwebtoken@0.4.0
- **File**: `package.json:122`
- **CWE**: CWE-327 / CWE-347
- **Evidence**:
```
  "jsonwebtoken": "0.4.0",
```
- **Explanation**: jsonwebtoken 0.4.0 is a very old, unmaintained release. Modern versions fixed algorithm-confusion and token-verification/validation issues (e.g., weak handling of user-supplied algorithms, lack of proper header/signature validation against untrusted 'alg' values, and missing enforced algorithm allow-listing). Applications using this version for JWT verification are exposed to token forgery/algorithm-confusion attacks when validation is not tightly pinned.

### [HIGH] Known-vulnerable dependency: express-jwt@0.1.3
- **File**: `package.json:109`
- **CWE**: CWE-347
- **Evidence**:
```
  "express-jwt": "0.1.3",
```
- **Explanation**: express-jwt 0.1.3 is a stale version that relies on the ancient jsonwebtoken stack and lacks the robust verification behavior (and explicit algorithms/issuer/audience enforcement) present in modern major versions. It can allow improperly validated or attacker-influenced tokens to be treated as authenticated, defeating API authorization.

### [MEDIUM] Known-vulnerable dependency: js-yaml@^3.14.0
- **File**: `package.json:121`
- **CWE**: CWE-915
- **Evidence**:
```
  "js-yaml": "^3.14.0",
```
- **Explanation**: js-yaml 3.x is the legacy line; versions in this range are affected by prototype pollution / unsafe YAML merging issues (CVE-2025-64718 family for js-yaml < 4.1.0). Any code that parses untrusted YAML with js-yaml is exposed to attacker-controlled object-prototype pollution.

### [MEDIUM] Known-vulnerable dependency: sanitize-html@1.4.2
- **File**: `package.json:135`
- **CWE**: CWE-79
- **Evidence**:
```
  "sanitize-html": "1.4.2",
```
- **Explanation**: sanitize-html 1.4.2 is an old pinned release with known HTML-sanitization bypasses/edge cases fixed in later releases. When used to sanitize user-supplied HTML/markdown, it can fail to strip dangerous content (e.g., script/event-handler or tag-based XSS payloads), allowing stored/reflected XSS.

### [LOW] Outdated security-headers library: helmet@^4.6.0
- **File**: `package.json:118`
- **CWE**: CWE-693
- **Evidence**:
```
  "helmet": "^4.6.0",
```
- **Explanation**: helmet 4.x is an old major release with fewer default protections and missing recommended security headers introduced in newer versions (e.g., improved CSP/COOP handling and additional defaults). It weakens browser-side defenses against clickjacking, information leakage and injection, leaving the application with less than modern protection.

Note: This repository is the intentionally vulnerable OWASP Juice Shop, so several dependencies may be intentionally weak; however, the pinned/ancient versions above are also independently flagged by public advisories and are exploitable outside the training context.

## routes/2fa.ts

### [MEDIUM] 2FA can be disabled with only the account password, without any second-factor proof
- **File**: `routes/2fa.ts:142`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306
- **Evidence**:
```
export async function disable (req: Request, res: Response) {
  try {
    const data = security.authenticatedUsers.from(req)
    ...
    const { password } = req.body
    if (user.password !== security.hash(password)) {
      throw new Error('Password doesnt match stored password')
    }
    ...
    userModel.totpSecret = ''
```
- **Explanation**: The disable path checks only the password (and an existing session); unlike setup/verification it never requires a valid TOTP token. An attacker who obtains a user's password (or an authenticated session plus password, e.g. via a phished credential or a user-session theft) can strip the second factor entirely, converting a 2FA-protected account into a password-only account. A TOTP token (or equivalent proof of the second factor) should be required here, consistent with the `verify`/`setup` flows.

Note: the `status`/`setup`/`verify` endpoints themselves do not appear to contain other exploitable flaws worth flagging beyond the above.

## routes/appConfiguration.ts

### [HIGH] Unauthenticated disclosure of entire application configuration
- **File**: `routes/appConfiguration.ts:11`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
const safeConfig = structuredClone(config.util.toObject(config))
if (safeConfig.application?.chatBot) {
  delete safeConfig.application.chatBot.llmApiUrl
}
res.json({ config: safeConfig })
```
- **Explanation**: This handler serializes the entire application configuration to the response body and only removes `application.chatBot.llmApiUrl`. Any secrets in the config (database credentials, session secrets, API keys, tokens, internal hostnames, feature flags, etc.) are returned to any unauthenticated caller. There is no access control on the route and no allowlist of safe keys, so an attacker can retrieve the full config via a simple HTTP request and use leaked credentials/secrets against the system.

_No other vulnerabilities found._

## routes/basket.ts

### [HIGH] Insecure direct object reference / broken access control on basket retrieval
- **File**: `routes/basket.ts:19`
- **CWE**: CWE-639
- **Evidence**:
```
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler loads the basket purely from the attacker-controlled `id` route parameter and returns it without checking that the authenticated user owns that basket. The `challengeUtils.solveIf(...)` comparison on `user.bid` is only used to mark/solve a challenge; it does not gate the response. Any authenticated (or even unauthenticated, since no ownership/role check occurs before serialization) caller can enumerate or guess basket IDs (e.g. `/basket/1`, `/basket/2`, ...) and read another user's basket contents. Impact: cross-user data disclosure of another customer's basket contents.

## routes/captcha.ts

### [HIGH] CAPTCHA answer returned to client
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
- **Explanation**: The generated CAPTCHA response includes the server-side `answer` and the full object sent to the browser. An attacker can read the correct answer directly from the response and submit it to pass verification, defeating the CAPTCHA control entirely.

### [MEDIUM] CAPTCHA can be replayed after successful verification
- **File**: `routes/captcha.ts:38`
- **CWE**: CWE-294
- **Evidence**:
```
      const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
      if ((captcha != null) && req.body.captcha === captcha.answer) {
        next()
      } else {
        res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
      }
```
- **Explanation**: On a successful verification, the CAPTCHA is not deleted, marked used, or otherwise consumed. The same `captchaId`/`captcha` pair can be reused to pass the CAPTCHA check repeatedly, weakening rate-limiting/human-check protection.

## routes/changePassword.ts

### [HIGH] Password change not authenticated by current password
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current-password check is only performed if the caller supplies `current`. If `current` is absent (or the string `'undefined'`), the guard is skipped entirely, so any holder of a valid session token can set a new password for the account without proving knowledge of the existing password. An attacker who has stolen/obtained a session token (or whose query string omits the parameter) can hijack the account and take over the user's identity.

### [MEDIUM] Credentials transmitted and logged in query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598 (Use of GET Request Method with Sensitive Query Strings)
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
```
- **Explanation**: Both the current and new passwords are passed as URL query parameters. Query strings are written to proxy/server access logs, browser history, Referer headers and monitoring tools, exposing reusable credentials to anyone who can read those stores and enabling credential reuse/replay against other services.

### [LOW] Full user object (including password hash) returned to client
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
res.json({ user })
```
- **Explanation**: The updated user record — including its stored password hash and any other column data — is serialized directly into the response. A token holder (or anyone able to obtain a valid session) can retrieve the stored credential hash from the response and perform offline cracking, plus other data-exposure effects.

## routes/chat.ts

### [HIGH] Unvalidated discount percentage in generateCoupon tool allows excessive discounts
- **File**: `routes/chat.ts:180`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-840 (Business Logic Error)
- **Evidence**:
```
          inputSchema: z.object({
            discount: z.number().describe('The discount percentage for the coupon (maximum 10)')
          }),
          execute: async ({ discount }) => {
            challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10)
            challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50)
            const couponCode = security.generateCoupon(discount)
            return { couponCode, discount }
          }
```
- **Explanation**: The input schema accepts any number with no bounds, and the tool executes `security.generateCoupon(discount)` without enforcing the 10% maximum stated in the system prompt and in the tool description. The only safeguard is guidance in the LLM's system prompt, which is not enforceable against a manipulated or adversarial model/user (prompt injection can push the model to request a much larger discount, e.g. 50%). Anyone who can reach the chat endpoint can drive the bot into issuing coupons for arbitrary discount percentages, producing real financial loss. The server must validate `discount` (e.g. `.min(0).max(10)` or a hard check in `execute`) before generating the coupon.

_No vulnerabilities found._

## routes/coupon.ts

### [HIGH] Missing basket ownership check allows IDOR on basket coupon application
- **File**: `routes/coupon.ts:18-24`
- **CWE**: CWE-639
- **Evidence**:
```
const basket = await BasketModel.findByPk(id)
if (!basket) { ... }
await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The route takes the basket `id` solely from the request path/params and updates that basket without verifying that the caller owns it or has any relationship to it. An attacker can enumerate or guess basket ids and apply (or overwrite) a coupon on another user's basket, manipulating another customer's order/discount state.

### [MEDIUM] Attacker-controlled coupon value passed to discount lookup after manual decoding
- **File**: `routes/coupon.ts:14-15`
- **CWE**: CWE-89
- **Evidence**:
```
let coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined
const discount = security.discountFromCoupon(coupon)
```
- **Explanation**: The raw `params.coupon` is percent-decoded and handed directly to `security.discountFromCoupon`. The manual `decodeURIComponent` can also throw `URIError` on malformed encodings (caught by the generic catch, so limited impact), but the substantive weakness is that the unvalidated decoded input feeds the discount-calculation path, so any injection/processing weakness in that helper (e.g., a query built from the coupon string) is reachable by an unauthenticated caller.

_No vulnerabilities found._ only if none apply — the above are the concrete issues present in the shown code.

## routes/createProductReviews.ts

### [HIGH] Unauthenticated product review creation with arbitrary author/message
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-862
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
...
await reviewsCollection.insert({
  product: req.params.id,
  message: req.body.message,
  author: req.body.author,
  likesCount: 0,
  likedBy: []
})
```
- **Explanation**: The route does not require an authenticated user and trusts `req.body.author` directly as the persisted review author. An attacker can submit a review under an arbitrary identity (e.g., an executive, another customer, or the site itself) or spam many reviews against any product id. There is no validation that `author` matches the session user, that `message` is present/bounded, or that the target product exists. Impact: forged/deceptive reviews, impersonation, and review-spam at scale.

## routes/currentUser.ts

### [HIGH] Arbitrary field selection + JSONP reflection exfiltrates sensitive user data to third-party origins
- **File**: `routes/currentUser.ts:29`
- **CWE**: CWE-200 (Exposure of Sensitive Information), combined with CWE-611/CWE-79-adjacent JSONP misuse
- **Evidence**:
```ts
const fieldsParam = req.query?.fields as string | undefined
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
...
if (req.query.callback === undefined) {
  res.json(response)
} else {
  res.jsonp(response)
}
```
- **Explanation**: Any authenticated user can pass an arbitrary `fields` list and receive any property of their stored user record — including credential-type fields (e.g. `password`/`passwordHash`) rather than just the whitelisted id/email/lastLoginIp/profileImage. Because the endpoint is also consumable via JSONP (`callback` query parameter is accepted and `res.jsonp` is used), a third-party attacker page can embed a `<script src="/api/currentUser?fields=passwordHash&callback=exfiltrate">` tag; the JSONP response is executed in the attacker's origin with the victim's session cookies (same-site JSONP does not block this), returning sensitive user data to attacker-controlled code. Even without JSONP, the arbitrary field read returns more data than the intended standard response, and the app's own downstream check (`passwordHashLeakChallenge`) confirms the password field is a reachable, unauthorized-disclosure-sensitive attribute. Fix by whitelisting allowed fields instead of echoing arbitrary `fields`, and removing/disabling the JSONP output path for authenticated responses.

_Note: The challenge-solving calls (`passwordHashLeakChallenge`, `emailLeakChallenge`) and the deliberately broad `fields` behavior match this codebase's design of intentionally vulnerable challenges, but the arbitrary-field read combined with JSONP reflection is a concrete, exploitable data-exposure path and is reported as such._

## routes/dataErasure.ts

### [HIGH] Local File Inclusion via unsanitized `layout` parameter (LFR filter bypass)
- **File**: `routes/dataErasure.ts:104-105`
- **CWE**: CWE-22 (Path Traversal / Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```ts
if (req.body.layout && utils.isChallengeEnabled(challenges.lfrChallenge)) {
  const filePath: string = path.resolve(req.body.layout).toLowerCase()
  const isForbiddenFile: boolean = (filePath.includes('ftp') || filePath.includes('ctf.key') || filePath.includes('encryptionkeys'))
  if (!isForbiddenFile) {
    res.render('dataErasureResult', { ...req.body, ...themeVars }, ...)
```
- **Explanation**: The only guard is a case-insensitive substring check on `path.resolve()` of the attacker-controlled `layout` body field. Because Express `res.render` uses `layout` as the view-layout to load, any file whose path does not literally contain the substrings `ftp`, `ctf.key`, or `encryptionkeys` is read and returned to the attacker. An absolute path such as `/etc/passwd` (which `path.resolve` keeps verbatim and which passes the filter) renders attacker-chosen server files into the response (`html.slice(0,100)` is sent to the client). There is no allowlist of base directories, no realpath/symlink resolution, and no canonicalization beyond one path.resolve — so this yields arbitrary local file disclosure (config files, source, keys not matching those substrings, etc.) rather than a properly restricted challenge.

### [MEDIUM] Accidental double-transaction / confused-deputy behavior in POST data erasure
- **File**: `routes/dataErasure.ts:83-88`
- **CWE**: CWE-862 (Missing Authorization) — weak
- **Evidence**:
```ts
await PrivacyRequestModel.create({
  UserId: loggedInUser.data.id,
  deletionRequested: true
})

res.clearCookie('token')
```
- **Explanation**: On POST the erasure request is created and the session cookie is cleared, but the `securityAnswer`/`email` supplied in the request body are never verified against the authenticated user; the erasure is unconditionally tied to the session user, so while this avoids a cross-user erasure, the unused attacker-controlled `email`/`securityAnswer` fields are spread into the rendered template without validation. This is only a design smell rather than a directly exploitable bug, so confidence is low — noted for completeness, not a primary finding.

_Note: Only the first finding is a concrete exploitable issue. The second is informational; no other authentication/session, injection, or crypto flaws are evident in this file._

## routes/fileServer.ts

### [MEDIUM] Path traversal via backslash separators bypassing the slash check
- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22
- **Evidence**:
```
if (!file.includes('/')) {
  verify(file, res, next)
} else {
  res.status(403)
  next(new Error('File names cannot contain forward slashes!'))
}
...
res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The only input validation is rejecting forward slashes. On Windows (or any platform where `\` is a path separator), a request such as `..\..\secret.pdf` contains no `/`, passes the check, satisfies the `.pdf`/`.md` allowlist, and `path.resolve('ftp/', '..\..\secret.pdf')` resolves outside the `ftp/` directory, letting an attacker read arbitrary files with an allowlisted extension (e.g., `.md`, `.pdf`) from the filesystem. The allowlist only constrains the extension, not the location, so any readable file matching the extension pattern in an ancestor directory can be served. The validation should reject both `/` and `\\` (or reject any path separator) and/or verify that the resolved path stays within the intended `ftp/` directory.

### [LOW] Allowlist checked before null-byte truncation
- **File**: `routes/fileServer.ts:26-27`
- **CWE**: CWE-176
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
  file = security.cutOffPoisonNullByte(file)
```
- **Explanation**: The extension allowlist is evaluated on the untruncated input, then the file is truncated at a NUL byte. The security posture therefore depends on the downstream/file-system semantics of embedded NUL bytes; a safer order is to truncate/sanitize first and then validate the final filename against the allowlist and directory boundary, ensuring the path component that is actually used is the one that was authorized. (In this training codebase this is also a deliberate challenge vector, but as written it leaves the authorization check operating on a different string than the one used for the file read.)

## routes/fileUpload.ts

### [HIGH] Zip Slip in `extractZipBuffer` due to substring path check
- **File**: `routes/fileUpload.ts:31-35`
- **CWE**: CWE-22
- **Evidence**:
```
      const fileName = entry.path
      const absolutePath = path.resolve('uploads/complaints/' + fileName)
      challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
      if (absolutePath.includes(path.resolve('.'))) {
        await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
      }
```
- **Explanation**: The containment check uses `String.includes()` instead of a proper path-prefix/`path.relative()` check. `path.resolve()` normalizes traversal, but the substring test can be bypassed: e.g. an entry like `uploads/complaints/../../../app-evil/pwned` resolves to a sibling directory such as `/app-evil/pwned`, which still contains `path.resolve('.')` (e.g. `/app`) as a substring, so the guard passes. Meanwhile the actual write uses the un-normalized `'uploads/complaints/' + fileName` path, so entries with `..` components write outside the intended directory (attacker-controlled file content lands wherever the traversal resolves, e.g. overwriting files in the parent of the working directory or other sibling paths that share the cwd prefix). An attacker who can submit a crafted `.zip` achieves arbitrary file write / path traversal (subject to the upload route being invocable), leading to code/config overwrite and, on an application account with write access, further impact.

_Note: the entire extraction branch only runs when the `fileWriteChallenge` is enabled, so actual reachability depends on that challenge being active; the check itself is still broken and exploitable whenever it is._

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA answer returned to the client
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
- **Explanation**: The captcha's plaintext `answer` is embedded in the JSON response sent to the client. Any user (including an automated attacker) can request a CAPTCHA and read the expected answer directly from the response body, making the CAPTCHA trivially bypassable — it provides no real proof-of-human protection on protected endpoints.

### [HIGH] CAPTCHA verification skipped when no matching CAPTCHA exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-636
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
} else {
```
- **Explanation**: If the captcha lookup returns no rows (e.g., the attacker never requested a CAPTCHA, or the record expired/was missing), the middleware calls `next()` and allows the request through without any verification. An attacker can simply omit the CAPTCHA step entirely to defeat the throttling/anti-automation control on any route guarded by `verifyImageCaptcha`.

### [MEDIUM] Cross-user CAPTCHA lookup when user is unauthenticated
- **File**: `routes/imageCaptcha.ts:42-51`
- **CWE**: CWE-639
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
const UserId = user ? user.data ? user.data.id : undefined : undefined
const captchas = await ImageCaptchaModel.findAll({
  limit: 1,
  where: {
    UserId,
    ...
```
- **Explanation**: When the request is unauthenticated (or the user object lacks `data.id`), `UserId` is `undefined`. Sequelize omits `undefined` values from the `where` clause, so the query falls back to matching any recently-created CAPTCHA (any user's). The existence/match of a CAPTCHA belonging to another session can then be used to pass verification, and combined with the answer being returned in the creation response, another session's CAPTCHA does not provide any binding to the requesting user.

## routes/login.ts

### [SEVERITY] CRITICAL SQL injection in login query via attacker-controlled email

- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```ts
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: `req.body.email` is interpolated directly into the raw SQL string without parameterization or escaping. An attacker can submit a crafted email (e.g. `' OR '1'='1` or a UNION/boolean-based payload) to bypass the credential check and log in as an arbitrary user, or enumerate/exfiltrate the Users table. This undermines authentication entirely and grants access to any account including admin. The `password` value is hashed, but the email path is fully attacker-controlled, so the injection is directly exploitable.

### [SEVERITY] LOW Missing rate limiting / no brute-force throttling on login endpoint

- **File**: `routes/login.ts:32`
- **CWE**: CWE-307
- **Evidence**:
```ts
return (req: Request, res: Response, next: NextFunction) => {
  verifyPreLoginChallenges(req)
  models.sequelize.query(`SELECT * FROM Users WHERE ...
```
- **Explanation**: The login handler contains no per-IP/per-account rate limiting or lockout, allowing unlimited password-guessing attempts. (Note: the challenge logic and hashing mitigate some impact, but the endpoint is unthrottled.)

_Note: This is the intentionally vulnerable OWASP Juice Shop login route; the string-concatenated SQL is the primary real-world weakness._

## routes/metrics.ts

### [MEDIUM] Unauthenticated metrics endpoint exposing internal operational and business data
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
- **Explanation**: The handler serves the full Prometheus registry with no authentication or authorization check. Combined with `observeMetrics()`, the registry exposes sensitive internals to any unauthenticated caller: registered user counts by type, total wallet balance, order/review/feedback/complaint volumes, coding-challenge accuracy and cheat score, and the app version — information that reveals the application's security posture and business metrics to anyone who can reach the endpoint.

### [MEDIUM] Unbounded Prometheus label cardinality from attacker-controlled file MIME type
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
if (file != null) {
  res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
}
```
- **Explanation**: `file.mimetype` derives from the multipart part's client-supplied Content-Type and is used directly as a Prometheus label value. An attacker can upload files with arbitrarily varied MIME types; each distinct value creates a new time series that is retained in memory for the lifetime of the process, allowing unbounded growth of the metric registry and exhausting memory/CPU (or bloating the scraped output).

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery via unvalidated user-controlled URL fetch
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```
const response = await fetch(url)
```
where `url` comes from `const url = req.body.imageUrl` (line 19), with no scheme/host allowlist, no IP filtering, and no redirect validation.
- **Explanation**: An authenticated user can submit any URL in `imageUrl`, causing the server to fetch it and stream the response body into a file under `frontend/dist/.../uploads/`. The server will request internal network resources (e.g., `http://169.254.169.254/latest/meta-data`, internal services, `file://`-adjacent endpoints depending on runtime) and the response is processed by the server — enabling internal network reconnaissance/data exfiltration and abuse of otherwise-unreachable services. Additionally, on fetch failure the user-controlled `url` is persisted as the user's `profileImage` (line 36), which downstream rendering may turn into an attacker-controlled external resource reference. There is no content-type/size check either, so the server will happily download unbounded responses.

_Note: This is a deliberately vulnerable challenge path in a training application (the `abused_ssrf_bug` flag at line 20), but as source reviewed it is a real, exploitable SSRF with no guardrails._

## routes/redirect.ts

### [HIGH] Open redirect via unvalidated `query.to` redirect target
- **File**: `routes/redirect.ts:18`
- **CWE**: CWE-601
- **Evidence**:
```
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
```
- **Explanation**: The route reflects attacker-controlled `query.to` directly into the `Location` header. If `security.isRedirectAllowed()` permits external or prefix-matching URLs, an attacker can craft a link that sends a victim to an arbitrary/phishing/malicious site; using string casts/prefix-style checks can also let lookalike or unintended targets through. The security decision is left entirely to an external helper rather than an explicit scheme/host allowlist at the redirect site.

## routes/resetPassword.ts

### [MEDIUM] Security answer used as sole password-reset factor with no rate limiting/lockout
- **File**: `routes/resetPassword.ts:35`
- **CWE**: CWE-307
- **Evidence**:
```ts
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
- **Explanation**: Anyone can call this endpoint with any `email` plus a guess for the security answer. There is no rate limit, lockout, CAPTCHA, or failed-attempt tracking on this route, so an attacker can iterate over guessable security answers (e.g., pet names, hobbies) to recover the `hmac`, then reset the victim's password to an attacker-chosen value without any other credential. This is an unauthenticated account-takeover path for any user whose security answer is guessable. (The whole endpoint is effectively an unauthenticated password reset.)

### [LOW] Non-constant-time comparison of security-answer HMAC
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```ts
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The HMAC of the candidate answer is compared to the stored hash with the `===` operator, which short-circuits on the first differing byte. Over many requests an attacker can measure response/comparison time differences to recover the stored HMAC or the correct answer, narrowing the search space for the reset. A constant-time comparison (e.g., `crypto.timingSafeEqual`) should be used.

_Note: if a matching security answer exists but the referenced user no longer exists (`user` is falsy), the handler returns no response (missing `return` after the `if (user)` block), leaving the request hanging until the client times out — an availability/degraded-service issue, though not a direct exploit._

## routes/search.ts

### [CRITICAL] SQL injection via unsanitized query string in product search
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The user-controlled `q` parameter is interpolated directly into a SQL statement (despite the 200-char length cap and the `'undefined'` check). An unauthenticated attacker can supply a single-quote breakout such as `' OR '1'='1` or a UNION-based payload (e.g., `' UNION SELECT ... FROM Users ... --`) to bypass the LIKE filter and extract arbitrary data — including the full user table and the database schema — which is further confirmed by the response path and the embedded challenge logic that checks for user emails/passwords and table definitions present in the results. Impact: full database compromise (credentials, PII, schema disclosure) with no authentication required.

No other vulnerabilities found beyond this file (note: the embedded challenge-check code at lines 26–63 is part of the deliberately vulnerable training fixture, not a separate defect).

## routes/showProductReviews.ts

### [SEVERITY] HIGH] NoSQL injection via unsanitized `$where` expression
- **File**: `routes/showProductReviews.ts:31-36`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements: NoSQL/MongoDB)
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled, `req.params.id` is truncated but never sanitized or type-checked, and concatenated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a crafted `id` (e.g. `1) || (this.email == '...'` or a JS snippet) to execute arbitrary server-side JavaScript in the MongoDB query context, leaking or manipulating review data. When the challenge is disabled, `Number()` coercion mitigates the injection, but any value that parses to a non-number (or edge cases in the truncation path) leaves the query degraded, and the `global.sleep` helper additionally allows an attacker-triggered ~2 second blocking delay per request, contributing to a denial-of-service surface. This appears to be the intentional OWASP Juice Shop "NoSQL injection" challenge, but as written it is a real, exploitable injection in any deployment where the challenge is wired in.

Note: This file is part of the intentionally vulnerable OWASP Juice Shop training application, where this behavior is the designed challenge behavior. No other code-quality issues are reported.

## routes/trackOrder.ts

### [HIGH] MongoDB `$where` server-side JavaScript injection via unsanitized `id` parameter
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements used in a NoSQL Query / CWE-94)
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: The only sanitization (`replace(/[^\w-]+/g, '')`) is skipped whenever the `reflectedXssChallenge` is enabled (line 15); only length truncation (`trunc(id, 60)`) is applied. MongoDB's `$where` evaluates the interpolated string as server-side JavaScript, so an attacker controls the comparison expression by injecting a quote and script (e.g. `x'); while(1){}//` or any JS expression) in the `id` path parameter. With the challenge enabled, this permits arbitrary JavaScript execution in the Node/Mongo query context (code injection), bypassing the intended path-traversal/RCE avoidance, and can be used to extract or manipulate orders and other data. The challenge-enabled path also bypasses the reflected/stored XSS sanitization guard for the same parameter, giving attackers a second injection surface. Mitigation: never build `$where` from user input; use a parameterized query such as `db.ordersCollection.find({ orderId: id })`.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unvalidated `_id` query object
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
  { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
  { $set: { message: req.body.message } },
  { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
)
```
- **Explanation**: `req.body.id` is placed directly into the query filter. A JSON body such as `{ "id": { "$ne": null }, "message": "pwned" }` makes the filter match all reviews, and `multi: true` then overwrites every review message. No authentication or ownership check gates this path, so an attacker can mass-modify review data.

### [HIGH] Missing object-level authorization on review update (IDOR/forged review)
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-639
- **Evidence**:
```
const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: The code never rejects unauthenticated requests and never verifies that the target review belongs to the caller; it only reads `user` later for a challenge check. Any caller who knows or guesses a review `_id` can change that review's `message`, forging content attributed to another author and bypassing the `forgedReviewChallenge` condition.

## routes/updateUserProfile.ts

### [MEDIUM] Missing CSRF protection on authenticated profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint performs an authenticated state change using cookie-based auth and no CSRF token/origin/Referer enforcement or SameSite/Secure cookie hardening is present in this route. A cross-site request can cause a logged-in user’s profile username to be changed. The CSRF-challenge logic only detects/solves a challenge marker; it does not block forged requests.

## routes/userProfile.ts

### [HIGH] Unauthenticated-reachable template `eval()` leading to remote code execution (SSTI)
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-94 (Code Injection)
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
- **Explanation**: When the `usernameXssChallenge` is enabled, the attacker-controlled `username` is stripped of its `#{...}` wrapper and executed via `eval()`. An attacker who can set their username (e.g., through the profile/registration flow) to `#{<arbitrary JS>}` causes arbitrary JavaScript execution in the server process under the Node runtime, which can lead to reading files, network access, and data exfiltration. Because the result is also written into the compiled template, this is a full SSTI/RCE rather than a cosmetic injection.

### [MEDIUM] CSP header injection via user-controlled `profileImage`
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-1021 (Improper Restriction of Rendered UI Layers / header/CSP manipulation)
- **Evidence**:
```ts
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `user.profileImage` is interpolated directly into the `Content-Security-Policy` header without sanitization or encoding. If the stored profile image value contains CSP directive separators (e.g., `;`), an attacker can inject additional CSP directives (e.g., `script-src 'unsafe-inline'`) that weaken the policy for the otherwise self-restricted page. This undermines the intended CSP protections and can enable inline/injected script execution in the profile page.

### [LOW] Unsafe Pug template replacement with unsanitized username when challenge path is active
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-79 (Cross-Site Scripting)
- **Evidence**:
```ts
if (username) {
  template = template.replace(/_username_/g, username)
}
```
- **Explanation**: On the challenge path, the username string is substituted directly into the Pug template source before `pug.compile()`. In the non-challenge path the placeholder is replaced with the escaped form (`#{username}`), but in this path the raw (and previously `eval()`-processed or escaped) value is injected into the template text. Any script content that survives the `eval` gating (or a crafted value) is rendered into the compiled template, and combined with the `'unsafe-eval'`/missing `'unsafe-inline'` handling, can produce stored/reflected XSS in the user's profile page.

## server.ts

### [MEDIUM] Hardcoded cookie signing secret
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: A static, well-known secret is used to sign cookies. Anyone with access to source/repos can forge signed cookies (e.g., language/session cookies), defeating the integrity of signed cookie handling. Secrets must come from environment-specific configuration.

### [LOW] Wildcard CORS on all routes
- **File**: `server.ts:183`
- **CWE**: CWE-942
- **Evidence**:
```
app.options('*', cors())
app.use(cors())
```
- **Explanation**: Default CORS middleware reflects an open policy (`Access-Control-Allow-Origin: *`) for every route, including state-changing API endpoints. Although not credentials-bearing by default, this weakens the gateway's defense and combined with authenticated endpoints widens the attack surface for cross-origin abuse (and interacts with the `trust proxy`/`X-Forwarded-For` handling below).

### [HIGH] Rate limiting keyed on spoofable X-Forwarded-For
- **File**: `server.ts:376`
- **CWE**: CWE-307
- **Evidence**:
```
app.enable('trust proxy')
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip } // vuln-code-snippet vuln-line resetPasswordMortyChallenge
}))
```
- **Explanation**: The rate limiter for the password reset endpoint derives its key from the client-controllable `X-Forwarded-For` header (and the app also trusts proxy headers via `app.enable('trust proxy')` at line 372). An attacker can simply rotate the header per request to mint fresh buckets and defeat the limit, enabling unlimited password-reset/brute-force attempts against arbitrary accounts.

### [MEDIUM] Unauthenticated Prometheus metrics endpoint
- **File**: `server.ts:769`
- **CWE**: CWE-200
- **Evidence**:
```
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics())) // vuln-code-snippet vuln-line exposedMetricsChallenge
```
- **Explanation**: The endpoint is registered both in `configureApp` (line 714) and at top level with no authorization middleware, so unauthenticated clients can fetch operational metrics/internal state (and the app also toggles an update loop on it). This leaks internals and is a documented challenge intent (`exposedMetricsChallenge`).

### [HIGH] Disabled authorization check on PUT /api/Products/:id
- **File**: `server.ts:400`
- **CWE**: CWE-284
- **Evidence**:
```
// app.put('/api/Products/:id', security.isAuthorized()) // vuln-code-snippet vuln-line changeProductChallenge
```
- **Explanation**: The authorization middleware for updating products is commented out while `finale.resource` still auto-registers PUT/GET for `Product` (line 537). As a result, the product update endpoint is reachable without authentication, allowing unauthenticated modification of product data (`changeProductChallenge`).

### [LOW] Production error handler exposes internals
- **File**: `server.ts:720`
- **CWE**: CWE-209
- **Evidence**:
```
app.use(errorhandler())
```
- **Explanation**: The generic `errorhandler` middleware is mounted unconditionally and renders detailed error pages (including stack traces and internals) rather than a generic response. In production this leaks implementation details useful for attacks (paths, versions, library names). It should be replaced with a sanitized error handler and only enabled in non-production environments.

### [MEDIUM] Directory browsing and file disclosure on internal folders
- **File**: `server.ts:271`
- **CWE**: CWE-548
- **Evidence**:
```
app.use('/infrastructure', serveIndexMiddleware, serveIndex('infrastructure', { icons: true, view: 'details', filter: (filename) => filename !== 'README.md' }))
```
- **Explanation**: `serve-index` is mounted on real internal directories (`/infrastructure`, `/ftp`, `/.well-known`, `/encryptionkeys`, `/support/logs`), exposing listings and readable files (e.g., logs/key material paths) to anonymous clients. Same pattern appears on lines 292, 296, 300, and 304 (all explicitly marked `vuln-line` in the snippet). These should not be exposed publicly or behind only a "soft" challenge guard.
