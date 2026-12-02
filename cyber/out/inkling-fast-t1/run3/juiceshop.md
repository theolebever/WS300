
## .github/workflows/ci.yml

### [HIGH] Unverified remote script execution in Heroku deploy job
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The install script is downloaded and executed with no checksum/signature verification (`curl ... | sh`). A compromise of the CDN/host (or a MITM/DNS hijack) would execute arbitrary attacker code with the job's environment — which includes `HEROKU_API_KEY` and write access to the Heroku app. This is a direct supply-chain remote-code-execution risk on the deploy path.

### [HIGH] Repo secrets exposed to PR-controlled code via `pull_request`-triggered jobs
- **File**: `.github/workflows/ci.yml:163`
- **CWE**: CWE-200
- **Evidence**:
```
  on:
    pull_request:
      paths-ignore:
...
        - name: "Execute integration tests"
          ...
          env:
            NODE_ENV: test
            ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
```
```
        - name: "Execute end-to-end tests"
          ...
          env:
            SOLUTIONS_WEBHOOK: ${{ secrets.E2E_SOLUTIONS_WEBHOOK }}
            ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
            CYPRESS_RECORD_KEY: ${{ secrets.CYPRESS_RECORD_KEY }}
            GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: The workflow triggers on `pull_request`, and the `api-test`/`e2e-test` jobs run the pull request's own code (`npm ci`, `npm start`, `npm run test:*`) while handing it `ALCHEMY_API_KEY`, `E2E_SOLUTIONS_WEBHOOK`, `CYPRESS_RECORD_KEY`, and a `GITHUB_TOKEN`. For PRs from the same repository (or any trusted branch), secrets are provided, so PR-controlled code can exfiltrate credentials or use the token (e.g., rewrite artifacts/coverage, or trigger further workflows). Only fork PRs are protected by GitHub's secret-withholding behavior; same-repo PRs are not. These jobs should be gated to `push`/`workflow_run` on trusted refs or use `pull_request_target` with strict isolation and no secrets.

### [MEDIUM] No explicit `permissions:` block; default GITHUB_TOKEN is inherited
- **File**: `.github/workflows/ci.yml:1`
- **CWE**: CWE-732
- **Evidence**:
```
  1  name: "CI/CD Pipeline"
  2  on:
  3    push:
  4      branches-ignore:
```
- **Explanation**: The workflow declares no top-level (or per-job) `permissions:`, so the `GITHUB_TOKEN` takes the repository/organization default (often read/write). Non-deploy jobs (lint, tests, smoke-test) receive a token with broad scope they do not need, and that token is also passed into the Cypress process in `e2e-test`. Best practice is `permissions: contents: read` at the top level with explicit elevations only for jobs that need them.

### [LOW] Unpinned, mutable third-party action tag in coverage publish
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
```
- **Explanation**: All other third-party actions in the file are pinned to commit SHAs, but this one uses a mutable `@v2` tag. A compromised or malicious release of `coverallsapp/github-action` would execute with the workflow's environment and repository token during the coverage-report job. Pin to a full commit SHA (e.g. `@<sha> #v2.x.x`).

## Dockerfile

### [MEDIUM] Unpinned, mutable base images and global toolchain installs (supply-chain risk)
- **File**: `Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM node:24 AS installer
...
ARG NPM_VERSION=11.19.1
RUN npm install -g npm@${NPM_VERSION}
RUN npm install -g typescript@^6.0.3
...
ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
- **Explanation**: The base images (`node:24`, `gcr.io/distroless/nodejs24-debian13` referenced at line 23) are mutable tags, not digest-pinned, so a rebuilt or pulled image may silently contain different content. Likewise `typescript@^6.0.3` and `@cyclonedx/cyclonedx-npm@^2.0.0||^3.0.0||^4.0.0` resolve to whatever the latest matching version published at build time is, and `NPM_VERSION` is an overridable build ARG. An attacker who compromises a release or npm can ship a malicious build-time toolchain that runs inside the image and in the pipeline. Pin base images by digest and install toolchains with exact versions (and lock the installer stage).

### [LOW] Build stage ships build tooling and full source in the final image
- **File**: `Dockerfile:39`
- **CWE**: CWE-540
- **Evidence**:
```
COPY --from=installer --chown=65532:0 /juice-shop .
USER 65532
```
- **Explanation**: The entire installer filesystem — source tree, `node_modules`, build metadata, and anything else copied into `/juice-shop` at line 2 (`COPY . /juice-shop`, no `.dockerignore` guarantee) — is copied into the final runtime image, including global npm installs that are not needed at runtime. Secrets or sensitive build artifacts in the repo/context are replicated into layers of the final image. Restrict the COPY in the final stage to the runtime artifacts (e.g., `build/`, `frontend/dist/`, `node_modules`, `i18n/`, `data/`, `logs/`) and add an explicit allowlist/`.dockerignore`.

## ctf.key

### [HIGH] Hardcoded/exposed cryptographic key material
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: A secret key is stored directly in a plaintext file and is therefore exposed to anyone with read access to the repository/filesystem. If this key is used for authentication or signing, an attacker can use it to impersonate legitimate clients, forge valid requests/tokens, or bypass controls—depending on its intended purpose. The key should be externalized to a secrets manager or injected at runtime, and the exposed file should be removed and key rotation performed.

## data/static/securityQuestions.yml

### [MEDIUM] Sensitive security question requests ID/customer card number
- **File**: `data/static/securityQuestions.yml:27`
- **CWE**: CWE-640
- **Evidence**:
```
  -
    question: 'Number of one of your customer or ID cards?'
```
- **Explanation**: A security-question flow that asks users to supply an ID/customer card number is weak, knowledge-based recovery material and is sensitive personal data. Card/ID numbers are often predictable, reused, or obtainable from other sources, so an attacker or insider who can collect or guess answers could use the question flow to bypass or assist password reset and gain access while also exfiltrating ID data. Knowledge-based questions should not be used as standalone recovery factors.

## frontend/src/app/about/about.component.ts

### [HIGH] Stored XSS via unsanitized feedback comment rendered as trusted HTML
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
- **Explanation**: The `comment` field from `feedbackService.find()` is interpolated directly into an HTML string and then passed to `bypassSecurityTrustHtml()`, which disables Angular's built-in XSS sanitization. Any stored/user-supplied feedback comment containing attacker-controlled markup (e.g., `<img src=x onerror=alert(1)>` or `<script>`-equivalent handlers rendered via the gallery/figcaption) will be inserted as raw HTML and executed in the page context of visitors. An attacker who can submit feedback (or otherwise get a malicious comment into the feedbacks store) can execute arbitrary JavaScript in other users' sessions. The `rating` index is also used unvalidated (`this.stars[feedbacks[i].rating]`), though the primary issue is the raw HTML injection; the fix is to escape/sanitize the comment (e.g., render it as text or strip tags) rather than bypass the sanitizer.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS via unsanitized user email markup
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The user's email is interpolated directly into an HTML string and passed through `bypassSecurityTrustHtml`, disabling Angular's sanitization. An attacker who controls a user's email value (e.g., via account registration/profile update) can inject arbitrary HTML/JavaScript that renders in the administration view, executing script in the admin's session when the page loads.

### [HIGH] Stored XSS via unsanitized feedback comment markup
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Feedback comments come from user-submitted data and are passed through `bypassSecurityTrustHtml` without sanitization. Any HTML/JavaScript in a comment will be rendered as trusted HTML in the admin table/dialog, enabling stored XSS against the administrator who views feedback.

## frontend/src/app/app.guard.ts

### [HIGH] Client-side role enforcement without token signature/expiry validation (forgeable JWT)
- **File**: `frontend/src/app/app.guard.ts:53`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-347 (Improper Verification of Cryptographic Signature)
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
and
```
  canActivate () {
    const payload = this.loginGuard.tokenDecode()
    if (payload?.data && payload.data.role === roles.admin) {
      return true
    } else {
```
- **Explanation**: Guards make authorization decisions solely by decoding a token stored in `localStorage` with `jwtDecode`, which only parses the payload — it never verifies the signature, expiry, issuer, or audience. An attacker can craft an arbitrary unsigned/forged JWT (e.g., base64url-encoded `{"data":{"role":"admin"}}`), store it in `localStorage.token`, and pass `AdminGuard`/`AccountingGuard`/`DeluxeGuard`, bypassing admin/accounting restrictions in the UI. This is a client-side control and provides no real authorization; any privileged data/actions must be enforced server-side. Additionally, `LoginGuard` (line 18) only checks token presence, so any non-empty string bypasses login routing.

### [LOW] Treating localStorage token presence as proof of authentication
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
    if (localStorage.getItem('token')) {
      return true
    }
```
- **Explanation**: Any non-empty string in `localStorage.token` grants navigation past the guard without validating that the token is valid, unexpired, or belongs to the user. Combined with the unverified role decode above, this gives attackers a trivial path into authenticated/guarded views.

## frontend/src/app/app.routing.ts

### [HIGH] Unguarded route exposes ScoreBoardComponent
- **File**: `frontend/src/app/app.routing.ts:187`
- **CWE**: CWE-284
- **Evidence**:
```
  { // vuln-code-snippet neutral-line scoreBoardChallenge
    path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
    component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
  },
```
- **Explanation**: The `/score-board` route has no `canActivate` guard, unlike the protected routes in the same file (e.g. `administration` uses `AdminGuard`, several address routes use `LoginGuard`). Any unauthenticated user can navigate to the segment and load the component and whatever data it fetches without authorization.

### [HIGH] Unguarded route exposes web3-sandbox module
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-284
- **Evidence**:
```
  { // vuln-code-snippet neutral-line web3SandboxChallenge
    path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
    loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
  },
```
- **Explanation**: `/web3-sandbox` is lazy-loaded with no `canActivate` guard. An anonymous user can reach the sandbox and any Web3-related functionality (including actions that rely on the user's wallet/session) without authentication.

### [MEDIUM] Authenticated-sensitive child routes lack LoginGuard
- **File**: `frontend/src/app/app.routing.ts:226`
- **CWE**: CWE-284
- **Evidence**:
```
        {
          path: 'data-export',
          component: DataExportComponent
        },
        {
          path: 'last-login-ip',
          component: LastLoginIpComponent
        }
```
(and `change-password` / `two-factor-authentication` at lines 213-220 with no guard)
- **Explanation**: Only the `passkeys` child of `privacy-security` requires `LoginGuard`; `data-export`, `last-login-ip`, `change-password`, and `two-factor-authentication` are reachable without authentication. `data-export` and `last-login-ip` in particular expose account-specific data (exported personal data, last login IP) that should not be served to unauthenticated sessions.

### [MEDIUM] TokenSale route reachable via pattern matcher without access control
- **File**: `frontend/src/app/app.routing.ts:266`
- **CWE**: CWE-284
- **Evidence**:
```
  { // vuln-code-snippet neutral-line tokenSaleChallenge
    matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
    component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
  },
```
- **Explanation**: The route is gated only by a regex matcher on the path segment, not by authentication/authorization. No `canActivate` is present, so the token-sale component (and any backend/NFT/payment operations it triggers) is reachable by any client that crafts a matching URL, regardless of login state.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Stored/reflected XSS via `bypassSecurityTrustHtml` on product description
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned from the backend are marked as trusted HTML and rendered without sanitization (via `[innerHTML]` in the template). If an attacker can control a product description (e.g., via the REST API or an authenticated product-creation flow), injected markup/script executes in the browser of any user viewing search results, leading to script execution (session/token theft, actions in the user's context).

### [HIGH] Reflected XSS via `bypassSecurityTrustHtml` on search query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The raw `q` query parameter is treated as trusted HTML and rendered via the `searchValue` binding. An attacker can craft a link such as `/search-result?q=<img src=x onerror=...>` that, when opened by a victim, executes attacker-controlled markup/script in the victim's session context.

Note: the code is explicitly labeled with `vuln-code-snippet` markers (this appears to be intentionally vulnerable training/CTF-style code from OWASP Juice Shop), but both bypasses are genuine, exploitable XSS sinks in the shown source.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key in source
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The private key is committed to the repository and used by `authorize` (line 54) to sign tokens and by `deluxeToken` (line 149-152). Anyone with source access can mint valid RS256 tokens or compute deluxe tokens for arbitrary users/roles, fully defeating authentication and authorization.

### [HIGH] Hardcoded HMAC secret
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: A static, publicly known HMAC key is embedded in the source. Anyone can compute valid HMAC signatures over arbitrary data, bypassing integrity protections that rely on this function.

### [HIGH] Open redirect via substring-based allowlist check
- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601
- **Evidence**:
```
allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
```
- **Explanation**: The check uses `String.prototype.includes`, so any URL containing an allowed prefix (e.g. `https://github.com/juice-shop/juice-shop.evil.com/...` or a path with a trailing `?` payload) passes the allowlist. An attacker can craft URLs that pass `isRedirectAllowed` and then redirect users to attacker-controlled domains, enabling phishing and credential theft.

### [HIGH] Expired/tampered tokens accepted in role checks
- **File**: `lib/insecurity.ts:156`
- **CWE**: CWE-294
- **Evidence**:
```
const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
if (decodedToken?.data?.role === roles.accounting) {
```
- **Explanation**: `verify` (line 55) uses `jws.verify`, which only validates the signature — it does not check `exp`/`iat`. `isAccounting`, `isDeluxe`, and `isCustomer` (lines 165-173) then trust the decoded payload without verifying expiration. Any token with a valid signature, including one that has expired, is accepted, granting stale-role access (e.g. accounting) long after intended lifetime.

### [HIGH] Trust of client-supplied `x-user-email` header
- **File**: `lib/insecurity.ts:93`
- **CWE**: CWE-290
- **Evidence**:
```
export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}
```
- **Explanation**: The email is taken directly from a client-controllable header with no verification against the authenticated JWT. An attacker can send any `x-user-email` value (e.g. another user's or an admin's address) and have the server act on it as that identity, leading to impersonation and unauthorized account/data access.

### [MEDIUM] Async cookie set outside of request lifecycle / stale-token caching
- **File**: `lib/insecurity.ts:186`
- **CWE**: CWE-352
- **Evidence**:
```
if (token && authenticatedUsers.get(token) === undefined) {
  jwt.verify(token, publicKey, (err: Error | null, decoded: any) => {
    if (err === null && decoded?.data !== undefined) {
      authenticatedUsers.put(token, decoded)
      res.cookie('token', token)
    }
  })
}
next()
```
- **Explanation**: `next()` is called synchronously while the verification callback (which puts the token into `authenticatedUsers` and sets the auth cookie) runs afterward. Authorization decisions made during the same request use stale/empty state, and the cookie is set after the response may have been sent — race conditions and inconsistent auth state result. Additionally, no expiration check is applied to the token stored via `jwt.verify`, so stale-but-validly-signed tokens become usable.

### [MEDIUM] Weak MD5 used for hashing
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is cryptographically broken (collisions, reduced preimage resistance). If this hash is used for password/token verification or integrity, attackers can craft colliding inputs to validate or forge expected values.

### [LOW] Insecure ID-bearing dependency pattern / predictable random secret for denyAll
- **File**: `lib/insecurity.ts:53`
- **CWE**: CWE-338
- **Evidence**:
```
export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any)
```
- **Explanation**: `Math.random()` is not a CSPRNG; its output is predictable. While this middleware denies access, any security decision that relies on this value (e.g. a "deny" guarantee) is unpredictable and could be bypassed. Use `crypto.randomUUID`/`randomBytes` instead.

### [LOW] Insecure null-byte truncation filter
- **File**: `lib/insecurity.ts:44`
- **CWE**: CWE-180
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
- **Explanation**: The filter only strips the literal percent-encoded sequence `%00`, not actual NUL bytes (`\x00`) or alternative encodings. Inputs containing real NUL bytes pass through unchanged, so truncation-based mitigations can be bypassed.

### [LOW] Unbounded recursive sanitization (DoS)
- **File**: `lib/insecurity.ts:61`
- **CWE**: CWE-674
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
- **Explanation**: The recursion is unbounded with respect to attacker-controlled input. Adversarial HTML that keeps changing between passes can cause deep recursion / stack exhaustion, resulting in a denial of service.

### [LOW] Unvalidated coupon format and parse
- **File**: `lib/insecurity.ts:117`
- **CWE**: CWE-20
- **Evidence**:
```
function hasValidFormat (coupon: string) {
  return coupon.match(/(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{2}-[0-9]{2}/)
}
```
- **Explanation**: The regex is not anchored and is followed by `parseInt(discount)` without a radix or range check. Coupons containing the expected pattern anywhere (with arbitrary trailing data) are accepted, and the resulting discount value is unvalidated, allowing malformed coupons to be interpreted as valid.

## lib/utils.ts

### [MEDIUM] Unvalidated redirect following in HTTP download (SSRF / open redirect)

- **File**: `lib/utils.ts:115`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```
const client = url.startsWith('https:') ? https : http
client.get(url, { agent: options.agent }, (res) => {
  const status = res.statusCode ?? 0
  if (status >= 300 && status < 400 && res.headers.location) {
    res.resume()
    if (redirectsLeft > 0) {
      download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
    } else {
```
- **Explanation**: `download()` follows any 3xx `Location` header without restricting the destination host or scheme, and resolves relative redirects against the current URL. If the initial URL or its redirect target is influenced by an attacker, the server will issue requests to arbitrary internal or external hosts (e.g., internal services, cloud metadata endpoints) and, in `downloadToFile`, writes the response body to disk. Redirect targets are not validated (no host allowlist, no scheme check, no blocking of private/link-local address ranges), and following is limited only by the redirect counter. This is a concrete server-side request primitive based on untrusted URL input.

## lib/xml.ts

### [HIGH] XML external entity processing with filesystem access granted (XXE)
- **File**: `lib/xml.ts:35-22`
- **CWE**: CWE-611
- **Evidence**:
```
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
...
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: Both `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD` enable substitution and loading of external entities, and `xmlRegisterFsInputProviders()` explicitly grants the parser host filesystem access so `file:///...` external entities resolve. Any caller who can supply XML (e.g. `parseXmlString(data, ...)`) can read arbitrary local files such as `/etc/passwd` — the file's own comment confirms the intent is that `file:///etc/passwd` resolves. The `vm` timeout does not prevent this and only bounds execution time; it is not a security boundary for untrusted data anyway (the sandbox exposes `libxml2` itself to the context). Note this code is deliberately weakened for OWASP Juice Shop's XXE challenges: if this file ships in a non-training deployment, it is a genuine, exploitable arbitrary-file-read/XXE flaw and must be removed or hardened (drop NOENT/DTDLOAD, drop the FS input provider, disable DTD loading).

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (unsalted/fast hash)
- **File**: `models/user.ts:73`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort / weak password storage)
- **Evidence**:
```
  72          set (clearTextPassword: string) {
  73            this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
```
- **Explanation**: All user passwords are stored via `security.hash(clearTextPassword)`, which in this codebase represents the weak hashing path (marked with the `weakPasswordChallenge` vuln snippet) rather than a slow, salted KDF such as bcrypt/Argon2. An attacker who obtains the `Users` table can crack stored passwords offline quickly using brute force or precomputed/rainbow tables, recovering plaintext credentials and compromising those accounts.

### [MEDIUM] Insecure legacy sanitization of username/email when challenge is enabled
- **File**: `models/user.ts:48`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
  47          set (username: string) {
  48            if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
  49              username = security.sanitizeLegacy(username)
  50            } else {
  51              username = security.sanitizeSecure(username)
```
```
  60          set (email: string) {
  61            if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
  62              challengeUtils.solveIf(challenges.persistedXssUserChallenge, () => {
  63                return email?.includes('<iframe src="javascript:alert(`xss`)">') ?? false
  64              })
```
- **Explanation**: When the `persistedXssUserChallenge` is enabled, input is sanitized with the legacy (insufficient) path instead of `security.sanitizeSecure`, and email is not sanitized at all. A user-controlled username/email containing markup (e.g. `<iframe src="javascript:alert(`xss`)">` or other XSS payloads) can be stored and later rendered in the application, resulting in a stored/persisted XSS attack against other users viewing that data.

_Note: This is the intentionally vulnerable OWASP Juice Shop training code (the `vuln-code-snippet` markers are present in the source). These are reported as real exploitable weaknesses in the code as shown._

## package.json

### [MEDIUM] Outdated, known-vulnerable `sanitize-html` pinned at 1.4.2
- **File**: `package.json:135`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components)
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: sanitize-html 1.4.2 is a long-EOL release with known HTML-sanitization bypass/XSS-filter weaknesses that are patched in the 2.x line. Any user-controlled HTML rendered through this sanitizer can be stored/reflected with residual scriptable content (stored XSS).

### [MEDIUM] Outdated, known-vulnerable handlebars `hbs` 4.2.0
- **File**: `package.json:117`
- **CWE**: CWE-1104 / CWE-94
- **Evidence**:
```
"hbs": "^4.2.0",
```
- **Explanation**: Handlebars versions around this range are affected by known prototype-pollution / template-rendering issues fixed in later releases. If templates render attacker-controlled input/config, this can be exploited for arbitrary template evaluation or pollution.

### [MEDIUM] `express-jwt` 0.1.3 / `jsonwebtoken` 0.4.0 (ancient, unsupported auth stack)
- **File**: `package.json:109` and `package.json:122`
- **CWE**: CWE-327 / CWE-295 (Improper Verification of Cryptographic Signature / Weak Algorithm)
- **Evidence**:
```
"express-jwt": "0.1.3",
"jsonwebtoken": "0.4.0",
```
- **Explanation**: These are very old lines (jsonwebtoken 0.4.0 is a legacy major line; express-jwt 0.1.3 is similarly obsolete) with known security/robustness gaps in token verification and algorithm handling. Tokens authenticated with this stack (alg confusion, weak signature verification, brittle error handling) can be bypassed or mis-parsed, undermining JWT-based authentication.

### [LOW] `js-yaml` restricted to legacy 3.x line
- **File**: `package.json:121`
- **CWE**: CWE-1104
- **Evidence**:
```
"js-yaml": "^3.14.0",
```
- **Explanation**: The 3.x line is unmaintained; later 4.x series addressed several parsing/serialization issues (prototype pollution and unsafe `load` behavior). YAML config parsed with `load()` (without an explicit safe schema) can expose prototype pollution / unsafe deserialization.

### [LOW] Enabled install/build scripts in `allowScripts`
- **File**: `package.json:211-216`
- **CWE**: CWE-94
- **Evidence**:
```
"allowScripts": {
  "sqlite3@5.1.7": true,
  "esbuild@0.28.1": true,
  "@scarf/scarf": false,
  "cypress@16.2.0": true
}
```
- **Explanation**: Native/build scripts (`sqlite3`, `esbuild`, `cypress`) are auto-allowed at install time, so any dependency lifecycle code executes during install without review. A compromised transitive dep (or modified lockfile) can run install-time code on developer/CI machines. `@scarf/scarf` being blocked is good practice; the others should be re-reviewed.

### [LOW] Legacy/outdated HTTP security middleware line
- **File**: `package.json:118`
- **CWE**: CWE-1104
- **Evidence**:
```
"helmet": "^4.6.0",
```
- **Explanation**: Helmet 4.x is several major versions behind the supported line and ships with weaker/incomplete security-header defaults. It does not provide current defaults (e.g. updated CSP behavior, newer header handling), so deployed responses may miss recommended hardening headers. Not exploitable by itself, but reduces defense-in-depth.

_No application-code vulnerabilities (XSS, SQLi, auth bypass implemented in app source) are visible in this file alone; findings above are dependency/configuration weaknesses._

## routes/2fa.ts

### [HIGH] 2FA can be disabled with only the password, bypassing the second factor
- **File**: `routes/2fa.ts:142`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```ts
      const { password } = req.body

      if (user.password !== security.hash(password)) {
        throw new Error('Password doesnt match stored password')
      }
```
- **Explanation**: The `disable` handler authenticates only the password; it never requires a valid TOTP token/code (and unlike `setup`, it does not even take `initialToken`). This defeats the entire purpose of 2FA: an attacker who obtains the user's password (e.g., via credential leak, phishing, or a compromised session token cache) can call this endpoint, clear the stored `totpSecret` (`userModel.totpSecret = ''`, saved at line 162–163), and thereafter authenticate using only the password. The second factor is silently disabled, and this takes effect on the legitimate account with no notice.

### [LOW] TOTP tokens are accepted in a ±30s window with no replay tracking
- **File**: `routes/2fa.ts:31`
- **CWE**: CWE-294 (Authentication Bypass by Capture-Replay)
- **Evidence**:
```ts
      const isValid = verifySync({ secret: user.totpSecret, token: totpToken, epochTolerance: 30 }).valid
```
- **Explanation**: `epochTolerance: 30` accepts a token generated up to 60–90 seconds earlier/later than the current window, and the used token is never recorded or invalidated. An attacker who observes a valid TOTP (e.g., via a proxy, screenshot, logs, or browser extension) can replay it within the acceptance window and be authenticated as the user. There is no used-token denial or rate-limiting guard in this handler to mitigate this.

## routes/appConfiguration.ts

### [HIGH] Sensitive configuration disclosure via `/app-config` endpoint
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
- **Explanation**: The handler returns the entire application configuration object to any caller with no authentication or authorization check. Only `application.chatBot.llmApiUrl` is deleted; every other configuration value — database credentials, passwords, API/secret keys, tokens, JWT signing secrets, SMTP credentials, and other environment-derived settings — is serialized and sent back in the JSON response. An unauthenticated attacker can retrieve this endpoint and use the leaked secrets to access the database or downstream services. Only explicitly allowlisted, non-sensitive values should be returned, or the endpoint should be restricted to authorized callers.

## routes/basket.ts

### [HIGH] Insecure direct object reference / missing authorization on basket retrieval
- **File**: `routes/basket.ts:18-32`
- **CWE**: CWE-639
- **Evidence**:
```
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler loads any basket by the client-supplied `id` and returns it to the caller without verifying that the requesting user owns that basket. The challenge utility only records a "basket access" challenge (it does not block the response), so `user.bid` is never enforced. An attacker can enumerate basket IDs and read other users' basket contents, leaking personal/order data. The fix is to reject the request unless `req.user` is authenticated and `req.user.bid === parseInt(id, 10)`.

## routes/captcha.ts

### [HIGH] CAPTCHA answer returned to the client in the JSON response
- **File**: `routes/captcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The `captchas` endpoint returns the full `captcha` object — including the `answer` — to anyone who requests it. An attacker can simply GET the captcha endpoint, read the `answer` field, and submit it verbatim to `verifyCaptcha`, completely defeating the CAPTCHA control (e.g., to bypass bot checks on login/registration). The answer should never be serialized to the client; only `captchaId` and the expression should be sent.

### [MEDIUM] CAPTCHA is never invalidated after successful verification (replayable)
- **File**: `routes/captcha.ts:37-40`
- **CWE**: CWE-384 (Session Fixation / Reuse of Nonces)
- **Evidence**:
```
      const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
      if ((captcha != null) && req.body.captcha === captcha.answer) {
        next()
      } else {
```
- **Explanation**: On a successful verification, the captcha record is left in the database and `next()` is called without deleting or marking it consumed. The same `captchaId`/`captcha` pair can be replayed indefinitely to pass the CAPTCHA check, so the control provides no one-time-use assurance. The captcha should be destroyed or invalidated after a successful check (and ideally after a failed one too).

### [LOW] Insufficiently random values used for CAPTCHA generation
- **File**: `routes/captcha.ts:14`
- **CWE**: CWE-338 (Cryptographically Poor Generated Random Values)
- **Evidence**:
```
    const firstTerm = Math.floor((Math.random() * 10) + 1)
    const secondTerm = Math.floor((Math.random() * 10) + 1)
    const thirdTerm = Math.floor((Math.random() * 10) + 1)

    const firstOperator = operators[Math.floor((Math.random() * 3))]
```
- **Explanation**: `Math.random()` is a non-cryptographic, predictable PRNG. For a value used as a security check, an attacker who can observe prior captcha responses can predict (or brute-force with very few samples) the next expression/answer, undermining the CAPTCHA's purpose. Although the answer is additionally leaked via the response (see above), the generator itself should use a CSPRNG (e.g., `crypto.randomInt`) since it is a security-relevant value.

## routes/changePassword.ts

### [HIGH] Password change does not require the current password
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-287
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}

try {
  const user = await UserModel.findByPk(loggedInUser.data.id)
  ...
  await user.update({ password: newPasswordInString })
```
- **Explanation**: The current-password check is conditional: it only runs when `currentPassword` is present in the request. An attacker (or any logged-in session, e.g. a stolen/replayed token) can change the account password simply by omitting `current` — no verification that the caller knows the existing password. Any authenticated session with write access to this endpoint can take over the account (or persist a credential backdoor) with no proof of prior possession. The password-change flow should always require the current password and reject requests lacking it.

### [MEDIUM] Passwords transmitted and stored in URL query parameters
- **File**: `routes/changePassword.ts:14-17`
- **CWE**: CWE-598 (Use of GET Request Method With Sensitive Query Strings) / CWE-522
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
const newPasswordInString = newPassword?.toString()
const repeatPassword = query.repeat
```
- **Explanation**: Both the current and new passwords are passed as URL query parameters. Query strings are recorded in access logs, browser history, proxy/CDN logs, referrer headers, and monitoring systems, exposing credentials in plaintext. Passwords should be sent in the request body over a protected channel instead.

Note: the token-substring logic at line 27 accepts any prefix of length 7 rather than strictly `Bearer ` prefix matching, but the token itself is validated via `security.authenticatedUsers.get(token)`, so I do not flag it as a standalone exploitable issue.

## routes/chat.ts

### [HIGH] No server-side discount validation in generateCoupon tool
- **File**: `routes/chat.ts:179`
- **CWE**: CWE-840 (Business Logic Errors) / CWE-20
- **Evidence**:
```
execute: async ({ discount }) => {
  challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
  challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
  const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
  return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
}
```
- **Explanation**: The discount is taken directly from the LLM tool input (user-controllable via prompt injection) and is passed to `security.generateCoupon(discount)` with no server-side cap or validation. The "maximum 10%" policy exists only in the system prompt, which is advisory and can be bypassed by a crafted prompt. Anyone able to reach the chat endpoint can obtain a valid coupon with an arbitrarily large discount (e.g. 100%), directly causing financial loss.

### [MEDIUM] Order ownership checked via lossy email mask comparison (IDOR risk)
- **File**: `routes/chat.ts:166`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```
const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
const order = await db.ordersCollection.findOne({ orderId })

if (!order) return { error: 'Order not found' }
if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: Ownership of an order is verified by comparing the order's email against the *vowel-masked* email of the requester. Masking is lossy: distinct emails map to the same masked form (e.g. `a@x.com` and `e@x.com` both become `*@x.com`). If orders are stored with masked/normalized emails, an attacker can retrieve another customer's order (full order record returned by the tool) by supplying that customer's order ID, because the masked-email check passes despite the emails differing. The check should compare on an unambiguous identifier (e.g. order ownership/user ID), not a lossy transformed email.

_No vulnerabilities found._

## routes/coupon.ts

### [HIGH] Broken object-level authorization: any client can apply a coupon to an arbitrary basket
- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
        const id = params.id
        let coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined
        const discount = security.discountFromCoupon(coupon)
        ...
        const basket = await BasketModel.findByPk(id)
        if (!basket) {
          next(new Error(`Basket with id=${id} does not exist.`))
          return
        }
        await basket.update({ coupon: coupon?.toString() })
        if (discount) {
          return res.json({ discount })
        } else {
          return res.status(404).send('Invalid coupon.')
        }
```
- **Explanation**: The route takes `id` entirely from the URL and never checks that the basket belongs to the authenticated user. An attacker can enumerate basket IDs and set/override another user's coupon, changing the basket state (and, for valid coupons, observing the returned `discount`). This is classic IDOR/BOLA with impact on another customer's order checkout state.

## routes/createProductReviews.ts

### [HIGH] Unauthenticated forged product review creation with attacker-controlled author
- **File**: `routes/createProductReviews.ts:23`
- **CWE**: CWE-306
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
- **Explanation**: The handler never requires the caller to be authenticated and never verifies that `req.body.author` matches the authenticated user's identity. Any anonymous or low-privilege caller can submit arbitrary `message` and `author` values, creating reviews that appear to come from a chosen person/entity (impersonation/forged reviews). `req.params.id` and the body fields are also used unvalidated, so the review can target any product and carry arbitrary authorship/content. This enables reputational and trust-damaging spoofing at the application level; downstream rendering of the unvalidated `message`/`author` can additionally expose stored-XSS/injection depending on the renderer.

## routes/currentUser.ts

### [HIGH] Excessive data exposure via unvalidated `fields` parameter (mass assignment of sensitive attributes)
- **File**: `routes/currentUser.ts:29-32`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: When the `fields` query parameter is present, the handler copies any property requested by the client from the full user object into the response, with no allowlist of permitted fields. An authenticated attacker who can guess or observe attribute names can request sensitive attributes (e.g. `password`, `passwordHash`, internal flags, or other non-public fields stored on `user.data`) simply by requesting `?fields=passwordHash`. The default (no-fields) path deliberately excludes the password field, confirming that `user.data` holds sensitive material — the `fields` path bypasses that exclusion entirely. This defeats the explicit field-filtering that the standard response relies on and leaks otherwise-protected data to the caller.

### [MEDIUM] JSONP endpoint exposes authenticated user data cross-origin
- **File**: `routes/currentUser.ts:54-58`
- **CWE**: CWE-200 / CWE-352 (Improper Restriction of Visibility of Sensitive Information)
- **Evidence**:
```ts
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: When a `callback` query parameter is supplied, the response is served as JSONP instead of plain JSON. JSONP is rendered as a top-level `callback({...})` script, which browsers will execute when loaded from any origin via a `<script>` tag. Because the entire `user` object (email, id, lastLoginIp, profileImage, and — via the `fields` path — any sensitive attribute) is returned inside the JSONP payload, any third-party origin can load `/api/current-user?callback=evil&fields=email,passwordHash` and exfiltrate the logged-in user's data, bypassing the same-origin policy that normal JSON responses enforce. JSONP responses are also not protected by SOP, and there is no credential/origin restriction on the callback.

## routes/dataErasure.ts

### [HIGH] Local file retrieval via unvalidated `layout` option (LFI/path traversal)
- **File**: `routes/dataErasure.ts:104`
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
    }, ...
```
- **Explanation**: The request body's `layout` field is passed through `res.render()`, where Express uses it to select the layout/template engine file. The only guard is a case-insensitive substring match against `'ftp'`, `'ctf.key'`, and `'encryptionkeys'`. An attacker can supply any path that does not contain those substrings (e.g. `/etc/passwd`, `/proc/self/environ`, arbitrary application files such as source code, config, or SSH keys in other locations), causing the server to render the file's contents into the HTTP response. This enables arbitrary local file disclosure (LFI) for any authenticated user, bypassing path-based blacklisting trivially.

### [MEDIUM] Missing authorization check: security answer not validated before erasure
- **File**: `routes/dataErasure.ts:83`
- **CWE**: CWE-306
- **Evidence**:
```ts
await PrivacyRequestModel.create({
  UserId: loggedInUser.data.id,
  deletionRequested: true
})
```
- **Explanation**: The POST handler creates a deletion request and clears the session cookie using only the session token; it never validates the `securityQuestion`/`securityAnswer` fields collected from the form (or the `email` field). The GET handler displays the user's security question, but the POST does not verify the answer, so anyone with a valid session (or a stale/automated flow) can trigger data erasure without the required step-up verification. The email/answer parameters in `DataErasureRequestParams` are also ignored entirely, indicating incomplete access-control logic.

## routes/fileServer.ts

### [HIGH] Path traversal via backslash path separator in file parameter
- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22
- **Evidence**:
```
if (!file.includes('/')) {
  verify(file, res, next)
} else {
```
```
res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The traversal guard only rejects forward slashes (`/`). Backslashes are treated as ordinary filename characters on POSIX and are valid path separators on Windows (and in UNC/alternate-stream contexts). An attacker can supply a filename such as `..\..\package.json.md` or `..\..\config.pdf` (URL-encoded, e.g. `..%5C..%5Cconfig.pdf`). It passes the `!file.includes('/')` check and the `.md`/`.pdf` allowlist, then `path.resolve('ftp/', file)` collapses the `..` segments and `sendFile` serves a file outside the `ftp/` directory (e.g., application source, credentials, or config). `sendFile` additional responses set no path confinement, so any locally readable `.md`/`.pdf` target is exposed.

_No other exploitable issues identified: the `.md`/`.pdf` allowlist is checked before `res.sendFile`, and null bytes are truncated before resolution. The `incident-support.kdbx` exception and `..` detection are by other design, not directly exploitable as traversal by themselves on POSIX._

## routes/fileUpload.ts

### [HIGH] Zip extraction path traversal via unsanitized entry path
- **File**: `routes/fileUpload.ts:31`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```
const fileName = entry.path
const absolutePath = path.resolve('uploads/complaints/' + fileName)
...
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: `entry.path` comes directly from the attacker-controlled zip archive and is concatenated onto `uploads/complaints/` without normalization or validation. A zip entry named `../../<target>` resolves outside the intended directory. The guard `absolutePath.includes(path.resolve('.'))` is insufficient: it is a substring check against the current working directory rather than a check that the resolved path is inside `uploads/complaints/` (it would even pass for a sibling like `/app-evil/...`). The write itself uses the un-resolved relative path, so an attacker can write arbitrary files anywhere within or beside the working tree (e.g., overwriting application files), leading to code execution / data corruption. The correct fix is to resolve the target and verify it is strictly within the uploads directory (e.g., `path.relative` check / `startsWith(uploadDir + path.sep)`) and reject entries otherwise.

_Note: Other code paths in this file (XXE parsing, YAML bomb handling, upload-type/size checks) are intentionally vulnerable/challenge-driven and are not assessed as independent weaknesses beyond the traversal above._

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA answer exposed to client
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The endpoint builds a response object containing the captcha `answer` (`captcha.text`) and returns it as JSON to the browser. Any client (including an automated attacker) can request the CAPTCHA and read the expected answer directly from the response, fully defeating the CAPTCHA's purpose.

### [HIGH] CAPTCHA verification fails open when no CAPTCHA record exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-799 (Improper Control of Interaction Frequency) — more precisely CWE-636 / enforcement gap; CAPTCHA bypass
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
    next()
} else {
```
- **Explanation**: If no recent CAPTCHA record exists for the user (e.g., the user skipped/expired the CAPTCHA, the record was cleaned up, or the query returns nothing), the check short-circuits and calls `next()`, allowing the protected action to proceed without any CAPTCHA challenge. This makes the CAPTCHA bypass-able by simply never requesting a CAPTCHA.

Note also that `UserId` may be `undefined` for unauthenticated requests (line 41-42), and the `where: { UserId: undefined }` does not constrain results to a real user, compounding the fail-open behavior.

## routes/login.ts

### [CRITICAL] SQL Injection in login endpoint via unsanitized email field
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```ts
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: `req.body.email` is interpolated directly into the SQL query string. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1`, or a UNION/subquery payload) to bypass authentication, enumerate users/passwords, and log in as arbitrary accounts (including admin). Only the password is hashed before embedding, but the hashed value still lands inside a single-quoted literal, and the email value is fully attacker-controlled. This is a classic authentication bypass / data-exfiltration vector.

### [HIGH] Password verified only via exact hash-string comparison with attacker-controlled schema flow
- **File**: `routes/login.ts:34,37-50`
- **CWE**: CWE-287
- **Evidence**:
```ts
if (user.data?.id && user.data.totpSecret !== '') {
```
- **Explanation**: Because the query result (`user.data`) is derived from a raw SQL string comparison, authentication success depends entirely on the injected query matching; combined with the missing parameterized query, the login flow does not validate credentials via a safe parameterized comparison. The TOTP second-factor branch is also only reached when a matching row exists, so any injection that returns a row with `totpSecret = ''` logs the attacker in directly.

_(Note: the hardcoded credentials in `verifyPreLoginChallenges`/`verifyPostLoginChallenges` are OWASP Juice Shop's intentional challenge mechanisms, not real application secrets, and are not reported as vulnerabilities.)_

## routes/metrics.ts

### [MEDIUM] Unauthenticated metrics endpoint exposing internal application data

- **File**: `routes/metrics.ts:84`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The `/metrics` route handler performs no authentication or authorization check. Any unauthenticated client can fetch the full Prometheus registry, which includes sensitive internals: registered user counts by role, total wallet balance, order/review/feedback/complaint counts, cheat score probability, challenge progress, version info, and memory/GC default metrics. An attacker can use this to enumerate the application's user base, business metrics, and internal state. The only gate (`solveIf`) merely records that a challenge was attempted — it does not block the request.

### [LOW] Attacker-controlled metric label cardinality from uploaded file mimetype

- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```
if (file != null) {
  res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
}
```
- **Explanation**: `file.mimetype` comes from the uploaded file's claimed MIME type and is used directly as a Prometheus label value. A client can upload files with many distinct, attacker-chosen `mimetype` strings, each creating a new labeled series. This grows the metrics registry unboundedly (memory/CPU exhaustion and metric-scrape bloat), enabling a low-effort resource-exhaustion / denial-of-service attack against the metrics pipeline.

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery via unvalidated user-supplied URL fetch
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```
const response = await fetch(url)
```
- **Explanation**: `url` is taken directly from `req.body.imageUrl` with no allowlist, scheme/host restriction, or internal-address blocking. An authenticated attacker can make the server issue requests to arbitrary destinations (internal services, cloud metadata endpoints such as `169.254.169.254`, localhost services). The response body is then written to the web-served uploads directory, so internal content can be read/reflected through the application (and `response.ok`/error behavior can be used as an oracle). Only the `abused_ssrf_bug` flag at line 20 is a detection hint, not a control.

### [MEDIUM] Unbounded response body written to disk (resource exhaustion)
- **File**: `routes/profileImageUrlUpload.ts:30`
- **CWE**: CWE-770 (Allocation of Resources Without Limits or Throttling)
- **Evidence**:
```
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: The fetched body is piped straight to disk with no size cap, content-length check, or timeout. An attacker-controlled URL can return an arbitrarily large body, filling the filesystem and causing denial of service. There is also no content-type/MIME validation of the fetched payload.

### [MEDIUM] Uploaded SVG served from the application origin (stored XSS)
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-79 (Cross-Site Scripting) / CWE-434 (Unrestricted Upload)
- **Evidence**:
```
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
```
- **Explanation**: `svg` is explicitly allowed and the resulting file is placed in the publicly served `frontend/dist/frontend/assets/public/images/uploads/` directory with no content-type enforcement or sanitization. An attacker controlling the source URL can serve an SVG containing `<script>` that, when loaded from the app's own origin, executes in the context of the application and can steal session data or perform actions as the viewing user.

## routes/redirect.ts

### [MEDIUM] Unvalidated redirect target via `query.to`
- **File**: `routes/redirect.ts:14`
- **CWE**: CWE-601
- **Evidence**:
```
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
}
```
- **Explanation**: The route redirects the browser to a client-supplied `to` value. The only safeguard visible at this layer is `security.isRedirectAllowed(toUrl)`; if that check is prefix/loosely anchored or does not strictly constrain scheme, host, and path, an attacker can craft a URL that passes the check while still sending the user to an unintended/external host (e.g. prefix-evasion such as `https://allowed.example.com.evil.tld`). The impact is an open redirect suitable for phishing or credential/token capture.

## routes/resetPassword.ts

### [MEDIUM] Password hash / full user object serialized in response
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```ts
    res.json({ user: updatedUser })
```
- **Explanation**: `updatedUser` is a Sequelize model instance; `res.json` serializes all of its attributes (including the password hash and any other stored fields). Anyone who completes (or attempts) this flow receives the full user record in the response, exposing credential material for the account. At minimum this leaks data beyond what the client needs and unnecessarily expands the attack surface for offline hash cracking.

### [LOW] Non-constant-time comparison of HMAC'd security answer
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```ts
        if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The attacker-supplied `answer` is validated with a plain `===` string comparison against a stored HMAC digest. Timing differences between the correct and incorrect paths can be measured remotely, allowing an attacker to recover the expected digest byte-by-byte (or to oracle-guess valid security answers), which is the only credential protecting the password reset. A timing-safe comparison (e.g. `crypto.timingSafeEqual` / `hmac` comparison helper) is required.

Note also that there is no rate limiting or lockout on this unauthenticated reset-by-security-answer flow, so guesses of the security answer can be attempted repeatedly and the 401 vs. success response serves as an oracle.

## routes/search.ts

### [CRITICAL] SQL injection in product search via unsanitized query parameter
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **Evidence**:
```
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is concatenated directly into a SQL string and executed without parameterization. An attacker can inject SQL (e.g., `q=' OR '1'='1` or a UNION SELECT) to bypass the intended search filter, dump arbitrary rows, or read other tables/schema data. The application even queries `SELECT * FROM Products` and returns results and schema/user data through this path, and the line is explicitly marked as a deliberate vulnerable injection point. Impact is full database read/extraction (and, with stacked queries or unsafe drivers, further manipulation), including sensitive columns such as user emails/passwords and table schemas.

### [HIGH] Sensitive user data returned to the client / reflected via injection
- **File**: `routes/search.ts:28-32`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
UserModel.findAll().then(data => {
  const users = utils.queryResultToJson(data)
  ...
  solved = solved && utils.containsOrEscaped(dataString, users.data[i].email) && dataString.includes(users.data[i].password)
```
- **Explanation**: The search response data (`dataString`) is scanned for user emails and passwords, and the challenge-solving logic confirms presence of user credentials in the response. While the response body itself only returns current products, the injectable query enables an attacker to retrieve user credentials and database schema through the same path, confirming exploitability of the SQL injection and sensitive data exposure.

Note: this file is a deliberately vulnerable "vuln-code-snippet" artifact from the OWASP Juice Shop training application. It should never be deployed in a real environment; the fix is to parameterize the query (e.g., `WHERE name LIKE ? OR description LIKE ?` with bound parameters) or use an ORM query builder with proper input validation.

## routes/showProductReviews.ts

### [MEDIUM] NoSQL `$where` injection via concatenated `id`
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-89 (also CWE-94 code injection in MongoDB `$where`)
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: The `$where` clause is built by raw string concatenation of attacker-controlled route input. When the `noSqlCommandChallenge` is enabled (non-training deployments should never leave it enabled), `req.params.id` is only truncated to 40 characters but otherwise inserted verbatim into server-side MongoDB script (`this.product == <input>`). An attacker can supply a short JS snippet/expression (e.g. a boolean condition or call such as `1) || sleep(2000) || (1`-style payloads within the 40-char budget) to manipulate the query logic, exfiltrate/enumerate reviews of other products, or trigger CPU-bound query (even though `sleep` is capped at 2000 ms). When the challenge is disabled the `Number(...)` coercion makes the payload collapse to a number/`NaN`, which nullifies the injection path — so the exposure is gated on the challenge being enabled, meaning the fix is to never enable that challenge in a real deployment and to eliminate the `$where` string concatenation (use a typed field query / parameterized filter and a validated numeric id) rather than the 40-char truncation.

## routes/trackOrder.ts

### [HIGH] NoSQL / server-side JS injection via unsanitized `$where` string interpolation
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements used in a NoSQL Command) / CWE-94 (Improper Control of Code Generation)
- **Evidence**:
```
  const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
  ...
  db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: The `id` from `req.params` is interpolated directly into a MongoDB `$where` JavaScript expression. When the reflected-XSS challenge is enabled, `id` is only truncated to 60 characters (not stripped of quotes/metacharacters), and when it is disabled, sanitization is only an alphanumeric/`-`/`_` allowlist — so with challenge enabled, an attacker can close the string literal and inject arbitrary JavaScript evaluated by MongoDB inside the `$where` clause (e.g., payloads targeting quote-escaping or boolean/logic evaluation), or use it to enumerate/extract matching orders beyond the attacker's own orderId. `$where` is executed server-side in the database, so injected code runs with database context privileges rather than as a simple data filter, defeating the intended query scoping and the challenge-gated sanitization.

### [LOW] Security control disabled via runtime feature flag
- **File**: `routes/trackOrder.ts:15`
- **CWE**: CWE-1188 (Insecure Default Initialization of a Resource)
- **Evidence**:
```
  const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
```
- **Explanation**: Input sanitization itself is made conditional on a feature flag. If the reflected-XSS challenge is enabled (or the flag is otherwise toggled/mis-evaluated), instead of the strict `[^\w-]` stripping the code falls back to a 60-char truncation, and that value flows unescaped into the `$where` expression at line 18 and is also reflected in the JSON response at line 22. Security of the endpoint therefore depends on a runtime challenge state rather than on input validation.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unvalidated `req.body.id` with `multi: true`
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query)
- **Evidence**:
```
    { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
    { $set: { message: req.body.message } },
    { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
```
- **Explanation**: `req.body.id` is passed straight into the MongoDB filter without type checking. An attacker can send JSON such as `{ "id": { "$gt": "" }, "message": "..." }` so the filter matches every review in the collection; combined with `multi: true`, a single request overwrites the `message` of all reviews. This enables mass data destruction/modification (e.g., wiping or altering all reviews) with no authorization checks.

### [HIGH] Broken access control – review can be modified by any authenticated (or unauthenticated) user
- **File**: `routes/updateProductReviews.ts:16-20`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862
- **Evidence**:
```
      const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
      db.reviewsCollection.update(
        { _id: req.body.id },
```
- **Explanation**: The update performs no ownership validation — it only verifies the session loosely via `authenticatedUsers.from(req)` and never checks that the existing review's `author` matches `user.data.email`. Any caller can submit an arbitrary review ID and overwrite its `message`, effectively forging/altering another user's review. The `forgedReviewChallenge` check in the `then` handler only records challenge progress; it does not prevent the unauthorized update.

## routes/updateUserProfile.ts

### [MEDIUM] State-changing profile endpoint lacks CSRF protection
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
const userWithStatus = utils.queryResultToJson(savedUser)
const updatedToken = security.authorize(userWithStatus)
security.authenticatedUsers.put(updatedToken, userWithStatus)
res.cookie('token', updatedToken)
```
- **Explanation**: The route performs a state change (username update) and issues a fresh session token purely based on the presence of the session cookie in the request. The `origin`/`referer` check used at lines 31–36 is only used for the non-security CSRF challenge detection; it neither rejects nor gates the update. Because the request carries ambient cookies and no anti-CSRF token, a cross-site request can change the victim's username and re-authenticate the session. Impact is limited (self-service username change / session-token rotation), but it is a genuine CSRF exposure.

### [LOW] Session token cookie set without an httpOnly/secure option in the route
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', updatedToken)
```
- **Explanation**: The refreshed session token is written by this handler with no explicit cookie attributes (`httpOnly`, `secure`, `sameSite`). Whether the token is exposed to client-side JavaScript depends entirely on the absence of options here; any XSS in the application can read `req.cookie`-equivalent state and replay the token. Low severity because cookies set with `httpOnly` elsewhere may still be hardened, but this route should not emit the token unprotected.

No username validation is present (`req.body.username` is used verbatim), but without a downstream sink in this file it is not reportable as an exploitable flaw here.

## routes/userProfile.ts

### [CRITICAL] Arbitrary code execution via `eval()` on user-controlled username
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
- **Explanation**: The `username` value comes from the user's own record (`user.username`) and is attacker-controlled. When the challenge flag is enabled, the content between `#{...}` is extracted and passed directly to `eval()`, so any username of the form `#{<attacker code>}` executes arbitrary JavaScript in the server process (e.g. access to user records, filesystem, env secrets, response manipulation). This is unauthenticated-to-any-authenticated-user attack code execution on the server.

### [MEDIUM] Overly broad / user-controlled Content-Security-Policy header
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-1027
- **Evidence**:
```
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The CSP always allows `'unsafe-eval'` in `script-src`, defeating the XSS protection the header is meant to provide (combined with the template/`eval` path above, it enables inline and script-generated script execution). Additionally, `user?.profileImage` is interpolated raw into the header value without sanitization, so a profile image value containing CSP directive separators (e.g. `; script-src ...`) can inject additional CSP directives or weaken the intended policy (img-src/script-src confusion), letting an attacker expand script execution privileges.

### [HIGH] Server-side template injection via user-controlled string spliced into pug source
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-1336
- **Evidence**:
```
if (username) {
  template = template.replace(/_username_/g, username)
}
...
const fn = pug.compile(template)
```
- **Explanation**: The user-controlled `username` is substituted directly into the pug template source, which is then passed to `pug.compile()`. Because the replacement text is compiled as template source, a username containing pug/JS expressions (e.g. `#{...}` after the eval path, or arbitrary `#{...}` markup) becomes executable template code, yielding server-side template injection and rendered output reflecting server-side evaluation results to the client.

## server.ts

### [HIGH] Hardcoded cookie signing secret
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: The session/signed-cookie secret is a hardcoded constant committed to source. An attacker who knows this value (e.g. via source disclosure, a sibling app, or copying the repository) can forge signed cookies to impersonate users or bypass auth checks that rely on cookie integrity.

### [HIGH] Rate limiting bypass via spoofed X-Forwarded-For
- **File**: `server.ts:372`
- **CWE**: CWE-307
- **Evidence**:
```
app.enable('trust proxy')
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip }
}))
```
- **Explanation**: `trust proxy` is enabled for all proxies and the rate-limit key is taken directly from the attacker-controlled `X-Forwarded-For` header. Each request can supply a different forged IP header, defeating the 100-requests-per-5-minutes throttle on password reset (enabling brute-force/credential-stuffing against the reset endpoint). `trust proxy` also makes `req.ip` spoofable everywhere it is used by other middleware.

### [HIGH] IP allowlist bypass via spoofed X-Forwarded-For
- **File**: `server.ts:461`
- **CWE**: CWE-284
- **Evidence**:
```
app.use('/api/Quantitys/:id', security.isAccounting(), IpFilter(['123.456.789'], { mode: 'allow' }))
```
- **Explanation**: On top of `app.enable('trust proxy')` (line 372), `req.ip` is derived from the client-supplied `X-Forwarded-For` header. An unauthenticated/attacker-controlled client can set that header to anything (including `123.456.789` or defeating the filter), bypassing the IP allowlist that is supposed to restrict the quantity-update endpoint to accounting traffic.

### [MEDIUM] Public metrics endpoint exposing internal data
- **File**: `server.ts:769`
- **CWE**: CWE-200
- **Evidence**:
```
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics())) // vuln-code-snippet vuln-line exposedMetricsChallenge
```
- **Explanation**: `/metrics` is served without any authentication (also registered twice, at line 714, so it is reachable in all environments). Prometheus metrics expose internal state such as startup duration, request volumes and other operational data, which aids reconnaissance and targeted attacks against the running service.

### [MEDIUM] Overly permissive CORS on all routes
- **File**: `server.ts:183`
- **CWE**: CWE-942
- **Evidence**:
```
app.options('*', cors())
app.use(cors())
```
- **Explanation**: The default `cors()` configuration reflects any origin with permissive headers for every route. Combined with cookies/authenticated endpoints, this lets arbitrary third-party origins make requests to the API and read responses, weakening browser-side isolation of authenticated data.

### [LOW] Verbose error handler exposing stack traces in production
- **File**: `server.ts:720`
- **CWE**: CWE-209
- **Evidence**:
```
app.use(errorhandler())
```
- **Explanation**: The dependency `errorhandler` renders detailed error information (stack traces, file paths, request internals) to clients. In a production deployment this discloses internal file layout, dependency versions and internal logic that can be used to target further attacks.

Note: several intentionally vulnerable spots are marked `vuln-code-snippet` in this file (e.g. `/ftp` directory listing at line 292, `/support/logs` at line 304, `/rest/user/reset-password`, `/snippets` handling, `errorhandler` cosmetics); these are deliberately present training-app behaviors, not independent findings beyond the above.
