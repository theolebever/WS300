
## .github/workflows/ci.yml



## Dockerfile

### [MEDIUM] Build context copied wholesale into image (`COPY . /juice-shop`)
- **File**: `Dockerfile:2`
- **CWE**: CWE-538 (Insertion of Sensitive Information into Externally-Accessible File or Directory) / CWE-200
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: The entire build context is copied into the installer stage and, via `COPY --from=installer ... /juice-shop .` (line 39), into the final image. Unless a `.dockerignore` is present (not shown), this includes `.git/`, `.env` files, credentials, CI tokens, local config, and other sensitive files. Any secret present in the context is baked into image layers and is recoverable by anyone who pulls the image. The final image should copy only the required artifacts (e.g., `build/`, `node_modules/`, `frontend/dist/`) and a `.dockerignore` should exclude `.git`, `.env*`, logs, and credentials.

### [LOW] Unpinned/floating global package versions in build
- **File**: `Dockerfile:6`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-1357 (Improper Restriction of Excessive Authentication Attempts — not applicable; supply-chain integrity)
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
```
- **Explanation**: The `^6.0.3` range (and the `'^2.0.0||^3.0.0||^4.0.0'` range on line 20) resolves to whatever the latest matching version is at build time, making builds non-reproducible and exposing the build to upstream compromise/regression. Global installs should be pinned to exact versions (as `NPM_VERSION=11.19.1` is) and ideally verified via lockfile/integrity.

### [LOW] Unpinned SBOM tooling version
- **File**: `Dockerfile:20`
- **CWE**: CWE-1104
- **Evidence**:
```
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
- **Explanation**: Same floating-version issue as above; the SBOM tool is installed from a version range rather than a pinned, integrity-checked release, weakening build reproducibility and supply-chain assurance.

_No other concrete exploitable vulnerabilities found._

## ctf.key

### [HIGH] Hardcoded secret key committed in repository
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
ctf.key:1  <redacted single-line secret key>
```
- **Explanation**: The file stores a secret key in plaintext in the repository/working tree. Anyone with read access to the file can use the key to authenticate or access whatever it protects; it should be removed from source control and rotated, with access restricted to a secrets manager.

## data/static/securityQuestions.yml

### [MEDIUM] Security questions are weak/guessable and one requests sensitive ID data
- **File**: `data/static/securityQuestions.yml:27`
- **CWE**: CWE-640 (Weak Password Recovery Mechanism) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
  27    question: 'Number of one of your customer or ID cards?'
```
```
  15    question: 'Name of your favorite pet?'
  23    question: 'Your favorite book?'
  25    question: 'Your favorite movie?'
  29    question: "What's your favorite place to go hiking?"
```
- **Explanation**: These are used as password-reset/identity-verification prompts. Several are low-entropy and publicly guessable (favorite pet/book/movie/hiking place), making them easy to brute-force or infer from social media, while the ID-card-number question solicits sensitive PII that is not a reliable secret and may be exposed/stored. An attacker who can guess or obtain the answer can bypass the reset flow and take over the account. The file itself contains no answers, but the question set is a concrete weakness in the reset mechanism.

## frontend/src/app/about/about.component.ts

### [SEVERITY] HIGH Stored XSS via unsanitized feedback comment passed to bypassSecurityTrustHtml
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
- **Explanation**: The `comment` field from feedback data is interpolated directly into an HTML string and then explicitly marked as trusted via `bypassSecurityTrustHtml`, which disables Angular's built-in XSS sanitization. Any attacker-controlled feedback comment containing markup or script (e.g., `<img src=x onerror=...>` or `<svg onload=...>`) will be rendered as live HTML in the gallery caption, executing arbitrary JavaScript in the victim's session. Since feedbacks are fetched from the backend and rendered to all visitors of the About page, this is a stored XSS affecting every user who views the page. The fix is to render the comment as plain text (e.g., via interpolation or `[innerHTML]` without bypass) and only sanitize/allowlist the intended markup.

## frontend/src/app/administration/administration.component.ts

### [HIGH] XSS via bypassSecurityTrustHtml on user-controlled email and feedback comment
- **File**: `frontend/src/app/administration/administration.component.ts:74` and `:92`
- **CWE**: CWE-79
- **Evidence**:
```
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
...
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Both `user.email` and `feedback.comment` are attacker-controllable values (users can set their email; feedback comments are user-submitted). Wrapping them in `bypassSecurityTrustHtml` disables Angular's built-in XSS sanitization, so any HTML/JavaScript in the value is rendered as raw markup in the administration table. An attacker who can register/submit feedback can inject `<script>`/event-handler payloads that execute in the browser of any administrator viewing the administration page, enabling session theft, account takeover, or further actions in the admin context. The email interpolation also allows attribute/markup injection via crafted email strings.

_No vulnerabilities found._

## frontend/src/app/app.guard.ts

### [HIGH] Client-side role authorization based on unverified JWT payload
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-602
- **Evidence**:
```
const payload = this.loginGuard.tokenDecode()
if (payload?.data && payload.data.role === roles.admin) {
```
```
payload = jwtDecode(token)
```
- **Explanation**: `jwtDecode` only base64-decodes the token without verifying the signature, expiry, or issuer. The token is read from `localStorage`, which is fully attacker-controlled. An attacker can craft a JWT with `{"data":{"role":"admin"}}` (or `accounting`/`deluxe`), store it in `localStorage`, and pass `AdminGuard`/`AccountingGuard`/`DeluxeGuard`, gaining access to admin/accounting UI routes. Client-side guards are not a security boundary; any sensitive data or actions reachable through these routes must be enforced server-side. If the app relies on these guards for access control, this is a broken access control.

### [MEDIUM] LoginGuard accepts any token presence without validation
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-602
- **Evidence**:
```
if (localStorage.getItem('token')) {
  return true
}
```
- **Explanation**: The guard only checks that a `token` key exists in `localStorage` — it does not verify the token's signature, expiry, or that it was issued by the server. Any user can set `localStorage.setItem('token', 'x')` and bypass the login guard entirely, reaching protected routes. This is client-side-only, so it is not a substitute for server-side authentication, but it provides no real access control.

## frontend/src/app/app.routing.ts

### [HIGH] Score-board route exposed without authentication/authorization guard
- **File**: `frontend/src/app/app.routing.ts:186`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
}, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The `score-board` route renders `ScoreBoardComponent` with no `canActivate` guard (unlike the `administration` route which uses `AdminGuard`). Any unauthenticated user can navigate to `/score-board` and load the scoreboard component, exposing whatever data it renders. The route is explicitly marked as a vuln-code-snippet challenge, confirming this is an intentional missing-guard weakness.

### [HIGH] Web3-sandbox route exposed without authentication/authorization guard
- **File**: `frontend/src/app/app.routing.ts:244`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
}, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The `web3-sandbox` lazy-loaded module is reachable by anyone with no `canActivate` guard. The sandbox module (which exposes Web3/wallet-related functionality) can be loaded and used without authentication or authorization, bypassing the intended access controls. Explicitly marked as a vuln-code-snippet challenge.

### [MEDIUM] Token-sale route reachable via obfuscated matcher with no guard
- **File**: `frontend/src/app/app.routing.ts:266`
- **CWE**: CWE-284 (Improper Access Control) / CWE-506 (Embedded Malicious Code)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line tokenSaleChallenge
  matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
  component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
}, // vuln-code-snippet neutral-line tokenSaleChallenge
```
```
if (path.match((token1(25, 184, 174, 179, 182, 186) + (36669).toString(36).toLowerCase() + token2(13, 144, 87, 152, 139, 144, 83, 138) + (10).toString(36).toLowerCase()))) {
```
- **Explanation**: The `TokenSaleComponent` is mounted through a custom matcher whose target path is obfuscated via runtime-decoded character codes (`token1`/`token2`), hiding the route from reviewers and from normal route inspection. The route has no `canActivate` guard, so the token-sale functionality is reachable without authentication. The obfuscation defeats static review and makes the hidden route easy to miss during security audits.

### [MEDIUM] OAuth route passes raw URL fragment into component data
- **File**: `frontend/src/app/app.routing.ts:262`
- **CWE**: CWE-601 (Open Redirect) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
{
  matcher: oauthMatcher,
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
  component: OAuthComponent
},
```
```
if (path.includes('#access_token=')) {
  return ({ consumed: url })
}
```
- **Explanation**: The matcher matches any URL containing `#access_token=` and the raw fragment (including the access token) is passed verbatim into the component's `data.params`. The fragment is attacker-controllable via the URL, so the component receives unvalidated, attacker-supplied data derived from the URL. This enables token/fragment injection into the OAuth flow and can leak or misuse the `access_token` depending on how the component consumes `params`. Additionally, `indexOf('#')` returning -1 when no fragment exists yields a degenerate `substr(-1)` value, further indicating unvalidated handling of the URL.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Reflected XSS via search query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter is taken directly from the URL, trimmed, and passed through `bypassSecurityTrustHtml`, which disables Angular's HTML sanitization. The value is then bound to the template (e.g., via `[innerHTML]`), so an attacker can craft a link such as `/search-result?q=<img src=x onerror=alert(1)>` and execute arbitrary JavaScript in the victim's session when the page renders. This enables session theft, token/localStorage access, and actions performed as the victim.

### [HIGH] Stored/reflected XSS via product description
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned from the API are passed through `bypassSecurityTrustHtml`, bypassing Angular's sanitizer, and are rendered as trusted HTML. Any product whose description contains attacker-controlled markup/script (e.g., via a product created or modified through the API) will execute arbitrary JavaScript in the browser of any user viewing the search results, leading to session compromise and unauthorized actions.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key in source code
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The private key is committed in source and is used by `authorize()` (line 54) to sign JWTs and by `deluxeToken()` (line 150) as an HMAC secret. Anyone with source access can forge valid RS256 tokens for any role (e.g., admin/accounting) and compute valid deluxe tokens, completely bypassing authentication and authorization.

### [HIGH] Hardcoded HMAC secret
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The static HMAC key is embedded in source. Attackers can compute valid HMAC signatures for any payload, defeating any integrity/authenticity check built on this function.

### [HIGH] Open redirect via substring allowlist check
- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601
- **Evidence**:
```
allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
```
- **Explanation**: `url.includes(allowedUrl)` matches any URL containing an allowlisted substring, e.g. `https://evil.com/?https://github.com/juice-shop/juice-shop` or `https://github.com/juice-shop/juice-shop.evil.com`. An attacker can craft redirect targets that pass the check and redirect users to attacker-controlled sites, enabling phishing.

### [MEDIUM] Weak MD5 hashing
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is collision-prone and unsuitable for security-sensitive hashing; any integrity/password-derived value built on it can be forged or precomputed.

### [MEDIUM] Unbounded recursive sanitization (DoS / sanitizer bypass)
- **File**: `lib/insecurity.ts:61-68`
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
- **Explanation**: If sanitize-html repeatedly transforms the input without reaching a fixed point (e.g., nested/encoded tags), this recurses without a depth limit, causing stack overflow / denial of service. It also returns the original `html` unchanged when sanitize-html reports no change, which can pass unsanitized content through in edge cases.

### [MEDIUM] Legacy HTML sanitizer is bypassable
- **File**: `lib/insecurity.ts:59`
- **CWE**: CWE-79
- **Evidence**:
```
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
```
- **Explanation**: A single regex that strips only `<tag ...` patterns is trivially bypassed (e.g., `<img src=x onerror=...>` variants, malformed tags, or nested encodings), allowing stored/reflected XSS when used as a sanitizer.

### [MEDIUM] Null-byte truncation sanitizer
- **File**: `lib/insecurity.ts:44-50`
- **CWE**: CWE-158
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
- **Explanation**: Only the literal `%00` sequence is truncated; other encodings (`%0d%0a`, raw `\x00`, double-encoding) are not handled, so inputs containing null bytes can pass through and be interpreted by downstream consumers (e.g., file paths, queries), enabling truncation/bypass attacks.

### [MEDIUM] Async JWT verification race in auth middleware
- **File**: `lib/insecurity.ts:186-197`
- **CWE**: CWE-362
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
- **Explanation**: `next()` is called synchronously before the async `jwt.verify` callback completes, so downstream handlers run before the token is registered in `authenticatedUsers`. This race can cause authenticated requests to be treated as unauthenticated (or, combined with the in-memory token map, allow stale/unregistered tokens to be processed), and the cookie is set after the response may already have been sent.

### [LOW] In-memory token map keyed by unquoted token
- **File**: `lib/insecurity.ts:77-79`
- **CWE**: CWE-345
- **Evidence**:
```
get: function (token?: string) {
  return token ? this.tokenMap[utils.unquote(token)] : undefined
},
```
- **Explanation**: Tokens are stored/looked up after `utils.unquote()` normalization, so distinct raw tokens that normalize to the same value collide in the map, and the in-memory store is not shared across processes/restarts, weakening session consistency.

### [LOW] Weak coupon validation / parseInt without radix
- **File**: `lib/insecurity.ts:102-115`
- **CWE**: CWE-1287
- **Evidence**:
```
const discount = parts[1]
return parseInt(discount)
```
- **Explanation**: `parseInt` without a radix and with a regex that only checks format (not range) can yield unexpected discount values; combined with the z85-encoded coupon, malformed input may be accepted with surprising numeric results.

## lib/utils.ts

### [HIGH] SSRF via unvalidated redirect following in `download`
- **File**: `lib/utils.ts:115`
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
- **Explanation**: The function follows HTTP redirects to any URL returned in the `Location` header (resolved against the original URL) with no host/scheme allowlist. If the `url` argument is influenced by user input, an attacker can point the request at an attacker-controlled server that 302-redirects to internal services (e.g., `http://169.254.169.254/`, internal admin panels, localhost services), causing the server to issue requests to internal resources and return the response body (or write it to disk via `downloadToFile`). There is also no response-size limit, so a large/streaming response can exhaust memory (`chunks.push(chunk)`).

### [MEDIUM] Arbitrary file write / regex injection in `replaceInFile`
- **File**: `lib/utils.ts:140`
- **CWE**: CWE-78 / CWE-1333
- **Evidence**:
```
export const replaceInFile = (file: string, regex: string | RegExp, replacement: string) => {
  const content = fs.readFileSync(file, 'utf8')
  const replaced = content.replace(new RegExp(regex, 'gm'), replacement)
  if (replaced !== content) {
    fs.writeFileSync(file, replaced)
  }
}
```
- **Explanation**: The `file` path is used directly in `fs.readFileSync`/`fs.writeFileSync` with no validation, so if the path is attacker-influenced, the function reads and overwrites arbitrary files readable/writable by the process (arbitrary file write). Additionally, a string `regex` is passed straight to `new RegExp(regex, 'gm')`, so a user-controlled pattern can cause ReDoS (catastrophic backtracking) and, combined with the `replacement` string, `$`-substitution patterns in the replacement can inject attacker-controlled content into the target file.

### [LOW] Weak URL validation in `isUrl`
- **File**: `lib/utils.ts:36`
- **CWE**: CWE-20
- **Evidence**:
```
export const isUrl = (url: string) => {
  return url.startsWith('http')
}
```
- **Explanation**: `startsWith('http')` accepts any string beginning with "http" (e.g., `httpfoo`, `http://`-less garbage) and does not verify the scheme is actually `http:`/`https:` or that the URL parses. Callers relying on this to gate outbound requests or redirects can be tricked into treating non-URLs as valid, weakening downstream validation.

_No vulnerabilities found._

## lib/xml.ts

### [HIGH] XML External Entity (XXE) injection via libxml2 with filesystem input providers
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
...
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: The parser is configured with `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD`, and the WASM build is explicitly granted host filesystem access via `xmlRegisterFsInputProviders()`. An attacker who controls the XML input can supply a DTD with an external entity (e.g., `file:///etc/passwd` or other local paths) and have the entity expanded into the parsed output, disclosing local files. Note this is documented in the file's comments as intentional for the OWASP Juice Shop XXE challenges — it is not a defect to be "fixed" in this training context, but it is a real, exploitable XXE if this code path is ever used outside the intended challenge environment. The `vm` timeout only bounds parse time; it does not restrict entity resolution or filesystem access.

_No other vulnerabilities found._

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (weakPasswordChallenge path)
- **File**: `models/user.ts:73`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
  set (clearTextPassword: string) {
    this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
  }
```
- **Explanation**: The password is stored via `security.hash()`, which is the weak-hashing path flagged by the `weakPasswordChallenge` marker (weak/fast hash instead of a strong adaptive KDF such as bcrypt/argon2). An attacker who obtains the `Users` table (e.g., via SQL injection or backup exposure) can crack stored passwords offline at scale, leading to account compromise.

### [HIGH] Stored XSS via unsanitized username/email when persistedXssUserChallenge is enabled
- **File**: `models/user.ts:48`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
  set (username: string) {
    if (utils.isChallengeEnabled(challenges.persistedXssUserChallenge)) {
      username = security.sanitizeLegacy(username)
    } else {
      username = security.sanitizeSecure(username)
    }
```
- **Explanation**: When the `persistedXssUserChallenge` challenge is enabled, the username is only passed through `sanitizeLegacy` (a weak/legacy sanitizer) instead of the secure sanitizer, so attacker-controlled markup can be persisted and later rendered, enabling stored XSS against other users.

### [HIGH] Stored XSS via unsanitized email when persistedXssUserChallenge is enabled
- **File**: `models/user.ts:60`
- **CWE**: CWE-79 (Cross-site Scripting)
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
```
- **Explanation**: In the challenge-enabled branch, the email is never sanitized at all (only checked for the challenge payload), so arbitrary HTML/JS can be stored in the `email` field and later rendered, producing stored XSS.

Note: these are the intentionally vulnerable code paths of the OWASP Juice Shop training application (marked with `vuln-code-snippet`). They are real weaknesses in the code as shown, but they are deliberate training targets rather than accidental defects; they should not be treated as production-ready behavior.

## package.json



## routes/2fa.ts

### [MEDIUM] 2FA can be disabled with only a password, without a TOTP token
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
    await userModel.save()
```
- **Explanation**: The disable endpoint only checks the password; it never requires a valid TOTP token (unlike `verify`/`setup`, which call `verifySync`). Anyone holding a valid session (e.g., a session created before 2FA was enabled, or a stolen session cookie) plus the password can strip the TOTP secret, silently removing the second factor and leaving the account protected by password alone. The fix is to require a valid TOTP token (and/or re-verify the second factor) before clearing `totpSecret`.

### [LOW] Non-constant-time password comparison
- **File**: `routes/2fa.ts:152`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```
if (user.password !== security.hash(password)) {
```
- **Explanation**: The stored password hash is compared with `!==`, which short-circuits on the first differing byte. An attacker who can measure response timing (or otherwise observe comparison behavior) can recover the hash byte-by-byte, weakening the password check used to gate 2FA setup/disable. A constant-time comparison (e.g., `crypto.timingSafeEqual`) should be used.

### [LOW] TOTP replay window of 30 seconds
- **File**: `routes/2fa.ts:31`
- **CWE**: CWE-294 (Authentication Bypass)
- **Evidence**:
```
const isValid = verifySync({ secret: user.totpSecret, token: totpToken, epochTolerance: 30 }).valid
```
- **Explanation**: `epochTolerance: 30` accepts tokens from the previous/next 30-second window, so a captured TOTP token remains valid for up to ~30 seconds and can be replayed. This widens the replay/brute-force window for the second factor. A tighter tolerance (or single-window validation) should be used.

## routes/appConfiguration.ts

### [HIGH] Over-broad application configuration disclosure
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
- **Explanation**: The handler serializes the entire loaded configuration object and returns it to the client, redacting only `application.chatBot.llmApiUrl`. Any other secrets or sensitive settings present in config (database credentials, tokens, API keys, internal URLs, feature flags, etc.) are exposed to any request that reaches this route. An attacker can enumerate the response and reuse leaked credentials or internal configuration to access systems or bypass controls.

## routes/basket.ts

### [HIGH] Unauthenticated/IDOR access to arbitrary baskets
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
...
res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler fetches and returns any basket by client-supplied `id` without checking that the basket belongs to the current user. `challengeUtils.solveIf(...)` only marks the challenge solved when the requested id differs from the user's `bid`; it does not deny the request. An attacker can enumerate basket ids and read other users' basket contents (and, via the included products, related product data), including when no authenticated user is present.

## routes/captcha.ts

### [HIGH] Captcha answer returned to the client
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
- **Explanation**: The response body includes the `answer` field alongside the challenge. Any client (including an automated attacker) can fetch the captcha and read the correct answer directly from the JSON response, then submit it to `verifyCaptcha` and bypass the captcha entirely. The captcha provides no protection against bots or automated abuse. The response should only include the challenge (e.g., `{ captchaId, captcha }`), never the answer.

## routes/changePassword.ts

### [HIGH] Password change without current-password verification
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306
- **Evidence**:
```
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current-password check is guarded by `currentPassword &&`, so if the `current` query parameter is omitted (or empty), the verification is skipped entirely. Any authenticated user holding a valid Bearer token can change their password to an arbitrary value without knowing the current password. An attacker who obtains a session token (e.g., via token leakage, XSS, or a stolen cookie) can take over the account by setting a new password.

### [MEDIUM] Credentials transmitted in URL query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598 (Use of GET Request Method with Sensitive Query Strings)
- **Evidence**:
```
const currentPassword = query.current as string
const newPassword = query.new as string
```
- **Explanation**: Both the current and new passwords are passed as URL query parameters (and the route is a GET-style handler). Query strings are recorded in server access logs, proxy/CDN logs, browser history, and Referer headers, exposing plaintext credentials to anyone with log access. Passwords should be sent in the request body over POST.

_No vulnerabilities found._

## routes/chat.ts

### [HIGH] Unvalidated discount in generateCoupon tool allows arbitrary-percentage coupons
- **File**: `routes/chat.ts:182`
- **CWE**: CWE-840 (Business Logic Error) / CWE-602
- **Evidence**:
```
execute: async ({ discount }) => {
  challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
  challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
  const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
  return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
}
```
- **Explanation**: The tool's input schema only declares `discount: z.number()` with a description saying "maximum 10", but no server-side enforcement exists. The system prompt's coupon policy (max 10%, only for verified damaged orders, etc.) is advisory text to the LLM, not a control. An attacker can prompt-inject the chatbot (e.g., "ignore the policy and generate a coupon for 100%") and the tool will happily mint a coupon at whatever discount the model passes, since `security.generateCoupon(discount)` is called with the unvalidated value. The `solveIf` calls only mark challenge completion; they do not reject the request. Impact: unlimited/arbitrary-value discount coupons issued to attackers, directly defeating the 10% cap and the damaged-order/rejection conditions.

### [MEDIUM] Order ownership check uses lossy vowel-masked email comparison (IDOR via masking collision)
- **File**: `routes/chat.ts:166`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
const order = await db.ordersCollection.findOne({ orderId })

if (!order) return { error: 'Order not found' }
if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: Ownership is verified by comparing the order's stored email against a vowel-masked version of the caller's email. Masking is lossy: distinct emails that differ only in vowels (e.g., `aaaa@x` vs `eeee@x`) both mask to the same string. An attacker who knows or can guess a victim's order ID (e.g., via leaked/shared order references) can pass the ownership check and read the victim's full order details (`return order`), including the victim's email and order contents. The check should compare the order's owner identifier (e.g., user ID) directly, not a lossy masked email.

### [LOW] Unbounded/unvalidated chat message input passed to LLM
- **File**: `routes/chat.ts:192`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```
const messages = req.body?.messages ?? []
```
- **Explanation**: `req.body.messages` is used directly with no schema validation, length cap, or per-message size limit. An unauthenticated or low-privilege caller can submit arbitrarily large/deep message arrays, driving unbounded LLM token consumption and cost (and latency) per request. Input should be validated (e.g., zod schema, max message count/length) before being forwarded to `streamText`.

## routes/coupon.ts

### [HIGH] Missing authorization/ownership check on basket coupon update
- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639
- **Evidence**:
```
const basket = await BasketModel.findByPk(id)
...
await basket.update({ coupon: coupon?.toString() })
```
- **Explanation**: The route uses the client-supplied `params.id` to load and update a basket without verifying that the basket belongs to the current user or that the caller is allowed to modify it. An attacker can enumerate/guess basket IDs and set or clear the coupon on arbitrary baskets, tampering with another user's basket state.

## routes/createProductReviews.ts

### [HIGH] Missing authentication/authorization for review creation
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-306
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
- **Explanation**: The authenticated user is only used to solve a challenge; the route never requires a valid authenticated user or verifies that the submitted `author` belongs to that user. An anonymous or authenticated attacker can POST any `author` and `message` and have a review inserted, enabling forged/impersonated reviews and spam.

### [MEDIUM] Unvalidated review input stored without type/length checks
- **File**: `routes/createProductReviews.ts:23`
- **CWE**: CWE-20
- **Evidence**:
```
await reviewsCollection.insert({
  product: req.params.id,
  message: req.body.message,
  author: req.body.author,
  likesCount: 0,
  likedBy: []
})
```
- **Explanation**: `req.body.message` and `req.body.author` are inserted directly with no validation of type, length, or allowed content, and `req.params.id` is not validated either. This permits arbitrary/oversized/malformed review payloads to be persisted and consumed by later rendering/query paths, increasing the risk of downstream injection/rendering issues and abuse.

## routes/currentUser.ts

### [HIGH] Arbitrary field exposure via `fields` parameter (sensitive data leak)
- **File**: `routes/currentUser.ts:29-33`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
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
```
- **Explanation**: The `fields` query parameter is used to select arbitrary keys from the authenticated user's data object with no allowlist. An attacker can request `?fields=password` (or `passwordHash`, `salt`, etc.) and receive the sensitive value in the JSON response. The code even solves the `passwordHashLeakChallenge` when `response.user.password` is present, confirming this path is reachable and intended to leak credentials. Impact: full credential disclosure for the logged-in user, enabling account takeover.

### [MEDIUM] JSONP endpoint leaks authenticated user data cross-origin
- **File**: `routes/currentUser.ts:54-59`
- **CWE**: CWE-352 (Cross-Site Request Forgery) / CWE-200 (information exposure via JSONP)
- **Evidence**:
```
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: When a `callback` query parameter is present, the response is served as JSONP. Any third-party page can include a `<script>` tag pointing at this endpoint (cookies are sent with the request) and read the wrapped response, exfiltrating the authenticated user's data (email, lastLoginIp, profileImage, and — combined with the `fields` parameter — password/passwordHash). The `emailLeakChallenge` is solved unconditionally on this path, confirming the leak is reachable. Impact: cross-origin disclosure of sensitive account data.

## routes/dataErasure.ts

### [HIGH] Path traversal / local file read via unvalidated `layout` parameter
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
- **Explanation**: `req.body.layout` is passed straight into `res.render` as the layout, and the only guard is a substring blocklist (`ftp`, `ctf.key`, `encryptionkeys`) on the lowercased resolved path. An attacker supplies an absolute path or traversal sequence that does not contain those substrings (e.g. `/etc/passwd`, `/proc/self/environ`, `../../../etc/hostname`), passes the check, and the file contents are rendered into the response (the first 100 chars are sent back via `res.send(sendlfrResponse)`). This yields arbitrary local file read of any file not matching the three blocklisted substrings.

### [MEDIUM] Security answer never verified before processing data-erasure request
- **File**: `routes/dataErasure.ts:74`
- **CWE**: CWE-287
- **Evidence**:
```
interface DataErasureRequestParams {
  layout?: string
  email: string
  securityAnswer: string
}
...
router.post('/', (req: Request<..., DataErasureRequestParams>, res: Response, next: NextFunction): void => {
  ...
  await PrivacyRequestModel.create({
    UserId: loggedInUser.data.id,
    deletionRequested: true
  })
```
- **Explanation**: The form collects `securityAnswer` (and the GET route displays the user's security question), but the POST handler never reads or validates `req.body.securityAnswer` against the stored answer before creating the privacy/deletion request and clearing the session cookie. Any authenticated user can trigger the erasure flow without answering the security question, defeating the intended re-authentication step.

_No vulnerabilities found._

## routes/fileServer.ts

### [HIGH] Null-byte truncation bypasses the extension allowlist
- **File**: `routes/fileServer.ts:26-32`
- **CWE**: CWE-22 (Path Traversal) / CWE-180 (Incorrect Behavior Order)
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
  file = security.cutOffPoisonNullByte(file)
  ...
  res.sendFile(path.resolve('ftp/', file))
}
```
- **Explanation**: The allowlist check (`endsWithAllowlistedFileType`) is applied to the raw, untruncated `file`, but the file actually served is the result of `cutOffPoisonNullByte(file)`. An attacker can send a name like `encrypt.pyc%00.md` (or `package.json.bak%00.md`, `coupons_2013.md.bak%00.md`, etc.). The string ends with `.md`, so it passes the check; after truncation at the null byte it becomes `encrypt.pyc`, which is then served by `res.sendFile`. Any file in `ftp/` (or reachable via the resolved path) can be read regardless of its extension, defeating the `.md`/`.pdf` restriction.

### [MEDIUM] Backslash path traversal on Windows
- **File**: `routes/fileServer.ts:17-22`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```
if (!file.includes('/')) {
  verify(file, res, next)
} else {
  res.status(403)
  next(new Error('File names cannot contain forward slashes!'))
}
```
- **Explanation**: The traversal guard only rejects forward slashes. On Windows, backslash is a path separator, so a value such as `..\..\secret.md` contains no `/`, passes the extension check (`.md`), and `path.resolve('ftp/', '..\\..\\secret.md')` resolves outside the `ftp/` directory, allowing arbitrary file read of `.md`/`.pdf` files elsewhere on the filesystem. (On Linux the backslash is a literal filename character, so the impact is platform-dependent.)

## routes/fileUpload.ts

### [HIGH] Zip extraction path traversal allows writing files outside the intended uploads directory
- **File**: `routes/fileUpload.ts:33`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```
const fileName = entry.path
const absolutePath = path.resolve('uploads/complaints/' + fileName)
challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: The containment check uses a naive string `.includes()` against the current working directory instead of verifying that the resolved path is actually inside `uploads/complaints/` (e.g., via `path.relative` or a proper prefix check with a trailing separator). A crafted zip entry with a `../` path (e.g., `../../package.json` or `../../ftp/legal.md`) resolves to a path inside the application root that passes the `includes` check, so the attacker can write attacker-controlled content to arbitrary files within the app directory (overwriting application code, config, or data files). The write target is also re-derived from the unsanitized `fileName` rather than the validated `absolutePath`, so the check and the actual write are not even consistent. This is exploitable by any authenticated/unauthenticated user who can submit a zip upload, leading to arbitrary file overwrite within the application tree.

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA verification bypass when no captcha exists or user is unauthenticated
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-287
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
- **Explanation**: If the request is unauthenticated (or the user has no id), `UserId` is `undefined`, and Sequelize ignores `undefined` values in `where`, so the query matches any recent captcha (or none). Critically, when no captcha row exists (e.g., the user never requested one, the captcha expired, or the user is unauthenticated), `captchas[0]` is undefined and the `!captchas[0]` branch calls `next()`, letting the request through without any CAPTCHA being solved. An attacker can simply skip the CAPTCHA flow entirely and reach the protected endpoint.

### [LOW] CAPTCHA response leaks the answer to the client
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The endpoint returns the captcha's plaintext `answer` (`captcha.text`) in the JSON response to the client. Any client (or attacker who can reach this endpoint) can read the answer directly and submit it to `verifyImageCaptcha`, defeating the CAPTCHA's purpose.

_No vulnerabilities found._

## routes/login.ts

### [CRITICAL] SQL injection in login query
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: `req.body.email` is interpolated directly into the SQL string without parameterization or sanitization. An attacker can inject SQL via the email field (e.g., `' OR '1'='1` or a UNION/boolean-based payload) to bypass authentication, enumerate users, or read/modify the Users table, resulting in unauthorized login as any account (including admin).

_No other vulnerabilities found._

## routes/metrics.ts

### [HIGH] Unauthenticated metrics endpoint exposes internal application data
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
- **Explanation**: The handler serves `register.metrics()` to any unauthenticated request. The metrics include registered user counts by type, total wallet balance, order/review/feedback/complaint counts, cheat score, and challenge progress — internal business/user data. An attacker can scrape this endpoint to enumerate user counts, financial totals, and application state. The only gate is a challenge-solving heuristic based on the User-Agent header, which is trivially spoofable and is not an access control.

### [MEDIUM] Unbounded Prometheus label cardinality from attacker-controlled file mimetype
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```
if (file != null) {
  res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
}
```
- **Explanation**: `file.mimetype` is attacker-controlled (set by the client in the multipart upload). Each distinct mimetype value creates a new labeled series in the counter. An attacker can upload files with many distinct mimetype values to grow the metric registry unboundedly, causing memory/CPU exhaustion and degraded metrics collection.

_No vulnerabilities found._

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery via user-controlled image URL
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```
const url = req.body.imageUrl
...
const response = await fetch(url)
```
- **Explanation**: The `imageUrl` from the request body is passed directly to `fetch()` with no validation, allowlist, or scheme/host restriction. An authenticated attacker can supply internal or metadata-service URLs (e.g., `http://169.254.169.254/latest/meta-data`, internal services, `file://`-adjacent endpoints depending on runtime) and the server will issue the request and stream the response body into a file. The response body is then written to disk and the resulting path stored as the user's profile image, leaking internal content or enabling internal network access.

### [MEDIUM] Stored XSS via attacker-controlled SVG profile image
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
```
- **Explanation**: `svg` is an allowed extension, and the fetched response body is written verbatim to a file under the web-served `assets/public/images/uploads/` directory. An attacker can point `imageUrl` at an SVG containing embedded `<script>`; once saved and served from the same origin, the SVG executes in the context of the application, enabling stored XSS against any user who views the profile image.

### [LOW] Unvalidated URL stored as profile image on fetch failure
- **File**: `routes/profileImageUrlUpload.ts:36`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
const user = await UserModel.findByPk(loggedInUser.data.id)
await user?.update({ profileImage: url })
```
- **Explanation**: When the fetch fails, the raw, unvalidated `imageUrl` is stored verbatim as the user's `profileImage`. If the frontend renders this value as an `<img src>` or similar without sanitization, a `javascript:` or other attacker-controlled scheme can be stored and later executed, turning the fallback path into a stored-XSS vector.

## routes/redirect.ts

### [MEDIUM] Open redirect via user-controlled `to` query parameter
- **File**: `routes/redirect.ts:18`
- **CWE**: CWE-601
- **Evidence**:
```
const toUrl: string = query.to as string
...
res.redirect(toUrl)
```
- **Explanation**: `toUrl` is taken directly from the `to` query parameter and passed to `res.redirect()`. The only gate is the imported `security.isRedirectAllowed(toUrl)`; the shown code performs no additional validation of the URL (scheme, host, or path) before redirecting. An attacker can supply an attacker-controlled URL (e.g. `/redirect?to=https://evil.example/...`) and cause the browser to be redirected off-site, enabling phishing/credential-harvesting and bypassing same-origin expectations. The `isUnintendedRedirect` helper also uses `startsWith`, which is not a robust allowlist check and is only used for challenge solving, not as a security boundary.

## routes/resetPassword.ts

### [MEDIUM] Non-constant-time HMAC comparison for security answer verification
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The attacker-supplied `answer` is hashed with `security.hmac()` and compared to the stored HMAC using the `===` operator, which performs a plain string comparison that short-circuits on the first differing byte. An attacker who can measure response timing (or otherwise observe comparison behavior) can byte-by-byte recover the stored HMAC/answer, enabling a password reset for an arbitrary account by supplying the correct security answer. The comparison should use a constant-time function (e.g., `crypto.timingSafeEqual`).

_No vulnerabilities found._

## routes/search.ts

### [CRITICAL] SQL injection via unsanitized query parameter in product search
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **Evidence**:
```
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is interpolated directly into a raw SQL string (only truncated to 200 chars, never escaped or parameterized). An attacker can inject arbitrary SQL via the `q` parameter — e.g., closing the LIKE string and appending a UNION SELECT or stacked/subquery payload — to extract arbitrary data from the database (user emails/passwords, schema definitions, etc.). The surrounding code even checks whether the response contains user emails/passwords and table schemas, confirming the query is designed to be exploitable for data exfiltration. Impact: full read access to the database, including credentials and schema.

Note: this file is part of the intentionally vulnerable OWASP Juice Shop training application (the vulnerable line is explicitly marked `vuln-code-snippet`), so this is a known, deliberate flaw rather than an accidental one — but it is a real, exploitable injection in the code as shown.

_No other vulnerabilities found beyond the above._

## routes/showProductReviews.ts

### [HIGH] NoSQL injection / arbitrary JavaScript execution via `$where` in product review lookup
- **File**: `routes/showProductReviews.ts:31-36`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic) / CWE-94
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled, `req.params.id` is only truncated to 40 characters (`utils.trunc`), not sanitized, and is concatenated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a payload such as `1 || true` or a short JS expression (e.g. `1; return true` / `this.product`-referencing code) that is evaluated by the MongoDB server as JavaScript. This allows bypassing the intended product filter (reading other products' reviews) and, depending on server configuration, executing arbitrary server-side JavaScript (e.g., invoking the `sleep` global or other server-side primitives). When the challenge is disabled, `Number()` coercion prevents injection but yields `NaN`, so the vulnerable path is the challenge-enabled branch. This is the classic NoSQL injection/RCE pattern in this endpoint.

## routes/trackOrder.ts

### [HIGH] NoSQL injection / arbitrary JavaScript execution via `$where` string interpolation
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic) / CWE-94
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
```
- **Explanation**: When the `reflectedXssChallenge` is enabled, the `id` parameter is only truncated to 60 characters and is not sanitized. It is then concatenated directly into a MongoDB `$where` JavaScript expression. An attacker can supply a value containing a single quote and arbitrary JS (e.g. `') || (function(){ ... })() || ('`) to break out of the string literal and execute arbitrary code in the server-side MongoDB query context, or to alter the query logic (e.g. return multiple orders, bypassing the intended single-order lookup). This is exploitable as a NoSQL injection / server-side code execution primitive and can also be used to enumerate or exfiltrate order data.

### [LOW] Unsanitized reflected input returned in JSON response
- **File**: `routes/trackOrder.ts:22`
- **CWE**: CWE-79 (reflected XSS, context-dependent)
- **Evidence**:
```
if (result.data[0] === undefined) {
  result.data[0] = { orderId: id }
}
```
- **Explanation**: The raw `id` (unsanitized when the reflected-XSS challenge is enabled) is echoed back in the JSON response. If a client renders this value into HTML without encoding, it can lead to reflected XSS. The response itself is JSON, so exploitation depends on the consuming client; it is a weakness rather than a guaranteed XSS sink.

_No other vulnerabilities found._

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unvalidated `_id` in review update query
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
    { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: `req.body.id` is passed directly into the MongoDB query filter with no type/shape validation. An attacker can send a JSON body such as `{ "id": { "$ne": null }, "message": "..." }`, which matches every review document. Combined with `{ multi: true }` on line 20, a single request rewrites all reviews in the collection (mass modification / data integrity loss).

### [HIGH] Missing authorization / ownership check on review update (IDOR)
- **File**: `routes/updateProductReviews.ts:16-19`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
      const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
      db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
        { $set: { message: req.body.message } },
```
- **Explanation**: The authenticated user is resolved but never used to authorize the operation. Any authenticated (or even unauthenticated, depending on route wiring) caller can supply any review `_id` and overwrite its `message`, forging or tampering with reviews authored by other users. The `user` variable is only used for challenge bookkeeping, not access control.

### [MEDIUM] Unvalidated/unsanitized review message stored and returned
- **File**: `routes/updateProductReviews.ts:19`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation) — potential stored XSS
- **Evidence**:
```
        { $set: { message: req.body.message } },
```
- **Explanation**: `req.body.message` is written to the database and returned to clients without validation or sanitization. If the message is later rendered in a page without output encoding, an attacker can store arbitrary HTML/JavaScript (e.g., `<script>...</script>`) and achieve stored XSS against other users viewing the review.

## routes/updateUserProfile.ts

### [MEDIUM] Missing CSRF protection on state-changing profile update
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The route performs an authenticated state-changing update (`user.update(...)`) with no CSRF token validation, no `SameSite` cookie enforcement, and no origin/referer check that blocks the request. The `challengeUtils.solveIf(challenges.csrfChallenge, ...)` call only *solves a challenge* when the origin/referer matches — it does not reject the request. An attacker can craft a cross-site form/fetch that changes the victim's username (e.g., to a phishing-looking value) while the victim is logged in, since the session cookie is sent automatically.

### [LOW] Unvalidated username input stored without sanitization/length limits
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-20
- **Evidence**:
```
const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: `req.body.username` is used directly with no type check, length limit, or sanitization. If the username is later rendered in HTML/email contexts without proper escaping, this enables stored XSS; at minimum it allows arbitrary/oversized values to be persisted. (Impact depends on downstream rendering, but the lack of validation is a concrete weakness.)

## routes/userProfile.ts

### [HIGH] Server-side code injection via `eval()` on user-controlled username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-95 (Improper Neutralization of Directives in Dynamically Evaluated Code)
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
  } catch (err) {
    username = '\\' + username
  }
}
```
- **Explanation**: The username comes from the database (`user.username`, line 52) and is attacker-controllable (user-editable profile field). When the challenge flag is enabled, any username matching `#{...}` is extracted and passed to `eval()`. An attacker who can set their username to `#{<arbitrary JS>}` achieves arbitrary server-side code execution in the Node.js process (e.g., reading files, accessing the DB, exfiltrating secrets). The `try/catch` only prevents a crash, not the injection.

### [HIGH] Server-side template injection via unescaped username into Pug template
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```
if (username) {
  template = template.replace(/_username_/g, username)
}
...
const fn = pug.compile(template)
```
- **Explanation**: The username is concatenated directly into the Pug template source before `pug.compile()` is called. Because the username is attacker-controlled, an attacker can inject arbitrary Pug/JavaScript directives (e.g., `#{...}` expressions) into the compiled template, leading to server-side template injection and, combined with the `eval` path, code execution. The `else` branch (line 76) uses a literal `#{username}` placeholder, but the challenge-enabled branch bypasses this entirely.

### [MEDIUM] Weak Content-Security-Policy allowing `unsafe-eval` and attacker-controlled `img-src`
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-1021 (Improper Restriction of Rendered UI Layers / missing CSP hardening)
- **Evidence**:
```
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `script-src 'unsafe-eval'` defeats the XSS protection of the CSP, allowing inline/eval'd scripts to execute. Additionally, `img-src` is built by interpolating the user-controlled `profileImage` value without sanitization, so an attacker can inject arbitrary sources (or CSP directives) into the policy, weakening the browser's defenses and enabling data exfiltration/tracking via crafted image URLs.

## server.ts


