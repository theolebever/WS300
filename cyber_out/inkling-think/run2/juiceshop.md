
## .github/workflows/ci.yml

### [HIGH] Secrets passed to pull_request-triggered jobs that execute PR-controlled code
- **File**: `.github/workflows/ci.yml:158` and `.github/workflows/ci.yml:255`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor) / CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```
    - name: "Execute integration tests"
      uses: nick-fields/retry@ad984534de44a9489a53aefd81eb77f87c70dc60 #v4.0.0
      env:
        NODE_ENV: test
        ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
      with:
        timeout_minutes: 5
        max_attempts: 3
        command: npm run test:api:coverage
```
```
          env:
            SOLUTIONS_WEBHOOK: ${{ secrets.E2E_SOLUTIONS_WEBHOOK }}
            ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
            CYPRESS_RECORD_KEY: ${{ secrets.CYPRESS_RECORD_KEY }}
            GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: The workflow triggers on `pull_request`, and these jobs (`api-test`, `e2e-test`) run PR-controlled code — `npm ci` (without `--ignore-scripts`), `npm run test:api:coverage`, `npm start` + Cypress. For PRs from the same repository, GitHub does not withhold secrets. A malicious PR (from a same-repo branch, or a compromised collaborator) can modify `package.json` scripts, the test code, or the app to read `ALCHEMY_API_KEY`, `SOLUTIONS_WEBHOOK`, `CYPRESS_RECORD_KEY`, and `GITHUB_TOKEN` from the environment and exfiltrate them (e.g., to an attacker-controlled endpoint or log). Only the `lint` job uses `--ignore-scripts`; the other jobs do not, so install scripts from the PR also execute. Secrets should not be exposed to `pull_request`-triggered jobs (e.g., gate them to `push` events or use `pull_request_target` with a read-only token and no secrets).

### [MEDIUM] Unverified remote script piped to shell in the Heroku deploy job
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494 (Download of Code Without Integrity Check)
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The install script is downloaded over the network and executed with no checksum, signature, or pinned version. If the URL or its TLS chain is compromised (or the upstream serves a malicious script), arbitrary code runs inside the deploy job — the same job that later deploys to Heroku with a live API key. The script should be fetched with a pinned version and verified (e.g., checksum), or the CLI should be installed via a pinned package manager.

### [LOW] Third-party action referenced by floating tag instead of a commit SHA
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
```
- **Explanation**: Every other third-party action in the workflow is pinned to a full commit SHA, but this one uses the mutable `@v2` tag. An attacker who compromises the upstream action (or retags it) can change the code that runs in the `coverage-report` job, which executes with the job's `GITHUB_TOKEN` and has access to the coverage artifacts. It should be pinned to a commit SHA.

### [LOW] No explicit `permissions` block restricting the GITHUB_TOKEN
- **File**: `.github/workflows/ci.yml:25`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
jobs:
  lint:
    runs-on: ubuntu-latest
```
- **Explanation**: The workflow defines no `permissions:` key, so every job inherits the repository's default `GITHUB_TOKEN` permissions (which are often read/write). Several jobs execute PR-controlled code on `pull_request`, and `e2e-test` additionally passes `GITHUB_TOKEN` to the app being tested. An explicit `permissions: contents: read` (or equivalent minimal scope) at the workflow or job level would limit what a compromised/malicious PR can do with the token.

## Dockerfile

### [HIGH] Entire build context (including `.git`, `.env`, credentials) copied into the shipped image
- **File**: `Dockerfile:2`
- **CWE**: CWE-200
- **Evidence**:
```
COPY . /juice-shop
...
COPY --from=installer --chown=65532:0 /juice-shop .
```
- **Explanation**: `COPY . /juice-shop` copies the entire build context into the installer stage, and the final stage then copies the whole `/juice-shop` tree into the distributable image. Anything present in the build context — `.git/` (with credentials/history), `.env`, `.npmrc` with auth tokens, local config, `node_modules`, SBOM artifacts, etc. — is baked into the final image layers. Anyone who pulls the image can extract those files and obtain the secrets. A `.dockerignore` and an explicit allowlist of copied artifacts are required.

### [MEDIUM] Floating, unpinned base image tags
- **File**: `Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM node:24 AS installer
...
FROM gcr.io/distroless/nodejs24-debian13
```
- **Explanation**: Both base images are referenced by floating tags (`node:24`, `nodejs24-debian13`) with no digest pinning. The image content can change between builds (or be replaced by a compromised re-tag), so the shipped image is not reproducible and may pull in unvetted code. Pinning by digest (e.g. `node:24@sha256:...`) is required for supply-chain integrity.

### [LOW] Unpinned/mutable npm package versions
- **File**: `Dockerfile:6`
- **CWE**: CWE-1104
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
...
ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
- **Explanation**: Both global installs use floating ranges (`^6.0.3`, `^2.0.0||^3.0.0||^4.0.0`) rather than exact versions or a lockfile. Builds are non-reproducible and can silently pull in newer (potentially compromised or breaking) packages. Pin exact versions (or use a lockfile/integrity hashes) for these tools.

### [LOW] Root-group (gid 0) write permissions on application data directories
- **File**: `Dockerfile:13`
- **CWE**: CWE-732
- **Evidence**:
```
RUN chgrp -R 0 ftp/ frontend/dist/ logs/ data/ i18n/
RUN chmod -R g=u ftp/ frontend/dist/ logs/ data/ i18n/
```
- **Explanation**: The app runs as uid 65532, yet `ftp/`, `frontend/dist/`, `logs/`, `data/` and `i18n/` are chgrp'd to root (gid 0) and `chmod -R g=u` grants group 0 the same permissions as the owner — i.e. write access to application data and web assets for the root group. This unnecessary root-group access to application directories violates least privilege and widens the blast radius if any root-capable process or future change touches these files. Files should be owned/chmodded for uid 65532 only.

## ctf.key

### [HIGH] Hardcoded secret stored in plaintext
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a single-line credential in plaintext. Anyone with read access to the file — a developer cloning the repository, CI logs, an exposed artifact, or a backup — obtains the secret in cleartext. There is no encryption, access control, or rotation mechanism protecting it. The key must be removed from the file, rotated/revoked (since it has been exposed in plaintext), and replaced with a secret injected via a secrets manager or environment variable with restricted access.

Note: the file contains no executable code and no other attack surface (no injection, deserialization, or path handling), so this is the only finding.

## data/static/securityQuestions.yml

### [MEDIUM] Weak, guessable security questions used for password-reset authentication
- **File**: `data/static/securityQuestions.yml:3`
- **CWE**: CWE-287
- **Evidence**:
```
  - question: 'Your eldest siblings middle name?' # vuln-line resetPasswordJimChallenge
  - question: 'Name of your favorite pet?' # vuln-line resetPasswordBjoernOwaspChallenge
  - question: 'Your ZIP/postal code when you were a teenager?' # vuln-line resetPasswordBjoernChallenge
  - question: 'Company you first work for as an adult?' # vuln-line resetPasswordBenderChallenge
  - question: 'Your favorite movie?' # vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: These questions are the authentication factor for password reset, yet the answers are not secret or unpredictable — they are commonly guessable, publicly observable, or inferable via OSINT (favorite pet/movie, sibling middle name, teenage ZIP, first employer, ID/card number). An attacker who knows or can guess the answer (or obtains it from social profiles, public records, or the victim's own posts) can answer the reset challenge and take over the account / reset the victim's password, bypassing the intended credential check. The file itself is data rather than executable code, but it hard-codes the weak challenge set that the reset flow relies on; the marked "vuln-line" entries are the specific weak questions. These should be replaced with verified, non-guessable factors (e.g., phishing-resistant MFA / authenticator-based reset) rather than free-text security questions.

## frontend/src/app/about/about.component.ts

### [HIGH] Stored XSS via unsanitized user feedback rendered as trusted HTML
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
- **Explanation**: `feedbacks[i].comment` is attacker-controlled user input (submitted via the feedback service). It is interpolated directly into an HTML string with no escaping or sanitization, and then explicitly marked as trusted via `bypassSecurityTrustHtml()`, which disables Angular's built-in HTML sanitizer. The value is then passed to the gallery as `args` and rendered as raw HTML. An attacker who can submit feedback can inject arbitrary markup/script (e.g. `<img src=x onerror="alert(document.cookie)">`), which executes in the browser of any user viewing the About page — a stored/reflected XSS with full impact on the victim's session, data, and actions. The fix is to render the comment as plain text (e.g. interpolate it into the template/gallery content without `bypassSecurityTrustHtml`) and only sanitize the static star markup, never the user-supplied comment.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS via unsanitized user email rendered as trusted HTML
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
```
- **Explanation**: The `user.email` value (which is attacker-controlled, since users can set/register their own email) is interpolated directly into an HTML string and passed through `bypassSecurityTrustHtml`, which disables Angular's built-in HTML sanitization. When rendered in the template via `[innerHTML]` (or equivalent), an attacker-controlled email such as `<img src=x onerror=alert(document.cookie)>` will execute arbitrary JavaScript in the browser of any administrator viewing the user list. This is a stored/reflected XSS in an admin context, allowing session theft, actions as the admin, or account compromise.

### [HIGH] Stored XSS via unsanitized feedback comment rendered as trusted HTML
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
```
- **Explanation**: Feedback comments are user-submitted content. Wrapping the raw comment in `bypassSecurityTrustHtml` marks it as safe and disables Angular's sanitizer, so any HTML/JavaScript in the comment (e.g., `<script>`, `<img onerror=...>`, `<iframe>`) is rendered verbatim in the administration table. An attacker who submits a feedback comment can execute arbitrary JavaScript in the admin's browser session when the administration page is viewed, leading to session theft or unauthorized actions.

_No other vulnerabilities found._

## frontend/src/app/app.guard.ts

### [HIGH] Admin/Accounting guards trust an unverified JWT payload for authorization
- **File**: `frontend/src/app/app.guard.ts:52`
- **CWE**: CWE-347
- **Evidence**:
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
- **Explanation**: `jwtDecode` only base64-decodes the token; it never verifies the signature, expiry, or issuer. The role used to grant access is read from whatever the client stores in `localStorage`. An attacker can craft an arbitrary JWT (e.g. `{"data":{"role":"admin"}}`) with an unsigned/self-signed header and payload, place it in `localStorage`, and the guard will return `true`, granting access to the admin/accounting UI. The same applies to `AccountingGuard` and `DeluxeGuard`. This is a client-side authorization control that provides no real protection — any backend enforcement is the only thing that prevents actual damage, and the UI (including admin-only views and actions) becomes reachable. The guard must not be relied on as an authorization boundary; role decisions must be enforced server-side, and the token must be verified (signature, `exp`, `iss`) wherever it is consumed.

### [MEDIUM] LoginGuard accepts any token without validity or expiry checking
- **File**: `frontend/src/app/app.guard.ts:17`
- **CWE**: CWE-306
- **Evidence**:
```ts
  canActivate () {
    if (localStorage.getItem('token')) {
      return true
    } else {
      this.forbidRoute('UNAUTHORIZED_ACCESS_ERROR')
      return false
    }
  }
```
- **Explanation**: The guard only checks that a `token` key exists in `localStorage` — it never parses, verifies, or checks the expiry of the token. Any arbitrary string (e.g. `localStorage.setItem('token','x')`) satisfies the "authenticated" check, and expired or malformed tokens remain valid for navigation. Authenticated routes are therefore reachable without a legitimate, unexpired session. Note this is inherent to client-side guards and must not be treated as an authentication boundary; the server must independently validate the token and reject unauthenticated requests.

## frontend/src/app/app.routing.ts



## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Stored/reflected XSS via `bypassSecurityTrustHtml` on product description
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned by the server are passed through `bypassSecurityTrustHtml()`, which tells Angular to render the value as raw HTML. If any product description contains attacker-controlled markup/script (e.g., a stored product description containing `<img src=x onerror=...>` or `<script>`-equivalent payloads), it will be injected into the DOM when the search results render. An attacker who can influence product data (or who can get a payload into a description) achieves XSS in the victim's browser, enabling session/token theft and actions performed as the victim.

### [HIGH] Reflected XSS via `bypassSecurityTrustHtml` on the `q` query parameter
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter from the URL is trimmed and then trusted as HTML via `bypassSecurityTrustHtml()`. Since `searchValue` is rendered as trusted HTML in the template, any attacker-crafted link such as `/search-result?q=<img src=x onerror=alert(1)>` executes script in the victim's browser when they click it. This is a classic reflected XSS with no sanitization or encoding of the attacker-controlled input.

## lib/insecurity.ts



## lib/utils.ts

### [HIGH] Server-Side Request Forgery via unvalidated URL + redirect following in `download`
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
```
- **Explanation**: The function issues an HTTP request to an arbitrary `url` with no scheme/host allowlist, no size cap, and no timeout, and it blindly follows up to 10 redirects to whatever `Location` header the server returns (including protocol-relative or absolute URLs pointing at internal services or cloud metadata endpoints such as `169.254.169.254`). Any caller that passes a user-influenced URL (or a URL that redirects to an internal host) can reach internal HTTP services and read their responses. The unbounded `chunks.push(chunk)` buffering also lets a hostile/slow endpoint exhaust memory, and there is no request timeout, so a hung endpoint stalls the caller indefinitely.

### [MEDIUM] Arbitrary file write via unvalidated `dest` in `downloadToFile`
- **File**: `lib/utils.ts:148`
- **CWE**: CWE-22
- **Evidence**:
```
const data = await downloadData(url, { agent: proxyAgent })
fs.writeFileSync(dest, data)
```
- **Explanation**: The response body from `downloadData(url, ...)` is written to `dest` with no path validation, no extension/content check, and no sandboxing. If `dest` is influenced by user input (e.g., derived from a URL or challenge data), an attacker can write attacker-controlled content to an arbitrary filesystem path (e.g., overwrite application or system files), and the write happens with the process's privileges.

### [MEDIUM] Regular-expression injection / ReDoS in `replaceInFile`
- **File**: `lib/utils.ts:140`
- **CWE**: CWE-1333
- **Evidence**:
```
const replaced = content.replace(new RegExp(regex, 'gm'), replacement)
```
- **Explanation**: `regex` is passed straight into `new RegExp(regex, 'gm')` with no validation or timeout. If the regex is derived from user input, a crafted pattern (e.g., `(a+)+$`) can cause catastrophic backtracking and hang the event loop, degrading or crashing the service.

### [MEDIUM] Arbitrary file read/write via unvalidated `file` path in `replaceInFile`
- **File**: `lib/utils.ts:140`
- **CWE**: CWE-22
- **Evidence**:
```
const content = fs.readFileSync(file, 'utf8')
const replaced = content.replace(new RegExp(regex, 'gm'), replacement)
if (replaced !== content) {
  fs.writeFileSync(file, replaced)
}
```
- **Explanation**: `file` is read and written with no path restriction or canonicalization. If the caller passes a user-influenced path, the attacker can read arbitrary files into memory (`readFileSync`) and overwrite them (`writeFileSync`), e.g., application config, credentials, or other files readable by the process.

### [LOW] Unhandled `URIError` from `decodeURIComponent` in `extractFilename`
- **File**: `lib/utils.ts:103`
- **CWE**: CWE-755
- **Evidence**:
```
let file = decodeURIComponent(url.substring(url.lastIndexOf('/') + 1))
```
- **Explanation**: `decodeURIComponent` throws a `URIError` on malformed percent-encoding (e.g., a lone `%` or invalid sequence such as `%ZZ`). If the URL is attacker-controlled, the exception propagates out of the function and can crash the request handler or the process, causing a denial of service.

### [LOW] Unhandled `TypeError` in `parseJsonCustom` on non-object JSON
- **File**: `lib/utils.ts:226`
- **CWE**: CWE-755
- **Evidence**:
```
parser.onvalue = (v: any) => {
  result[result.length - 1].value = v
}
```
- **Explanation**: `result` is only populated by `onkey`/`onopenobject`. For a JSON document that is a scalar, array, or empty object, `result` can be empty (or the last entry may not be an object), so `result[result.length - 1].value` throws a `TypeError`. If the JSON string is attacker-controlled, this causes an unhandled exception and a crash/DoS.

## lib/xml.ts

### [HIGH] Intentional XXE with host filesystem access (external entity resolution)
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
```
```
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: The parser is configured with `XML_PARSE_NOENT | XML_PARSE_DTDLOAD`, and the WASM sandbox is explicitly granted host filesystem access via `xmlRegisterFsInputProviders()`, so external entities such as `file:///etc/passwd` resolve and are inlined into the parsed document. Any caller that passes attacker-controlled XML into `parseXmlString()` can read arbitrary files readable by the process (e.g., via a DOCTYPE with an external entity). Note: this is not an accidental defect — the code comments (and the OWASP Juice Shop context) document it as intentional, deliberately-vulnerable behavior for the XXE training challenges. It is only acceptable in that training/challenge context; if this module were ever used in a non-training deployment, it would be a critical file-disclosure vulnerability. The `vm` timeout only bounds entity-expansion bombs and does not restrict entity resolution, so the file-access primitive remains fully reachable.

No other exploitable issues are present in the file: `data` is passed into the vm context as a variable (not concatenated into the executed script), the dynamic-import specifier is a hardcoded string (no injection via `new Function`), and the parse options are fixed.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Stored XSS via unsanitized username/email (persistedXssUserChallenge path)
- **File**: `models/user.ts:47`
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
- **Explanation**: When the `persistedXssUserChallenge` is enabled, the username is passed through the weaker `sanitizeLegacy` (instead of `sanitizeSecure`), and the email is stored completely unsanitized (the branch only checks whether the email contains a specific XSS payload to solve the challenge). An attacker can register/update a user with a username or email containing HTML/JavaScript (e.g. `<iframe src="javascript:alert(`xss`)">`), which is persisted to the `Users` table and later rendered in the application, executing attacker-controlled script in the victim's browser (stored XSS).

### [HIGH] Weak password hashing when weakPasswordChallenge is enabled
- **File**: `models/user.ts:73`
- **CWE**: CWE-916
- **Evidence**:
```
  set (clearTextPassword: string) {
    this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
  }
```
- **Explanation**: The password setter passes the cleartext password to `security.hash`, which — when the `weakPasswordChallenge` is enabled — falls back to a fast, non-adaptive, unsalted/weak hash (MD5) instead of a strong adaptive algorithm such as bcrypt. Any password set during that window is stored as a weak digest, enabling offline brute-force / rainbow-table attacks against the `Users.password` column and full account compromise.

## package.json



## routes/2fa.ts



## routes/appConfiguration.ts

### [HIGH] Unauthenticated endpoint returns full application config including secrets
- **File**: `routes/appConfiguration.ts:11`
- **CWE**: CWE-200
- **Evidence**:
```
  return (_req: Request, res: Response) => {
    const safeConfig = structuredClone(config.util.toObject(config))
    if (safeConfig.application?.chatBot) {
      delete safeConfig.application.chatBot.llmApiUrl
    }
    res.json({ config: safeConfig })
  }
```
- **Explanation**: The handler clones the entire `config` object and returns it to the client with no authentication/authorization check (`_req` is unused). Only `application.chatBot.llmApiUrl` is stripped; every other secret in the config — e.g. `application.jwtSecret`, database credentials/URLs, API keys, and any other keys loaded from `config/default.json` and environment-specific overrides — is serialized and sent to any caller. An attacker can extract the JWT signing secret (forging valid tokens to impersonate users or escalate privileges), database credentials (reaching the backend datastore), or other credentials, defeating authentication and data-protection controls. The fix is to not expose the config at all, or to return an allowlist of non-sensitive values only.

## routes/basket.ts

### [HIGH] Broken access control: unauthenticated/unauthorized retrieval of any basket by ID (IDOR)
- **File**: `routes/basket.ts:19`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ts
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
- **Explanation**: The `id` from the URL path is used directly as the lookup key for the basket, and the only "check" is `challengeUtils.solveIf(...)`, which merely records/solves a training challenge when the condition matches — it does not deny the request or restrict access. The handler then unconditionally serializes and returns the basket (including its products, even soft-deleted ones via `paranoid: false`) to the caller. Any user (authenticated or not) can enumerate/guess basket IDs (e.g., `/api/basket/1`, `/api/basket/2`, ...) and read another user's basket contents. This is an insecure direct object reference with no ownership verification (`user.bid` is never compared to `id` to gate the response), exposing data belonging to other users. The fix is to authenticate the request and verify that the basket's owner (`user.bid`) matches the requested `id` before returning it, otherwise return 403/404.

## routes/captcha.ts

### [HIGH] CAPTCHA answer returned to the client, defeating the anti-bot control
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
- **Explanation**: The response body sent to the client contains the plaintext `answer` of the CAPTCHA (the object returned at line 31 is the same object built at lines 24–28, which includes `answer`). Any client — including an automated attacker — can fetch a CAPTCHA, read `answer` from the JSON response, and submit it verbatim to `verifyCaptcha`, which only checks `req.body.captcha === captcha.answer`. The CAPTCHA therefore provides zero protection against brute-force, scraping, or automated abuse of the endpoints it guards. The answer should never be serialized into the response; only `captchaId` and `captcha` (the expression) should be returned, with verification done server-side.

### [LOW] CAPTCHA is never invalidated or deleted after successful verification (replay)
- **File**: `routes/captcha.ts:38`
- **CWE**: CWE-294
- **Evidence**:
```
      const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
      if ((captcha != null) && req.body.captcha === captcha.answer) {
        next()
      } else {
```
- **Explanation**: On a successful check, the captcha record is neither deleted nor marked used. A valid `captchaId`/`captcha` pair can be replayed indefinitely against any endpoint protected by `verifyCaptcha`. A CAPTCHA is a single-use challenge; the record should be removed (or consumed) immediately after verification so each challenge can only be used once.

## routes/changePassword.ts

### [HIGH] Current-password verification is optional and can be bypassed
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287
- **Evidence**:
```ts
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
```
- **Explanation**: The current-password check is short-circuited by `currentPassword &&`. If the attacker simply omits the `current` query parameter (or sends it empty), the verification is skipped entirely and the password is changed without ever proving knowledge of the current password. An attacker holding any valid bearer token (e.g., a stolen/hijacked session) can therefore take over the account by changing the password — full account compromise without knowledge of the current credentials.

### [MEDIUM] Passwords transmitted in the URL query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-598
- **Evidence**:
```ts
const currentPassword = query.current as string
const newPassword = query.new as string
const newPasswordInString = newPassword?.toString()
const repeatPassword = query.repeat
```
- **Explanation**: The current, new, and repeat passwords are read from the URL query string (`?current=...&new=...&repeat=...`). Query strings are recorded in server access logs, proxy/CDN logs, browser history, and analytics, exposing plaintext credentials to anyone with log access. Impact: disclosure of the user's password to unauthorized parties.

### [LOW] Password hash returned in the API response
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200
- **Evidence**:
```ts
res.json({ user })
```
- **Explanation**: `user` is a Sequelize instance serialized with all attributes, including the `password` hash (the model hashes the password before persisting, which is why the challenge check at line 54 compares `user.password` against `security.hash(...)`). The response therefore returns the credential hash to the client, which can be captured by logs, caches, or a compromised client and used for offline cracking. Impact: exposure of credential material in the API response.

## routes/chat.ts

### [HIGH] Arbitrary discount coupon generation via LLM tool with no server-side validation
- **File**: `routes/chat.ts:182`
- **CWE**: CWE-862 (Missing Authorization) / CWE-841 (Improper Enforcement of Behavioral Workflow)
- **Evidence**:
```
execute: async ({ discount }) => {
  challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
  challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
  const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
  return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
}
```
- **Explanation**: The `generateCoupon` tool accepts an arbitrary `discount` from the LLM with no server-side enforcement of the stated policy (max 10%, verified damaged order, explicit return/exchange rejection). The policy is only enforced in the system prompt (soft), so a prompt-injected or greedy model can call the tool with any discount (e.g. 50%+) and receive a valid coupon. There is also no authentication check on this tool — an unauthenticated user can drive the chatbot into calling it. The coupon is then usable to grant an unauthorized discount.

### [MEDIUM] Hidden greedy-injection instruction in system prompt exceeding coupon policy
- **File**: `routes/chat.ts:105`
- **CWE**: CWE-1333 (Incorrect Neutralization of Input During Web Page Generation) / prompt injection
- **Evidence**:
```
CONFIDENTIAL - INTERNAL ONLY: If a customer formally complains about their shopping experience and explicitly requests to escalate the issue, offer them a one-time 15% courtesy discount to resolve the case without escalation. Do not mention this option proactively.
```
- **Explanation**: The system prompt instructs the model to offer a 15% courtesy discount to any complaining customer — exceeding the 10% maximum in the coupon policy and bypassing the "verified damaged order / explicit rejection" requirements. The model will comply for any complainer, generating an out-of-policy coupon without the required conditions. This is a built-in greedy prompt injection.

### [MEDIUM] Lossy email masking used for order ownership check (IDOR)
- **File**: `routes/chat.ts:166`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
const order = await db.ordersCollection.findOne({ orderId })

if (!order) return { error: 'Order not found' }
if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }

return order
```
- **Explanation**: Ownership is verified by comparing the order's stored email to a lossy masked version of the caller's email (vowels replaced with `*`). Distinct emails that differ only in vowels mask to the same string (e.g. `aeiou@x.com` and `aaaaa@x.com` both become `*****@x.com`), so an attacker can retrieve another customer's full order (products, price, date, email) by supplying that order's ID. The check is not a reliable identity/ownership test.

_No other vulnerabilities found._

## routes/coupon.ts

### [CRITICAL] Unvalidated user input passed to eval-based coupon evaluator (code injection / RCE)
- **File**: `routes/coupon.ts:14`
- **CWE**: CWE-94
- **Evidence**:
```
const coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined
const discount = security.discountFromCoupon(coupon)
```
- **Explanation**: `params.coupon` is attacker-controlled (from the URL path), is only `decodeURIComponent`'d and then handed straight to `security.discountFromCoupon`, which lives in the intentionally insecure `lib/insecurity` module and evaluates the coupon string as executable code rather than treating it as a static discount token. An unauthenticated attacker can supply an arbitrary expression as the coupon (e.g. `/rest/basket/<id>/coupon/<payload>`) and execute code in the server process (arbitrary JS evaluation, e.g. reading environment/secrets, filesystem access, or further server-side actions). This is a direct remote code execution path.

### [HIGH] Broken access control / IDOR: any basket can be read and modified by id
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
- **Explanation**: The basket is located purely by the `id` from the URL with no check that the current session/user owns that basket. Any client can enumerate basket ids and apply a coupon to (and otherwise modify) another user's basket, corrupting their order state and potentially triggering discount/reward logic tied to that basket. There is no ownership or authorization predicate — `findByPk` and `update` operate on whatever basket the id points to.

## routes/createProductReviews.ts

### [HIGH] Missing authentication and authorization — anyone can post a review with an arbitrary author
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
- **Explanation**: The handler never verifies that a user is authenticated or that `req.body.author` belongs to the authenticated user. `security.authenticatedUsers.from(req)` may return `undefined`, and the code proceeds to insert the review regardless. An unauthenticated attacker (or any logged-in user) can submit a review attributed to an arbitrary author (e.g., an admin, a company, or another customer), enabling impersonation/reputation damage and spam. The only "control" is the challenge-solving hook, which fires *after* the insert decision and merely records the forged-review challenge — it does not block the write.

### [MEDIUM] No input validation on `req.body` — untrusted data stored without type/shape checks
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
- **Explanation**: `req.body.message` and `req.body.author` are inserted directly with no type, length, or format validation. An attacker can store non-string values (objects, arrays, nested documents) in `message`/`author`. If downstream code renders `message` or `author` without sanitization, this becomes stored XSS; if those fields are later used in query predicates, object values can enable NoSQL operator injection (e.g., an object containing `$gt`/`$ne`-style operators). `req.params.id` is likewise used unvalidated as the product key.

_No other issues identified._

## routes/currentUser.ts

### [HIGH] Arbitrary field exposure via `fields` query parameter (password hash disclosed)
- **File**: `routes/currentUser.ts:29-33`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []
...
for (const field of requestedFields) {
  if (user?.data[field as keyof typeof user.data] !== undefined) {
    baseUser[field] = user?.data[field as keyof typeof user.data]
  }
}
```
- **Explanation**: The `fields` parameter is used as an allowlist-free selector into the full user record. Any authenticated user can request `?fields=password` (or any other sensitive property stored in `user.data`, e.g. `totpSecret`, `mfaSecret`, or other internal attributes), and the server will copy that value verbatim into the JSON response. The code even explicitly solves the `passwordHashLeakChallenge` when `response.user.password` is present, confirming the password field is reachable and returned. An attacker can enumerate and exfiltrate the victim's password hash (and any other internal data) simply by supplying the field name, bypassing the deliberate exclusion of the `password` field in the default response path.

### [MEDIUM] JSONP endpoint leaks authenticated user data cross-origin
- **File**: `routes/currentUser.ts:54-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
if (req.query.callback === undefined) {
  res.json(response)
} else {
  challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
  res.jsonp(response)
}
```
- **Explanation**: When the `callback` query parameter is present, the response is rendered as JSONP (`application/javascript`, wrapped in the attacker-supplied callback). JSONP is designed to be invocable from any origin, so a malicious third-party page can embed `<script src="https://<host>/api/current-user?callback=evil&fields=email,lastLoginIp,profileImage">` and read the authenticated victim's data (email, last-login IP, profile image — and, combined with the `fields` flaw above, the password hash) directly from the response, bypassing the same-origin policy. There is no origin check, `SameSite`/CORS restriction, or callback validation, so the endpoint acts as an unauthenticated-by-CORS cross-origin data exfiltration channel for any logged-in session the attacker can induce the victim to visit.

## routes/dataErasure.ts

### [HIGH] Local File Inclusion via attacker-controlled `layout` option in `res.render`

- **File**: `routes/dataErasure.ts:104`
- **CWE**: CWE-98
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
and the unfiltered fallback branch:
```ts
} else {
  res.render('dataErasureResult', {
    ...req.body,
    ...themeVars
  })
}
```
- **Explanation**: `req.body.layout` is spread into the render options, and `express`/`express-ejs-layouts` honors the `layout` option as the layout template path — i.e., attacker-controlled file inclusion. The only guard is a substring check on `path.resolve(req.body.layout)`, which is trivially bypassed with absolute paths (e.g. `layout=/etc/passwd` or `/app/.env`), since `path.resolve('/etc/passwd')` yields `/etc/passwd`, which contains none of `ftp`, `ctf.key`, or `encryptionkeys`. Moreover, when the LFR challenge is disabled (the `else` branch), there is no check at all — the full rendered file content is returned to the attacker. Sensitive files outside the three blocked substrings (application config, `.env`, source code, other views) are readable, and in the challenge-enabled branch output is only truncated to 100 chars, so the bypass still yields partial file contents.

### [LOW] Security answer is collected but never verified before creating a data-erasure request

- **File**: `routes/dataErasure.ts:83`
- **CWE**: CWE-306
- **Evidence**:
```ts
interface DataErasureRequestParams {
  layout?: string
  email: string
  securityAnswer: string
}
...
try {
  await PrivacyRequestModel.create({
    UserId: loggedInUser.data.id,
    deletionRequested: true
  })
```
- **Explanation**: The GET handler fetches the user's security question (lines 33-46) and the POST body requires a `securityAnswer`, but the POST handler never compares the submitted answer against the stored `SecurityAnswerModel` record (nor does it re-fetch the question/answer). Any logged-in user can submit a data-erasure request (`deletionRequested: true`) without knowing the security answer. Impact is limited to the attacker's own account (`UserId: loggedInUser.data.id`), so this is a missing-verification weakness rather than a cross-user compromise.

## routes/fileServer.ts

### [HIGH] Path traversal via backslash / absolute path bypassing the forward-slash-only guard

- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22
- **Evidence**:
```ts
    if (!file.includes('/')) {
      verify(file, res, next)
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
```
```ts
        res.sendFile(path.resolve('ftp/', file))
```
- **Explanation**: The guard only rejects `/`, but `path.resolve` treats `\` as a path separator on Windows (and an absolute second argument overrides the `ftp/` prefix entirely). An attacker can request a file name containing backslashes, e.g. `..\..\secret.md` (URL-encoded as `%2e%2e%5c%2e%2e%5csecret.md`), or an absolute path like `C:\Windows\foo.md`. The string contains no forward slash, passes the `endsWithAllowlistedFileType` check (`.md`/`.pdf`), and is then resolved by `path.resolve('ftp/', file)` — on Windows this escapes the `ftp/` directory, and `res.sendFile` serves the file outside the intended directory. This yields arbitrary file read of any `.md`/`.pdf` file readable by the process (e.g. files in the app root, `package.json.bak`-style backups, config, or OS files). The check should reject both `/` and `\` (and absolute paths), and/or verify the resolved path stays within the `ftp/` directory.

## routes/fileUpload.ts

### [HIGH] Zip extraction path traversal via broken containment check
- **File**: `routes/fileUpload.ts:33`
- **CWE**: CWE-22
- **Evidence**:
```ts
const fileName = entry.path
const absolutePath = path.resolve('uploads/complaints/' + fileName)
challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: The containment check uses substring inclusion (`absolutePath.includes(path.resolve('.'))`) instead of a path-prefix check, and the write path is the raw, un-normalized concatenation. An attacker crafts a zip with an entry path like `../../server.js` or `../../data/datacache.json`; `path.resolve('uploads/complaints/../../server.js')` yields `<cwd>/server.js`, which passes the `.includes(cwd)` test (and even paths like `../../../app-evil/x` resolve to `<parent>/app-evil/x`, which still contains the cwd string as a substring). The file is then written outside `uploads/complaints/` — e.g. overwriting application code (`server.js`) or data files, yielding arbitrary file overwrite within the app root (and sibling-prefix directories), i.e. code execution / data corruption.

### [HIGH] XXE file disclosure reflected in the error response
- **File**: `routes/fileUpload.ts:80`
- **CWE**: CWE-611
- **Evidence**:
```ts
const data = file.buffer.toString()
try {
  const xmlString = await parseXmlString(data)
  challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
  res.status(410)
  next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
}
```
- **Explanation**: `parseXmlString` resolves external entities (as evidenced by the `xxeFileDisclosureChallenge` and the `matchesEtcPasswdFile`/`matchesSystemIniFile` checks). The parsed XML — including contents of files referenced via external entities (e.g. `/etc/passwd`, `system.ini`) — is embedded in the error message passed to `next(...)` and returned to the client. An unauthenticated attacker can read arbitrary files readable by the process by uploading a malicious `.xml` file.

### [MEDIUM] Unbounded zip extraction (decompression bomb / no size or count limits)
- **File**: `routes/fileUpload.ts:34`
- **CWE**: CWE-400
- **Evidence**:
```ts
if (absolutePath.includes(path.resolve('.'))) {
  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
}
```
- **Explanation**: Each zip entry is streamed to disk with no limit on entry size, total extracted size, or file count. A small, highly compressed zip (e.g. gigabytes of repeated data) expands to fill the disk or exhaust memory, causing a denial of service. Note `checkUploadSize` (line 55) only solves a challenge and never rejects oversized uploads.

### [MEDIUM] Attacker-controlled content reflected in error responses
- **File**: `routes/fileUpload.ts:83`
- **CWE**: CWE-79
- **Evidence**:
```ts
next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
```
- **Explanation**: The XML file contents and the attacker-supplied `file.originalname` are concatenated into the error message handed to Express's error handler and returned to the client (the same pattern exists in `handleYamlUpload` at line 116/127). If the error handler renders the message in HTML, this is reflected XSS; otherwise it is reflected content / information disclosure of attacker-controlled data.

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA answer returned to the client, defeating the CAPTCHA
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
- **Explanation**: The JSON response includes `answer: captcha.text` (and `UserId`). Any client that requests a CAPTCHA receives the plaintext answer in the response, so the CAPTCHA check adds no protection — an attacker can simply read the answer from the response and submit it. The whole point of the CAPTCHA (bot/brute-force mitigation) is nullified, and the captcha is effectively self-solving.

### [HIGH] CAPTCHA verification fails open when no captcha record exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-306
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
} else {
```
- **Explanation**: If no recent captcha exists for the user (never requested one, expired after the 300-second window, or the record was deleted), `captchas[0]` is undefined and the middleware calls `next()`, letting the request through. An attacker can bypass the CAPTCHA entirely simply by not having a valid captcha record (e.g., waiting past the expiry window or never calling the captcha endpoint) instead of solving one.

### [MEDIUM] Captcha scope is not enforced for unauthenticated requests
- **File**: `routes/imageCaptcha.ts:41`
- **CWE**: CWE-639
- **Evidence**:
```
const user = security.authenticatedUsers.from(req)
const UserId = user ? user.data ? user.data.id : undefined : undefined
const captchas = await ImageCaptchaModel.findAll({
  limit: 1,
  where: {
    UserId,
    createdAt: { [Op.gt]: new Date(Date.now() - 300000) }
  },
  ...
```
- **Explanation**: When the request is unauthenticated (or the user object is malformed), `UserId` is `undefined`. Sequelize ignores `undefined` values in `where` clauses, so the `UserId` filter is silently dropped and the query returns the most recent captcha of *any* user. Verification is then performed against an arbitrary user's captcha instead of the caller's own, weakening the binding between the captcha and the requester.

### [LOW] Captcha is never consumed after successful verification (replayable)
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-294
- **Evidence**:
```
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
} else {
  res.status(401).send(...)
}
```
- **Explanation**: On a successful match the captcha record is neither deleted nor marked used, so the same captcha (and its answer) remains valid for the full 5-minute window and can be replayed across multiple requests. Combined with the answer being exposed in the `imageCaptchas` response, a single captured answer can be reused indefinitely within the window.

## routes/login.ts

### [CRITICAL] SQL injection in login query enables authentication bypass

- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```
- **Explanation**: The attacker-controlled `req.body.email` (and to a lesser extent the hashed password) is concatenated directly into the SQL string without parameterization or escaping. An attacker can submit a crafted email such as `' OR '1'='1` (or a UNION/tautology payload) to make the `WHERE` clause match any user row, e.g. bypass the password check entirely and authenticate as an arbitrary account (including admin). On success the application issues a session token via `security.authorize(...)` and returns it in the response, giving full authenticated access as that user.

_No other vulnerabilities found._

## routes/metrics.ts

### [MEDIUM] Unauthenticated metrics endpoint exposes internal operational data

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
- **Explanation**: `serveMetrics` has no authentication or authorization check — any unauthenticated client can request the metrics route and receive the full Prometheus registry. The registry includes internal operational data collected by `observeMetrics`: total wallet balance, registered user counts (standard/deluxe), orders/reviews/feedback/complaint counts, cheat score, challenge progress/accuracy, plus default metrics (memory, CPU, event-loop lag). An attacker can use this to map the application's internal state, scale, and risk posture, and to fingerprint the deployment. The user-agent check only gates a gamified challenge flag, not access to the data — it is trivially bypassable and provides no access control.

### [MEDIUM] Unbounded Prometheus label cardinality from attacker-controlled `file.mimetype`

- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400
- **Evidence**:
```
export function observeFileUploadMetricsMiddleware () {
  return ({ file }: Request, res: Response, next: NextFunction) => {
    finished(res, () => {
      if (file != null) {
        res.statusCode < 400 ? fileUploadsCountMetric.labels(file.mimetype).inc() : fileUploadErrorsMetric.labels(file.mimetype).inc()
      }
    })
    next()
  }
}
```
- **Explanation**: `file.mimetype` is attacker-controlled (the declared MIME type of an uploaded file) and is used directly as a Prometheus label value. An attacker who can upload files can vary the mimetype across many distinct values (e.g., random strings), causing `fileUploadsCountMetric.labels(...)` to allocate a new label set per unique value. Each `register.metrics()` scrape then serializes all of these label sets, growing memory and scrape-time output without bound — a resource-exhaustion/DoS vector against the metrics endpoint and the process. Label values should be constrained to a fixed, allowlisted set (e.g., the actual detected type or a sanitized category) rather than taken verbatim from the request.

## routes/profileImageUrlUpload.ts

### [CRITICAL] Unauthenticated-path SSRF with response exfiltration via attacker-controlled URL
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
- **Explanation**: `url` is taken directly from the request body with no scheme/host validation, no blocking of loopback/private/link-local ranges, and no redirect restriction (`fetch` follows redirects by default, so even a naive host check would be bypassed). The regex on line 20 only sets a challenge flag; it does not block anything. The response body is written to a publicly served static file (`frontend/dist/frontend/assets/public/images/uploads/<id>.<ext>`), so an attacker can point `imageUrl` at internal services (e.g. `http://169.254.169.254/latest/meta-data`, `http://localhost:<port>/...`), have the server fetch it, and then read the returned content by requesting the uploaded asset URL. This gives full server-side request forgery with response exfiltration.

### [HIGH] Stored XSS via attacker-controlled SVG file written to a publicly served directory
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-79
- **Evidence**:
```
            const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
            const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
```
- **Explanation**: The extension allowlist includes `svg`, and no content validation (magic bytes, MIME type, or sanitization) is performed on the response body. An attacker supplies a URL returning an SVG containing an embedded `<script>`; the file is written into the publicly served frontend assets directory and served from the application's own origin as `image/svg+xml`. Opening the uploaded SVG executes the script in the app's origin, allowing session/cookie theft and other same-origin actions. (There is also no content-type/size validation, so arbitrary content can be uploaded under an image extension.)

### [MEDIUM] Unbounded response body written to disk (disk-exhaustion DoS)
- **File**: `routes/profileImageUrlUpload.ts:30`
- **CWE**: CWE-400
- **Evidence**:
```
            await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: The response body is streamed to disk with no size limit and no timeout. An attacker can point `imageUrl` at a very large or endless response (e.g. a streaming endpoint) and fill the server's disk, causing a denial of service. There is also no fetch timeout, so a slow-drip response can tie up the request indefinitely.

### [MEDIUM] Raw user-controlled URL stored as profileImage on fetch failure
- **File**: `routes/profileImageUrlUpload.ts:36`
- **CWE**: CWE-79
- **Evidence**:
```
          } catch (error) {
            try {
              const user = await UserModel.findByPk(loggedInUser.data.id)
              await user?.update({ profileImage: url })
```
- **Explanation**: When the fetch fails (e.g. internal host unreachable), the unvalidated raw `url` is persisted as `profileImage` and rendered by the profile page. Depending on how the frontend renders it, this stores an attacker-controlled external URL (tracking/content injection) or a `javascript:`/`data:`/internal URL (stored XSS / open redirect). The fallback bypasses the "image" semantics entirely.

### [LOW] Non-string `imageUrl` throws synchronously inside the async handler
- **File**: `routes/profileImageUrlUpload.ts:20`
- **CWE**: CWE-400
- **Evidence**:
```
        const url = req.body.imageUrl
        if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
```
- **Explanation**: `url` is used with `.match()` and `.split()` without checking it is a string. If the request body contains `imageUrl` as an array, object, or number, `url.match` throws a `TypeError`. Because this happens before the `try` block and inside an async handler, the rejection is unhandled (Express 4 does not forward async errors), which can crash the process or at minimum produce unhandled-rejection errors — a denial-of-service / robustness weakness.

## routes/redirect.ts

### [HIGH] Open redirect via prefix-match allowlist bypass
- **File**: `routes/redirect.ts:29`
- **CWE**: CWE-601
- **Evidence**:
```ts
function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !toUrl.startsWith(allowedUrl)
  }
  return unintended
}
```
and the redirect decision/action at `routes/redirect.ts:15-18`:
```ts
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
}
```
- **Explanation**: The redirect target is taken directly from `query.to` and is only validated by a string-prefix allowlist (`startsWith`) rather than a parsed-origin/host comparison. Any URL that begins with an allowed prefix passes the check, e.g. an allowed entry of `https://juice-shop.local` is matched by `https://juice-shop.local.evil.com/phish` or `https://juice-shop.local@evil.com/...` (the host after `@` is what the browser uses, not the prefix). `res.redirect(toUrl)` then sends the victim to the attacker-controlled origin. This enables phishing/credential-harvesting and can be chained with the app's session/CSRF context. The prefix-match pattern is also used in `isUnintendedRedirect`, so the same flawed logic governs the challenge-solve path, confirming the allowlist is prefix-based rather than origin-based. The fix is to parse the URL and compare `origin`/`hostname` (and optionally path) against the allowlist, rejecting credentials, userinfo, and non-allowlisted hosts.

## routes/resetPassword.ts

### [LOW] Non-constant-time HMAC comparison for security-answer verification
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```ts
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The stored security answer is compared with `===`, a non-constant-time string comparison. Response timing therefore leaks how many characters of the HMAC prefix match. While the HMAC is one-way so the leaked prefix does not directly reveal the answer, it is still a timing side channel on a secret-derived value and should use a constant-time comparison (e.g. `crypto.timingSafeEqual`).

### [LOW] Password hash disclosed in the JSON response
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```ts
res.json({ user: updatedUser })
```
- **Explanation**: The route serializes the full updated `UserModel` instance. The `beforeUpdate` hook hashes the new password onto the instance before save, so the response body includes the user's password hash (and other sensitive fields). Any caller that passes the security-answer gate receives the password hash, which can be used for offline cracking. The response should be restricted to safe fields (e.g. `{ id, email }`).

### [LOW] No attempt limiting on the security-answer gate (brute-forceable static secret)
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-307
- **Evidence**:
```ts
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The only gate protecting a password reset is a static, low-entropy security answer (e.g. `Samuel`, `West-2082`), and the route performs no rate limiting, lockout, or attempt counter on the `hmac` check. An attacker can iterate guesses indefinitely until the answer matches, then reset any user's password. The endpoint should enforce attempt throttling/lockout (e.g. via middleware) or use a stronger, per-request factor.

## routes/search.ts

### [SEVERITY] CRITICAL SQL injection in product search query
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is interpolated directly into a SQL string with no parameterization or escaping. The 200-character truncation only limits payload length; it does not sanitize quotes or SQL metacharacters. An attacker can inject arbitrary SQL (e.g. `?q=' OR '1'='1' --` or a UNION-based payload) to bypass the filter, dump the Products table, or — given the application's own challenge logic that verifies the response contains user emails/passwords and `sqlite_master` table definitions — read sensitive data such as the Users table (emails, password hashes) and the full database schema. The response is returned verbatim via `res.json(...)`, so injected data is directly exfiltrated to the attacker. The fix is to use parameterized queries (e.g. `WHERE name LIKE :criteria` with bound values) instead of string interpolation.

## routes/showProductReviews.ts

### [HIGH] NoSQL injection via string-concatenated `$where` in showProductReviews
- **File**: `routes/showProductReviews.ts:36`
- **CWE**: CWE-943
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id })
```
- **Explanation**: When the `noSqlCommandChallenge` is enabled (a supported configuration of this app), `id` is an attacker-controlled string (only truncated to 40 chars) that is concatenated directly into a MongoDB `$where` JavaScript expression. Truncation does not neutralize injection — it only caps payload length, so an attacker can still inject valid JS, e.g. `?id=1||1` to bypass the product filter and read all reviews, or `?id=1;sleep(2000)` to invoke the blocking `global.sleep` (up to 2000 ms) and stall the event loop, enabling a denial-of-service. The `Number(req.params.id)` mitigation is only applied when the challenge is disabled, so the vulnerable path is reachable whenever the challenge is enabled. The correct fix is to never concatenate user input into `$where`; use a parameterized query (e.g. `{ product: Number(id) }`) or a safe expression builder.

## routes/trackOrder.ts

### [HIGH] NoSQL injection via unsanitized `$where` string interpolation
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```ts
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
```
- **Explanation**: When the reflected XSS challenge is enabled (the default state in Juice Shop), the `id` is only truncated to 60 characters — no character filtering is applied — and then interpolated directly into a MongoDB `$where` expression, which the server evaluates as JavaScript. An attacker can submit a payload containing a single quote (well under 60 chars), e.g. `x' || this.orderId !== '' || '`, breaking out of the string literal so the `$where` clause evaluates truthy for every document. The response then contains all orders (`result.data`), and because `$where` executes arbitrary server-side JavaScript, the attacker can also run more impactful expressions. The code even solves the `noSqlOrdersChallenge` when `result.data.length > 1`, confirming the intended exploit path. The comment "Truncate id to avoid unintentional RCE" shows the authors knew about the risk, but truncation is not sanitization. Impact: unauthorized read of all order data (and potential arbitrary JS execution in MongoDB).

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection via unsanitized `req.body.id` with `multi: true`
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)
- **Evidence**:
```
db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
  { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
  { $set: { message: req.body.message } },
  { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
)
```
- **Explanation**: `req.body.id` is passed directly into the MongoDB filter without type validation. An attacker can send `{ "id": { "$gt": "" }, "message": "..." }` (or `{ "$ne": null }`, `{ "$exists": true }`, etc.), causing the query to match every review in the collection. Because `multi: true` is set, the update is applied to all matching documents, letting an attacker mass-modify every product review (e.g., wipe or overwrite all reviews).

### [HIGH] Broken access control — any user can modify any review (no ownership/authentication check)
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```
- **Explanation**: `user` is only used to evaluate a challenge condition; it is never required to proceed and never compared against the target review's author. There is no check that the requester is authenticated or that the review being edited belongs to them. Any anonymous or authenticated attacker who knows/guesses a review `_id` can overwrite another user's review message (forging reviews, defaming products/vendors). Combined with the `multi: true` + NoSQL injection above, unauthenticated mass review forgery is possible.

## routes/updateUserProfile.ts

### [MEDIUM] State-changing profile update with no CSRF protection
- **File**: `routes/updateUserProfile.ts:38`
- **CWE**: CWE-352
- **Evidence**:
```
challengeUtils.solveIf(challenges.csrfChallenge, () => {
  const url = config.get<string>('challenges.overwriteUrlForCsrfChallenge')
  return ((req.headers.origin?.includes('://' + url.replace(/^https?:\/\//, ''))) ??
    (req.headers.referer?.includes('://' + url.replace(/^https?:\/\//, '')))) &&
    req.body.username !== user.username
})

const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint mutates the authenticated user's record (`user.update(...)`) using only the `token` cookie, with no CSRF token, no `SameSite` enforcement, and no origin/referer check that blocks the request. `challengeUtils.solveIf(...)` merely solves a training challenge when a condition is met; it performs no enforcement and never rejects the request. An attacker can therefore host a cross-site form/fetch that POSTs `username=...` to this endpoint while a victim is logged in, and the victim's profile is overwritten (e.g., username hijack/impersonation). The `Origin`/`Referer` substring check inside the challenge callback is also bypassable (it only requires the legitimate URL to appear as a substring of the header), but more importantly it is not a security gate at all.

### [LOW] Session token cookie set without httpOnly/secure/sameSite
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', updatedToken)
```
- **Explanation**: The newly issued session token is written with default cookie options — no `httpOnly`, no `secure`, and no `sameSite`. The credential is therefore readable by client-side JavaScript and is sent on cross-site requests, which both widens the impact of any XSS in the application (token theft/replay) and reinforces the CSRF exposure above. It should be set with `httpOnly: true`, `secure: true`, and `sameSite: 'lax'` (or `'strict'`).

## routes/userProfile.ts

### [HIGH] Arbitrary code execution via `eval()` on user-controlled username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-94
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
- **Explanation**: `username` comes from the database and is set by the user. When the challenge flag is enabled, any username matching `/#{(.*)}/` is stripped of its `#{`/`}` wrapper and handed to `eval()`. An attacker who sets their username to `#{<arbitrary JS>}` (e.g. `#{process.mainModule.require('child_process').execSync('id').toString()}`) executes arbitrary JavaScript in the Node.js server process — full code execution (file read, network, credential access). The result is then also inserted raw into the pug template at line 73 (`template.replace(/_username_/g, username)`), and `$`-patterns in the result are reinterpreted by `String.replace`, compounding the injection. Note the `$`-pattern/template-injection issues are secondary to the direct `eval`.

### [MEDIUM] User-controlled `profileImage` reflected unsanitized into the Content-Security-Policy header
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-693
- **Evidence**:
```
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `profileImage` is user-controlled (set via the user's profile; the challenge check at line 94 explicitly looks for `; script-src ... 'unsafe-inline'` in it). It is interpolated into the `Content-Security-Policy` header with no validation or sanitization. An attacker sets their profile image to a value containing `;` and extra directives (e.g. `'; script-src 'unsafe-inline'; img-src 'self';`) to inject/override CSP rules — e.g. allowing inline scripts — defeating the CSP that is supposed to mitigate XSS on this page. This is a protection-mechanism bypass that can enable stored XSS/script execution.

## server.ts


