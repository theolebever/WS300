
## .github/workflows/ci.yml

### [HIGH] Secrets exposed to pull-request-triggered jobs running PR-controlled code
- **File**: `.github/workflows/ci.yml:256`
- **CWE**: CWE-522
- **Evidence**:
```
    e2e-test:
      runs-on: ubuntu-latest
      steps:
        - name: "Execute end-to-end tests"
          uses: cypress-io/github-action@c541a95ea92d9239347a2355f2e895cd4b3f8060 #v7.4.6
          with:
            install: false
            browser: chrome
            start: npm start
            wait-on: http://127.0.0.1:3000
            wait-on-timeout: 90
            record: true
          env:
            SOLUTIONS_WEBHOOK: ${{ secrets.E2E_SOLUTIONS_WEBHOOK }}
            ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
            CYPRESS_RECORD_KEY: ${{ secrets.CYPRESS_RECORD_KEY }}
            GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
```
    api-test:
      ...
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
- **Explanation**: The workflow triggers on `pull_request` (lines 14–19) and neither the `e2e-test` nor the `api-test` job has a job-level `if` restriction, so they run for every PR. These jobs execute PR-controlled code (`npm ci`, `npm start`, and PR-defined `package.json` scripts like `test:api:coverage`), with `GITHUB_TOKEN`, `SOLUTIONS_WEBHOOK`, `ALCHEMY_API_KEY`, and `CYPRESS_RECORD_KEY` in the process environment. A malicious same-repository branch PR (e.g., a modified `package.json` postinstall or a test script that reads `process.env`) can exfiltrate these credentials. Forked PRs have secrets withheld, but any collaborator branch PR receives them in full. The fix is to gate secret-bearing jobs to `push` to trusted branches (or `if: github.event_name == 'push'`), and never export `GITHUB_TOKEN` to PR-executed steps.

### [MEDIUM] Unverified remote script piped to shell for Heroku install
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The install script is fetched over the network and executed without an integrity check (no checksum, signature, or pinned version). A compromised or MitM'd delivery path would execute attacker-controlled code on the CI runner, which then holds `HEROKU_API_KEY` in the next step. This should use a verified/pinned installation method (e.g., pinned CLI package with hash verification).

### [MEDIUM] Unpinned third-party action (mutable tag) in the coverage-report job
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
```
- **Explanation**: Every other third-party action in this workflow is pinned to an immutable commit SHA, but `coverallsapp/github-action` is referenced by a mutable tag (`v2`). A compromised upstream account or tag re-pointing would let an attacker run arbitrary code in the `coverage-report` job (which has access to the repository checkout and `GITHUB_TOKEN`). It should be pinned to a commit SHA like the other actions.

### [LOW] No explicit `permissions:` restriction for the GITHUB_TOKEN
- **File**: `.github/workflows/ci.yml:25`
- **CWE**: CWE-284
- **Evidence**:
```
env:
  NODE_DEFAULT_VERSION: 24
  ...
jobs:
  lint:
```
- **Explanation**: The workflow sets no top-level `permissions:` block, so `GITHUB_TOKEN` inherits the repository default grants (which may include write access). This is especially notable because PR-triggered jobs (e.g., `e2e-test`) execute attacker-influenced code and the token is also passed explicitly via `env`. Scope the top-level token down (e.g., `permissions: contents: read`) and grant more only to jobs that need it.

### [LOW] Unpinned / floating npm packages installed in CI
- **File**: `.github/workflows/ci.yml:275`
- **CWE**: CWE-1104
- **Evidence**:
```
        - name: "Install CLI tools"
          run: |
            npm install --global npm@${{ env.NPM_VERSION }}
            npm install -g typescript@${{ env.TYPESCRIPT_VERSION }}
            npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
            npm install -g archiver
```
```
  TYPESCRIPT_VERSION: '^6.0.3' # keep in sync with package.json
```
```
  CYCLONEDX_NPM_VERSION: '^2.0.0||^3.0.0||^4.0.0'   # keep in sync with package.json
```
- **Explanation**: `archiver` is installed with no version constraint, and `typescript` (`^6.0.3`) and `@cyclonedx/cyclonedx-npm` (`^2.0.0||^3.0.0||^4.0.0`) float on ranges. CI therefore installs whatever the registry resolves to at build time, with no integrity pinning — a hijacked or poisoned new release would execute in the smoke-test job. These should be pinned to exact versions.

## Dockerfile

### [MEDIUM] Unscoped build-context copy bakes repo artifacts into the runtime image
- **File**: `Dockerfile:2`
- **CWE**: CWE-200
- **Evidence**:
```
2 COPY . /juice-shop
...
39 COPY --from=installer --chown=65532:0 /juice-shop .
```
- **Explanation**: `COPY .` copies the entire build context (a checkout would include `.git/`, `.env`, local credentials, service-account files, and build artifacts) into the installer stage. Nothing in the Dockerfile removes these, and the final stage copies all of `/juice-shop` into the distroless runtime image, so any context-resident secrets persist into a publicly distributable image. An attacker with access to the built/pulled image (or anyone who can pull it) can extract source history, environment files, or credentials. Fix by adding a `.dockerignore`/minimal staged context and copying only the required artifacts instead of the whole context.

### [MEDIUM] Mutable, digest-unpinned base image tag
- **File**: `Dockerfile:23`
- **CWE**: CWE-1104
- **Evidence**:
```
23 FROM gcr.io/distroless/nodejs24-debian13
```
- **Explanation**: The base image is referenced by a mutable tag, which can silently change upstream. The build is not reproducible, and there is no integrity verification over the image content — a re-issued tag (poisoned, republished, or simply broken) changes the runtime base for every build without any Dockerfile change. For a publicly released image this is a supply-chain weakness. Fix by pinning the base image by digest (`gcr.io/distroless/nodejs24-debian13@sha256:...`).

### [LOW] Floating version range for installed build tool
- **File**: `Dockerfile:6`
- **CWE**: CWE-1104
- **Evidence**:
```
6 RUN npm install -g typescript@^6.0.3
```
- **Explanation**: The `^` range allows the build to pull a newer, unverified published package at each build, making builds non-deterministic and letting a changed or compromised package slip in without any Dockerfile edit. Build-time tooling only (the final image copies the app tree, not global installs), so impact is limited, but version pinning would restore reproducibility.

### [LOW] Floating multi-version range for installed SBOM tool
- **File**: `Dockerfile:20`
- **CWE**: CWE-1104
- **Evidence**:
```
19 ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'
20 RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
- **Explanation**: The semver OR-range (`^2.0.0||^3.0.0||^4.0.0`) floats to the latest matching version in any of several majors at build time, so the exact tooling executed is not verifiable from the source and can change between builds. Build-time only, but non-deterministic. Fix by pinning a single exact version.

### [LOW] Build-time ARG interpolated into a shell-form RUN
- **File**: `Dockerfile:5`
- **CWE**: CWE-78
- **Evidence**:
```
4 ARG NPM_VERSION=11.19.1
5 RUN npm install -g npm@${NPM_VERSION}
```
- **Explanation**: Shell-form `RUN` expands `${NPM_VERSION}` into the shell command line, so a `--build-arg` value containing shell metacharacters (e.g. from a pipeline where an untrusted party can influence the arg) executes arbitrary commands at build time. Any commands that modify `/juice-shop` persist into the final image via the installer-stage `COPY --from=installer`. The shipped defaults are safe, so this only bites under attacker-influenced build arguments; still, inlining the pinned version (or passing a validated literal rather than a free-form arg) removes the injection surface.

## ctf.key

### [HIGH] Hardcoded plaintext secret in source file
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The repository contains a live-looking credential/signing secret committed in plaintext with no associated rotation, scoping, or protected storage. Anyone with read access to the repository (insiders, CI artifacts, forks, mirrors, or source-leak downstream) can reuse the value to authenticate, sign, or authorize as the service it protects. Rotate/revoke the key and move it to an ephemeral secret manager with access controls; do not keep it in source control.

## data/static/securityQuestions.yml

### [MEDIUM] Static, publicly-known security questions used for account recovery
- **File**: `data/static/securityQuestions.yml:3`
- **CWE**: CWE-521
- **Evidence**:
```
  - question: 'Your eldest siblings middle name?' # ... vuln-line resetPasswordJimChallenge
  - question: 'Name of your favorite pet?' # ... vuln-line resetPasswordBjoernOwaspChallenge
  - question: 'Your ZIP/postal code when you were a teenager?' # ... vuln-line resetPasswordBjoernChallenge
  - question: 'Company you first work for as an adult?' # ... vuln-line resetPasswordBenderChallenge
  - question: 'Your favorite movie?' # ... vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: The same fixed, low-entropy question set is shipped to every user and is committed in the repository. An attacker who can read this file (or the same questions are otherwise well known) can build a dictionary of plausible answers per question and use the password-reset flow to recover/take over accounts. Question answers are static facts (sibling middle name, favorite pet, teen ZIP, first job, favorite movie) that are guessable via social-media/OSINT collection, so the reset factor provides little real assurance.

### [MEDIUM] Security-question prompt invites disclosure of a high-value identifier
- **File**: `data/static/securityQuestions.yml:27`
- **CWE**: CWE-200
- **Evidence**:
```
  question: 'Number of one of your customer or ID cards?'
```
- **Explanation**: This prompt asks the user to reveal a customer/ID card number as a reset answer. That identifier is itself high-value personal data (it can be used for account lookup/fraud). Users are instructed to answer this question to reset or prove identity, meaning an attacker who can pose as the user (or who can induce the victim to answer) can extract the card number, and the answer is then stored as a reusable reset credential. Recovery questions should not solicit identifiers that should never be shared with an unauthenticated reset flow.

## frontend/src/app/about/about.component.ts

### [HIGH] Cross-site scripting (XSS) via unsanitized user-supplied feedback rendered as trusted HTML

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
- **Explanation**: The `comment` field comes from `feedbackService.find()`, i.e. attacker-controllable user feedback. It is interpolated verbatim into an HTML string and then passed to `DomSanitizer.bypassSecurityTrustHtml()`, which disables Angular's built-in HTML sanitization. The resulting string is injected into the ng-gallery slide `args` (figcaption), which is rendered as raw HTML. An attacker who submits feedback containing e.g. `<img src=x onerror="alert(document.domain)">` (or other scriptable/event-handler markup, subject to the sink) will execute JavaScript in the application context in every visitor's browser viewing the About page — enabling session/token theft, actions performed as the logged-in user, or further exploitation. The fix is to render the comment as plain text (e.g. interpolate it in the template with `{{ feedback.comment }}` and let Angular escape it) or sanitize the HTML with `bypassSecurityTrustHtml` removed / a proper sanitizer, never trusting raw user input.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Untrusted user email rendered via `bypassSecurityTrustHtml` (stored XSS)
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
for (const user of this.userDataSource) {
  user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
}
```
- **Explanation**: `user.email` is attacker-controlled profile data (any user can set their email at registration/profile update). It is interpolated into an HTML string and marked as trusted via `bypassSecurityTrustHtml`, defeating Angular's built-in XSS sanitization. When the table renders this value (e.g., with `[innerHTML]`), a payload such as `<img src=x onerror=alert(1)>` or a crafted email containing script/HTML executes in the admin's browser session. An attacker can self-register with a malicious email and drive arbitrary JavaScript execution in the administration panel, stealing session/auth state or performing actions as the admin.

### [HIGH] Untrusted feedback comment rendered via `bypassSecurityTrustHtml` (stored XSS)
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
for (const feedback of this.feedbackDataSource) {
  feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
}
```
- **Explanation**: `feedback.comment` is user-supplied content (anyone can submit feedback). Marking it as trusted HTML disables Angular's sanitization, so any markup/script stored in the feedback is executed when the administration table renders it. An attacker submits feedback containing an XSS payload; when an administrator views the administration page, the payload runs in the admin's origin, enabling session theft/hijacking and unauthorized actions within the admin console.

## frontend/src/app/app.guard.ts

### [MEDIUM] Client-side authorization enforced via unverified, tamperable JWT payload
- **File**: `frontend/src/app/app.guard.ts:54`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-285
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
and in `tokenDecode()` (line 38):
```ts
        payload = jwtDecode(token)
```
- **Explanation**: `jwtDecode` only parses the JWT payload and does not verify the signature, expiry, or issuer. The token is read from `localStorage`, which is fully attacker-controllable in the browser. An attacker who is not an admin can overwrite `localStorage.getItem('token')` with a self-crafted, unsigned/invalid JWT whose payload contains `{"data":{"role":"admin"}}` (e.g. `{"data":{"role":"admin"}}` base64-encoded with any header/signature). The guard then returns `true`, the protected route renders, and any client-side logic gated on this check is bypassed. The same applies to `AccountingGuard` (line 70) and `DeluxeGuard` (line 86). This guard must not be treated as a security boundary — access control must be enforced by the backend on every sensitive request.

### [LOW] LoginGuard gates routes on token presence only, not validity
- **File**: `frontend/src/app/app.guard.ts:18`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```ts
    if (localStorage.getItem('token')) {
      return true
    } else {
```
- **Explanation**: The guard returns `true` for any non-empty string stored as `'token'` — expired, malformed, or fabricated tokens pass. An attacker can set `localStorage.setItem('token', 'x')` and gain client-side access to routes. This is only a UX/gating issue if the backend re-validates the session on every request; it must not be relied upon for access control.

Note: no signature verification, server-side token validation, or expiry check anywhere in the guard path; `console.log(err)` (line 40) logs decode failures but is not exploitable. There is no XSS/injection beyond the above.

## frontend/src/app/app.routing.ts

Note on scope: this file is from OWASP Juice Shop, an intentionally-vulnerable training app whose "vuln-code-snippet" markers denote deliberate challenges. I report only the concrete, exploitable weaknesses visible in the code itself.

### [MEDIUM] OAuth access token embedded in URL fragment and passed as unvalidated route data
- **File**: `frontend/src/app/app.routing.ts:262`
- **CWE**: CWE-598
- **Evidence**:
```
{
  matcher: oauthMatcher,
  data: { params: (window.location.href).substr(window.location.href.indexOf('#')) },
  component: OAuthComponent
},
```
- **Explanation**: The OAuth fragment (`#access_token=...&state=...`) is read verbatim from `window.location.href` and stuffed into route `data.params`, which the component then consumes as the post-auth payload. The access token is stored in the URL itself — persisted in browser history, copied into referrers/log streams — and the raw fragment (including `state`, which is never validated here) is injected into the component without sanitization/validation. The matcher (`path.includes('#access_token=')` at line 292) also matches any URL containing that substring anywhere, not just on the fragment, so an attacker-controlled link can force navigation into OAuth handling with attacker-controlled params.

### [MEDIUM] Unguarded `/score-board` route (broken access control)
- **File**: `frontend/src/app/app.routing.ts:186`
- **CWE**: CWE-306
- **Evidence**:
```
{ // vuln-code-snippet neutral-line scoreBoardChallenge
  path: 'score-board', // vuln-code-snippet vuln-line scoreBoardChallenge
  component: ScoreBoardComponent // vuln-code-snippet neutral-line scoreBoardChallenge
}, // vuln-code-snippet neutral-line scoreBoardChallenge
```
- **Explanation**: The score-board route has no `canActivate` guard at all, so any unauthenticated visitor can load the score-board and view the application's score/progress internals (and any relative state the component exposes). The route is intentionally marked as a challenge (`scoreBoardChallenge`), confirming this is a known missing-restriction flaw.

### [MEDIUM] Unguarded `web3-sandbox` route (broken access control)
- **File**: `frontend/src/app/app.routing.ts:245`
- **CWE**: CWE-306
- **Evidence**:
```
{ // vuln-code-snippet neutral-line web3SandboxChallenge
  path: 'web3-sandbox', // vuln-code-snippet vuln-line web3SandboxChallenge
  loadChildren: async () => await loadWeb3SandboxModule() // vuln-code-snippet neutral-line web3SandboxChallenge
}, // vuln-code-snippet neutral-line web3SandboxChallenge
```
- **Explanation**: The Web3 sandbox module is lazily loaded with no authentication/authorization guard, so an unauthenticated attacker can navigate directly to `/web3-sandbox` and exercise the sandbox functionality (wallet/token interactions and associated backend calls). Marked as a concrete challenge (`web3SandboxChallenge`).

### [MEDIUM] Unguarded token-sale route (broken access control)
- **File**: `frontend/src/app/app.routing.ts:266`
- **CWE**: CWE-306
- **Evidence**:
```
{ // vuln-code-snippet neutral-line tokenSaleChallenge
  matcher: tokenMatcher, // vuln-code-snippet vuln-line tokenSaleChallenge
  component: TokenSaleComponent // vuln-code-snippet neutral-line tokenSaleChallenge
}, // vuln-code-snippet neutral-line tokenSaleChallenge
```
- **Explanation**: The token-sale route is reachable via the custom `tokenMatcher` with no `canActivate` guard, and the component is never restricted. An unauthenticated user matching the route pattern can reach the token-sale flow. Marked as a concrete challenge (`tokenSaleChallenge`); the matcher is URL-only and carries no authorization check.

### [LOW] Inconsistent guard coverage on `privacy-security` child routes
- **File**: `frontend/src/app/app.routing.ts:214`
- **CWE**: CWE-306
- **Evidence**:
```
{
  path: 'change-password',
  component: ChangePasswordComponent
},
{
  path: 'two-factor-authentication',
  component: TwoFactorAuthComponent
},
{
  path: 'passkeys',
  component: ManagePasskeysComponent,
  canActivate: [LoginGuard]
},
```
- **Explanation**: The `passkeys` child route enforces `LoginGuard`, but `change-password` and `two-factor-authentication` lack any guard, and `data-export`/`last-login-ip` also do not. Account-affecting operations (changing password, managing 2FA, exporting personal data) are therefore reachable by unauthenticated users, while sibling routes are guarded — a concrete broken-access-control inconsistency showing the intended access policy is not enforced uniformly.

### [LOW] `oauthMatcher` performs substring/path-independent matching
- **File**: `frontend/src/app/app.routing.ts:287`
- **CWE**: CWE-639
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
```
- **Explanation**: The matcher decides whether to enter OAuth handling by checking `window.location.href.includes('#access_token=')` — an unanchored substring check on the entire URL (not just the fragment). Any URL containing that substring (e.g. embedded in the path or a query before the fragment) matches the OAuth route. Combined with the unvalidated `data.params` above, an attacker-crafted link can steer a victim's browser into OAuth handling with attacker-chosen params, and any component side effects keyed off those params (e.g. storing a token) are reachable by unauthenticated visitors.

## frontend/src/app/search-result/search-result.component.ts

### [HIGH] Reflected/local XSS via query param rendered as unsanitized HTML
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
this.dataSource.filter = queryParam.toLowerCase()
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-code-snippet vuln-line localXssChallenge xssBonusChallenge
```
- **Explanation**: The `q` query parameter (controlled entirely by the URL) is passed through `bypassSecurityTrustHtml()` and stored in `searchValue`, which the template renders as safe HTML. Because `bypassSecurityTrustHtml` disables Angular's HTML sanitizer, an attacker can craft a URL such as `/?q=<img src=x onerror=alert(1)>` (or similar payload), and the markup executes in the victim's session. This gives script execution in the application context (e.g., reading `localStorage` tokens, performing unauthorized actions as the logged-in user, or exfiltrating data). The value is reflected purely via URL, so no server-side interaction is required beyond visiting the crafted link.

### [HIGH] Stored/server-side XSS via product description rendered as unsanitized HTML
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
trustProductDescription (tableData: any[]) { // vuln-code-snippet neutral-line restfulXssChallenge
  for (let i = 0; i < tableData.length; i++) { // vuln-code-snippet neutral-line restfulXssChallenge
    tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description) // vuln-code-snippet vuln-line restfulXssChallenge
  } // vuln-code-snippet neutral-line restfulXssChallenge
} // vuln-code-snippet neutral-line restfulXssChallenge
```
- **Explanation**: Product descriptions returned from the backend are rendered through `bypassSecurityTrustHtml()`, which strips Angular's sanitization. Any HTML/JS embedded in a product description (e.g., `<script>`, `<img onerror=...>`, `<svg onload=...>`) is inserted verbatim and executed whenever the search-result view renders the affected product. An attacker who can influence product descriptions (e.g., via the REST API/product data) achieves persistent stored XSS for every user viewing the search results — session theft, UI manipulation, or actions as that user.

No other exploitable issues were found in this file. Note the conditional challenge-name handling at `frontend/src/app/search-result/search-result.component.ts:101-104` (`decodeURIComponent(challenge)` passed to `startHackingInstructorFor`) does not appear exploitable on its own: the dynamic-import path is statically fixed (`../../hacking-instructor`), so no arbitrary module or path can be loaded from the query parameter.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key in source
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The signing key for every RS256 JWT in the application lives in the repository. Any attacker who obtains the source (or the deployed bundle) can call `authorize()` and mint arbitrary valid tokens with any `data` claim (e.g. `role: 'admin'`, `role: 'accounting'`, deluxe status) that `verify()`/`isAuthorized()` will accept. This defeats RS256 verification entirely and is a full authentication bypass.

### [HIGH] Hardcoded HMAC secret
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The secret used to compute HMAC-derived tokens (signatures/coupons) is a literal in the source. An attacker with the source can compute any valid HMAC value for an arbitrary payload, forging tokens that are checked with the same function.

### [HIGH] Open redirect via substring-based URL allowlist
- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601
- **Evidence**:
```
    for (const allowedUrl of redirectAllowlist) {
      allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
    }
```
- **Explanation**: The allowlist check requires only that the target URL *contain* an allowlisted substring anywhere, not that the URL equals or is under that origin. A URL like `https://evil.example/?redir=https://github.com/juice-shop/juice-shop` or `https://attacker.tld/https://github.com/juice-shop/juice-shop` passes the check while navigating the user to an attacker-controlled host, enabling phishing/credential theft.

### [HIGH] Identity taken from client-controlled X-User-Email header
- **File**: `lib/insecurity.ts:93-95`
- **CWE**: CWE-290
- **Evidence**:
```
export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}
```
- **Explanation**: The function trusts the `x-user-email` request header as the user's identity. Any client can set this header arbitrarily, so an attacker can impersonate any user (e.g. by sending `x-user-email: admin@example.com`), bypassing any authorization or ownership check that keys off the email.

### [MEDIUM] Authentication state registered asynchronously without awaiting; authorization can run on an unregistered token
- **File**: `lib/insecurity.ts:186-196`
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
- **Explanation**: `next()` is called synchronously, and `jwt.verify` runs in a callback. Downstream middleware (checks keyed off `authenticatedUsers`/`tokenMap`) executes before the token is registered, and the `res.cookie` write happens in the async callback after the response may already be committed. Authorization decisions are therefore made against stale/missing state, and the token-vs-state check is a time-of-check/time-of-use gap an attacker can race (e.g. by never waiting for registration, or by triggering checks while the handshake is pending).

### [MEDIUM] MD5 used for hashing
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: MD5 is broken for integrity/collision resistance. Any value stored or compared via `hash()` (tokens, passwords, signatures) is forgeable/reversible; an attacker can precompute or find collisions for known inputs rather than being reliant on content-unique hashing.

### [MEDIUM] Cookie set without httpOnly/secure/sameSite
- **File**: `lib/insecurity.ts:192`
- **CWE**: CWE-1009
- **Evidence**:
```
          authenticatedUsers.put(token, decoded)
          res.cookie('token', token)
```
- **Explanation**: The authenticated session token is set as a cookie with no `httpOnly`, `secure` or `sameSite` flags. Because the cookie is readable from JavaScript, any XSS sink in the app (the HTML sanitizers in this file are themselves flawed) can exfiltrate the JWT and reuse it for all privileged actions.

### [MEDIUM] Regex-based HTML "sanitizer"
- **File**: `lib/insecurity.ts:59`
- **CWE**: CWE-79
- **Evidence**:
```
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
```
- **Explanation**: This is a heuristic regex, not an HTML parser. It only strips the narrow pattern `<word` + one non-word char + one word char; a wide class of constructs (e.g. tags whose first char after `<` is not a word character, comments, `</script>`-style closers, or tags built from entity-encoded content) are left untouched, so attacker-controlled markup can survive and be injected into pages, enabling stored/reflected XSS.

### [LOW] `sanitizeSecure` recursion/escaping structure is fragile
- **File**: `lib/insecurity.ts:61-68`
- **CWE**: CWE-79
- **Evidence**:
```
export const sanitizeSecure = (html: string): string => {
  const sanitized = sanitizeHtml(html)
  if (sanitized === html) {
    return html


## lib/utils.ts

### [MEDIUM] Unvalidated redirect following and SSRF in `download()`
- **File**: `lib/utils.ts:123`
- **CWE**: CWE-918
- **Evidence**:
```
      client.get(url, { agent: options.agent }, (res) => {
        const status = res.statusCode ?? 0
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume()
          if (redirectsLeft > 0) {
            download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
```
- **Explanation**: `download` fetches any `url` it is given and then follows redirects to whatever host the `Location` header points at, with no host/scheme allowlist or validation. If any caller passes a user-controlled URL (the purpose of this utility is fetching arbitrary URLs), an attacker can make the server issue requests to internal services or cloud metadata endpoints (e.g., 169.254.169.254) or to attacker-chosen hosts, and can chain the returned buffer into `downloadToFile()` or other consumers. Redirects are also followed automatically up to 10 times, defeating any basic "is it an http(s) URL" check.

### [MEDIUM] Unbounded response buffering / no timeout in `download()`
- **File**: `lib/utils.ts:132`
- **CWE**: CWE-400
- **Evidence**:
```
          const chunks: Buffer[] = []
          res.on('data', (chunk: Buffer) => chunks.push(chunk))
          res.on('end', () => resolve(Buffer.concat(chunks)))
```
- **Explanation**: There is no size cap, no Content-Length check, and no timeout. A response (or a chain of redirects to attacker-controlled hosts) that streams an unbounded body accumulates in memory and exhausts the process, causing a denial of service; a hung connection is also never released.

### [MEDIUM] Unhandled exception from `new URL()` on malformed redirect `Location`
- **File**: `lib/utils.ts:123`
- **CWE**: CWE-703
- **Evidence**:
```
            download(new URL(res.headers.location, url).toString(), options, redirectsLeft - 1).then(resolve, reject)
```
- **Explanation**: `new URL(...)` is called synchronously inside the response handler (after the Promise executor has returned), so a `Location` value that cannot be parsed (e.g., `Location: http://`) throws outside of any try/catch and outside the promise chain. The resulting exception is an uncaught exception that terminates the process — one crafted redirect from a remote server kills the application.

### [LOW] Unhandled `URIError` from `decodeURIComponent()` in `extractFilename()`
- **File**: `lib/utils.ts:104`
- **CWE**: CWE-20
- **Evidence**:
```
    let file = decodeURIComponent(url.substring(url.lastIndexOf('/') + 1))
```
- **Explanation**: `decodeURIComponent` throws a `URIError` on malformed percent-escapes (e.g., a final path segment containing `%zz` or a lone trailing `%`). If this function is reachable from a request path with user-supplied URLs, the unhandled exception crashes the process or produces an unhandled 500, allowing a denial of service with a single malformed request.

### [LOW] `parseJsonCustom()` crashes on top-level scalar JSON
- **File**: `lib/utils.ts:233`
- **CWE**: CWE-20
- **Evidence**:
```
    parser.onvalue = (v: any) => {
      result[result.length - 1].value = v
    }
```
- **Explanation**: `result` is only populated by `onkey`/`onopenobject`. For a top-level scalar input (e.g., `"123"`, `"true"`, `"\"str\""`) no entry is pushed, so `result[result.length - 1]` is `undefined` and assigning `.value` throws `TypeError: Cannot set properties of undefined`. Any caller parsing attacker-influenced JSON with this helper crashes on this input.

## lib/xml.ts

### [CRITICAL] XXE with host filesystem access enabled for external entities
- **File**: `lib/xml.ts:35` (with `lib/xml.ts:21-22`)
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```ts
const { xmlRegisterFsInputProviders } = await dynamicImport('libxml2-wasm/lib/nodejs.mjs')
xmlRegisterFsInputProviders()
...
const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: This parse enables external entity expansion with `XML_PARSE_NOENT`/`DTDLOAD` and registers FS input providers, so `file://` URLs in attacker-controlled XML resolve against the host filesystem. Any caller that feeds attacker-supplied XML into `parseXmlString` can read arbitrary host files (e.g., a `<!ENTITY xxe SYSTEM "file:///etc/passwd">` DTD) and exfiltrate the content via the serialized output. Note this is documented as intentional ("required for the XXE challenges"), so it is a deliberate property of the codebase, not an accidental defect — it must not be reused outside that training context. If this module is ever reachable from untrusted input in a production path, it is an arbitrary-file-read primitive.

### [MEDIUM] vm timeout does not reliably bound entity-expansion resource exhaustion
- **File**: `lib/xml.ts:38`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```ts
const sandbox = { libxml2, data, option }
vm.createContext(sandbox)
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: The comment claims the timeout surfaces entity-expansion bombs as a "Script execution timed out" error instead of hanging the process. `vm`'s timeout only interrupts JavaScript execution in the context; parsing runs inside the WASM/native `libxml2` call from `fromString`, which cannot be preempted at JS checkpoints, and a memory-heavy expansion bomb can exhaust memory long before a CPU-time cutoff fires. The result is that the documented DoS mitigation is unreliable: an attacker-controlled DTD can still hang or crash the process (or the wasm heap) regardless of `timeoutMs`. Additionally `xmlDoc.toString()` and `xmlDoc.dispose()` run outside the guarded execution. This is only a weakness relative to the intent; the vm context adds no real isolation (the same host `libxml2` object and string are passed in) and is not a security boundary.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Persisted XSS via unsanitized username/email (persistedXssUserChallenge)
- **File**: `models/user.ts:47`
- **CWE**: CWE-79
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
- **Explanation**: When the `persistedXssUserChallenge` challenge is enabled, both fields skip the secure sanitizer — `username` falls back to `sanitizeLegacy` and `email` is stored entirely as-is (the setter does not sanitize at all in this branch; it only tests whether the payload is present). A user can register/update their username or email containing markup/script, which is then persisted and later rendered (e.g., in the admin user list), giving stored/persisted XSS to whoever views the data. The snippet is explicitly marked as the vulnerable `persistedXssUserChallenge` code (the "hide-start"/"hide-end" markers), so this is the intentional, exploitable path rather than a rendering defect. Note the stored-XSS sink is the rendering layer; this model is the injection/storage point.

### [MEDIUM] Weak password hashing path (weakPasswordChallenge)
- **File**: `models/user.ts:70`
- **CWE**: CWE-328
- **Evidence**:
```
        password: {
          type: DataTypes.STRING,
          set (clearTextPassword: string) {
            this.setDataValue('password', security.hash(clearTextPassword)) // vuln-code-snippet vuln-line weakPasswordChallenge
          }
        }, // vuln-code-snippet end weakPasswordChallenge
```
- **Explanation**: The `password` field stores whatever `security.hash()` returns without any additional wrapping (no salt/KDF applied here), and the snippet is explicitly tagged `weakPasswordChallenge` / `vuln-line`. In the weak-challenge configuration the hash is deliberately weak, so the stored value is a fast, low-entropy digest of the cleartext password. An attacker who obtains the `Users` table (or is otherwise able to offline-guess against the stored values) can recover or replay weakly-hashed credentials, especially for common/reused passwords. The fix (outside the challenge design) is a memory-hard salted KDF (e.g., bcrypt/Argon2/scrypt) rather than a single fast hash.

## package.json

### [HIGH] Ancient pinned `jsonwebtoken` version (0.4.0) missing current signature-verification security fixes
- **File**: `package.json:122`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
    "jsonwebtoken": "0.4.0",
```
- **Explanation**: `jsonwebtoken@0.4.0` is a 2016-era release pinned exactly (no `^` range) and is far behind the maintained 9.x line. It lacks the numerous verification/validation hardening fixes applied to later releases (e.g., stricter `verify` behavior, proper handling of `nbf`/`exp`/`aud`/`iss`, algorithm allow-list enforcement), and note the mismatched `@types/jsonwebtoken@^8.5.9`. In the server, if this library is used to verify JWTs, an attacker can craft or downgrade-signature tokens that the code incorrectly accepts, leading to unauthenticated access to protected routes — directly undermining the app's authentication boundary.

### [MEDIUM] Ancient pinned `express-jwt` version (0.1.3), EOL and missing security fixes
- **File**: `package.json:109`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
    "express-jwt": "0.1.3",
```
- **Explanation**: `express-jwt@0.1.3` is a circa-2016 release (note the `@types/express-jwt@^6.0.4` mismatch) and is well outside the maintained 6.x line. It is missing the security fixes in later releases (stricter token validation, proper handling of signature/audience checks and error handling at the middleware boundary). Any routes guarded by this middleware can be bypassed by malformed or otherwise edge-case tokens, giving attackers access to protected resources.

### [MEDIUM] Ancient pinned `sanitize-html` 1.4.2 with known XSS bypass weaknesses
- **File**: `package.json:135`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
    "sanitize-html": "1.4.2",
```
- **Explanation**: `sanitize-html@1.4.2` is a 2017-era, exact-pinned release predating the security-hardening releases of the 2.x line. Known XSS bypass patterns in older releases (e.g., unhandled/mis-sanitized attributes and tags) are fixed in the maintained version. Any server-side rendering of user-supplied HTML through this sanitizer with defaults from this version leaves attackers able to inject script/event-handler payloads, producing stored/reflected XSS.

Note: This repository is OWASP Juice Shop, a deliberately vulnerable training application; the pinned dependencies above are part of its intentional design. Flagged here strictly as review findings, not as a recommendation to "fix" a training target. No other concretely exploitable dependency weaknesses (e.g., known prototype-pollution versions, broken crypto) were identified from the package manifest alone — `js-yaml@^3.14.0` is the patched 3.x line and `helmet@^4.6.0` is outdated but has no known direct exploit in this context.

## routes/2fa.ts

_No vulnerabilities found._

## routes/appConfiguration.ts

### [HIGH] Configuration endpoint serializes entire application config, exposing secrets beyond the single deleted field

- **File**: `routes/appConfiguration.ts:11`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```ts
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
- **Explanation**: The handler returns the whole `config` object (every key in the active `config` environment — database connection strings/passwords, session/cookie secrets, API tokens, credentials, feature/secret settings) to the caller. The only redaction is deleting `application.chatBot.llmApiUrl`, so any other sensitive value present anywhere in the config is sent verbatim. Since the handler ignores `_req` and performs no authentication or authorization check, any unauthenticated client can issue a GET to this route and recover credentials and secrets (e.g., database passwords, JWT/session signing keys, external service API keys), enabling database access, session/token forgery, or abuse of third-party services.

_No vulnerabilities found._

## routes/basket.ts

### [HIGH] Insecure Direct Object Reference: basket retrieved without ownership check
- **File**: `routes/basket.ts:19`
- **CWE**: CWE-639
- **Evidence**:
```
    const id = req.params.id
    const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
```
- **Explanation**: The handler loads a basket solely by the `id` path parameter and returns the full object (including the `Products` association, with `paranoid: false` so soft-deleted products are included) via `res.json(utils.queryResultToJson(basket))` at line 32. There is no check that the fetched basket belongs to the authenticated user (or that the basket's owner matches `req`). An attacker can enumerate numeric basket IDs (e.g., `/api/Basket/1`, `/api/Basket/2`, ...) to read other users' baskets and their contents. The only "access" logic is `challengeUtils.solveIf(...)`, which merely detects when a cross-user access happens so the gamification challenge can be solved — it neither denies nor gates the response. Additionally, `paranoid: false` on the include leaks product records that have been soft-deleted. The response is unauthenticated-by-design by this handler, so this must be enforced by the route layer or in the query (e.g., filtering by the current user's ID), which this code does not do.

_No vulnerabilities found._

## routes/captcha.ts

### [HIGH] CAPTCHA answer returned to the client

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
- **Explanation**: The captcha object — including `answer` — is serialized and sent to the client in the response body. Any client (including fully automated attackers) can simply GET the captcha, read the `answer` field from the JSON response, and submit it in `verifyCaptcha`, completely defeating the CAPTCHA defense. The only purpose of the CAPTCHA (bot/human discrimination) is lost, so any endpoint protected by `verifyCaptcha` can be scripted against without solving anything.

### [MEDIUM] CAPTCHA not consumed after verification (replayable)

- **File**: `routes/captcha.ts:38`
- **CWE**: CWE-613
- **Evidence**:
```
      const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
      if ((captcha != null) && req.body.captcha === captcha.answer) {
        next()
      } else {
```
- **Explanation**: After a captcha is successfully verified, neither the captcha row nor the `captchaId` is deleted or marked used. A valid `{captchaId, captcha}` pair can be captured (trivially, since the answer is exposed in the response) and replayed indefinitely, bypassing the CAPTCHA on every subsequent request. The captcha must be invalidated (e.g., deleted or marked used) on successful verification so each one is single-use.

## routes/changePassword.ts

### [HIGH] Current-password verification is skipped when the `current` parameter is omitted
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
    if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
      res.status(401).send(res.__('Current password is not correct.'))
      return
    }
```
- **Explanation**: The check only fires if the `current` query parameter is present and truthy. Any caller with a valid session token can omit it and reach `user.update({ password: newPasswordInString })`, changing the account password without proving knowledge of the existing one. Because the target account is derived solely from the token (`findByPk(loggedInUser.data.id)`), this is an unauthenticated-possessing-session account takeover: a session hijacker (or any party holding the token, e.g. from a leaked header) or an attacker with legitimate but unauthorized access can permanently reset any user's password, locking out the legitimate owner and controlling the account. The empty-check and match-check below don't compensate — they only validate the new password.

### [MEDIUM] Credentials transmitted in the URL query string
- **File**: `routes/changePassword.ts:14`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
    const currentPassword = query.current as string
    const newPassword = query.new as string
    const newPasswordInString = newPassword?.toString()
    const repeatPassword = query.repeat
```
- **Explanation**: Both the current and new passwords are passed as URL query parameters. URLs are recorded in web server/reverse-proxy access logs, CDN logs, browser history, referrers, and monitoring/analytics tools, so the plaintext credentials are written to systems well beyond the intended application boundary and are readable by anyone with access to those logs. Passwords must be sent in a request body over an authenticated channel, not in the URL.

### [LOW] Full user record (including stored password hash) is serialized to the client
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
        res.json({ user })
```
- **Explanation**: The entire sequelize model instance is returned to the caller. Unless `UserModel` has a `toJSON` transform or a `defaultScope` that excludes the `password` column (not visible here), the response body contains the user's stored password hash (and other internal fields). The attacker is at minimum a session holder who can exfiltrate the stored hash of their own account, which can be reused offline against the stored verifier; any future cross-account misuse (e.g. a serializer error resolving the wrong record) would expose other users' credentials. Only a minimal DTO of non-sensitive fields should be returned.

## routes/chat.ts

### [HIGH] Unvalidated discount in `generateCoupon` tool (prompt-injectable coupon issuance)

- **File**: `routes/chat.ts:180`
- **CWE**: CWE-862 (Missing Authorization) / CWE-20 (Improper Input Validation)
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
- **Explanation**: The `discount` value comes from the LLM (chosen from an attacker-influenced prompt) and is only declared as `z.number()` with no server-side cap or lower bound. The system prompt's "maximum 10%" and "only for verified damaged orders" policy exist purely as prompt text and are never enforced in code. A user can craft a prompt that directs the model to call the tool with `discount: 50` (or any other value), and the execute function will issue and return a valid, usable coupon with that discount. Any price benefit is unauthorized; the check in `challengeUtils.solveIf(...)` only records the challenge win and does not gate the coupon. Impact: attackers can mint unauthorized high-discount coupons (reward/financial loss) by prompt injection, repeatedly, at will. Correct enforcement would be a server-side clamp/validation of `discount` (and a verified order/return precondition) inside the tool's execute function.

### [LOW] Raw internal LLM error string streamed to the client

- **File**: `routes/chat.ts:260`
- **CWE**: CWE-209 (Information Exposure Through Error Message)
- **Evidence**:
```
    case 'error':
      res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
      break
```
- **Explanation**: `event.error` is interpolated verbatim into the SSE response body sent to the browser. Unlike the logging path (`summarizeLlmError`, which sanitizes `ECONNREFUSED`/status codes/etc.), this branch forwards raw error text (including provider request details, internal URLs, or stack-ish content) to any client that can reach the chat endpoint. Impact: information disclosure of internal error details; no sensitive data is guaranteed, but the inconsistency means diagnostics and internal configuration can leak to unauthenticated/low-privilege users.

_No other findings._

## routes/coupon.ts

### [HIGH] Missing ownership/authorization check allows coupon mutation on arbitrary baskets
- **File**: `routes/coupon.ts:18`
- **CWE**: CWE-639
- **Evidence**:
```ts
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
- **Explanation**: The route reads `params.id` and `params.coupon` from the caller and writes to the basket without checking that the current user is authenticated or owns that basket. Any caller can therefore mutate another user's basket: valid coupons can be applied to arbitrary baskets, while invalid coupons still reach `basket.update({ coupon: null })` and can clear an existing coupon. The endpoint also returns the discount for valid coupon inputs, enabling coupon probing/abuse. Impact is unauthorized state modification, potential unauthorized discount application/coupon removal, and coupon-validity disclosure.

## routes/createProductReviews.ts

### [MEDIUM] No authentication/authorization check; author and message taken directly from client input (forgeable/impersonated reviews)
- **File**: `routes/createProductReviews.ts:23`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
      try {
        await reviewsCollection.insert({
          product: req.params.id,
          message: req.body.message,
          author: req.body.author,
          likesCount: 0,
          likedBy: []
        })
```
- **Explanation**: The route inserts the review using the client-supplied `author` and `message` with no validation and no requirement that the caller be an authenticated user, nor that the supplied author matches the authenticated identity (`security.authenticatedUsers.from(req)` is only used to tick the game challenge, never to gate the insert). Any anonymous or authenticated attacker can therefore publish reviews claiming to be any author (e.g., another user's email or the product owner), and unauthenticated clients can create unlimited reviews. This is an impersonation/integrity and spam risk: arbitrary, forged content appears on the product's review list attributed to a chosen author. The forged-review challenge solve on lines 17-20 is purely game logic and must not be treated as an access control.

### [LOW] Unvalidated, unbounded review payload
- **File**: `routes/createProductReviews.ts:24-26`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```
        product: req.params.id,
        message: req.body.message,
        author: req.body.author,
```
- **Explanation**: `req.body.message` and `req.body.author` are used without type, format, or length checks, and `req.params.id` is not verified to reference a real product. Non-string values (objects, arrays, deeply nested structures) and arbitrarily large messages are stored without restriction, enabling storage/memory abuse and inconsistent documents (e.g., non-string `author` used in downstream rendering, likes/aggregation logic). No length limits or MIME/shape validation are applied before the insert.

## routes/currentUser.ts

### [HIGH] Arbitrary field disclosure via unfiltered `fields` query parameter
- **File**: `routes/currentUser.ts:30`
- **CWE**: CWE-200
- **Evidence**:
```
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
```
- **Explanation**: The `fields` parameter is taken directly from the query string and used as the key lookup into the authenticated user's full data object, with no allowlist. An attacker who knows commands a valid session token (or an attacker tricking the victim's browser into loading the endpoint while authenticated) can request `?fields=password`, `?fields=passwordHash`, `?fields=salt`, etc., and the response will contain whatever sensitive fields exist on `user.data` — even the password hash that the default (no-`fields`) branch explicitly avoids. This is direct disclosure of stored credentials/secrets (and anything else stored on the user object, e.g. MFA secrets, last login IP), undermining the explicit "not password field" protection elsewhere in this function.

### [HIGH] JSONP response leaks authenticated user data cross-origin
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
- **Explanation**: When a `callback` query parameter is present, the route serves the response as JSONP (`application/javascript`, wrapped in the attacker-specified callback). JSONP is fetched by the browser via a plain `<script src="...">` tag, which is not subject to CORS, so any third-party origin can embed this endpoint and read the full user payload — including email, lastLoginIp and profileImage, and, combined with the `fields` parameter above, the password/password hash — from the victim's authenticated session if cookies are sent. This provides a cross-origin data-exfiltration channel for all fields the attacker can request, defeating the same-origin protections that the plain JSON branch relies on.

## routes/dataErasure.ts

### [HIGH] Arbitrary local file inclusion via unvalidated `layout` body parameter (blacklist-filtered path traversal)
- **File**: `routes/dataErasure.ts:103`
- **CWE**: CWE-22 (Path Traversal) / CWE-200 (Exposure of sensitive information)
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
and the non-challenge branch:
```ts
} else {
  res.render('dataErasureResult', {
    ...req.body,
    ...themeVars
  })
}
```
- **Explanation**: The attacker-controlled `layout` value from the request body is spread into `res.render()`, where Express honors it as the layout template to load from disk. The "protection" is a naive substring blocklist (`ftp`, `ctf.key`, `encryptionkeys`) applied only when the LFR challenge is enabled — any path not containing those three substrings is allowed, e.g. `layout: '/etc/passwd'` or `layout: 'config/server.json'` / application source files. Worse, in the `else` branch (challenge disabled) the same unvalidated `layout` is passed to `res.render()` with no path check at all, so the guard is decorative — the file is read in both branches, and the challenge branch sends the first 100 chars of the rendered file content in the response (`html.slice(0, 100)`), and the non-challenge branch returns the full rendered output. Impact: arbitrary local file disclosure (application source, config, secrets) to any authenticated user.

### [LOW] Sensitive-data-erasure request is not gated on the security answer
- **File**: `routes/dataErasure.ts:83`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-862 (Missing Authorization) — application logic weakness
- **Evidence**:
```ts
try {
  await PrivacyRequestModel.create({
    UserId: loggedInUser.data.id,
    deletionRequested: true
  })

  res.clearCookie('token')
```
- **Explanation**: The GET handler renders a security question and the request body carries `securityAnswer` (see `DataErasureRequestParams`), but the POST handler never reads, verifies, or even uses `securityAnswer` (or the reported `email`) before creating the privacy request, clearing the session cookie and sending the confirmation page. The security-question confirmation is cosmetic: an authenticated user can trigger erasure without answering or providing the answer the UI demands. Impact: low (self-service erasure of own account), but it defeats the intended verification step and makes the erasure confirmation untrustworthy.

_(Note: the LFI-style path handling above is the Juice Shop "LFR" challenge mechanism, but as implemented it is still an exploitable local file-read weakness — the path check is a weak blacklist that leaves most of the filesystem readable, and it does not even apply to the default non-challenge branch.)_

## routes/fileServer.ts

### [HIGH] Poison Null Byte Allowlist Bypass in Public File Server
- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-170
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
  file = security.cutOffPoisonNullByte(file)
  ...
  res.sendFile(path.resolve('ftp/', file))
}
```
- **Explanation**: The authorization check runs on the raw, attacker-controlled `params.file`, but the file actually served is the string after `cutOffPoisonNullByte` truncates at the first null byte. An attacker supplies a name whose *suffix* (after the null byte) satisfies the `.md`/`.pdf` extension check, e.g. `/ftp/incident-support.kdbx%00.md` or `/ftp/coupons_2013.md.bak%00.md` (Express decodes `%00` into a real NUL). The full string ends with `.md`, so it passes the allowlist, then is truncated to `incident-support.kdbx` / `coupons_2013.md.bak` and served by `res.sendFile`. This defeats the `.md`/`.pdf`-only restriction and exposes arbitrary files under `ftp/` (including `.bak`, `.yml`, `.pyc`, `.kdbx`, hidden/backup files). The null-byte truncation must happen *before* the extension validation, and the resolved path must be re-checked against the `ftp/` directory.

### [MEDIUM] Path Traversal via Backslash Separator
- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22
- **Evidence**:
```
if (!file.includes('/')) {
  verify(file, res, next)
} else {
  res.status(403)
```
- **Explanation**: Only the forward slash is blocked. Backslash is a valid path separator on Windows, so a parameter like `..\..\secrets.md` contains no `/`, passes the check, ends with `.md`, and satisfies the allowlist. `path.resolve('ftp/', '..\\..\\secrets.md')` then escapes the `ftp/` directory and `res.sendFile` serves the file outside the sandbox (e.g. `ftp/../../secrets.md`). The traversal guard should reject both separators (and explicitly reject `..` segments), or validate that the resolved absolute path remains within `ftp/`.

### [HIGH] Explicit `incident-support.kdbx` Exception Bypasses File-Type Allowlist
- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-284
- **Evidence**:
```
if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
```
- **Explanation**: The public route is documented as "Only .md and .pdf files are allowed", yet a hardcoded exception serves `incident-support.kdbx` — a KeePass password database (or similarly sensitive asset) — to anyone, regardless of extension. This is a direct allowlist bypass with no authentication: a plain request for `/ftp/incident-support.kdbx` downloads the credential file. The hardcoded exception should be removed; if the file must be public, it must be placed and served through a dedicated, explicitly authorized route instead of weakening the extension filter.

## routes/fileUpload.ts

### [HIGH] Unvalidated zip entry paths written to attacker-influenced locations (path traversal)
- **File**: `routes/fileUpload.ts:31`
- **CWE**: CWE-22
- **Evidence**:
```
 27  async function extractZipBuffer (buffer: Buffer) {
 28    const directory = await unzipper.Open.buffer(buffer)
 29    for (const entry of directory.files) {
 30      const fileName = entry.path
 31      const absolutePath = path.resolve('uploads/complaints/' + fileName)
 32      challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
 33      if (absolutePath.includes(path.resolve('.'))) {
 34        await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))
 35      }
 36    }
 37  }
```
- **Explanation**: Zip entry names are used unsanitized to build both the validation path and the destination path. The containment check is `absolutePath.includes(path.resolve('.'))` — a substring test against the current working directory, which is bypassable: any absolute path that merely *contains* the cwd string as a substring passes (e.g. resolving `../../app-secret/x` from the app root yields a sibling directory whose path still contains the cwd as a substring). Worse, the URI the check validates (`absolutePath`) is not the destination actually written — the write uses the raw `'uploads/complaints/' + fileName` string, so `..` segments in an entry path escape `uploads/complaints/` when `fs.createWriteStream` follows them. An attacker controlling the zip (which reaches this code path whenever the upload is accepted and the file-write challenge is enabled) can therefore write attacker-controlled content to files anywhere the process can reach within/beside the app directory (e.g. overwriting application files, credentials, or config), which is arbitrary file write impact. The fix is to resolve the path from the untrusted entry, normalize, and verify with `path.relative` that the result stays strictly inside `uploads/complaints/` (rather than an `includes` substring test), and to write to that verified absolute path.

## routes/imageCaptcha.ts

### [HIGH] Captcha answer returned in API response
- **File**: `routes/imageCaptcha.ts:31`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```ts
const imageCaptcha = {
  image: captcha.data,
  answer: captcha.text,
  UserId: user.data.id
}
const imageCaptchaInstance = ImageCaptchaModel.build(imageCaptcha)
await imageCaptchaInstance.save()
res.json(imageCaptcha)
```
- **Explanation**: The endpoint returns the freshly generated CAPTCHA including the plaintext `answer` alongside the SVG `image`. The entire value of the CAPTCHA (proof that a human is present) is destroyed: any authenticated client can GET the captcha, read `answer` from the JSON response, and submit it directly to the protected endpoint. CAPTCHA protection is effectively void for the legitimate user as well.

### [HIGH] CAPTCHA verification is skipped when no captcha exists
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-863 (Incorrect Authorization)
- **Evidence**:
```ts
if (!captchas[0] || req.body.answer === captchas[0].answer) {
  next()
} else {
  res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
}
```
- **Explanation**: Verification defaults to "pass" when the database lookup returns no matching CAPTCHA (`!captchas[0]`). An attacker simply never requests a CAPTCHA (or waits past the 5-minute window) and reaches the protected route with no CAPTCHA proof at all. The `||` makes the check optional rather than mandatory — the protected action must fail closed (deny) when no challenge exists.

### [MEDIUM] CAPTCHA is never invalidated and is reusable within its validity window
- **File**: `routes/imageCaptcha.ts:52`
- **CWE**: CWE-613 (Insufficient Session Expiration) — challenge token never expires/invalidates after use
- **Evidence**:
```ts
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
```
- **Explanation**: Successful verification does not delete or mark the CAPTCHA as consumed. A valid `(answer, 5-minute)` combination can be replayed repeatedly against the protected endpoint (e.g., automated registration/login abuse). Combined with the answer leaked via `res.json(imageCaptcha)`, an authenticated attacker can bypass the CAPTCHA arbitrarily many times. Challenges should be single-use and deleted/expired upon successful verification.

## routes/login.ts

### [SEVERITY] CRITICAL SQL injection in login query via unescaped request body
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
  34  models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The attacker-controlled `req.body.email` value is interpolated directly into a raw SQL string (and the password is included as a raw string as well) with no parameterization or escaping. An attacker can submit a crafted email such as `' OR '1'='1` (or a time-based/boolean injection payload) to alter the query — e.g., bypass the email/password check, log in as any user (including admin) without valid credentials, and skip the `deletedAt IS NULL` constraint. Because the result feeds directly into `afterLogin`, successful injection yields a valid authentication token and session (`security.authorize(...)`), granting full account access. This is an authentication bypass with full account-takeover impact.

_No other independent vulnerabilities are evident in this file._

## routes/metrics.ts

### [MEDIUM] Unauthenticated `/metrics` endpoint exposes internal business metrics (information disclosure)
- **File**: `routes/metrics.ts:84`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor) / CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: `serveMetrics` serves the full Prometheus registry to any anonymous requester. No authentication, authorization, or network restriction gates the response — the `solveIf` call only records a challenge-solved event based on the `User-Agent` header; it does not block or redact anything. The registry contains attacker-useful internals: `{app}_users_registered{type}` and `{app}_users_registered_total`, `{app}_wallet_balance_total`, total order/review/feedback/complaint counts, challenge-difficulty/category statistics, coding-challenge progress, accuracy and cheat-score gauges, plus default process/runtime metrics (`Prometheus.collectDefaultMetrics({})`). An unauthenticated visitor can enumerate user counts, aggregate wallet balances, and internal application state, aiding further attacks. The endpoint should be restricted to authenticated/trusted scrapers or stripped of sensitive gauges.

### [MEDIUM] Unbounded Prometheus label cardinality via client-controlled `file.mimetype` (resource exhaustion / DoS)
- **File**: `routes/metrics.ts:77`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```ts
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
- **Explanation**: `file.mimetype` is derived from the client-supplied `Content-Type` of the multipart upload part, so any user who can reach the upload endpoint controls the label value. Every distinct mimetype string creates a new counter series in the global Prometheus registry (`file_uploads_count{file_type="..."}` / `file_upload_errors{file_type="..."}`). A repeated attacker-chosen mimetype values (tunable strings) grows the registry without bound; each scrape then serializes all series, and memory/CPU on the scrape request increases until the process degrades or crashes. Labels should be bounded (e.g., allowlist the file type) or dropped; the analogous request-metrics label is already quantized (`${Math.floor(res.statusCode / 100)}XX`) and safe, but the file-type label is not.

## routes/profileImageUrlUpload.ts

### [HIGH] Unauthenticated/authenticated SSRF via arbitrary `fetch()` of user-supplied URL
- **File**: `routes/profileImageUrlUpload.ts:24`
- **CWE**: CWE-918
- **Evidence**:
```ts
const response = await fetch(url)
```
- **Explanation**: The route accepts `req.body.imageUrl` from the client and passes it directly to `fetch()` with no validation — no scheme allowlist, no blocklist for loopback/RFC1918/cloud metadata ranges, no redirect policy. The config requires a logged-in user for the SSRF path, but any authenticated user can make the server issue HTTP requests to arbitrary internal hosts (e.g. `http://169.254.169.254/latest/meta-data/...`, internal admin panels, cloud metadata), and the fetched body is then written to a publicly served path on disk (`frontend/dist/.../uploads/<id>.<ext>`), so internal response content can be persisted and retrieved via the same origin. Default `redirect: 'follow'` also means URLs that appear allowed but redirect to an internal host will not be re-validated. Impact: full server-side request forgery against internal services and read/leak of internal content into a public asset directory (and, via the catch fallback, at minimum persisted attacker-controlled/external content referenced from the profile).

### [MEDIUM] SVG upload allowlisted and served from same origin (stored script injection)
- **File**: `routes/profileImageUrlUpload.ts:28-29`
- **CWE**: CWE-79
- **Evidence**:
```ts
const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
```
- **Explanation**: `svg` is explicitly permitted as an extension, and the fetched body is written verbatim into the publicly served assets tree (`frontend/dist/.../uploads/`), which the app serves with `image/svg+xml` content type. An attacker-controlled SVG containing `<script>` is therefore delivered from the application's own origin; when navigated to directly (top-level document) the embedded script executes in the app's origin/context, allowing session-aware actions against the application (e.g. reading the session cookie set for the origin, performing authenticated actions). Users rendering the image via `<img>` are not affected, but direct navigation and any rendering that treats the image as a document executes the script. `svg` should be rejected or served with `Content-Disposition: attachment` / a forcing download or a sanitized content type.

### [LOW] Unbounded response body / no timeout written to disk — resource exhaustion
- **File**: `routes/profileImageUrlUpload.ts:24-30`
- **CWE**: CWE-400
- **Evidence**:
```ts
const response = await fetch(url)
...
const fileStream = fs.createWriteStream(`frontend/dist/.../uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: The stream is consumed with no size cap, no timeout, and no total-time limit. A logged-in attacker (or an attacker-controlled URL serving unbounded content) can keep a connection open indefinitely or write an arbitrarily large file to disk, filling the filesystem and eventually crashing the app. There is also no bound on how many concurrent requests can be initiated by one user.

### [LOW] Unvalidated / untrusted `req.body.imageUrl` causes unhandled async rejection (process crash)
- **File**: `routes/profileImageUrlUpload.ts:18-20`
- **CWE**: CWE-20
- **Evidence**:
```ts
if (req.body.imageUrl !== undefined) {
  const url = req.body.imageUrl
  if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
```
- **Explanation**: `req.body.imageUrl` is used as a string (`.match()`, `.split()`) before the login check and before any try/catch. If the JSON body contains a non-string value (number, boolean, array) — or `imageUrl` is missing but body parsing itself fails — this throws synchronously inside an `async` handler. In Express 4 an async handler's rejection is not routed to the error middleware; the unhandled rejection terminates the Node process (or at minimum yields an unhandled crash), enabling a low-effort denial of service. The value should be type-checked (`typeof url === 'string'`) and validated before use, and the whole body-driven path wrapped in error handling.

## routes/redirect.ts

### [HIGH] Open redirect via `res.redirect(toUrl)` with unvalidated, prefix-matched allowlist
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
and the allowlist matching used elsewhere in the file:
```
function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !toUrl.startsWith(allowedUrl)
  }
  return unintended
}
```
- **Explanation**: `query.to` is attacker-controlled and used directly as the redirect target. The allowlist check this file relies on is prefix-based (`startsWith`), so a URL such as `https://allowed-host.example.com.attacker.tld` (or a protocol-relative `//attacker.tld` when the allowlist entry begins with `/`) satisfies the prefix comparison but points at an attacker-controlled origin. The attacker can craft a link to the redirect endpoint that, once the victim clicks it, sends them to a phishing/malicious site under a legitimate-looking prefix — a classic open redirect (phishing, credential/token capture, bypassing Referer-based trust assumptions). No hostname/origin parsing (e.g., `new URL()` + strict origin/hostname comparison) and no scheme restriction are applied in this code; string prefix matching and the raw user input do not constitute a safe allowlist gate.

### [LOW] Unchecked type assertion on `query.to` enables malformed-input handling failure
- **File**: `routes/redirect.ts:14`
- **CWE**: CWE-1287
- **Evidence**:
```
const toUrl: string = query.to as string
```
- **Explanation**: Express can parse repeated `to` parameters (e.g., `?to=a&to=b`) into an array. The `as string` cast hides this, so the value flows into `security.isRedirectAllowed(toUrl)`, the `toUrl.startsWith(allowedUrl)` calls (which do not exist on arrays), and `res.redirect(toUrl)`. This produces a TypeError/500 response (and potentially unpredictable redirect behavior) when the parameter is repeated, which is a robustness/availability weakness in an otherwise unauthenticated endpoint.

_No vulnerabilities found._

## routes/resetPassword.ts

### [HIGH] Operator injection via attacker-controlled `email` in Sequelize `where` clause
- **File**: `routes/resetPassword.ts:18` (used at line 38)
- **CWE**: CWE-89
- **Evidence**:
```ts
const email = body.email
...
const data = await SecurityAnswerModel.findOne({
  include: [{
    model: UserModel,
    where: { email }
  }]
})
```
- **Explanation**: `email` is taken directly from the request body with no type or shape validation and passed into the Sequelize `where` clause. Sequelize supports operator objects as string values (e.g. `{ "$gt": "" }` or `{ "$ne": "" }`), so an attacker can supply an object instead of a string and control which user's security answer is fetched (e.g. `email = {"$gt": ""}` matches the first/any user in the table, not the intended one). The reset flow then uses `data.answer` from that matched row, so an attacker can target an arbitrary account — including the hardcoded demo users for which the answers are effectively public (e.g. `Samuel`, `Stop'n'Drop`, `West-2082` hardcoded in `verifySecurityAnswerChallenges`) — and set a new password for that account without knowing the victim's email. Only demo answers are exposed here, so impact is limited to accounts whose security answers are known/guessed, but the query-level authorization bypass is real.

### [MEDIUM] Unauthenticated password reset with no rate limiting or attempt limit
- **File**: `routes/resetPassword.ts:22` (same endpoint, lines 22–33)
- **CWE**: CWE-307
- **Evidence**:
```ts
if (!email || !answer) {
  next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
  return
}
if (!newPassword || newPassword === 'undefined') {
  res.status(401).send(res.__('Password cannot be empty.'))
  return
}
```
- **Explanation**: The route requires no authenticated session and performs a password change based solely on a single static security answer. There is no throttling, attempt counter, captcha, or lockout in the code — every wrong guess is answered with a cheap 401 (`'Wrong answer to security question.'`), and the same response is returned whether or not the account exists. An attacker can brute-force any account's security answer (these are static, low-entropy values on a public endpoint) and reset the victim's password. Broken access-control/broken-authentication design with no compensating control.

### [MEDIUM] Full updated user object serialized to the caller
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```ts
const updatedUser = await user.update({ password: newPassword })
...
res.json({ user: updatedUser })
```
- **Explanation**: `updatedUser` is the full Sequelize instance after the password update, with no field filtering, and is returned verbatim in the response body to the caller. Whatever sensitive attributes the model serializes (e.g. the stored password/salt/hash and other internal fields) are shipped to an unauthenticated client. Only the known public challenge fields matter to the frontend; everything else should be stripped before responding (e.g. `user.toJSON()`/select/omit sensitive fields).

### [LOW] Non-constant-time HMAC comparison
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-208
- **Evidence**:
```ts
if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The stored HMAC of the security answer is compared with the freshly computed HMAC using strict `===`, which does not constant-time compare. A network-observable-timing/oracle attack on an HMAC comparison is marginal in practice, but the correct check is `crypto.timingSafeEqual()` on the hex/buffer digests, or a constant-time comparison primitive; as written the comparison is not constant-time.

## routes/search.ts

### [CRITICAL] SQL Injection via unsanitized `q` query parameter
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```ts
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
```
- **Explanation**: The `q` query parameter is interpolated directly into a raw SQL statement (only truncated to 200 characters, never escaped or parameterized). An attacker can break out of the `LIKE` string context and inject arbitrary SQL, e.g. `?q=' OR '1'='1` for authentication/filter bypass, or `?q=' UNION SELECT ...` style payloads to exfiltrate other tables and schema (the challenge logic below even verifies that user emails/passwords and table schemas appear in the response). Because the results are returned as JSON in the response body, an unauthenticated remote attacker can read the entire database (including credentials stored in the Users table), with no privileges required.

_Note: this file is marked with OWASP Juice Shop "vuln-code-snippet" tags, indicating the injection is deliberately built in for the training app. It is still a genuine, directly exploitable injection in the code as shown._

## routes/showProductReviews.ts

### [HIGH] NoSQL injection via `$where` string concatenation in review lookup

- **File**: `routes/showProductReviews.ts:31-36`
- **CWE**: CWE-943 (Improper Neutralization of Special Elements used in an SQL Command — NoSQL injection counterpart; CWE-89 family)
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
...
db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: When the NoSQL challenge is not enabled, `id` is coerced with `Number()`, which limits what can be concatenated (a finite number or `NaN`/`Infinity`), so the raw-string path is effectively closed. However, whenever the challenge *is* enabled (the code path the app itself supports — note the `global.sleep` "as in native MongoDB" shim added specifically for this query), `id` is just the raw `req.params.id` truncated to 40 characters and concatenated verbatim into the `$where` server-side expression. An attacker controls the expression evaluated against the reviews collection. This permits boolean-based/filter injection (e.g., altering the comparison so the query returns all reviews instead of the single product's, bypassing the intended per-product scoping) and — given the server-side expression evaluation context and the presence of the `sleep` shim plus the >2000 ms solve check — deliberate slow-query/DoS behavior against the MongoDB instance. The 40-character truncation is not a sanitizer: short, benign-looking fragments still parse as valid JavaScript expressions and remain fully exploitable, and the result is reflected in the JSON response (`reviews`). This should be replaced with a parameterized filter (`{ product: Number(req.params.id) }` or equivalent safe comparison) and never string-build a `$where` expression.

No other genuinely exploitable flaws were found: the `Number()` path does not yield a safe string, the `likedBy.includes(user.data.email)` logic only marks a `liked` flag (no data disclosure beyond the public review set), and the `user === undefined ||` branch is the intended public-view behavior, not a bypass.

## routes/trackOrder.ts

### [HIGH] NoSQL/Code injection via unsanitized `$where` string interpolation
- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-95
- **Evidence**:
```
const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)
...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
```
- **Explanation**: When the `reflectedXssChallenge` flag is enabled (the default for this app), `id` is only truncated to 60 chars and never sanitized. It is then string-interpolated directly into a MongoDB `$where` clause, so an attacker-controlled value can break out of the `'...'` literal and inject arbitrary JavaScript evaluated server-side by the database (e.g., to exfiltrate or modify order documents, and in the legacy `$where` interpreter, reach other collections via the `db` global). The sanitization in line 15 only applies when the challenge is disabled, so the protection is a runtime demo toggle rather than a real control. The route is unauthenticated. The fix is to never interpolate user input into `$where`/eval-like constructs — use a parameterized query (`find({ orderId: id })`) or an aggregation pipeline, and strip/encode input regardless of challenge state.

## routes/updateProductReviews.ts

### [HIGH] NoSQL injection in review update filter enables mass modification
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
```
- **Explanation**: `req.body.id` is passed verbatim into the MongoDB filter and `multi: true` is set. A request body like `{"id": {"$ne": null}, "message": "..."}` turns the filter into a match-all, so the update overwrites the `message` field of every review in the collection. An unauthenticated or low-privilege attacker can replace all product review content (data integrity loss) with attacker-controlled text. (No input validation on `id` or `message`.)

### [HIGH] Missing authorization / IDOR — any review can be overwritten by any caller
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-862
- **Evidence**:
```
    const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
```
- **Explanation**: The authenticated user is extracted but never used to authorize the operation — no authentication requirement, role check, or ownership check is present before the update. Because `id` is attacker-controlled, any client (including unauthenticated ones, where `user` is `undefined` and that is never rejected) can modify the message of any review by guessing or enumerating IDs. The `user?.data && ...author !== user.data.email` condition only feeds challenge-solving; it is not a guard.

### [LOW] Raw database/driver error returned to the client
- **File**: `routes/updateProductReviews.ts:27`
- **CWE**: CWE-209
- **Evidence**:
```
        }, (err: unknown) => {
          res.status(500).json(err)
        })
```
- **Explanation**: The raw error object (e.g., MongoDB driver error details, query/collection hints) is serialized into the HTTP response. This discloses internal implementation details that help an attacker map the backend and craft further requests. A fixed message should be returned instead.

### [LOW] Original review document (author identity) echoed back to the caller
- **File**: `routes/updateProductReviews.ts:25`
- **CWE**: CWE-200
- **Evidence**:
```
          res.json(result)
```
- **Explanation**: `result` is the raw update result including `original` documents, typed as `Array<{ author: any }>`. Any caller that can target a review ID receives the pre-update message and the original review's author (e.g., author email), leaking the identity/PII of reviewers who are not the caller. A minimal response shape should be returned instead.

## routes/updateUserProfile.ts

### [HIGH] Session token cookie set without HttpOnly/SameSite/Secure
- **File**: `routes/updateUserProfile.ts:42`
- **CWE**: CWE-1004
- **Evidence**:
```
res.cookie('token', updatedToken)
```
- **Explanation**: The session token is written to a cookie with no `httpOnly`, `secure`, or `sameSite` attributes (Express defaults for `res.cookie` are all false/unset). Any JavaScript running on the page — e.g., via an XSS in the app — can read the token via `document.cookie` and exfiltrate it, giving the attacker full session takeover. The `secure` flag is also absent, so the cookie can be sent over plain HTTP.

### [MEDIUM] State-changing endpoint lacks CSRF protection
- **File**: `routes/updateUserProfile.ts:31`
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
- **Explanation**: The only Origin/Referer check is inside `challengeUtils.solveIf`, which only records that a training challenge was solved — it neither blocks nor validates the request. The subsequent unconditional `user.update(...)` changes the user's profile based solely on the presence of the session cookie. There is no CSRF token, no verified Origin/Referer enforcement, and no SameSite attribute on the cookie (see above), so a cross-site request carrying the session cookie (in browsers/clients that send it) can silently change the authenticated user's profile.

## routes/userProfile.ts

### [CRITICAL] Arbitrary code execution via `eval()` of user-controlled username
- **File**: `routes/userProfile.ts:65`
- **CWE**: CWE-94
- **Evidence**:
```ts
if (utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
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
  } else {
    username = '\\' + username
  }
```
- **Explanation**: `username` comes directly from the database (`UserModel.findByPk(loggedInUser.data.id)`), which derives from the profile data the user controls (e.g. via profile update). When the `usernameXssChallenge` is enabled, any username matching `#{...}` is stripped of its wrapper and passed to `eval()`. An attacker setting their username to `#{<attacker JS>}` gets arbitrary server-side JavaScript execution in the context of the Node.js process (full read/write of the filesystem, DB access, network, etc.). The `eval` result is then even interpolated into the pug template, compounding the impact.

### [MEDIUM] Content-Security-Policy injection via user-controlled `profileImage`
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-693
- **Evidence**:
```ts
const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: `user.profileImage` is user-controlled (settable from the user's profile) and is interpolated directly into the `Content-Security-Policy` header with no validation or escaping. An attacker can set the profile image value to a string containing CSP directives (e.g. `https://attacker.example; script-src 'unsafe-inline'`) to override/add CSP sources, weakening the header that the app relies on to mitigate XSS. This is a concrete CSP-weakening/bypass primitive (the code itself at line 94 even tests for a profileImage containing `; script-src(.*)'unsafe-inline'`), and can be combined with the pug template injection to load attacker-controlled scripts.

### [MEDIUM] SSTI / pug template injection via unsanitized username substitution
- **File**: `routes/userProfile.ts:73`
- **CWE**: CWE-94
- **Evidence**:
```ts
if (username) {
  template = template.replace(/_username_/g, username)
}
...
const pug = (await import('pug')).default
const fn = pug.compile(template)
```
- **Explanation**: When the challenge is enabled (line 57), the evaluated/derived `username` is substituted verbatim into the pug source string before compilation. Any pug metacharacters present in the username (e.g. `#{}`, unescaped template tags) are parsed as pug syntax rather than rendered as data, allowing template-injection/reflection of attacker-controlled markup and, combined with the `eval` above, full template-engine manipulation. The non-challenge path deliberately substitutes `'#{username}'` and relies on pug's auto-escaping; this weakened path removes that protection.

_No vulnerabilities found._

## server.ts

### [HIGH] Hardcoded cookie signing secret
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
app.use(cookieParser('kekse'))
```
- **Explanation**: The secret used to sign all cookies is a hardcoded, source-control-visible string. Any party with access to the repository (or who can read the client bundle/repo) can mint validly signed cookies and pass their own signed values to the server. This undermines any authentication/integrity mechanism that relies on signed cookies (e.g., a session or identity cookie), enabling forgery of signed values and session/identity impersonation.

### [HIGH] Global `trust proxy` + rate limiter keyed on a spoofable client IP
- **File**: `server.ts:372`
- **CWE**: CWE-307
- **Evidence**:
```
app.enable('trust proxy')
app.use('/rest/user/reset-password', rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 100,
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip }
```
- **Explanation**: `trust proxy` trusts the X-Forwarded-For chain from any client, so `req.ip` (and therefore the rate limiter's key) is attacker-controlled. Since Express lowercases header names, `headers['X-Forwarded-For']` is always `undefined`, so the limiter falls back to `req.ip` — fully spoofable. An attacker simply rotates `X-Forwarded-For` values to bypass the 100-attempt/5-minute limit on `/rest/user/reset-password` and brute-force credentials/OTPs. The same trust-proxy behavior also defeats IP-based access controls (e.g., the `IpFilter(['123.456.789'], { mode: 'allow' })` at `server.ts:461`), since an attacker can send `123.456.789` in X-Forwarded-For and pass the allowlist.

### [MEDIUM] Unrestricted CORS for all routes
- **File**: `server.ts:183`
- **CWE**: CWE-942
- **Evidence**:
```
app.options('*', cors())
app.use(cors())
```
- **Explanation**: `cors()` is configured with no `origin`/`credentials` restrictions, so every response from every route is served with `Access-Control-Allow-Origin: *` and any origin may make cross-origin requests and read the responses. This lets arbitrary third-party sites consume the API (introspection, user data, admin-ish endpoints) from a victim's browser, exfiltrating anything readable without a credential, and enabling cross-origin abuse of endpoints that intend to be same-site only.

### [MEDIUM] Unauthenticated directory listing and file serving of server directories
- **File**: `server.ts:271`
- **CWE**: CWE-548
- **Evidence**:
```
app.use('/infrastructure', serveIndexMiddleware, serveIndex('infrastructure', { icons: true, view: 'details', filter: (filename) => filename !== 'README.md' }))
app.use('/infrastructure', verify.accessControlChallenges())
...
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
...
app.use('/support/logs', serveIndexMiddleware, serveIndex('logs', { icons: true, view: 'details' }))
app.use('/encryptionkeys', serveIndexMiddleware, serveIndex('encryptionkeys', { icons: true, view: 'details' }))
```
- **Explanation**: Several server directories are browsable and downloadable without any authentication: `/infrastructure` (Terraform/config), `/ftp` (file downloads via `servePublicFiles()`, including the quarantine path), `/encryptionkeys` (key file listing and `serveKeyFiles()` file serving), `/support/logs` (log listing and `serveLogFiles()` downloads) and `/.well-known`. Anyone can enumerate and download files — server config, logs (which may contain PII/identifiers) and any key material — with no access control beyond the "challenge" check. This is a direct information-disclosure / file-access-control failure (`server.ts:292`-`304`, `server.ts:296`, `server.ts:300`).

### [LOW] Prometheus metrics endpoint exposed without authentication
- **File**: `server.ts:769`
- **CWE**: CWE-200
- **Evidence**:
```
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics()))
```
- **Explanation**: The `/metrics` endpoint (also registered a second time at `server.ts:714`) serves internal Prometheus metrics — request counts, latency, startup gauges, etc. — to any unauthenticated caller. This leaks operational details about the service and its internals (e.g., traffic patterns and component health) and can be used for targeted DoS/fingerprinting.
