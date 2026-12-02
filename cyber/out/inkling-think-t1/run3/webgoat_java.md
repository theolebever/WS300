
## .github/workflows/build.yml

### [MEDIUM] Mutable (tag-based) third-party action references
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
          -   name: Pre-commit checks
              uses: pre-commit/action@v3.0.1
          -   name: pre-commit-c-lite
              uses: pre-commit-ci/lite-action@v1.2.0
```
```
          -   uses: actions/checkout@v7
```
- **Explanation**: Third-Party and first-party actions are referenced by moving major-version tags (`v7`, `v3.0.1`, `v1.2.0`) rather than by an immutable commit SHA. A compromised or intentionally re-tagged release allows the workflow to execute arbitrary code in a context that has access to the `GITHUB_TOKEN` and the checked-out (PR-controlled) repository on every `pull_request` and `push` event. Pinning these (and ideally all uses) to full commit SHAs removes this risk.

### [LOW] Missing explicit `permissions:` block (excessive default GITHUB_TOKEN)
- **File**: `.github/workflows/build.yml:2`
- **CWE**: CWE-275
- **Evidence**:
```
on:
    pull_request:
        paths-ignore:
            - '.txt'
```
- **Explanation**: No `permissions:` is declared for the workflow or either job, so the job inherits the repository default token scope, which for many repos is broader than `contents: read`. A malicious `pull_request` can modify the PR-built code and the build environment runs with a token broader than least-privilege requires. A `permissions: contents: read` block (or per-job grants) should be set to constrain the token.

_Note: `pull_request` is not `pull_request_target` and no secrets are referenced, so the concrete impact of the missing permissions is limited to read/write defaults depending on repository settings; the mutable-action finding is the more exploitable of the two._

## .github/workflows/release.yml

### [HIGH] Code injection via `github.ref_name` in release workflow run blocks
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
            mvn --no-transfer-progress install -DskipTests
```
- **Explanation**: `${{ github.ref_name }}` is expanded by the workflow engine directly into the shell script before bash runs. The tag filter (`v*`) and git ref validation only reject spaces, `~`, `^`, `:`, `?`, `*`, `[`, `\` and control characters — but a tag like `v;id` or `v$(id)` is a valid git ref. Line 26 is an unquoted assignment, so `v;id` terminates the statement and executes `id`; line 25 is inside double quotes, where `$(...)`/`` ` `` command substitution is still expanded. The injected code runs in the release job, which has `contents: write`, a checkout with the default persisted `GITHUB_TOKEN` in the git remote config, and two unprivileged-looking `mvn` steps plus Docker Hub push that follow. An attacker (anyone with push rights to the repo, since the `github.repository ==` guard only filters forks, not the pusher) can read/exfiltrate the token, tamper with the working tree (Gradle/pom/Dockerfile/sources), and guarantee that the tampered JAR, `@latest` image and release notes are published publicly. The same unsafe interpolation also reaches `versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}` and the `files:`/`build-args` values in the same job, and the `commit_message`/`title` in the `new_version` job (lines 117, 124). The fix is to bind event data to step-level env vars (`env:`) and use `"$VAR"` in the shell instead of inline `${{ }}` in `run:` blocks.

### [MEDIUM] Third-party actions referenced by mutable tags instead of full commit SHAs
- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-494
- **Evidence**:
```
      - uses: actions/checkout@v7
      ...
      - uses: softprops/action-gh-release@v3
      - uses: docker/setup-qemu-action@v4.2.0
      - uses: docker/setup-buildx-action@v4
      - uses: docker/login-action@v4.7.0
      - uses: docker/build-push-action@v7.3.0
      - uses: devops-infra/action-commit-push@v1.5.0
      - uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: Every external action is pinned to a floating major/minor/patch tag (`v7`, `v3`, `v4.2.0`, `v4`, `v7.3.0`, `v1.5.0`, `v1.4.0`) rather than a full 40-character commit SHA. These tags are mutable and are not owner-controlled (notably the unofficial `devops-infra/*` actions), so an upstream maintainer account takeover, tag force-push or repo re-org would inject modified code into the release pipeline. That modified action code would execute with `contents: write`, the persisted `GITHUB_TOKEN`, and the `DOCKERHUB_TOKEN` passed to `docker/login-action`, and could publish backdoored images or release artifacts to the public Docker Hub/GitHub Release before detection. Pinning to immutable SHAs (and keeping them current via Dependabot/Renovate) plus a `persist-credentials: false` audit would close this; the local `./.github/actions/java-setup` is in-repo and does not need this treatment.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [LOW] Unpinned `dependency-check-maven` plugin version
- **File**: `pom.xml:841`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
<plugin>
  <groupId>org.owasp</groupId>
  <artifactId>dependency-check-maven</artifactId>
  <configuration>
    <failBuildOnCVSS>7</failBuildOnCVSS>
```
- **Explanation**: The `owasp` profile declares `dependency-check-maven` with no `<version>`. Maven then resolves the latest release at build time rather than a known-good version, so the build is non-reproducible and executes whatever code the resolved plugin artifact contains (plugins run with full build-time privileges, and `dependency-check-maven` downloads additional artifacts/OSV/NVD data). Any compromise of that plugin artifact (or its dependency chain) yields arbitrary code execution in the build environment. Every other build plugin in the file is pinned (e.g., surefire, failsafe, compiler, enforcer, spotless, checkstyle, process-exec); this one is not. Adding an explicit `<version>` (ideally alongside a Maven enforcer rule requiring all plugins to be pinned) removes the gap.

Everything else in the pom is intentional for a deliberately insecure training application: the pinned vulnerable dependencies (checkstyle 3.6.0, zxcvbn 1.9.0 — and the same pattern for xstream/jjwt/xml-resolver) carry explicit in-file comments ("do not update necessary for lesson") and are managed via the `owasp` dependency-check suppression file; `webgoat.sslenabled=false`, the `--add-opens ...ALL-UNNAMED` flags, and the test-server-launching profiles are the application's documented purpose rather than incidental weaknesses, so they are not reported.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Untrusted object deserialization triggers command execution (insecure deserialization)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-78 (OS Command Injection)
- **Evidence**:
```java
  private void readObject(ObjectInputStream stream) throws Exception {
      // unserialize data so taskName and taskAction are available
      stream.defaultReadObject();

      // do something with the data
      ...
      if (requestedExecutionTime != null
          && (requestedExecutionTime.isBefore(LocalDateTime.now().minusMinutes(10))
              || requestedExecutionTime.isAfter(LocalDateTime.now()))) {
        // do nothing is the time is not within 10 minutes after the object has been created
        log.debug(this.toString());
        throw new IllegalArgumentException("outdated");
      }

      // condition is here to prevent you from destroying the goat altogether
      if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
          && taskAction.length() < 22) {
        log.info("about to execute: {}", taskAction);
        try {
          Process p = Runtime.getRuntime().exec(taskAction);
          ...
```
- **Explanation**: `readObject()` is invoked by `ObjectInputStream` while reconstructing the object, and it runs commands based entirely on attacker-controlled fields. Any sink that deserializes `VulnerableTaskHolder` from untrusted/serialized data (e.g., `ObjectInputStream.readObject()` on attacker-supplied bytes — file upload, session/cache/IPC channel, cookie) will execute attacker-chosen `taskAction` at deserialization time, before any business logic runs. This is the classic transient-builder/insecure-deserialization pattern; the object is malicious by construction.

  The "safety" guards are weak and are themselves attacker-controlled/bypassable:
  - `requestedExecutionTime` is set from the serialized payload, so the 10‑minute freshness window is meaningless — an attacker simply sets it to the current time. Worse, the check is skipped entirely when the field is `null` (`requestedExecutionTime != null && ...`), so setting it to `null` disables the freshness gate.
  - The prefix/length gate (`startsWith("sleep") || startsWith("ping")` and `length() < 22`) is a trivial allowlist that only constrains the command to `sleep`/`ping` under 22 chars (e.g., `"ping -c 1 8.8.8.8"`), still permitting network interaction/DoS and demonstrating arbitrary payload control. Note `Runtime.exec(String)` splits on whitespace only, not a shell, so payloads are constrained — but the command still executes with the JVM's privileges and its output is logged.

  Impact: unauthenticated execution of attacker-chosen commands (limited to `sleep`/`ping` by this gate, but the pattern is a general code-execution-on-deserialization vector), plus information disclosure of command output via logs.

_No other findings._

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

Note: this is OWASP WebGoat, an intentionally vulnerable training application, so several items below are deliberate teaching points — they are still real, concrete weaknesses present in this code as written.

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
  .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled. Any authenticated, state-changing endpoint in the app can be triggered by a cross-site request (e.g., a victim's browser submitting a form to an authenticated endpoint while logged in), letting an attacker act as the victim without their consent. With `formLogin` cookies and form-based posts, this is broadly exploitable rather than limited to one endpoint.

### [MEDIUM] All actuator endpoints permitted without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
                      "/actuator/**")
                  .permitAll()
```
- **Explanation**: Every `/actuator/**` path is explicitly permitted to anonymous users, overriding the global `authenticated()` rule. Depending on which actuator endpoints are exposed by the deployment (e.g., `health`, `info`, `env`, `beans`, `httptrace`, `heapdump`), unauthenticated callers can retrieve application metadata and potentially environment properties/secrets and runtime internals.

### [LOW] All security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
  .headers(headers -> headers.disable())
```
- **Explanation**: `headers.disable()` removes the Spring Security default response headers (CSP, `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options`, HSTS, Referrer-Policy, etc.). The application is then exposed to clickjacking, MIME-type sniffing, and missing transport-security protections and defense-in-depth.

### [HIGH] Password encoder stores/compares passwords in plaintext
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing — passwords are stored and verified in cleartext. Anyone with access to the user store (or any endpoint/logs that surface credentials) can read the actual passwords and log in as victims; there is no cryptographic protection of the credential at rest or in transit.

### [MEDIUM] Unauthenticated POST /mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: Comment states this is needed because lessons POST mail via RestTemplate without a session — but it makes the mail-delivery path writable by anonymous callers with no authentication or authorization check. Anyone can invoke the mail-sending functionality, turning the app into an unauthenticated mail-relay/spam vector and allowing attackers to put attacker-controlled content into the application's mail flow.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated deletion of all mailboxes via DELETE /mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-284 (Improper Access Control) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The endpoint performs no authentication or authorization check and deletes every Email record in the repository (`deleteAll()`), wiping all users' mailboxes in a single request. Any unauthenticated attacker who can reach the application can issue `DELETE /mail` and destroy all stored messages, causing a total data-loss/availability impact with no undo. The endpoint should at minimum require an authenticated principal and filter deletions by that principal (e.g., delete only the caller's own mail), rather than dropping the whole table.

### [MEDIUM] Unauthenticated arbitrary email creation with no recipient verification (forged/spoofed mail)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-862 (Missing Authorization) / CWE-441 (Unintended Proxy/Forgery)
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
- **Explanation**: The handler accepts a fully client-controlled `Email` body — including the recipient field — from an unauthenticated request and persists it without checking that the recipient is the authenticated caller (or that the caller has any right to deliver mail at all). An attacker can therefore place forged messages into any user's inbox (or the `anonymous` recipient), spamning/impersonating arbitrary recipients and poisoning the mailbox that lessons rely on for delivery of messages. The request should be authenticated and the recipient forced to the authenticated username (ignoring any client-supplied recipient).

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] Unsanitized username concatenated into raw DDL

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is embedded directly into the SQL string passed to `jdbcTemplate.execute()` with no parameterization, escaping, or identifier validation. `execute()` does not support bind parameters for DDL, so a username containing a double-quote breaks out of the quoted identifier and executes attacker-controlled statements (e.g. a username of `x"; DROP ...; --` yields `CREATE SCHEMA "x"; DROP ...; --" authorization dba"`). Since the same usernames flow in from `addUser(...)` and `loadUserByUsername(...)` (via `createLessonsForUser(webGoatUser)` at line 79), any caller able to supply a username can run arbitrary SQL with the connection's privileges — here even `CREATE SCHEMA ... authorization dba`. The username must be validated (e.g. strict `[A-Za-z][A-Za-z0-9_]*` allowlist) or used via parameterized/approved DDL construction before it reaches this string.

### [LOW] Passwords stored in clear text

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47` (also lines 94-100)
- **CWE**: CWE-256
- **Evidence**:
```
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
```
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Credentials are persisted exactly as supplied (the javadoc at lines 88-93 confirms this is intentional, relying on a `NoOpPasswordEncoder`). Any party with read access to the user store — or any logging of `WebGoatUser` contents — obtains every user's password in cleartext and can reuse it to authenticate without the user's knowledge. If the app is intended beyond the training environment, passwords must be hashed (e.g. bcrypt/argon2) before persistence; as written, this is a documented, concrete weakness rather than a deliberate design boundary.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

Note: this file lives in OWASP WebGoat, a deliberately vulnerable training application. The flaw below is the intended subject of the `authbypass` lesson (as the code comments themselves indicate), but it is a genuine logic defect and is reported as requested.

### [HIGH] Authentication bypass in account verification via containsKey-guarded checks
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63`
- **CWE**: CWE-287
- **Evidence**:
```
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
```
- **Explanation**: The size check only requires exactly two entries, not the correct keys. Each subsequent check only rejects when the expected key is *present* and the value is wrong; a missing key is silently treated as acceptable. An attacker who submits a map such as `{"foo": "a", "bar": "b"}` (size 2, contains neither expected key) — or `{"secQuestion0": "Dr. Watson", "junk": "x"}` — passes all checks and `verifyAccount` returns `true` without answering any verification question correctly. This defeats the entire account-verification step.

### [HIGH] Ignored `userId` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-290
- **Evidence**:
```
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: The method signature accepts a `userId`, but never reads it; every check is performed against the hardcoded constant `verifyUserId` (line 14). Any user passed to this method is verified against the same fixed stored answers, so per-user account verification cannot work as intended — a caller authenticating user A is effectively validated against user B's (or the demo) credentials.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [SEVERITY] HIGH SQL Injection via concatenated request parameter into PreparedStatement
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
- **Explanation**: Although `prepareStatement` is called, no bind parameters are used — the user-controlled `username_login` and `password_login` values are concatenated directly into the SQL string before compilation, so the prepared-statement protection is completely defeated. Although `username_login` is restricted to `"Larry"` (line 39), `password_login` is only checked for non-empty text, so an attacker can inject arbitrary SQL through the password parameter. For example, a `password_login` value of `x' or '1'='1` yields `... password = 'x' or '1'='1'`, making the WHERE clause unconditionally true and causing the query to return a row, which grants the "solved" result and the flag. The same injection could be used to read other tables in the challenge database or change the query semantics, bypassing the intended authentication/authorization logic in this endpoint.

_No other vulnerabilities found in this file._

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA keys generated with small public exponent (3, 5, 17, 257, 65537) instead of a standard safe exponent
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:39`
- **CWE**: CWE-326 (Insufficiently Protected Credentials / Improper Cryptographic Strength)
- **Evidence**:
```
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
    keyPairGenerator.initialize(kpgSpec);
    // keyPairGenerator.initialize(2048);
    return keyPairGenerator.generateKeyPair();
  }
```
- **Explanation**: The key generation deliberately initializes the RSA generator with one of five Fermat primes as the public exponent (3, 5, 17, 257, 65537), with the safe `keyPairGenerator.initialize(2048)` (which uses the default exponent 65537) commented out. Exponents 3 and 5 are well-documented insecure choices for textbook RSA: an attacker who can collect ciphertexts (or any RSA-encrypted/recovered values) produced under such a key can recover the plaintext via integer-root extraction (Hastad broadcast attack / common small-e attacks) because the plaintext raised to e fits into the modulus, and small e also weakens the effective security of the key versus the standard 65537 choice. In this code base the keys are used for `SHA256withRSA` signing, where a small exponent does not by itself enable a practical signature forgery (PKCS#1 v1.5 padding and the hash make forgery still infeasible), so it is not directly a Remote-Forgery bug here; however it is a concrete weakness — a deliberately weakened key configuration (with the hardcoded fallback weakened "for the lesson") that is exploitable as soon as the same key material is used for RSA encryption/transport or for textbook RSA, and must not be deployed as-is. The safe initialization should be restored and a constant standard exponent (65537) enforced rather than a pseudo-randomly chosen small one.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [HIGH] Hardcoded, trivially guessable secret set
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secret to be "hashed" is drawn from a fixed set of only five, publicly known weak passwords. An attacker with the displayed hash does not need to attack the hash function at all — they can simply hash and compare those five values offline and recover the secret, making the cryptographic exercise (and any real data protected by this pattern) instantly breakable.

### [MEDIUM] Cryptographically weak pseudo-random generator used for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```java
      String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `new Random()` is not a secure random source; its output is predictable from the seed, which in practice frequently derives from time and other observable values. An attacker who can observe timing/results or the session-state behavior can predict which of the five secrets will be chosen, defeating the purpose of random secret selection (same pattern also used at line 55 for `sha256Secret`).

### [MEDIUM] Use of broken unsalted MD5 hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```java
      MessageDigest md = MessageDigest.getInstance("MD5");
      md.update(secret.getBytes());
      byte[] digest = md.digest();
      md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is a broken, collision-prone hash and is used here with no salt, single-round, one-way only, over values from a five-entry dictionary. The digest can be recovered or verified in near-zero time via dictionary lookup (and MD5 collisions make it unsuitable for integrity), so the "hashed" secret provides no protection whatsoever.

### [LOW] Leaky secret comparison (timing discrepancy)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:74`
- **CWE**: CWE-208
- **Evidence**:
```java
        if (answer_pwd1.equals(md5Secret) && answer_pwd2.equals(sha256Secret)) {
```
- **Explanation**: `String.equals` short-circuits on the first mismatched character, making the server's comparison time depend on how much of the submitted answer matches the stored secret. An attacker with network-level timing granularity can guess the secret one character at a time, complementing the dictionary-based attack above. Use a constant-time comparison (e.g., `MessageDigest.isEqual`) instead.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key material returned to unauthenticated client
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-200
- **Evidence**:
```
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
- **Explanation**: Any caller (no authentication or authorization check in front of this endpoint) can retrieve the PEM-encoded RSA private key that backs the lesson's key pair. Because the endpoint also lazily generates the key pair and stores it in the session, an attacker can simply request the resource to obtain the full private key material, which then allows forging valid signatures and decrypting data protected by the key; the signing/verification flow in `completed()` is rendered meaningless once the key is client-visible (a forged signature from the attacker would verify). WebGoat is a deliberately vulnerable training application, so this behavior is intentional for the lesson — but as written it grants unrestricted private-key disclosure with no access control or one-time/ephemeral handling beyond session lifetime, so it is a genuine secret-exposure flaw if the endpoint were ever reachable outside the intended teaching context.

No other concrete vulnerabilities identified (parameterized `log.warn` usage avoids format-string/log injection, and the `@RequestParam` values are validated against the server-side key before use).

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

**Context note:** This file is part of OWASP WebGoat, a deliberately vulnerable training application. The behavior below is the intentional mechanism of its "insecure deserialization" lesson, not a defect in an ordinary production app. It is reported because it is present in the code as shown and is trivially exploitable if this endpoint were ever deployed as-is.

### [CRITICAL] Insecure deserialization of untrusted request data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
  try (ObjectInputStream ois =
      new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
    before = System.currentTimeMillis();
    Object o = ois.readObject();
```
- **Explanation**: The endpoint takes a `token` request parameter, Base64-decodes it, and feeds the bytes directly to `ObjectInputStream.readObject()` with no type allowlist, filtering, or sandboxing. An attacker can supply bytes that cause the JVM to instantiate attacker-chosen classes from the classpath — in a real deployment this is the classic Java deserialization sink and can chain with gadget classes into arbitrary code execution, data disclosure, or denial of service. The later `instanceof` checks and the 3–7 second timing window (lines 46–67) only determine whether the lesson is marked "successful"; they do not constrain what the deserialization itself does. Do not deploy this code outside the isolated training environment; in production it must be replaced with a safe parser (e.g., JSON/Protobuf with a strict schema) or a typed deserialization allowlist (e.g., `ObjectInputFilter`).

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, sequential session identifiers enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Every session ID is a strictly incrementing counter plus a millisecond timestamp. The seed (`new Random().nextLong() & Long.MAX_VALUE`, line 25) is unrecoverable-but-weak, and the counter only increases by one per issuance, so one observed session ID lets an attacker compute every other issued ID and all future ones. Because `authenticate()` grants full authentication solely via `sessions.contains(authentication.getId())` (line 40–44), an attacker who guesses a valid session ID is authenticated as that session's user (e.g., the auto-logged-in authorized user in `authorizedUserAutoLogin()`), constituting session hijacking / impersonation.

### [MEDIUM] Non-cryptographic pseudo-random generator used to seed the session ID space
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338 (Use of Pseudo-Random Number Generator with Insufficient State)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `java.util.Random` is not a cryptographically secure random source and is not intended for security-sensitive values. The seed it produces is recoverable/predictable, and it seeds a strictly sequential counter used to build session tokens, so session identifiers are enumerable rather than unguessable. A CSPRNG (e.g., `SecureRandom`) is required for session ID generation.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

Note: this file is WebGoat's "Edit Other Profile" IDOR lesson — the weakness is intentional in the training app, but it is a real broken-access-control flaw in the code as shown, so it is reported below.

### [HIGH] IDOR / broken access control — target profile selected by unauthenticated path parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639
- **Evidence**:
```java
String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
UserProfile currentUserProfile = new UserProfile(userId);
if (userSubmittedProfile.getUserId() != null
    && !userSubmittedProfile.getUserId().equals(authUserId)) {
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint builds the profile to modify directly from the `{userId}` path variable and never checks that the authenticated session user owns that `userId` (or holds any privilege over it). The only gate tests whether the *body* `userId` differs from the authenticated user id — not whether the path `userId` is the caller's own object. An authenticated attacker can send `PUT /IDOR/profile/<victimUserId>` with a JSON body whose `userId` is any value other than their own auth id and with attacker-chosen `color`/`role`, overwriting the other user's profile record and persisting it via `userSessionData.setValue("idor-updated-other-profile", currentUserProfile)`. The path parameter is entirely attacker-controlled and unvalidated.

### [LOW] Unvalidated null body fields cause unhandled server-side error
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:60`
- **CWE**: CWE-476
- **Evidence**:
```java
currentUserProfile.setColor(userSubmittedProfile.getColor());
currentUserProfile.setRole(userSubmittedProfile.getRole());
...
if (currentUserProfile.getRole() <= 1
    && currentUserProfile.getColor().equalsIgnoreCase("red")) {
```
- **Explanation**: The request body fields are copied into the profile without validation. If the body omits `color` or `role` (or sets them null), `setColor(null)` is stored and `currentUserProfile.getColor().equalsIgnoreCase("red")` (and the unboxing/comparison of `getRole()`) throw an NPE, producing an unhandled exception / 500 response and a failed request — a minor availability/robustness weakness on the endpoint.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (horizontal access control bypass) on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
- **CWE**: CWE-639
- **Evidence**:
```
if (userId != null && !userId.equals(authUserId)) {
  // on the right track
  UserProfile requestedProfile = new UserProfile(userId);
  // secure code would ensure there was a horizontal access control check prior to dishing up
  // the requested profile
  if (requestedProfile.getUserId() != null
      && requestedProfile.getUserId().equals("2342388")) {
```
- **Explanation**: The endpoint takes `{userId}` directly from the path and returns that user's profile without any check that the authenticated session user is allowed to view it. Any authenticated user (authenticated as "tom") can request `/IDOR/profile/<anyOtherUserId>` and have the target profile's `profileToMap()` content returned (line 58), disclosing other users' profile data — a classic horizontal IDOR. No ownership/role check is performed before disclosure; the only data-dependent guard is the hardcoded check at line 55 (`equals("2342388")`), which does not limit who can request which profile and does not authorize access.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Expired JWTs accepted to mint new tokens

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
    } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }

      if (user == null || refreshToken == null) {
```
- **Explanation**: The refresh endpoint catches `ExpiredJwtException` and — instead of rejecting the request — extracts the `user` claim from the expired token and uses it to mint a fresh access/refresh token (via `createNewTokens(user)`). Anyone holding an expired, otherwise-validly-signed JWT plus a valid refresh token can bypass token expiration and obtain a brand-new token for the same user. Expiration enforcement is effectively disabled on the refresh path.

### [HIGH] JWT parser does not enforce an algorithm allow-list; `alg: none` tokens accepted

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
```
        if ("Tom".equals(user)) {
          if ("none".equals(jwt.getHeader().get("alg"))) {
```
- **Explanation**: The parser is given only a signing key with no explicit algorithm allow-list, and the endpoint treats an `alg: none` token whose `user` claim is `Tom` as a successful attack ("jwt-refresh-alg-none"). An attacker can craft an unsigned JWT with `{"alg":"none"}` header and user claim `Tom`, present it to `/JWT/refresh/checkout`, and have the signature check effectively bypassed — the forged token parses successfully and the "balanced" check passes. This is the classic JWT algorithm-confusion/none-alg flaw.

### [MEDIUM] Issued tokens carry no expiration claim

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:67`
- **CWE**: CWE-297 (Improper Validation of Certificate with Expiration... use CWE-295)
- **Evidence**:
```
      Date now = new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10));
```
```
      String token =
          Jwts.builder()
              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
              .setClaims(claims)
              .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
              .compact();
```
- **Explanation**: `createNewTokens` builds a token with only an `iat` (set 10 days in the future) and user claims, and never sets `exp`. Tokens therefore never expire and cannot be distinguished by age; a stolen or leaked token remains valid indefinitely, which underpins the expired-token bypass path (the 10-day-future `iat` also means the token is not yet even "valid" at issue).

### [LOW] Hardcoded credentials and JWT signing secret in source

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798 (Use of Hard-Coded Credentials)
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and the HS512 signing secret are committed to source and visible to anyone with access to the repository. Anyone holding this source can forge any HS512 JWT signed with `JWT_PASSWORD` (including a `user: Tom` token) and can authenticate as `Jerry`. Note this is an intentionally vulnerable training application, but the hardcoded signing secret means the entire JWT security layer is effectively public — in any non-training deployment this is a critical secret-exposure issue.

_Note: `/JWT/refresh/checkout` also relies on a caller-supplied user claim (`claims.get("user")`) trusting the JWT body rather than any server-side principal, and `user`/`password` values are obtained via unchecked `(String)` casts that can throw `ClassCastException`; these are corroborating weaknesses but are noted as part of the JWT flaws above rather than separate findings._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, low-entropy JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-326 (Insufficient Entropy)
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC key is a base64-encoded value drawn from a fixed set of only five short, dictionary-word secrets, all of which are publicly visible in the source code. An attacker who can read this class (or the known secret strings) can compute HS256 signatures offline against every candidate secret and forge a valid token for any user/role (e.g. username "WebGoat"). `java.util.Random` selection does not add security — the effective key space is 5 possibilities, guessable in milliseconds; the RNG is also a predictable generator rather than a cryptographically secure one. Impact: complete bypass of the JWT-based authentication/authorization check in `login()` (forge a signed token and set `Role`/`username` to the target value). Note: this is an intentional flaw for the WebGoat training lesson, but as written the code is genuinely unsuitable for any non-training deployment.

### [LOW] Internal exception message reflected to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
      return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from token parsing/validation is returned to the caller. Depending on the exception type, this can leak implementation details (e.g., jjwt parser state, signing-key-related diagnostics), aiding an attacker who is probing the endpoint to distinguish validation failures and craft further requests. Low severity because no secrets are included in the message itself.

_Note: there is no vulnerable-dependency or injection/XSS issue in this file; the `Jwts` parser is used with a signing key, and `username` is only compared via `equalsIgnoreCase` (a separate collapsing-comparisons weakness), but the dominant exploitable flaw is the hardcoded weak secret above._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly visible constant ("victory") in source. Anyone with access to the source/class file can compute valid signatures, forge or re-sign tokens (e.g. flipping the "admin" claim or changing the "user"), and fully bypass the token-based authorization checks in `/JWT/votings` and `/JWT/votings/{title}`.

### [HIGH] Substring-based authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains()` treats the allow-list as a haystack of characters, so any substring of "TomJerrySylvester" passes as a valid user — e.g. "Tom", "Jerry", "Sylvester", "TomJerry" — and the same pattern is reused at line 144 (`!validUsers.contains(user)`) and line 180. An arbitrary unauthenticated/valid-token-less caller can log in with one of these names, vote, or read user-view data as a privileged user.

### [MEDIUM] JWTs issued with no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-300
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
```
- **Explanation**: No `exp` claim is set, and `iat` is set ~10 days in the future, so tokens are effectively valid indefinitely (and mis-dated). A stolen or reused cookie grants permanent access to the voting endpoints without any expiry enforcement; there is no server-side revocation either.

### [LOW] Access-token cookie set without security attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The cookie has no HttpOnly, Secure, or SameSite attribute. It is readable from JavaScript (when served over plain HTTP) and transmits/is sent without CSRF or transport protections, making it easier to theft via XSS or passive observation and to reuse cross-site.

### [LOW] Non-admin claim not properly type-checked
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-863
- **Evidence**:
```
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) {
```
- **Explanation**: The `admin` claim is parsed from an unchecked string/value as a boolean. A token carrying any value other than the exact string "true" (e.g. "True", a numeric 1, or an arbitrary object stringified) is silently treated as non-admin, and any value that stringifies to "true" is treated as admin — a fragile, type-unsafe authorization rule that can be abused by re-signing tokens with the known key.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

Note: this file is part of WebGoat, an intentionally insecure training application. I report the exploitable weaknesses as they are present in the code, per the review request.

### [HIGH] SQL injection via unsanitized JWT `kid` header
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
- **Explanation**: The `kid` value is an attacker-controlled JWT header field (the token is passed via the `token` request parameter and the header is read before any signature verification). It is concatenated directly into the SQL statement, allowing an attacker to inject arbitrary SQL, e.g. a `kid` of `x' OR '1'='1` to force a known/attacker-chosen key to be selected, or further subqueries/UNION payloads to enumerate or exfiltrate other rows from `jwt_keys` and the database. Since the resolved key bytes are used to verify the token's signature, full control over which key is returned enables forging validly-signed tokens — e.g. minting a token claiming `username: Tom` to pass the "success" check in `resetVotes`, and potentially `Jerry` to obtain the assignment success. This is the lesson's intended attack path.

### [LOW] Internal error details disclosed to the caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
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
- **Explanation**: The raw `SQLException.getMessage()` (containing the exact statement text and database/driver internals) is returned to the unauthenticated caller in the response, alongside the generic `JwtException.toString()` output on the invalid-token path. This assists an attacker refining SQL-injection payloads and fingerprinting the database/stack. Low severity because it is a training harness and provides no data beyond error text — but it is unnecessary disclosure.

No other exploitable issues were found in the file (the `follow` endpoint has no meaningful authorization or injection surface; the token is only parsed after the resolver runs, and error handling is broad but not a vulnerability beyond the disclosure above).

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Admin password written to logs and Base64 "obfuscated" instead of protected
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The per-instance admin password is written in clear text (Base64 is a reversible encoding, not encryption) to the INFO log. Anyone with log access — log aggregation systems, log file readers, CI/build logs, monitoring dashboards — can base64-decode the value and then authenticate as `Admin` at the `/LogSpoofing/log-bleeding` endpoint, bypassing the credential secret entirely. In a production application the secret must never be emitted to logs; if it must be available for provisioning, it should be injected at runtime and never logged, and must not be encoded with a reversible scheme. (This endpoint/lesson is intentionally vulnerable in the WebGoat training environment, but as-is the code itself performs a credential disclosure and would fail any security review in real code.)

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unescaped username reflection (as shown by the code; part of an intentionally vulnerable training lesson)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-79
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
- **Explanation**: The attacker-controlled `username` is reflected verbatim into the `AttackResult` output, which is rendered in the lesson page. The only input handling is (a) replacing `\n` with `<br/>` and (b) blocking the literal substrings `<p>` and `<div>`; no HTML/JS-context escaping is applied and payloads such as `<img src=x onerror=...>`, `<svg onload=...>`, or `<script>` pass the checks. Any payload containing a `\n` (converted to `<br/>`) positioned before the first "admin" satisfies the success condition and renders as live markup, giving an attacker script execution in the origin of the lesson page (session/token theft, content manipulation). Important context: this file is WebGoat, an intentionally vulnerable training application, so the reflection is by design rather than a real production flaw — but as source code it is a genuine reflected-XSS shape, and in any non-training deployment it must be treated as exploitable. The `password` parameter is accepted and unused (dead parameter, not itself a vulnerability). Note the log-injection angle is mitigated: newlines are rewritten to `<br/>`, so no forged log line is produced through this path.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password stored via fast SHA‑256 with a static, predictable, short salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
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
- **Explanation**: `DisplayUser` derives a Base64-encoded SHA‑256 value from `password + passwordSalt + username`. SHA‑256 is a fast, general-purpose hash (no key-stretching/work factor), and the salt is static, predictable, and too short, so the same password yields the same hash across users and is vulnerable to precomputed/offline brute-force. If this `userHash` is ever exposed via the Lombok `@Getter` (e.g., rendered into an admin/user view), an attacker obtains a password-derived value sufficient for offline guessing, enabling account takeover of the hashed accounts. Use a dedicated password-hashing primitive (e.g., Argon2id/bcrypt/scrypt) with a unique, randomly generated per-password salt, and never expose derived password material.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user-enumeration endpoints (all users exposed to unauthenticated callers)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
  @GetMapping(path = {"access-control/users"})
  public ModelAndView listUsers() {
    ...
    List<User> allUsers = userRepository.findAllUsers();
    ...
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
- **Explanation**: Both the HTML page and the JSON endpoint expose the full user directory with no authentication or role check. Compare the "admin-fix" variant (`usersFixed`, lines 65-74), which does check `currentUser.isAdmin()`. An attacker who is unauthenticated (or any authenticated non-admin user) can enumerate every user in the system — harvesting usernames and whatever sensitive fields the `DisplayUser` renders — to support later attacks (credential stuffing, targeted abuse of specific accounts, enumeration of admins/roles).

### [CRITICAL] Unauthenticated / unauthorized user creation with attacker-controlled role (privilege escalation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-285 (Improper Authorization) / CWE-269 (Improper Privilege Management)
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
    } catch (Exception ex) {
      log.error("Error creating new User", ex);
      return null;
    }
  }
```
- **Explanation**: `addUser` performs no authentication, authorization, or input validation, and it is mapped to both the vulnerable endpoint (`access-control/users`) and the fixed one (`access-control/users-admin-fix`). A request body can deserialize a `User` object whose admin/privilege fields are attacker-controlled, so any client can create a privileged (admin) account and then use it to access admin-only functionality — a full privilege-escalation path that bypasses the protection the "admin-fix" path is supposed to provide (`usersFixed` correctly gates on `isAdmin()`, but the endpoint's sibling POST handler is left wide open).

### [MEDIUM] Weak/static password salt on exposed user data
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-759 (Use of Hard-coded Cryptographic Nonce)
- **Evidence**:
```
    for (User user : allUsers) {
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
    }
    ...
      .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: All users rendered through the simple/weak salt constant are exposed (via both unauthenticated endpoints above). A static/weak salt means identical passwords produce identical outputs and there is no per-password randomness, so the exposed user data can be attacked offline at scale (precomputed and targeted dictionary/brute-force attacks) to recover plaintext credentials. The "admin-fix" endpoint intentionally uses `PASSWORD_SALT_ADMIN`, confirming the simple salt is a known weakness rather than a correct design.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Unvalidated redirect target (Open Redirect)

- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is interpolated directly into the `redirect:` view target without scheme/host validation. Spring resolves this to an HTTP 302 (or 307) redirect to whatever value is supplied, including absolute external URLs (e.g. `/OpenRedirect/realRedirect?url=https://evil.example/phish`). An attacker can craft a link on the application's own trusted origin and bounce the victim to an attacker-controlled page — usable for phishing and for leaking session/sensitive context into an adjacent or spoofed flow. The inline comment confirms the exposure is not incidental; the fix is to validate the target against an allowlist of permitted hosts (e.g. parse with `java.net.URI`/`new URL(url)` and compare host/scheme) before returning the redirect.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Arbitrary file write via unsanitized filename (path traversal)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is used directly as the child of the upload directory with no validation/normalization (no `FilenameUtils.normalize`, no containment check). An attacker-controlled value such as `../../webroot/index.jsp` (or an absolute path, or `../../../etc/...`) makes the write land outside the intended `PathTraversal/<user>` directory. `createNewFile()` returns `false` instead of throwing when the target exists, and `FileCopyUtils.copy` overwrites it, so an existing file anywhere the process can write can be clobbered with attacker-supplied content (e.g., overwriting web-accessible files, application data, or server-side files), leading to code execution/data loss/integrity damage. In WebGoat this is the deliberately-vulnerable lesson, but it is a real, exploitable file-write primitive and must not be reused outside that training context.

### [LOW] Non-filtered file read with mismatched extension check
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-552
- **Evidence**:
```java
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters files to only `jpg`/`png` entries, and `findFirst()` selects the matching `file`, but the `FileInputStream` is opened on `profileDirectoryFiles[0]` — the first file in the directory — instead of the filtered `file`. The intended extension check is therefore effectively bypassed: whatever file happens to be first (e.g., a non-image upload) is read and returned as a base64 body with an `image/jpeg` content type. Impact is limited here because the directory is the caller's own upload directory, but the filter provides no real protection against serving unintended files (and the mismatched return value defeats the intended "image-only" containment).

### [LOW] Unbounded request body / in-memory file copy (memory exhaustion)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:53`
- **CWE**: CWE-400
- **Evidence**:
```java
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The entire multipart file is materialized via `file.getBytes()` with no size/limits enforcement before writing, so a large upload can exhaust heap/memory and crash or destabilize the application (denial of service). No `MAX_FILE_SIZE`/`MAX_REQUEST_SIZE` constraint is visible on the endpoint.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path-traversal sanitization in profile-upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
      return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only "fix" applied to the attacker-controlled `fullName` parameter is a naive literal `replace("../", "")`. This does not make the path safe: (a) the classic double-encoding-style bypass `....//` is reduced by the single-pass removal to `../` (the scanner removes the `../` substring spanning indices 2–4, leaving `..` + `/`), restoring a traversal sequence; (b) Windows-style separators (`..\`) and mixed separators (`..\\`, `.. /`-style variants) are not handled; (c) no canonicalization/normalization (e.g., `Path.normalize()` + boundary check, or rejecting absolute paths) is performed, so absolute paths or drive/root-prefixed values can bypass the check. As a result, an attacker can still supply a crafted name that resolves outside the intended profile directory when the base class (`ProfileUploadBase`) joins `fullName` to the server directory, enabling arbitrary file write/read outside the profile area (e.g., overwriting files in the WebGoat home directory or attacker-chosen directories) and, via the accompanying `profile-picture-fix` GET endpoint, reading back attacker-influenced content. The proper fix is to reject/normalize the input (strip or validate against a strict allowlist such as `^[A-Za-z0-9._-]+$`, or canonicalize and verify the resolved path remains within the intended directory) rather than pattern-deletion.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — unsanitized archive entry paths allow arbitrary file write

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
var tmpZipDirectory = Files.createTempDirectory(username);
...
ZipFile zip = new ZipFile(uploadedZipFile.toFile());
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: `e.getName()` is the attacker-controlled entry name from the uploaded ZIP and is used directly as the target path with no validation (no `..` rejection, no canonicalization/prefix check). An attacker who uploads a crafted `.zip` containing entries like `../../.../<filename>` can cause files to be written outside the temporary extraction directory, overwriting existing files on the server (`StandardCopyOption.REPLACE_EXISTING` also clobbers in place). This is an arbitrary file write / path traversal primitive, enabling overwrite of application-owned files (e.g., profile/config files) with content supplied by the attacker. The `tmpZipDirectory` is only a prefix, not a sandbox — the entry name is never resolved and checked against it.

### [MEDIUM] Uploaded filename used unsanitized in target path (path traversal)

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` comes directly from the multipart request and is used verbatim to resolve the destination of the uploaded archive. Entries such as `../../<attacker-chosen-relative-path>.zip` (the extension check lowercases the name and only requires a `.zip` suffix, so traversal prefixes are not rejected) are resolved against the temp directory, escaping it; an absolute original filename would even replace the whole path. The copy step therefore writes the uploaded payload to an attacker-chosen location rather than a safe temp file, and any subsequent zip processing then operates on attacker-controlled data at an unintended path. The filename should be reduced to its base name and the resolved path verified to remain under the intended directory before any copy/extraction.

Note: no temp directory cleanup is performed (the `tmpZipDirectory` created at line 67 and its contents are never deleted), but that is a resource-hygiene/stale-file concern rather than a distinct exploitable weakness in this listing.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

Note first: this file belongs to OWASP WebGoat, a deliberately vulnerable training application. The findings below are the intentionally planted flaws the lesson is designed around; they should not be treated as a production code issue, and should not be "fixed" in the lesson. I report them factually per the review rubric.

### [HIGH] Authentication bypass via unauthenticated, tamperable cookie (cookie spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity), related CWE-863 (Incorrect Authorization)
- **Evidence**:
```
  private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
      return failed(this).output(e.getMessage()).build();
    }
    if (users.containsKey(cookieUsername)) {
      if (cookieUsername.equals(ATTACK_USERNAME)) {
        return success(this).build();
      }
      ...
```
And at login: `if (StringUtils.isEmpty(cookieValue)) { return credentialsLoginFlow(...) } else { return cookieLoginFlow(cookieValue); }`
- **Explanation**: The cookie value is only decoded (not verified) — there is no HMAC/signature, no server-side session binding, no issued/secret material. Any client can construct `EncDec.encode("tom")` (e.g., base64) and send it as the `spoof_auth` cookie, and the server will trust it as the attack user, returning success. This is exactly the spoofing the lesson demonstrates: an attacker can become the privileged attack account (`tom`) without knowing any credential. In a real deployment this is a complete authentication bypass / privilege escalation. The defense (hmac-signed tokens, server-side sessions, or a verified token store) is intentionally absent here.

### [LOW] Session cookie emitted without `HttpOnly` (and no `SameSite`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73-77`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag)
- **Evidence**:
```
        String newCookieValue = EncDec.encode(lowerCasedUsername);
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The cookie is set with `secure` and a path but never `setHttpOnly(true)` or `setAttribute(...)` for `SameSite`. As a result the value is readable from client-side JavaScript if any script runs in the page (`document.cookie`), which — combined with any reflected/stored XSS into the app — would hand the spoofable auth token to an attacker. Again, this is part of the deliberately weakened training scenario, not a production requirement.

### [LOW] Hardcoded credential fixtures for the lesson
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:35-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  private static final String ATTACK_USERNAME = "tom";

  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Credentials are embedded in source, including the attack account password. This is intentional for the training environment (and the lesson even treats logging in as `tom` as a cheat), so it is not a defect to remediate in WebGoat — but code of this shape must never appear in a production service, where it would give anyone read access to the secret and a direct login path.

_Note: No other externally exploitable flaws (e.g., SQL injection, SSRF) are evident in this file; the two non-intentional-looking echoes (`cookieValue`/`cookieUsername` in `output(...)` and `e.getMessage()`) rely on the renderer being HTML-tolerant, which is not verifiable from this file alone, so I do not claim an XSS here._

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible, unauthenticated encoding used as a security control — cookie value is fully forgeable
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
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
- **Explanation**: This is pure obfuscation, not integrity protection. There is no signature, key, MAC, or any server-side check tying the decoded value to a genuinely issued cookie. `decode()` uses `substring(0, decoded.length() - SALT.length())` to strip exactly the last 10 characters, and the `SALT` content itself is never verified — it is only used as a *length* of bytes to discard. An attacker who wants the server to see e.g. `admin` does not need to know the random `SALT`: they pick any 10-character filler, compute `hex(reverse(value + filler))`, Base64-encode it, and submit it as the cookie. On the server, `revert()` restores `value + filler`, and the `substring` strips the filler, yielding exactly the attacker-chosen value (e.g., `admin`). Any decoded value the attacker controls is indistinguishable from a legitimately encoded one, enabling forged authentication/authorization cookies (e.g., role or identity escalation) if this is used to trust a client-supplied value. The comment (`PoC: weak encoding method`) confirms this is a deliberate weak design rather than a correct primitive.

### [LOW] Unhandled exceptions from attacker-controlled input (DoS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-248 (Unchecked Exception)
- **Evidence**:
```java
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` operates directly on attacker-controlled input with no length validation or error handling. A cookie that decodes through Base64 and hex to a string shorter than `SALT.length()` (10) makes the second argument to `substring()` negative, throwing `StringIndexOutOfBoundsException`. Base64/hex decoding additionally throws `IllegalArgumentException` for malformed input (acknowledged by the `throws` clause). If the caller does not catch these, a single crafted cookie causes an unhandled exception/HTTP 500 per request — a lightweight denial-of-service / availability weakness and incomplete input validation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

Note: this file is part of OWASP WebGoat, an intentionally vulnerable training application; the injection below is by design in that context. Per the review criteria, it is still a real, exploitable vulnerability in the code as written.

### [CRITICAL] SQL injection via unsanitized string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: `userId` from the `@RequestParam` is concatenated directly into the SQL statement and executed via `Statement.executeQuery(query)` (line 72). Any attacker-controlled input is interpreted as SQL — e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` — which produces a full dump of user data (the success check on line 104 explicitly looks for `dave`/`passW0rD`). The only input handling is a regex that merely classifies whether a UNION was used (`unionQueryChecker`, line 65); it does not sanitize or reject anything, so the injection executes unchecked. `statement.executeQuery()` on a `Connection` from the app's JDBC data source means arbitrary SELECT/UNION queries against the production schema are possible, exposing credentials and user data. Fix: bind the value via `PreparedStatement` parameters and use static query structure instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

Note: `SqlInjectionLesson10` is part of OWASP WebGoat, a deliberately vulnerable training application whose lessons exist to teach attacks. The issue below is intentional by design (it is the lesson being taught), not an accidental oversight — it should not be shipped outside an isolated training environment. It is reported here because it is a genuine, exploitable flaw in the code as written.

### [HIGH] SQL injection via unsanitized string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter (from `@PostMapping("/SqlInjection/attack10")`, line 43) is concatenated directly into the SQL statement executed with `Statement.executeQuery` (line 56), bypassing parameterization. An attacker controlling `action_string` can break out of the LIKE string literal (e.g., an `'` followed by arbitrary SQL) and run crafted queries against the `access_log` table (and potentially the database generally, depending on privileges and driver). Because the query results are returned to the caller (line 60) and SQL errors are rendered back to the client (lines 79–82), an attacker can extract table contents and learn schema/error details. Impact: unauthorized data disclosure and, in a non-training deployment, arbitrary query execution. In WebGoat this is the intended lesson behavior; elsewhere it must be fixed with a parameterized `PreparedStatement` (`... WHERE action LIKE ?`).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL injection via string concatenation of user-supplied `userid`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `accountName` (bound from the `userid` request parameter) is concatenated directly into the SQL statement with no quoting, escaping, or parameter binding. A crafted `userid` (e.g., a boolean/union/comment-based payload) alters the statement's structure, letting an attacker read rows beyond their account, dump the table, and bypass the intended "more than one user = success" control. Because the value is concatenated outside the placeholder, `login_count` handling does not protect it.

### [MEDIUM] Reflected unsanitized user input rendered in output (XSS)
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
- **Explanation**: `login_count` and the concatenated `queryString` (which embeds raw `accountName`) are echoed verbatim into `.output(...)` (and `sqle.getMessage()` is similarly echoed at line 104), without encoding or sanitization. The outputs are rendered back to the browser (the same pipeline emits HTML tables via `writeTable`), so an attacker-controlled payload in either parameter is reflected as HTML/markup, allowing HTML/script injection in the assignment page.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL injection via string concatenation in query construction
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
```
```
          ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via a plain `Statement` (no prepared statements, no parameter binding, no escaping). An attacker can submit a crafted `name`/`auth_tan` (e.g. breaking out of the string literal and injecting `OR '1'='1'` or a subquery/UNION) to read arbitrary employee rows from the `employees` table — the lesson itself counts success as "more than one record" returned, which is a full table-confidentiality bypass. No authentication or validation gates this endpoint.

### [MEDIUM] Reflected/stored HTML injection (XSS) via unescaped output and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
        for (int i = 1; i < (numColumns + 1); i++) {
          table.append("<th>" + resultsMetaData.getColumnName(i) + "</th>");
        }
...
        while (results.next()) {
          table.append("<tr>");
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
```
```
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
```
- **Explanation**: Column names and cell values from the `ResultSet` are concatenated directly into HTML markup, and raw `SQLException`/`Exception` messages (which can echo the attacker-supplied input/query text in some drivers) are inserted into the feedback HTML without any contextual escaping. Because `generateTable` is applied to attacker-controlled query results (e.g. after a successful injection), HTML/JS content in returned values or error strings is reflected into the rendered feedback view, enabling XSS and markup tampering.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation in `/SqlInjection/attack9`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:51`
- **CWE**: CWE-89
- **Evidence**:
```
  String queryInjection =
      "SELECT * FROM employees WHERE last_name = '"
          + name
          + "' AND auth_tan = '"
          + auth_tan
          + "'";
  ...
  statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL string and executed (`statement.execute` at line 65) with no sanitization or parameter binding. An attacker controlling `name`/`auth_tan` can break out of the string literals and alter the query — e.g., payloads containing `'` (and follow-up clauses such as `OR`/`;`-style statements or subqueries) to extract or modify the `employees` table contents. In a real deployment this would be a critical injection; notably, this file is part of OWASP WebGoat, an intentionally vulnerable training application, where the injection is the designed teaching content (the lesson walks the learner through subverting the `auth_tan` check to raise the target employee's salary and commit the change). The injected statement is run inside a transaction that is committed on success, so an attacker's injected changes would persist.

Context note (not a separate finding): the class deliberately omits parameterized queries/prepared statements and relies on string concatenation throughout — that is the sole purpose of the lesson rather than an accident. If this file were used outside WebGoat, it must be rewritten using parameterized queries, `PreparedStatement`, and least-privilege handling of the `Connection` (and the `e.getMessage()` echoed into the response at line 87 should not be rendered as raw HTML with unvalidated server-error text).

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Unsafe deserialization of untrusted XML via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
        contact = (Contact) xstream.fromXML(payload);
```
(and the class/loader setup at lines 26–29)
```
      XStream xstream = new XStream();
      xstream.setClassLoader(Contact.class.getClassLoader());
      xstream.alias("contact", ContactImpl.class);
      xstream.ignoreUnknownElements();
```
- **Explanation**: The `payload` request parameter is attacker-controlled and is passed directly to `XStream.fromXML()` with no class-whitelist/allowlist validation (only an alias and `ignoreUnknownElements`). XStream can instantiate arbitrary classes reachable from the application classpath through its XML mapping, enabling a gadget-chain deserialization attack (in affected XStream versions this maps to CVE-2013-7285-style gadget RCE, as the embedded `getFirstName()` recursion hints at). Impact: arbitrary code execution / object instantiation in the server's context if this endpoint is deployed outside its intended training environment. Note: this file is part of WebGoat, an intentionally vulnerable educational application, so the flaw is deliberate and expected by design — it should not be treated as production-safe code. The string sanitization on lines 33–41 (stripping `+`, CR/LF, and whitespace around tags) is also not a security control; it is trivially bypassed and `ignoreUnknownElements()` does not constrain which classes are instantiated. In any real deployment, the fix is to drop unvalidated XStream deserialization of request data and use a restricted parser/whitelisted DTO binding.

No other defects of note: the `contact` cast at line 42 is guarded (null check at line 48), and `failed()`/`success()` flow does not otherwise expose flaws beyond the deserialization issue above.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` concatenated into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is taken from the request (`@RequestParam String field1`) and concatenated into an HTML string that is returned as the lesson output (`.output(cart.toString())` at lines 79/84). No HTML encoding or sanitization is applied, so an attacker-supplied payload such as `<script>alert(document.cookie)</script>` is reflected and executed in the browser of anyone who loads the returned page (or the lesson's result view) — arbitrary script execution in the application's origin, enabling session-token/cookie theft and content injection. Note the interplay with the anti-pattern check: only `field2` is screened with `XSS_PATTERN.test(field2)` (line 52); `field1` is deliberately left unfiltered, so the lesson's entire intent rests on this unescaped reflection. This file is the WebGoat "CrossSiteScripting" teaching lesson, so the XSS is intentional training content rather than an accidental defect — but as a code review of the file as written, it is a real, exploitable reflected-XSS sink. It must never be carried into a production endpoint.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path traversal via unsanitized username in file path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The username is concatenated directly into a path with no validation or normalization. Beyond that, the child string begins with `/`, so on Unix the parent (`webgoat.user.directory`) is ignored entirely and the path is treated as absolute (`"/XXE/" + username`). A username containing `../` (or `/`) escapes the intended `webgoat.user.directory/XXE/<user>` location — e.g. `../../tmp/x` collapses to a location relative to the filesystem root. Combined with `mkdirs()` and the subsequent `Files.writeString(... "secret.txt")`, this allows creation of arbitrary directories and writes of `secret.txt` to attacker-chosen locations (fixed content, but still an unauthorized write/directory-creation outside the designated user directory). If the app runs with broad permissions or if the lesson resource is used to write files, the effecting of arbitrary-path file writes is the core issue. Fix by rejecting usernames containing path separators/`..`, and use `Paths.get(webGoatHomeDirectory).resolve("XXE").resolve(sanitizedUsername)` (with the resolved path verified to remain under the base directory).

### [MEDIUM] Lesson-completion bypass: empty secret string contains check
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71-76`
- **CWE**: CWE-285
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");
...
// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: `userToFileContents` is populated only by `initialize()`. If the endpoint is invoked without the lesson having been initialized for that user (e.g., a direct POST to `/xxe/blind` from an authenticated session without the prior lesson flow), `getOrDefault` returns `""`, and `String.contains("")` is always true — so any request body is treated as a correct solution and returns `success`, granting lesson completion with zero attack work and without parsing any XML. The `""` default must instead be treated as "no secret known" and rejected.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XXE via conditional/disabled external-entity restrictions in `parseXml`
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:70`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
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
- **Explanation**: Untrusted XML from the caller is parsed with a default StAX/JAXB pipeline. The only hardening (`ACCESS_EXTERNAL_DTD` / `ACCESS_EXTERNAL_SCHEMA`) is skipped whenever `securityEnabled` is `false` — and the code even carries a `// TODO fix me disabled for now.` note, so the unrestricted path is the live path. In that mode, a document containing an external DTD/entity (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or an external schema) can be used for out-of-band file disclosure/entity expansion when the parsed content is later consumed or rendered. Additionally, the two properties are only applied conditionally, so there is no unconditional-safe construction (default-secure parser) and no restriction of internal entities. Callers that do not pass `securityEnabled=true` (or the default path) are exposed to XXE. The fix is to construct the parser with external DTD/schema access disabled unconditionally (or set the properties on the factory outside the `if`), never to gate the mitigation behind a boolean.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) via untrusted request body parsed without external-entity restrictions
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
  if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
      Comment comment = comments.parseXml(commentStr, false);
      comments.addComment(comment, user, false);
```
- **Explanation**: The parser choice is driven solely by the client-supplied `Content-Type` header, and the untrusted request body (`commentStr`) is passed straight to `comments.parseXml(commentStr, false)` with no explicit DTD/external-entity restriction enforced anywhere in this endpoint. An attacker who sets `Content-Type: application/xml` (or any value containing it) can supply a malicious XML payload (DOCTYPE with external entity declarations, e.g. referencing a `file://` URI or an attacker-controlled remote resource) and cause the server-side parser to expand and resolve external entities, reading arbitrary files or probing internal resources. The hard-coded checks in `checkSolution` (`usr`, `etc`, `var` on Unix; `Windows`, `Program Files`, `pagefile.sys` on Windows) confirm the lesson's exploit path is precisely this external-entity read of directories outside the app's control. No safe-parsing configuration (disabled external entities / disallowed DTDs) exists on this code path, so the XXE is directly reachable by any client that can reach `/xxe/content-type`.

### [LOW] Internal stack trace returned to the client in the response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      String error = ExceptionUtils.getStackTrace(e);
      attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
    }
```
- **Explanation**: Any XML-parse failure results in the raw exception stack trace — class names, package paths, file-system locations, and line numbers of server-side code — being embedded in the HTTP response output returned to the caller. An attacker can provoke this with malformed XML and use the disclosure (full internal path structure, dependency/class fingerprints) to aid further attacks against the application. The output should be sanitized to a generic error message instead of the raw `ExceptionUtils.getStackTrace(e)` output.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] Xml External Entity (XXE) injection via untrusted XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: `commentStr` is attacker-controlled (`@RequestBody String`) and is passed directly into `comments.parseXml(...)` with no entity/DTD restriction (the `false` parameter disables the safe/validated parsing path). An attacker can submit an XML payload containing external entities (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or a remote entity) which the parser resolves, leading to arbitrary local file read and/or SSRF to attacker-controlled hosts. This is the lesson's purpose, but as shipped it is a genuine XXE sink. Mitigate by disabling DTD/external-entity processing (`DocumentBuilderFactory.setFeature("disallow-doctype-decl", true)`, `setExpandEntityReferences(false)`) or using a safe XML parser.

### [LOW] Internal stack trace / exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
```
- **Explanation**: The full Java stack trace (package names, class names, filesystem paths, line numbers) is placed into the `failed(...).output(error)` response returned to the caller. This leaks internal implementation details useful to an attacker for further exploitation (e.g., which classes/libraries are present). Production behavior should return a generic error message and log the stack trace server-side instead.

Note: the remainder of the file (`/xxe/sampledtd` returning a sample DTD, and the `checkSolution` directory-name heuristic) is intentional lesson mechanics for the deliberately-vulnerable WebGoat training app, not an independent defect — flagged here only so the review is transparent.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via unsanitized `multipartFile.getOriginalFilename()`

- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
// ...
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: `multipartFile.getOriginalFilename()` is taken verbatim from the client's multipart `Content-Disposition` header and is never validated or normalized. Because the value is passed straight into `Path.resolve()`, a filename containing `../` (e.g. `../../etc/cron.d/evil.sh`) causes the copy to resolve outside `fileLocation/username`, and a filename that is itself absolute (e.g. `/tmp/evil.txt`) causes `resolve()` to discard the intended directory entirely. Worse, `Files.deleteIfExists(destinationFile)` deletes the target first, so an attacker who is authenticated (the upload endpoint requires authentication via `Authentication`) can point the request at an existing file, have it deleted, and then overwritten with attacker-controlled content — arbitrary file delete/overwrite (e.g. overwriting application configuration, `web.xml`, scripts, or credentials readable/writable by the server user) with the impact of completing the write. The fix is to sanitize the filename (e.g. `Paths.get(filename).getFileName().toString()`, whitelist characters, or map to a server-generated name) and verify the resolved path stays within the upload directory.

### [LOW] Server-side filesystem path disclosure via `/file-server-location`

- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
@RequestMapping(
    path = "/file-server-location",
    consumes = ALL_VALUE,
    produces = MediaType.TEXT_PLAIN_VALUE)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the absolute server-side upload directory (`webwolf.fileserver.location`) to any caller with no access control or rate-limiting logic in the controller. This confirms to an attacker where files live, which is useful reconnaissance when combined with the traversal in the upload handler above (and generally leaks internal deployment layout). Any security filter must be provided by external Spring Security configuration, which is not present in this file.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Arbitrary file read via unscoped `/files/**` resource handler serving a filesystem directory

- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
  registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: `addResourceHandler("/files/**")` registers a catch-all static-file handler for every sub-path below `/files/`, and `fileLocation` (injected via `@Value("${webwolf.fileserver.location}")`) is concatenated directly into a `file:///` resource URI with no normalization, allowlist, or authorization logic in this file. Every request under `/files/**` therefore serves whatever the configured directory contains over HTTP. Because `**` is unbounded and the resource location is an arbitrary filesystem path, an attacker can enumerate and download any file under that directory — including configuration files, credentials, uploaded user data, or any other sensitive content placed there by the deployment — with no per-resource checks. The only potential gate is `UserInterceptor`, which is not visible in this file and is applied globally without confirming it blocks `/files/**`; static resource handlers otherwise serve read-only files without any access control of their own. If `fileLocation` is configured broadly (e.g., a project root, home directory, or `/`), the exposure is correspondingly wide. The handler should serve only an allowlisted sub-path/directory and should not be exposed based solely on a broad `**` pattern and a raw filesystem URI.

_No further concrete vulnerabilities found elsewhere in the file (the `/css/**`, `/js/**`, `/images/**` classpath handlers, view controllers, and `createDirectory()` mkdirs are not independently exploitable in the shown code)._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

Note: this is OWASP WebGoat, an intentionally vulnerable training application — these findings mirror its designed flaws, but they are real, exploitable weaknesses in the code as written.

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Any bean-injected password encoding uses a no-op encoder, meaning credentials are compared in cleartext and any stored passwords are effectively plaintext (or trivially comparable). An attacker who reads the user database/data source (e.g., via the app's seeded training data store) obtains usable credentials directly, and the encoding provides zero protection against offline brute-force or tampering.

### [HIGH] Unauthenticated POST access to file/request creation endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The application creator permits anonymous POST requests to `/files` and `/requests` before any login is required. An unauthenticated attacker can create/upload files and submit requests, bypassing the `anyRequest().authenticated()` rule below it (line 45). The intended authenticated-only behavior for state-changing actions is fully bypassed.

### [MEDIUM] Unauthenticated read access to file resources
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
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
- **Explanation**: All GET requests to `/files/**` (and related paths) are permitted without authentication, so any unauthenticated user can fetch the file-backed resources the application serves. If those resources include sensitive or private data, the authorization gap discloses them; `anyRequest().authenticated()` never applies to these paths.

### [MEDIUM] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is turned off for the entire application. Every state-changing endpoint (including the POST-permitAll paths above, and authenticated ones) becomes vulnerable to cross-site request forgery: an attacker-hosted page can submit forged requests using a logged-in victim's ambient session cookies, causing undesired actions such as file creation/upload or request submission without the victim's knowledge.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Spring Boot Actuator `env` and `configprops` endpoints exposed over HTTP
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Including `env` in the exposed web endpoints publishes Spring's full environment through a plainly reachable HTTP endpoint. The `env` endpoint returns active profiles, system properties, and **all configured properties including secrets** — e.g. `server.ssl.key-store-password` (`${WEBGOAT_KEYSTORE_PASSWORD:password}`, line 14), `spring.security.oauth2.client.registration.github.client-secret` (line 85), datasource/HSQL config, and other injected values. `configprops` likewise exposes bean/configuration details. Any client that can reach the web port (which in the Docker deployment binds 0.0.0.0) can enumerate this data, leaking the keystore password, OAuth client secret, and internal configuration. Actuator endpoints should be limited (`health` only) or secured, and secret properties stripped from exposure.

### [MEDIUM] Stack traces included for all errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Information Exposure through an Error Message)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: `always` causes every error response (including 5xx) to embed full Java stack traces, class names, package paths, and internal implementation details. On a deployment reachable beyond loopback, this aids reconnaissance and can expose internal component versions and file/classpath layout, making follow-on exploitation substantially easier. Should default to `never` or be gated behind a dev profile.

### [MEDIUM] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default value `password` is a guessable, verbatim credential baked into the source. If `WEBGOAT_KEYSTORE_PASSWORD` is unset — the normal case for anyone running a default build — the keystore (`classpath:goatkeystore.pkcs12`, line 13) can be opened by any third party knowing the project, defeating the TLS layer's confidentiality. The fallback should be absent or blank, forcing an explicit operator-supplied secret.

### [MEDIUM] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: With the default `false`, the application serves all traffic in cleartext over `http://`, including any authenticated/OAuth flows, the OAuth callback, cookies, and lessons that carry user data. An attacker on the local/network path can read or modify the traffic. TLS should be enabled by default (or the default should at least not silently no-op when a keystore is configured) and pinned, not opt-in-off.

### [LOW] Health endpoint details always shown
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
```
- **Explanation**: With `show-details=always`, the health endpoint returns detailed subsystem status (e.g. database connectivity, HSQL instance, memory internals) to any caller. Alongside the exposed `env`/`configprops` endpoints this compounds the information-exposure risk and can reveal internal infrastructure layout and availability state. Details should be restricted to authenticated users or suppressed.

Note: The intentionally vulnerable lesson/controller code in WebGoat (the training material itself) is out of scope for this config-file review and is not reported.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
    login('Jerry');
...
          data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The account username (`'Jerry'`, line 2) and password (`"bm5nhSkxCXZkKRy4"`, line 10) are embedded in a JavaScript file that is served to every client. Anyone who opens the page source, loads the JS, or intercepts the response can read the credential and authenticate directly as this user via `POST 'JWT/refresh/login'`, obtaining valid access and refresh tokens without the legitimate user's involvement. The credential must never be shipped to the client; authentication must be performed via a user-supplied login form with credentials sent only over a protected channel.

### [MEDIUM] JWT tokens (including long-lived refresh token) stored in `localStorage`
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
...
    headers_to_set['Authorization'] = 'Bearer ' + localStorage.getItem('access_token');
```
- **Explanation**: Both the access token and the refresh token are persisted in `localStorage`, which is readable and writable by any JavaScript running on the page. A cross-site scripting (XSS) payload, a malicious dependency, or any injected script can exfiltrate both tokens in a single read. Because the refresh token (when valid) can be exchanged for fresh access tokens, a one-time XSS yields persistent access that survives token expiry/rotation, and the token also survives across sites sharing the origin and beyond normal logout boundaries. Tokens should be kept in memory in the SPA and, where persistence is required, in an `HttpOnly; Secure; SameSite=Strict` cookie (with the refresh token additionally held server-side or strongly protected), not in `localStorage`.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via unsanitized `.html()` rendering of server-returned feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```js
removeSlashesFromJSON: function (str) {
    // slashes are leftover escapes from JSON serialization by server
    // for every two char sequence starting with backslash,
    // replace them in the text with second char only
    return str.replace(/\\(.)/g, "$1");
},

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
- **Explanation**: `feedback` and `output` come from the AJAX response (`data.feedback` / `data.output` at lines 113–114) and are injected directly into the DOM as HTML. `removeSlashesFromJSON()` additionally undoes JSON escaping — `\\(.)` → `$1` turns `\"` into `"` and any other backslash-prefixed sequences into their bare characters — so an escaped payload string becomes live markup. Any attacker-influenced reflection of user input returned by the server (e.g. attack output echoing a submitted payload) is parsed as HTML/SVG/JS. `<img src=x onerror=...>` or similar payloads execute in the origin context of the page. `polyglot.t(s)` does not sanitize its return value. The call sites at lines 173 and 180 are both exploitable.

### [HIGH] Unsanitized lesson content injection into the DOM
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```js
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson content is loaded from the server into the Backbone model and written to the page with `.html()` with no sanitization or escaping. If the content contains attacker-influenced markup or a reflected payload (e.g. a lesson rendering the attackers' own input), the injected markup executes in the origin context. There is no Content Security Policy or escaping layer applied to this sink.

### [LOW] Test helper injects caller-supplied argument as raw HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```js
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: `param` is concatenated into an HTML string and injected via `.html()`. Any HTML/JS in `param` executes. It is labelled "for testing" with no external callers visible, so it is not necessarily reachable in production, but the sink is trivially exploitable with any untrusted source of `param`.
