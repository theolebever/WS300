
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell script injection via untrusted `github.ref_name` interpolation
- **File**: `.github/workflows/release.yml:24-27`
- **CWE**: CWE-78
- **Evidence**:
```
run: |
  echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
  WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
  echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` for a tag push is attacker-controllable by anyone able to push a tag to the repository (a common privilege level in open-source orgs, and a classic GITHUB_TOKEN-worth-escalation vector). The value is interpolated directly into a `run:` shell script, so a tag named e.g. ``v1;echo${IFS}$((1+1))`` (or using backticks/`$(...)`) executes arbitrary shell commands in the workflow runner before any environment gate. The job runs with `contents: write` and has access to `secrets.DOCKERHUB_TOKEN`, allowing exfiltration of Docker Hub credentials and tampering with the release (e.g., swapping the published JAR or injecting a malicious Docker image). The injected value also flows into `${{ env.WEBGOAT_MAVEN_VERSION }}` on line 30 (another `run:` context injection) and into `${{ github.ref_name }}` on lines 117 and 124 (third-party action inputs, same injection class). Fix: pass the ref via `env:` mapping (`env: REF_NAME: ${{ github.ref_name }}`) and quote `"$REF_NAME"` in the script instead of direct `${{ }}` interpolation.

### [LOW] Third-party and first-party actions pinned to mutable tags
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-1357
- **Evidence**:
```
- uses: softprops/action-gh-release@v3
```
- **Explanation**: Third-party actions (`softprops/action-gh-release@v3`, `devops-infra/action-commit-push@v1.5.0` on line 113, `devops-infra/action-pull-request@v1.4.0` on line 121) are pinned to mutable version tags rather than full commit SHAs. If the upstream account/repo is compromised or a tag is force-moved, arbitrary code runs in a workflow holding `contents: write`, `pull-requests: write`, and the `GITHUB_TOKEN`/Docker Hub secrets — a direct supply-chain compromise path to the release artifacts. Fix: pin to immutable commit SHAs.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable XStream version pinned intentionally
- **File**: `pom.xml:112`
- **CWE**: CWE-1104
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
<!-- do not update necessary for lesson -->
```
- **Explanation**: XStream 1.4.5 predates dozens of critical deserialization fixes (e.g. CVE-2021-21344, CVE-2021-29505, CVE-2022-41966, CVE-2024-47072), enabling RCE via insecure deserialization whenever XStream processes untrusted input. Marked "do not update necessary for lesson" — acceptable only in a deliberately insecure training app, but it is a real exploitable weakness in the shipped artifact.

### [HIGH] Outdated JWT library vulnerable to algorithm confusion
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: jjwt 0.9.1 is unmaintained and, when fed tokens with weak/default keys, is subject to HMAC key-strength and algorithm-confusion weaknesses exploited in JWT lessons and real deployments. It is a runtime dependency (not test-scoped), so the weak library ships in the artifact.

### [LOW] Known-vulnerable commons-collections 3.2.1 (gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
<!-- do not update necessary for lesson -->
```
- **Explanation**: commons-collections 3.2.1 contains the notoriousInvokerTransformer deserialization gadget chain (CVE-2015-6420 class of issues). Having it on the runtime classpath makes any Java deserialization sink exploitable to RCE. Marked "necessary for lesson" (vulnerable-components lesson), but still a real weakness in the produced binary.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Unsafe deserialization leading to arbitrary command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
- **CWE**: CWE-502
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
- **Explanation**: Executing commands in `readObject` makes any deserialization endpoint accepting this class a gadget. An attacker who controls a serialized stream (e.g., a session, cookie, or message accepted by the application) can craft a `VulnerableTaskHolder` with a fresh `requestedExecutionTime` and a `taskAction` starting with `sleep` or `ping` (e.g., `ping 127.0.0.1; cat /etc/passwd` — under 22 chars, or use `ping&<cmd>` since `Runtime.exec` on Windows / tokenization behavior allows injection of shell metacharacters depending on platform) to execute operating-system commands. Even with the length/startswith guard, command chaining via `;`, `&`, or `|` within 22 characters is trivially achievable on most platforms, yielding remote code execution during deserialization.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [CRITICAL] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: All user passwords are stored and compared in plaintext; a database leak exposes every credential, and the same passwords likely reuse elsewhere.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: State-changing authenticated requests (e.g. profile/lesson actions) can be forged cross-site using the victim's session cookie, since no CSRF token is required anywhere.

### [HIGH] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's headers removes X-Frame-Options (clickjacking), X-Content-Type-Options, and CSP protections, amplifying any XSS/iframe-based attack.

### [MEDIUM] Unauthenticated actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-200 / CWE-306
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: Anyone can access all actuator endpoints (env, heapdump, mappings, etc.) without authentication, leaking configuration, environment variables and potentially secrets, or triggering shutdown if enabled.

### [MEDIUM] Unauthenticated POST to /mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
    .permitAll()
```
- **Explanation**: The mail-receiving endpoint is publicly writable with no authentication; combined with disabled CSRF/headers this allows anyone to inject arbitrary mail content into any user's mailbox (potential stored XSS phishing vector, depending on the endpoint implementation).

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated POST /mail lets anyone forge emails to arbitrary users
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-306
- **Evidence**:
```
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The endpoint never derives the sender from `Authentication`; the fully attacker-controlled `Email` body (recipient, sender, contents) is persisted directly. If the route is reachable without authentication (as the `anonymous` fallback elsewhere in this controller implies), an unauthenticated attacker can inject emails into any user's mailbox (e.g. spoof "WebGoat" lesson mails for phishing/social-engineering within the training platform). Even for authenticated users, there is no sender/recipient ownership check, so any user can impersonate any sender.

### [HIGH] Unauthenticated DELETE /mail wipes all users' mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862
- **Evidence**:
```
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: `deleteAll()` removes every email of every user and takes no authentication/authorization parameter at all. Any unauthenticated request (CSRF if cookie-based sessions are used, or a direct request when anonymous access is permitted) destroys the mailbox data of the entire user base — broken access control on a destructive operation.

### [LOW] Unauthenticated mailbox access falls back to shared "anonymous" mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36,54`
- **CWE**: CWE-306
- **Evidence**:
```
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: When no authentication is present, mail addressed to `anonymous` is readable without any credentials, and combined with the open POST endpoint above, unauthenticated attackers can also populate/read this shared mailbox. Mailbox access should require an authenticated principal rather than defaulting to a well-known shared identity.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. If an attacker can register (or trigger creation of) a username containing a double quote or other SQL syntax, they can break out of the quoted identifier and inject arbitrary SQL executed with `dba` privileges (e.g. username `a" authorization dba; DROP TABLE ...; CREATE SCHEMA "x`). Since `loadUserByUsername`/`addUser` take arbitrary user-supplied strings, this is exploitable by any unauthenticated user able to reach the registration flow.

### [MEDIUM] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The Javadoc explicitly states the password is stored as-is because the application uses `NoOpPasswordEncoder`. Passwords are persisted in cleartext in the database, so a database compromise (e.g. via the SQL injection above) directly exposes all user credentials, and the same password is likely reused elsewhere.

### [MEDIUM] Account takeover via user overwrite in addUser
- **File**: `src/main/java/org/owasp/container/users/UserService.java:44-54` — `src/main/java/org/owasp/webgoat/container/users/UserService.java:44-54`
- **CWE**: CWE-284
- **Evidence**:
```java
var userAlreadyExists = userRepository.existsByUsername(username);
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: `addUser` does not reject registration with an already-taken username; it simply saves a new `WebGoatUser` with the supplied (plaintext) password for the existing username. Any caller able to invoke registration with a victim's username resets the victim's password and takes over the account, without needing the password-reset flow's verification.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via attacker-controlled parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-284 (Improper Access Control / authorization logic relying on attacker-controlled keys)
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
- **Explanation**: The verification only rejects an answer if the expected parameter (`secQuestion0`/`secQuestion1`) is present **and** its value is wrong. An attacker simply submits the required *count* of parameters (two, to pass the size check at line 59) using different keys, e.g. `secQuestion2=foo&secQuestion3=bar`. Both `containsKey` checks then evaluate to false, both answer checks are skipped, and `verifyAccount` returns `true` — the account is verified without knowing the security answers, allowing full account takeover in the password-recovery flow. The fix is to require the expected keys to be present (`!containsKey(...) → return false`) and to validate answers against per-user questions rather than a single hardcoded user.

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
- **Explanation**: Despite using `PreparedStatement`, the query is built by string concatenation, so parameters are not bound and injection remains possible. The `username_login` check must equal `Larry`, but `password_login` is fully attacker-controlled. An attacker submits `username_login=Larry` and `password_login=' OR '1'='1` (or `' OR userid='Larry' --`), making the WHERE clause always true. The query returns a row, so `resultSet.next()` succeeds and the challenge flag (`flags.getFlag(5)`) is returned to the attacker, bypassing authentication entirely. Fix by using `?` placeholders and `setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponents selectable during key generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```java
  private static final BigInteger[] FERMAT_PRIMES = {
    BigInteger.valueOf(3),
    BigInteger.valueOf(5),
    BigInteger.valueOf(17),
    BigInteger.valueOf(257),
    BigInteger.valueOf(65537)
  };

  RSAKeyGenParameterSpec kpgSpec =
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generator randomly picks a public exponent from a set that includes e=3, 5, 17, and 257 instead of always using the recommended e=65537. Small exponents like e=3 are cryptographically discouraged (e.g., increased susceptibility to padding-related attacks such as Bleichenbacher's e=3 signature forgery against implementations that don't verify padding properly). Keys generated here may use a weak exponent, degrading the security guarantee expected of RSA-2048. The random selection should be removed and 65537 used unconditionally.

### [LOW] Sensitive cryptographic material written to logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
      log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The generated RSA signature over the (user-controlled) message is logged at INFO level. If logging is aggregated and readable by operators or attackers with log access, signed tokens/messages can be harvested and replayed or analyzed. Signatures over authentication-related messages should not be persisted in general application logs.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

No vulnerabilities found.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe deserialization of attacker-controlled base64 input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is fully attacker-controlled, Base64-decoded, and passed directly to a native `ObjectInputStream.readObject()` with no class allow-list or deserialization filter (`ObjectInputFilter`). This is a classic insecure deserialization sink: an attacker can craft a serialized gadget chain reachable from the application classpath (e.g., `VulnerableTaskHolder` itself executes a command during deserialization) to achieve remote code execution, or trigger denial-of-service via deserialization bombs. The instanceof check at line 46 occurs *after* `readObject()`, so it provides no protection — gadget execution happens during deserialization, before type inspection. Exploitability is concrete since the deliberately vulnerable `org.dummy.insecure.framework.VulnerableTaskHolder` executes `task` via `Runtime`/`ProcessBuilder` in `readObject()`; a serialized payload containing a shell command is executed server-side when deserialized.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs (counter + timestamp using java.util.Random)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-340 (Predictable From Observable State) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are a monotonically incrementing counter concatenated with the current epoch millisecond. An attacker who obtains one or two session IDs (their own or via observing traffic) can trivially enumerate nearby valid session IDs (`id` increments by 1 per issuance and the timestamp is guessable), brute-force other users' sessions, and hijack them. Additionally, `java.util.Random` is not cryptographically secure. Session identifiers must be generated with a CSPRNG (e.g., `SecureRandom`-backed 128-bit+ tokens as provided by the servlet container).

### [HIGH] Probabilistic authentication grants authenticated sessions to unauthenticated users
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:28,50-60`
- **CWE**: CWE-285 (Improper Authorization) / CWE-287 (Improper Authentication)
- **Evidence**:
```java
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
...
    authorizedUserAutoLogin();

    return authentication;
  }

  protected void authorizedUserAutoLogin() {
    if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
      Authentication authentication = AUTHENTICATION_SUPPLIER.get();
      authentication.setAuthenticated(true);
      addSession(authentication.getId());
    }
  }
```
- **Explanation**: On every authenticate call with a new/empty session, there is a 25% chance (`!pr < 0.75`) that the request is automatically authenticated and a new session is stored. An attacker who repeatedly issues unauthenticated requests will, on average every 4th attempt, receive an authenticated session without presenting any credentials — an authentication bypass. Impact is full authentication bypass for protected resources.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – editing other users' profiles without authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:52-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285 (Improper Authorization)
- **Evidence**:
```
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
- **Explanation**: The endpoint accepts an attacker-supplied `userId` path variable and a user-supplied profile body (including `role`) and modifies the profile for that `userId` without verifying it belongs to the authenticated user. Only the *success/failure feedback* branch differs based on the authenticated ID — the unauthorized modification itself is still performed and persisted (session) regardless. An attacker can PUT to `/IDOR/profile/{anyUserId}` with a body like `{"userId":"other-user","role":1,"color":"red"}` to modify another user's profile and escalate their role. Any user-supplied `userId` must be validated against the authenticated principal's ID server-side (and authorization for role changes enforced), which this code does not do.

Note: this appears to be an intentionally vulnerable lesson (WebGoat); the finding reflects the code as written and would be a real vulnerability if deployed outside a training context.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Broken object-level authorization (IDOR) — profile of another user retrievable without ownership check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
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
- **Explanation**: The `userId` path parameter is fully attacker-controlled and is used to construct a `UserProfile` that is returned to the client without any horizontal access-control check verifying that the authenticated session owner (`idor-authenticated-user-id`) matches the requested profile. By requesting `/IDOR/profile/2342388`, a logged-in user (e.g., "tom") can read another user's profile data, which is returned in the response output. The code comment itself acknowledges the missing access control. Impact: unauthorized disclosure of other users' personal data (IDOR/BOLA).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded shared secret for password check and JWT signing
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: Both the user password and the HS512 JWT signing key are hardcoded in source. Anyone with access to the repository, a decompiled build, or who brute-forces the weak 16-character key can forge arbitrary access tokens, including tokens with `user=Tom` and `admin=true`, fully bypassing authentication.

### [HIGH] Expired JWTs are accepted as valid authentication for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When the access token is expired, the `ExpiredJwtException` is caught and the user identity is extracted from the expired token's claims rather than rejecting the request. Expired tokens are never validated for expiration, so any expired token (even one revoked from the client) remains usable to obtain new access/refresh token pairs as long as a valid refresh token is presented. Tokens should fail closed on expiration; only the refresh token should be used to establish identity.

### [MEDIUM] Refresh tokens lack entropy and are never rotated/invalidated on logout — plus unbounded in-memory token store
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76-77`
- **CWE**: CWE-330
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
validRefreshTokens.add(refreshToken);
```
- **Explanation**: The refresh token is generated from only 20 uppercase/lowercase alphabetic characters (~94 bits is not achieved here — `RandomStringUtils` uses a non-cryptographic `Random` in older commons-lang3 versions, and the alphabet is only 52 characters, giving ~113 bits if secure, but with `java.util.Random` it is predictable). Additionally, tokens accumulate in a static list forever (no expiry, no per-user binding), so a leaked refresh token can be replayed from anywhere and the store grows unboundedly. Use `SecureRandom` with sufficient entropy, bind tokens to the user, expire them, and rotate on use.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signing secret drawn from tiny hardcoded dictionary, brute-forceable
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is one of only five hardcoded dictionary words, Base64-encoded. An attacker who obtains any token issued by `/JWT/secret/gettoken` can brute-force the secret by testing these five words (or a generic wordlist) offline. Once recovered, they can forge arbitrary tokens — e.g. a token with `username: WebGoat` — that will pass the signature check at line 63 and succeed at the login endpoint, achieving full authentication bypass. The secret should be a cryptographically random high-entropy key (`java.security.SecureRandom`/proper secret management), not a dictionary word.

### [MEDIUM] Insecure `java.util.Random` used for security-relevant secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator)
- **Evidence**:
```java
TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is seeded predictably (system time), so even the selection among secrets is deterministic/predictable given approximate server start time, further weakening the key derivation. Security-relevant randomness must use `SecureRandom`.

### [LOW] Exception message reflected to the client in failed login response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from the JWT parser is returned in the HTTP response. This leaks internal library details and signature-validation error specifics (e.g., which claim parsing failed, algorithm details) to unauthenticated attackers, aiding further attacks against the token mechanism.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded, publicly known JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The HMAC signing key is a hardcoded constant derived from the trivially guessable string "victory" (Base64-encoded) and is publicly documented in the OWASP WebGoat source. Anyone can forge arbitrary tokens, including tokens with `admin: true` or `user: Tom`, completely bypassing authentication and the admin-only check in `resetVotes()`.

### [HIGH] Privilege decision based on client-controlled JWT claim with no server-side authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:200-204`
- **CWE**: CWE-285 (Improper Authorization) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
```
- **Explanation**: The `admin` flag is taken directly from the token's claims. Combined with the hardcoded signing secret (and since it's an HS512 symmetric key that must be shared with any client that needs to validate tokens), an attacker can mint a token with `"admin": "true"` and invoke the admin-only `resetVotes` endpoint. Proper design would determine admin status from server-side user data, not a self-asserted claim.

### [MEDIUM] JWT tokens have no expiration and rely only on `iat`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
String token =
    Jwts.builder()
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: No `setExpiration` is set, so issued tokens are valid forever. Additionally, the `iat` is set 10 days in the future and no `exp` claim is verified by the parsers (`Jwts.parser().setSigningKey(...).parse(...)`), so stolen or forged tokens grant permanent access to voting/admin functionality. There is also no session revocation mechanism.

### [MEDIUM] Cookie issued without `HttpOnly`/`Secure` flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The bearer-token session cookie is set without `HttpOnly`, `Secure`, or `SameSite` attributes. JavaScript (e.g., via XSS on the same origin) can steal the access token, and it may be transmitted over plaintext connections, leading to session hijacking.

### [LOW] User validation via substring match on concatenated usernames
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:57,111,144,180`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains` performs substring matching rather than exact matching. An attacker can log in as a fabricated user such as `TomJerry` or `mJerrySylves` (or even `JerrySylvesterTom` variants); combined with forged or manipulated tokens, this weakens the identity check used to gate the `UserView` and voting privileges.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via JWT `kid` header claim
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
- **Explanation**: The `kid` header comes from an attacker-controlled JWT token and is concatenated directly into a SQL query. An attacker can forge a token with e.g. `kid: "x' UNION SELECT '<base64 secret key>' FROM (SELECT 1) -- "` to make the parser resolve a signing key they know, then sign an arbitrary token with `username=Tom` to pass verification. Beyond authentication bypass in this endpoint, the injection allows arbitrary SQL (data exfiltration/manipulation) against the database. Use a parameterized `PreparedStatement`.

### [LOW] Verbose SQL error message returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
- **CWE**: CWE-209
- **Evidence**:
```java
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: Raw `SQLException` messages (including table/column names and SQL fragments) are echoed back in the HTTP response, helping an attacker refine SQL injection payloads and enumerate the database schema.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Secret written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates a random admin password and writes it (Base64-encoded, trivially reversible) to the application logs via `log.info`. Anyone with access to log files, log aggregation systems (ELK, Splunk), or stdout can read the Base64 string, decode it, and authenticate as the Admin user at `/LogSpoofing/log-bleeding`. Secrets such as passwords or API keys must never be logged; this bypasses the security of the random password entirely, since the effective authentication secret becomes "log file access", exposing the account to anyone with log-reading privileges.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log injection / log spoofing via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-34`
- **CWE**: CWE-117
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
- **Explanation**: The attacker-controlled `username` is accepted with embedded newline characters (`\n`) and only converted to `<br/>` HTML, then reflected in the output/result. This allows an attacker to forge log entries — injecting fake lines such as `INFO: User admin logged in successfully` — spoofing the log trail to mislead auditors or downstream log-parsing/monitoring systems (log spoofing / log injection). Note: this is the intentionally vulnerable target of the WebGoat "Log Spoofing" lesson, but the code as written exhibits the weakness: no neutralization of CRLF sequences before the value would be written to logs, and the naive `replace("\n", "<br/>")` does not handle `\r\n` or bare `\r`, so raw carriage returns/newlines can still reach the log sink.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hashed with fast unsalted-per-user SHA-256 and hash exposed via getter
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-916 (weak password hashing), CWE-200 (exposure of sensitive information)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single fast SHA-256 pass and a shared, static, predictable salt instead of a memory-hard KDF (bcrypt/scrypt/PBKDF2/Argon2). Attackers who obtain the hash values (e.g., via a database dump or, worse, via the `@Getter`-exposed `userHash` field that is attached to a display object intended for admin views) can brute-force all passwords with cheap GPU hashes because the same static salt defeats rainbow tables but permits parallel cracking across users. Additionally, materializing the raw password-derived hash into a DTO exposed to an admin listing endpoint unnecessarily spreads password-verifier data beyond the credential store, and the "Error generating user hash" fallback silently swallows crypto failures.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded cryptographic salt values
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt... ) / more precisely CWE-798 for hardcoded crypto material
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: Static, hardcoded salt strings are compiled into the artifact and visible to anyone with the JAR/source. If these constants are used to salt password hashing for the lesson users, identical passwords produce identical hashes across deployments, enabling precomputed/rainbow-table attacks. Note: this is WebGoat lesson code and the constant names indicate the insecurity is intentional for teaching purposes, so real-world impact is limited to the demo environment.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-285 / CWE-862
- **Evidence**:
```
  @GetMapping(path = {"access-control/users"})
  public ModelAndView listUsers() {
    ...
    List<User> allUsers = userRepository.findAllUsers();
    model.addObject("numUsers", allUsers.size());
    List<DisplayUser> displayUsers = new ArrayList<>();
    for (User user : allUsers) {
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
    }

  @GetMapping(path = {"access-control/users"}, consumes = "application/json")
  @ResponseBody
  public ResponseEntity<List<DisplayUser>> usersService() {
    return ResponseEntity.ok(
        userRepository.findAllUsers().stream()
            .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: Both GET endpoints on `/access-control/users` (HTML and JSON variants) return the full list of all users with no authentication or role check — any authenticated (or, depending on app config, even unauthenticated) user can enumerate every account. `DisplayUser` is constructed with `PASSWORD_SALT_SIMPLE`, exposing salted password material for each user, which enables offline cracking of other users' credentials (CWE-200 information exposure). Contrast with `usersFixed`, which correctly performs an admin check, confirming the other handlers lack one.

### [HIGH] Unauthenticated/unauthorized user creation (mass-assignment style endpoint)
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
      return newUser;
```
- **Explanation**: `addUser` accepts a fully attacker-controlled `User` object and persists it with no authorization check at all — including on the `users-admin-fix` path that is otherwise admin-gated for GET. Any user (or unauthenticated caller if the route isn't globally secured) can create arbitrary accounts, including ones with admin role attributes if `User` exposes such fields, via direct binding of the request body (mass assignment). Impact: privilege escalation and persistence of rogue accounts.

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
- **Explanation**: The `url` request parameter is concatenated directly into the redirect target with no validation of scheme or host. An attacker can craft a link like `/OpenRedirect/realRedirect?url=https://evil.example.com` (or `url=//evil.example.com`) to redirect users to an attacker-controlled site, enabling phishing campaigns that leverage the trusted application's domain and potentially stealing credentials via a spoofed login flow. (Note: this is an intentionally vulnerable lesson endpoint in WebGoat, but it is nonetheless a live open redirect in the deployed application.)

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via user-controlled `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-43`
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
- **Explanation**: The `fullName` request parameter is passed unsanitized to `ProfileUploadBase.execute()`, where it is used to construct the destination path for the uploaded file. An attacker can supply a value containing traversal sequences (e.g., `../../../../../etc/passwd` or `../../../webapps/shell.jsp`) to write the uploaded file outside the intended profile directory, achieving arbitrary file write on the server (which can lead to remote code execution if a web-servable location is written). Note: this is an intentionally vulnerable WebGoat lesson endpoint; if deployed outside a training context it constitutes a real, exploitable flaw. (This may be the intended lesson behavior — see the `@AssignmentHints` annotations — so mitigation should be in `ProfileUploadBase` via canonical-path validation of the resolved destination.)

_No other vulnerabilities found in this file._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload via `fullName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is attacker-controlled and never sanitized (no `FilenameUtils.getName()`, no canonical-path check). Supplying `fullName=../../../../etc/passwd` or `../../../evil.jsp` writes arbitrary files outside the intended upload directory anywhere the process can write, leading to remote code execution (e.g., overwriting config/JSP files). The code detects the traversal after the fact (line 55) but the write has already occurred.

### [MEDIUM] Path Traversal in Upload Directory via `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
```
- **Explanation**: `username` is concatenated without validation. A username like `../../someDir` makes directory creation/deletion (`deleteRecursively` at line 72) operate outside `webGoatHomeDirectory`, enabling arbitrary directory deletion or file placement via traversal.

### [MEDIUM] Reflected Content-Type Spoofing / Stored File Serving Without Validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:96-100`
- **CWE**: CWE-434
- **Evidence**:
```java
return ResponseEntity.ok()
    .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
    .body(getProfilePictureAsBase64(username));
```
- **Explanation**: Uploaded file content is never validated (any content type is accepted at line 53) and is later served back to users; combined with the unrestricted write in `execute`, an attacker can plant arbitrary content that is served with `image/jpeg` content type or read by other components. Additionally, `getProfilePictureAsBase64` filters on extension but streams `profileDirectoryFiles[0]` (line 112) rather than the filtered `file`, so any file—including attacker-uploaded HTML/scripts—can be returned as base64 regardless of the extension filter.

### [LOW] Information Disclosure in Error Output
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:64`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this).output(e.getMessage()).build();
```
- **Explanation**: Raw `IOException` messages (containing absolute filesystem paths) are returned to the client, disclosing server directory structure to aid further attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via naive string replacement
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: Stripping `../` with a single non-recursive `String.replace` is a bypassable black-list filter. A payload such as `....//` or `..././` collapses back to `../` after one replacement pass (e.g. `....//` → `../`), so an attacker can still supply traversal sequences in the `fullNameFix` parameter. The resulting filename is passed to `super.execute(...)` (ProfileUploadBase), which uses it to build the target file path under the upload directory, allowing the file to be written outside the intended directory (arbitrary file write / overwrite, e.g. `~/.ssh/authorized_keys`, webapp config). The black-list approach should be replaced with canonicalization plus validation that the resolved path stays inside the intended base directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in image retrieval via encoded input bypassing blacklist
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
- **Explanation**: The traversal check is performed on the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker sends `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fetc%2fpasswd` — the raw query string contains no literal `..` or `/`, so the guard passes, while the decoded `id` becomes `../../etc/passwd`. `new File(catPicturesDirectory, id + ".jpg")` then resolves outside the intended directory and the file contents are returned in the response body (arbitrary file read). On Windows systems, a raw `..\..\` payload also bypasses the check since backslash is never filtered. Impact: disclosure of arbitrary server files (configuration, secrets, source code).

### [LOW] Directory listing disclosure on invalid picture id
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
- **Explanation**: When a requested id does not exist, the endpoint returns the full list of files in `catPicturesDirectory` (including the planted `path-traversal-secret.jpg`), revealing directory contents to any unauthenticated/any caller, aiding further attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name (`e.getName()`) is used directly to build the destination path without validating that it stays inside the extraction directory. An attacker uploads a zip containing an entry named `../../../../etc/cron.d/evil` (or `..\\..\\...` on Windows, and even on Linux `new File(dir, "../../x").toPath()` resolves outside the base). `Files.copy` with `REPLACE_EXISTING` then overwrites arbitrary files writable by the application user — e.g. replacing a JSP, overwriting configuration, or planting files that get executed — leading to remote code execution or full compromise of the host filesystem.

### [MEDIUM] Path traversal in upload destination via attacker-controlled filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and is resolved directly against the temp directory. A multipart filename such as `../../../../tmp/evil.zip` causes `Path.resolve` to escape the temp directory, letting the attacker write the uploaded file contents to an arbitrary path on the server before the zip is even processed (arbitrary file write / overwrite).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable session cookie (no integrity protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-287 (Improper Authentication) / CWE-347 (Improper Verification of Cryptographic Signature)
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
- **Explanation**: The `spoof_auth` cookie value is decoded with `EncDec.decode` and, if it resolves to a known username, the user is logged in as that user. The cookie carries no cryptographic signature/MAC tied to a server secret, so an attacker who learns or guesses the encoding scheme (e.g., from a cookie obtained for their own account via `credentialsLoginFlow`, which helpfully echoes the encoded value back at line 80-81) can forge a cookie for `tom` and authenticate as him without knowing his password. The `credentialsLoginFlow` block at lines 66-69 (blocking tom's credentials) confirms password disclosure was the only intended barrier — the cookie itself is spoofable, defeating the authentication check.

### [MEDIUM] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Passwords, including for the `admin` account, are stored in plaintext and hardcoded in the source. Anyone with access to source, bytecode, or decompiled artifacts obtains valid admin credentials; passwords are also compared directly rather than via salted hashes, exposing them to timing-agnostic plaintext comparison and disclosure via the artifact.

### [LOW] Exception message reflected to attacker in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
return failed(this).output(e.getMessage()).build();
```
- **Explanation**: Internal exception details (e.g., from the decoder) are returned directly in the HTTP response. An attacker probing the cookie format receives implementation-specific error messages that help reverse-engineer the encoding, facilitating the cookie-forgery attack above.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Weak reversible "encoding" used instead of cryptographic integrity — cookie value forgeable
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
...
decoded = revert(decoded);
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: The token is only Base64 → hex → reverse-encoded; there is no MAC, signature, or encryption. Worse, `decode()` blindly strips the last `SALT.length()` characters without ever verifying the salt was actually present or correct, so an attacker can produce a valid-looking token for any value (e.g., spoof another user's cookie/session identifier) using just: `base64(hex(reverse(value + any 10 chars)))`. The secret salt provides zero protection, enabling cookie spoofing/user impersonation wherever these tokens are trusted.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()` with no parameterization or sanitization. An attacker can submit `Smith' UNION SELECT ... --` (or any stacked payload) to extract arbitrary data from the database — the code even echoes back the query and raw `SQLException` messages (lines 59, 90), aiding exploitation by revealing schema/errors. While intentional in WebGoat's lesson context, in a real code review this is a textbook exploitable SQL injection. Fix: use `PreparedStatement` with bound parameters.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via `action_string` request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The user-supplied `action_string` is concatenated directly into the SQL statement executed with `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `%' UNION SELECT ... --` to exfiltrate data, or `'; DROP TABLE access_log; --` to delete data, which is actually the lesson's intended attack but also a real exploitable injection against the application database). Because results and error messages (`e.getMessage()` at line 79) are echoed back, both union-based and error-based data exfiltration are possible, exposing contents of the database. A `PreparedStatement` with a bound parameter would prevent this.

### [MEDIUM] Reflected XSS via SQL error message and query output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
- **CWE**: CWE-79
- **Evidence**:
```
"<span class='feedback-negative'>"
    + e.getMessage()
    + "</span><br>"
```
- **Explanation**: The raw SQL exception message (which can reflect unsanitized parts of the user-controlled `action_string`, e.g. database error text echoing the injected payload) and the generated table output (line 60-63) are returned unencoded and rendered as HTML in the client. An attacker can craft a `action_string` value containing HTML/JavaScript that gets reflected into the response, executing script in the victim's browser when the crafted request is viewed (reflected XSS).

### [LOW] Verbose error information disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:91`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this)
    .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Raw internal exception messages (including SQL/dialect details from HSQLDB) are returned to the client, aiding attackers in fingerprinting the backend database and refining injection payloads.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `login_count` is safely bound as a parameter, the `userid` request parameter is directly concatenated into the query string before being executed via `PreparedStatement`. An attacker can supply `userid = ' OR '1'='1` (or UNION-based payloads) to bypass the WHERE clause or extract arbitrary data from the database (`SELECT ... UNION SELECT ...`). The reflected error message also confirms exploitability (line 104 leaks `sqle.getMessage()`).

### [MEDIUM] Reflected XSS via echoed query string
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
- **Explanation**: User-supplied `login_count` (and by extension the injected `accountName` in `queryString`) is returned in the response output without HTML encoding. An attacker can submit e.g. `login_count=<img src=x onerror=alert(document.cookie)>` and have it execute in the browser of a victim viewing the response, enabling session theft or defacement in the WebGoat UI.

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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request and are string-concatenated into the SQL statement executed with `Statement.executeQuery()`. An attacker can break out of the string literal (e.g. `name = ' OR '1'='1`) to bypass authentication logic or dump all employee records via UNION-based injection. A `PreparedStatement` with bound parameters should be used instead.

### [MEDIUM] Second-order SQL injection in audit log write
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";

try {
  Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
  statement.executeUpdate(logQuery);
```
- **Explanation**: The log entry is built by concatenating the query string (which embeds raw user input) into an INSERT executed with `Statement.executeUpdate`. The naive `action.replace('\'', '"')` sanitization is insufficient: double quotes are legal inside a single-quoted SQL string, so input like `x'"|| (SELECT ...) ||'` or other quote-free payloads (e.g. containing `;` for stacked statements on drivers that allow them) can alter or extend the logged statement, enabling log tampering or injected statements. The log write should also use a `PreparedStatement`.

### [LOW] Reflected XSS via unsanitized database output and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89,95,118`
- **CWE**: CWE-79
- **Evidence**:
```
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: SQL error messages (which can echo attacker-controlled input) and database column values are returned in the HTTP response and rendered as HTML without escaping. An attacker who can store HTML/script in database fields (e.g. via another injection point) or craft input reflected in a SQL error can execute JavaScript in the session of anyone viewing the output. Output should be HTML-encoded before being placed in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-65`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL query and executed via `Statement.execute()`. An attacker can inject arbitrary SQL (e.g., `name='; UPDATE employees SET salary=100000 WHERE auth_tan='3SL99A'--`), allowing data exfiltration, modification of any table data, or stacked-query attacks against the underlying database. Impact is mitigated only by the transaction rollback logic, but successful injections are committed. Note: this is an intentional vulnerable lesson (WebGoat), but the pattern as written is the vulnerability class being demonstrated.

### [LOW] Reflected unvalidated exception message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: The raw `SQLException` message — which can echo attacker-controlled input from the injected query — is concatenated into the response output without HTML encoding. If the frontend renders this output as HTML, an attacker can inject script/HTML payloads via crafted SQL input, enabling reflected XSS against the user viewing the result.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Unsafe deserialization of user-controlled XML via XStream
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
- **Explanation**: The `payload` request parameter is deserialized with XStream without a security framework (`XStream.addPermission(...)`/`allowTypes`) being configured. XStream's default setup can instantiate arbitrary classes from the XML, enabling the known dynamic-proxy-based RCE gadgets (e.g., CVE-2013-7285 style payloads, which this lesson is explicitly about per the comment at lines 49-50). An attacker submits a crafted XML payload invoking dangerous types (e.g., `java.lang.ProcessBuilder`, image-driven gadget classes, or dynamic proxies) to achieve remote code execution on the server hosting the endpoint `/VulnerableComponents/attack1`. While intentional in a training lesson, it is a real exploitable RCE in the code as written and should use `XStream.setupDefaultSecurity()` / type allow-lists.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — user-supplied `field1` is echoed unencoded into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The raw `field1` request parameter is concatenated directly into an HTML string that is returned in the response body (via `.output(cart.toString())`) without any HTML encoding or output sanitization. An attacker who submits `field1=<script>alert(document.cookie)</script>` (or any other markup, e.g. `<img src=x onerror=...>`, which bypasses the narrow `XSS_PATTERN` check entirely) causes arbitrary script/markup to be reflected into the victim's browser, enabling reflected XSS (session/cookie theft, credential phishing). The `XSS_PATTERN` regex only checks whether the payload matches a very specific `<script>alert(...)</script>` shape and is used only for lesson grading — it is not a defense and does not sanitize the output. Note: this code is part of the intentionally vulnerable WebGoat training lesson, but per the request the flaw is reported as present in the code shown.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in blind comment parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled raw XML string from the request body (`@RequestBody String commentStr`) and parses it with `comments.parseXml(commentStr, false)`. The `false` argument disables the parser's secure-processing/external-entity hardening (used intentionally by this XXE lesson), allowing the attacker to define a DTD with external entities (e.g. `<!DOCTYPE ... SYSTEM "http://attacker/xxe">` or `file:///...`). This enables blind out-of-band XXE: the target file (`$webgoatHome/XXE/<user>/secret.txt`, whose contents are the lesson secret) or the WebGoat home path can be exfiltrated via an external DTD lookup to WebWolf, and internal file reads are possible. Since this is a deliberately vulnerable training endpoint, it is intentional, but the vulnerable code is real and exploitable.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when external DTD access is not disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:73-79`
- **CWE**: CWE-611
- **Evidence**:
```java
    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }

    var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: The `XMLInputFactory` only disables external DTD/Schema resolution when `securityEnabled` is `true`. In the default (insecure) mode, user-supplied XML is parsed with external entity resolution enabled, so an attacker can submit a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` to read local files from the server (or use `http://`/`ftp://` URIs for internal SSRF), with the file contents reflected back in the parsed comment. The fix is to unconditionally set `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` to `""` (and ideally disable `SUPPORT_DTD` entirely).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-supplied XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts raw XML in the request body (when `Content-Type: application/xml`) and passes it to `parseXml(..., false)` — the `false` flag indicates default/external entity handling is enabled. An attacker can supply a DOCTYPE with an external entity (e.g., `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///">]>`) that gets resolved during parsing and is reflected back via the parsed comment text, allowing arbitrary local file read and SSRF from the server. This is a real, exploitable XXE (the lesson even grades success when directory listing content appears in the comment).

### [LOW] Verbatim exception stack trace returned in attacker-controllable response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: The full stack trace of any exception raised while parsing attacker-supplied XML is embedded in the HTTP response, disclosing internal class names, file paths, and library versions that aid further exploitation.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, user-supplied XML document and parses it with external entities enabled (the `false` flag disables secure processing, as confirmed by the lesson's own `sampledtd` helper endpoint that supplies an entity resolving `file:` content and exfiltrating it to an external URL). An attacker can POST an XML payload containing a DTD that reads local files (e.g. `file:///etc/passwd`) or performs SSRF against internal services, and the file contents or entity results are reflected back in the comment/attack output. This allows disclosure of local files and internal network requests. Remedy: disable DTDs/external entities (`XMLInputFactory.SUPPORT_DTD=false`, external general/parameter entities disallowed) regardless of the flag passed in.

### [LOW] Verbatim exception stack trace returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Full server-side stack traces (including class names, file paths, library versions, and parse-time details of the attacker-supplied XML) are returned in the HTTP response, aiding attackers in fingerprinting the application and fine-tuning XXE/injection payloads. Return a generic error message and log details server-side instead.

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
- **Explanation**: `getOriginalFilename()` is fully client-controlled and is resolved against the user's directory without any normalization or filename sanitization. An attacker can submit a multipart upload with an original filename such as `../../../../etc/cron.d/evil` (or `../../<otheruser>/malicious.jsp`) to write arbitrary files outside the intended per-user directory, and `Files.deleteIfExists` also allows deleting arbitrary files outside the directory. Impact: arbitrary file write/delete on the server, potentially leading to remote code execution (e.g., overwriting application files or writing web-executable content).

### [LOW] Reflected value from query parameter rendered on files page
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:112-114`
- **CWE**: CWE-79
- **Evidence**:
```
var uploadMessage = request.getParameter("uploadSuccess");
if (StringUtils.hasText(uploadMessage)) {
  modelAndView.addObject("uploadSuccess", uploadMessage);
```
- **Explanation**: The raw `uploadSuccess` query parameter is placed directly into the model and rendered on the `files` view. If the template outputs it unescaped (or if any output context skips escaping), an attacker can craft a link like `/files?uploadSuccess=<script>...</script>` to execute script in a victim's browser (stored/reflected XSS). Even with default Thymeleaf escaping this relies entirely on template correctness; the controller passes untrusted data through unvalidated, so the value should be constrained to the known constants (`UPLOAD_SUCCESSFUL`, `NOTHING_TO_UPLOAD`, `UPLOAD_TOO_LARGE`).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are compared and stored in cleartext. Any read of the user store (DB dump, backup, log) exposes all user credentials; violates CWE-916. An attacker with database access can log in as any user directly.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: State-changing authenticated endpoints (any POST beyond the explicitly permitted `/files` and `/requests`) can be triggered cross-site against logged-in victims, e.g. forged requests that modify or act with the victim's session.

### [MEDIUM] Unauthenticated file upload/listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.GET,
        "/fileupload/**",
        "/files/**",
        "/landing/**",
        "/PasswordReset/**")
    .permitAll();
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: `POST /files` allows anonymous file uploads and `GET /files/**` allows anonymous retrieval of any stored file. An attacker can upload arbitrary content served by the host (phishing/malware hosting) and read other users' uploaded files without authentication — sensitive data exposure.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator endpoints (env, configprops) exposed over the web with details
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-16 / CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
management.endpoint.health.show-details=always
```
- **Explanation**: Exposing `env` and `configprops` leaks internal configuration, including any secrets (keystore password default, OAuth credentials, DB paths) to anyone with network access to the app. Combined with `show-details=always` on health, infrastructure details are disclosed to unauthenticated users.

### [MEDIUM] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the literal string `password` when the environment variable is unset. Anyone deploying without overriding it uses a publicly guessable credential protecting the private key.

### [MEDIUM] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is off by default, so authentication credentials and session cookies are transmitted in cleartext, enabling network interception/MITM.

### [LOW] Stack traces included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Always returning stack traces in error responses discloses internal class names, file paths, library versions, and sometimes SQL/parameter values, aiding further attacks.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [LOW] Hardcoded password in client-side source
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: A hardcoded password for user 'Jerry' is shipped to every browser in the JavaScript source. Any visitor can read it via view-source/devtools, log in as Jerry, and obtain his access/refresh tokens — bypassing authentication entirely. Credentials must not be embedded in client-side code; use server-side login with user-supplied credentials.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via `.html()` rendering of server-controlled feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173,180`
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
    ...
```
- **Explanation**: `feedback` and `output` come from the AJAX response of the assignment endpoint (i.e., reflect user-submitted lesson inputs, e.g., rendered command output in assignments like XSS/SQLi lessons). Both are inserted directly into the DOM with `.html()`, and `removeSlashesFromJSON` only strips backslashes. Any HTML/script payload echoed by the server (or injected by a MITM/malicious lesson response) executes arbitrary JavaScript in the user's session — session hijacking or attacking other users viewing the same lesson content. `.text()` or sanitization should be used. This is the classic cross-site-scripting lesson feedback sink (WebGoat CVE-2023-26093 class of issue).

### [MEDIUM] Rendering of raw error response body via `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:156-158`
- **CWE**: CWE-79
- **Evidence**:
```javascript
onErrorResponse: function (data, b, c) {
    console.error(data);
	if (data.status == 403) {
		this.renderFeedback(data.responseText);
	}
```
- **Explanation**: On any 403 AJAX response, `data.responseText` — the raw server/XHR response body, which may be attacker-influenced content (e.g., reflected request data in error pages) — is passed to `renderFeedback`, which injects it via `.html()` (see line 173), allowing stored/reflected XSS. The rendering path above is covered, but the error-handling branch is a distinct, unvalidated injection sink.
