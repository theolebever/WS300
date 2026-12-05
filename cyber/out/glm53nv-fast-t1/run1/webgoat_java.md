
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via untrusted `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:24-30`
- **CWE**: CWE-78
- **Evidence**:
```
      - name: "Set labels for ${{ github.ref }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
      - name: Build with Maven
        run: |
          mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The workflow triggers on any tag matching `v*`. Anyone with write access to the repository (or via a compromised maintainer account) can create a tag whose name contains shell metacharacters that are valid in Git refnames (e.g. ``v$((1))`id` `` or `v;whoami;`), since refname rules only forbid ` ~ ^ : ? * [ \ .. @{`. The value is interpolated directly into the `run:` script with `${{ }}` expression substitution, so the injected payload executes as arbitrary shell commands in the runner. Because the job has `contents: write` and access to `DOCKERHUB_TOKEN`/`GITHUB_TOKEN`, an attacker can tamper with the built artifacts, push malicious Docker images to `webgoat/webgoat:latest`, and exfiltrate secrets — a full supply-chain compromise. The same tainted value is later re-injected at lines 30, 68, 71, 117, and 124, compounding the injection surface. Fix by using the value through an environment variable (`env: TAG: ${{ github.ref_name }}` / `"$TAG"`) and validating the tag format before use.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [CRITICAL] Vulnerable dependency: XStream 1.4.5 (insecure deserialization RCE)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 predates the security hardening in 1.4.18 (CVE-2021-21344, CVE-2021-29505, CVE-2021-39139, CVE-2024-47072, etc.). Any code path that unmarshals user-controlled XML with this version enables remote code execution via polymorphic gadget chains. If this dependency is intentionally shipped for a deserialization lesson, it should be scoped to that lesson and never on the production classpath of other modules.

### [HIGH] Vulnerable dependency: commons-collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons-collections 3.2.1 contains the well-known `InvokerTransformer` gadget chains used in Java deserialization attacks (e.g., ysoserial). Its presence on the runtime classpath turns any endpoint that deserializes Java objects into an RCE vector (CVE-2015-7501/CVE-2016-4000 class). Even if kept deliberately for a lesson, it exposes the entire application classpath to gadget-chain attacks.

### [HIGH] Vulnerable dependency: jjwt 0.9.1
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: jjwt 0.9.1 is affected by CVE-2019-17359 (algorithm confusion / crash conditions in signature validation) and uses deprecated, weak default handling of HMAC keys. Any lesson or controller verifying JWTs with this version is susceptible to token forgery via the "none"/algorithm-confusion attacks. jjwt 0.11+ / 0.12+ is the fixed lineage.

### [MEDIUM] Deliberately outdated dependency pinned with misleading comment
- **File**: `pom.xml:69-71`
- **CWE**: CWE-1104
- **Evidence**:
```
<!-- do not update necessary for lesson -->
<checkstyle.version>3.6.0</checkstyle.version>
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: The comment `do not update necessary for lesson` placed above `checkstyle.version` and `commons-collections.version` signals that known-vulnerable components are intentionally pinned, but without documentation scoping them to a specific lesson module they apply project-wide. Vulnerable libraries on the shared classpath of a real (non-lesson) deployment path are exploitable and should be isolated to dedicated lesson modules or removed.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization leading to arbitrary command execution (gadget in `readObject`)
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
- **Explanation**: The class executes a command during deserialization (`Runtime.getRuntime().exec(taskAction)` inside `readObject`), turning it into a deserialization gadget. Any endpoint that deserializes attacker-controlled data (e.g., a session cookie, Hessian/Java-serialized request body, or file import) and instantiates this class allows remote code execution: an attacker crafts a serialized `VulnerableTaskHolder` with `taskAction` like `sleep 10 && sh ...` (under 22 chars, e.g. `ping 127.0.0.1 -c1` or `sleep;curl evil.sh` style payloads within the length limit — the length/startsWith check is trivially bypassable with any `ping ...`/`sleep ...` command under 22 characters) and a valid `requestedExecutionTime` within the last 10 minutes. The time check and command prefix filter provide no real mitigation, since the attacker controls the entire serialized object including the timestamp. Impact: remote code execution with the privileges of the application.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext with NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 / CWE-256 (improper password storage)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing; all user passwords are stored in cleartext and compared as plaintext. Any database compromise (SQL injection, backup leak) exposes every user's password, likely reused elsewhere. Should use BCrypt/Argon2.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, an attacker page can trigger authenticated state-changing requests (e.g., admin actions under `/service/admin/**`, password/profile changes) in the victim's session. Combined with form-based session cookie auth, this is directly exploitable.

### [LOW] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disables Spring Security's default headers (X-Frame-Options, CSP, X-Content-Type-Options, HSTS), removing clickjacking and MIME-sniffing defenses and amplifying impact of any XSS.

### [MEDIUM] Unauthenticated actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: All actuator endpoints are publicly accessible without authentication. Depending on exposed endpoints (env, heapdump, beans), this leaks configuration, environment variables, secrets, and can enable remote code execution via actuator misconfigurations.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authentication/authorization on mail endpoints allows forging and deleting other users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-71`
- **CWE**: CWE-862 (Missing Authorization) / CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: `sendEmail` binds the full `Email` object from the request body and saves it without deriving sender/recipient from the authenticated principal (contrast with the GET endpoints, which use `authentication.getName()`). Any unauthenticated caller (or an authenticated user) can POST an email with arbitrary `recipient` and `sender` fields, injecting spoofed mail into any user's mailbox — e.g., impersonating WebGoat system emails in lessons that rely on mailbox content. Additionally, `deleteAllMail` performs `mailboxRepository.deleteAll()` with no user scoping at all, so any caller can wipe every user's mailbox, causing data loss and potentially disrupting lesson state.

### [MEDIUM] Anonymous fallback allows unauthenticated mailbox reads
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-306
- **Evidence**:
```java
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: When there is no authenticated principal, the controller falls back to the shared identity `"anonymous"` for both reading mail and unread counts. All emails addressed to `anonymous` (e.g., mail sent by an attacker via the unauthenticated POST above with `recipient=anonymous`) are readable without any credentials, and multiple unauthenticated sessions share one mailbox — an access-control weakness rather than mere code style, since mailbox content is meant to be per-user private.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: `addUser()` accepts an arbitrary username string that is concatenated directly into a DDL statement executed via `JdbcTemplate`. An attacker registering a username such as `foo" authorization dba; CREATE SCHEMA ...;--` (or other injected DDL/DML, depending on the underlying DBMS, e.g. HSQLDB) can execute arbitrary SQL statements with the privileges of the application's DBA account. This allows full database compromise (data exfiltration, modification, or destruction).

### [HIGH] Plaintext password storage using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 / CWE-261
- **Evidence**:
```
   * the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The password reset flow stores the new password unhashed (the Javadoc explicitly states passwords are stored as-is via `NoOpPasswordEncoder`). Anyone with database read access (e.g., via the SQL injection above, or a DB backup) recovers all user credentials in cleartext, enabling credential reuse attacks. Passwords must be stored with an adaptive hash (bcrypt/argon2).

### [LOW] Weak username validation enables stored injection in mailbox content
- **File**: `src/main/java/org/owasp/container/users/UserService.java:61-72`
- **CWE**: CWE-79
- **Evidence**:
```
.recipient(username)
...
"Hi " + username + ",\n\n"
```
- **Explanation**: The username is embedded unsanitized into email content that is stored in the mailbox and rendered to the recipient in the UI. A username containing HTML/JavaScript (e.g., `<script>alert(1)</script>`) is persisted via `addUser()` and later rendered in the mailbox view, resulting in stored XSS against whoever views that mailbox, depending on how the mailbox template renders the content.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via attacker-controlled parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-284 (Improper Access Control) / mass-assignment style parameter manipulation
- **Evidence**:
```java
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
- **Explanation**: The checks are only applied *if* the attacker submits parameters named `secQuestion0`/`secQuestion1`. An attacker performing account recovery (for user `1223445`) can simply omit both parameters and submit two other parameters (e.g. `secQuestion2=x&secQuestion3=y`) to satisfy the `size() == 2` guard at line 59. Both `containsKey` checks then short-circuit to false, all inner verification is skipped, and `verifyAccount` returns `true`, bypassing the knowledge-based authentication entirely and granting account access. The fix is to require that the exact expected keys are present (fail closed if missing) rather than conditionally validating optional parameters.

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
- **Explanation**: The query is built by concatenating user-controlled input. Although `username_login` is restricted to the literal value `Larry` (line 39), `password_login` is fully attacker-controlled and directly interpolated into the SQL string. An attacker can submit `password_login = ' OR '1'='1` (or `Larry' --` style payloads via comment truncation) to make the WHERE clause always true, bypass authentication, and retrieve the flag (`flags.getFlag(5)`) without knowing Larry's password. Despite using `prepareStatement`, no parameterization actually occurs. The fix is to use a `?` placeholder for both parameters and `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation allows weak public exponent (e=3)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The public exponent is chosen uniformly at random from {3, 5, 17, 257, 65537}. When `e=3` (or other small exponents) is selected, signatures/encryption become vulnerable to well-known attacks: RSA signature forgery via padding-less low-exponent attacks (e.g., Bergery/Dan Boneh-style forgery with `SHA256withRSA` PKCS#1 v1.5 padding where a signature `s` satisfying `s^e` over the encoded block can be crafted for small e without knowing the private key), and easier fault/lattice attacks. A 1-in-5 chance of generating keys with a critically weak exponent (e=3) is a concrete crypto misuse; the exponent should be fixed at 65537.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken cryptographic hash (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a cryptographically broken hash function. Any attacker who captures the returned hash can rapidly recover the preimage (rainbow tables / GPU brute force), defeating the intended protection. SHA-256 (already used elsewhere in this file) should be used instead.

### [MEDIUM] Hardcoded, trivially guessable secrets stored in session
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The "secrets" hashed and exposed via `/crypto/hashing/md5` and `/crypto/hashing/sha256` come from a fixed list of 5 well-known passwords. The hashes are immediately reversible (e.g. `5F4DCC3B5AA765D61D8327DEB882CF99` = "password"), so the challenge provides no real protection and leaks predictable values stored in the session. Note this is a deliberate teaching example (WebGoat lesson), which limits real-world impact.

### [LOW] Insecure randomness for secret selection
- **File**: `src/main/java/org/owasp/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure and is seeded predictably; combined with only 5 possible values, an attacker can enumerate all possible hash outputs. Use `SecureRandom` and a larger secret space. (Same pattern at line 55.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

This file is part of the WebGoat intentionally vulnerable training application; the "private key exposure" endpoint (`/crypto/signing/getprivate`) is the deliberate lesson design — it only returns the per-session key pair generated for the user's own session, not another user's key. The `completed` endpoint performs the modulus/signature check against the session's own key pair, and no injection, access-control, or crypto-misuse issue affecting real security is present in this code. (A minor robustness note: a missing session attribute would cause an NPE at line 60, which is a code-quality issue, not an exploitable vulnerability.)

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe deserialization of attacker-controlled user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The base64-decoded `token` request parameter is passed directly to `ObjectInputStream.readObject()` with no deserialization filter (no `ObjectInputFilter`, no allowlist). Any class on the application classpath can be instantiated during deserialization. In this application the `org.dummy.insecure.framework.VulnerableTaskHolder` gadget class is present, whose `readObject()` executes arbitrary commands — an attacker can supply a base64-encoded serialized gadget payload (e.g., `VulnerableTaskHolder` with a crafted command) to achieve remote code execution on the server. The type check on line 46 occurs **after** `readObject()`, so it provides no protection; the deserialization side effects already happened. Even in a deliberately vulnerable training lesson, this is a genuine RCE endpoint reachable by any authenticated user via `POST /InsecureDeserialization/task`.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs generated from a linear counter and current timestamp
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-340 (Predictably guessable identifiers)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are sequential: an attacker who obtains one valid session ID can compute the next IDs (`++id`) and pair them with nearby epoch-millisecond timestamps, brute-forcing other users' session identifiers. The 48-bit `java.util.Random` seed (itself not cryptographically secure) also makes the starting value recoverable from a couple of observed outputs. Combined with the bounded session queue, this enables session hijacking.

### [HIGH] Random unauthenticated auto-login creates authenticated sessions for arbitrary requests
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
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
- **Explanation**: On any request presenting an empty/unknown session ID, the provider authenticates the user ~25% of the time (`pr < 0.75` is negated) without any credentials. An attacker simply issuing repeated unauthenticated requests obtains a fully authenticated session, completely bypassing authentication.

### [MEDIUM] Non-thread-safe shared session queue with bounded size enables session collisions/eviction
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24,63-68`
- **CWE**: CWE-362 (Race Condition) / CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
...
if (sessions.size() >= MAX_SESSIONS) {
  sessions.remove();
}
return sessions.add(sessionId);
```
- **Explanation**: `LinkedList` is used from concurrent requests in an application-scoped bean without synchronization; concurrent `size()/remove()/add()` calls can corrupt the queue or evict/fail sessions incorrectly. The FIFO cap of 50 also expires active sessions merely by flooding new sessions, degrading session integrity.

### [LOW] Session validity check relies on `List.contains` equality without binding to user identity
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
- **Explanation**: Any session ID supplied by the client that happens to be present in the global queue is marked authenticated, with no binding to the client's identity or origin — any user presenting a leaked or guessed valid ID is fully authenticated.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — no authorization check on profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639
- **Evidence**:
```
@PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
public AttackResult completed(
    @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

  String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
  ...
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts an attacker-controlled `userId` path variable and never verifies it against the authenticated user (`authUserId`). Any authenticated user can PUT a profile for an arbitrary `userId`, and the profile `role` field is also taken directly from the request body, allowing a user to escalate privileges (e.g. set `role <= 1` with `color=red`) and modify other users' profiles. An attacker enumerates other user IDs and sends `PUT /IDOR/profile/{otherUserId}` with a crafted JSON body to modify or elevate that profile; the lesson comments even acknowledge the missing authorization check ("not checking for proper authorization").

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-65`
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
- **Explanation**: The `/IDOR/profile/{userId}` endpoint accepts an arbitrary, attacker-controlled `userId` path variable and constructs/returns the corresponding `UserProfile` without verifying that the authenticated session owner is authorized to view it. Any user who authenticates (e.g., as "tom") can iterate other user IDs in the URL and retrieve their profile data (returned in the response `output`), enabling unauthorized disclosure of other users' information. Even though this is a deliberately vulnerable WebGoat lesson endpoint, the code itself is an exploitable IDOR: the profile of user `2342388` is disclosed to any authenticated user who guesses/enumerates the ID.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing secret and password in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The JWT signing key and login password are hardcoded in the source. Anyone with access to the code (or the JAR) can forge arbitrary access tokens — including tokens with `admin: true` or any `user` claim — fully bypassing authentication and authorization for `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. The password is also case-insensitive for the username (`equalsIgnoreCase`), easing brute-force attempts.

### [MEDIUM] Expired access tokens accepted for refresh-token exchange
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When the access token is expired, the exception's claims are still trusted and used as the `user` identity for issuing new tokens. An attacker who has stolen an expired token plus a valid refresh token can mint fresh tokens indefinitely, extending session lifetime beyond intended expiry. Additionally, tokens are issued with the issued-at date 10 days in the future (line 71), which combined with no explicit expiry means tokens effectively never expire.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signed with a hardcoded dictionary word as secret key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is one of five hardcoded English words, Base64-encoded. An attacker can forge arbitrary tokens by brute-forcing the secret with a small dictionary (the challenge itself is solvable that way), enabling full token forgery — e.g., signing a claim with `username=WebGoat` at line 68–71 bypasses the check entirely. Severity is somewhat contextual since this is an intentionally vulnerable lesson, but the key material would be trivially compromised in any real deployment.

### [MEDIUM] Insecure random selection of signing key (`new Random()`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Weak Pseudo-Random Number Generator)
- **Evidence**:
```
new Random().nextInt(SECRETS.length)
```
- **Explanation**: `java.util.Random` is predictable from its seed; an attacker who can observe outputs or knows the startup time can determine which of the five secrets was chosen, weakening the key-selection entropy. Combined with the small hardcoded pool, this makes the effective key space negligible.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded weak JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The HMAC secret is a constant derivable from the publicly known string "victory" (and is literally in the source). Anyone can forge arbitrary JWTs, including a token with `admin=true`, and then call `resetVotes` (line 194–208) or impersonate any user. Signing keys must be generated per-deployment and kept secret.

### [MEDIUM] Broken username validation via substring check
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-289
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"`, so any user name that is a *substring* is accepted — e.g. `"om"`, `"erJerr"`, `"Sylvester"`. An attacker can log in as a partial/nonexistent identity, and the forged identity is then trusted by `getVotes` and `vote` (lines 144, 180) which repeat the same flawed check. Validation should compare against an exact list of users.

### [MEDIUM] JWT has no expiration and issuedAt set in the future
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613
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
- **Explanation**: No `setExpiration` is set, so tokens never expire; additionally `issuedAt` is set 10 days in the future. A stolen cookie remains valid indefinitely (compounded by the hardcoded key allowing unlimited token forging). Tokens should carry a short-lived `exp` claim and be validated.

### [LOW] Session cookie set without HttpOnly/Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie lacks `HttpOnly` and `Secure`, so it is readable by JavaScript (enabling theft via XSS) and may be transmitted over plaintext HTTP.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via JWT `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
"SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` header from the attacker-supplied JWT is concatenated directly into the SQL query executed on lines 71–79. An attacker crafting a token can set `kid` to e.g. `x' UNION SELECT 'base64key' -- ` to control which signing key the parser resolves, allowing them to sign the token with a key of their choice (e.g. an HS256 key they pick), then forge a claim with `username: "Tom"` to pass the check on line 95. Error messages from the database are also echoed back to the user (line 88), enabling error-based SQL injection data extraction. Impact: signature bypass/forgeries and database data exposure. The fix is to use a `PreparedStatement` with a bound parameter and reject unexpected `kid` values.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Secret credential written to logs (CWE-532)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:29-34`
- **CWE**: CWE-532
- **Evidence**:
```
public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
}
```
- **Explanation**: The admin password is generated at startup and written to the application log (base64-encoded, which is trivially reversible). Any attacker or low-privileged user who can read application logs (log aggregation systems, support tooling, shared log files) can recover the password and authenticate as the Admin user via `/LogSpoofing/log-bleeding`. Secrets should never be logged; only an ephemeral reference (e.g., hash) should be logged if needed for verification.

Note: given the class name and WebGoat context this may be an intentional lesson fixture, but as reviewed standalone it is a genuine credential-exposure weakness.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unsanitized user input echoed in response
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
- **Explanation**: The attacker-supplied `username` is converted into HTML (`\n` → `<br/>`) and echoed back verbatim in the response `output`. The blocklist only checks for `<p>` and `<div>`, so an attacker can submit e.g. `admin\n<img src=x onerror=alert(document.cookie)>`, which passes the checks (the `<br/>` precedes "admin" and no `<p>`/`<div>` is present) and is rendered in the victim's browser, executing arbitrary JavaScript in the WebGoat origin. Additionally, injecting `<br/>` into log entries is the log-forging/spoofing vector itself (CWE-117) — the code deliberately converts newlines to HTML break tags that would be embedded in rendered logs, allowing an attacker to forge log lines (e.g., fake "admin logged in successfully" entries), misleading log reviewers and defeating log-based forensics.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing — unsalted-fast digest with predictable static salt (SHA-256, not a KDF)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33-35`
- **CWE**: CWE-916 (also CWE-327)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Passwords are hashed with a single fast SHA-256 pass using a static, predictable salt. If the resulting `userHash` values are exposed (this class exists to display user attributes to admins), attackers can brute-force the underlying passwords at GPU speeds, since no slow KDF (bcrypt/PBKDF2/Argon2) or per-user random salt is used.

### [HIGH] Exposure of password-derived hash through a "display" DTO
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18-25`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
private String userHash;
...
this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: The class is explicitly intended for displaying user attributes (`@Getter` exposes all fields). Deriving and exposing a deterministic, unsalted-fast hash of the user's actual password through an admin-facing display object leaks credential-equivalent material to anyone who can access the endpoint that renders these users, enabling offline password cracking.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded static password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: Static, hardcoded salt values are used for password hashing. Since the salts are fixed and shipped in the source, any password hashes produced with them are susceptible to offline precomputation/rainbow-table attacks, and identical passwords across users yield identical hashes. Note: given the variable naming ("DeliberatelyInsecure"), this appears intentional for the OWASP WebGoat training lesson; in production code this pattern must be replaced with per-user random salts (or a proper adaptive hashing algorithm such as bcrypt/Argon2, which embed salts automatically).

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-862
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() { ... }

@GetMapping(path = {"access-control/users"}, consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: Both GET endpoints on `/access-control/users` return all users with no role/authorization check (unlike `usersFixed`, which verifies `isAdmin()`). Any authenticated (or possibly anonymous) user can enumerate all accounts. `DisplayUser` is constructed with the password salt, exposing sensitive credential material (CWE-200) to non-privileged users.

### [HIGH] Unauthenticated/unauthorized user creation endpoint allows privilege escalation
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
- **Explanation**: The POST endpoint accepts an arbitrary `User` object directly from the request body and persists it without any authorization check or server-side role assignment. An attacker can POST a JSON body with `"role": "admin"` (or equivalent field) to `/access-control/users` and create an admin account — broken access control combined with mass assignment (CWE-915). It also maps to the "fixed" path `users-admin-fix`, bypassing the intent of the restricted endpoint.

### [LOW] Errors swallowed and null returned on save failure
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:85-88`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception ex) {
  log.error("Error creating new User", ex);
  return null;
}
```
- **Explanation**: The catch block logs the full exception (which may leak stack traces/internal details to logs) and returns HTTP 200 with a `null` body, hiding failures from the client and returning an inconsistent API response.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via unvalidated user-supplied URL
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19-21`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is concatenated directly into a Spring redirect view with no validation of scheme or host. An attacker can craft a link such as `https://<trusted-webgoat-host>/OpenRedirect/realRedirect?url=https://evil.example.com` that, when clicked by a victim, issues a 302 redirect to an attacker-controlled domain. Because the redirect originates from a trusted host, this enables reliable phishing, credential harvesting, and OAuth/open-id redirect_abuse (e.g., stealing authorization codes if used in an SSO flow). Even though this endpoint is intentionally part of the WebGoat lesson, the code as shown constitutes a genuine unauthenticated open redirect with no access control restricting who can trigger it. Mitigation: validate the target against an allowlist of trusted hosts/paths before redirecting.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

The shown controller delegates all logic (`execute`, `getProfilePicture`) to `ProfileUploadBase`, which is not provided. No exploitable sink (file write, path construction, etc.) is visible in this file itself; any path-traversal weakness would reside in the parent class, not here.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in file upload destination (`fullName`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is user-controlled and is used unvalidated as the target file name. A value such as `../../../../../etc/webgoat.txt` (or on Windows `..\..\secret.jsp` planted in a web-served directory) escapes the user's upload directory, allowing arbitrary file write/overwrite anywhere the application process can reach. The traversal detection in `attemptWasMade` only influences the lesson result; it does not block the write — the copy happens regardless, so exploitation succeeds before any check.

### [HIGH] Path traversal in user-controlled directory name (`username`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70` (and line 103)
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is concatenated into the directory path without sanitization. A crafted username (e.g. containing `../`) makes `deleteRecursively` wipe arbitrary directories under the WebGoat home directory (destructive path traversal), and the same tainted path is later used in `getProfilePictureAsBase64` (line 103), allowing reading arbitrary directories and returning file contents to the attacker via the profile picture endpoint.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Ineffective path traversal sanitization (blacklist filtering)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (and CWE-184 for the incomplete blacklist approach)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single naive `replace("../", "")` on the user-supplied `fullName`. This blacklist filter is trivially bypassable: a payload like `....//....//etc/passwd` becomes `../../etc/passwd` after the `../` substring is removed (the classic "....//" trick). Nested sequences such as `..././` or `..%2f` variants on downstream decoding also work. Since the filtered name is passed to `execute()` which ultimately writes/reads files under the upload directory, an attacker can traverse out of the intended directory to overwrite or read arbitrary files accessible to the application. Correct mitigation is canonicalization plus validation of the resolved path (e.g., `Path.normalize()` and verifying it startsWith the base directory), not string replacement.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded characters in `id` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94-101`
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
- **Explanation**: The blocklist checks the *raw* query string for `..` and `/`, but `request.getParameter("id")` returns the *URL-decoded* value. An attacker sends `?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` (or `%2e%2e%2ffoo`), which bypasses the filter while decoding to `../../path-traversal-secret`, so `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended directory. The file contents are then returned in the HTTP response (lines 104-112), enabling arbitrary file read from the server (e.g., `../../etc/passwd`, configuration files with secrets). This is exploitable by any authenticated user without any privilege.

### [MEDIUM] Directory listing disclosure via error path in `getProfilePicture`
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
- **Explanation**: When the requested file does not exist, the full comma-separated listing of the (attacker-influenced, possibly traversed) parent directory is returned in the response body. An attacker combined with the traversal bypass above can enumerate directory contents anywhere on the filesystem, aiding further exploitation (discovering config files, secret paths, uploaded files of other users).

### [LOW] Reflects unsanitized user input in `Location` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:111,115`
- **CWE**: CWE-113
- **Evidence**:
```java
.location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
```
- **Explanation**: The `id` value (post-decoding) is concatenated into the `Location` response header without encoding. Because `URI` construction rejects some characters, exploitation is limited, but CR/LF-derived values that survive parsing could enable HTTP response splitting/header injection. Practical impact is constrained, hence LOW severity.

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
- **Explanation**: Entry names from the uploaded ZIP are used directly to build the destination path without normalization or containment checks. An entry named `../../../../../etc/cron.d/evil` (or `..\..\..\` on Windows) resolves outside `tmpZipDirectory`, allowing an authenticated attacker to overwrite arbitrary files writable by the server process with attacker-controlled content (e.g., webshell in the webroot, cron job, SSH keys, or WebGoat's own classpath JARs for remote code execution). The fix is to verify the canonical path of `f` starts with `tmpZipDirectory.toRealPath()` before extraction. Related: line 72 also writes the upload using the raw `file.getOriginalFilename()`, which may itself contain traversal sequences.

### [MEDIUM] Path traversal via attacker-controlled multipart filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-23
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `getOriginalFilename()` is fully controlled by the client. A filename like `../../evil.zip` (or an absolute path such as `/tmp/x.zip` — though on Unix `resolve` with absolute path may still escape depending on tmp dir location) escapes the temporary directory, allowing the attacker to overwrite arbitrary files with the ZIP contents, e.g. corrupting application or system files writable by the service account. Use `Paths.get(filename).getFileName()` to strip path components before writing.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable session cookie (no signature/encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-98`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-565
- **Evidence**:
```java
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
    }
```
- **Explanation**: The `spoof_auth` cookie is the sole authentication credential for `cookieLoginFlow`. `EncDec.decode` is a reversible encoding (Base64-style, per `encoders.EncDec`) with no cryptographic signature, MAC, or server-side session validation. An attacker who knows the encoding scheme (or who captures one cookie, e.g. their own `webgoat` cookie via line 80 which echoes the full encoded value back to the client) can simply re-encode the username `tom` and set the cookie to authenticate as user `tom` without knowing his password. Cookie values at lines 73-80 are also echoed in output, leaking the encoding format to the client. Note: this is intentional in WebGoat (it is the lesson objective), but as standalone code it constitutes a full authentication-bypass flaw.

### [LOW] Hardcoded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Passwords (`webgoat`, `admin`, `apasswordfortom`) are stored in plaintext, hardcoded in source, and compared with a non-constant-time `equals`. Anyone with access to the binary/source learns valid credentials, and the user store cannot be rotated or secured.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Custom reversible "encoding" used in place of encryption for cookie values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
...
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: The "SALT" is not a secret key — it is merely a fixed (per-deployment) suffix appended to the value, and the whole scheme is just `base64(hex(reverse(value + salt)))`, all fully reversible transformations. An attacker who receives a single encoded cookie for a known value can immediately derive the salt: reverse the decoded string and strip the known prefix (or simply decode one cookie and read the 10 trailing characters). They can then forge valid encoded cookies for **any** value of their choosing, e.g. spoofing another user's identity in the cookie. Confidentiality/integrity of the cookie relies entirely on the obscurity of an algorithm with no secret material, which is Kerckhoffs-violating broken crypto. Since cookie values are typically attacker-visible by design, arbitrary cookie forgery is trivially exploitable.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied `userid_6a` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery()`. An attacker can break out of the string literal (e.g. `Smith' UNION SELECT ... --`) to read arbitrary table data (passwords, cookies from `user_system_data`) or manipulate query logic. Full SQL injection impact: data exfiltration from the database and, depending on DB privileges, stacked-query attacks. The code should use a `PreparedStatement` with a bound parameter. (Intentional in WebGoat as a lesson, but it is a real injection sink.)

### [LOW] Verbose error messages returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:58-59, 90`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: Raw exception messages (including the full constructed SQL query and DB error details) are returned in the HTTP response, aiding attackers in fingerprinting the database and refining injections. Return a generic error instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in user-supplied `action_string`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The HTTP parameter `action_string` is concatenated directly into the SQL query and executed via a `Statement`. An attacker can inject arbitrary SQL (e.g. `%' OR '1'='1`, or stack a `DROP TABLE access_log` depending on driver support), enabling data exfiltration from the database, authentication bypass, or data destruction. Use a `PreparedStatement` with parameterized `LIKE` values instead. Additionally, raw `SQLException` messages (lines 79, 91) are echoed to the response, leaking database internals that facilitate further exploitation (CWE-209).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, the `userid` parameter (`accountName`, bound to the `userid` request parameter) is concatenated directly into the SQL string instead of being passed as a bind parameter. An attacker can supply `userid = "1 or 1=1 --"` (or any crafted SQL) to alter the query logic, dump arbitrary rows from `user_data`, or use stacked/UNION payloads depending on the driver. Only `login_count` is safely parameterized; the parameterization is ineffective for the injected value, defeating the purpose of using the prepared statement.

### [LOW] Reflected XSS via unsanitized echo of user input in error/output messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` (and the query string containing the raw `accountName`) is embedded unescaped into HTML output (`<br> Your query was: ...`). Since `accountName` is concatenated into `queryString` and the echoed string is rendered as HTML by the client, an attacker who can induce a victim to submit a crafted `userid` (e.g., `<img src=x onerror=alert(1)> --`) gets arbitrary JavaScript executed in the victim's browser in the application's origin.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string concatenation in user-controlled query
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
- **Explanation**: `name` and `auth_tan` come directly from HTTP POST parameters and are concatenated into the SQL statement. An attacker can break out of the string literal (e.g., `name=' OR '1'='1' --`) to bypass authentication checks and dump all rows (and potentially stack additional statements depending on driver configuration). Impact: full confidentiality/integrity compromise of the underlying database. Use `PreparedStatement` with bound parameters.

### [LOW] Second-order SQL injection in logging query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-142`
- **CWE**: CWE-89
- **Evidence**:
```java
action = action.replace('\'', '"');
...
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
statement.executeUpdate(logQuery);
```
- **Explanation**: The apostrophe replacement mitigates direct injection but is an incomplete sanitizer approach; quotes are neutralized rather than escaped, corrupting data and leaving the pattern fragile. Use a `PreparedStatement` for the log insert.

### [MEDIUM] Reflected XSS via unsanitized database output and exception messages
- **File**: `src/main/java/org/owasp/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118,89`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Database values (which an attacker can control via the SQL injection above, e.g., a UNION SELECT payload) and raw exception messages are rendered into HTML without encoding, enabling stored/reflected XSS in the victim's browser. Escape output or rely on safe templating.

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
- **Explanation**: `name` and `auth_tan` come from an unauthenticated-by-default HTTP POST parameter and are concatenated directly into a SQL statement executed on a live transactional connection. An attacker can inject arbitrary SQL (e.g., `name='; UPDATE employees SET salary=999999 WHERE auth_tan='3SL99A'--`), modifying data across the whole database (the statement runs with auto-commit disabled, so UPDATEs inside the injected batch apply to the same transaction/commit path). Beyond defeating the lesson, this pattern against a real backend enables data exfiltration/modification and, depending on driver config, stacked queries. The fix is PreparedStatement with parameter binding.

### [LOW] Reflected error message may enable XSS
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Attacker-controlled input embedded in the SQL (e.g., crafted injection payloads) can surface in the SQL exception message, which is echoed unescaped into the response output. An attacker can craft a payload whose SQL error contains HTML/JavaScript (e.g., via quoted special characters reflected in the message), leading to reflected XSS when rendered in the victim's browser. Output should be HTML-encoded.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML with XStream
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
- **Explanation**: User-controlled `payload` from the request is deserialized by XStream with no security framework configured (no `XStream.addPermission`/`allowTypes` allowlist, no `setupDefaultSecurity()`). XStream unmarshalling of attacker-supplied XML enables arbitrary object instantiation, which historically leads to remote code execution (e.g. CVE-2013-7285 via `ProcessBuilder`, or dynamic-proxy-based RCE gadgets). The code even acknowledges this class of attack in the comment at lines 49–50. An attacker can POST a crafted XML payload to `/VulnerableComponents/attack1` achieving RCE on the server. This is intentional for the lesson, but in a security audit it is an exploitable insecure-deserialization vulnerability.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS — unsanitized user input rendered into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79 (improper neutralization of input during web page generation; reflected via CWE-80)
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The request parameter `field1` is concatenated directly into an HTML string and returned in the response `output` without any output encoding or sanitization. Any input other than the exact `<script>alert(...)</script>` pattern checked by `XSS_PATTERN` (e.g. `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or `<script>alert(1)</script>` with attribute-based evasion) is reflected verbatim, allowing an attacker who crafts or tricks a victim into requesting the `/CrossSiteScripting/attack5a` endpoint with a malicious `field1` to execute arbitrary JavaScript in the victim's browser session (session theft, defacement, actions on behalf of the victim). While this is an intentional XSS lesson, the reflection is real and unencoded; the only mitigating control is the narrow blacklist regex, which is trivially bypassed.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in blind file-read endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The user-controlled request body `commentStr` is passed to `comments.parseXml(..., false)`, where the `false` flag (per the companion lesson code) means external entities are *not* disabled — the XML parser is created without disabling DTDs/external entities (no `disallow-doctype-decl`, no `external-general-entities = false` on the `DocumentBuilderFactory`). An attacker submits a crafted XML comment containing an external entity such as `<!ENTITY xxe SYSTEM "file:///...">` referencing a local file. When parsed, the entity is resolved and its contents (e.g., via an OOB channel to the attacker's server or echoed through `comment.getText()`) are extracted, enabling local file disclosure / SSRF. This is the exploit path for the blind XXE lesson: the parser resolves external entities from fully attacker-supplied XML with no entity restrictions.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XXE: external entity resolution left enabled when security flag is false
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:73-79`
- **CWE**: CWE-611
- **Evidence**:
```
      // TODO fix me disabled for now.
      if (securityEnabled) {
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
      }

      var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: When `securityEnabled` is false (the default vulnerable lesson path), the XMLInputFactory retains default settings allowing DTDs and external entities. User-supplied XML is parsed directly from the request, so an attacker can submit a comment containing a DOCTYPE with an external entity (e.g. `file:///etc/passwd` or `http://internal/...`) and exfiltrate the resolved content through the returned/echoed comment, or perform SSRF/file disclosure.

### [MEDIUM] Unbounded unchecked user XML stored in shared static state (DoS / memory exhaustion)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:33-34, 88-89`
- **CWE**: CWE-770
- **Evidence**:
```
  private static final Comments comments = new Comments();
  private static final Map<WebGoatUser, Comments> userComments = new HashMap<>();
...
      if (visibleForAllUsers) {
        comments.add(comment);
```
- **Explanation**: The singleton cache accumulates arbitrarily many attacker-controlled comments with no size/count limit and no eviction, allowing any authenticated user to exhaust server memory (also amplified by XXE entity expansion / billion-laughs while parsing unbounded XML in `parseXml`).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via intentionally insecure XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The user-controlled request body (`commentStr`) is parsed as XML with the second argument `false`, which (in WebGoat's `CommentsCache.parseXml`) disables secure processing / DTD restrictions. An attacker can submit a Content-Type of `application/xml` with a DTD defining external entities (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) and have the file contents reflected back in the comment text, enabling local file disclosure and potential SSRF via `http://` entities.

### [LOW] Verbatim exception stack trace returned in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: The full stack trace of a parsing exception is included in the HTTP response, leaking internal implementation details (class names, file paths, library versions) that help an attacker map the application internals.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in XML parsing endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary user-supplied XML document and parses it with external entity/DTF processing enabled (the `false` flag disables secure processing, as confirmed by the lesson's own sample DTD served at `/xxe/sampledtd`, which uses `file:` and external `http:` SYSTEM entities). An attacker can submit XML containing an external entity such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">` to read local files from the server, perform SSRF against internal services (e.g., `http://169.254.169.254/`), or cause denial of service via entity expansion ("billion laughs"). The exfiltrated content is reflected back to the attacker: on error the raw exception stack trace is returned, and on success the parsed comment text is stored and rendered, leaking file contents into the comment output. The fix is to disallow DTDs/external entities in `CommentsCache.parseXml` regardless of the flag.

### [MEDIUM] Verbose exception stack trace returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the attacker-controlled XML (parser errors, file-not-found from entity resolution, etc.) is serialized as a full stack trace and returned in the HTTP response. This discloses internal class names, file system paths, library versions, and the results of internal operations (e.g., differences between `FileNotFoundException` messages reveal whether a probed local file exists), aiding reconnaissance for further attacks.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via unsanitized multipart filename allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The client-supplied `originalFilename` is resolved against the user's directory without any normalization or basename sanitization. An attacker can set the filename to e.g. `../../otheruser/evil.jsp` or `../../../../tmp/evil.sh` (multipart filenames are fully attacker-controlled). `Path.resolve` keeps `..` segments, so `Files.copy` writes — and `Files.deleteIfExists` can delete — arbitrary files outside the intended upload directory (with the web application's privileges). Impact includes overwriting other users' uploaded files, writing into web-served or config locations, and denial of service through deletion of arbitrary files.

### [LOW] Server filesystem path disclosure endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
- **CWE**: CWE-200
- **Evidence**:
```
@RequestMapping(path = "/file-server-location", ...)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: This endpoint returns the server's configured file storage directory to any caller, leaking absolute filesystem paths of the deployment host. This facilitates targeting of the path-traversal upload above and other filesystem-based attacks.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Uploaded files served to any user without access control
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-862
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The static resource handler maps the entire URL tree `/files/**` directly to the shared file-server directory (`webwolf.fileserver.location`). Files uploaded by one user (e.g., mail-attachment or file-upload payloads stored there) are retrievable by any visitor, including unauthenticated ones — `UserInterceptor` only attaches user context and does not authorize per-file access. An attacker can enumerate/download other users' uploaded files by guessing their names (e.g., `/files/<username>/...`), leading to disclosure of sensitive uploaded content.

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
- **Explanation**: Using `NoOpPasswordEncoder` means passwords are stored and matched in plaintext. Any database read access (backup leak, SQL injection elsewhere) exposes all user credentials verbatim. Replace with BCrypt/Argon2.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With form-based cookie session authentication and CSRF disabled, an attacker can forge cross-site requests (e.g., POST `/files`, `/requests` are even permitAll) using the victim's authenticated session, enabling state-changing actions without consent.

### [MEDIUM] Unauthenticated file upload and exposure of uploaded files
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-434 / CWE-862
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
- **Explanation**: Anyone can upload files via unauthenticated POST to `/files` and read any files under `/files/**` and `/fileupload/**` without authentication. This enables abuse of the server as a malware/phishing host and may expose other users' uploaded (e.g., password-reset related) files.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [LOW] Default keystore password hardcoded
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: If the environment variable is not set, the TLS keystore is opened with the well-known default password `password`, allowing anyone who obtains the bundled keystore (e.g. from the shipped JAR) to extract the private key and impersonate the server. Also `server.ssl.enabled` defaults to `false` (line 16), so TLS is off by default — credentials transmitted over plain HTTP. Both weaken transport security when deployment doesn't override them.

### [MEDIUM] Actuator endpoints `env` and `configprops` exposed with full details
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints over the web discloses configuration internals including secrets (datasource URL, OAuth client settings, keystore password if overridden via env). With `show-details=always`, health details are shown to unauthenticated users, aiding reconnaissance and potentially leaking sensitive properties.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Full Java stack traces are returned to clients on errors, leaking internal class names, library versions, file paths, and sometimes parameter values — useful for attackers to fingerprint the stack and find known vulnerabilities.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [LOW] Hardcoded secret in client-side code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for user Jerry is hardcoded in JavaScript served to the browser, so anyone can extract it from page source and authenticate as Jerry.

### [LOW] Tokens stored in localStorage (XSS-stealable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-522
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are stored in localStorage, readable by any injected script; an XSS vulnerability lets an attacker steal both tokens including the long-lived refresh token, enabling persistent session hijacking.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via server response rendered with `.html()`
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
- **Explanation**: `feedback` and `output` come from the server-side response to the submitted attack form and are inserted into the DOM unsanitized via `.html()`. Any lesson endpoint that reflects user-controlled input in its output/feedback (which is common — many WebGoat assignments echo submitted values, e.g. reflected XSS lessons, string interpolation, HTML-rendered results) results in attacker-controlled script execution in the user's browser. Additionally, `removeSlashesFromJSON` (line 164-168) blindly strips backslashes (`\\n` → `n`, `\\"` → `"`), corrupting legitimate escaping and enabling payload reconstruction that was escaped by the server. Impact: session/cookie theft, CSRF token leakage, and arbitrary actions in the application context.

### [HIGH] Arbitrary JavaScript execution driven by attacker-controllable HTML attributes
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-79
- **Evidence**:
```
var prepareDataFunctionName = $(curForm).attr('prepareData');
var callbackFunctionName = $(curForm).attr('callback');
...
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
...
var callbackFunction = (typeof webgoat.customjs[callbackFunctionName] === 'function') ? webgoat.customjs[callbackFunctionName] : function () {};
```
- **Explanation**: The JS callback invoked on form submission is selected by the `prepareData`/`callback`/`successCallback`/`failureCallback`/`informationalCallback` attributes of the `<form>` element, which is rendered from lesson HTML content. If an attacker can inject HTML into lesson content (e.g., via stored lesson content, XSS in a lesson editor, or through the lesson-definition injection vectors this framework exposes), they control which function runs on `webgoat.customjs`. While the check limits execution to existing functions, any globally exposed prototype function reachable as `webgoat.customjs.x` (or via prototype pollution of `webgoat.customjs`) can be invoked with attacker-controlled arguments, turning content injection into direct code execution.
