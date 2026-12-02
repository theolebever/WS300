
## .github/workflows/build.yml

### [MEDIUM] Missing explicit `permissions:` block for GITHUB_TOKEN in CI workflow
- **File**: `.github/workflows/build.yml:14`
- **CWE**: CWE-732
- **Evidence**:
```
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
        steps:
```
- **Explanation**: The workflow defines no top-level `permissions:` (or per-job) block, so the `GITHUB_TOKEN` receives the repository/organization default permissions, which are often read/write. Because the workflow triggers on `pull_request` (untrusted fork code) and runs `mvn --no-transfer-progress verify` (line 47) on that code, a malicious PR can execute arbitrary build scripts/plugins that use the token — e.g., pushing commits, modifying releases/artifacts, or abusing any write scope granted by defaults. Setting `permissions: contents: read` at the top level and per-job would eliminate this.

### [LOW] Third-party actions referenced by mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
-   uses: actions/checkout@v7
...
-   uses: pre-commit/action@v3.0.1
-   uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: Actions are referenced by mutable major/minor tags (`@v7`, `@v3.0.1`, `@v1.2.0`, and `@v7` for setup-python on line 21). A compromised or re-tagged upstream action (or its compromised release) would silently execute attacker-controlled code in this workflow, which runs untrusted PR builds and holds the `GITHUB_TOKEN`. Pinning each action to an immutable commit SHA would prevent silent supply-chain substitution.

### [LOW] Untrusted PR code executed in CI with implicit token/secrets context
- **File**: `.github/workflows/build.yml:33`
- **CWE**: CWE-94
- **Evidence**:
```
-   name: Build with Maven
  run: mvn --no-transfer-progress verify
```
- **Explanation**: The `build` job (`pull_request` trigger, line 3) runs `mvn verify` on attacker-controlled source and build configuration from fork PRs. Maven plugins and build scripts in a PR can execute arbitrary code during the build. While `pull_request` (not `pull_request_target`) avoids secret exposure to forks, the code still runs in the same job context where the default/implicit token is present and Maven caches (`cache: 'maven'`, line 45) are written/restored across runs — allowing a malicious PR to poison or exfiltrate cache and to leverage the token per the finding above. Running PRs with `pull_request` plus restricted `permissions:` and cache isolation reduces, but does not eliminate, this risk; at minimum the missing `permissions:` block must be fixed.

## .github/workflows/release.yml

### [HIGH] Expression/script injection via attacker-influenced tag name in release workflow
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
...
            mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `github.ref_name` (the pushed tag) is interpolated directly into the `run:` script before the shell executes it. Git refnames permit `$`, `(`, `)`, `&`, `` ` ``, `;`, and other shell metacharacters, so a crafted tag (e.g. `v$(<payload>)`) causes the injected text to be evaluated as shell during the "Set labels" step. That step runs after `actions/checkout`, which persists the `GITHUB_TOKEN` in the git config on disk, so the payload can exfiltrate it (and run any command with the job's filesystem/network access) before the release/Docker steps use it; downstream steps like `versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}` and the release/Docker tags re-interpolate the same attacker-influenced value. Note the impact requires tag-push (write) access to the repository, but tags are pushable by any collaborator and the release pipeline ships artifacts to public registries. Fix by never interpolating `github.ref_name`/env values into `run:`; validate the tag (e.g. `^v[0-9]+\.[0-9]+\.[0-9]+$`) or pass values via properly-quoted env vars and reference them as `"${VAR}"`/`"$ENV_VAR"` only.

### [MEDIUM] Release pipeline uses mutable-tag action references instead of immutable commit SHAs
- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-829
- **Evidence**:
```
        - uses: actions/checkout@v7
...
        - uses: softprops/action-gh-release@v3
        - uses: docker/setup-qemu-action@v4.2.0
        - uses: docker/setup-buildx-action@v4
        - uses: docker/login-action@v4.7.0
        - uses: docker/build-push-action@v7.3.0
```
- **Explanation**: Actions in a release workflow that holds `GITHUB_TOKEN`, `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN`, pushes to public registries and opens PRs/commits on `main` are all referenced by mutable version tags rather than pinned to full commit SHAs (or signed releases with verification). If any of these upstream actions (or their maintainers/repo access) were compromised or moved, the release pipeline could be hijacked to exfiltrate secrets or publish tampered artifacts. Pin every third-party action to a full commit SHA (with a comment showing the tag), and use the same for `devops-infra/action-commit-push@v1.5.0` / `devops-infra/action-pull-request@v1.4.0` in the `new_version` job.

## Dockerfile

_No vulnerabilities found._

## pom.xml

_No vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Command injection via insecure Java deserialization and shell exec
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command), CWE-502 (Deserialization of Untrusted Data)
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
- **Explanation**: Any object of this class (or any attacker-controlled serialized payload containing this class's serialized state) deserialized by the application triggers `readObject`, which unserializes attacker-controlled `taskAction` and passes it directly to `Runtime.exec`. The only guard is a prefix check (`sleep`/`ping`) and a length limit (<22 chars), which is trivially bypassable (e.g., via whitespace/argument manipulation or other allowed short commands, and bypassed entirely if an attacker can reach the exec path with a different prefix in an environment where the prefix check can be circumvented). Since deserialization can be triggered through attacker-supplied serialized input, an attacker can achieve arbitrary command execution on the host running the application, leading to full compromise of the host, data theft, and follow-on attacks.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing request (login, form posts, mail sending, admin actions) can be triggered by a cross-site page using the victim's ambient session, allowing forced actions without the user's intent.

### [HIGH] No authentication encoding for passwords (plaintext password encoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97-99`
- **CWE**: CWE-327 / CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored/compared in plaintext. Any leakage of the credential store, verbose logs, or user-details repository exposes all credentials in clear form, and offline verification can be done trivially.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's default headers removes X-Frame-Options / Content-Security-Policy / X-Content-Type-Options / Strict-Transport-Security, enabling clickjacking, MIME-sniffing, and other header-protected attacks.

### [MEDIUM] Actuator endpoints exposed to anonymous users
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```
"/registration",
"/register.mvc",
"/actuator/**")
.permitAll()
```
- **Explanation**: All `/actuator/**` endpoints (health, env, beans, mappings, etc.) are permitted without authentication. Depending on which actuator endpoints are exposed, this leaks application configuration, environment variables, and internal structure, which can aid further attacks.

### [MEDIUM] Mailbox POST endpoint permitted without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: Unauthenticated POST to `/mail` lets any remote party send mail (or otherwise trigger mail-delivery side effects) without a session, allowing unauthorized message injection / abuse of the mail service.

### [LOW] Logout only deletes JSESSIONID cookie without server-side invalidation guarantees
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:70`
- **CWE**: CWE-613
- **Evidence**:
```
.logout(logout -> logout.deleteCookies("JSESSIONID").invalidateHttpSession(true))
```
- **Explanation**: The configuration relies on cookie deletion and session invalidation, but does not explicitly migrate the session or clear other session-related state; any auxiliary cookies (e.g., OAuth/OIDC state cookies) are not explicitly removed, so stale session-related tokens may persist.

Note: this repository is WebGoat, an intentionally vulnerable training application, so several of the items above are deliberate teaching features rather than defects in a production deployment. They are reported per the review criteria as present-in-code weaknesses.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated destructive delete of all mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:69`
- **CWE**: CWE-862
- **Evidence**:
```
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: `DELETE /mail` performs an unscoped `deleteAll()` with no authentication check and no authorization check. Any client (including unauthenticated users) can wipe every stored email across all recipients, permanently destroying mailbox data. The method never even reads the `authentication` argument, so there is no way to restrict deletion to the caller's own mail.

### [MEDIUM] Unauthenticated arbitrary email injection into any recipient's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60`
- **CWE**: CWE-284
- **Evidence**:
```
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    // time is @JsonIgnore (server-controlled). Stamp the receipt time here: Spring Boot 4 / Jackson
    // 3 deserializes via the all-args constructor, which bypasses the field's default initializer.
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The endpoint accepts an attacker-controlled `Email` payload with no authentication or input validation, then persists it verbatim. Anyone can submit a message addressed to any recipient (e.g., another user's mailbox), injecting arbitrary content (subject, body, recipient) into that mailbox — a spam/spoofing/content-injection vector into other users' views, which may later be rendered.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection in schema creation via unsanitized username

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
private void createLessonsForUser(WebGoatUser webGoatUser) {
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
    flywayLessons.apply(webGoatUser.getUsername()).migrate();
}
```
- **Explanation**: The username is concatenated directly into a raw DDL statement without any escaping or validation. A username containing a double-quote character (e.g. `x"; DROP SCHEMA something; --`) breaks out of the quoted identifier and executes arbitrary SQL via the JDBC driver. This is reachable through the registration/addUser flow (and any code path creating a user), allowing an attacker to create, alter, or drop schemas and run arbitrary statements with the database account's privileges. Usernames should be validated against a strict allowlist (e.g., `^[A-Za-z0-9_]+$`) or identifiers should be safely parameterized/quoted rather than string-concatenated.

I did not flag the plain-text password storage: the Javadoc explicitly documents that WebGoat uses `NoOpPasswordEncoder` intentionally, and WebGoat is an intentionally vulnerable training application, so that is a designed behavior rather than an incidental flaw.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication/account verification bypass via non-required security-question answers
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication / credential verification bypass) — also CWE-203 (Observable behavior differences)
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
- **Explanation**: Each check is guarded by `submittedQuestions.containsKey(...)`, so any required security question that is *absent* from the submitted map is never validated. An attacker can submit exactly two entries — e.g. only `secQuestion0` with the correct value ("Dr. Watson") plus an arbitrary extra key/value — satisfying the size-equality check while never triggering any rejection branch, and `verifyAccount` returns `true` (account verified) without ever answering `secQuestion1`. The `userId` parameter is also ignored (the hardcoded `verifyUserId` store is always used), so the check cannot be tied to the caller's identity. Net effect: an account-verification check is bypassed, granting unauthorized access. Note this matches WebGoat's intentionally vulnerable "authbypass" lesson, but it is a real logic flaw in the code as shown.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [SEVERITY] SQL Injection via string-concatenated PreparedStatement query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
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
- **Explanation**: The username and password are concatenated directly into the SQL string before being passed to `prepareStatement`, so the prepared-statement parameterization never protects the values. Although the username is checked against "Larry", the `password_login` parameter is attacker-controlled and unescaped. An attacker can submit a payload such as `' OR '1'='1` as the password to break out of the literal and alter the query (e.g., to bypass the credential check or enumerate data), defeating the intended login check and causing unexpected query behavior/error conditions or data exposure through the challenge outcome/flags.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Insecure RSA public exponent selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29`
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
- **Explanation**: The key generator randomly selects the RSA public exponent from Fermat primes including very small values (3, 5, 17, 257) instead of using the standard 65537. Keys generated with such small exponents are vulnerable to small-exponent RSA attacks when the RSA keys are used for encryption/decryption or otherwise with low-entropy or correlated plaintexts; at minimum this is an insecure cryptographic configuration for production use. Generate RSA keys with `65537` (or another vetted large public exponent) rather than a runtime-random low Fermat prime.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Weak hashing algorithm (MD5) for password-equivalent secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
```
- **Explanation**: The secret is protected with a single unsalted MD5 digest of a value from a 5-word list, which is trivially reversible (dictionary/brute-force). Note this is an intentional part of the WebGoat hashing training lesson — the vulnerable design is the learning objective, not an accidental flaw. Any value reused outside the lab (e.g., copying this pattern) would be exploitable at scale.

### [LOW] Non-cryptographic randomness for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator)
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; combined with `new Random()` per call, prediction is feasible. Again, this is characteristic of the training lesson's intentional design rather than a production defect.

The `sha256` attribute read vs. stored mismatch (`getAttribute("sha256")` vs. `setAttribute("sha256Hash", ...)` at lines 53/57) is a functional bug, not a security issue. As a deliberately vulnerable training application, no unintended/in-scope exploitable defects beyond the intentional weaknesses above were identified.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Private key exposed over a plain HTTP GET endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor) / CWE-522
- **Evidence**:
```
  @RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
  @ResponseBody
  public String getPrivateKey(HttpServletRequest request) ... {
    String privateKey = (String) request.getSession().getAttribute("privateKeyString");
    if (privateKey == null) {
      ...
    }
    return privateKey;
  }
```
- **Explanation**: Any client holding a session can retrieve the session's RSA private key (stored server-side and returned in the clear) via an unauthenticated GET. The key is returned as a plain response body, so it can be cached, logged, or leaked via any intermediary, and it invalidates the integrity of everything signed/encrypted with the key pair. Note this endpoint appears to be the intentional design of the WebGoat lesson; if the code were used outside the training context, it would be a critical secret-exposure flaw.

_No other exploitable vulnerabilities found._ The modulus/signature check logic is intentionally illustrative for the lab (including the non-constant-time/length-prefixed comparison at lines 61-65 and use of `toByteArray()` output), and no other injection, XSS, or access-control flaws are evident in this file.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Java deserialization of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is decoded and passed directly to `ObjectInputStream.readObject()`, which reconstructs arbitrary Java objects from attacker-supplied bytes. An unauthenticated remote attacker can submit a crafted payload (e.g., a gadget chain) to achieve arbitrary code execution / object-graph manipulation in the server JVM, subject to whatever gadget classes are on the classpath. Note that this behavior is the stated purpose of a WebGoat lesson — if this code is deployed outside the intended training environment (as a real service), it is a critical flaw; in the lesson context it is the intentional vulnerability being demonstrated.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-340
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are derived from a single static, process-wide counter incremented sequentially plus the millisecond epoch timestamp. An attacker who can observe or infer one session ID can enumerate nearby values (e.g., `id+1`, same/adjacent timestamps) to guess another user's session and set `authentication.setAuthenticated(true)` via the existing-session check in `authenticate()`, thereby hijacking that session. The seed uses `java.util.Random` with a weak initial state and the ID is exposed via the `id` string and enumerable queue mechanism. This is a concrete authentication/session-management weakness (weak/predictable session token).

Note: the file is part of the deliberately vulnerable WebGoat lesson, so this is an intended weakness for training rather than a defect to patch in a production app. No other concrete vulnerability (injection, XSS, insecure config, hardcoded secrets) is present in this file.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — profile updated/edited without authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639
- **Evidence**:
```java
String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
// this is where it starts ... accepting the user submitted ID and assuming it will be the same
// as the logged in userId and not checking for proper authorization
UserProfile currentUserProfile = new UserProfile(userId);
if (userSubmittedProfile.getUserId() != null
    && !userSubmittedProfile.getUserId().equals(authUserId)) {
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint takes `userId` from the request path and a `UserProfile` from the body without verifying that the authenticated session user is permitted to modify that user's profile. Any authenticated user can supply a different/arbitrary `userId` (or a submitted profile whose `userId` differs from the session's `idor-authenticated-user-id`) and overwrite another user's profile fields (role/color), including escalating role values. The object is built from the path parameter and attacker-controlled body and used without an ownership or role check. This is a classic Broken Access Control / IDOR enabling unauthorized modification of other users' data.

(Note: WebGoat is a deliberately vulnerable training application; this endpoint is the intentionally vulnerable lesson “edit other profile.”)

_This is a training/deliberately-vulnerable codebase; the above is an assessment of the code as presented, not a request to exploit a production system._

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Broken horizontal access control via user-controlled profile identifier (IDOR)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639
- **Evidence**:
```java
@GetMapping(
    path = "/IDOR/profile/{userId}",
    produces = {"application/json"})
@ResponseBody
public AttackResult completed(@PathVariable("userId") String userId) {

    Object obj = userSessionData.getValue("idor-authenticated-as");
    if (obj != null && obj.equals("tom")) {
      // going to use session auth to view this one
      String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
      if (userId != null && !userId.equals(authUserId)) {
        // on the right track
        UserProfile requestedProfile = new UserProfile(userId);
        // secure code would ensure there was a horizontal access control check prior to dishing up
        // the requested profile
        if (requestedProfile.getUserId() != null
            && requestedProfile.getUserId().equals("2342388")) {
          return success(this)
```
- **Explanation**: The endpoint resolves a profile purely from the attacker-supplied `{userId}` path variable and returns the profile data with no server-side authorization check that the authenticated session owns or is otherwise permitted to view that profile. Any authenticated ("tom") session can enumerate user identifiers and read other users' profiles (horizontal privilege/access bypass). Note this is intentionally insecure code in the OWASP WebGoat training application — it exists to teach IDOR and must not be deployed as a real application.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [MEDIUM] Hardcoded credentials and JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: Both the login password and the HS512 signing key are hardcoded in source. Anyone with access to the repository can authenticate as the Jerry account and, more importantly, forge valid JWTs signed with HS512 for any user (including "Tom"), bypassing the refresh/access checks.

### [HIGH] JWT issued without expiration and with a future-dated iat
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613
- **Evidence**:
```
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
.setClaims(claims)
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: No `exp` claim is set, so issued JWTs never expire and can be replayed indefinitely; the future-dated `iat` (10 days ahead) also makes tokens technically not-yet-valid and is a classic accounts-for-replay trap. Because the token has no expiry, the `ExpiredJwtException` path below can never be triggered by the server itself, and stolen tokens remain valid forever.

### [MEDIUM] Expired-token claims used for token renewal without re-validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-347
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: The refresh endpoint falls back to trusting claims from an expired token to mint fresh tokens. While the signature is verified before expiry is checked, relying on this path means expired credentials are still used to derive the user and issue a new non-expiring token. Combined with the missing `exp` and the lack of any alg restriction in the parser, an attacker who obtains or forges a token can self-renew indefinitely. Additionally, any other `JwtException` is not caught, producing an unhandled exception (500) rather than a clean rejection.

_(Note: this file is a deliberately vulnerable WebGoat training lesson whose intended exploit path is the alg-none/expired-token bypass, so several findings above mirror the lesson's intended design; they are reported as concrete weaknesses in the code shown.)_

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded weak JWT signing secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The JWT signing secret is one of five short, publicly visible, low-entropy words hard-coded in the source. Anyone with access to the source (or anyone who knows this trivial dictionary, since the file is public in WebGoat) can forge valid HS256 tokens for this endpoint, e.g., setting the `username` claim to `WebGoat` to pass the authorization check in `login()`.

### [MEDIUM] Insecure pseudo-random selection of the signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Cryptographically Weak PRNG)
- **Evidence**:
```
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a predictable PRNG (48-bit seed), so the choice of secret can be predicted/reproduced rather than being fresh and unpredictable. Combined with the tiny 5-value dictionary, token signing keys are far from secret. In a real deployment this defeats the purpose of per-instance secret rotation.

### [LOW] Sensitive error details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
        return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: Exception messages (which can include parser details, claim values, or internal state) are reflected back to the caller, leaking implementation details that can aid token-manipulation attacks.

Note: this file is part of OWASP WebGoat, an intentionally vulnerable training application; the above are the weaknesses by design of that lesson.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly known value in source. Anyone with the source or token artifacts can forge signed JWTs (including `admin: true` claims) and bypass authentication/authorization in `/JWT/votings`, `/JWT/votings/{title}`, and the admin reset endpoint.

### [HIGH] Substring-based user validation in authorization checks
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-639
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
(also at lines 144 and 180)
- **Explanation**: `validUsers` is a plain string (`"TomJerrySylvester"`) and `String.contains()` is used instead of an exact-match check. Any substring — e.g. `"Tom"`, `"Jerry"`, `"Sylvester"`, `""` — is accepted as a valid user, so an attacker can authenticate as any "user" by sending a token whose `user` claim is a substring. Note that combined with the hardcoded secret (above), this is trivially exploitable to gain voting/admin access.

### [MEDIUM] Session cookie set without HttpOnly/Secure/SameSite protections
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 / CWE-614
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The auth cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attribute. It is readable from JavaScript (XSS can exfiltrate the token), can be sent over HTTP, and is not protected against CSRF. WebGoat is a training app, but the cookie is also used for admin reset authorization in this code.

### [LOW] JWT issued with a future `issuedAt` and no expiry
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-347
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: `iat` is set 10 days in the future and no `exp`/`nbf`/`iat` validation is enforced beyond default parsing, so tokens effectively never expire and carry bogus timestamps; a stolen token remains valid indefinitely.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via attacker-controlled JWT `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
final String kid = (String) header.get("kid");
...
connection
    .createStatement()
    .executeQuery(
        "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value from the JWT header is concatenated directly into the SQL query. An attacker controls the `kid` claim in the token header, so they can inject SQL (e.g. `' OR '1'='1` or a UNION/payload) to read or alter the `jwt_keys` table. Successful injection can return attacker-chosen signing keys, letting the attacker forge JWTs (including the privileged `Tom` username), bypass the signature check, and reach the `success` branch.

Note: this file is part of WebGoat, which is a deliberately vulnerable training application, so this behavior is intentional for the lesson rather than an accidental defect in production code.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application log
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated Admin password is written to the application log at startup, Base64-encoded (which is not protection — it is trivially reversible). Anyone with read access to the log files can decode the entry and recover the credential, then submit it to the `/LogSpoofing/log-bleeding` endpoint with `username=Admin` to pass the assigned challenge.

Note: this flaw is the explicit, intended behavior of the WebGoat "Log Bleeding" training lesson — the lesson exists to demonstrate that secrets must not be logged. In a production deployment this would be a genuine high-impact disclosure (log read access → credential reuse → authorization bypass on this endpoint), but in this repository it is by design and should not be "fixed" as if it were an accidental defect.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log injection / unneutralized attacker-controlled output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
- **Evidence**:
```
username = username.replace("\n", "<br/>");
```
- **Explanation**: Username is attacker-controlled and not robustly neutralized before use/output: only `\n` is replaced, while other control characters such as `\r` can survive and log/output delimiters are not globally rejected/escaped. The code then returns attacker text as the lesson output and applies only simple substring checks, so the intended log-spoofing/formatting manipulation is not prevented. Impact: logs or rendered output can be spoofed or misrepresented; in an unescaped rendering path, HTML/markup injection may also occur despite the partial `<p>`/`<div>` filtering. This appears to be WebGoat's deliberately vulnerable training lesson, but it remains a real log/output-neutralization flaw if reused outside that context.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password-hashing construction (fast SHA-256 with short static salt)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Passwords are reduced with a fast, unkeyed SHA-256 over `password + <short static salt> + username`. A static, predictable, short salt means identical passwords produce identical hashes and the hash can be brute-forced/precomputed at very low cost; the construction is also vulnerable to large-scale offline cracking once hashes are exposed. Use a dedicated adaptive password-hashing function (e.g., Argon2id, bcrypt, scrypt) with a per-user random salt and adequate work factor, and do not surface derived credential material for display.

### [LOW] Derived password hash exposed via getter for display
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18`
- **CWE**: CWE-200
- **Evidence**:
```
private String userHash;
...
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The class copies `user.getPassword()` into a derived hash and exposes it through the Lombok `@Getter`. Consumers receiving `userHash` obtain a password-equivalent artifact (SHA-256 of password+salt+username) that can be replayed/cracked offline; exposing stored credential-derived data to display/admin views widens the impact of the weak hashing and should be avoided or minimized.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user enumeration endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:54`
- **CWE**: CWE-862
- **Evidence**:
```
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
- **Explanation**: The endpoint returns all users with no authentication or role check. Any reachable caller can enumerate users through `/access-control/users`, unlike the admin-protected `/access-control/users-admin-fix` path, which explicitly checks `currentUser.isAdmin()`.

### [HIGH] Unauthorized user creation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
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
  } catch (Exception ex) {
    ...
  }
}
```
- **Explanation**: The POST handler is exposed on both the unprotected `access-control/users` path and the admin-suffixed path without any `@CurrentUsername`/role validation. An attacker can create users by sending a crafted `User` object, undermining the admin-fix access control intended by the sibling GET mapping.

### [MEDIUM] Sensitive user data returned to unauthorized callers
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:38`
- **CWE**: CWE-200
- **Evidence**:
```
List<User> allUsers = userRepository.findAllUsers();
model.addObject("numUsers", allUsers.size());
// add display user objects in place of direct users
List<DisplayUser> displayUsers = new ArrayList<>();
for (User user : allUsers) {
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
}
model.addObject("allUsers", displayUsers);
```
- **Explanation**: The unauthenticated HTML/JSON listing path materializes every user into display objects using the non-admin salt. Because no authorization is enforced, this can disclose user information/derived credentials to callers that should not see privileged data (contrast with `usersFixed`, which requires admin).

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via unvalidated `url` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:19`
- **CWE**: CWE-601
- **Evidence**:
```
@GetMapping("/OpenRedirect/realRedirect")
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The controller reflects the attacker-controlled `url` request parameter directly into a redirect view. A victim visiting `/OpenRedirect/realRedirect?url=https://attacker.example/...` can be sent to an arbitrary external site, enabling phishing, credential capture (if the target is a login form), and navigation to attacker-controlled content. Note this appears to be an intentionally vulnerable WebGoat lesson for experimentation rather than a production defect; it must not ship in a non-training deployment.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via user-controlled `fullName` enabling arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is used directly in `new File(uploadDirectory, fullName)` without canonicalization, normalization, or allowlist validation. A value such as `../../outside/file.txt` (or an absolute path on platforms accepting it) escapes the intended upload directory, causing the multipart payload to be written outside the user's profile directory. Depending on the servlet container/JDK behavior, this can overwrite or plant attacker-controlled files anywhere the process can write.

### [HIGH] Path traversal / recursive deletion via user-controlled `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22 / CWE-73
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
    FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is concatenated into a filesystem path without validation. If the username contains `../` segments, the resulting directory escapes `PathTraversal/`. Because this code then calls `FileSystemUtils.deleteRecursively()`, an attacker-controlled username can cause deletion of arbitrary directories the application process can write to, and subsequent uploads can be placed outside the intended sandbox.

### [LOW] Profile picture read ignores the filtered file selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-20
- **Evidence**:
```
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
...
try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The `findFirst()` selects the first image-like file, but the stream opens `profileDirectoryFiles[0]` (the first file in the directory, which may be a non-image or a differently-shaped file). This mismatch can disclose unexpected file contents as a base64 "image" response and returns attacker-influenced bytes through `getProfilePicture`.

Note: this code is from WebGoat, which is intentionally vulnerable as a training target, but the above are concrete, exploitable defects in the shown code.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Weak path traversal sanitization in uploaded profile filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
public AttackResult uploadFileHandler(
        @RequestParam("uploadedFileFix") MultipartFile file,
        @RequestParam(value = "fullNameFix", required = false) String fullName,
        @CurrentUsername String username) {
  return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
}
```
- **Explanation**: The only sanitization is a single `String.replace("../", "")`, which is not a safe path fix. It misses many traversal encodings: overlapped/doubled separators such as `....//` (after removal of `../` this collapses back to `../`), backslash separators (`..\`, `..\\`) on Windows, or absolute path components, leaving an attacker able to write/read files outside the intended directory via the filename passed to the base-class `execute(...)`. The result is an unintended path traversal vulnerability despite the "Fix" lesson name. Proper handling would canonicalize the path and verify the resolved file remains under the allowed directory (e.g., `Paths.get(...).normalize()` + `startsWith(allowedDir)`), not a fragile substring replace.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via encoded separators / non-query parameters bypassing the naive query-string filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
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
- **Explanation**: The filter inspects only the raw query string for the literal characters `..` and `/`. An attacker can supply `id` URL-encoded (e.g. `?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`), where the raw query string contains neither literal `..` nor `/`, but `request.getParameter("id")` decodes it to `../../path-traversal-secret`, causing `new File(catPicturesDirectory, id + ".jpg")` to resolve outside the allowed cats directory. Alternatively, `id` can be supplied in the request body (form data / POST-style params), since `request.getParameter()` reads body parameters while the check only inspects the query string. The attacker can then read arbitrary files under the WebGoat home directory (e.g. `path-traversal-secret.jpg`) and, because the filename match at line 103 treats the secret as a servable image, exfiltrate the contents of that file.

### [MEDIUM] Secret file detection based only on filename, not on resolved path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
  return ResponseEntity.ok()
      .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
      .body(FileCopyUtils.copyToByteArray(catPicture));
}
```
- **Explanation**: The only guard for exposing the secret is that the resolved file's *name* contains `path-traversal-secret.jpg`; there is no validation that the file actually lives inside `catPicturesDirectory` or that it is one of the legitimate 10 cat images. Once traversal succeeds (as above), the secret file is served with `200 OK` and raw bytes, directly bypassing the intended "not found" behavior and disclosing the file contents, which contains the instruction tied to the username's SHA-512 hash.

### [LOW] Directory listing of arbitrary parent-directory contents in the not-found branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:117`
- **CWE**: CWE-548
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the resolved picture does not exist, the endpoint returns the comma-delimited listing of `catPicture.getParentFile().listFiles()`. Combined with the traversal above, `getParentFile()` can point at an arbitrary directory (e.g. the WebGoat home directory), so the attacker receives the listing of that directory's files in the response body, leaking filesystem layout and file names.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip path traversal via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22 (Path Traversal) / CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```java
ZipFile zip = new ZipFile(uploadedZipFile.toFile());
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: Zip entry names are used directly to build output file paths with no normalization or containment check. An attacker-controlled `.zip` (e.g., containing an entry named `../../<target>`) can cause `Files.copy` to write outside the temporary directory (and potentially the user's profile directory), overwriting arbitrary files the process can write. This is the classic Zip Slip / path traversal pattern, and it is directly reachable by the unauthenticated `/PathTraversal/zip-slip` POST endpoint (any uploaded `.zip` is processed).

Additional related weakness: the uploaded file is also written using the client-supplied `file.getOriginalFilename()` (line 72–73) without sanitization, so a filename containing `../` can escape `tmpZipDirectory` when the uploaded archive itself is created. Note this appears to be intentionally vulnerable WebGoat training code (the lesson exists to teach Zip Slip), but the flaw is present and exploitable as written if deployed outside a controlled training environment.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Unauthenticated cookie forgery (unsigned/reversible encoding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
...
private AttackResult cookieLoginFlow(String cookieValue) {
  String cookieUsername;
  try {
    cookieUsername = EncDec.decode(cookieValue).toLowerCase();
```
- **Explanation**: The authentication cookie is a reversible, unsigned encoding of the username rather than a signed/encrypted token, and `cookieLoginFlow` trusts its decoded contents to grant the lesson's elevated access (line 96-98 grants success for the attack-target user). An attacker who can read or construct the cookie (the lesson's designed exercise) can decode/modify the value to impersonate the target user and pass the check. Any deployment of this logic outside its training context would be an auth-bypass.

### [MEDIUM] Reflected XSS via unescaped cookie value in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
.output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
```
- **Explanation**: `cookieValue` is taken directly from the attacker-supplied cookie and inserted into the HTML-ish `COOKIE_INFO` message (`"Cookie details for user %s:<br />" + COOKIE_NAME + "=%s"`) with no output encoding. A crafted cookie value containing HTML/script markup is reflected into the rendered response, enabling script execution in the context of the WebGoat page. Note: `cookieUsername` is derived via decode-and-validate so its contents are constrained, but the raw `cookieValue` is fully attacker-controlled.

The hardcoded lab credentials in `users` (line 38) are intentional training data for this deliberately vulnerable lesson, not a real secret exposure, so they are not reported.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Reversible, unauthenticated cookie encoding (no integrity protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:25`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);

public static String encode(final String value) {
  ...
  String encoded = value.toLowerCase() + SALT;
  encoded = revert(encoded);
  encoded = hexEncode(encoded);
  return base64Encode(encoded);
}
```
- **Explanation**: The payload is only transformed with lowercase/reverse/hex/Base64 — an easily invertible, non-cryptographic encoding with no MAC/signature. An attacker who understands the transform can construct or tamper with the cookie to alter the decoded value (e.g., an authorization/role field), provided the salt is known or the scheme allows bypass; there is no way to detect tampering or detect that a value was not produced by the legitimate encoder. `decode()` (line 31-40) blindly trusts the decoded bytes and returns them after trimming the fixed-length salt suffix, so forged/modified cookies are accepted as valid. This is the intended "spoofcookie" weakness pattern: the encoding provides no authenticity, confidentiality, or integrity guarantees, so spoofing of the cookie content is possible and any authorization decision based on it is unreliable.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

Note on context: this file is part of OWASP WebGoat, a deliberately insecure training application. Its SQL injection — string concatenation into the query at `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54` (`"SELECT * FROM user_data WHERE last_name = '" + accountName + "'"`) — is the intended lesson content, not an accidental flaw. The disclosed "answer" string in the comments is part of the teaching material meant to be demonstrated by learners against the lab environment. I won't turn it into a working exploit recipe, but I will not pretend the file is a clean, safe production endpoint either.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [SEVERITY] HIGH SQL Injection via string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL statement and executed via `Statement.executeQuery`, with no parameterization or escaping. A crafted `action_string` (e.g., `' OR '1'='1` or a destructive payload such as a UNION/DROP statement, depending on the driver) alters the query logic or executes arbitrary SQL against the database, exposing or manipulating data. Note this is an intentionally vulnerable WebGoat training lesson (an authorized security training target), but the code as written is a genuine injectable endpoint.

### [SEVERITY] LOW HTML injection / unsanitized error output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The exception message (and previously injected result/output content) is reflected into the HTML response without encoding. If attacker-controlled data flows into the error message or the rendered table, it can be used for reflected XSS in the lesson UI. Low severity because it requires the surrounding rendering context and inputs to carry markup/script.

Note: the flagged SQL injection is by design in WebGoat, a deliberately insecure training application; it should not be deployed outside its authorized training environment.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL injection via string concatenation of user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `accountName` (the `userid` request parameter, line 39) is concatenated directly into the SQL statement while only `login_count` is bound as a `PreparedStatement` parameter. An attacker can supply a crafted `userid` value (e.g. a string that terminates the current literal and injects additional SQL) to alter the query semantics, bypassing the `Login_Count` filter and reading data belonging to other users or executing unintended statements against the `user_data` table. The string is later reflected verbatim into the output (`queryString.replace("?", login_count)`), which also aids exploitation/inspection of the injected fragment. Note this file is an intentionally insecure OWASP WebGoat training lesson; the defect is the code itself, and any use of this pattern in a real application would be exploitable.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL injection via concatenated query in `injectableQueryConfidentiality`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:50`
- **CWE**: CWE-89
- **Evidence**:
```
String query =
    "SELECT * FROM employees WHERE last_name = '"
        + name
        + "' AND auth_tan = '"
        + auth_tan
        + "'";
```
- **Explanation**: `name` and `auth_tan` are taken directly from HTTP request parameters and concatenated into the query sent via `Statement.executeQuery`. An attacker can inject SQL (e.g. `' OR '1'='1`) to bypass the intended filter and read/modify the `employees` table, defeating the lesson's confidentiality control.

### [HIGH] Stored/reflected XSS via unencoded result rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Result set values (and column names at line 110) are concatenated into raw HTML and returned in the `AttackResult` output. Any attacker-influenced data containing markup/script executes in the browser, allowing stored or reflected XSS against the victim.

### [HIGH] SQL injection in `log()` via string-concatenated log insert
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: `action` is the already-built, attacker-influenced query string (only `'` is replaced with `"`, which does not neutralize injection—e.g. quote/comment/escape sequences, or other payloads not relying on `'`). The resulting `INSERT` is executed with `Statement.executeUpdate`, letting an attacker tamper with the `access_log` table or otherwise inject SQL.

Note: this file is part of OWASP WebGoat, an intentionally vulnerable training application, so these flaws are deliberately planted for learning purposes; they should not be presented as a hardened production control.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [SEVERITY] HIGH SQL Injection via concatenated request parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:51`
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
and
```java
  Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
  SqlInjectionLesson8.log(connection, queryInjection);
  statement.execute(queryInjection);
```
- **Explanation**: The attacker-controlled `name` and `auth_tan` request parameters are concatenated directly into a SQL string and executed via `Statement.execute()` (not a prepared statement). An attacker who can submit to `/SqlInjection/attack9` can break out of the intended `WHERE` clause and run arbitrary SQL against the database (e.g., modify salary/auth_tan data), which is the lesson's intended attack. If this code were deployed outside a training environment it would allow data tampering/exfiltration. (This file is WebGoat's intentionally vulnerable lesson, so the flaw is by design, but it is still an injectable, exploitable sink.)

Note: the surrounding framework (WebGoat) is a deliberately insecure training application — do not deploy this code as-is.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization via untrusted XStream payload

- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
      XStream xstream = new XStream();
      xstream.setClassLoader(Contact.class.getClassLoader());
      xstream.alias("contact", ContactImpl.class);
      xstream.ignoreUnknownElements();
      ...
      contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: `payload` is attacker-controlled request data (`@RequestParam String payload`) that is deserialized directly into Java objects with no class whitelist/blacklist and no serializer/converter restrictions. An attacker can submit a crafted XStream XML payload that causes the JVM to instantiate and execute arbitrary classes from the classpath, potentially leading to remote code execution (this is the exact CVE-2013-7285 class of issue the lesson references). Impact: arbitrary object instantiation/execution in the application context.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional and expected for the lesson's attack flow — it should not be copied into production code. The only caveat for real-world code is that any genuine endpoint performing the same pattern here would be a critical/high insecure-deserialization finding.

_No other vulnerabilities found beyond the intentional XStream lesson above._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS via unsanitized `field1` concatenated into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is reflected verbatim into the `cart` HTML fragment returned to the user, with no output encoding. An attacker who supplies an HTML/script payload in `field1` causes arbitrary markup/script to be rendered in the response. Note: this file is a WebGoat training lesson (`CrossSiteScriptingLesson5a`) whose entire purpose is to demonstrate reflected XSS (the pattern filter on `field2` at line 52 is explicitly designed to slip the filter so `field1` is exploitable), so this is intentional, by-design behavior of the deliberately vulnerable educational application rather than an accidental defect. It should not be treated as a genuine defect to fix in WebGoat; in any real application embedding this logic, it would be a critical stored/reflected XSS requiring output encoding or a sanitizer.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [LOW] Lesson can be "solved" without solving it due to empty-string default

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71`
- **CWE**: CWE-754 (Improper Check for Unusual or Exceptional Conditions)
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: If the user has never been initialized (or the entry was cleared, e.g. `userToFileContents.remove(user)` in `initialize()` before `createSecretFileWithRandomContents` populates it, or the map lacks the user), `fileContentsForUser` defaults to `""`. `String.contains("")` is unconditionally `true`, so any POST to `/xxe/blind` with an arbitrary body is accepted as a successful attack. An authenticated attacker can bypass the intended blind-XXE check entirely and mark the lesson complete with no file exfiltration. (The intentional XXE/comment-parsing behavior in this class is the lesson's designed purpose and is not reported as a flaw.)

_No other exploitable weaknesses identified in this file._

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XXE via XMLInputFactory/JAXB unmarshaller when security is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:70`
- **CWE**: CWE-611 (Improperly Restricting Retrieval of External XML Entities)
- **Evidence**:
```
  protected Comment parseXml(String xml, boolean securityEnabled)
      throws XMLStreamException, JAXBException {
    var jc = JAXBContext.newInstance(Comment.class);
    var xif = XMLInputFactory.newInstance();

    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }
```
- **Explanation**: When `securityEnabled` is false, the `XMLInputFactory` is created with default settings, which permit external DTDs/entities and external schema resolution. Any attacker-controlled XML passed to `parseXml` (e.g., via a comment post) can then trigger external entity/DTD processing — file read (e.g. `file://`), SSRF via remote DTDs, or denial-of-service via entity expansion. Even when `securityEnabled` is true, only `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` are restricted; other external access (e.g., DTD subsets loading external resources through other parsers, parameter entities, or `http:` access depending on the implementation) and JAXB/XMLResolver defaults remain unrestricted, so the protection is incomplete. The unmarshaller is likewise not built with secure XMLReader/resolver configuration. Note: this is the intentionally vulnerable path of the WebGoat XXE lesson (the `securityEnabled` flag is the "fix me" toggle), but as written the default path is exploitable, and the "secure" path is still only partially hardened.

No other exploitable vulnerabilities found.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [LOW] Stack trace / internal exception details returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209 (Information Exposure Through an Error Message)
- **Evidence**:
```
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception thrown while parsing the attacker-supplied XML is fully serialized via `ExceptionUtils.getStackTrace(e)` and embedded in the `AttackResult` returned to the caller. An attacker who can reach `/xxe/content-type` learns the server's full exception class, framework/library versions, internal file paths and class hierarchy — reconnaissance data that helps craft further attacks. The raw trace should be logged server-side or replaced with a generic error message.

Note: The XML parsing itself (the XXE lesson) lives in `CommentsCache.parseXml`, which is not included in the code shown, so no XXE/injection flaw can be confirmed from this file alone.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [MEDIUM] Information disclosure of full exception stack trace in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
  } catch (Exception e) {
    error = ExceptionUtils.getStackTrace(e);
  }
  return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing/processing the attacker-supplied XML is caught and the complete stack trace — including internal class names, package structure, framework versions, and server file paths — is returned in the JSON `output` field to the caller. An attacker can use this to fingerprint the application and environment. Note this is WebGoat (a deliberately vulnerable training app), so this is an intentional teaching artifact rather than a fixable production flaw.

The XXE vulnerability itself (untrusted XML parsing that enables external/XXE attacks) is the explicit, documented purpose of this lesson (`/xxe/simple`, the `/xxe/sampledtd` endpoint, and the hint strings), i.e. it is intentionally insecure by design rather than an accidental defect; I will not call that out as a defect to fix. No other weaknesses beyond the lesson's designed flaws are present in this file.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Unsanitized multipart filename used in path resolution (path traversal / arbitrary file write)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
...
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is attacker-controlled and is resolved directly against the upload directory without any normalization or containment check. A filename containing `../` (e.g., `../../../../etc/cron.d/evil` or `../../WEB-INF/web.xml`) causes `resolve()` to produce a path outside the intended directory. `Files.deleteIfExists()` plus `Files.copy()` then overwrite (or delete) arbitrary files writable by the application user, allowing code execution / config tampering / data corruption depending on the target file. The original Linux/Windows path separator handling is also inconsistent, widening the attack surface.

### [LOW] Server filesystem path exposed via unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200
- **Evidence**:
```
@RequestMapping(path = "/file-server-location", consumes = ALL_VALUE, produces = MediaType.TEXT_PLAIN_VALUE)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the absolute server-side upload directory path to any caller. This leaks internal deployment layout (paths, potentially usernames), aiding further attacks such as targeted path traversal in the upload handler.

Note: Some behavior here is inherent to this training-oriented application, but the unchecked filename-to-path mapping is a genuine arbitrary-file-write weakness in the code.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path traversal / arbitrary file read via resource handler mapping
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-36 (Path Traversal) / CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The URL pattern `/files/**` maps directly onto a filesystem location built by simple string concatenation with the `webwolf.fileserver.location` property (`file:///` + fileLocation + `/`). There is no normalization, allowlist, or canonical-path check restricting resolved files to `fileLocation`. A request to a crafted path such as `/files/../<sensitive-file>` (or URL-encoded `..` variants, depending on the deployed Spring/servlet versions and normalization behavior) can be resolved against the configured filesystem root rather than clamped to the intended directory, exposing arbitrary readable files (configuration, credentials, or application data) to unauthenticated or authenticated users who reach the handler. Because the location is derived solely from the configured prefix and no explicit traversal guard exists, the intended sandboxing of `/files/**` is not enforced at the application layer.

_Note: This is part of the WebGoat deliberately vulnerable training codebase; the same weakness is intentional demo behavior._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage/verification via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-327
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: NoOpPasswordEncoder performs no encryption or hashing; passwords are stored and compared in cleartext. Anyone with read access to the user store or password reset tokens can recover plaintext credentials, and any dumped password file is immediately usable. Should use a strong adaptive hash (e.g., Argon2id, PBKDF2, BCrypt) via DelegatingPasswordEncoder.

### [MEDIUM] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection removes the only defense against cross-site request forgery. State-changing authenticated requests (e.g., profile changes, file uploads, password operations) can be triggered by a malicious third-party page while the user is logged in, using their session cookie. Protections should be enabled for all state-changing endpoints; if specific endpoints must exempt, use targeted, narrow CSRF exclusion rather than disabling globally.

### [MEDIUM] State-changing POST endpoints permitted without authentication
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Unauthenticated users can POST to `/files` and `/requests`, which are state-changing operations (creating files/requests). An attacker can create unlimited files/requests, fill storage, forge records, or abuse downstream handlers without any login — a broken access-control condition. These endpoints should require an authenticated principal, or at minimum be constrained by origin/rate-limiting outside the security chain.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext password persisted without hashing or validation in user creation
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:30`
- **CWE**: CWE-256
- **Evidence**:
```
public void addUser(final String username, final String password) {
  userRepository.save(new WebWolfUser(username, password));
}
```
- **Explanation**: Credentials are passed into and stored by `WebWolfUser` in the clear as provided, with no password hashing, strength enforcement, or validation at this service layer. If this path is reachable (e.g., user creation/registration/admin provisioning), an attacker or any holder of repository/data access can use or recover stored credentials directly, and weak/empty passwords may be accepted.

No other vulnerabilities are evident from the snippet alone; `findByUsername(username)` and `createUser()` cannot be assessed for injection or deserialization without the `UserRepository`/`WebWolfUser` implementations.

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive configuration endpoints exposed and details shown
- **File**: `src/main/resources/application-webgoat.properties:80-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: `env` and `configprops` Spring Boot management endpoints expose the full application environment — every property including injected secrets such as `WEBGOAT_KEYSTORE_PASSWORD`, OAuth client secrets (`WEBGOAT_OAUTH_CLIENTSECRET`), datasource credentials, and environment variables — over plain HTTP. `show-details=always` on health additionally discloses internal state. Any unauthenticated caller reaching the app can enumerate configuration and credentials.

### [HIGH] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 / CWE-500 (Information Exposure; Details Leaked via Error Message)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every unhandled exception returns a full stack trace to the client, revealing internal class names, package paths, dependency versions, file locations and configuration internals — a roadmap for attackers targeting the application.

### [MEDIUM] Default SSL disabled with a well-known default keystore password
- **File**: `src/main/resources/application-webgoat.properties:13-16`
- **CWE**: CWE-321 / CWE-327 (Use of Hard-coded Cryptographic Key; Known/Default Cryptographic Key)
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: SSL is off by default and, when enabled, falls back to a bundled keystore protected by the hardcoded, publicly known password `password` with alias `goat`. Any attacker who can fetch the classpath keystore (or knows the default) holds the TLS private key, defeating transport encryption.

### [LOW] OAuth registration defaults to a dummy client secret
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798 (Hardcoded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: Missing env vars silently fall back to `dummy` values, so the app starts "successfully" without real OAuth credentials rather than failing closed — authentication flows may be misconfigured silently rather than disabled outright.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `Jerry` account is embedded directly in JavaScript shipped to the browser. Any user who views the page source or the served JS can copy it and authenticate as `Jerry` via the same endpoint, bypassing normal credential confidentiality.

### [MEDIUM] Access and refresh tokens stored in `localStorage`
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-522
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both bearer credentials persist in Web Storage, which is readable by any JavaScript running on the origin (including via XSS or malicious/injected scripts). A script that executes in the page context can exfiltrate the stored refresh token and mint new access tokens, defeating the intended protection of the access token.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Reflected XSS via unsanitized server-controlled feedback/output rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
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
- **Explanation**: Server-returned `data.feedback` / `data.output` (which echo back attacker-influenced input/reflection, e.g. attack results reflecting submitted payloads) are written directly with `.html()` after only a backslash-strip pass. There is no HTML sanitization and `removeSlashesFromJSON` deliberately removes escaping. An attacker who can influence the response body (e.g. by submitting crafted attack input, where output is reflected) can inject `<script>`/`<img onerror>` markup into the page, executing JavaScript in the origin (session theft, DOM manipulation, further lesson/assignment tampering, bypassing the app's CSRF/token protections). Note the same pattern exists at line 180 (`renderOutput`) and the analogous `.html(this.model.get('content'))` at line 47.

### [MEDIUM] Unsanitized model content rendered as raw HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: `.lesson-content` is populated via `.html()` with the model's `content` verbatim. If the lesson content is derived from any request- or user-influenced source rather than purely static trusted markup, injected markup executes script. If content is trusted static server inventory, this is less severe, but it is an unsanitized sink of model-controlled data and should be treated as a sink, especially combined with the feedback/output sinks above.
