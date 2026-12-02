
## .github/workflows/build.yml

### [MEDIUM] Missing explicit `permissions` block grants default GITHUB_TOKEN scope

- **File**: `.github/workflows/build.yml:2`
- **CWE**: CWE-269
- **Evidence**:
```
  on:
      pull_request:
          paths-ignore:
              - '.txt'
              - 'LICENSE'
              - 'docs/**'
          branches: [ main ]
      push:
          branches:
              - main
```
(no `permissions:` key anywhere in the workflow)
- **Explanation**: The workflow never declares `permissions:`, so the `GITHUB_TOKEN` receives the repository's default token permissions. On `push` to `main` (and for `pull_request` if the repo has been configured to grant write tokens to PRs), the token can carry write scopes (e.g., `contents: write`, `pull-requests: write`). The build job executes PR-controlled code (`mvn verify`, pre-commit hooks via `pre-commit/action`) and the `pre-commit-ci/lite-action` step runs `if: always()`, so any write-scoped token is exposed to untrusted code executing during CI. A malicious or compromised PR could use the token to modify the repository or post/comment on the PR. The workflow needs no write access at all; it should declare `permissions: contents: read` (or even `{}`).

### [MEDIUM] Third-party actions pinned to mutable tags instead of full commit SHAs

- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
  -   name: Checkout git repository
      uses: actions/checkout@v7
  ...
  -   name: Setup python
      uses: actions/setup-python@v7
  ...
  -   name: Pre-commit checks
      uses: pre-commit/action@v3.0.1
  -   name: pre-commit-c-lite
      uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: All actions are referenced by mutable major/minor tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than by immutable full commit SHAs. Tags can be re-pointed by the action maintainers or, if an action is compromised/taken over, to attacker-controlled content. Because this workflow checks out and executes PR-controlled code, a re-tagged or compromised action (especially the third-party `pre-commit/action` and `pre-commit-ci/lite-action`) would run arbitrary attacker-controlled code in the CI environment with the workflow's token and access to the build environment. Pinning to full commit SHAs (with a comment noting the version) prevents silent substitution.

## .github/workflows/release.yml



## Dockerfile

_No vulnerabilities found._

## pom.xml



## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java



## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-916
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which stores and verifies passwords in cleartext. Any attacker who gains read access to the user store (or a weak/empty password) can authenticate as any user, and users' credentials are exposed in logs/backups in plaintext. This is a fundamental authentication weakness.

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-284
- **Evidence**:
```
                          "/registration",
                          "/register.mvc",
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: All `/actuator/**` endpoints are permitted to anonymous users. Depending on which actuator endpoints are exposed, an unauthenticated attacker can read application health, metrics, environment variables, beans, and mappings — potentially leaking secrets (e.g., datasource credentials, API keys) and configuration. This should be restricted to authenticated/admin roles.

### [MEDIUM] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection means state-changing requests (form logins, POST /mail, admin actions) can be forged cross-site. An attacker can craft a page that submits authenticated-user actions (e.g., mail delivery, registration, any state-changing endpoint) without the user's consent.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes Spring Security's default protections (e.g., X-Content-Type-Options, X-Frame-Options/frame-ancestors, XSS protection, HSTS). This leaves the application vulnerable to clickjacking and other header-dependent attacks.

### [MEDIUM] Unauthenticated mail-delivery endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: POST /mail is reachable without authentication, so any anonymous client can submit mail payloads to the mailbox. This allows unauthenticated mail injection/spam into user mailboxes (and potentially abuse of the mail pipeline, e.g., triggering outbound mail with attacker-controlled content). The justification in the comment (lesson delivery over HTTP) does not justify a blanket anonymous POST on the endpoint.

### [LOW] Open registration endpoints permitted anonymously
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:43`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
                          "/registration",
                          "/register.mvc",
```
- **Explanation**: Any anonymous user can register new accounts without verification. In a real deployment this allows unauthorized account creation, which can be abused to obtain authenticated sessions or escalate into other flows. (Likely intentional for the training environment, but it is a concrete exposure.)

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated/unauthorized mass deletion of all mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: `deleteAllMail()` performs `mailboxRepository.deleteAll()` with no authentication, authorization, or ownership check — unlike `/mail` and `/mail/count`, it never even accepts the `Authentication` object. Any caller (anonymous or any authenticated user) can wipe every user's mailbox, destroying all stored emails. This is a broken access control / missing authorization flaw with destructive impact.

### [MEDIUM] Unauthenticated mail creation with client-controlled recipient (no sender validation)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284 (Improper Access Control) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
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
- **Explanation**: The endpoint deserializes a full `Email` from the request body and persists it without any authentication check and without validating the recipient (or other client-settable fields such as `read`/state). An attacker can inject arbitrary emails into any user's mailbox (e.g., `{"recipient":"victim", ...}`), spam or forge messages in other users' inboxes, and — because only `time` is server-controlled — the rest of the object (recipient, read status, content) is attacker-controlled. The endpoint also accepts no `Authentication`, so it is not bound to the caller's identity.

### [LOW] State-changing GET (marks all emails as read)
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:34`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
      // Opening the mailbox marks everything as read, clearing the unread badge on the button.
      emails.stream().filter(email -> !email.isRead()).forEach(email -> email.setRead(true));
      mailboxRepository.saveAll(emails);
```
- **Explanation**: A plain `GET /mail` mutates persisted state (marks all emails read). Because GET requests are trivially triggerable cross-origin (e.g., via `<img>` or a link), a victim's unread state can be silently cleared by a third-party page, and the side effect cannot be protected by CSRF tokens or method-based restrictions. Impact is limited (loss of unread-state information), hence LOW.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection in schema creation via user-controlled username

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into the SQL statement without any escaping or parameterization. The username is attacker-controlled (it flows in via `addUser(username, password)` from registration/user-creation paths and is then used here via `webGoatUser.getUsername()`). A username containing a `"` character (e.g. `x"; DROP SCHEMA <name>; --` or `x" authorization ...`) breaks out of the quoted identifier and allows arbitrary SQL to be executed by the database connection (which runs with `dba` authorization). This can lead to dropping/modifying schemas, tampering with other users' data, or executing further statements depending on driver multi-statement support — i.e., full database-level compromise rather than just a failed schema creation. The correct fix is to never interpolate identifiers into SQL: validate/allowlist the username (e.g. `[A-Za-z_][A-Za-z0-9_]*`), or use a safe identifier-quoting/parameterized approach and pass the schema name to Flyway via its configuration rather than raw concatenation.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass in `verifyAccount` via incomplete answer validation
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
- **Explanation**: The method only rejects answers that are present and wrong; it never requires the expected keys to be present. An attacker can submit a map of size 2 that omits `secQuestion1` entirely (e.g. `{"secQuestion0": "Dr. Watson", "unrelated": "x"}`) or contains only arbitrary keys (e.g. `{"foo": "a", "bar": "b"}`). The size check passes, neither `containsKey` guard triggers, and the method returns `true` — the account is verified without answering any security question correctly. The attacker can also answer `secQuestion0` correctly and supply any junk for the second entry. This defeats the verification step entirely.

### [MEDIUM] Verification ignores the claimed `userId` (no binding of verification to the user)
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-863
- **Evidence**:
```java
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
  // short circuit if no questions are submitted
  if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: The `userId` parameter is never used — every call is checked against the hardcoded `verifyUserId` (1223445) and its stored answers. Any caller, regardless of which user they claim to be, is verified against the same stored credential set, so verification does not establish that the answers belong to the claimed account. An attacker can pass any `userId` and obtain a `true` result whenever the map passes the (bypassable) checks above.

### [LOW] Hardcoded security-question answers in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:18`
- **CWE**: CWE-798
- **Evidence**:
```java
userSecQuestions.put("secQuestion0", "Dr. Watson");
userSecQuestions.put("secQuestion1", "Baker Street");
```
- **Explanation**: The correct answers to the security questions are stored in source code alongside the verification logic. Anyone with access to the repository (or the application's deployed artifacts) can read the expected answers and submit them directly, removing the need to know the account holder's actual answers and enabling trivial bypass of the verification step.

_No other issues found._

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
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
- **Explanation**: `password_login` (and, before the equality check, `username_login`) is concatenated directly into the SQL string sent to `prepareStatement`, so the `PreparedStatement` provides no parameter binding protection. An attacker who submits `username_login=Larry` with a crafted `password_login` (e.g., `x' or '1'='1` or a comment/termination payload) can alter the query logic, extract arbitrary rows from `challenge_users`, or bypass the password check to reach the `success(...)` branch and obtain the flag. Note the username is constrained to `"Larry"` by the check on line 39, but the password is fully attacker-controlled, which is sufficient for injection. This is the intended flaw of the challenge, but as written it is a genuine, exploitable injection.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Low RSA public exponent enables low-exponent attacks
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```
  private static final BigInteger[] FERMAT_PRIMES = {
    BigInteger.valueOf(3),
    BigInteger.valueOf(5),
    BigInteger.valueOf(17),
    BigInteger.valueOf(257),
    BigInteger.valueOf(65537)
  };
...
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The RSA key pair is generated with a public exponent drawn at random from {3, 5, 17, 257, 65537} instead of the standard 65537. When the exponent is 3, 5, or 17, any message small enough that m < n^(1/e) can be recovered directly from c = m^e mod n via integer root extraction (and related low-exponent/broadcast-style attacks apply when the same message is encrypted/signed under multiple small-exponent keys). This weakens the RSA signature scheme and the confidentiality/integrity guarantees of signatures produced by `signMessage`. The fix is to always use a large, standard public exponent (e.g., 65537) via `new RSAKeyGenParameterSpec(2048, BigInteger.valueOf(65537))`.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key disclosure via unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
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
- **Explanation**: The endpoint returns the session's RSA private key in PEM format to any client that can reach the path, with no authorization check beyond an existing session (and no session requirement at all — a fresh session causes a new key pair to be generated and then returned). Anyone who can hit this endpoint can obtain the private key used for signing/verification, defeating the purpose of the signature scheme (they can forge valid signatures). Note: this is the intentional design of this WebGoat cryptography lesson (a deliberately vulnerable training target), but as written it is a real, exploitable disclosure — the key material is served directly to the client rather than kept server-side.

_Note: This file is part of WebGoat, an intentionally vulnerable training application, so the above is by design for the lesson. The only other notable behavior is that `completed()` at line 60 dereferences `keyPair` without a null check (NPE/500 if the session attribute is absent), which is a robustness issue rather than a distinct exploitable weakness._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Untrusted-input insecure deserialization via `ObjectInputStream.readObject()`
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
    try (ObjectInputStream ois =
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
      before = System.currentTimeMillis();
      Object o = ois.readObject();
      if (!(o instanceof VulnerableTaskHolder)) {
```
- **Explanation**: The `token` request parameter is attacker-controlled, decoded from Base64 and passed directly to `ObjectInputStream.readObject()` with no `ObjectInputFilter`/allowlist, no type restriction, and no validation of the serialized stream. Any class on the classpath (and transitively reachable gadget chains in the app's dependencies) can be instantiated and triggered during deserialization — e.g., arbitrary code execution, file access, or other side effects — before the `instanceof VulnerableTaskHolder` check at line 46 runs. The type check only runs *after* the object has been fully deserialized, so it cannot prevent the malicious deserialization; it only gates the success/failure feedback.

Note on context: this file is part of OWASP WebGoat, which is an intentionally vulnerable training application — the insecure deserialization is the intended lesson of the "Insecure Deserialization" assignment, not an accidental flaw. The finding above is reported as required by the review, but it should not be treated as a defect to "fix" in the training codebase; the fix (an `ObjectInputFilter` allowlist, or migrating to a safe format such as JSON/CBOR for tokens) is what the lesson teaches. Do not deploy this code outside the training environment.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifier generation (sequential counter + timestamp, non-cryptographic PRNG)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:30`
- **CWE**: CWE-338
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a static, non-cryptographic `java.util.Random` seed plus a strictly incrementing counter and the epoch-millisecond timestamp. An attacker can observe one issued ID (e.g., via a response, log, or the auto-login path) and trivially predict the next IDs (`id+1`, `id+2`, … with a timestamp within a narrow window). Because authentication is then granted purely by `sessions.contains(authentication.getId())` (line 40–44) with no additional proof of possession, an attacker who guesses a valid session ID can forge an authenticated session and impersonate the authorized user.

### [MEDIUM] Weak randomness for session-related state (`java.util.Random` / `ThreadLocalRandom`)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-338
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `java.util.Random` is a deterministic, non-cryptographic PRNG; its state and output are predictable once enough outputs are observed. The initial `id` is only masked to 63 bits, further narrowing the search space. Combined with the sequential `++id` construction, this makes the initial counter value and all derived session IDs enumerable, enabling session-ID prediction/guessing.

### [MEDIUM] Authenticated sessions created without user interaction (auto-login) and stored in a plain in-memory queue
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55`
- **CWE**: CWE-613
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
- **Explanation**: With ~75% probability per call, an `authenticated=true` session is created and added to the in-memory `sessions` queue without any credential validation or user action. Any ID in that queue authenticates successfully on the next `authenticate()` call, so these auto-created sessions are usable (and predictable, per the ID-generation flaw) credentials for the authorized user. The session list is also unbounded in content (capped only at 50 entries with silent eviction of the oldest) and is never invalidated on logout, so stale authenticated IDs remain valid.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

Note on context: this file is part of OWASP WebGoat, a deliberately vulnerable training application whose comments state the insecurity is intentional ("Except that this is a vulnerable app ... so we will"). It is still a real, exploitable authorization flaw in the code as shown, so it is reported below.

### [HIGH] Insecure Direct Object Reference / broken access control on profile update
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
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
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      // let's get this started ...
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      // we will persist in the session object for now in case we want to refer back or use it later
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint trusts the `{userId}` path variable and the request body without verifying that the caller is authorized to modify that profile. The only check (line 52–53) compares the body's `userId` to the authenticated user's ID; it never compares the path variable to the authenticated user, nor does it verify ownership or a role-based permission for the target profile. Any authenticated session can therefore `PUT /IDOR/profile/<victim-user-id>` with a body whose `userId` differs from the caller's (e.g., the victim's own ID), and the endpoint will overwrite the victim's profile color and role (e.g., set `role <= 1` and `color = "red"`), achieving unauthorized modification of another user's data / horizontal privilege escalation. In a real deployment (where this profile would be persisted), this would let an attacker change another account's privileges or attributes.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — no horizontal access control on `/IDOR/profile/{userId}`
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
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
  }
```
- **Explanation**: The endpoint takes `userId` directly from the URL path and loads the corresponding profile with no check that the authenticated session owns or is authorized to view that profile. Any session authenticated as the lesson user (`idor-authenticated-as == "tom"`) can substitute another user's ID in the path and receive that user's profile data (`profileToMap()` is serialized into the response). The only gate is the lesson's own success condition (`userId == "2342388"`), not an authorization check — the code comment itself acknowledges that "secure code would ensure there was a horizontal access control check." In a real deployment this would let any authenticated user read another user's profile/personal data. Note this is the intentionally vulnerable code path of the WebGoat IDOR lesson (a training artifact, not production code); it must not be shipped or deployed as-is.

_No other vulnerabilities found in this file._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: Both the login password and the HS512 signing key are hardcoded in source. Anyone with access to the repository (or any deployed artifact containing this class) can forge valid HS512-signed JWTs for any user (including "Jerry") and log in without credentials, defeating the entire token-based access control.

### [HIGH] Expired JWT claims are trusted to mint new tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: When the access token is expired, the exception's claims are extracted and used to create a fresh, valid access token (via `createNewTokens(user)`). An attacker holding an expired token (or one with a forged/expired `user` claim, since the exception path does not re-verify the signature beyond what jjwt does before expiry handling) can exchange it for a new token indefinitely, bypassing token expiration.

### [MEDIUM] Refresh tokens generated with a non-cryptographically secure RNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` uses `Math.random()`-class (non-CSPRNG) generation, so refresh tokens are predictable. An attacker who can observe or guess token entropy can forge valid refresh tokens and mint new access tokens for any user whose refresh token is guessed, bypassing the one-time-use refresh mechanism.

### [LOW] Refresh tokens stored in a global, user-unbound, non-expiring static list
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-639
- **Evidence**:
```
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: Refresh tokens are stored in a JVM-wide static list with no binding to the user who received them and no expiry/rotation policy. Any valid refresh token can be replayed by anyone holding it regardless of the user embedded in the accompanying JWT, and the list grows unboundedly and is never cleared, weakening revocation and increasing exposure of tokens.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Brute-forceable hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is drawn from a hardcoded list of five single dictionary words (base64-encoded). An attacker who obtains a token (e.g. from the unauthenticated `/JWT/secret/gettoken` endpoint) can trivially brute-force all five candidate secrets offline against the existing signature, recover the key, and then forge a valid token with `username=WebGoat` (and the required `iss`, `iat`, `exp`, `aud`, `sub`, `username`, `Email`, `Role` claims). Submitting that forged token to `/JWT/secret` passes the `WEBGOAT_USER.equalsIgnoreCase(user)` check and grants the "success"/administrator result. The secret provides no real cryptographic strength (5 possibilities), so token authenticity is not enforceable.

### [LOW] Insecure random source for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338
- **Evidence**:
```
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `new Random()` is a non-cryptographic PRNG, so the chosen secret index is predictable and not suitable for selecting a security-critical value. In practice this is subsumed by the five-word list (the secret is brute-forceable regardless), but it removes any marginal entropy the selection step might provide and is incorrect for key material.

### [LOW] Internal exception details disclosed to the caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```
    return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: The raw exception message from token parsing/validation is returned to the client. This leaks internal parser/library details (e.g. which validation step failed, key/algorithm-related errors), aiding an attacker in crafting tokens that bypass validation logic.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret enables token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is hardcoded in source and is the same value used both to sign (`Jwts.builder().signWith(..., JWT_PASSWORD)`) and to verify (`Jwts.parser().setSigningKey(JWT_PASSWORD)`). Anyone with source access (or anyone who can reach the training app) can mint a validly signed token carrying `admin=true` and any `user` value. In `resetVotes` (line 202) the only gate is `Boolean.valueOf(String.valueOf(claims.get("admin")))`, so a forged token with `admin="true"` passes and resets all votes. The `admin` claim is stored as a plain string (`claims.put("admin", "false")`), so it is trivially forgeable.

### [HIGH] Substring-based username validation bypasses authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-639
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the literal string `"TomJerrySylvester"` and `contains()` is a substring test, not an exact match. Any substring of that string is accepted: `user=Tom`, `user=Jerry`, `user=Sylvester`, `user=T`, and — critically — the empty string `""` (`String.contains("")` returns `true`). The same pattern is used at lines 144 and 180. An attacker can log in with `?user=` (empty) or `?user=Tom`, receive a validly signed token, reach the `UserView`, and cast votes via `POST /JWT/votings/{title}`, bypassing the intended valid-user check.

### [MEDIUM] JWTs never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token is issued with only an `iat` (set 10 days in the future) and no `exp` claim. The parser (lines 141, 177, 200) validates only the signature, so once a token is obtained it remains valid indefinitely — including forged tokens — with no expiry enforcement.

### [LOW] Session cookie lacks HttpOnly/Secure/SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created without `HttpOnly`, `Secure`, or `SameSite`. Any script running in the page context (or a network attacker on plaintext connections) can read and replay the token, defeating the token-based access control.

### [LOW] Internal exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:210`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
```
- **Explanation**: The raw exception string from the JWT parser is echoed back to the caller, disclosing internal parser/library details that can help an attacker craft further forgery attempts.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via JWT `kid` header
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
- **Explanation**: The `kid` value is taken directly from the attacker-controlled JWT header (`header.get("kid")`) and concatenated into a SQL query without parameterization or sanitization. Anyone who can submit a token to `/JWT/kid/delete` controls the `kid` claim and can inject arbitrary SQL (e.g., `' OR '1'='1`, UNION-based extraction of `jwt_keys`, or other tables). Since the returned key is used to verify the token signature, an attacker who can extract a known/valid key (or otherwise influence the query) can forge a signed token, and the `username` claims are then trusted — enabling authentication/authorization bypass (e.g., impersonating "Tom"). The query also executes with the application's database privileges, so data read/write depends on those grants.

### [LOW] Internal error details disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:87`
- **CWE**: CWE-209
- **Evidence**:
```
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
(and line 101: `return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();`)
- **Explanation**: Raw SQLException messages (`e.getMessage()`) and JWT exception strings are returned verbatim to the caller. This leaks database schema/driver details, query structure, and internal exception data, which aids an attacker in crafting further injection payloads and probing the environment.

### [LOW] Unvalidated/untyped `kid` header causes unhandled exception
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:70`
- **CWE**: CWE-20
- **Evidence**:
```
final String kid = (String) header.get("kid");
```
- **Explanation**: The header value is force-cast to `String` without checking the type. A `kid` that is not a string (e.g., a JSON number or boolean) throws an uncaught `ClassCastException` inside the signing-key resolver, producing a 500/unhandled error path rather than a controlled rejection. Combined with the SQL injection above, malformed-header handling is also inconsistent — the `SQLException` path is handled, but other failures (including decode errors and cast failures) are not.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Credentials written to application logs (Base64 is not encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated Admin password is emitted to the application log as a Base64-encoded string. Base64 is a reversible encoding, not a form of protection, so anyone with read access to the log (log aggregators, log viewers, log shipping pipelines, lower-privileged operators, or a log-injection/log-forging attacker) can decode it and recover the credential, bypassing the intended authentication check in `completed()`. In a real (non-training) deployment this would be a credential-exposure flaw; the password should never be logged in any encoded form. Note that in WebGoat this is the deliberate, documented behavior of the "Log Bleeding" lesson, so it is an intentional weakness for training rather than an accidental defect.

No other exploitable issues found: the password comparison and endpoint logic are otherwise straightforward, and the random UUID generation is not itself a flaw.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via incomplete HTML filter on echoed username
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:28`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
```
- **Explanation**: The filter only rejects the `<p>` and `<div>` tags; every other HTML/JS tag passes through, and the unsanitized `username` is echoed back to the client via `output(username)` on both the success path (line 32) and the failure paths (lines 25 and 34). The newline→`<br/>` substitution on line 27 shows the output is rendered as HTML in the lesson UI, so an attacker can submit input such as `<script>alert(document.domain)</script>` or `<img src=x onerror=alert(1)>` (with a newline and the word "admin" to reach the success branch, or simply via any failure branch) and execute arbitrary script in the application origin. The filter is also bypassable via case variations (`<SCRIPT>`) and tag-attribute obfuscation, since it uses a naive substring match.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Password hash computed with fast SHA-256 and a static, short, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31`
- **CWE**: CWE-916
- **Evidence**:
```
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
- **Explanation**: Passwords are hashed with a single round of SHA-256 (a fast, unsalted-by-design cryptographic hash) using a single static, short, predictable salt shared across users. An attacker who obtains the hash (e.g., via `getUserHash()`) can precompute or brute-force candidate passwords at very high speed, or reuse precomputed tables, recovering plaintext passwords — especially for weak/common passwords. A proper password KDF (e.g., bcrypt, scrypt, Argon2) with a per-user random salt is required.

### [MEDIUM] Password-derived hash exposed through the public getter
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:12`
- **CWE**: CWE-200
- **Evidence**:
```
@Getter
public class DisplayUser {
  // intended to provide a display version of WebGoatUser for admins to view user attributes

  private final String username;
  private final boolean admin;
  private String userHash;
```
- **Explanation**: `@Getter` generates a public `getUserHash()` that returns the Base64-encoded SHA-256 hash of the user's password. Any consumer of this class (view layer, REST response, template) that renders or serializes the object exposes a password-equivalent credential artifact. Combined with the fast/weak hashing above, this enables offline password recovery by anyone who can reach the display path. The hash should never be exposed; only non-sensitive attributes should be displayed.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user-list endpoints (unauthenticated user enumeration)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {

    ModelAndView model = new ModelAndView();
    model.setViewName("list_users");
    List<User> allUsers = userRepository.findAllUsers();
    model.addObject("numUsers", allUsers.size());
    // add display user objects in place of direct users
    List<DisplayUser> displayUsers = new ArrayList<>();
    for (User user : allUsers) {
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
    }
    model.addObject("allUsers", displayUsers);

    return model;
}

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
- **Explanation**: Neither the HTML view nor the JSON service endpoint performs any authentication or authorization check — no `@CurrentUsername`, no role/admin check, no access-control annotation. Any unauthenticated or low-privilege caller can enumerate every user in the system (names, roles, and the masked-password representation). The fixed variant (`usersFixed`) correctly gates this on `currentUser.isAdmin()`, but the unfixed endpoints remain open.

### [HIGH] Unauthenticated user creation with mass assignment / privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes) / CWE-269 (Improper Privilege Management)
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
- **Explanation**: The POST handler is reachable by anyone (no auth/authorization check) and is mapped to both the vulnerable and the "fixed" admin path. The request body is deserialized directly into the `User` entity and persisted without any allow-list of permitted attributes. An attacker can POST a JSON body with `isAdmin=true` (and any other privileged fields) to create a fully privileged account, or simply create arbitrary users. The "fixed" admin endpoint does not protect this operation either.

### [LOW] Weak, hardcoded password-masking salt on all user-list responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
for (User user : allUsers) {
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
}
```
- **Explanation**: Every user served by the list/JSON endpoints is masked with the same hardcoded, publicly known `PASSWORD_SALT_SIMPLE` salt rather than a per-user secret or the stronger admin salt. Because the salt is fixed and known, the masking scheme provides no meaningful protection against reversal/correlation of password material, and the same weak mask is applied to every user.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [SEVERITY] Open Redirect via Unvalidated `url` Request Parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```
  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    // Intentionally vulnerable: no validation
    return new ModelAndView("redirect:" + url);
  }
```
- **Explanation**: The controller concatenates the user-supplied `url` parameter directly into a Spring redirect view with no validation, allowlist, or scheme restriction. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://attacker.example/phish` and the server will issue a 302 redirect to an arbitrary external origin. Because the redirect is served from the application's own trusted domain, victims are sent to attacker-controlled pages believing they came from the legitimate site, enabling phishing, credential harvesting, or malicious-content delivery. Note that this file is an intentionally vulnerable WebGoat lesson (per the in-code comment), so the flaw is expected by design rather than a defect in a production build; in any real deployment it must be fixed by validating the target against an allowlist and rejecting absolute/external URLs (e.g., `UrlUtils`/allowlist or relative-path-only redirects).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [CRITICAL] Path traversal in profile upload — arbitrary file write / overwrite
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` comes straight from the multipart form and is concatenated into the upload path with no normalization, validation, or canonical-path check. Because `new File(parent, child)` ignores `parent` when `child` is absolute and honors `../` segments, an attacker can submit e.g. `../../../../WEB-INF/web.xml` (or an absolute path) to make the server create/overwrite any file the process can write — including application config, code, or other users' files. `createNewFile()` returning false does not stop the subsequent `FileCopyUtils.copy()`, which overwrites the existing target. This is the classic arbitrary-file-write primitive (the lesson's intended mechanic, but exploitable as written).

### [MEDIUM] Unsanitized username used to build a path that is recursively deleted
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: The `username` (from `@CurrentUsername`) is concatenated into the directory path without any sanitization. If the username contains path separators or `..` segments (i.e., the username is attacker-influenced), the resolved path escapes `PathTraversal/` and `FileSystemUtils.deleteRecursively()` will delete an arbitrary directory tree (and `Files.createDirectories` will create/modify directories outside the intended scope). This is a destructive path-traversal primitive; it is only mitigated by the assumption that usernames are always safe, which the code itself does not enforce.

_Note: the `attemptWasMade`/`solvedIt` logic and the `getProfilePictureAsBase64` filter/`profileDirectoryFiles[0]` mismatch are lesson/correctness issues, not exploitable security flaws, so they are not reported._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [SEVERITY] Insufficient path traversal sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
  return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" relies on a naive `String.replace("../", "")`, which is trivially bypassable. An attacker can supply `....//` (doubled dot segments): the first `../` occurrence is removed, leaving `../` — so the traversal sequence survives. Other bypasses include backslash separators (`..\`) on Windows, URL-encoding/double-encoding of slashes, and absolute paths, none of which are handled. As a result, the uploaded profile file can still be written outside the intended directory (arbitrary file write / path traversal), defeating the purpose of the "fix". A proper fix would canonicalize the path and verify the resolved destination remains within the allowed directory (e.g., `Path.normalize().toAbsolutePath().startsWith(baseDir)`), or simply use a server-generated filename.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal bypassing the query-string filter via URL-encoded characters
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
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
- **Explanation**: The filter inspects the raw query string for literal `".."` or `"/"`, but the value actually used to build the file path (`request.getParameter("id")`) is URL-decoded by the servlet container. An attacker can send e.g. `/PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` — the raw query string contains no literal `..` or `/`, so the check passes, while `id` decodes to `../../path-traversal-secret`. `new File(catPicturesDirectory, id + ".jpg")` then resolves to `<webgoat-home>/path-traversal-secret.jpg` (the secret file written at line 69–76), `getName()` matches the secret branch, and the file contents are returned as `image/jpeg`. The same traversal also reads arbitrary `.jpg`-suffixed files outside the `cats` directory, and the 404 branch (`catPicture.getParentFile().listFiles()`, line 117) leaks directory listings of the resolved parent directory. This is a full arbitrary file read within the servlet's filesystem permissions. The filter must be applied to the decoded parameter (or the path must be canonicalized/validated against the intended base directory) and `..`/separator handling must be rejected after decoding.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write outside the temp directory
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22 (Path Traversal) / CWE-23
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
- **Explanation**: Zip entry names are used verbatim as file paths via `new File(tmpZipDirectory.toFile(), e.getName())` with no canonicalization or containment check. A malicious `.zip` containing entries such as `../../<target>` (or `../../<target>/...`) causes `Files.copy(...)` to write attacker-controlled content outside `tmpZipDirectory`, anywhere the application process has write access (e.g., overwriting files in the WebGoat home/profile directories). `REPLACE_EXISTING` makes overwrite of existing files possible. The subsequent `isSolved(...)` check simply compares profile-picture bytes, so an attacker can overwrite the target profile image (or other files) and the lesson reports success.

### [MEDIUM] Path traversal via uploaded filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```java
if (!file.getOriginalFilename().toLowerCase().endsWith(".zip")) {
  return failed(this).feedback("path-traversal-zip-slip.no-zip").build();
} else {
  return processZipUpload(file, username);
}
```
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The only validation is that the filename ends with `.zip` (case-insensitive). `file.getOriginalFilename()` is used unsanitized in `tmpZipDirectory.resolve(...)`, so a filename like `../../<path>.zip` resolves outside `tmpZipDirectory`, and `FileCopyUtils.copy` writes the attacker-controlled bytes to that resolved location. This is a second arbitrary-file-write primitive (limited to `.zip`-suffixed paths and the process's write permissions).

Note: the intended teaching behavior of this lesson is to demonstrate Zip Slip, and the `@GetMapping` profile-image endpoint is intentionally a stub returning 404. I have not reported the lesson's intentional behavior beyond the two exploitable write primitives above.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Unsigned, forgeable authentication cookie (broken authentication / access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-345
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
...
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
  if (cookieUsername.equals(ATTACK_USERNAME)) {
    return success(this).build();
```
- **Explanation**: The session/authentication credential is a plain (non-signed) encoded username. The server trusts whatever `EncDec.decode(cookieValue)` yields with no signature, MAC, or expiry check. An attacker who knows the encoding scheme (public source) can simply encode `tom` (or `admin`) into `spoof_auth` and replay it to be treated as that user — e.g., to obtain the `success` result for the `tom` attack path. This is the intentional spoof-cookie weakness: the cookie is the sole authorization token and is trivially forgeable.

### [MEDIUM] Hard-coded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Real-looking passwords (`webgoat`, `admin`, `apasswordfortom`) are embedded in source. Anyone with read access to the repository (or the deployed artifact) can authenticate as these accounts. In a training/demo context this is by design, but it is still a hard-coded-secret exposure and must not be carried into a production build.

### [LOW] Session/auth cookie set without HttpOnly (and no SameSite)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:76`
- **CWE**: CWE-1004
- **Evidence**:
```
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The cookie is marked `Secure` but never `setHttpOnly(true)` (and no `SameSite` attribute). Because the cookie is the sole credential, a script-accessible value increases the impact of any XSS/injection in the surrounding app (the cookie can be read by client-side code and sent to an attacker). `HttpOnly` should be set alongside `Secure`.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Security-sensitive value protected by reversible encoding instead of authenticated encryption
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:25`
- **CWE**: CWE-327
- **Evidence**:
```
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: `encode()` applies only reversible transforms (lowercasing, string reversal, hex, Base64) with no keyed cryptography and no integrity/authenticity check. Anyone who can read the cookie can reverse the pipeline and forge a valid-looking value (e.g., a role/identity token), since `decode()` will accept it without verifying authenticity. The random 10-letter `SALT` is only appended, not used as a cryptographic key, so it provides no protection against forgery. If this encoder is used to protect security-sensitive state (as the `spoofcookie` lesson demonstrates), an attacker can construct arbitrary values that pass `decode()`, defeating the intended protection.

### [MEDIUM] Unhandled exception on malformed input enables denial of service
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-755
- **Evidence**:
```
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` is reachable with attacker-controlled input (e.g., a crafted cookie). If the decoded bytes are shorter than `SALT.length()` (10 chars), `decoded.length() - SALT.length()` is negative and `substring()` throws `StringIndexOutOfBoundsException`. Additionally, `base64Decode()` throws `IllegalArgumentException` on invalid Base64 and `hexDecode()` throws on invalid hex. These are unhandled in the caller's path, so a single malformed cookie value can crash the request/thread, causing a denial of service.

_Note: This file is explicitly labeled "PoC: weak encoding method" and is part of the intentionally vulnerable WebGoat training application; the weak encoding is the designed lesson, not an accidental defect. It is reported here as a concrete weakness because the encoding is reversible and unauthenticated._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in LIKE query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
  String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL statement executed via `Statement.executeQuery()` (line 56) with no parameterization, escaping, or sanitization. An attacker controls the entire query fragment, so they can break out of the `LIKE` literal (e.g., with a single quote) and inject arbitrary SQL — reading the `access_log` table, bypassing the intended filter, or (as this lesson's design implies) issuing destructive statements against the database. Impact: full unauthorized read/write/delete of the underlying data store and any data reachable through the application's database credentials.

### [MEDIUM] Reflected XSS via unescaped exception message in HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-79
- **Evidence**:
```
            return failed(this)
                .output(
                    "<span class='feedback-negative'>"
                        + e.getMessage()
                        + "</span><br>"
                        + output.toString())
                .build();
```
- **Explanation**: The `SQLException` message is concatenated into an HTML fragment (and rendered as markup, per the `feedback-negative` span) without any encoding. Because the user-controlled `action` string is embedded in the failing query, the exception message typically echoes the query text containing the attacker's input. An attacker can submit a payload such as `<script>...</script>` in `action_string`; the error message reflecting that payload is then rendered as HTML, executing attacker-controlled script in the victim's browser (same pattern at line 91). Impact: reflected XSS in the lesson page context.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaws below are intentional/by-design for the lesson. They are still real, exploitable weaknesses in the code as written.

### [HIGH] SQL injection via unsanitized concatenation of `userid`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `accountName` (the `userid` request parameter) is concatenated directly into the SQL string, while only `login_count` is bound via the PreparedStatement. An attacker supplies a crafted `userid` value that breaks out of the unquoted/unsanitized fragment and alters the query (e.g., changing the `WHERE` clause or unioning additional rows), allowing arbitrary data extraction from `user_data` and beyond. The `login_count` parameter is safely parameterized, so the injection surface is `userid`.

### [MEDIUM] Reflected XSS via unescaped user input in lesson output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```
.output("Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: `queryString` (which embeds the raw `accountName` from line 45) and `login_count` are reflected into the `output` string with no HTML encoding. WebGoat renders the lesson output as HTML (the output already contains literal `<br>` tags), so an attacker can inject markup/script via either parameter and execute it in the victim's browser in the context of the application.

### [LOW] Sensitive error details reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```
.output(
    sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: The raw SQL exception message (and the reconstructed query, including the injected `accountName`) is returned to the client, leaking schema/query details that aid in further exploitation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

Note on context: this file is part of WebGoat, an intentionally vulnerable training application, so the issues below are by design for the lesson. That said, as a code review I report what is actually present.

### [HIGH] SQL injection via string concatenation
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
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed via `statement.executeQuery(query)` (line 62). An attacker controls both values, so they can terminate the string literal and inject arbitrary SQL (e.g., a crafted `name`/`auth_tan` to bypass the `auth_tan` check and read additional rows, which the lesson checks via `results.getRow() > 1`). This is the lesson's intended exploit; in a non-training deployment this would expose the entire `employees` table and allow full query manipulation.

### [MEDIUM] Reflected XSS via unescaped HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
for (int i = 1; i < (numColumns + 1); i++) {
  table.append("<td>" + results.getString(i) + "</td>");
}
```
- **Explanation**: Result-set cell values are concatenated into an HTML table and returned as the `AttackResult` output, which is rendered as HTML. Any value containing markup (e.g., `<script>` or an `onerror` attribute in a cell) is injected into the page. The same pattern exists in the error paths at lines 89 and 95, where `e.getMessage()` (which can echo the attacker-supplied query) is inserted into an HTML `<span>` without encoding, and in the column-name loop at line 110.

### [LOW] Log statement built by string concatenation with weak quote handling
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```java
action = action.replace('\'', '"');
...
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The log query is constructed by concatenation. The `replace('\'', '"')` only neutralizes single quotes; it does not use parameterized queries and is fragile across dialects (e.g., backslash escaping in MySQL, or other quote-escaping conventions). It is not cleanly exploitable as-is, but it is the same unsafe pattern and should be parameterized.

_Note: this is WebGoat, a deliberately vulnerable training app, so the SQL injection is the intended lesson content rather than an accidental flaw. In any real deployment, all of the above should be fixed (PreparedStatement/parameterized queries, output encoding/escaping, parameterized logging)._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation of user-supplied request parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```
  @PostMapping("/SqlInjection/attack9")
  @ResponseBody
  public AttackResult completed(@RequestParam String name, @RequestParam String auth_tan) {
    return injectableQueryIntegrity(name, auth_tan);
  }

  protected AttackResult injectableQueryIntegrity(String name, String auth_tan) {
    ...
    String queryInjection =
        "SELECT * FROM employees WHERE last_name = '"
            + name
            + "' AND auth_tan = '"
            + auth_tan
            + "'";
    ...
    Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
    SqlInjectionLesson8.log(connection, queryInjection);
    statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed via `Statement.execute()` (which also permits updates, not just queries). An attacker can close the string literal and inject arbitrary SQL (e.g., `' OR '1'='1` or a stacked/UPDATE-style payload) to read, modify, or delete data in the `employees` table — in this lesson, the injected query is used to alter John's salary, which is then committed on success. No parameterization, escaping, or input validation is applied. This is the deliberately vulnerable design of this WebGoat training lesson (the endpoint exists to demonstrate SQL injection), so it is not a defect to be "fixed" in the training context — but if this code were deployed outside the training environment it would be a critical, exploitable injection flaw. The correct pattern in a real application is a `PreparedStatement` with bound parameters (e.g., `?` placeholders) and `executeQuery()`/`executeUpdate()` instead of string-built `Statement` execution.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization via untrusted XStream payload (unauthenticated endpoint)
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
- **Explanation**: The `/VulnerableComponents/attack1` endpoint (no authentication/authorization checks) accepts an attacker-controlled `payload` string and passes it directly to `XStream.fromXML()`. `XStream` deserializes arbitrary Java objects from the XML, and the only "protection" is a cosmetic string cleanup (`replace("+", "")`, `replace("\r", "")`, etc.), which does not prevent gadget-chain payloads. A crafted XML document can instantiate classes reachable from the classpath (e.g., the CVE-2013-7285-style gadget the comment references), and the subsequent `contact.getFirstName()` at line 49 triggers the gadget, leading to arbitrary code execution / object-graph manipulation in the server process. The alias/ignoreUnknownElements settings do not restrict the classes XStream is allowed to instantiate (no blacklist/whitelist is configured), so the deserialization is effectively unrestricted. Note: this is the deliberate, documented purpose of the WebGoat training lesson — the code is intentionally insecure for teaching; if this code were ever deployed outside the training environment, it would be a critical, unauthenticated RCE.

_Note: The file's sole purpose is to demonstrate this vulnerability in the WebGoat training application, so this is an intentional weakness by design rather than an accidental defect._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is a raw `@RequestParam` value concatenated directly into the HTML response body (returned via `.output(cart.toString())`) with no encoding or sanitization. An attacker who crafts a URL/link with a payload such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>` in `field1` gets arbitrary script execution in the victim's browser in the origin of the app (session theft, defacement, actions as the user). Note that the `XSS_PATTERN` check (line 52/74) only matches a narrow `<script>(console.log|alert)(...)</script>` shape and is used solely to gate the lesson-completion result — it is not a sanitizer and does not protect the reflected output; other payloads (e.g., `<img onerror=...>`, `<svg onload=...>`) are not blocked. Context: this is WebGoat's intentionally vulnerable lesson (`xss-reflected-5a`), so the flaw is deliberate for training; it is exploitable as-is anywhere the endpoint is reachable outside an isolated lab.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [LOW] Assignment bypass via empty-string `contains()` check
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-754 (Improper Check for Unusual or Exceptional Conditions) / logic flaw
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: `String.contains("")` always returns `true`. `userToFileContents` is populated only in `initialize(WebGoatUser)`, which runs when the lesson page is loaded. If the endpoint is called directly (e.g., a POST to `/xxe/blind` by an authenticated user who never initialized the lesson, or after `initialize` removed the entry), `fileContentsForUser` defaults to `""` and the `contains` check succeeds for any request body — the attacker passes the assignment without performing the XXE/blind-send attack at all. The check should explicitly reject an empty `fileContentsForUser` (e.g., `if (!fileContentsForUser.isEmpty() && commentStr.contains(fileContentsForUser))`).

Note: the XML parsing itself (`comments.parseXml(commentStr, false)`) is the intentional, documented XXE lesson behavior of WebGoat and is not reported here. The `userToFileContents` map being a plain `HashMap` and the malformed log message in `createSecretFileWithRandomContents` are code-quality issues, not exploitable weaknesses, and are excluded per scope.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] "Security enabled" path does not disable external XML entities (XXE remains exploitable)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
- **CWE**: CWE-611
- **Evidence**:
```
  73      // TODO fix me disabled for now.
  74      if (securityEnabled) {
  75        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
  76        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
  77      }
```
- **Explanation**: The `securityEnabled` branch is intended to make the parser safe, but the values assigned to `XMLConstants.ACCESS_EXTERNAL_DTD` and `XMLConstants.ACCESS_EXTERNAL_SCHEMA` are wrong. The documented/recognized values for these properties are `"all"`, `"none"`, and `"default"`; an empty string is not a value that disables external access (the JDK treats it as not restricting external DTD/schema access). The code even admits this with the `// TODO fix me disabled for now.` comment. As a result, when callers invoke `parseXml(xml, true)`, the `XMLStreamReader` still resolves external DTDs/entities, so an attacker-controlled XML payload containing a `DOCTYPE` with an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) can still be unmarshalled, enabling local file disclosure / SSRF-style external fetches. The fix is to set both properties to `"none"` (and, where applicable, disable external entities on the factory), e.g. `xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "none");`.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) parsing of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The request body is parsed as XML whenever the client-supplied `Content-Type` header contains `application/xml`, and the parse call passes `false` (i.e., XXE protection is not applied). An attacker controls both the header and the body, so they can submit an XML payload containing external/parameter entities (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) and have the parser resolve and embed local file contents into the parsed `Comment` text, which is then stored and returned/evaluated via `checkSolution`. This allows reading arbitrary files readable by the application process — the exact impact the lesson is designed around, and a real exploitable XXE in the code as written.

### [LOW] Internal stack trace disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full stack trace of any exception thrown during XML parsing is returned to the caller in the response output. This leaks internal class names, package paths, library versions, and file layout, which aids attackers in crafting further exploits (e.g., identifying which parser/library is in use and where).

Note: this file is a WebGoat training lesson, so the XXE is the intended teaching behavior of the lesson. The findings above describe the vulnerabilities present in the code as written.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

Note on context first: this file is WebGoat's "Simple XXE" training lesson — WebGoat is an intentionally vulnerable application whose lessons exist to be exploited. The findings below are the concrete weaknesses present in the code as written, not defects in a production deployment.

### [HIGH] XML External Entity (XXE) via untrusted XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: `commentStr` is attacker-controlled request body text (`@RequestBody String commentStr`, consumed with `ALL_VALUE`), and it is passed to the XML parser with the safe-mode/protection flag set to `false`. An attacker can supply XML containing external entity declarations (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or an HTTP-fetching entity) and have the server resolve them — enabling local file disclosure and out-of-band/SSRF-style callbacks. This is the intended purpose of the lesson, so it is not a defect to fix in WebGoat itself, but the code as written is genuinely exploitable and must never be reused outside the training sandbox.

### [LOW] Stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
```
- **Explanation**: The full exception stack trace (class names, internal package paths, line numbers, potentially sensitive values in the message) is returned to the client via `failed(this).output(error).build()`. In a real deployment this leaks internal structure and can aid attackers; here it is by design so learners can see why their attempt failed.

No other vulnerabilities (hardcoded secrets, open redirect, path traversal, etc.) are present in this file. The `/xxe/sampledtd` endpoint only returns placeholder DTD text with `replace-this-by-...` tokens, not a live resource.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload enabling arbitrary file write/delete
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (Path Traversal) / CWE-73 (External Control of File Name)
- **Evidence**:
```
try (InputStream is = multipartFile.getInputStream()) {
    var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
    Files.deleteIfExists(destinationFile);
    Files.copy(is, destinationFile);
}
```
- **Explanation**: `multipartFile.getOriginalFilename()` is used directly as the destination path component with no validation, sanitization, or canonicalization check. A crafted multipart filename such as `../../../../etc/cron.d/pwn` (or an absolute path like `/etc/cron.d/pwn`, since `Path.resolve` discards the base when given an absolute path) causes `destinationDir.toPath().resolve(...)` to resolve outside the intended upload directory. `Files.copy` then writes the attacker-controlled content to that arbitrary location, and `Files.deleteIfExists` will delete any pre-existing file at that path first — arbitrary file write and arbitrary file deletion with the privileges of the application.

### [LOW] Absolute server filesystem path disclosed by unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:69`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
@RequestMapping(
    path = "/file-server-location",
    consumes = ALL_VALUE,
    produces = MediaType.TEXT_PLAIN_VALUE)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the configured absolute upload directory path (`webwolf.fileserver.location`) to any caller, with no authentication check and `consumes = ALL_VALUE`. This leaks internal server layout/paths that can aid further attacks (e.g., crafting traversal payloads or targeting files alongside the upload directory).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Passwords are compared without any hashing/salting, so credentials are effectively stored and processed in cleartext. Anyone who obtains the credential store (or logs/snapshots containing it) can read all user passwords, and any captured credential is directly usable for login. This breaks the core requirement that stored passwords be protected by a strong, salted one-way hash.

### [HIGH] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection for every request means state-changing requests (e.g., POST /files, POST /requests, and any authenticated POST endpoints) can be triggered cross-site by an attacker-controlled page using the victim's authenticated session cookie. An attacker can cause the victim to perform unintended actions (file uploads, requests, etc.) without their consent.

### [MEDIUM] Unauthenticated access to state-changing POST endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to `/files` and `/requests` are permitted without any authentication. An unauthenticated attacker can invoke these endpoints directly (and, combined with CSRF being disabled, also via a victim's browser). Depending on what these endpoints do (e.g., creating/uploading files or submitting requests), this allows anonymous users to perform actions that should require an authenticated session.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator `env` and `configprops` endpoints exposed, leaking secrets and configuration
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
81  management.endpoint.health.show-details=always
82  management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: `/actuator/env` returns the full environment (system properties and environment variables) and `/actuator/configprops` dumps every configuration property, including `WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, and any other secrets bound to the environment. `health.show-details=always` additionally exposes internal DB/component details. Anyone who can reach the management endpoint (which is exposed on the same port as the app) can harvest credentials and internal configuration. These endpoints should be removed or restricted (e.g., bound to loopback, behind authentication, or excluded from web exposure).

### [HIGH] Hardcoded default keystore password and keystore shipped in classpath
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
13  server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
14  server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default keystore is a fixed file bundled in the application artifact and the default password is the well-known literal `password`. Anyone with access to the artifact (or the running deployment) can extract the private key and decrypt/impersonate TLS traffic. The default should be removed (fail fast when `WEBGOAT_KEYSTORE`/`WEBGOAT_KEYSTORE_PASSWORD` are not set) and the keystore should not ship in the classpath.

### [MEDIUM] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
16  server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: SSL/TLS is off unless explicitly enabled, so the app serves HTTP by default. Credentials, session cookies, and lesson data are transmitted in cleartext. The default should be `true` (or the app should refuse to start without TLS), and the advertised `webgoat.url` (line 47, `http://...`) should match.

### [MEDIUM] Stack traces included in error responses by default
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
1  spring.web.error.include-stacktrace=always
```
- **Explanation**: `include-stacktrace=always` returns full stack traces (class names, file paths, internal framework details) in error responses to any client. This aids attackers in mapping the application and identifying vulnerable components. Stack traces should be limited to server-side logging (or `on-param`/`never`).

### [LOW] SQL statements logged at INFO level
- **File**: `src/main/resources/application-webgoat.properties:37`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
37  logging.level.org.hidbernate.SQL=INFO
```
- **Explanation**: Logging Hibernate SQL at INFO writes queries (and, depending on driver/logging setup, bound parameter values) to application logs. Log files are typically more widely readable than the application itself, exposing user data and internal query structure. Logging should be at WARN/ERROR in production.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials sent from client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded in client-side source code that is served to and readable by every visitor. Anyone can view the file (or the network response), extract the hardcoded Jerry credentials, and reuse them to authenticate as that account, bypassing any intended credential protection and giving the attacker a valid session as that user.

### [MEDIUM] Access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the short-lived access token and the long-lived refresh token are persisted in `localStorage`, which is readable by any JavaScript running on the origin. If any XSS is present (or an attacker can inject script via another page/dependency), the attacker can steal both tokens and use the refresh token to mint new access tokens indefinitely, defeating short-lived token expiry.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Reflected XSS via attack feedback/output rendered as raw HTML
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
- **Explanation**: Both `renderFeedback` and `renderOutput` take the server's response body (`data.feedback` / `data.output`, from `onSuccessResponse` at lines 120-121) and inject it into the DOM via jQuery `.html()`. The response is attacker-influenced — the form submission is the attacker's own input being reflected/processed by the lesson endpoint. Any HTML/JS in the response is parsed and executed in the page context (e.g., `<img src=x onerror=...>`, `<script>`-equivalent vectors), giving an attacker script execution in the WebGoat session. The `removeSlashesFromJSON` and `polyglot.t()` calls do not sanitize markup — `polyglot.t()` only translates the string, and `.html()` treats the result as trusted HTML.

### [MEDIUM] XSS via lesson content rendered as raw HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The model's `content` attribute is inserted via `.html()` without sanitization. Any markup present in the content string is parsed as live HTML. If the content is ever influenced by server-side data or user-supplied values (e.g., a lesson rendered with reflected/dynamic data rather than a static template), embedded script/event-handler markup executes in the application context.

_No vulnerabilities found._
