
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
- **Explanation**: The endpoint deserializes a full `Email` from the request body and persists it without any authentication check and without validating the recipient (or any other client-supplied field such as `read` status). Any caller can inject emails into any user's mailbox (e.g., a victim's address), or forge mail content, since the client fully controls the object. Only `time` is server-controlled; everything else is attacker-controlled.

### [LOW] State-changing GET (marking emails read) triggerable cross-site
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:34`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
      if (emails != null && !emails.isEmpty()) {
        modelAndView.addObject("total", emails.size());
        modelAndView.addObject("emails", emails);
        // Opening the mailbox marks everything as read, clearing the unread badge on the button.
        emails.stream().filter(email -> !email.isRead()).forEach(email -> email.setRead(true));
        mailboxRepository.saveAll(emails);
      }
```
- **Explanation**: `GET /mail` mutates server state (sets all emails to read and persists). A simple cross-site GET (e.g., an `<img>` tag or forced navigation) can trigger this, causing unread emails to be silently marked read — a state-changing GET that is trivially CSRF-able. Impact is low (loss of unread state), but it violates safe-method semantics.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection in schema creation via user-controlled username

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into the SQL statement without any escaping or parameterization. The username is attacker-controlled (it flows in via `addUser(username, password)` from registration/user-creation paths and is then used here via `webGoatUser.getUsername()`). A username containing a `"` character (e.g. `x"; DROP SCHEMA <name>; --` or `x" authorization ...`) breaks out of the quoted identifier and allows arbitrary SQL to be executed by the database connection (which runs with `dba` authorization). This can lead to dropping/modifying schemas, tampering with other users' data, or executing further statements depending on driver multi-statement support — i.e., full database-level compromise rather than just a failed schema creation. The correct fix is to never interpolate identifiers into SQL: use a strictly validated/allow-listed username (e.g. `[A-Za-z0-9_]+`) and/or a parameterized/safe schema-creation mechanism, and quote/escape the identifier properly.

Note also that the same untrusted username is passed to `flywayLessons.apply(webGoatUser.getUsername())` on the next line, which is worth auditing for the same class of issue, but its behavior is not fully visible in this file.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass in `verifyAccount` — incorrect/missing answers are accepted
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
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
- **Explanation**: The method only rejects answers that are present *and* wrong. It never requires the expected keys to be present, and it never rejects extra/unknown keys. Because the size check only compares the number of entries (2), an attacker can submit a map such as `{"foo": "x", "bar": "y"}` or `{"secQuestion0": "Dr. Watson", "decoy": "anything"}` — size 2, no wrong answer present — and verification returns `true`. Account verification is therefore bypassable without knowing any of the correct answers, defeating the purpose of the challenge.

### [HIGH] Verification ignores the `userId` parameter and always validates against a hardcoded user
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: The `userId` argument passed by the caller is never used; every verification is performed against the hardcoded `verifyUserId` (1223445). The caller's claimed identity is never bound to the stored credentials, so any user can be "verified" as the stored account regardless of the `userId` supplied, breaking the identity-to-credential binding and the access-control guarantee of this check.

### [LOW] Security-question answers hardcoded in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:18`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
```
- **Explanation**: The correct verification answers are embedded in the source (and thus recoverable from the repository, build artifacts, or decompiled classes). Anyone with access to the source can bypass the challenge trivially, and the same values are reused for every verification. Secrets should be stored in a protected backend store, not in source code.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [SEVERITY] HIGH SQL Injection via string concatenation into PreparedStatement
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
- **Explanation**: The query is built by concatenating the attacker-controlled `username_login` and `password_login` request parameters directly into the SQL string, so the `PreparedStatement` provides no injection protection. Although the username is whitelisted to "Larry", `password_login` is fully attacker-controlled and is concatenated verbatim. An attacker can submit a password such as `x' OR '1'='1` (or a UNION/boolean-based payload) to bypass the password check, read the `challenge_users` table, or otherwise manipulate the query — e.g., `password_login=' OR '1'='1` yields a matching row and grants the challenge flag. The fix is to use bound parameters (`?` placeholders with `setString`) instead of string concatenation.

Note: this file is part of WebGoat, an intentionally vulnerable training application, and the vulnerability appears to be the designed purpose of Challenge 5; it is reported here as a source-code review finding, not as a recommendation to deploy this code.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA keys generated with small public exponent (Fermat primes 3, 5, 17, 257)

- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29`
- **CWE**: CWE-327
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
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: Key generation randomly selects the public exponent from a list that includes tiny values (3, 5, 17, 257) instead of a standard exponent (e.g., 65537). With a small public exponent, textbook RSA is broken for small plaintexts: any message whose integer value is below n^(1/e) can be recovered directly by computing the integer e-th root of the ciphertext (for e=3 on a 2048-bit modulus, plaintexts up to ~683 bits / ~85 bytes are recoverable; for e=5, ~410 bits). It is also vulnerable to Håstad's broadcast/low-exponent attacks when the same message is encrypted under multiple keys sharing the small exponent. The impact is confidentiality loss of anything encrypted with these keys. The commented-out `keyPairGenerator.initialize(2048);` (which would use the standard exponent) confirms this is the intended weak configuration. Only 65537 is a safe choice; the small Fermat primes must be removed from the list.

_No other exploitable issues found._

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

### [MEDIUM] Reflected HTML/JS injection via incomplete tag filter and unsanitized echo
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:28`
- **CWE**: CWE-79
- **Evidence**:
```java
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
...
return failed(this).output(username).build();
```
- **Explanation**: The only tags blocked are `<p>` and `<div>`; every other HTML/JS tag (e.g. `<script>`, `<img onerror=...>`, `<svg onload=...>`, `<iframe>`) passes the filter. The raw `username` is echoed back via `output(username)` on both the success and failure paths, and the `<br/>` replacement for newlines indicates the output is rendered as HTML in the lesson UI. An attacker can POST a payload such as `<img src=x onerror=alert(1)>` (with a newline before "admin" if the success path is desired) and have arbitrary markup/script execute in the page context. Note this is the intentionally vulnerable WebGoat training lesson, but as written the filter is incomplete and the echo is unsanitized.

_No other vulnerabilities found._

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

### [CRITICAL] Arbitrary file write via unsanitized `fullName` in profile upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
      File uploadDirectory = cleanupAndCreateDirectoryForUser(username);

      try {
        var uploadedFile = new File(uploadDirectory, fullName);
        uploadedFile.createNewFile();
        FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is attacker-controlled (the multipart form field) and is concatenated directly into a `File` path with no sanitization or canonical-path validation. A value such as `../../../etc/cron.d/evil` (or an absolute path, which `new File(parent, child)` ignores the parent for) escapes the `PathTraversal/<username>` upload directory. `createNewFile()` followed by `FileCopyUtils.copy(file.getBytes(), uploadedFile)` then writes the attacker-supplied bytes to that arbitrary location, overwriting any file the application process can write. Impact: arbitrary file write/overwrite on the host (e.g., application config, scripts, cron jobs), leading to code execution or full compromise of the app host.

### [MEDIUM] Recursive deletion of a path derived from unsanitized `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
  @SneakyThrows
  protected File cleanupAndCreateDirectoryForUser(String username) {
    var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    if (uploadDirectory.exists()) {
      FileSystemUtils.deleteRecursively(uploadDirectory);
    }
    Files.createDirectories(uploadDirectory.toPath());
    return uploadDirectory;
  }
```
- **Explanation**: `username` is concatenated into the path without validation, then the resulting directory is recursively deleted and recreated before every upload. If the username contains traversal sequences (e.g., `../../something`), `uploadDirectory` resolves outside `webGoatHomeDirectory` and `FileSystemUtils.deleteRecursively` deletes an arbitrary directory tree. Impact: destructive arbitrary-directory deletion. This is exploitable whenever the username is attacker-influenced (e.g., a username chosen at signup/registration); the code itself performs destructive operations on an unvalidated path, which is the weakness.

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
  ...
    var id = request.getParameter("id");
    var catPicture =
        new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
```java
    if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
      return ResponseEntity.ok()
          .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
          .body(FileCopyUtils.copyToByteArray(catPicture));
    }
```
- **Explanation**: The filter inspects the raw query string, but the value used to build the file path comes from `request.getParameter("id")`, which is URL-decoded by the container. An attacker sends e.g. `/PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` — the raw query string contains no literal `..` or `/`, so the filter passes, while the decoded `id` becomes `../../path-traversal-secret`. `new File(catPicturesDirectory, id + ".jpg")` then resolves to `<webgoat-home>/path-traversal-secret.jpg`, the secret file written by `initAssignment()`. Because `catPicture.getName()` is `path-traversal-secret.jpg`, the special branch serves its contents (`"You found it submit the SHA-512 hash of your username as answer"`) as a JPEG body. The same technique reads any `*.jpg`-suffixed file the process can read (arbitrary file read), and the 404 branch (`catPicture.getParentFile().listFiles()`, line 117) leaks the names of files in the resolved parent directory.

_Note: this file is WebGoat's intentionally vulnerable training lesson, so the flaw is by design; it is reported here as a concrete, exploitable weakness in the code as shown._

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

### [HIGH] Forgeable authentication cookie accepted without any signature or integrity check
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity)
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
- **Explanation**: The cookie (`spoof_auth`) is the only credential used to identify the user, and the server trusts it after a reversible, unauthenticated decode (`EncDec.decode`). The value is only base64-style encoded (see `EncDec.encode(lowerCasedUsername)` at line 73), not signed or MACed. An attacker can simply encode the target username (e.g. `tom`) and send it as the `spoof_auth` cookie; `cookieLoginFlow` will decode it, confirm it is a known user, and return `success(this)` — i.e., the lesson is "solved" without knowing the password. This is a broken-authentication / authentication-bypass flaw (the cookie is bearer-equivalent and trivially forgeable).

### [MEDIUM] Hardcoded credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Username/password pairs (including the attacker-targeted `tom` credential) are committed in plaintext in source. Anyone with read access to the repository can authenticate as these users, and the values are never rotated or externalized. (Note: this is by design for the training lesson, but it is still a hardcoded-secret weakness in the code as written.)

### [LOW] Session cookie set without HttpOnly
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie is marked `Secure` but never `setHttpOnly(true)` (and no `SameSite` attribute is set). Any XSS in the application context can read the cookie via `document.cookie` and replay it, defeating the intent of the cookie as a credential. A missing HttpOnly flag also means the credential is exposed to any client-side script.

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

### [CRITICAL] SQL injection via string concatenation in query construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
        query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: `accountName` (bound from the `userid_6a` request parameter) is concatenated directly into a SQL statement and executed via `Statement.executeQuery(query)` (line 72). An attacker can supply an arbitrary payload (e.g., a `UNION SELECT`) to read rows from `user_data` — the lesson's own success check (line 104) requires the output to contain `dave` and `passW0rD`, confirming the query is designed to extract credential-bearing data. In a real (non-training) deployment this would be an unauthenticated SQL injection enabling full table disclosure, with no parameterization, escaping, or input validation. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the injection is the designed lesson content rather than an accidental defect; it would still be a critical finding if this code were shipped in a production application.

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

Note: this file is part of WebGoat, a deliberately vulnerable training application, so these flaws are intentional lesson material — but they are real, exploitable weaknesses in the code as written.

### [HIGH] SQL injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `accountName` (the `userid` request parameter) is concatenated directly into the SQL string, while only `login_count` is bound via `PreparedStatement`. An attacker supplies a crafted `userid` value that breaks out of the string literal in the `userid=` clause, altering the query structure (e.g., widening the result set). Because the query is executed and the full result set is returned to the caller, an attacker can read rows beyond their account — the lesson's own success criterion is "more than one user" (`results.getRow() >= 6`), confirming the query is fully attacker-influenced. The partial fix (parameterizing `login_count`) leaves the primary injection vector intact.

### [MEDIUM] Reflected XSS via unescaped parameters reflected into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output(
        "Could not parse: "
            + login_count
            + "<br> Your query was: "
            + queryString.replace("?", login_count))
    .build();
```
(and the same reflection of `queryString` — which embeds `accountName` — at lines 82, 90, 97, 104 and 114)
- **Explanation**: The output string is built with raw `<br>` tags and is rendered as HTML in the lesson UI. Both `login_count` and `accountName` are interpolated into it without encoding (`queryString` contains the raw `accountName`). An attacker who submits HTML/script in either parameter gets it reflected unescaped into the page, allowing script execution in the lesson's origin and session context.

No other exploitable weaknesses found beyond the above (e.g., the `SQLException` message reflection at line 104 is a minor information-disclosure side effect of the injection path, not a separate vector).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

Note on context: this file is part of WebGoat, an intentionally vulnerable training application. The vulnerabilities below are real and exploitable as written — in this codebase they are the intended lesson content rather than defects to be "fixed" in place. They would be serious if this code were deployed as a real application.

### [HIGH] SQL injection via string concatenation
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
- **Explanation**: `name` and `auth_tan` are request parameters concatenated directly into a `SELECT` executed via `Statement` (line 62). An attacker can break out of the string literals (e.g., `name = 'x' OR '1'='1' --`) to bypass the `auth_tan` check, enumerate/extract the `employees` table, or run arbitrary queries. This is the lesson's intended flaw; deployed outside a training environment it would expose or modify all data reachable by the application's database account.

### [MEDIUM] Reflected XSS via unescaped HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
```
- **Explanation**: Result column values (and, at lines 89 and 95, `e.getMessage()` from the SQL exception, which can echo the injected query/input) are concatenated into HTML with no encoding and returned as the `AttackResult` feedback, which the UI renders as HTML. An attacker who can control the retrieved data (e.g., via the SQL injection above, or stored values containing markup) can inject script/HTML into the response, executing in the browser of whoever views the result.

_No other exploitable issues found._ Note that `log()` (line 131) also builds SQL by concatenation, but it replaces `'` with `"` before inserting, which prevents quote-based breakout, so it is not directly exploitable as written.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation of request parameters

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```java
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
- **Explanation**: The two request parameters (`name`, `auth_tan`) are concatenated directly into a SQL statement and executed with `statement.execute(queryInjection)`. An unauthenticated attacker can supply a payload such as `x' OR '1'='1` (or a stacked/update payload, e.g. `'; UPDATE employees SET salary=... --`) to alter the query and, because the statement is executed inside an interactive transaction with `CONCUR_UPDATABLE` and committed on success, can modify the `employees` table (e.g., raise John's salary). Impact: full read/write of the database, bypassing the intended integrity check. Note: this is WebGoat's intentionally vulnerable lesson, so the flaw is by design for training — it must not be deployed outside the training environment.

### [LOW] Raw SQL exception message reflected into HTML output

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (SQLException e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The exception message from the database is concatenated into the HTML output without escaping. Database error messages typically echo the failing statement, which contains the attacker-supplied `name`/`auth_tan` values, so the injected input can be reflected back into the page (potential HTML/script injection and disclosure of schema/query details). Severity is low because rendering/escaping behavior depends on the WebGoat framework, but the output is emitted as raw HTML.

_Note: the `auth_tan = '3SL99A'` literals in this file are the lesson's hardcoded training data, not a secret, and are not reported._

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [SEVERITY] CRITICAL Insecure XML deserialization of untrusted request payload (XStream)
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
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()` without any class allowlist/blacklist, validator, or safe-mode configuration. XStream will instantiate and populate arbitrary classes reachable through the classloader (e.g., via known gadget chains such as the CVE-2013-7285-style triggers this lesson demonstrates), and the subsequent `contact.getFirstName()` call can fire the gadget. An unauthenticated remote attacker can POST a crafted XML body to `/VulnerableComponents/attack1` to achieve arbitrary object instantiation and, depending on available gadget classes, remote code execution. The "sanitization" (stripping `+`, CR/LF, and whitespace around `>`/`<`) is cosmetic and does not prevent deserialization of attacker-controlled XML. Note: this is the intentional subject of the WebGoat lesson, but as written the endpoint is a genuine, exploitable insecure deserialization sink.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` concatenated into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is taken directly from the request and concatenated into an HTML response (`cart.toString()` is returned as the lesson output) with no encoding or sanitization. An attacker can supply an arbitrary `<script>` payload in `field1` and it will be reflected into the page, executing in the victim's browser. Note the only guard is the narrow `XSS_PATTERN` (`.*<script>(console\.log|alert)\(.*\);?</script>.*`), which matches only that exact shape and is bypassed by trivial variations (e.g., other event handlers, `<img onerror=...>`, mixed case is handled but alternate tags/attributes are not). The output is also rendered in the lesson UI, so the payload executes in the WebGoat origin. (Context: this is WebGoat, an intentionally vulnerable training app, so the flaw is by design — it is the lesson's intended target rather than an accidental defect; flagging it as a real, exploitable weakness in the code as shown.)

### [MEDIUM] Weak/bypassable input filter for `field2`
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:31`
- **CWE**: CWE-20
- **Evidence**:
```java
public static final Predicate<String> XSS_PATTERN =
    Pattern.compile(
            ".*<script>(console\\.log|alert)\\(.*\\);?</script>.*", Pattern.CASE_INSENSITIVE)
        .asMatchPredicate();
```
- **Explanation**: The only check on `field2` is a regex that requires the literal `<script>` tag wrapping `console.log` or `alert`. It does not detect XSS payloads using other tags/attributes (`onerror`, `onload`, `<img>`, `<svg>`, `javascript:` URLs, etc.), and it only rejects the payload — it does not sanitize it. This means the "filter" provides a false sense of protection and is easily bypassed; combined with the unsanitized `field1` sink, any XSS payload not matching that exact pattern passes straight through.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

Note on scope: this file is part of WebGoat, an intentionally vulnerable training application — the XXE parsing itself is the lesson's purpose and is out of scope. The findings below are non-intentional defects in this code.

### [LOW] Empty expected-secret bypass of the success check
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-863
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: When the user has no entry in `userToFileContents` (e.g., the endpoint is called directly without `initialize()` having run, or the map lookup misses because the `WebGoatUser` instance doesn't match the stored key), `fileContentsForUser` defaults to `""`. `String.contains("")` is always true, so any POST to `/xxe/blind` — even an empty body — returns `success(this)`, completing the lesson without any XXE. This defeats the assignment's completion check entirely.

### [LOW] Absolute child path ignores the configured base directory
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-73
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The second argument starts with `/`, so it is an absolute path; per `java.io.File` semantics the parent (`webGoatHomeDirectory`) is ignored and the file is written to `/XXE/<username>/secret.txt` at the filesystem root instead of under the configured `webgoat.user.directory`. This silently breaks the intended per-user sandbox (and `mkdirs()` failure is swallowed by the catch-all log). If a username ever contains path separators or `..` segments, the resolved path can escape the intended directory (e.g., `/XXE/../../tmp/x/secret.txt`). Username control is not fully attacker-driven in WebGoat, so the traversal is speculative — but the base-directory bug is deterministic.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XXE via unrestricted XML parsing when security is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68`
- **CWE**: CWE-611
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

    var xsr = xif.createXMLStreamReader(new StringReader(xml));

    var unmarshaller = jc.createUnmarshaller();
    return (Comment) unmarshaller.unmarshal(xsr);
  }
```
- **Explanation**: When `securityEnabled` is false, `XMLInputFactory` and the JAXB unmarshaller are created with default settings, so external entities in attacker-controlled XML are processed. A malicious comment payload such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">` (or an HTTP/HTTPS external entity) is expanded during `unmarshal()`, enabling local file disclosure and SSRF. The security hardening is also gated behind a caller-supplied boolean rather than being the default, and the TODO ("fix me disabled for now") acknowledges the fix is incomplete/disabled.

### [MEDIUM] Incomplete XXE hardening even when security is enabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
- **CWE**: CWE-776
- **Evidence**:
```
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }
```
- **Explanation**: The "compliant" path only sets `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to empty strings. It does not set `XMLConstants.FEATURE_SECURE_PROCESSING` to true, does not set `XMLConstants.IS_SUPPORTING_EXTERNAL_ENTITIES` to false, and does not disable the DOCTYPE declaration. Internal entities defined in the internal DTD subset are still expanded (e.g., billion-laughs / recursive entity expansion), and JAXP's secure-processing limits are not applied, so a denial-of-service via entity expansion remains possible even when the security flag is on. The standard secure configuration would additionally disable DTD processing entirely or set `IS_SUPPORTING_EXTERNAL_ENTITIES`/`FEATURE_SECURE_PROCESSING`.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XXE via attacker-controlled XML parsing with no protection applied in this code path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint takes a fully attacker-controlled `@RequestBody` string and, based solely on the attacker-controlled `Content-Type` header, feeds it to the XML parser with the protection flag set to `false`. No DTD/external-entity hardening is applied anywhere in this file — the parser is invoked at its default/unprotected state. An attacker can submit an XML payload containing a `<!DOCTYPE ... [ <!ENTITY ...> ]>` declaration to trigger external entity expansion, enabling local file disclosure (e.g., reading `/etc/passwd` or application secrets) and potentially outbound requests (SSRF). The Content-Type check is the only gate, and it is trivially satisfied by setting the header to `application/xml`, so it provides no real protection.

### [LOW] Full stack trace returned to the client in the response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: On any parse failure, the full stack trace (`ExceptionUtils.getStackTrace(e)`) is placed into the attack result's `output`, which is serialized back to the caller. This leaks internal package/class names, line numbers, library versions, and exception messages (which can include file paths or entity-resolution details) to the attacker, aiding further exploitation and reconnaissance. A generic error message should be returned instead, with the stack trace logged server-side only.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

Context note: this file is part of WebGoat, an intentionally vulnerable training application. The behaviors below are the intended lesson mechanics — they are not defects in a production system, but they are real, exploitable weaknesses in the code as written, so they are reported as such.

### [HIGH] XML External Entity (XXE) via untrusted XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint takes attacker-controlled XML (`commentStr`) and parses it with external-entity processing effectively enabled (the `false` flag disables the safe/hardened parsing path). An attacker can submit a DTD containing external entities to read arbitrary local files (e.g., `/etc/passwd`, application secrets), trigger outbound requests (SSRF), or exfiltrate data through the parsed comment. This is the intended lesson behavior in WebGoat; it must never be carried into a production parser.

### [LOW] Stack trace disclosure in API response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
```
- **Explanation**: The full stack trace (internal class names, file paths, library versions, exception details) is returned to the caller in the failed attack result. This aids reconnaissance and can expose internal structure. In WebGoat this is deliberate so students can debug their attacks; in a production service it would leak internals to any unauthenticated caller.

The `/xxe/sampledtd` endpoint (lines 77–89) returns a static placeholder template for the lesson and is not itself exploitable beyond the lesson design.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Path traversal in file upload enabling arbitrary file write/deletion
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
// DO NOT use multipartFile.transferTo(), see
// https://stackoverflow.com/questions/60336929/java-nio-file-nosuchfileexception-when-file-transferto-is-called
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: `multipartFile.getOriginalFilename()` is used unsanitized as the file name. A filename containing `../` (or an absolute path, since `Path.resolve` returns an absolute `other` path verbatim) escapes the per-user upload directory. The attacker can write arbitrary content to arbitrary locations writable by the app user (e.g., `../../../../etc/cron.d/evil`), and `Files.deleteIfExists(destinationFile)` additionally permits deletion of existing files (e.g., `../../../important-file`). `Files.copy` also follows symlinks, so a symlink at the resolved location can be used to overwrite the link target. This yields arbitrary file write and deletion as the application user.

### [MEDIUM] Server filesystem path disclosed to unauthenticated callers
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
- **Explanation**: The endpoint returns the absolute server-side upload directory (`webwolf.fileserver.location`) with no authentication or authorization check. Any unauthenticated client can enumerate the internal filesystem layout and use the leaked path to craft targeted path-traversal payloads against `/fileupload` (see above).

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Arbitrary file read via unrestricted `/files/**` resource handler (path traversal)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The handler exposes the `fileLocation` directory over HTTP with a catch-all `/**` pattern and no containment check or access restriction. The path is concatenated directly into a `file:` URL, so any sub-path segment in the request is resolved against that base location rather than being confined to it. An attacker can request paths that traverse outside the intended directory (e.g., `/files/../../<sensitive-file>`, or encoded variants such as `%2e%2e` that bypass naive normalization) and read arbitrary local files readable by the application process (configuration files, credentials, etc.). The `UserInterceptor` registered in `addInterceptors` does not restrict this handler (no path patterns are scoped to it, and it is not an authorization mechanism for the resource itself), so the file server remains reachable. The directory is also created at startup via `createDirectory()` with no validation of `fileLocation`, meaning the exposed root is whatever the property points to.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password encoding (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: NoOpPasswordEncoder performs identity comparison instead of hashing, so passwords are stored and verified in cleartext. Anyone who obtains the user store (or can read the encoder/credentials) can read or replay every user's password directly, and authentication offers no protection against credential disclosure.

### [HIGH] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection on the whole filter chain means state-changing requests (e.g., POST /files, POST /requests, login/logout flows) carry no anti-CSRF token. A malicious page can cause an authenticated user's browser to submit forged requests, performing actions on the user's behalf without their consent.

### [MEDIUM] Unauthenticated POST access to /files and /requests
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to /files and /requests are explicitly permitted without authentication (in addition to GET /fileupload/**, /files/**, /landing/**, /PasswordReset/**). Any unauthenticated attacker can reach these endpoints and trigger the associated operations (e.g., file/request submission), bypassing the `anyRequest().authenticated()` rule that otherwise protects the application.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Plaintext password persistence in `addUser`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:30`
- **CWE**: CWE-256
- **Evidence**:
```
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The caller supplies a plaintext `password`, which is passed straight into `new WebWolfUser(username, password)` and persisted via `userRepository.save(...)` with no hashing, salting, encoding, or validation anywhere in this code path. The stored value is later consumed by `webGoatUser.createUser()` (line 26) on authentication. In the WebWolf design the password is carried in cleartext and used by the user-creation logic, so any read access to the repository/database (or any downstream sink that interpolates it, e.g. the user-creation query) yields usable cleartext credentials and an injection/abuse vector against the user-creation path. A hashing step (e.g., BCrypt) and input validation/duplicate handling should be applied before persistence.

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded default TLS keystore password and shipped keystore in classpath
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
 13  server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
 14  server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: When the `WEBGOAT_KEYSTORE_PASSWORD` / `WEBGOAT_KEYSTORE` environment variables are not set, the application loads a keystore that ships inside the application classpath (`classpath:goatkeystore.pkcs12`) and authenticates to it with the well-known default password `password`. Anyone with access to the deployed artifact (or the source repository) can extract the keystore and decrypt the private key, enabling impersonation of the server over TLS. This is a hardcoded credential with a shipped key material.

### [HIGH] Management `env` and `configprops` endpoints exposed, leaking secrets
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
 82  management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The Spring Boot Actuator `env` endpoint dumps all environment variables and system properties, and `configprops` dumps the effective configuration. Because secrets are supplied via environment variables (`WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, `WEBGOAT_KEYSTORE`), any unauthenticated caller who can reach the management port can retrieve the TLS keystore password, the OAuth client secret, and other configuration values. This is a direct credential-disclosure path.

### [MEDIUM] Stack traces returned to clients on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
 1  spring.web.error.include-stacktrace=always
```
- **Explanation**: `include-stacktrace=always` causes Spring to return the full stack trace (internal class names, file paths, framework internals, and potentially values bound in the request) in the error response body. This aids attackers in mapping the application's internals and can leak sensitive data, even though it is not itself an exploitable flaw.

### [MEDIUM] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
 16  server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: SSL/TLS is disabled unless the operator explicitly sets `WEBGOAT_SSLENABLED=true`. By default the application serves all traffic (including any credentials entered in lessons and the mail endpoint) in plaintext over HTTP. An attacker on the network path can observe or modify the traffic.

### [LOW] Health endpoint details exposed to all callers
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
 80  management.health.db.enabled=true
 81  management.endpoint.health.show-details=always
```
- **Explanation**: With `show-details=always`, the health endpoint returns component-level details (e.g., database connectivity/status) to any client that can reach it. Combined with the exposed `health` endpoint, this reveals internal infrastructure state and the fact that an HSQLDB database is present, aiding reconnaissance.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `Jerry` account is embedded in JavaScript shipped to every browser and auto-used on page load (`login('Jerry')`). Anyone who opens the page or source can extract the credential and reuse it to authenticate as that user, potentially bypassing the intended login flow.

### [MEDIUM] Access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both tokens are written to `localStorage`, which is readable by any script running on the origin. An XSS or malicious same-origin script can steal the refresh token and use it to obtain new access tokens, persisting attacker access beyond the access-token lifetime.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Reflected XSS via server-provided feedback rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
},
```
- **Explanation**: The `feedback` string comes directly from the server response to the attacker-controlled form submission (and from `data.responseText` in `onErrorResponse`, line 157). It is inserted into the DOM via jQuery `.html()` without sanitization, so any HTML/JS in the server response (e.g., a reflected payload echoed by the server) is executed in the page context. This is a direct XSS sink in the lesson's attack-feedback area.

### [HIGH] Reflected XSS via server-provided output rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    this.$curOutput.show(400)
},
```
- **Explanation**: `output` is the server's response payload for the attacker's attack request, rendered via `.html()` with no sanitization. Payloads echoed back by the server (e.g., in reflected-input lessons) execute as script in the lesson page, giving the attacker arbitrary JS execution (cookie/session access, further attacks).

_No vulnerabilities found._
