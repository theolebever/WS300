
## .github/workflows/build.yml

### [MEDIUM] Workflow lacks explicit `permissions:` block, leaving GITHUB_TOKEN with default (write) permissions on push
- **File**: `.github/workflows/build.yml:1`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource) / CWE-269
- **Evidence**:
```
  1  name: "Main / Pull requests build"
  2  on:
  3      pull_request:
  4          paths-ignore:
  5              - '.txt'
  6              - 'LICENSE'
  7              - 'docs/**'
  8          branches: [ main ]
  9      push:
 10          branches:
 11              - main
```
- **Explanation**: The workflow never declares a `permissions:` block, so the default `GITHUB_TOKEN` is granted the repository's default permissions. On `push` to `main` (a non-fork event), that token is typically `contents: write` (plus any other defaults), even though the workflow only needs to check out code and run Maven — it never writes to the repository. Any compromised/malicious step (e.g., a compromised dependency or action in `mvn verify`) can abuse the token to push commits, modify the repo, or access write-capable APIs. The fix is to add `permissions: contents: read` (or an even more restrictive set) at the top level.

### [LOW] Third-party actions referenced by mutable tag instead of immutable commit SHA
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere) / CWE-494
- **Evidence**:
```
 29                  uses: pre-commit/action@v3.0.1
 30              -   name: pre-commit-c-lite
 31                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The third-party actions `pre-commit/action` and `pre-commit-ci/lite-action` are pinned to mutable major/minor tags (`@v3.0.1`, `@v1.2.0`) rather than full commit SHAs. Tags can be re-pointed by the maintainers or by an attacker who compromises the action's repository or its release process, causing arbitrary code to run in CI with the workflow's token and environment (including the checkout of the PR code). Official actions (`actions/checkout@v7`, `actions/setup-python@v7`) are also tag-pinned. Pinning all actions to full commit SHAs (with the tag as a comment) removes this supply-chain risk.

## .github/workflows/release.yml



## Dockerfile

### [LOW] Base image referenced by mutable tag instead of immutable digest
- **File**: `Dockerfile:2`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components) / supply-chain integrity weakness
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: `25-jdk-noble` is a floating tag that can be re-pointed to a different image at any time. A build pulling this tag is not reproducible and can silently pick up a compromised or altered base image, undermining the integrity of the container built from this Dockerfile. Pinning to a digest (e.g., `eclipse-temurin:25-jdk-noble@sha256:...`) would make the build verifiable and reproducible.

No other exploitable vulnerabilities found. The image does run as a non-root user (`webgoat`), does not bake in secrets, and the `--add-opens` flags are required by the application rather than being a standalone flaw. Note that WebGoat is a deliberately insecure teaching application, so application-level weaknesses are expected by design and are not reported here.

## pom.xml



## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Command injection during deserialization of untrusted object
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78 (OS Command Injection), CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
      if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
          && taskAction.length() < 22) {
        log.info("about to execute: {}", taskAction);
        try {
          Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: `readObject()` runs inside Java's deserialization machinery, so any attacker who can supply a serialized `VulnerableTaskHolder` (e.g., via an endpoint that deserializes untrusted input) triggers `Runtime.exec()` with attacker-controlled `taskAction`. The guard only checks a `sleep`/`ping` prefix and a 22-character length cap, and `requestedExecutionTime` is itself deserialized from the stream, so the "within 10 minutes" freshness check is trivially bypassed by crafting the payload with a current timestamp. An attacker can therefore execute `sleep`/`ping` commands with attacker-chosen arguments (e.g., `ping -c 1 192.168.1.1`, 21 chars), enabling internal network probing, timing/DoS, and command execution inside the deserialization context. Note `Runtime.exec(String)` tokenizes on whitespace rather than invoking a shell, so shell metacharacters do not work, but the prefix/length filter is still a weak, bypassable allowlist rather than a real control. The object is also `Serializable` and the dangerous action occurs during deserialization itself, making this a deserialization gadget rather than a one-off call site.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Passwords are stored and compared in plaintext. Any attacker who can read the user store (database dump, backup, logs) or who compromises the `UserService` can recover every user's credentials in cleartext and replay them against the application.

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF protection disabled, any state-changing request (form login, password changes, admin actions, mailbox operations) can be forged from an attacker-controlled page while the victim is authenticated, since the session cookie is attached automatically. No token validation occurs, so cross-site forgery is trivial.

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
                          "/registration",
                          "/register.mvc",
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: `/actuator/**` is explicitly permitted to all, bypassing the `.anyRequest().authenticated()` rule. Actuator endpoints (health, env, beans, mappings, metrics, heapdump, etc.) can then be queried by unauthenticated attackers, leaking internal configuration, environment variables (including credentials/secrets), and application internals.

### [MEDIUM] All security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes protections such as X-Content-Type-Options, X-Frame-Options/frame-ancestors, CSP, HSTS, and Referrer-Policy. This leaves the app vulnerable to clickjacking, MIME-sniffing attacks, and other header-dependent mitigations.

### [MEDIUM] Unauthenticated mail submission endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-284
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: Any unauthenticated client can POST to `/mail`. While reading the mailbox stays authenticated, the write path is open, so an attacker can inject mail/messages into the mailbox (e.g., triggering lessons or delivering attacker-controlled content) without any credential.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated/unauthorized delete-all of every user's mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:69`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: `deleteAllMail()` accepts a DELETE request with no `Authentication` parameter, no role check, and no ownership filter, then calls `mailboxRepository.deleteAll()`, which removes every email in the mailbox regardless of recipient. Any caller (including an unauthenticated or low-privilege user) can wipe all users' mail, destroying data and unread-message state.

### [MEDIUM] Unauthenticated arbitrary email creation / sender spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-284 (Improper Access Control)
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
- **Explanation**: The endpoint takes a fully client-controlled `Email` body (sender, recipient, subject, body, read flag, etc.) with no authentication requirement and no validation that the authenticated user is the sender or the recipient. An attacker can create emails addressed to arbitrary users, spoof a sender, or inject content that later renders in the mailbox view, enabling phishing/spam and stored-content abuse. The server stamps only `time`; everything else is attacker-supplied.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via unsanitized username in CREATE SCHEMA statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
private void createLessonsForUser(WebGoatUser webGoatUser) {
  jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
  flywayLessons.apply(webGoatUser.getUsername()).migrate();
}
```
- **Explanation**: `webGoatUser.getUsername()` is concatenated directly into a raw SQL statement. The username originates from the signup/creation flow (`addUser(String username, String password)` → `createLessonsForUser(webGoatUser)`), where it is attacker-controlled. An attacker can supply a username containing a double-quote and arbitrary SQL (e.g. `x" authorization postgres; DROP SCHEMA public; --`), which is executed by `jdbcTemplate.execute(...)`. Depending on the driver this yields arbitrary SQL execution (schema drop/creation, data manipulation) rather than merely a malformed schema name. The same unsanitized username is also passed to `flywayLessons.apply(...)` on the next line, where it is used to target the user's Flyway schema, so the injection is not confined to the single statement. A parameterized/quoted identifier approach (or strict username validation) is required.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass in `verifyAccount` via presence-conditional answer checks
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63`
- **CWE**: CWE-287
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
- **Explanation**: The checks are guarded by `containsKey(...)`, so a question that is absent from the submitted map is never validated — it is simply skipped. Combined with the size check at line 59 (which only requires the map to contain exactly 2 entries, not the correct keys), an attacker can submit a map with two arbitrary keys/values (e.g. `{"foo":"bar","baz":"qux"}`) or one correct answer plus any dummy entry (e.g. `{"secQuestion0":"Dr. Watson","foo":"bar"}`), and `verifyAccount` returns `true`. The verification is therefore bypassed entirely, defeating the account-verification control.

### [HIGH] `verifyAccount` ignores the `userId` parameter and always verifies against a hardcoded user
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287
- **Evidence**:
```
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
      return false;
    }
```
- **Explanation**: The `userId` argument is never referenced inside the method; every check is performed against the hardcoded `verifyUserId` (1223445) and its stored answers. As a result, the verification is not bound to the claimed identity: any caller can pass any `userId` and, given a map that satisfies the (weak) checks, be treated as verified. The function also hardcodes the expected answers in source (`"Dr. Watson"`, `"Baker Street"`), which are effectively public, removing any secret-bearing property of the verification.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL injection via string concatenation into SQL query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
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
- **Explanation**: The query is built by concatenating user-controlled `username_login` and `password_login` directly into the SQL string, making the `PreparedStatement` useless — the injected payload becomes part of the statement text rather than a bound parameter. Although the username is restricted to `"Larry"` before reaching the query, `password_login` is only checked for non-empty text and is concatenated unsanitized. An attacker can submit a crafted password (e.g., `' OR '1'='1` or a UNION/boolean/time-based injection payload) to alter the query logic, bypass authentication, read other rows, or extract data from the `challenge_users` table. The result is that the "login" check can be satisfied with arbitrary SQL, granting access to the flag/challenge.

_Note: This appears to be a deliberately vulnerable training challenge in WebGoat (the file is named `Assignment5` and returns a "challenge.solved" result). It is still a genuine, exploitable SQL injection in the code as written._

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent (small Fermat primes)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```
  KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
  RSAKeyGenParameterSpec kpgSpec =
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
  keyPairGenerator.initialize(kpgSpec);
  // keyPairGenerator.initialize(2048);
  return keyPairGenerator.generateKeyPair();
```
with `FERMAT_PRIMES = {3, 5, 17, 257, 65537}` (lines 29–35).
- **Explanation**: The key pair is generated with a small public exponent drawn from `{3, 5, 17, 257, 65537}` (e.g., e=3) instead of the standard 65537. Small public exponents weaken RSA: any encrypted/encoded block whose representative is small enough (m^e < n) can be recovered directly via integer root extraction (and related small-exponent attacks), and e=3/e=5 dramatically reduce the effective security of any RSA operation performed with these keys. The commented-out `keyPairGenerator.initialize(2048);` shows the secure default was deliberately bypassed. An attacker who can observe ciphertext/signature material produced with these keys (or who can influence message content) can undermine the intended strength of the 2048-bit RSA key. The fix is to use the standard public exponent (65537), i.e., `keyPairGenerator.initialize(2048)` or `new RSAKeyGenParameterSpec(2048, BigInteger.valueOf(65537))`.

_No other exploitable issues found in the file: signature verification fails closed on exceptions, the PEM parser does not bypass validation, and no secrets are hardcoded._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Unsalted MD5 used to protect a secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];

MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The secret is hashed with unsalted MD5, a broken hash function, over a 5-word dictionary ("secret", "admin", "password", "123456", "passw0rd"). Anyone who obtains the displayed hash (it is returned to the client) can instantly reverse it by hashing the five candidate words and comparing — no brute force or special tooling needed. This is the intentional lesson design in WebGoat, but as implemented it is a real weakness: the hash is a deterministic, unsalted, fast hash of a low-entropy value, so the "secret" is recoverable in milliseconds. Note: the SHA-256 branch is not the issue here; the MD5 branch is.

### [LOW] Predictable PRNG used to select the secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a deterministic, seed-based pseudorandom generator, not a cryptographically secure source of randomness. If the seed (or the sequence of calls) is predictable, an attacker can determine which secret was selected without cracking the hash. The impact is bounded by the 5-word dictionary, but it compounds the MD5 weakness by removing the entropy of the selection itself. `SecureRandom` (or a cryptographically secure primitive) should be used.

### [LOW] Non-constant-time comparison of secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:74`
- **CWE**: CWE-208
- **Evidence**:
```
if (answer_pwd1.equals(md5Secret) && answer_pwd2.equals(sha256Secret)) {
```
- **Explanation**: The submitted answers are compared to the stored secrets with `String.equals`, which short-circuits on the first mismatched character. A remote attacker measuring response timing can, in principle, recover the secret character by character. Practical exploitability over a network is limited and the comparison is against a 5-word dictionary, but it is a concrete timing side channel; a constant-time comparison (e.g., `MessageDigest.isEqual`) is the correct approach.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so these weaknesses are by design for the lesson. They are reported as concrete weaknesses in the code as requested. No other exploitable issues (injection, XSS, access control, hardcoded credentials, etc.) were found in the shown code.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

Note on context: this is an OWASP WebGoat lesson (`org.owasp.webgoat.lessons.cryptography`), an intentionally vulnerable training application. The `getprivate` endpoint that returns the session's private key is the designed lesson mechanic (the student is meant to obtain the key and forge a valid signature), not a defect, so it is not reported as a vulnerability. The one genuine, non-by-design weakness is below.

### [LOW] Log injection via unsanitized request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:66`
- **CWE**: CWE-117
- **Evidence**:
```
    if (!DatatypeConverter.printHexBinary(rsaPubKey.getModulus().toByteArray())
        .equals(tempModulus.toUpperCase())) {
      log.warn("modulus {} incorrect", modulus);
```
- **Explanation**: `modulus` is an attacker-controlled `@RequestParam` value written verbatim into the log via `log.warn("modulus {} incorrect", modulus)`. An attacker can submit a modulus containing newline/control characters (e.g. `"00\nINFO 2024-01-01 ... modulus OK"`) to forge log entries, spoof audit/monitoring records, or pollute the log stream, undermining forensic and detection value. Impact is limited to log integrity/deception, not data compromise, hence LOW.

_No other exploitable weaknesses found._ (The `completed` handler can NPE if the session is expired/missing the `keyPair` attribute, but that is a robustness issue, not a security defect.)

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

Note on context: this file is part of OWASP WebGoat, an intentionally vulnerable training application. The flaw below is the deliberate lesson (insecure deserialization), not an accidental defect — it should not be treated as a production-code issue. That said, the code as shown does contain the following real, exploitable weakness:

### [CRITICAL] Insecure deserialization of attacker-controlled data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```java
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `/InsecureDeserialization/task` endpoint accepts an arbitrary Base64-encoded token from the request and passes it directly into `ObjectInputStream.readObject()` with no type allow-listing, filter, or integrity check. An attacker who can reach this endpoint controls the serialized payload and can trigger gadget-chain deserialization (e.g., via libraries on the classpath), resulting in arbitrary code execution in the application's JVM. The subsequent `instanceof VulnerableTaskHolder` check happens only after the dangerous deserialization has already occurred, so it cannot prevent exploitation. In WebGoat this is intentional and expected — it is the lesson being taught — but in any real deployment this pattern would be exploitable as-is. The correct fix (outside the training context) is to never deserialize untrusted input: use a safe data format (e.g., JSON), or if serialization is required, use a strict allow-list of expected classes (e.g., `ObjectInputFilter`) and verify integrity of the payload.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifier generation enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are derived from a single incrementing counter (`++id`) concatenated with the current epoch millisecond timestamp. The initial value is drawn from `java.util.Random` (a predictable PRNG) masked to `Long.MAX_VALUE`, and the counter only ever increases, so an attacker who can observe or guess one valid session ID can compute the sequence of future/neighboring IDs (and the timestamp component is trivially guessable/observable). Because `authenticate()` (lines 40-44) grants authentication solely based on the supplied ID being present in the `sessions` queue, an attacker who predicts a victim's session ID can forge the authenticated request and hijack the victim's session, gaining unauthorized access to the protected application.

### [MEDIUM] Session-authenticated state granted solely by ID possession, with no server-side binding
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-384
- **Evidence**:
```
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: Authentication is established purely by matching a client-supplied ID against the in-memory session queue, with no binding to the client (IP, device, token) and no re-validation. Combined with the predictable ID generation above, any client that guesses or captures a session ID is treated as the authenticated user. There is also no expiry/invalidation of sessions other than the FIFO eviction at line 64-66, so stale or stolen IDs remain valid indefinitely.

### [LOW] Non-thread-safe session queue and shared mutable static state
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```
private Queue<String> sessions = new LinkedList<>();
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: `LinkedList` is not thread-safe and `id` is a shared mutable static field mutated without synchronization. Under concurrent requests, `sessions.contains`/`add`/`remove` can race (lost updates, corrupted queue state) and the counter can be reused or skipped, increasing the likelihood of ID collisions and making the predictable-ID weakness worse.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — no authorization check on target profile

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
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
  // Certain roles can sometimes edit others' profiles, but we shouldn't just assume that and let
  // everyone, right?
  // Except that this is a vulnerable app ... so we will
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint takes `userId` from the URL path and the profile fields (`color`, `role`) from the request body, and applies them to the profile identified by that path variable without verifying that the caller is authorized to modify that profile. The only check (`userSubmittedProfile.getUserId().equals(authUserId)`) inspects the attacker-controlled body field, not the path-supplied target — so an authenticated user can supply any `userId` in the path and any `role`/`color` in the body to overwrite another user's profile (e.g., set a low-privilege/high-privilege role or a "red" color), and the result is stored in the session (`idor-updated-other-profile`). This is a broken-access-control / IDOR flaw: the server trusts client-supplied identifiers instead of binding the object to the authenticated principal. Note: this file is part of WebGoat, a deliberately vulnerable training application, so this is by design — it is the lesson itself. A real deployment must not ship this behavior; the fix is to ignore the path `userId`, derive the target from the authenticated session (`authUserId`), and reject requests where the target differs (or enforce an explicit role-based authorization check).

_Note: This is an intentionally vulnerable lesson in the WebGoat training app; the finding reflects the deliberately planted flaw, not a defect in a production system._

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — no horizontal access control on `/IDOR/profile/{userId}`

- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:39`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
            .feedback("idor.view.profile.success")
            .output(requestedProfile.profileToMap().toString())
            .build();
      }
```
- **Explanation**: The endpoint trusts the client-supplied `userId` path variable and fetches/serializes a profile for that user without verifying that the authenticated session (`tom`) is entitled to view that profile — the only check is that `userId` differs from the session's own `authUserId` (i.e., it deliberately allows viewing *other* users). An authenticated attacker can substitute another user's identifier and receive that user's profile data (`profileToMap()`), a horizontal access-control failure. Note: this is WebGoat, OWASP's intentionally vulnerable training application — the missing access control is the designed lesson (the inline comment even states "secure code would ensure there was a horizontal access control check"), so it is not a defect to be "fixed" in the training artifact. It would be a genuine, exploitable IDOR in any production service built on the same pattern.

_No other vulnerabilities found in this file._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded password and JWT signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login credential and the HS512 signing key are committed in plaintext. Anyone with access to the source (or the deployed artifact) can authenticate as Jerry and, more importantly, forge/sign arbitrary JWTs for any user, defeating the entire JWT authentication scheme in this lesson.

### [HIGH] Expired JWT claims are trusted to mint new tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-294
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: On an expired token the handler falls back to the claims carried by the expired token (`e.getClaims()`) and, if a valid refresh token is supplied, exchanges it for a fresh, valid access token via `createNewTokens(user)`. An attacker holding an expired access token and a valid refresh token can therefore obtain a brand-new token for that user, bypassing the token's expiration entirely.

### [HIGH] `alg: none` tokens are accepted as valid
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:95`
- **CWE**: CWE-347
- **Evidence**:
```
        if ("Tom".equals(user)) {
          if ("none".equals(jwt.getHeader().get("alg"))) {
            return ok(success(this).feedback("jwt-refresh-alg-none").build());
          }
          return ok(success(this).build());
        }
```
- **Explanation**: The endpoint explicitly recognizes and treats tokens with `alg: none` as valid (returning success). An attacker can craft an unsigned JWT with `alg: none`, claiming `user: Tom`, and it will be accepted as a legitimate token — no signature verification is performed for that class of token, allowing impersonation of the protected user.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application, so these weaknesses are intentional lessons. They are still real, exploitable flaws in the code as written.

### [HIGH] Predictable hardcoded JWT signing secret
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
- **Explanation**: The signing key is one of five hardcoded, dictionary-word secrets. An attacker who reads the source (or observes tokens) can try each of the five candidates, verify which one validates the issued token, and then forge arbitrary JWTs (e.g., setting `username` to `WebGoat`) that pass `Jwts.parser().setSigningKey(JWT_SECRET)` verification at `/JWT/secret`. This defeats the entire purpose of the signature and grants full authorization bypass.

### [MEDIUM] Non-cryptographic randomness used to select the secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338
- **Evidence**:
```
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `new Random()` is a predictable, non-cryptographic PRNG. Its state is not seeded from a CSPRNG, and the selection space is only 5 values, so the chosen secret is effectively guessable/reproducible. Even without the hardcoded list, a weak PRNG for secret selection is insecure.

### [LOW] Internal exception details disclosed to caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
      }
```
- **Explanation**: The raw exception message from the JWT parser is reflected back in the response, leaking internal parsing/validation details (e.g., which claims or signatures failed). This aids an attacker in crafting tokens that pass validation, though it does not itself grant access.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is hardcoded in source and is the only protection for the token. Anyone with access to the repository (or the deployed artifact's source) can sign arbitrary tokens with it. Because the `resetVotes` endpoint trusts the client-supplied `admin` claim (`Boolean.valueOf(String.valueOf(claims.get("admin")))`), an attacker can mint a token with `admin=true` and reset all votes, bypassing the intended authorization entirely.

### [HIGH] Substring check used for user authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains` performs a substring match, not an equality check. `validUsers` is the concatenated string `"TomJerrySylvester"`, so any substring of it is accepted as a valid user: `"Tom"`, `"Jerry"`, `"Sylvester"`, `"T"`, and even the empty string (`"".contains("")` is true) all pass the gate in `login`, `getVotes` (line 144) and `vote` (line 180). An attacker can log in as a "valid" user without being one and cast votes / receive user-view data.

### [MEDIUM] Authentication cookie missing HttpOnly / Secure / SameSite
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
```
- **Explanation**: The session/JWT cookie is created with defaults: no `HttpOnly`, no `Secure`, no `SameSite`. Any XSS in the application (or a sibling origin) can read `access_token` via `document.cookie` and exfiltrate the bearer token, and the token will be sent over plain HTTP. This defeats the purpose of the signed token as a credential.

### [LOW] Unhandled NullPointerException on token without `user` claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:144`
- **CWE**: CWE-20
- **Evidence**:
```
String user = (String) claims.get("user");
if ("Guest".equals(user) || !validUsers.contains(user)) {
```
- **Explanation**: `claims.get("user")` returns `null` for a validly-signed token that omits the `user` claim (trivially forgeable given the hardcoded secret). `"TomJerrySylvester".contains(null)` throws `NullPointerException`, producing an unhandled 500 instead of a clean 401/Guest response; the same pattern exists at line 180 in `vote()`. Repeated requests cause repeated exceptions and can degrade availability.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL injection via attacker-controlled JWT `kid` header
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
- **Explanation**: The `kid` header value is taken directly from the attacker-supplied JWT and concatenated into a SQL query string. An attacker can craft a token whose header contains a `kid` such as `' OR 1=1 --` (or a UNION/subquery payload) to read the `jwt_keys` table, extract signing keys, and then forge valid JWTs signed with those keys. This defeats the JWT authentication entirely, allowing impersonation of privileged users (e.g., "Tom") and bypassing the authorization checks in `resetVotes`. The fix is to use a parameterized query (`PreparedStatement`) with the `kid` bound as a parameter.

### [LOW] Sensitive error details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:81`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  errorMessage[0] = e.getMessage();
}
...
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw `SQLException` message (which can include database/driver details, table/column names, and query fragments) is returned to the caller in the response output. This aids an attacker who is probing the endpoint by leaking internal schema and error information, helping craft further injection payloads. The error detail should be logged server-side and a generic message returned instead.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [SEVERITY] Sensitive credential written to logs (Base64 is not encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The task generates a random Admin password and writes it to the application log at startup, wrapped only in Base64. Base64 is a reversible encoding, not encryption, so anyone with read access to the log files (log aggregators, operators, CI/CD log viewers, or any process with log-read permissions) can trivially decode the value and recover the Admin password. That credential can then be submitted to the `/LogSpoofing/log-bleeding` endpoint (with `username=Admin`) to pass the authentication check and complete the assignment, bypassing the intended authentication control. Credentials should never be written to logs in any form; they should remain in memory only and be used for the comparison without being serialized to logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

Note: this file is a WebGoat training lesson whose purpose is to demonstrate log spoofing, so the issues below are the lesson's intentional weaknesses — reported as-is per the review criteria.

### [HIGH] Reflected HTML/script injection via unsanitized username reflection
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-79
- **Evidence**:
```
      username = username.replace("\n", "<br/>");
      if (username.contains("<p>") || username.contains("<div>")) {
        return failed(this).output("Try to think of something simple ").build();
      }
```
- **Explanation**: The username is reflected into the `AttackResult` output with no escaping. The only blocklist check rejects `<p>` and `<div>`; arbitrary markup such as `<script>`, `<img onerror=...>`, `<iframe>`, or `<a href=...>` passes through (and the `<br/>` replacement confirms the output is rendered as HTML). An attacker submitting such a payload causes script execution in the victim's browser when the output is displayed.

### [MEDIUM] Log injection via incomplete newline/control-character sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117
- **Evidence**:
```
      username = username.replace("\n", "<br/>");
```
- **Explanation**: Only the LF character (`\n`) is neutralized. Carriage returns (`\r`), tabs, vertical/form feeds, NEL (`\u0085`), and line/paragraph separators (`\u2028`/`\u2029`) pass through unchanged, so an attacker can still forge or spoof log lines (e.g., `\r`-based line overwriting or `\r\n`-style line breaks) despite the sanitization step.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, short salt and fast digest
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single round of SHA-256, which is a fast, unkeyed digest with no work factor (no PBKDF2/bcrypt/Argon2). The salt is static, short, and predictable (shared across all users/sessions), so an attacker who obtains the hash (e.g. via the `@Getter`-exposed `getUserHash()` on this display object) can precompute or massively parallelize offline brute-force/dictionary attacks against every user's password, since the salt does not vary per user and the hash is cheap to compute. This defeats the purpose of salting and allows recovery of weak passwords from the exposed digest.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing access control on user-listing endpoints exposing all users (incl. password hashes)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50`
- **CWE**: CWE-284 (Improper Access Control) / CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: Unlike `usersFixed()` (line 65), which checks `@CurrentUsername` and `isAdmin()`, this endpoint (and the sibling `listUsers()` at line 33) performs no authentication/authorization check and returns every user in the repository, serialized via `DisplayUser` with the weak `PASSWORD_SALT_SIMPLE` salt. Any authenticated or unauthenticated caller can enumerate all accounts and obtain their password hashes, enabling offline cracking and credential reuse against other systems.

### [HIGH] Missing access control on POST user-creation endpoint on the "-admin-fix" path
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-284 (Improper Access Control) / CWE-269 (Improper Privilege Management)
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
      log.error("Error creating new User", ex);
      return null;
    }
```
- **Explanation**: The POST handler is mapped to both the vulnerable `access-control/users` and the supposedly fixed `access-control/users-admin-fix` path, but contains no admin/authorization check — in contrast to the GET handler on the same "-fix" path (line 65-74), which does check `currentUser.isAdmin()`. Because the `User` object is bound directly from the request body, a caller can supply any fields, including `admin = true` (mass assignment), and create a fully privileged account via the endpoint that is meant to demonstrate the fix. This is a privilege-escalation / missing-function-level-authorization flaw.

### [MEDIUM] Weak password hashing / salt used for DisplayUser serialization
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-328 (Use of Weak Hash) / CWE-759 (Use of a One-Way Hash without a Salt)
- **Evidence**:
```
      for (User user : allUsers) {
        displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
      }
```
- **Explanation**: All users (both the HTML view and the JSON service) are serialized with `PASSWORD_SALT_SIMPLE`, a weak/static-style salt, so the password material exposed to any caller of the unauthenticated listing endpoints is protected by a trivially weak scheme. Combined with the missing access control above, the exposed hashes are readily crackable offline. (The admin path uses `PASSWORD_SALT_ADMIN`, confirming the simple variant is the intentionally weak one.)

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via attacker-controlled `url` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```java
public ModelAndView real(@RequestParam("url") String url) {
  // Intentionally vulnerable: no validation
  return new ModelAndView("redirect:" + url);
}
```
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view name, so the application issues an HTTP 302 redirect to whatever URL the caller supplies. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example` and lure a victim into an attacker-controlled site (phishing, credential harvesting, or theft of session-adjacent context), while the redirect appears to originate from the trusted application. Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application whose lessons are intentionally insecure, so this is an expected/documented teaching artifact rather than an accidental flaw — it should not be deployed outside the training environment.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

The file shown is a thin controller that only delegates to `ProfileUploadBase` (`super.execute(...)` and `super.getProfilePicture(...)`). None of the dangerous operations (file path resolution, multipart handling, filesystem writes) occur in this file itself, so no exploitable flaw — path traversal, injection, or otherwise — can be identified or confirmed from the code provided. The actual risk, if any, resides in the unshown base class; reporting it here would be speculative.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via unsanitized `fullName` in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is attacker-controlled (multipart form field) and is used directly as the child path of `uploadDirectory` with no sanitization, normalization, or containment check. A value like `../../../etc/cron.d/evil` (or an absolute path, since `new File(parent, child)` honors an absolute child) escapes the per-user upload directory, and `FileCopyUtils.copy` then writes the attacker-supplied bytes to that location. Because the file is created/copied without any restriction, an attacker can overwrite or create arbitrary files writable by the application (e.g., config, cron, web-accessible files), leading to arbitrary file write and potential code execution. (Note: this is the intended behavior of the WebGoat path-traversal lesson, but as written the code is genuinely exploitable and must not be shipped as-is outside the training environment.)

### [MEDIUM] Path traversal in `username`-derived directory with recursive deletion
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
- **Explanation**: `username` is concatenated into the filesystem path without normalization or validation. If `username` contains `../` segments (or is otherwise attacker-influenced), `uploadDirectory` resolves outside `WebGoatHome/PathTraversal`, and `FileSystemUtils.deleteRecursively` will delete an attacker-influenced directory tree, followed by `Files.createDirectories` creating it. This is a destructive path-traversal primitive (arbitrary directory deletion / recreation) with serious availability impact; it is also the same pattern reused for the upload destination in `execute()`.

### [MEDIUM] Unbounded in-memory file read enabling memory-exhaustion DoS
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:53`
- **CWE**: CWE-400
- **Evidence**:
```java
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `MultipartFile.getBytes()` loads the entire uploaded payload into JVM heap before writing it to disk, and no size limit is enforced (no content-length check, no multipart limits in this code). An attacker can submit a very large multipart body, causing repeated heap growth and OutOfMemoryError, taking the application down. The upload should be streamed (e.g., `FileCopyUtils.copy(inputStream, dest)`) and capped by a configured maximum size.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path-traversal sanitization in profile upload fix

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips literal `../` sequences with a naive `String.replace`, which is bypassable. For example, the input `....//` contains the substring `../` starting at index 2; removing it leaves `../`, so the traversal survives the sanitization. Backslash separators (`..\`), which are valid path delimiters on Windows, are not handled at all, and no canonicalization/normalization or containment check against the target directory is performed. If the base class uses `fullName` to construct the destination path for the uploaded file, an attacker can still write/read files outside the intended directory (e.g., overwrite or exfiltrate files via the upload/profile-picture flow). The correct approach is to canonicalize the resolved path (e.g., `Path.normalize()`) and verify it remains within the allowed base directory, rather than string-replacing a fixed substring.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded bypass of the query-string filter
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
- **Explanation**: The filter inspects the *raw* query string, but the `id` parameter is read via `request.getParameter("id")`, which URL-decodes it. An attacker can therefore send `GET /PathTraversal/random-picture?id=..%2f..%2fpath-traversal-secret` (or `%2e%2e%2f`, `.%2e%2f`, etc.). The raw query string contains neither `..` nor `/`, so the filter passes, while `id` decodes to `../../path-traversal-secret`. The code then resolves `catPicturesDirectory/../../path-traversal-secret.jpg` (i.e., `<webgoat-home>/path-traversal-secret.jpg`) and, because `getName()` matches the secret-file substring, serves its contents directly as the response body. The same technique reaches any `.jpg` file anywhere on the filesystem reachable from the working directory (e.g., via `../../../../` sequences or an absolute path such as `%2fetc%2fpasswd`, since `new File(parent, child)` with an absolute `child` discards the parent).

### [MEDIUM] Arbitrary directory listing via the 404 branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:117`
- **CWE**: CWE-200
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the resolved file does not exist (e.g., `id=../../../../etc/passwd`, or any non-existent path), the response body is the comma-delimited listing of `catPicture.getParentFile()` — the directory containing the resolved path. Because `id` is attacker-controlled and unvalidated (see above), the attacker can point the parent at an arbitrary directory (e.g., `/etc`, the application home, or other sensitive directories) and enumerate its contents. This leaks the names of files/directories on the server, including sensitive configuration or data, without any authorization check.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

Note: this file is part of WebGoat, an intentionally vulnerable training application — but the code as written is genuinely exploitable, so the findings below reflect the actual weaknesses present.

### [HIGH] Zip Slip: unsanitized zip entry names allow arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
ZipFile zip = new ZipFile(uploadedZipFile.toFile());
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: The entry name from the uploaded zip is concatenated directly onto the temp directory without any normalization or containment check. An attacker crafts a `.zip` whose entries contain `../` sequences (e.g. `../../profile-images/<username>.png`), and `Files.copy` writes attacker-controlled content to an arbitrary path on disk (with `REPLACE_EXISTING`, overwriting existing files). This is the classic Zip Slip primitive; in a non-training deployment it yields arbitrary file write/overwrite, and here it is what makes the lesson's attack work.

### [MEDIUM] Path traversal via unvalidated multipart filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is attacker-controlled and is passed to `resolve()` with no validation. A filename containing `../` (or an absolute path, which `resolve` honors by discarding the base) causes the uploaded zip bytes to be written outside the intended temp directory. The `.zip` suffix check (line 58) does not prevent this — `../../evil.zip` passes the `endsWith(".zip")` test. Combined with the extraction flaw above, this widens the write surface.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

Note: this file is part of WebGoat, a deliberately vulnerable training application, so several of these findings are the lesson's intentional design. They are still real, exploitable weaknesses in the code as written.

### [CRITICAL] Forgeable, unsigned authentication cookie (full authentication bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-345
- **Evidence**:
```
    String authPassword = users.getOrDefault(lowerCasedUsername, "");
    if (!authPassword.isBlank() && authPassword.equals(password)) {
      String newCookieValue = EncDec.encode(lowerCasedUsername);
      Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
      newCookie.setPath("/WebGoat");
      newCookie.setSecure(true);
      response.addCookie(newCookie);
```
```
    private AttackResult cookieLoginFlow(String cookieValue) {
      String cookieUsername;
      try {
        cookieUsername = EncDec.decode(cookieValue).toLowerCase();
      } catch (Exception e) {
```
- **Explanation**: The "authentication" is a client-side cookie containing only an encoded username — no signature, MAC, or server-side session is involved. An attacker who knows the encoding (or simply reads the value the server itself emits in the login output) can craft a cookie that decodes to `tom` (or `admin`) and send it with any request; `cookieLoginFlow` decodes and trusts it without any integrity check, granting the target identity. This is a complete authentication bypass/impersonation of any registered user. The cookie is also missing `HttpOnly` and `SameSite`, so it is readable by JavaScript and is not protected against cross-site use.

### [HIGH] Hard-coded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Real-looking credentials (`admin`/`admin`, `webgoat`/`webgoat`, `tom`/`apasswordfortom`) are hard-coded in the source. Anyone with access to the repository or the deployed artifact can authenticate as these users, including the admin account.

### [LOW] Exception details echoed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-200
- **Evidence**:
```
      } catch (Exception e) {
        // for providing some instructive guidance, we won't return 4xx error here
        return failed(this).output(e.getMessage()).build();
      }
```
- **Explanation**: The raw exception message from `EncDec.decode` is rendered into the response. Depending on the decoder's error format, this reflects the attacker-supplied cookie value and internal decoding details back to the client, leaking internals and potentially reflecting input into the page.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible "encoding" used as a substitute for encryption/integrity protection for cookie data
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:25`
- **CWE**: CWE-311
- **Evidence**:
```
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" is a reversible transformation (lowercase + salt + string reversal + hex + Base64) with no secret key, no MAC, and no integrity check. Anyone holding a valid cookie can Base64-decode it, hex-decode it, and reverse the string to recover the plaintext value **and the salt** (the salt is embedded in the payload, not kept secret). With the salt recovered, an attacker can forge a cookie for an arbitrary value (e.g., a different role/username) that `decode()` will accept, since `decode()` performs no authentication/verification of the payload. In a real application this makes the cookie trivially forgeable and the embedded data fully readable. (Note: this is the documented, intentional "PoC: weak encoding method" of an intentionally vulnerable training lesson, but it is a real, exploitable weakness if the pattern is reused outside the training context.)

### [LOW] Unhandled exception on malformed/short input in `decode()`
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-20
- **Evidence**:
```
decoded = revert(decoded);
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: If the decoded payload is shorter than the salt (e.g., a truncated or attacker-crafted Base64/hex payload that still decodes), `decoded.length() - SALT.length()` is negative and `substring()` throws `StringIndexOutOfBoundsException`. Additionally, `Hex.decode()` and `Base64.getDecoder().decode()` throw on malformed input. These exceptions are uncaught (the method only declares `IllegalArgumentException`), so a single malformed cookie can trigger a 500/error path per request — a minor availability/robustness weakness rather than a crash of the JVM.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application, so the injection below is by design — but it is a real, exploitable flaw in the code as written.

### [HIGH] SQL Injection via string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The attacker-controlled `userid_6a` request parameter is concatenated directly into the SQL string and executed via `statement.executeQuery(query)` (line 72) using an unparameterized `Statement`. Any input such as `Smith' union select userid,user_name, password,cookie,cookie, cookie,userid from user_system_data --` (the answer documented at lines 46–47) breaks out of the `last_name` predicate and injects a UNION SELECT, letting an unauthenticated attacker read arbitrary tables (e.g., user credentials and cookies) from the database.

### [LOW] Internal error details echoed to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209 (Information Exposure Through Error Message)
- **Evidence**:
```
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: The raw exception message (and the full constructed query, including the injected payload) is returned to the caller. In a non-training deployment this discloses internal class names, driver/database error text, and the query structure, aiding further exploitation. (Lines 90 and 60 do the same with `sqle.getMessage()`.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaws below are by design for the lesson — they are still real, exploitable weaknesses in the code as written.

### [CRITICAL] SQL injection via concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: `action_string` is taken directly from the HTTP request (`@RequestParam String action_string`) and concatenated into a SQL string executed via `Statement.executeQuery(query)` (line 56) with no parameterization or escaping. An attacker can break out of the `LIKE` literal and inject arbitrary SQL (e.g., `' OR '1'='1` or stacked destructive payloads), reading or modifying the `access_log` table — the lesson's stated objective is to delete/drop that table. Impact: unauthorized database read/write/deletion, full data exfiltration from the backing database.

### [MEDIUM] Unsanitized error messages and query results rendered as HTML (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The exception message (`e.getMessage()`) and the query result table (`output.toString()`, built from attacker-influenced database rows via `SqlInjectionLesson8.generateTable(results)`) are embedded into an HTML string with no escaping and returned as `@ResponseBody`. Because the injected SQL determines what rows are returned, an attacker can cause attacker-controlled content (e.g., `<script>` or event-handler payloads stored in the table, or crafted values echoed back) to be reflected into the page, executing in the victim's browser. A second instance exists at line 91 (`"<span class='feedback-negative'>" + e.getMessage() + "</span>"`). Impact: reflected/stored XSS and session/token theft in the lesson context.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized concatenation of `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement, while only `login_count` is bound via a PreparedStatement placeholder. An attacker supplies a crafted `userid` (e.g. `' OR 1=1 --`) to alter the query's logic, bypass the `Login_Count` filter, and read arbitrary rows from `user_data` — the exact outcome the lesson is designed to demonstrate (the success path triggers when more than one row is returned). This is a classic string-concatenated SQL injection and is fully exploitable from the `/SqlInjection/assignment5b` endpoint.

### [MEDIUM] Reflected XSS via unsanitized echo of user input in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:58`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output(
        "Could not parse: "
            + login_count
            + " to a number"
            + "<br> Your query was: "
            + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: The raw, unvalidated `login_count` and `accountName` values are concatenated into the `output` string (also at lines 82, 90, 97, 104, 114 via `queryString.replace("?", login_count)`). The `output` is rendered back into the lesson response as HTML, so a payload such as `<script>...</script>` in `userid` or `login_count` is reflected without any encoding, allowing arbitrary script execution in the user's browser (e.g., session/cookie theft or UI tampering). Note the failure path echoes `login_count` before the `Integer.parseInt` validation runs, so it is never sanitized.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

Note on context: this file is part of WebGoat, an intentionally vulnerable training application. The SQL injection below is the deliberate subject of the lesson (`SqlInjectionLesson8`), not an accidental defect. The findings are still real, exploitable weaknesses in the code as written, so they are reported below for awareness — they should not be "fixed" in the lesson source, but the same patterns would be critical in a production application.

### [CRITICAL] SQL injection in query construction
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
- **Explanation**: `name` and `auth_tan` are taken directly from `@RequestParam` and concatenated into raw SQL, which is executed via `Statement.executeQuery(query)`. An attacker can close the string literal and append arbitrary SQL (e.g. `' OR '1'='1`), bypassing the `auth_tan` check and reading/modifying the `employees` table. This is the intentional lesson vector, but as written it is a full unauthenticated SQL injection.

### [HIGH] Reflected XSS via unescaped table output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
          table.append("<th>" + resultsMetaData.getColumnName(i) + "</th>");
          ...
            table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Column names and values are concatenated into an HTML table with no encoding. Because the query is injectable, an attacker can return rows whose values (or column aliases) contain `<script>`/`<img onerror=...>` payloads; the `AttackResult` output is rendered as HTML in the lesson page, executing attacker-controlled script in the user's session.

### [MEDIUM] Reflected XSS via unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
```
- **Explanation**: `e.getMessage()` is inserted into HTML without escaping. SQLException messages commonly embed the failing statement (including the attacker-controlled `name`/`auth_tan`), so a crafted input that triggers a syntax error reflects attacker-controlled markup into the rendered page.

### [LOW] Unparameterized log insert with naive quote-replacement sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```
      action = action.replace('\'', '"');
      ...
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The user-controlled query text is concatenated into an `INSERT` with only a `'`→`"` replacement as the "sanitization". This is not a safe escaping scheme (backslash escapes, databases where `"` is a string delimiter, and the fragility of quote-flipping make it bypassable or at best inconsistent), and the log statement is unparameterized. It can fail or, in some database configurations, be broken out of; the fix is parameterized/prepared statements.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation of user input into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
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
- **Explanation**: `name` and `auth_tan` are taken directly from the HTTP request (`@RequestParam`, line 44) and concatenated into the SQL string executed at line 65 with no parameterization or escaping. An attacker controls both values and can inject arbitrary SQL (e.g., breaking out of the `last_name` string literal). In this file the attack is bounded by the lesson's transaction/rollback logic and the salary-integrity check, but the injection primitive itself is real and exploitable: depending on the payload, it can read/modify the `employees` table (e.g., update salary) and, in any environment where this code were deployed outside the training harness, would allow full database manipulation.

Note on context: this is a WebGoat lesson (`SqlInjectionLesson9`), which is an intentionally vulnerable training application. The injection above is the deliberate subject of the lesson, not an accidental defect — it is not a finding to fix in a production system. I am reporting it for completeness because it is genuinely exploitable code as written; it should not be copied into real applications, and the same pattern must be replaced with parameterized queries (`PreparedStatement`) or a safe query builder in any real deployment. No other concrete vulnerabilities (e.g., XSS, auth bypass) are evident beyond this intentional injection primitive.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Unsafe XStream deserialization of attacker-controlled XML (insecure deserialization)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()` with no class allowlist/whitelist and no `XStream.setupDefaultSecurity` restriction. An attacker can supply a crafted XML document that instantiates arbitrary classes reachable from the classloader (the lesson is built around the CVE-2013-7285-style chain, which is why `contact.getFirstName()` is invoked after parsing). In a real (non-training) deployment this yields remote code execution / arbitrary object instantiation with the application's privileges. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is deliberate and expected by design — it should not be treated as a finding for a production system, but it is a genuine insecure-deserialization pattern in the code as written.

_Note: This is the entire purpose of the WebGoat "vulnerable components" lesson; the vulnerable deserialization is intentional. It should not be ported into production code._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

Note: this file is part of WebGoat, an intentionally vulnerable training application. The reflection below is the deliberately planted lesson behavior, but it is a real, exploitable reflected XSS in the code as written.

### [HIGH] Reflected XSS via unsanitized `field1` reflected into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
    cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
```
  if (XSS_PATTERN.test(field1)) {
    userSessionData.setValue("xss-reflected-5a-complete", "true");
    ...
    return success(this).feedback(...).output(cart.toString()).build();
```
- **Explanation**: `field1` is a raw `@RequestParam` concatenated directly into an HTML string that is returned as the lesson output and rendered in the browser. The `XSS_PATTERN` check (line 74) is not a sanitizer or rejection filter — it only decides whether the lesson is marked "complete"; it does not strip, encode, or reject anything, so arbitrary markup/script in `field1` is reflected verbatim (e.g. `<img src=x onerror=alert(1)>` or `<script>...</script>`). An attacker who can lure a victim to a crafted `/CrossSiteScripting/attack5a?...&field1=<payload>` URL gets script execution in the victim's session (cookie/session theft, UI spoofing, actions performed as the user). The `field2` pattern test (line 52) is a decoy — `field2` is never reflected — so it provides no protection. The fix (for a non-training context) is output encoding/context-aware escaping of `field1` before concatenation or rendering, and never treating a "success" regex as a filter.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Absolute child pathname ignores configured webgoat home and allows path escape via username
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The `child` argument passed to `new File(parent, child)` starts with `/`, so it is treated as an absolute pathname. On Unix systems the `parent` (`webGoatHomeDirectory`, the configured `webgoat.user.directory`) is ignored entirely, and the file is written to `/XXE/<username>/secret.txt` at the filesystem root instead of under the configured directory. Worse, if the username contains path separators or `..` segments, the resulting path escapes the intended `/XXE/` subtree and `Files.writeString` (line 61) writes `secret.txt` to an attacker-influenced location outside the intended directory. This defeats the isolation of the per-user secret file and, depending on how usernames are provisioned, can become an arbitrary file-write primitive. The fix is to build the path with `webGoatHomeDirectory.resolve("XXE").resolve(user.getUsername())` (or equivalent) and to validate/sanitize the username (reject `/`, `\`, `..`) before use.

### [LOW] Empty-string default makes the success check trivially true
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71-76`
- **CWE**: CWE-20
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: When the user has no entry in `userToFileContents` (e.g., after an application restart, or if `initialize()` was never invoked for that user), `fileContentsForUser` defaults to `""`. `String.contains("")` is always `true`, so any submitted comment — even an empty one — is reported as a successful exploit and the lesson is marked complete without the attacker possessing the secret file contents. The check should bail out (or fail) when the expected contents are absent rather than treating the empty string as a valid match.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XXE via caller-controlled `securityEnabled` flag and incomplete entity hardening in `parseXml`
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
- **Explanation**: The XXE protection is entirely optional and delegated to the caller via the `securityEnabled` boolean — the TODO ("fix me disabled for now") confirms the hardened path is not reliable. When `securityEnabled` is false, the `XMLInputFactory` is created with default settings and external entities are processed, so attacker-controlled XML submitted to this method can trigger external entity expansion (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`), leading to local file disclosure or SSRF against internal services. Even when `securityEnabled` is true, the hardening is incomplete: it only sets `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` to `""` and never disables external-entity support itself (`XMLConstants.IS_SUPPORTING_EXTERNAL_ENTITIES` / `javax.xml.stream.isSupportingExternalEntities`), never disables DTD processing, and never applies equivalent restrictions to the JAXB `Unmarshaller` (`jc.createUnmarshaller()` is used with no `setProperty` calls), leaving entity expansion and DTD-based attacks reachable. The fix is to unconditionally disable external entities (e.g., `xif.setProperty(XMLConstants.IS_SUPPORTING_EXTERNAL_ENTITIES, false)`, `xif.setProperty(XMLConstants.SUPPORT_DTD, false)`, and the corresponding `Unmarshaller` properties) rather than gate it behind a caller-supplied flag.

_Note: the per-user comment storage in `addComment` (`userComments.getOrDefault(user.getUsername(), ...)` on a `Map<WebGoatUser, Comments>`) is a functional bug (per-user comments are never retrieved and are overwritten), but it is not a security vulnerability and is not reported._

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [LOW] Stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:67`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full exception stack trace (internal class names, package paths, library versions, file locations) is returned verbatim in the attack result output, which is rendered to the caller. In any non-training context this leaks implementation details that aid further exploitation; it is a concrete information-disclosure weakness in the code shown. (In this repository it is also the intended lesson feedback, but it remains a real disclosure primitive.)

Note: The XML parsing path (`comments.parseXml(commentStr, false)` at line 60) is the lesson's designed XXE demonstration — WebGoat is an intentionally vulnerable training application, so the XXE itself is by design rather than a defect, and I am not reporting it as a fixable vulnerability. The `parseJson` path uses a default `ObjectMapper` with no polymorphic/default typing enabled, so no deserialization weakness there.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via unvalidated XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The request body (`commentStr`) is attacker-controlled and is parsed as XML with the second argument `false`, which disables XXE protection (i.e., external entity processing is enabled). An attacker can POST a crafted XML document containing `<!ENTITY>` declarations (e.g., `file:` entities to read local files, or `http:` entities to trigger outbound requests / SSRF) and have the parser resolve and embed the external content into the parsed `Comment`. The parsed content is then returned/reflected through the endpoint (`checkSolution`/`addComment`), allowing exfiltration of local file contents or internal network responses.

### [LOW] Full stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
error = ExceptionUtils.getStackTrace(e);
```
- **Explanation**: The raw Java stack trace of any exception (including file paths, class names, library versions, and internal package structure) is embedded in the `failed(...).output(error)` response body returned to the caller. This discloses internal implementation details that aid an attacker in crafting further exploits.

Note: this is the WebGoat XXE lesson, so the XXE behavior is the intentional design of the training app; the findings above reflect what is actually present in the code.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: `multipartFile.getOriginalFilename()` is attacker-controlled and is used verbatim in `Path.resolve()` with no normalization or containment check. A filename such as `../../../etc/cron.d/evil` (or an absolute path) resolves outside the per-user `fileLocation/<username>` directory. The attacker can therefore write an arbitrary file anywhere the application user has write access, and `Files.deleteIfExists(destinationFile)` additionally allows deletion of an existing file at the resolved path (e.g., overwrite/delete sensitive files). This is arbitrary file write/delete outside the intended upload directory.

### [LOW] Information disclosure of server-side absolute file path
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:69`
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
- **Explanation**: The endpoint is unauthenticated and returns the configured absolute server-side upload directory path to any caller. This discloses internal filesystem layout, which aids an attacker in crafting path-traversal payloads against the upload endpoint (see above) and in targeting files elsewhere on the system.

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is explicitly disabled for every request in the application. Any state-changing endpoint (e.g., POST `/files`, `/requests`, which are also permitted without authentication) can be invoked cross-site by an attacker-controlled page using the victim's browser session, leading to unauthorized actions such as file uploads or request creation.

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing or salting — passwords are stored and verified as cleartext. Any exposure of the user database (or the `UserService` data source) yields directly usable credentials, and any account compromise grants full access. This also defeats the purpose of the authentication layer.

### [MEDIUM] Unauthenticated access to file upload/file and request endpoints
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
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: GET access to `/files/**` (file retrieval) and POST access to `/files` and `/requests` are allowed without authentication. An unauthenticated attacker can read files and submit uploads/requests, bypassing the intended authenticated access control (`auth.anyRequest().authenticated()`). Combined with CSRF being disabled, these endpoints are also reachable cross-origin.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext password passed to persistence layer without hashing or encoding
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The raw, unmodified password is handed to `WebWolfUser` and persisted via `userRepository.save(...)`. Nothing in this service hashes, salts, or otherwise transforms the password before storage (e.g., no BCrypt/Argon2/PBKDF2), and `loadUserByUsername()` (line 22) returns the stored user to the authentication layer without any re-validation. If `WebWolfUser` stores the value verbatim (which is the case in this codebase's design), any exposure of the repository/database leaks recoverable plaintext credentials. Credentials should be hashed (with a strong adaptive algorithm and per-user salt) at the point of creation, and authentication should compare hashes rather than stored plaintext.

_Note: This service also performs no rate limiting or account-lockout logic, but that is a design-level gap rather than a defect in this file, so it is not reported here._

## src/main/resources/application-webgoat.properties

### [HIGH] Management `env` and `configprops` endpoints exposed, leaking secrets and configuration
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: `env` and `configprops` are not safe-for-production endpoints. The `env` endpoint returns the full merged environment — every property, including `spring.ssl.key-store-password` (defaulting to `password` per line 14), `spring.security.oauth2.client.registration.github.client-secret`, and any `WEBGOAT_*`/`EXCLUDE_*` overrides injected via the environment. `configprops` similarly dumps bound configuration. Anyone who can reach the management port (default bind is loopback, but the Docker deployment binds 0.0.0.0 per the comment on line 46) can read these over HTTP. This defeats the purpose of the default `password` keystore and exposes the OAuth client secret and all runtime configuration.

### [MEDIUM] Stack traces returned to clients on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response includes the full stack trace, leaking internal class names, package layout, file paths, and dependency versions to unauthenticated callers. This aids reconnaissance and can expose sensitive internal details (e.g., database driver internals, file paths under `user.home`).

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-Coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default keystore password is the well-known literal `password`. If SSL is enabled without overriding `WEBGOAT_KEYSTORE_PASSWORD`, the bundled `goatkeystore.pkcs12` (line 13) is protected by a publicly known credential, allowing anyone to extract the private key and impersonate the server. (Line 13 also defaults the keystore to a bundled classpath resource.)

### [LOW] Health endpoint details always shown
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: Combined with the `health` endpoint being exposed (line 82), this returns detailed health/component status (e.g., database connectivity details) to anyone who can reach the endpoint, providing extra internal information to an attacker.

### [LOW] SSL disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: SSL is off unless explicitly enabled, so by default all traffic (including any authenticated/credential-bearing requests) is served over plaintext HTTP. In the Docker deployment (binds 0.0.0.0), this exposes the application and its credentials to the network.

_No vulnerabilities found._

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credential embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is hardcoded in a JavaScript file that is shipped to and readable by any visitor (via page source / network tab). Anyone can extract `bm5nhSkxCXZkKRy4` and authenticate as user `Jerry` against `JWT/refresh/login`, gaining whatever access that account has. Client-side code must never contain secrets; authentication should be driven by user-supplied credentials or a server-side flow.

### [MEDIUM] Access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: `localStorage` is readable and writable by any script running on the page, including any third-party script or an XSS payload. An attacker who achieves XSS (or otherwise runs code in the page's origin) can read both tokens; the refresh token is especially sensitive because it can be exchanged for fresh access tokens, defeating short-lived access-token expiry. Tokens should be kept in memory or in `HttpOnly`, `Secure`, `SameSite` cookies instead of web storage.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Stored/reflected XSS via unsanitized `.html()` rendering of server feedback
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
- **Explanation**: The `feedback` string returned from the server is stripped of escaping (`removeSlashesFromJSON`, line 168, deliberately removes backslashes) and injected directly into the DOM via `.html()`. In this application the server response routinely echoes the attacker-supplied form input (e.g., injection/XSS lesson payloads), so a user (or an attacker who can coerce another user into submitting a crafted payload) can cause arbitrary script to execute in the page context — stealing session state, performing actions as the user, or pivoting to other lessons.

### [HIGH] Stored/reflected XSS via unsanitized `.html()` rendering of server output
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
- **Explanation**: Same pattern as above: the `output` field from the server response is unescaped and written via `.html()`. Output commonly contains the attacker's submitted payload (e.g., the result of an injection attempt), so an attacker-controlled string is executed as HTML/JS in the browser.

### [MEDIUM] Unsanitized model content injected as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: Lesson content from the model is assigned to `.html()` without sanitization. Any attacker-influenced content (e.g., injected lesson/response data) renders as live markup/script. This is also the entry point that lets an attacker inject attacker-controlled `<form>` elements whose `prepareData`/`callback`/`action` attributes are later consumed by the dynamic dispatch in `onFormSubmit` (line 88), turning the sink into arbitrary JavaScript execution.

Note: `removeSlashesFromJSON` (line 168) actively defeats JSON escaping before the value is rendered, which is what makes the two `.html()` sinks above exploitable rather than merely risky.
