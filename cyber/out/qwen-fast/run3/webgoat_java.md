
## .github/workflows/build.yml

### [HIGH] Pull Request Workflow Triggered from Forked Repositories (Pwn2Own / Supply Chain Attack)
- **File**: `.github/workflows/build.yml`:2
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```yaml
on:
    pull_request:
        paths-ignore:
            - '.txt'
            - 'LICENSE'
            - 'docs/**'
        branches: [ main ]
```
- **Explanation**: The workflow is triggered on `pull_request` events. By default, GitHub Actions workflows triggered by `pull_request` from forked repositories run in the context of the base repository but with limited permissions. However, if the workflow uses `actions/checkout` (as seen on line 19 and 41) without explicitly setting `persist-credentials: false` or restricting access, and if any subsequent steps (like `pre-commit` or `mvn`) process untrusted code from the PR, an attacker can inject malicious code. More critically, if the workflow has access to secrets (not shown here but common in such setups) or if the `pre-commit` action or Maven build executes arbitrary code from the PR, it can lead to Remote Code Execution (RCE) in the CI environment. Even without secrets, this allows attackers to run arbitrary code on GitHub's infrastructure, potentially leading to resource abuse or lateral movement if the runner has network access to internal services. The `paths-ignore` does not mitigate this risk as it only filters which files trigger the workflow, not the execution context.

## .github/workflows/release.yml

### [HIGH] Injection via Unsanitized GitHub Ref in Shell Commands
- **File**: `.github/workflows/release.yml`:25
- **CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection'))
- **Evidence**:
```yaml
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The workflow directly interpolates `${{ github.ref_name }}` into shell commands within the `run` block. While the trigger is restricted to tags starting with `v*`, an attacker with write access to the repository (or a compromised dependency/branch protection bypass) could create a malicious tag name containing shell metacharacters (e.g., `v$(malicious_command)` or `v; malicious_command`). When the workflow runs, the GitHub Actions runner expands the expression before executing the shell, leading to arbitrary command execution on the runner. This can result in the theft of secrets (such as `DOCKERHUB_TOKEN` and `GITHUB_TOKEN`) and supply chain compromise.

## Dockerfile

### [MEDIUM] Insecure Configuration: Binding to All Interfaces
- **File**: `Dockerfile`:37
- **CWE**: CWE-606
- **Evidence**:
```
"-jar", "webgoat.jar", "--server.address=0.0.0.0" ]
```
- **Explanation**: The application is explicitly configured to bind to `0.0.0.0`, which means it listens on all available network interfaces. In a containerized environment, this exposes the service to any network the container is attached to, including potentially public networks if port mappings are not carefully restricted. While common in Docker setups, it increases the attack surface compared to binding to `127.0.0.1` (if only local access is needed) or relying on Docker's default bridge network isolation without explicit broad binding. For a deliberately insecure application like WebGoat, this is expected, but from a security audit perspective, it represents a configuration weakness that could lead to unintended exposure if deployed in a shared or public network environment without additional firewall rules.

### [LOW] Use of Unpinned Base Image Tag
- **File**: `Dockerfile`:2
- **CWE**: CWE-1104
- **Evidence**:
```
FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image uses a mutable tag (`25-jdk-noble`) rather than a specific digest or a more stable LTS version. This can lead to non-reproducible builds and potential introduction of vulnerabilities if the upstream image is updated with insecure changes. While not an immediate exploit, it violates supply chain security best practices.

## pom.xml

### [CRITICAL] Use of Vulnerable XStream Version
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```xml
  <xstream.version>1.4.5</xstream.version>
```
- **Explanation**: The project explicitly pins `com.thoughtworks.xstream:xstream` to version `1.4.5`. This version is severely outdated and contains multiple critical remote code execution (RCE) vulnerabilities (e.g., CVE-2013-7285, CVE-2014-7911, CVE-2015-7575, CVE-2016-3674, CVE-2017-7957, CVE-2017-7958, CVE-2017-7961, CVE-2017-7962, CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-21347, CVE-2021-21348, CVE-2021-21349, CVE-2021-21350, CVE-2021-21351, CVE-2022-41966). XStream is vulnerable to insecure deserialization attacks where an attacker can craft malicious XML payloads to execute arbitrary code on the server. Even if the application intends to use XStream for a specific lesson, using such an old version in a dependency management block exposes the entire application to these risks if any other part of the codebase or a transitive dependency uses it.

### [HIGH] Use of Vulnerable JJWT Version
- **File**: `pom.xml:80`
- **CWE**: CWE-347
- **Evidence**:
```xml
  <jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: The project uses `io.jsonwebtoken:jjwt` version `0.9.1`. This version is outdated and has known security issues, including improper handling of JWT algorithms which can lead to signature bypasses or other cryptographic flaws. Newer versions (0.11.x, 0.12.x) have significantly improved security defaults and fixed several vulnerabilities. Using an old JWT library increases the risk of authentication bypass if the application relies on it for token validation.

### [MEDIUM] Use of Vulnerable Commons Collections Version
- **File**: `pom.xml:71`
- **CWE**: CWE-502
- **Evidence**:
```xml
  <commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: The project specifies `commons-collections` version `3.2.1`. While this version patched the famous `InvokerTransformer` gadget chain used in many deserialization attacks (CVE-2015-6420), it is still an old version. More importantly, if this dependency is present on the classpath, it might be used in conjunction with other libraries (like XStream or Jackson) to form new gadget chains. Version 3.2.2+ or the newer 4.x line is recommended. Given the presence of XStream, having old Commons Collections increases the attack surface for deserialization exploits.

### [MEDIUM] Use of Vulnerable Jaxb Version
- **File**: `pom.xml:79`
- **CWE**: CWE-611
- **Evidence**:
```xml
  <jaxb.version>2.3.1</jaxb.version>
```
- **Explanation**: The project uses `javax.xml.bind:jaxb-api` version `2.3.1`. While the API itself is less likely to be the direct vector, older JAXB implementations and related libraries have had issues with XML External Entity (XXE) injection if not configured securely. More critically, this is an old version of the API. Modern applications should use `jakarta.xml.bind` (Jakarta EE 9+) or ensure the implementation is up-to-date. The presence of `xml-resolver` (version 1.2, also very old) alongside JAXB increases the risk of XXE vulnerabilities if XML parsing is not strictly configured to disable external entities.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Deserialization leading to Remote Code Execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```java
  private void readObject(ObjectInputStream stream) throws Exception {
    // unserialize data so taskName and taskAction are available
    stream.defaultReadObject();

    // do something with the data
    log.info("restoring task: {}", taskName);
    log.info("restoring time: {}", requestedExecutionTime);

    if (requestedExecutionTime != null
        && (requestedExecutionTime.isBefore(LocalDateTime.now().minusMinutes(10))
            || requestedExecutionTime.isAfter(LocalDateTime.now()))) {
      // do nothing is the time is not within 10 minutes after the object has been created
      log.debug(this.toString());
      throw new IllegalArgumentException("outdated");
    }

    // condition is here to prevent you from destroying the goat altogether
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
- **Explanation**: The class implements `Serializable` and defines a custom `readObject` method that executes system commands via `Runtime.getRuntime().exec()` during deserialization. Although there is a check to ensure `taskAction` starts with "sleep" or "ping" and is short, this is insufficient to prevent exploitation. An attacker can craft a malicious serialized object where `taskAction` is set to a command like `ping; malicious_command` or `sleep; malicious_command`. Since `Runtime.exec()` on Unix-like systems (and often Windows depending on shell interpretation) may interpret semicolons or other delimiters as command separators, or if the application logic allows chaining, arbitrary code execution can occur. More critically, the mere presence of `Runtime.exec` inside `readObject` is a classic insecure deserialization pattern. If the input stream is not strictly validated or if the `taskAction` string can be manipulated to bypass the `startsWith` check (e.g., via encoding tricks or if the check is flawed in context), RCE is possible. Even with the check, if the underlying OS shell interprets the string, `ping` followed by a newline or other control characters might allow injection. The primary vulnerability is that deserialization triggers code execution based on untrusted input.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [HIGH] Server-Side Template Injection (SSTI) via Unrestricted Resource Loading
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:86`
- **CWE**: CWE-94 (Improper Control of Generation of Code ('Code Injection'))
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
- **Explanation**: The `lessonThymeleafTemplateResolver` bean overrides `computeTemplateResource` to load templates dynamically. It concatenates the `resourceName` parameter directly into a classpath resource path (`"classpath:" + resourceName`) without any validation or sanitization. If an attacker can influence the `resourceName` (e.g., via a crafted URL or request parameter that maps to a template name in a controller), they can perform path traversal (e.g., `../../WEB-INF/web.xml` or other sensitive files) or load arbitrary files from the classpath. Since the content is returned as a `StringTemplateResource`, Thymeleaf will parse and execute it. If the loaded file contains Thymeleaf expressions (e.g., `${...}`), this leads to Server-Side Template Injection (SSTI), allowing remote code execution (RCE) or sensitive data disclosure.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [CRITICAL] Use of NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-257 (Storing Passwords in a Recoverable Format)
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder` as the primary password encoder. This means user passwords are stored in the database in plaintext and compared in plaintext during authentication. If the database is compromised, all user credentials are immediately exposed. Additionally, it prevents the use of secure hashing algorithms (like BCrypt or Argon2) which are essential for protecting credentials against brute-force and rainbow table attacks.

### [HIGH] Cross-Site Request Forgery (CSRF) Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery (CSRF))
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled for the entire application. This allows an attacker to trick an authenticated user into performing unintended actions (such as changing their password, submitting lessons, or accessing admin functions if they have the privileges) by sending a malicious request from a different origin. While WebGoat is a training application, this configuration represents a critical security failure in any production context.

### [MEDIUM] Security Headers Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
      .headers(headers -> headers.disable())
```
- **Explanation**: The configuration disables all default security headers provided by Spring Security. This removes protections such as `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or `SAMEORIGIN`), and `Cache-Control` headers. This increases the risk of Clickjacking, MIME sniffing attacks, and sensitive data caching in browsers or proxies.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken Access Control in Mailbox Deletion
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:69`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The `deleteAllMail` endpoint calls `mailboxRepository.deleteAll()`, which typically deletes all records in the database table, not just the emails belonging to the currently authenticated user. There is no check to ensure the user is authorized to delete all emails, nor is there a filter to restrict deletion to the current user's mailbox. An attacker (or any authenticated user) can send a DELETE request to `/mail` to wipe out the entire mailbox database, causing a Denial of Service (DoS) for all other users and destroying lesson state.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Schema Name in `createLessonsForUser`
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
    private void createLessonsForUser(WebGoatUser webGoatUser) {
      jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
      flywayLessons.apply(webGoatUser.getUsername()).migrate();
    }
```
- **Explanation**: The `createLessonsForUser` method constructs a SQL statement by directly concatenating the `username` into the query string. If an attacker can control the username (e.g., during registration or if the username is derived from an unvalidated input), they can inject arbitrary SQL commands. Although the username is enclosed in double quotes, if the underlying database or driver allows escape sequences or if the username contains a double quote followed by SQL syntax (depending on specific DB dialect handling of identifiers), this can lead to SQL injection. More critically, in many contexts, if the username is not strictly validated to be alphanumeric, an attacker might break out of the identifier context or exploit other SQL features. Even if strictly an identifier, allowing user-controlled input into DDL statements is a severe security anti-pattern that can lead to privilege escalation or database compromise if the application user has sufficient privileges (here `authorization dba` suggests high privileges).

### [HIGH] Use of Weak Password Hashing (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:90`
- **CWE**: CWE-327
- **Evidence**:
```java
    /**
     * Resets the password of an existing user.
     *
     * @param username the username whose password should be reset
     * @param newPassword the new (plain-text) password – stored as-is because WebGoat uses
     *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
     * @throws UsernameNotFoundException when the user does not exist
     */
    public void resetPassword(String username, String newPassword) {
      WebGoatUser existing = userRepository.findByUsername(username);
      if (existing == null) {
        throw new UsernameNotFoundException("User not found: " + username);
      }
      userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
    }
```
- **Explanation**: The code explicitly states that passwords are stored as plain text using `NoOpPasswordEncoder`. This means that if the database is compromised, all user passwords are immediately exposed. This is a critical failure in credential protection. While this is a known characteristic of the WebGoat training application, in a real-world application, this would be a critical vulnerability. The `resetPassword` method saves the `newPassword` directly without hashing.

### [MEDIUM] Information Disclosure via Username Enumeration
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:97`
- **CWE**: CWE-204
- **Evidence**:
```java
      if (existing == null) {
        throw new UsernameNotFoundException("User not found: " + username);
      }
```
- **Explanation**: The `resetPassword` method throws a `UsernameNotFoundException` with a message that includes the username if the user does not exist. If this exception is propagated to the client (e.g., via a global exception handler that returns the message), an attacker can enumerate valid usernames by observing the difference in responses (or lack thereof) for existing vs. non-existing users. This facilitates targeted attacks.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication Bypass via Logic Flaw in Account Verification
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
- **Explanation**: The `verifyAccount` method contains a critical logic flaw in how it validates security questions. It checks if the submitted map contains specific keys (`secQuestion0`, `secQuestion1`) and only validates the values if those keys are present. If an attacker submits a map with the correct number of entries (to pass the size check on line 59) but uses different keys (e.g., `secQuestion2`, `secQuestion3`) or simply omits the expected keys while providing other dummy keys, the `containsKey` checks on lines 63 and 70 will evaluate to `false`. Consequently, the `if` blocks are skipped, and the method proceeds to return `true` on line 78, granting access without verifying the actual security answers. This allows an attacker to bypass account verification entirely.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in Login Query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java`:45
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
- **Explanation**: The code constructs a SQL query by directly concatenating user-supplied input (`username_login` and `password_login`) into the SQL string. Although `PreparedStatement` is used, the SQL string itself is already built with concatenated values, rendering the parameterization useless. An attacker can inject arbitrary SQL commands via the `password_login` parameter (e.g., `' OR '1'='1`), bypassing authentication and potentially extracting data from the database or modifying it.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA Public Exponent Selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
  RSAKeyGenParameterSpec kpgSpec =
      new RSAKeyGenParameterSpec(
          2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The code randomly selects the RSA public exponent from a list of Fermat primes, which includes small values like 3, 5, and 17. While 65537 is the standard and recommended exponent, using small exponents (especially 3) in RSA can lead to vulnerabilities if the implementation does not use proper padding (e.g., OAEP) or if the same message is encrypted with multiple public keys (Broadcast Attack). Even with padding, small exponents are generally discouraged in favor of 65537 to avoid potential side-channel or mathematical weaknesses. An attacker could potentially exploit these weaknesses if the application uses this key generation for encryption or if the lesson context implies insecure usage patterns.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [HIGH] Use of Broken and Risky Cryptographic Hash Function
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The application uses the MD5 algorithm to hash secrets. MD5 is cryptographically broken and vulnerable to collision attacks. It is also extremely fast, making it highly susceptible to brute-force and rainbow table attacks. While this is a training lesson, using MD5 in any context where security is a concern is a critical failure. If this code pattern were copied to production, it would allow attackers to easily recover plaintext secrets from their hashes.

### [MEDIUM] Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: The application uses `java.util.Random` to select a secret from a predefined list. `java.util.Random` is not cryptographically secure and its output can be predicted if an attacker observes enough outputs or knows the seed. Although the secret space is small (5 items), using a non-secure PRNG for security-related decisions is a bad practice that can lead to predictability in other contexts. `java.security.SecureRandom` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Insecure Direct Object Reference (IDOR) / Broken Access Control via Session Attribute
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-639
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
- **Explanation**: The endpoint `/crypto/signing/getprivate` returns the RSA private key directly to the client without any authentication or authorization checks. While this is a deliberate design choice for the WebGoat educational platform to demonstrate cryptographic concepts, in a real-world application, exposing private keys via an unauthenticated HTTP endpoint is a critical security failure. It allows any attacker to retrieve the private key, enabling them to decrypt sensitive data, forge signatures, and impersonate the service. The code lacks any mechanism to restrict access to authorized users or roles.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```java
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The application accepts a Base64-encoded string from an HTTP request parameter (`token`) and directly deserializes it using Java's native `ObjectInputStream.readObject()` without any validation or filtering of allowed classes. This is a classic Insecure Deserialization vulnerability. An attacker can craft a malicious serialized object (e.g., using tools like `ysoserial`) that, when deserialized, executes arbitrary code on the server (Remote Code Execution - RCE). The check `if (!(o instanceof VulnerableTaskHolder))` occurs *after* `readObject()` has already executed the deserialization process, meaning any gadget chain triggered during deserialization will have already run before the type check is performed.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable Session Identifier Generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java`:25
- **CWE**: CWE-330
- **Evidence**:
```java
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The application generates session identifiers using a predictable algorithm based on a static counter (`id`) initialized with `java.util.Random` and the current timestamp (`Instant.now().toEpochMilli()`). `java.util.Random` is not cryptographically secure and its state can be predicted if an attacker observes a few outputs or knows the approximate seed time. Furthermore, the session ID structure (`counter-timestamp`) allows an attacker to easily enumerate valid session IDs by guessing nearby timestamps and incrementing the counter. This enables session hijacking attacks where an attacker can impersonate authenticated users by guessing their session IDs.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639
- **Evidence**:
```java
  @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
  @ResponseBody
  public AttackResult completed(
      @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    // this is where it starts ... accepting the user submitted ID and assuming it will be the same
    // as the logged in userId and not checking for proper authorization
    // Certain roles can sometimes edit others' profiles, but we shouldn't just assume that and let
    // everyone, right?
    // Except that this is a vulnerable app ... so we will
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      // let's get this started ...
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      // we will persist in the session object for now in case we want to refer back or use it later
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts a `userId` via the path variable and profile data via the request body. It explicitly checks if the submitted user ID is *different* from the authenticated user's ID (`!userSubmittedProfile.getUserId().equals(authUserId)`) and, if so, proceeds to update the profile data for that other user without verifying if the authenticated user has administrative privileges or any specific authorization to modify other users' profiles. This allows any authenticated user to modify the profile (specifically role and color) of any other user by simply changing the `userId` in the request, leading to privilege escalation (if role is changed) or data integrity violations.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639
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
        } else {
          return failed(this).feedback("idor.view.profile.close1").build();
        }
      } else {
        return failed(this).feedback("idor.view.profile.close2").build();
      }
    }
    return failed(this).build();
  }
```
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a `userId` directly from the URL path without verifying if the currently authenticated user is authorized to access that specific profile. The code explicitly comments that "secure code would ensure there was a horizontal access control check," but this check is missing. An attacker can simply change the `userId` in the request to view other users' profiles (specifically user `2342388` in this lesson context), leading to unauthorized disclosure of sensitive personal information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded Cryptographic Keys and Credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The application hardcodes both the user password for the "Jerry" account and the secret key used to sign JWTs (`JWT_PASSWORD`) directly in the source code. If the source code is leaked, decompiled, or accessed by an unauthorized developer, attackers can forge valid JWTs for any user (including admins if they modify claims) and log in as the specific user. This completely bypasses authentication and authorization mechanisms.

### [HIGH] JWT Algorithm Confusion / "None" Algorithm Acceptance
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```java
      try {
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
- **Explanation**: The code explicitly checks if the JWT header algorithm is `"none"` and treats it as a successful authentication for user "Tom". While this is likely intentional for the WebGoat lesson to demonstrate the vulnerability, in a production context, accepting tokens with the `alg: none` header allows attackers to forge unsigned JWTs with arbitrary claims (such as `admin: true` or `user: Tom`) without needing the signing key. The parser `Jwts.parser().setSigningKey(...)` should strictly enforce the expected algorithm (e.g., HS512) and reject `none`.

### [MEDIUM] Insecure Randomness for Refresh Tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
      validRefreshTokens.add(refreshToken);
```
- **Explanation**: The refresh tokens are generated using `RandomStringUtils.randomAlphabetic(20)`. This method uses `java.util.Random` (or similar non-cryptographic PRNG) by default in older versions of Apache Commons Lang, or simply lacks the entropy of `SecureRandom`. Even if it uses a better source, 20 alphabetic characters (~94 bits of entropy) is borderline, but the primary issue is the potential use of a non-cryptographically secure random number generator. An attacker could potentially predict future refresh tokens if the PRNG state is known or if the implementation is weak, allowing them to hijack sessions. `SecureRandom` should be used for security-sensitive tokens.

### [MEDIUM] Lack of Token Revocation / Stateful Session Management Flaw
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-613
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: The application maintains a static list of valid refresh tokens in memory. This approach has several security and functional flaws:
  1. **No Persistence**: Tokens are lost on server restart, invalidating all active sessions.
  2. **No Expiration**: The list grows indefinitely; there is no mechanism to expire old refresh tokens, leading to potential memory exhaustion and allowing old, potentially compromised tokens to remain valid forever.
  3. **Race Conditions**: `ArrayList` is not thread-safe. Concurrent access to `validRefreshTokens` (add/remove/contains) can lead to data corruption or security bypasses (e.g., a token being used twice due to race conditions in `contains` and `remove`).
  4. **Scalability**: This stateful approach prevents horizontal scaling.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded Weak JWT Signing Secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The application uses a hardcoded list of extremely weak, dictionary-based secrets to sign JWTs. Although the specific secret is chosen randomly at runtime, the pool is small and contains common words. An attacker can easily brute-force the signing key by trying these known values (or a standard dictionary) against a captured token. Once the key is recovered, the attacker can forge valid tokens with arbitrary claims (e.g., changing `username` to "WebGoat") to bypass authentication and gain unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The application uses a hardcoded, weak secret key ("victory") to sign and verify JWTs. This key is visible in the source code and is easily guessable. An attacker can use this key to forge valid JWTs with arbitrary claims (such as setting `admin` to `true`), thereby bypassing authentication and authorization checks to perform privileged actions like resetting votes or accessing restricted data.

### [HIGH] Broken Access Control via JWT Claim Manipulation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-285
- **Evidence**:
```java
          boolean isAdmin = Boolean.valueOf(String.valueOf(claims.get("admin")));
          if (!isAdmin) {
            return failed(this).feedback("jwt-only-admin").build();
          } else {
            votes.values().forEach(vote -> vote.reset());
            return success(this).build();
          }
```
- **Explanation**: The application determines administrative privileges solely based on the `admin` claim within the JWT. Since the JWT signing key is hardcoded and weak (see previous vulnerability), an attacker can craft a JWT with `"admin": true` and sign it using the known key. This allows any user to bypass the admin check and execute the `resetVotes` function, which resets all vote counts, leading to data integrity loss and denial of service for legitimate users.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [CRITICAL] SQL Injection in JWT Key Resolution
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```java
                            ResultSet rs =
                                connection
                                    .createStatement()
                                    .executeQuery(
                                        "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The application constructs a SQL query by directly concatenating the `kid` (Key ID) value extracted from the JWT header into the query string. Since the JWT header is controlled by the attacker, they can inject arbitrary SQL commands into the `kid` field. This allows an attacker to bypass authentication, extract sensitive data from the `jwt_keys` table, or potentially modify database contents. The error message from the SQL exception is also returned to the user (line 88), facilitating blind SQL injection or direct data extraction via error-based techniques.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive Information Exposure Through Logs (Log Bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java`:31
- **CWE**: CWE-532
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the administrator's password (encoded in Base64) to the application logs. Base64 is an encoding scheme, not an encryption algorithm, and is trivially reversible. An attacker with access to the application logs (e.g., via a separate Log Injection vulnerability, misconfigured log access, or local file inclusion) can easily decode the Base64 string to retrieve the plaintext password. This allows the attacker to bypass the authentication check in the `completed` method (line 43) and gain unauthorized access to the lesson or potentially other parts of the application if the password is reused or if this pattern exists elsewhere.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Cross-Site Scripting (XSS) via Unsanitized User Input in Log Output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java`:27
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
- **Explanation**: The application takes user-supplied input (`username`) and directly embeds it into the HTTP response body via `output(username)`. While the code attempts to sanitize newlines by replacing them with `<br/>` and blocks specific tags (`<p>`, `<div>`), it fails to perform proper HTML encoding or context-aware sanitization. An attacker can inject arbitrary HTML or JavaScript using other tags (e.g., `<script>`, `<img onerror=...>`, `<svg onload=...>`) or attributes that are not explicitly blocked. Since the response is returned directly to the client (likely rendered in a browser context within the WebGoat UI), this results in Stored or Reflected Cross-Site Scripting (XSS), allowing session hijacking, defacement, or malicious actions on behalf of the victim.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak Password Hashing Implementation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The code uses SHA-256 for password hashing. SHA-256 is a fast cryptographic hash function, making it highly susceptible to brute-force and dictionary attacks using modern hardware (GPUs/ASICs). Password hashing should use slow, memory-hard algorithms specifically designed for this purpose, such as bcrypt, scrypt, or Argon2. Additionally, the salt is concatenated directly with the password and username in a predictable manner, which does not provide the security benefits of a proper salted hashing scheme.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [HIGH] Hardcoded Cryptographic Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The code defines static, hardcoded salt values used for password hashing. Hardcoding secrets or cryptographic parameters in source code allows attackers who gain access to the source code (or decompile the application) to know the salt values. This enables pre-computation of rainbow tables or targeted brute-force attacks against the hashed passwords, significantly weakening the security of the password storage mechanism.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken Access Control in User Creation Endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java`:76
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
      log.error("Error creating new User", ex);
      return null;
    }
```
- **Explanation**: The `addUser` method is mapped to both `/access-control/users` and `/access-control/users-admin-fix`. While the GET endpoint for `/access-control/users-admin-fix` correctly checks if the current user is an admin (lines 65-74), the POST endpoint for the same path lacks any authorization check. An attacker can send a POST request to `/access-control/users-admin-fix` with a JSON body containing a new user object (potentially with `admin=true` or other privileged fields) to create users without authentication or authorization. This allows privilege escalation and unauthorized user creation.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect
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
- **Explanation**: The application accepts a user-supplied `url` parameter and directly uses it to construct a Spring MVC redirect view (`"redirect:" + url`). There is no validation or whitelisting of the destination URL. An attacker can craft a malicious link (e.g., `/OpenRedirect/realRedirect?url=https://evil.com`) that, when clicked by a victim, redirects them to an external, potentially malicious site. This can be used for phishing attacks, bypassing security filters, or stealing sensitive information if the redirect includes session tokens or other sensitive data in the URL.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [CRITICAL] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java`:39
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
- **Explanation**: The `uploadFileHandler` method accepts a `fullName` parameter from the user and passes it directly to `super.execute()`. In the context of the "Path Traversal" lesson (and typical implementations of `ProfileUploadBase`), this `fullName` is likely used to construct the destination file path for the uploaded `MultipartFile`. If the base class does not strictly sanitize `fullName` (e.g., removing `../` sequences or validating against a whitelist), an attacker can manipulate this parameter to write the uploaded file to arbitrary locations on the server's filesystem. This can lead to Remote Code Execution (RCE) if the attacker uploads a malicious script (e.g., JSP, PHP, or a serialized Java object) to a web-accessible directory or a directory executed by the application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java`:51
- **CWE**: CWE-22
- **Evidence**:
```java
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is taken directly from user input and used to construct a `File` object relative to the `uploadDirectory`. There is no sanitization or validation of `fullName` to prevent directory traversal sequences (e.g., `../../etc/passwd` or `../malicious.jsp`). An attacker can supply a crafted `fullName` to write files to arbitrary locations on the server's filesystem outside the intended user-specific upload directory. This can lead to remote code execution (if writing to a web-accessible directory or a startup script), overwriting critical system files, or denial of service.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path Traversal via Insufficient Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing the literal string `"../"` from the `fullName` parameter. This is a classic insufficient sanitization vulnerability. An attacker can bypass this filter using several techniques:
    1. **Double Encoding**: Using `%2e%2e%2f` which may be decoded by the underlying framework or file system after the filter runs.
    2. **Alternative Traversal Sequences**: Using `..\\` (backslashes) on Windows systems, or `....//` which becomes `../` after the first `../` is removed.
    3. **Absolute Paths**: If the `fullName` is used to construct a path, providing an absolute path (e.g., `/etc/passwd`) might bypass the relative traversal check entirely depending on how `super.execute` constructs the final path.
    
    If the `super.execute` method uses this `fullName` to determine the filename or directory for the uploaded file, an attacker could write files to arbitrary locations on the server (e.g., overwriting configuration files, placing a web shell in a public directory), leading to Remote Code Execution (RCE) or Denial of Service.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal via Unsanitized User Input in File Retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99`
- **CWE**: CWE-22
- **Evidence**:
```java
        var id = request.getParameter("id");
        var catPicture =
            new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The application retrieves the `id` parameter directly from the HTTP request and concatenates it with a base directory to construct a `File` object. Although there is a check on line 94 that rejects query strings containing `..` or `/`, this validation is insufficient and can be bypassed. Attackers can use URL encoding (e.g., `%2e%2e%2f` for `../`) which is decoded by the servlet container before `request.getParameter("id")` is called, or use absolute paths (e.g., `/etc/passwd`) which do not contain `..` or `/` in the raw query string if encoded differently, or simply rely on the fact that `new File(parent, child)` behavior with absolute paths in `child` often ignores the parent. This allows an attacker to read arbitrary files on the server filesystem, leading to sensitive information disclosure.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip Vulnerability
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal'))
- **Evidence**:
```java
        while (entries.hasMoreElements()) {
          ZipEntry e = entries.nextElement();
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
```
- **Explanation**: The application extracts entries from a user-uploaded ZIP file without validating the entry names. If a ZIP entry contains a path traversal sequence (e.g., `../../etc/passwd` or `../malicious.sh`), the `new File(tmpZipDirectory.toFile(), e.getName())` constructor will resolve the path outside the intended temporary directory. This allows an attacker to write arbitrary files to arbitrary locations on the server's filesystem, potentially leading to remote code execution (e.g., overwriting startup scripts, web shells, or configuration files) or denial of service.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Insecure Direct Object Reference (IDOR) / Broken Authentication via Cookie Spoofing
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: The application implements a "cookie login" flow that trusts the content of the `spoof_auth` cookie to identify the user without requiring a password. The `EncDec.decode` method is used to extract the username from the cookie. If an attacker can forge or manipulate this cookie (e.g., by encoding the string "tom" using the same algorithm, or if the encoding is weak/known), they can bypass authentication entirely. Specifically, if the decoded username matches `ATTACK_USERNAME` ("tom"), the application returns a `success` result, granting access. This is a classic Broken Authentication vulnerability where the server fails to verify the integrity or authenticity of the session identifier (the cookie) and relies solely on the client-provided data for authorization decisions.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Use of Weak Encoding Instead of Cryptographic Encryption for Cookies
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
  public static String encode(final String value) {
    if (value == null) {
      return null;
    }

    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
  }
```
- **Explanation**: The `encode` method uses a sequence of reversible, non-cryptographic transformations (lowercasing, appending a static salt, string reversal, hex encoding, and Base64 encoding) to "secure" data. This is not encryption; it is merely obfuscation. An attacker can easily reverse these steps (Base64 decode -> Hex decode -> Reverse -> Remove Salt) to retrieve the original plaintext value. If this class is used to generate or validate session cookies or store sensitive user data, an attacker can forge valid cookies or read sensitive information, leading to broken access control or session hijacking. The use of `RandomStringUtils.randomAlphabetic(10)` for a salt that is static per JVM instance further weakens the scheme, as it does not provide per-user or per-session uniqueness and is not a secret key.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java`:54
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating the user-supplied `accountName` parameter (derived from the `userid_6a` request parameter) into the SQL string without sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands. Although there is a `unionQueryChecker` regex filter, it is bypassable (e.g., using comments, whitespace variations, or other SQL injection techniques not matching the specific regex pattern), and the primary vulnerability is the unsafe construction of the query itself. Successful exploitation allows attackers to read sensitive data from the database (as demonstrated by the lesson's goal to retrieve passwords) or potentially modify/delete data depending on database permissions.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating the user-supplied `action` parameter (from `@RequestParam String action_string`) into the SQL string without any sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands. For example, an attacker could provide input like `' OR '1'='1` to bypass filters, or use UNION-based injection to extract data from other tables, or even execute destructive commands like `DROP TABLE` if the database user has sufficient privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (mapped from the `userid` request parameter) is directly concatenated into the SQL query string without sanitization or parameterization. Although `login_count` is safely handled via a prepared statement placeholder (`?`), `userid` is not. An attacker can inject arbitrary SQL commands into the `userid` parameter (e.g., `' OR '1'='1` or `1; DROP TABLE user_data--`) to bypass authentication, extract sensitive data, or modify the database.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in Employee Search Query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:50`
- **CWE**: CWE-89
- **Evidence**:
```java
  String query =
      "SELECT * FROM employees WHERE last_name = '"
          + name
          + "' AND auth_tan = '"
          + auth_tan
          + "'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating user-supplied input (`name` and `auth_tan`) into the query string without using parameterized queries or proper escaping. An attacker can inject arbitrary SQL commands via these parameters. For example, providing `' OR '1'='1` for both fields would bypass the authentication check and return all employee records, leading to unauthorized data disclosure.

### [CRITICAL] SQL Injection in Access Log Insertion
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```java
  String logQuery =
      "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `log` method constructs an SQL `INSERT` statement by concatenating the `action` string (which contains the original user input from the previous query) into the SQL command. Although single quotes are replaced with double quotes in line 132, this is insufficient protection against SQL injection. An attacker can use other SQL syntax elements (such as `--` for comments, `;` for statement termination, or specific database functions) to manipulate the query structure, potentially allowing for data modification, deletion, or execution of arbitrary SQL commands within the database context.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection via String Concatenation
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
```
- **Explanation**: The application constructs a SQL query by directly concatenating user-supplied input (`name` and `auth_tan`) into the query string without sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands. For example, an attacker could manipulate the `auth_tan` parameter to close the string and append SQL logic (e.g., `' OR '1'='1` or more complex payloads to modify data or extract information). Since the code executes this query using `statement.execute(queryInjection)`, it is vulnerable to full SQL injection, potentially leading to unauthorized data access, modification, or deletion.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java`:26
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
- **Explanation**: The application uses `XStream` to deserialize user-supplied XML input (`payload`) without configuring a security framework (such as `XStream.setupDefaultSecurity()` or `allowTypesByWildcard`). By default, older versions of XStream (and even newer ones if not explicitly secured) allow deserialization of arbitrary classes present on the classpath. An attacker can craft a malicious XML payload that instantiates dangerous classes (e.g., `java.lang.Runtime`, `javax.script.ScriptEngineManager`, or gadget chains from libraries like Commons Collections) to achieve Remote Code Execution (RCE). The simple string replacements performed on the payload (lines 34-40) are insufficient to prevent XML injection or deserialization attacks, as they do not sanitize the XML structure or restrict the allowed types.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The application takes user input from the `field1` request parameter and directly concatenates it into an HTML string (`cart`) without any sanitization or encoding. This string is then returned to the client via the `output` method in the `AttackResult` (lines 79, 84, 89). An attacker can inject arbitrary JavaScript code into `field1` (e.g., `<script>alert(1)</script>`), which will be executed in the victim's browser when the response is rendered. This allows for session hijacking, defacement, or redirection to malicious sites.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML input (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity processing is **enabled** (or that secure processing features like `FEATURE_SECURE_PROCESSING` are disabled). This allows an attacker to inject XML External Entities (XXE) into the comment payload. By crafting a malicious XML document with an external entity reference (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`), an attacker can read arbitrary files from the server's filesystem. In this specific lesson context, the goal is to exfiltrate the contents of `secret.txt` (created in `createSecretFileWithRandomContents`) by referencing it via a file URI or sending it to an external server (SSRF) via an external DTD, leading to sensitive data disclosure.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:71`
- **CWE**: CWE-611
- **Evidence**:
```java
  var xif = XMLInputFactory.newInstance();

  // TODO fix me disabled for now.
  if (securityEnabled) {
    xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
    xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
  }

  var xsr = xif.createXMLStreamReader(new StringReader(xml));
```
- **Explanation**: The `parseXml` method creates an `XMLInputFactory` and only applies security hardening (disabling external DTD and schema access) if the `securityEnabled` flag is true. The comment `// TODO fix me disabled for now.` indicates that this protection is currently bypassed or not enforced by default. If `securityEnabled` is false (or if the caller fails to set it correctly), the XML parser remains vulnerable to XXE attacks. An attacker can supply malicious XML input containing external entity definitions to read arbitrary files from the server's filesystem, perform Server-Side Request Forgery (SSRF), or cause a Denial of Service (DoS) via entity expansion.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java`:60
- **CWE**: CWE-611
- **Evidence**:
```java
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML content (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity processing is **enabled** (or that secure processing features like `FEATURE_SECURE_PROCESSING` are disabled). If the underlying `DocumentBuilderFactory` or `SAXParser` is not explicitly configured to disable DTDs and external entities, an attacker can inject a malicious XML payload containing an External Entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`). This allows the attacker to read arbitrary files from the server's filesystem, perform Server-Side Request Forgery (SSRF), or cause a Denial of Service (DoS) via entity expansion (Billion Laughs attack). The code even includes logic (`checkSolution`) to verify if the attacker successfully read system directories, confirming this is an intentional XXE vulnerability in this lesson context, but it represents a critical security flaw in production code.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML input (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity processing is **enabled** (or that secure processing is disabled). This allows an attacker to inject malicious XML External Entities (XXE). As demonstrated by the `getSampleDTDFile` method in the same class, the application is vulnerable to:
    1.  **Local File Disclosure**: Using `SYSTEM "file:///etc/passwd"` to read sensitive files from the server.
    2.  **Server-Side Request Forgery (SSRF)**: Using `SYSTEM "http://..."` to make the server send requests to internal or external resources.
    3.  **Denial of Service (DoS)**: Using recursive entity expansion (Billion Laughs attack).

The `checkSolution` method confirms the vulnerability by checking if the parsed comment text contains directory names like "etc" or "Windows", implying that successful exploitation involves reading file contents via XXE.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```java
      var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
      Files.deleteIfExists(destinationFile);
      Files.copy(is, destinationFile);
```
- **Explanation**: The application uses `multipartFile.getOriginalFilename()` directly in `destinationDir.toPath().resolve()`. The `resolve` method does not sanitize the input against path traversal sequences (e.g., `../../`). An attacker can upload a file with a name like `../../../../etc/cron.d/malicious` or `../webapps/ROOT/shell.jsp`. This allows writing files outside the intended user directory (`fileLocation/username`), potentially leading to Remote Code Execution (RCE) if the attacker can write to a web-accessible directory or a system configuration directory.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Unrestricted Resource Handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
  registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The application maps the URL path `/files/**` directly to a local file system directory using `addResourceLocations`. Spring's `ResourceHttpRequestHandler` (which backs this configuration) is vulnerable to path traversal if not properly configured or if the underlying implementation allows it. An attacker can craft a request to `/files/../../etc/passwd` or similar sequences. Depending on the Spring version and specific configuration, this may allow reading arbitrary files from the server's file system outside the intended `fileLocation` directory, leading to sensitive information disclosure (e.g., configuration files, source code, system files). While modern Spring versions have mitigations, explicit mapping of `file:///` locations without strict validation or sandboxing is a known risk vector, especially in educational/CTF contexts like WebGoat where such flaws are often intentional or representative of real-world misconfigurations.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] Use of NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java`:85
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder`, which stores and compares passwords in plain text without any hashing or salting. This means that if the database is compromised, all user credentials are immediately exposed. Additionally, it fails to protect against timing attacks during password comparison and violates fundamental security best practices for credential storage.

### [HIGH] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java`:47
- **CWE**: CWE-352 (Cross-Site Request Forgery (CSRF))
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery (CSRF) protection is globally disabled for the entire application. This allows an attacker to trick an authenticated user into performing unintended actions (such as changing passwords, uploading files, or modifying data) by submitting a forged request from a malicious site. Since the application handles state-changing operations (e.g., `/files`, `/requests`), this exposes users to significant risk.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Weak Password Hashing / Lack of Password Encoding
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-257 (Storing Passwords in a Recoverable Format) / CWE-916 (Insufficient Password Hashing)
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method saves the user's password directly to the database without applying a secure hash (e.g., BCrypt, Argon2). In Spring Security applications, `UserDetailsService` implementations typically expect the stored password to be hashed. If the `WebWolfUser` entity or the underlying `UserRepository` does not automatically hash the password upon save (which is not standard behavior for JPA/Hibernate entities unless explicitly coded), the password is stored in plaintext or a weak format. This allows attackers who gain access to the database to recover all user credentials immediately. Even if hashing is handled elsewhere, the lack of explicit encoding in the service layer is a critical security anti-pattern that often leads to plaintext storage vulnerabilities.

## src/main/resources/application-webgoat.properties

### [HIGH] Information Exposure via Spring Boot Actuator Endpoints
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The configuration explicitly exposes the `/actuator/env` and `/actuator/configprops` endpoints. These endpoints reveal all environment variables and application configuration properties, including potentially sensitive data such as database connection strings, API keys, OAuth client secrets (if not masked), and internal network details. If the application is deployed in a production environment or accessible to untrusted users, this allows attackers to gather critical intelligence for further attacks. While `management.endpoint.health.show-details=always` (line 81) also contributes to information leakage, the exposure of `env` and `configprops` is the most severe risk here.

### [MEDIUM] Hardcoded Default Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-259 (Use of Hard-coded Password)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password defaults to the weak, hardcoded string `password` if the environment variable `WEBGOAT_KEYSTORE_PASSWORD` is not set. If an attacker obtains the keystore file (`goatkeystore.pkcs12`) and the application is running with default settings, they can decrypt the private key, enabling man-in-the-middle attacks or impersonation of the server. This is a common misconfiguration in development-focused applications like WebGoat, but it represents a concrete security weakness if deployed without overriding this default.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded Credentials in Client-Side Code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js`:10
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```javascript
   10          data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The application hardcodes a valid password (`bm5nhSkxCXZkKRy4`) for the user `Jerry` directly in the client-side JavaScript. Since client-side code is fully visible to any user, an attacker can easily extract these credentials. This allows unauthorized access to the user's account, bypassing authentication mechanisms. In a real-world scenario, this would lead to account takeover and potential data exposure.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based Cross-Site Scripting (XSS) via Unsanitized Server Response
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```javascript
              renderFeedback: function (feedback) {
                  var s = this.removeSlashesFromJSON(feedback);
                  this.$curFeedback.html(polyglot.t(s) || "");
                  this.$curFeedback.show(400)

              },
```
- **Explanation**: The `renderFeedback` function takes `feedback` data from the server response (via `onSuccessResponse`), processes it with `removeSlashesFromJSON`, and then inserts it directly into the DOM using jQuery's `.html()` method. The `.html()` method parses the string as HTML, executing any embedded JavaScript or HTML tags. If an attacker can control the `feedback` field in the server's JSON response (e.g., through a vulnerability in the backend logic or by manipulating input that is reflected in the feedback), they can inject malicious scripts. This leads to DOM-based XSS, allowing session hijacking, defacement, or further client-side attacks. The same vulnerability exists in `renderOutput` at line 180.
