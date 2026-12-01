
## .github/workflows/build.yml



### HIGH Arbitrary code execution via local GitHub Action in pull_request workflow
- **File**: `.github/workflows/build.yml:25`
- **CWE**: CWE-829
- **Evidence**:
```
              -   name: Setup Java
                  uses: ./.github/actions/java-setup
```
- **Explanation**: The workflow is triggered by `pull_request` to `main`. For pull requests from forks or untrusted contributors, `actions/checkout` checks out the PR merge commit before this step. The local action path is resolved from the checked-out workspace, so a PR can replace `.github/actions/java-setup` with malicious code. Because the workflow file itself is from the base branch, the malicious local action is still invoked, allowing arbitrary code execution on the runner. The same local action is also used at line 43. Impact includes command execution, source exfiltration, use of the GITHUB_TOKEN, and tampering with CI artifacts.

## .github/workflows/release.yml



### HIGH Workflow injection via tag name in run step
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
- **Explanation**: The workflow is triggered by tags matching `v*`, and `github.ref_name` is inserted directly into a shell script. An attacker who can create a tag (e.g., a compromised user with tag push permission) can push a tag such as `v$(curl attacker)` or `v"; curl attacker; echo "`. GitHub Actions substitutes the tag name before the shell runs, allowing arbitrary command execution on the runner. The job has `contents: write` and Docker Hub credentials, so the attacker can exfiltrate secrets, modify the repository, publish malicious releases, or push malicious Docker images.

## Dockerfile



_No vulnerabilities found._

## pom.xml



## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java



### HIGH Insecure deserialization leading to OS command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46`
- **CWE**: CWE-502
- **Evidence**:
```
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
- **Explanation**: The class performs side effects during deserialization. An attacker who can supply a serialized `VulnerableTaskHolder` object controls `taskAction` and `requestedExecutionTime`. By setting `requestedExecutionTime` to a current or null value and `taskAction` to a value such as `sleep 999999999999999` or `ping -c 1 127.0.0.1`, the attacker triggers `Runtime.getRuntime().exec(taskAction)` during `readObject`. This allows OS command execution and can be used for denial of service or network interaction, even though the command is restricted to `sleep`/`ping` and a short length.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java



### MEDIUM Path traversal in Thymeleaf template resolver
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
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
- **Explanation**: The resolver loads a classpath resource directly from `resourceName` without validating that the value is restricted to an expected lesson/template path. If an attacker can influence the Thymeleaf template name (for example through a controller-returned view name or a dynamic `th:include` expression), they can supply path-traversal or arbitrary classpath resource names to read unintended resources such as `application.yml`, `application.properties`, or other templates. This can disclose sensitive configuration or secrets and may allow processing of unintended template content.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java



### HIGH Unauthenticated Spring Boot Actuator exposure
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
- **Explanation**: An attacker can request any enabled Actuator endpoint without authentication. Endpoints such as `/actuator/env`, `/actuator/heapdump`, `/actuator/configprops`, or `/actuator/shutdown` can disclose secrets, runtime data, or allow service disruption.

### HIGH Plaintext password handling via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-312
- **Evidence**:
```
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The configured `PasswordEncoder` performs no hashing or encoding. Passwords are therefore stored and compared in cleartext, so any database or configuration disclosure exposes user credentials and enables account takeover.

### MEDIUM CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: With session-based form login and state-changing endpoints, disabling CSRF allows an attacker to craft a malicious page that triggers authenticated requests on behalf of a victim, leading to unauthorized actions such as changing settings, sending mail, or invoking lesson/admin functions.

### MEDIUM Unauthenticated POST to mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The mail delivery endpoint accepts unauthenticated POST requests. If the handler stores or routes mail based on user-supplied data, an attacker can inject arbitrary mail into user mailboxes, enabling phishing, spam, or information disclosure without authentication.

### LOW Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
          .headers(headers -> headers.disable())
```
- **Explanation**: Disabling all Spring Security headers removes protections such as `X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options`, and HSTS. This weakens defenses against clickjacking, MIME sniffing, XSS, and downgrade attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java



### HIGH Broken access control: global mail deletion without authorization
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
- **Explanation**: The endpoint deletes every mailbox record in the repository without checking the authenticated principal or scoping the deletion to the current user's messages. Any caller able to reach the endpoint can issue `DELETE /mail` and destroy all users' mail, causing data loss, denial of service, and disruption of lesson state.

### HIGH Broken access control: client-controlled email fields persisted without authorization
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
- **Explanation**: The handler saves the entire client-supplied `Email` object without using `Authentication` to set or validate the sender, restrict the recipient, or verify ownership of existing records. An attacker can create spoofed or phishing messages addressed to arbitrary users, tamper with message fields, and—if the entity includes a persistent identifier—overwrite existing mail by supplying that identifier. This enables unauthorized mail injection, data tampering, and disruption of the mailbox functionality.

## src/main/java/org/owasp/webgoat/container/users/UserService.java



### HIGH SQL injection in JDBC DDL statement
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
      jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a JDBC `execute` call. An attacker who can influence the username (e.g., during user creation or password reset) can break out of the quoted schema identifier with a double quote and inject additional SQL. Because the statement is executed with `dba` authorization, this can allow unauthorized schema/database manipulation or data access, potentially leading to full database compromise.

### HIGH Plaintext password storage due to NoOpPasswordEncoder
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
- **Explanation**: The method stores the new password in clear text and the Javadoc explicitly states that WebGoat uses `NoOpPasswordEncoder`. Any exposure of the user table, backup, logs, or database access reveals users' passwords in plaintext, enabling credential theft and account takeover, especially if users reuse passwords.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java



### [CRITICAL] Authentication bypass in account verification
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
- **Explanation**: The verification logic ignores the supplied `userId` and always compares against the hardcoded user `verifyUserId`. More critically, it only rejects a submitted answer if the corresponding key is present and the value is incorrect. If an attacker submits a map with exactly two entries whose keys are not `secQuestion0` or `secQuestion1`, both `containsKey` checks evaluate to false and the method returns `true`. This allows complete bypass of account verification without knowing the security-question answers, potentially allowing unauthorized account access or takeover.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java



### CRITICAL SQL injection in login query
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
- **Explanation**: `password_login` is concatenated directly into the SQL statement, allowing an attacker to break out of the intended string literal. For example, sending `username_login=Larry` and `password_login=' or 1=1 --` changes the query to one that can return a row without knowing the password, bypassing the authentication check. Depending on the database backend, the same injection may also allow data extraction, modification, or further database compromise. The query should use parameterized placeholders instead of string concatenation.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java



### MEDIUM Use of MD5 for security-sensitive hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is cryptographically broken and unsuitable for protecting secrets or passwords. The endpoint returns an MD5 digest of a session secret and the secret is later used for verification; an attacker can exploit MD5 weaknesses (precomputation/rainbow tables, collision attacks) to recover or forge the secret with far less effort than a modern salted key derivation function.

### LOW Use of non-cryptographic random number generator for secret selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
String secret = SECRETS[new Random().nextInt(SECRETS.length)];
```
- **Explanation**: `java.util.Random` is not cryptographically secure and its output can be predicted if the seed or enough outputs are known. It is used to select a security-relevant secret (also at line 55), which can allow an attacker to guess the selected secret. The impact is reduced by the small hardcoded secret list, but the weak PRNG is a concrete weakness.

### LOW Hardcoded weak secret values
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The application uses a small, hardcoded list of common passwords as the secrets to be recovered. Anyone with access to the source or binary can enumerate all possible values, and even without source the list is trivially guessable. If these values are used to authorize access or complete security checks, they provide no confidentiality.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java



### CRITICAL Private key disclosure
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:37`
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
- **Explanation**: An attacker can request `/crypto/signing/getprivate` and receive the RSA private key in PEM format. Possession of the private key allows forging signatures, decrypting data, and impersonating the application or user, completely breaking the cryptographic trust.

### LOW Log injection
- **File**: `src/main

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java



### CRITICAL Insecure deserialization of user-controlled object
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The endpoint accepts an attacker-controlled `token`, Base64-decodes it, and passes the raw bytes directly to `ObjectInputStream.readObject()`. This allows an attacker to supply a malicious Java serialized object. Depending on the available classpath and gadget chains, deserialization can lead to remote code execution, arbitrary file access, denial of service, or other severe impacts. The later type check occurs only after deserialization has already happened, so it does not prevent exploitation.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java



### [HIGH] Predictable session identifier generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
protected static final int MAX_SESSIONS = 50;

private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are generated from a sequential counter and the current timestamp, with the counter initialized using `java.util.Random`. This makes session IDs low-entropy and predictable. An attacker who observes one session ID can infer the counter value and narrow the timestamp range, allowing prediction or brute-forcing of valid session IDs. Because `authenticate()` marks any ID present in `sessions` as authenticated, a guessed or predicted ID can be used to hijack a session and gain unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java



### HIGH Insecure Direct Object Reference (IDOR) in profile update endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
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
  // Certain roles can sometimes edit others' profiles, but we shouldn't just assume that and let
  // everyone, right?
  // Except that this is a vulnerable app ... so we will
  UserProfile currentUserProfile = new UserProfile(userId);
  if (userSubmittedProfile.getUserId() != null
      && !userSubmittedProfile.getUserId().equals(authUserId)) {
```
- **Explanation**: The endpoint accepts a user-controlled `userId` path parameter and uses it to construct and update a profile without verifying that the authenticated user is allowed to modify that profile. An attacker can supply another user’s ID in the path and a different non-authenticated user ID in the JSON body to bypass the weak check, allowing unauthorized modification of other users’ profile data, including the `role` field, which can lead to data integrity loss and potential privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java



### [HIGH] Insecure Direct Object Reference (IDOR) allowing unauthorized profile access
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
- **CWE**: CWE-639
- **Evidence**:
```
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
- **Explanation**: The endpoint does not verify that the authenticated user is authorized to view the requested profile. A session authenticated as `tom` can request `/IDOR/profile/2342388` and receive another user's profile data because the code only checks that the requested `userId` is not the caller's own ID. This is an IDOR / broken access control flaw that exposes unauthorized user profile information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java



## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java



### HIGH Weak JWT signing key with insufficient entropy
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-326
- **Evidence**:
```java
public static final String[] SECRETS = {
  "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The HMAC-SHA256 signing key is selected from only five short dictionary words, giving it negligible entropy. An attacker can enumerate all five base64-encoded candidates (or read the source) to forge a JWT containing the required claims, such as `username=WebGoat`, and submit it to `/JWT/secret` to bypass the intended authentication/assignment check.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java



### [CRITICAL] Hardcoded JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```
    public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC-SHA512 key used to sign and verify all JWTs is hardcoded in source code. Anyone with access to the code or deployed artifact can create valid tokens with arbitrary claims, such as `admin=true` or any `user`, and call authenticated endpoints like `resetVotes`, bypassing authentication and authorization.

### [MEDIUM] Login endpoint issues tokens without credential verification and uses substring user validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:110`
- **CWE**: CWE-287
- **Evidence**:
```
  public void login(@RequestParam("user") String user, HttpServletResponse response) {
    if (validUsers.contains(user)) {
```
- **Explanation**: The endpoint accepts only a `user` parameter and does not verify a password or any other credential. It also checks membership with `String.contains` against `"TomJerrySylvester"`, so arbitrary substrings (including the empty string) are treated as valid users. An attacker can obtain a signed token for an unintended user and access authenticated functionality.

### [MEDIUM] JWT cookie lacks HttpOnly and Secure attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-614
- **Evidence**:
```
      Cookie cookie = new Cookie("access_token", token);
      response.addCookie(cookie);
```
- **Explanation**: The bearer token is stored in a cookie without `HttpOnly` or `Secure`. JavaScript can read the token if XSS is present, and the cookie may be transmitted over unencrypted connections. This increases the risk of token theft and replay.

### [MEDIUM] JWT lacks expiration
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
- **Explanation**: The token has no `exp` claim, so it remains valid indefinitely once issued. A stolen or leaked token can be replayed without time-based expiration. The `iat` claim is also set to a future date, which is incorrect and can interfere with token validation.

### [LOW] Exception details disclosed to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:210`
- **CWE**: CWE-209
- **Evidence**:
```
          return failed(this).feedback("jwt-invalid-token").output(e.toString()).build();
```
- **Explanation**: Returning `e.toString()` for JWT parsing exceptions can expose internal exception types, library details, or parsing failure information to unauthenticated clients, aiding further attacks.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java



### CRITICAL SQL injection in JWT `kid` header lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76`
- **CWE**: CWE-89
- **Evidence**:
```
                            ResultSet rs =
                                connection
                                    .createStatement()
                                    .executeQuery(
                                        "SELECT key FROM jwt_keys WHERE id = '" + kid + "'");
```
- **Explanation**: The `kid` value is taken directly from the untrusted JWT header and concatenated into a SQL query without parameterization or validation. An attacker can send a crafted JWT with a malicious `kid` value to `/JWT/kid/delete`, enabling SQL injection. This can be used to read sensitive data, extract JWT signing keys from `jwt_keys`, or otherwise manipulate database queries. Because the endpoint returns SQL error messages, error-based or blind exploitation is also feasible. Obtaining or selecting a valid signing key allows the attacker to forge a JWT with a privileged `username` claim, such as `Tom`, leading to authentication bypass and unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java



### MEDIUM Sensitive information exposure in logs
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
- **Explanation**: The constructor writes the generated Admin password to the application log. Base64 is only an encoding, not encryption, so anyone with read access to the logs can decode the value and use it with `username=Admin` to authenticate to `/LogSpoofing/log-bleeding`. This exposes a usable credential and can lead to unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java



### [MEDIUM] Reflected cross-site scripting via unsanitized username output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:32`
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
      return failed(this).output(username).build();
```
- **Explanation**: The endpoint reflects the user-supplied `username` in `AttackResult.output` without proper HTML sanitization. It only blocks the literal strings `<p>` and `<div>`, while still allowing other HTML/JavaScript payloads such as `<script>`, `<img onerror=...>`, or event-handler attributes. The code also treats the output as HTML by converting newlines to `<br/>`. An attacker can craft a request with a malicious `username` value and trick a victim into submitting it, causing script execution in the victim’s browser and potential session theft or account compromise.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java



### [MEDIUM] Insufficient password hashing with single-iteration SHA-256
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31`
- **CWE**: CWE-916
- **Evidence**:
```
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
- **Explanation**: The method derives a password hash using a single SHA-256 digest and a salt that is supplied externally and described in the code as static/predictable. If the resulting `userHash` is exposed (for example through a user display endpoint), an attacker can perform offline brute-force or dictionary attacks against the password because SHA-256 is fast and lacks key stretching/memory hardness. A proper password KDF such as Argon2, scrypt, bcrypt, or PBKDF2 with a unique random salt and sufficient iterations should be used.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java



### [MEDIUM] Hardcoded password salt values
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-321
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salt values are hardcoded in source code instead of being generated and stored per user. If these salts are used for password hashing, the known fixed salts allow attackers to precompute rainbow tables and make offline password cracking easier; they also prevent per-user salting and expose a static cryptographic parameter.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java



### HIGH Missing authorization on user listing endpoints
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
- **Explanation**: Both GET mappings return all user records without checking the caller's identity or role. The adjacent `usersFixed` method shows the intended control: only an admin may retrieve the user list. An attacker can enumerate all user accounts and any sensitive data exposed by `DisplayUser`; the use of a password salt indicates password-related fields may be included, enabling account enumeration, credential exposure, or further privilege escalation.

### HIGH Missing authorization on user creation endpoint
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
- **Explanation**: The POST handler persists an arbitrary `User` object supplied by the client without verifying that the caller is authorized or restricting which fields may be set. Because `User` includes an admin flag (used by `usersFixed`), an attacker can submit JSON such as `{"username":"attacker","admin":true}` to create a privileged account, or supply an existing `id` to overwrite another account. The endpoint is also mapped to `access-control/users-admin-fix`, which is intended to be admin-only for the GET variant, so the write path bypasses the intended access control. This results in privilege escalation and account takeover.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java



### MEDIUM Open redirect
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```
return new ModelAndView("redirect:" + url);
```
- **Explanation**: The `url` request parameter is concatenated directly into the redirect target without validation. An attacker can supply an arbitrary external URL, causing the application to issue a 302 redirect to an untrusted site. This enables phishing, malicious link cloaking, and potential bypass of trusted-domain or allowlist controls.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java



_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java



### CRITICAL Path traversal in profile upload allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
        var uploadedFile = new File(uploadDirectory, fullName);
        uploadedFile.createNewFile();
        FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` value is used directly to construct the destination file path without validation or canonicalization. An attacker can supply values such as `../../etc/cron.d/evil` or an absolute path, causing the uploaded content to be written outside the intended upload directory. This can overwrite application files, scheduled tasks, SSH keys, or other sensitive files, potentially leading to remote code execution or full system compromise.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java



## Security review: `ProfileUploadFix.java`

### High — Path traversal due to insufficient filename sanitization

- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22 — Improper Limitation of a Pathname to a Restricted Directory
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```

- **Explanation**:
  The code attempts to prevent path traversal by removing the literal string `"../"` from the user-supplied `fullNameFix` parameter. This is not a safe mitigation.

  An attacker can bypass this check by supplying traversal sequences that are not exactly `"../"`. For example:

  ```text
  fullNameFix=....//
  ```

  After `replace("../", "")`, the value can become:

  ```text
  ../
  ```

  Other bypasses may include:

  ```text
  ..\\
  ..%2F
  ..%5C
  ....//....//
  ```

  depending on how the value is later interpreted by `ProfileUploadBase.execute(...)` and the operating system.

  If `ProfileUploadBase.execute(...)` uses `fullName` to build a filesystem path, an attacker may be able to write or read files outside the intended profile directory. This could lead to:

  - arbitrary file overwrite,
  - sensitive file disclosure,
  - remote code execution if executable files or web application files can be overwritten,
  - denial of service.

- **Recommended fix**:
  Do not rely on string replacement to prevent path traversal. Instead:

  1. Generate a safe server-side filename, for example using `UUID.randomUUID()`.
  2. If the user-supplied name must be used, strip only the base filename and reject any path separators.
  3. Normalize the final path and verify that it remains inside the intended directory.

  Example pattern:

  ```java
  Path baseDir = Paths.get(webGoatHomeDirectory, username).toAbsolutePath().normalize();
  Path targetDir = baseDir.resolve("profile").toAbsolutePath().normalize();

  if (!targetDir.startsWith(baseDir)) {
      throw new IllegalArgumentException("Invalid path");
  }
  ```

  Or, preferably:

  ```java
  String safeFileName = UUID.randomUUID() + "-" + Paths.get(file.getOriginalFilename()).getFileName();
  ```

  and store the original filename separately if needed.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java



### HIGH Path traversal in profile picture endpoint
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
```
- **Explanation**: The validation only checks the raw query string for literal `..` and `/`, but `request.getParameter("id")` returns the percent-decoded value. An attacker can send a percent-encoded traversal such as `id=%2e%2e%2f%2e%2e%2fpath-traversal-secret` (or an encoded absolute path such as `id=%2Fetc%2Fpasswd.jpg`) so the raw query string contains no blocked characters while the decoded `id` escapes `catPicturesDirectory`. The resulting `File` is resolved by the OS, allowing unauthorized file reads outside the intended directory, including the planted secret file and any other `.jpg` file accessible to the process. The 404 handler also discloses directory listings, aiding enumeration.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java



### [HIGH] Zip Slip path traversal in ZIP extraction
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name is concatenated to the temporary directory without validating that the resolved path remains inside `tmpZipDirectory`. An attacker can upload a ZIP containing entries such as `../../<target>` or an absolute path. `Files.copy(..., REPLACE_EXISTING)` then writes the entry contents to an arbitrary writable location, overwriting existing files. This can corrupt application data, replace profile images or other user data, and may enable remote code execution if the overwritten file is later executed or loaded by the application.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java



### HIGH Hardcoded credentials in authentication logic
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```
    private static final Map<String, String> users =
        Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: The login endpoint authenticates against a static, source-visible map of usernames and plaintext passwords. Anyone with access to the source or compiled artifact can use credentials such as `admin/admin` or `webgoat/webgoat` to authenticate and obtain the `spoof_auth` cookie, bypassing the intended credential check. This is a concrete hardcoded-secret weakness and can lead to unauthorized access or account takeover if the endpoint is exposed.

### HIGH Broken authentication via client-controlled spoofable cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-287
- **Evidence**:
```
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
- **Explanation**: The endpoint treats a client-controlled `spoof_auth` cookie as proof of identity. It decodes the cookie and accepts the result as the authenticated user if the decoded value matches one of the static usernames. The code performs no server-side session lookup or cryptographic integrity check in this authentication flow. An attacker can therefore set the cookie to a value that decodes to a known username, such as `tom`, and be treated as that user, bypassing authentication. In this code, doing so returns success.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java



### HIGH Insecure encoding/obfuscation of cookie data
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:25`
- **CWE**: CWE-758
- **Evidence**:
```java
String encoded = value.toLowerCase() + SALT;
encoded = revert(encoded);
encoded = hexEncode(encoded);
return base64Encode(encoded);
```
- **Explanation**: The “encoding” is a deterministic, publicly known obfuscation (lowercase, reverse, hex, Base64) with a non-secret 10-character suffix. It provides no confidentiality, integrity, or authentication. The salt is embedded in the encoded value and `decode` only removes the last 10 characters without verifying it, so an attacker can decode any value and forge valid encoded cookies by appending any 10 characters (or the extracted salt) and applying the same transformations. If this is used to protect session or authentication cookies, it enables cookie spoofing and privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java



### HIGH SQL injection via unsanitized user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL query and executed through a `Statement`. An attacker can supply a crafted value such as `' UNION SELECT userid,user_name,password,cookie,cookie,cookie,userid FROM user_system_data --` to alter the query logic and retrieve sensitive data from other tables, depending on the database permissions and schema.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java



### [HIGH] SQL Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
      String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query and executed via `Statement.executeQuery`. An attacker can supply SQL metacharacters to alter the query logic, such as `%' OR 1=1 --` to bypass the filter and retrieve data, or, where the database/driver permits stacked queries, inject additional statements to drop or modify the `access_log` table. This allows unauthorized data disclosure and potential data integrity impact. A parameterized `PreparedStatement` should be used instead.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java



### [HIGH] SQL Injection in user_id parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter is concatenated directly into the SQL statement before being passed to `PreparedStatement`. An attacker can supply a value such as `1 UNION SELECT ...` or `x' OR '1'='1` to alter the query logic, bypass intended filtering, and read data from the database. Only `login_count` is parameterized; `accountName` is not. This can lead to unauthorized disclosure of user data and potentially further database compromise depending on the database user's privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java



### CRITICAL SQL injection in employee query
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
- **Explanation**: `name` and `auth_tan` are taken directly from request parameters and concatenated into a SQL statement that is executed via `Statement`. An attacker can supply values such as `' OR '1'='1` or `' UNION SELECT ... --` to alter the query, bypass the `auth_tan` check, retrieve arbitrary rows from `employees` or other tables, and potentially modify data or execute additional statements if the database/driver allows it. This leads to unauthorized access to confidential data and possible integrity/availability impact.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java



### CRITICAL SQL Injection via String Concatenation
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed with a `Statement`. An attacker can terminate the string literals and inject arbitrary SQL, allowing unauthorized data access, modification of employee records (for example, changing salaries), authentication bypass, or further database compromise. The endpoint should use a parameterized `PreparedStatement` instead of building SQL from user input.

### MEDIUM Reflected Cross-Site Scripting via Unescaped Exception Message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```
        return failed(this)
            .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
            .build();
```
- **Explanation**: The `SQLException` message is inserted into HTML without encoding. HSQLDB error messages can include the offending SQL statement or tokens, which may contain the attacker-controlled `name` or `auth_tan` values. By triggering a database error, an attacker can reflect a script in the response; when the client renders the `output` field as HTML, the script executes in the victim's browser, enabling session hijacking or other client-side attacks.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java



### CRITICAL Insecure deserialization via XStream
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
- **Explanation**: The attacker-controlled `payload` request parameter is passed directly to `XStream.fromXML()` without a type allowlist, security framework, or effective input validation. XStream can instantiate arbitrary classes from XML and trigger side effects during deserialization. An attacker can supply a malicious XML gadget chain, as referenced by the CVE-2013-7285 comment in the code, to achieve remote code execution, arbitrary file access, or denial of service. The superficial string replacements do not prevent exploitation, and the cast to `Contact` does not stop deserialization side effects.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java



### HIGH Reflected Cross-Site Scripting (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The `field1` request parameter is concatenated into the `cart` string and returned in the `AttackResult` output without HTML encoding or sanitization. An attacker can supply a malicious payload in `field1` (e.g. `<script>alert(document.cookie)</script>`) and induce a victim to request the endpoint with that payload. When the response output is rendered as HTML, the script executes in the victim's browser, allowing session theft, credential capture, or other client-side attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java



## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java



### HIGH XML External Entity (XXE) injection in StAX/JAXB parsing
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
```
- **Explanation**: When `securityEnabled` is false, the StAX parser is used with default settings, allowing external DTD/entity processing. An attacker can supply XML with `<!DOCTYPE ...>` and external entities to read local files, perform SSRF, or cause entity-expansion DoS. Even when `securityEnabled` is true, only external DTD/schema access is restricted; DTD processing and internal entity expansion are not explicitly disabled (`SUPPORT_DTD`, `IS_SUPPORTING_EXTERNAL_ENTITIES`, `FEATURE_SECURE_PROCESSING`), so the parsing remains weak.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java



### HIGH XXE (XML External Entity Injection)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled request body and parses it as XML when the `Content-Type` header includes `application/xml`. An attacker can submit a malicious XML document containing a `DOCTYPE` with external entity declarations to read local files, access internal network resources, or trigger denial-of-service conditions. The parsed content is stored as a comment, and the `checkSolution` method expects file path fragments in the comment text, indicating that external entity expansion is the intended exploitation path.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java



### HIGH XML External Entity (XXE) injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
    @PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
    @ResponseBody
    public AttackResult createNewComment(
        @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
      String error = "";
      try {
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an attacker-controlled request body and passes it directly to an XML parser. The lesson’s sample DTD uses `file:` and `http:` external entities, indicating that external entity processing is enabled. An attacker can submit a crafted XML document containing a `DOCTYPE` with external entities to read local files, perform SSRF against internal services, or cause denial of service through entity expansion.

### LOW Information exposure through stack traces
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: Full exception stack traces are returned to the client. This can disclose internal file paths, framework versions, and implementation details that help an attacker craft further exploits. Errors should be logged server-side and a generic message returned to the client.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java



### CRITICAL Path traversal in file upload leading to arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is client-controlled and is used directly to build the destination path. A crafted filename containing `..` sequences or an absolute path can cause `Path.resolve` to point outside `fileLocation/username`. An authenticated attacker can therefore overwrite or create arbitrary files (and `Files.deleteIfExists` can delete them first), potentially deploying malicious web content or configuration files and achieving remote code execution or data tampering.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java



### [HIGH] Plaintext password verification via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Spring Security uses this encoder to compare submitted passwords with stored credentials. Because `NoOpPasswordEncoder` performs no hashing, passwords are effectively stored and compared in plaintext. If the user database or backing store is compromised, an attacker obtains reusable credentials and can log in as users.

### [MEDIUM] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: The application authenticates users with session cookies and exposes state-changing endpoints. Disabling CSRF protection allows an attacker to host a page that submits forged requests on behalf of an authenticated user, causing unauthorized actions such as modifying or uploading data.

### [HIGH] Unauthenticated access to file upload and file endpoints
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
- **Explanation**: These matchers allow unauthenticated requests to file-related endpoints, including GET access to `/fileupload/**` and `/files/**` and POST access to `/files`. An attacker can retrieve or upload files without authentication, potentially exposing sensitive data or enabling malicious file uploads.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java



### HIGH Plaintext password storage due to missing password encoding
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```
    public void addUser(final String username, final String password) {
      userRepository.save(new WebWolfUser(username, password));
    }
```
- **Explanation**: The `addUser` method persists a new user using the password supplied by the caller without applying a `PasswordEncoder`. The raw password is passed directly to `WebWolfUser` and saved, leaving the credential unprotected. An attacker who obtains database access, backups, logs, or another data-exposure flaw can recover users' passwords and use them for account takeover or credential stuffing. The service should encode the password with a strong `PasswordEncoder` before persistence.

## src/main/resources/application-webgoat.properties



### [HIGH] Sensitive Actuator Endpoints Exposed
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The configuration explicitly exposes the Actuator `env` and `configprops` endpoints over the web and enables detailed health output. If these endpoints are not protected by authentication or authorization, an unauthenticated attacker can retrieve environment variables, configuration properties, and health details. This can disclose secrets, database connection settings, OAuth credentials, and internal topology, enabling further attacks.

### [MEDIUM] Verbose Error Stack Traces Disclosed
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Enabling stack traces in error responses exposes internal implementation details such as class names, library versions, file paths, and exception details to any user who triggers an error. This information can be used by an attacker to fingerprint the application and identify exploitable vulnerabilities.

### [LOW] Default TLS Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password falls back to the weak default value `password` when `WEBGOAT_KEYSTORE_PASSWORD` is not set. If SSL is enabled with this default, anyone who can access or replace the keystore can use the known password to open or modify it, weakening the integrity of the TLS configuration.

## src/main/resources/lessons/jwt/js/jwt-refresh.js



### [HIGH] Hardcoded credentials
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded directly in client-side JavaScript. Anyone who can view the page source, inspect the network request, or obtain the deployed JavaScript file can extract the credential and authenticate as `Jerry`, leading to unauthorized access to the application.

### [MEDIUM] Insecure client-side storage of authentication tokens
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-312
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are stored in `localStorage`, which is readable by any script running in the same origin. If an attacker can execute JavaScript through an XSS vulnerability or compromised third-party script, they can exfiltrate these tokens and impersonate the authenticated user. Storing long-lived refresh tokens client-side increases the impact because the attacker may retain access even after the access token expires.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js



### [HIGH] DOM-based XSS via lesson content rendered as HTML
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The view inserts `model.get('content')` directly into the DOM using jQuery `.html()`. If the lesson content can be influenced by an attacker, for example through user input reflected or stored in the lesson model, arbitrary HTML or JavaScript will execute in the application’s origin. This can lead to session theft, credential interception, defacement, or further client-side compromise.

### [HIGH] DOM-based XSS via unsanitized attack feedback
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
this.$curFeedback.html(polyglot.t(s) || "");
```
- **Explanation**: The value rendered here is derived from `data.feedback` returned by an AJAX response. `removeSlashesFromJSON()` and `polyglot.t()` do not perform HTML escaping or sanitization. If the server reflects or stores attacker-controlled input in `feedback`, the attacker can inject script that executes when the feedback is rendered, resulting in cross-site scripting.

### [HIGH] DOM-based XSS via unsanitized attack output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```
this.$curOutput.html(polyglot.t(s) || "");
```
- **Explanation**: The value rendered here is derived from `data.output` returned by an AJAX response. The code passes the value through `removeSlashesFromJSON()` and `polyglot.t()`, neither of which HTML-escapes or sanitizes the content, and then inserts it with `.html()`. If `output` contains attacker-controlled data, the payload will execute in the victim’s browser, enabling cross-site scripting.
